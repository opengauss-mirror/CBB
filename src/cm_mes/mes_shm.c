/*
 * Copyright (c) 2022 Huawei Technologies Co.,Ltd.
 *
 * CBB is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of the Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * mes_shm.c
 *
 * IDENTIFICATION
 *    src/cm_mes/mes_shm.c
 *
 * -------------------------------------------------------------------------
 */
#include "mes_interface.h"

#include <dirent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mes_shm.h"
#include "mes_shm_ub_queue.h"
#include "mes_shm_fallback_internal.h"
#include "mes_shm_dl.h"
#include "mes_shm_sigbus.h"
#include "cm_system.h"
#include "cm_memory.h"
#include "mes_stat.h"
#include "mes_func.h"
#include "mes_tcp.h"
#include "mes_recv.h"
#include "cm_atomic.h"

#define MES_SHM_SHMEM_MODE ((mode_t)0600)
#define MES_SHM_ALLOC_ALIGN ((uint64_t)(128ULL * 1024 * 1024))
#define MES_SHM_UB_RING_CAPACITY (4096U)
#define MES_SHM_UB_RING_CAPACITY_BIG (8192U)
#define MES_SHM_SLICE_BOOT_RAW ((uint64_t)((MES_MAX_INSTANCES + 1) * 128))
#define MES_SHM_SLICE_TAIL_PAD (1024ULL * 1024)
/* ub_dist_comm ring blob layout (must match lib sizing used by ub_comm_queue_init). */
#define MES_SHM_UB_COMM_SLOT_PREFIX_BYTES (8U)
#define MES_SHM_UB_COMM_RING_HEADER_BYTES (192U)
#define MES_SHM_DEALLOC_RETRY_MAX (30U)
#define MES_SHM_MAP_RETRY_MAX (60U)
#define MES_SHM_MAP_ERR_RETRY_MAX (3U)
#define MES_SHM_SYSFS_NODE_PREFIX_LEN 4
#define MES_SHM_SYSFS_NODE_NUM_BASE 10

static char g_shm_queue_names[MES_SHM_UB_QUEUE_NUM][MAX_SHM_NAME_LENGTH] = {{0}};
static uint32_t g_inst_id_map[MAX_HOST_NUM];
static inst_type g_mes_coordinator_inst_id = -1;
/* Per-queue ubsmem segment length (128MiB-aligned allocate/map/unmap); ring region uses size minus boot slice. */
static uint64_t g_mes_shm_size[MES_SHM_UB_QUEUE_NUM] = {0};
/* Round-robin among prio6 / prio7 / prio6-mirror UB queues for MES_PRIORITY_SIX sends. */
static atomic32_t g_mes_shm_prio6_ub_q_rr = 0;

static uint64_t mes_shm_align64_up_u64(uint64_t v)
{
    return (v + 63ULL) & ~63ULL;
}

void mes_shm_init_channels_param(uintptr_t channelPtr)
{
    mes_channel_t *channel = (mes_channel_t *)channelPtr;
    for (uint32 i = 0; i < MES_PRIORITY_CEIL; i++) {
        mes_pipe_t *pipe = &channel->pipe[i];
        (void)cm_rwlock_init(&pipe->send_lock);
        (void)cm_rwlock_init(&pipe->recv_lock);
        pipe->priority = i;
        pipe->channel = channel;
        pipe->send_pipe.connect_timeout = MES_GLOBAL_INST_MSG.profile.connect_timeout;
        pipe->send_pipe.socket_timeout = MES_GLOBAL_INST_MSG.profile.socket_timeout;
        pipe->send_pipe_active = CM_FALSE;
        pipe->recv_pipe_active = CM_FALSE;
        pipe->msgbuf = NULL;
    }

    LOG_DEBUG_INF("[mes_shm] init_channels_param, channel_id:%u, instance_id:%u",
        MES_CHANNEL_ID(channel->id), MES_INSTANCE_ID(channel->id));
}

static int mes_inst_id_qsort_cmp(const void *pa, const void *pb)
{
    if (pa == NULL || pb == NULL) {
        return 0;
    }
    inst_type a = *(const inst_type *)pa;
    inst_type b = *(const inst_type *)pb;
    if (a < b) {
        return -1;
    }
    return (a > b) ? 1 : 0;
}

static void mes_init_inst_id_map(void)
{
    int ret;
    if (MES_GLOBAL_INST_MSG.profile.inst_cnt == 0) {
        LOG_RUN_ERR("[mes] No instances available");
        return;
    }

    ret = memset_s(g_inst_id_map, sizeof(g_inst_id_map), 0xFF, sizeof(g_inst_id_map));
    if (ret != EOK) {
        LOG_RUN_ERR("[mes] memset_s g_inst_id_map failed, ret=%d.", ret);
        return;
    }

    inst_type *temp_inst_ids = (inst_type *)cm_malloc_prot(MES_GLOBAL_INST_MSG.profile.inst_cnt * sizeof(inst_type));
    if (temp_inst_ids == NULL) {
        LOG_RUN_ERR("[mes] Failed to allocate memory for temp_inst_ids");
        return;
    }

    for (uint32_t i = 0; i < MES_GLOBAL_INST_MSG.profile.inst_cnt; i++) {
        temp_inst_ids[i] = MES_GLOBAL_INST_MSG.profile.inst_net_addr[i].inst_id;
    }

    qsort(temp_inst_ids, (size_t)MES_GLOBAL_INST_MSG.profile.inst_cnt, sizeof(inst_type), mes_inst_id_qsort_cmp);

    for (uint32_t i = 0; i < MES_GLOBAL_INST_MSG.profile.inst_cnt; i++) {
        inst_type inst_id = temp_inst_ids[i];
        if (inst_id < MAX_HOST_NUM) {
            g_inst_id_map[inst_id] = i;
        }
    }
    g_mes_coordinator_inst_id = temp_inst_ids[0];
    CM_FREE_PTR(temp_inst_ids);
    LOG_RUN_INF("[mes] inst_id map ready, inst_cnt=%u", (unsigned int)MES_GLOBAL_INST_MSG.profile.inst_cnt);
}

uint32_t mes_get_index_from_inst_id(inst_type inst_id)
{
    if (inst_id >= MAX_HOST_NUM || g_inst_id_map[inst_id] == 0xFFFFFFFF) {
        LOG_RUN_ERR("[mes] Invalid inst_id %u in mapping table", inst_id);
        return 0xFFFFFFFF;
    }

    return g_inst_id_map[inst_id];
}

inst_type mes_shm_get_coordinator_inst_id(void)
{
    return g_mes_coordinator_inst_id;
}

uint64_t mes_shm_get_queue_shm_size(uint32_t ub_queue_idx)
{
    if (ub_queue_idx >= MES_SHM_UB_QUEUE_NUM) {
        return 0;
    }
    return g_mes_shm_size[ub_queue_idx];
}

/* Ring slot count for ub_comm; cluster must use same value per ub_queue_idx for shared segments. */
uint32_t mes_shm_ring_capacity(uint32_t ub_queue_idx)
{
    if (ub_queue_idx == MES_PRIORITY_FIVE || ub_queue_idx == MES_PRIORITY_SIX ||
        ub_queue_idx == MES_SHM_UB_QUEUE_PRIO6_MIRROR) {
        return (uint32_t)MES_SHM_UB_RING_CAPACITY_BIG;
    }
    return (uint32_t)MES_SHM_UB_RING_CAPACITY;
}

/* Fills g_mes_shm_size (128MiB-aligned ubsmem length). Called once per bring-up. */
static void mes_shm_refresh_per_queue_shm_size(void)
{
    uint64_t max_msg = (uint64_t)MES_MESSAGE_BUFFER_SIZE(&MES_GLOBAL_INST_MSG.profile);
    uint64_t slot = mes_shm_align64_up_u64((uint64_t)MES_SHM_UB_COMM_SLOT_PREFIX_BYTES + max_msg);
    uint64_t boot = mes_shm_align64_up_u64(MES_SHM_SLICE_BOOT_RAW);

    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        uint64_t ring = mes_shm_align64_up_u64(
            (uint64_t)MES_SHM_UB_COMM_RING_HEADER_BYTES + (uint64_t)mes_shm_ring_capacity(ub_queue_idx) * slot);
        uint64_t used = mes_shm_align64_up_u64(boot + ring + MES_SHM_SLICE_TAIL_PAD);
        g_mes_shm_size[ub_queue_idx] = (used + MES_SHM_ALLOC_ALIGN - 1ULL) & ~(MES_SHM_ALLOC_ALIGN - 1ULL);
    }
}

static void mes_shm_unmap_peer(shm_rpc_lsnr_t *shm_lsnr, uint32_t idx, inst_type inst_id)
{
    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        if (shm_lsnr->peer_ring[idx][ub_queue_idx] == NULL) {
            continue;
        }
        uint64_t unmap_len = g_mes_shm_size[ub_queue_idx];
        int ret = mes_ubsmem_shmem_unmap(shm_lsnr->peer_ring[idx][ub_queue_idx], unmap_len);
        if (ret != UBSM_OK) {
            LOG_RUN_ERR("[mes_shm] failed to unmap shm for instance %u (idx %u ub_queue_idx=%u), err = %d.",
                inst_id, idx, ub_queue_idx, ret);
        }
        shm_lsnr->peer_ring[idx][ub_queue_idx] = NULL;
    }
}


/*
 * Map one ub_queue slot for a peer. NOT_FOUND and other errors use independent retry
 * budgets (60x/1s vs 3x/100ms). On shutdown during retry, returns CM_SUCCESS without unmap.
 */
static int mes_shm_map_peer_queue(inst_type peer_id, uint32_t ub_queue_idx)
{
    const char *user_name = cm_sys_user_name();
    if (user_name == NULL || user_name[0] == '\0') {
        user_name = "unknown";
    }

    uint32_t index = mes_get_index_from_inst_id(peer_id);
    if (index == 0xFFFFFFFF) {
        LOG_RUN_ERR("[mes] peer %u not found in inst_net_addr", peer_id);
        return CM_ERROR;
    }
    shm_rpc_lsnr_t *shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;

    uint64_t map_len = g_mes_shm_size[ub_queue_idx];
    char peer_shm_name[MAX_SHM_NAME_LENGTH] = {0};
    int ret = sprintf_s(peer_shm_name, sizeof(peer_shm_name), "shm_mes_%s_%llu_%u", user_name,
        (unsigned long long)index, ub_queue_idx);
    if (ret <= EOK) {
        LOG_RUN_ERR("Failed to format peer shm name for instance %u ub_queue_idx=%u.", peer_id, ub_queue_idx);
        mes_shm_unmap_peer(shm_lsnr, index, peer_id);
        return CM_ERROR;
    }

    uint32_t not_found_cnt = 0;
    uint32_t err_cnt = 0;

    while (MES_GLOBAL_INST_MSG.mes_ctx.phase == SHUTDOWN_PHASE_NOT_BEGIN) {
        ret = mes_ubsmem_shmem_map(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, peer_shm_name, 0,
            &shm_lsnr->peer_ring[index][ub_queue_idx]);
        if (ret == UBSM_OK) {
            return CM_SUCCESS;
        }

        if (ret == UBSM_ERR_NOT_FOUND) {
            not_found_cnt++;
            if (not_found_cnt > MES_SHM_MAP_RETRY_MAX) {
                break;
            }
            LOG_RUN_INF("[mes] peer %u shm ub_queue_idx=%u not found, retrying (%u/%u)...",
                peer_id, ub_queue_idx, not_found_cnt, MES_SHM_MAP_RETRY_MAX);
            cm_sleep(CM_SLEEP_1000_FIXED);
        } else {
            err_cnt++;
            if (err_cnt >= MES_SHM_MAP_ERR_RETRY_MAX) {
                break;
            }
            LOG_RUN_INF("[mes] map peer %u shm ub_queue_idx=%u failed (err=%d), retrying (%u/%u)...",
                peer_id, ub_queue_idx, ret, err_cnt, MES_SHM_MAP_ERR_RETRY_MAX);
            cm_sleep(CM_SLEEP_100_FIXED);
        }
    }

    if (MES_GLOBAL_INST_MSG.mes_ctx.phase != SHUTDOWN_PHASE_NOT_BEGIN) {
        return CM_SUCCESS;
    }

    mes_shm_unmap_peer(shm_lsnr, index, peer_id);
    return CM_ERROR;
}

static int mes_shm_map_single_peer(inst_type peer_id)
{
    shm_rpc_lsnr_t *shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;
    inst_type self_id = MES_GLOBAL_INST_MSG.profile.inst_id;

    if (peer_id == self_id) {
        return CM_SUCCESS;
    }

    uint32_t index = mes_get_index_from_inst_id(peer_id);
    if (index == 0xFFFFFFFF) {
        LOG_RUN_ERR("[mes] peer %u not found in inst_net_addr", peer_id);
        return CM_ERROR;
    }

    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        if (shm_lsnr->peer_ring[index][ub_queue_idx] != NULL) {
            continue;
        }
        /* mes_shm_map_peer_queue: NOT_FOUND 60x/1s, other errors 3x/100ms (independent counters). */
        int mret = mes_shm_map_peer_queue(peer_id, ub_queue_idx);
        if (mret != CM_SUCCESS) {
            if (MES_GLOBAL_INST_MSG.mes_ctx.phase != SHUTDOWN_PHASE_NOT_BEGIN) {
                LOG_RUN_INF("[mes] stop mapping peer shm inst=%u idx=%u due to shutdown phase=%d", peer_id, index,
                    (int)MES_GLOBAL_INST_MSG.mes_ctx.phase);
            }
            return CM_ERROR;
        }
    }

    LOG_RUN_INF("[mes] mapped peer shm inst=%u idx=%u (queues=%u)", peer_id, index,
        (unsigned int)MES_SHM_UB_QUEUE_NUM);
    return CM_SUCCESS;
}

static void mes_shm_rollback_self_queue_shm(shm_rpc_lsnr_t *shm_lsnr, uint32_t self_index)
{
    mes_shm_unmap_peer(shm_lsnr, self_index, MES_GLOBAL_INST_MSG.profile.inst_id);
    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        if (g_shm_queue_names[ub_queue_idx][0] != '\0') {
            (void)mes_ubsmem_shmem_deallocate(g_shm_queue_names[ub_queue_idx]);
            g_shm_queue_names[ub_queue_idx][0] = '\0';
        }
    }
}

/* NUMA node of cpu via /sys/devices/system/cpu/cpuN/nodeM; UINT32_MAX if unknown. */
static uint32_t mes_shm_cpu_to_numa_id(int cpu_id)
{
    char path[128];
    DIR *dir;
    struct dirent *ent;
    uint32_t numa = UINT32_MAX;

    if (cpu_id < 0) {
        return UINT32_MAX;
    }
    if (sprintf_s(path, sizeof(path), "/sys/devices/system/cpu/cpu%d", cpu_id) <= EOK) {
        return UINT32_MAX;
    }
    dir = opendir(path);
    if (dir == NULL) {
        return UINT32_MAX;
    }
    while ((ent = readdir(dir)) != NULL) {
        char *end = NULL;
        unsigned long v;

        if (strncmp(ent->d_name, "node", MES_SHM_SYSFS_NODE_PREFIX_LEN) != 0 ||
            ent->d_name[MES_SHM_SYSFS_NODE_PREFIX_LEN] == '\0') {
            continue;
        }
        v = strtoul(ent->d_name + MES_SHM_SYSFS_NODE_PREFIX_LEN, &end, MES_SHM_SYSFS_NODE_NUM_BASE);
        if (end != NULL && *end == '\0' && v < (unsigned long)UINT32_MAX) {
            numa = (uint32_t)v;
            break;
        }
    }
    (void)closedir(dir);
    return numa;
}

/* Product mapping: numa 0/1 -> socket 0; numa 2/3 -> socket 4. */
static uint32_t mes_shm_socket_id_from_numa(uint32_t numa_id)
{
    if (numa_id <= 1U) {
        return 0U;
    }
    if (numa_id == 2U || numa_id == 3U) {
        return 1U;
    }
    return UINT32_MAX;
}

static void mes_shm_fill_local_provider(ubs_mem_provider_t *provider, const char *host_name, uint32_t queue_idx)
{
    int cpu_id;

    if (provider == NULL || queue_idx >= MES_SHM_UB_QUEUE_NUM) {
        return;
    }

    (void)memset_s(provider, sizeof(*provider), 0, sizeof(*provider));
    if (host_name != NULL && host_name[0] != '\0') {
        (void)strncpy_s(provider->host_name, sizeof(provider->host_name), host_name,
            strnlen(host_name, sizeof(provider->host_name) - 1));
    }
    provider->port_id = UINT32_MAX;
    cpu_id = MES_GLOBAL_INST_MSG.profile.mes_shm_ub_comm_cpu_ids[queue_idx];
    provider->numa_id = mes_shm_cpu_to_numa_id(cpu_id);
    provider->socket_id = mes_shm_socket_id_from_numa(provider->numa_id);
}

static int mes_shm_alloc_and_map_self_queue(shm_rpc_lsnr_t *shm_lsnr, uint32_t self_index,
    const char *user_name, const char *host_name, uint32_t ub_queue_idx)
{
    int ret;
    char shm_name[MAX_SHM_NAME_LENGTH] = {0};
    ubs_mem_provider_t provider;

    if (g_mes_shm_size[ub_queue_idx] == 0) {
        LOG_RUN_ERR("mes_init_shm: invalid shm size for ub_queue_idx=%u self_index %u.", ub_queue_idx,
            (unsigned int)self_index);
        return CM_ERROR;
    }

    ret = sprintf_s(shm_name, sizeof(shm_name), "shm_mes_%s_%llu_%u", user_name, (unsigned long long)self_index,
        ub_queue_idx);
    if (ret <= EOK) {
        LOG_RUN_ERR("mes_init_shm: Failed to format shm name for ub_queue_idx=%u.", ub_queue_idx);
        return CM_ERROR;
    }

    mes_shm_fill_local_provider(&provider, host_name, ub_queue_idx);
    ret = mes_ubsmem_shmem_allocate_with_provider(&provider, shm_name, g_mes_shm_size[ub_queue_idx],
        MES_SHM_SHMEM_MODE, UBSM_FLAG_WR_DELAY_COMP | UBSM_FLAG_ONLY_IMPORT_NONCACHE);
    if (ret != UBSM_OK && ret != UBSM_ERR_ALREADY_EXIST) {
        LOG_RUN_ERR("mes_init_shm: Failed to allocate shm %s, error: %d.", shm_name, ret);
        return CM_ERROR;
    }

    ret = strncpy_s(g_shm_queue_names[ub_queue_idx], sizeof(g_shm_queue_names[ub_queue_idx]), shm_name,
        sizeof(shm_name) - 1);
    MEMS_RETURN_IFERR(ret);

    ret = mes_ubsmem_shmem_map(NULL, g_mes_shm_size[ub_queue_idx], PROT_READ | PROT_WRITE, MAP_SHARED, shm_name, 0,
        &shm_lsnr->peer_ring[self_index][ub_queue_idx]);
    if (ret != UBSM_OK) {
        LOG_RUN_ERR("[mes] failed to map self shm ub_queue_idx=%u, err = %d.", ub_queue_idx, ret);
        return CM_ERROR;
    }
    return CM_SUCCESS;
}

static int mes_init_shm(void)
{
    int ret;
    const char *user_name = cm_sys_user_name();
    char *host_name;
    int self_id;
    uint32_t self_index;
    shm_rpc_lsnr_t *shm_lsnr;
    ubsmem_options_t ubsm_shmem_opts;

    if (user_name == NULL || user_name[0] == '\0') {
        user_name = "unknown";
    }
    host_name = cm_sys_host_name();
    self_id = MES_GLOBAL_INST_MSG.profile.inst_id;
    self_index = mes_get_index_from_inst_id(self_id);
    if (self_index == 0xFFFFFFFF) {
        LOG_RUN_ERR("mes_init_shm: self_id %u not in profile.", (unsigned int)self_id);
        return CM_ERROR;
    }

    /* Single refresh per bring-up: later mes_shm_map_peers / mes_init_shm_queue read g_mes_shm_size only. */
    mes_shm_refresh_per_queue_shm_size();

    shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;
    ret = mes_ubsmem_init_and_set_inited(&ubsm_shmem_opts);
    if (ret != CM_SUCCESS) {
        return CM_ERROR;
    }

    ret = memset_s(g_shm_queue_names, sizeof(g_shm_queue_names), 0, sizeof(g_shm_queue_names));
    MEMS_RETURN_IFERR(ret);

    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        ret = mes_shm_alloc_and_map_self_queue(shm_lsnr, self_index, user_name, host_name, ub_queue_idx);
        if (ret != CM_SUCCESS) {
            mes_shm_rollback_self_queue_shm(shm_lsnr, self_index);
            return CM_ERROR;
        }
    }

    return CM_SUCCESS;
}

int mes_shm_map_peers(void)
{
    inst_type self_id = MES_GLOBAL_INST_MSG.profile.inst_id;
    LOG_RUN_INF("[mes] mes_shm_map_peers: self_id = %u", self_id);
    int ret;

    for (uint32 i = 0; i < MES_GLOBAL_INST_MSG.profile.inst_cnt; i++) {
        inst_type peer_id = MES_GLOBAL_INST_MSG.profile.inst_net_addr[i].inst_id;
        if (peer_id == self_id) {
            continue;
        }

        ret = mes_shm_map_single_peer(peer_id);
        if (ret != CM_SUCCESS) {
            LOG_RUN_ERR("[mes] mes_shm_map_single_peer failed, peer_id=%u", peer_id);
            return CM_ERROR;
        }
    }

    return CM_SUCCESS;
}

void mes_shm_try_connect(uintptr_t pipePtr)
{
    mes_pipe_t *pipe = (mes_pipe_t *)pipePtr;
    mes_priority_t mes_pri = pipe->priority;
    inst_type self_id = MES_GLOBAL_INST_MSG.profile.inst_id;
    inst_type peer_id = MES_INSTANCE_ID(pipe->channel->id);

    if (mes_shm_fallback_in_progress() || MES_GLOBAL_INST_MSG.profile.pipe_type == MES_TYPE_TCP) {
        return;
    }

    if (peer_id >= MAX_HOST_NUM) {
        LOG_RUN_ERR("[mes] mes_shm_try_connect: invalid peer_id %u", peer_id);
        return;
    }

    shm_rpc_lsnr_t *shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;

    uint32_t self_index = mes_get_index_from_inst_id(self_id);
    if (self_index == 0xFFFFFFFF) {
        LOG_RUN_ERR("[mes] self_id %u not found in inst_net_addr", self_id);
        return;
    }

    if (shm_lsnr->peer_ring[self_index][mes_pri] == NULL) {
        LOG_RUN_ERR("[mes] mes_shm_try_connect: self shared memory ub_queue_idx=%u not initialized", mes_pri);
        return;
    }

    uint32_t peer_index = mes_get_index_from_inst_id(peer_id);
    if (peer_index == 0xFFFFFFFF) {
        LOG_RUN_ERR("[mes] peer_id %u not found in inst_net_addr", peer_id);
        return;
    }

    if (shm_lsnr->peer_ring[peer_index][mes_pri] == NULL) {
        LOG_RUN_ERR("[mes] mes_shm_try_connect: peer_ring[%u][%u] is NULL", peer_index, mes_pri);
        return;
    }

    if (mes_pri >= MES_PRIORITY_CEIL) {
        LOG_RUN_ERR("[mes] mes_shm_try_connect: invalid mes_pri %u peer=%u", (unsigned int)mes_pri, peer_id);
        return;
    }

    if (shm_lsnr->ub_handle[(uint32_t)mes_pri] == NULL) {
        LOG_RUN_ERR("[mes] mes_shm_try_connect: ub_handle[%u] is NULL (mes_pri=%u)", (unsigned int)mes_pri,
            (unsigned int)mes_pri);
        return;
    }
    if (!mes_shm_ub_access_check("mes_shm_try_connect")) {
        pipe->send_pipe_active = CM_FALSE;
        pipe->recv_pipe_active = CM_FALSE;
        return;
    }
    if (!ub_comm_queue_check_ready(&shm_lsnr->ub_handle[(uint32_t)mes_pri], (uint8_t)peer_id)) {
        pipe->send_pipe_active = CM_FALSE;
        pipe->recv_pipe_active = CM_FALSE;
        LOG_RUN_INF("[mes] SHM pipe mes_pri=%u ub_handle[%u] to instance %u not ready, keep mapped",
            (unsigned int)mes_pri, (unsigned int)mes_pri, peer_id);
        return;
    }

    pipe->send_pipe_active = CM_TRUE;
    pipe->recv_pipe_active = CM_TRUE;

    LOG_RUN_INF("[mes] SHM pipe mes_pri=%u to instance %u active (peer ready)", (unsigned int)mes_pri, peer_id);
}

void mes_shm_heartbeat_channel(uintptr_t channelPtr)
{
    mes_channel_t *channel = (mes_channel_t *)channelPtr;
    if (channel == NULL) {
        return;
    }

    if (mes_shm_fallback_in_progress() || MES_GLOBAL_INST_MSG.profile.pipe_type == MES_TYPE_TCP) {
        return;
    }

    inst_type peer_id = MES_INSTANCE_ID(channel->id);
    if (peer_id >= MAX_HOST_NUM) {
        return;
    }

    for (uint32 prio = 0; prio < MES_GLOBAL_INST_MSG.profile.priority_cnt; prio++) {
        mes_pipe_t *pipe = &channel->pipe[prio];
        if (MES_GLOBAL_INST_MSG.mes_ctx.phase != SHUTDOWN_PHASE_NOT_BEGIN) {
            return;
        }
        if (!pipe->send_pipe_active) {
            mes_shm_try_connect((uintptr_t)pipe);
        } else {
            mes_heartbeat(pipe);
            if (!pipe->send_pipe_active) {
                mes_shm_try_connect((uintptr_t)pipe);
            }
        }
    }

    LOG_DEBUG_INF("[mes] SHM heartbeat completed for instance %u", peer_id);
}

uint32_t mes_shm_send_pick_ub_q(mes_priority_t pri)
{
    uint32_t ub_q = (uint32_t)pri;
    if (pri == MES_PRIORITY_SIX) {
        uint32_t seq = (uint32_t)cm_atomic32_inc(&g_mes_shm_prio6_ub_q_rr);
        uint32_t selector = (seq - 1U) % 3U;
        ub_q = (selector == 0U) ? (uint32_t)MES_PRIORITY_SIX :
               ((selector == 1U) ? (uint32_t)MES_PRIORITY_SEVEN : (uint32_t)MES_SHM_UB_QUEUE_PRIO6_MIRROR);
    }
    return ub_q;
}

/* Resolve ub queue for SHM send after path guards; returns error code or CM_SUCCESS. */
static int mes_shm_send_resolve_ub_q(const mes_message_head_t *head, uint32_t *ub_q_out)
{
    mes_priority_t pri;
    inst_type dst_inst;
    mes_channel_t *channel;
    mes_pipe_t *pipe;
    shm_rpc_lsnr_t *shm_lsnr;
    uint32_t ub_q;

    if (MES_GLOBAL_INST_MSG.mes_ctx.phase != SHUTDOWN_PHASE_NOT_BEGIN) {
        LOG_DEBUG_ERR("[mes_shm] send_data: reject during shutdown, phase=%d", (int)MES_GLOBAL_INST_MSG.mes_ctx.phase);
        return CM_ERROR;
    }
    if (MES_GLOBAL_INST_MSG.profile.pipe_type == MES_TYPE_TCP) {
        LOG_DEBUG_ERR("[mes_shm] send_data: reject, already switched to TCP");
        return ERR_MES_SENDPIPE_NO_READY;
    }
    if (mes_shm_fallback_in_progress()) {
        LOG_DEBUG_ERR("[mes_shm] send_data: reject during SHM fallback, dst_inst=%u", head->dst_inst);
        return ERR_MES_SENDPIPE_NO_READY;
    }

    pri = MES_PRIORITY(head->flags);
    dst_inst = head->dst_inst;
    channel = mes_get_active_send_channel(head->dst_inst, head->caller_tid, head->flags);
    if (channel == NULL) {
        LOG_DEBUG_ERR("[mes_shm] send_data: dst_inst=%u channel is NULL.", dst_inst);
        return ERR_MES_SENDPIPE_NO_READY;
    }
    pipe = &channel->pipe[pri];
    if (!pipe->send_pipe_active) {
        LOG_DEBUG_ERR("[mes_shm] send_data: dst_inst=%u pri=%u send pipe not ready.", dst_inst, (unsigned int)pri);
        return ERR_MES_SENDPIPE_NO_READY;
    }

    shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;
    ub_q = mes_shm_send_pick_ub_q(pri);
    if (shm_lsnr->ub_handle[ub_q] == NULL) {
        LOG_DEBUG_ERR("[mes_shm] send_data: ub_handle[%u] is NULL, skip send dst_inst=%u", ub_q, head->dst_inst);
        return CM_ERROR;
    }
    *ub_q_out = ub_q;
    return CM_SUCCESS;
}

static int mes_shm_ub_queue_send_with_esb(uint32_t ub_q, message_t *msg)
{
    shm_rpc_lsnr_t *shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;
    int ret;

#if defined(__aarch64__) && defined(ENABLE_ARM64_ESB)
    {
        int ub_fault_rc = sigsetjmp(g_mes_shm_sigbus_jump_env, 1);
        if (ub_fault_rc == 0) {
            g_mes_shm_sigbus_jump_active = CM_TRUE;
            ret = ub_comm_queue_send(&shm_lsnr->ub_handle[ub_q], msg);
            MES_SHM_ESB_BARRIER();
            g_mes_shm_sigbus_jump_active = CM_FALSE;
        } else {
            g_mes_shm_sigbus_jump_active = CM_FALSE;
            mes_shm_handle_ub_fault("mes_shm_send_data");
            return ERR_MES_SENDPIPE_NO_READY;
        }
    }
#else
    ret = ub_comm_queue_send(&shm_lsnr->ub_handle[ub_q], msg);
#endif
    return ret;
}

int mes_shm_send_data(const void *msg_data)
{
    int ret;
    mes_message_head_t *head = (mes_message_head_t *)msg_data;
    uint32_t ub_q = 0;
    message_t msg;
    uint64 stat_time;

    /* UB access disabled: reject and degrade. */
    if (!mes_shm_ub_access_check("mes_shm_send_data")) {
        return ERR_MES_SENDPIPE_NO_READY;
    }

    CM_RETURN_IFERR(mes_check_send_head_info(head));
    ret = mes_shm_send_resolve_ub_q(head, &ub_q);
    if (ret != CM_SUCCESS) {
        return ret;
    }

    msg.header.src_thread_id = 0;
    msg.header.body_length = head->size;
    msg.header.dest_node_id = mes_get_index_from_inst_id(head->dst_inst);
    msg.header.src_node_id = mes_get_index_from_inst_id(MES_GLOBAL_INST_MSG.profile.inst_id);
    msg.header.msg_type = head->cmd;
    msg.header.priority = (uint8_t)MES_SHM_UB_WIRE_MSG_PRIORITY;
    msg.body = (char *)msg_data;

    stat_time = cm_get_time_usec();
    ret = mes_shm_ub_queue_send_with_esb(ub_q, &msg);
    if (mes_shm_fallback_in_progress()) {
        return ERR_MES_SENDPIPE_NO_READY;
    }
    if (ret != 0) {
        LOG_RUN_WAR("[mes_shm] send_data: failed to send to inst %u mes_pri=%u ub_handle_idx=%u size %u err %d",
            head->dst_inst, (unsigned int)MES_PRIORITY(head->flags), ub_q, head->size, ret);
        return CM_ERROR;
    }
    mes_consume_with_time_shm_send((uint16)head->app_cmd, stat_time, ub_q);
    return CM_SUCCESS;
}

int mes_shm_send_bufflist(mes_bufflist_t *buff_list)
{
    if (buff_list == NULL || buff_list->cnt == 0) {
        LOG_RUN_ERR("[mes_shm] send_bufflist: invalid buff_list");
        return CM_ERROR;
    }

    mes_message_head_t *head = (mes_message_head_t *)buff_list->buffers[0].buf;

    if (MES_GLOBAL_INST_MSG.profile.pipe_type == MES_TYPE_TCP) {
        LOG_DEBUG_ERR("[mes_shm] send_bufflist: reject, already switched to TCP");
        return ERR_MES_SENDPIPE_NO_READY;
    }

    if (mes_shm_fallback_in_progress()) {
        LOG_DEBUG_ERR("[mes_shm] send_bufflist: reject during SHM fallback, dst_inst=%u", head->dst_inst);
        return ERR_MES_SENDPIPE_NO_READY;
    }

    /* UB access disabled: reject early. */
    if (!mes_shm_ub_access_check("mes_shm_send_bufflist")) {
        return ERR_MES_SENDPIPE_NO_READY;
    }

    uint32 total_size = 0;
    for (uint32_t i = 0; i < buff_list->cnt; i++) {
        uint32 prev = total_size;
        total_size += buff_list->buffers[i].len;
        if (total_size < prev) {
            LOG_RUN_ERR("[mes_shm] send_bufflist: total_size overflow");
            return CM_ERROR;
        }
    }

    head->size = total_size;
    char *buf = (char *)cm_malloc_prot(total_size);
    if (buf == NULL) {
        LOG_RUN_ERR("[mes_shm] send_bufflist: alloc failed");
        return CM_ERROR;
    }

    uint32 offset = 0;
    for (uint32_t i = 0; i < buff_list->cnt; i++) {
        if (memcpy_sp(buf + offset, buff_list->buffers[i].len, buff_list->buffers[i].buf,
            buff_list->buffers[i].len) != EOK) {
            CM_FREE_PROT_PTR(buf);
            LOG_RUN_ERR("[mes_shm] send_bufflist: memcpy failed");
            return CM_ERROR;
        }
        offset += buff_list->buffers[i].len;
    }

    int ret = mes_shm_send_data(buf);
    CM_FREE_PROT_PTR(buf);
    return ret;
}

static void mes_shm_mark_peer_channels_down(inst_type peer_inst)
{
    mes_context_t *ctx = &MES_GLOBAL_INST_MSG.mes_ctx;
    if (ctx->channels == NULL || peer_inst >= MES_MAX_INSTANCES || ctx->channels[peer_inst] == NULL) {
        return;
    }
    for (uint32 ch = 0; ch < MES_GLOBAL_INST_MSG.profile.channel_cnt; ch++) {
        mes_channel_t *channel = &ctx->channels[peer_inst][ch];
        for (uint32 prio = 0; prio < MES_GLOBAL_INST_MSG.profile.priority_cnt; prio++) {
            mes_pipe_t *pipe = &channel->pipe[prio];
            pipe->send_pipe_active = CM_FALSE;
            pipe->recv_pipe_active = CM_FALSE;
        }
    }
}

static void mes_shm_stop_cluster_queue(void)
{
    shm_rpc_lsnr_t *shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;

    mes_shm_stop_map_touch_thread();
    mes_shm_deinit_all_ub_handles(shm_lsnr);

    for (uint32 i = 0; i < MES_GLOBAL_INST_MSG.profile.inst_cnt; i++) {
        inst_type inst_id = MES_GLOBAL_INST_MSG.profile.inst_net_addr[i].inst_id;
        uint32_t idx = mes_get_index_from_inst_id(inst_id);
        if (idx == 0xFFFFFFFF) {
            continue;
        }
        mes_shm_unmap_peer(shm_lsnr, idx, inst_id);
    }

    int ret = memset_s(shm_lsnr, sizeof(shm_rpc_lsnr_t), 0, sizeof(shm_rpc_lsnr_t));
    if (ret != EOK) {
        LOG_RUN_ERR("[mes_shm] memset_s shm_lsnr failed, ret=%d.", ret);
    }
}

void mes_shm_disconnect_handle(uint32 inst_id, bool32 wait)
{
    (void)wait;
    if (inst_id >= MAX_HOST_NUM) {
        LOG_RUN_ERR("[mes_shm] invalid inst_id %u", inst_id);
        return;
    }

    shm_rpc_lsnr_t *shm_lsnr = &MES_GLOBAL_INST_MSG.mes_ctx.lsnr.shm;
    inst_type self_id = MES_GLOBAL_INST_MSG.profile.inst_id;

    if (inst_id == self_id) {
        LOG_RUN_ERR("[mes_shm] cannot disconnect from self instance %u", inst_id);
        return;
    }

    uint32_t index = mes_get_index_from_inst_id(inst_id);
    if (index == 0xFFFFFFFF) {
        LOG_RUN_ERR("[mes_shm] inst %u not found in inst_net_addr", inst_id);
        return;
    }

    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        if (shm_lsnr->peer_ring[index][ub_queue_idx] == NULL) {
            continue;
        }
        void *base_ptr = shm_lsnr->peer_ring[index][ub_queue_idx];
        shm_lsnr->peer_ring[index][ub_queue_idx] = NULL;
        uint64_t unmap_len = g_mes_shm_size[ub_queue_idx];
        int ret = mes_ubsmem_shmem_unmap(base_ptr, unmap_len);
        if (ret != UBSM_OK) {
            LOG_RUN_ERR("[mes_shm] failed to unmap peer %u shm ub_queue_idx=%u, err = %d.", inst_id, ub_queue_idx, ret);
        }
    }
    LOG_RUN_INF("[mes_shm] unmapped peer %u shared memory (idx %u, queues=%u), cluster handle kept", inst_id, index,
        (unsigned int)MES_SHM_UB_QUEUE_NUM);

    mes_shm_mark_peer_channels_down((inst_type)inst_id);

    LOG_RUN_INF("[mes_shm] disconnected from instance %u (single-node eviction)", inst_id);
}

void mes_shm_cleanup(void)
{
    int ret;
    mes_shm_stop_cluster_queue();

    for (uint32_t ub_queue_idx = 0; ub_queue_idx < MES_SHM_UB_QUEUE_NUM; ub_queue_idx++) {
        if (g_shm_queue_names[ub_queue_idx][0] == '\0') {
            continue;
        }
        uint32_t retry_cnt = 0;
        do {
            ret = mes_ubsmem_shmem_deallocate(g_shm_queue_names[ub_queue_idx]);
            if (ret == UBSM_OK) {
                break;
            } else if (ret != UBSM_ERR_IN_USING) {
                LOG_RUN_ERR("[mes_shm_cleanup] failed to deallocate shm %s, err = %d.", g_shm_queue_names[ub_queue_idx],
                    ret);
                break;
            }
            retry_cnt++;
            if (retry_cnt >= MES_SHM_DEALLOC_RETRY_MAX) {
                LOG_RUN_ERR("[mes_shm_cleanup] deallocate shm %s timed out after %u retries, err = %d.",
                    g_shm_queue_names[ub_queue_idx], retry_cnt, ret);
                break;
            }
            cm_sleep(CM_SLEEP_1000_FIXED);
        } while (true);
        g_shm_queue_names[ub_queue_idx][0] = '\0';
    }

    ret = memset_s(g_mes_shm_size, sizeof(g_mes_shm_size), 0, sizeof(g_mes_shm_size));
    if (ret != EOK) {
        LOG_RUN_ERR("[mes_shm_cleanup] memset_s g_mes_shm_size failed, ret=%d.", ret);
    }
}

int mes_init_shm_resource(void)
{
    int ret;

    mes_init_inst_id_map();

    ret = mes_alloc_channels();
    if (ret != CM_SUCCESS) {
        mes_free_channels();
        LOG_RUN_ERR("mes init channels failed.");
        return ret;
    }

    ret = mes_alloc_channel_msg_queue(CM_TRUE);
    if (ret != CM_SUCCESS) {
        mes_free_channels();
        LOG_RUN_ERR("[mes] alloc send channel mesqueue failed.");
        return CM_ERROR;
    }

    ret = mes_alloc_channel_msg_queue(CM_FALSE);
    if (ret != CM_SUCCESS) {
        mes_free_channel_msg_queue(CM_TRUE);
        mes_free_channels();
        LOG_RUN_ERR("[mes] alloc recv channel mesqueue failed.");
        return CM_ERROR;
    }

    ret = mes_init_ubs_dlopen_so();
    if (ret != CM_SUCCESS) {
        mes_free_channel_msg_queue(CM_TRUE);
        mes_free_channel_msg_queue(CM_FALSE);
        mes_free_channels();
        LOG_RUN_ERR("mes init ubs dlopen so failed.");
        return ret;
    }

    ret = mes_init_shm();
    if (ret != CM_SUCCESS) {
        mes_free_channel_msg_queue(CM_TRUE);
        mes_free_channel_msg_queue(CM_FALSE);
        mes_free_channels();
        mes_shm_cleanup();
        FinishUbsMemDl();
        LOG_RUN_ERR("mes init ubs mem failed.");
        return ret;
    }

    ret = mes_shm_sigbus_register_handler();
    if (ret != CM_SUCCESS) {
        mes_free_channel_msg_queue(CM_TRUE);
        mes_free_channel_msg_queue(CM_FALSE);
        mes_free_channels();
        mes_shm_cleanup();
        FinishUbsMemDl();
        LOG_RUN_ERR("[mes] register sigbus handler failed.");
        return ret;
    }

    return CM_SUCCESS;
}

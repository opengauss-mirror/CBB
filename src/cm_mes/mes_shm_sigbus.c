/*
 * Copyright (c) 2026 Huawei Technologies Co.,Ltd.
 *
 * CBB is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * mes_shm_sigbus.c
 *
 * SIGBUS handler for MES SHM UB memory (aligned with openGauss ub_sigbus_handler).
 *
 * IDENTIFICATION
 *    src/cm_mes/mes_shm_sigbus.c
 *
 * -------------------------------------------------------------------------
 */
#include "mes_shm_sigbus.h"

#if defined(__aarch64__) && defined(ENABLE_ARM64_ESB)

#include <errno.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#include "cm_log.h"
#include "mes_shm_fallback_internal.h"

#define MES_SHM_SIGBUS_JMP_POINT 1

/* si_errno marker written by the kernel module when SIGKILL is redirected to SIGBUS. */
#define MES_SHM_UB_ESB_SIGBUS_REDIRECT_MARKER 0x55425201

__thread sigjmp_buf g_mes_shm_sigbus_jump_env;
__thread bool8 g_mes_shm_sigbus_jump_active = CM_FALSE;

/* Process-wide UB access switch, cleared by the handler on a UB-class SIGBUS. */
atomic_t g_mes_shm_ub_access_enabled = 1;

/* SIGSEGV is not intercepted (SI_KERNEL+errno==0 matches too broadly and would
 * swallow real bugs); the second kill channel is redirected to marked SIGBUS. */
static struct sigaction g_mes_shm_old_act;
static volatile sig_atomic_t g_mes_shm_old_act_valid = 0;

/* Log only the first rejected access to avoid flooding under concurrency. */
static volatile bool8 g_mes_shm_ub_access_reject_logged = CM_FALSE;

/* UB access gate: schedule fallback and return CM_FALSE once disabled. */
bool8 mes_shm_ub_access_check(const char *caller)
{
    const char *site = (caller != NULL) ? caller : "unknown";

    if (cm_atomic_get(&g_mes_shm_ub_access_enabled) == 0) {
        if (g_mes_shm_ub_access_reject_logged == CM_FALSE) {
            g_mes_shm_ub_access_reject_logged = CM_TRUE;
            LOG_RUN_ERR("[mes_shm] UB access disabled by SIGBUS, rejecting accesses (first at %s)",
                site);
        }
        mes_shm_handle_ub_fault(site);
        return CM_FALSE;
    }
    return CM_TRUE;
}

/* Async-signal-safe fatal path: write() + _exit() only. */
static void mes_shm_sigbus_fatal(int sig)
{
    static const char msg[] = "[mes_shm] unrecoverable SIGBUS, exiting\n";

    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
    _exit(128 + sig);
}

/* Chain to the saved disposition; SIG_DFL/SIG_IGN or invalid falls through to
 * fatal (SIG_IGN cannot return: a synchronous SIGBUS would re-execute). */
static void mes_shm_sigbus_chain_old(int sig, siginfo_t *si, void *uc)
{
    const struct sigaction *old;

    if (g_mes_shm_old_act_valid) {
        old = &g_mes_shm_old_act;
        if (old->sa_flags & SA_SIGINFO) {
            if (old->sa_sigaction != NULL) {
                old->sa_sigaction(sig, si, uc);
                return;
            }
        } else if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
            old->sa_handler(sig);
            return;
        }
    }
    mes_shm_sigbus_fatal(sig);
}

/*
 * UB class (SI_KERNEL errno 0/MARKER or BUS_OBJERR): clear the switch, then
 * siglongjmp inside a window or chain to the saved disposition outside it.
 * BUS_OBJERR (SEA at enqueue_remote) must stay in this class: bucketing by
 * si_code first sends in-window SEA faults into the non-UB dead path.
 * Other SIGBUS codes: chain to the saved disposition, never swallow real bugs.
 */
static void mes_shm_sigbus_handler(int sig, siginfo_t *si, void *uc)
{
    if (sig == SIGBUS && si != NULL &&
        ((si->si_code == SI_KERNEL &&
          (si->si_errno == 0 || si->si_errno == (int)MES_SHM_UB_ESB_SIGBUS_REDIRECT_MARKER)) ||
         si->si_code == BUS_OBJERR)) {
        cm_atomic_set(&g_mes_shm_ub_access_enabled, 0);
        if (g_mes_shm_sigbus_jump_active == CM_TRUE) {
            siglongjmp(g_mes_shm_sigbus_jump_env, MES_SHM_SIGBUS_JMP_POINT);
        }
    }

    /* Out-of-window UB class and any other SIGBUS: chain to the old disposition */
    mes_shm_sigbus_chain_old(sig, si, uc);
}

int mes_shm_sigbus_register_handler(void)
{
    struct sigaction sa;
    struct sigaction old_sa;
    errno_t ret = memset_s(&sa, sizeof(sa), 0, sizeof(sa));
    if (ret != EOK) {
        LOG_RUN_ERR("[mes_shm] memset_s sigaction failed");
        return CM_ERROR;
    }

    sa.sa_flags = SA_SIGINFO;
    sa.sa_sigaction = mes_shm_sigbus_handler;
    (void)sigemptyset(&sa.sa_mask);

    if (sigaction(SIGBUS, NULL, &old_sa) != 0) {
        LOG_RUN_ERR("[mes_shm] get old handler for SIGBUS failed, errno=%d", errno);
        return CM_ERROR;
    }

    /* Avoid saving ourselves as previous on re-registration. */
    if (!((old_sa.sa_flags & SA_SIGINFO) && old_sa.sa_sigaction == mes_shm_sigbus_handler)) {
        g_mes_shm_old_act = old_sa;
        g_mes_shm_old_act_valid = 1;
    }

    if (sigaction(SIGBUS, &sa, NULL) != 0) {
        LOG_RUN_ERR("[mes_shm] sigaction SIGBUS failed, errno=%d", errno);
        return CM_ERROR;
    }

    LOG_RUN_INF("[mes_shm] register handler for SIGBUS success");
    /* Arm the fallback watchdog once the handler is installed */
    mes_shm_start_fallback_watchdog();
    return CM_SUCCESS;
}

void mes_shm_sigbus_unregister_handler(void)
{
    if (g_mes_shm_old_act_valid) {
        (void)sigaction(SIGBUS, &g_mes_shm_old_act, NULL);
        g_mes_shm_old_act_valid = 0;
    }
}

__attribute__((noinline)) void mes_shm_execute_esb_with_fault_handler(void)
{
    int rc = sigsetjmp(g_mes_shm_sigbus_jump_env, 1);
    if (rc == 0) {
        g_mes_shm_sigbus_jump_active = CM_TRUE;
        MES_SHM_ESB_BARRIER();
        g_mes_shm_sigbus_jump_active = CM_FALSE;
    } else {
        g_mes_shm_sigbus_jump_active = CM_FALSE;
        LOG_RUN_WAR("[mes_shm] barrier fault handler success");
    }
}

#endif /* __aarch64__ && ENABLE_ARM64_ESB */

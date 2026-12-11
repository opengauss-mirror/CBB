#!/bin/bash
# Copyright (c) 2020 Huawei Technologies Co., Ltd
# CBB is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
# ----------------------------------------------------------------------------
# Description  : cbb build for opengauss

set -e

function print_help()
{
    echo "Usage: $0 [OPTION]
    -h|--help              show help information.
    -3rd|--binarylib_dir   the directory of third party binarylibs.
    -m|--version_mode      this values of paramenter is Debug, Release, Memcheck, the default value is Release.
    -t|--build_tool        this values of parameter is cmake, make, the default value is cmake.
    -E|--enable_arm64_esb  ENABLE_ARM64_ESB for MES SHM SIGBUS/ESB, values ON|OFF, default ON (cmake/aarch64 only).
"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            print_help
            exit 1
            ;;
        -3rd|--binarylib_dir)
            if [ "$2"X = X ]; then
                echo "no given binarylib directory values"
                exit 1
            fi
            binarylib_dir=$2
            shift 2
            ;;
        -m|--version_mode)
          if [ "$2"X = X ]; then
              echo "no given version number values"
              exit 1
          fi
          version_mode=$2
          shift 2
          ;;
        -t|--build_tool)
          if [ "$2"X = X ]; then
              echo "no given build_tool values"
              exit 1
          fi
          build_tool=$2
          shift 2
          ;;
        -E|--enable_arm64_esb)
          if [ "$2"X = X ]; then
              echo "no given ENABLE_ARM64_ESB value (ON|OFF)"
              exit 1
          fi
          enable_arm64_esb=$(echo "$2" | tr '[:lower:]' '[:upper:]')
          shift 2
          ;;
         *)
            echo "Internal Error: option processing error: $1" 1>&2
            echo "please input right paramtenter, the following command may help you"
            echo "./build.sh --help or ./build.sh -h"
            exit 1
    esac
done
if [ -z "${version_mode}" ] || [ "$version_mode"x == ""x ]; then
    version_mode=Release
fi
if [ -z "${binarylib_dir}" ]; then
    echo "ERROR: 3rd bin dir not set"
    exit 1
fi
if [ -z "${build_tool}" ] || [ "$build_tool"x == ""x ]; then
    build_tool=cmake
fi
if [ -z "${enable_arm64_esb}" ] || [ "$enable_arm64_esb"x == ""x ]; then
    enable_arm64_esb=ON
fi
if [ ! "$version_mode"x == "Debug"x ] && [ ! "$version_mode"x == "Release"x ] && [ ! "$version_mode"x == "Memcheck"x ]; then
    echo "ERROR: version_mode param is error"
    exit 1
fi
if [ ! "$build_tool"x == "make"x ] && [ ! "$build_tool"x == "cmake"x ]; then
    echo "ERROR: build_tool param is error"
    exit 1
fi
if [ ! "$enable_arm64_esb"x == "ON"x ] && [ ! "$enable_arm64_esb"x == "OFF"x ]; then
    echo "ERROR: enable_arm64_esb param is error, expect ON or OFF"
    exit 1
fi

export CFLAGS="-std=gnu99"

LOCAL_PATH=${0}

CUR_PATH=$(pwd)

LOCAL_DIR=$(dirname "${LOCAL_PATH}")
export PACKAGE=$LOCAL_DIR/../../../
export OUT_PACKAGE=cbb

# gcc version: an explicit CBB_GCC_VERSION env wins (dispatch scripts pin the
# toolchain), then gcc14.3 is preferred, falling back to the legacy whitelist
# (10.3/8.3/7.3) for older binarylibs.
if [ -n "${CBB_GCC_VERSION}" ]; then
    gcc_version="${CBB_GCC_VERSION}"
elif [[ -d "${binarylib_dir}/buildtools/gcc14.3" ]]; then
    gcc_version="14.3"
elif [[ -d "${binarylib_dir}/buildtools/gcc10.3" ]]; then
    gcc_version="10.3"
elif [[ -d "${binarylib_dir}/buildtools/gcc8.3" ]];then
    gcc_version="8.3"
else
    gcc_version="7.3"
fi

export GCC_PATH=$binarylib_dir/buildtools/gcc$gcc_version/
export CC=$GCC_PATH/gcc/bin/gcc
export CXX=$GCC_PATH/gcc/bin/g++
export LD_LIBRARY_PATH=$GCC_PATH/gcc/lib64:$GCC_PATH/isl/lib:$GCC_PATH/mpc/lib/:$GCC_PATH/mpfr/lib/:$GCC_PATH/gmp/lib/:$LD_LIBRARY_PATH
export PATH=$GCC_PATH/gcc/bin:$PATH

export CBB_LIBRARYS=$(pwd)/../../../library

[ -d "${CBB_LIBRARYS}/huawei_security" ] && rm -rf ${CBB_LIBRARYS}/huawei_security
[ -d "${CBB_LIBRARYS}/openssl" ] && rm -rf ${CBB_LIBRARYS}/openssl
[ -d "${CBB_LIBRARYS}/zlib" ] && rm -rf ${CBB_LIBRARYS}/zlib
mkdir -p $CBB_LIBRARYS/huawei_security
mkdir -p $CBB_LIBRARYS/openssl
mkdir -p $CBB_LIBRARYS/zlib

export LIB_PATH=$binarylib_dir/kernel/dependency
export P_LIB_PATH=$binarylib_dir/kernel/platform

cp -r $P_LIB_PATH/Huawei_Secure_C/comm/lib           $CBB_LIBRARYS/huawei_security/lib
cp -r $LIB_PATH/openssl/comm/lib                     $CBB_LIBRARYS/openssl/lib
cp -r $LIB_PATH/zlib1.2.11/comm/lib                  $CBB_LIBRARYS/zlib/lib

cp -r $P_LIB_PATH/Huawei_Secure_C/comm/include       $CBB_LIBRARYS/huawei_security/include
cp -r $LIB_PATH/openssl/comm/include                 $CBB_LIBRARYS/openssl/include
cp -r $LIB_PATH/zlib1.2.11/comm/include              $CBB_LIBRARYS/zlib/include

# gcc 13/14 compatibility for the flags hardcoded in CMakeLists.txt:
# - gnu99 overrides the "-std=c99" CMakeLists.txt prepends (later -std wins): the
#   aarch64 MES code uses the GNU "asm" keyword, which strict c99 rejects;
# - __FILE_NAME__ is a builtin macro since gcc13 while CMakeLists.txt still overrides
#   it via -D, so the builtin-macro-redefined warning must be silenced;
# - enum-int-mismatch (gcc13+) and address come from existing code; downgrade them to
#   warnings, all other warnings stay fatal under -Werror. Unknown -Wno-* options are
#   silently ignored by older gcc, keeping legacy toolchains safe.
CBB_CMAKE_C_FLAGS="-std=gnu99 -Wno-builtin-macro-redefined -Wno-error=enum-int-mismatch -Wno-error=address"

cd $PACKAGE
if [ "$build_tool"x == "cmake"x ];then
    if [ "$(uname -m)" = "aarch64" ]; then
        echo "ENABLE_ARM64_ESB=${enable_arm64_esb}"
        cmake . -DCMAKE_BUILD_TYPE=${version_mode} -DUSE_GM_TLS=OFF -DENABLE_ARM64_ESB=${enable_arm64_esb} -DCMAKE_C_FLAGS="${CBB_CMAKE_C_FLAGS}"
    else
        cmake . -DCMAKE_BUILD_TYPE=${version_mode} -DUSE_GM_TLS=OFF -DCMAKE_C_FLAGS="${CBB_CMAKE_C_FLAGS}"
    fi
    make -k -sj 8
else
    echo "WARNING: build_tool=make ignores -E/--enable_arm64_esb (cmake option only)"
    make clean
    make BUILD_TYPE=${version_mode} -k -sj 8
fi

mkdir -p $binarylib_dir/kernel/component/${OUT_PACKAGE}/include
mkdir -p $binarylib_dir/kernel/component/${OUT_PACKAGE}/lib
mkdir -p $binarylib_dir/kernel/component/${OUT_PACKAGE}/bin
cp src/*.h $binarylib_dir/kernel/component/${OUT_PACKAGE}/include
cp src/*/*.h $binarylib_dir/kernel/component/${OUT_PACKAGE}/include
cp src/*/*/*.h $binarylib_dir/kernel/component/${OUT_PACKAGE}/include
cp output/lib/libcbb* $binarylib_dir/kernel/component/${OUT_PACKAGE}/lib
cp output/bin/* $binarylib_dir/kernel/component/${OUT_PACKAGE}/bin

#!/bin/bash
# Build the vendored-KSU ACK 5.15 x86_64 kernel (functional rebuild attempt).
# - gcc 14.2 (no clang in sandbox)  - 2 cores, -j2
# - objtool needs libelf -> headers/static lib from extracted debs
# - runs make with 'timeout' so the caller can re-invoke this script
#   repeatedly; make is incremental, each call continues where it stopped.
set -uo pipefail

ACK=/home/z/my-project/work/ack
TOOLS=/home/z/my-project/work/tools/usr
cd "$ACK"

export PATH="$TOOLS/bin:$PATH"
export BISON_PKGDATADIR="$TOOLS/share/bison"
export C_INCLUDE_PATH="$TOOLS/include"
export LIBRARY_PATH="$TOOLS/lib/x86_64-linux-gnu"
# gcc 14 on gnu89-era 5.15: soften default-promoted errors that are
# harmless warnings for this target (documented in the build report)
export KCFLAGS="-Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion"

LOG=/home/z/my-project/work/build.log
# non-interactive: answer any new config questions with defaults (e.g. DEBUG_PREEMPT after enabling PREEMPT)
make ARCH=x86_64 olddefconfig >> "$LOG" 2>&1
timeout ${BUILD_SECONDS:-540} make ARCH=x86_64 -j2 -k HOSTLDFLAGS="-lz -lzstd" >> "$LOG" 2>&1
rc=$?
echo "make exit: $rc (124=timeout, continue by re-running this script)"
tail -5 "$LOG"
exit $rc

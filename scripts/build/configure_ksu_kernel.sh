#!/bin/bash
# Configure the ACK android14-5.15-lts tree (with vendored drivers/kernelsu)
# for a functional x86_64 rebuild that matches the shipped LDPlayer kernel's
# relevant KSU choices:
#   CONFIG_KSU=y                              (built-in, like LDPlayer)
#   CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER=y (slot-134 dispatcher hijack)
#   CONFIG_KPROBES=y                          (KSU depends on it)
#   CONFIG_PREEMPT=y                          (banner says "#1 SMP PREEMPT")
#   CONFIG_WERROR=n                           (gcc 14 on 5.15: no -Werror)
set -euo pipefail

ACK=/home/z/my-project/work/ack
TOOLS=/home/z/my-project/work/tools/usr
cd "$ACK"

export PATH="$TOOLS/bin:$PATH"
# bison looks for its m4sugar data at the compiled-in prefix (/usr/share/bison);
# we run it from an extracted .deb, so point it at our copy:
export BISON_PKGDATADIR=/home/z/my-project/work/tools/usr/share/bison

echo "== [1/3] base defconfig =="
make ARCH=x86_64 x86_64_defconfig 2>&1 | tail -2

echo "== [2/3] option tuning =="
./scripts/config -d WERROR
./scripts/config -e KPROBES
./scripts/config -e KSU
./scripts/config -e KSU_X86_PATCH_SYSCALL_DISPATCHER
# match the shipped banner: PREEMPT (not voluntary), keep ORC unwinder (16 orc_* syms in shipped)
if ! grep -q "CONFIG_PREEMPT=y" .config; then
    ./scripts/config -d PREEMPT_VOLUNTARY -d PREEMPT_NONE -e PREEMPT
fi
./scripts/config -d DEBUG_INFO_BTF

echo "== [3/3] verify =="
for opt in WERROR KPROBES KSU KSU_X86_PATCH_SYSCALL_DISPATCHER PREEMPT PREEMPT_VOLUNTARY EXT4_FS MODULES KALLSYMS UNWINDER_ORC DEBUG_INFO_BTF; do
    grep -E "^CONFIG_${opt}=|^# CONFIG_${opt} " .config || echo "CONFIG_${opt}=<absent>"
done
echo "DONE"

#!/bin/bash
# Vendor upstream KernelSU v3.3.1 in-tree into the ACK android14-5.15-lts tree,
# mirroring (1) upstream kernel/setup.sh and (2) LDPlayer's in-tree fork layout
# (drivers/kernelsu/, built-in, KSU_VERSION marker "32680-5").
set -euo pipefail

ACK=/home/z/my-project/work/ack
KSU_SRC=/home/z/my-project/work/kernelsu-v331/kernel
DST=$ACK/drivers/kernelsu

echo "== [1/5] copying upstream kernel/ tree -> drivers/kernelsu (in-tree, like LDPlayer) =="
rm -rf "$DST"
cp -r "$KSU_SRC" "$DST"
# remove upstream out-of-tree-only bits that make no sense in-tree
rm -rf "$DST/.vscode"
# kernel/include/uapi is a SYMLINK to the repo-root uapi/ dir - broken once
# vendored in-tree. Materialize it as a real directory (LDPlayer's vendored
# tree must have done the same - its binary only knows drivers/kernelsu/ paths).
if [ -L "$DST/include/uapi" ]; then
    rm "$DST/include/uapi"
    cp -r "$KSU_SRC/../uapi" "$DST/include/uapi"
fi
echo "   copied $(find "$DST" -type f | wc -l) files"

echo "== [2/5] wiring drivers/Makefile =="
if ! grep -q "kernelsu" "$ACK/drivers/Makefile"; then
    printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> "$ACK/drivers/Makefile"
fi
tail -3 "$ACK/drivers/Makefile"

echo "== [3/5] wiring drivers/Kconfig =="
if ! grep -q "drivers/kernelsu/Kconfig" "$ACK/drivers/Kconfig"; then
    sed -i '/^endmenu/i source "drivers/kernelsu/Kconfig"' "$ACK/drivers/Kconfig"
fi
grep -n "kernelsu" "$ACK/drivers/Kconfig"

echo "== [4/5] fork marker: KSU_VERSION fallback 16 -> 32680-5 =="
# Upstream Kbuild: when the vendored tree is NOT its own git repo (in-tree case),
# it falls back to -DKSU_VERSION=16. LDPlayer builds with -DKSU_VERSION=32680-5:
# banner stringifies the macro text ("32680-5"), GET_INFO evaluates it (32675).
if grep -q 'ccflags-y += -DKSU_VERSION=16' "$DST/Kbuild"; then
    sed -i 's/ccflags-y += -DKSU_VERSION=16/ccflags-y += -DKSU_VERSION=32680-5/' "$DST/Kbuild"
    grep -n "DKSU_VERSION" "$DST/Kbuild" | head -3
else
    echo "   WARNING: fallback line not found - Kbuild layout changed?"; exit 1
fi

echo "== [5/5] sanity: Kconfig options provided by the vendored tree =="
grep -E "^config " "$DST/Kconfig"
echo "DONE"

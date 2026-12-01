#!/usr/bin/env bash
# =============================================================================
# LDPlayer 14 (leidian20) kernel repack pipeline — verified geometry
# =============================================================================
# Verified boot chain of LDPlayer 14's system.vdi (instance leidian20):
#   system.vdi (VirtualBox VDI)
#     └─ partition 1 (guest /dev/block/sda1) = 0.img, raw ext2 rev-0, ~12.6 MB
#          ├─ /grub/   legacy GRUB 1.1.5 (stage1, stage2, *_stage1_5, menu.lst)
#          ├─ /kernel  Linux bzImage (5.15.178+, x86_64, LZ4 payload)
#          └─ /ramdisk gzip cpio (newc): init, fstab.qcom, system/etc/ramdisk/...
#   Boot: GRUB stage2 -> menu.lst -> kernel /kernel ... init=/init root=/dev/ram0
#         + initrd /ramdisk
#   No boot.img, no AVB/vbmeta, no dm-verity, no signature checks anywhere.
#
# Usage: adjust paths, run on a COPY. Always keep a pristine backup first.
# =============================================================================
set -euo pipefail

# ----------------------------- configuration --------------------------------
SRC_VDI="$HOME/LDPlayer/LDPlayer14/vms/leidian20/system.vdi"  # instance image
WORK="$HOME/ldplayer_repack"
LDPART="$WORK/0.img"                # extracted boot partition (ext2)
MNTDIR="$WORK/root"                 # extraction dir
NEW_KERNEL="$WORK/bzImage"          # your rebuilt kernel
# -----------------------------------------------------------------------------

echo "== 0. Backup =="
mkdir -p "$WORK"
cp -n "$SRC_VDI" "$SRC_VDI.pristine.bak" || true

# -- The VDI is dynamically allocated; partition 1's offset differs per file. --
# Find the ext2 magic (0xef53 @ +1080 of superblock) or use the partition table:
echo "== 1. Extract boot partition (0.img) from system.vdi =="
# Preferred: 7-Zip (what the user originally used):
7z x -o"$WORK" "$SRC_VDI" "0.img"
# Alternative (7z unavailable): parse the VDI footer / MBR and dd the extent.

# --------------------- unpack the ext2 boot partition -----------------------
echo "== 2. Unpack ext2 contents =="
mkdir -p "$MNTDIR"
# debugfs (e2fsprogs) works on the raw ext2 image without mounting:
debugfs -R "rdump / $MNTDIR" "$LDPART" 2>/dev/null
ls -la "$MNTDIR"    # expect: grub/ kernel ramdisk

# --------------------------- replace the kernel ------------------------------
echo "== 3. Install new kernel =="
# Keep the old one:
cp "$MNTDIR/kernel" "$WORK/kernel.stock.bak"
install -m 0644 "$NEW_KERNEL" "$MNTDIR/kernel"

# Optional: repack the ramdisk (usually NOT needed on LDPlayer 14):
#   KernelSU's rc is injected from kernel memory (hooks init's second-stage
#   execve), so ramdisk edits do NOT remove KernelSU. To disable that injection
#   instead, use the kernel cmdline switch `kernelsu.norc` in grub/menu.lst.
# mkdir -p "$WORK/ramdisk_out" && cd "$WORK/ramdisk_out"
# gzip -dc "$MNTDIR/ramdisk" | cpio -idm
# # ...edit files...
# find . | cpio -o -H newc | gzip -9 > "$MNTDIR/ramdisk"

# --------------------------- optional: menu.lst ------------------------------
echo "== 4. (Optional) GRUB cmdline switches =="
# Verified KernelSU cmdline switches (upstream module params, grub-editable):
#   kernelsu.norc=1         disable the kernel-memory init.rc injection
#   kernelsu.allow_shell=1  allow root via adb shell by default (default 0)
#   kernelsu.block_modules  block module loading (LDPlayer hardening switch)
#   kernelsu.force_feature=<name|id>:<value>[,<name>:<value>...]
# Example:
# sed -i 's|quiet |kernelsu.norc=1 quiet |' "$MNTDIR/grub/menu.lst"

# ------------------------- repack the ext2 image -----------------------------
echo "== 5. Repack ext2 =="
# Match the original geometry (12.6 MB ext2 rev-0, 1024-byte blocks).
# Inspect original: `dumpe2fs -h "$LDPART" | head -20`
SIZE_MB=$(( $(stat -c %s "$LDPART") / 1024 / 1024 ))   # e.g. 12 (12.6MB)
mke2fs -q -b 1024 -t ext2 -d "$MNTDIR" \
       -N $(( $(find "$MNTDIR" | wc -l) + 64 )) \
       "$WORK/0.img.new" "${SIZE_MB}m"
# NOTE: if the stock image was built with specific inode size/group counts,
# copy them from `dumpe2fs -h` output; GRUB legacy only needs the ext2 driver
# to read /grub + /kernel + /ramdisk, so a clean ext2 works.
truncate -s "$(stat -c %s "$LDPART")" "$WORK/0.img.new"

# --------------------------- write back into VDI -----------------------------
echo "== 6. Splice back into system.vdi =="
# With 7-Zip you can also update in place; safer: locate the byte offset of the
# ext2 partition inside the VDI and dd it back:
#   OFFSET=$(python3 - <<'PY'
#   ... (use your VDI parser / 7z listing to get the partition-1 offset)
#   PY
#   )
#   dd if="$WORK/0.img.new" of="$SRC_VDI" bs=1M seek=$((OFFSET/1024/1024)) conv=notrunc
# -- or the 7z archive route --
# cd "$WORK" && 7z u "$SRC_VDI" "0.img"

echo "== 7. Boot test checklist =="
cat <<'EOF'
  - Boot the instance; open LDPlayer terminal or adb shell
  - uname -a            -> expect your new banner
  - dmesg | grep -i kernelsu
       "KernelSU: welcome to KernelSU version ..." (your KSU_VERSION)
       "KernelSU: hook_manager: ksu_hook_manager_init called"
       "KernelSU: sys_call_table=0x..." "dispatcher installed at slot N"
  - ksud /data/adb/ksud debug version  -> "3.3.1 (uapi: 5)" family
  - su / ioctl GRANT_ROOT (0x4b01) via the driver fd as before
  - If it fails to boot: restore the pristine backup, try kernelsu.norc=1 in
    grub/menu.lst before the new kernel (kernel-side rc injection is the
    biggest behavioral difference vs a pure stock kernel).
EOF
echo "DONE. Work dir: $WORK"

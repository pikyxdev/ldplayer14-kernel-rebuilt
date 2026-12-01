# 01 — Boot Chain (0.img from system.vdi)

Source: `0.img` extracted from `system.vdi` (instance `leidian20`, LDPlayer 14). All findings verified by static analysis of the actual image; nothing was executed.

## What 0.img is

A raw **ext2 rev-0 filesystem (12.6 MB)** — the **boot partition** (partition 1 of the system.vdi virtual disk, i.e. guest `/dev/block/sda1`). Guest disk layout (from `fstab.qcom` in the ramdisk):

| Guest device | Mount | Content |
|---|---|---|
| `/dev/block/sda1` | (grub only) | **this image**: ext2, legacy GRUB + kernel + ramdisk |
| `/dev/block/sda2` | `/system` (system-as-root, `/`) | ext4, ro, first_stage_mount |
| `/dev/block/sdb2` | `/data` | ext4 |

Boot chain: **legacy GRUB** (stage1/stage2, "GNU GRUB 1.1.5", e2fs/fat/ntfs stage1.5) -> `menu.lst` -> `kernel /kernel ... init=/init root=/dev/ram0` + `initrd /ramdisk`.

**There is no Android `boot.img` and no vbmeta/AVB/verified boot anywhere in this chain.** "Repack" is plain filesystem surgery — no mkbootimg, no signing.

## Kernel cmdline (verbatim from `grub/menu.lst`)

```
root=/dev/ram0 init=/init mitigations=off stack_depot_disable=on cgroup_disable=pressure
androidboot.selinux=permissive enforcing=0 printk.devkmsg=on androidboot.hardware=qcom
nosmap nosmep quiet console=tty0 console=ttyS0 androidboot.console=tty0 ignore_loglevel
cpuidle.off=1 oprofile.timer=1 oprofile.cpu_type=timer irqaffinity=0
```

Note `androidboot.selinux=permissive enforcing=0` — SELinux is permissive at boot; the `selinux_hide` KSU feature then fakes an *enforcing* status to apps that read it.

## Contents

- `kernel` — Linux **5.15.178+** bzImage (x86_64, LZ4 payload), 10,026,800 bytes, SHA-256 `8a9c59d73624bf8e9487e53d02111f73f12631737581001ad514e2571e59e320`.
- `ramdisk` — gzip cpio (`newc`), 3,188,992 bytes unpacked: `init` (3.1 MB static, "for Android 34"), `fstab.qcom`, `system/etc/ramdisk/build.prop` (spoofs a Samsung Galaxy S9+: `samsung/star2qltezh/star2qltechn:14/UQ1A.240205.11101510/ucsm11101508:user/release-keys`).
- `grub/` — stage1, stage2, stage2_eltorito, `e2fs_stage1_5`, `fat_stage1_5`, `ntfs_stage1_5`, `menu.lst`, `device.map`, `grub` (i386 ELF, with debug info).

## Ramdisk notes relevant to the fork

KernelSU's init rc is **injected from kernel memory** (the vendored code hooks init's second-stage execve; references `/system/etc/init/hw/init.rc`; ksud runs as `exec u:r:ksu:s0 root -- /data/adb/ksud post-fs-data|services|boot-completed`). Consequently **editing the ramdisk does not remove KernelSU**; the switch is the cmdline parameter `kernelsu.norc`.

## Repack notes

- No signature/AVB/dm-verity on any component -> kernel, ramdisk and `menu.lst` can be replaced freely; always keep a pristine `system.vdi` backup.
- `CONFIG_IKCONFIG` is **off** in the shipped kernel -> the full `.config` is not extractable from the image; it must be reconstructed (see `configs/`) or obtained via GPL.
- Module support, kprobes and ftrace symbols are present (`load_module`, `register_kprobe`, `register_ftrace_function`, `text_poke_bp`) -> `.ko` injection is technically possible, but note the `kernelsu.block_modules` switch exists, and SuSFS itself cannot be a module (it hooks VFS internals).

# 08 — Repack and Toolchain Path (0.img → system.vdi)

The boot chain has no Android boot image and no verified boot anywhere (see `docs/01-boot-chain.md`): legacy GRUB 1.1.5 (stage1/stage2 plus e2fs/fat/ntfs stage1.5) reads `grub/menu.lst` from a 12.6 MB raw ext2 rev-0 partition image (guest `/dev/block/sda1`, extracted as `0.img`) and loads `/kernel` with `initrd /ramdisk` directly. That means "repack" is plain **filesystem surgery**: no mkbootimg, no AVB signing, no header version to match — only ext2, `dd`, and a VDI splice.

The verified pipeline is scripted end-to-end in [scripts/repack/repack_pipeline.sh](../scripts/repack/repack_pipeline.sh).

## The pipeline (verified geometry)

| Step | Operation | Tooling / notes |
|---|---|---|
| 0 | Backup `system.vdi` (pristine copy per instance) | LDPlayerRoot repo convention: `backups/_orig/` |
| 1 | Extract partition 1 (`0.img`) out of `system.vdi` | `7z x system.vdi "0.img"` (or VDI-parse + `dd`; the VDI is dynamically allocated, so the offset must be read from the image header / partition table, not assumed) |
| 2 | Unpack ext2 contents without mounting | `debugfs -R "rdump / dir" 0.img` (or `scripts/extract/ext2_extract.py`) |
| 3 | Replace kernel (and optionally ramdisk) | install new bzImage as `/kernel`; stock saved as `kernel.stock.bak` |
| 4 | Optional: GRUB cmdline switches in `grub/menu.lst` | `kernelsu.norc=1`, `kernelsu.allow_shell=1`, `kernelsu.block_modules`, `kernelsu.force_feature=...` |
| 5 | Repack ext2 with matching geometry | `mke2fs -b 1024 -t ext2 -d dir 0.img.new 12m`; truncate to original size |
| 6 | Splice back into `system.vdi` | `dd` at the located partition offset (or `7z u`) |
| 7 | Boot + verification | see checklist below |

## The kernel cmdline (verbatim from the shipped `grub/menu.lst`)

```
root=/dev/ram0 init=/init mitigations=off stack_depot_disable=on cgroup_disable=pressure
androidboot.selinux=permissive enforcing=0 printk.devkmsg=on androidboot.hardware=qcom
nosmap nosmep quiet console=tty0 console=ttyS0 androidboot.console=tty0 ignore_loglevel
cpuidle.off=1 oprofile.timer=1 oprofile.cpu_type=timer irqaffinity=0
```

Worth keeping when rebuilding. The KSU switches are read as ordinary **module parameters of the built-in `drivers/kernelsu` code** (the `kernelsu.*` prefix comes from the built-in object name), so they can be added or removed in `menu.lst` without touching the ramdisk:

- `kernelsu.norc=1` — disable the kernel-memory init.rc injection
- `kernelsu.allow_shell=1` — allow root via adb shell by default (default 0)
- `kernelsu.block_modules` — block module loading (LDPlayer hardening switch)
- `kernelsu.force_feature=<name|id>:<value>[,<name>:<value>...]` — force feature states

The injection of the KSU init.rc happens **from kernel memory** regardless (verified upstream behavior — it hooks init's second-stage execve), which is why ramdisk edits never remove KernelSU and `kernelsu.norc` exists precisely to disable that injection. ksud is execed by that injected rc as `exec u:r:ksu:s0 root -- /data/adb/ksud post-fs-data|services|boot-completed`.

## Post-boot verification checklist

```text
uname -a                    -> expect your new banner (Linux version ... #1 SMP PREEMPT ...)
dmesg | grep -i kernelsu
    "KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu"
    "KernelSU: hook_manager: ksu_hook_manager_init called"
    "KernelSU: sys_call_table=0x..." / "dispatcher installed at slot N"   (expect slot 134)
ksud /data/adb/ksud debug version   -> "3.3.1 (uapi: 5)" family
su                           -> ioctl GRANT_ROOT (0x4b01) via the inherited driver fd
```

If the new kernel fails to boot: restore the pristine backup, and try `kernelsu.norc=1` in `grub/menu.lst` first (the kernel-side rc injection is the biggest behavioral difference vs a pure stock kernel).

## Notes and caveats

- Keep a pristine `system.vdi` backup per instance before any splice (`cp -n system.vdi system.vdi.pristine.bak`).
- `mke2fs -N` should copy inode counts from `dumpe2fs -h` output of the stock image; GRUB legacy only needs its ext2 driver to read `/grub` + `/kernel` + `/ramdisk`, so a clean ext2 works.
- No signature/AVB/dm-verity on any component — kernel, ramdisk and `menu.lst` can be replaced freely.
- The ramdisk usually does NOT need repacking (see the `kernelsu.norc` note); the optional ramdisk repack block is commented in the script.

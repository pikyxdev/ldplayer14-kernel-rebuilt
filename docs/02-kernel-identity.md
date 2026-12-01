# 02 — Kernel Identity: Version, Toolchain, Symbols, Fork Layout

Source: the shipped `/kernel` bzImage extracted from `0.img` (instance `leidian20`). All findings re-derived from the actual bytes — banner strings, kallsyms recovery, and the fork's internal geography. Nothing was executed.

## Build facts (from the banner string)

| Property | Value |
|---|---|
| Kernel version | **5.15.178+** (5.15.178 is a CIP SLTS release; base ACK android-5.15 / android14-5.15 lineage) |
| Builder | `nobody@android-build` |
| Compiler | Android (10087095, +pgo, +bolt, +lto, -mlgo, based on r487747c) **clang version 17.0.2** |
| Linker | LLD 17.0.2 |
| Built | `#1 SMP PREEMPT Mon Nov 9 14:34:21 CST 2026` |
| Arch / format | x86_64 bzImage, LZ4-compressed payload, boot protocol 2.15 |
| IKCONFIG | **off** — the full `.config` is not extractable from the image |
| Modules / kprobes / ftrace | present (`load_module`, `register_kprobe`, `register_ftrace_function` symbols) |
| SELinux | permissive via cmdline (`androidboot.selinux=permissive enforcing=0`); the KSU `selinux_hide` feature fakes *enforcing* to apps |
| Verified boot | **none** — legacy GRUB 1.1.5 chain, no boot.img, no AVB/vbmeta, no dm-verity |

## kallsyms recovery

The kernel image was extracted from the boot partition, the vmlinux ELF decompressed out of the bzImage (LZ4; `scripts/extract/extract_vmlinux.py`), and the symbol table recovered with **vmlinux-to-elf**, producing a 30.2 MB ELF with exactly **99,296 symbol entries** (readelf reports 99,299 lines minus 3 header lines; nm independently reports 99,295 defined symbols plus the null entry). Of these, **239 are `ksu_*`** — the complete catalog of the vendored KernelSU code (`data/ksu_symbols.txt`, nm-style `{addr type name}`).

Because `CONFIG_IKCONFIG` is off, the shipped `.config` cannot be dumped from the image; it must be reconstructed from the recovered symbol inventory plus `x86_64_defconfig` (see `configs/`) or obtained through the GPL request (`docs/09-gpl-request.md`).

## Fork layout: what sits where in the binary

The recovered symbols map the fork's internal geography precisely. Everything from `0xffffffff8170bc40` to `0xffffffff817198c0` is the vendored upstream KernelSU v3.3.1 tree, and it preserves upstream's directory structure — the `__FILE__` strings that survive in the binary prove the source paths (`drivers/kernelsu/feature/selinux_hide.c`, `drivers/kernelsu/infra/file_wrapper.c`, both verified in the shipped vmlinux strings). Around it sit LDPlayer's own additions.

| Address range / symbol | Content | Origin |
|---|---|---|
| 0xffffffff8170bc40–0xffffffff8170f110 | kernel_umount, sulog fd, su_compat handlers, LSM hooks, tp markers, syscall-table hook, `patch_abs_jump`, `my_do_syscall_64`/`my_x64_sys_call`, `ksu_syscall_dispatcher`, file wrappers, event queue, seccomp cache | upstream v3.3.1 (hook/, infra/, feature/) |
| 0xffffffff8170f110–0xffffffff81712910 | symbol resolver, apk/manager detection (`is_manager_apk`, `search_manager`, `throne_tracker`), allowlist (`ksu_persistent_allow_list`), app profiles, feature get/set/forced, safe mode, nuke_ext4_sysfs | upstream (manager/, policy/) |
| 0xffffffff81712910–0xffffffff81717e30 | ksud runtime: `ksu_handle_execveat_ksud`, input hooks, read_proxy init.rc injection, `setup_selinux`/`setup_ksu_cred`, sepolicy engine (add_type/add_rule/...), sulog capture, supercall dispatch, `do_*` handlers, marks, fd install | upstream (runtime/, selinux/, sulog/, supercall/) |
| 0xffffffff81717e30–0xffffffff817198c0 | permission gates, `ksu_install_fd`/`su_fd`, `reboot_handler_pre`, adb_root feature (`setup_ld_preload`, `is_libadbroot_ok`), selinux_hide (second_stage, fake enforcing status), `my_setprocattr`/write hooks | upstream (feature/adb_root.c, feature/selinux_hide.c) |
| 0xffffffff812868c0–0xffffffff812887e0 | **kcfg subsystem**: `kcfg_init`, `kcfg_free_bin`, `set_kcfg_switch`, 14 `kcfg_get*Info` getters, `kcfg_check_pkg` | **LDPlayer addition** |
| mm/fs scattered (`ld_*`) | `ld_skip_file` (su-state), `ld_current_android_cmdline_cache` + `ld_update_android_cmdline_cache`, `ld_try_to_free_pages`, `ld_try_to_free_mem_cgroup_pages`, `ld_async_reclaim`, `ld_reclaim_worker`, `ld_get_cache_limit`, `ld_get_android_app_uid`, `ld_current_android_uid` | **LDPlayer addition** |
| 0xffffffff823404e0 (`g_whitelist`) | package whitelist: `com.ldmnq.launcher`, `com.android.flysilkworm` (+ more entries; all 9 recovered verbatim — see `docs/05-ld-kcfg-delta-port.md` §2.3) | **LDPlayer addition** |

## What "completely reverse the source" honestly means

Recovering a symbol table is not recovering source. From the binary we can recover: the exact version arithmetic, the toolchain string, the full public symbol inventory (which pins every function's existence and layout), the config subset implied by symbols, and the UAPI contract (because upstream v3.3.1 is public, every recovered structure can be matched 1:1 to its header). We cannot recover: the vendored tree's exact source text, LDPlayer's build glue, and their `ld_*`/kcfg patch series in source form. Function-level semantics can be reconstructed where needed (this repo did exactly that for the protocol path and the whole kcfg/ld_* delta — see `docs/04` and `docs/05`), but byte-faithful source reconstruction is not a realistic deliverable from the binary alone. The honest complete-source path is the GPL: the kernel is GPLv2, the vendored KernelSU kernel side is GPLv2, and LDPlayer distributes the combined work in its product — see `docs/09-gpl-request.md`.

## Reproduce the recovery

```bash
# 0. boot partition: 7z x system.vdi "0.img"          (or scripts/extract/ VDI parsing)
# 1. unpack ext2 (no mount needed):                     scripts/extract/ext2_extract.py
# 2. vmlinux out of bzImage (LZ4):                      scripts/extract/extract_vmlinux.py
# 3. symbol table: vmlinux-to-elf <vmlinux> <out.elf>   # 99,296 entries
readelf -sW vmlinux_kallsyms.elf | tail -n +4 | wc -l          # 99296
readelf -sW vmlinux_kallsyms.elf | grep ' ksu_' | wc -l         # 248 rows -> 239 unique names (data/ksu_symbols.txt)
strings -a vmlinux | grep 'Linux version\|welcome to KernelSU' # banner evidence
strings -a vmlinux | grep -o 'drivers/kernelsu/[a-z_/]*\.c'    # __FILE__ layout leaks
```

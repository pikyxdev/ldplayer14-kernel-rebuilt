# 07 — SuSFS Port to the KernelSU v3.3.1 Layout — Refined Port Report

> **Status: BUILD-VERIFIED.** The ported tree produced a bootable `bzImage` with KernelSU `32680-5` **and** the full SuSFS feature set compiled in (106 `susfs_*` symbols).
> **Base:** susfs4ksu branch **`gki-android14-5.15`** (matches the ACK lineage of the shipped LDPlayer kernel and of our rebuilt kernel) + upstream KernelSU **v3.3.1** vendored in-tree.
> **Deliverables:** [patches/10_enable_susfs_for_ksu-v3.3.1.patch](../patches/10_enable_susfs_for_ksu-v3.3.1.patch) (781 lines, 32 hunks, 17 files); companion image `kernel_rebuilt_ksu_32680-5_susfs.bzImage` (11,053,184 B, SHA-256 `d53f22fc29f71041f4e7aa7ff988b8fe62c0cf0ff5a156df7bd1971a02c08dd6` — not in this repo; see root README).

## 1. Why a refined port was needed (the core finding)

The susfs4ksu `gki-android14-5.15` branch's KSU glue patch (`10_enable_susfs_for_ksu.patch`) is **not written against vanilla KernelSU v3.3.1**. Applied raw, it breaks the v3.3.1 build in three ways:

1. **It targets a different KSU variant** (a KernelSU-Next-style tree): it references `kernel/preinit/` (does not exist in v3.3.1), rewrites `ksu_handle_execveat_ksud`/`ksu_handle_setresuid`/sucompat/adb_root to different signatures, replaces the sucompat `bool` with a static key, deletes v3.3.1's `ksu_late_loaded`, and removes the x86 syscall-hook objects from `Kbuild` and the `KSU_X86_PATCH_SYSCALL_DISPATCHER` option from `Kconfig`.
2. **The base kernel patch (`50_add_susfs_in_gki-android14-5.15.patch`) hooks `fs/exec.c`, `fs/stat.c`, `fs/open.c`, `fs/read_write.c`, `kernel/sys.c`, `drivers/input/input.c`, `security/selinux/{hooks.c,selinuxfs.c}` and `kernel/reboot.c`** expecting the variant's fs-level hook entry points; v3.3.1 hooks the same syscall family through its own architecture (syscall-table patching + LSM hooks + kprobes).
3. Mechanical breakage: `kernel/include/uapi` is a symlink to the repo-root `uapi/` (dangles once vendored in-tree) — any in-tree vendoring must materialize it (our vendor script already does).

## 2. What the refined port does

**Kept verbatim (applied cleanly, pure susfs):**

| Piece | Notes |
|---|---|
| `50_add_susfs_in_gki-android14-5.15.patch` (base kernel patch) | applies **100% cleanly** to ACK `android14-5.15-lts` @ 5.15.226 (27 files, 0 rejects) — no adaptation needed |
| `fs/susfs.c`, `include/linux/susfs.h`, `include/linux/susfs_def.h` | copied verbatim (susfs_def.h is required by the glue's `#include <linux/susfs_def.h>`) |
| Kconfig `KSU_SUSFS` menu (11 feature options) | verbatim; the glue-deleted `KSU_X86_PATCH_SYSCALL_DISPATCHER` was **restored** by our port (see §3) |
| Makefile `SUSFS_VERSION` info block | verbatim |
| `selinux/selinux.c` SID infra (`susfs_ksu/init/zygote/zygote_next/priv_app_sid`, `susfs_set_sid`, `susfs_get_current_sid`, `susfs_is_sid_equal`, `susfs_is_current_*_domain`, `susfs_set_batch_sid`) + decls in `selinux/selinux.h` + calls in `selinux/sepolicy.c` | verbatim (self-contained; only standard `security_secctx_to_secid`) |
| `manager/pkg_observer.c` `susfs_parse_priority_app_strings()` / `susfs_parse_sus_path_app_strings()` | verbatim |

**Ported onto v3.3.1's own structure (adapted, not verbatim):**

| Site | Port |
|---|---|
| `core/init.c` | `susfs_init()` after `ksu_syscall_hook_init()` + `#include <linux/susfs.h>` |
| `selinux/rules.c` | `susfs_set_batch_sid()` after `reset_avc_cache()` in `apply_kernelsu_rules()` (v3.3.1's `reset_avc_cache()` already takes no args — the variant's rework of it was dropped) |
| `supercall/dispatch.c` | `ksu_handle_sys_reboot()` — the **SUSFS_MAGIC supercall switch**; all 25 `CMD_SUSFS_*` commands, verbatim logic, placed in dispatch.c so the base patch's `kernel/reboot.c` hook (`SYSCALL_DEFINE4(reboot, ...)`) links; + `susfs_is_current_proc_no_su()` override in `do_manage_mark`'s `KSU_MARK_GET` |
| `hook/setuid_hook.c` | variant's `handle_zygote{,_next}_setresuid` marks **re-expressed on v3.3.1's 2-arg `ksu_handle_setresuid`**: isolated services → `susfs_set_current_proc_no_su()` + `susfs_set_current_proc_umounted()`; umounted apps → no-su + umounted (+ `umounted_for_zygote_next` when in zygote_next domain via `susfs_is_current_zygote_next_domain()`); root-not-allowed → no-su; umount path schedules `susfs_extra_works`; v3.3.1's seccomp-cache/tp-marker handling kept |
| `feature/sucompat.c`+`.h`, `hook/syscall_event_bridge.c` | `ksu_su_compat_enabled` converted `bool` → `DEFINE_STATIC_KEY_TRUE` (the base patch `static_branch()`es it at 3 fs sites) |
| `feature/selinux_hide.c` | de-static'ed `ksu_selinux_hide_enabled`, `ksu_selinux_hide_running`, `fake_status`, `fake_status_initialize_key`, `initialize_fake_status()` — these are exactly the symbols the base patch's `security/selinux/selinuxfs.c` + `hooks.c` hooks link against (v3.3.1 already implements the fake enforcing status) |
| **NEW `susfs_compat.c`** | ABI-safe inert shims for the base patch's fs-level entries: `ksu_handle_{execveat,execveat_sucompat,post_execveat_sucompat,stat,faccessat,setresuid}`, `ksu_handle_sys_read`, `ksu_handle_vfs_fstat`, `ksu_setup_preinit_file`, `ksu_preinit_handle_post_execveat`, keys `ksu_is_init_rc_hook_enabled` / `ksu_is_input_hook_enabled` (FALSE). **Why inert is correct:** v3.3.1 hooks execve(59)/execveat(322)/newfstatat(262)/faccessat(269)/setresuid(117) at the syscall-table level and read/fstat for the init-rc proxy too — making the fs-level copies live would double-handle every call (and double-count the safe-mode VOLUMEDOWN presses). `__ksu_is_allow_uid_for_current` needed no shim (already non-static in v3.3.1). `ksu_handle_execveat_sucompat`/`ksu_handle_setresuid` were renamed to `*_v331` inside v3.3.1 (sucompat.c/.h, setuid_hook.c/.h, syscall_event_bridge.c) to avoid cross-ABI name collisions with the shims |
| Kconfig | restored `KSU_X86_PATCH_SYSCALL_DISPATCHER` (default y on x86_64) — the glue had deleted it, which trips v3.3.1's `#error "FATAL: Your kernel is missing the indirect syscall bypass patches!"` |

**Dropped as variant-only (documented, not ported):** `kernel/preinit/*` (v3.3.1 has no preinit); the variant's rewrites of `runtime/ksud_integration.c`, `feature/adb_root.c` (its `susfs_starts_with/ends_with` adbd check replaces v3.3.1's own `is_exec_adbd`), `feature/kernel_umount.c`, `feature/selinux_hide.c` bulk rewrite, `policy/allowlist.c` manager-check removal, `include/ksu.h`/`runtime/ksud.h`/`sulog` signature changes, `supercall/supercall.c` `ksu_supercall_reboot_handler` plumbing, Kbuild hook-object removals.

## 3. Issues hit while porting (all diagnosed and fixed)

1. Glue patch applies with **29 files touched, 6 reject files, 2 missing files** (`preinit.*`) — the rejects and the cleanly-applied hunks both contain variant plumbing.
2. **Config regression:** the glue's Kconfig silently deletes `KSU_X86_PATCH_SYSCALL_DISPATCHER` and `depends on KPROBES && EXT4_FS` from `config KSU` → after `olddefconfig` the option vanishes → v3.3.1's `#error` fires. Fixed by restoring the option (default y).
3. **Link errors after the first link pass:** `ksu_selinux_hide_running`, `fake_status_initialize_key` (from the base patch's selinuxfs hooks) and `ksu_is_input_hook_enabled` (base patch's `drivers/input/input.c` hook) — all three already existed in v3.3.1 (first two `static` in `selinux_hide.c`) → de-static'ed / shimmed.
4. **Multiple-definition link errors:** `ksu_handle_execveat_sucompat`, `ksu_handle_setresuid` — name collisions between the base patch's externs (variant ABI) and v3.3.1's real functions (different ABI) → v3.3.1's renamed `*_v331` internally, shims own the public names.
5. **input hook double-count risk:** enabling the base patch's `input.c` site AND keeping v3.3.1's `input_event` kprobe would double-count safe-mode presses → the shim's `ksu_is_input_hook_enabled` stays FALSE; v3.3.1's kprobe is the sole live path.

## 4. Verification of the final image

| Check | Result |
|---|---|
| Build completes | `Kernel: arch/x86/boot/bzImage is ready (#4)` |
| KSU banner | `KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu` — byte-identical to shipped |
| KSU ioctl table + dispatcher | unchanged from the clean rebuild (the port does not touch the protocol layer) |
| `susfs_*` symbols in vmlinux | **106** (fs/susfs.c subsystem + glue) |
| SuSFS supercall entry | `ksu_handle_sys_reboot` @ `0xffffffff81944320`, EXPORT_SYMBOL'ed, bound to the base patch's `kernel/reboot.c` `SYSCALL_DEFINE4(reboot,...)` hook |
| selinux_hide integration | `fake_status` (B) + `initialize_fake_status` (T) present for the base patch's selinuxfs hooks |
| Config | all 11 `CONFIG_KSU_SUSFS*` options =y (see `configs/`) |
| **Patch round-trip** | `10_enable_susfs_for_ksu-v3.3.1.patch` (781 lines, 17 files) applied to a **fresh** v3.3.1-vendored tree applies with **zero failed hunks** and reproduces the build-verified tree **byte-identically** (verified with `diff -r`, exclusions: build artifacts only) |

## 5. What is and is not claimed

- **IS:** a build-verified, v3.3.1-faithful port of SuSFS that preserves v3.3.1's own hook architecture and the complete `ksu_susfs` ioctl surface; boot-chain-compatible `/kernel` replacement for the LDPlayer guest (same chain: GRUB → `/kernel`).
- **IS NOT:** runtime-tested (no guest boot was performed in this sandbox — static verification only); the susfs4ksu variant-only behaviors (preinit, its exact fs-level hook semantics, its `ksu_handle_execveat` sdcard-decryption flow) are intentionally absent; `setresuid` marks ride v3.3.1's syscall-table hook path rather than the variant's `kernel/sys.c` site.
- Compatibility note from `docs/05` still applies: if the LDPlayer `kcfg` delta is ported alongside, stat/faccessat spoofing ownership must be decided (kcfg vs susfs) to avoid colliding on the same syscalls.

## 6. Reproduction

```bash
# 0. prerequisites: ACK android14-5.15-lts tree with vendored drivers/kernelsu
#    (scripts/build/vendor_ksu.sh; includes the uapi materialization and 32680-5 marker)
# 1. base susfs kernel patch + files (from gitlab.com/simonpunk/susfs4ksu, branch gki-android14-5.15):
patch -p1 < 50_add_susfs_in_gki-android14-5.15.patch     # applies cleanly to 5.15.226-ACK
cp kernel_patches/fs/susfs.c fs/
cp kernel_patches/include/linux/susfs.h kernel_patches/include/linux/susfs_def.h include/linux/
# 2. the refined KSU glue (this repo):
patch -p1 < patches/10_enable_susfs_for_ksu-v3.3.1.patch  # applies to the vendored tree
# 3. config + build:
./scripts/config -e KSU_SUSFS -e KSU_SUSFS_SUS_PATH -e KSU_SUSFS_SUS_MOUNT -e KSU_SUSFS_SUS_KSTAT \
                  -e KSU_SUSFS_SPOOF_UNAME -e KSU_SUSFS_ENABLE_LOG -e KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG \
                  -e KSU_SUSFS_OPEN_REDIRECT -e KSU_SUSFS_SUS_MAP -e KSU_SUSFS_PRIORITY_UID_FILTER \
                  -e KSU_X86_PATCH_SYSCALL_DISPATCHER
make ARCH=x86_64 olddefconfig && make ARCH=x86_64 -j$(nproc)
```

The full port logic is persisted in `scripts/ports/` (`port_susfs_v331.sh` — phase 1: restores variant-contaminated files, applies the six curated susfs deltas; `port_susfs_v331_compat.sh` + inline renames — phase 2: compat layer); the delivered patch is the net result of both phases.

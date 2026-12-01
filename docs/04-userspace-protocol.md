# 04 — The Userspace KSU Manager Protocol (ksud + ldinit)

The userspace side of KernelSU in LDPlayer 14: `ksud` is a Rust binary built from **unmodified upstream KernelSU v3.3.1 userspace sources** (all Rust module names — `ksud::sulog`, `ksud::soft_reboot`, `ksud::late_load`, `ksud::magica`, `ksud::ksucalls`, `ksud::metamodule` — match the upstream tree one-for-one, and the source-path leak `userspace/ksud/src/sulog.rs` matches upstream layout exactly). The fork lives on the kernel side and in LDPlayer's init helper `ldinit`. The binaries themselves are **not** redistributed in this repository (see the legal note in the root README) — only their analysis.

## Binary identification

| Property | ksud | ldinit |
|---|---|---|
| Path (guest) | `/data/adb/ksud` (sdb2 data partition) | `/system/bin/ldinit` (LDPlayer helper) |
| Format | ELF64 x86-64 PIE, `/system/bin/linker64` | ELF64 x86-64 PIE, Android 34, BuildID 50d24de5… |
| Size | 5,028,720 bytes | 92,672 bytes |
| Build | NDK r29 (14206865), Rust, stripped | C/C++ (libc++), stripped |
| Version | versionCode 32680, "3.3.1 (uapi: 5)" | kcfg engine `kcfg_bin_231127` |
| SHA-256 | `fc09d0ea50f126ff47bbdbf04970273e718f0c01d33bbd50d878e81ca3ea055d` | `b9b19fc104636e89aa43d1ae0a160ed6442939e81936fa974646b4f91aeaf60a` |

## Step 1 — obtaining the driver fd

Every KernelSU-aware process first needs the anonymous-inode driver fd. ksud follows a two-step strategy (verified both in the binary and in upstream `ksucalls.rs`):

1. **Inherit**: scan `/proc/self/fd`, `readlink()` each entry, claim any fd whose target is `anon_inode:[ksu_driver_su]` (preferred, 26 bytes) or `anon_inode:[ksu_driver]` (23 bytes). The kernel hands such fds to processes it spawns itself (ksud is execed by the kernel hook with a driver fd preinstalled), so inheritance is the common case on LDPlayer.
2. **Install handshake**: raw `syscall(SYS_reboot = 169 on x86-64, 0xDEADBEEF, 0xCAFEBABE, 0, &fd)`. The disassembly at ksud+0x30c6bf shows exactly this sequence (eax=169, edi=0xdeadbeef, esi=0xcafebabe, edx=0, r10=&fd). Kernel side: `reboot_handler_pre` @ 0xffffffff81717fc0 verifies the two magic constants (upstream `KSU_INSTALL_MAGIC1/MAGIC2` in `uapi/supercall.h`), then defers through `task_work_add` to `ksu_install_fd_tw_func`, which creates the `[ksu_driver]` fd and writes its number back with `copy_to_user`.

A SIGSYS handler is installed around the handshake: if a seccomp filter kills the reboot syscall, the handler rewrites the return value to -EPERM and sets a flag, producing the diagnostic string "KernelSU driver install syscall was blocked by seccomp" — how the manager still detects and reports hostile seccomp policies (banking apps, games) instead of silently dying.

```rust
// ksud driver-fd acquisition (upstream ksucalls.rs; matches the LDPlayer binary byte-for-behavior)
fn init_driver_fd() -> Option<fd> {
    let fd = scan_driver_fd().ok().flatten();        // readlink /proc/self/fd/*
    if fd.is_none() {
        let mut fd = -1;
        with_svc_call(|| unsafe {
            libc::syscall(libc::SYS_reboot,
                ksu_uapi::KSU_INSTALL_MAGIC1,           // 0xDEADBEEF
                ksu_uapi::KSU_INSTALL_MAGIC2,           // 0xCAFEBABE
                0, &mut fd) });
        if take_sigsys_occurred() { /* "...blocked by seccomp" */ }
        if fd >= 0 { Some(fd) } else { None }
    } else { fd }
}
```

## Step 2 — the supercall ioctl protocol (24 commands)

Everything else is plain `ioctl(fd, cmd, arg)`. The kernel-side dispatcher is `ksu_supercall_handle_ioctl` @ 0xffffffff81716c00, backed by the compile-time table `ksu_ioctl_handlers` @ 0xffffffff8211ba00 with 40-byte entries `{ioctl_cmd, name_string, handler_fn, permission_fn, flags}`. The full table was dumped from the recovered ELF (`scripts/binre/dump_supercall.py`); command numbers follow the upstream UAPI header (`uapi/supercall.h`): `_IOC` dir bits in the high nibbles, magic 0x4B ("K"), sequential 1–21.

| ioctl | Name | Kernel handler | Permission gate |
|---|---|---|---|
| 0x4b01 | GRANT_ROOT | `do_grant_root` | `allowed_for_su` |
| 0x80104b02 | GET_INFO | `do_get_info` | `always_allow` |
| 0x80004b02 | GET_INFO_LEGACY | `do_get_info_legacy` | `always_allow` |
| 0x40004b03 | REPORT_EVENT | `do_report_event` | `always_allow` |
| 0xc0004b04 | SET_SEPOLICY | `do_set_sepolicy` | `only_root` |
| 0x80004b05 | CHECK_SAFEMODE | `do_check_safemode` | `only_root` |
| 0xc0004b06 | GET_ALLOW_LIST (deprecated) | `do_get_allow_list` | `always_allow` |
| 0xc0004b07 | GET_DENY_LIST (deprecated) | `do_get_deny_list` | `manager_or_root` |
| 0xc0044b06 | NEW_GET_ALLOW_LIST | `do_new_get_allow_list` | `manager_or_root` |
| 0xc0044b07 | NEW_GET_DENY_LIST | `do_new_get_deny_list` | `manager_or_root` |
| 0xc0004b08 | UID_GRANTED_ROOT | `do_uid_granted_root` | `manager_or_root` |
| 0xc0004b09 | UID_SHOULD_UMOUNT | `do_uid_should_umount` | `manager_or_root` |
| 0x80004b0a | GET_MANAGER_APPID | `do_get_manager_appid` | `manager_or_root` |
| 0xc0004b0b | GET_APP_PROFILE | `do_get_app_profile` | `manager_or_root` |
| 0x40004b0c | SET_APP_PROFILE | `do_set_app_profile` | `only_manager` |
| 0xc0004b0d | GET_FEATURE | `do_get_feature` | `only_manager` |
| 0x40004b0e | SET_FEATURE | `do_set_feature` | `manager_or_root` |
| 0x40004b0f | GET_WRAPPER_FD | `do_get_wrapper_fd` | `manager_or_root` |
| 0xc0004b10 | MANAGE_MARK | `do_manage_mark` | `manager_or_root` |
| 0x40044b11 | NUKE_EXT4_SYSFS | `do_nuke_ext4_sysfs` | `manager_or_root` |
| 0x40004b12 | ADD_TRY_UMOUNT | `add_try_umount` | `manager_or_root` |
| 0x4b13 | SET_INIT_PGRP | `do_set_init_pgrp` | `manager_or_root` |
| 0x40044b14 | GET_SULOG_FD | `do_get_sulog_fd` | `only_root` |
| 0x4b15 | DISABLE_ESCAPE_TO_ROOT | `do_disable_escape_to_root` | `only_root` |

The permission gates are small functions in `kernel/supercall/perm.c` (upstream naming): `always_allow` returns true unconditionally; `only_root` and `only_manager` check caller credentials and manager appid; `manager_or_root` accepts either; and `allowed_for_su` — the gate on GRANT_ROOT — compares the caller appid (uid mod 100000) against `ksu_manager_appid` (0xffffffff8239e860) and otherwise falls through to the allowlist check `__ksu_is_allow_uid_for_current`. In other words: an app can escalate to root through GRANT_ROOT only if the manager granted it root in its profile first. The GET_INFO response was decoded from `do_get_info`: `{version = 0x7fa3 (32675 = 32680-5), flags, features = 7, uapi_version = 5}` — the first clue of the version arithmetic in `docs/03`.

## Step 3 — becoming root: the su path

The su client supports the expected options (c/g/G/s/Z/context/M mount-master/W no-wrapper/p/l/v/V), where `-W` ("don't use ksu fd wrapper") and the fd-wrapper machinery are the interesting ones. The wrapper fd (`[ksu_fdwrapper]`, created by `ksu_install_file_wrapper` via GET_WRAPPER_FD) wraps an ordinary userspace fd in a kernel proxy file whose `file_operations` are the `ksu_wrapper_*` forwards — all 24 of them verified in the symbol table from llseek to remap_file_range. This lets the su shell keep privileged stdio across the exec boundary. Root itself is granted by `escape_to_root`/`do_grant_root` via `override_creds(ksu_cred)` — the shared credential with uid 0, SELinux context `u:r:ksu:s0` set up at boot by `setup_ksu_cred` and `setup_selinux`.

## The syscall dispatcher (execve-family root shelling)

Besides the ioctl channel there is a second, syscall-based channel. At boot `ksu_syscall_hook_init` resolves `sys_call_table` at runtime through kallsyms, patches `do_syscall_64` and `x64_sys_call` with absolute jumps to `my_do_syscall_64`/`my_x64_sys_call`, and hijacks the first always-unimplemented syscall slot as the KSU dispatcher. For this exact kernel build that slot is **134 (x86_64 `uselib`)** — the first of 105 `sys_ni_syscall` entries in `sys_call_table[0..448]` (verified: `scripts/binre/dump_dispatch_table.py`). The sub-command travels in RBX (the entry path stores old RBX into `pt_regs->ax`), so a raw `syscall(134, ...)` with RBX = command reaches five registered handlers that mirror real execve-family syscalls:

| RBX cmd | Handler | Meaning |
|---|---|---|
| 59 | `ksu_hook_execve` | privileged execve (root shell spawn) |
| 117 | `ksu_hook_setresuid` | setresuid-based root elevation |
| 262 | `ksu_hook_newfstatat` | newfstatat su-path spoofing |
| 269 | `ksu_hook_faccessat` | faccessat su-path spoofing |
| 322 | `ksu_hook_execveat` | privileged execveat |

The hook is defended at runtime: kretprobes on `syscall_regfunc`/`syscall_unregfunc` re-assert the table patch whenever ftrace tries to register syscall tracing (which would replace the patched entries), and a sys_enter tracepoint (`ksu_sys_enter_handler` with the `ksu_tp_marker`/`ksu_mark_running_process` family) maintains per-process marks used by the MANAGE_MARK ioctl and the `shell_su_adb_only` feature. All of this, again, is upstream v3.3.1 engineering — the layout, not the ideas, is what LDPlayer changed.

## Features, sulog, marks, and module machinery

The six features are queried and toggled through GET_FEATURE/SET_FEATURE with the IDs of the upstream enum: `su_compat`=0, `kernel_umount`=1, `sulog`=2, `adb_root`=3, `selinux_hide`=4, `shell_su_adb_only`=6. The sulog path obtains a dedicated `[ksu_sulog]` fd via GET_SULOG_FD; the userspace `sulogd` daemon then polls the kernel event queue (`ksu_event_queue_*`, `ksu_sulog_read`/`poll`) and persists frames with a documented header/payload protocol, retention settings (`log.max_file_size`, `log.retention.days`) and a lock file at `/data/adb/ksu/sulogd.lock`. The `soft_reboot` machinery ("emulated-soft-reboot") stops Android services safely with a small embedded `waitsys` helper executed from a memfd (strings: "waitsys is not embedded", "failed to create waitsys memfd", "wait for waitsys").

ksud also embeds a complete GKI LKM loader: `kernelsu.ko` images for KMI android12-5.10 through android17-6.18 (strings `android12-5.10_kernelsu.ko` … `android17-6.18_kernelsu.ko`), a BTF-guided bootstrap that reads the kernel's own `load_module` structure layout, an AArch64 ET_REL in-memory linker (sections `.text.ksu_bootstrap`, symbols `ksu_bootstrap`, `ksu_memblock_reserve_wrapper`), and a MagicaPass "late-load" jailbreak flow (MAGICA / POST_MAGICA commands, an embedded `adb_client` crate, "Use adb root to execute late-load for jailbreaking by MagicaPass"). On the x86_64 LDPlayer kernel with KSU compiled in, this path stays dormant: the embedded modules are arm64 GKI images and the kernel reports "KernelSU already loaded, skip loading ko" semantics via the built-in flag.

## ldinit — the LDPlayer side of the house

`ldinit` is not part of KernelSU at all. It is LDPlayer's host-integration init helper, and its strings and imports map its full job description: a `CFastPipe` IPC channel to the Windows host (`eCmdLdinitReady`, `eCmdHostConfigRequest`, `eCmdAndroidShutdownRequest`, `eCmdLdAdbExit`, `eCmdAndroidDynamicChangeProp`), vbox share-folder mounting (`/mnt/shared/Pictures`, "start mount"), ldadb bridging, engine-version and kcfg config sync (downloads from `res.ldrescdn.com`, engine version `kcfg_bin_231127`), and LDPlayer's own root toggle:

```text
su_state_init():                                    # reconstructed from ldinit strings
  if property_get("phone.no_su") != 0:              # host rootMode OFF
      open("/mnt/expand/no_su")                     # -> kernel sets su-state 1
  else:                                             # host rootMode ON
      open("/mnt/expand/has_su")                    # -> kernel sets su-state 2
      ctl.start("su_daemon")

# kernel side (ld_skip_file @ 0xffffffff81253800, verified):
#   root uid opens /mnt/expand/no_su  -> state 1 (root off)
#   root uid opens /mnt/expand/has_su -> state 2 (root on)
#   state 1 => opens of paths ending in "/su" are hidden (-ENOENT)
```

That kernel-side reaction is a real LDPlayer patch: `ld_skip_file` reads the su-state global at 0xffffffff8293ef50 under a spinlock and, in state 1, hides any path ending in "su", consulting `g_whitelist` for app-originated opens. This is the exact "wall" the Jordan231111/LDPlayerRoot Magisk project documents: their byte patch neuters ldinit's `no_su` branch so the signal is never sent; on KernelSU-equipped LDPlayer 14 the interplay is different — the KSU side does not depend on that su at all, but LDPlayer's toggle still toggles the hiding behavior. The full kcfg/ld_* semantics reconstructed from the kernel side are in `docs/05-ld-kcfg-delta-port.md`.

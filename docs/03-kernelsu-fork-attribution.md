# 03 — KernelSU Fork Attribution and Git Archaeology (32680-5)

## The banner and the version arithmetic

The in-kernel banner reads (verified in the shipped vmlinux):

```
KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu
```

The trailing `-5` is the LDPlayer fork revision marker, and the arithmetic is verifiable end to end:

| Value | Reading | Where verified |
|---|---|---|
| **32680** | upstream v3.3.1 versionCode. Upstream's Kbuild defines `KSU_VERSION = 30000 + $(git rev-list --count HEAD)`; at tag v3.3.1 the count is 2680, giving 32680 — exactly the versionCode in the APK filename LDPlayer's official support pages link to (`KernelSU_v3.3.1_32680-release.apk`) | upstream Kbuild; LDPlayer support pages (ldplayer.net "How to Use KernelSU in LDPlayer" + help.ldmnq.com) |
| **-5** | LDPlayer fork revision appended to `KSU_VERSION` (built with `-DKSU_VERSION=32680-5`) | banner string |
| **0x7fa3 = 32675** | what `GET_INFO` returns: `32680 - 5` evaluated arithmetically | decoded ioctl response (`{version=0x7fa3, flags, features=7, uapi_version=5}`) |

One macro, two readings: the banner stringifies the macro **text** ("32680-5") while `do_get_info` evaluates it **numerically** (32675). Both verified against the shipped kernel.

## The exact upstream commit

Upstream KernelSU tag **v3.3.1 = commit `0c0fdb960178fa12d80d6cbcfdcb6ad8be6a865d`** (2026-10-12 09:53:41 +0800, "manager: Update Indonesian translations (#3748)"). This is the base of the LDPlayer fork. The user-side trail confirms it independently:

- LDPlayer's official pages instruct users to install exactly `github.com/tiann/KernelSU/releases/download/v3.3.1/KernelSU_v3.3.1_32680-release.apk` — the "32680" in the URL and the kernel banner agree.
- The shipped `ksud` embeds `32680` + `"3.3.1"` + `"uapi: 5"`, all matching this tag (`KERNEL_SU_UAPI_VERSION = 5` in `uapi/supercall.h` at v3.3.1).

## Corrections from the verification round (verify, then trust)

The first analysis round over-attributed LDPlayer engineering. All of the following, once believed to be LDPlayer inventions, are **stock upstream v3.3.1** (verified against the upstream tree and the shipped binary):

| Earlier claim | Verified fact | Evidence |
|---|---|---|
| 6 custom LDPlayer feature handlers (`su_compat`, `kernel_umount`, `sulog`, `adb_root`, `selinux_hide`, `shell_su_adb_only`) | all six are upstream v3.3.1 features (IDs 0–6; 5 retired: webview_zygote_umount) | `uapi/feature.h` enum `ksu_feature_id`; upstream `kernel/Kbuild` lists `feature/*.o` |
| Restructured in-tree fork layout at `drivers/kernelsu/` is LDPlayer design | the core/feature/hook/infra/manager/policy/runtime/selinux/sulog/supercall tree is upstream v3.3.1's layout; LDPlayer vendored it in-tree | upstream tree vs `__FILE__` leaks: `drivers/kernelsu/feature/selinux_hide.c`, `drivers/kernelsu/infra/file_wrapper.c` |
| RC injection from kernel memory + the 4 cmdline switches are fork tricks | upstream v3.3.1: `runtime/ksud_integration.c` hooks init's second-stage execve; module params `norc`, `allow_shell`, `block_modules`, `force_feature` | `kernel/core/init.c`, `feature/module_blacklist.c`, `policy/feature.c` |
| Company "Shanghai Xuanzhi" | the developer is **Shanghai Changzhi Network Technology Co., Ltd.** (上海畅指网络科技有限公司), USCC 91310114MA1GT9FP6N | ldmnq.com/about.html; qcc.com registry |
| Rebuild basis "ACK-5.15 + gki_defconfig" | LDPlayer is x86_64; `gki_defconfig` is arm64-only — use `x86_64_defconfig` + fragments on the android-5.15 ACK lineage | banner arch; ACK defconfig tree |
| "LDPlayer 14's built-in KernelSU" as an LDPlayer invention | true that it is built-in (=y, in-tree), but the code is upstream v3.3.1 with a small fork marker | banner string; KSU_VERSION arithmetic above |

## What LDPlayer actually changed (the verified delta list)

1. **In-tree vendoring**: upstream builds out-of-tree (`kernel/` dir with `M=` build); LDPlayer imports the tree at `drivers/kernelsu/` compiled built-in (=y), with the `-5` `KSU_VERSION` marker.
2. **The kcfg subsystem**: an in-kernel per-app config engine (`kcfg_init` parses the encrypted `kcfg_bin_231127` blob — header CRC32, then XOR-encrypted phase payloads with `g_dec_key`), with getters named after the syscalls they shadow (Pkg/Name/Path/Spec/Elf/Wtr/Rdr/Maps/HMaps/Stat/HOpen/Fstatat/Statfs/Faccessat, plus `set_kcfg_switch` and `g_kcfg_jkchess_ios_switch`) that spoof file/proc results per package — complementing the fake `/proc/cpuinfo` and Samsung Galaxy S9+ `build.prop` spoofing in the guest. Fully reconstructed in `docs/05-ld-kcfg-delta-port.md` and `ld-port/`.
3. **`ld_*` kernel helpers**: `ld_skip_file` (su-state driven `/su` path hiding plus whitelist gating), per-process cmdline spoofing (`ld_current_android_cmdline_cache`), and a custom page-cache reclaim family (`ld_try_to_free_pages`, `ld_async_reclaim`, `ld_reclaim_worker`, `ld_get_cache_limit`, ...) tuned for emulator workloads.
4. **Host-integration userspace (`ldinit`)**: the fastpipe host protocol, vbox share folders, ldadb bridging, kcfg/zte config sync from `res.ldrescdn.com`, and the `phone.no_su` / `/mnt/expand/no_su|has_su` root-toggle signaling consumed by `ld_skip_file`. See `docs/04-userspace-protocol.md` §ldinit.
5. **ksud**: no LDPlayer modification detected — Rust module names, string set, and source-path leaks match upstream v3.3.1 userspace exactly; it is simply the x86_64 NDK r29 build of it.

The rebuilt kernel in this repo reproduces items 1–3 under the exact shipped symbol names (40/40 delta names — `ld-port/`, `patches/`, `configs/`).

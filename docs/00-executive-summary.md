# 00 — Executive Summary and Verification Corrections

## The engagement

Six tasks on the LDPlayer 14 (instance `leidian20`) images: (1) reverse the userspace KSU manager protocol (`ksud` + `ldinit`), (2) recover the kernel identity and symbol table, (3) attribute the KernelSU fork, (4) rebuild the kernel on public ACK sources, (5) port SuSFS, (6) script the repack path. Everything below was re-derived from the bytes — nothing was executed in a guest.

## Verified numbers

- Shipped kernel: `Linux version 5.15.178+`, built `nobody@android-build` with **Android clang 17.0.2 (10087095, +pgo, +bolt, +lto, -mlgo, based on r487747c)** and LLD 17.0.2, `#1 SMP PREEMPT Mon Nov 9 14:34:21 CST 2026`, x86_64 bzImage.
- KSU banner: `KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu` — upstream **KernelSU v3.3.1** (versionCode 32680) with LDPlayer fork revision `-5`.
- Recovered kallsyms: **99,296 entries** reported by vmlinux-to-elf (readelf 99,299 lines minus 3 header lines; nm independently lists 99,295 defined symbols plus the null entry), of which **239 are `ksu_*`** (`data/ksu_symbols.txt`).
- Supercall surface: **24 ioctl commands** decoded entry-by-entry, plus the hijacked syscall slot **134 (`uselib`)** — the first of 105 `sys_ni_syscall` slots — carrying 5 execve-family handlers in RBX.
- Upstream attribution: KernelSU tag **v3.3.1 = commit `0c0fdb960178fa12d80d6cbcfdcb6ad8be6a865d`** (2026-10-12).

## Corrections to the earlier analysis round (verify, then trust)

The first round over-attributed LDPlayer engineering. All of the following, once believed to be LDPlayer inventions, are **stock upstream v3.3.1** (verified against the upstream tree and the shipped binary):

| Earlier claim | Verified fact | Evidence |
|---|---|---|
| 6 custom feature handlers (`su_compat`, `kernel_umount`, `sulog`, `adb_root`, `selinux_hide`, `shell_su_adb_only`) | all six are upstream v3.3.1 features (IDs 0-6; 5 retired) | `uapi/feature.h` enum; upstream `kernel/Kbuild` |
| Restructured in-tree layout at `drivers/kernelsu/` is LDPlayer design | the core/feature/hook/infra/... tree is upstream v3.3.1's layout; LDPlayer vendored it in-tree | upstream tree vs `__FILE__` leaks (`drivers/kernelsu/feature/selinux_hide.c`, `.../infra/file_wrapper.c`) |
| RC injection from kernel memory + 4 cmdline switches are fork tricks | upstream v3.3.1: hooks init's second-stage execve; module params `norc`, `allow_shell`, `block_modules`, `force_feature` | `runtime/ksud_integration.c`, `core/init.c`, `policy/feature.c` |
| "ACK-5.15 + gki_defconfig" rebuild basis | LDPlayer is x86_64; `gki_defconfig` is arm64-only — use `x86_64_defconfig` + fragments | banner arch; ACK defconfig tree |
| "Shanghai Xuanzhi" | the developer is **Shanghai Changzhi Network Technology Co., Ltd.** (上海畅指网络科技有限公司), USCC 91310114MA1GT9FP6N | ldmnq.com/about.html; qcc.com registry |

What LDPlayer **actually** changed (the verified delta, see doc 03): in-tree vendoring with the `-5` marker, the kcfg subsystem, the `ld_*` helpers, `g_whitelist`, and the `ldinit` host-integration userspace. `ksud` itself is the unmodified upstream v3.3.1 x86_64 build.

## Execution status (what was built)

1. **ACK + vendoring build** — SUCCESS: bootable bzImage, banner and 24-entry ioctl table byte/entry-verified (doc 06).
2. **kcfg/ld_* delta port** — COMPLETE: 40/40 delta symbol names exact; magic strings verified in the built payload (doc 05, `ld-port/`, `patches/`).
3. **SuSFS port to the v3.3.1 layout** — BUILD-VERIFIED: 106 `susfs_*` symbols, glue patch applies with zero failed hunks (doc 07, `patches/`).
4. **Repack pipeline** — scripted end-to-end: VDI -> 0.img (ext2) -> swap kernel -> repack ext2 -> splice (doc 08, `scripts/repack/`).
5. **GPL request letter** — ready to send (doc 09, `gpl/`).

## Honesty section

The rebuild is functional and protocol/symbol-faithful, not bit-faithful: gcc 14.2 replaced the unavailable Android clang 17, the base was ACK 5.15.226 (stable head at build time) rather than the shipped 5.15.178, BTF is off, and no guest boot was performed in the sandbox. Bit fidelity requires LDPlayer's own tree — the GPL path.

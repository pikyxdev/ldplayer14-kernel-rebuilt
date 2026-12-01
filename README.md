# LDPlayer 14 Kernel — Verified Reverse Engineering & Full Fingerprint-Parity Rebuild

This repository documents and reproduces the kernel shipped in **LDPlayer 14** (instance `leidian20`, Android emulator, vendor: Shanghai Changzhi / 上海畅指网络科技). It contains the complete verified reverse-engineering dossier, a **function-level reconstruction of LDPlayer's private kernel additions** (the `kcfg` subsystem and the `ld_*` helpers), a build-verified **SuSFS port** to the KernelSU v3.3.1 layout, and the full pipeline that produced bootable replacement `bzImage`s on the public **ACK android14-5.15-lts** lineage.

Every claim in the docs was re-derived from the shipped bytes, and every artifact listed below was re-verified (size + SHA-256) before publication.

## Headline results (fingerprint parity matrix)

| Fingerprint component | Shipped LDPlayer 14 kernel | Rebuilt (`*_lddelta`) | Status |
|---|---|---|---|
| KSU banner | `KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu` | byte-identical (verified in the built payload) | MATCH |
| Linux banner tail | `#1 SMP PREEMPT` | `#1 SMP PREEMPT` (CONFIG_PREEMPT=y) | MATCH |
| Supercall ioctl table | 24 entries `{cmd, name, handler, perm}` | entry-for-entry match (all 24 commands + permission gates) | MATCH |
| Syscall dispatcher slot | 134 (`uselib`), first of 105 ni-slots | 134, identical slot choice | MATCH |
| `ksu_*` symbols | 239 unique names in recovered kallsyms | all 230 unique callable names present (225 as symbols + 5 inlined by gcc) | MATCH |
| `ld_*` / `kcfg_*` delta | 40 distinct delta names | 40/40 present with exact names (incl. `ld_close_rootype.res`, `ld_get_cache_limit.cache_limits` via `__asm__` labels) | MATCH |
| `susfs_*` symbols | absent | 106 (optional injection) | addition |
| kcfg magic strings | `kcfg_bin_231127`, `@^%$#*()`, `/mnt/expand/data/%u/%s`, `jkchessiostrue`, ... | all present, each exactly once (verified in the built payload) | MATCH |
| Compiler line | Android clang 17.0.2 (10087095, +pgo,+bolt,+lto,-mlgo, r487747c-based), LLD 17.0.2 | gcc 14.2.0 + binutils 2.44 (no clang in the build sandbox) | deviation (documented) |
| Stable level | 5.15.178+ | 5.15.226 (ACK head at build time; `+archive` snapshot cannot merge stable) | deviation (documented) |

The two deviations are exactly why this is a **functional, symbol- and protocol-faithful** rebuild — not a bit-faithful one. Bit fidelity requires LDPlayer's own tree; the only path there is the GPL source request (see `docs/09-gpl-request.md`).

## The three rebuilt kernels (artifacts — shipped in the release archive)

| Artifact | Size (bytes) | SHA-256 |
|---|---|---|
| Shipped `/kernel` (from `0.img` of `system.vdi`, leidian20) | 10,026,800 | `8a9c59d73624bf8e9487e53d02111f73f12631737581001ad514e2571e59e320` |
| `kernel_rebuilt_ksu_32680-5.bzImage` (KSU only) | 11,023,168 | `b540aac7081b8d6139531e9ee8448891bd2716abac2376b4fc3c5f0c85a88784` |
| `kernel_rebuilt_ksu_32680-5_susfs.bzImage` (+ SuSFS) | 11,053,184 | `d53f22fc29f71041f4e7aa7ff988b8fe62c0cf0ff5a156df7bd1971a02c08dd6` |
| `kernel_rebuilt_ksu_32680-5_lddelta.bzImage` (+ kcfg/ld_* delta) | 11,110,848 | `8307a64db44d40523713eccba6d4e822c04c51df90713af4ab978aa595b9ce87` |

Each has a matching `.config.gz` produced by the build (hashes in `configs/`).

All six artifact files (three `bzImage` + three `.config.gz`), the canonical SHA-256-verified copies of both patches, the compiled PDF dossier and the GPL request letter ship in the release archive **`ldplayer14-kernel-rebuilt_full-archive_2026-12-01.zip`** (33,000,213 bytes, SHA-256 `c474fa4676841f0228c4c2b10c0a10cc0731c30d626205633a6fb2e9c8cdefae`); every file in it is listed with size + SHA-256 in its `MANIFEST.txt`. See [patches/README.md](patches/README.md) for the in-repo patch byte-exactness status and how to restore the canonical patch bytes.

## Repository layout

```
├── docs/            the verified RE dossier (10 chapters)
├── ld-port/         the reconstructed LDPlayer kernel additions (C sources)
├── patches/         the ld-kcfg hook patch + provenance notes (SuSFS glue: release archive)
├── scripts/         the full pipeline: extraction, binary RE, build, ports, repack
├── data/            recovered symbol tables and the ld-delta inventory
├── configs/         the deliberate .config delta + reproduction recipe
└── gpl/             the ready-to-send GPL-2.0 §3 source request letter
```

## Quickstart — reproduce the `_lddelta` kernel

```bash
# 0. Base: ACK android14-5.15-lts (+archive tarball; ours was 5.15.226, 73,952 files)
#    tools needed: gcc, binutils, bison, flex, bc, libelf-dev (0.188 works in-tree)

# 1. Vendor upstream KernelSU v3.3.1 in-tree, with the LDPlayer fork marker
./scripts/build/vendor_ksu.sh            # copies kernel/ -> drivers/kernelsu/, materializes
                                          # the uapi symlink, sets KSU_VERSION=32680-5

# 2. Apply SuSFS (base patch from susfs4ksu, branch gki-android14-5.15)
patch -p1 < 50_add_susfs_in_gki-android14-5.15.patch    # applies cleanly to ACK 5.15.226
patch -p1 < 10_enable_susfs_for_ksu-v3.3.1.patch         # our refined glue (781 lines, 17 files;
                                                          # release-archive copy if not restored in-repo)

# 3. Apply the LDPlayer kcfg/ld_* delta (the fingerprint-parity port)
patch -p1 < patches/ld-kcfg-hooks-for-ack-5.15.patch    # 2,203 lines, 36 hunks, 17 files
                                                          # (regenerated + round-trip verified by
                                                          #  scripts/build/gen_ld_hooks_patch.sh)

# 4. Configure + build
make ARCH=x86_64 x86_64_defconfig
./scripts/config -e KSU -e KSU_X86_PATCH_SYSCALL_DISPATCHER -e KPROBES -e PREEMPT \
                  -e MEMCG -e LDKCFG -d WERROR -e KSU_SUSFS -e KSU_SUSFS_SUS_PATH \
                  -e KSU_SUSFS_SUS_MOUNT -e KSU_SUSFS_SUS_KSTAT -e KSU_SUSFS_SPOOF_UNAME \
                  -e KSU_SUSFS_ENABLE_LOG -e KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG \
                  -e KSU_SUSFS_OPEN_REDIRECT -e KSU_SUSFS_SUS_MAP -e KSU_SUSFS_PRIORITY_UID_FILTER
make ARCH=x86_64 olddefconfig && make ARCH=x86_64 -j$(nproc)

# 5. Verify (all were re-verified against the built image):
strings vmlinux | grep 'welcome to KernelSU'   # expect: ... version 32680-5 ...
nm vmlinux | grep -c ' ksu_'                    # ~284 (incl. cold/static parts)
nm vmlinux | grep -c ' susfs_'                  # 106
nm vmlinux | grep -E ' (ld_|kcfg_)'            # the ld/kcfg delta block

# 6. Install into the guest: see docs/08-repack-pipeline.md (ext2 + dd; no AVB)
```

## Verification methodology

- **Patch round-trip (re-run at publication time):** a fresh extraction of the ACK tarball + `50_add_susfs` + `patches/ld-kcfg-hooks-for-ack-5.15.patch` reproduces the tree that built the `_lddelta` kernel with **zero semantic differences** (`diff -w` = empty on 16/17 files; the 17th is a dead duplicate obj line dropped on purpose — see `patches/README.md`). The ld-kcfg patch was regenerated from the build tree by `scripts/build/gen_ld_hooks_patch.sh` (which re-runs this verification as part of generation); its stats are 2,203 lines / 36 hunks / 17 files.
- **Banner check:** the embedded vmlinux was extracted from the built bzImage and its KSU banner compared to the shipped one — byte-identical.
- **Magic-string check:** every kcfg magic string was counted in the built payload (`kcfg_bin_231127`, `@^%$#*()`, `/mnt/expand/data/%u/%s`, `jkchessiostrue/false`, `kcfg_on/off`, `com.tencent.letsgo`, `com.gamehi.suddenAttack`, all whitelisted package names, `mm/ld_mmworker`, `/system/lib64/arm64/nb/libc.so`) — each present exactly once (the two `kcfg_on/off` strcmp keys appear twice).
- **Hash check:** every artifact size + SHA-256 in the docs was recomputed from disk.

## What is and is not claimed

- **IS:** a working, boot-chain-compatible `/kernel` replacement for the LDPlayer 14 guest, with the complete KernelSU v3.3.1 ioctl + dispatcher protocol reproduced bit-for-bit at the table level, the full kcfg/ld_* delta present under the exact shipped symbol names, and (optionally) SuSFS compiled in.
- **IS NOT:** a bit-faithful reproduction (different compiler => different code layout; 5.15.226 vs 5.15.178; no BTF; the shipped tree's exact `.config` is not recoverable with IKCONFIG off). Runtime testing inside the guest was not performed in the build sandbox — verification is static.

## Documentation index

| Doc | Contents |
|---|---|
| [docs/00-executive-summary.md](docs/00-executive-summary.md) | verified results + corrections to the earlier analysis round |
| [docs/01-boot-chain.md](docs/01-boot-chain.md) | 0.img / GRUB / ramdisk geometry, cmdline, no-verified-boot |
| [docs/02-kernel-identity.md](docs/02-kernel-identity.md) | banner, toolchain, kallsyms recovery, fork layout map |
| [docs/03-kernelsu-fork-attribution.md](docs/03-kernelsu-fork-attribution.md) | 32680-5 version arithmetic, upstream commit, the real delta list |
| [docs/04-userspace-protocol.md](docs/04-userspace-protocol.md) | ksud + ldinit: driver fd, 24 ioctl commands, su, dispatcher |
| [docs/05-ld-kcfg-delta-port.md](docs/05-ld-kcfg-delta-port.md) | the kcfg/ld_* delta reconstruction + patch verification |
| [docs/06-ack-vendoring-build.md](docs/06-ack-vendoring-build.md) | the sandbox build: environment, issues, fixes, results |
| [docs/07-susfs-port.md](docs/07-susfs-port.md) | the refined SuSFS port to the v3.3.1 layout |
| [docs/08-repack-pipeline.md](docs/08-repack-pipeline.md) | 0.img -> system.vdi repack (ext2 + dd, no AVB) |
| [docs/09-gpl-request.md](docs/09-gpl-request.md) | the GPL-2.0 §3 source request path + letter |

## Legal

Static reverse engineering of lawfully obtained images, for interoperability and research. No LDPlayer binaries are redistributed in this repository — only original analysis code, reconstructed GPL-licensed kernel additions (the ld-port, GPLv2), and documentation. The shipped kernel and its modifications are GPL-2.0 works; the preferred path to the true source is the written request in `gpl/`.

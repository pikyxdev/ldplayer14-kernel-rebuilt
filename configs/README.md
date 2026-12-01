# configs — the deliberate .config delta + reproduction recipe

The shipped kernel has `CONFIG_IKCONFIG` **off**, so its full `.config` is not recoverable from the image. The rebuilt kernels therefore start from `x86_64_defconfig` (the shipped kernel is x86_64; `gki_defconfig` is arm64-only) plus this deliberate, documented delta — every option chosen to match a verified property of the shipped image.

## The deliberate delta (vs plain x86_64_defconfig)

| Option | Value | Why (verified against the shipped image) |
|---|---|---|
| `CONFIG_KSU` | y | KernelSU vendored built-in (in-tree `drivers/kernelsu/`, banner `32680-5`) |
| `CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER` | y | slot-134 (`uselib`) syscall dispatcher hijack — the first of 105 ni-slots |
| `CONFIG_KPROBES` | y | KSU dependency (kprobe-based hooks) |
| `CONFIG_PREEMPT` | y | banner reads `#1 SMP PREEMPT` |
| `CONFIG_WERROR` | n | gcc 14 on 5.15-era gnu11 code (see docs/06 §4.6) |
| `CONFIG_MEMCG` | y | (lddelta build) `ld_async_reclaim` pins the memcg with a css refcount |
| `CONFIG_LDKCFG` | y | (lddelta build) the reconstructed kcfg/ld_* delta (fs/Kconfig entry) |
| `CONFIG_KSU_SUSFS*` (all 11) | y | (susfs build) sus_path, sus_mount, sus_kstat, spoof_uname, enable_log, spoof_cmdline_or_bootconfig, open_redirect, sus_map, priority_uid_filter, … |

Kept from defconfig: MODULES, KALLSYMS, `EXT4_FS=y`, `UNWINDER_ORC=y` (matches the shipped image's ORC unwinder). BTF is **off** (no pahole in the build sandbox — documented deviation, docs/06 §3).

## Reproduction recipe

```bash
make ARCH=x86_64 x86_64_defconfig
./scripts/config -e KSU -e KSU_X86_PATCH_SYSCALL_DISPATCHER -e KPROBES -e PREEMPT -d WERROR
# lddelta build additionally:
./scripts/config -e MEMCG -e LDKCFG
# susfs build additionally:
./scripts/config -e KSU_SUSFS -e KSU_SUSFS_SUS_PATH -e KSU_SUSFS_SUS_MOUNT -e KSU_SUSFS_SUS_KSTAT \
                  -e KSU_SUSFS_SPOOF_UNAME -e KSU_SUSFS_ENABLE_LOG -e KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG \
                  -e KSU_SUSFS_OPEN_REDIRECT -e KSU_SUSFS_SUS_MAP -e KSU_SUSFS_PRIORITY_UID_FILTER
make ARCH=x86_64 olddefconfig && make ARCH=x86_64 -j$(nproc)
```

## Artifacts (not in git — too large; hashes for verification)

| Artifact | Size (bytes) | SHA-256 |
|---|---|---|
| `kernel_rebuilt_ksu_32680-5.bzImage` | 11,023,168 | `b540aac7081b8d6139531e9ee8448891bd2716abac2376b4fc3c5f0c85a88784` |
| `kernel_rebuilt_ksu_32680-5.config.gz` | 30,191 | `28f665b4e6c3676762b2408f345e4ca6eaf33b4c45748cefcbea2c69273784ec` |
| `kernel_rebuilt_ksu_32680-5_susfs.bzImage` | 11,053,184 | `d53f22fc29f71041f4e7aa7ff988b8fe62c0cf0ff5a156df7bd1971a02c08dd6` |
| `kernel_rebuilt_ksu_32680-5_susfs.config.gz` | 30,288 | `0dff535cb65fe1fd631243af3dddc5ddb65a98c2630723cfe6ee3228d0a2694c` |
| `kernel_rebuilt_ksu_32680-5_lddelta.bzImage` | 11,110,848 | `8307a64db44d40523713eccba6d4e822c04c51df90713af4ab978aa595b9ce87` |
| `kernel_rebuilt_ksu_32680-5_lddelta.config.gz` | 30,277 | `b7d7c3eb8103dee63513a55632663b8426c46e8f7a87c6ce91983c23c44c86a8` |
| shipped `/kernel` (from `0.img`) | 10,026,800 | `8a9c59d73624bf8e9487e53d02111f73f12631737581001ad514e2571e59e320` |

Each `.config` decompresses to ~4,900 lines; the full text is exactly reproducible with the recipe above (defconfig + delta + `olddefconfig`), so only the hashes are recorded here. All sizes/SHA-256s in this table were recomputed from the artifacts at publication time.

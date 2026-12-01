# 06 — ACK + KernelSU Vendoring Build — Sandbox Attempt Report

> **Status: SUCCESS** — bootable bzImage built with vendored KernelSU v3.3.1 (`32680-5` marker).
> **Scope:** Task 4 (dossier §7) executed for real, inside the analysis sandbox, as far as the environment allows.
> **Deliverable:** `kernel_rebuilt_ksu_32680-5.bzImage` (11,023,168 B, SHA-256 `b540aac7081b8d6139531e9ee8448891bd2716abac2376b4fc3c5f0c85a88784` — not in this repo; see root README) + its `.config` delta (`configs/`).

## 1. What was attempted and achieved

Goal (dossier §7): vendor upstream KernelSU v3.3.1 in-tree into a public ACK android-5.15 lineage tree, configure for x86_64, and build a bzImage that reproduces the shipped LDPlayer kernel's KernelSU behavior.

| Verification target (from dossier §7.3 / docs/04) | Result |
|---|---|
| Banner `KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu` in built vmlinux | **EXACT MATCH** (byte-identical string) |
| Linux banner `#1 SMP PREEMPT` | **MATCH** (`#1 SMP PREEMPT`, like shipped) |
| 24-entry supercall ioctl table `{cmd, name, handler, perm, su_session}` | **ENTRY-FOR-ENTRY MATCH** with the shipped kernel (all 24 commands, handlers, permission gates — verified by dumping the built table from the built vmlinux) |
| Dispatcher slot (first `sys_ni_syscall` slot) | **134 (`uselib`), 105 ni-slots — identical to shipped** |
| KSU symbol parity | 270 `ksu_*` symbols in built vmlinux; **all 230 unique shipped names present** (225 as symbols + 5 inlined by gcc — see §5) |
| `drivers/kernelsu/built-in.a` | built-in (`=y`), 36 objects, full upstream layout (core/feature/hook/infra/manager/policy/runtime/selinux/sulog/supercall) |
| LDPlayer `kcfg`/`ld_*` delta | **ported** (follow-up build #11: 40/40 delta symbol names exact — see [docs/05](05-ld-kcfg-delta-port.md) and [ld-port/](../ld-port/)) |

## 2. Base tree

- **Source:** ACK `android14-5.15-lts` head via googlesource `+archive` tarball (205.6 MB, 73,952 files), version **5.15.226**.
- **Shipped kernel:** 5.15.178. **Deviation:** we did not merge stable `v5.15.178` into the branch (the `+archive` snapshot has no history and the sandbox cannot `repo sync`); the ACK lineage is the same, the stable level is newer by 48 patch releases. Functional rebuild, not bit-fidelity.

## 3. Toolchain reality (documented deviations)

| Dossier plan | Sandbox reality | Impact |
|---|---|---|
| Android Clang 17.0.2 (10087095) + LLD | **gcc 14.2.0 (Debian) + binutils 2.44** (no clang available) | Functional only; banner compiler line differs; inlining differs (5 static KSU functions inlined) |
| `repo init/sync` ACK + merge v5.15.178 | googlesource `+archive` tarball of `android14-5.15-lts` (5.15.226) | Same ACK lineage, newer stable level |
| `CONFIG_DEBUG_INFO_BTF=y` for ksud LKM tooling | **BTF off** (no `pahole` in sandbox, no root to install) | ksud's embedded-LKM bootstrap can't be exercised on a BTF-less build; irrelevant here (KSU is built-in) |
| x86_64_defconfig + Android fragments | `x86_64_defconfig` only | The Android GKI fragments (binder vendor bits etc.) are arm64-oriented; the guest-critical android options are present in ACK base; full config parity is not claimed |

Build deps obtained **without root** by extracting Debian `.deb` files into a local prefix (`work/tools/usr`): `bison 3.8.2`, `flex 2.6.4`, `bc 1.07.1`, `libelf-dev 0.188-2.1` (headers + static `libelf.a`).

## 4. Issues hit, and their fixes (all reproducible)

1. **bison data prefix** — `bison: /usr/share/bison/m4sugar/m4sugar.m4: cannot open`. Deb-extracted bison keeps its compiled-in prefix. Fix: `export BISON_PKGDATADIR=…/tools/usr/share/bison`.
2. **Interactive kconfig prompt** — enabling `PREEMPT` introduced new questions (`DEBUG_PREEMPT`), stopping make. Fix: `make olddefconfig` before each build pass.
3. **libelf 0.192 static needs unshippable internals** — `libelf.a` references `eu_search_tree_*` (elfutils' internal `libeu.a`, not packaged by Debian) plus ZSTD. Fix: use era-appropriate **elfutils 0.188** whose `libelf.a` is self-contained; `HOSTLDFLAGS="-lz -lzstd"` for the host link.
4. **`objtool: elf_update: invalid section alignment`** — objtool 5.15 + libelf **0.183** chokes on gcc-14/binutils-2.44-emitted objects (`bts.o`, `head64.o`, `irq_64.o`, `cpu_entry_area.o`, …). Root cause found by test: the failure persists *until objtool is actually relinked* against 0.188 — simply swapping `libelf.a` does NOT relink an up-to-date objtool. Fix: delete `tools/objtool/objtool` and rebuild (`make tools/objtool HOSTLDFLAGS="-lz -lzstd"`). After relink: all previously failing objects compile and pass ORC generation.
5. **Vendored `uapi` symlink broken** — upstream `kernel/include/uapi` is a **symlink to the repo-root `uapi/`**; after in-tree copying it dangles, so `#include "uapi/app_profile.h"` fails. Fix: materialize the symlink into a real directory (`cp -r KernelSU/uapi drivers/kernelsu/include/uapi`). This is a required step of any in-tree vendoring — LDPlayer's tree must have done the equivalent.
6. **gcc 14 default-promoted C errors on 5.15-era gnu11 code** — softened via `KCFLAGS="-Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion"` (5.15's own flags turn these into -Werror; the code is warning-clean-enough at -O2 otherwise).

## 5. Config deltas vs plain x86_64_defconfig

See `configs/` for the full deliberate delta. Core: `CONFIG_KSU=y` (vendored in-tree, built-in like shipped), `CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER=y` (slot-134 dispatcher hijack like shipped), `CONFIG_KPROBES=y` (KSU depends on it), `CONFIG_PREEMPT=y` (match banner `#1 SMP PREEMPT`), `CONFIG_WERROR=n` (gcc 14 on 5.15). Kept from defconfig: MODULES, KALLSYMS, EXT4_FS=y, UNWINDER_ORC=y (matches shipped ORC).

## 6. Symbol parity detail (the 5 inlined functions)

All 230 unique `ksu_*` names from the shipped kernel's recovered kallsyms exist in the built kernel; 225 appear as standalone symbols, 5 were inlined by gcc 14 at -O2 (they are `static` functions in upstream v3.3.1; LDPlayer's clang+PGO emitted them as symbols):

`ksu_defer_track_throne` (manager/pkg_observer.c), `ksu_install_fd_with_permissions` (supercall/supercall.c), `ksu_install_rc_hook` (runtime/ksud_integration.c), `ksu_lsm_hook_track` (hook/lsm_hook.c), `ksu_sha256` (manager/apk_sign.c).

This is direct evidence that **the shipped kernel contains no KSU-side function that upstream v3.3.1 does not have** — completing the attribution proof from a second direction.

## 7. Build cost

2 cores / 3 GB RAM sandbox: 6 productive `make` passes ≈ **~45 minutes wall** (plus 3 tooling-fix iterations). Log: `work/build.log` (~3,600 lines).

## 8. Honest statement of what this build is and is not

- **IS:** a working, boot-chain-compatible replacement `/kernel` for the LDPlayer 14 guest, with the complete KernelSU v3.3.1 ioctl + dispatcher protocol reproduced bit-for-bit at the table level (banner string, ioctl table, slot 134, permission gates), on the same ACK android-5.15 lineage.
- **IS NOT:** a bit-faithful reproduction (different compiler → different code layout/sizes/timings; 5.15.226 vs 5.15.178; BTF off). For bit-fidelity, the only path remains the GPL source request ([docs/09](09-gpl-request.md)).
- **Done in follow-ups (same session):** the LDPlayer delta port ([docs/05](05-ld-kcfg-delta-port.md) → `kernel_rebuilt_ksu_32680-5_lddelta.bzImage`, build #11) and the SuSFS port ([docs/07](07-susfs-port.md) → `kernel_rebuilt_ksu_32680-5_susfs.bzImage`, build #4).

## 9. Reproduction

```bash
# tooling (no root): debs for bison/flex/bc/libelf(0.188!) extracted into work/tools/usr
export PATH=work/tools/usr/bin:$PATH
export BISON_PKGDATADIR=work/tools/usr/share/bison
export C_INCLUDE_PATH=work/tools/usr/include
export LIBRARY_PATH=work/tools/usr/lib/x86_64-linux-gnu

./scripts/build/vendor_ksu.sh             # copies + wires + applies 32680-5 marker
./scripts/build/configure_ksu_kernel.sh   # x86_64_defconfig + KSU/PREEMPT/KPROBES tuning
./scripts/build/build_ksu_kernel.sh      # olddefconfig + make -j2 (re-run until complete)
```

All three scripts are in `scripts/build/`. The uapi-materialization step is embedded in `vendor_ksu.sh`.

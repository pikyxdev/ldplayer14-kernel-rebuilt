# scripts — the full analysis + build pipeline

Everything the project ran, in pipeline order. **Note:** the scripts carry absolute paths from the analysis sandbox (`/home/z/my-project/...`, `ELF = .../vmlinux_kallsyms.elf`) — adjust the path constants to your layout when re-running.

```
scripts/
├── extract/   image → artifacts
│   ├── extract_0img.py      0.img (ext2 boot partition) out of system.vdi + full file manifest
│   ├── ext2_extract.py      userspace ext2 (rev 0/1) reader: dirs, symlinks, indirect blocks
│   ├── debug_ext2.py        standalone ext2 sanity/debug parser (same format)
│   ├── cpio_extract.py      robust cpio 'newc' extractor (hardlinks, LOOSE resync mode for
│   │                       concatenated kernel initramfs archives)
│   └── extract_vmlinux.py   vmlinux ELF out of an x86 bzImage (LZ4/gzip/xz/lzma/bz2/zstd)
├── binre/     binary RE against the recovered vmlinux + ksud
│   ├── dump_dispatch_table.py   KSU syscall-dispatch table (slot 134 'uselib', 105 ni-slots)
│   ├── dump_supercall.py       the 24-entry supercall ioctl table {cmd, name, handler, perm}
│   ├── ksud_scan.py            ksud syscall usage + protocol string xrefs (Rust PIE x86-64)
│   ├── xref2.py / xref_hooks.py / find_refs.py   call/rip-relative xref scanners (capstone)
│   └── ld_delta_*.py           the ld/kcfg delta: inventory (sizes+callers), disasm dumps,
│                               strings/data decoding, data-symbol xrefs
├── build/     the ACK vendoring build
│   ├── vendor_ksu.sh         vendor upstream KernelSU v3.3.1 in-tree + 32680-5 marker
│   ├── configure_ksu_kernel.sh  x86_64_defconfig + the deliberate KSU/PREEMPT/KPROBES tuning
│   ├── build_ksu_kernel.sh   olddefconfig + make -j (re-run until complete)
│   └── gen_ld_hooks_patch.sh regenerate + round-trip-verify patches/ld-kcfg-hooks-for-ack-5.15.patch
├── ports/     the SuSFS v3.3.1 port
│   ├── port_susfs_v331.sh           phase 1: restore variant-contaminated files, apply curated susfs deltas
│   └── port_susfs_v331_compat.sh     phase 2: the ABI-safe compat layer (shims + renames)
└── repack/
    └── repack_pipeline.sh   VDI → 0.img → ext2 → swap kernel → repack → splice (docs/08)
```

## Prerequisites

- Python 3 + `capstone` (binre/ xref scanners) — `pip install capstone`
- The `ext4` python module (extract_0img) or e2fsprogs `debugfs`/`mke2fs` (repack)
- The recovered `vmlinux_kallsyms.elf` next to the scripts' `ELF=` constants (99,296 symbols; see [docs/02](../docs/02-kernel-identity.md))
- For build/: the ACK android14-5.15 tarball + the deb-extracted toolchain prefix (see [docs/06 §3](../docs/06-ack-vendoring-build.md): bison 3.8.2, flex 2.6.4, bc 1.07.1, elfutils 0.188 headers + static libelf)

## Order of use (the way the project ran it)

extract/ → binre/ (against the recovered ELF + ksud) → build/vendor_ksu.sh + build/configure + build/build (KSU-only image) → ports/ + patches (susfs image) → build/gen_ld_hooks_patch.sh + patches (lddelta image) → repack/repack_pipeline.sh onto a **copy** of the instance system.vdi.

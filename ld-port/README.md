# ld-port — the reconstructed LDPlayer kernel additions

Function-level reconstruction of LDPlayer 14's private kernel delta — the in-kernel **kcfg** per-app config/spoofing subsystem and the **ld_*** helpers — reverse-engineered from the shipped `5.15.178+` vmlinux (shipped addresses cited in each file header). These are the exact sources that `patches/ld-kcfg-hooks-for-ack-5.15.patch` adds to the ACK tree, and that produced the **40/40 delta-symbol parity** result (see [docs/05](../docs/05-ld-kcfg-delta-port.md)).

## Files

- `ld_kcfg.c` — the kcfg subsystem (tree path `fs/ld_kcfg.c`): registry (14 lists), blob parser (header CRC32 poly 0xEDB88320 + version **231127** + 14 phases, strings XOR-encrypted with `@^%$#*()`), `kcfg_free_bin`, `set_kcfg_switch`, `kcfg_check_pkg`, all 14 `kcfg_get*Info` getters, `g_dec_key` / `g_kcfg_switch` / `g_kcfg_jkchess_ios_switch`.
- `ld_file.c` — ld uid helpers (`fs/ld_file.c`): the uid→package cmdline cache (80 slots × 0x80, LRU stamps, whitelist pinning), `ld_skip_file` su-wall + per-package kcfg hiding, `g_whitelist[9]`.
- `ld_mmworker.c` — the page-cache reclaim governor (`mm/ld_mmworker.c`): `sysctl_multi_user` / `sysctl_disk_ssd`, `cache_limits[4] = {81920, 81920, 65536, 25600}` pages, the 19-entry protected-app list (TikTok/Douyin/Trill, Bilibili, 王者荣耀, YouTube, 番茄/凤凰 readers, com.kylin.read), the async reclaim worker — plus the `ld_try_to_free_*` forks that live in `mm/vmscan.c` in-tree (carried by the hook patch).
- `ld_kcfg.h` — shared declarations + the node struct layouts verified against the shipped image (`PkgInfo` 0x18, `NameInfo`/`ElfInfo`/`WtrInfo` 0x28, `RdrInfo` 0x48).
- `symbols_built_vmlinux.txt` — nm(1) dump of every `ld_*`/`kcfg_*` symbol in the **built** vmlinux (38 entries, incl. `.cold`/`.isra`/`.part` clones and the `__asm__`-labelled dotted names `ld_close_rootype.res` / `ld_get_cache_limit.cache_limits` — dotted function-static names are a clang-ism, gcc needs the explicit label).

## Upstream tree placement

`fs/ld_kcfg.c` + `fs/ld_file.c` → `fs/`; `mm/ld_mmworker.c` → `mm/`; `include/linux/ld_kcfg.h` → `include/linux/`. The hook call sites in the 13 modified upstream files (`fs/namei.c`, `fs/read_write.c`, `fs/open.c`, `fs/stat.c`, `fs/statfs.c`, `fs/proc/task_mmu.c`, `kernel/fork.c`, `kernel/ptrace.c`, `mm/page_alloc.c`, `mm/vmscan.c`, `fs/Kconfig`, `fs/Makefile`, `mm/Makefile`) are carried by the hook patch — this split keeps the reconstructed logic readable while the patch provides the exact call-site placements verified against the shipped binary (every site listed in [docs/05 §1](../docs/05-ld-kcfg-delta-port.md)).

License: GPL-2.0 (reconstructed GPL kernel additions; same terms as the kernel they belong to).

# 05 — The LDPlayer kcfg / ld_* Delta — Full Fingerprint-Parity Port

> **Status: COMPLETE — 40/40 delta symbol names present with exact names, plus initcall-level parity.**
> **Scope:** dossier §7.2 / the ACK build report's one open row ("LDPlayer kcfg/ld_* delta — not ported"), executed completely in the sandbox.
> **Deliverable:** `kernel_rebuilt_ksu_32680-5_lddelta.bzImage` (11,110,848 B, SHA-256 `8307a64db44d40523713eccba6d4e822c04c51df90713af4ab978aa595b9ce87` — not in this repo; see root README) + `ld-port/` sources + `patches/ld-kcfg-hooks-for-ack-5.15.patch`.
> **Reading rules:** every claim below is labeled `[BIN]` (verified against the shipped 5.15.178+ vmlinux disassembly/data), `[BUILD]` (verified in the built vmlinux), or `[ASSUMPTION]` (inference, flagged). Addresses prefixed `0xffffffff…` are shipped-image addresses; plain offsets are struct/field offsets.

## 1. What the delta is (verified inventory) `[BIN]`

Recovered from the shipped kernel's kallsyms-rebuilt symbol table: **30 functions + 5 data objects**, plus 3 more globals found during this port (`sysctl_multi_user`, `sysctl_disk_ssd`, `g_kcfg_jkchess_ios_switch`) and one initcall. Total distinct symbol names matched: **40/40 `[BUILD]`**. The complete inventory with every verified caller (sizes + direct-call xrefs) is `data/ld_delta_inventory.json`.

| Shipped address | Symbol | Role |
|---|---|---|
| 0xffffffff8109c180 / 0xffffffff8109c1c0 | `ld_get_android_app_uid` / `ld_current_android_uid` | app-uid gate (identical bodies: `t->cred && t->mm && uid > 9999 ? uid : -1`) |
| 0xffffffff811ea460 / 0xffffffff811ea6d0 | `ld_current_android_cmdline_cache` / `ld_update_android_cmdline_cache` | uid→package cache (80 slots × 0x80, LRU stamps, whitelist pinning) |
| 0xffffffff81253800 | `ld_skip_file` | the root-toggle "su-wall" + per-package kcfg hiding |
| 0xffffffff812868c0–0xffffffff812887e0 | `kcfg_init`, `kcfg_free_bin`, `set_kcfg_switch`, `kcfg_check_pkg`, 14 `kcfg_get*Info` | the kcfg subsystem |
| 0xffffffff811db3c0 / 0xffffffff811dce60 | `ld_try_to_free_pages` / `ld_try_to_free_mem_cgroup_pages` | forks of upstream reclaim wrappers with explicit `nr_to_reclaim`/priority |
| 0xffffffff811ea460–0xffffffff811eb0e0 | `ld_current_file_cache_pages`, `ld_get_cache_limit`, `ld_skip_free_cache`, `ld_async_reclaim`, `ld_reclaim_worker` | mm governor (`mm/ld_mmworker.c`) |
| data: 0xffffffff823404e0 / 0xffffffff82344988 / …990 / …991 | `g_whitelist[9]`, `g_dec_key[8]`, `g_kcfg_switch`(=1), `g_kcfg_jkchess_ios_switch`(=1) | data objects |
| data: 0xffffffff8293ef50 / 0xffffffff8293e70c / 0xffffffff8293bc78 / 0xffffffff82067920 | `ld_close_rootype.res`, `kcfg_lock`, `ld_reclaim_ctx`, `ld_get_cache_limit.cache_limits` | statics |
| init | `__initcall__kmod_ld_mmworker__362_179_ld_reclaim_initcall7` | late-initcall enabling the governor (sets `ctx.enabled=1`, INIT_WORK) |

Hook call sites recovered by scanning the shipped `.text` for direct calls/rip-relative references to every delta symbol (`[BIN]`):

| Shipped call site | Hook |
|---|---|
| `path_lookupat+0x124`, `path_openat+0xafb`, `path_parentat+0x74` | `ld_skip_file` → `-ENOENT` |
| `do_unlinkat+0x3d4` | `ld_update_android_cmdline_cache` (app-identity signal) |
| `kernel_clone+0x188` | `ld_current_android_uid` + OOM-score write |
| `ptrace_traceme+0x17/+0xbc` | uid gate → `-EACCES` for apps |
| `do_sys_openat2+0x98/+0xff/+0x119/+0x12b` | HOpenInfo hide + libc redirect |
| `do_faccessat+0x145…+0x47c` | FaccessatInfo hide + magic names |
| `ksys_read+0x12f…+0x498` | `kcfg_getElfInfo` / `getRdrInfo` / `check_pkg` / cmdline cache |
| `ksys_write+0x161/+0x278` | **`kcfg_init` (blob install)** + WtrInfo write-block |
| `vfs_statx+0xa9…+0x2a2` | FstatatInfo hide, StatInfo fake-kstat, `kcfg_on/off` magic |
| `user_statfs+0x67/+0x20f` | StatfsInfo hide |
| `show_map_vma+0x99` | HMapsInfo hide (VMA line suppression) |
| `prepare_alloc_pages+0x87/+0x8f/+0x99` | mm governor queue |

## 2. Reconstructed semantics (all `[BIN]`, ported by name `[BUILD]`)

### 2.1 kcfg blob delivery — the `ksys_write` hook
A **full write** (`ret == count`, `ret > 0`) to any path ending in **`/kcfg_bin_231127`** (checked as `p[len-16]=='/'` + 15-char suffix compare), one-shot (static `ksys_write.has_kcfg_init`), under `kcfg_lock`, `kmalloc(GFP_KERNEL)` → `copy_from_user` → **`kcfg_init(buf, count)`**. Error prints: `"kcfg write kmalloc failed!!\n"`, `"kcfg write copy_from_user failed!!\n"`.

### 2.2 Blob format (`kcfg_init`) — version **231127**
Header: `u32 header_crc` (bitwise CRC32 poly 0xEDB88320, init 0xFFFFFFFF, final complement, over `blob[4..len)`); `u32 version` (== 231127 / 0x386d7); then **14 `(u32 offset, u32 count)` phase pairs** feeding the 14 registry lists in order: **pkg, name, path, spec, elf, wtr, rdr, maps, hmaps, stat, hopen, fstatat, statfs, faccessat**. Registry = `kmalloc(0x70)`, published only after full parse; on any failure: `kcfg_free_bin(reg)` + `kfree`.

Phase entry formats (all strings XOR-encrypted with `g_dec_key[i&7]`, `g_dec_key` = ASCII **`@^%$#*()`** recovered from shipped .data; node strings point into the retained blob):
- **pkg**: `{u32 id; u32 name_len; name (XOR); u8 pad}` — node `PkgInfo{0x18}`.
- **name/path/spec**: `{u32 len; key (XOR); u8 pad; s8 flag; u32 n_ids; int ids[n]}` — node `NameInfo{0x28}` with flag@0x10, count@0x14, ids@0x18.
- **elf**: `{u32 n_triggers; int triggers[n]; u32 n_pkgs; int pkg_ids[m]}` (no key, no XOR) — node `ElfInfo{0x28}`.
- **wtr / maps / hmaps / stat / hopen / fstatat / statfs / faccessat**: `{u32 len; key (XOR); u8 pad; u32 n_ids; int ids[n]}` (no flag byte) — node `WtrInfo{0x28}`.
- **rdr**: `{u32 path_len; path (XOR); u8 pad; u32 sig_len; sig[]; u32 repl_len; repl[]; u32 n_ids; int ids[n]}` — node `RdrInfo{0x48}`.

Type-name strings recovered from the parse-error printfs (`"kcfg kmalloc %s failed!!\n"`): the original structs are literally named `PkgInfo`, `NameInfo`, `PathInfo`, `SpecInfo`, `ElfInfo`, `WtrInfo`, `RdrInfo`, `MapsInfo`, `HMapsInfo`, `StatInfo`, `HOpenInfo`, `FstatatInfo`, `StatfsInfo`, `FaccessatInfo` — the port uses the same names.

### 2.3 App identity: the uid→package cache
`do_unlinkat` watches for unlink of **`/mnt/expand/data/<app_uid>/<package>`** (5-slash pre-filter, `strlen ≤ 0x9f`, `sscanf("/mnt/expand/data/%u/%s")`, uid ∈ [10000, 19999], package must contain `'.'`), then `ld_update_android_cmdline_cache(uid, pkg, whitelisted)` where whitelisted = exact `strcmp` against the 9-entry `g_whitelist`. The cache: 80 slots × 0x80 (`{int uid; int stamp; char cmd[120]}`), spinlock + monotonically increasing `total` stamp, 2³¹-wrap compaction (evicts `stamp != -1`), LRU-min-stamp victim scan, whitelist entries pinned (`stamp == -1`). `ld_current_android_cmdline_cache(buf, len)` answers "what package is current?" — the gate used by every kcfg hook. Only non-app processes (ldinit) may update the cache.

`g_whitelist[9]` (exact, shipped .rodata): `com.android.ld.appstore`, `com.ldmnq.launcher`, `com.android.flysilkworm`, `com.cyanogenmod.filemanager`, `com.android.` (prefix entry), `android.ext.services`, `android.process.` (prefix entry), `com.moaigames.ti`, `com.moaigames.tworld`.

### 2.4 `ld_skip_file` — the root-toggle wall
State machine (shipped as function-static `res` inside an inlined-away `ld_close_rootype()`, hence kallsyms `ld_close_rootype.res`): unlink path **`/mnt/expand/no_su`** (root OFF) latches state 1; **`/mnt/expand/has_su`** (root ON) latches 2; only non-app processes latch it, under its lock. In state 1, any name ending in **`su`** (3rd-from-last byte `/`) is hidden (`-ENOENT` from path_lookupat/path_parentat; `ERR_PTR(-ENOENT)` from path_openat) — except when the resolved path equals `/system/bin/su` AND `/system/xbin/su` (a dead guard in the shipped code — never taken). Then the per-package kcfg paths (apps only, gated by the `/data/` + 7-marker table: `g_whitelist[0..2]`, `com.google.android.`, `LDAppStore`, `ldAppStore`, `com.android.googleinstaller`):

1. `NameInfo` — hide by **basename** (strcmp)
2. `PathInfo` — hide by **d_path prefix** (strncmp, len@node+0; only for names containing `./` or `/.`)
3. `SpecInfo` — hide by **full name** (strcmp)

Each rule node: `flag@0x10` (0 = hide for everyone in the group, else hide only in **sub-threads** — `task_pid_nr(TGID) != task_pid_nr(PID)`), `count@0x14`, `ids@0x18`; whitelisted packages are never hidden.

### 2.5 Per-syscall spoofing hooks (all gated by `g_kcfg_switch` + `kcfg_check_pkg`)
- **read (ksys_read)**: read_iter-only regular files with `count ≤ 0x1000` are read into a kernel buffer; `kcfg_getElfInfo(bytes_read)` (trigger = the byte count) + ELF magic + `e_machine ∈ {3, 0x3e}` + package match + path under **`/system/`** ending **`.so`** + sub-thread ⇒ **rewrite `e_machine`: EM_386→EM_ARM (0x28), EM_X86_64→EM_AARCH64 (0xb7)** — the ELF counterpart of ldinit's fake ARM cpuinfo (native-bridge spoofing). Then `kcfg_getRdrInfo(buf, n)` (content-signature match) + package + `strstr(path, node->path)` ⇒ **`memcpy` replacement bytes over the read** (whole-file content spoofing).
- **write (ksys_write)**: 52-byte write with x86 ELF `e_machine` header to a `WtrInfo`-listed path for a listed package ⇒ **`-EFAULT`** (anti-tamper for the ARM-spoofed libs). Plus the §2.1 blob install.
- **stat (vfs_statx)**: `FstatatInfo` path match ⇒ `-ENOENT` (hide). On ENOENT of nonexistent files, `StatInfo` name match (jkchess-gated: `g_kcfg_jkchess_ios_switch` widens the `com.tencent.jkchess` bcmp to all packages) ⇒ **fabricate a `struct kstat` via 0x90-byte rodata template memcpy** (fake files — template bytes preserved verbatim). Magic names: **`stat kcfg_on` / `stat kcfg_off`** toggle `g_kcfg_switch`.
- **statfs (user_statfs)**: `StatfsInfo` ⇒ `-ENOENT` (hide whole filesystems, e.g. vbox shares).
- **/proc/pid/maps (show_map_vma)**: `HMapsInfo` **strstr** match on the d_path of a mapped file ⇒ skip the VMA line entirely (hide mapped libraries).
- **open (do_sys_openat2)**: `HOpenInfo` ⇒ `-ENOENT` for `O_PATH` probes; plus a redirect: `com.square_enix.android_googleplay.dqtactj`/`dqtactn` (DQ Tact, 43-byte exact names) opening **`/system/lib64/arm64/nb/libc.so`** with flags == 0x8000 (ARM32 `O_LARGEFILE` on x86-64) is redirected to the real **`/system/lib64/libc.so`** (`getname_kernel`).
- **access (do_faccessat)**: `FaccessatInfo` ⇒ `-ENOENT`. Magic names on ENOENT: **`/init.vbox86.rc`** visible (=0) only to **`com.tencent.letsgo`** (19-byte exact); **`jkchessiostrue` / `jkchessiosfalse`** set/clear `g_kcfg_jkchess_ios_switch` (per-game iOS-mode spoofing).
- **ptrace (ptrace_traceme)**: apps get **`-EACCES`** unless the cmdline starts with **`com.nexon`** or equals **`com.gamehi.suddenAttack`** (24-byte exact) — anti-cheat/anti-debug.
- **clone (kernel_clone)**: when current is an app (uid 10000-19999) and `p->mm->owner`'s tgid ≠ 1 ⇒ **`p->signal->oom_score_adj = 1000`** — app-forked children are biased "OOM-kill first". The shipped store `*(u16*)(*(task+0x7f0)+0x3fa) = 1000` was **resolved by struct-layout calibration**: `+0x7f0` = `task->signal`, `+0x3fa` = `signal_struct.oom_score_adj` (a `short`, scale ±1000; our build's probe: `oom_score_adj` at signal_struct+0x3f2, their +8 shift consistent with one extra field); the chain `*(task+0x5c0)`→`+0x5c0` = `p->mm`→`mm->owner` (our `mm_struct.owner` = **0x3a8**, theirs 0x5c0 — their mm_struct carries ~0x218 more fields; ported by name).

### 2.6 mm reclaim governor (`mm/ld_mmworker.c`)
`prepare_alloc_pages`: when `(gfp & __GFP_RECLAIM) == __GFP_RECLAIM` and `ld_current_file_cache_pages() > ld_get_cache_limit()` and `!ld_skip_free_cache()` ⇒ `ld_async_reclaim(gfp)` (one-shot via `cmpxchg` on `ctx.busy`, pins the allocator task's memcg with a css refcount, queues on system_wq). Worker: `target = max(32, pages - limit)`; memcg-first `ld_try_to_free_mem_cgroup_pages(memcg, target, gfp, 4)`, then global `ld_try_to_free_pages(zonelist, 9, GFP_KERNEL, NULL, target - freed)`. `ld_get_cache_limit()` indexes `cache_limits[2*multi_user + disk_ssd]` = `{81920, 81920, 65536, 25600}` pages. `ld_skip_free_cache()` — 900-jiffy rate limit + the **19-entry protected-app list** (recovered verbatim: TikTok/Douyin/Trill variants, Bilibili, 王者荣耀 (`com.tencent.tmgp.sgame`), YouTube, 番茄/凤凰 readers, com.kylin.read). `ld_current_file_cache_pages()` = `max(0,NR_FILE_PAGES) - max(0,NR_SHMEM)` (shipped indexes `vm_node_stat[19]`/`[23]`; their tree evidently carries 8 LDPlayer-added node-stat items before `NR_FILE_PAGES` — ported **by name**; flagged as the one `[ASSUMPTION]` in the data path). Initcall parity: `late_initcall(ld_reclaim_initcall)` → built `__initcall__kmod_ld_mmworker__378_213_ld_reclaim_initcall7` matches the shipped pattern (`__362_179_…_initcall7`).

## 3. Fingerprint-parity verification `[BUILD]`

```
LDPlayer delta names checked : 40   (36 from the first inventory + 4 found in this pass)
present with EXACT name      : 40   (incl. ld_close_rootype.res & ld_get_cache_limit.cache_limits
                                       via __asm__ labels — dotted names are a clang-ism, gcc needs the label)
missing                      : 0
```

- KSU banner `KernelSU: welcome to KernelSU version 32680-5, package name me.weishu.kernelsu`: 1 occurrence (unchanged).
- Magic strings all present once in the built vmlinux: `kcfg_bin_231127`, `/mnt/expand/data/%u/%s`, `@^%$#*()`, `/system/lib64/arm64/nb/libc.so`, `jkchessiostrue`, `kcfg_on`, `com.tencent.letsgo`, `com.gamehi.suddenAttack`, all 9 `g_whitelist` entries, `"mm/ld_mmworker"`.
- Full symbol dump: [ld-port/symbols_built_vmlinux.txt](../ld-port/symbols_built_vmlinux.txt).

## 4. Honest deviations (documented, not hidden)

1. **Compiler**: gcc 14.2 (no clang in sandbox) — code layout/sizes differ from the shipped clang 17 PGO build; static locals are numbered by gcc (`res.0`), so the two dotted shipped names are reproduced with `__asm__` labels.
2. **Base**: ACK android14-5.15-lts @ 5.15.226 (shipped: 5.15.178; the +archive snapshot cannot merge stable releases — unchanged caveat from the prior build).
3. **vm_node_stat indices `[ASSUMPTION]`**: ported as `NR_FILE_PAGES - NR_SHMEM` by name; the shipped build's raw indices 19/23 imply 8 LDPlayer-added node-stat items in their tree (irrecoverable from the binary alone).
4. **Bug-fixes of shipped quirks** (behavior-preserving, noted): the shipped path_openat hide leaked the struct file on `-ENOENT` (ported with proper `fput`); the shipped `kcfg_init` error path leaked the 0x70 registry (ported with proper free); an OOB read on `p[len-16]` for short paths is guarded (`plen >= 16`).
5. **Unresolved shipped guards**: the inlined `ld_async_reclaim` guard in `prepare_alloc_pages` also tested `~gfp & 0x1c24ca`, thread-flag bit 20 and a task byte@+0x2d — could not be mapped to named fields with certainty; the port keeps the essential gates (reclaim-bits, pages>limit, app-protection) and drops those three bits.
6. **`sysctl_multi_user` / `sysctl_disk_ssd`**: plain globals (BSS/`disk_ssd=1`); whether they are real sysctls in the shipped tree (proc handlers) is not determinable from the binary — ported as globals with the same names and defaults.

## 5. Reproduction

Same toolchain environment as the ACK build (`configs/`, `docs/06-ack-vendoring-build.md`), then: `make olddefconfig` (with `CONFIG_MEMCG=y CONFIG_LDKCFG=y` added), `make -j2 HOSTLDFLAGS="-lz -lzstd"`. Files added: `fs/ld_kcfg.c`, `fs/ld_file.c`, `mm/ld_mmworker.c`, `include/linux/ld_kcfg.h` (all in `ld-port/`); hooks applied by `patches/ld-kcfg-hooks-for-ack-5.15.patch` to `fs/namei.c`, `fs/read_write.c`, `fs/open.c`, `fs/stat.c`, `fs/statfs.c`, `fs/proc/task_mmu.c`, `kernel/fork.c`, `kernel/ptrace.c`, `mm/page_alloc.c`, `mm/vmscan.c` (+ fs/Kconfig, fs/Makefile, include/linux/ld_kcfg.h). Total: 11 build passes (final: #11). Struct-offset calibration was performed with a one-off `offsetof()` probe compiled with the kernel's exact flags. The patch is generated by `scripts/build/gen_ld_hooks_patch.sh`.

#!/usr/bin/env python3
"""Dump disassembly of all LDPlayer delta functions + caller contexts to files."""
import subprocess, os

ELF = "/home/z/my-project/download/ldplayer_boot_analysis/vmlinux_kallsyms.elf"
OUT = "/home/z/my-project/work/bin_re/disasm"
os.makedirs(OUT, exist_ok=True)

# (name, start, size)
fns = [
    ("ld_get_android_app_uid",      0xffffffff8109c180, 0x40),
    ("ld_current_android_uid",      0xffffffff8109c1c0, 0x40),
    ("ld_try_to_free_pages",        0xffffffff811db3c0, 0x230),
    ("ld_try_to_free_mem_cgroup_pages", 0xffffffff811dce60, 0x230),
    ("ld_current_android_cmdline_cache", 0xffffffff811ea460, 0x270),
    ("ld_update_android_cmdline_cache",  0xffffffff811ea6d0, 0x2c0),
    ("ld_skip_free_cache",          0xffffffff811ead90, 0xe0),
    ("ld_get_cache_limit",          0xffffffff811eae70, 0x30),
    ("ld_current_file_cache_pages", 0xffffffff811eaea0, 0x30),
    ("ld_async_reclaim",            0xffffffff811eaed0, 0xc0),
    ("ld_reclaim_worker",            0xffffffff811eaf90, 0x110),
    ("ld_skip_file",                0xffffffff81253800, 0x530),
    ("kcfg_init",                   0xffffffff812868c0, 0x17a0),
    ("kcfg_free_bin",               0xffffffff81288060, 0x1e0),
    ("set_kcfg_switch",             0xffffffff81288240, 0x10),
    ("kcfg_getPkgInfo",             0xffffffff81288250, 0x30),
    ("kcfg_getNameInfo",            0xffffffff81288280, 0x60),
    ("kcfg_getPathInfo",            0xffffffff812882e0, 0x60),
    ("kcfg_getSpecInfo",            0xffffffff81288340, 0x60),
    ("kcfg_getElfInfo",             0xffffffff812883a0, 0x60),
    ("kcfg_getWtrInfo",             0xffffffff81288400, 0x60),
    ("kcfg_getRdrInfo",             0xffffffff81288460, 0x60),
    ("kcfg_getMapsInfo",            0xffffffff812884c0, 0x60),
    ("kcfg_getHMapsInfo",           0xffffffff81288520, 0x60),
    ("kcfg_getStatInfo",            0xffffffff81288580, 0x60),
    ("kcfg_getHOpenInfo",           0xffffffff812885e0, 0x60),
    ("kcfg_getFstatatInfo",         0xffffffff81288640, 0x60),
    ("kcfg_getStatfsInfo",          0xffffffff812886a0, 0x60),
    ("kcfg_getFaccessatInfo",       0xffffffff81288700, 0x60),
    ("kcfg_check_pkg",              0xffffffff81288760, 0x80),
    # caller contexts (windows around hook call sites)
    ("ctx_kernel_clone",            0xffffffff810652f0, 0x200),
    ("ctx_ptrace_traceme",          0xffffffff81075170, 0x300),
    ("ctx_do_sys_openat2",          0xffffffff8123d950, 0x200),
    ("ctx_do_faccessat",            0xffffffff8123e1b0, 0x500),
    ("ctx_ksys_read",               0xffffffff8123fb20, 0x500),
    ("ctx_ksys_write",              0xffffffff81240190, 0x500),
    ("ctx_vfs_statx",               0xffffffff81246f50, 0x400),
    ("ctx_user_statfs",             0xffffffff81281ef0, 0x250),
    ("ctx_show_map_vma",            0xffffffff812c2be0, 0x180),
    ("ctx_do_unlinkat",             0xffffffff81251140, 0x400),
    ("ctx_path_lookupat",           0xffffffff8124db70, 0x160),
    ("ctx_path_openat_tail",        0xffffffff8124fa10, 0x140),
    ("ctx_path_parentat",           0xffffffff812558d0, 0x120),
    ("ctx_prepare_alloc_pages",     0xffffffff8121a5d0, 0x140),
]

for name, start, size in fns:
    out = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", "-M", "att",
         f"--start-address={hex(start)}", f"--stop-address={hex(start+size)}", ELF],
        capture_output=True, text=True)
    path = f"{OUT}/{name}.asm"
    with open(path, "w") as f:
        f.write(out.stdout)
    nlines = out.stdout.count("\n")
    print(f"{name:<34} {hex(start)} +{size:#x} -> {nlines} lines")

#!/usr/bin/env python3
"""Dump the LDPlayer KSU-fork syscall dispatch table from the recovered kallsyms ELF.

Table found at 0xffffffff82960dc0 in ksu_syscall_dispatcher:
    mov -0x7d69f240(,%rax,8),%rax  ; disp32 0x82960dc0 sign-extended
    cmp $0x1c0,%eax               ; cmd <= 448
    jmp *%rax                      ; tail-jump handler(pt_regs)
"""
import struct, subprocess, bisect

ELF = "/home/z/my-project/work/vmlinux_kallsyms.elf"
TABLE_VA = 0xFFFFFFFF82960DC0
N = 449  # 0..0x1c0 inclusive

data = open(ELF, "rb").read()

# ---- program headers -> vaddr mapping ----
e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
e_phnum = struct.unpack_from("<H", data, 0x38)[0]
segs = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", data, off)
    if p_type == 1:  # PT_LOAD
        segs.append((p_vaddr, p_vaddr + p_filesz, p_offset, p_flags))
segs.sort()

def va_to_off(va):
    for v0, v1, o, fl in segs:
        if v0 <= va < v1:
            return o + (va - v0)
    return None

# ---- read kallsyms-style symbols via readelf (simpler: nm) ----
out = subprocess.run(["nm", "-n", ELF], capture_output=True, text=True).stdout
syms = []  # (addr, name)
for line in out.splitlines():
    parts = line.split(" ", 2)
    if len(parts) == 3 and parts[0].strip():
        try:
            syms.append((int(parts[0], 16), parts[2].strip()))
        except ValueError:
            pass
addrs = [a for a, _ in syms]

def sym_for(va):
    i = bisect.bisect_right(addrs, va) - 1
    if i < 0:
        return "?"
    a, n = syms[i]
    if va == a:
        return n
    return f"{n}+0x{va-a:x}"

print("PT_LOAD segs: " + ", ".join(f"{v0:#x}-{v1:#x} {'R' if fl&4 else ''}{'W' if fl&2 else ''}{'X' if fl&1 else ''}" for v0, v1, o, fl in segs))
off = va_to_off(TABLE_VA)
print(f"dispatch table @ {TABLE_VA:#x} (file off {off:#x}), {N} entries")
print()

# section info for the table location
out2 = subprocess.run(["readelf", "-SW", ELF], capture_output=True, text=True).stdout
for line in out2.splitlines():
    if "PROGBITS" in line or "NOBITS" in line:
        pass  # just for orientation; not printed

nonzero = 0
entries = []
for i in range(N):
    va = TABLE_VA + i * 8
    o = va_to_off(va)
    if o is None:
        entries.append((i, None, "UNMAPPED"))
        continue
    val = struct.unpack_from("<Q", data, o)[0]
    if val:
        nonzero += 1
        entries.append((i, val, sym_for(val)))
    else:
        entries.append((i, 0, ""))

print(f"non-null entries: {nonzero}")
print()
prev_sym = None
for i, val, s in entries:
    if val is None:
        print(f"cmd {i:#06x}  {s}")
    elif val:
        tag = "" if s == prev_sym else ""
        print(f"cmd {i:#06x} -> {val:#018x}  {s}")
        prev_sym = s

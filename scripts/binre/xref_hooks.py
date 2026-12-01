#!/usr/bin/env python3
"""Scan vmlinux for direct call/jmp (rel32) targets = given functions, and
RIP-relative lea refs. Then disassemble around each caller to find constants."""
import struct, subprocess, bisect, re

ELF = "/home/z/my-project/work/vmlinux_kallsyms.elf"
data = open(ELF, "rb").read()

e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
e_phnum = struct.unpack_from("<H", data, 0x38)[0]
segs = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    t, fl, o, v, p, fs, ms, al = struct.unpack_from("<IIQQQQQQ", data, off)
    if t == 1:
        segs.append((v, v + fs, o))
segs.sort()

def va2off(va):
    for v0, v1, o in segs:
        if v0 <= va < v1:
            return o + (va - v0)
    return None

def off2va(off):
    for v0, v1, o in segs:
        if o <= off < o + (v1 - v0):
            return v0 + (off - o)
    return None

out = subprocess.run(["nm", "-n", ELF], capture_output=True, text=True).stdout
syms = []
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
    return n if va == a else f"{n}+0x{va-a:x}"

def scan_rel_calls(targets):
    """find e8/e9 rel32 whose target is in targets; also lea rip-rel referencing targets (for fn ptrs)."""
    hits = []
    for v0, v1, o in segs:
        if v0 < 0x8000000000000000:
            continue
        blob = data[o:o + (v1 - v0)]
        n = len(blob)
        i = 0
        while i < n - 5:
            op = blob[i]
            if op in (0xE8, 0xE9):  # call/jmp rel32
                rel = struct.unpack_from("<i", blob, i + 1)[0]
                tgt = v0 + i + 5 + rel
                if tgt in targets:
                    hits.append((v0 + i, tgt, "call" if op == 0xE8 else "jmp"))
                i += 1
            else:
                # rip-relative lea: 48 8d 0d/15/05/... disp32
                if op == 0x48 and blob[i+1] == 0x8D and (blob[i+2] & 0xC7) == 0x05:
                    rel = struct.unpack_from("<i", blob, i + 3)[0]
                    tgt = v0 + i + 7 + rel
                    if tgt in targets:
                        hits.append((v0 + i, tgt, "lea"))
                        i += 7
                        continue
                i += 1
    return hits

TARGETS = {
    "ksu_register_syscall_hook": 0xFFFFFFFF8170DA20,
    "ksu_register_feature_handler": 0xFFFFFFFF8282D490,
}

for name, tva in TARGETS.items():
    print(f"=== refs to {name} ===")
    for va, tgt, kind in sorted(scan_rel_calls({tva})):
        print(f"  {va:#x} ({sym_for(va)}) [{kind}]")
    print()

# Also: find data (handler structs) — search for imm64 of the hook handlers to see cmd registration data
# and dump ksu_syscall_hook_init
print("=== disasm ksu_syscall_hook_init (0xffffffff8282d210) ===")
o = va2off(0xFFFFFFFF8282D210)
blob = data[o:o+0x170]
# quick-and-dirty capstone
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for insn in md.disasm(blob, 0xFFFFFFFF8282D210):
        print(f"  {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
except ImportError:
    print("no capstone")

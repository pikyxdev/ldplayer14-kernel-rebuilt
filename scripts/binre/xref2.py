#!/usr/bin/env python3
"""Capstone-based xref + decompiler-ish scan for the LDPlayer KSU fork."""
import struct, subprocess, bisect
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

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

def va2off(va):
    for v0, v1, o in segs:
        if v0 <= va < v1:
            return o + (va - v0)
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
    return n if va == a else (f"{n}+0x{va-a:x}" if va else "?")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def func_range(va):
    """symbol extent: next symbol minus 1"""
    i = bisect.bisect_right(addrs, va) - 1
    if i < 0 or syms[i][0] != va:
        return None
    if i + 1 < len(syms):
        return (syms[i][0], syms[i+1][0])
    return (syms[i][0], syms[i][0] + 0x400)

def find_callers(target):
    """scan kernel .text + .init.text for direct calls/jmps to target"""
    hits = []
    for v0, v1, o in segs:
        if not (0xffffffff81000000 <= v0 < 0xffffffff82900000):
            continue
        blob = data[o:o + (v1 - v0)]
        for insn in md.disasm(blob, v0):
            if insn.mnemonic in ("call", "jmp") and len(insn.operands) == 1 and insn.operands[0].type == 2:
                if insn.operands[0].imm == target:
                    hits.append((insn.address, insn.mnemonic))
    return hits

if __name__ == "__main__":
    import sys
    for name in sys.argv[1:]:
        # resolve symbol
        tva = None
        for a, n in syms:
            if n == name:
                tva = a
                break
        if tva is None:
            print(f"{name}: not found")
            continue
        print(f"=== callers of {name} ({tva:#x}) ===")
        for addr, mn in find_callers(tva):
            print(f"  {addr:#x} {sym_for(addr)} [{mn}]")
        print()

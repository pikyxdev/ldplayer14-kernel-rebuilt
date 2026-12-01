#!/usr/bin/env python3
"""Find all code references (RIP-relative disp32 or movabs imm64) to target VAs
in the recovered vmlinux, and dump the strings at given VAs."""
import struct, subprocess, bisect, sys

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

# x86 executable segment(s): kernel .text region ~ ffffffff81000000-ffffffff81c01dd9 (+ init text 828xxxxx)
TEXT_SEGS = [(0xffffffff81000000, 0xffffffff81c01dd9), (0xffffffff8283b000, 0xffffffff828cd558)]

def find_refs(target):
    """find disp32 (RIP-relative, any position) and imm64 references to target VA."""
    hits = []
    tb = struct.pack("<I", target & 0xFFFFFFFF)
    t8 = struct.pack("<Q", target)
    for v0, v1, o in segs:
        if v0 < 0x8000000000000000:
            continue  # skip non-kernel segment
        # disp32 / imm32
        start = 0
        blob = data[o:o + (v1 - v0)]
        while True:
            i = blob.find(tb, start)
            if i < 0:
                break
            hits.append(("disp32/imm32", v0 + i))
            start = i + 1
        # imm64
        start = 0
        while True:
            i = blob.find(t8, start)
            if i < 0:
                break
            hits.append(("imm64", v0 + i))
            start = i + 1
    return hits

def cstr(va, maxlen=160):
    o = va2off(va)
    if o is None:
        return None
    e = data.find(b"\0", o, o + maxlen)
    if e < 0:
        e = o + maxlen
    s = data[o:e]
    return s.decode("utf-8", "replace") if s else ""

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

TARGETS = {
    "ksu_dispatcher_nr": 0xFFFFFFFF8239E7F8,
    "dispatch_table": 0xFFFFFFFF82960DC0,
    "feature_registry": 0xFFFFFFFF82960AA0,
}

for name, tva in TARGETS.items():
    print(f"=== refs to {name} ({tva:#x}) ===")
    for kind, va in find_refs(tva):
        print(f"  {va:#x} ({sym_for(va)})  [{kind}]")
    print()

print("=== strings ===")
for va in [0xffffffff81fbd7bc, 0xffffffff82058918, 0xffffffff8200431f, 0xffffffff8203ea84,
           0xffffffff81fc9411, 0xffffffff81fe33d2, 0xffffffff81fe88f3, 0xffffffff81fe88f3]:
    print(f"{va:#x}: {cstr(va)!r}")

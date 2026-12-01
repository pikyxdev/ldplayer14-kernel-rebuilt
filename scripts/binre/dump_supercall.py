#!/usr/bin/env python3
"""Decode the LDPlayer-KSU supercall ioctl protocol:
- entry table at 0xffffffff8211ba18: 23 entries x 40 bytes {perm_fn, handler, ...}
- jump tables A (0xffffffff8211b8d8, 13) and B (0xffffffff8211b940, 16)
"""
import struct, subprocess, bisect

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

def rd64(va):
    o = va2off(va)
    return struct.unpack_from("<Q", data, o)[0] if o is not None else None

def rd32(va):
    o = va2off(va)
    return struct.unpack_from("<I", data, o)[0] if o is not None else None

# ---- entry table C ----
C = 0xFFFFFFFF8211BA18
print("=== supercall entry table @ %x (23 entries, 40 bytes each) ===" % C)
for idx in range(0x18):
    base = C + idx * 40
    q = [rd64(base + i * 8) for i in range(5)]
    if all(x is None for x in q):
        print(f"[{idx:#04x}] UNMAPPED"); continue
    perm = sym_for(q[0]) if q[0] else "(none)"
    h = sym_for(q[1]) if q[1] else "(null)"
    print(f"[{idx:#04x}] perm={perm:22s} handler={h:40s} rest={[hex(x) for x in q[2:] if x is not None]}")

# ---- jump tables A and B ----
for name, base, n, off0 in [("A", 0xFFFFFFFF8211B8D8, 13, "cmd=idx+0xc0004b04"),
                            ("B", 0xFFFFFFFF8211B940, 16, "cmd=idx+0x40004b03")]:
    print(f"\n=== jump table {name} @ {base:#x} ({n} entries; {off0}) ===")
    for i in range(n):
        v = rd64(base + i * 8)
        if v is None:
            print(f"  [{i}] unmapped")
            continue
        print(f"  [{i}] -> {v:#x} {sym_for(v)}")

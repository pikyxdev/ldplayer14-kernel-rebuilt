#!/usr/bin/env python3
"""Dump LDPlayer delta data objects (g_whitelist, g_dec_key, cache_limits) from the shipped vmlinux."""
import subprocess, re

ELF = "/home/z/my-project/download/ldplayer_boot_analysis/vmlinux_kallsyms.elf"

out = subprocess.run(["readelf", "-S", "-W", ELF], capture_output=True, text=True).stdout
sections = []
for line in out.splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
    if m and m.group(2) == "PROGBITS":
        name, addr, off, size = m.group(1), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)
        if addr:
            sections.append((name, addr, off, size))

data = open(ELF, "rb").read()

def rd(addr, n):
    for name, saddr, off, size in sections:
        if saddr <= addr < saddr + size:
            fo = off + (addr - saddr)
            return data[fo:fo + n]
    return b""

def rd_str(addr, maxlen=128):
    b = rd(addr, maxlen)
    return b.split(b"\0")[0].decode("utf-8", "replace")

def dump(name, addr, n):
    blob = rd(addr, n)
    print(f"--- {name} @ {hex(addr)} ({n} bytes) ---")
    for i in range(0, len(blob), 16):
        chunk = blob[i:i+16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{addr+i:>12}: {hexs:<48} {asc}")
    return blob

# g_whitelist: 0x48 bytes — try pointer-array interpretation
wl = dump("g_whitelist", 0xffffffff823404e0, 0x48)
print()
ptrs = [int.from_bytes(wl[i:i+8], "little") for i in range(0, len(wl), 8)]
if all(0xffffffff80000000 <= p < 0xffffffff83000000 for p in ptrs if p) and any(p == 0 for p in ptrs):
    print("interprets as pointer array:")
    for i, p in enumerate(ptrs):
        if p == 0:
            print(f"  [{i}] NULL (terminator)")
        else:
            print(f"  [{i}] {hex(p)} -> \"{rd_str(p)}\"")

print()
key = dump("g_dec_key", 0xffffffff82344988, 0x8)
print(f"g_dec_key as hex: {key.hex()}")
print(f"g_dec_key as u64 (LE): {int.from_bytes(key,'little')}")

print()
dump("ld_get_cache_limit.cache_limits", 0xffffffff82067920, 0x60)

# also read the strings around the whitelist entries to see neighborhood
print()
print("--- strings referenced near g_whitelist entries (neighborhood check) ---")
p0 = int.from_bytes(wl[0:8], "little")
if p0:
    blob = rd(p0 - 0x40, 0x180)
    print(blob)

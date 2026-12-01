#!/usr/bin/env python3
"""Decode g_whitelist entries + kcfg-related strings; disassembler helper."""
import subprocess, re, sys

ELF = "/home/z/my-project/download/ldplayer_boot_analysis/vmlinux_kallsyms.elf"

out = subprocess.run(["readelf", "-S", "-W", ELF], capture_output=True, text=True).stdout
sections = []
for line in out.splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
    if m and m.group(2) in ("PROGBITS",):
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

def rd_str(addr, maxlen=160):
    b = rd(addr, maxlen)
    return b.split(b"\0")[0].decode("utf-8", "replace")

wl_blob = rd(0xffffffff823404e0, 0x48)
ptrs = [int.from_bytes(wl_blob[i:i+8], "little") for i in range(0, len(wl_blob), 8)]
print("=== g_whitelist: 9 entries ===")
for i, p in enumerate(ptrs):
    print(f"  [{i}] {hex(p)} -> {rd_str(p)!r}")

# search kcfg-related & ld-related strings in rodata
print()
print("=== kcfg/ld_ strings in .rodata ===")
rodata = [s for s in sections if s[0] == ".rodata"][0]
name, saddr, off, size = rodata
blob = data[off:off + size]
for pat in (b"kcfg", b"ld_"):
    start = 0
    while True:
        i = blob.find(pat, start)
        if i < 0:
            break
        s = blob.rfind(b"\0", max(0, i - 200), i) + 1
        e = blob.find(b"\0", i)
        saddr_str = saddr + s
        txt = blob[s:e].decode("utf-8", "replace")
        if len(txt) < 200 and ("\n" not in txt or "kcfg" in txt):
            print(f"  {hex(saddr_str)}: {txt!r}")
        start = i + 1

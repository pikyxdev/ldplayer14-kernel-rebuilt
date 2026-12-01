#!/usr/bin/env python3
"""Scan whole .text for RIP-relative memory references to LDPlayer delta data symbols."""
import subprocess, re, bisect

ELF = "/home/z/my-project/download/ldplayer_boot_analysis/vmlinux_kallsyms.elf"

nm = subprocess.run(["nm", "-n", ELF], capture_output=True, text=True).stdout
syms = []
for line in nm.splitlines():
    m = re.match(r"([0-9a-f]+) [a-zA-Z] (\S+)", line)
    if m:
        syms.append((int(m.group(1), 16), m.group(2)))
syms.sort()
addrs = [a for a, _ in syms]

def symname(addr):
    i = bisect.bisect_right(addrs, addr) - 1
    if i < 0: return "?"
    a, n = syms[i]
    return n + ("" if a == addr else f"+0x{addr-a:x}")

targets = {
    0xffffffff823404e0: "g_whitelist",
    0xffffffff82344988: "g_dec_key",
    0xffffffff82344990: "g_kcfg_switch",
    0xffffffff82344991: "g_kcfg_jkchess_ios_switch",
    0xffffffff8293ef50: "ld_close_rootype.res (su-state)",
    0xffffffff8293e70c: "kcfg_lock",
    0xffffffff8293e708: "ksys_write.has_kcfg_init",
    0xffffffff82941030: "kcfg registry (kallsyms-mislabeled alloc_fs_context.__key)",
    0xffffffff8293bc78: "ld_reclaim_ctx",
    0xffffffff82067920: "ld_get_cache_limit.cache_limits",
}

out = subprocess.run(["readelf", "-S", "-W", ELF], capture_output=True, text=True).stdout
sections = []
for line in out.splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
    if m and m.group(2) in ("PROGBITS",):
        name, addr, off, size = m.group(1), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)
        if addr:
            sections.append((name, addr, off, size))
data = open(ELF, "rb").read()

# decode instructions cheaply: find 48/4c 8b/89/83/39 ... with modrm 0x05 (rip-rel) requires full decode.
# Simpler: use objdump -d once and regex the "# ffffffffXXXXXXXX <sym>" annotations objdump emits for rip-relative.
print("running objdump -d (whole .text) ...")
dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", ELF], capture_output=True, text=True).stdout
hits = {}
for line in dis.splitlines():
    for addr, label in targets.items():
        # objdump prints "# ffffffff823404e0 <g_whitelist>" style annotations
        m = re.search(r"# ([0-9a-f]+)", line)
        if m:
            a = int(m.group(1), 16)
            if a in targets or (a - 8 <= addr <= a + 8 and abs(a - addr) <= 8):
                pass
    m = re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
    if not m: continue
    ia = int(m.group(1), 16)
    rest = m.group(2)
    ann = re.search(r"#\s+([0-9a-f]+)\s+<([^+>]+)(\+0x[0-9a-f]+)?>", rest)
    if ann:
        a = int(ann.group(1), 16)
        for t, label in targets.items():
            if abs(a - t) <= 8:
                key = label
                hits.setdefault(key, []).append((ia, symname(ia), rest.strip()[:90]))

for label in targets.values():
    lst = hits.get(label, [])
    print(f"=== {label}: {len(lst)} refs ===")
    seen = set()
    for ia, fn, txt in lst:
        if fn not in seen or len(lst) < 14:
            print(f"  {hex(ia)} {fn}: {txt}")
        seen.add(fn)

# dump the 19-byte command string @ 0xffffffff82000c86
def rd(addr, n):
    for name, saddr, off, size in sections:
        if saddr <= addr < saddr + size:
            fo = off + (addr - saddr)
            return data[fo:fo+n]
    return b""
print()
print("19-byte magic cmd string @ 0xffffffff82000c86:", rd(0xffffffff82000c86, 32))
print("rodata around kcfg_off:", rd(0xffffffff82000cb0, 0x30))

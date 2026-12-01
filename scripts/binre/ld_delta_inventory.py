#!/usr/bin/env python3
"""LDPlayer delta inventory: sizes + direct-call xrefs across the whole .text.

Reads the recovered-kallsyms vmlinux, computes for each LDPlayer-delta symbol
(kcfg_*, ld_*, g_whitelist, g_dec_key, ld_close_rootype.res, ld_reclaim_ctx,
ld_get_cache_limit.cache_limits) the size (next symbol in -n order) and every
direct CALL (E8 rel32) referencing it from anywhere in .text/.init.text.
"""
import subprocess, re, sys, bisect, json

ELF = "/home/z/my-project/download/ldplayer_boot_analysis/vmlinux_kallsyms.elf"

# --- symbol table -----------------------------------------------------------
nm = subprocess.run(["nm", "-n", ELF], capture_output=True, text=True).stdout
syms = []  # (addr, name)
for line in nm.splitlines():
    m = re.match(r"([0-9a-f]+) [a-zA-Z] (\S+)", line)
    if m:
        syms.append((int(m.group(1), 16), m.group(2)))
syms.sort()
addrs = [a for a, _ in syms]

def symname(addr):
    i = bisect.bisect_right(addrs, addr) - 1
    if i < 0:
        return "?"
    a, n = syms[i]
    if addr - a > 0x10000:  # too far: not inside a known fn region
        pass
    return n + ("" if a == addr else f"+0x{addr-a:x}")

# --- delta set ---------------------------------------------------------------
delta_pat = re.compile(
    r"^(kcfg_|ld_|set_kcfg_switch$|g_whitelist$|g_dec_key$|ld_close_rootype\.res$|"
    r"ld_reclaim_ctx$|ld_get_cache_limit\.cache_limits$)")
delta = [(a, n) for a, n in syms if delta_pat.match(n)]

# filter out upstream symbols that merely start with ld_ (ld_lex... etc. none expected)
print(f"delta symbols: {len(delta)}")

# --- sections ----------------------------------------------------------------
sections = []
out = subprocess.run(["readelf", "-S", "-W", ELF], capture_output=True, text=True).stdout
for line in out.splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
    if m and m.group(2) == "PROGBITS":
        name, _, addr, off, size = m.group(1), m.group(2), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)
        if addr:
            sections.append((name, addr, off, size))

data = open(ELF, "rb").read()

def read_virt(addr, n):
    for name, saddr, off, size in sections:
        if saddr <= addr < saddr + size:
            fo = off + (addr - saddr)
            return data[fo:fo + n]
    return None

# --- direct call xref scan ---------------------------------------------------
# find callers: E8 rel32 where target == delta fn addr
text_sections = [s for s in sections if s[0] in (".text", ".init.text", ".exit.text")]
target_map = {a: n for a, n in delta if a >= 0xffffffff81000000 and (a < 0xffffffff827e6000 or a >= 0xffffffff828ca540 and a < 0xffffffff828d8000)}
# text region approx: .text 0xffffffff81000000 .., .init.text, .exit.text — just scan all PROGBITS exec regions

xrefs = {n: [] for _, n in delta}
for name, saddr, off, size in text_sections:
    blob = data[off:off + size]
    for i in range(len(blob) - 5):
        if blob[i] == 0xE8:
            rel = int.from_bytes(blob[i+1:i+5], "little", signed=True)
            tgt = saddr + i + 5 + rel
            if tgt in target_map:
                xrefs[target_map[tgt]].append(saddr + i + 5)  # addr AFTER call instr

# annotate callers
result = []
for a, n in delta:
    size = next((na - a for na, _ in syms if na > a), 0)
    callers = sorted(set(xrefs.get(n, [])))
    result.append({
        "addr": hex(a), "name": n, "size": size,
        "callers": [f"{hex(c)} {symname(c)}" for c in callers],
        "n_callers": len(callers),
    })

with open("/home/z/my-project/work/bin_re/ld_delta_inventory.json", "w") as f:
    json.dump(result, f, indent=1)

for r in result:
    print(f"{r['addr']:>18} {r['name']:<40} size=0x{r['size']:<6x} direct-callers={r['n_callers']}")
    for c in r["callers"][:12]:
        print(f"{'':>18} <- {c}")

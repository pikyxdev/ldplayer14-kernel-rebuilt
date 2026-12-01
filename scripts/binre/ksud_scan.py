#!/usr/bin/env python3
"""ksud userspace analysis: find syscall usages (raw syscall instr with consts),
and xrefs to protocol strings. ksud is PIE x86-64 Rust ELF."""
import struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

F = '/home/z/my-project/upload/ksud'
data = open(F, 'rb').read()

e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
e_shentsize = struct.unpack_from('<H', data, 0x3a)[0]
e_shnum = struct.unpack_from('<H', data, 0x3c)[0]
e_shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
secs = []
for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    name, stype, flags, addr, soff, size = struct.unpack_from('<IIQQQQ', data, off)
    secs.append({'name_off': name, 'addr': addr, 'off': soff, 'size': size, 'type': stype})
strtab_off = secs[e_shstrndx]['off']
def secname(s):
    e = data.index(b'\0', strtab_off + s['name_off'])
    return data[strtab_off + s['name_off']:e].decode(errors='replace')
for s in secs: s['name'] = secname(s)
text = next(s for s in secs if s['name'] == '.text')
rodata = next(s for s in secs if s['name'] == '.rodata')

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

code = data[text['off']:text['off'] + text['size']]
base = text['addr']

TARGET_STRINGS = {
    0x34a67: 'could not retrieve kernelsu driver fd',
    0x2409f4: 'claim inherited KernelSU driver fd',
    0x247e85: 'driver install syscall blocked by seccomp (a)',
    0x247ebc: 'driver install syscall blocked by seccomp (b)',
    0x247f1a: 'anon_inode:[ksu_driver]',
    0x2e3fe: 'uapi_version',
}

# pass 1: collect RIP-relative lea to target strings, and syscall instrs with preceding constants
xrefs = {v: [] for v in TARGET_STRINGS}
syscalls = []  # (addr, nr_or_None)

insn_window = []
insns = list(md.disasm(code, base))
print(f'text {base:#x} size {text["size"]:#x}, {len(insns)} insns')

prev_consts = {}  # reg -> const
for idx, insn in enumerate(insns):
    m = insn.mnemonic
    if m == 'lea' and len(insn.operands) == 2:
        dst, src = insn.operands
        if src.type == X86_OP_MEM and src.mem.base == X86_REG_RIP:
            tva = insn.address + insn.size + src.mem.disp
            if tva in TARGET_STRINGS:
                xrefs[tva].append(insn.address)
    # track mov reg, imm (for syscall nr)
    if m == 'mov' and len(insn.operands) == 2 and insn.operands[1].type == 2:
        dst = insn.operands[0]
        if dst.type == 1:  # reg
            try:
                prev_consts[insn.reg_name(dst.reg)] = insn.operands[1].imm
            except Exception:
                pass
    elif m == 'xor':
        pass
    if m == 'syscall':
        nr = None
        # look back a few insns for eax/ral constant
        for j in range(idx - 1, max(0, idx - 12), -1):
            pi = insns[j]
            if pi.mnemonic == 'mov' and len(pi.operands) == 2 and pi.operands[0].type == 1:
                rn = pi.reg_name(pi.operands[0].reg)
                if rn in ('eax', 'rax', 'ax', 'al'):
                    if pi.operands[1].type == 2:
                        nr = pi.operands[1].imm
                    break
            if pi.mnemonic == 'xor' and len(pi.operands) == 2 and pi.reg_name(pi.operands[0].reg) in ('eax','rax','ax','al') and pi.reg_name(pi.operands[1].reg) in ('eax','rax','ax','al'):
                nr = 0
                break
        syscalls.append((insn.address, nr))

print('\n=== string xrefs ===')
for va, lst in xrefs.items():
    print(f'{TARGET_STRINGS[va]!r} @rodata {va:#x}: {[hex(a) for a in lst]}')

print(f'\n=== raw syscall instructions: {len(syscalls)} ===')
from collections import Counter
c = Counter(nr for _, nr in syscalls)
for nr, cnt in sorted(c.items(), key=lambda x: (x[0] is None, x[0] or 0)):
    print(f'  nr={nr}: {cnt}')
print('\nsyscall sites with constant eax (first 40):')
for addr, nr in syscalls:
    if nr is not None and nr != 0:
        print(f'  {addr:#x}: syscall nr={nr} (0x{nr:x})')

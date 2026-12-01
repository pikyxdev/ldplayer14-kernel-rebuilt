# data — recovered symbol tables and the ld-delta inventory

| File | Contents |
|---|---|
| [`ksu_symbols.txt`](ksu_symbols.txt) | all **239 `ksu_*` symbols** recovered from the shipped kernel's kallsyms (nm-style `addr type name`), incl. the `.llvm.<hash>` suffixed PGO clones — the complete catalog of the vendored KernelSU code |
| [`ld_delta_inventory.json`](ld_delta_inventory.json) | the **36-entry ld/kcfg delta inventory** from the shipped vmlinux: per-symbol `{addr, size, callers[]}` with every verified direct-call xref (the raw evidence behind docs/05 §1's hook-site table) |
| [`ldinit_strings.txt`](ldinit_strings.txt) | strings dump of the LDPlayer `ldinit` helper — the CFastPipe host protocol, vbox share mounting, kcfg/zte config sync, `phone.no_su` / `/mnt/expand/no_su|has_su` root-toggle strings (docs/04 §ldinit) |

## Not stored in git (regenerable)

- **ksud strings** (~248 KB): regenerate with `strings -a ksud > ksud_strings.txt` from the binary pulled from the guest (`/data/adb/ksud`); its SHA-256 is recorded in [docs/04](../docs/04-userspace-protocol.md) (binaries are not redistributed in this repo).
- **Per-function disassembly of the ld/kcfg delta** (45 `.asm` dumps incl. `kcfg_init.asm`): regenerate with `scripts/binre/ld_delta_disasm.py` against the recovered `vmlinux_kallsyms.elf` — the verified addresses to pass are exactly the `addr` values in `ld_delta_inventory.json`.
- The recovered ELFs themselves (`vmlinux`, 30.2 MB; `vmlinux_kallsyms.elf`, 28.8 MB): recover with vmlinux-to-elf from the shipped `/kernel` bzImage (see [docs/02 §reproduce](../docs/02-kernel-identity.md)).

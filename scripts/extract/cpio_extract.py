#!/usr/bin/env python3
"""Robust cpio 'newc' extractor: handles hardlinks, symlinks, special nodes,
and LOOSE mode which re-syncs across concatenated/junk-padded archives
(the kernel's built-in initramfs is often multiple concatenated cpios)."""
import sys
from pathlib import Path

cpio_path = sys.argv[1]
out_root = Path(sys.argv[2])
LOOSE = '--loose' in sys.argv

def align4(p):
    return (p + 3) & ~3

data = open(cpio_path, 'rb').read()
print(f'cpio size: {len(data)}')
pos, count = 0, 0
links = {}

def wentry(name, mode, uid, gid, nlink, ino, fdata):
    global count
    p = out_root / name
    ftype = mode & 0o170000
    try:
        if ftype == 0o040000:  # dir
            p.mkdir(parents=True, exist_ok=True)
        elif ftype == 0o120000:  # symlink -> stored as text twin
            p.parent.mkdir(parents=True, exist_ok=True)
            target = fdata.decode('utf-8', 'surrogateescape')
            p.with_name(p.name + '.symlink').write_text(target)
        elif ftype == 0o100000:  # regular
            p.parent.mkdir(parents=True, exist_ok=True)
            if nlink > 1 and ino in links:
                p.write_bytes(links[ino].read_bytes())
            else:
                p.write_bytes(fdata)
                if nlink > 1:
                    links[ino] = p
        else:  # special node -> record as text
            p.parent.mkdir(parents=True, exist_ok=True)
            p.with_name(p.name + '.SPECIAL').write_text(
                f'nod mode={oct(mode)} dev={fdata.hex()}\n')
        count += 1
    except Exception as e:
        print(f'! {name}: {type(e).__name__}: {e}')

while pos < len(data):
    if data[pos:pos + 6] not in (b'070701', b'070702'):
        if not LOOSE:
            print(f'bad magic at {pos}: {data[pos:pos + 6]!r}')
            break
        nxt = data.find(b'070701', pos + 1)
        if nxt < 0:
            break
        junk = data[pos:nxt]
        if junk.strip(b'\x00'):
            print(f'[loose] skipped {nxt - pos} junk bytes: {junk[:48]!r}')
        pos = nxt
        continue
    try:
        fields = [int(data[pos + 6 + i * 8: pos + 14 + i * 8], 16) for i in range(13)]
    except ValueError:
        if LOOSE:
            pos = data.find(b'070701', pos + 1)
            if pos < 0:
                break
            continue
        raise
    (ino, mode, uid, gid, nlink, mtime, filesize, devmaj, devmin,
     rdevmaj, rdevmin, namesize, chksum) = fields
    pos += 110
    if pos + namesize > len(data):
        break
    name = data[pos:pos + namesize - 1].decode('utf-8', 'surrogateescape')
    pos = align4(pos + namesize)
    if name == 'TRAILER!!!':
        pos = align4(pos + filesize)
        continue
    fdata = data[pos:pos + filesize]
    pos = align4(pos + filesize)
    wentry(name, mode, uid, gid, nlink, ino, fdata)

print(f'{count} entries extracted to {out_root}')

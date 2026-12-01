#!/usr/bin/env python3
"""Minimal, correct ext2 (rev 0/1) userspace reader + extractor.
Handles regular files, dirs, symlinks (incl. fast symlinks), single/double/triple
indirect blocks and sparse blocks. Written for the LDPlayer boot partition image."""
import hashlib
import json
import os
import stat as statmod
import struct
import sys
from pathlib import Path

IMG = sys.argv[1] if len(sys.argv) > 1 else '/home/z/my-project/work/0.img'
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else '/home/z/my-project/work/0img')

img = open(IMG, 'rb').read()
SB = img[1024:1024]

s_inodes_count, s_blocks_count = struct.unpack_from('<II', img, 1024)
s_log_block_size = struct.unpack_from('<I', img, 1024 + 24)[0]
s_blocks_per_group = struct.unpack_from('<I', img, 1024 + 32)[0]
s_inodes_per_group = struct.unpack_from('<I', img, 1024 + 40)[0]
s_magic = struct.unpack_from('<H', img, 1024 + 56)[0]
s_rev_level = struct.unpack_from('<I', img, 1024 + 76)[0]
s_inode_size = struct.unpack_from('<H', img, 1024 + 88)[0] if s_rev_level else 128
s_feature_incompat = struct.unpack_from('<I', img, 1024 + 96)[0]
BS = 1024 << s_log_block_size
assert s_magic == 0xEF53, f'bad magic {oct(s_magic)}'
HAS_FILETYPE = bool(s_feature_incompat & 0x2)  # EXT2_FEATURE_INCOMPAT_FILETYPE

GD_OFF = BS if BS > 1024 else 2048
GD_SIZE = 32

def group_descriptor(g):
    off = GD_OFF + g * GD_SIZE
    return struct.unpack_from('<III', img, off + 0)[0:3]  # block_bm, inode_bm, inode_table

NGROUPS = (s_blocks_count + s_blocks_per_group - 1) // s_blocks_per_group
print(f'groups: {NGROUPS} (inodes/group={s_inodes_per_group})')
for g in range(NGROUPS):
    bb, ib, it = group_descriptor(g)
    print(f'  group {g}: block_bitmap={bb} inode_bitmap={ib} inode_table={it}')
HAS_FILETYPE = bool(s_feature_incompat & 0x2)  # EXT2_FEATURE_INCOMPAT_FILETYPE
print(f'filetype={HAS_FILETYPE} incompat={hex(s_feature_incompat)}')

manifest = []

def read_inode(n):
    g = (n - 1) // s_inodes_per_group
    idx = (n - 1) % s_inodes_per_group
    it = group_descriptor(g)[2]
    off = (it * BS) + idx * s_inode_size
    raw = img[off:off + 128]
    mode, uid, size = struct.unpack_from('<HHI', raw, 0)
    atime, ctime, mtime, dtime = struct.unpack_from('<IIII', raw, 8)
    gid, links = struct.unpack_from('<HH', raw, 24)
    i_blocks, i_flags = struct.unpack_from('<II', raw, 28)
    i_block = struct.unpack_from('<15I', raw, 40)
    return dict(n=n, mode=mode, uid=uid, gid=gid, size=size, links=links,
                blocks=i_blocks, flags=i_flags, i_block=i_block, mtime=mtime,
                ctime=ctime, atime=atime)

def block_ptrs(i_block):
    """Yield data block numbers in file order, resolving indirections."""
    for b in i_block[:12]:
        yield b
    def indirect(bno, level):
        if bno == 0:
            return
        data = img[bno * BS:(bno + 1) * BS]
        cnt = BS // 4
        for i in range(cnt):
            child = struct.unpack_from('<I', data, i * 4)[0]
            if level == 1:
                yield child
            else:
                yield from indirect(child, level - 1)
    yield from indirect(i_block[12], 1)
    yield from indirect(i_block[13], 2)
    yield from indirect(i_block[14], 3)

def read_file_data(ino):
    out = bytearray()
    remaining = ino['size']
    for bno in block_ptrs(ino['i_block']):
        if remaining <= 0:
            break
        chunk = BS if remaining >= BS else remaining
        if bno == 0:  # sparse hole
            out += b'\x00' * chunk
        else:
            out += img[bno * BS:bno * BS + chunk]
        remaining -= chunk
    if remaining > 0:
        print(f"! inode {ino['n']}: short read by {remaining}")
    return bytes(out)

def read_dir(ino):
    data = read_file_data(ino)
    pos, entries = 0, []
    while pos + 8 <= len(data):
        ino_n, rec_len = struct.unpack_from('<IH', data, pos)
        if rec_len < 8 or pos + rec_len > len(data):
            break
        if HAS_FILETYPE:
            name_len = data[pos + 6]
            ftype = data[pos + 7]
            raw_name = data[pos + 8:pos + 8 + name_len]
        else:
            name_len = struct.unpack_from('<H', data, pos + 6)[0]
            ftype = None
            raw_name = data[pos + 8:pos + 8 + name_len]
        name = raw_name.decode('utf-8', 'surrogateescape')
        if name not in ('.', '..'):
            entries.append((ino_n, name, ftype))
        pos += rec_len
    return entries

def file_kind(mode):
    fmt = mode & 0xF000
    return {0x4000: 'dir', 0x8000: 'file', 0xA000: 'link',
            0x2000: 'char', 0x6000: 'block', 0x1000: 'fifo', 0xC000: 'sock'}.get(fmt, 'other')

def extract(ino_n, relpath):
    ino = read_inode(ino_n)
    kind = file_kind(ino['mode'])
    rec = {'path': str(relpath), 'kind': kind, 'mode': oct(ino['mode']),
           'uid': ino['uid'], 'gid': ino['gid'], 'size': ino['size'],
           'blocks': ino['blocks'], 'mtime': ino['mtime']}
    if kind == 'dir':
        (OUT / relpath).mkdir(parents=True, exist_ok=True)
        for child_n, name, _ft in read_dir(ino):
            if child_n == 0:
                continue
            extract(child_n, relpath / name)
    elif kind == 'file':
        p = OUT / relpath
        p.parent.mkdir(parents=True, exist_ok=True)
        data = read_file_data(ino)
        p.write_bytes(data)
        rec['sha256'] = hashlib.sha256(data).hexdigest()
    elif kind == 'link':
        if ino['size'] <= 60 and ino['i_block'][:1] and any(ino['i_block'][1:]) is False and ino['blocks'] == 0:
            target = struct.pack('<15I', *ino['i_block'])[:ino['size']].rstrip(b'\x00')
        else:
            target = read_file_data(ino)
        target = target.decode('utf-8', 'surrogateescape')
        rec['target'] = target
        p = OUT / relpath
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(target)  # store as text (no symlink for portability)
    else:
        rec['note'] = 'special node skipped'
    manifest.append(rec)
    print(f"{kind:>5} {ino['size']:>9}  mtime={ino['mtime']}  {relpath}")

root = read_inode(2)
assert file_kind(root['mode']) == 'dir', 'inode 2 not a dir?!'
OUT.mkdir(parents=True, exist_ok=True)
extract(2, Path('.'))
(OUT / '_manifest.json').write_text(json.dumps(manifest, indent=1))
print(f'\n{len(manifest)} entries extracted to {OUT}')

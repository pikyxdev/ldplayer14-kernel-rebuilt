#!/usr/bin/env python3
"""Extract all files from an ext2/ext4 filesystem image (0.img from LDPlayer system.vdi).
Pure userspace parsing via the 'ext4' python module. Produces a manifest too."""
import json
import os
import stat
import sys
from pathlib import Path

from ext4 import Volume

IMG = sys.argv[1] if len(sys.argv) > 1 else '/home/z/my-project/work/0.img'
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else '/home/z/my-project/work/0img')

manifest = []

def entry_field(entry, *names, default=None):
    for n in names:
        v = getattr(entry, n, None)
        if v is not None:
            return v
    return default

def inode_of(volume, entry):
    """Return an Inode object for a directory entry."""
    # entry may expose .inode (object), .inode_num, .i_no or similar
    for attr in ('inode', 'inode_num'):
        v = getattr(entry, attr, None)
        if v is not None:
            if isinstance(v, int):
                return volume.inode_at(v)
            return v
    # fallback: entries are (inode_no, entry) tuples in some versions
    return None

def extract_dir(dinode, relpath: Path):
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        it = dinode.opendir()
    except Exception as e:
        print(f'! opendir failed at {relpath}: {e}')
        return
    for item in it:
        # normalize to (inode_no, entry)
        if isinstance(item, tuple):
            inode_no, entry = item[0], item[1]
        else:
            entry = item
            inode_no = entry_field(entry, 'inode', 'i_no', 'inode_num', default=None)
            if isinstance(inode_no, int):
                pass
        name = entry_field(entry, 'file_name', 'name', 'filename')
        if name in (b'.', b'..', '.', '..') or name is None:
            continue
        if isinstance(name, bytes):
            name = name.decode('utf-8', 'surrogateescape')
        child_path = relpath / name
        try:
            ino = inode_of(dinode.volume, entry) if hasattr(dinode, 'volume') else None
            if ino is None and isinstance(inode_no, int):
                ino = dinode.volume.inode_at(inode_no)
            mode = ino.i_mode
            ftype = stat.S_IFMT(mode)
            record = {
                'path': str(child_path),
                'mode': oct(mode),
                'size': ino.size,
                'uid': ino.i_uid, 'gid': ino.i_gid,
                'type': stat.filemode(mode)[0] if ftype else '?',
            }
            if ftype == stat.S_IFDIR:
                target = OUT / child_path
                target.mkdir(parents=True, exist_ok=True)
                extract_dir(ino, child_path)
            elif ftype == stat.S_IFREG:
                target = OUT / child_path
                target.parent.mkdir(parents=True, exist_ok=True)
                with ino.open() as fh:
                    data = fh.read()
                target.write_bytes(data)
                record['sha256'] = __import__('hashlib').sha256(data).hexdigest()
                record['extracted_bytes'] = len(data)
            elif ftype == stat.S_IFLNK:
                target = OUT / child_path
                target.parent.mkdir(parents=True, exist_ok=True)
                with ino.open() as fh:
                    link = fh.read()
                if isinstance(link, bytes):
                    link = link.decode('utf-8', 'surrogateescape')
                record['symlink_to'] = link
                target.with_name(target.name + '.symlink.txt').write_text(link)
            else:
                record['skipped_special'] = True
            manifest.append(record)
            kind = {'d': 'DIR ', 'f': 'FILE', 'l': 'LINK'}[record['type']]
            print(f"{kind} {ino.size:>10}  {child_path}")
        except Exception as e:
            print(f'! entry {child_path} failed: {type(e).__name__}: {e}')
            manifest.append({'path': str(child_path), 'error': f'{type(e).__name__}: {e}'})

def main():
    with open(IMG, 'rb') as fh:
        vol = Volume(fh)
        sb = vol.superblock
        info = {
            'volume_name': getattr(sb, 'volume_name', None),
            'block_size': vol.block_size,
            'blocks': sb.s_blocks_count,
            'inodes': sb.s_inodes_count,
            'magic': oct(sb.s_magic),
            'rev_level': sb.s_rev_level,
            'feature_compat': hex(sb.s_feature_compat) if hasattr(sb, 's_feature_compat') else None,
            'feature_incompat': hex(sb.s_feature_incompat) if hasattr(sb, 's_feature_incompat') else None,
            'feature_ro_compat': hex(sb.s_feature_ro_compat) if hasattr(sb, 's_feature_ro_compat') else None,
        }
        print('=== superblock ===')
        for k, v in info.items():
            print(f'  {k}: {v}')
        print('=== tree ===')
        root = vol.root
        extract_dir(root, Path('.'))
    (OUT / '_manifest.json').write_text(json.dumps({'superblock': info, 'entries': manifest}, indent=1))
    print(f'\nExtracted to {OUT}; {len(manifest)} entries in manifest')

if __name__ == '__main__':
    main()

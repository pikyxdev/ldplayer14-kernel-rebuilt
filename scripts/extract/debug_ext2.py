#!/usr/bin/env python3
"""Debug: manually parse rev-0 ext2 of 0.img; if sane, act as a full userspace ext2 reader."""
import struct
import sys

IMG = '/home/z/my-project/work/0.img'
img = open(IMG, 'rb').read()
print(f'image size: {len(img)}')

sb = img[1024:2048]
s_inodes_count, s_blocks_count = struct.unpack('<II', sb[0:8])
s_log_block_size = struct.unpack('<I', sb[24:28])[0]
s_blocks_per_group = struct.unpack('<I', sb[32:36])[0]
s_inodes_per_group = struct.unpack('<I', sb[40:44])[0]
s_magic = struct.unpack('<H', sb[56:58])[0]
s_inode_size = struct.unpack('<H', sb[88:90])[0] or 128
print(f'magic={oct(s_magic)} inodes={s_inodes_count} blocks={s_blocks_count} '
      f'log_bs={s_log_block_size} bpg={s_blocks_per_group} ipg={s_inodes_per_group} '
      f'inode_size={s_inode_size}')
bs = 1024 << s_log_block_size
print(f'block size: {bs}')

gd_off = bs + 1024 if bs > 1024 else 2048
gd = img[gd_off:gd_off + 64]
print(f'gd bytes: {gd[:24].hex()}')
bg_block_bitmap, bg_inode_bitmap, bg_inode_table = struct.unpack('<III', gd[0:12])
print(f'block_bitmap={bg_block_bitmap} inode_bitmap={bg_inode_bitmap} inode_table={bg_inode_table}')

inode_off = bg_inode_table * bs + (2 - 1) * s_inode_size
print(f'root inode offset: {inode_off} (image len {len(img)})')
ino = img[inode_off:inode_off + s_inode_size]
print(f'root inode raw ({len(ino)} bytes): {ino[:64].hex()}')
if len(ino) >= 36:
    i_mode, i_uid, i_size = struct.unpack('<HHI', ino[:8])
    print(f'mode={oct(i_mode)} uid={i_uid} size={i_size}')

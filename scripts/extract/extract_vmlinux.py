#!/usr/bin/env python3
"""extract_vmlinux.py — extract the vmlinux ELF from an x86 bzImage.
Strategy: parse the setup header (payload_offset/payload_length, protocol >= 2.08),
identify the compression magic there, fall back to a whole-file scan, then decompress
(gzip / xz / lzma / bzip2 / lz4-legacy-blocks / zstd)."""
import struct
import sys
import gzip
import lzma
import bz2

path = sys.argv[1] if len(sys.argv) > 1 else '/home/z/my-project/work/0img/kernel'
out_path = sys.argv[2] if len(sys.argv) > 2 else '/home/z/my-project/work/vmlinux'

bz = open(path, 'rb').read()
print(f'bzImage size: {len(bz)}')

setup_sects = bz[0x1f1] or 4
hdr_magic = bz[0x202:0x206]
protocol = struct.unpack_from('<H', bz, 0x206)[0]
print(f'setup_sects={setup_sects} hdr={hdr_magic} protocol={protocol}.{struct.unpack_from("<H", bz, 0x204)[0]}')

pm_off = (setup_sects + 1) * 512  # start of protected-mode code
payload_off = struct.unpack_from('<I', bz, 0x248)[0]
payload_len = struct.unpack_from('<I', bz, 0x24c)[0]
print(f'payload_offset={payload_off} payload_length={payload_len}')

MAGICS = {
    b'\x1f\x8b\x08': 'gzip',
    b'\xfd7zXZ\x00': 'xz',
    b'BZh': 'bzip2',
    b'\x5d\x00\x00': 'lzma',
    b'\x89LZO': 'lzo',
    b'\x02!L\x18': 'lz4-legacy',
    b'\x04"M\x18': 'lz4-frame',
    b'\x28\xb5\x2f\xfd': 'zstd',
}

def find_magics(buf, start=0, end=None):
    end = end or len(buf)
    hits = []
    for magic, name in MAGICS.items():
        pos = start
        while True:
            i = buf.find(magic, pos, end)
            if i < 0:
                break
            hits.append((i, name, magic))
            pos = i + 1
    return sorted(hits)

# check the documented payload location first
cand = []
if 0 < payload_len < len(bz) and pm_off + payload_off + 8 < len(bz):
    region = bz[pm_off + payload_off: pm_off + payload_off + 8]
    for magic, name in MAGICS.items():
        if region.startswith(magic):
            cand.append((pm_off + payload_off, name, magic, payload_len))
            print(f'documented payload is {name} at {pm_off + payload_off}, len {payload_len}')
else:
    print('payload header fields unusable; scanning whole file')

if not cand:
    print('scan hits (first 10):')
    for i, name, magic in find_magics(bz)[:10]:
        print(f'  offset {i}: {name}')

def try_decompress(kind, blob):
    if kind == 'gzip':
        return gzip.decompress(blob)
    if kind == 'xz':
        return lzma.decompress(blob)
    if kind == 'bzip2':
        return bz2.decompress(blob)
    if kind == 'lzma':
        return lzma.decompress(blob, format=lzma.FORMAT_ALONE)
    if kind == 'lz4-legacy':
        # kernel/x86 legacy lz4: sequence of [u32 size (high bit = last)][data]
        import lz4.block
        out = bytearray()
        pos = 4  # skip magic
        while pos + 4 <= len(blob):
            size = struct.unpack_from('<I', blob, pos)[0]
            pos += 4
            last = bool(size & 0x80000000)
            size &= 0x7FFFFFFF
            if size == 0 or pos + size > len(blob):
                break
            out += lz4.block.decompress(blob[pos:pos + size], uncompressed_size=8 * 1024 * 1024)
            pos += size
            if last:
                break
        return bytes(out)
    if kind == 'lz4-frame':
        import lz4.frame
        return lz4.frame.decompress(blob)
    if kind == 'zstd':
        import zstandard
        return zstandard.ZstdDecompressor().decompress(blob, max_output_size=1024**3)
    raise ValueError(kind)

for off, name, magic, plen in cand:
    try:
        blob = bz[off: off + (plen if plen else len(bz))]
        data = try_decompress(name, blob)
        print(f'{name} @ {off}: decompressed {len(data)} bytes; first 16: {data[:16].hex()}')
        if data[:4] == b'\x7fELF':
            open(out_path, 'wb').write(data)
            print(f'WROTE vmlinux -> {out_path} ({len(data)} bytes)')
            sys.exit(0)
    except Exception as e:
        print(f'{name} @ {off} failed: {type(e).__name__}: {e}')

# fallback: brute scan with each magic and try
print('documented payload failed; brute-force scan...')
for i, name, magic in find_magics(bz):
    for span in (len(bz) - i, 0x1000000):
        try:
            data = try_decompress(name, bz[i:i + span])
            if data[:4] == b'\x7fELF' and len(data) > 1_000_000:
                open(out_path, 'wb').write(data)
                print(f'WROTE vmlinux (via {name} @ {i}) -> {out_path} ({len(data)} bytes)')
                sys.exit(0)
        except Exception:
            continue
print('FAILED to extract vmlinux')
sys.exit(1)

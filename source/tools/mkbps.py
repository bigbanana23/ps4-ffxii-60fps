# Applies patch lines to a program file and writes the difference as a BPS patch. Used by make.py.
import hashlib, struct, zlib


def num(x):
    o = bytearray()
    while 1:
        c = x & 127; x >>= 7
        if not x: o.append(c | 128); return bytes(o)
        o.append(c); x -= 1


def bps(a, b):
    """a -> b, both of the same length: only "copy from source" and "new bytes" runs."""
    assert len(a) == len(b)
    o = bytearray(b'BPS1' + num(len(a)) + num(len(b)) + num(0)); at = j = 0
    ne = [i for k in range(0, len(a), 4096) if a[k:k + 4096] != b[k:k + 4096] for i in range(k, min(k + 4096, len(a))) if a[i] != b[i]]
    while j < len(ne):
        s = ne[j]
        while j + 1 < len(ne) and ne[j + 1] == ne[j] + 1: j += 1
        e = ne[j] + 1; j += 1
        if s > at: o += num((s - at - 1) << 2)
        o += num((e - s - 1) << 2 | 1) + b[s:e]; at = e
    if at < len(a): o += num((len(a) - at - 1) << 2)
    o += struct.pack('<II', zlib.crc32(a), zlib.crc32(b))
    return bytes(o + struct.pack('<I', zlib.crc32(o)))


def segments(d, eh):
    ph, = struct.unpack_from('<Q', d, eh + 0x20); size, n = struct.unpack_from('<HH', d, eh + 0x36)
    return [struct.unpack_from('<IIQQQQQQ', d, eh + ph + i * size) for i in range(n)]


def patch(elf, fself, lines):
    """lines = [(address in the ELF, bytes)] -> patched ELF, patched fake-signed file (None without one)"""
    ph = segments(elf, 0); new = bytearray(elf); wrapped = bytearray(fself) if fself else None; at = {}
    if fself:
        n, = struct.unpack_from('<H', fself, 0x18); assert segments(fself, 0x20 + n * 32) == ph, 'headers differ'
        for props, off, _, _ in (struct.unpack_from('<QQQQ', fself, 0x20 + i * 32) for i in range(n)):
            if props & 0x800: at[props >> 20] = off
    for va, b in lines:
        i, p = next((i, p) for i, p in enumerate(ph) if p[0] in (1, 0x61000010) and p[3] <= va and va + len(b) <= p[3] + p[5] and (not fself or i in at))
        o = p[2] + va - p[3]; new[o:o + len(b)] = b
        if fself: o = at[i] + va - p[3]; wrapped[o:o + len(b)] = b
    if fself:                                          # the wrapper holds the SHA-256 of the ELF
        old = hashlib.sha256(elf).digest()
        if fself.count(old) == 1: i = fself.find(old); wrapped[i:i + 32] = hashlib.sha256(new).digest()
    return bytes(new), bytes(wrapped) if fself else None

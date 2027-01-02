# Unwrap a fake-signed PS4 SELF (unencrypted, uncompressed segments) into a plain ELF.
# usage: unself.py <in.self> <out.elf>
import sys, struct
d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'\x4f\x15\x3d\x1d', 'not a SELF'
n, = struct.unpack_from('<H', d, 0x18)
ents = [struct.unpack_from('<QQQQ', d, 0x20 + i * 32) for i in range(n)]
eh = 0x20 + n * 32
assert d[eh:eh + 4] == b'\x7fELF', 'no ELF header after SELF entries'
phoff, = struct.unpack_from('<Q', d, eh + 0x20)
phentsize, phnum = struct.unpack_from('<HH', d, eh + 0x36)
phdrs = [struct.unpack_from('<IIQQQQQQ', d, eh + phoff + i * phentsize) for i in range(phnum)]
size = max([eh] + [p[2] + p[5] for p in phdrs])
out = bytearray(size)
hdr_len = phoff + phnum * phentsize
out[:hdr_len] = d[eh:eh + hdr_len]
for pr, off, fsz, msz in ents:
    if pr & 0xA: sys.exit('segment is encrypted or compressed: not a fake SELF')
    if not pr & 0x800: continue          # hash/signature data, not program data
    idx = pr >> 20
    p_off, p_filesz = phdrs[idx][2], phdrs[idx][5]
    assert fsz == p_filesz, 'segment %d size mismatch' % idx
    out[p_off:p_off + fsz] = d[off:off + fsz]
open(sys.argv[2], 'wb').write(out)
for i, p in enumerate(phdrs):
    print('ph%d type %08x flags %x off %8x vaddr %10x filesz %8x memsz %8x' % (i, p[0], p[1], p[2], p[3], p[5], p[6]))
print('wrote', len(out), 'bytes')

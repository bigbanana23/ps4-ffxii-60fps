# Builds a GoldHEN-format XML patch (as applied by etaHEN / the PS5Upload cheat engine) from C code placed in free
# space ("code caves") of a PS4 game's executable, plus call/jmp redirects into it. Config: a Python file (example:
# examples/patchcfg.py). Needs the `ziglang` pip package (clang + lld) and capstone.
#   python tools/cavebuild.py patchcfg.py [-DNAME ...] [--out NAME.xml]
# Steps: resolve the imports the runtime calls to the game's PLT stubs (build/imports.ld), compile + link the runtime
# at its final address (no relocations, no writable sections), check the original bytes of every site (wrong game
# version = hard error), write the XML (one Line per CHUNK bytes; all-zero chunks over zero padding are skipped) and a
# patched copy of the ELF for disassembly and tools/audit.py. Addresses in the XML = BASE + ELF vaddr.
import os, struct, subprocess, sys, runpy
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ps4elf

def zig(*args):
    r = subprocess.run([sys.executable, '-m', 'ziglang', *args], capture_output=True, text=True)
    if r.returncode: sys.exit(' '.join(args[:2]) + ' failed:\n' + r.stdout + r.stderr)

def read_elf(path):
    d = open(path, 'rb').read()
    shoff, = struct.unpack_from('<Q', d, 0x28); shentsize, shnum = struct.unpack_from('<HH', d, 0x3a)
    sh = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
    blobs = [(s[3], d[s[4]:s[4] + s[5]]) for s in sh if s[1] == 1 and s[2] & 2 and s[5]]   # allocated PROGBITS
    syms = {}
    for s in sh:
        if s[1] == 2:
            st = sh[s[6]]
            for i in range(0, s[5], 24):
                nm, info, other, shn, val, size = struct.unpack_from('<IBBHQQ', d, s[4] + i)
                o = st[4] + nm; name = d[o:d.index(b'\0', o)].decode()
                if name: syms[name] = val
    return blobs, syms, [s for s in sh if s[1] in (4, 9)]

def esc(s): return s.replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;')

def main(a):
    if not a: sys.exit(open(__file__).read().split('\nimport')[0])
    cfgpath = os.path.abspath(a[0])
    defs = [x for x in a[1:] if x.startswith('-D')]
    out_name = a[a.index('--out') + 1] if '--out' in a else None
    C = runpy.run_path(cfgpath, init_globals={'DEFINES': [d[2:] for d in defs]})
    root = os.path.dirname(cfgpath)
    P = lambda p: p if os.path.isabs(p) else os.path.join(root, p)
    base = C.get('BASE', 0x400000)
    B = P(C.get('BUILD_DIR', 'build')); os.makedirs(B, exist_ok=True)
    game = ps4elf.Elf(P(C['GAME']))

    with open(os.path.join(B, 'imports.ld'), 'w') as f:
        for n in C.get('IMPORTS', []):
            at = game.plt_of(n)
            if len(at) != 1: sys.exit('import %s: %d PLT stubs in the game (add its name to ps4elf.KNOWN?)' % (n, len(at)))
            f.write('%s = BASE + 0x%x;\n' % (n, at[0]))
    objs = []
    for src in C['SOURCES']:
        obj = os.path.join(B, os.path.splitext(os.path.basename(src))[0] + '.o'); objs.append(obj)
        zig('cc', '-target', 'x86_64-freestanding-none', '-mcpu=btver2', '-O2', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-fno-sanitize=all', '-fno-pic', '-fno-pie', '-mcmodel=small', '-fno-unwind-tables',
            '-fno-asynchronous-unwind-tables', '-Wall', '-Werror', *C.get('CFLAGS', []), *defs, '-c', P(src), '-o', obj)
    elf = os.path.join(B, 'runtime.elf')
    zig('ld.lld', '-T', P(C['LDSCRIPT']), '-L', B, '--no-pie', '-static', '-nostdlib', '-o', elf, *objs)
    blobs, syms, relocs = read_elf(elf)
    if relocs: sys.exit('linked runtime still has relocation sections')

    data = bytearray(game.d)
    dead = C.get('DEAD_CAVES', [])
    def put(va, b, orig=None):
        cur = game.read(va, len(b))
        want = orig if orig is not None else b'\0' * len(b)
        if cur != want: sys.exit('%x (+%d bytes): expected %s.., found %s.. (wrong game version or overlap?)'
                                 % (va, len(b), want[:16].hex(), (cur or b'')[:16].hex()))
        o = game.off(va); data[o:o + len(b)] = b
    chunk = C.get('CHUNK', 1024)
    lines, size = [], 0
    for va_rt, b in blobs:
        va = va_rt - base
        in_dead = any(lo <= va and va + len(b) <= hi for lo, hi in dead)
        put(va, b, game.read(va, len(b)) if in_dead else None); size += len(b)
        for i in range(0, len(b), chunk):
            c = b[i:i + chunk]
            if in_dead or any(c): lines.append((base + va + i, c.hex(), None))
    lines.insert(0, (None, None, 'runtime %d bytes' % size))
    for va, orig, op, sym, why in C.get('SITES', []):
        new = op + struct.pack('<i', syms[sym] - base - (va + len(op) + 4))
        put(va, new, orig); lines.append((base + va, new.hex(), why))
    for va, sym, why in C.get('DATA', []):
        new = struct.pack('<Q', syms[sym]); put(va, new, bytes(8)); lines.append((base + va, new.hex(), why))
    for va, orig, new, why in C.get('RAW', []):
        put(va, new, orig); lines.append((base + va, new.hex(), why))
    name = out_name or C.get('OUT_XML', C['TITLE_ID'] + '.xml')
    patched = os.path.join(B, os.path.splitext(os.path.basename(name))[0] + '_patched.elf')
    open(patched, 'wb').write(data)

    def meta(title, note, body):
        return '''    <Metadata Title="%s"
              Name="%s"
              Note="%s"
              Author="%s"
              PatchVer="%s"
              AppVer="%s"
              AppElf="%s">
        <PatchList>
%s
        </PatchList>
    </Metadata>
''' % (esc(C['GAME_NAME']), esc(title), esc(note), esc(C.get('AUTHOR', '')), C.get('PATCH_VER', '1.0'),
       C['APP_VER'], C['APP_ELF'], body)
    body = []
    for addr, val, why in lines:
        if why: body.append('            <!-- %s -->' % esc(why).replace('--', '-'))
        if addr is not None: body.append('            <Line Type="bytes" Address="0x%08x" Value="%s"/>' % (addr, val))
    xml = '<?xml version="1.0" encoding="utf-8"?>\n<Patch>\n    <TitleID>\n        <ID>%s</ID>\n    </TitleID>\n' % C['TITLE_ID']
    xml += meta(C['MAIN_NAME'], C.get('MAIN_NOTE', ''), '\n'.join(body))
    for o in C.get('OPTIONS', []):   # config switches in the runtime's .cfg block: (name, note, symbol, value[, type])
        oname, onote, sym, val = o[:4]; typ = o[4] if len(o) > 4 else 'bytes'   # type 'utf8' writes a string
        xml += meta(oname, onote, '            <Line Type="%s" Address="0x%08x" Value="%s"/>' % (typ, syms[sym], esc(val)))
    xml += '</Patch>\n'
    out = P(os.path.join(C.get('OUT_DIR', '.'), name))
    open(out, 'w', newline='\n').write(xml)
    print('runtime: %d bytes; %d XML lines; wrote %s and %s' % (size, xml.count('<Line '), out, patched))
    print('check: python tools/audit.py %s %s %s %s' % (patched, elf, P(C['LDSCRIPT']), os.path.join(B, 'imports.ld')))

if __name__ == '__main__':
    main(sys.argv[1:])

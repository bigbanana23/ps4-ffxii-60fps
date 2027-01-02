# Builds build/CUSA05532.xml (GoldHEN format) and build/patched.elf from edits.tsv, edits_extra.tsv, caves.py, switch.py and build/eboot.elf.
#   Normally started by make.py.   python src/build.py [-v]      -v lists every in-place edit (old -> new instruction)
# Checks: original bytes, instruction starts, no jump into replaced bytes, new values fit, no overlaps, every I/F/C row used.
import sys, re, struct, bisect, subprocess, os
B = os.path.dirname(os.path.dirname(os.path.abspath(__file__))).replace('\\', '/') + '/'; sys.path[:0] = [B + 'tools', B + 'src']; O = B + 'build/'
import ps4elf, capstone; from capstone import x86
import caves as CV
V = '-v' in sys.argv; BASE = 0x400000; CAVE, CAVE_LEN = 0x23a83e0, 15136; PRIV = 0x1aa0fcd0
E = ps4elf.Elf(O + 'eboot.elf')
def functions():                               # start addresses, from the unwind table of the program
    p = next(p for p in E.ph if p[0] == 0x6474e550); n, = struct.unpack_from('<I', E.d, p[2] + 8)
    return sorted({p[3] + struct.unpack_from('<i', E.d, p[2] + 12 + 8 * i)[0] for i in range(n)})
def pointers():                                # {address: value} of the pointers that the system loader fills in
    dyn = next(p for p in E.ph if p[0] == 2); lib = next(p for p in E.ph if p[0] == 0x61000000)
    tag = dict(struct.unpack_from('<QQ', E.d, dyn[2] + i) for i in range(0, dyn[5], 16)); o = lib[2] + tag[0x6100002f]
    return {a: v for a, t, v in (struct.unpack_from('<QQq', E.d, o + i) for i in range(0, tag[0x61000031], 24)) if t & 0xffffffff == 8}
sq = functions()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True; md.skipdata = True
lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); lite.skipdata = True
err = []
def func(a): i = bisect.bisect_right(sq, a) - 1; return sq[i], sq[i + 1]
SC = {}
def scan(a):                                   # instruction starts and direct jump targets of the function that holds a
    f, e = func(a)
    if f not in SC:
        L = list(lite.disasm_lite(E.read(f, e - f), f)); SC[f] = ({x[0] for x in L}, {int(x[3], 16) for x in L if x[2][0] == 'j' and x[3].startswith('0x')})
    return SC[f]
def ins(a): return next(iter(md.disasm(E.read(a, 16), a)))
def span(a, n=None):
    L, p = [], a
    while (len(L) < n) if n else (p - a < 5): i = ins(p); L.append(i); p += i.size
    return L, p
rows = []
for fn in ('edits', 'edits_extra'):
    for l in open(B + 'src/%s.tsv' % fn, encoding='utf8'):
        c = (l.rstrip('\r\n').split('\t') + [''] * 5)[:5]
        if l.strip() and l[0] != '#' and c[2] in ('I', 'F', 'C'): rows.append((c[0], [int(x, 16) for x in re.findall(r'\b[0-9a-f]{4,7}\b', c[1])], c[2], c[3]))
F4 = lambda v: struct.pack('<f', v); EDIT = {}; FLT = {}; CNAME = {}
def edit(a, new, why, old=None):
    if a in EDIT and EDIT[a][0] != new: err.append('%x edited twice differently' % a)
    EDIT[a] = (new, why, old)
def pool(b, k=4): return CNAME.setdefault((k, b), 'P_%s' % b.hex())
# --- in-place edits written by hand
SP = {0x1d8cb6: '8d043f6690', 0x2cadec: '48c1ea24', 0x2cadf0: '6bca146690', 0x2cae8f: '48c1ea24', 0x2cae93: '6bca146690', 0x2faf80: '8d9188130000', 0x2faf86: '81f988130000',
      0x2faf92: '0f825a020000', 0x20a716: '0f1f00', 0x402d67: 'eb3b', 0xca220: '01f601d28977108957' + '14c3', 0xad3a94: '181e28323c', 0x24cbc74: 'f0000000',
      0x242a460: F4(1 / 30).hex(), 0x242a464: 'e0010000', 0xd7977c: F4(.03125).hex() + F4(-.03125).hex(),
      0xd79a40: b''.join(struct.pack('<I', v) for v in (0x800, 0x555, 0x400, 0x333, 0x2aa, 0x249)).hex(),
      0x4178d0: '48b9' + struct.pack('<Q', 0x3f0000003f800000).hex(), 0x41878b: '49bd' + struct.pack('<Q', 0x3c88888800000000).hex(), 0x1d3d27: 'bf01000000',
      0x27f160: '83fa10', 0x27f16d: '04f0', 0x4e3c71: 'c743042c010000', 0x28e871: '83c6f0', 0x28e87f: '83c610'}
for a, h in SP.items():
    b = bytes.fromhex(h); edit(a, b, 'hand')
    if a < 0xa80000:
        if a not in scan(a)[0]: err.append('hand edit %x not an instruction start' % a)
        if a != 0xca220 and [t for t in scan(a)[1] if a < t < a + len(b)]: err.append('hand edit %x: jump into it' % a)
for a, s, m in ((0x2cadec, 4, 'shr'), (0x2cadf0, 5, 'add'), (0x2cae8f, 4, 'shr'), (0x2cae93, 5, 'add'), (0x2faf80, 6, 'lea'), (0x2faf86, 6, 'cmp'), (0x2faf92, 6, 'ja'), (0x4e3c71, 7, 'mov'),
                (0x27f160, 3, 'cmp'), (0x27f16d, 2, 'add'), (0x4178d0, 10, 'movabs'), (0x41878b, 10, 'movabs'), (0x1d8cb6, 5, 'call'), (0x1d3d27, 5, 'mov')):
    L, e = span(a, 2 if a in (0x2cadf0, 0x2cae93) else 1)
    if e - a != s or L[0].mnemonic != m: err.append('%x: size/mnemonic not as expected' % a)
if E.read(0xca220, 16)[7:] != b'\x66\x0f\x1f\x84\x00\x00\x00\x00\x00' and any(x not in b'\x90\x66\x0f\x1f\x84\x00\x80' for x in E.read(0xca227, 9)): err.append('ca220: no padding behind it')
if E.read(0x2faf92, 6) != bytes.fromhex('0f875a020000'): err.append('2faf92 bytes')
FLT[0x2883c6] = F4(1 / 18); FLT[0x2883ce] = F4(-1 / 18)
SKIPROW = {0x288410, 0x2e490d, 0x50372c}               # done at 2883c6/2883ce, and inside cave 2e4909
# --- the rest from the texts "old -> new"
num = r'[-+]?(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e-?\d+)?)'
val = lambda s: float(int(s, 16)) if 'x' in s else float(s)
near = lambda a, b: abs(a - b) <= max(2e-3 * abs(b), 1e-9)
def auto(s, a, kind, text):
    prs = [(val(m[1]), val(m[2])) for m in re.finditer('(' + num + r')(?: eax)? -> (' + num + ')', text)]
    prs += [(-x, -y) for x, y in prs]
    if '-> half' in text: prs += [(v, v / 2) for m in re.finditer(num, text) for v in (val(m[0]), -val(m[0]))]
    i = ins(a); enc = i.encoding
    if a not in scan(a)[0]: err.append('%x not an instruction start' % a)
    for o in i.operands:
        if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP and i.mnemonic.startswith('v'):
            t = a + i.size + o.mem.disp; wide = i.mnemonic.endswith('sd'); vec = i.mnemonic.endswith('ps')
            if vec:
                f = list(struct.unpack('<4f', E.read(t, 16)))
                n = [15.0 if near(x, 30) else x / 2 if t == 0xad54d0 else x for x in f]
                if n == f: err.append('%x vector unchanged' % a)
                FLT[a] = struct.pack('<4f', *n); return
            v = struct.unpack('<d' if wide else '<f', E.read(t, 8 if wide else 4))[0]
            for x, y in prs:
                if near(v, x):
                    r = y / x; r = .5 if near(r, .5) else 2.0 if near(r, 2) else None
                    n = v * r if r else y; FLT[a] = struct.pack('<d' if wide else '<f', n); return
    for o in i.operands:
        if o.type == x86.X86_OP_IMM:
            n = enc.imm_size; raw = int.from_bytes(i.bytes[enc.imm_offset:enc.imm_offset + n], 'little'); sg = raw - (1 << 8 * n) if raw >> (8 * n - 1) else raw
            sext = n < o.size and i.mnemonic not in ('shr', 'shl', 'sar')
            cand = [(float(sg), 0), (float(raw), 0)] + ([(struct.unpack('<f', struct.pack('<I', raw))[0], 1)] if n == 4 else [])
            for x, y in prs:
                for v, fl in cand:
                    if v == x or (fl and near(v, x)):
                        if fl: nb = F4(v * (y / x) if near(y / x, .5) or near(y / x, 2) else y)
                        else:
                            y = int(y); lo, hi = (-(1 << 8 * n - 1), (1 << 8 * n - 1) - 1) if sext else (-(1 << 8 * n - 1), (1 << 8 * n) - 1)
                            if not lo <= y <= hi: err.append('%x: %d does not fit' % (a, y)); return
                            nb = (y & (1 << 8 * n) - 1).to_bytes(n, 'little')
                        b = bytearray(i.bytes); b[enc.imm_offset:enc.imm_offset + n] = nb; edit(a, bytes(b), text); return
        if o.type == x86.X86_OP_MEM and o.mem.base != x86.X86_REG_RIP and i.mnemonic == 'lea':
            for x, y in prs:
                if o.mem.disp == x:
                    n = enc.disp_size; b = bytearray(i.bytes); b[enc.disp_offset:enc.disp_offset + n] = int(y).to_bytes(n, 'little', signed=True); edit(a, bytes(b), text); return
    err.append('%s %x: `%s %s` not understood: %s' % (s, a, i.mnemonic, i.op_str, text))
text_of = {}
for s, A, k, t in rows:
    for a in A:
        if k in 'IF' and 'same edit' not in t and not t.startswith(('see ', 'as ')): text_of.setdefault(a, []).append((s, k, t))
allIF = {a for s, A, k, t in rows if k in 'IF' for a in A}
for a in sorted(allIF):
    if a in SP or a in SKIPROW: continue
    if a not in text_of: err.append('%x has no own text' % a); continue
    s, k, t = text_of[a][0]; auto(s, a, k, t)
# --- C rows all covered?
needC = {a for s, A, k, t in rows if k == 'C' for a in A if 'same edit' not in t}
for a in sorted(needC):
    if a not in CV.CAVES and a not in CV.MOVED: err.append('C row %x has no cave' % a)
handlers = sorted({int(m[1], 16) for s, A, k, t in rows if k == 'C' and 0x25bb77 in A for m in [re.search(r'handler is ([0-9a-f]+)', t)]})
# --- assembly (every edit in both forms, see switch.py)
import switch as SW
Q = pointers()
FS = {}                                        # instruction address -> slot it reads instead of its constant
def ripop(i): return [o for o in i.operands if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP][0]
for a, b in sorted(FLT.items(), key=lambda x: -len(x[1])): i = ins(a); FS[a] = SW.slot(len(b), b, E.read(a + i.size + ripop(i).mem.disp, len(b)))
DATA = []
for a in [x for x in EDIT if x >= 0xa80000]:   # tables: read-only ones get a writable copy, the others are rewritten by SWITCH
    b = EDIT.pop(a)[0]; o = E.read(a, len(b))
    if a >= 0x23f0000: DATA.append((a, b, SW.slot(4, b, o))); assert len(b) == 4; continue
    if len(b) % 4: o = E.read(a, 8); b = b + o[len(b):]
    s = SW.slot(len(b), b, o)
    for r in {0xad3a94: (0x270bef, 0x270c15), 0xd7977c: (0x50371c,), 0xd79a40: (0x507e84,)}[a]:
        assert r + ins(r).size + ripop(ins(r)).mem.disp == a; FS[r] = s
def emit(i, live=False, lab=None):             # one instruction, position independent; live = with its slot instead of its constant
    if (i.mnemonic == 'call' or i.mnemonic[0] == 'j') and i.operands[0].type == x86.X86_OP_IMM: return '%s %s' % (i.mnemonic, (lab or {}).get(i.operands[0].imm) or 'G_%x' % i.operands[0].imm)
    for o in i.operands:
        if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP:
            d = i.encoding.disp_offset; b = bytes(i.bytes); t = i.address + i.size + o.mem.disp
            return '.byte %s\n .long %s - . - %d%s' % (','.join('0x%02x' % x for x in b[:d]), FS[i.address] if live and i.address in FS else 'G_%x' % t, i.size - d, '\n .byte ' + ','.join('0x%02x' % x for x in b[d + 4:]) if b[d + 4:] else '')
    return '.byte ' + ','.join('0x%02x' % x for x in i.bytes)
S = ['.intel_syntax noprefix', '.section .text,"ax"', '.globl _start', '_start:']; HOOK = {}; NFL = []
HK = {a: span(a, n)[1] for a, (body, n, noret) in CV.CAVES.items()}
MC, MD, MH = SW.menu(E, Q, None, err)
RG, regions = SW.build(E, ins, scan, func, md, {a: v[0] for a, v in EDIT.items()}, FLT, {**HK, **MH}, err)
def fork(a):                                   # entry of a hook with two forms
    S.append('.globl H_%x\nH_%x:' % (a, a))
    if RG.flags_live(a): NFL.append(a); S.append('jmp qword ptr [rip + %s]\n.Ln_%x:' % (SW.slot(8, '.Ln_%x' % a, '.Lo_%x' % a), a))
    else: S.append('cmp byte ptr [rip + RATE], 0\njne .Lo_%x' % a)
for a, (body, n, noret) in sorted(CV.CAVES.items()):
    body = body.replace('N_HANDLERS', str(len(handlers)))      # a symbol here would be read as a memory operand
    L, end = span(a, n); st, tg = scan(a)[0], RG.targets(a)
    if end - a < 5: err.append('cave %x: only %d bytes' % (a, end - a))
    if a not in st: err.append('cave %x: not an instruction start' % a)
    bad = [t for t in tg if a < t < end]
    if bad: err.append('cave %x: jump into the replaced bytes at %s' % (a, [hex(t) for t in bad]))
    inside = [x for x in list(EDIT) + list(FS) if a <= x < end]
    if inside: err.append('cave %x swallows in-place edit %s' % (a, [hex(x) for x in inside]))
    HOOK[a] = end; fork(a)
    used = set()
    for q in [x.strip() for x in body.split(';')]:
        while q:
            m = re.match(r'(\$\w+):\s*(.*)', q)
            if m: S.append('.L%x_%s:' % (a, m[1][1:])); q = m[2]; continue
            if q == '@': S += [emit(i) for i in L]; used |= set(range(len(L)))
            elif re.fullmatch(r'@\d', q): S.append(emit(L[int(q[1])])); used.add(int(q[1]))
            elif re.fullmatch(r'add (\w+), \1', q):             # doubling must not touch the flags
                r = q.split()[-1]; w = 'r' + r[1:] if r[0] == 'e' else r[:-1]; S.append('lea %s, [%s + %s]' % (r, w, w))
            else: S.append(re.sub(r'\$(\w+)', lambda m: '.L%x_%s' % (a, m[1]), q))
            q = ''
    if not noret: S.append('jmp G_%x' % end)
    S.append('.Lo_%x:' % a); S += [emit(i) for i in L]; S.append('jmp G_%x' % end)
    if V and len(used) < len(L): print('cave %x drops: %s' % (a, ' ; '.join('%s %s' % (L[j].mnemonic, L[j].op_str) for j in range(len(L)) if j not in used)))
nmem = 0
for s, e in regions:
    if any(s < h[1] and h[0] < e for h in HOOK.items()): err.append('region %x-%x overlaps a hook' % (s, e))
    HOOK[s] = e; old = []; new = []; x = s
    while x < e: i = ins(x); old.append(i); x += i.size
    x = s
    while x < e:
        if x in EDIT:
            b = EDIT[x][0]; o = [i for i in old if x <= i.address < x + len(b)]; n = list(md.disasm(b, x))
            if sum(i.size for i in n) != len(b): err.append('%x: new bytes do not decode' % x)
            new.append((o, n)); x += len(b)
        else: i = ins(x); new.append(([i], None)); x += i.size
    mf = [SW.memform(o[0], n[0]) if n and len(o) == len(n) == 1 else None if n else emit(o[0], True) for o, n in new]
    if all(mf) and (s, e) not in SW.FORCE: nmem += 1; S.append('.globl H_%x\nH_%x:' % (s, s)); S += mf; S.append('jmp G_%x' % e); continue
    fork(s); inner = [i.address for i in old if i.address in scan(s)[1] and s < i.address] if (s, e) in SW.FORCE else []
    for o, n in new:
        if o[0].address in inner: S.append('.Ln_%x_%x:' % (s, o[0].address))
        S += [emit(i, True, {t: '.Ln_%x_%x' % (s, t) for t in inner}) for i in (n or o)]
    S += ['jmp G_%x' % e, '.Lo_%x:' % s]
    for i in old: S += (['.Lo_%x_%x:' % (s, i.address)] if i.address in inner else []) + [emit(i, False, {t: '.Lo_%x_%x' % (s, t) for t in inner})]
    S.append('jmp G_%x' % e)
inreg = lambda a: any(s <= a < e for s, e in HOOK.items())
lay = sorted(SW.SLOT.items(), key=lambda kv: (kv[0][0] != 16, -kv[0][0])); pos = {}; p = SW.OFF
for (k, n60, n30), nme in lay: pos[nme] = p; p += k
if PRIV + p > SW.PRIV_END: err.append('private memory full: %d of %d' % (p, SW.PRIV_END - PRIV))
MC = MC.replace('OFFSET SLOTS_LEN', str(p - SW.OFF)).replace('DATACOPY', '\n'.join(' mov eax, dword ptr [rip + %s]\n mov dword ptr [rip + G_%x], eax' % (s, a) for a, b, s in DATA))
S.append(MC); HOOK.update(MH)
S += ['.section .rodata,"a"', '.balign 16', 'K_HALF4: .float 0.5,0.5,0.5,0.5'] + MD
S += ['.globl IMG60\nIMG60:'] + [k[1] for k, n in lay] + ['.globl IMG30\nIMG30:'] + [k[2] for k, n in lay] + ['.globl IMGEND\nIMGEND:']
for nme, v in CV.CONST.items(): S.append('.balign 4\n%s: .long 0x%s' % (nme, F4(v)[::-1].hex()))
S += ['HANDLERS: ' + '\n'.join('.long G_%x' % h for h in handlers), '.set N_HANDLERS, %d' % len(handlers)]
if err: print('\n'.join(err)); sys.exit('%d problems, nothing built' % len(err))
src = '\n'.join(S) + '\n'
open(O + 'caves.S', 'w', newline='\n').write(src)
G = sorted({int(x, 16) for x in re.findall(r'\bG_([0-9a-f]+)', src)})
ld = ''.join('G_%x = 0x%x;\n' % (g, BASE + g) for g in G) + ''.join('%s = 0x%x;\n' % (n, BASE + PRIV + j) for n, j in list(SW.VARS.items()) + [('SLOTS', SW.OFF)] + list(pos.items()))
ld += 'SECTIONS { . = 0x%x; .text : { *(.text) *(.rodata) } /DISCARD/ : { *(.comment) *(.note*) } }\n' % (BASE + CAVE)
open(O + 'caves.ld', 'w', newline='\n').write(ld)
def zig(*a):
    r = subprocess.run([sys.executable, '-m', 'ziglang', *a], capture_output=True, text=True)
    if r.returncode: sys.exit(r.stdout + r.stderr[:6000])
zig('cc', '-target', 'x86_64-freestanding-none', '-mcpu=btver2', '-c', O + 'caves.S', '-o', O + 'caves.o')
zig('ld.lld', '-T', O + 'caves.ld', '--no-pie', '-static', '-nostdlib', '-o', O + 'caves.elf', O + 'caves.o')
import cavebuild
blobs, syms, rel = cavebuild.read_elf(O + 'caves.elf')
if rel: print('note: relocation sections left in the linked file: %d' % len(rel))
code = b''.join(b for va, b in blobs); assert len(blobs) == 1 and blobs[0][0] == BASE + CAVE, [(hex(v), len(b)) for v, b in blobs]
if len(code) > CAVE_LEN - 192 or any(E.read(CAVE, CAVE_LEN)): sys.exit('cave too small (%d) or not empty' % len(code))      # the last 192 bytes are left to test code
i60, i30, iend = (syms[k] - BASE - CAVE for k in ('IMG60', 'IMG30', 'IMGEND')); assert i30 - i60 == iend - i30 == p - SW.OFF
W = [(CAVE, code, 'code and constants')]
for a, s in sorted(FS.items()):
    if inreg(a): continue
    i = ins(a); d = i.encoding.disp_offset; n = bytearray(i.bytes); n[d:d + 4] = struct.pack('<i', PRIV + pos[s] - a - i.size); W.append((a, bytes(n), 'float'))
for a, b, s in DATA: W.append((a, b, 'data'))
for a, end in sorted(HOOK.items()): W.append((a, b'\xe9' + struct.pack('<i', syms['H_%x' % a] - BASE - a - 5) + b'\x90' * (end - a - 5), 'hook'))
fs = [a for a in sq if 0x4f1ab0 <= a < 0x4f3b70]; nl = 0       # menu: two more ids, longer table
for f in fs:
    for i in lite.disasm(E.read(f, func(f)[1] - f), f):
        if i.mnemonic == 'cmp' and re.search(r', 0x1[89]$', i.op_str): nl += 1; W.append((i.address, bytes(i.bytes[:-1]) + bytes([i.bytes[-1] + 2]), 'menu limit'))
        elif i.mnemonic == 'lea' and '[rip' in i.op_str and i.address + i.size + struct.unpack('<i', i.bytes[-4:])[0] == 0x23af810: nl += 100; W.append((i.address, bytes(i.bytes[:-4]) + struct.pack('<i', syms['MTAB'] - BASE - i.address - i.size), 'menu table'))
assert nl == 2224, nl                          # 24 limits, 22 table addresses
print('switch: %d regions (%d by slot), flags live at %s, slots %d (%d of %d bytes)' % (len(regions), nmem, ' '.join('%x' % a for a in NFL) or '-', len(lay), p, SW.PRIV_END - PRIV))
z = sorted((a, a + len(b)) for a, b, w in W)
for (a, b), (c, d) in zip(z, z[1:]):
    if c < b: sys.exit('overlap %x-%x with %x' % (a, b, c))
data = bytearray(E.d)
for a, b, w in W: o = E.off(a); data[o:o + len(b)] = b
open(O + 'patched.elf', 'wb').write(data)
if V:
    for a, b, w in W[1:]:
        if w != 'float': continue
        o = ' ; '.join('%s %s' % x[2:] for x in lite.disasm_lite(E.read(a, len(b)), a)); n = ' ; '.join('%s %s' % x[2:] for x in lite.disasm_lite(b, a))
        if w == 'float': i = ins(a); t = a + i.size + [p for p in i.operands if p.type == 3 and p.mem.base == x86.X86_REG_RIP][0].mem.disp; q = FLT.get(a) or b'\0' * 4; f = '<%d%s' % (1 if len(q) == 8 else len(q) // 4, 'd' if len(q) == 8 else 'f'); o = '%s %s' % (i.mnemonic, ['%.6g' % v for v in struct.unpack(f, E.read(t, len(q)))]); n = ['%.6g' % v for v in struct.unpack(f, q)]
        print('%x: %s  =>  %s' % (a, o, n))
def line(a, b): return '            <Line Type="bytes" Address="0x%08x" Value="%s"/>' % (BASE + a, b.hex())
body = [line(CAVE + j, code[j:j + 1024]) for j in range(0, len(code), 1024)] + [line(a, b) for a, b, w in W[1:] if w != 'data']      # nothing the game changes later: H_f91ea fills the slots and data words at start-up
xml = '''<?xml version="1.0" encoding="utf-8"?>
<Patch>
    <TitleID>
        <ID>CUSA05532</ID>
    </TitleID>
    <Metadata Title="FINAL FANTASY XII THE ZODIAC AGE"
              Name="60 FPS"
              Note="Runs the game at 60 fps at normal game speed. Adds DISPLAY - Frame Rate (30 FPS or 60 FPS) to the Config menu; a change takes effect in the next area. The choice is stored in your save."
              Author=""
              PatchVer="1.1"
              AppVer="01.08"
              AppElf="eboot.bin">
        <PatchList>
%s
        </PatchList>
    </Metadata>
</Patch>
''' % '\n'.join(body)
XML = 'CUSA05532.xml'; open(O + XML, 'w', newline='\n').write(xml)
print(XML + ': caves %d (%d bytes of %d), in place %d, floats %d, handlers %d, XML lines %d' % (len(HOOK), len(code), CAVE_LEN, len(EDIT), len(FLT), len(handlers), len(body)))

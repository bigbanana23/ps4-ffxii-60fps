# Live 30/60 switch + the "Display / Frame Rate" row in the game's Config menu (used by build.py).
# Every edit exists in both forms. RATE (private memory) = 0: 60 fps form, 1: stock form.
#   float constants   -> slots in private memory (SLOTS), rewritten by SWITCH when the choice changes
#   changed immediates -> "op reg, [slot]" when possible, else a hook with both forms
#   hooks              -> cmp RATE / jne old form; where the flags are live: jmp [slot]
# The choice is bit 30 of the second settings word ([2cc7d38] + 4, saved with the game; 0 in every stock save): 0 = 60 FPS, 1 = 30 FPS.
import struct, bisect
from capstone import x86
BASE = 0x400000; PRIV = 0x1aa0fcd0; PRIV_END = 0x1aa10000; OFF = 0x20
VARS = {'STOCK60': 0, 'TICK_L': 1, 'SKIP_L': 2, 'TICK_E': 3, 'SKIP_E': 4, 'LASTOP': 5, 'RATE': 6, 'INIT': 7, 'HEADTXT': 8, 'LASTCAP': 16}
SLOT = {}                                      # (size, 60 fps source line, stock source line) -> name; order = layout
def slot(size, new, old):
    f = lambda v: '.byte ' + ','.join(map(str, v)) if isinstance(v, (bytes, bytearray)) else '.quad ' + v
    k = (size, f(new), f(old)); return SLOT.setdefault(k, 'V_%d' % len(SLOT))

class Regions:
    def __init__(s, E, ins, scan, func): s.E, s.ins, s.scan, s.func, s.tg = E, ins, scan, func, {}
    def targets(s, a):                         # direct jump targets + jump tables of the function
        f, e = s.func(a)
        if f not in s.tg:
            st, T = s.scan(a); T = set(T); x = f
            for x in sorted(st):
                i = s.ins(x)
                if i.mnemonic == 'lea' and i.operands[1].mem.base == x86.X86_REG_RIP:
                    t = x + i.size + i.operands[1].mem.disp
                    if 0xa80000 <= t < 0x23a0000:
                        k = 0; L = []
                        while k < 256:
                            v = s.E.read(t + 4 * k, 4)
                            if not v or len(v) < 4 or t + struct.unpack('<i', v)[0] not in st: break
                            L.append(t + struct.unpack('<i', v)[0]); k += 1
                        if k > 1: T |= set(L)
            s.tg[f] = T
        return s.tg[f]
    def flags_live(s, a):                      # are the flags at a read before they are written?
        seen, st, n = set(), [a], 0
        while st:
            x = st.pop()
            while x not in seen:
                seen.add(x); n += 1
                if n > 600: return True
                i = s.ins(x); r, w = i.regs_access(); m = i.mnemonic
                if any(i.reg_name(q) == 'rflags' for q in r) and m not in ('inc', 'dec'): return True
                if m.startswith(('call', 'ret', 'ud2')) or (any(i.reg_name(q) == 'rflags' for q in w) and m not in ('inc', 'dec')): break
                if m == 'jmp':
                    if i.operands[0].type != x86.X86_OP_IMM: break
                    x = i.operands[0].imm; continue
                x += i.size
        return False

# pieces moved as a whole: the jump inside them is their only way to the instruction it goes to
FORCE = ((0x27efdb, 0x27efea), (0x27f0b3, 0x27f0c2), (0x27f160, 0x27f16f), (0x28e3db, 0x28e3eb), (0x28e836, 0x28e85e), (0x28e96f, 0x28e983), (0x28e9ba, 0x28e9ce))
def build(E, ins, scan, func, md, EDIT, FLT, HOOKS, err):
    """EDIT: code edits {a: bytes}. HOOKS: {start: end} of the hand-written hooks. Returns [(start, end, [(addr, instr, edited?)..])]"""
    R = Regions(E, ins, scan, func); hk = sorted(HOOKS.items()); regs = []
    inhook = lambda x, y: any(p < y and x < q for p, q in hk)
    stop = lambda i: i.mnemonic in ('jmp', 'ret', 'ud2')
    def grow(s, e):
        T = R.targets(s); st = sorted(scan(s)[0])
        while True:
            for a, b in EDIT.items():
                if s <= a < e < a + len(b): e = a + len(b)
                if a < s < a + len(b): s = a
            if e - s >= 5: return s, e
            last = st[bisect.bisect_left(st, e) - 1]; n = ins(e)
            if last < s: last = s
            if e not in T and not stop(ins(last)) and not inhook(e, e + n.size): e += n.size; continue
            p = st[bisect.bisect_left(st, s) - 1]
            if s not in T and not stop(ins(p)) and not inhook(p, s) and p + ins(p).size == s: s = p; continue
            return None
    for a in sorted(EDIT):
        if any(s <= a < e for s, e in regs): continue
        g = next((q for q in FORCE if q[0] <= a < q[1]), None) or grow(a, a + len(EDIT[a]))
        if not g: err.append('edit %x: no room for a hook' % a); continue
        while regs and regs[-1][1] > g[0]: g = (min(regs[-1][0], g[0]), max(regs[-1][1], g[1])); regs.pop()
        regs.append(g)
    out = []
    for s, e in regs:
        bad = [hex(t) for t in R.targets(s) if s < t < e and not any(a < t < a + len(b) for a, b in EDIT.items())]
        if (s, e) in FORCE:                    # every jump to an inner target must come from inside
            src = [x for x in scan(s)[0] if ins(x).mnemonic[0] == 'j' and ins(x).operands[0].type == 2 and s < ins(x).operands[0].imm < e and not s <= x < e]
            tab = [t for t in R.targets(s) - scan(s)[1] if s < t < e]; bad = [hex(x) for x in src + tab]
        if bad or inhook(s, e): err.append('region %x-%x: jump into it %s / hook %s' % (s, e, bad, inhook(s, e)))
        out.append((s, e))
    return R, out

OPS = ('mov', 'movabs', 'add', 'sub', 'cmp', 'and', 'or')
def memform(o, n):
    """old/new instruction differ in the immediate only -> 'op reg, [slot]'"""
    if o.mnemonic != n.mnemonic or o.mnemonic not in OPS or len(o.operands) != 2 or len(n.operands) != 2: return None
    a, b = o.operands, n.operands
    if a[0].type != 1 or b[0].type != 1 or a[0].reg != b[0].reg or a[1].type != 2 or b[1].type != 2: return None
    z = a[0].size; k = 8 if z == 8 else 4; m = (1 << 8 * k) - 1; q = lambda v: (v & m).to_bytes(k, 'little')
    return '%s %s, %s ptr [rip + %s]' % (o.mnemonic.replace('movabs', 'mov'), o.reg_name(a[0].reg), {1: 'byte', 2: 'word', 4: 'dword', 8: 'qword'}[z], slot(k, q(b[1].imm), q(a[1].imm)))

# --- the menu ----------------------------------------------------------------------------------------------------------------------
HEAD, ROW = 0x19, 0x1a                         # new ids; the game's own ids of this kind end at 0x18
TXT = [('Frame Rate', 0x7f00), ('30 FPS', 0x7f01), ('60 FPS', 0x7f02), ('Select the frame rate. Takes effect in the next area.', 0x7f03)]
def ex(t): return '.byte ' + ','.join(map(str, b'ex00' + t.encode('utf-16le') + b'\0\0'))      # heading font (capitals only)
def old(t):                                    # menu font: the game's own letter codes (read off the screen 2026-12-26)
    c = {' ': 4, '!': 0x99, '?': 0x9a, '-': 0xa5, ',': 0xa7, '.': 0xa8}
    f = lambda x: 0x20 + ord(x) - 65 if 'A' <= x <= 'Z' else 0x3a + ord(x) - 97 if 'a' <= x <= 'z' else 0x85 + ord(x) - 48 if x.isdigit() else c[x]
    return '.byte ' + ','.join(str(f(x)) for x in t) + ',0'
def menu(E, Q, edit_raw, err):
    """returns asm source (code, data), hooks {start: end}"""
    T = 0x23af810; tab = [Q[T + 8 * k] for k in range(25)]; D = []
    def entries(va):
        n = struct.unpack('<H', E.read(va + 2, 2))[0]; return E.read(va, 2), [E.read(va + 4 + 6 * k, 6) for k in range(n)]
    for k in (0, 1):
        h, L = entries(tab[k]); p = [x[0] for x in L].index(0x0e)          # in front of the SOUND heading = at the end of SYSTEM
        L[p:p] = [struct.pack('<BBHH', HEAD, 0, 0xffff, 0xffff), struct.pack('<BBHH', ROW, 0, 0x7f00, 0x7f03)]
        if len(L) > 23: err.append('menu %d too long' % k)                 # the window has 23 row slots
        D.append('MENU%d: .byte %s' % (k, ','.join(map(str, h + struct.pack('<H', len(L)) + b''.join(L)))))
    D.append('DEF_HEAD: .byte 7,%d,0,0' % HEAD)
    D.append('DEF_ROW: .byte %s' % ','.join(map(str, struct.pack('<BBH', 2, ROW, 2) + struct.pack('<BBHH', 0x22, 0, 0x7f01, 0x7f03) + struct.pack('<BBHH', 0x23, 0, 0x7f02, 0x7f03))))
    D += ['.balign 2'] + ['TX%d: %s' % (k, old(t)) for k, (t, i) in enumerate(TXT)] + ['TXHEAD: ' + ex('DISPLAY')]
    D.append('.balign 8\nMTAB: .quad MENU0, MENU1, ' + ', '.join('0x%x' % (BASE + v) for v in tab[2:]) + ', DEF_HEAD, DEF_ROW')
    C = '''
.globl H_f91ea
H_f91ea: push rdi
 xor ecx, ecx
 call .Ls5
 pop rdi
 call G_26bd0
 jmp G_f91ef
.globl H_f9b7a
H_f9b7a: call SWITCH
 call G_2012a0
 jmp G_f9b7f
SWITCH: mov rax, qword ptr [rip + G_2cc7d38]
 xor ecx, ecx
 test rax, rax
 je .Ls1
 mov ecx, dword ptr [rax + 4]
 shr ecx, 30
 and ecx, 1
.Ls1: cmp cl, byte ptr [rip + RATE]
 je .Ls4
 cmp byte ptr [rip + INIT], 0
 je .Ls0
 push rcx
 xor eax, eax
 call G_2cfa0
 pop rcx
 test al, al
 je .Ls9
.Ls0:
 mov eax, dword ptr [rip + G_2b2bba0]
 test ecx, ecx
 je .Ls2
 add eax, eax
 jmp .Ls3
.Ls2: shr eax, 1
 mov edx, 1
 cmovz eax, edx
.Ls3: mov dword ptr [rip + G_2b2bba0], eax
 mov byte ptr [rip + RATE], cl
 jmp .Ls5
.Ls4: cmp byte ptr [rip + INIT], 0
 jne .Ls9
.Ls5: mov byte ptr [rip + INIT], 1
 lea rsi, [rip + IMG60]
 lea rdx, [rip + IMG30]
 test ecx, ecx
 cmovne rsi, rdx
 lea rdi, [rip + SLOTS]
 mov ecx, OFFSET SLOTS_LEN
 rep movsb
DATACOPY
.Ls9: ret
.globl H_4f3170
H_4f3170: cmp edi, %d
 je .Lg
 push rbp
 mov rbp, rsp
 push rbx
 jmp G_4f3175
.Lg: mov rax, qword ptr [rip + G_2cc7d38]
 mov eax, dword ptr [rax + 4]
 shr eax, 30
 and eax, 1
 xor eax, 1
 mov dword ptr [rsi], eax
 ret
.globl H_4f3250
H_4f3250: cmp edi, %d
 je .Lp
 push rbp
 mov rbp, rsp
 push rbx
 jmp G_4f3255
.Lp: mov rax, qword ptr [rip + G_2cc7d38]
 mov ecx, dword ptr [rax + 4]
 and ecx, 0xbfffffff
 cmp dword ptr [rsi], 0
 jne .Lp1
 or ecx, 0x40000000
.Lp1: mov dword ptr [rax + 4], ecx
 ret
.globl H_4f2d79
H_4f2d79: mov rdx, qword ptr [r12 + 0x10]
 mov rdi, qword ptr [rdx]
 lea rsi, [rip + TXHEAD]
 mov r8, qword ptr [rdi + 0x18]
 cmp r8, rsi
 je .Lh1
 mov qword ptr [rip + HEADTXT], r8
.Lh1: cmp byte ptr [r15], %d
 je .Lh2
 mov rsi, qword ptr [rip + HEADTXT]
.Lh2: mov qword ptr [rdi + 0x18], rsi
 jmp G_4f2d7e
.globl H_2c7090
H_2c7090: lea rax, [rip + G_ad6e34]
 sub ebx, 0x7f00
 cmp ebx, %d
 ja .Lt1
 lea rcx, [rip + TXTAB]
 mov rax, qword ptr [rcx + rbx*8]
.Lt1: jmp G_2c7097
''' % (ROW, ROW, HEAD, len(TXT) - 1)
    D.append('TXTAB: .quad ' + ', '.join('TX%d' % k for k in range(len(TXT))))
    return C, D, {0xf91ea: 0xf91ef, 0xf9b7a: 0xf9b7f, 0x4f3170: 0x4f3175, 0x4f3250: 0x4f3255, 0x4f2d79: 0x4f2d7e, 0x2c7090: 0x2c7097}

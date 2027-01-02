# Hook code for the 60 fps conversion. C(addr, body, n): the first instructions at PS4 vaddr `addr` (as many as needed for a 5-byte jump,
# or exactly n) are replaced by a jump to `body`; at the end the code returns to the next instruction by itself.
# In a body: @ = all replaced instructions, @0 @1 .. = one of them, G_hex = PS4 vaddr, $x = local label, ';' = new line.
CAVES = {}
def C(a, body, n=None, noret=False):
    assert a not in CAVES, hex(a); CAVES[a] = (body, n, noret)
H = 'dword ptr [rip + K_HALF]'
def half(x): return 'vmulss xmm%d, xmm%d, %s' % (x, x, H)
def dbl(x): return 'vaddss xmm%d, xmm%d, xmm%d' % (x, x, x)
def add_half(x): return 'vaddss xmm%d, xmm%d, %s' % (x, x, H)
E_SKIP = 'cmp byte ptr [rip + SKIP_E], 0; jne '
L_SKIP = 'cmp byte ptr [rip + SKIP_L], 0; jne '
def ui(to): return 'cmp byte ptr [rip + STOCK60], 0; jne $ui; test byte ptr [rip + G_2ccaf70], 1; jnz %s; $ui:' % to

# --- pacing, mode flag, tick bits
C(0x246207, 'test eax, eax; setne byte ptr [rip + STOCK60]; mov edi, 1', 2)      # stock: interval 1 while a map loads, else 2
C(0x2468a2, 'mov byte ptr [rip + STOCK60], 1; @')
TOGGLE = 'xor byte ptr [rip + TICK_%s], 1; mov al, byte ptr [rip + STOCK60]; xor al, 1; and al, byte ptr [rip + TICK_%s]; mov byte ptr [rip + SKIP_%s], al; @'
C(0x1b9ec0, TOGGLE % ('L', 'L', 'L'))
C(0xfc6e0, TOGGLE % ('E', 'E', 'E'))

# --- menu/window dispatcher: handlers in the table run on every second tick
C(0x25bb77, '@0; test rcx, rcx; je G_25bb90; ' + ui('$scan') + ' jmp $go; $scan: lea rdx, [rip + HANDLERS]; mov r8d, N_HANDLERS; '
  '$l: cmp ecx, dword ptr [rdx]; je G_25bb90; add rdx, 4; dec r8d; jnz $l; $go:', 3)
C(0x270d69, '@; ' + ui('G_270eb9'))
C(0x2463af, ui('G_2463b4') + '; @')
C(0x280d21, ui('G_280d26') + '; @')
C(0x506580, ui('G_506781') + '; @')

# --- event scripts: a yield costs 2 ticks, wait opcodes poll every tick
C(0x1cf5ba, '@; ' + half(0))
C(0x1cf5f9, 'cmp byte ptr [r15 + r14*8 + 0x16], 0; je $n; mov byte ptr [r15 + r14*8 + 0x16], 0; cmp byte ptr [rip + STOCK60], 0; jne $n; '
  'mov dword ptr [r13 + 0x108], 0; jmp G_1cf7c7; $n: @')
C(0x1cf7b7, 'mov byte ptr [rip + LASTOP], 0; @; mov al, byte ptr [rip + LASTOP]; cmp al, 0x58; je $w; cmp al, 0x59; je $w; cmp al, 0x5d; je $w; '
  'cmp al, 0x5e; je $w; mov byte ptr [r15 + r14*8 + 0x16], 1; $w: mov dword ptr [r13 + 0x108], 0; jmp G_1cf7c7', 1, True)
C(0x1cf7bc, 'movsx rax, byte ptr [r13 + 0x11]; mov rcx, qword ptr [r13 + 0xa8]; lea rax, [rax + rax*4]; mov byte ptr [rcx + rax*8 + 0x16], 1; @')
C(0x1cb6b3, 'mov byte ptr [rip + LASTOP], r15b; @')
C(0x1d3d60, 'test edi, edi; mov eax, 2; cmovs edi, eax; mov eax, 1; shr edi, 1; cmovz edi, eax; jmp G_f8d10', 2, True)
for a in (0x4cfc6a, 0x4cfda6, 0x4cfe16, 0x4d19e3): C(a, 'mov eax, edi; cmp byte ptr [rip + STOCK60], 0; jne $s; add eax, eax; $s:', 1)

# --- effects: every second tick
C(0x10b8b7, E_SKIP + 'G_10b956; @')
C(0x10e150, E_SKIP + '$r; @; jmp G_10e157; $r: ret', 1, True)
C(0x1165f7, E_SKIP + 'G_1165fc; @')
C(0x11a9c7, E_SKIP + '$s; inc cl; $s: @1')
C(0x11ac07, E_SKIP + '$s; inc cl; $s: @1')
C(0x11ebb0, E_SKIP + '$s; inc cl; $s: @1')
C(0x11ebd2, E_SKIP + '$s; inc al; $s: @1')
C(0x11ec0c, E_SKIP + '$s; inc al; $s: @1')
C(0x120db5, E_SKIP + 'G_120f72; @')
C(0x120f9e, E_SKIP + '$s; inc eax; $s: @1')
C(0x122369, E_SKIP + '$s; @; jmp G_122372; $s: vmovss xmm0, dword ptr [rbx + 0x14]; vaddss xmm1, xmm0, dword ptr [rip + K_16TH]; '
  'vmovss xmm0, dword ptr [rip + K_ONE]; vminss xmm1, xmm0, xmm1; vmovss dword ptr [rbx + 0x14], xmm1; jmp G_122d4e', 2, True)
C(0x1270d4, L_SKIP + '$s; inc cl; $s: @1')
C(0x1275ba, L_SKIP + '$s; inc byte ptr [rbx + 6]; $s: jmp G_1275eb', 2, True)
C(0x407715, E_SKIP + '$s; jmp $k; $s: dec rax; $k: mov qword ptr [r14], rax; cmp eax, 0x10; cmovg eax, ecx', 2)
C(0x516557, '@0; ' + E_SKIP + '$s; @1; $s:')

# --- factor on a float register: after the replaced load / before the replaced code
for a, x in {0x1f3e4: 1, 0x1f465: 1, 0x11a364: 0, 0x11b0ee: 1, 0x11b0fd: 1, 0x11d337: 2, 0x11f5db: 0, 0x11f8a5: 1, 0x300108: 0, 0x300297: 2, 0x3002c8: 3,
             0x400ce9: 0, 0x408a7e: 0, 0x4130ef: 0, 0x413531: 0, 0x4149fe: 0, 0x414e5e: 0, 0x415b5e: 0, 0x46a9bb: 0, 0x46aa3a: 0}.items(): C(a, '@; ' + half(x))
for a, x in {0x11c185: 0, 0x1b028b: 0, 0x1c0110: 0, 0x1c0170: 0, 0x1c01d0: 0, 0x1c0fea: 0, 0x1c1eb0: 0, 0x1c1fcb: 0, 0x1fffa7: 1, 0x29ca96: 0,
             0x2f4383: 0, 0x2f43b6: 0, 0x2f43e9: 0, 0x2f441c: 0, 0x2f444f: 0, 0x2f4482: 0, 0x2f44bb: 0, 0x2f44fb: 0, 0x3c93b2: 1, 0x40394b: 0, 0x403ac0: 0,
             0x4084a5: 5, 0x418841: 0}.items(): C(a, half(x) + '; @')
for a in (0x117dc9, 0x1193ac, 0x11945e): C(a, '@; ' + dbl(0))
for a in (0x1a7bfc, 0x1afaef, 0x4dad71, 0x4dcb3b, 0x4de337, 0x4e161b): C(a, dbl(0) + '; @')
for a in (0x3fdf06, 0x400d70, 0x400e53, 0x404e43, 0x405f89): C(a, '@0; ' + add_half(0) + '; @1')
C(0x408aad, '@0; ' + half(0) + '; @1')
C(0x506514, '@0; ' + half(3) + '; @1')
C(0x2f47ac, '@; vsubss xmm1, xmm1, ' + H)
C(0x3a1342, '@; vaddss xmm1, xmm1, dword ptr [rip + K_ONE]')   # PC 46ed3b: END frame of type-3 groups; 1.0 had this by mistake at 3a1242 (START frame of type-2 groups, the scripts)
C(0x1b407d, dbl(0) + '; vucomiss xmm0, xmm4; ' + half(0) + '; @1')
C(0x1ffcc3, 'vaddss xmm2, xmm1, xmm1; vmaxss xmm0, xmm0, xmm2; @1')
C(0x3364e5, 'vmulps xmm0, xmm0, xmmword ptr [rip + K_HALF4]; @')
C(0x408056, '@; vsqrtss xmm0, xmm0, xmm0')
C(0x11985b, 'vmovss xmm1, dword ptr [rbp - 0x2c]; vucomiss xmm1, xmm0; jae $k; vmovss xmm1, dword ptr [rip + K_TWO]; $k:', 1)
for a in (0x119965, 0x119a31): C(a, 'vucomiss xmm1, xmm0; jae $k; vmovss xmm1, dword ptr [rip + K_TWO]; $k: @1')

# --- counts
C(0x118efe, '@; shl dword ptr [rax + rcx + 0x10], 1; test r14d, r14d')           # the test before the site is used by the je after it
C(0x11baf8, '@; lea rsi, [rsi + rsi]')
C(0x11bed4, '@; lea rsi, [rsi + rsi]')
C(0x11f51f, '@0; add eax, eax; @1')                                              # also 11f522
C(0x12086d, 'add eax, eax; @')
C(0x122d45, '@0; @1; add eax, eax; @2', 3)                                       # 122d4b; 122d4e is a jump target
C(0x1c04b4, 'lea esi, [rsi + rsi + 2]; @1')
C(0x1d8bd8, 'add ebx, ebx; @')
C(0x1d8eac, 'add eax, 2; @1')
C(0x1e6fd5, '@0; add r8d, r8d; @1')
C(0x1e7013, '@0; add ecx, ecx; @1')
C(0x2c379b, 'add eax, eax; @')
C(0x2e3b07, '@; add eax, eax')
C(0x313e2c, '@0; add esi, esi; @1')
for a in (0x372869, 0x374a69): C(a, '@; add ecx, ecx')                           # 374a70 is the same edit as 374a69
for a in (0x372963, 0x374b63): C(a, '@; add eax, eax')                           # 374b6a is the same edit as 374b63
for a in (0x376d45, 0x379835, 0x37c305): C(a, 'lea ecx, [rcx + rcx]; @')
for a in (0x376e4e, 0x37993e, 0x37c40e): C(a, 'lea eax, [rax + rax]; @')
C(0x3ef072, 'add esi, esi; @')
C(0x3f8a5e, 'add ecx, ecx; @')
C(0x4051a0, '@0; cmp ax, -1; je $k; add eax, eax; $k: @1', 2)                    # 4051a4; 4051a8 is a jump target
C(0x4096f8, '@0; shr eax, 1; @1')
C(0x441c39, 'shr ecx, 1; @')
C(0x443716, 'shr ecx, 1; @')
C(0x4571f7, '@; add eax, eax; mov word ptr [r14 + 0xa], ax')
C(0x46a982, '@0; shr ecx, 1; @1')
C(0x5081b8, 'cmp edx, 0xb4; @1')
C(0x517da2, '@0; @1; test ecx, ecx; jz $k; lea ecx, [rcx + rcx - 1]; $k:', 2)    # 517da4; 517da8 is a jump target
C(0x518700, 'test al, al; jz $k; lea eax, [rax + rax + 1]; $k: @')
C(0x521a27, 'add esi, esi; @')
C(0x521b90, 'add edx, edx; @')
C(0x522040, 'add edx, edx; test si, si; js $a; add esi, esi; $a: test cx, cx; js $b; add ecx, ecx; $b: @')

# --- inlined copies of functions hooked above (found with analysis/inl.py, near.py, twins.py)
C(0x20019d, half(1) + '; @')                                                     # 1fffa7 (stick: walk/run ratio)
C(0x11c9ac, half(0) + '; @')                                                     # 11c185
C(0x116e2c, '@; ' + dbl(0))                                                      # 1193ac
C(0x118e68, '@; shl dword ptr [rax + rcx + 0x10], 1; test r14d, r14d')           # 118efe
C(0x11ba04, '@; lea rdx, [rdx + rdx]')                                           # 11baf8
C(0x516f27, 'test al, al; jz $k; lea eax, [rax + rax + 1]; $k: @')               # 518700

# --- special cases
C(0x1a0d3e, 'mov dword ptr [rbp - 0x40], esi; @')                                # keeps the parameter id (unused stack bytes)
C(0x1a0dfe, 'mov eax, dword ptr [rbp - 0x40]; cmp eax, 27; ja $k; mov edx, 0x0a000fbf; bt edx, eax; jnc $k; '
  'vmovss xmm0, dword ptr [r14]; ' + half(0) + '; vmovss dword ptr [r14], xmm0; $k: @')   # ids 0-5, 7-11, 25, 27
C(0x19cfeb, 'mov dword ptr [rbp - 0x40], esi; @')                                # 19cfd0 = second copy of 1a0d20, the one nearly all callers use (speeds of all characters)
C(0x19d0af, 'mov eax, dword ptr [rbp - 0x40]; cmp eax, 27; ja $k; mov edx, 0x0a000fbf; bt edx, eax; jnc $k; '
  'vmovss xmm0, dword ptr [r14]; ' + half(0) + '; vmovss dword ptr [r14], xmm0; $k: @')
C(0x2e4909,'@0; je $n; vminss xmm1, xmm0, dword ptr [rip + K_7_60]; jmp G_2e4915; $n: vmovss xmm1, dword ptr [rip + K_0_05]; jmp G_2e4915', 3, True)
C(0x3016d0, 'cmp edi, 2; jne $n; test byte ptr [rsi + 0x40], 1; jz $n; ret; $n: @')
C(0x313080, '@0; movzx eax, byte ptr [r13]; sub eax, 0x67; cmp eax, 0xd; ja $n; mov ecx, 0x341b; bt ecx, eax; jnc $n; test sil, 1; jnz G_3135e1; $n: @1')
C(0x33127a, 'test byte ptr [rbx + 0x40], 1; jz G_3315fb; @')
C(0x3364af, '@0; and esi, -2; @1')
C(0x370366, 'cmp dword ptr [rbx + 0x44], 0; je $n; test byte ptr [rbx + 0x40], 1; jnz $n; lea rax, [rbx + 0x70]; jmp G_370564; $n: @')
C(0x43a2f9, 'mov eax, dword ptr [rbx + 0x44]; test eax, eax; je $c; test al, 1; jz G_43a2fe; $c: @')
C(0x5133c2, 'test r14b, 1; jnz G_51336b; @')
C(0x408485, 'test bl, 1; jz $a; vmovss xmm5, dword ptr [rax + 4]; jmp $k; $a: @; $k:')     # turn acceleration on every second tick
FULL = 'vmovss xmm1, dword ptr [rbp - 0x40]; vucomiss xmm0, dword ptr [rip + K_ZERO]; je $f; vucomiss xmm0, dword ptr [rip + K_ONE]; je $f; ' + half(1) + '; $f: '
C(0x412ea4, FULL + 'vsubss xmm0, xmm0, xmm1', 1)
C(0x412eeb, FULL + 'vaddss xmm0, xmm0, xmm1', 1)
SPEED15 = 'cmp dword ptr [rax + 0x20], 0x41700000; je $k; @; $k:'
C(0x3ffafb, SPEED15)
C(0x3ffbf5, SPEED15)
# next key frame at the end of a clip = the frame the clip goes to there (word +18), as PC 41976c-4197d2
C(0x3ffbf0, '@; movzx ecx, word ptr [rax + 0x16]; vcvtsi2ss xmm4, xmm4, ecx; vsubss xmm5, xmm4, dword ptr [rip + K_HALF]; vaddss xmm5, xmm5, dword ptr [rip + K_EPS]; '
  'vucomiss xmm0, xmm5; jbe $k; movzx ecx, word ptr [rax + 0x18]; vcvtsi2ss xmm5, xmm5, ecx; vucomiss xmm4, xmm5; ja $u; '
  'mov rcx, qword ptr [rbp - 0x338]; movzx ecx, word ptr [rcx + 0x96]; test cl, 0x40; jnz $u; mov rdx, qword ptr [rbp - 0x3d0]; '
  'test byte ptr [rdx + 0x2e8], 1; jz $k; test cl, 0x10; jz $k; $u: vmovaps xmm0, xmm5; $k:')


# NOT on the PC. Effect script command 2b = one-shot copy of the picture (TsEffSystemEff_CaptureDraw), e.g. for the breaking glass of Ruin Impendent (copy at frame 450). Countdowns inside
# particles end up to a frame early when they count half frames, so at C - 0.5 and C a white flash is already in the picture that the original copies clean. So: copy at C - 1.0, once.
# LASTCAP = address of the command that was done early; it is skipped until frame C is over
# 5177fd: r8d = whole frame now, ebx = whole frame of the last tick, eax = C, r13 + r12 + 14 = the command; [1a1ee948] = effect, + c = its time
C(0x5177fd, 'cmp eax, r8d; jle $n; mov rcx, qword ptr [rip + G_1a1ee948]; vmovss xmm1, dword ptr [rcx + 0xc]; vaddss xmm1, xmm1, dword ptr [rip + K_ONE]; vcvttss2si ecx, xmm1; cmp eax, ecx; jg G_517806; '
  'cmp byte ptr [r13 + r12 + 0x14], 0x2b; jne G_517750; lea ecx, [r13 + r12]; cmp dword ptr [rip + LASTCAP], ecx; je G_517750; mov dword ptr [rip + LASTCAP], ecx; jmp G_515f4d; '
  '$n: cmp byte ptr [r13 + r12 + 0x14], 0x2b; jne G_515f40; lea ecx, [r13 + r12]; cmp dword ptr [rip + LASTCAP], ecx; jne G_515f40; cmp eax, ebx; jle G_517750; '
  'mov dword ptr [rip + LASTCAP], 0; jmp G_517750', 2, True)

# C rows of edits.tsv/edits_extra.tsv that are covered at another address (row address: cave address, or None = edited in place)
MOVED = {0x11f522: 0x11f51f, 0x122695: 0x122369, 0x122d4b: 0x122d45, 0x1a0de5: 0x1a0dfe, 0x1a0df2: 0x1a0dfe, 0x374a70: 0x374a69, 0x374b6a: 0x374b63,
         0x4051a4: 0x4051a0, 0x4084a0: 0x408485, 0x4de300: 0x4de337, 0x517da4: 0x517da2, 0x1d3d27: None, 0x41878b: None}
CONST = {'K_HALF': 0.5, 'K_ONE': 1.0, 'K_TWO': 2.0, 'K_ZERO': 0.0, 'K_16TH': 0.0625, 'K_EPS': 0.0001, 'K_0_05': 0.05, 'K_7_60': 7 / 60}

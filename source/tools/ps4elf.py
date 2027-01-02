# Analysis helper for an unwrapped PS4 ELF (output of unself.py): segment mapping, imports by NID, disassembly,
# cross-references. Addresses are the ELF's own vaddrs (image base 0).
import struct, hashlib, base64, re
import capstone
from capstone import x86

NID_KEY = bytes.fromhex('518D64A635DED8C1E6B039B1C3E55230')

def nid(name):
    h = hashlib.sha1(name.encode() + NID_KEY).digest()[:8][::-1]
    return base64.b64encode(h).decode()[:11].replace('/', '-')

# Names worth recognising. Unknown imports keep their NID.
KNOWN = '''sceKernelUsleep sceKernelNanosleep sceKernelClockGettime sceKernelGetProcessTime sceKernelGetProcessTimeCounter
sceKernelGetProcessTimeCounterFrequency sceKernelReadTsc sceKernelGetTscFrequency sceKernelWaitEqueue sceKernelCreateEqueue
sceKernelAddUserEvent sceKernelTriggerUserEvent sceKernelCreateEventFlag sceKernelWaitEventFlag sceKernelSetEventFlag
sceKernelGettimeofday sceKernelSleep sceKernelGetCpumode
sceVideoOutOpen sceVideoOutClose sceVideoOutSubmitFlip sceVideoOutSetFlipRate sceVideoOutAddFlipEvent sceVideoOutAddVblankEvent
sceVideoOutWaitVblank sceVideoOutGetFlipStatus sceVideoOutGetVblankStatus sceVideoOutRegisterBuffers sceVideoOutSetBufferAttribute
sceVideoOutGetResolutionStatus sceVideoOutIsFlipPending sceVideoOutSubmitChangeBufferAttribute
sceGnmSubmitAndFlipCommandBuffers sceGnmSubmitCommandBuffers sceGnmSubmitDone sceGnmFlushGarlic sceGnmDrawInitDefaultHardwareState
sceGnmSubmitAndFlipCommandBuffersForWorkload sceGnmSubmitCommandBuffersForWorkload
scePadRead scePadReadState scePadOpen scePadSetVibration scePadSetLightBar
sceAudioOutOutput sceAudioOutOutputs sceAudioOutOpen
sceKernelOpen sceKernelWrite sceKernelClose sceKernelRead sceKernelLseek sceKernelStat
sceNetInit sceNetSocket sceNetConnect sceNetSend sceNetRecv sceNetBind sceNetSocketClose sceNetInetPton sceNetHtons
sceNetSetsockopt sceNetErrnoLoc
scePthreadCreate scePthreadMutexLock scePthreadMutexUnlock scePthreadCondWait scePthreadCondSignal scePthreadYield
sceSysmoduleLoadModule sceUserServiceGetInitialUser sceSystemServiceHideSplashScreen
pthread_create pthread_mutex_lock pthread_mutex_unlock usleep nanosleep clock_gettime gettimeofday
malloc free calloc realloc memalign memcpy memset memmove memcmp strlen strcmp strncmp strcpy strncpy strcat sprintf snprintf
vsnprintf printf puts fopen fclose fread fwrite fseek ftell sinf cosf sqrtf atan2f powf fmodf floorf ceilf tanf acosf asinf
sin cos sqrt atan2 pow fmod floor ceil exit abort
sceKernelGetModuleInfo sceKernelLoadStartModule sceKernelStopUnloadModule __error'''.split()

DT_SCE = dict(JMPREL=0x61000029, PLTRELSZ=0x6100002d, RELA=0x6100002f, RELASZ=0x61000031,
              STRTAB=0x61000035, STRSZ=0x61000037, SYMTAB=0x61000039, SYMTABSZ=0x6100003f)

class Elf:
    def __init__(self, path):
        self.d = d = open(path, 'rb').read()
        phoff, = struct.unpack_from('<Q', d, 0x20)
        phnum, = struct.unpack_from('<H', d, 0x38)
        self.ph = [struct.unpack_from('<IIQQQQQQ', d, phoff + i * 0x38) for i in range(phnum)]
        self.segs = [(p[3], p[3] + p[6], p[2], p[5], p[1]) for p in self.ph if p[0] == 1]  # va, va_end, off, filesz, flags
        self.text = next(s for s in self.segs if s[4] & 1)
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); self.cs.detail = True
        self._imports()

    def off(self, va):
        for a, b, o, fs, _ in self.segs:
            if a <= va < a + fs: return o + va - a
        return None

    def read(self, va, n):
        o = self.off(va); return self.d[o:o + n] if o is not None else None

    def u32(self, va): return struct.unpack('<I', self.read(va, 4))[0]
    def u64(self, va): return struct.unpack('<Q', self.read(va, 8))[0]
    def f32(self, va): return struct.unpack('<f', self.read(va, 4))[0]
    def f64(self, va): return struct.unpack('<d', self.read(va, 8))[0]

    def _imports(self):
        d = self.d
        dyn = next(p for p in self.ph if p[0] == 2); dl = next(p for p in self.ph if p[0] == 0x61000000)
        tags = {}
        for i in range(0, dyn[5], 16):
            t, v = struct.unpack_from('<qQ', d, dyn[2] + i); tags.setdefault(t, v)
        base = dl[2]
        strtab = base + tags[DT_SCE['STRTAB']]
        def cstr(o):
            e = d.index(b'\0', o); return d[o:e].decode()
        syms = []
        st, sz = base + tags[DT_SCE['SYMTAB']], tags[DT_SCE['SYMTABSZ']]
        for i in range(0, sz, 24):
            nm, = struct.unpack_from('<I', d, st + i); syms.append(cstr(strtab + nm))
        lookup = {nid(n): n for n in KNOWN}
        self.got = {}
        jr, jsz = base + tags[DT_SCE['JMPREL']], tags[DT_SCE['PLTRELSZ']]
        for i in range(0, jsz, 24):
            r_off, r_info, _ = struct.unpack_from('<QQq', d, jr + i)
            s = syms[r_info >> 32]; n = s.split('#')[0]
            self.got[r_off] = lookup.get(n, s)
        # PLT stubs: jmp qword ptr [rip+disp] into a GOT slot
        a, b, o, fs, _ = self.text
        self.plt = {}
        for m in re.finditer(rb'\xff\x25', d[o:o + fs]):
            va = a + m.start(); slot = va + 6 + struct.unpack_from('<i', d, o + m.start() + 2)[0]
            if slot in self.got: self.plt[va] = self.got[slot]
        self.name_of = dict(self.plt)

    def plt_of(self, name):
        return [va for va, n in self.plt.items() if n == name]

    def dis(self, va, n=60, stop_ret=False):
        out = []
        code = self.read(va, n * 15)
        for ins in self.cs.disasm(code, va):
            out.append(ins)
            if len(out) >= n or (stop_ret and ins.mnemonic in ('ret', 'int3')): break
        return out

    def fmt(self, ins):
        s = '%8x  %-8s %s' % (ins.address, ins.mnemonic, ins.op_str)
        t = self.target(ins)
        if t is not None:
            if t in self.name_of: s += '    ; ' + self.name_of[t]
            elif self.ref(ins) is not None: s += '    ; [%x]' % t
        return s

    def show(self, va, n=60, stop_ret=False):
        for ins in self.dis(va, n, stop_ret): print(self.fmt(ins))

    def target(self, ins):
        r = self.ref(ins)
        if r is not None: return r
        if ins.mnemonic in ('call', 'jmp') or ins.mnemonic.startswith('j'):
            op = ins.operands[0] if ins.operands else None
            if op is not None and op.type == x86.X86_OP_IMM: return op.imm
        return None

    def ref(self, ins):
        for op in ins.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                return ins.address + ins.size + op.mem.disp
        return None

    def calls_to(self, target):
        """Raw scan for E8 rel32 calls (and E9 jmps) to target."""
        a, b, o, fs, _ = self.text; d = self.d; out = []
        for m in re.finditer(rb'[\xe8\xe9]', d[o:o + fs]):
            i = o + m.start()
            if i + 5 > o + fs: break
            if a + m.start() + 5 + struct.unpack_from('<i', d, i + 1)[0] == target: out.append(a + m.start())
        return out

    def rip_refs(self, target, window=12):
        """Instructions whose rip-relative operand resolves to target (raw scan, verified by disassembly)."""
        a, b, o, fs, _ = self.text; d = self.d; out = []
        for k in range(o, o + fs - 4):
            disp = struct.unpack_from('<i', d, k)[0]
            end_min = a + (k - o) + 4
            rel = target - end_min
            if not (rel - disp in range(0, 5)): continue
            for back in range(1, window):
                start = a + (k - o) - back
                for ins in self.cs.disasm(self.read(start, 16), start, 1):
                    if ins.address + ins.size > a + (k - o) + 3 and self.ref(ins) == target: out.append(ins.address)
        return sorted(set(out))

    def func_start(self, va, limit=0x4000):
        """Walk back to the nearest likely function start (after int3/ret padding, or a push rbp; mov rbp,rsp)."""
        for p in range(va, va - limit, -1):
            b = self.read(p - 1, 5)
            if b[1:4] == b'\x55\x48\x89' and b[4] == 0xe5 and b[0] in (0xcc, 0xc3, 0x90, 0x00): return p
        return None

    def index(self, cache=None):
        """Linear sweep of the text segment: self.xrefs[target] = [insn addresses] for rip-relative operands and
        direct call/jmp targets. Cached as a pickle next to `cache`."""
        import os, pickle
        if cache and os.path.exists(cache):
            self.xrefs = pickle.load(open(cache, 'rb')); return self.xrefs
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cs.skipdata = True
        rx_rip = re.compile(r'\[rip ([+-]) 0x([0-9a-f]+)\]')
        a, b, o, fs, _ = self.text; xr = {}
        for addr, size, mn, ops in cs.disasm_lite(self.d[o:o + fs], a):
            t = None
            m = rx_rip.search(ops)
            if m:
                dd = int(m.group(2), 16); t = addr + size + (dd if m.group(1) == '+' else -dd)
            elif (mn == 'call' or mn.startswith('j')) and ops.startswith('0x'):
                t = int(ops, 16)
            if t is not None: xr.setdefault(t, []).append(addr)
        self.xrefs = xr
        if cache: pickle.dump(xr, open(cache, 'wb'))
        return xr

    def find(self, pattern):
        """Byte pattern with ?? wildcards, scanned over the text segment."""
        rx = b''.join(b'.' if t == '??' else re.escape(bytes([int(t, 16)])) for t in pattern.split())
        a, b, o, fs, _ = self.text
        return [a + m.start() for m in re.finditer(rx, self.d[o:o + fs], re.S)]

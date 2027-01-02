# make.py EBOOT   build the patch from the source, using the program file of your own copy of the game (CUSA05532, update 1.08).
#   EBOOT = the original, fake-signed eboot.bin (or the plain ELF made from it). The file is only read.
#   Results: out/CUSA05532.xml, out/executable/*.bps. At the end they are compared with the published files next to this folder.
#   build/ then holds game code: never share it (.gitignore keeps it out of the repository).
import hashlib, os, re, shutil, subprocess, sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.dirname(HERE)
B, O = os.path.join(HERE, 'build'), os.path.join(HERE, 'out')
sys.dont_write_bytecode = True; sys.path.insert(0, os.path.join(HERE, 'tools'))
import mkbps
ELF = '87642a2e8c5cfb7d9474daa456f1e5f9013ba8373abd36cdde8b93c599c4edf1'      # SHA-256 of the plain ELF


def rd(*p): return open(os.path.join(*p), 'rb').read()


def run(*a):
    r = subprocess.run([sys.executable, '-B', *a], cwd=HERE, capture_output=True, text=True)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    return r.stdout


def main():
    if len(sys.argv) != 2 or not os.path.isfile(sys.argv[1]): sys.exit('usage: python make.py EBOOT   (your original eboot.bin of CUSA05532, update 1.08)')
    path = os.path.abspath(sys.argv[1]); data = rd(path)
    for d in (B, O): shutil.rmtree(d, ignore_errors=True)
    os.makedirs(B); os.makedirs(os.path.join(O, 'executable')); plain = os.path.join(B, 'eboot.elf')
    if data[:4] == b'\x7fELF': fself = None; open(plain, 'wb').write(data)
    else: fself = data; run('tools/unself.py', path, plain)
    elf = rd(plain)
    if hashlib.sha256(elf).hexdigest() != ELF: shutil.rmtree(B); sys.exit('this is not the untouched program file of CUSA05532, update 1.08')
    print('building', flush=True); print(run('src/build.py').strip())
    shutil.copy(os.path.join(B, 'CUSA05532.xml'), O)
    lines = [(int(l.get('Address'), 16) - 0x400000, bytes.fromhex(l.get('Value'))) for l in ET.fromstring(rd(O, 'CUSA05532.xml')).iter('Line')]
    new_elf, new_fself = mkbps.patch(elf, fself, lines)
    for name, a, b in (('eboot.elf', elf, new_elf), ('eboot.bin', fself, new_fself)):
        if a: open(os.path.join(O, 'executable', name + '.bps'), 'wb').write(mkbps.bps(a, b))
    same = True
    for f in ['CUSA05532.xml'] + ['executable/' + f for f in sorted(os.listdir(os.path.join(O, 'executable')))]:
        s = os.path.isfile(os.path.join(REPO, f)) and rd(O, f) == rd(REPO, f); same &= s
        print('%-26s %s' % (f, 'same as the published file' if s else 'DIFFERENT from the published file'))
    print('done: ' + ('identical to the release' if same else 'built, not identical to the release (normal after a change or with other tool versions)'))


if __name__ == '__main__': main()

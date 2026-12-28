import ctypes, os, random, struct, subprocess, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../src'))
from mach import Mach
from lift import *
from unicorn import *
from unicorn.arm_const import *

AT = 0x10000
LEN = 0x80000
RT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../rt')
CTL = {
    'b',
    'bl',
    'blx',
    'bx',
    'bxns',
    'cbz',
    'cbnz',
    'tbb',
    'tbh',
    'it',
    'svc',
    'trap',
    'udf',
    'bkpt',
}


class Reg(ctypes.Structure):
    _fields_ = [
        ('r', ctypes.c_uint32 * 16),
        ('f', ctypes.c_uint32 * 4),
        ('q', ctypes.c_uint64 * 32),
        ('v', ctypes.c_uint32 * 4),
        ('x', ctypes.c_uint32 * 2),
    ]


def scan(m):
    dat = {x for a, (n, _) in m.dic.items() for x in range(a, a + n)}
    fn, got = sorted(m.fn), {}
    for i, f in enumerate(fn):
        a, e, t = f & ~1, fn[i + 1] & ~1 if i + 1 < len(fn) else m.te, f & 1
        while a < e:
            if a in dat:
                a += 2 if t else 4
                continue
            n = 4
            for a, n, _, _ in (T if t else A).disasm_lite(m.b(a, 4), a, 1):
                got.setdefault((m.b(a, n), t), a)
            a += n
    return got


def code(got):
    l = []
    for (b, t), a in got.items():
        i = next((T if t else A).disasm(b, AT), None)
        if (
            i is None
            or i.insn_name().split('.')[0] in CTL
            or 'ex' in i.insn_name()
            or i.insn_name() in ('mrc', 'mcr')
        ):
            continue
        try:
            c = lift(i, t)
        except Exception:
            continue
        k = cond(i)
        l.append((b, t, a, f'if({k}){{{c}}}' if k else c, i.mnemonic + ' ' + i.op_str))
    return l


def make(l, d):
    fs = []
    for k in range(0, len(l), 8000):
        fs.append(f'{d}/t{k}.c')
        with open(fs[-1], 'w') as f:
            f.write(
                '#include "rt.h"\n'
                + ''.join(
                    f'void t{k + j}(CPU*c){{{x[3]}}}\n' for j, x in enumerate(l[k : k + 8000])
                )
            )
    fs.append(f'{d}/m.c')
    n = range(len(l))
    with open(fs[-1], 'w') as f:
        f.write(
            '#include "rt.h"\nu8*G;void set(u8*p){G=p;}\n' + ''.join(f'void t{j}(CPU*);' for j in n)
        )
        f.write(
            '\nvoid(*TB[])(CPU*)={'
            + ','.join(f't{j}' for j in n)
            + '};void go(int i,CPU*c){TB[i](c);}\n'
        )
    cc = ['clang', '-O1', '-w', '-ffp-contract=off', '-I' + RT]
    ps = [subprocess.Popen(cc + ['-c', p, '-o', p + '.o']) for p in fs]
    assert not any([p.wait() for p in ps])
    subprocess.check_call(['clang', '-dynamiclib', '-o', d + '/t.dylib'] + [p + '.o' for p in fs])
    return ctypes.CDLL(d + '/t.dylib')


def near(a, b):
    if a == b:
        return 1
    for f in ('<2f', '<d'):
        x, y = struct.unpack(f, struct.pack('<Q', a)), struct.unpack(f, struct.pack('<Q', b))
        if all(
            p == q or (p != p and q != q) or (abs(p) < 1.2e-38 and abs(q) < 1.2e-38)
            for p, q in zip(x, y)
        ):
            return 1
    return 0


def main():
    random.seed(7)
    l = code(scan(Mach(sys.argv[1])))
    num = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    tmp = tempfile.TemporaryDirectory()
    lib = make(l, tmp.name)
    c = ctypes.CDLL(None)
    c.mmap.restype = ctypes.c_void_p
    c.memcmp.argtypes = c.memcpy.argtypes = [ctypes.c_void_p] * 2 + [ctypes.c_size_t]
    big = lambda n: c.mmap(None, ctypes.c_size_t(n), 3, 0x1042, -1, ctypes.c_longlong(0))
    h, e = big((1 << 32) + 65536), big(LEN)
    lib.set(ctypes.c_void_p(h))
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    uc.mem_map_ptr(0, LEN, 7, e)
    uc.reg_write(UC_ARM_REG_C1_C0_2, uc.reg_read(UC_ARM_REG_C1_C0_2) | 0xF << 20)
    uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
    rg = [UC_ARM_REG_R0 + k for k in range(13)] + [UC_ARM_REG_SP, UC_ARM_REG_LR]
    dr = [UC_ARM_REG_D0 + k for k in range(32)]
    c.memcpy(h, ctypes.cast(random.randbytes(LEN), ctypes.c_void_p), LEN)
    c.memcpy(e, h, LEN)
    bad, ok, cut = [], 0, 0
    for j, (b, t, a, _, s) in enumerate(l):
        hit, why = 0, ''
        for n in range(num):
            g = Reg()
            for k in range(15):
                p = random.randrange(0x30000, 0x60000) & ~7
                g.r[k] = (
                    p
                    if n % 2 == 0 or k == 13
                    else random.choice(
                        [random.getrandbits(32), random.randrange(64), p, 0, 0xFFFFFFFF]
                    )
                )
            for k in range(4):
                g.f[k], g.v[k] = random.getrandbits(1), random.getrandbits(1)
            for k in range(32):
                x = (
                    struct.pack('<2f', random.uniform(-1e5, 1e5), random.uniform(-9, 9))
                    if random.random() < 0.6
                    else struct.pack('<d', random.uniform(-1e6, 1e6))
                )
                g.q[k] = struct.unpack('<Q', x)[0]
            x = b + (b'\0\xbf' if t else b'\0\xf0 \xe3')
            ctypes.memmove(e + AT, x, len(x))
            ctypes.memmove(h + AT, x, len(x))
            uc.ctl_remove_cache(AT, AT + 16)
            uc.reg_write(UC_ARM_REG_CPSR, 0x1F | 0x20 * t | sum(g.f[k] << 31 - k for k in range(4)))
            for k in range(15):
                uc.reg_write(rg[k], g.r[k])
            for k in range(32):
                uc.reg_write(dr[k], g.q[k])
            uc.reg_write(UC_ARM_REG_FPSCR, sum(g.v[k] << 31 - k for k in range(4)))
            try:
                uc.emu_start(AT | t, AT + len(b), count=1)
            except UcError:
                c.memcpy(e, h, LEN)
                continue
            hit = 1
            lib.go(j, ctypes.byref(g))
            for k in range(15):
                if uc.reg_read(rg[k]) != g.r[k]:
                    why = f'r{k}'
            if uc.reg_read(UC_ARM_REG_CPSR) >> 28 != sum(g.f[k] << 3 - k for k in range(4)):
                why = 'flags'
            if uc.reg_read(UC_ARM_REG_FPSCR) >> 28 != sum(g.v[k] << 3 - k for k in range(4)):
                why = 'fp flags'
            for k in range(32):
                if not near(uc.reg_read(dr[k]), g.q[k]):
                    why = f'd{k}'
            if c.memcmp(e, h, LEN):
                why = 'mem'
                c.memcpy(e, h, LEN)
        cut += not hit
        if why:
            bad.append((hex(a), s, why))
        else:
            ok += hit
    print(ok, 'ok', len(bad), 'bad', cut, 'skipped')
    for x in bad[:20]:
        print(*x)


main()

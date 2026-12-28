import sys, struct, collections, os, re, glob, bisect, json
from mach import Mach
from lift import *
import meta

app, src, OUT = sys.argv[1:4]
cfg = json.load(open(app + '/app.json'))
m = Mach(src)
os.makedirs(OUT, exist_ok=True)
for p in glob.glob(OUT + '/*.[ch]'):
    os.remove(p)
dic = m.dic
dat = set()
for a, (l, t) in dic.items():
    dat.update(range(a, a + l))
ent = {f & ~1: f & 1 for f in m.fn}
st = sorted(ent)


def bnd(a):
    k = bisect.bisect_right(st, a)
    return st[k] if k < len(st) else m.te


memo = {}
err = collections.Counter()
log = []


def dec(a, th):
    if (a, th) not in memo:
        memo[a, th] = next((T if th else A).disasm(m.b(a, 4), a), None)
    return memo[a, th]


def itc(i):
    n = i.mnemonic
    cc = i.cc
    inv = (cc - 1 ^ 1) + 1
    return [cc if x == 't' else inv for x in n[1:]]


new = []


def call(t, th):
    if t in m.stub:
        return f'I{m.stub[t]}(c);'
    if not m.ta <= t < m.te:
        raise U(f'call {t:x}')
    if t not in ent:
        ent[t] = th
        new.append(t)
    return f'f_{t:x}(c);'


def fn(s, th):
    lo = st[bisect.bisect_right(st, s) - 1]
    e = bnd(s)
    todo = [s]
    code = {}
    lab = {s}

    def go(t):
        if lo <= t < e:
            lab.add(t)
            todo.append(t)
            return f'goto L{t:x};'
        return '{' + call(t, th) + 'return;}'

    while todo:
        x = todo.pop()
        its = []
        prev = []
        while x not in code:
            if not lo <= x < e:
                code[x] = (go(x), 0)
                break
            i = dec(x, th)
            if i is None or x in dat:
                code[x] = (f'trap(c,{x}u,"undecoded");return;', 0)
                err['undec'] += 1
                log.append((hex(s), hex(x)))
                break
            n = i.insn_name().split('.')[0]
            nx = x + i.size
            pc = x + (4 if th else 8)
            if n == 'it':
                its = itc(i)
                code[x] = ('', nx)
                x = nx
                continue
            it = bool(its)
            cc = its.pop(0) if its else i.cc if n not in ('cbz', 'cbnz') else 0
            cc = cc if cc not in (0, 15) else 0
            end = False
            ops = i.operands
            R = lambda k: f'c->r[{L(i, th).rn(ops[k].reg)}]'
            try:
                if n == 'b':
                    t = go(ops[-1].imm & 4294967295)
                    end = True
                elif n in ('cbz', 'cbnz'):
                    t = f"if({('!' if n == 'cbz' else '')}{R(0)}){go(ops[1].imm)}"
                elif n in ('bl', 'blx'):
                    if ops[0].type == ARM_OP_IMM:
                        t = ops[0].imm & 4294967295
                        nm = m.stub.get(t)
                        if nm == '_setjmp':
                            t = '{SETJ(c)}'
                        elif nm == '__Unwind_SjLj_Register':
                            t = 'SJREG(c);'
                        else:
                            t = call(t, th if n == 'bl' else 1 - th)
                            if nm in (
                                '___cxa_throw',
                                '___cxa_rethrow',
                                '__Unwind_SjLj_Resume',
                                '_abort',
                                '___assert_rtn',
                                '_exit',
                                '_longjmp',
                                '_objc_exception_throw',
                                '_objc_exception_rethrow',
                                '___stack_chk_fail',
                            ) or (nm and '__throw_' in nm):
                                t += 'return;'
                                end = True
                    else:
                        t = f'icall(c,{R(0)});'
                elif n in ('bx', 'bxns'):
                    end = True
                    t = 'return;' if ops[0].reg == ARM_REG_LR else f'icall(c,{R(0)});return;'
                elif n in ('tbb', 'tbh'):
                    p = pc
                    l, k = dic.get(p, (0, 0))
                    w = 1 if n == 'tbb' else 2
                    t = ''
                    end = True
                    if not l:
                        raise U('no table')
                    t = f'switch(c->r[{L(i, th).rn(ops[0].mem.index)}]){{'
                    for k in range(l // w):
                        q = p + 2 * int.from_bytes(m.b(p + k * w, w), 'little')
                        if q not in dat and q < e:
                            t += f'case {k}:{go(q)}'
                    t += f'}}trap(c,{x}u,"switch");return;'
                elif n in ('trap', 'udf', 'bkpt'):
                    t = f'trap(c,{x}u,"{n}");return;'
                    end = True
                elif n == 'svc':
                    t = f'svc(c,{x}u);'
                elif n in ('pop', 'ldm') and ops[-1].reg == ARM_REG_PC:
                    t = L(i, th).body() + 'return;'
                    end = True
                elif n == 'ldr' and ops[0].reg == ARM_REG_PC:
                    a, p = L(i, th).addr(1)
                    b = ops[1].mem.base
                    isc = prev and prev[-1].op_str == 'lr, pc'
                    if b == ARM_REG_SP:
                        t = '{' + a + p + '}return;'
                        end = True
                    else:
                        t = '{' + a + f'u32 p=r32(a);{p}icall(c,p);}}' + ('' if isc else 'return;')
                        end = not isc
                elif not th and n == 'add' and (ops[0].reg == ARM_REG_PC):
                    q = [
                        z.operands[1].imm
                        for z in prev[-8:]
                        if z.insn_name() == 'cmp' and z.operands[1].type == ARM_OP_IMM
                    ][-1]
                    t = (
                        f'switch({R(2)}){{'
                        + ''.join((f'case {k}:{go(pc + 4 * k)}' for k in range(q + 1)))
                        + '}'
                    )
                elif n == 'mov' and ops[0].reg == ARM_REG_PC:
                    if ops[1].reg == ARM_REG_LR:
                        t = 'return;'
                    else:
                        t = f'switch({R(1)}){{'
                        q = x + 2
                        while 1:
                            z = dec(q, th)
                            if z is None or z.insn_name().split('.')[0] != 'b' or z.size != 4:
                                break
                            t += f'case {q}:{go(q)}'
                            q += 4
                        t += f'}}trap(c,{x}u,"mov pc");return;'
                    end = True
                else:
                    l = L(i, th)
                    if it and th and (i.size == 2) and (n not in ('cmp', 'cmn', 'tst')):
                        l.noS = 1
                    t = l.body()
            except U as z:
                err[str(z)] += 1
                t = f'trap(c,{x}u,"{z}");return;'
                end = True
                log.append((hex(s), hex(x), i.mnemonic, i.op_str, str(z)))
            if cc:
                t = f'if({CC[cc]}){{{t}}}' if t else ''
            fall = not end or bool(cc)
            code[x] = (t, nx if fall else 0)
            prev.append(i)
            if not fall:
                break
            x = nx
        else:
            lab.add(x)
    out = [f'void f_{s:x}(CPU*c){{']
    ks = sorted(code)
    if ks[0] != s:
        out.append(f'goto L{s:x};')
    for j, x in enumerate(ks):
        t, nx = code[x]
        nxk = ks[j + 1] if j + 1 < len(ks) else None
        if x in lab:
            out.append(f'L{x:x}:;')
        if t:
            out.append(t)
        if nx and nx != nxk:
            out.append(f'goto L{nx:x};')
    out.append('}')
    return out


fns = {}
todo = sorted(ent)
while todo:
    for s in todo:
        fns[s] = fn(s, ent[s])
    todo = new[:]
    new.clear()
print(len(fns), 'functions', sum(err.values()), 'errors')
for x in log:
    print(*x)
for a in cfg['skip']:
    fns[int(a, 16)] = []
al = sorted(fns)
H = '#include "rt.h"\n#include "jmp.h"\n'
open(OUT + '/decl.h', 'w').write(
    H
    + ''.join((f'void f_{a:x}(CPU*);' for a in al))
    + '\n'
    + ''.join((f'void I{n}(CPU*);\n' for n in sorted(set(m.stub.values()))))
)
NF = 48
sz = len(al) // NF + 1
for k in range(NF):
    with open(f'{OUT}/g{k:02}.c', 'w') as f:
        f.write('#include "decl.h"\n')
        for a in al[k * sz : (k + 1) * sz]:
            f.write('\n'.join(fns[a]) + '\n')
open(OUT + '/tab.c', 'w').write(
    '#include "decl.h"\nconst u32 FN=%d;const u32 FA[]={%s};void(*const FP[])(CPU*)={%s};\n'
    % (len(al), ','.join((f'{a | ent[a]}u' for a in al)), ','.join((f'f_{a:x}' for a in al)))
)
meta.out(m, cfg, OUT)

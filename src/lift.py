from capstone import *
from capstone.arm import *
import re

T = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
A = Cs(CS_ARCH_ARM, CS_MODE_ARM)
T.detail = A.detail = True
CC = {
    1: 'c->z',
    2: '!c->z',
    3: 'c->c',
    4: '!c->c',
    5: 'c->n',
    6: '!c->n',
    7: 'c->v',
    8: '!c->v',
    9: '(c->c&&!c->z)',
    10: '(!c->c||c->z)',
    11: 'c->n==c->v',
    12: 'c->n!=c->v',
    13: '(!c->z&&c->n==c->v)',
    14: '(c->z||c->n!=c->v)',
}


class U(Exception):
    pass


RN = {'sp': 13, 'lr': 14, 'pc': 15, 'sb': 9, 'sl': 10, 'fp': 11, 'ip': 12}


class L:

    def __init__(s, i, th):
        s.i = i
        s.th = th
        s.o = i.operands
        s.nm = re.sub('\\..*', '', i.insn_name())
        s.nm = {'fmstat': 'vmrs', 'fconstd': 'vmov', 'fconsts': 'vmov', 'hint': 'nop'}.get(
            s.nm, s.nm
        )
        s.full = i.mnemonic
        s.vd = i.vector_data
        s.noS = 0

    def rn(s, r):
        n = s.i.reg_name(r)
        return RN[n] if n in RN else int(n[1:])

    def kind(s, r):
        n = s.i.reg_name(r)
        return n[0] if n not in RN else 'r'

    def pc(s):
        return s.i.address + (4 if s.th else 8)

    def R(s, r):
        n = s.rn(r)
        return f'{s.pc()}u' if n == 15 else f'c->r[{n}]'

    def sh(s, o, carry=False):
        v = s.R(o.reg)
        t = o.shift.type
        n = o.shift.value
        if t == 0:
            return (v, None)
        if t == ARM_SFT_RRX:
            return (f'({v}>>1|c->c<<31)', f'({v}&1)')
        nm = {1: 'asr', 2: 'lsl', 3: 'lsr', 4: 'ror', 6: 'asr', 7: 'lsl', 8: 'lsr', 9: 'ror'}[t]
        k = f'({s.R(n)}&255)' if t > 5 else str(n)
        return (f'{nm}({v},{k})', f'{nm}c({v},{k},c->c)')

    def op(s, k):
        o = s.o[k]
        if o.type == ARM_OP_IMM:
            v = o.imm & 4294967295
            return (f'{v}u', s.immc(v))
        if o.type == ARM_OP_REG:
            return s.sh(o)
        raise U('op')

    def immc(s, v):
        b = s.i.bytes
        if len(b) == 2:
            return None
        if s.th:
            h = b[0] | b[1] << 8
            l = b[2] | b[3] << 8
            rot = (h >> 10 & 1) << 4 | (l >> 12 & 7) << 1 | l >> 7 & 1
            return None if rot < 8 else str(v >> 31)
        return None if not b[1] & 15 else str(v >> 31)

    def ea(s, o, wide=0):
        m = o.mem
        n = s.rn(m.base)
        b = f'{s.pc() & ~3}u' if n == 15 else f'c->r[{n}]'
        if m.index:
            x = s.R(m.index)
            sf = o.shift
            if sf.type == ARM_SFT_LSL and sf.value:
                x = f'({x}<<{sf.value})'
            elif sf.type:
                x = s.sh_ix(x, sf)
            elif m.lshift:
                x = f'({x}<<{m.lshift})'
            return f"({b}{('-' if m.scale < 0 or o.subtracted else '+')}{x})"
        d = m.disp
        return f'({b}+{d & 4294967295}u)' if d else b

    def sh_ix(s, x, sf):
        return f"{ {1: 'asr', 2: 'lsl', 3: 'lsr', 4: 'ror'}[sf.type]}({x},{sf.value})"

    def addr(s, k):
        o = s.o[k]
        pre = ''
        post = ''
        e = s.ea(o)
        if s.i.writeback or getattr(s.i, 'post_index', False) or len(s.o) > k + 1:
            b = f'c->r[{s.rn(o.mem.base)}]'
            if len(s.o) > k + 1:
                p = s.o[k + 1]
                v = f'{p.imm & 4294967295}u' if p.type == ARM_OP_IMM else s.sh(p)[0]
                post = f"{b}=a{('-' if p.subtracted else '+')}{v};"
            elif getattr(s.i, 'post_index', False):
                raise U('post')
            else:
                post = f'{b}=a;'
        return (f'u32 a={e};', post)

    def nz(s, r, cy=None):
        return f'c->n={r}>>31;c->z=!{r};' + (f'c->c={cy};' if cy else '')

    def F(s, o):
        r = o.reg
        k = s.kind(r)
        n = s.rn(r)
        return f'c->f.{k}[{n}]'

    def body(s):
        i = s.i
        n = s.nm
        o = s.o
        S = i.update_flags
        if n in ('adc', 'sbc', 'rsc'):
            S = i.mnemonic[3:4] == 's'
        if s.noS:
            S = False
        f = getattr(s, 'i_' + n, None)
        if f:
            return f()
        if n in ('add', 'adds', 'adc', 'sub', 'rsb', 'sbc', 'addw', 'subw', 'rsc'):
            if len(o) == 2:
                d, a, b = (o[0], s.R(o[0].reg), s.op(1)[0])
            else:
                d, a, b = (o[0], s.R(o[1].reg), s.op(2)[0])
            if len(o) >= 2 and s.rn(o[-2 if len(o) > 2 else 0].reg) == 15:
                a = f"{(s.pc() & ~3 if n != 'add' or o[-1].type == ARM_OP_IMM else s.pc())}u"
            e = {
                'add': (a, b, '0'),
                'addw': (a, b, '0'),
                'adc': (a, b, 'c->c'),
                'sub': (a, f'~{b}', '1'),
                'subw': (a, f'~{b}', '1'),
                'sbc': (a, f'~{b}', 'c->c'),
                'rsb': (b, f'~{a}', '1'),
                'rsc': (b, f'~{a}', 'c->c'),
            }[n]
            D = s.rn(d.reg)
            if D == 15:
                raise U('pcdst')
            return f"c->r[{D}]=addc(c,{','.join(e)});" if S else f'c->r[{D}]={e[0]}+{e[1]}+{e[2]};'
        if n in ('and', 'orr', 'eor', 'bic', 'orn'):
            a = s.R(o[-2].reg if len(o) > 2 else o[0].reg)
            b, cy = s.op(len(o) - 1)
            D = s.rn(o[0].reg)
            x = {'and': '&', 'orr': '|', 'eor': '^', 'bic': '&~', 'orn': '|~'}[n]
            t = f'u32 x={a}{x}{b};'
            if S:
                t += (f'u32 k={cy};' if cy else '') + s.nz('x', 'k' if cy else None)
            return '{' + t + f'c->r[{D}]=x;}}'
        if n in ('mov', 'mvn', 'lsl', 'lsr', 'asr', 'ror', 'rrx', 'movw', 'movs', 'neg'):
            D = s.rn(o[0].reg)
            if D == 15:
                raise U('pcdst')
            if n in ('lsl', 'lsr', 'asr', 'ror') and len(o) == 2 and o[1].shift.type:
                e, cy = s.op(1)
            elif n in ('lsl', 'lsr', 'asr', 'ror'):
                a = s.R(o[1].reg if len(o) > 2 else o[0].reg)
                q = o[-1]
                k = str(q.imm) if q.type == ARM_OP_IMM else f'({s.R(q.reg)}&255)'
                e, cy = (f'{n}({a},{k})', f'{n}c({a},{k},c->c)')
            elif n == 'rrx':
                e, cy = (f'({s.R(o[1].reg)}>>1|c->c<<31)', f'({s.R(o[1].reg)}&1)')
            else:
                e, cy = s.op(1)
            if n == 'mvn':
                e = '~' + e
            t = f'u32 x={e};'
            if S:
                t += (f'u32 k={cy};' if cy else '') + s.nz('x', 'k' if cy else None)
            return '{' + t + f'c->r[{D}]=x;}}'
        if n in ('cmp', 'cmn'):
            return f"addc(c,{s.R(o[0].reg)},{('~' if n == 'cmp' else '')}{s.op(1)[0]},{int(n == 'cmp')});"
        if n in ('tst', 'teq'):
            b, cy = s.op(1)
            return (
                '{'
                + f"u32 x={s.R(o[0].reg)}{('&' if n == 'tst' else '^')}{b};"
                + (f'u32 k={cy};' if cy else '')
                + s.nz('x', 'k' if cy else None)
                + '}'
            )
        m = re.fullmatch('(ldr|str)(b|h|sb|sh|d|ex|exb|exh|exd)?t?', n)
        if m:
            ld = m[1] == 'ldr'
            z = m[2] or ''
            if z.startswith('ex'):
                if z == 'exd':
                    raise U('exd')
                w = {'ex': 32, 'exb': 8, 'exh': 16}[z]
                if ld:
                    return (
                        '{' + f'u32 a={s.ea(o[1])};c->ex=a;c->r[{s.rn(o[0].reg)}]=c->exv=r{w}(a);}}'
                    )
                return (
                    '{'
                    + f'u32 a={s.ea(o[2])};u{w} e=(u{w})c->exv;c->r[{s.rn(o[0].reg)}]=!(c->ex==a&&__atomic_compare_exchange_n((u{w}*)(G+a),&e,(u{w}){s.R(o[1].reg)},0,5,5));c->ex=~0u;}}'
                )
            if z == 'd':
                a, p = s.addr(2)
                x, y = (o[0].reg, o[1].reg)
                if ld:
                    return (
                        '{'
                        + a
                        + f'u32 x=r32(a),y=r32(a+4);{p}c->r[{s.rn(x)}]=x;c->r[{s.rn(y)}]=y;}}'
                    )
                return '{' + a + f'u32 x={s.R(x)},y={s.R(y)};{p}w32(a,x);w32(a+4,y);}}'
            a, p = s.addr(1)
            D = s.rn(o[0].reg)
            if ld:
                e = {
                    '': 'r32(a)',
                    'b': 'r8(a)',
                    'h': 'r16(a)',
                    'sb': '(u32)(s8)r8(a)',
                    'sh': '(u32)(s16)r16(a)',
                }[z]
                if D == 15:
                    raise U('ldrpc')
                return '{' + a + f'u32 x={e};{p}c->r[{D}]=x;}}'
            w = {'': 32, 'b': 8, 'h': 16}[z]
            return '{' + a + f'u32 x={s.R(o[0].reg)};{p}w{w}(a,(u{w})x);}}'
        if n in (
            'push',
            'pop',
            'ldm',
            'stm',
            'ldmdb',
            'stmdb',
            'ldmib',
            'stmib',
            'ldmda',
            'stmda',
            'vpush',
            'vpop',
            'vldmia',
            'vstmia',
            'vldmdb',
            'vstmdb',
        ):
            v = n[0] == 'v'
            if n[-4:] == 'push':
                b = 13
                L = o
                wb = 1
                st = 1
                db = 1
            elif n[-3:] == 'pop':
                b = 13
                L = o
                wb = 1
                st = 0
                db = 0
            else:
                b = s.rn(o[0].reg)
                L = o[1:]
                wb = i.writeback
                st = 'st' in n
                db = n.endswith('db')
            ib = n.endswith('ib')
            if n.endswith('da'):
                raise U('da')
            w = 8 if v and s.kind(L[0].reg) == 'd' else 4
            N = len(L) * w
            t = f"u32 a=c->r[{b}]{(f'-{N}' if db else '+4' if ib else '')};"
            for k, q in enumerate(L):
                x = s.F(q) if v else f'c->r[{s.rn(q.reg)}]'
                if v:
                    x = x.replace('.s[', '.w[').replace('.d[', '.q[')
                rx = s.rn(q.reg)
                if st:
                    t += f'w{w * 8}(a+{k * w},{x});'
                elif not v and rx in (15,):
                    t += f'u32 p=r32(a+{k * w});'
                elif not v and rx == b:
                    t += f'u32 q=r32(a+{k * w});'
                else:
                    t += f'{x}=r{w * 8}(a+{k * w});'
            rs = [s.rn(q.reg) for q in L] if not v else []
            if wb:
                t += f"c->r[{b}]=a{('' if db else f'+{N - (4 if ib else 0)}')};"
            if not st and b in rs:
                t += f'c->r[{b}]=q;'
            if not st and 15 in rs:
                t += 'c->r[15]=p;'
            return '{' + t + '}'
        if n in (
            'mul',
            'mla',
            'mls',
            'umull',
            'smull',
            'umlal',
            'smlal',
            'smmul',
            'smmla',
            'smmls',
            'sdiv',
            'udiv',
        ) or n.startswith(('smulb', 'smult', 'smlab', 'smlat')):
            r = [s.R(q.reg) for q in o]
            D = r[0]
            if n == 'mul':
                a, b = (r[1], r[2]) if len(r) > 2 else (r[0], r[1])
                return '{' + f'u32 x={a}*{b};' + (s.nz('x') if S else '') + f'{D}=x;}}'
            if n == 'mla':
                return f'{D}={r[1]}*{r[2]}+{r[3]};'
            if n == 'mls':
                return f'{D}={r[3]}-{r[1]}*{r[2]};'
            if n in ('umull', 'smull'):
                t = 'u64' if n[0] == 'u' else 's64)(s32'
                return (
                    '{'
                    + f'u64 x=(u64)(({t}){r[2]}*({t}){r[3]});{r[0]}=(u32)x;{r[1]}=(u32)(x>>32);}}'
                )
            if n in ('umlal', 'smlal'):
                t = 'u64' if n[0] == 'u' else 's64)(s32'
                return (
                    '{'
                    + f'u64 x=(u64)(({t}){r[2]}*({t}){r[3]})+((u64){r[1]}<<32|{r[0]});{r[0]}=(u32)x;{r[1]}=(u32)(x>>32);}}'
                )
            rr = '+0x80000000ll' if s.full.split('.')[0].endswith('r') else ''
            p = f'(s64)(s32){r[1]}*(s32){r[2]}'
            if n == 'smmul':
                return f'{D}=(u32)(({p}{rr})>>32);'
            if n == 'smmla':
                return f'{D}=(u32)((u64)(({p}{rr})+(s64)((u64){r[3]}<<32))>>32);'
            if n == 'smmls':
                return f'{D}=(u32)((u64)((s64)((u64){r[3]}<<32)-{p}{rr})>>32);'
            if n in ('sdiv', 'udiv'):
                return (
                    f'{D}={r[2]}?(u32)((s64)(s32){r[1]}/(s32){r[2]}):0;'
                    if n[0] == 's'
                    else f'{D}={r[2]}?{r[1]}/{r[2]}:0;'
                )
            h = lambda x, c: f"(s32)(s16)({x}>>{(16 if c == 't' else 0)})"
            if len(n) == 6:
                e = f'{h(r[1], n[4])}*{h(r[2], n[5])}'
            else:
                raise U(n)
            return f"{D}=(u32)({e}){('+' + r[3] if n[:4] == 'smla' else '')};"
        if n in ('uxtb', 'uxth', 'sxtb', 'sxth', 'uxtab', 'uxtah', 'sxtab', 'sxtah'):
            x = s.op(len(o) - 1)[0]
            c = {'b': '8', 'h': '16'}[n[-1]]
            e = f'(u{c})({x})' if n[0] == 'u' else f'(u32)(s{c})({x})'
            return f"c->r[{s.rn(o[0].reg)}]={(s.R(o[1].reg) + '+' if 'a' in n else '')}{e};"
        if n in ('nop', 'pld', 'dmb', 'dsb', 'isb', 'it', 'clrex', 'yield', 'pli'):
            return '__sync_synchronize();' if n in ('dmb', 'dsb') else ''
        if n[0] == 'v':
            return s.vec()
        raise U(n)

    def i_movt(s):
        D = s.rn(s.o[0].reg)
        return f'c->r[{D}]=(c->r[{D}]&0xffff)|{(s.o[1].imm & 65535) << 16}u;'

    def i_adr(s):
        return f'c->r[{s.rn(s.o[0].reg)}]={(s.pc() & ~3) + s.o[1].imm & 4294967295}u;'

    def i_clz(s):
        x = s.R(s.o[1].reg)
        return f'{s.R(s.o[0].reg)}={x}?__builtin_clz({x}):32;'

    def i_rev(s):
        return f'{s.R(s.o[0].reg)}=__builtin_bswap32({s.R(s.o[1].reg)});'

    def i_rev16(s):
        x = s.R(s.o[1].reg)
        return f'{s.R(s.o[0].reg)}=ror(__builtin_bswap32({x}),16);'

    def i_ubfx(s):
        o = s.o
        return f'{s.R(o[0].reg)}=({s.R(o[1].reg)}>>{o[2].imm})&{(1 << o[3].imm) - 1}u;'

    def i_sbfx(s):
        o = s.o
        l, w = (o[2].imm, o[3].imm)
        return f'{s.R(o[0].reg)}=(u32)((s32)({s.R(o[1].reg)}<<{32 - l - w})>>{32 - w});'

    def i_bfc(s):
        o = s.o
        m = (1 << o[2].imm) - 1 << o[1].imm
        return f'{s.R(o[0].reg)}&=~{m}u;'

    def i_bfi(s):
        o = s.o
        m = (1 << o[3].imm) - 1 << o[2].imm
        D = s.R(o[0].reg)
        return f'{D}=({D}&~{m}u)|(({s.R(o[1].reg)}<<{o[2].imm})&{m}u);'

    def i_pkhbt(s):
        return f'{s.R(s.o[0].reg)}=({s.R(s.o[1].reg)}&0xffff)|({s.op(2)[0]}&0xffff0000);'

    def i_pkhtb(s):
        return f'{s.R(s.o[0].reg)}=({s.R(s.o[1].reg)}&0xffff0000)|({s.op(2)[0]}&0xffff);'

    def i_uxtb16(s):
        return f'{s.R(s.o[0].reg)}={s.op(1)[0]}&0xff00ff;'

    def i_revsh(s):
        return f'{s.R(s.o[0].reg)}=(u32)(s16)__builtin_bswap16((u16){s.R(s.o[1].reg)});'

    def i_vmrs(s):
        if not s.o or 'apsr' in s.i.op_str.split(',')[0]:
            return 'c->n=c->fn;c->z=c->fz;c->c=c->fc;c->v=c->fv;'
        return f'{s.R(s.o[0].reg)}=c->fn<<31|c->fz<<30|c->fc<<29|c->fv<<28;'

    def i_vmsr(s):
        return ''

    def lanes(s, r):
        k = s.kind(r)
        n = s.rn(r)
        return (n, 1) if k == 'd' else (2 * n, 2)

    def vec(s):
        o = s.o
        n = s.nm
        sf = s.full.split('.', 1)[1] if '.' in s.full else ''
        ks = [s.kind(q.reg) if q.type == ARM_OP_REG else '#' for q in o]
        if n in ('vldr', 'vstr'):
            x = s.F(o[0]).replace('.s[', '.w[').replace('.d[', '.q[')
            w = 64 if ks[0] == 'd' else 32
            a = s.ea(o[1])
            return f'{x}=r{w}({a});' if n == 'vldr' else f'w{w}({a},{x});'
        if n in ('vld1', 'vst1'):
            M = [k for k, q in enumerate(o) if q.type == ARM_OP_MEM][0]
            R = o[:M]
            m = o[M].mem
            if any((q.vector_index >= 0 for q in R)):
                w = int(sf)
                q = R[0]
                b = s.rn(q.reg) * 8 + q.vector_index * w // 8
                t = f'u32 a=c->r[{s.rn(m.base)}];'
                N = w // 8
                t += (
                    f'memcpy(c->f.b+{b},G+a,{N});'
                    if n == 'vld1'
                    else f'memcpy(G+a,c->f.b+{b},{N});'
                )
            else:
                if '[]' in s.i.op_str:
                    raise U('dup')
                L = [x for q in R for x in range(s.lanes(q.reg)[0], sum(s.lanes(q.reg)))]
                N = 8 * len(L)
                t = f'u32 a=c->r[{s.rn(m.base)}];'
                for k, x in enumerate(L):
                    t += (
                        f'c->f.q[{x}]=r64(a+{8 * k});'
                        if n == 'vld1'
                        else f'w64(a+{8 * k},c->f.q[{x}]);'
                    )
            if len(o) > M + 1:
                t += f'c->r[{s.rn(m.base)}]=a+{s.R(o[M + 1].reg)};'
            elif m.index:
                t += f'c->r[{s.rn(m.base)}]=a+{s.R(m.index)};'
            elif s.i.writeback:
                t += f'c->r[{s.rn(m.base)}]=a+{N};'
            return '{' + t + '}'
        if n == 'vmov' and 'r' in ks:
            if len(o) == 2 and o[0].vector_index < 0 and (o[1].vector_index < 0):
                a, b = [
                    s.R(q.reg) if k == 'r' else s.F(q).replace('.s[', '.w[') for q, k in zip(o, ks)
                ]
                return f'{a}={b};'
            if len(o) == 2:
                g = 0 if ks[0] == 'r' else 1
                q = o[1 - g]
                w = int(re.sub('\\D', '', sf) or 32)
                t = {8: 'u8', 16: 'u16', 32: 'u32'}[w]
                x = f'(({t}*)&c->f.q[{s.rn(q.reg)}])[{q.vector_index}]'
                if g:
                    return f'{x}=({t}){s.R(o[1].reg)};'
                return f"{s.R(o[0].reg)}={('(u32)(s%d)' % w if sf[:1] == 's' else '')}{x};"
            if len(o) == 3:
                if ks[0] == 'd':
                    return f'c->f.q[{s.rn(o[0].reg)}]={s.R(o[1].reg)}|(u64){s.R(o[2].reg)}<<32;'
                return (
                    '{'
                    + f'u64 x=c->f.q[{s.rn(o[2].reg)}];{s.R(o[0].reg)}=(u32)x;{s.R(o[1].reg)}=(u32)(x>>32);}}'
                )
            if len(o) == 4:
                p = lambda q: s.R(q.reg) if s.kind(q.reg) == 'r' else s.F(q).replace('.s[', '.w[')
                return '{' + f'u32 x={p(o[2])},y={p(o[3])};{p(o[0])}=x;{p(o[1])}=y;}}'
        sca = (
            ks[0] == 's'
            or (ks[0] == 'd' and sf.split('.')[0] == 'f64')
            or (ks[0] == 'd' and sf.startswith('f64'))
            or ('s' in ks)
        )
        if sca:
            if n in ('vcmp', 'vcmpe'):
                return f"fcmp(c,{s.F(o[0])},{(s.F(o[1]) if len(o) > 1 and o[1].type == ARM_OP_REG else '0.0')});"
            D = s.F(o[0])
            ty = 'float' if ks[0] == 's' else 'double'
            q = lambda k: s.F(o[k])
            if n == 'vmov':
                if o[1].type == ARM_OP_FP:
                    return f"{D}={float(o[1].fp)!r}{('f' if ty == 'float' else '')};"
                return f'{D}={q(1)};'.replace('.s[', '.w[').replace('.d[', '.q[')
            if n in ('vadd', 'vsub', 'vmul', 'vdiv', 'vnmul'):
                a, b = (q(1), q(2)) if len(o) > 2 else (q(0), q(1))
                e = f"{a}{ {'vadd': '+', 'vsub': '-', 'vmul': '*', 'vdiv': '/', 'vnmul': '*'}[n]}{b}"
                return f"{D}={('-(' + e + ')' if n == 'vnmul' else e)};"
            if n in ('vmla', 'vmls', 'vnmla', 'vnmls'):
                sg = {
                    'vmla': ('', '+'),
                    'vmls': ('', '-'),
                    'vnmla': ('-', '-'),
                    'vnmls': ('-', '+'),
                }[n]
                return '{' + f'{ty} x={q(1)}*{q(2)};{D}={sg[0]}{D}{sg[1]}x;}}'
            if n in ('vneg', 'vabs', 'vsqrt'):
                u = 'w' if ty == 'float' else 'q'
                z = '0x80000000u' if ty == 'float' else '0x8000000000000000ull'
                r = lambda k: q(k).replace('.s[', '.w[').replace('.d[', '.q[')
                if n == 'vsqrt':
                    return f"{D}={('sqrtf' if ty == 'float' else 'sqrt')}({q(1)});"
                return f"{r(0)}={r(1)}{('^' + z if n == 'vneg' else '&~' + z)};"
            if n in ('vcvt', 'vcvtr'):
                a, b = sf.split('.')[:2]
                if len(o) > 2:
                    raise U('fixcvt')
                W = lambda k: s.F(o[k]).replace('.s[', '.w[')
                if a in ('s32', 'u32'):
                    if n == 'vcvtr':
                        raise U('vcvtr')
                    return f'{W(0)}=(u32)f2{a[0]}({q(1)});'
                if b in ('s32', 'u32'):
                    return f"{D}=({ty})({('s32' if b == 's32' else 'u32')}){W(1)};"
                return f'{D}=({ty}){q(1)};'
            raise U(n + '.' + sf)
        a, N = s.lanes(o[0].reg)
        t = ''
        if n in ('vorr', 'vand', 'veor', 'vbic', 'vmvn') or (
            n == 'vmov' and o[1].type == ARM_OP_REG
        ):
            if n == 'vmvn' and o[1].type == ARM_OP_IMM:
                w = int(sf[1:])
                v = ~o[1].imm & (1 << w) - 1
                Q = sum((v << w * k for k in range(64 // w)))
                return ''.join((f'c->f.q[{a + k}]={Q}ull;' for k in range(N)))
            if any((q.type != ARM_OP_REG for q in o)):
                raise U(n + ' imm')
            b = s.lanes(o[1].reg)[0]
            d = s.lanes(o[-1].reg)[0]
            x = {'vorr': '|', 'vand': '&', 'veor': '^', 'vbic': '&~'}.get(n)
            for k in range(N):
                t += f'c->f.q[{a + k}]=' + (
                    f'c->f.q[{b + k}]{x}c->f.q[{d + k}];'
                    if x
                    else f"{('~' if n == 'vmvn' else '')}c->f.q[{d + k}];"
                )
            return t
        if n in ('vmov', 'vmvn') and o[1].type in (ARM_OP_IMM, ARM_OP_FP):
            import struct

            w = int(sf[1:])
            v = (
                struct.unpack('<I', struct.pack('<f', o[1].fp))[0]
                if o[1].type == ARM_OP_FP
                else o[1].imm & (1 << w) - 1
            )
            if n == 'vmvn':
                v ^= (1 << w) - 1
            Q = sum((v << w * k for k in range(64 // w)))
            return ''.join((f'c->f.q[{a + k}]={Q}ull;' for k in range(N)))
        P = {
            'f32': 'float',
            'i32': 'u32',
            'i16': 'u16',
            'i8': 'u8',
            's32': 's32',
            'u32': 'u32',
            's16': 's16',
            'u16': 'u16',
            '32': 'u32',
            '16': 'u16',
            '8': 'u8',
            'i64': 'u64',
            's64': 's64',
            'u64': 'u64',
            '64': 'u64',
            's8': 's8',
            'u8': 'u8',
        }
        ty = P.get(sf.split('.')[0])
        E = {
            'vadd': 'x[k]+y[k]',
            'vsub': 'x[k]-y[k]',
            'vmul': 'x[k]*y[k]',
            'vmin': 'x[k]<y[k]?x[k]:y[k]',
            'vmax': 'x[k]>y[k]?x[k]:y[k]',
            'vmla': 'd[k]+x[k]*y[k]',
            'vmls': 'd[k]-x[k]*y[k]',
        }
        if ty and n in E and (len(o) == 3) and all((k in 'dq' for k in ks)) and (ks[0] == ks[2]):
            C = 8 * N // int(sf[1:]) * 1
            C = 64 * N // int(re.sub('\\D', '', sf.split('.')[0]))
            y = f'memcpy(y,&c->f.q[{s.lanes(o[2].reg)[0]}],{8 * N});'
            if o[2].vector_index >= 0:
                y = f'for(int k=0;k<{C};k++)y[k]=(({ty}*)&c->f.q[{s.rn(o[2].reg)}])[{o[2].vector_index}];'
            return (
                '{'
                + f'{ty} d[{C}],x[{C}],y[{C}];memcpy(d,&c->f.q[{a}],{8 * N});memcpy(x,&c->f.q[{s.lanes(o[1].reg)[0]}],{8 * N});{y}for(int k=0;k<{C};k++)d[k]=({ty})({E[n]});memcpy(&c->f.q[{a}],d,{8 * N});}}'
            )
        if n == 'vcvt' and len(o) == 2:
            p, q = sf.split('.')[:2]
            C = 2 * N
            b = s.lanes(o[1].reg)[0]
            if {p, q} <= {'f32', 's32', 'u32'}:
                X = P[q]
                Y = P[p]
                e = f'({Y})f2{p[0]}(x[k])' if p != 'f32' else '(float)x[k]'
                return (
                    '{'
                    + f'{X} x[{C}];{Y} d[{C}];memcpy(x,&c->f.q[{b}],{8 * N});for(int k=0;k<{C};k++)d[k]={e};memcpy(&c->f.q[{a}],d,{8 * N});}}'
                )
        if n in ('vneg', 'vabs') and sf == 'f32':
            b = s.lanes(o[1].reg)[0]
            return ''.join(
                (
                    f'c->f.q[{a + k}]=c->f.q[{b + k}]'
                    + ('^0x8000000080000000ull;' if n == 'vneg' else '&~0x8000000080000000ull;')
                    for k in range(N)
                )
            )
        if n == 'vaddl' and sf == 'u32':
            x, y = (s.rn(o[1].reg), s.rn(o[2].reg))
            return (
                '{'
                + f'u64 p=(u64)c->f.w[{2 * x}]+c->f.w[{2 * y}],q=(u64)c->f.w[{2 * x + 1}]+c->f.w[{2 * y + 1}];c->f.q[{a}]=p;c->f.q[{a + 1}]=q;}}'
            )
        if n == 'vdup' and ks[1] == 'r':
            C = 64 * N // int(sf)
            return (
                '{' + f'for(int k=0;k<{C};k++)((u{sf}*)&c->f.q[{a}])[k]=(u{sf}){s.R(o[1].reg)};}}'
            )
        raise U(n + '.' + sf)


def lift(i, th):
    l = L(i, th)
    return l.body()


def cond(i):
    return CC.get(i.cc)

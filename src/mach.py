import struct


class Mach:

    def __init__(s, p):
        d = s.d = open(p, 'rb').read()
        if d[:4] == b'\xca\xfe\xba\xbe':
            for i in range(struct.unpack_from('>I', d, 4)[0]):
                c, k, o, n, _ = struct.unpack_from('>5I', d, 8 + 20 * i)
                if c == 12 and k & 255 in (9, 11, 6):
                    d = s.d = d[o : o + n]
                    break
        if d[:4] != b'\xce\xfa\xed\xfe':
            raise SystemExit('need a 32-bit arm binary')
        s.seg, s.sec, lc, o = ([], {}, {}, 28)
        for _ in range(s.i32(16)):
            c, n = (s.i32(o), s.i32(o + 4))
            if c == 1:
                va, vs, fo, fs = struct.unpack_from('<4I', d, o + 24)
                s.seg.append((va, vs, fo, fs))
                for i in range(s.i32(o + 48)):
                    q = o + 56 + 68 * i
                    s.sec[s.txt(q, 16)] = struct.unpack_from('<9I', d, q + 32)
            else:
                lc.setdefault(c, o)
            o += n
        if 33 in lc and s.i32(lc[33] + 16):
            raise SystemExit('binary is still encrypted')
        s.base = next((g[0] for g in s.seg if g[3]))
        s.end = max((g[0] + g[1] for g in s.seg))
        s.ta, n = s.sec['__text'][:2]
        s.te = s.ta + n
        s.sym(lc)
        s.fun(lc)
        s.bind = {}
        l = [k for k in (34, 2147483682) if k in lc]
        if l:
            y = struct.unpack_from('<10I', d, lc[l[0]] + 8)
            for i in (2, 6, 4):
                s.link(y[i], y[i + 1])
        s.objc()

    def i32(s, o):
        return struct.unpack_from('<I', s.d, o)[0]

    def txt(s, o, n=None):
        e = s.d.index(b'\x00', o)
        if n:
            e = min(e, o + n)
        return s.d[o:e].decode('latin1')

    def off(s, a):
        for va, vs, fo, fs in s.seg:
            if va <= a < va + fs:
                return fo + a - va

    def b(s, a, n):
        o = s.off(a)
        return b'' if o is None else s.d[o : o + n]

    def r(s, a):
        return s.i32(s.off(a))

    def str(s, a):
        return s.txt(s.off(a))

    def leb(s, p, g=0):
        r = k = 0
        while 1:
            b = s.d[p]
            p += 1
            r |= (b & 127) << k
            k += 7
            if b < 128:
                return (r - (1 << k) if g and b & 64 else r, p)

    def sym(s, lc):
        o, n, t = struct.unpack_from('<3I', s.d, lc[2] + 8)
        l, s.own = ([], {})
        for i in range(n):
            x, k, _, _, v = struct.unpack_from('<IBBHI', s.d, o + 12 * i)
            l.append(s.txt(t + x))
            if k & 14 == 14 and (not k & 224):
                s.own[l[-1]] = v
        q, s.stub = (s.i32(lc[11] + 56), {})
        for v in s.sec.values():
            if v[6] & 255 == 8:
                for i in range(v[1] // v[8]):
                    s.stub[v[0] + i * v[8]] = l[s.i32(q + 4 * (v[7] + i))]

    def fun(s, lc):
        p, n = struct.unpack_from('<2I', s.d, lc[38] + 8)
        e, a, s.fn = (p + n, s.base, [])
        while p < e and s.d[p]:
            x, p = s.leb(p)
            a += x
            s.fn.append(a)
        s.dic = {}
        if 41 in lc:
            p, n = struct.unpack_from('<2I', s.d, lc[41] + 8)
            for q in range(p, p + n, 8):
                x, k, t = struct.unpack_from('<IHH', s.d, q)
                s.dic[x + s.base] = (k, t)

    def link(s, p, n):
        e, a, m = (p + n, 0, '')
        while p < e:
            b = s.d[p]
            p += 1
            o, i = (b & 240, b & 15)
            if o == 32:
                _, p = s.leb(p)
            elif o == 64:
                m = s.txt(p)
                p += len(m) + 1
            elif o == 96:
                _, p = s.leb(p, 1)
            elif o == 112:
                x, p = s.leb(p)
                a = s.seg[i][0] + x
            elif o == 128:
                x, p = s.leb(p)
                a = a + x & 4294967295
            elif o in (144, 160, 176):
                s.bind.setdefault(a, m)
                a += 4
                if o == 160:
                    x, p = s.leb(p)
                    a = a + x & 4294967295
                if o == 176:
                    a += 4 * i
            elif o == 192:
                c, p = s.leb(p)
                x, p = s.leb(p)
                for _ in range(c):
                    s.bind.setdefault(a, m)
                    a = a + 4 + x & 4294967295

    def meth(s, a):
        if not a:
            return []
        g = range(a + 8, a + 8 + 12 * s.r(a + 4), 12)
        return [(s.str(s.r(i)), s.str(s.r(i + 4)), s.r(i + 8)) for i in g]

    def prot(s, a):
        if not a:
            return []
        return [s.str(s.r(s.r(a + 4 + 4 * i) + 4)) for i in range(s.r(a))]

    def ptrs(s, k):
        a, n = s.sec.get(k, (0, 0))[:2]
        return [s.r(x) for x in range(a, a + n, 4)]

    def name(s, a):
        n = s.bind.get(a)
        if n:
            return n.split('$_')[-1]
        c = s.r(a)
        return s.str(s.r((s.r(c + 16) & ~3) + 16)) if c else ''

    def objc(s):
        s.cls, s.mth = ([], [])
        for c in s.ptrs('__objc_classlist'):
            o = s.r(c + 16) & ~3
            m = s.r(s.r(c) + 16) & ~3
            n = s.str(s.r(o + 16))
            s.cls.append((c, n, s.name(c + 4), s.r(o + 8), ','.join(s.prot(s.r(o + 24)))))
            for k, l in ((0, s.r(o + 20)), (1, s.r(m + 20))):
                s.mth += [(n, k, *x) for x in s.meth(l)]
        for c in s.ptrs('__objc_catlist'):
            n = s.name(c + 4)
            for k in (0, 1):
                s.mth += [(n, k + 2, *x) for x in s.meth(s.r(c + 8 + 4 * k))]

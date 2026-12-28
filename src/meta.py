def q(s):
    return '"' + (s or '').replace('\\', '\\\\').replace('"', '\\"') + '"'


def arr(t, l):
    return 'const %s[]={%s};\n' % (t, ',\n'.join(l) or '{0}')


def out(m, cfg, d):
    syms = sorted(set(m.bind.values()))
    ix = {s: i for i, s in enumerate(syms)}
    st = sorted(set(m.stub.values()))
    fn = {f & ~1 for f in m.fn}
    own = {s: m.own[s] & ~1 for s in st if m.own.get(s, 0) & ~1 in fn}
    w = '#include "core.h"\n'
    w += ''.join((f'void I{s}(CPU*);\n' for s in st))
    w += ''.join((f'void f_{a:x}(CPU*);void I{s}(CPU*c){{f_{a:x}(c);}}\n' for s, a in own.items()))
    for s in st:
        if s not in own:
            w += f'__attribute__((weak)) void I{s}(CPU*c){{trap(c,0,"no {s}");}}\n'
    w += arr('Sym SYMS', [f"{{{q(s)},{('I' + s if s in st else 0)}}}" for s in syms])
    w += arr('Bind BINDS', [f'{{{a},{ix[s]}}}' for a, s in sorted(m.bind.items())])
    w += arr('char*const OWN', [q(s) for s in syms if s in m.own] + ['0'])
    w += arr('GCls CLS', ['{%d,%s,%s,%d,%s}' % (a, q(n), q(u), z, q(p)) for a, n, u, z, p in m.cls])
    w += arr(
        'GMeth METH', ['{%s,%d,%s,%s,%d}' % (q(n), k, q(s), q(t), i) for n, k, s, t, i in m.mth]
    )
    w += (
        arr('u32 SEGS', [f'{x}' for x in m.seg])
        .replace('[]', '[][4]')
        .replace('(', '{')
        .replace(')', '}')
    )
    a, n = m.sec.get('__objc_selrefs', (0, 0))[:2]
    c, e = m.sec.get('__cfstring', (0, 0))[:2]
    i, k = m.sec.get('__mod_init_func', (0, 0))[:2]
    w += f'const u32 SELR={a},SELRN={n // 4},CFS={c},CFSE={c + e},INI={i},ININ={k // 4};\n'
    l = (len(syms), len(m.bind), len(m.cls), len(m.mth), len(m.seg))
    w += 'const int NSYM=%d,NBIND=%d,NCLS=%d,NMETH=%d,NSEG=%d;\n' % l
    open(d + '/meta.c', 'w').write(w)
    v, z = (cfg['view'], cfg['scale'])
    r = ','.join(('{%s,%s}' % tuple(x) for x in cfg['drop'])) or '{0,0}'
    x = {'BASE': m.base, 'END': m.end, 'MAIN': cfg['main'], 'VW': f'{v[0]}.0', 'VH': f'{v[1]}.0'}
    x |= {'VS': z, 'NAME': q(cfg['name']), 'MODEL': q(cfg['model']), 'DROP': r}
    open(d + '/cfg.h', 'w').write(''.join((f'#define {a} {b}\n' for a, b in x.items())))

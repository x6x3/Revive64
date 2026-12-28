#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include "core.h"
#include <dlfcn.h>
#include <pthread.h>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>
#include <mutex>
extern "C" u32 erep;
@interface NSInvocation (P)
- (void)invokeUsingIMP:(IMP)i;
@end
#undef IMP
#define GI(n) extern "C" void I_##n(CPU *c)
static std::recursive_mutex MX;
typedef std::lock_guard<std::recursive_mutex> LK;

struct Cell {
  id h;
  int n;
  u32 g;
  bool own, q;
  u32 buf;
};

static std::unordered_map<void *, Cell *> H2;
static std::unordered_map<u32, Cell *> G2;
static std::vector<Cell *> DQ;
static std::vector<u32> TMP;

struct GF {
  u32 f;
  const char *t;
};

static bool sdk(u32 a) {
  static const u32 z[][2] = {DROP};
  for (auto &q : z)
    if (a >= q[0] && a < q[1])
      return true;
  return false;
}

static std::unordered_map<void *, int> SK;

static bool sdkc(Class k) {
  for (; k; k = class_getSuperclass(k))
    if (SK.count((void *)k))
      return true;
  return false;
}

static std::unordered_map<void *, std::unordered_map<SEL, GF>> GM;
static std::unordered_map<void *, const GCls *> HC;
static std::unordered_map<std::string, Class> GN;
static std::unordered_map<SEL, u32> S2;
static std::unordered_map<u32, SEL> SG;

extern "C" u32 gtmp(u32 n) {
  u32 a = gnew(n);
  LK l(MX);
  TMP.push_back(a);
  return a;
}

static Class hcls(const char *n) {
  auto i = GN.find(n);
  return i != GN.end() ? i->second : objc_getClass(n);
}

static const GCls *gcls(Class k) {
  for (; k; k = class_getSuperclass(k)) {
    auto i = HC.find((void *)k);
    if (i != HC.end())
      return i->second;
  }
  return 0;
}

static Cell *mk(id o, bool adopt, int n) {
  Cell *c = new Cell{o, n, 0, false, false, 0};
  const GCls *k = object_isClass(o) ? 0 : gcls(object_getClass(o));
  u32 z = k ? k->sz : 8;
  if (z < 8)
    z = 8;
  c->g = gnew(z);
  memset(P(c->g), 0, z);
  w32(c->g, k ? k->a : 0);
  c->own = k != 0;
  if (!k && !adopt)
    CFRetain((CFTypeRef)o);
  H2[(void *)o] = c;
  G2[c->g] = c;
  return c;
}

static void later(Cell *c) {
  if (!c->own && !c->q) {
    c->q = true;
    DQ.push_back(c);
  }
}

u32 wrap(id o) {
  if (!o)
    return 0;
  LK l(MX);
  auto i = H2.find((void *)o);
  Cell *c = i != H2.end() ? i->second : mk(o, false, 0);
  if (!c->n)
    later(c);
  return c->g;
}

u32 wrapo(id o) {
  if (!o)
    return 0;
  LK l(MX);
  auto i = H2.find((void *)o);
  if (i == H2.end())
    return mk(o, true, 1)->g;
  Cell *c = i->second;
  if (!c->own) {
    c->n++;
    CFRelease((CFTypeRef)o);
  }
  return c->g;
}

static u32 fcls(Class k) {
  LK l(MX);
  auto i = H2.find((void *)k);
  if (i != H2.end())
    return i->second->g;
  Cell *c = mk((id)k, true, 1 << 20);
  return c->g;
}

id host(u32 g) {
  if (!g)
    return nil;
  LK l(MX);
  auto i = G2.find(g);
  if (i != G2.end())
    return i->second->h;
  if (g >= CFS && g < CFSE) {
    u32 n = r32(g + 12), p = r32(g + 8);
    NSString *s = (r32(g + 4) & 0x10)
                      ? [[NSString alloc] initWithBytes:P(p)
                                                 length:n * 2
                                               encoding:NSUTF16LittleEndianStringEncoding]
                      : [[NSString alloc] initWithBytes:P(p)
                                                 length:n
                                               encoding:NSUTF8StringEncoding];
    if (!s)
      s = [[NSString alloc] initWithBytes:P(p) length:n encoding:NSISOLatin1StringEncoding];
    s = (NSString *)CFStringCreateMutableCopy(0, 0, (CFStringRef)s);
    Cell *c = new Cell{s, 1 << 20, g, false, false, 0};
    G2[g] = c;
    H2[(void *)s] = c;
    return s;
  }
  rlog("host: unknown object %x isa %x", g, r32(g));
  bt(cur());
  return nil;
}

static void drain() {
  std::vector<Cell *> d;
  std::vector<u32> t;
  {
    LK l(MX);
    d.swap(DQ);
    t.swap(TMP);
  }
  for (u32 a : t)
    gdel(a);
  for (Cell *c : d) {
    id o = nil;
    {
      LK l(MX);
      c->q = false;
      if (c->n <= 0 && !((uintptr_t)c->h >> 63) && CFGetRetainCount((CFTypeRef)c->h) > 1) {
        later(c);
        continue;
      }
      if (c->n <= 0) {
        H2.erase((void *)c->h);
        G2.erase(c->g);
        if (c->buf)
          gdel(c->buf);
        gdel(c->g);
        o = c->h;
        delete c;
      }
    }
    if (o)
      CFRelease((CFTypeRef)o);
  }
}

static __thread int DEP;

static SEL gsel(u32 s) {
  if (!s)
    return 0;
  LK l(MX);
  auto i = SG.find(s);
  if (i != SG.end())
    return i->second;
  SEL x = sel_registerName(S(s));
  SG[s] = x;
  S2.emplace(x, s);
  return x;
}

static u32 selg(SEL s) {
  if (!s)
    return 0;
  LK l(MX);
  auto i = S2.find(s);
  if (i != S2.end())
    return i->second;
  const char *n = sel_getName(s);
  u32 a = gnew(strlen(n) + 1);
  strcpy(S(a), n);
  S2[s] = a;
  SG[a] = s;
  return a;
}

static GF *glook(Class k, SEL s, Class *w) {
  for (; k; k = class_getSuperclass(k)) {
    auto i = GM.find((void *)k);
    if (i != GM.end()) {
      auto j = i->second.find(s);
      if (j != i->second.end()) {
        if (w)
          *w = k;
        return &j->second;
      }
    }
  }
  return 0;
}

static const char *skq(const char *t) {
  while (strchr("rnNoORVA", *t) && *t)
    t++;
  return t;
}

static bool dbl(SEL s) {
  const char *n = sel_getName(s);
  static const char *k[] = {"imeInterval",
                            "ateWith",
                            "oubleValue",
                            "ithDouble",
                            "fterDelay",
                            "Duration",
                            "duration",
                            "urrentTime",
                            "timestamp",
                            "eginTime",
                            "systemUptime",
                            "imeoutInterval",
                            "ntervalSince",
                            "playAtTime",
                            "imeOffset",
                            "beforeDate",
                            "percentComplete",
                            "PercentComplete",
                            "setMinimumBackground",
                            "speed",
                            "fireDate",
                            0};
  for (int i = 0; k[i]; i++)
    if (strstr(n, k[i]))
      return true;
  return false;
}

static bool wid(SEL s) {
  const char *n = sel_getName(s);
  return strcasestr(n, "longlong") || strstr(n, "fileSize") || !strcmp(n, "setValue:") ||
         !strcmp(n, "value") || strstr(n, "setInt64");
}

static int cnt(const char *t, char *k) {
  int n = 0;
  const char *e = NSGetSizeAndAlignment(t, 0, 0);
  for (const char *p = t; p < e; p++) {
    if (*p == '=') {
      continue;
    }
    if (*p == '{') {
      while (*p != '=' && p < e)
        p++;
      continue;
    }
    if (strchr("dfqQiI", *p)) {
      *k = *p;
      n++;
    }
  }
  return n;
}

static u64 nsi(u32 v, bool u) {
  return v == 0x7fffffff ? (u64)NSNotFound : u ? (u64)v : (u64)(s64)(s32)v;
}

static u32 un(u64 v) { return v == (u64)NSNotFound ? 0x7fffffff : (u32)v; }

typedef void (^Blk)(void);

static id blk(u32 b) {
  if (!b)
    return nil;
  u32 f = r32(b + 12);
  u32 b2 = b;
  {
    u32 z = r32(r32(b + 16) + 4);
    b2 = gnew(z);
    memcpy(P(b2), P(b), z);
    if (r32(b + 4) & (1 << 25)) {
      u32 a[] = {b2, b};
      gcall(r32(r32(b + 16) + 8), a, 2);
    }
  }
  return [[^(id x, id y, id z) {
    u32 a[] = {b2, 0, 0, 0};
    rlog("guest block %x", f);
    gcall(f, a, 1);
  } copy] autorelease];
}

static void g2h(const char *t, SEL s, u32 * (^nx)(void), void *o) {
  t = skq(t);
  memset(o, 0, 8);
  auto g = [&] { return *nx(); };
  switch (*t) {
  case '@':
    if (t[1] == '?') {
      *(id *)o = blk(g());
      return;
    }
    *(id *)o = host(g());
    return;
  case '#':
    *(id *)o = host(g());
    return;
  case ':':
    *(SEL *)o = gsel(g());
    return;
  case 'q':
  case 'l': {
    u32 a = g();
    *(s64 *)o = wid(s) ? (s64)(a | (u64)g() << 32) : (s64)nsi(a, false);
    return;
  }
  case 'Q':
  case 'L': {
    u32 a = g();
    *(u64 *)o = wid(s) ? (a | (u64)g() << 32) : nsi(a, a != 0xffffffff);
    return;
  }
  case 'd': {
    u32 a = g();
    if (dbl(s)) {
      u64 q = a | (u64)g() << 32;
      memcpy(o, &q, 8);
    } else {
      float f;
      memcpy(&f, &a, 4);
      *(double *)o = f;
    }
    return;
  }
  case '{': {
    char k = 0;
    int n = cnt(t, &k);
    for (int i = 0; i < n; i++) {
      u32 a = g();
      if (k == 'd') {
        float f;
        memcpy(&f, &a, 4);
        ((double *)o)[i] = f;
      } else if (k == 'f')
        ((u32 *)o)[i] = a;
      else
        ((u64 *)o)[i] = nsi(a, true);
    }
    return;
  }
  case '^':
    if (t[1] == '@') {
      g();
      *(void **)o = 0;
      return;
    }
    if (t[1] == '{') {
      u32 a = g();
      LK l(MX);
      auto i = G2.find(a);
      *(void **)o = i != G2.end() ? (void *)i->second->h : PN(a);
      return;
    }
  case '*': {
    u32 a = g();
    *(void **)o = PN(a);
    return;
  }
  default:
    *(u32 *)o = g();
    return;
  }
}

static u32 inptr(id recv, void *p) {
  if (!p)
    return 0;
  if ((u8 *)p >= G && (u8 *)p < G + 0x40000000)
    return (u32)((u8 *)p - G);
  return 0;
}

static int h2g(const char *t, SEL s, const void *o, u32 *r, id recv) {
  t = skq(t);
  switch (*t) {
  case 'v':
    return 0;
  case '@':
  case '#':
    r[0] = wrap(*(id *)o);
    return 1;
  case ':':
    r[0] = selg(*(SEL *)o);
    return 1;
  case 'B':
  case 'C':
    r[0] = *(u8 *)o;
    return 1;
  case 'c':
    r[0] = (u32) * (s8 *)o;
    return 1;
  case 's':
    r[0] = (u32) * (s16 *)o;
    return 1;
  case 'S':
    r[0] = *(u16 *)o;
    return 1;
  case 'i':
  case 'I':
  case 'f':
    r[0] = *(u32 *)o;
    return 1;
  case 'q':
  case 'Q':
  case 'l':
  case 'L': {
    u64 v = *(u64 *)o;
    if (wid(s)) {
      r[0] = (u32)v;
      r[1] = (u32)(v >> 32);
      return 2;
    }
    r[0] = un(v);
    return 1;
  }
  case 'd': {
    double d = *(double *)o;
    if (dbl(s)) {
      memcpy(r, &d, 8);
      return 2;
    }
    float f = (float)d;
    memcpy(r, &f, 4);
    return 1;
  }
  case '{': {
    char k = 0;
    int n = cnt(t, &k);
    for (int i = 0; i < n; i++) {
      if (k == 'd') {
        float f = (float)((double *)o)[i];
        memcpy(r + i, &f, 4);
      } else if (k == 'f')
        r[i] = ((u32 *)o)[i];
      else
        r[i] = un(((u64 *)o)[i]);
    }
    return n;
  }
  case '*': {
    char *p = *(char **)o;
    u32 x = inptr(recv, p);
    r[0] = x ? x : gstr(p);
    return 1;
  }
  case '^': {
    void *p = *(void **)o;
    if (!p) {
      r[0] = 0;
      return 1;
    }
    u32 x = inptr(recv, p);
    if (x) {
      r[0] = x;
      return 1;
    }
    const char *n = sel_getName(s);
    if (recv && (!strcmp(n, "bytes") || !strcmp(n, "mutableBytes"))) {
      NSData *d = recv;
      u32 z = (u32)d.length;
      LK l(MX);
      Cell *c = H2[(void *)recv];
      if (c && c->buf)
        gdel(c->buf);
      u32 b = gnew(z + 1);
      memcpy(P(b), p, z);
      w8(b + z, 0);
      if (c)
        c->buf = b;
      r[0] = b;
      return 1;
    }
    if (t[1] == '{') {
      r[0] = wrap((id)p);
      return 1;
    }
    rlog("h2g ptr %s ret %s", n, t);
    r[0] = 0;
    return 1;
  }
  default:
    rlog("h2g type %s", t);
    r[0] = 0;
    return 1;
  }
}

static void fwd(id self, SEL, NSInvocation *v) {
  SEL s = v.selector;
  GF *f = glook(object_getClass(self), s, 0);
  if (!f) {
    rlog("fwd none %s %s", object_getClassName(self), sel_getName(s));
    return;
  }
  NSMethodSignature *m = v.methodSignature;
  u32 a[40];
  int n = 0;
  const char *rt = skq(m.methodReturnType);
  bool st = *rt == '{' && m.methodReturnLength > 8;
  u32 sr = 0;
  if (*rt == '{') {
    st = true;
    sr = gnew(64);
    a[n++] = sr;
  }
  a[n++] = wrap(self);
  a[n++] = selg(s);
  u8 b[256];
  for (NSUInteger i = 2; i < m.numberOfArguments; i++) {
    memset(b, 0, 64);
    [v getArgument:b atIndex:i];
    n += h2g([m getArgumentTypeAtIndex:i], s, b, a + n, nil);
  }
  bool top = !DEP;
  DEP++;
  u64 r = gcall(f->f, a, n);
  DEP--;
  u8 o[256] = {0};
  if (*rt != 'v') {
    __block u32 k = 0;
    u32 w_[2] = {(u32)r, (u32)(r >> 32)};
    u32 *w = w_;
    g2h(
        rt, s,
        ^{
          u32 *x = st ? (u32 *)P(sr + 4 * k) : &w[k];
          k++;
          return x;
        },
        o);
    [v setReturnValue:o];
  }
  if (sr)
    gdel(sr);
  if (top)
    drain();
}

static void dead(id self, SEL s) {
  LK l(MX);
  Class k = object_getClass(self);
  GF *f = glook(k, s, 0);
  auto i = H2.find((void *)self);
  if (f && i != H2.end()) {
    u32 a[] = {i->second->g, selg(s)};
    DEP++;
    gcall(f->f, a, 2);
    DEP--;
  }
  i = H2.find((void *)self);
  if (i != H2.end()) {
    Cell *c = i->second;
    H2.erase(i);
    G2.erase(c->g);
    gdel(c->g);
    delete c;
  }
  Class h = k;
  while (h && HC.count((void *)h))
    h = class_getSuperclass(h);
  while (k && !HC.count((void *)k) && k != h)
    k = class_getSuperclass(k);
  struct objc_super u = {self, h};
  ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&u, s);
}

static std::string henc(const char *t, Class sup, SEL s, bool meta, const char *pr) {
  Method m = meta ? class_getClassMethod(sup, s) : class_getInstanceMethod(sup, s);
  if (m && method_getTypeEncoding(m))
    return method_getTypeEncoding(m);
  std::string ps = pr;
  size_t q = 0;
  while (q < ps.size()) {
    size_t e = ps.find(',', q);
    if (e == std::string::npos)
      e = ps.size();
    Protocol *p = objc_getProtocol(ps.substr(q, e - q).c_str());
    if (p)
      for (int r = 0; r < 2; r++) {
        struct objc_method_description d = protocol_getMethodDescription(p, s, r, !meta);
        if (d.types)
          return d.types;
      }
    q = e + 1;
  }
  static const char *X[] = {"NSURLConnectionDelegate",
                            "NSURLConnectionDataDelegate",
                            "UIApplicationDelegate",
                            "UITextFieldDelegate",
                            "UIAlertViewDelegate",
                            "UIWebViewDelegate",
                            "AVAudioPlayerDelegate",
                            "SKPaymentTransactionObserver",
                            "SKProductsRequestDelegate",
                            "SKRequestDelegate",
                            0};
  for (int i = 0; X[i]; i++) {
    Protocol *p = objc_getProtocol(X[i]);
    if (p) {
      struct objc_method_description d = protocol_getMethodDescription(p, s, NO, !meta);
      if (!d.types)
        d = protocol_getMethodDescription(p, s, YES, !meta);
      if (d.types)
        return d.types;
    }
  }
  std::string o;
  for (const char *p = t; *p; p++) {
    if (!strncmp(p, "{CG", 3) || !strncmp(p, "{UI", 3)) {
      const char *e = NSGetSizeAndAlignment(p, 0, 0);
      for (; p < e; p++)
        o += *p == 'f' && p[-1] != 'C' ? 'd' : *p;
      p--;
      continue;
    }
    if (*p >= '0' && *p <= '9')
      continue;
    o += *p;
  }
  return o;
}

static void reg() {
  for (u32 i = 0; i < SELRN; i++) {
    u32 s = r32(SELR + 4 * i);
    gsel(s);
  }
  std::unordered_map<std::string, const GCls *> B;
  for (int i = 0; i < NCLS; i++)
    B[CLS[i].n] = &CLS[i];
  std::unordered_map<std::string, std::vector<const GMeth *>> MS;
  for (int i = 0; i < NMETH; i++)
    MS[METH[i].c].push_back(&METH[i]);
  std::function<Class(const std::string &)> mkc = [&](const std::string &n) -> Class {
    auto g = GN.find(n);
    if (g != GN.end())
      return g->second;
    auto b = B.find(n);
    if (b == B.end())
      return objc_getClass(n.c_str());
    const GCls *k = b->second;
    Class u = mkc(k->sup);
    bool root = !B.count(k->sup);
    if (!u) {
      rlog("no superclass %s for %s", k->sup, k->n);
      u = [NSObject class];
    }
    Class c = objc_allocateClassPair(u, (objc_getClass(n.c_str()) ? "MPS_" + n : n).c_str(), 0);
    Class mc = object_getClass((id)c);
    GN[n] = c;
    HC[(void *)c] = k;
    std::string ps = k->pr;
    size_t q = 0;
    while (q < ps.size()) {
      size_t e = ps.find(',', q);
      if (e == std::string::npos)
        e = ps.size();
      Protocol *p = objc_getProtocol(ps.substr(q, e - q).c_str());
      if (p)
        class_addProtocol(c, p);
      q = e + 1;
    }
    for (auto m : MS[n])
      if (sdk(m->f)) {
        SK[(void *)c] = 1;
        SK[(void *)mc] = 1;
        break;
      }
    for (auto m : MS[n]) {
      SEL s = sel_registerName(m->s);
      bool me = m->k & 1;
      Class t = me ? mc : c;
      GM[(void *)t][s] = {m->f, m->t};
      if (!strcmp(m->s, "dealloc") || !strcmp(m->s, "load") || !strcmp(m->s, "initialize") ||
          m->s[0] == '.' || !strcmp(m->s, "retain") || !strcmp(m->s, "release") ||
          !strcmp(m->s, "autorelease") || !strcmp(m->s, "retainCount") ||
          !strcmp(m->s, "allocWithZone:"))
        continue;
      class_addMethod(t, s, (IMP)_objc_msgForward, henc(m->t, u, s, me, k->pr).c_str());
    }
    if (root) {
      class_addMethod(c, @selector(dealloc), (IMP)dead, "v@:");
      class_addMethod(c, @selector(forwardInvocation:), (IMP)fwd, "v@:@");
      class_addMethod(mc, @selector(forwardInvocation:), (IMP)fwd, "v@:@");
    }
    objc_registerClassPair(c);
    Cell *z = new Cell{(id)c, 1 << 20, k->a, true, false, 0};
    H2[(void *)c] = z;
    G2[k->a] = z;
    return c;
  };
  for (int i = 0; i < NCLS; i++)
    mkc(CLS[i].n);
  for (int i = 0; i < NMETH; i++)
    if (METH[i].k > 1 && !B.count(METH[i].c)) {
      Class k = objc_getClass(METH[i].c);
      if (!k)
        continue;
      if (METH[i].k & 1)
        k = object_getClass((id)k);
      GM[(void *)k][sel_registerName(METH[i].s)] = {METH[i].f, METH[i].t};
    }
}

extern "C" u32 dat(const char *n) {
  u32 a = gnew(1024);
  memset(P(a), 0, 1024);
  if (!strncmp(n, "_OBJC_CLASS_$_", 14)) {
    Class k = objc_getClass(n + 14);
    if (!k) {
      static NSMutableSet *w;
      rlog("missing class %s", n + 14);
      return 0;
    }
    return fcls(k);
  }
  if (!strncmp(n, "_OBJC_", 6))
    return a;
  if (!strcmp(n, "___stack_chk_guard")) {
    w32(a, 0x5afe1234);
    return a;
  }
  if (!strcmp(n, "__ZNSs4_Rep20_S_empty_rep_storageE")) {
    erep = a;
    return a;
  }
  if (!strcmp(n, "__ZNSs4_Rep11_S_terminalE") || !strcmp(n, "_CGRectZero") ||
      !strcmp(n, "_CGSizeZero") || !strcmp(n, "_kCMTimeZero") ||
      !strcmp(n, "_UIBackgroundTaskInvalid"))
    return a;
  if (!strcmp(n, "_CGAffineTransformIdentity")) {
    float f[] = {1, 0, 0, 1, 0, 0};
    memcpy(P(a), f, 24);
    return a;
  }
  if (!strcmp(n, "_vm_page_size")) {
    w32(a, 4096);
    return a;
  }
  if (!strcmp(n, "___stderrp")) {
    w32(a, 0x3f700000 + 16 * 300);
    return a;
  }
  if (!strcmp(n, "__DefaultRuneLocale")) {
    for (int i = 0; i < 256; i++)
      w32(a + 0x34 + 4 * i > a + 1020 ? a : a + 0x34 + 4 * i, _DefaultRuneLocale.__runetype[i]);
    u32 b = gnew(4096);
    memset(P(b), 0, 4096);
    for (int i = 0; i < 256; i++) {
      w32(b + 0x34 + 4 * i, _DefaultRuneLocale.__runetype[i]);
      w32(b + 0x434 + 4 * i, _DefaultRuneLocale.__maplower[i]);
      w32(b + 0x834 + 4 * i, _DefaultRuneLocale.__mapupper[i]);
    }
    return b;
  }
  if (n[1] == 'k' || !strncmp(n, "_NS", 3) || !strncmp(n, "_UI", 3) || !strncmp(n, "_GK", 3) ||
      !strncmp(n, "_SK", 3) || !strncmp(n, "_SL", 3) || !strncmp(n, "_AV", 3)) {
    void **p = (void **)dlsym(RTLD_DEFAULT, n + 1);
    if (!strcmp(n, "_NSGregorianCalendar")) {
      w32(a, wrapo([@"gregorian" retain]));
      return a;
    }
    if (p && *p)
      w32(a, wrapo((id)CFRetain((CFTypeRef)*p)));
    else if (strcmp(n, "_kCFAllocatorDefault")) {
      NSString *z = [[NSString alloc] initWithUTF8String:n + 1];
      w32(a, wrapo(z));
    }
    return a;
  }
  return a;
}

static NSArray *lst(CPU *c, int i, u32 first) {
  NSMutableArray *m = [NSMutableArray array];
  u32 a = first;
  while (a) {
    id o = host(a);
    [m addObject:o ?: [NSNull null]];
    a = arg(c, i++);
  }
  return m;
}

static NSString *vfmt(CPU *c, u32 f, int i, u32 vp) {
  VA v = {c, i, vp};
  NSString *s = host(f);
  if (!s)
    return @"";
  char *r = gfmt(s.UTF8String, &v);
  return [NSString stringWithUTF8String:r] ?: @"";
}

@interface Root : UIViewController
@property(assign) UIView *game;
@end
@implementation Root

- (void)viewDidLoad {
  [super viewDidLoad];
  self.view.backgroundColor = [UIColor blackColor];
}

- (void)viewDidLayoutSubviews {
  [super viewDidLayoutSubviews];
  CGSize z = self.view.bounds.size;
  CGFloat k = MIN(z.width / VW, z.height / VH);
  self.game.transform = CGAffineTransformMakeScale(k, k);
  self.game.center = CGPointMake(z.width / 2, z.height / 2);
}

- (UIInterfaceOrientationMask)supportedInterfaceOrientations {
  return VW > VH ? UIInterfaceOrientationMaskLandscape : UIInterfaceOrientationMaskPortrait;
}

- (UIRectEdge)preferredScreenEdgesDeferringSystemGestures {
  return UIRectEdgeAll;
}

- (BOOL)prefersStatusBarHidden {
  return YES;
}

- (BOOL)prefersHomeIndicatorAutoHidden {
  return YES;
}

@end
static int TRACE = -1;

static void send(CPU *c, u32 rg, SEL s, Class sup, int b) {
  const char *n = sel_getName(s);
  if (!rg) {
    c->r[0] = c->r[1] = 0;
    return;
  }
  id o = host(rg);
  if (!o) {
    rlog("send %s to bad %x", n, rg);
    c->r[0] = 0;
    return;
  }
  Class k = sup ? sup : object_getClass(o);
  if (sdkc(object_getClass(o))) {
    static std::unordered_map<std::string, int> w;
    std::string q = std::string(object_getClassName(o)) + " " + n;
    LK l(MX);
    if (!w[q]++)
      rlog("SDK stub [%s]", q.c_str());
    c->r[0] = c->r[1] = 0;
    return;
  }
  GF *f = glook(k, s, 0);
  if (f && sdk(f->f))
    f = 0;
  if (f) {
    c->r[b] = rg;
    c->r[b + 1] = selg(s);
    icall(c, f->f);
    return;
  }
#define IS(x) (!strcmp(n, x))
  u32 a2 = arg(c, b + 2), a3 = arg(c, b + 3);
  id res = nil;
  bool cl = object_isClass(o);
  if (TRACE < 0)
    TRACE = getenv("TRACE") && *getenv("TRACE");
  if (TRACE)
    rlog("[%s %s] %x", cl ? class_getName((Class)o) : object_getClassName(o), n, a2);
  if (IS("bounds") && o == [UIScreen mainScreen]) {
    float q[] = {0, 0, MIN(VW, VH), MAX(VW, VH)};
    memcpy(P(c->r[0]), q, 16);
    return;
  }
  if (IS("scale") && o == [UIScreen mainScreen]) {
    retf(c, VS);
    return;
  }
  if (IS("canMakePayments")) {
    RET(0);
    return;
  }
  if (IS("setRootViewController:")) {
    UIViewController *v = host(a2), *r = [Root new];
    UIView *g = v.view;
    [r addChildViewController:v];
    g.autoresizingMask = 0;
    g.transform = CGAffineTransformIdentity;
    g.bounds = CGRectMake(0, 0, VW, VH);
    [r.view addSubview:g];
    ((Root *)r).game = g;
    ((UIWindow *)o).frame = [UIScreen mainScreen].bounds;
    ((UIWindow *)o).rootViewController = r;
    return;
  }
  if (IS("preferredLanguages") ||
      (IS("objectForKey:") && [o isKindOfClass:[NSUserDefaults class]] &&
       [host(a2) isEqual:@"AppleLanguages"])) {
    NSString *l = [NSLocale preferredLanguages].firstObject;
    l = [l componentsSeparatedByString:@"-"][0];
    RET(wrap([NSArray arrayWithObject:l]));
    return;
  }
  if (IS("getBytes:maxLength:usedLength:encoding:options:range:remainingRange:")) {
    NSString *q = o;
    NSUInteger L = q.length, x = arg(c, b + 7), y = arg(c, b + 8), ul = 0;
    if (x > L)
      x = L;
    if (y > L - x)
      y = L - x;
    BOOL r = [q getBytes:PN(a2)
               maxLength:a3
              usedLength:&ul
                encoding:arg(c, b + 5)
                 options:arg(c, b + 6)
                   range:NSMakeRange(x, y)
          remainingRange:0];
    u32 up = arg(c, b + 4);
    if (up)
      w32(up, (u32)ul);
    RET(r);
    return;
  }
  switch (n[0]) {
  case 'r':
    if (IS("retain")) {
      LK l(MX);
      if (!cl) {
        Cell *z = G2[rg];
        if (z->own)
          CFRetain((CFTypeRef)o);
        else
          z->n++;
      }
      RET(rg);
      return;
    }
    if (IS("release")) {
      if (cl)
        return;
      bool ow;
      {
        LK l(MX);
        Cell *z = G2[rg];
        ow = z->own;
        if (!ow && --z->n <= 0)
          later(z);
      }
      if (ow)
        CFRelease((CFTypeRef)o);
      return;
    }
    if (IS("retainCount")) {
      RET(G2[rg]->own ? CFGetRetainCount((CFTypeRef)o) : MAX(1, G2[rg]->n));
      return;
    }
    if (IS("respondsToSelector:")) {
      SEL q = gsel(a2);
      RET(glook(object_getClass(o), q, 0) || [o respondsToSelector:q]);
      return;
    }
    if (IS("raise")) {
      rlog("NSException raise %s: %s", [o name].UTF8String, [o reason].UTF8String);
      trap(c, 0, "NSException");
    }
    break;
  case 'd':
    if (IS("dealloc"))
      return;
    if (IS("drain"))
      return;
    if (IS("dictionaryWithObjectsAndKeys:"))
      goto dict;
    if (IS("dictionaryWithObjects:forKeys:count:")) {
      NSMutableDictionary *d = [NSMutableDictionary dictionary];
      u32 kk = a3, nn = arg(c, b + 4);
      for (u32 i = 0; i < nn; i++)
        [d setObject:host(r32(a2 + 4 * i)) forKey:host(r32(kk + 4 * i))];
      RET(wrap([o dictionaryWithDictionary:d]));
      return;
    }
    break;
  case 'a':
    if (IS("autorelease")) {
      LK l(MX);
      if (cl) {
        RET(rg);
        return;
      }
      Cell *z = G2[rg];
      if (z->own)
        [o autorelease];
      else if (--z->n <= 0)
        later(z);
      RET(rg);
      return;
    }
    if (IS("arrayWithObjects:")) {
      RET(wrap([o arrayWithArray:lst(c, b + 3, a2)]));
      return;
    }
    if (IS("arrayWithObjects:count:")) {
      NSMutableArray *m = [NSMutableArray array];
      for (u32 i = 0; i < a3; i++)
        [m addObject:host(r32(a2 + 4 * i))];
      RET(wrap([o arrayWithArray:m]));
      return;
    }
    if (IS("appendFormat:")) {
      [o appendString:vfmt(c, a2, b + 3, 0)];
      return;
    }
    if ((IS("alloc") || IS("allocWithZone:")) && o == [NSAutoreleasePool class]) {
      RET(wrapo([NSObject new]));
      return;
    }
    break;
  case 'i':
    if (IS("initWithObjects:")) {
      res = lst(c, b + 3, a2);
      CFRetain(o);
      res = [o initWithArray:res];
      goto ini;
    }
    if (IS("initWithObjectsAndKeys:")) {
    dict:
      NSMutableDictionary *d = [NSMutableDictionary dictionary];
      u32 v = a2;
      int i = b + 3;
      while (v) {
        u32 kk = arg(c, i++);
        [d setObject:host(v) forKey:host(kk)];
        v = arg(c, i++);
      }
      if (n[0] == 'd') {
        RET(wrap([o dictionaryWithDictionary:d]));
        return;
      }
      CFRetain(o);
      res = [o initWithDictionary:d];
      goto ini;
    }
    if (IS("initWithFormat:")) {
      res = vfmt(c, a2, b + 3, 0);
      CFRetain(o);
      res = [o initWithString:res];
      goto ini;
    }
    if (IS("initWithFormat:arguments:")) {
      res = vfmt(c, a2, 0, a3);
      CFRetain(o);
      res = [o initWithString:res];
      goto ini;
    }
    if (IS("initWithTitle:message:delegate:cancelButtonTitle:otherButtonTitles:")) {
      NSArray *t = lst(c, b + 7, arg(c, b + 6));
      CFRetain(o);
      rlog("ALERT %s: %s", [host(a2) UTF8String], [host(a3) UTF8String]);
      res = [(UIAlertView *)o initWithTitle:host(a2)
                                    message:host(a3)
                                   delegate:host(arg(c, b + 4))
                          cancelButtonTitle:host(arg(c, b + 5))
                          otherButtonTitles:nil];
      for (id x in t)
        [(UIAlertView *)res addButtonWithTitle:x];
      goto ini;
    }
    if (IS("initWithBytesNoCopy:length:") || IS("initWithBytesNoCopy:length:freeWhenDone:")) {
      CFRetain(o);
      res = [(NSData *)o initWithBytes:P(a2) length:a3];
      if (n[27] != 'f' || arg(c, b + 4))
        gdel(a2);
      goto ini;
    }
    break;
  case 's':
    if (IS("stringWithFormat:") || IS("stringByAppendingFormat:")) {
      NSString *t = vfmt(c, a2, b + 3, 0);
      RET(wrap(n[6] == 'W' ? [o stringWithString:t] : [o stringByAppendingString:t]));
      return;
    }
    if (IS("setWithObjects:")) {
      RET(wrap([o setWithArray:lst(c, b + 3, a2)]));
      return;
    }
    break;
  case 'p':
    if (IS("predicateWithFormat:")) {
      RET(wrap([NSPredicate predicateWithFormat:vfmt(c, a2, b + 3, 0)]));
      return;
    }
    break;
  case 'g':
    if (IS("getObjects:")) {
      NSArray *q = o;
      u32 i = 0;
      for (id x in q)
        w32(a2 + 4 * i++, wrap(x));
      return;
    }
    if ((IS("getRed:green:blue:alpha:"))) {
      CGFloat q[4];
      [(UIColor *)o getRed:q green:q + 1 blue:q + 2 alpha:q + 3];
      for (int i = 0; i < 4; i++) {
        float w = q[i];
        u32 p = arg(c, b + 2 + i);
        if (p)
          memcpy(P(p), &w, 4);
      }
      RET(1);
      return;
    }
    break;
  case 'c':
    if (IS("countByEnumeratingWithState:objects:count:")) {
      u32 st = a2, bf = a3, mx = arg(c, b + 4), i = r32(st);
      NSArray *l = [o isKindOfClass:[NSArray class]]        ? o
                   : [o isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)o allKeys]
                   : [o isKindOfClass:[NSEnumerator class]] ? [o allObjects]
                                                            : [(NSSet *)o allObjects];
      u32 m = 0;
      while (m < mx && i < l.count)
        w32(bf + 4 * m++, wrap(l[i++]));
      w32(st, i);
      w32(st + 4, bf);
      w32(st + 8, st + 12);
      RET(m);
      return;
    }
    if (IS("class")) {
      Class q = cl ? (Class)o : object_getClass(o);
      while (q && !HC.count((void *)q) && !cl && q != [o class])
        q = class_getSuperclass(q);
      RET(fcls(q));
      return;
    }
    if (IS("conformsToProtocol:")) {
      RET(1);
      return;
    }
    break;
  }
  {
    NSMethodSignature *m = [o methodSignatureForSelector:s];
    if (sup) {
      Method me = class_getInstanceMethod(sup, s);
      if (me)
        m = [NSMethodSignature signatureWithObjCTypes:method_getTypeEncoding(me)];
    }
    if (!m) {
      rlog("UNREC [%s %s]", cl ? class_getName((Class)o) : object_getClassName(o), n);
      bt(c);
      c->r[0] = c->r[1] = 0;
      return;
    }
    NSInvocation *v = [NSInvocation invocationWithMethodSignature:m];
    v.selector = s;
    v.target = o;
    __block int ai = b + 2;
    __block u32 tmp;
    u8 bf[256];
    for (NSUInteger i = 2; i < m.numberOfArguments; i++) {
      memset(bf, 0, 64);
      g2h(
          [m getArgumentTypeAtIndex:i], s,
          ^{
            tmp = arg(c, ai++);
            return &tmp;
          },
          bf);
      [v setArgument:bf atIndex:i];
    }
    bool ini = !strncmp(n, "init", 4) && !cl && !(n[4] >= 'a' && n[4] <= 'z');
    bool nw = IS("alloc") || IS("allocWithZone:") || IS("new") || IS("copy") || IS("mutableCopy") ||
              IS("copyWithZone:") || IS("mutableCopyWithZone:");
    if (ini)
      CFRetain((CFTypeRef)o);
    CPU sv = *c;
    @try {
      if (sup) {
        [v invokeUsingIMP:class_getMethodImplementation(sup, s)];
      } else
        [v invoke];
    } @catch (NSException *e) {
      rlog("EXC [%s %s] %s", object_getClassName(o), n, e.reason.UTF8String);
      bt(c);
      RET(0);
      return;
    }
    *c = sv;
    const char *rt = skq(m.methodReturnType);
    if (*rt == 'v')
      return;
    [v getReturnValue:bf];
    if (ini) {
      res = *(id *)bf;
      goto ini;
    }
    if (nw) {
      RET(wrapo(*(id *)bf));
      return;
    }
    if (*rt == '{') {
      u32 r[16];
      int q = h2g(rt, s, bf, r, o);
      if (b == 1)
        for (int i = 0; i < q; i++)
          w32(sv.r[0] + 4 * i, r[i]);
      else
        rlog("struct ret via msgSend %s", n);
      return;
    }
    u32 r[4] = {0};
    h2g(rt, s, bf, r, o);
    c->r[0] = r[0];
    if (*rt == 'd' || *rt == 'q' || *rt == 'Q' || *rt == 'l')
      if (dbl(s) || wid(s))
        c->r[1] = r[1];
    return;
  }
ini: {
  if (!res) {
    RET(0);
    return;
  }
  LK l(MX);
  auto i = G2.find(rg);
  Cell *z = i != G2.end() ? i->second : 0;
  if (z && z->h == res) {
    CFRelease((CFTypeRef)res);
    RET(rg);
    return;
  }
  if (z && !z->own && --z->n <= 0)
    later(z);
  RET(wrapo(res));
}
}

GI(objc_msgSend) { send(c, c->r[0], gsel(c->r[1]), 0, 0); }

GI(objc_msgSend_stret) {
  if (!c->r[1])
    return;
  send(c, c->r[1], gsel(c->r[2]), 0, 1);
}

GI(objc_msgSendSuper2) {
  u32 p = c->r[0], rg = r32(p);
  id k = host(r32(p + 4));
  id o = host(rg);
  Class q = (Class)k;
  if (!k) {
    q = 0;
  }
  if (object_isClass(o))
    q = object_getClass((id)q);
  c->r[0] = rg;
  send(c, rg, gsel(c->r[1]), class_getSuperclass(q), 0);
}

static void rs(CPU *c, const char *s) { send(c, c->r[0], sel_registerName(s), 0, 0); }

GI(objc_retain) {
  u32 a = c->r[0];
  if (a)
    rs(c, "retain");
  RET(a);
}

GI(objc_release) {
  if (c->r[0])
    rs(c, "release");
}

GI(objc_autoreleaseReturnValue) {
  u32 a = c->r[0];
  if (a)
    rs(c, "autorelease");
  RET(a);
}

GI(objc_retainAutoreleaseReturnValue) {}

GI(objc_retainAutorelease) {}

GI(objc_retainAutoreleasedReturnValue) { I_objc_retain(c); }

static void gret(u32 a, const char *s) {
  if (!a)
    return;
  CPU *c = cur();
  CPU t = *c;
  c->r[0] = a;
  rs(c, s);
  *c = t;
}

static bool isblk(u32 a) {
  u32 i = r32(a);
  LK l(MX);
  return a && !G2.count(a) && !(a >= CFS && a < CFSE);
}

GI(objc_storeStrong) {
  u32 p = A(0), v = A(1), o = r32(p);
  gret(v, "retain");
  w32(p, v);
  gret(o, "release");
}

GI(objc_setProperty) {
  u32 s = A(0), of = A(2), v = A(3), cp = A(5);
  if (cp && v) {
    v = wrapo([host(v) copy]);
  } else
    gret(v, "retain");
  u32 o = r32(s + of);
  w32(s + of, v);
  gret(o, "release");
}

GI(objc_getProperty) { RET(r32(A(0) + A(2))); }

GI(objc_copyStruct) { memmove(P(A(0)), P(A(1)), A(2)); }

GI(objc_sync_enter) { RET(0); }

GI(objc_sync_exit) { RET(0); }

GI(objc_enumerationMutation) {}

GI(objc_getClass) {
  Class k = hcls(S(A(0)));
  RET(k ? fcls(k) : 0);
}

GI(NSClassFromString) {
  NSString *q = host(A(0));
  Class k = [q hasPrefix:@"GK"] ? 0 : hcls(q.UTF8String);
  RET(k ? fcls(k) : 0);
}

GI(NSStringFromClass) {
  Class k = (Class)host(A(0));
  const GCls *g = HC.count((void *)k) ? HC[(void *)k] : 0;
  RET(wrap([NSString stringWithUTF8String:g ? g->n : class_getName(k)]));
}

GI(NSSelectorFromString) { RET(selg(NSSelectorFromString(host(A(0))))); }

GI(NSStringFromSelector) { RET(wrap(NSStringFromSelector(gsel(A(0))))); }

GI(class_getSuperclass) {
  Class k = class_getSuperclass((Class)host(A(0)));
  RET(k ? fcls(k) : 0);
}

GI(object_getClass) {
  Class k = object_getClass(host(A(0)));
  RET(k ? fcls(k) : 0);
}

GI(NSSearchPathForDirectoriesInDomains) {
  RET(wrap(NSSearchPathForDirectoriesInDomains((NSSearchPathDirectory)A(0), A(1), A(2) & 255)));
}

GI(NSHomeDirectory) { RET(wrap(NSHomeDirectory())); }

GI(NSTemporaryDirectory) { RET(wrap(NSTemporaryDirectory())); }

GI(NSSetUncaughtExceptionHandler) {}

GI(CFAbsoluteTimeGetCurrent) { retd(c, CFAbsoluteTimeGetCurrent()); }

GI(CFRelease) { gret(A(0), "release"); }

GI(CFRetain) { gret(A(0), "retain"); }

GI(CFUUIDCreate) { RET(wrapo((id)CFUUIDCreate(0))); }

GI(CFUUIDCreateString) { RET(wrapo((id)CFUUIDCreateString(0, (CFUUIDRef)host(A(1))))); }

GI(CFStringGetFastestEncoding) { RET(kCFStringEncodingUTF8); }

GI(CFStringGetCStringPtr) { RET(gstr([host(A(0)) UTF8String])); }

GI(CFDataGetBytePtr) {
  NSData *d = host(A(0));
  u32 r[2];
  const void *p = d.bytes;
  h2g("^v", @selector(bytes), &p, r, d);
  RET(r[0]);
}

GI(CFDataGetLength) { RET([host(A(0)) length]); }

GI(CFDataCreate) { RET(wrapo([[NSData alloc] initWithBytes:P(A(1)) length:A(2)])); }

GI(CFURLCreateStringByAddingPercentEscapes) {
  RET(wrapo((id)CFURLCreateStringByAddingPercentEscapes(
      0, (CFStringRef)host(A(1)), (CFStringRef)host(A(2)), (CFStringRef)host(A(3)), A(4))));
}

GI(dispatch_once) {
  u32 p = A(0), b = A(1);
  if (!r32(p)) {
    w32(p, ~0u);
    u32 a[] = {b};
    gcall(r32(b + 12), a, 1);
  }
}

GI(dispatch_get_global_queue) { RET(wrap(dispatch_get_global_queue(0, 0))); }

GI(dispatch_async) {
  Blk b = (Blk)blk(A(1));
  rlog("dispatch_async");
  dispatch_async(dispatch_get_main_queue(), b);
}

GI(dispatch_sync) {
  u32 b = A(1), a[] = {b};
  gcall(r32(b + 12), a, 1);
}

GI(dispatch_group_async) {
  u32 b = A(2), a[] = {b};
  gcall(r32(b + 12), a, 1);
}

GI(dispatch_group_create) { RET(wrapo(dispatch_group_create())); }

GI(dispatch_group_wait) { RET(0); }

GI(dispatch_release) {}

GI(dispatch_queue_create) { RET(wrapo(dispatch_queue_create("g", 0))); }

GI(_Block_copy) {
  u32 b = A(0), z = r32(r32(b + 16) + 4), n = gnew(z);
  memcpy(P(n), P(b), z);
  RET(n);
}

GI(_Block_object_assign) {
  u32 v = A(1), f = A(2);
  w32(A(0), v);
  if ((f & 255) == 3)
    gret(v, "retain");
}

GI(_Block_object_dispose) {}

GI(AudioServicesPlaySystemSound) {}

static char **HV;
static int HA;

GI(UIApplicationMain) {
  NSString *d = host(A(3));
  Class k = hcls(d.UTF8String);
  rlog("UIApplicationMain %s", class_getName(k));
  DEP = 0;
  UIApplicationMain(HA, HV, nil, NSStringFromClass(k));
}

@interface NoNet : NSURLProtocol
@end
@implementation NoNet

+ (BOOL)canInitWithRequest:(NSURLRequest *)r {
  return [r.URL.scheme hasPrefix:@"http"];
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r {
  return r;
}

- (void)startLoading {
  rlog("NET blocked %s", self.request.URL.absoluteString.UTF8String);
  [self.client URLProtocol:self
          didFailWithError:[NSError errorWithDomain:NSURLErrorDomain
                                               code:NSURLErrorNotConnectedToInternet
                                           userInfo:nil]];
}

- (void)stopLoading {
}

@end

int main(int ac, char **av) {
  @autoreleasepool {
    HA = ac;
    HV = av;
    rlog("start");
    NSString *r = [NSBundle mainBundle].bundlePath;
    ginit([r stringByAppendingPathComponent:@"game"].UTF8String);
    [NSURLProtocol registerClass:[NoNet class]];
    reg();
    rlog("classes registered");
    DEP = 1;
    for (u32 i = 0; i < ININ; i++)
      if (!sdk(r32(INI + 4 * i)))
        gcall(r32(INI + 4 * i), 0, 0);
    rlog("static init done");
    u32 a = gnew(8);
    w32(a, gstr(NAME));
    w32(a + 4, 0);
    u32 q[] = {1, a};
    gcall(MAIN, q, 2);
  }
  return 0;
}

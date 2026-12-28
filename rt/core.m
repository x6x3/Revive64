#import <Foundation/Foundation.h>
#include "core.h"
#include "jmp.h"
#include <sys/mman.h>
#include <pthread.h>
#include <execinfo.h>
#include <dlfcn.h>
#include <os/log.h>
u8 *G;
extern const u32 FN;
extern const u32 FA[];
extern void (*const FP[])(CPU *);
#define TOP 0x3f000000u
#define IB 0x3f800000u
static u16 *FX;
static FILE *LG;

void rlog(const char *f, ...) {
  va_list a;
  va_start(a, f);
  char b[4096];
  vsnprintf(b, sizeof b, f, a);
  va_end(a);
  fprintf(stderr, "%s\n", b);
  if (!LG) {
    NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/log.txt"];
    LG = fopen(p.UTF8String, "w");
  }
  if (LG) {
    fprintf(LG, "%s\n", b);
    fflush(LG);
  }
}

static pthread_mutex_t HL = PTHREAD_MUTEX_INITIALIZER;
static u32 brk_ = (END + 0xffffff) & ~0xffffffu, FL[128];

static int cls(u32 n) {
  if (n <= 16)
    return 0;
  int b = 31 - __builtin_clz(n - 1);
  return (b - 4) * 4 + 1 + (((n - 1) >> (b - 2)) & 3);
}

static u32 csz(int k) {
  if (!k)
    return 16;
  k--;
  int b = k / 4 + 4;
  return (1u << b) + ((k & 3) + 1) * (1u << (b - 2));
}

u32 gnew(u32 n) {
  int k = cls(n);
  if (k >= 100 || n > 0x10000000) {
    rlog("huge malloc %u", n);
    bt(cur());
    return 0;
  }
  pthread_mutex_lock(&HL);
  u32 a = FL[k];
  if (a)
    FL[k] = r32(a);
  else {
    u32 z = csz(k) + 8;
    if (z < 16)
      z = 16;
    z = (z + 15) & ~15u;
    if (brk_ + z > TOP - 0x2000000) {
      pthread_mutex_unlock(&HL);
      rlog("OOM %u", n);
      return 0;
    }
    a = brk_ + 8;
    brk_ += z;
  }
  w32(a - 8, n);
  w32(a - 4, 0xA110C000 | k);
  pthread_mutex_unlock(&HL);
  return a;
}

void gdel(u32 a) {
  if (!a)
    return;
  u32 h = r32(a - 4);
  if ((h & ~127u) != 0xA110C000) {
    rlog("bad free %x hdr %x", a, h);
    bt(cur());
    return;
  }
  pthread_mutex_lock(&HL);
  w32(a - 4, 0xF2EE0000 | (h & 127));
  w32(a, FL[h & 127]);
  FL[h & 127] = a;
  pthread_mutex_unlock(&HL);
}

u32 gsz(u32 a) { return csz(r32(a - 4) & 127); }

u32 gstr(const char *s) {
  if (!s)
    return 0;
  u32 n = strlen(s) + 1, a = gtmp(n);
  memcpy(P(a), s, n);
  return a;
}

static u32 sbrk_ = TOP - 0x100000;
static pthread_key_t K;

CPU *cur(void) {
  CPU *c = pthread_getspecific(K);
  if (!c) {
    c = calloc(1, sizeof *c);
    pthread_mutex_lock(&HL);
    sbrk_ -= 0x110000;
    c->r[13] = sbrk_ + 0x100000;
    pthread_mutex_unlock(&HL);
    pthread_setspecific(K, c);
  }
  return c;
}

u64 gcall(u32 fn, const u32 *a, int n) {
  CPU *c = cur();
  CPU s = *c;
  u32 k = n > 4 ? n - 4 : 0;
  c->r[13] = (c->r[13] - 64 - 4 * k) & ~7u;
  for (int i = 0; i < n; i++)
    if (i < 4)
      c->r[i] = a[i];
    else
      w32(c->r[13] + 4 * (i - 4), a[i]);
  c->r[14] = 0xdead0000;
  icall(c, fn);
  u64 r = c->r[0] | (u64)c->r[1] << 32;
  *c = s;
  return r;
}

void icall(CPU *c, u32 a) {
  u32 i = (a - BASE) >> 1;
  if (a > BASE && i < (END - BASE) / 2 && FX[i]) {
    FP[FX[i] - 1](c);
    return;
  }
  if (a >= IB && a < IB + 8 * NSYM) {
    const Sym *s = &SYMS[(a - IB) / 8];
    if (s->f) {
      s->f(c);
      return;
    }
    rlog("icall import %s", s->n);
    abort();
  }
  rlog("icall bad %x", a);
  bt(c);
  abort();
}

const char *fname(u32 a) {
  static __thread char b[64];
  int l = 0, h = FN;
  while (h - l > 1) {
    int m = (l + h) / 2;
    if ((FA[m] & ~1) <= a)
      l = m;
    else
      h = m;
  }
  sprintf(b, "f_%x+%x", FA[l] & ~1, a - (FA[l] & ~1));
  return b;
}

void bt(CPU *c) {
  void *p[64];
  int n = backtrace(p, 64);
  for (int i = 1; i < n; i++) {
    Dl_info d;
    if (dladdr(p[i], &d) && d.dli_sname)
      rlog("  %s+%ld", d.dli_sname, (long)((char *)p[i] - (char *)d.dli_saddr));
  }
  rlog("  r0=%x r1=%x r2=%x r3=%x r4=%x r5=%x sp=%x", c->r[0], c->r[1], c->r[2], c->r[3], c->r[4],
       c->r[5], c->r[13]);
}

void trap(CPU *c, u32 pc, const char *w) {
  rlog("TRAP %x %s in %s", pc, w, fname(pc));
  bt(c);
  abort();
}

void svc(CPU *c, u32 pc) { trap(c, pc, "svc"); }

typedef struct {
  u32 k;
  jmp_buf j;
  CPU s;
} SJ;

static __thread SJ *SJT;
static __thread int SJI;

jmp_buf *sj_new(CPU *c, u32 k) {
  if (!SJT)
    SJT = calloc(16, sizeof(SJ));
  int i;
  for (i = 0; i < 16; i++)
    if (SJT[i].k == k)
      break;
  if (i == 16)
    i = SJI++ & 15;
  SJT[i].k = k;
  SJT[i].s = *c;
  return &SJT[i].j;
}

static __thread u32 SJR, SJV;

u32 sj_r(CPU *c) {
  for (int i = 0; i < 16; i++)
    if (SJT[i].k == SJR) {
      *c = SJT[i].s;
      c->r[0] = SJV;
      return SJV;
    }
  abort();
}

IMP(longjmp) {
  SJR = A(0);
  SJV = A(1) ? A(1) : 1;
  for (int i = 0; i < 16; i++)
    if (SJT && SJT[i].k == SJR)
      longjmp(SJT[i].j, 1);
  trap(c, 0, "longjmp");
}

IMP(setjmp) { trap(c, 0, "setjmp ptr"); }

void sj_reg(CPU *c) {}

IMP(_Unwind_SjLj_Register) {}

IMP(_Unwind_SjLj_Unregister) {}

IMP(_Unwind_SjLj_Resume) { trap(c, 0, "unwind resume"); }

u32 dsym(const char *n) {
  for (int i = 0; i < NSYM; i++)
    if (!strcmp(SYMS[i].n, n))
      return IB + 8 * i;
  return 0;
}

extern const char *const OWN[];
u32 dat(const char *n);

void ginit(const char *bin) {
  pthread_key_create(&K, 0);
  G = mmap(0, 1ull << 32, PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
  if (G == MAP_FAILED) {
    perror("mmap");
    abort();
  }
  if (mprotect(G, 0x3fffc000, PROT_READ | PROT_WRITE)) {
    perror("mprotect");
    abort();
  }
  FILE *f = fopen(bin, "rb");
  if (!f) {
    rlog("no guest image");
    abort();
  }
  for (int i = 0; i < NSEG; i++)
    if (SEGS[i][3]) {
      fseek(f, SEGS[i][2], 0);
      fread(G + SEGS[i][0], 1, SEGS[i][3], f);
    }
  fclose(f);
  FX = calloc((END - BASE) / 2, 2);
  for (u32 i = 0; i < FN; i++)
    FX[((FA[i] & ~1) - BASE) >> 1] = i + 1;
  u32 *v = calloc(NSYM, 4);
  for (int i = 0; i < NSYM; i++) {
    int o = 0;
    for (int k = 0; OWN[k]; k++)
      if (!strcmp(OWN[k], SYMS[i].n))
        o = 1;
    v[i] = o ? 0 : SYMS[i].f ? IB + 8 * i : dat(SYMS[i].n);
  }
  for (int i = 0; i < NBIND; i++)
    if (v[BINDS[i].s])
      w32(BINDS[i].a, v[BINDS[i].s]);
  free(v);
}

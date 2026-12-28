#pragma once
#include "meta.h"
#include "cfg.h"
#include <stdio.h>
#include <stdlib.h>
#ifdef __cplusplus
extern "C" {
#endif
#define P(a) ((void *)(G + (a)))
#define S(a) ((char *)(G + (a)))
#define PN(a) ((a) ? (void *)(G + (a)) : 0)
#define A(n) arg(c, n)
#define F(n) argf(c, n)
#define DD(n) argd(c, n)
#define IMP(n) void I_##n(CPU *c)
#define RET(x) (c->r[0] = (u32)(x))
static inline u32 arg(CPU *c, int n) { return n < 4 ? c->r[n] : r32(c->r[13] + 4 * (n - 4)); }
static inline float argf(CPU *c, int n) {
  u32 v = arg(c, n);
  float f;
  memcpy(&f, &v, 4);
  return f;
}
static inline u64 argq(CPU *c, int n) { return arg(c, n) | (u64)arg(c, n + 1) << 32; }
static inline double argd(CPU *c, int n) {
  u64 v = argq(c, n);
  double d;
  memcpy(&d, &v, 8);
  return d;
}
static inline void retf(CPU *c, float f) { memcpy(&c->r[0], &f, 4); }
static inline void retq(CPU *c, u64 v) {
  c->r[0] = (u32)v;
  c->r[1] = (u32)(v >> 32);
}
static inline void retd(CPU *c, double d) {
  u64 v;
  memcpy(&v, &d, 8);
  retq(c, v);
}
typedef struct {
  CPU *c;
  int i;
  u32 p;
} VA;
static inline u32 va32(VA *v) {
  if (v->p) {
    u32 x = r32(v->p);
    v->p += 4;
    return x;
  }
  return arg(v->c, v->i++);
}
static inline u64 va64(VA *v) {
  u64 a = va32(v);
  return a | (u64)va32(v) << 32;
}
u32 gnew(u32 n);
void gdel(u32 a);
u32 gsz(u32 a);
u32 gtmp(u32 n);
u32 gstr(const char *s);
CPU *cur(void);
u64 gcall(u32 fn, const u32 *a, int n);
char *gfmt(const char *f, VA *v);
void rlog(const char *f, ...);
void ginit(const char *bin);
const char *fname(u32 a);
void bt(CPU *c);
u32 dsym(const char *n);
#ifdef __cplusplus
}
#endif
#ifdef __OBJC__
#ifdef __cplusplus
extern "C" {
#endif
u32 wrap(id o);
id host(u32 g);
u32 wrapo(id o);
#ifdef __cplusplus
}
#endif
#endif

#pragma once
#include "rt.h"
typedef struct {
  const char *n;
  void (*f)(CPU *);
} Sym;
typedef struct {
  u32 a, s;
} Bind;
typedef struct {
  u32 a;
  const char *n, *sup;
  u32 sz;
  const char *pr;
} GCls;
typedef struct {
  const char *c;
  int k;
  const char *s, *t;
  u32 f;
} GMeth;
#ifdef __cplusplus
extern "C" {
#endif
extern const Sym SYMS[];
extern const int NSYM, NBIND, NCLS, NMETH, NSEG;
extern const Bind BINDS[];
extern const GCls CLS[];
extern const GMeth METH[];
extern const u32 SELR, SELRN, CFS, CFSE, INI, ININ;
extern const u32 SEGS[][4];
#ifdef __cplusplus
}
#endif

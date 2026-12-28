#include <setjmp.h>
jmp_buf *sj_new(CPU *c, u32 key);
u32 sj_r(CPU *c);
void sj_reg(CPU *c);
#define SETJ(c)                                                                                    \
  {                                                                                                \
    if (!setjmp(*sj_new(c, c->r[0])))                                                              \
      c->r[0] = 0;                                                                                 \
    else                                                                                           \
      sj_r(c);                                                                                     \
  }
#define SJREG(c) sj_reg(c)
#define JREG(c, a, pc)                                                                             \
  trap(c, pc, "mov pc");                                                                           \
  return;

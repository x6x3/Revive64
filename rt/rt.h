#pragma once
#include <stdint.h>
#include <string.h>
#include <math.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
typedef struct CPU {
  u32 r[16];
  u32 n, z, c, v;
  union {
    float s[64];
    double d[32];
    u32 w[64];
    u64 q[32];
    u8 b[256];
  } f;
  u32 fn, fz, fc, fv;
  u32 ex, exv;
} CPU;
#ifdef __cplusplus
extern "C" {
#endif
extern u8 *G;
#ifdef __cplusplus
}
#endif
#define LDF(T, N)                                                                                  \
  static inline T N(u32 a) {                                                                       \
    T v;                                                                                           \
    memcpy(&v, G + a, sizeof v);                                                                   \
    return v;                                                                                      \
  }
#define STF(T, N)                                                                                  \
  static inline void N(u32 a, T v) { memcpy(G + a, &v, sizeof v); }
LDF(u8, r8)
LDF(u16, r16) LDF(u32, r32) LDF(u64, r64) STF(u8, w8) STF(u16, w16) STF(u32, w32)
    STF(u64, w64) static inline u32 addc(CPU *c, u32 a, u32 b, u32 k) {
  u64 u = (u64)a + b + k;
  u32 r = (u32)u;
  c->c = (u32)(u >> 32);
  c->v = ((a ^ r) & (b ^ r)) >> 31;
  c->n = r >> 31;
  c->z = !r;
  return r;
}
static inline u32 lsl(u32 a, u32 n) { return n > 31 ? 0 : a << n; }
static inline u32 lsr(u32 a, u32 n) { return n > 31 ? 0 : a >> n; }
static inline u32 asr(u32 a, u32 n) { return (u32)((s32)a >> (n > 31 ? 31 : n)); }
static inline u32 ror(u32 a, u32 n) {
  n &= 31;
  return n ? a >> n | a << (32 - n) : a;
}
static inline u32 lslc(u32 a, u32 n, u32 k) { return !n ? k : n > 32 ? 0 : (a >> (32 - n)) & 1; }
static inline u32 lsrc(u32 a, u32 n, u32 k) { return !n ? k : n > 32 ? 0 : (a >> (n - 1)) & 1; }
static inline u32 asrc(u32 a, u32 n, u32 k) {
  return !n ? k : n > 31 ? a >> 31 : (a >> (n - 1)) & 1;
}
static inline u32 rorc(u32 a, u32 n, u32 k) { return !n ? k : ror(a, n) >> 31; }
static inline s32 f2s(double d) {
  return d != d               ? 0
         : d >= 2147483647.0  ? 2147483647
         : d <= -2147483648.0 ? (s32)0x80000000
                              : (s32)d;
}
static inline u32 f2u(double d) {
  return d != d || d <= 0 ? 0 : d >= 4294967295.0 ? 0xffffffffu : (u32)d;
}
static inline void fcmp(CPU *c, double a, double b) {
  c->fn = a < b;
  c->fz = a == b;
  c->fc = !(a < b);
  c->fv = a != a || b != b;
}
#ifdef __cplusplus
extern "C" {
#endif
void trap(CPU *c, u32 pc, const char *w);
void icall(CPU *c, u32 a);
void svc(CPU *c, u32 pc);
#ifdef __cplusplus
}
#endif

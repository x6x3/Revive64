#import <Foundation/Foundation.h>
#include "core.h"
#include <wchar.h>
#include <zlib.h>
#include <CommonCrypto/CommonCrypto.h>
#include <sys/time.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/mman.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>

char *gfmt(const char *f, VA *v) {
  NSMutableData *o = [NSMutableData data];
  while (*f) {
    const char *p = strchr(f, '%');
    if (!p) {
      [o appendBytes:f length:strlen(f)];
      break;
    }
    [o appendBytes:f length:p - f];
    char s[64];
    int n = 0;
    s[n++] = '%';
    p++;
    int l = 0;
    while (*p && strchr("-+ #0123456789.*'", *p)) {
      if (*p == '*') {
        n += sprintf(s + n, "%d", (int)va32(v));
        p++;
      } else if (n < 40)
        s[n++] = *p++;
      else
        p++;
    }
    while (*p && strchr("hlqLzjt", *p)) {
      if (*p == 'l')
        l++;
      else if (*p == 'q' || *p == 'j')
        l = 2;
      else if (*p == 'h') {
        s[n++] = 'h';
      }
      p++;
    }
    char k = *p++;
    char *r = 0;
    if (!k)
      break;
    switch (k) {
    case 'd':
    case 'i':
    case 'u':
    case 'x':
    case 'X':
    case 'o':
    case 'c':
    case 'D':
    case 'U':
      if (k == 'D')
        k = 'd';
      if (k == 'U')
        k = 'u';
      if (l > 1) {
        s[n++] = 'l';
        s[n++] = 'l';
        s[n++] = k;
        s[n] = 0;
        asprintf(&r, s, va64(v));
      } else {
        s[n++] = k;
        s[n] = 0;
        asprintf(&r, s, va32(v));
      }
      break;
    case 'f':
    case 'g':
    case 'e':
    case 'F':
    case 'G':
    case 'E':
    case 'a': {
      u64 q = va64(v);
      double d;
      memcpy(&d, &q, 8);
      s[n++] = k;
      s[n] = 0;
      asprintf(&r, s, d);
      break;
    }
    case 's': {
      u32 a = va32(v);
      s[n++] = 's';
      s[n] = 0;
      asprintf(&r, s, a ? S(a) : "(null)");
      break;
    }
    case 'S': {
      u32 a = va32(v);
      NSMutableString *m = [NSMutableString string];
      while (a && r32(a)) {
        [m appendFormat:@"%C", (unichar)r32(a)];
        a += 4;
      }
      r = strdup(m.UTF8String);
      break;
    }
    case 'p':
      asprintf(&r, "0x%x", va32(v));
      break;
    case '@': {
      u32 a = va32(v);
      id x = host(a);
      r = strdup(x ? [[x description] UTF8String] ?: "" : "(null)");
      break;
    }
    case '%':
      r = strdup("%");
      break;
    default:
      rlog("fmt %%%c", k);
    }
    if (r) {
      [o appendBytes:r length:strlen(r)];
      free(r);
    }
    f = p;
  }
  [o appendBytes:"" length:1];
  return (char *)o.bytes;
}

#define FM(fi)                                                                                     \
  VA v = {c, (fi) + 1, 0};                                                                         \
  char *s = gfmt(S(A(fi)), &v);                                                                    \
  u32 n = strlen(s)

static void put(u32 d, u32 z, const char *s, u32 n) {
  if (!z)
    return;
  u32 k = n < z - 1 ? n : z - 1;
  memcpy(P(d), s, k);
  w8(d + k, 0);
}

IMP(sprintf) {
  FM(1);
  memcpy(P(A(0)), s, n + 1);
  RET(n);
}

IMP(snprintf) {
  FM(2);
  put(A(0), A(1), s, n);
  RET(n);
}

IMP(__sprintf_chk) {
  FM(3);
  memcpy(P(A(0)), s, n + 1);
  RET(n);
}

IMP(__snprintf_chk) {
  FM(4);
  put(A(0), A(1), s, n);
  RET(n);
}

IMP(__vsnprintf_chk) {
  VA v = {c, 0, A(5)};
  char *s = gfmt(S(A(4)), &v);
  put(A(0), A(1), s, strlen(s));
  RET(strlen(s));
}

IMP(printf) {
  FM(0);
  rlog("printf: %s", s);
  RET(n);
}

IMP(NSLog) {
  VA v = {c, 1, 0};
  rlog("NSLog: %s", gfmt([host(A(0)) UTF8String], &v));
}

IMP(puts) {
  rlog("puts: %s", S(A(0)));
  RET(1);
}

IMP(putchar) { RET(A(0)); }

IMP(swprintf) {
  u32 f = A(2), l = 0;
  while (r32(f + 4 * l))
    l++;
  char *t = alloca(l + 1);
  for (u32 i = 0; i <= l; i++)
    t[i] = (char)r32(f + 4 * i);
  VA v = {c, 3, 0};
  NSString *s = [NSString stringWithUTF8String:gfmt(t, &v)] ?: @"";
  u32 n = (u32)s.length, z = A(1), d = A(0);
  if (n >= z)
    n = z - 1;
  for (u32 i = 0; i < n; i++)
    w32(d + 4 * i, [s characterAtIndex:i]);
  w32(d + 4 * n, 0);
  RET(n);
}

IMP(sscanf) {
  void *p[12];
  for (int i = 0; i < 12; i++) {
    u32 a = A(i + 2);
    p[i] = a > 0x1000 && a < 0x3f000000 ? P(a) : P(0x2000);
  }
  RET(sscanf(S(A(0)), S(A(1)), p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]));
}

IMP(malloc) { RET(gnew(A(0))); }

IMP(free) { gdel(A(0)); }

IMP(calloc) {
  u32 n = A(0) * A(1);
  u32 a = gnew(n);
  memset(P(a), 0, n);
  RET(a);
}

IMP(realloc) {
  u32 a = A(0), n = A(1);
  if (!a) {
    RET(gnew(n));
    return;
  }
  if (gsz(a) >= n) {
    RET(a);
    return;
  }
  u32 b = gnew(n);
  memcpy(P(b), P(a), gsz(a));
  gdel(a);
  RET(b);
}

IMP(reallocf) { I_realloc(c); }

IMP(_Znwm) { RET(gnew(A(0))); }

IMP(_Znam) { RET(gnew(A(0))); }

IMP(_ZdlPv) { gdel(A(0)); }

IMP(_ZdaPv) { gdel(A(0)); }

IMP(memcpy) { memmove(P(A(0)), P(A(1)), A(2)); }

IMP(memmove) { memmove(P(A(0)), P(A(1)), A(2)); }

IMP(memset) { memset(P(A(0)), A(1), A(2)); }

IMP(memcmp) { RET(memcmp(P(A(0)), P(A(1)), A(2))); }

IMP(strlen) { RET(strlen(S(A(0)))); }

IMP(strcmp) { RET(strcmp(S(A(0)), S(A(1)))); }

IMP(strncmp) { RET(strncmp(S(A(0)), S(A(1)), A(2))); }

IMP(strcpy) { strcpy(S(A(0)), S(A(1))); }

IMP(strncpy) { strncpy(S(A(0)), S(A(1)), A(2)); }

IMP(strcat) { strcat(S(A(0)), S(A(1))); }

IMP(strncat) { strncat(S(A(0)), S(A(1)), A(2)); }

IMP(__strcat_chk) { strcat(S(A(0)), S(A(1))); }

IMP(strdup) {
  u32 n = strlen(S(A(0))) + 1, a = gnew(n);
  memcpy(P(a), P(A(0)), n);
  RET(a);
}

#define RP(e)                                                                                      \
  {                                                                                                \
    char *q = (e);                                                                                 \
    RET(q ? (u32)(q - (char *)G) : 0);                                                             \
  }
IMP(strchr)

RP(strchr(S(A(0)), A(1)))
IMP(strstr) RP(strstr(S(A(0)), S(A(1)))) IMP(strpbrk) RP(strpbrk(S(A(0)), S(A(1)))) IMP(strnstr)
    RP(strnstr(S(A(0)), S(A(1)), A(2))) IMP(strcspn) {
  RET(strcspn(S(A(0)), S(A(1))));
}

IMP(strerror) { RET(gstr(strerror(A(0)))); }

IMP(atoi) { RET(atoi(S(A(0)))); }

IMP(atol) { RET(atoi(S(A(0)))); }

IMP(atof) { retd(c, atof(S(A(0)))); }

IMP(strtod) {
  char *e;
  double d = strtod(S(A(0)), &e);
  if (A(1))
    w32(A(1), (u32)(e - (char *)G));
  retd(c, d);
}

IMP(strtoll) {
  char *e;
  s64 d = strtoll(S(A(0)), &e, A(2));
  if (A(1))
    w32(A(1), (u32)(e - (char *)G));
  retq(c, d);
}

IMP(strtoull) { I_strtoll(c); }

IMP(wcslen) {
  u32 a = A(0), n = 0;
  while (r32(a + 4 * n))
    n++;
  RET(n);
}

IMP(mbstowcs) {
  NSString *s = [NSString stringWithUTF8String:S(A(1))]
                    ?: [NSString stringWithCString:S(A(1)) encoding:NSISOLatin1StringEncoding];
  u32 n = (u32)s.length, d = A(0), z = A(2);
  if (d) {
    for (u32 i = 0; i < n && i < z; i++)
      w32(d + 4 * i, [s characterAtIndex:i]);
    if (n < z)
      w32(d + 4 * n, 0);
  }
  RET(n < z || !d ? n : z);
}

IMP(wcstombs) {
  NSMutableString *m = [NSMutableString string];
  u32 a = A(1);
  while (r32(a)) {
    [m appendFormat:@"%C", (unichar)r32(a)];
    a += 4;
  }
  const char *u = m.UTF8String;
  u32 n = strlen(u);
  if (A(0))
    strncpy(S(A(0)), u, A(2));
  RET(n < A(2) ? n : A(2));
}

IMP(__tolower) { RET(tolower(A(0))); }

IMP(__maskrune) { RET(__maskrune(A(0), A(1))); }

#define M1(n)                                                                                      \
  IMP(n) { retd(c, n(DD(0))); }
#define MF(n)                                                                                      \
  IMP(n) { retf(c, n(F(0))); }
M1(sin)

M1(cos) M1(tan) M1(acos) M1(floor) M1(round) MF(sinf) MF(cosf) MF(ceilf) MF(floorf) IMP(lround) {
  RET(lround(DD(0)));
}

IMP(pow) { retd(c, pow(DD(0), DD(2))); }

IMP(atan2f) { retf(c, atan2f(F(0), F(1))); }

#define DB(n, o)                                                                                   \
  IMP(__##n##df3) { retd(c, DD(0) o DD(2)); }                                                      \
  IMP(__##n##sf3) { retf(c, F(0) o F(1)); }

DB(add, +) DB(sub, -) DB(mul, *) DB(div, /) IMP(__eqdf2) { RET(!(DD(0) == DD(2))); }

IMP(__eqsf2) { RET(!(F(0) == F(1))); }

IMP(__gtdf2) { RET(DD(0) > DD(2) ? 1 : 0); }

IMP(__ledf2) { RET(DD(0) <= DD(2) ? (DD(0) < DD(2) ? -1 : 0) : 1); }

IMP(__ltdf2) { RET(DD(0) < DD(2) ? -1 : 1); }

IMP(__extendsfdf2) { retd(c, F(0)); }

IMP(__truncdfsf2) { retf(c, (float)DD(0)); }

IMP(__fixdfsi) { RET(f2s(DD(0))); }

IMP(__fixsfsi) { RET(f2s(F(0))); }

IMP(__fixunsdfsi) { RET(f2u(DD(0))); }

IMP(__fixdfdi) { retq(c, (s64)DD(0)); }

IMP(__fixunsdfdi) {
  double d = DD(0);
  retq(c, d <= 0 ? 0 : (u64)d);
}

IMP(__floatdidf) { retd(c, (double)(s64)argq(c, 0)); }

IMP(__floatdisf) { retf(c, (float)(s64)argq(c, 0)); }

IMP(__floatsidf) { retd(c, (s32)A(0)); }

IMP(__floatsisf) { retf(c, (s32)A(0)); }

#define DV(n, t, o)                                                                                \
  IMP(n) {                                                                                         \
    s64 a = (t)A(0), b = (t)A(1);                                                                  \
    RET(b ? a o b : 0);                                                                            \
  }
DV(__divsi3, s32, /)

DV(__modsi3, s32, %) DV(__udivsi3, u32, /) DV(__umodsi3, u32, %) IMP(__divdi3) {
  s64 b = argq(c, 2);
  retq(c, b ? (s64)argq(c, 0) / b : 0);
}

IMP(__udivdi3) {
  u64 b = argq(c, 2);
  retq(c, b ? argq(c, 0) / b : 0);
}

IMP(__umoddi3) {
  u64 b = argq(c, 2);
  retq(c, b ? argq(c, 0) % b : 0);
}

IMP(arc4random) { RET(arc4random()); }

IMP(random) { RET(random()); }

IMP(srandom) { srandom(A(0)); }

IMP(srand) { srand(A(0)); }

IMP(abort) { trap(c, 0, "abort()"); }

IMP(exit) { exit(A(0)); }

IMP(raise) { trap(c, A(0), "raise"); }

IMP(__assert_rtn) {
  rlog("ASSERT %s %s:%d %s", S(A(0)), S(A(1)), A(2), S(A(3)));
  bt(c);
  abort();
}

IMP(__stack_chk_fail) { trap(c, 0, "stack_chk_fail"); }

IMP(__cxa_atexit) { RET(0); }

IMP(time) {
  u32 t = (u32)time(0);
  if (A(0))
    w32(A(0), t);
  RET(t);
}

IMP(gettimeofday) {
  struct timeval t;
  gettimeofday(&t, 0);
  w32(A(0), (u32)t.tv_sec);
  w32(A(0) + 4, t.tv_usec);
  RET(0);
}

IMP(sleep) {
  sleep(A(0));
  RET(0);
}

IMP(getpid) { RET(getpid()); }

IMP(getppid) { RET(1); }

IMP(getenv) { RET(0); }

IMP(getprogname) { RET(gstr(NAME)); }

static FILE *FT[256];

static u32 fwrap(FILE *f) {
  if (!f)
    return 0;
  for (int i = 1; i < 256; i++)
    if (!FT[i]) {
      FT[i] = f;
      return 0x3f700000 + 16 * i;
    }
  return 0;
}

static FILE *fh(u32 a) {
  u32 i = (a - 0x3f700000) / 16;
  return i < 256 ? FT[i] : stderr;
}

IMP(fopen) {
  FILE *f = fopen(S(A(0)), S(A(1)));
  RET(fwrap(f));
}

IMP(fclose) {
  FILE *f = fh(A(0));
  if (f && f != stderr) {
    fclose(f);
    FT[(A(0) - 0x3f700000) / 16] = 0;
  }
  RET(0);
}

IMP(fread) { RET(fread(P(A(0)), A(1), A(2), fh(A(3)))); }

IMP(fwrite) { RET(fwrite(P(A(0)), A(1), A(2), fh(A(3)))); }

IMP(fseek) { RET(fseek(fh(A(0)), (s32)A(1), A(2))); }

IMP(ftell) { RET(ftell(fh(A(0)))); }

IMP(fputc) { RET(fputc(A(0), fh(A(1)))); }

IMP(fprintf) {
  FM(1);
  FILE *f = fh(A(0));
  if (f == stderr)
    rlog("stderr: %s", s);
  else
    fwrite(s, 1, n, f);
  RET(n);
}

IMP(vfprintf) {
  VA v = {c, 0, A(2)};
  rlog("vfprintf: %s", gfmt(S(A(1)), &v));
  RET(0);
}

IMP(remove) { RET(remove(S(A(0)))); }

IMP(rename) { RET(rename(S(A(0)), S(A(1)))); }

IMP(open) { RET(open(S(A(0)), A(1), A(2))); }

IMP(close) { RET(close(A(0))); }

IMP(write) { RET(write(A(0), P(A(1)), A(2))); }

IMP(setxattr) { RET(0); }

IMP(__error) {
  u32 a = gtmp(4);
  w32(a, errno);
  RET(a);
}

IMP(opendir) { RET(0); }

IMP(readdir) { RET(0); }

IMP(closedir) { RET(0); }

IMP(stat) {
  struct stat s;
  int r = stat(S(A(0)), &s);
  if (!r) {
    u32 a = A(1);
    memset(P(a), 0, 108);
    w32(a, s.st_dev);
    w16(a + 4, s.st_mode);
    w16(a + 6, s.st_nlink);
    w64(a + 8, s.st_ino);
    w32(a + 16, s.st_uid);
    w32(a + 20, s.st_gid);
    w32(a + 28, (u32)s.st_atime);
    w32(a + 36, (u32)s.st_mtime);
    w32(a + 44, (u32)s.st_ctime);
    w32(a + 52, (u32)s.st_birthtime);
    w64(a + 60, s.st_size);
    w64(a + 68, s.st_blocks);
    w32(a + 76, s.st_blksize);
  }
  RET(r);
}

IMP(mmap) {
  struct stat s;
  u32 n = A(1);
  int fd = A(4);
  u32 a = gnew(n + 4096);
  a = (a + 4095) & ~4095u;
  memset(P(a), 0, n);
  if (fd >= 0) {
    off_t o = (off_t)argq(c, 5);
    pread(fd, P(a), n, o);
  }
  RET(a);
}

IMP(munmap) { RET(0); }

IMP(sysctlbyname) {
  u32 o = A(1), l = A(2);
  const char *v = MODEL;
  if (l) {
    if (o) {
      strcpy(S(o), v);
    }
    w32(l, strlen(v) + 1);
  }
  RET(0);
}

IMP(sysctl) {
  rlog("sysctl %d %d", r32(A(0)), r32(A(0) + 4));
  RET(-1);
}

IMP(if_nametoindex) { RET(0); }

IMP(getifaddrs) { RET(-1); }

IMP(freeifaddrs) {}

IMP(crc32) { RET(crc32(A(0), PN(A(1)), A(2))); }

static z_stream *ZS[64];

static z_stream *zin(u32 a) {
  u32 i = r32(a + 28) - 1;
  if (i > 63 || !ZS[i])
    return 0;
  z_stream *z = ZS[i];
  z->next_in = PN(r32(a));
  z->avail_in = r32(a + 4);
  z->next_out = PN(r32(a + 12));
  z->avail_out = r32(a + 16);
  return z;
}

static void zout(u32 a, z_stream *z) {
  w32(a, z->next_in ? (u32)(z->next_in - G) : 0);
  w32(a + 4, z->avail_in);
  w32(a + 8, (u32)z->total_in);
  w32(a + 12, z->next_out ? (u32)(z->next_out - G) : 0);
  w32(a + 16, z->avail_out);
  w32(a + 20, (u32)z->total_out);
  w32(a + 24, z->msg ? gstr(z->msg) : 0);
  w32(a + 48, (u32)z->adler);
}

static z_stream *znew(u32 a) {
  for (int i = 0; i < 64; i++)
    if (!ZS[i]) {
      ZS[i] = calloc(1, sizeof(z_stream));
      w32(a + 28, i + 1);
      return zin(a);
    }
  abort();
}

IMP(inflateInit_) {
  u32 a = A(0);
  z_stream *z = znew(a);
  int r = inflateInit(z);
  zout(a, z);
  RET(r);
}

IMP(inflateInit2_) {
  u32 a = A(0);
  z_stream *z = znew(a);
  int r = inflateInit2(z, (s32)A(1));
  zout(a, z);
  RET(r);
}

IMP(deflateInit_) {
  u32 a = A(0);
  z_stream *z = znew(a);
  int r = deflateInit(z, (s32)A(1));
  zout(a, z);
  RET(r);
}

IMP(inflate) {
  u32 a = A(0);
  z_stream *z = zin(a);
  if (!z) {
    RET(-2);
    return;
  }
  int r = inflate(z, A(1));
  zout(a, z);
  RET(r);
}

IMP(deflate) {
  u32 a = A(0);
  z_stream *z = zin(a);
  if (!z) {
    RET(-2);
    return;
  }
  int r = deflate(z, A(1));
  zout(a, z);
  RET(r);
}

IMP(inflateReset) {
  u32 a = A(0);
  z_stream *z = zin(a);
  int r = inflateReset(z);
  zout(a, z);
  RET(r);
}

static void zend(CPU *c, int d) {
  u32 a = A(0);
  z_stream *z = zin(a);
  if (z) {
    d ? deflateEnd(z) : inflateEnd(z);
    ZS[r32(a + 28) - 1] = 0;
    free(z);
    w32(a + 28, 0);
    RET(0);
  } else
    RET(-2);
}

IMP(inflateEnd) { zend(c, 0); }

IMP(deflateEnd) { zend(c, 1); }

IMP(CC_MD5) {
  CC_MD5(P(A(0)), A(1), P(A(2)));
  RET(A(2));
}

IMP(CC_SHA1) {
  CC_SHA1(P(A(0)), A(1), P(A(2)));
  RET(A(2));
}

IMP(CC_SHA256) {
  CC_SHA256(P(A(0)), A(1), P(A(2)));
  RET(A(2));
}

IMP(CCHmac) { CCHmac(A(0), P(A(1)), A(2), P(A(3)), A(4), P(A(5))); }

static CCCryptorRef CR[64];

IMP(CCCryptorCreate) {
  int i = 1;
  while (CR[i])
    i++;
  int r = CCCryptorCreate(A(0), A(1), A(2), P(A(3)), A(4), PN(A(5)), &CR[i]);
  w32(A(6), i);
  RET(r);
}

IMP(CCCryptorRelease) {
  u32 i = A(0);
  if (i < 64 && CR[i]) {
    CCCryptorRelease(CR[i]);
    CR[i] = 0;
  }
  RET(0);
}

IMP(CCCryptorUpdate) {
  size_t m = 0;
  int r = CCCryptorUpdate(CR[A(0)], P(A(1)), A(2), P(A(3)), A(4), &m);
  if (A(5))
    w32(A(5), (u32)m);
  RET(r);
}

IMP(CCCryptorFinal) {
  size_t m = 0;
  int r = CCCryptorFinal(CR[A(0)], P(A(1)), A(2), &m);
  if (A(3))
    w32(A(3), (u32)m);
  RET(r);
}

IMP(CCCryptorGetOutputLength) { RET(CCCryptorGetOutputLength(CR[A(0)], A(1), A(2))); }

IMP(__cxa_guard_acquire) { RET(!r8(A(0))); }

IMP(__cxa_guard_release) { w8(A(0), 1); }

IMP(__cxa_allocate_exception) { RET(gnew(A(0) + 128) + 128); }

IMP(__cxa_free_exception) {}

IMP(__cxa_throw) {
  rlog("C++ throw type %s", S(r32(A(1) + 4)));
  trap(c, 0, "throw");
}

IMP(__cxa_rethrow) { trap(c, 0, "rethrow"); }

IMP(__cxa_begin_catch) { trap(c, 0, "begin_catch"); }

IMP(__cxa_end_catch) {}

IMP(_ZSt9terminatev) { trap(c, 0, "terminate"); }

#define TH(n)                                                                                      \
  IMP(n) { trap(c, 0, #n); }
TH(_ZSt17__throw_bad_allocv)

TH(_ZSt19__throw_logic_errorPKc)
TH(_ZSt20__throw_length_errorPKc) TH(_ZSt20__throw_out_of_rangePKc)
    IMP(_ZNSt13runtime_errorC1ERKSs) {}

IMP(_ZNSt8ios_base4InitC1Ev) {}

u32 erep;

static u32 snew(const char *p, u32 n, u32 cap) {
  if (cap < n)
    cap = n;
  if (!cap)
    return erep + 12;
  u32 r = gnew(cap + 13);
  w32(r, n);
  w32(r + 4, cap);
  w32(r + 8, 0);
  if (p)
    memmove(P(r + 12), p, n);
  w8(r + 12 + n, 0);
  return r + 12;
}

static void srel(u32 d) {
  u32 r = d - 12;
  if (r == erep)
    return;
  s32 k = (s32)r32(r + 8);
  w32(r + 8, k - 1);
  if (k <= 0)
    gdel(r);
}

static void sset(u32 s, const char *a, u32 n) {
  char *t = malloc(n + 1);
  memcpy(t, a, n);
  u32 o = r32(s);
  w32(s, snew(t, n, n > 16 ? n + n / 2 : n));
  srel(o);
  free(t);
}

static void srepl(u32 s, u32 p, u32 k, const char *a, u32 n) {
  u32 o = r32(s), l = r32(o - 12);
  if (p > l)
    p = l;
  if (k > l - p)
    k = l - p;
  u32 m = l - k + n;
  char *t = malloc(m + 1);
  memcpy(t, P(o), p);
  if (a)
    memcpy(t + p, a, n);
  memcpy(t + p + n, P(o + p + k), l - p - k);
  w32(s, snew(t, m, m * 2));
  srel(o);
  free(t);
}

#define SL(s) r32(r32(s) - 12)

IMP(_ZNSsC1EPKcRKSaIcE) { w32(A(0), snew(S(A(1)), strlen(S(A(1))), 0)); }

IMP(_ZNSsC1ERKSs) { w32(A(0), snew(S(r32(A(1))), SL(A(1)), 0)); }

IMP(_ZNSsC1EmcRKSaIcE) {
  u32 d = snew(0, A(1), 0);
  if (A(1)) {
    memset(P(d), A(2), A(1));
    w8(d + A(1), 0);
  }
  w32(A(0), d);
}

IMP(_ZNSsD2Ev) { srel(r32(A(0))); }

IMP(_ZNSs4_Rep10_M_destroyERKSaIcE) {
  if (A(0) != erep)
    gdel(A(0));
}

IMP(_ZNSs4_Rep9_S_createEmmRKSaIcE) {
  u32 n = A(0), o = A(1);
  if (n > o && n < 2 * o)
    n = 2 * o;
  u32 r = gnew(n + 13);
  w32(r, 0);
  w32(r + 4, n);
  w32(r + 8, 0);
  RET(r);
}

IMP(_ZNSs12_M_leak_hardEv) {
  u32 s = A(0), d = r32(s);
  if (d - 12 == erep)
    return;
  if ((s32)r32(d - 4) > 0) {
    sset(s, S(d), r32(d - 12));
    d = r32(s);
  }
  w32(d - 4, -1);
}

IMP(_ZNSs6assignEPKcm) { sset(A(0), S(A(1)), A(2)); }

IMP(_ZNSs6assignERKSs) {
  if (A(0) != A(1))
    sset(A(0), S(r32(A(1))), SL(A(1)));
}

IMP(_ZNSs6appendEPKcm) {
  char *t = malloc(A(2) + 1);
  memcpy(t, P(A(1)), A(2));
  srepl(A(0), SL(A(0)), 0, t, A(2));
  free(t);
}

IMP(_ZNSs6appendERKSs) {
  u32 n = SL(A(1));
  char *t = malloc(n + 1);
  memcpy(t, P(r32(A(1))), n);
  srepl(A(0), SL(A(0)), 0, t, n);
  free(t);
}

IMP(_ZNSs9push_backEc) {
  char k = (char)A(1);
  srepl(A(0), SL(A(0)), 0, &k, 1);
}

IMP(_ZNSs6insertEmPKcm) {
  char *t = malloc(A(3) + 1);
  memcpy(t, P(A(2)), A(3));
  srepl(A(0), A(1), 0, t, A(3));
  free(t);
}

IMP(_ZNSs5eraseEmm) { srepl(A(0), A(1), A(2), "", 0); }

IMP(_ZNSs6resizeEmc) {
  u32 l = SL(A(0)), n = A(1);
  if (n < l)
    srepl(A(0), n, l - n, "", 0);
  else if (n > l) {
    char *t = malloc(n - l + 1);
    memset(t, A(2), n - l);
    srepl(A(0), l, 0, t, n - l);
    free(t);
  }
}

IMP(_ZNSs7reserveEm) {
  u32 d = r32(A(0)), l = r32(d - 12), n = A(1);
  if (n < l)
    n = l;
  if (n > r32(d - 8) || (s32)r32(d - 4) > 0) {
    w32(A(0), snew(S(d), l, n));
    srel(d);
  }
}

IMP(_ZNKSs6substrEmm) {
  u32 d = r32(A(1)), l = r32(d - 12), p = A(2), n = A(3);
  if (p > l)
    p = l;
  if (n > l - p)
    n = l - p;
  w32(A(0), snew(S(d + p), n, 0));
}

IMP(_ZNSt15_List_node_base4hookEPS_) {
  u32 t = A(0), p = A(1);
  w32(t, p);
  w32(t + 4, r32(p + 4));
  w32(r32(p + 4), t);
  w32(p + 4, t);
}

IMP(_ZNSt15_List_node_base6unhookEv) {
  u32 t = A(0), n = r32(t), p = r32(t + 4);
  w32(p, n);
  w32(n + 4, p);
}

IMP(_ZNSt15_List_node_base8transferEPS_S0_) {
  u32 t = A(0), f = A(1), l = A(2);
  if (t == l)
    return;
  w32(r32(l + 4), t);
  w32(r32(f + 4), l);
  w32(r32(t + 4), f);
  u32 x = r32(t + 4);
  w32(t + 4, r32(l + 4));
  w32(l + 4, r32(f + 4));
  w32(f + 4, x);
}

IMP(_ZNSt15_List_node_base4swapERS_S0_) { trap(c, 0, "list swap"); }

#define PA(x) r32((x) + 4)
#define LE(x) r32((x) + 8)
#define RI(x) r32((x) + 12)

static u32 rbi(u32 x) {
  if (RI(x)) {
    x = RI(x);
    while (LE(x))
      x = LE(x);
  } else {
    u32 y = PA(x);
    while (x == RI(y)) {
      x = y;
      y = PA(y);
    }
    if (RI(x) != y)
      x = y;
  }
  return x;
}

static u32 rbd(u32 x) {
  if (!r32(x) && PA(PA(x)) == x)
    return RI(x);
  if (LE(x)) {
    u32 y = LE(x);
    while (RI(y))
      y = RI(y);
    return y;
  }
  u32 y = PA(x);
  while (x == LE(y)) {
    x = y;
    y = PA(y);
  }
  return y;
}

IMP(_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base) { RET(rbi(A(0))); }

IMP(_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base) { RET(rbi(A(0))); }

IMP(_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base) { RET(rbd(A(0))); }

IMP(_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base) { RET(rbd(A(0))); }

static void rot(u32 x, u32 h, int l) {
  u32 a = l ? 12 : 8, b = l ? 8 : 12, y = r32(x + a);
  w32(x + a, r32(y + b));
  if (r32(y + b))
    w32(r32(y + b) + 4, x);
  w32(y + 4, PA(x));
  if (x == PA(h))
    w32(h + 4, y);
  else if (x == r32(PA(x) + b))
    w32(PA(x) + b, y);
  else
    w32(PA(x) + a, y);
  w32(y + b, x);
  w32(x + 4, y);
}

IMP(_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_) {
  u32 l = A(0) & 1, x = A(1), p = A(2), h = A(3);
  w32(x + 4, p);
  w32(x + 8, 0);
  w32(x + 12, 0);
  w32(x, 0);
  if (l) {
    w32(p + 8, x);
    if (p == h) {
      w32(h + 4, x);
      w32(h + 12, x);
    } else if (p == LE(h))
      w32(h + 8, x);
  } else {
    w32(p + 12, x);
    if (p == RI(h))
      w32(h + 12, x);
  }
  while (x != PA(h) && !r32(PA(x))) {
    u32 g = PA(PA(x));
    int L = PA(x) == LE(g);
    u32 y = L ? RI(g) : LE(g);
    if (y && !r32(y)) {
      w32(PA(x), 1);
      w32(y, 1);
      w32(g, 0);
      x = g;
    } else {
      if (x == (L ? RI(PA(x)) : LE(PA(x)))) {
        x = PA(x);
        rot(x, h, L);
      }
      w32(PA(x), 1);
      w32(g, 0);
      rot(g, h, !L);
    }
  }
  w32(PA(h), 1);
}

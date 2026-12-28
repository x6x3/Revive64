#define GLES_SILENCE_DEPRECATION
#import <UIKit/UIKit.h>
#import <OpenGLES/ES1/gl.h>
#import <OpenGLES/ES1/glext.h>
#import <CoreText/CoreText.h>
#include "core.h"
#undef IMP
#define GI(n) extern "C" void I_##n(CPU *c)
#define V0(n)                                                                                      \
  GI(n) { n(); }
#define V1(n)                                                                                      \
  GI(n) { n(A(0)); }
#define V2(n)                                                                                      \
  GI(n) { n(A(0), A(1)); }
#define V3(n)                                                                                      \
  GI(n) { n(A(0), A(1), A(2)); }
#define V4(n)                                                                                      \
  GI(n) { n(A(0), A(1), A(2), A(3)); }
#define F3(n)                                                                                      \
  GI(n) { n(F(0), F(1), F(2)); }
#define F4(n)                                                                                      \
  GI(n) { n(F(0), F(1), F(2), F(3)); }
V1(glActiveTexture)
V2(glBindFramebufferOES) V2(glBindRenderbufferOES) V2(glBindTexture) V2(glBlendFunc) V1(glClear)
    F4(glClearColor) V1(glClientActiveTexture) F4(glColor4f) V4(glColor4ub) V4(glColorMask)
        V1(glCullFace) V1(glDisable) V1(glDisableClientState) V3(glDrawArrays) V1(glEnable)
            V1(glEnableClientState) V4(glFramebufferRenderbufferOES) V0(glLoadIdentity)
                V1(glMatrixMode) V2(glPixelStorei) V0(glPopMatrix) V0(glPushMatrix) F4(glRotatef)
                    F3(glScalef) V4(glScissor) V3(glTexEnvi) V3(glTexParameteri) F3(glTranslatef)
                        V4(glViewport) GI(glCheckFramebufferStatusOES) {
  RET(glCheckFramebufferStatusOES(A(0)));
}
GI(glGetError) { RET(glGetError()); }
GI(glIsEnabled) { RET(glIsEnabled(A(0))); }
GI(glIsTexture) { RET(glIsTexture(A(0))); }
#define GP(n)                                                                                      \
  GI(n) { n(A(0), (GLuint *)P(A(1))); }
GP(glDeleteFramebuffersOES)
GP(glDeleteRenderbuffersOES) GP(glDeleteTextures) GP(glGenFramebuffersOES) GP(glGenRenderbuffersOES)
    GP(glGenTextures) GI(glGetFloatv) {
  glGetFloatv(A(0), (float *)P(A(1)));
}
GI(glGetIntegerv) { glGetIntegerv(A(0), (int *)P(A(1))); }
GI(glGetRenderbufferParameterivOES) { glGetRenderbufferParameterivOES(A(0), A(1), (int *)P(A(2))); }
GI(glLoadMatrixf) { glLoadMatrixf((float *)P(A(0))); }
GI(glMaterialf) { glMaterialf(A(0), A(1), F(2)); }
GI(glMaterialfv) { glMaterialfv(A(0), A(1), (float *)P(A(2))); }
GI(glOrthof) { glOrthof(F(0), F(1), F(2), F(3), F(4), F(5)); }
GI(glFramebufferTexture2DOES) { glFramebufferTexture2DOES(A(0), A(1), A(2), A(3), A(4)); }
GI(glReadPixels) { glReadPixels(A(0), A(1), A(2), A(3), A(4), A(5), P(A(6))); }
GI(glTexImage2D) { glTexImage2D(A(0), A(1), A(2), A(3), A(4), A(5), A(6), A(7), PN(A(8))); }
GI(glCompressedTexImage2D) {
  glCompressedTexImage2D(A(0), A(1), A(2), A(3), A(4), A(5), A(6), PN(A(7)));
}
#define PT(n)                                                                                      \
  GI(n) { n(A(0), A(1), A(2), PN(A(3))); }
PT(glColorPointer) PT(glTexCoordPointer) PT(glVertexPointer) GI(glDrawElements) {
  glDrawElements(A(0), A(1), A(2), PN(A(3)));
}

#define CX ((CGContextRef)host(A(0)))
GI(CGColorSpaceCreateDeviceRGB) { RET(wrapo((id)CGColorSpaceCreateDeviceRGB())); }
GI(CGColorSpaceCreateDeviceGray) { RET(wrapo((id)CGColorSpaceCreateDeviceGray())); }
extern "C" void I_CFRelease(CPU *);
#define RL(n)                                                                                      \
  GI(n) { I_CFRelease(c); }
RL(CGColorSpaceRelease)
RL(CGColorRelease) RL(CGContextRelease) RL(CGDataProviderRelease) RL(CGImageRelease)
    GI(CGBitmapContextCreate) {
  CGContextRef x =
      CGBitmapContextCreate(PN(A(0)), A(1), A(2), A(3), A(4), (CGColorSpaceRef)host(A(5)), A(6));
  if (!x)
    rlog("CGBitmapContextCreate fail %d %d %d %d %x", A(1), A(2), A(3), A(4), A(6));
  RET(wrapo((id)x));
}
GI(CGContextClearRect) { CGContextClearRect(CX, CGRectMake(F(1), F(2), F(3), F(4))); }
GI(CGContextDrawImage) {
  CGContextDrawImage(CX, CGRectMake(F(1), F(2), F(3), F(4)), (CGImageRef)host(A(5)));
}
GI(CGContextTranslateCTM) { CGContextTranslateCTM(CX, F(1), F(2)); }
GI(CGContextScaleCTM) { CGContextScaleCTM(CX, F(1), F(2)); }
GI(CGContextRotateCTM) { CGContextRotateCTM(CX, F(1)); }
GI(CGImageGetWidth) { RET(CGImageGetWidth((CGImageRef)host(A(0)))); }
GI(CGImageGetHeight) { RET(CGImageGetHeight((CGImageRef)host(A(0)))); }
GI(UIGraphicsPushContext) { UIGraphicsPushContext(CX); }
GI(UIGraphicsPopContext) { UIGraphicsPopContext(); }
GI(CGColorCreate) {
  CGFloat f[4];
  u32 p = A(1);
  for (int i = 0; i < 4; i++) {
    float v;
    memcpy(&v, P(p + 4 * i), 4);
    f[i] = v;
  }
  RET(wrapo((id)CGColorCreate((CGColorSpaceRef)host(A(0)), f)));
}
GI(CGContextSetFillColorWithColor) { CGContextSetFillColorWithColor(CX, (CGColorRef)host(A(1))); }
GI(CGContextSetStrokeColorWithColor) {
  CGContextSetStrokeColorWithColor(CX, (CGColorRef)host(A(1)));
}
GI(CGContextSetLineWidth) { CGContextSetLineWidth(CX, F(1)); }
GI(CGContextSetLineJoin) { CGContextSetLineJoin(CX, (CGLineJoin)A(1)); }
GI(CGContextSetTextDrawingMode) { CGContextSetTextDrawingMode(CX, (CGTextDrawingMode)A(1)); }
GI(CGContextSetShadowWithColor) {
  CGContextSetShadowWithColor(CX, CGSizeMake(F(1), F(2)), F(3), (CGColorRef)host(A(4)));
}
static void rt(CPU *c, CGAffineTransform t) {
  float f[] = {(float)t.a, (float)t.b, (float)t.c, (float)t.d, (float)t.tx, (float)t.ty};
  memcpy(P(c->r[0]), f, 24);
}
static CGAffineTransform at(CPU *c, int i) {
  return CGAffineTransformMake(F(i), F(i + 1), F(i + 2), F(i + 3), F(i + 4), F(i + 5));
}
GI(CGAffineTransformMakeRotation) { rt(c, CGAffineTransformMakeRotation(F(1))); }
GI(CGAffineTransformRotate) { rt(c, CGAffineTransformRotate(at(c, 1), F(7))); }
GI(CGAffineTransformScale) { rt(c, CGAffineTransformScale(at(c, 1), F(7), F(8))); }
GI(CGAffineTransformTranslate) { rt(c, CGAffineTransformTranslate(at(c, 1), F(7), F(8))); }

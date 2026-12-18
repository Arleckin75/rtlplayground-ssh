/* Cooperative public-signature verification using the existing field backend.
 * RFC8032 equation, canonical encodings/S and nonidentity prime-order A.
 * Verification scalars are public. This is not a new secret-scalar multiplier.
 */
#pragma codeseg BANK2
#pragma constseg BANK2
#include "ed25519_verify.h"
#include "sha512.h"
#include "ed25519_verify_consts.h"

typedef uint8_t point[4][32];
static __xdata point p, q, public_point, r_point, sb_point;
static __xdata uint8_t t[8][32], zero[32], one[32], d[32], d2[32], sqrt_m1[32];
static __xdata uint8_t public_key[32], sig[64], digest[64], scalar[32], challenge[32], reduced[32], subtracted[32];
static __xdata const uint8_t * __xdata msg;
static __xdata uint16_t msg_len, msg_pos;
static __xdata int16_t bit_pos;
static __xdata uint8_t state, decode_r, sign_bit, job, done, valid;

#define ADD(r,a,b) ed25519_verify_field(0,r,a,b)
#define SUB(r,a,b) ed25519_verify_field(1,r,a,b)
#define MUL(r,a,b) ed25519_verify_field(2,r,a,b)
#define SQR(r,a) ed25519_verify_field(3,r,a,0)
#define FREEZE(r) ed25519_verify_field(4,r,0,0)

static void copy(__xdata uint8_t * __xdata out, __xdata const uint8_t * __xdata in, __xdata uint16_t n)
{
 while (n--) *out++ = *in++;
}
static void copy_const(__xdata uint8_t * __xdata out, __code const uint8_t * __xdata in)
{
 static __xdata uint8_t i;
 for (i=0;i<32;i++) out[i]=in[i];
}
static uint8_t less(__xdata const uint8_t * __xdata a, __code const uint8_t * __xdata b)
{
 static __xdata int16_t i;
 for(i=31;i>=0;i--) if(a[i]!=b[i]) return a[i]<b[i];
 return 0;
}
static uint8_t equal_field(__xdata uint8_t * __xdata a, __xdata uint8_t * __xdata b)
{
 static __xdata uint8_t i, delta;
 FREEZE(a); FREEZE(b); delta=0;
 for(i=0;i<32;i++) delta |= a[i]^b[i];
 return delta==0;
}
static void identity(void)
{
 static __xdata uint16_t i;
 for(i=0;i<128;i++) ((__xdata uint8_t *)p)[i]=0;
 p[1][0]=p[2][0]=1;
}
static uint8_t is_identity(void)
{
 copy(t[0],p[0],32); copy(t[1],zero,32);
 if(!equal_field(t[0],t[1])) return 0;
 copy(t[0],p[1],32); copy(t[1],p[2],32);
 return equal_field(t[0],t[1]);
}
static void point_double(void)
{
 SQR(t[0],p[0]); SQR(t[1],p[1]); SQR(t[2],p[2]); ADD(t[2],t[2],t[2]);
 ADD(t[4],p[0],p[1]); SQR(t[4],t[4]); SUB(t[4],t[4],t[0]); SUB(t[4],t[4],t[1]);
 SUB(t[6],t[1],t[0]); SUB(t[5],t[6],t[2]); ADD(t[7],t[0],t[1]); SUB(t[7],zero,t[7]);
 MUL(p[0],t[4],t[5]); MUL(p[1],t[6],t[7]); MUL(p[3],t[4],t[7]); MUL(p[2],t[5],t[6]);
}
static void point_add(void)
{
 SUB(t[0],p[1],p[0]); SUB(t[1],q[1],q[0]); MUL(t[0],t[0],t[1]);
 ADD(t[1],p[1],p[0]); ADD(t[2],q[1],q[0]); MUL(t[1],t[1],t[2]);
 MUL(t[2],p[3],q[3]); MUL(t[2],t[2],d2); MUL(t[3],p[2],q[2]); ADD(t[3],t[3],t[3]);
 SUB(t[4],t[1],t[0]); SUB(t[5],t[3],t[2]); ADD(t[6],t[3],t[2]); ADD(t[7],t[1],t[0]);
 MUL(p[0],t[4],t[5]); MUL(p[1],t[6],t[7]); MUL(p[3],t[4],t[7]); MUL(p[2],t[5],t[6]);
}
static void fail(void) { done=1;valid=0;state=0; }
static void multiply_begin(void) { identity();bit_pos=255;state=10; }

void ed25519_verify_cancel(void) __banked { fail(); }
/* No && expression: SDCC would allocate a bit temporary in scarce direct RAM. */
uint8_t ed25519_verify_valid(void) __banked { if(!done)return 0; return valid; }

void ed25519_verify_start(__xdata const uint8_t * __xdata key,
                         __xdata const uint8_t * __xdata signature,
                         __xdata const uint8_t * __xdata message,
                         __xdata uint16_t length) __banked
{
 static __xdata uint8_t i;
 fail();copy(public_key,key,32);copy(sig,signature,64);
 if(!less(sig+32,v_order)) return;
 for(i=0;i<32;i++) zero[i]=one[i]=0;
 one[0]=1;copy_const(d,v_d);copy_const(sqrt_m1,v_sqrt_m1);ADD(d2,d,d);
 msg=message;msg_len=length;msg_pos=0;decode_r=0;done=valid=0;state=1;
}

uint8_t ed25519_verify_step(void) __banked
{
 static __xdata uint8_t i,n,borrow,carry;
 static __xdata uint16_t value;
 if(done) return 1;
 switch(state) {
 case 1:
  copy(q[1],decode_r?sig:public_key,32);sign_bit=q[1][31]>>7;q[1][31]&=0x7f;
  if(!less(q[1],v_prime)) { fail();break; }
  SQR(t[0],q[1]);SUB(t[6],t[0],one);MUL(t[1],d,t[0]);ADD(t[1],t[1],one);
  ed25519_verify_invert(t[7],t[1]);state=2;break;
 case 2:
  if(ed25519_verify_invert_step()) { MUL(t[6],t[6],t[7]);copy(q[0],one,32);bit_pos=251;state=3; }
  break;
 case 3:
  SQR(q[0],q[0]);if(bit_pos) MUL(q[0],q[0],t[6]);
  if(--bit_pos<0) state=4;
  break;
 case 4:
  SQR(t[0],q[0]);copy(t[1],t[6],32);
  if(!equal_field(t[0],t[1])) MUL(q[0],q[0],sqrt_m1);
  SQR(t[0],q[0]);copy(t[1],t[6],32);
  if(!equal_field(t[0],t[1])) { fail();break; }
  FREEZE(q[0]);copy(t[0],q[0],32);copy(t[1],zero,32);
  if(sign_bit && equal_field(t[0],t[1])) { fail();break; }
  if((q[0][0]&1)!=sign_bit) SUB(q[0],zero,q[0]);
  copy(q[2],one,32);MUL(q[3],q[0],q[1]);
  if(!decode_r) {
   copy((__xdata uint8_t *)public_point,(__xdata uint8_t *)q,128);
   copy((__xdata uint8_t *)p,(__xdata uint8_t *)q,128);
   if(is_identity()) { fail();break; }
   copy_const(scalar,v_order);job=0;multiply_begin();
  } else {
   copy((__xdata uint8_t *)r_point,(__xdata uint8_t *)q,128);
   sha512_init();sha512_update(sig,32);sha512_update(public_key,32);state=5;
  }
  break;
 case 5:
  if(msg_pos<msg_len) { n=msg_len-msg_pos>16?16:msg_len-msg_pos;sha512_update(msg+msg_pos,n);msg_pos+=n; }
  else { sha512_final_begin(digest);state=6; }
  break;
 case 6:
  if(sha512_final_step()) { copy(reduced,zero,32);bit_pos=511;state=7; }
  break;
 case 7:
  for(n=0;n<32 && bit_pos>=0;n++,bit_pos--) {
   carry=(digest[bit_pos>>3]>>(bit_pos&7))&1;
   for(i=0;i<32;i++) { value=((uint16_t)reduced[i]<<1)|carry;reduced[i]=value;carry=value>>8; }
   borrow=0;
   for(i=0;i<32;i++) { value=(uint16_t)reduced[i]-v_order[i]-borrow;subtracted[i]=value;borrow=(value>>8)&1; }
   if(!borrow) copy(reduced,subtracted,32);
  }
  if(bit_pos<0) {
   copy(challenge,reduced,32);copy(scalar,sig+32,32);
   copy_const(q[0],v_base_x);copy_const(q[1],v_base_y);copy(q[2],one,32);MUL(q[3],q[0],q[1]);
   job=1;multiply_begin();
  }
  break;
 case 10:
  point_double();if((scalar[bit_pos>>3]>>(bit_pos&7))&1) point_add();
  if(--bit_pos<0) {
   if(!job) {
    if(!is_identity()) { fail();break; }
    decode_r=1;state=1;
   } else if(job==1) {
    copy((__xdata uint8_t *)sb_point,(__xdata uint8_t *)p,128);
    copy((__xdata uint8_t *)q,(__xdata uint8_t *)public_point,128);copy(scalar,challenge,32);
    job=2;multiply_begin();
   } else { copy((__xdata uint8_t *)q,(__xdata uint8_t *)r_point,128);point_add();state=11; }
  }
  break;
 case 11:
  MUL(t[0],p[0],sb_point[2]);MUL(t[1],sb_point[0],p[2]);
  if(!equal_field(t[0],t[1])) { fail();break; }
  MUL(t[0],p[1],sb_point[2]);MUL(t[1],sb_point[1],p[2]);
  valid=equal_field(t[0],t[1]);done=1;state=0;break;
 default: fail();break;
 }
 return done;
}

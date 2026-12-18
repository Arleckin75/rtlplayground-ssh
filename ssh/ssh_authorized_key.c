#pragma codeseg BANK1
#pragma constseg BANK1
#include "ssh_authorized_key.h"

__xdata uint8_t ssh_auth_key[32];
__xdata const uint8_t * __xdata ssh_key_src;
__xdata uint8_t ssh_key_line[81];

__xdata uint8_t ssh_key_enrolled;
static __xdata uint8_t authorized[32], decoded[51];
static __xdata uint8_t i, n, c, dg, delta, b0, b1, b2;
static __xdata uint32_t bits;
static __xdata const uint8_t * __xdata lp;
static __code const uint8_t prefix[19]={0,0,0,11,'s','s','h','-','e','d','2','5','5','1','9',0,0,0,32};
static __code const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Argument in dg, result returned; 255 = not a base64 digit. */
static uint8_t digit(void)
{
 if(dg>='A'&&dg<='Z')return dg-'A';
 if(dg>='a'&&dg<='z')return dg-'a'+26;
 if(dg>='0'&&dg<='9')return dg-'0'+52;
 if(dg=='+')return 62;
 if(dg=='/')return 63;
 return 255;
}
void ssh_authorized_key_clear(void) __banked
{
 ssh_key_enrolled=0;for(i=0;i<32;i++)authorized[i]=0;
}
uint8_t ssh_authorized_key_enabled(void) __banked { return ssh_key_enrolled; }
uint8_t ssh_authorized_key_match(void) __banked
{
 delta=0;for(i=0;i<32;i++){c=authorized[i];delta|=c^ssh_auth_key[i];}
 if(!ssh_key_enrolled)return 0;
 return delta==0;
}
uint8_t ssh_authorized_key_load(void) __banked
{
 lp=ssh_key_src;
 for(i=0;i<11;i++)if(lp[i]!=prefix[i+4])return 0;
 lp+=11;if(*lp!=' '&&*lp!='\t')return 0;
 while(*lp==' '||*lp=='\t')lp++;
 bits=0;
 for(i=0,n=0;i<68;i++) {
  dg=*lp++;c=digit();if(c==255)return 0;
  bits=(bits<<6)|c;
  if((i&3)==3) {decoded[n++]=bits>>16;decoded[n++]=bits>>8;decoded[n++]=bits;}
 }
 if(*lp && *lp!=' '&&*lp!='\t'&&*lp!='\r'&&*lp!='\n')return 0;
 while(*lp && *lp!='\r'&&*lp!='\n') {if(*lp<32||*lp>126)return 0;lp++;}
 while(*lp=='\r'||*lp=='\n')lp++;
 if(*lp)return 0;
 for(i=0;i<19;i++)if(decoded[i]!=prefix[i])return 0;
 for(i=0;i<32;i++)authorized[i]=decoded[19+i];
 ssh_key_enrolled=1;return 1;
}
uint8_t ssh_authorized_key_export(void) __banked
{
 if(!ssh_key_enrolled)return 0;
 for(i=0;i<11;i++)ssh_key_line[i]=prefix[i+4];ssh_key_line[11]=' ';
 for(i=0;i<19;i++)decoded[i]=prefix[i];
 for(i=0;i<32;i++)decoded[19+i]=authorized[i];
 /* 8-bit arithmetic only: a 32-bit temporary would cost 4 bytes of the scarce
  * directly addressable overlay RAM. */
 for(i=0,n=12;i<51;i+=3) {
  b0=decoded[i];b1=decoded[i+1];b2=decoded[i+2];
  ssh_key_line[n++]=alphabet[b0>>2];
  ssh_key_line[n++]=alphabet[((b0&3)<<4)|(b1>>4)];
  ssh_key_line[n++]=alphabet[((b1&15)<<2)|(b2>>6)];
  ssh_key_line[n++]=alphabet[b2&63];
 }
 ssh_key_line[n]=0;return n;
}

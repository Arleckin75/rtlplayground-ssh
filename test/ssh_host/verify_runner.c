#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../crypto/ed25519_verify.h"

static int unhex(unsigned char *out, const char *in, unsigned size)
{
 if(strlen(in)!=size*2) return 0;
 for(unsigned i=0;i<size;i++) { unsigned n;if(sscanf(in+2*i,"%2x",&n)!=1)return 0;out[i]=n; }
 return 1;
}
int main(void)
{
 static char kh[65],sh[257],mh[8193];
 static unsigned char key[32],sig[64],message[4096];
 unsigned length;
 while(scanf("%64s %256s %u %8192s",kh,sh,&length,mh)==4) {
  if(length>sizeof message || !unhex(key,kh,32) || !unhex(sig,sh,64) || (length && !unhex(message,mh,length))) { puts("0 0");continue; }
  ed25519_verify_start(key,sig,message,length);
  unsigned steps=0;
  while(!ed25519_verify_step()) if(++steps>8192) return 3;
  printf("%u %u\n",ed25519_verify_valid(),steps);
  ed25519_verify_cancel();
  if(ed25519_verify_valid()) return 4;
 }
 return 0;
}

/* Exercise the production SSH adapter against upstream's byte-oriented ABI.
 * These portable primitives model the ASM workspace; they do not execute ASM. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../../crypto/chacha.h"
#include "../../ssh/ssh.h"

struct chacha20_t chacha20;

static uint32_t be32(const uint8_t *p)
{
 return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void putbe(uint8_t *p, uint32_t n)
{
 p[0] = n >> 24; p[1] = n >> 16; p[2] = n >> 8; p[3] = n;
}
#define ROL(x,n) ((x) << (n) | (x) >> (32-(n)))
#define QR(a,b,c,d) do { a+=b;d^=a;d=ROL(d,16);c+=d;b^=c;b=ROL(b,12);a+=b;d^=a;d=ROL(d,8);c+=d;b^=c;b=ROL(b,7); } while (0)
void chacha_count(void)
{
 for (int i = 3; i >= 0; i--) if (++chacha20.cnt[i]) break;
}
void chacha_20(void)
{
 uint32_t x[16];
 for (unsigned i = 0; i < 16; i++) x[i] = be32(chacha20.wstate + 4*i);
 for (unsigned i = 0; i < 10; i++) {
  QR(x[0],x[4],x[8],x[12]); QR(x[1],x[5],x[9],x[13]); QR(x[2],x[6],x[10],x[14]); QR(x[3],x[7],x[11],x[15]);
  QR(x[0],x[5],x[10],x[15]); QR(x[1],x[6],x[11],x[12]); QR(x[2],x[7],x[8],x[13]); QR(x[3],x[4],x[9],x[14]);
 }
 for (unsigned i = 0; i < 16; i++) putbe(chacha20.wstate + 4*i, x[i]);
}
void chacha_update(void)
{
 const uint8_t *state = (const uint8_t *)&chacha20 + 64;
 for (unsigned i = 0; i < 16; i++) {
  uint32_t n = be32(chacha20.wstate + 4*i) + be32(state + 4*i);
  uint8_t *p = chacha20.wstate + 4*i;
  p[0] = n; p[1] = n >> 8; p[2] = n >> 16; p[3] = n >> 24;
 }
}
static void unhex(uint8_t *dst, const char *src, unsigned n)
{
 for (unsigned i = 0; i < n; i++) {
  unsigned value;
  if (sscanf(src + 2*i, "%2x", &value) != 1) exit(2);
  dst[i] = value;
 }
}
int main(void)
{
 char keyhex[65], seqhex[17], datahex[8193];
 uint8_t key[32], seq[8], data[4096];
 unsigned ctr, len;
 while (scanf("%64s %16s %u %u %8192s", keyhex, seqhex, &ctr, &len, datahex) == 5) {
  if (ctr > 255 || len > sizeof data) return 2;
  unhex(key, keyhex, 32); unhex(seq, seqhex, 8); unhex(data, datahex, len);
  ssh_chacha_xor(key, seq, ctr, data, len);
  for (unsigned i = 0; i < len; i++) printf("%02x", data[i]);
  putchar('\n');
 }
 return 0;
}

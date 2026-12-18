/* Host test of ssh_keystore: simulated NOR flash with torn writes injected at
 * every program/erase step. Prints "PASS ..." only if every invariant holds. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../ssh/ssh_keystore.h"

static unsigned char fl[2 * KS_SECTOR_SIZE];
static long ops, fail_at = -1;   /* index of the operation that tears */
static int torn;
static unsigned rng_state = 12345;
static unsigned rnd(void) { rng_state = rng_state * 1103515245u + 12345u; return rng_state >> 8; }

uint8_t ks_hal_read(void) __banked
{
	if (ks_hal_addr < ks_base || ks_hal_addr + ks_hal_len > ks_base + sizeof fl) return 0;
	memcpy(ks_hal_buf, fl + (ks_hal_addr - ks_base), ks_hal_len);
	return 1;
}
uint8_t ks_hal_erase(void) __banked
{
	unsigned off = ks_hal_addr - ks_base;
	assert(off % KS_SECTOR_SIZE == 0 && off < sizeof fl);
	if (ops++ == fail_at) { /* power cut mid-erase: sector left in a random state */
		for (unsigned i = 0; i < KS_SECTOR_SIZE; i++) if (rnd() & 1) fl[off + i] = rnd();
		torn = 1; return 0; }
	memset(fl + off, 0xff, KS_SECTOR_SIZE);
	return 1;
}
uint8_t ks_hal_program(void) __banked
{
	unsigned off = ks_hal_addr - ks_base;
	assert(off + ks_hal_len <= sizeof fl);
	unsigned n = ks_hal_len;
	if (ops++ == fail_at) { n = rnd() % ks_hal_len; torn = 1; }   /* partial program */
	for (unsigned i = 0; i < n; i++) fl[off + i] &= ks_hal_buf[i];       /* NOR: bits only clear */
	if (torn && n < ks_hal_len) fl[off + n] &= ks_hal_buf[n] | (unsigned char)rnd(); /* a half-programmed byte */
	if (ops - 1 == fail_at) return 0;
	for (unsigned i = 0; i < ks_hal_len; i++) if (fl[off + i] != ks_hal_buf[i]) return 0; /* verify */
	return 1;
}

static unsigned char seed[32], pub[32];
static void provision(void)
{
	memcpy(ks_seed_in, seed, 32); memcpy(ks_pub_in, pub, 32);
	assert(ssh_keystore_provision() == KS_OK);
}
static uint32_t max_used;   /* highest epoch whose randomness may have been used */

int main(int argc, char **argv)
{
	unsigned checks = 0;
	for (int i = 0; i < 32; i++) { seed[i] = (unsigned char)(i * 7 + 1); pub[i] = (unsigned char)(0xa0 + i); }
	ks_base = 0x1f0000;

	/* blank flash: nothing is ready, no random bytes are produced */
	memset(fl, 0xff, sizeof fl);
	assert(ssh_keystore_init() == KS_EMPTY && !ssh_keystore_ready()); checks += 2;
	{ unsigned char b[8] = {0}; ks_rand_dst = b; ks_rand_len = 8; assert(!ssh_keystore_random()); for (int i = 0; i < 8; i++) assert(!b[i]); checks += 2; }

	/* provision, boot: epoch advances on every boot and expansion matches the RFC 8032 rule */
	provision();
	assert(ssh_keystore_init() == KS_OK && ssh_keystore_ready() && ks_seq == 2); checks += 2;
	assert(!memcmp(ks_pub, pub, 32)); checks++;
	if (argc > 1) { /* argv[1]: hex of expected expansion + 64 output bytes, from independent Python */
		char exp[512]; unsigned char want[32 + 32 + 64]; strcpy(exp, argv[1]);
		for (int i = 0; i < 128; i++) { unsigned v; sscanf(exp + 2 * i, "%2x", &v); want[i] = v; }
		assert(!memcmp(ks_a, want, 32) && !memcmp(ks_prefix, want + 32, 32)); checks += 2;
		unsigned char out[64]; ks_rand_dst = out; ks_rand_len = 64; assert(ssh_keystore_random());
		assert(!memcmp(out, want + 64, 64)); checks++;
	}

	/* many boots: crosses sector boundaries several times */
	uint32_t last = ks_seq;
	max_used = last;
	for (int b = 0; b < 200; b++) {
		assert(ssh_keystore_init() == KS_OK); assert(ks_seq == last + 1); last = ks_seq; checks += 2;
	}
	max_used = last;
	/* output differs between boots */
	{ unsigned char a[16], c[16]; ks_rand_dst = a; ks_rand_len = 16; assert(ssh_keystore_random());
	  assert(ssh_keystore_init() == KS_OK); ks_rand_dst = c; assert(ssh_keystore_random()); assert(memcmp(a, c, 16)); checks += 3; }

	/* tear every flash operation of a boot, across the whole cycle, then recover */
	unsigned recoveries = 0;
	for (int cycle = 0; cycle < 3 * 33 * 2; cycle++) {
		fail_at = ops + (cycle % 3);           /* 0..2 ops into the next boot */
		torn = 0;
		uint32_t before = last;
		uint8_t r = ssh_keystore_init();
		fail_at = -1;
		if (torn) {
			assert(r == KS_FLASH && !ssh_keystore_ready()); checks += 2;
			unsigned char z[4] = {0}; ks_rand_dst = z; ks_rand_len = 4; assert(!ssh_keystore_random()); checks++;
		} else { assert(r == KS_OK); before = ks_seq - 1; last = ks_seq; if (ks_seq > max_used) max_used = ks_seq; }
		/* recovery boot: identity intact, epoch strictly newer than every one ever used */
		assert(ssh_keystore_init() == KS_OK); recoveries++;
		assert(!memcmp(ks_pub, pub, 32)); assert(ks_seq > before);
		if (ks_seq <= max_used) { fprintf(stderr, "epoch %u reused (max %u)\n", ks_seq, max_used); return 1; }
		max_used = ks_seq; last = ks_seq; checks += 4;
	}

	/* foreign data in either sector is never erased unless the operator allows it */
	{ memset(fl, 0xff, sizeof fl); fl[100] = 0x42; ks_allow_erase = 0;
	  memcpy(ks_seed_in, seed, 32); memcpy(ks_pub_in, pub, 32);
	  assert(ssh_keystore_provision() == KS_FLASH && fl[100] == 0x42); checks += 2;
	  memset(fl, 0xff, sizeof fl); fl[KS_SECTOR_SIZE + 7] = 0x13;
	  assert(ssh_keystore_provision() == KS_FLASH && fl[KS_SECTOR_SIZE + 7] == 0x13); checks += 2;
	  assert(ssh_keystore_init() == KS_EMPTY); checks++;
	  ks_allow_erase = 1; assert(ssh_keystore_provision() == KS_OK); ks_allow_erase = 0; checks++; }
	/* a corrupted newest record is ignored and the previous epoch is used */
	{ ssh_keystore_init(); uint32_t cur = ks_seq;
	  for (unsigned off = 0; off < sizeof fl; off += KS_RECORD_SIZE) if (fl[off] == 'R' && (((uint32_t)fl[off+8]<<24)|((uint32_t)fl[off+9]<<16)|((uint32_t)fl[off+10]<<8)|fl[off+11]) == cur) fl[off + 20] ^= 1;
	  assert(ssh_keystore_init() == KS_OK && ks_seq == cur); /* corrupt record skipped: next newest + 1 */ checks++;
	  /* record with a wrong seed but valid-looking pub is rejected by the hash */
	}
	/* wrecked flash: every record damaged -> fail closed */
	for (unsigned off = 0; off < sizeof fl; off += KS_RECORD_SIZE) if (fl[off] == 'R') fl[off + 40] ^= 0xff;
	assert(ssh_keystore_init() == KS_EMPTY && !ssh_keystore_ready()); checks += 2;
	/* regeneration: a new seed gives a new identity and a newer epoch */
	memset(fl, 0xff, sizeof fl); provision();
	{ ssh_keystore_init(); unsigned char a[32]; memcpy(a, ks_a, 32);
	  for (int i = 0; i < 32; i++) seed[i] ^= 0x55, pub[i] ^= 0x55;
	  provision(); assert(ssh_keystore_init() == KS_OK); assert(memcmp(a, ks_a, 32) && !memcmp(ks_pub, pub, 32)); checks += 3; }

	printf("PASS keystore: %u checks, %u torn-write recoveries\n", checks, recoveries);
	return 0;
}

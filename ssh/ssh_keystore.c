#pragma codeseg BANK1
#pragma constseg BANK1
#include <stdint.h>
#include "ssh_keystore.h"
#include "../crypto/sha256.h"
#include "../crypto/sha512.h"

__xdata uint32_t ks_hal_addr;
__xdata uint8_t * __xdata ks_hal_buf;
__xdata uint16_t ks_hal_len;
__xdata uint32_t ks_base;
__xdata uint8_t ks_seed_in[32], ks_pub_in[32];
__xdata uint8_t ks_a[32], ks_prefix[32], ks_pub[32];
__xdata uint32_t ks_seq;
__xdata uint8_t * __xdata ks_rand_dst;
__xdata uint8_t ks_rand_len;

static __xdata uint8_t rec[KS_RECORD_SIZE];
static __xdata uint8_t chk[32];
static __xdata uint8_t seed[32];
static __xdata uint8_t drbg_key[32], drbg_blk[64], drbg_in[40];
static __xdata uint8_t drbg_pos, ready, have;
static __xdata uint32_t drbg_ctr;
static __xdata uint32_t best_seq;
static __xdata uint8_t best_sector;      /* 0 = A, 1 = B */
static __xdata uint8_t best_slot;
static __xdata uint8_t i, j, k, v, blank;
static __xdata uint32_t seq_tmp;
__xdata uint8_t ks_allow_erase;   /* operator-confirmed: may erase non-blank sectors on first use */
static __xdata uint8_t q_sec, q_slot;   /* arguments of slot_addr()/load_slot() */

static __code const uint8_t magic[8] = {'R','T','L','P','K','S','0','1'};
static __code const uint8_t dctx[16] = {'R','T','L','P','-','S','S','H','-','D','R','B','G','-','v','1'};

static void slot_addr(void)
{
	ks_hal_addr = ks_base + (uint32_t)q_sec * KS_SECTOR_SIZE + (uint32_t)q_slot * KS_RECORD_SIZE;
}

static void load_slot(void)
{
	slot_addr();
	ks_hal_buf = rec;
	ks_hal_len = KS_RECORD_SIZE;
}

static void rec_hash(void)
{
	sha256_init();
	sha256_update(rec, 80);
	sha256_final(chk);
}

/* 1 if rec holds an internally consistent record. */
static uint8_t rec_valid(void)
{
	for (k = 0; k < 8; k++)
		if (rec[k] != magic[k])
			return 0;
	if (rec[12] != 1)
		return 0;
	rec_hash();
	v = 0;
	for (k = 0; k < 32; k++)
		v |= chk[k] ^ rec[80 + k];
	return v == 0;
}

static uint8_t rec_blank(void)
{
	v = 0xff;
	for (k = 0; k < KS_RECORD_SIZE; k++)
		v &= rec[k];
	return v == 0xff;
}

static uint32_t rec_seq(void)
{
	return ((uint32_t)rec[8] << 24) | ((uint32_t)rec[9] << 16) | ((uint32_t)rec[10] << 8) | rec[11];
}

static void rec_build(uint32_t s)
{
	for (k = 0; k < KS_RECORD_SIZE; k++)
		rec[k] = 0;
	for (k = 0; k < 8; k++)
		rec[k] = magic[k];
	rec[8] = s >> 24; rec[9] = s >> 16; rec[10] = s >> 8; rec[11] = s;
	rec[12] = 1;
	for (k = 0; k < 32; k++) {
		rec[16 + k] = seed[k];
		rec[48 + k] = ks_pub[k];
	}
	rec_hash();
	for (k = 0; k < 32; k++)
		rec[80 + k] = chk[k];
}

static uint8_t scan(void)
{
	have = 0; best_seq = 0;
	for (i = 0; i < 2; i++)
		for (j = 0; j < KS_SLOTS; j++) {
			q_sec = i; q_slot = j;
			load_slot();
			if (!ks_hal_read())
				return KS_FLASH;
			if (!rec_valid())
				continue;
			if (!have || rec_seq() > best_seq) {
				have = 1; best_seq = rec_seq(); best_sector = i; best_slot = j;
				for (k = 0; k < 32; k++) { seed[k] = rec[16 + k]; ks_pub[k] = rec[48 + k]; }
			}
		}
	return have ? KS_OK : KS_EMPTY;
}

/* Is every record of this sector blank? */
static uint8_t sector_blank(void)
{
	for (j = 0; j < KS_SLOTS; j++) {
		q_slot = j;
		load_slot();
		if (!ks_hal_read())
			return 0;
		if (!rec_blank())
			return 0;
	}
	return 1;
}

/* Append a record with sequence seq_tmp after the latest one. */
static uint8_t append(void)
{
	blank = 0;
	if (have) {
		if (best_slot + 1 < KS_SLOTS) {
			/* next blank slot of the same sector; torn slots are skipped */
			q_sec = best_sector;
			for (blank = best_slot + 1; blank < KS_SLOTS; blank++) {
				q_slot = blank;
				load_slot();
				if (!ks_hal_read()) return 0;
				if (rec_blank()) break;
			}
			if (blank < KS_SLOTS) {
				rec_build(seq_tmp);
				q_sec = best_sector; q_slot = blank;
				slot_addr();
				ks_hal_buf = rec; ks_hal_len = KS_RECORD_SIZE;
				return ks_hal_program();
			}
		}
		q_sec = !best_sector;
	} else {
		q_sec = 1;
		if (!sector_blank() && !ks_allow_erase) return 0;
		q_sec = 0;
	}
	/* other sector: it holds only superseded records. Before the first record
	 * exists nothing is known to be ours, so a non-blank sector is refused
	 * (it may hold vendor data) unless the operator allowed the erase. */
	if (!sector_blank()) {
		if (!have && !ks_allow_erase) return 0;
		ks_hal_addr = ks_base + (uint32_t)q_sec * KS_SECTOR_SIZE;
		if (!ks_hal_erase()) return 0;
	}
	rec_build(seq_tmp);
	q_slot = 0;
	slot_addr();
	ks_hal_buf = rec; ks_hal_len = KS_RECORD_SIZE;
	return ks_hal_program();
}

static uint8_t verify_appended(void)
{
	/* a fresh scan must now see seq_tmp as the newest valid record */
	if (scan() != KS_OK) return 0;
	return best_seq == seq_tmp;
}

static void expand(void)
{
	sha512_init();
	sha512_update(seed, 32);
	sha512_final(drbg_blk);
	for (k = 0; k < 32; k++) { ks_a[k] = drbg_blk[k]; ks_prefix[k] = drbg_blk[32 + k]; }
	ks_a[0] &= 248; ks_a[31] &= 127; ks_a[31] |= 64;
}

static void drbg_start(void)
{
	sha512_init();
	sha512_update(seed, 32);
	for (k = 0; k < 16; k++) drbg_blk[k] = dctx[k];
	sha512_update(drbg_blk, 16);
	drbg_in[0] = ks_seq >> 24; drbg_in[1] = ks_seq >> 16; drbg_in[2] = ks_seq >> 8; drbg_in[3] = ks_seq;
	sha512_update(drbg_in, 4);
	sha512_final(drbg_blk);
	for (k = 0; k < 32; k++) drbg_key[k] = drbg_blk[k];
	drbg_ctr = 0; drbg_pos = 64;
}

uint8_t ssh_keystore_ready(void) __banked { return ready; }

uint8_t ssh_keystore_init(void) __banked
{
	uint8_t r;
	ready = 0;
	r = scan();
	if (r != KS_OK) return r;
	/* write-before-use: persist the new epoch and read it back */
	ks_seq = best_seq + 1;
	seq_tmp = ks_seq;
	if (!append()) return KS_FLASH;
	if (!verify_appended()) return KS_FLASH;
	expand();
	drbg_start();
	ready = 1;
	return KS_OK;
}

uint8_t ssh_keystore_provision(void) __banked
{
	ready = 0;
	k = scan();
	if (k == KS_FLASH) return KS_FLASH;
	for (i = 0; i < 32; i++) { seed[i] = ks_seed_in[i]; ks_pub[i] = ks_pub_in[i]; }
	seq_tmp = 1;
	if (have) seq_tmp = best_seq + 1;
	if (!append()) return KS_FLASH;
	return verify_appended() ? KS_OK : KS_FLASH;
}

uint8_t ssh_keystore_random(void) __banked
{
	if (!ready) return 0;
	for (i = 0; i < ks_rand_len; i++) {
		if (drbg_pos >= 64) {
			sha512_init();
			sha512_update(drbg_key, 32);
			drbg_in[0] = drbg_ctr >> 24; drbg_in[1] = drbg_ctr >> 16; drbg_in[2] = drbg_ctr >> 8; drbg_in[3] = drbg_ctr;
			sha512_update(drbg_in, 4);
			sha512_final(drbg_blk);
			drbg_ctr++; drbg_pos = 0;
		}
		ks_rand_dst[i] = drbg_blk[drbg_pos++];
	}
	return 1;
}

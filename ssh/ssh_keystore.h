#ifndef _SSH_KEYSTORE_H_
#define _SSH_KEYSTORE_H_
#include <stdint.h>

/*
 * Device host-key and entropy store (stage C, offline-verified only).
 *
 * Two flash sectors hold append-only 128-byte records
 *   magic "RTLPKS01" | seq(be32) | version | pad | seed(32) | pub(32) | SHA-256 | pad
 * A record is trusted only if its magic, hash and seed/pub pair verify. The
 * latest valid record (highest seq) wins. Every boot appends seq+1 BEFORE any
 * random byte is produced (write-before-use), so a power cut can never replay
 * a boot's randomness: either the new record is valid and used, or it is torn,
 * ignored, and the next boot takes a later seq.
 *
 * The store never falls back to the public lab identity or an unproved source.
 * ssh_keystore_ready() is 0 until a valid record exists and the boot bump was
 * written and read back. The port supplies the flash HAL below; the sector
 * address is a build parameter with no default.
 */

/* HAL, provided by the port. Arguments are passed in these globals to keep
 * the 8051 direct-RAM budget; each returns 1 on success, 0 on failure. */
extern __xdata uint32_t ks_hal_addr;
extern __xdata uint8_t * __xdata ks_hal_buf;
extern __xdata uint16_t ks_hal_len;
uint8_t ks_hal_read(void) __banked;     /* read ks_hal_len bytes at ks_hal_addr */
uint8_t ks_hal_erase(void) __banked;    /* erase the 4 KiB sector at ks_hal_addr */
uint8_t ks_hal_program(void) __banked;  /* program (erased target), then verify */

#define KS_SECTOR_SIZE 0x1000
#define KS_RECORD_SIZE 128
#define KS_SLOTS (KS_SECTOR_SIZE / KS_RECORD_SIZE)

/* Base address of sector A; sector B follows at +KS_SECTOR_SIZE. */
extern __xdata uint32_t ks_base;

/* Set to 1 only by an explicit operator action: allows the first provisioning to
 * erase sectors that are not blank. Default 0: foreign/unknown data is never
 * erased and provisioning fails (KS_FLASH). */
extern __xdata uint8_t ks_allow_erase;

/* Inputs/outputs by global (no parameters on the 8051). */
extern __xdata uint8_t ks_seed_in[32];   /* provisioning input */
extern __xdata uint8_t ks_pub_in[32];
extern __xdata uint8_t ks_a[32];         /* expanded Ed25519 scalar (clamped) */
extern __xdata uint8_t ks_prefix[32];    /* Ed25519 nonce prefix */
extern __xdata uint8_t ks_pub[32];       /* host public key */
extern __xdata uint32_t ks_seq;          /* current boot epoch */

enum { KS_OK = 0, KS_EMPTY = 1, KS_FLASH = 2, KS_BAD = 3 };

/* Scan, then (if a valid record exists) append the boot-epoch record and derive
 * the DRBG. Returns KS_OK, KS_EMPTY (nothing provisioned) or KS_FLASH. */
uint8_t ssh_keystore_init(void) __banked;
/* Provision/replace the seed from ks_seed_in; pub is derived by the caller and
 * passed in ks_pub_in. Appends a new record; the previous one stays valid until
 * the new one verifies. Call ssh_keystore_init() afterwards. */
uint8_t ssh_keystore_provision(void) __banked;
uint8_t ssh_keystore_ready(void) __banked;
/* DRBG output; returns 0 (and writes nothing) while the store is not ready. */
extern __xdata uint8_t * __xdata ks_rand_dst;
extern __xdata uint8_t ks_rand_len;
uint8_t ssh_keystore_random(void) __banked;
#endif

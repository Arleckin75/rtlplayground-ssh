#ifndef RTLP_SSH_AUTHORIZED_KEY_H
#define RTLP_SSH_AUTHORIZED_KEY_H
#include <stdint.h>
/* One owner Ed25519 public key. The API takes no arguments on purpose: on the
 * 8051 every argument/local of a non-reentrant function consumes the scarce
 * directly addressable OSEG overlay, so inputs and outputs are XDATA objects. */

/* Candidate key from the SSH userauth request (raw 32 bytes); compared by
 * ssh_authorized_key_match(). */
extern __xdata uint8_t ssh_auth_key[32];
/* Input for ssh_authorized_key_load(): OpenSSH "ssh-ed25519 BASE64 [comment]". */
extern __xdata const uint8_t * __xdata ssh_key_src;
/* Output of ssh_authorized_key_export(): NUL-terminated public line. */
extern __xdata uint8_t ssh_key_line[81];
/* Non-zero while a key is enrolled. Readable without a banked call so that
 * non-banked callers keep their parameters in the shared overlay area. */
extern __xdata uint8_t ssh_key_enrolled;

void ssh_authorized_key_clear(void) __banked;
uint8_t ssh_authorized_key_enabled(void) __banked;
/* True only when a key is enrolled and ssh_auth_key equals it. */
uint8_t ssh_authorized_key_match(void) __banked;
/* Parse ssh_key_src; on any error the previously enrolled key is unchanged. */
uint8_t ssh_authorized_key_load(void) __banked;
/* Write the enrolled key to ssh_key_line; returns its length, 0 if none. */
uint8_t ssh_authorized_key_export(void) __banked;
#endif

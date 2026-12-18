#ifndef RTLP_ED25519_VERIFY_H
#define RTLP_ED25519_VERIFY_H
#include <stdint.h>

/* Single cooperative foreground job. Message storage must remain stable until
 * done/cancel. The verifier shares field/SHA workspaces with KEX/signing. */
void ed25519_verify_start(__xdata const uint8_t * __xdata key,
                         __xdata const uint8_t * __xdata signature,
                         __xdata const uint8_t * __xdata message,
                         __xdata uint16_t length) __banked;
uint8_t ed25519_verify_step(void) __banked;
uint8_t ed25519_verify_valid(void) __banked;
void ed25519_verify_cancel(void) __banked;

/* BANK4 bridge to the existing non-banked field/ASM ABI. */
void ed25519_verify_field(uint8_t operation,
                         __xdata uint8_t * __xdata out,
                         __xdata const uint8_t * __xdata a,
                         __xdata const uint8_t * __xdata b) __banked;
void ed25519_verify_invert(__xdata uint8_t * __xdata out,
                          __xdata const uint8_t * __xdata in) __banked;
uint8_t ed25519_verify_invert_step(void) __banked;
#endif

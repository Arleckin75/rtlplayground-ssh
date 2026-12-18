#pragma codeseg BANK4
#pragma constseg BANK4
#include "x25519.h"
#include "ed25519_verify.h"

void ed25519_verify_field(uint8_t operation,
                         __xdata uint8_t * __xdata out,
                         __xdata const uint8_t * __xdata a,
                         __xdata const uint8_t * __xdata b) __banked
{
 switch (operation) {
 case 0: fe_add(out, a, b); break;
 case 1: fe_sub(out, a, b); break;
 case 2: FE_MUL(out, a, b); break;
 case 3: FE_SQ(out, a); break;
 case 4: fe_freeze(out); break;
 }
}
void ed25519_verify_invert(__xdata uint8_t * __xdata out,
                          __xdata const uint8_t * __xdata in) __banked
{
 fe_inv_start(out, in);
}
uint8_t ed25519_verify_invert_step(void) __banked
{
 return x25519_step();
}

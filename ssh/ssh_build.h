#ifndef RTLP_SSH_BUILD_H
#define RTLP_SSH_BUILD_H

/* No deployable SSH profile exists until provisioning, RNG and stack gates
 * are closed. Bypassing the Makefile must not silently enable a shared key. */
#if !defined(SSH_LAB) || SSH_LAB != 1
#error SSH is laboratory-only: explicit SSH_LAB=1 is required
#endif

#endif

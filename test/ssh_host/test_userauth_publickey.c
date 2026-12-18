/* RFC 4252 public-key userauth against the real core and the real cooperative
 * Ed25519 verifier. Vectors (synthetic keys only) come from the Python driver,
 * which signs with an independent implementation. One vector per line:
 *   name kind sid_hex enrolled_b64_blob payload_hex
 * kind: A accepted | F rejected and counted | P probe reply, not counted
 *       C connection closed | R key revoked while verifying
 *       D duplicate request while verifying | H channel open while verifying
 *       6 six identical bad requests close the connection on the sixth */
#define PARSER_MAIN parser_regression_main
#include "test_parser.c"
#undef PARSER_MAIN

static size_t from_hex(const char *s, uint8_t *out, size_t max) {
 size_t n = strlen(s);
 CHECK(n % 2 == 0 && n / 2 <= max);
 for (size_t i = 0; i < n / 2; i++) { unsigned v; CHECK(sscanf(s + 2 * i, "%2x", &v) == 1); out[i] = v; }
 return n / 2;
}
static void settle(void) {
 for (unsigned i = 0; i < 400000 && auth_pending && !closing; i++) ssh_poll();
 CHECK(!auth_pending || closing);
}
static void send_request(const uint8_t *p, size_t n) { memcpy(payload, p, n); used = n; send_payload(); }

int main(void) {
 char name[64], kind[8], sid_hex[80], blob[200], pay_hex[8192];
 static uint8_t request[4096];
 static char keyline[256];
 while (scanf("%63s %7s %79s %199s %8191s", name, kind, sid_hex, blob, pay_hex) == 5) {
  size_t n = from_hex(pay_hex, request, sizeof request);
  fresh(ST_ENC); service_ready = 1;
  from_hex(sid_hex, sid, 32);
  snprintf(keyline, sizeof keyline, "ssh-ed25519 %s", blob);
  ssh_authorized_key_clear();
  ssh_key_src = (const uint8_t *)keyline; CHECK(ssh_authorized_key_load());
  char k = kind[0];
  if (k == 'R') {
   send_request(request, n); CHECK(auth_pending && !authed);
   for (int i = 0; i < 5; i++) ssh_poll();
   CHECK(auth_pending);
   ssh_authorized_key_clear();            /* revoke while the verifier is running */
   settle(); CHECK(!authed && !closing && auth_failures == 1);
  } else if (k == 'D') {
   send_request(request, n); CHECK(auth_pending);
   for (int i = 0; i < 3; i++) ssh_poll();
   send_request(request, n);              /* second userauth while one is pending */
   CHECK(closing && !authed && !auth_pending);
  } else if (k == 'H') {
   send_request(request, n); CHECK(auth_pending);
   used = 0; byte(90); str("session"); u32(0); u32(4096); u32(256); send_payload();
   CHECK(closing && !authed && !auth_pending && !chan_open);
  } else if (k == '6') {
   for (int i = 1; i <= 6; i++) {
    send_request(request, n); settle();
    CHECK(!authed);
    CHECK(i < 6 ? !closing : closing);
   }
  } else {
   send_request(request, n); settle();
   if (k == 'A') CHECK(authed && !closing && auth_failures == 0);
   if (k == 'F') CHECK(!authed && !closing && auth_failures == 1);
   if (k == 'P') CHECK(!authed && !closing && auth_failures == 0 && txq_len);
   if (k == 'C') CHECK(closing && !authed);
  }
  printf("PASS %s (%c)\n", name, k);
 }
 printf("PASS %u assertions; userauth public-key vectors\n", checks);
 return 0;
}

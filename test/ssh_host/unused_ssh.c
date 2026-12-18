/* Upstream HTTP/TCP regressions with two slots and SSH dispatch enabled.
 * This fixture never connects to port 22; an unexpected SSH event must fail. */
#include <stdlib.h>
void ssh_appcall(void) { abort(); }

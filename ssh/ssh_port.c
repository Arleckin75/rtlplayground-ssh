#include "ssh_build.h"
#pragma codeseg BANK4
#pragma constseg BANK4

#include <stdint.h>
#include "../rtl837x_common.h"
#include "../uip/uip.h"
#include "ssh.h"
#include "ssh_fw.h"
#include "ssh_authorized_key.h"
#ifdef SSH_DEVICE_KEY
#include "ssh_keystore.h"
#include "../rtl837x_flash.h"
extern __xdata struct flash_region_t flash_region;
#endif
#if SSH_CLI_MAX != CMD_BUF_SIZE - 1
#error SSH command bound must match firmware CLI capacity
#endif
#if SYS_TICK_HZ != 200
#error SSH deadline constants require 200 Hz ticks
#endif
#if UIP_TCP_MSS > SSH_WIRE_MAX
#error SSH wire snapshot is smaller than configured MSS
#endif

extern volatile __xdata uint8_t sfr_data[4];
extern __xdata uint8_t cmd_capture;
__xdata uint8_t ssh_command_buf[TCP_OUTBUF_SIZE];
__xdata uint16_t ssh_command_len;
#ifdef SSH_PASSWORD_LOGIN
extern __xdata char passwd[21];
#endif
void execute_commands(__xdata uint8_t *p) __banked;

__xdata uint8_t * __xdata ssh_port_out;

extern volatile __xdata uint32_t ticks;
extern __xdata uint8_t ssh_kex_done;
extern __xdata uint8_t ssh_step;
static __xdata uint32_t t_kex0;
static __xdata uint16_t t_max_step, t_max_rx, n_steps;
static __xdata uint8_t c_max_step;
static __xdata uint16_t t_max_app;
static __xdata uint8_t f_max_app;
static __xdata uint32_t t_last_loop, t_gap_at;
static __xdata uint16_t t_max_gap;

static uint32_t now(void)
{
	static __xdata uint32_t a, b;

	do {
		a = ticks;
		b = ticks;
	} while (a != b);
	return a;
}
static __xdata struct uip_conn * __xdata ssh_conn;

#ifdef SSH_DEVICE_KEY
/* Flash HAL for the key store. Writes verify by reading back. Only called from
 * ssh_start() and provisioning, never from the packet path. */
uint8_t ks_hal_read(void) __banked
{
	flash_region.addr = ks_hal_addr;
	flash_region.len = ks_hal_len;
	flash_read_bulk(ks_hal_buf);
	return 1;
}

uint8_t ks_hal_erase(void) __banked
{
	flash_region.addr = ks_hal_addr;
	flash_sector_erase();
	return 1;
}

uint8_t ks_hal_program(void) __banked
{
	static __xdata uint16_t n;
	static __xdata uint8_t vb[KS_RECORD_SIZE];

	n = ks_hal_len;
	flash_region.addr = ks_hal_addr;
	flash_region.len = n;
	flash_write_bytes(ks_hal_buf);
	flash_region.addr = ks_hal_addr;
	flash_region.len = n;
	flash_read_bulk(vb);
	while (n--)
		if (vb[n] != ks_hal_buf[n])
			return 0;
	return 1;
}

void ssh_port_random(__xdata uint8_t *p, uint8_t n) __reentrant
{
	ks_rand_dst = p;
	ks_rand_len = n;
	/* Not ready cannot happen here: ssh_start() does not listen without a store. */
	ssh_keystore_random();
}
#else
void ssh_port_random(__xdata uint8_t *p, uint8_t n) __reentrant
{
	static __xdata uint8_t i;

	for (i = 0; i < n; i++) {
		if (!(i & 3))
			get_random_32();
		p[i] = sfr_data[i & 3];
	}
}
#endif

#ifdef SSH_PASSWORD_LOGIN
uint8_t ssh_port_auth(__xdata const uint8_t *pw, uint8_t len)
{
	static __xdata uint8_t i;
	if (ssh_key_enrolled || !len || len>20) return 0;

	for (i = 0; i < len; i++)
		if (!passwd[i] || passwd[i] != pw[i])
			return 0;
	return !passwd[len];
}
#endif

uint16_t ssh_port_exec(__xdata uint8_t *line)
{
	ssh_port_out = ssh_command_buf;
	ssh_command_len = 0;
	cmd_capture = 3;
	execute_commands(line);
	cmd_capture = 0;
	return ssh_command_len;
}

void ssh_start(void) __banked
{
	ssh_conn = 0;
	ssh_authorized_key_clear();
#ifdef SSH_DEVICE_KEY
	/* Fail closed: no key store, no listener. */
	ks_base = SSH_KEYSTORE_BASE;
	if (ssh_keystore_init() != KS_OK)
		return;
#endif
	ssh_init();
	uip_listen(HTONS(SSH_PORT));
}

void ssh_idle(void) __banked
{
	static __xdata uint32_t t0;
	static __xdata uint16_t dt;

	t0 = now();
	ssh_timeout(t0);
	/* Force the next periodic sweep to notify a terminal owner even if
	 * TCP was waiting on a backed-off retransmission timer. */
	if (ssh_conn && ssh_closing()) ssh_conn->timer = 0;
	dt = t0 - t_last_loop;
	t_last_loop = t0;
	if (dt > t_max_gap) {
		t_max_gap = dt;
		t_gap_at = t0;
	}
	ssh_poll();
	if (!ssh_active && !ssh_kex_done)
		return;
	dt = now() - t0;
	n_steps++;
	if (dt > t_max_step) {
		t_max_step = dt;
		c_max_step = ssh_step;
	}
	if (ssh_kex_done) {
		ssh_kex_done = 0;
		print_string("ssh: kex ");
		print_long(now() - t_kex0);
		print_string(" ticks, steps ");
		print_short(n_steps);
		print_string(", max step ");
		print_short(t_max_step);
		print_string(" at ");
		print_byte(c_max_step);
		print_string(", max rx ");
		print_short(t_max_rx);
		print_string(", max app ");
		print_short(t_max_app);
		print_string(" flags ");
		print_byte(f_max_app);
		print_string(", max loop gap ");
		print_short(t_max_gap);
		print_string(" at ");
		print_long(t_gap_at - t_kex0);
		t_max_gap = 0;
		write_char('\n');
	}
}

static void appcall(void)
{
	static __xdata uint16_t n;

	if (uip_connected()) {
		if (ssh_conn) {
			uip_abort();
			return;
		}
		ssh_conn = uip_conn;
		ssh_timeout(now());
		ssh_reset();
		t_kex0 = now();
		t_max_step = t_max_rx = n_steps = t_max_app = 0;
		c_max_step = 0;
	}
	if (uip_conn != ssh_conn)
		return;
	if (uip_closed() || uip_aborted() || uip_timedout()) {
		ssh_input_eof();
		ssh_conn = 0;
		return;
	}
	/* Check absolute deadlines before accepting data or ACK-driven progress. */
	ssh_timeout(now());
	if (ssh_closing()) {
		uip_abort();
		ssh_input_eof();
		ssh_conn = 0;
		return;
	}
	if (uip_acked())
		ssh_acked();
	if (uip_newdata()) {
		static __xdata uint32_t t0;
		static __xdata uint16_t dt;

		t0 = now();
		ssh_input((__xdata uint8_t *)uip_appdata, uip_datalen());
		dt = now() - t0;
		if (dt > t_max_rx)
			t_max_rx = dt;
	}
	/* Terminal protocol cleanup must also run while TCP has old bytes in flight. */
	if (ssh_closing()) {
		uip_abort();
		ssh_input_eof();
		ssh_conn = 0;
		return;
	}
	if (uip_rexmit()) {
		n = ssh_output((__xdata uint8_t *)uip_appdata, SSH_WIRE_MAX, 1);
		if (n)
			uip_send(uip_appdata, n);
		return;
	}
	if (!ssh_inflight()) {
		n = ssh_output((__xdata uint8_t *)uip_appdata, uip_mss(), 0);
		if (n) {
			uip_send(uip_appdata, n);
			return;
		}
	}
	if (ssh_closing())
		uip_close();
}

void ssh_appcall(void) __banked
{
	static __xdata uint32_t a0;
	static __xdata uint16_t da;
	static __xdata uint8_t f;

	f = uip_flags;
	a0 = now();
	appcall();
	da = now() - a0;
	if (da > t_max_app) {
		t_max_app = da;
		f_max_app = f;
	}
}

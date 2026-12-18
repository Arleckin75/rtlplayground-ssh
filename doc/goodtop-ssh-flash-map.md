# GoodTop GT-ST024M: flash ownership map from source (18 December 2026)

**Source-only analysis.** Nothing here was read from a switch. The board is a
2 MiB SPI NOR (`supported_devices.md`: flash 2M). Every claim below is tagged:

* **S** — stated or implied by the source in this tree (line given);
* **I** — inferred from S, no direct statement;
* **U** — unknown; needs a readback of the physical flash.

A sector that no code in this tree touches is not thereby free: the switch was
first flashed from the vendor firmware (`installer/installer.c`), and anything
the installer and updater never overwrite may still hold vendor data.

## Map

| Range | Owner | Basis |
| --- | --- | --- |
| `0x000000–0x06efff` | Firmware image (code banks, HTML). Rewritten by every update | S: updater copies `CONFIG_START/FLASH_BUF_SIZE` blocks of 512 B from the staged image, `rtlplayground.c:1601`; `HTML_LOCATION=0x40000`, `Makefile:5` |
| `0x06f000–0x06ffff` | Embedded default configuration, source of *factory-reset* | S: `DEFAULT_CONFIG_START`, `rtl837x_common.h:97`; copied by `flash_default_config()`, `rtlplayground.c:1087` |
| `0x070000–0x070fff` | Active startup configuration (`CONFIG_LEN=0x1000`) | S: `rtl837x_common.h:98-99`; rewritten by the web upload, `httpd.c:395-399` |
| `0x071000–0x077fff` | Not written by the updater (it stops at `0x6ffff`). The first-time installer does write it | S: `rtlplayground.c:1601`; `installer.c:371` copies 120 sectors from `0x0` |
| `0x078000–0x07ffff` | Not written by the updater or the installer; part of the 512 KiB image container | S/I: `IMAGESIZE=524288`, `Makefile:2`; not overwritten by either path. Contents U |
| `0x080000–0x0fffff` | Update staging. Written by the web upload, checked, copied down, then **fully erased** (128 sectors) after every update or failed check | S: `FIRMWARE_UPLOAD_START`, `rtl837x_common.h:104`; `httpd.c:447-535`; `rtlplayground.c:1631-1640`. Never use |
| `0x100000–0x1fbfff` | No code in this tree reads, writes or erases it | I: whole-tree search for flash addressing found nothing here. Contents U — vendor leftovers are possible |
| `0x1fc000–0x1fcfff` | Factory MAC address, read-only for the firmware | S: `mac_flash_offset=0x1FC000` for this PCB, `PCB_SWTG024AS_A_V2_0_1_19650.c:6`; read at `rtlplayground.c:1731` |
| `0x1fd000–0x1fffff` | Historical config/buffer area of earlier layouts (`fileadder` default address `0x1fd000`; a stale comment mentions `0x1fd000`→`0x1fe000`) | S (history only), current use none. Contents U — a switch that ran older firmware may hold old config copies; vendor data possible |
| Chip security registers | Three 256-byte OTP-style registers, read-only in this code | S: `flash s`, `cmd_parser.c:1918-1936`; no programming path exists. Not usable for the key store |

All writes in the tree go through `flash_sector_erase` / `flash_write_bytes`
from exactly these callers: web config upload (`httpd.c:395-399`), web firmware
upload (`httpd.c:455-535`), factory reset (`rtlplayground.c:1087`), the
updater (`rtlplayground.c:1607-1634`) and, in the key store prototype, the
HAL in `ssh/ssh_port.c`.

## Implication for the key store

There is no region that is *proved* free. The best-supported candidate is the
middle of `0x100000–0x1fbfff`, away from both the staging area and the vendor-
adjacent top of the flash, for example sectors `0x1f0000` and `0x1f1000`. That
is a candidate, not a selection: its contents are unknown (**U**).

The key store therefore refuses to erase anything it does not own:

* with no valid record present, provisioning fails unless **both** sectors are
  blank, and `ks_allow_erase` must be set by an explicit operator action to
  override that;
* once a valid record exists, only the *other* sector (holding superseded
  records) is erased.

Host-tested with foreign bytes in either sector (`keystore` test). It still
cannot know what a refused sector contains; an operator who overrides the
refusal could destroy vendor data.

## Cross-check against a vendor dump of the same PCB (18 December 2026)

A public 2 MiB dump of a Horaco HC-SWTG124AS was compared (read only, nothing
executed or flashed). The project documentation lists that product on the same
PCB (`PCB-SWTG024AS-A-V2.0.1_19650`) as the GoodTop GT-ST024M. A second public
dump from the same repository holds only 512 KiB (blank from `0x6f000`) and
says nothing about the upper flash.

Vendor firmware layout in that dump (4 KiB granularity):

| Range | Content |
| --- | --- |
| `0x000000–0x0f6fff` | vendor image, about 1 MiB |
| `0x0f7000–0x1f8fff` | blank (`0xff`) |
| `0x1f9000–0x1f9fff` | 4 KiB of data, purpose unknown: avoid |
| `0x1fa000–0x1fbfff` | blank |
| `0x1fc000–0x1fefff` | vendor MAC and settings (placeholder MAC in that dump) |
| `0x1ff000–0x1fffff` | blank |

The candidate sectors `0x1f0000` and `0x1f1000` are blank in the vendor
firmware. This raises confidence that nothing vendor-owned lives there, but it
stays **inferred, not proved** for this switch:

* it is another unit, possibly another firmware revision;
* the switch has since been flashed with RTLPlayground, which could have left
  data of its own;
* the vendor settings at `0x1fd000/0x1fe000` confirm that the top of the flash
  is vendor territory, as already marked above.

The readback of the real flash described above is still the only way to
confirm. Dump files are kept outside the repository (third-party content, not
redistributed here).

## What would turn U into S

1. A readback of `0x100000–0x1fffff` (and `0x078000–0x07ffff`) of the real
   switch, hashed and compared to all `0xff`. Needs either new firmware with a
   read command (flashing the production switch) or a flash programmer on the
   chip. Neither was done.
2. Confirmation that the updater of the firmware **already running** on the
   switch matches this tree. Read from the switch web interface on
   18 December 2026 (`/information.json`): `sw_ver` `v0.1.0-6c88706`, built
   14 December 2026, `pcb_ver` `PCB_SWTG024AS_A_V2_0_1_19650`, flash 2 MB. So
   the installed firmware is upstream `6c88706` without SSH, the base of this
   branch, and the updater and config layout analysed above apply to it.
3. A recovery path for the switch before any of the above (the HTTP updater
   alone is not one; the UART is inside the case).

# GoodTop GT-ST024M — experimental SSH

English | [Русский](README.ru.md)

SSH access to the management CLI of the GoodTop GT-ST024M / RTL8372N switch,
built on RTLPlayground. `integration/goodtop-ssh` is the active development
branch and the repository's default branch.

**Status, 18 December 2026: stages A/B are complete; the prototype has passed
offline checks. It is not ready for deployment or trusted management access.**
SSH is excluded by default. `SSH=1` alone is rejected;
`SSH=1 SSH_LAB=1` explicitly enables the laboratory prototype, including
its public shared development host key and unestablished source of randomness.
This version has not run on a physical GoodTop switch.

**Required end result:** enroll the owner's Ed25519 public key on the switch
and log in from the PC without a password. The private key stays on the PC.

**Owner public-key login is implemented and verified offline only; it has not
run on a switch.** One owner key is enrolled with the CLI command
`sshkey ssh-ed25519 BASE64 [comment]` (`sshkey show`, `sshkey off`); SSH
login is then `ssh admin@<switch>` with that key. The enrollment line goes
through the normal configuration history, so *Save to flash* is expected to
keep it; that persistence has **not** been tested on a device. SSH password
login is **disabled by default** (`SSH_PASSWORD_LOGIN=1` re-enables it for lab
tests only), so a lost or never-enrolled key means no SSH login rather than a
fallback to the web password. See [owner key authentication](#owner-key-authentication).

### Stage C progress

The shared signing identity is isolated in a guarded test fixture. A POSIX
offline provisioning tool has 25 temporary-key checks, including real OpenSSH
fingerprint comparison, corruption and unsafe-file rejection. Five policy
checks reject unsupported deployment builds. This provisions a host-key record,
not the owner's authorized login key, and does not write a switch.

Target builds cover SSH off/lab and separate HEALTH profiles. The HEALTH dump
now identifies both TCP slots, and its parameter storage avoids direct-RAM
overlay exhaustion. The stack inventory reports missing proof rather than
admitting deployment. RNG, flash key storage and full stack/IRQ bounds remain
open; see [stage C details](doc/goodtop-ssh-security.md).

## Implementation

- The inherited experimental SSHv2 engine implements Curve25519, Ed25519 host
  signatures, ChaCha20-Poly1305 and CLI shell/exec. Owner public-key
  authentication was added on top of it (below). The inherited password
  method is compiled out unless `SSH_PASSWORD_LOGIN=1`.
- Integration uses current upstream uIP, HTTP sessions, CLI and foreground
  `idle()` scheduling. SSH builds have two shared TCP slots for HTTP and one
  SSH engine; a second concurrent SSH session is not supported.
- Separate HTTP/SSH command capture and HTTP response ownership protect their
  output buffers. Transport regressions check ciphertext retransmission and
  partial ACK handling.
- Current GoodTop board definitions, startup/IRQ, timers/RTO, CLI, flash/updater,
  management VLAN handling, packet bounds and upload fixes are preserved.
  The divergent legacy firmware tree was not merged wholesale.
- The SSH ChaCha adapter reuses upstream's single workspace at `0xbf00` and its
  assembler. Layout assertions and a production C-adapter test cover the ABI.
- SHA256/SHA512 use BANK3 with banked calls. A `.map` check rejects overflowing
  banks and ordinary XDATA overlapping the ChaCha workspace. The original
  imagebuilder checks remain enabled.

This is the switch management CLI. SFTP/SCP, forwarding, multiple users and
multiple SSH engines are outside the current scope.

## Sources and attribution

| Source | Pinned commit | Role |
| --- | --- | --- |
| [RTLPlayground/firmware](https://github.com/RTLPlayground/firmware) | `6c88706d8c542c971ee79d51da42520c98b59e3f` | Upstream integration base |
| [DrDoof/RTLPlayground](https://github.com/DrDoof/RTLPlayground/tree/test/ssh) | `ab2af23a182789d9b4f0c6e162dc91694b580e58` | Original SSH/crypto experiment by d00f/DrDoof |
| [avicarmeli/RTLPlayground](https://github.com/avicarmeli/RTLPlayground/tree/contrib/ssh-checkpoint5e) | `1c1dcf47903bf8783cf9bcff540bea9276661151` | Checkpoint 5E hardening and portable tests |

The port is recorded in commits `b8b7100` and `75751d4`, with contributor
attribution and original licenses retained. `source/drdoof-ssh` and
`source/ssh-checkpoint5e` preserve the source histories; `main` preserves pinned
upstream. The former working branch is preserved by the tag
`archive/goodtop-ssh-before-integration`; development continues on
`integration/goodtop-ssh`.

Read the [integration design and comparison](doc/goodtop-ssh-integration.md),
[historical Checkpoint 5E notes](doc/ssh-experimental.md), and
[measured validation summary](doc/goodtop-ssh-validation.json).
Historical results on another board are not GoodTop hardware validation.

## Build

Use a Linux checkout with real symlinks. A Windows checkout containing text
substitutes for symlinks is not a suitable build source tree.

```sh
git clone --branch integration/goodtop-ssh --single-branch \
  https://github.com/Arleckin75/rtlplayground-ssh.git
cd rtlplayground-ssh

# Dependencies and SDCC details are in the upstream section below.
# The first make builds SDCC 4.6.0 with the project's patches.
make -j2 CI=1 MACHINE=GOODTOP_GT_ST024M SSH=0 BUILDDIR=output/ssh-0
make -j2 CI=1 MACHINE=GOODTOP_GT_ST024M SSH=1 SSH_LAB=1 BUILDDIR=output/ssh-1
```

The target is `GOODTOP_GT_ST024M`, PCB `PCB_SWTG024AS_A_V2_0_1_19650`, RTL8372.
The separate `output/ssh-0/` and `output/ssh-1/` directories contain `.bin`,
`.map`, `.mem` and `.asm` files. `CI=1` treats warnings as errors.
The public repository `config.txt` is a fixture, not your network configuration.
These commands build images; they do not flash a device.

## Offline tests

Requirements: GCC, Clang with ASan/UBSan, Python 3 with `cryptography`, an
OpenSSH client, and make. The upstream subsystem suite uses its normal GCC
compiler: Clang 14 rejects an existing empty `default:` label in `page_impl.c`.

```sh
python3 test/ssh_host/run_regression.py
```

The normal runner includes deterministic cases without starting a new lengthy
fuzz campaign. Request a separate campaign explicitly:

```sh
python3 test/ssh_host/run_regression.py --fuzz-runs 50000
```

In the validation environment, sanitizer/PIE binaries sometimes crashed even
with an empty `main()`. If reproduced on your machine, use non-PIE for host
tests only, retaining ASan/UBSan and system ASLR:

```sh
mkdir -p output/host-nopie
for cc in gcc clang; do
  compiler="$(command -v "$cc")"
  printf '#!/bin/sh\nexec "%s" -fno-pie -no-pie "$@"\n' "$compiler" \
    > "output/host-nopie/$cc"
  chmod +x "output/host-nopie/$cc"
done
PATH="$PWD/output/host-nopie:$PATH" python3 test/ssh_host/run_regression.py
```

Step commands, exit codes and logs are saved under `output/ssh-regression/`.
UBSan findings stop the runner. The portable crypto backend and ASM-ABI model
exercise C code and data layout; they do not execute target assembler.

## Validated results

These measurements describe clean code commit **`75751d4`**, Debian 12,
patched SDCC 4.6.0 #16555, GCC 12.2, Clang 14.0.6, Python 3.11.2,
cryptography 38.0.4 and OpenSSH 9.2p1. Host checks used non-PIE with ASan/UBSan.
Subsequent documentation commits are not a rebuild of this commit; newly built
images may have different version strings and hashes.

| Check | Result |
| --- | --- |
| Parser | 907 assertions and 20000 deterministic cases passed |
| Output ownership | 31 checks passed |
| Actual uIP + HTTP + SSH | Retransmission, partial ACK, ownership and deadlines passed |
| Current upstream HTTP/TCP/upload bench with SSH and two slots | 125 checks passed |
| Production ChaCha C adapter | 48 comparisons against independent cryptography passed |
| Crypto differential | 2356 cases each for native and sanitized backends passed |
| Ed25519 / SHA | RFC8032 vectors 1–3 and 84 SHA streaming cases passed |
| OpenSSH loopback | 4 sequential KEX exchanges and encrypted auth failures passed |
| Upstream subsystem suite | 14 groups and STP/LACP sandbox passed |
| GoodTop SSH off/on | Both CI=1 builds passed without warnings |
| Images | Size 524288, model, header `004002` and CRC16 `0xb001` checked |

The table above predates owner-key authentication: its OpenSSH fixture only
checked key exchange and authentication failure. Successful login and exec are
now covered separately, see [owner key authentication](#owner-key-authentication).
Some transport fixtures still seed authenticated state to isolate ownership;
that is not proof of authentication.

### Owner key authentication

Working-tree results of 18 December 2026, on top of `7609048` (not a commit;
not a hardware test). Host checks run with ASan/UBSan, non-PIE, real OpenSSH
9.2p1 as the client and the portable crypto backend.

| Check | Result |
| --- | --- |
| Real OpenSSH, enrolled key | login, `exec`, interactive shell, key rotation, `sshkey show`/`off`; the old key is refused after rotation or revocation; another user name is refused; repeated 6 times without a failure |
| Crafted RFC 4252 vectors | 29 vectors against the real core and verifier: the signature is bound to session ID, user, service, method, algorithm and key blob; bit flips in R/S, non-canonical `S+L` and an all-zero signature are refused; a key revoked while verifying fails; a second request or a channel open while verifying closes the connection; six bad signatures close it; probes with other keys are answered but not counted; SSH password login is refused by default |
| Key list unit tests | 211 checks: import/export, comment handling, a failed replacement keeps the old key, an unenrolled switch matches nothing (including an all-zero key) |
| Ed25519 verifier | 258 cases (210 Wycheproof + 48 generated) |
| Full regression | all steps pass, including the 14 upstream groups |
| Image profiles | `CI=1`, no warnings: SSH off, lab, off+HEALTH, lab+HEALTH, plus lab with `SSH_PASSWORD_LOGIN=1` |

Bugs found and fixed while doing this: a client that sends `CHANNEL_EOF` after
the server's `CLOSE` (OpenSSH with a closed stdin does exactly that) made the
server drop the connection and discard the queued exit status and output;
in-flight messages after `CLOSE` are now ignored as RFC 4254 allows. The
`none` method and public-key probes no longer count toward the six-attempt
limit, otherwise a client offering six or more agent keys would be locked out.

| Profile | Static XDATA | Stack allocation | Initial SP | BANK4 margin |
| --- | ---: | ---: | --- | ---: |
| SSH off | 16777 | 148 | `0x6b` | 28425 |
| SSH lab | 26923 | 133 | `0x7a` | 3493 |
| SSH off + HEALTH | 16839 | 148 | `0x6b` | 28425 |
| SSH lab + HEALTH | 26985 | 129 | `0x7e` | 3493 |

Direct internal RAM is exhausted in the HEALTH profile, so new code avoids
parameters, 32-bit temporaries and boolean-expression bit temporaries in
non-banked paths (a call to a banked function from `ssh_port_auth` alone cost a
permanent byte). The stack numbers are allocations, not a proven reserve, and
`tools/ssh_stack_inventory.py` still reports `admitted: false`.

Config replay is covered by a host test (`sshkey-config`, 13 cases) that compiles
the firmware's own tokenizer, `sshkey` branch and `execute_config()` with the
real key module over a flash image: the key is restored on every boot, CRLF
works, the last line wins, `sshkey off` and a damaged line behave as expected.
Two limits it found: the config reader skips lines longer than 126 characters
(the SSH shell accepts 127, so such an enrolment works interactively but is
lost on replay) and the tokenizer allows at most 11 comment words. Keep the
comment short.

Stack: `tools/ssh_stack_bound.py` now gives a complete static call-graph bound
for all profiles (82 bytes foreground, at most 109 with every interrupt nested,
against 128-148 allocated; assumptions in the security document). Nothing was
measured on hardware.

Stage C progress: a device host-key/entropy store prototype exists
(`ssh/ssh_keystore.c`, `SSH_DEVICE_KEY=1`), tested against simulated torn
flash writes; no flash address is chosen and it is not provisioned or run on
hardware, see [doc/goodtop-ssh-security.md](doc/goodtop-ssh-security.md).

Not verified: persistence of the enrolled key across *Save to flash*, reboot
and firmware update on a switch (the web upload, flash driver and 8051 build
are not part of that test); the ring-buffer configuration history can
overwrite old lines, which would silently drop the key (SSH then refuses every
login); timing of the cooperative signature check on the real 8051 and under
HTTP load; authentication with a real OpenSSH agent key on hardware.

### Memory

Sizes are bytes; bank margin is relative to the 49152-byte mapped window.

| Profile | Static XDATA | Stack allocation | Initial SP | BANK1 margin | BANK2 margin | BANK3 margin | BANK4 margin |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| SSH off | 16777 | 148 | `0x6b` | 8246 | 9482 | 16873 | 28425 |
| SSH on | 24911 | 133 | `0x7a` | 7688 | 9482 | 7313 | 5017 |

SSH adds 8134 bytes of XDATA. The 133-byte stack allocation is not a proven
free reserve. Maximum-depth analysis must include interrupts, bank-call
overhead, overlays and re-entry through CLI/idle.

The initial port allocated 53554 bytes in BANK4 and was rejected by
imagebuilder. Moving SHA into BANK3 fixed the overflow; the map check also
rejects the original overflowing layout. A new ChaCha test exposed UB in
`wstate[64+i]`; access now uses the enclosing structure's byte representation
and passes UBSan.

### Reference image hashes for `75751d4`

Both profiles use the filename
`rtlplayground-v0.1.0-75751d4-GOODTOP_GT_ST024M.bin`; their files are stored in
separate profile directories:

- SSH off SHA256: `9255f467568dbcf6bec2c4cce5dbf6a7d7824161063e9090e7af39c6b152c9a3`.
- SSH on SHA256: `772cad5024718b9d5cabd696c9fc5caca2e91d430604b4fe4b6e23ae08876840`.

These identify laboratory results, not deployment-ready releases. Images and
environment logs are excluded from Git; the measurement summary is published.

## Remaining work

| Stage | Status |
| --- | --- |
| A — legacy SSH off/on and upstream baseline | Complete |
| B — upstream port, regression tests and target builds | Complete |
| C — keys, RNG and stack/IRQ bound | In progress; deployment blocked |
| D — strict KEX/rekey, authentication, CLI and lifecycle | Owner-key authentication and CLI enrollment done offline; strict KEX, rekey and lifecycle incomplete |
| E — full offline acceptance, including successful E2E login/exec | Owner-key login/exec verified with real OpenSSH offline; the remaining stage C/D items block acceptance |
| F — physical GoodTop, VLAN/HTTP/forwarding and recovery | Not performed |
| G — acceptance and release | Not performed |

Open requirements include unique persistent host keys, unpredictable ephemeral
keys across reboot/power loss, username enforcement, password comparison and
attempt limits, strict KEX, rekey, and a complete stack bound including IRQs
and bank calls. The nominal 30-second TCP idle close remains. Owner public-key
login works offline but has not been run on a switch, and persistence of the
enrolled key on flash is untested. Physical VLAN isolation,
forwarding and device recovery have not been tested.

Installing on a working switch requires a separate decision and a usable
recovery procedure. An available HTTP updater does not itself guarantee recovery.

---

# RTLPlayground — upstream documentation

A Playground for Firmware development for advanced user of RTL8372/RTL8373 based 2.5GBit Switches.

For each hardware configuration of these devices, there is usually a managed and an
unmanaged version sold, with mostly identical hardware. The aim is to provide management
features also for unmanaged devices with additional features such as Management VLAN,
DHCP servers, multi-language support, IPv6 and TLS-encrypted web-pages. At present, however
only the following features are provided:
- A modern web-interface with mouse-over to display further information
- A serial console interface to configure all features
- IGMP to configure Multicast streaming
- Port configuration showing detailed information about own and Link-partner advertised
  Speed settings and configuration of these settings on the local side
- Per-port configuration of frame sizes (MTUs) for Jumbo-Frame support or limiting MTUs
  for particular devices
- EEE (Energy Efficient Ethernet) can be configured per-port. Detailed information is
  provided for support offered by the link partner and the EEE status of a port.
- VLAN configuration
- SFP information is displayed on the inserted modules, the current sensor values such as
  temperatures, RX and TX power are displayed in the CLI and as mouse-over on the web
- Mirror configuration
- Link Aggregation Groups can be set up
- Detailed information on port packet statistics
- Configuration saved to flash via the web-interface
- Firmware updates via the web
- Installation as a firmware upgrade from the original web-interface

<img width="1673" height="977" alt="GUI" src="doc/images/gui.png" />

While the firmware provides already considerable improvements over the original managed firmware,
the firmware still lacks support for the proprietary loop prevention
protocols as well as DHCP. Spanning Tree is available (see doc/stp.md), but is
a simplified implementation - read that document before enabling it on a
switch you administer over the network. If you need these features, do not install the playground on your managed
devices. In any case, installation is strongly discouraged unless you can at least make
a backup of the original flash content via a SOIC clamp such as also used for BIOS
backups and can re-install that firmware in case something is wrong. For this no soldering
skills are necessary.

The firmware supports all hardware features of devices with
- 4 2.5GBit ports + 2 SFP+ ports
- 5 2.5GBIT + 1 SFP+ port
- 8 2.5GBit + 1 SFP+ port
Devices sold usually have a fairly common design, however there may be differences in the LED
configuration (switches have LEDs with different colours and use types of LEDs). The list
of tested devices can be found in [Supported devices](doc/supported_devices.md).

To do meaningful development you will need to use a serial console, so soldering skills
are required. Flashing must be done via a SOIC-8 PatchClamp or by soldering a socket
for the flash chip.

If you don't want to open your device, you can use the project's code to learn about the
devices by looking at the image using e.g. Ghidra. If you want to contribute to the
design of the web-interface or get a feeling for the interface first, a standalone
device simulator is provided, which runs entirely under Linux as a local webserver.

## (0) Compiling Requirements

Install the following particular build requisites (Debian 12/13):
```
sudo apt install make gcc g++ pkg-config bison flex libboost-dev patch bzip2 curl xxd jq python-is-python3 libjson-c-dev zlib1g-dev
```

The first `make` downloads SDCC 4.6.0, applies the fixes in `sdcc/` and builds it into
`toolchain/`, which takes a few minutes. Later builds reuse it. The released SDCC 4.5.0
and 4.6.0 miscompile parts of this code, see [SDCC bug #4153](https://sourceforge.net/p/sdcc/bugs/4153/)
and [#4154](https://sourceforge.net/p/sdcc/bugs/4154/); both fixes are in SDCC trunk since
r17039. The third patch is for [#4070](https://sourceforge.net/p/sdcc/bugs/4070/), where the
assembler drops the top byte of a `__sfr32` address list; it is proposed upstream and lets
`SFR_DATA_U32` be used again. To use an SDCC you installed yourself instead, run `make CC=sdcc ...`.

<details>
<summary>If using Docker (click to expand)</summary>

### Prerequisites

Install Docker for your platform:

- **Linux (Debian/Ubuntu)**: `sudo apt install docker.io` then `sudo usermod -aG docker $USER` (log out and back in)
- **Linux (other distros)**: Follow the [Docker Engine install guide](https://docs.docker.com/engine/install/)
- **Windows**: Install [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/)
- **macOS**: Install [Docker Desktop for Mac](https://docs.docker.com/desktop/setup/install/mac-install/)

### Usage

A Dockerfile is provided for a reproducible build environment:

```
docker build -t rtlplayground-dev .
```

Build the firmware (replace MACHINE with your target, e.g. `DEFAULT_8C_1SFP`):

```
docker run --rm -v $(pwd):/workspace rtlplayground-dev make MACHINE=DEFAULT_8C_1SFP
```

The resulting `.bin` file appears in `output/` on your host.

Build the OEM web upgrade bin (after building the firmware bin)

```
docker run --rm -v $(pwd):/workspace rtlplayground-dev make -C installer
```

The resulting `rtlplayground_oem_upgrade.bin` file appears in `installer/output/` on your host.

Build host tools only:

```
docker run --rm -v $(pwd):/workspace rtlplayground-dev make -C tools
```

Run the web-interface simulator through docker:

```
docker run --rm -p 8081:8081 -v $(pwd):/workspace rtlplayground-dev \
  tools/output/httpd_sim.py /workspace/html
```

Edit `config.txt` on your host, then re-run `make` — the
source directory is mounted into the container, so changes take effect
immediately. To build for a different machine, pass `MACHINE=<name>`, which
selects the matching entry in `machine/machines.json` (see
[Adding a new device](doc/adding-a-device.md)).

</details>

## (1) Compiling for direct chip flashing AND upgrading an existing RTLPlayground running device

Pass the machine that matches your device, for example:
```
make MACHINE=DEFAULT_8C_1SFP
```
The name selects the matching entry in `machine/machines.json`, which contains
the `friendly_name` and PCB source; `make` without a `MACHINE` value stops with
an error listing what is expected. If your board is not in the list yet, see
[Adding a new device](doc/adding-a-device.md).

To build a generic image directly from a PCB definition, pass its source name
without the `.c` extension:
```
make PCB=PCB_K0402W_V2_0
```
This selects `machine/pcb/PCB_K0402W_V2_0.c` and uses
`GENERIC_PCB_K0402W_V2_0` as the machine name. Specify only one of `PCB` or
`MACHINE`.

To embed a machine-specific startup configuration, pass `CONFIG`:
```
make MACHINE=DEFAULT_8C_1SFP CONFIG=configs/DEFAULT_8C_1SFP.txt
```
`CONFIG` defaults to `config.txt`; the selected file is embedded in the image
and changing it triggers a rebuild.

To choose the output directory while keeping the automatic file name (with
version, git hash and machine), pass `OUTPUT_DIR`:
```
make MACHINE=DEFAULT_8C_1SFP OUTPUT_DIR=/tmp/firmware
```
To also change the leading part of the name while keeping that automatic
suffix, use `OUTPUT_PREFIX` (it is prepended verbatim):
```
make MACHINE=DEFAULT_8C_1SFP OUTPUT_DIR=/tmp/firmware OUTPUT_PREFIX=my-switch-
```
This produces `/tmp/firmware/my-switch-v<version>-<git>-<machine>.bin`.
To set the complete file name inside `OUTPUT_DIR`, use `OUTPUT_NAME` (it replaces
the automatic name, so the version/git suffix is not appended):
```
make MACHINE=DEFAULT_8C_1SFP OUTPUT_DIR=/tmp/firmware OUTPUT_NAME=my-switch.bin
```
`OUTPUT_PREFIX` and `OUTPUT_NAME` are alternatives: use only one of them. If
`OUTPUT_NAME` is set, `OUTPUT_PREFIX` is ignored.
To set the complete path and file name at once, use `OUTPUT`:
```
make MACHINE=DEFAULT_8C_1SFP OUTPUT=/tmp/firmware/my-switch.bin
```
When `OUTPUT` is a custom path, `output/rtlplayground.bin` is left untouched:
only the default build updates that symlink (and the installer uses it).
Without overrides the image is `output/<machine>/rtlplayground-v<version>-<git>-<machine>.bin`.
`BUILDDIR` still selects where intermediate objects and tools are written.

> [!TIP]
> You can write configuration parameters in config.txt (see below) in order your switch to get
> straight at the first boot, a correct IP configuration.

Now, building the firmware image should work.

Note, that the image generated ends in .bin, not .img, in order to make IMSProg happy.

image location is stored in `RTLPlayground/output/rtlplayground_version_machine.bin`
for example
```
rtlplayground-v0.1.0-12c98ba-dirty-LIANGUO_ZX_SWTGW215AS.bin
```

> [!CAUTION]
> This image can be flashed directly to the chip OR through the firmware update/upgrade
> interface of RTLPlayground interface

## (2) Compiling for OEM running device with management options (web upgrade)

Managed switches can be updated from the existing original firmware using a SPECIFIC upgrade image.
You first need to build the firmware for direct chip flashing : See below (1)

Then

```
cd installer
make 
```
image location is stored in  `RTLPlayground/installer/output/rtlplayground_oem_upgrade.bin`

> [!CAUTION]
> This image must ONLY be used for original OEM firmware web interface firmware upgrade.
> You do not need this image if you are already on RTLplayground firmware.
> Unless you go back to the original OEM firmware, you would only flash this specific firmware
> only once. Future upgrades of RTLPlayground will only need to follow (1)

example of compilation console output

```
RTLPlayground/installer$ make
mkdir -p output
gcc updatebuilder.c -o output/updatebuilder
../toolchain/sdcc-3390765201/bin/sdas8051 -plosgff -o output/crtstart.rel crtstart.asm
../toolchain/sdcc-3390765201/bin/sdcc -mmcs51 --code-loc 0x1000 -o output/installer.rel -c installer.c
../toolchain/sdcc-3390765201/bin/sdcc -mmcs51 -Wl-bHOME=0x1100 -Wl-r -o output/rtlinstaller.ihx output/crtstart.rel output/installer.rel
./output/updatebuilder -i output/rtlinstaller.ihx -o output/rtlplayground_oem_upgrade.bin ../output/rtlplayground.bin
Input file size: 524288
Bytes read: 524288
EOF
Payload sum 1 is: 0x25100
Payload sum 2 is: 0x25100
Payload sum with header is: 0x264ec
Payload sum is: 0xf8fe94
Header checksum is: 0x5a1
```

## (3) Sandbox Usage with Ghidra (optional)

You can play with the image using ghidra or flash real Switch Hardware. For
ghidra see this information about [Ghidra images](doc/ghidra.md).

## (4) Installation through the Web interface (software way)

Managed switches (OEM firmware of RTLplayground firmware) can be upgraded via the web interface.
Unmanaged switch cannot be flashed this way (see 5).

Go to "Firmware update" tab, select the correct file.

> [!IMPORTANT]
> If your device already runs RTLPlayground, you must upload the binary file /RTLPlayground/output/rtlplayground_Version_Machine.bin
> If your device is OEM, you must upload the binary file /RTLPlayground/installer/output/rtlplayground_oem_upgrade.bin

> [!CAUTION]
> Check one more time that your device matches the machine type before flashing.
> Be sure you have a backup of the original firmware before diving in RTLPlayground.

Many stock firmwares offer no way to download their own image. If yours does
not and the vendor does not publish one, the only backup is a dump taken with
an SPI clamp before installing (see 5).

Finally, push the Upload File Button and you're done !


## (5) Flashing the ROM directly (hardware way, but also only way to rescue)

This procedure is the only way to flash unmanaged switches, if the ROM chip is large enough.
This is also the only way to unbrick your device if something went wrong.

> [!IMPORTANT]
> You need a SOIC-8 clip to flash the ROM chip directly onboard.
> Alternatively you can de-solder the flash chip and install a SOIC adapter).
> For flashing the chip directly, you must use the binary file /RTLPlayground/output/rtlplayground_Version_Machine.bin

> [!CAUTION]
> As you need to open your switch case, consider that the warranty is gone.

- Disconnect power from switch.
- Open the switch.
- Attach the clip onto the flash chip (Red line on Pin 1, Pin 1 has a point marker).
- Connect USB of flash programmer, the power LED on the switch will light up, check cabling if not.
- Don't panic, mixing up GND and 3.3V usually does not destroy the switch.
- Use IMSProg, Flashrom, or whatever Programmer to detect the chip.
- MAKE A BACKUP (DUMP) OF THE EXISTING FIRMWARE !
- ERASE THE ROM (BLANK) !
- Load the firmware into IMSProg.
- Flash is to the ROM chip.
- Disconnect the clip from the ROM chip.
- You're done, ready for the first boot.

## (6) Connecting a serial interface (optional)

You can connect a serial cable to the UART port found on all the devices, set 8N1 @ 115200 baud.

## (7) Power Up

When you power up the switch, the device will perform some examples and provide a minimal console
(if wired to a serial interface), the documentation of which can be found in the source code rtlplayground.c`.

## (8) The web-interface

The web-interface can be reached under the [default 192.168.10.247](http://192.168.10.247) unless you
specified an IP address in the config.txt before compilation.

> [!TIP]
> The default password is `1234`.

## (9) The command line

The command line is very rudimentary and mostly for testing purposes.
The following is a boot-log with some examples:
```
Detecting CPU
RTL8373 detected
Starting up...
  Flash controller

NIC reset
rtl8372_init called

RTL837X_REG_SDS_MODES: 0x00000bed

phy_config_8224 called

phy_config_8224 done

rtl8224_phy_enable called

rtl8224_phy_enable done

rtl8372_init done

A minimal prompt to explore the RTL8372:

CPU detected: RTL8373
Clock register: 0x00001101
Register 0x7b20/RTL837X_REG_SDS_MODES: 0x00000bed
Verifying PHY settings:

 Port   State   Link    TxGood          TxBad           RxGood          RxBad
1       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
2       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
3       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
4       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
5       On      2.5G    0x00000008      0x00000000      0x00000000      0x00000000
6       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
7       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
8       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
9       NO SFP  Down    0x00000000      0x00000000      0x00000000      0x00000000

> port 5 1g
  CMD: port 5 1g
PORT 04 1G

> stat
  CMD: stat
 Port   State   Link    TxGood          TxBad           RxGood          RxBad
1       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
2       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
3       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
4       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
5       On      1000M   0x00000035      0x00000000      0x00000017      0x00000000
6       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
7       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
8       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
9       NO SFP  Down    0x00000000      0x00000000      0x00000000      0x00000000

>
<SFP-RX OK>

<MODULE INSERTED>  Rate: 67  Encoding: 01
Lightron Inc.   WSPXG-ES3LC-IHA 0000

> stat
  CMD: stat
 Port   State   Link    TxGood          TxBad           RxGood          RxBad
1       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
2       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
3       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
4       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
5       On      1000M   0x00000065      0x00000000      0x0000003b      0x00000000
6       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
7       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
8       On      Down    0x00000000      0x00000000      0x00000000      0x00000000
9       SFP OK  10G     0x00000000      0x00000000      0x0000001c      0x00000000

> sfp
  CMD: sfp
Rate: 67  Encoding: 01
Lightron Inc.   WSPXG-ES3LC-IHA 0000
```

## (10) Advanced configuration

You can configure more deeply the switch without the need of the console mode.

While in compilation part, you might write directly to config.txt file before making the binary firmware

```
nano config.txt
```

If you want to modify settings after the flash is done, go to the System tab and find the Startup Configuration.

<img width="1673" height="978" alt="ADVANCED SETTINGS" src="doc/images/advanced_settings.png" />

```
ip xxx.xxx.xxx.xxx      = IP address of the switch
gw yyy.yyy.yyy.yyy      = IP address of the gateway
netmask zzz.zzz.zzz.zzz = Network mask of the switch 
port x name xxx         = Name xxx the port number x
port z 1g               = Set 1g speed for port z
igmp on/off             = Turn IGMP on or off
session xxxx            = Web session timeout in seconds (default 3600)
```
[To be continue]

Enjoy playing!

## (13) HTTP Simulator for front-end development

The simulator is available in tools as `./httpd_sim.py`
By default it will serve the content in the current working directory so the easiest way to run this is to:
```
cd ./html
../tools/httpd_sim.py
```
And the simulator will be available on http://127.0.0.1:8081

There are commandline options available:
```
usage: httpd_sim.py [-h] [--machine MACHINE] [--port PORT] [--bindaddr BINDADDR] [--verbose]

options:
  -h, --help           show this help message and exit
  --machine MACHINE    path to machine.c or .h file to parse (optional)
  --port PORT          port to bind to (default 8081)
  --bindaddr BINDADDR  address to bind (default 127.0.0.1)
  --verbose            enable verbose output
```

The machine parsing is somewhat experimental.

## (12) Other documents

The following documents give further documentation on specific features of the RTL837x SoCs:
- [Adding a new device](doc/adding-a-device.md)
- [RTL8372/3 Feature support](doc/hardware.md)
- [CPU Port](doc/CpuPort.md)
- [L2 learning](doc/l2.md) 
- [IGMP (IP-MC streaming)](doc/igmp.md)
- [SFP+ ports](doc/sfp.md) 
- [Trunking aka. port aggregation](doc/link_aggregation.md)
- [LACP (802.3ad link aggregation)](doc/lacp.md)
- [VLAN](doc/vlan.md)
- [Storm control](doc/storm_control.md)
- [Modifications and Flash replacement](doc/mods.md)
- [Internal RAM and the stack](doc/internal-ram.md)

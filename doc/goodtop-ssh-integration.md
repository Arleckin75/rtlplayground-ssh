# GoodTop SSH integration on upstream

Experimental offline/lab prototype, 18 December 2026. **Do not install this
image as trusted management firmware.** The key, randomness and stack/IRQ
requirements below remain unresolved.

The integration branch starts at upstream
`6c88706d8c542c971ee79d51da42520c98b59e3f`. SSH/crypto and the original portable
tests come from avicarmeli's Checkpoint 5E
`1c1dcf47903bf8783cf9bcff540bea9276661151`, extending d00f/DrDoof's experimental
SSH implementation. Their source histories remain on the `source/*` branches.
This is a selective port, not a merge of the divergent firmware histories.
See [the retained experiment notes](ssh-experimental.md) for historical results
and limitations; those results are not measurements of this integration.

## Architecture decisions

| Area | Difference and integration decision |
| --- | --- |
| Board definitions | Keep upstream `GOODTOP_GT_ST024M` from `machine/machines.json`, PCB `PCB_SWTG024AS_A_V2_0_1_19650`, RTL8372. No replacement with HORACO/RTL8373. |
| Port mapping | Preserve upstream mapping `{NOP,NOP,NOP,5,1,2,3,4,6}`. Legacy's unused leading zero entries become explicit NOP; the physical user-port mapping is retained. |
| SFP/GPIO/reset | Preserve upstream SFP detect GPIO37/38 and I2C GPIO41/39 with GPIO40. Legacy `reset_pin=GPIO_NA` differs from upstream `GPIO48_I2C_SCL1`; keep upstream. LED initialization remains upstream. |
| MAC/flash | Preserve upstream MAC offset `0x1fc000`, image size 524288, default config 454656, startup config 458752, HTML 262144. Updater, boot, flash driver and board files are unchanged. No key sector is allocated. |
| Startup/IRQ | Keep upstream reset-vector ordering, crtbank trampoline, timer ISR and external/serial ISR code. SSH hooks run from foreground `idle()` and after HTTP initialization. Interrupt nesting and stack safety are not established by this port. |
| Timer/idle | Keep upstream tick-pending handling, timer library, RTO prescaling and idle-timeout policy. An active SSH engine prevents CPU sleep while doing cooperative work. Existing SSH deadlines use the same 200 Hz tick source. |
| uIP/TCP | Add two TCP slots/listeners only with SSH enabled, dispatch on the local port, advertise SSH receive MSS 128, and honor terminal app decisions during retransmission. Keep upstream frame-length, TCP option, UDP-length, urgent-data and RTO fixes. |
| HTTP ownership | Add the Checkpoint 5E single-owner/generation fence only under SSH. The current upstream handler, GET/POST parsing, sessions, CRC/reset sequencing and upload-area bounds remain. |
| HTTP sessions/output | Use upstream `httpd/sessions.c` and current response/page helpers; do not copy old `sessions.c` or legacy page implementations. Separate SSH command capture from HTTP `outbuf`/`slen`. |
| CLI | Execute through current upstream `execute_commands`; keep upstream command parser/editor and UART fixes. Inherited command authority and output limits remain experimental. |
| ChaCha/ASM ABI | Keep upstream `crypto/chacha.h`, `chacha20.c`, and BANK4 `chacha_8051.asm`. Reuse their one workspace at `0xbf00`; assert counter/nonce offsets 112/116. The SSH adapter has no second absolute definition. |
| Crypto placement | SHA256/SHA512 code and constants use BANK3 with matching banked declarations/definitions; other added crypto and SSH use BANK4. This avoids overflow caused by upstream STP already occupying BANK4. |

The adapter inherited an array expression `wstate[64+i]` used to read the
following structure members. UBSan rejected this subarray overrun. It now reads
the corresponding bytes through the enclosing structure's byte representation.
The production C adapter is exercised against independent Python cryptography
ChaCha20 results using a portable model of the unchanged assembler workspace.
This verifies the adapter's layout/byte ordering, not execution of 8051 ASM.

## Build and verification

Use a Linux checkout with real symlinks and the project's patched SDCC 4.6.0:

```sh
make -j2 CI=1 MACHINE=GOODTOP_GT_ST024M SSH=0 BUILDDIR=output/ssh-0
make -j2 CI=1 MACHINE=GOODTOP_GT_ST024M SSH=1 SSH_LAB=1 BUILDDIR=output/ssh-1
python3 test/ssh_host/run_regression.py
```

`SSH=0` is the default. `SSH=1 SSH_LAB=1` enables the experimental listener and shared
development identity. Build configuration is the public repository fixture;
no settings from a working network belong in these sources or images.

The runner retains the parser/ownership, differential crypto, RFC8032,
SHA-streaming and OpenSSH tests and runs the current upstream subsystem suite.
That suite uses upstream's default GCC: Clang 14 rejects an existing empty
`default:` label in `page_impl.c`; the firmware source is not changed for it.
It also runs the current upstream HTTP/TCP/upload bench with SSH dispatch and
two slots, plus 48 differential cases through production `ssh_chacha.c`.
Transport tests perform complete uIP connection sweeps at upstream's RTO
cadence. No firmware RTO fix was removed to accommodate a legacy fixture.
The direct CRC lifecycle fixture explicitly initializes CRC mode for each
synthetic upload, as a real upload request does.

The build now checks map bank windows and ordinary XDATA placement before
image assembly. This rejects the initial 53554-byte BANK4 allocation, even
though SDCC linking itself succeeded. It checks placement, not a chosen runtime
stack reserve. The normal imagebuilder's size checks are also retained.

In the validation environment, host compiler wrappers add non-PIE for
the sanitizer runtime issue; ASan/UBSan stay enabled, and UBSan errors stop the
runner. Host/target output and full failure/success logs are kept outside Git.
The [public validation summary](goodtop-ssh-validation.json) records the exact
tested source commit, target resources, image hashes and test counts. The root
README includes the tool versions, reproducible commands and non-PIE workaround.

## Limits before the next stage

- The public development host key and unestablished RLDP randomness are still
  inherited. No provisioning, unique identity or safe reboot RNG lifecycle.
- No accepted maximum stack depth including interrupts and bank calls. Moving
  hashes between banks adds bank-call paths which stage C must account for.
- No completed strict-KEX/rekey or production authentication/CLI hardening.
- The OpenSSH fixture still tests KEX and encrypted authentication failure;
  successful login/exec is not proved by these checks.
- The upstream nominal 30-second TCP idle close remains; separating SSH
  interactive idle policy from HTTP protection belongs to the protocol stage.
- No GoodTop hardware execution, VLAN/forwarding measurement or recovery test.

Stage C is in progress: see [current safeguards and open admission gates](goodtop-ssh-security.md).
It covers key lifecycle, RNG design, and the conservative stack/IRQ
bound. Hardware installation still requires separate owner approval and a
usable recovery procedure.

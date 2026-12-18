# Stage C: key, RNG and stack admission

18 December 2026. **Stage C is in progress; deployment admission is blocked.**
Stages A/B establish an offline prototype, not a trusted SSH service. This
document separates implemented safeguards from design candidates and missing
hardware evidence. No flash sector or production RNG backend is selected here.

## Implemented safeguards

`SSH=0` remains the normal firmware profile. `SSH=1` without `SSH_LAB=1` now
fails during Makefile parsing, before compilation. Direct compilation of the
engine/port and inclusion of the public host-key fixture are also guarded.
Only `SSH=1 SSH_LAB=1` builds the existing experimental engine. This profile
still has the public test identity and unestablished RLDP randomness.

The public expanded signing key moved out of `crypto/ed25519_consts.h` into
`test/fixtures/ssh_host_key.h`. The former file now contains public curve
constants only. There is no supported device-key loader or deployable SSH
profile yet; a macro labelled "ready" is not substituted for those missing
implementations.

Owner public-key login is now an explicit acceptance requirement. It is
distinct from this server host-key work: the switch stores the owner's public
Ed25519 key, while the private key stays on the PC/SSH agent. Enrollment must
require a trusted administrator; no unauthenticated key-upload path is planned.
The engine now verifies user public-key signatures offline (cooperative Ed25519
verifier, one enrolled key set with the `sshkey` CLI command; SSH password
login is compiled out unless `SSH_PASSWORD_LOGIN=1`, so a missing key fails
closed). Real OpenSSH succeeds with the enrolled key and other keys are
refused; see the README for results. Acceptance still needs the same on a
switch, persistence of the key across *Save to flash*, reboot and update, and
the stage C gates below. Seeded authenticated transport fixtures remain
isolation tests, not proof of authentication.

Five build-policy checks cover the rejected deployment invocation and guarded
headers, including explicitly allowed lab compilation. The retained crypto,
transport and OpenSSH fixtures explicitly opt into the lab profile.

## Offline key provisioning

`tools/ssh_host_key.py` implements a host-side record prototype using
cryptography Ed25519 key generation. It does not write a switch, configure an
SSH service, choose a flash address, or embed a key in firmware.

The tool requires POSIX file permissions. It refuses generation inside Git
worktrees, creates an owner-only file with exclusive creation, and refuses to
overwrite an existing file or destination symlink. Inspection rejects symlinks,
non-regular files, group/other access, malformed records and inconsistent keys.
Only the standard OpenSSH public fingerprint is printed.

```sh
# The protected parent directory must already exist outside a Git worktree.
python3 tools/ssh_host_key.py generate /secure/offline/device-hostkey.rec
python3 tools/ssh_host_key.py inspect /secure/offline/device-hostkey.rec
```

This utility is not a native Windows ACL provisioning implementation.

The 104-byte record is a host-side interchange prototype:

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | Version magic `RTLPSHK1` |
| 8 | 32 | Raw Ed25519 private seed |
| 40 | 32 | Corresponding raw public key |
| 72 | 32 | SHA256 of bytes 0–71 |

**The seed is unencrypted.** The checksum detects accidental damage; it does
not authenticate storage. Inspection also derives the public key from the seed
and compares it with the stored value. The record is not a finalized on-device
format, does not include DRBG state, and must stay outside Git, ordinary config
exports, logs and public images.

The 25 provisioning checks use only temporary keys. They cover permissions,
exclusive creation, symlink rejection, malformed/corrupted records, a mismatched
public key with a recomputed checksum, signature verification, roundtrip
inspection, and fingerprint comparison against real `ssh-keygen`.

| Lifecycle step | Current status |
| --- | --- |
| Generate a unique host key | Host-side tool and temporary-key tests implemented |
| Record validation and fingerprint | Implemented; no private output printed |
| Regeneration | A new destination creates a new key/fingerprint; old files are not overwritten |
| Firmware provisioning and loading | Not implemented |
| Normal update preserves fingerprint | Not established for a device key store |
| Reset/factory reset behavior | Not established for a device key store |
| Interrupted flash write and recovery | No flash writer or atomicity claim |
| Physical extraction protection | Not provided or claimed |

## Flash regions: source evidence, not a free-space allocation

> A fuller, evidence-tagged map is in [goodtop-ssh-flash-map.md](goodtop-ssh-flash-map.md).
> It finds no region proved free; the key store refuses to erase sectors it
> does not own.
>
> Owner-side steps and the read-only `flashscan` / `sshprov` commands are in
> [goodtop-ssh-owner-checklist.md](goodtop-ssh-owner-checklist.md).

The following describes the 2 MiB GoodTop source profile. It is not a readback
or verification of a physical unit's flash contents.

| Region | Source behavior |
| --- | --- |
| `0x000000–0x07ffff` | 512 KiB image container, including embedded defaults/config/HTML |
| `0x06f000–0x06ffff` | Embedded default configuration |
| `0x070000–0x070fff` | Startup configuration read by the CLI/config code |
| `0x080000–0x0fffff` | Staged update image; updater erases its 128 sectors |
| `0x1fc000` | GoodTop MAC read location; a surrounding sector is not allocated to keys |
| Other apparent gaps | No authorization to call them unused or erase them |

The updater copies staged bytes into the running image below `CONFIG_START`
(`0x70000`) and then clears the staging area. A key placed in either copied or
erased regions would not have the required persistence. Keeping it in a config
file would also create export/reset problems. Remaining regions require a full
ownership map, update/reset contract and recovery tests before any selection.

Any future key store must validate version/length/integrity and the matching
key pair, preserve the identity across normal updates, and fail closed on
missing/corrupt state. Provisioning must verify the public fingerprint. An
explicit regeneration changes it. Those are acceptance requirements, not
implemented flash behavior.

## Device key store and entropy (offline-verified prototype)

`ssh/ssh_keystore.{c,h}` implements the second RNG candidate below as code.
It is **not enabled by default and not deployable**: no flash address has been
selected (the build parameter `SSH_KEYSTORE_BASE` has no default), no
provisioning command exists to put a seed on a switch, and nothing has run on
hardware.

- Two 4 KiB sectors hold append-only 128-byte records (magic, big-endian
  sequence, version, Ed25519 seed, public key, SHA-256 of those fields). The
  newest valid record wins; torn or damaged records are ignored.
- **Write-before-use:** every boot appends sequence+1 and reads it back before
  any random byte is produced. A power cut therefore cannot replay a boot's
  randomness; at worst a boot is skipped.
- The Ed25519 scalar and nonce prefix are expanded from the seed at boot. The
  DRBG is SHA-512 in counter mode keyed from SHA-512(seed, context, sequence).
  The seed comes from the PC's CSPRNG, so the independence comes from
  provisioning, not from the RLDP source.
- Fail closed: with `SSH_DEVICE_KEY=1`, `ssh_start()` does not listen unless
  the store verified; `ssh_keystore_random()` writes nothing when not ready.
- A flash restore or rollback to an older image repeats an old epoch; this is
  not detected. The seed is not encrypted and the public key is not recomputed
  from the seed on the device (the offline tool does check that).

Host test (`keystore`, 1409 checks, 198 torn-write recoveries) simulates NOR
flash where programs only clear bits and tears a program or erase at every
step across more than 200 boots and several sector switches; epochs are never
reused, wrecked flash fails closed, and the DRBG output matches an independent
Python computation. The target build with `SSH_DEVICE_KEY=1 SSH_LAB=1` links
with the same stack allocation as the lab build (133 bytes; 128 with HEALTH).
The flash HAL uses the firmware's 4-byte page-program path, which the
simulator tears more coarsely than hardware would; real power-cut behaviour of
this flash is untested.

## RNG decision remains open

The current port reads `get_random_32()`, which toggles the RLDP random source
and reads `RTL837X_RAND_NUM0`. The reviewed public RTL8372N rev.0.3 datasheet
describes RLDP loop detection and an interrupt interface but does not establish
cryptographic entropy or a complete embedded-core IRQ nesting contract. It is
not evidence that the source is cryptographically suitable. See the
[datasheet, sections 8.9 and 8.12](https://datasheet.lcsc.com/datasheet/pdf/06d2403c9bb7b51a2817b2227d27ee2e.pdf?productCode=C46546780).

Entropy-source assurance and deterministic generation are distinct tasks; the
relevant design references are [NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final)
and [SP 800-90A Rev.1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final).
No conformance to those standards is claimed.

| Candidate | Decision / required evidence |
| --- | --- |
| Raw RLDP output | Lab only; cryptographic entropy not established |
| MAC, time, host key or hashing an unproved source | Does not establish independent seed entropy or safe reboot behavior |
| Independently provisioned secret seed plus standard DRBG and persistent epoch/state | Candidate only; needs write-before-use, power-cut recovery, wear budget, restore/rollback and state-compromise analysis |
| Fresh boot seed from a trusted external source | Candidate only; needs an authenticated confidential provisioning path, freshness proof, deadlines and fail-closed boot behavior |

A future provider must prevent KEX until key and entropy state are valid,
report failures to the engine, and never fall back to the public lab identity
or an unproved source. The existing void-return random callback is not such a
readiness/failure API. Neither provisioning a host key nor passing statistical
tests closes this gate.

## Worst-case stack bound

`tools/ssh_stack_bound.py` computes a call-graph bound from the emitted
per-module assembly plus the six SDCC runtime routines disassembled from the
linked image (`__divuint`, `__gptrget`, `__gptrput`, `__moduint`, `__mulint`,
`__mullong`: 0, 0, 0, 0, 1 and 0 bytes). It models push/pop, `inc/dec sp`,
reentrant frames (`mov a,sp / mov _bp,a / add a,#N / mov sp,a` and
`mov sp,_bp`) and the bank-call thunk; recursion, indirect calls and any stack
write it cannot model are reported as issues. A nine-scenario self-test
(`stack-bound` in the regression runner) checks it against hand-computed
depths, including frames, branches, banked calls, tail jumps, recursion,
unknown stack writes, interrupts and library routines from image bytes.

| Profile | Allocated | Foreground peak | + two nested IRQ levels | + every IRQ nested |
| --- | ---: | ---: | ---: | ---: |
| SSH off | 148 | 80 | 97 | 107 |
| SSH lab | 133 | 82 | 99 | 109 |
| SSH lab + HEALTH | 129 | 82 | 99 | 109 |
| lab, device key | 133 | 82 | 99 | 109 |
| lab + HEALTH, device key | 128 | 82 | 99 | 109 |

All five analyses are complete with no issues, 481 functions each. The
deepest foreground path is the command/config machinery, not SSH (80 bytes
with SSH off). Even if every one of the seven ISRs could nest, the bound stays
at least 19 bytes below the allocation. Timer 2 (10 bytes) and serial (7) are
the largest frames; the other IRQs are bare returns.

What this does not prove: it assumes two-byte hardware return addresses, a
standard 8051 interrupt model and the checked thunk; the RTL8372N's real
nesting contract is not established (the all-nested figure removes the
dependence on priority levels, not on the return-address size); nothing was
measured on a running switch (the `health` stack watermark exists for that);
and the model is a static analysis of the compiler output, so hand-written
assembly that manipulates the stack in a way it does not recognise would show
up only as an issue, never silently.

## Stack inventory and admission

`tools/ssh_stack_inventory.py` inspects emitted target ASM and the linker memory
report. It records compiler push/pop frames for leaf ISRs, the actual upstream
bank-call thunk, unresolved calls and stack/indirect-jump sites needing review.

```sh
python3 tools/ssh_stack_inventory.py output/ssh-1 --source-root . --enforce
```

`--enforce` returns exit 2 while a complete bound remains unproved. The JSON
reports `admitted: false`; no positive bank margin or stack watermark admits
deployment. The production build guard is deliberately independent of this
diagnostic inventory.

The normal lab build has 133 allocated stack bytes. Its emitted ISR prologues
push eight software bytes for timer2 and five for serial; the remaining
compiled leaf handlers push none. Assuming the ordinary two-byte 8051 hardware
return PC gives frames of 10, 7 and 2 bytes respectively. This assumption does
not establish RTL8372N priority/nesting or additional hardware behavior.

The checked upstream bank-call thunk has a three-byte resident call frame and
a five-byte transient peak. A complete bound must account for caller arguments,
callee frames, library routines, overlays, all allowed interrupts and re-entry.
The current emitted inventory leaves six runtime helpers unresolved:
`__divuint`, `__gptrget`, `__gptrput`, `__moduint`, `__mulint`, `__mullong`.
Their absence from the generated source ASM is a proof gap, not an assertion
that the target linker failed to provide them.

HEALTH is a separate diagnostic profile. Its TCP dump originally rejected more
than one slot at compile time. It now iterates all slots and labels them in
multi-slot builds, so SSH+HEALTH can be measured. A compiled dump is not a
runtime hardware watermark test.

The first multi-slot HEALTH link could not allocate eight consecutive OSEG
bytes. Moving the diagnostic `ph_line` second parameter explicitly to XDATA
freed the missing direct-RAM byte; no linker check was disabled. The single-slot
case retains its original straight-line dump to avoid SDCC's constant-loop
optimizer warning under `CI=1`.

| Profile | Static XDATA bytes | Allocated stack bytes |
| --- | ---: | ---: |
| SSH off | 16777 | 148 |
| SSH lab | 24911 | 133 |
| SSH off + HEALTH | 16839 | 148 |
| SSH lab + HEALTH | 24973 | 128 |

All four profiles passed `CI=1` target builds from clean code commit `7c3f65c`.
The [stage C validation summary](goodtop-ssh-security-validation.json) records
the profiles, hashes, expected admission refusals and the unimplemented user-key
login requirement. These allocations do not establish
an interrupt-inclusive reserve. The full host runner passed with ASan/UBSan,
and the final provisioning test includes 25 checks. No target execution or
device-key persistence is inferred from these results.

## Conditions for closing C

1. Select and verify device key storage without overlapping owned flash or
   leaking keys through images/config exports; test update/reset and power cuts.
2. Select a defensible entropy/DRBG lifecycle across reboot, interrupted writes
   and restore/rollback, then implement a failure-reporting readiness API.
3. Resolve the core IRQ contract and foreground/library/overlay paths, derive
   the necessary numerical reserve, and enforce it against each target profile.

Until these are closed, the implementation stays explicitly laboratory-only.
Neither a deployable profile nor hardware installation is claimed.

# GoodTop GT-ST024M: experimental SSH development

This repository collects the source histories needed to investigate and develop
SSH support for the GoodTop GT-ST024M, using the RTL8372N management controller.
It is a development fork, not a validated firmware release.

## Branches and provenance

| Branch | Purpose | Initial source revision |
| --- | --- | --- |
| `main` | Unmodified upstream firmware baseline | `6c88706d8c542c971ee79d51da42520c98b59e3f` |
| `source/drdoof-ssh` | Original DrDoof SSH experiment | `ab2af23a182789d9b4f0c6e162dc91694b580e58` |
| `source/ssh-checkpoint5e` | avicarmeli's contribution, including regression runner and limitations | `1c1dcf47903bf8783cf9bcff540bea9276661151` |
| `work/goodtop-ssh` | Project documentation and future GoodTop development, starting from the SSH contribution | Based on `source/ssh-checkpoint5e` |

Upstream author history, original commit messages, attribution and licenses are
retained. Machine-readable source identities are in `SOURCES.json`.

The upstream baseline and SSH contribution have substantially diverged. The
initial comparison has 740 commits unique to upstream and 12 unique to the SSH
contribution. The SSH contribution has not been merged with current upstream;
current upstream fixes must be reviewed during integration.

## Hardware and build distinction

The target hardware is GoodTop GT-ST024M, PCB-SWTG024AS-A V2.0.1_19650,
RTL8372N. The SSH author's reported physical trials used HORACO SWTGW218AS /
RTL8373, so those results do not validate this board.

The old SSH source uses `MACHINE=GT_ST024M`; current upstream uses
`MACHINE=GOODTOP_GT_ST024M`. A matching model name is not proof that all board
settings, memory allocations, interrupt behavior or recovery paths are correct.

Before building on Linux, ensure Git checks out symbolic links as symbolic links.
Do not copy a Windows checkout containing text stand-ins for symlinks into the
build container.

## Existing implementation

The inherited experiment includes Curve25519 key exchange, Ed25519 host
signatures, ChaCha20-Poly1305 encryption, password authentication and one bounded
shell/exec channel. It has no SFTP, SCP or TCP forwarding implementation.

Read `doc/ssh-experimental.md` before evaluating it. The source contribution is
https://github.com/DrDoof/RTLPlayground/pull/1 and is explicitly draft/lab-only.

## Work required before deployment

1. Reproduce the existing SSH regression suite and establish a target-specific
   build for RTL8372N. Record compiler, source revision, flags and image hash.
2. Compare the legacy board definition with current upstream, and integrate
   relevant firmware, HTTP, VLAN and TCP fixes without losing SSH regressions.
3. Replace the shared public development host key with a device-specific key and
   define storage, provisioning and regeneration behavior.
4. Establish a defensible cryptographic randomness source and key lifecycle,
   including rekey behavior and resource limits.
5. Validate stack usage including interrupts, RAM/bank margins, malformed input,
   failed authentication, reconnects and simultaneous HTTP/SSH activity.
6. Only after explicit owner approval, perform hardware tests with a verified
   configuration backup and a practical recovery method. Verify management VLAN,
   forwarding, link stability and recovery independently of SSH login success.

The repository setup itself does not complete these tasks. No new SSH firmware
has been built, flashed or accepted on the GoodTop as part of this setup.

## Reproducing inherited host checks

The source contribution documents this Linux entry point:

```sh
python3 test/ssh_host/run_regression.py
```

Read its dependency requirements and test scope in `doc/ssh-experimental.md`.
The inherited successful test reports are author-reported evidence, not tests
rerun during repository creation. Hardware tests are separate.

## Repository hygiene

Keep device passwords, deployed private keys, live configuration exports and
network-specific configuration outside this public repository. Existing public
development key constants are inherited research material, not trusted keys.
Generated firmware, build logs and toolchains should remain outside tracked
source. Preserve the upstream license and original attribution.

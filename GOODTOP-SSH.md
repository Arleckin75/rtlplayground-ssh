# GoodTop GT-ST024M SSH prototype

This branch selectively integrates the experimental Checkpoint 5E SSH engine
with pinned upstream RTLPlayground firmware for RTL8372N. It is an offline/lab
prototype; **hardware installation and trusted use are not approved**.

Read [the integration design, build commands and remaining gates](doc/goodtop-ssh-integration.md).
SSH is excluded by default; `SSH=1` opts into the experimental build with the
public development identity and unresolved randomness/stack limitations.

Original SSH/crypto work: d00f/DrDoof; Checkpoint 5E hardening and portable tests:
avicarmeli. Original licenses, authorship and source histories are retained.
The existing upstream GoodTop PCB, network fixes and updater are preserved.

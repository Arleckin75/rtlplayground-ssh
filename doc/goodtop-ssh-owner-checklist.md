# GoodTop SSH: what is needed from the switch owner

Nothing in this document has been done on a switch. It lists what the offline
work prepared and what only the owner can decide or do.

## Prepared in this tree (offline-tested)

| Item | What it is | Tested by |
| --- | --- | --- |
| `flashscan` console command | Read-only survey of 4 KiB flash sectors: prints blank runs and, for sectors with data, count, first offset and a byte sum. Build with `FLASHSCAN=1`; not in default images. Never stored in the command history | `test/ssh_host/test_flashscan.py` (the harness has no erase/program function, so a write would not even link) |
| `sshprov` console command | Loads the device host key (`seed`, `pub`, then `commit`) without writing it to the command history or saved config; wipes the buffer; refuses to erase sectors that hold other data unless `commit erase` is typed. Only with `SSH_DEVICE_KEY=1` | `test/ssh_host/test_sshprov.py`, `test_keystore.c` |
| Static stack bound | `tools/ssh_stack_bound.py`; worst case 113 of 128 bytes for the tightest profile with these commands | regression `stack-bound` |

Target builds with these commands compile without warnings for: SSH off,
SSH lab, SSH off + HEALTH, and SSH lab + device key. **SSH lab + HEALTH with
`FLASHSCAN=1` does not link** (direct RAM exhausted); build the survey image
without `HEALTH`.

## What only the owner can do

1. **Decide how the switch is backed up and recovered** before any new
   firmware goes on it. The HTTP updater alone is not a recovery path. The
   documented rescue is a SOIC-8 clip and programmer on the flash chip
   (`README.md`, section "Flashing the ROM directly"), or the UART console
   (`J1`: 3V3, GND, RX, TX; 115200 8N1).
2. **Back up the running configuration** from the web interface (read only).
3. **Choose the survey route:**
   * *Clip and programmer:* dump the whole 2 MiB, keep the file as the backup,
     and send it (or its hash and the blank/non-blank sector list) for the map.
     This also covers (1).
   * *`flashscan` image:* needs a flash of a new image, i.e. stage F. Not done,
     not agreed.
4. **A maintenance window** for the switch (it carries the router, Proxmox and
   backup server links), clear of the 05:00-07:00 backup window.

## What the survey must answer

* Are `0x1f0000` and `0x1f1000` blank on this switch? (Vendor firmware of the
  same PCB leaves them blank; this is inferred, not proved.)
* Is anything stored at `0x1f9000` (unknown vendor data in the reference dump)?
* Is `0x078000-0x07ffff` blank?

If both candidate sectors are blank, the key store base becomes `0x1f0000`
(build parameter `SSH_KEYSTORE_BASE`). Until then it stays a placeholder.

## Order after the survey

1. Build with `SSH_DEVICE_KEY=1 SSH_KEYSTORE_BASE=<confirmed>`, still `SSH_LAB=1`.
2. Generate the host key off the switch (`tools/ssh_host_key.py`); type the
   seed and pub with `sshprov` on the **serial console**, then `sshprov commit`.
3. Enrol the owner key with `sshkey ...`, save to flash, reboot, and verify the
   key and the host-key fingerprint survive.

None of this lifts the lab guard: production admission still needs the open
items in `doc/goodtop-ssh-security.md`.

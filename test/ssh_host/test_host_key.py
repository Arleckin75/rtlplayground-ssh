#!/usr/bin/env python3
"""Exercise provisioning with ephemeral keys; never print private material."""
import base64
import hashlib
import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('host_key', root / 'tools/ssh_host_key.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
checks = 0


def check(condition):
    global checks
    assert condition
    checks += 1


def refused(operation):
    global checks
    try:
        operation()
    except (ValueError, OSError):
        checks += 1
    else:
        raise AssertionError('unsafe operation accepted')


with tempfile.TemporaryDirectory(prefix='rtl-ssh-key-') as name:
    path = Path(name) / 'device.key'
    fp = module.generate(path)
    check(stat.S_IMODE(path.stat().st_mode) == 0o600)
    check(module.inspect(path) == fp)
    data = path.read_bytes()
    check(len(data) == 104)
    refused(lambda: module.generate(path))
    check(path.read_bytes() == data)
    key = module.decode_record(data)
    message = b'provisioning roundtrip, not a deployment key'
    key.public_key().verify(key.sign(message), message)
    checks += 1
    other = Path(name) / 'second.key'
    check(module.generate(other) != fp)
    # Cross-check the printed fingerprint with the real OpenSSH tool.
    public = module.public_bytes(key)
    blob = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + public
    pubfile = Path(name) / 'device.pub'
    pubfile.write_text('ssh-ed25519 ' + base64.b64encode(blob).decode() + '\n')
    output = subprocess.check_output(['ssh-keygen', '-lf', str(pubfile)], text=True)
    check(output.split()[1] == fp)
    for bad in [data[:-1], data+b'\0', b'X'+data[1:]]:
        refused(lambda bad=bad: module.decode_record(bad))
    for pos in [8, 39, 40, 71, 72, 103]:
        bad = bytearray(data); bad[pos] ^= 1
        refused(lambda bad=bad: module.decode_record(bad))
    # A recomputed checksum cannot hide an inconsistent public key.
    bad = bytearray(data); bad[40] ^= 1
    bad[72:] = hashlib.sha256(bad[:72]).digest()
    refused(lambda: module.decode_record(bad))
    path.chmod(0o644)
    refused(lambda: module.inspect(path))
    path.chmod(0o600)
    link = Path(name) / 'link.key'; link.symlink_to(path)
    refused(lambda: module.inspect(link))
    refused(lambda: module.generate(link))
    fifo = Path(name) / 'not-a-key'; os.mkfifo(fifo)
    refused(lambda: module.inspect(fifo))
    gitdir = Path(name) / 'worktree'; gitdir.mkdir(); (gitdir / '.git').write_text('gitdir: placeholder')
    refused(lambda: module.generate(gitdir / 'private.key'))
    check(not (gitdir / 'private.key').exists())
    result = subprocess.run([sys.executable, str(root/'tools/ssh_host_key.py'), 'inspect', str(path)], capture_output=True, text=True)
    check(result.returncode == 0 and result.stdout == fp+'\n' and not result.stderr)
print(f'PASS: {checks} offline host-key provisioning checks; only ephemeral test keys created')

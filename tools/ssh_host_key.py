#!/usr/bin/env python3
"""Offline Ed25519 provisioning record; no device/flash writer is implemented.

Records contain an unencrypted seed and must stay outside Git and public images.
Only the OpenSSH public fingerprint is printed. The checksum detects accidental
damage; it does not authenticate storage or solve atomic flash persistence.
"""
import argparse
import base64
import hashlib
import hmac
import os
import stat
import struct
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

MAGIC = b'RTLPSHK1'
RECORD_SIZE = 104


def public_bytes(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def fingerprint(public):
    algorithm = b'ssh-ed25519'
    blob = struct.pack('>I', len(algorithm)) + algorithm + struct.pack('>I', 32) + public
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def decode_record(data):
    if len(data) != RECORD_SIZE or data[:8] != MAGIC:
        raise ValueError('invalid key record version or length')
    if not hmac.compare_digest(hashlib.sha256(data[:72]).digest(), data[72:]):
        raise ValueError('damaged key record')
    key = Ed25519PrivateKey.from_private_bytes(data[8:40])
    if not hmac.compare_digest(public_bytes(key), data[40:72]):
        raise ValueError('key record public key does not match its seed')
    return key


def generate(path):
    if os.name != 'posix':
        raise ValueError('generate on POSIX: owner-only file permissions are required')
    path = Path(path).absolute()
    # Resolve parents, not the destination: O_EXCL must reject a destination link.
    parent = path.parent.resolve(strict=True)
    if any((p / '.git').exists() for p in (parent, *parent.parents)):
        raise ValueError('private key records must be generated outside Git worktrees')
    path = parent / path.name
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    body = MAGIC + seed + public_bytes(key)
    record = body + hashlib.sha256(body).digest()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        path.unlink()  # only the file just created with O_EXCL
        raise
    return fingerprint(public_bytes(key))


def inspect(path):
    if os.name != 'posix':
        raise ValueError('inspect on POSIX: private record permissions must be checked')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError('key record must be a regular owner-only file')
        key = decode_record(stream.read(RECORD_SIZE + 1))
    return fingerprint(public_bytes(key))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=['generate', 'inspect'])
    parser.add_argument('file', type=Path)
    args = parser.parse_args()
    try:
        print(generate(args.file) if args.operation == 'generate' else inspect(args.file))
    except (OSError, ValueError):
        # Do not echo record contents, secrets or exception representations.
        parser.exit(1, 'Key operation refused: invalid destination, permissions or record.\n')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""RFC 4252 public-key userauth vectors for the real core and verifier.

Synthetic keys only. Signatures are produced by the independent `cryptography`
Ed25519 implementation; the C binary decides acceptance. Each case flips one
property of an otherwise valid request, so a pass means the property is
actually bound into the check and not merely parsed.
"""
import base64
import struct
import subprocess
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

L = 2**252 + 27742317777372353535851937790883648493


def s(v):
    v = v.encode() if isinstance(v, str) else v
    return struct.pack('>I', len(v)) + v


def raw(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def blob(pub):
    return s('ssh-ed25519') + s(pub)


sid = bytes(range(32))
other_sid = bytes(range(1, 33))
owner = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
stranger = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
owner_pub, stranger_pub = raw(owner), raw(stranger)


def signed_data(user='admin', service='ssh-connection', method='publickey', flag=1,
                alg='ssh-ed25519', pub=owner_pub, session=sid):
    return s(session) + bytes([50]) + s(user) + s(service) + s(method) + bytes([flag]) + s(alg) + s(blob(pub))


def request(key=owner, user='admin', service='ssh-connection', method='publickey', flag=1,
            alg='ssh-ed25519', pub=owner_pub, sign_over=None, sig_alg='ssh-ed25519',
            mutate=None, tail=b'', sig_len=None):
    head = bytes([50]) + s(user) + s(service) + s(method) + bytes([flag]) + s(alg) + s(blob(pub))
    if not flag:
        return head + tail
    data = sign_over if sign_over is not None else signed_data(user, service, method, flag, alg, pub)
    sig = key.sign(data)
    if mutate:
        sig = mutate(sig)
    if sig_len is not None:
        sig = sig[:sig_len]
    return head + s(s(sig_alg) + s(sig)) + tail


def flip(index, bit=1):
    def f(sig):
        b = bytearray(sig); b[index] ^= bit; return bytes(b)
    return f


def add_l(sig):
    """Malleable S' = S + L: canonical encodings must be required."""
    s_int = int.from_bytes(sig[32:], 'little') + L
    if s_int >= 2**256:
        return sig
    return sig[:32] + s_int.to_bytes(32, 'little')


good = request()
cases = [
    ('valid-signature',                'A', good),
    ('probe-enrolled-key',             'P', request(flag=0)),
    ('probe-other-key',                'P', request(flag=0, pub=stranger_pub)),
    ('probe-wrong-algorithm',          'P', request(flag=0, alg='ssh-rsa')),
    ('wrong-session-id',               'F', request(sign_over=signed_data(session=other_sid))),
    ('signed-for-other-user',          'F', request(sign_over=signed_data(user='root'))),
    ('signed-for-other-service',       'F', request(sign_over=signed_data(service='ssh-userauth'))),
    ('signed-for-other-method',        'F', request(sign_over=signed_data(method='password'))),
    ('signed-with-false-flag',         'F', request(sign_over=signed_data(flag=0))),
    ('signed-for-other-algorithm',     'F', request(sign_over=signed_data(alg='ssh-rsa'))),
    ('signed-for-other-key-blob',      'F', request(sign_over=signed_data(pub=stranger_pub))),
    ('signature-bit-flip-R',           'F', request(mutate=flip(0))),
    ('signature-bit-flip-R-high',      'F', request(mutate=flip(31, 0x80))),
    ('signature-bit-flip-S',           'F', request(mutate=flip(40))),
    ('signature-bit-flip-S-low',       'F', request(mutate=flip(32))),
    ('non-canonical-S-plus-L',         'F', request(mutate=add_l)),
    ('all-zero-signature',             'F', request(mutate=lambda sig: bytes(64))),
    ('other-key-signature-owner-blob', 'F', request(key=stranger)),
    ('valid-signature-non-enrolled-key', 'F', request(key=stranger, pub=stranger_pub)),
    ('wrong-user-valid-signature',     'F', request(user='root', sign_over=signed_data(user='root'))),
    ('wrong-signature-algorithm-name', 'F', request(sig_alg='ssh-rsa')),
    ('short-signature-blob',           'F', request(sig_len=63)),
    ('trailing-bytes-after-signature', 'C', request(tail=b'\0')),
    ('password-login-disabled-by-default', 'P', bytes([50]) + s('admin') + s('ssh-connection') + s('password') + bytes([0]) + s('test')),
    ('wrong-service-in-request',       'C', request(service='ssh-userauth')),
    ('revoked-during-verification',    'R', good),
    ('duplicate-request-while-verifying', 'D', good),
    ('channel-open-while-verifying',   'H', good),
    ('six-bad-signatures-close',       '6', request(mutate=flip(0))),
]

lines = []
for name, kind, payload in cases:
    lines.append(f"{name} {kind} {sid.hex()} {base64.b64encode(blob(owner_pub)).decode()} {payload.hex()}")
result = subprocess.run([sys.argv[1]], input=('\n'.join(lines) + '\n').encode(), capture_output=True)
sys.stdout.write(result.stdout.decode())
sys.stderr.write(result.stderr.decode())
if result.returncode:
    raise SystemExit(result.returncode)
passed = result.stdout.decode().count('PASS ') - 1
assert passed == len(cases), (passed, len(cases))
print(f'PASS {len(cases)} public-key userauth vectors against the real core and verifier')

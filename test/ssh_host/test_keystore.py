#!/usr/bin/env python3
"""Run the keystore host test with an independently computed expansion/DRBG vector."""
import hashlib, subprocess, sys
exe = sys.argv[1]
seed = bytes((i * 7 + 1) & 255 for i in range(32))
h = hashlib.sha512(seed).digest()
a = bytearray(h[:32]); a[0] &= 248; a[31] &= 127; a[31] |= 64
key = hashlib.sha512(seed + b'RTLP-SSH-DRBG-v1' + (2).to_bytes(4, 'big')).digest()[:32]
out = hashlib.sha512(key + (0).to_bytes(4, 'big')).digest()
r = subprocess.run([exe, (bytes(a) + h[32:] + out).hex()], capture_output=True, text=True)
sys.stdout.write(r.stdout); sys.stderr.write(r.stderr)
sys.exit(r.returncode)

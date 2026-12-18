#!/usr/bin/env python3
"""Differential test for the production adapter's key/counter/nonce layout."""
import random
import subprocess
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

rng = random.Random(0x8372)
inputs, expected = [], []
for ctr in [0, 1, 2, 255]:
    for size in [0, 1, 4, 32, 63, 64, 65, 128, 255, 536, 1460, 2500]:
        key, seq, data = rng.randbytes(32), rng.randbytes(8), rng.randbytes(size)
        inputs.append(f'{key.hex()} {seq.hex()} {ctr} {size} {data.hex() or "-"}')
        cipher = Cipher(algorithms.ChaCha20(key, ctr.to_bytes(8, 'little') + seq), mode=None)
        expected.append(cipher.encryptor().update(data).hex())
result = subprocess.run([sys.argv[1]], input='\n'.join(inputs)+'\n', text=True, capture_output=True)
assert result.returncode == 0, (result.returncode, result.stderr)
assert result.stdout.splitlines() == expected, 'production ChaCha adapter differs from cryptography'
assert not result.stderr, result.stderr
print(f'PASS: {len(expected)} production ChaCha adapter cases; portable ASM-ABI model, not target ASM execution')

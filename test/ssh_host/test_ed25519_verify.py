#!/usr/bin/env python3
"""Independent signature checks and pinned Wycheproof negatives; no device."""
import json
import random
import subprocess
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

root=Path(__file__).resolve().parents[2]
vectors=json.loads((root/'test/fixtures/ed25519-wycheproof.json').read_text())
cases=[]
for t in vectors['tests']:
    cases.append((bytes.fromhex(t['public']),bytes.fromhex(t['signature']),bytes.fromhex(t['message']),t['result']=='valid',f'wycheproof-{t["id"]}'))
rng=random.Random(0x8372ed)
for length in [0,1,2,31,32,63,64,127,128,255,512,1023]:
    private=Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
    public=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    message=rng.randbytes(length);signature=private.sign(message)
    cases.append((public,signature,message,True,f'generated-{length}'))
    bad=bytearray(signature);bad[0]^=1
    cases.append((public,bytes(bad),message,False,f'bad-R-{length}'))
    bad=bytearray(signature);bad[63]^=1
    cases.append((public,bytes(bad),message,False,f'bad-S-{length}'))
    cases.append((public,signature,message+b'x',False,f'bad-message-{length}'))
payload=''.join(f'{p.hex()} {s.hex() or "-"} {len(m)} {m.hex() or "-"}\n' for p,s,m,_,_ in cases)
r=subprocess.run([sys.argv[1]],input=payload,text=True,capture_output=True,timeout=600)
assert r.returncode==0,(r.returncode,r.stderr)
assert not r.stderr,r.stderr
lines=r.stdout.splitlines();assert len(lines)==len(cases),(len(lines),len(cases))
steps=[]
for line,(_,_,_,expected,label) in zip(lines,cases):
    result,count=map(int,line.split());assert bool(result)==expected,(label,expected,result)
    steps.append(count)
print(f'PASS: {len(cases)} Ed25519 verification cases ({len(vectors["tests"])} pinned Wycheproof); max {max(steps)} cooperative steps')

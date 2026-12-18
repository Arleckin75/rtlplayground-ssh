#!/usr/bin/env python3
"""Real OpenSSH key authentication, exec, shell, rotation and revocation.

Only temporary synthetic client private keys are created, outside Git. Uses
the actual core/verifier and the explicit portable low-level crypto backend.
Firmware CLI/hardware edges are mocked by ssh_host.c, not the userauth parser.
"""
import base64
import os
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

root=Path(__file__).resolve().parents[2]
out=root/'output/ssh-regression/publickey';out.mkdir(parents=True,exist_ok=True)
sources=['test/ssh_host/ssh_host.c','test/ssh_host/fe_host.c']+['crypto/'+n+'.c' for n in ['x25519','ed25519','sha256','sha512','poly1305','ed25519_verify','ed25519_verify_field']]+['ssh/ssh.c','ssh/ssh_authorized_key.c']
args=['clang','-DSSH_LAB=1','-Itest/fixtures','-std=gnu11','-g','-O1','-fsanitize=address,undefined','-fno-sanitize-recover=undefined','-fno-omit-frame-pointer','-Wno-unknown-pragmas','-include','test/ssh_host/compat.h',*sources,'-o',str(out/'server')]
subprocess.run(args,cwd=root,check=True)
checks=0
with tempfile.TemporaryDirectory(prefix='rtl-ssh-userauth-') as name:
    td=Path(name);keys=[]
    for i in range(2):
        key=Ed25519PrivateKey.generate();path=td/f'id-{i}'
        path.write_bytes(key.private_bytes(Encoding.PEM,PrivateFormat.OpenSSH,NoEncryption()));path.chmod(0o600)
        pub=key.public_key().public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH).decode()
        (td/f'id-{i}.pub').write_text(pub+'\n');keys.append((path,pub))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    text=(root/'test/fixtures/ssh_host_key.h').read_text()
    body=re.search(r'ed_key_pub\[32\]\s*=\s*\{([^}]+)',text).group(1)
    pub=bytes(int(x,16) for x in re.findall(r'0x([0-9a-fA-F]+)',body))
    blob=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32)+pub
    known=td/'known_hosts';known.write_text(f'[127.0.0.1]:{port} ssh-ed25519 '+base64.b64encode(blob).decode()+'\n')
    with (out/'server.log').open('w') as log:
        server=subprocess.Popen([str(out/'server'),str(port),'536','37',str(td/'id-0.pub')],cwd=root,stdout=log,stderr=log)
        try:
            for _ in range(200):
                if 'listening' in (out/'server.log').read_text():break
                if server.poll() is not None:raise AssertionError((out/'server.log').read_text())
                time.sleep(.02)
            def command(index,user='admin',cmd='status',success=True):
                global checks
                args=['ssh','-F','/dev/null','-v','-T','-p',str(port),'-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null','-o','IdentityAgent=none','-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','PreferredAuthentications=publickey','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','ConnectTimeout=10','-i',str(keys[index][0]),f'{user}@127.0.0.1']
                if cmd is not None:args.append(cmd)
                if cmd is None:return args
                r=subprocess.run(args,capture_output=True,text=True,timeout=30)
                (out/f'client-{checks}.log').write_text(r.stderr)
                if success:
                    assert r.returncode==0,(r.returncode,r.stderr,(out/'server.log').read_text())
                    assert 'using "publickey"' in r.stderr,r.stderr
                else:
                    assert r.returncode==255 and 'Permission denied' in r.stderr,(r.returncode,r.stderr)
                checks+=1;return r.stdout
            assert command(0)=='ran: status\nsecond line\n'
            command(1,success=False)
            command(0,user='other',success=False)
            assert command(0,cmd='quiet')==''
            # Shell commands pass through the same authenticated channel.
            with (out/'shell-client.log').open('w') as err:
                shell=subprocess.Popen(command(0,cmd=None),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
                try:
                    shell.stdin.write(b'status\n');shell.stdin.flush();received=b'';deadline=time.monotonic()+15
                    while b'second line\n> ' not in received and time.monotonic()<deadline:
                        if select.select([shell.stdout],[],[],.1)[0]:
                            chunk=os.read(shell.stdout.fileno(),4096)
                            if not chunk:break
                            received+=chunk
                    assert b'ran: status\nsecond line\n> ' in received,received
                    shell.stdin.write(b'\x04');shell.stdin.close();shell.stdin=None
                    tail=shell.communicate(timeout=10)[0];assert shell.returncode==0,tail
                    checks+=1
                finally:
                    if shell.poll() is None:shell.kill();shell.wait()
            # A full OpenSSH line is longer than the old 64-byte exec limit.
            assert command(0,cmd='sshkey '+keys[1][1])=='key installed\n'
            command(0,success=False)
            assert command(1)=='ran: status\nsecond line\n'
            assert command(1,cmd='sshkey show').strip()==keys[1][1]
            assert command(1,cmd='sshkey off')=='key disabled\n'
            command(1,success=False)
            assert server.poll() is None,(out/'server.log').read_text()
        finally:
            server.terminate();server.wait(timeout=5)
text=(out/'server.log').read_text()
assert 'runtime error:' not in text and 'ERROR: AddressSanitizer' not in text,text
print(f'PASS: {checks} real OpenSSH public-key auth/exec/shell/rotation/revocation checks; strict pinned host key; ASan/UBSan clean; portable crypto backend, no device')

#!/usr/bin/env python3
"""The unsupported deployment profile and direct fixture inclusion fail closed."""
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[2]
result = subprocess.run(['make', '-n', 'SSH=1', 'MACHINE=GOODTOP_GT_ST024M'], cwd=root, capture_output=True, text=True)
assert result.returncode != 0 and 'SSH deployment is blocked' in result.stderr
checks = 1
for header in ['ssh/ssh_build.h', 'test/fixtures/ssh_host_key.h']:
    flags = ['clang', '-x', 'c', '-fsyntax-only', '-include', 'stdint.h', '-include', 'test/ssh_host/compat.h']
    blocked = subprocess.run(flags+[header], cwd=root, capture_output=True, text=True)
    assert blocked.returncode != 0 and 'SSH_LAB=1' in blocked.stderr
    allowed = subprocess.run(flags+['-DSSH_LAB=1', header], cwd=root, capture_output=True, text=True)
    assert allowed.returncode == 0, allowed.stderr
    checks += 2
print(f'PASS: {checks} SSH lab/deployment build policy checks')

#!/usr/bin/env python3
"""Inventory target stack evidence; never present it as a complete bound.

Leaf ISR frames are counted from actual emitted push/pop instructions plus the
two hardware return-address bytes. Foreground/library paths, overlays and the
RTL8372N interrupt-nesting contract still require a separate proof.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


def instructions(text):
    result = []
    for line in text.splitlines():
        code = line.split(';', 1)[0].strip().lower()
        if code and not code.startswith('.') and not code.endswith(':'):
            result.append(code)
    return result


def inventory(output, source):
    output, source = Path(output), Path(source)
    mem = (output / 'rtlplayground.mem').read_text()
    match = re.search(r'sp set to (0x[0-9a-f]+).*with (\d+) bytes available', mem)
    if not match:
        raise ValueError('missing linker stack allocation')
    paths = sorted(output.rglob('*.asm')) + sorted((source/'crypto').glob('*.asm'))
    paths += [source/'crtbank.asm', source/'crc16.asm']
    texts = {str(p): p.read_text() for p in paths}
    definitions, calls, banked = set(), set(), set()
    for text in texts.values():
        definitions.update(re.findall(r'^([A-Za-z_][\w$]*):{1,2}', text, re.M))
        calls.update(re.findall(r'^\s*(?:lcall|acall)\s+([A-Za-z_][\w$]*)', text, re.M))
        banked.update(re.findall(r'mov\s+r0,\s*#([A-Za-z_][\w$]*)', text, re.I))
    isrs = {}
    asm = (output/'rtlplayground.asm').read_text()
    for found in re.finditer(r'^(_isr_\w+):\s*\n(.*?\breti\b)', asm, re.M | re.S):
        name, body = found.groups()
        ops = instructions(body)
        depth = peak = 0
        valid = True
        for op in ops:
            if re.match(r'(?:lcall|acall)\b', op) or re.search(r'(?:mov|inc|dec|add)\s+sp\b', op):
                valid = False
            if op.startswith('push'):
                depth += 1
                peak = max(peak, depth)
            elif op.startswith('pop'):
                depth -= 1
                if depth < 0: valid = False
        valid = valid and depth == 0
        isrs[name] = {'leaf_frame_known': valid,
                      'software_push_peak': peak if valid else None,
                      'with_hardware_return_pc': peak+2 if valid else None}
    if not isrs or not all(v['leaf_frame_known'] for v in isrs.values()):
        raise ValueError('ISR inventory needs manual review')
    trampoline = (source/'crtbank.asm').read_text()
    body = trampoline.split('__sdcc_banked_call::', 1)[1].split('__sdcc_banked_ret::', 1)[0]
    ops = instructions(body)
    # Check the particular upstream thunk before assigning its stack costs.
    expected = ['push _psbank','xch a,r0','push a','mov a,r1','push a',
                'mov a,r2','anl a,#0x1f','mov _psbank,a','xch a,r0','ret']
    normalize = lambda op: re.sub(r'\s*,\s*', ',', re.sub(r'\s+', ' ', op))
    thunk_known = [normalize(op) for op in ops] == expected
    unresolved = sorted((calls-{'__sdcc_banked_call'})-definitions)
    indirect = []
    stack_writes = []
    for path, text in texts.items():
        for number, line in enumerate(text.splitlines(), 1):
            code = line.split(';', 1)[0].strip()
            item = {'file': Path(path).name, 'line': number, 'instruction': code}
            if re.search(r'\bjmp\s+@', code, re.I): indirect.append(item)
            if re.search(r'\b(?:mov|inc|dec|add)\s+sp\b', code, re.I): stack_writes.append(item)
    return {
        'admitted': False,
        'initial_sp': match[1], 'allocated_stack_bytes': int(match[2]),
        'hardware_return_pc_bytes_assumed': 2,
        'leaf_isrs': isrs,
        'largest_single_leaf_irq_frame': max(v['with_hardware_return_pc'] for v in isrs.values()),
        'banked_thunk_known': thunk_known,
        'banked_call_resident_bytes': 3 if thunk_known else None,
        'banked_call_transient_bytes': 5 if thunk_known else None,
        'unresolved_call_symbols': unresolved,
        'banked_targets_seen': sorted(banked & definitions),
        'indirect_jumps_for_review': indirect,
        'stack_pointer_writes_for_review': stack_writes,
        'evidence_sha256': {Path(p).name: hashlib.sha256(t.encode()).hexdigest()
                            for p,t in texts.items() if Path(p).name == 'rtlplayground.asm'},
        'blockers': ['No accepted complete foreground/library/overlay bound',
                     'RTL8372N IRQ priority/nesting/reset contract unestablished',
                     'CLI/idle and shared-workspace re-entry require proof'],
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--source-root', type=Path, default=Path('.'))
    parser.add_argument('--enforce', action='store_true', help='exit 2 while admission remains unproved')
    args = parser.parse_args()
    report = inventory(args.output, args.source_root)
    print(json.dumps(report, indent=2))
    if args.enforce and not report['admitted']:
        parser.exit(2, 'SSH stack admission blocked: full stack/IRQ proof is missing.\n')

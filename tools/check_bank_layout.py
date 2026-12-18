#!/usr/bin/env python3
"""Reject overflowing 8051 banks before image assembly.

This verifies static placement, not maximum runtime stack depth or ISR safety.
SDCC's linker can succeed even when a bank exceeds its 48 KiB mapped window.
"""
import re
import sys
from pathlib import Path


def check(path):
    text = Path(path).read_text()
    areas = {}
    for name, start, size in re.findall(
        r'^(BANK\d+|XSEG|XISEG)\s+([0-9A-Fa-f]+)\s+([0-9A-Fa-f]+)\s+=',
        text, re.MULTILINE,
    ):
        value = (int(start, 16), int(size, 16))
        if name in areas and areas[name] != value:
            raise ValueError(f'{name}: inconsistent map entries')
        areas[name] = value
    if not {'BANK1', 'BANK2', 'BANK3', 'BANK4', 'XSEG'} <= areas.keys():
        raise ValueError('map lacks required bank/XDATA allocations')
    for name, (start, size) in sorted(areas.items()):
        if name.startswith('BANK'):
            expected = (int(name[4:]) << 16) + 0x4000
            if start != expected or size > 0xc000:
                raise ValueError(f'{name}: start={start:#x}, size={size}; outside mapped window')
            print(f'{name}: {size} bytes, {0xc000-size} bytes linker margin')
        # 0xbf00 holds the absolute ChaCha workspace. Keep ordinary XDATA below it.
        elif start + size > 0xbf00:
            raise ValueError(f'{name}: overlaps absolute ChaCha workspace at 0xbf00')


if __name__ == '__main__':
    try:
        check(sys.argv[1])
    except (IndexError, OSError, ValueError) as error:
        sys.exit(f'Bank layout check failed: {error}')

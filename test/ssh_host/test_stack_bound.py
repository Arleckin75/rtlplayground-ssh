#!/usr/bin/env python3
"""Self-test of tools/ssh_stack_bound.py on synthetic SDCC-style assembly."""
import importlib.util, pathlib, tempfile, textwrap
root = pathlib.Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location('sb', root / 'tools/ssh_stack_bound.py')
sb = importlib.util.module_from_spec(spec); spec.loader.exec_module(sb)

def build(asm, extra_map='', ihx=''):
    d = pathlib.Path(tempfile.mkdtemp()); (d / 'm.asm').write_text(textwrap.dedent(asm))
    (d / 'rtlplayground.map').write_text(extra_map)
    (d / 'rtlplayground.mem').write_text('16 bit mode initial stack starts at: 0x40 (sp set to 0x3f) with 100 bytes available.\n')
    (d / 'rtlplayground.ihx').write_text(ihx + ':00000001FF\n')
    return d

def run(asm, **kw):
    d = build(asm, **kw)
    (d / 'src').mkdir()
    return sb.analyse(d, d / 'src', d / 'rtlplayground.ihx')

H = '\t.area HOME    (CODE)\n'
B = '\t.area BANK1   (CODE)\n'
# leaf with balanced push/pop; main adds the startup return address (2)
r = run(H + '''
_main:
\tpush acc
\tpush b
\tlcall _f
\tpop b
\tpop acc
\tret
_f:
\tpush _bp
\tmov a,sp
\tmov _bp,a
\tadd a,#0x06
\tmov sp,a
\tpush acc
\tmov sp,_bp
\tpop _bp
\tret
''')
# _f: push _bp (1) + frame 6 + push acc (1) = 8 ; main: 2 pushes + call 2 + 8 = 12 ; + startup 2
assert r['foreground_peak_bytes'] == 14, r
assert r['complete'], r['issues']

# conditional branches take the max of both arms; djnz loops do not accumulate
r = run(H + '''
_main:
\tmov a,r2
\tjz 00101$
\tpush acc
\tpush acc
\tpush acc
\tsjmp 00102$
00101$:
\tpush acc
00102$:
\tmov r7,#3
00103$:
\tdjnz r7,00103$
\tret
''')
assert r['foreground_peak_bytes'] == 5, r

# banked call: resident 3 + callee, never less than the 5-byte transient peak
r = run(H + '''
_main:
\tmov r0,#_g
\tmov r1,#(_g >> 8)
\tmov r2,#(_g >> 16)
\tlcall __sdcc_banked_call
\tret
''' + B + '''
_g:
\tpush acc
\tpush acc
\tpush acc
\tpush acc
\tpush acc
\tpush acc
\tljmp __sdcc_banked_ret
''')
assert r['foreground_peak_bytes'] == 2 + 3 + 6, r

# banked callee shallower than the thunk: transient 5 wins
r = run(H + '''
_main:
\tmov r0,#_g
\tlcall __sdcc_banked_call
\tret
''' + B + '''
_g:
\tljmp __sdcc_banked_ret
''')
assert r['foreground_peak_bytes'] == 2 + 5, r

# tail jump to another function continues at the same depth
r = run(H + '''
_main:
\tpush acc
\tljmp _t
_t:
\tpush acc
\tpush acc
\tret
''')
assert r['foreground_peak_bytes'] == 2 + 3, r

# recursion and an unmodelled stack write are reported, not hidden
r = run(H + '''
_main:
\tlcall _main
\tmov sp,r0
\tret
''')
assert not r['complete'] and any('recursion' in i for i in r['issues']) and any('sp write' in i for i in r['issues']), r

# mov sp,a with an unknown accumulator is reported
r = run(H + '''
_main:
\tmov a,r3
\tmov sp,a
\tret
''')
assert not r['complete'] and any('unknown a' in i for i in r['issues']), r

# interrupts: hardware return address plus pushes; two largest nest in the bound
r = run(H + '''
_main:
\tpush acc
\tret
_isr_timer2:
\tpush acc
\tpush psw
\treti
_isr_serial:
\tpush acc
\treti
_isr_ext0:
\treti
''')
assert r['isr_frames_bytes'] == {'_isr_ext0': 2, '_isr_serial': 3, '_isr_timer2': 4}, r
assert r['bound_two_level_nesting_bytes'] == (2 + 1) + 4 + 3 and r['bound_all_isrs_nest_bytes'] == 3 + 4 + 3 + 2, r

# library routine taken from real image bytes: push acc; lcall 0x2010; pop acc; ret / helper pushes twice
def ihx_line(addr, data):
    rec = [len(data), addr >> 8, addr & 255, 0] + list(data)
    return ':' + ''.join('%02X' % b for b in rec) + '%02X\n' % ((-sum(rec)) & 255)
lib = ihx_line(0x2000, [0xc0, 0xe0, 0x12, 0x20, 0x10, 0xd0, 0xe0, 0x22]) + ihx_line(0x2010, [0xc0, 0xe0, 0xc0, 0xe0, 0xd0, 0xe0, 0xd0, 0xe0, 0x22])
mp = 'C:   00002000  __mulint                           _mulint\nC:   00002010  __helper                           _helper\nC:   00002020  __next                             _next\n'
r = run(H + '''
_main:
\tlcall __mulint
\tret
''', extra_map=mp, ihx=lib)
# __mulint: push 1, call 2 + helper peak 2 = 5; main adds startup 2 and the call's own 2 => 2 + 2 + 5
assert r['foreground_peak_bytes'] == 2 + 2 + 5, r
assert r['library_routines_from_image']['__mulint'] == 5, r
print('PASS stack-bound self-test: 9 scenarios')

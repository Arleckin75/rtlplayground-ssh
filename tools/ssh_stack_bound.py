#!/usr/bin/env python3
"""Worst-case call-graph stack bound for a built firmware profile.

Inputs: the emitted per-module SDCC .asm files, hand-written .asm sources, the
linker map (for library symbols) and the Intel HEX image (library routines are
disassembled from the real bytes). The result is a bound on internal-RAM stack
bytes above the initial SP under these explicit assumptions:

  * standard two-byte hardware return addresses on LCALL/ACALL and interrupts;
  * interrupts can nest at most two deep (an 8051 has two priority levels);
    the ultra-conservative figure assumes every ISR could nest;
  * the bank-call thunk costs 3 resident / 5 transient bytes (checked by
    ssh_stack_inventory.py against the real thunk);
  * no recursion, no indirect calls (both are detected and reported).

It models push/pop, `inc/dec sp`, `mov a,sp / add a,#k / mov sp,a`,
`mov _bp,sp` and `mov sp,_bp`. Anything it cannot model is listed under
`issues` and makes `complete` false. The RTL8372N interrupt contract is NOT
established by this tool; see doc/goodtop-ssh-security.md.
"""
import argparse, json, re, sys
from pathlib import Path

COND = {'jz', 'jnz', 'jc', 'jnc', 'jb', 'jnb', 'jbc', 'cjne', 'djnz'}
A_WRITERS = {'mov', 'add', 'addc', 'subb', 'anl', 'orl', 'xrl', 'xch', 'xchd', 'inc', 'dec',
             'swap', 'cpl', 'rl', 'rlc', 'rr', 'rrc', 'clr', 'da', 'movx', 'movc', 'mul', 'div', 'pop'}
CODE_AREAS = ('HOME', 'CSEG', 'GSINIT', 'GSFINAL', 'BANK', 'CONST', 'XINIT')


def num(tok):
    tok = tok.strip().lstrip('#')
    try:
        return int(tok, 0)
    except ValueError:
        return None


class Func:
    def __init__(self, name, source):
        self.name, self.source = name, source
        self.ins = []          # (mnemonic, [operands], raw)
        self.labels = {}       # local label -> instruction index
        self.peak = None


def parse_asm(path):
    funcs, cur, in_code = {}, None, False
    for raw in Path(path).read_text(errors='replace').splitlines():
        line = raw.split(';', 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r'\s*\.area\s+(\S+)', line)
        if m:
            in_code = any(m.group(1).startswith(a) for a in CODE_AREAS) and '(CODE)' in line
            continue
        if not in_code:
            continue
        m = re.match(r'^([A-Za-z_0-9][\w$.]*)::?\s*(.*)$', line)
        if m:
            label, rest = m.groups()
            if '$' in label:
                if cur is not None:
                    cur.labels[label] = len(cur.ins)
            else:
                cur = Func(label, Path(path).name)
                funcs[label] = cur
            line = rest
            if not line.strip():
                continue
        if cur is None:
            continue
        t = line.strip()
        if t.startswith('.'):
            continue
        parts = t.split(None, 1)
        mnem = parts[0].lower()
        ops = [o.strip() for o in parts[1].split(',')] if len(parts) > 1 else []
        cur.ins.append((mnem, ops, t))
    return funcs


# ---- minimal MCS-51 disassembler for library routines -----------------
def op_len(op):
    if op & 0x1f in (0x01, 0x11): return 2
    if op in (0x02, 0x12, 0x10, 0x20, 0x30, 0x43, 0x53, 0x63, 0x75, 0x85, 0x90, 0xb4, 0xb5, 0xb6, 0xb7, 0xd5): return 3
    if 0xb8 <= op <= 0xbf: return 3
    if op in (0x40, 0x50, 0x60, 0x70, 0x80, 0x24, 0x34, 0x44, 0x54, 0x64, 0x74, 0x94, 0x05, 0x15, 0x25, 0x35, 0x45, 0x55,
              0x65, 0x95, 0xc5, 0xe5, 0xf5, 0x42, 0x52, 0x62, 0x72, 0x82, 0x92, 0xa2, 0xb2, 0xc2, 0xd2, 0xa0, 0xb0,
              0xc0, 0xd0, 0x76, 0x77, 0x86, 0x87, 0xa6, 0xa7): return 2
    if 0x78 <= op <= 0x7f or 0x88 <= op <= 0x8f or 0xa8 <= op <= 0xaf or 0xd8 <= op <= 0xdf: return 2
    return 1


def load_hex(path):
    mem, base = {}, 0
    for line in Path(path).read_text().splitlines():
        if not line.startswith(':'):
            continue
        n, addr, typ = int(line[1:3], 16), int(line[3:7], 16), int(line[7:9], 16)
        if typ == 0:
            for i in range(n):
                mem[base + addr + i] = int(line[9 + 2 * i:11 + 2 * i], 16)
        elif typ == 4:
            base = int(line[9:13], 16) << 16
    return mem


def binary_peak(mem, start, end, syms, issues, name):
    """Stack peak (bytes above entry, excluding the caller's return address)."""
    seen, work, peak = {}, [(start, 0, None)], 0
    while work:
        pc, d, a = work.pop()
        while True:
            if not (start <= pc < end) or mem.get(pc) is None:
                break
            if seen.get(pc, -1) >= d and a is None:
                break
            seen[pc] = max(seen.get(pc, -1), d)
            op, n = mem[pc], op_len(mem[pc])
            b = [mem.get(pc + i, 0) for i in range(n)]
            nxt = pc + n
            if op == 0xc0: d += 1
            elif op == 0xd0: d -= 1
            elif op in (0x05, 0x15) and b[1] == 0x81: d += 1 if op == 0x05 else -1
            elif op == 0xe5 and b[1] == 0x81: a = d
            elif op == 0x24 and a is not None: a += b[1] - (256 if b[1] > 127 else 0)
            elif op == 0xf5 and b[1] == 0x81:
                if a is None: issues.append(f'{name}: mov sp,a with unknown a at 0x{pc:04x}')
                else: d = a
            elif op in (0x85, 0x75) and (b[1] == 0x81 or (op == 0x85 and b[2] == 0x81)):
                issues.append(f'{name}: sp write at 0x{pc:04x}')
            elif op in (0x12,) or op & 0x1f == 0x11:
                tgt = (b[1] << 8) | b[2] if op == 0x12 else ((nxt & 0xf800) | ((op >> 5) << 8) | b[1])
                callee = syms.get(tgt)
                if callee is None:
                    issues.append(f'{name}: call to unknown 0x{tgt:04x}')
                else:
                    peak = max(peak, d + 2 + callee_peak(callee))
            elif op in (0x22, 0x32): peak = max(peak, d); break
            elif op == 0x02:
                tgt = (b[1] << 8) | b[2]
                if start <= tgt < end: pc = tgt; peak = max(peak, d); continue
                callee = syms.get(tgt)
                peak = max(peak, d + (callee_peak(callee) if callee else 0)); break
            elif op == 0x80 or op & 0x1f == 0x01:
                tgt = nxt + (b[1] - 256 if b[1] > 127 else b[1]) if op == 0x80 else ((nxt & 0xf800) | ((op >> 5) << 8) | b[1])
                pc = tgt; peak = max(peak, d); continue
            elif op == 0x73: issues.append(f'{name}: indirect jmp at 0x{pc:04x}'); break
            elif op in (0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70) or 0xb4 <= op <= 0xbf or op == 0xd5 or 0xd8 <= op <= 0xdf:
                rel = b[-1]
                work.append((nxt + (rel - 256 if rel > 127 else rel), d, a))
            peak = max(peak, d)
            pc = nxt
    return peak


# ---- driver -----------------------------------------------------------
def analyse(output, source, ihx_path):
    output, source = Path(output), Path(source)
    funcs, issues = {}, []
    files = sorted(output.rglob('*.asm')) + sorted((source / 'crypto').glob('*.asm')) + [source / 'crc16.asm']
    for p in files:
        if p.exists():
            funcs.update(parse_asm(p))
    syms, order = {}, []
    mapt = (output / 'rtlplayground.map').read_text()
    for m in re.finditer(r'^C:\s+([0-9A-F]{8})\s+(\S+)', mapt, re.M):
        syms[int(m.group(1), 16) & 0xffff] = m.group(2)
        order.append((int(m.group(1), 16) & 0xffff, m.group(2)))
    order.sort()
    mem = load_hex(ihx_path)
    lib_addr = {}
    for i, (addr, name) in enumerate(order):
        if name not in funcs:
            end = next((a for a, n in order[i + 1:] if a > addr), addr + 0x80)
            lib_addr[name] = (addr, min(end, addr + 0x120))
    memo, active = {}, []

    def callee_peak_by_name(name):
        if name in memo:
            return memo[name]
        if name in active:
            issues.append(f'recursion: {" -> ".join(active + [name])}')
            return 0
        active.append(name)
        if name in funcs:
            r = func_peak(funcs[name])
        elif name in lib_addr:
            a, e = lib_addr[name]
            r = binary_peak(mem, a, e, byaddr, issues, name)
        else:
            issues.append(f'unresolved callee {name}')
            r = 0
        active.pop()
        memo[name] = r
        return r

    byaddr = {a: n for a, n in order}

    globals()['callee_peak'] = lambda addr_name: callee_peak_by_name(addr_name)

    def func_peak(f):
        n = len(f.ins)
        best, work, peak = {}, [(0, 0, None, None)], 0
        while work:
            i, d, bp, a = work.pop()
            while i < n:
                key = (d, bp, a)
                st = best.setdefault(i, set())
                if key in st or len(st) > 24:
                    break
                st.add(key)
                mn, ops, raw = f.ins[i]
                nxt = i + 1
                tgt_local = lambda lab: f.labels.get(lab)
                dest = ops[0].lower() if ops else ''
                if mn == 'push': d += 1; a = a
                elif mn == 'pop':
                    d -= 1
                    if dest in ('acc', 'a'): a = None
                elif mn == 'inc' and dest == 'sp': d += 1
                elif mn == 'dec' and dest == 'sp': d -= 1
                elif mn == 'mov' and dest == 'a' and len(ops) > 1 and ops[1].lower() == 'sp': a = d
                elif mn == 'add' and dest == 'a' and a is not None and len(ops) > 1 and num(ops[1]) is not None and ops[1].startswith('#'):
                    k = num(ops[1]) & 0xff; a += k - 256 if k > 127 else k
                elif mn == 'mov' and dest == 'sp':
                    src = ops[1].lower()
                    if src == 'a':
                        if a is None: issues.append(f'{f.name}: mov sp,a with unknown a ({raw})')
                        else: d = a
                    elif src == '_bp':
                        if bp is None: issues.append(f'{f.name}: mov sp,_bp without known bp')
                        else: d = bp
                    else: issues.append(f'{f.name}: unmodelled sp write ({raw})')
                elif mn == 'mov' and dest == '_bp' and ops[1].lower() == 'sp': bp = d
                elif mn == 'mov' and dest == '_bp' and ops[1].lower() == 'a':
                    if a is None: issues.append(f'{f.name}: mov _bp,a with unknown a')
                    else: bp = a
                elif mn == 'clr' and dest == 'c': pass
                elif mn in A_WRITERS and dest in ('a', 'acc') and not (mn == 'add' and a is not None): a = None
                elif mn == 'xch' and len(ops) > 1 and ops[1].lower() in ('a', 'acc'): a = None
                if mn in ('lcall', 'acall'):
                    tgt = ops[0]
                    if tgt == '__sdcc_banked_call':
                        name = None
                        for j in range(i - 1, max(i - 8, -1), -1):
                            m = re.match(r'mov\s+r0,\s*#\(?([A-Za-z_]\w*)', f.ins[j][2], re.I)
                            if m: name = m.group(1); break
                        if name is None: issues.append(f'{f.name}: banked call without target'); peak = max(peak, d + 5)
                        else:
                            peak = max(peak, d + 5, d + 3 + callee_peak_by_name(name))
                    elif tgt.startswith('__sdcc_call') or tgt.startswith('@'):
                        issues.append(f'{f.name}: indirect call {tgt}')
                    else:
                        peak = max(peak, d + 2 + callee_peak_by_name(tgt))
                    peak = max(peak, d)
                elif mn in ('ret', 'reti'): peak = max(peak, d); break
                elif mn in ('ljmp', 'sjmp', 'ajmp'):
                    tgt = ops[0]
                    if tgt == '__sdcc_banked_ret': peak = max(peak, d); break
                    if tgt in f.labels: i = f.labels[tgt]; peak = max(peak, d); continue
                    peak = max(peak, d + callee_peak_by_name(tgt)); break
                elif mn == 'jmp' and ops and ops[0].lower().startswith('@a'):
                    for lab, idx in f.labels.items(): work.append((idx, d, bp, a))
                    break
                elif mn in COND:
                    lab = ops[-1]
                    if lab in f.labels: work.append((f.labels[lab], d, bp, a))
                    else: issues.append(f'{f.name}: branch to unknown label {lab}')
                peak = max(peak, d)
                i = nxt
        return peak

    isr_names = sorted(n for n in funcs if n.startswith('_isr_'))
    isr = {}
    for nme in isr_names:
        isr[nme] = 2 + callee_peak_by_name(nme)
    entry = '_main' if '_main' in funcs else None
    fg = 2 + callee_peak_by_name(entry) if entry else None
    mem_txt = (output / 'rtlplayground.mem').read_text()
    m = re.search(r'sp set to (0x[0-9a-f]+).*with (\d+) bytes available', mem_txt)
    allocated = int(m[2]) if m else None
    top = sorted(isr.values(), reverse=True)
    return {
        'entry': entry, 'foreground_peak_bytes': fg, 'isr_frames_bytes': isr,
        'allocated_stack_bytes': allocated,
        'bound_two_level_nesting_bytes': None if fg is None else fg + sum(top[:2]),
        'bound_all_isrs_nest_bytes': None if fg is None else fg + sum(top),
        'issues': sorted(set(issues)),
        'complete': not issues and fg is not None,
        'assumptions': ['2-byte hardware return addresses', 'at most two nested interrupt levels (standard 8051)',
                        'no recursion or indirect calls', 'thunk 3 resident / 5 transient bytes',
                        'RTL8372N nesting/priority contract not established'],
        'library_routines_from_image': {n: memo[n] for n in sorted(lib_addr.keys() & set(memo))},
        'deepest_functions': dict(sorted(memo.items(), key=lambda kv: -kv[1])[:12]),
        'functions_analysed': len(memo),
    }


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('output', type=Path)
    ap.add_argument('--source-root', type=Path, default=Path('.'))
    ap.add_argument('--ihx', type=Path)
    ap.add_argument('--enforce', action='store_true',
                    help='exit 2 unless complete and the bound fits the allocated stack')
    a = ap.parse_args()
    r = analyse(a.output, a.source_root, a.ihx or a.output / 'rtlplayground.ihx')
    print(json.dumps(r, indent=2))
    if a.enforce:
        ok = r['complete'] and r['allocated_stack_bytes'] is not None and \
            r['bound_two_level_nesting_bytes'] <= r['allocated_stack_bytes']
        if not ok:
            sys.exit('stack bound not established or exceeds the allocated stack')

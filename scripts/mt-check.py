#!/usr/bin/env python3
# 多靶对拍检查器: 读 mt-cases.json, 用指定靶重放全部 case, 语义分歧即 exit 1
# 用法: mt-check.py /tmp/mt-cases.json <dilithium-py|pqclean> [--binary /path]
import json, sys, subprocess, os

path, target = sys.argv[1], sys.argv[2]
binary = None
if '--binary' in sys.argv:
    binary = sys.argv[sys.argv.index('--binary') + 1]

d = json.load(open(path))
pk_table = {p['pkIdx']: bytes.fromhex(p['pk']) for p in d['pks']}
sem = lambda v: 'reject' if v in ('throw', 'pk-invalid') else v
stat = {}
divs = []

def py_verify(sig, msg, pk):
    from dilithium_py.ml_dsa import ML_DSA_44
    try:
        return 'accept' if ML_DSA_44.verify(pk, msg, sig) else 'reject'
    except Exception:
        return 'throw'

def bin_verify(sig, msg, pkf, idx):
    os.makedirs('/tmp/mtbin', exist_ok=True)
    if pkf is None:
        return 'throw'
    open('/tmp/mtbin/msg.bin', 'wb').write(msg)
    open('/tmp/mtbin/sig.bin', 'wb').write(sig)
    try:
        out = subprocess.run([binary, pkf, '/tmp/mtbin/msg.bin', '/tmp/mtbin/sig.bin'],
                             capture_output=True, timeout=10).stdout.decode().strip()
    except Exception:
        out = 'throw'
    return out or 'throw'

for c in d['cases']:
    sig = bytes.fromhex(c['sig']) if c['sig'] else b''
    msg = bytes.fromhex(c['msg']) if c['msg'] else b''
    if target == 'dilithium-py':
        pk = bytes.fromhex(c['pk']) if 'pk' in c and c.get('pk') else pk_table.get(c['pkIdx'])
        if pk is None: continue
        v = py_verify(sig, msg, pk)
    else:
        # 通用 binary target: pqclean / liboqs / 任何 argv=pkfile msgfile sigfile 的探针
        if not binary:
            raise SystemExit('binary mode requires --binary')
        os.makedirs('/tmp/mtbin', exist_ok=True)
        if 'pk' in c and c.get('pk'):
            pkf = f"/tmp/mtbin/pkx{c['i']}.bin"
            open(pkf, 'wb').write(bytes.fromhex(c['pk']))
        else:
            pkf = f"/tmp/mtbin/pk{c['pkIdx']}.bin"
            if c['pkIdx'] not in pk_table:
                continue
            if not os.path.exists(pkf):
                open(pkf, 'wb').write(pk_table[c['pkIdx']])
        v = bin_verify(sig, msg, pkf, c['i'])
    stat[v] = stat.get(v, 0) + 1
    ref = c.get('noble') or c.get('openssl')
    if ref and sem(ref) != sem(v):
        divs.append((c['i'], c['op'], 'ref', ref, target, v))

print(f'{target}: {stat}')
print(f'{target.upper()} SEMANTIC DIVERGES: {len(divs)}')
for x in divs[:20]:
    print(' ', x)
if divs:
    print(f'::error::{target} semantic divergence detected')
    sys.exit(1)
print('ALL-DEFENSIVE ✓')

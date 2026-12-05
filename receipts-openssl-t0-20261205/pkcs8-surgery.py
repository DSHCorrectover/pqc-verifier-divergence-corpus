#!/usr/bin/env python3
# PKCS8 surgery replay (2026-12-05): regenerate three variants from any OpenSSL ML-DSA-44 PKCS8 DER.
# Layout: PKCS8{OCTET{SEQ{OCTET(32 seed), OCTET(2560 expanded)}}} — offsets auto-located.
import sys, base64
der = bytearray(open(sys.argv[1] if len(sys.argv) > 1 else '/tmp/mldsa44-expanded.der', 'rb').read())

def walk(d, start):
    out = []; j = start
    while j < len(d):
        tag = d[j]; lb = d[j+1]; nb = lb & 0x7f
        if lb & 0x80:
            length = int.from_bytes(d[j+2:j+2+nb], 'big'); hdr = 2 + nb
        else:
            length = lb; hdr = 2
        out.append((tag, length, j + hdr)); j += hdr + length
    return out

sk_off = None
for tag, length, doff in walk(der, 0):
    if tag == 0x30:
        for t2, l2, d2 in walk(der, doff):
            if t2 == 0x04:
                for t3, l3, d3 in walk(der, d2):
                    if t3 == 0x30:
                        for t4, l4, d4 in walk(der, d3):
                            if t4 == 0x04 and l4 == 2560:
                                sk_off = d4
assert sk_off, 'expanded key OCTET(2560) not found'

def emit(name, off, val):
    d = bytearray(der); d[sk_off + off] = val
    open('/tmp/nf-%s.pem' % name, 'w').write(
        '-----BEGIN PRIVATE KEY-----\n' + base64.encodebytes(bytes(d)).decode() + '-----END PRIVATE KEY-----\n')

emit('pristine', 0, der[sk_off])
emit('s1bad', 300, 0xFF)
emit('t0bad', 1500, 0xFF)
print('variants regenerated: pristine=OK / s1bad,t0bad expect "does not match seed" reject')

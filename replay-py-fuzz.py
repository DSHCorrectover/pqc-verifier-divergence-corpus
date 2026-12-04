# py cryptography 51 重放 3000 fuzz 向量，对拍 noble/openssl 已存判定
import json, base64, sys
from cryptography.hazmat.primitives.serialization import load_der_public_key, Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import mldsa
out = open('py-fuzz-results.ndjson', 'w')
counts = {'accept':0,'reject':0,'throw':0}
diverge = []
with open('fuzz-cases-export.ndjson') as f:
    for line in f:
        c = json.loads(line)
        try:
            pk = load_der_public_key(base64.b64decode(c['spki']))
            try:
                pk.verify(base64.b64decode(c['sig']), base64.b64decode(c['msg']))
                v = 'accept'
            except Exception:
                v = 'reject'
        except Exception as e:
            v = 'throw'
        counts[v] += 1
        out.write(json.dumps({'case':c['case'],'op':c['op'],'py':v})+'\n')
out.close()
print('py verdicts:', counts)

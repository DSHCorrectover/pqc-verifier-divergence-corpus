import sys, json, base64
from cryptography.hazmat.primitives.serialization import load_der_public_key
case = json.load(open(sys.argv[1]))
pk = load_der_public_key(base64.b64decode(case['spki']))
try:
    pk.verify(base64.b64decode(case['sig']), base64.b64decode(case['msg']))
    print('accept')
except Exception:
    print('reject')

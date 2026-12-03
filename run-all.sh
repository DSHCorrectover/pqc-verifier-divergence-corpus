#!/bin/bash
# PQC verifier-divergence corpus — 幂等重放（固定向量+确定性流程）
# 依赖: node>=24, @noble/post-quantum, openssl>=3.5
set -e
echo "=== [1/3] adversarial matrix (ML-DSA-44, 16 cases) ==="
node adversarial-matrix.mjs > /dev/null && python3 -c "
import json; rs=json.load(open('matrix-results.json'))
d=[r for r in rs if r['DIVERGE']]; print(f'cases={len(rs)} diverge={len(d)}')"
echo "=== [2/3] extended matrix (65/87/SLH-DSA/ctx, 16 cases) ==="
node matrix-v1.1.mjs > /dev/null && python3 -c "
import json; rs=json.load(open('matrix-v11-results.json'))
d=[r for r in rs if r['DIVERGE'] and 'n/a' not in str(r['openssl'])]; print(f'cases={len(rs)} cross-impl-diverge={len(d)}')"
echo "=== [3/3] mutation self-test (harness validity) ==="
node mutation-selftest.mjs
echo "=== ALL REPLAYS DONE ==="

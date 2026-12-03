// v1.1 扩展: ML-DSA-65/87 + SLH-DSA + sign侧 context 边界
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';

const msg = Buffer.from('hello-ccs-receipt-vector');
const results = [];
function record(id, cat, desc, noble, ossl) {
  results.push({id, cat, desc, noble, openssl: ossl, DIVERGE: noble.ok !== ossl.ok});
}

for (const [name, mod, alg] of [['65',ml_dsa65,'ML-DSA-65'],['87',ml_dsa87,'ML-DSA-87']]) {
  const keys = mod.keygen();
  const sig = mod.sign(msg, keys.secretKey);
  const HDR = Buffer.from('30820532300b0609608648016503040311','hex').toString(); // will fix per alg below
}
// per-alg OID 尾字节: 44=0x11(17?),65=0x12,87=0x13 → 用 openssl 生成对照头
const oidMap = {};
for (const alg of ['ML-DSA-44','ML-DSA-65','ML-DSA-87','SLH-DSA-SHA2-128s']) {
  execSync(`openssl genpkey -algorithm ${alg} -out /tmp/k.pem`);
  execSync(`openssl pkey -in /tmp/k.pem -pubout -outform DER -out /tmp/p.der`);
  const d = fs.readFileSync('/tmp/p.der');
  oidMap[alg] = d.slice(0, d.length - (d.readUInt8(19)===0 ? 1316 : 1312)).toString('hex').slice(0, 44); // 太脆弱,改精确法
}
// 精确提取 openssl SPKI 前缀（到 BIT STRING header 结束）: 找 0x03 0x82 xx xx 0x00 之后的起始
const PKLEN = {'ML-DSA-44':1312,'ML-DSA-65':1952,'ML-DSA-87':2592,'SLH-DSA-SHA2-128s':32};
function spkiPrefix(d, alg) {
  return d.slice(0, d.length - PKLEN[alg]);
}
for (const alg of ['ML-DSA-44','ML-DSA-65','ML-DSA-87','SLH-DSA-SHA2-128s']) {
  execSync(`openssl genpkey -algorithm ${alg} -out o-${alg}.pem`);
  execSync(`openssl pkey -in o-${alg}.pem -pubout -outform DER -out o-${alg}.spki.der`);
  const d = fs.readFileSync(`o-${alg}.spki.der`);
  const prefix = spkiPrefix(d, alg);
  console.error(`${alg}: spki len ${d.length}, prefix ${prefix.length}`);
}

async function testAlg(alg, nobleMod) {
  const keys = nobleMod.keygen();
  const sig = nobleMod.sign(msg, keys.secretKey);
  const d = fs.readFileSync(`o-${alg}.spki.der`);
  const prefix = spkiPrefix(d, alg);
  fs.writeFileSync(`n-${alg}.spki.der`, Buffer.concat([prefix, keys.publicKey]));
  execSync(`openssl pkey -pubin -inform DER -in n-${alg}.spki.der -out n-${alg}.pem`);
  fs.writeFileSync(`n-${alg}.sig`, sig);
  fs.writeFileSync('t-msg.bin', msg);
  const nSelf = nobleMod.verify(sig, msg, keys.publicKey);
  let oSelf;
  try { execSync(`openssl pkeyutl -verify -pubin -inkey n-${alg}.pem -rawin -in t-msg.bin -sigfile n-${alg}.sig`, {stdio:'pipe'}); oSelf='accept'; }
  catch(e){ oSelf='reject'; }
  record(`${alg}-interop`, 'interop', `noble sig+pk -> openssl`, {ok: nSelf?'accept':'reject'}, {ok:oSelf});
  // 篡改矩阵 ×3
  const t1 = Buffer.from(sig); t1[0]^=1;
  const t2 = sig.slice(0, sig.length-1);
  const t3 = Buffer.from(sig); t3[t3.length-1]^=1;
  for (const [tid, ts] of [['flip0',t1],['trunc',t2],['flipEnd',t3]]) {
    const nv = (()=>{try{ return nobleMod.verify(ts, msg, keys.publicKey)?'accept':'reject';}catch(e){return {ok:'throw',err:e.message.slice(0,50)};}})();
    fs.writeFileSync('t-sig.bin', ts);
    let ov; try { execSync(`openssl pkeyutl -verify -pubin -inkey n-${alg}.pem -rawin -in t-msg.bin -sigfile t-sig.bin`, {stdio:'pipe'}); ov='accept'; } catch(e){ ov='reject'; }
    record(`${alg}-${tid}`, 'tamper', `${alg} sig ${tid}`, {ok:typeof nv==='object'?nv.ok:nv}, {ok:ov});
  }
}
// SLH-DSA noble: slh_dsa_sha2_128s.sign 签名无 ctx 概念
testAlg('ML-DSA-65', ml_dsa65);
testAlg('ML-DSA-87', ml_dsa87);
testAlg('SLH-DSA-SHA2-128s', slh_dsa_sha2_128s);

// ctx 边界（sign 侧 API 分歧面）
const keys44 = (await import('@noble/post-quantum/ml-dsa.js')).ml_dsa44;
for (const [cid, ctx] of [['ctx-empty',Buffer.alloc(0)],['ctx-255',Buffer.alloc(255,0x41)],['ctx-256',Buffer.alloc(256,0x41)],['ctx-ctrl',Buffer.from([0x00,0x01,0x02])]]) {
  let nres;
  try {
    const keys = keys44.keygen();
    const sig = keys44.sign(msg, keys.secretKey, {context: ctx});
    const ok = keys44.verify(sig, msg, keys.publicKey, {context: ctx});
    nres = {ok: ok?'accept':'reject'};
  } catch(e) { nres = {ok:'throw', err:e.message.slice(0,60)}; }
  record(`ctx-${cid}`, 'ctx', `noble ctx=${ctx.length}B`, nres, {ok:'n/a(noble-internal)'});
}
console.log(JSON.stringify(results, null, 1));
fs.writeFileSync('matrix-v11-results.json', JSON.stringify(results, null, 1));

// PQC mutation fuzzer: 生成+判定+分片执行
// 用法: node fuzz-engine.mjs <batchIdx> <batchSize> <totalCases>
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const [, , bIdx, bSize, total] = process.argv.map(Number);
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
const results = [];

// 固定种子密钥组（确定性，可复现）
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;}}
const rng = mulberry32(20261203);

// base 密钥池
const bases = [];
for (let i=0;i<Math.ceil(total/250);i++) {
  const keys = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('base'+i).digest()));
  const msgLen = [0,1,4,16,64,255,256,1024,4096,65536][i%10];
  const msg = Buffer.alloc(msgLen); if(msgLen) rng.call && msg.fill(0x42);
  const sig = ml_dsa44.sign(msg, keys.secretKey, {extraEntropy: Buffer.from(createHash('sha256').update('rnd-base'+i).digest())});
  bases.push({idx:i, pk:keys.publicKey, sk:keys.secretKey, msg, sig});
}

// 变异算子
function mutate(sig, pk, msg, r) {
  const op = r();
  const s = Buffer.from(sig), m = Buffer.from(msg);
  if (op < 0.45) { // bit flip
    const pos = Math.floor(r()*s.length); s[pos] ^= 1<<(Math.floor(r()*8));
    return {sig:s, msg:m, op:'bitflip@'+pos};
  } else if (op < 0.60) { // byte stomp 极值
    const pos = Math.floor(r()*s.length); s[pos] = r()<0.5?0:0xff;
    return {sig:s, msg:m, op:'stomp@'+pos};
  } else if (op < 0.72) { // truncation
    const cut = 1+Math.floor(r()*120);
    return {sig:s.slice(0, s.length-cut), msg:m, op:'trunc-'+cut};
  } else if (op < 0.80) { // extension
    return {sig:Buffer.concat([s, Buffer.alloc(1+Math.floor(r()*16), r()<0.5?0:0xff)]), msg:m, op:'ext'};
  } else if (op < 0.90) { // msg mutation
    if (!m.length) return {sig:s, msg:m, op:'msg-swap-sig'};
    const pos = Math.floor(r()*m.length); m[pos] ^= 1<<(Math.floor(r()*8));
    return {sig:s, msg:m, op:'msgflip@'+pos};
  } else if (op < 0.95) { // pk mutation
    const p = Buffer.from(pk); const pos = Math.floor(r()*p.length); p[pos] ^= 1<<(Math.floor(r()*8));
    return {sig:s, msg:m, pk:p, op:'pkflip@'+pos};
  } else { // 全零/全FF/合法对照
    const kind = r();
    if (kind < 0.4) return {sig:Buffer.alloc(s.length,0), msg:m, op:'sig-zero'};
    if (kind < 0.8) return {sig:Buffer.alloc(s.length,0xff), msg:m, op:'sig-ff'};
    return {sig:s, msg:m, op:'legal-control'};
  }
}

function nobleV(s, m, p) { try { return ml_dsa44.verify(s, m, p)===true?'accept':'reject'; } catch(e) { return 'throw'; } }
function osslV(s, m, pk) {
  const spki = Buffer.concat([HDR, pk]);
  fs.writeFileSync('f-pub.spki.der', spki);
  try { execSync('openssl pkey -pubin -inform DER -in f-pub.spki.der -out f-pub.pem', {stdio:'pipe'}); } catch(e) { return 'pk-invalid'; }
  fs.writeFileSync('f-sig.bin', s); fs.writeFileSync('f-msg.bin', m);
  try { execSync('./evp-verify f-pub.pem f-sig.bin f-msg.bin', {stdio:'pipe'}); return 'accept'; } catch(e) { return 'reject'; }
}

const start = bIdx*bSize, end = Math.min(start+bSize, total);
for (let c=start; c<end; c++) {
  const base = bases[Math.floor(c/250) % bases.length];
  const r = mulberry32(c*7919+13);
  const mv = mutate(base.sig, base.pk, base.msg, r); const {sig, msg, op} = mv; const pk = mv.pk || base.pk;
  const n = nobleV(sig, msg, pk);
  const o = osslV(sig, msg, pk);
  const diverge = n!==o && !(n==='throw' && o==='reject'); // throw vs reject = API层,单列
  results.push({case:c, base:base.idx, op, noble:n, openssl:o, DIVERGE:diverge, API: (n==='throw'||o==='throw')});
}
fs.writeFileSync(`fuzz-batch-${bIdx}.json`, JSON.stringify(results));
console.log(`batch ${bIdx}: ${results.length} cases, DIVERGE ${results.filter(x=>x.DIVERGE).length}, API-layer ${results.filter(x=>x.API).length}`);

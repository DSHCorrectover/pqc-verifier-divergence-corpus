// v1.2 fuzz 向量导出器：与 fuzz-engine.mjs 完全同种子/同逻辑，导出(spki,sig,msg)供第三实现重放
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
const total = 3000;
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;}}
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
const rng = mulberry32(20261203);
const bases = [];
for (let i=0;i<Math.ceil(total/250);i++) {
  const keys = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('base'+i).digest()));
  const msgLen = [0,1,4,16,64,255,256,1024,4096,65536][i%10];
  const msg = Buffer.alloc(msgLen); if(msgLen) rng.call && msg.fill(0x42);
  const sig = ml_dsa44.sign(msg, keys.secretKey, {extraEntropy: Buffer.from(createHash('sha256').update('rnd-base'+i).digest())});
  bases.push({idx:i, pk:keys.publicKey, sk:keys.secretKey, msg, sig});
}
function mutate(sig, pk, msg, r) {
  const op = r();
  const s = Buffer.from(sig), m = Buffer.from(msg);
  if (op < 0.45) { const pos = Math.floor(r()*s.length); s[pos] ^= 1<<(Math.floor(r()*8)); return {sig:s, msg:m, op:'bitflip@'+pos}; }
  else if (op < 0.60) { const pos = Math.floor(r()*s.length); s[pos] = r()<0.5?0:0xff; return {sig:s, msg:m, op:'stomp@'+pos}; }
  else if (op < 0.72) { const cut = 1+Math.floor(r()*120); return {sig:s.slice(0, s.length-cut), msg:m, op:'trunc-'+cut}; }
  else if (op < 0.80) { return {sig:Buffer.concat([s, Buffer.alloc(1+Math.floor(r()*16), r()<0.5?0:0xff)]), msg:m, op:'ext'}; }
  else if (op < 0.90) { if (!m.length) return {sig:s, msg:m, op:'msg-swap-sig'}; const pos = Math.floor(r()*m.length); m[pos] ^= 1<<(Math.floor(r()*8)); return {sig:s, msg:m, op:'msgflip@'+pos}; }
  else if (op < 0.95) { const p = Buffer.from(pk); const pos = Math.floor(r()*p.length); p[pos] ^= 1<<(Math.floor(r()*8)); return {sig:s, msg:m, pk:p, op:'pkflip@'+pos}; }
  else { const kind = r();
    if (kind < 0.4) return {sig:Buffer.alloc(s.length,0), msg:m, op:'sig-zero'};
    if (kind < 0.8) return {sig:Buffer.alloc(s.length,0xff), msg:m, op:'sig-ff'};
    return {sig:s, msg:m, op:'legal-control'}; }
}
const out = fs.createWriteStream('fuzz-cases-export.ndjson');
for (let c=0; c<total; c++) {
  const base = bases[Math.floor(c/250) % bases.length];
  const r = mulberry32(c*7919+13);
  const mv = mutate(base.sig, base.pk, base.msg, r);
  const {sig, msg, op} = mv; const pk = mv.pk || base.pk;
  const spki = Buffer.concat([HDR, pk]);
  out.write(JSON.stringify({case:c, base:base.idx, op, spki:spki.toString('base64'), sig:Buffer.from(sig).toString('base64'), msg:Buffer.from(msg).toString('base64')})+'\n');
}
out.end(() => console.log('export done: 3000 cases'));

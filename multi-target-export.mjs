// 多靶重放: 同一确定性向量流喂多个实现, 输出统一 JSON 供外部靶(Python/C)对拍
// 用法: node multi-target-export.mjs <N>  → /tmp/mt-cases.json (pk/msg/sig/noble/ossl)
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const N = Number(process.argv[2] || 200);
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;}}
const rng = mulberry32(20261203);
const cases = [];
let baseKeys = null, pkUsed = 0;
for (let i = 0; i < N; i++) {
  if (i % 50 === 0) baseKeys = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('mt-base-'+(i/50|0)).digest()));
  pkUsed = (i / 50 | 0);
  const msgLen = [0,1,4,16,64,255,256,1024][i%8];
  const msg = Buffer.alloc(msgLen); if (msgLen) msg.fill(0x42);
  const sig = ml_dsa44.sign(msg, baseKeys.secretKey, {extraEntropy: Buffer.from(createHash('sha256').update('rnd-'+i).digest())});
  const op = rng();
  const s = Buffer.from(sig), m = Buffer.from(msg);
  let tag;
  if (op < 0.4) { const p=Math.floor(rng()*s.length); s[p]^=1<<(Math.floor(rng()*8)); tag='bitflip@'+p; }
  else if (op < 0.55) { const p=Math.floor(rng()*s.length); s[p]=rng()<0.5?0:0xff; tag='stomp@'+p; }
  else if (op < 0.65) { const c=1+Math.floor(rng()*120); tag='trunc-'+c; cases.push({i, pkIdx:pkUsed, op:tag, msg:m.toString('hex'), sig:s.slice(0,s.length-c).toString('hex'), legal:false}); continue; }
  else if (op < 0.72) { tag='ext'; cases.push({i, pkIdx:pkUsed, op:tag, msg:m.toString('hex'), sig:Buffer.concat([s,Buffer.alloc(1+Math.floor(rng()*16),0xff)]).toString('hex'), legal:false}); continue; }
  else if (op < 0.82) { if(!m.length){tag='msg-swap';} else { const p=Math.floor(rng()*m.length); m[p]^=1<<(Math.floor(rng()*8)); tag='msgflip@'+p; } }
  else if (op < 0.90) { const p=Buffer.from(baseKeys.publicKey); const pp=Math.floor(rng()*p.length); p[pp]^=1<<(Math.floor(rng()*8)); cases.push({i, pkIdx:-1, op:'pkflip@'+pp, pk:p.toString('hex'), msg:m.toString('hex'), sig:s.toString('hex'), legal:false}); continue; }
  else { const k=rng(); if (k<0.33){tag='sig-zero'; s.fill(0);} else if (k<0.66){tag='sig-ff'; s.fill(0xff);} else {tag='legal-control';} }
  const nb = (()=>{try{return ml_dsa44.verify(s,m,baseKeys.publicKey)===true?'accept':'reject';}catch(e){return 'throw';}})();
  fs.writeFileSync('mt-pub.spki.der', Buffer.concat([HDR, baseKeys.publicKey]));
  fs.writeFileSync('mt.sig', s); fs.writeFileSync('mt.msg', m);
  let os;
  try { execSync('openssl pkey -pubin -inform DER -in mt-pub.spki.der -out mt-pub.pem',{stdio:'pipe'}); execSync('./evp-verify mt-pub.pem mt.sig mt.msg',{stdio:'pipe'}); os='accept'; } catch(e) { os = (e.status===undefined && e.message?.includes('pkey')) ? 'pk-invalid' : 'reject'; }
  cases.push({i, pkIdx:pkUsed, op:tag, msg:m.toString('hex'), sig:s.toString('hex'), noble:nb, openssl:os});
}
// 公钥表
const pks = [];
for (let b = 0; b < Math.ceil(N/50); b++) {
  const k = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('mt-base-'+b).digest()));
  pks.push({pkIdx:b, pk:Buffer.from(k.publicKey).toString('hex')});
}
fs.writeFileSync('/tmp/mt-cases.json', JSON.stringify({alg:'ML-DSA-44', seed:'20261203', N, pks, cases}));
console.log('exported', cases.length, 'cases,', pks.length, 'keys');
const div = cases.filter(c=>c.noble && c.openssl && c.noble!==c.openssl);
console.log('noble-vs-openssl DIVERGE:', div.length);

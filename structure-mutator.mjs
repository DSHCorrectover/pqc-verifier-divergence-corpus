// v0.3: SPKI/PKCS#8 ASN.1 结构畸变矩阵 + 长度篡改（X.509 解析健壮性, fail-closed 判定）
// noble 无 DER 解析层 → 本矩阵测 openssl 单侧: 必须 reject 且不 crash（fail-closed）
import { execSync } from 'node:child_process';
import fs from 'node:fs';
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;}}
execSync('openssl genpkey -algorithm ML-DSA-44 -out s-priv.pem && openssl pkey -in s-priv.pem -pubout -outform DER -out s-pub.der', {shell:'/bin/bash', stdio:'pipe'});
const base = fs.readFileSync('s-pub.der');
const results = [];
function osslParse(der, label) {
  fs.writeFileSync('s-mut.der', der);
  try {
    execSync('openssl pkey -pubin -inform DER -in s-mut.der -out s-mut.pem', {stdio:'pipe'});
    return {parse:'accept'};
  } catch(e) {
    const err = (e.stderr||'').toString();
    if (/ EGK|double free|assert|AddressSanitizer|SEGV/i.test(err)) return {parse:'CRASH', err:err.slice(0,80)};
    return {parse:'reject', err:err.split('\n')[0].slice(0,60)};
  }
}
const r = mulberry32(20261203);
const ops = [];
for (let i=0;i<250;i++) ops.push(['bitflip', Math.floor(r()*base.length), Math.floor(r()*8)]);
for (let i=0;i<80;i++) ops.push(['lenfield', Math.floor(r()*4), Math.floor(r()*256)]);  // 前4字节(SEQ/长度)
for (let i=0;i<60;i++) ops.push(['unused-bits', 0, 0]);  // BIT STRING unused-bits 位置
for (let i=0;i<60;i++) ops.push(['truncate', Math.floor(r()*base.length), 0]);
for (const [op, a, b] of ops) {
  const d = Buffer.from(base);
  let desc;
  if (op==='bitflip') { d[a]^=1<<b; desc=`bitflip@${a}<<${b}`; }
  else if (op==='lenfield') { d[a]=b; desc=`lenfield[${a}]=${b}`; }
  else if (op==='unused-bits') { const idx = d.findIndex((v,i)=>v===0x03&&d[i+1]===0x82); if(idx>=0){d[idx+2]=a%256;} desc='unusedbits-mut'; }
  else { const cut = a; const dd = d.slice(0, d.length-cut); fs.writeFileSync('s-mut.der', dd);
    let res; try { execSync('openssl pkey -pubin -inform DER -in s-mut.der -out s-mut.pem', {stdio:'pipe'}); res={parse:'accept'}; }
    catch(e) { res={parse:'reject'}; }
    results.push({op:'truncate-'+cut, ...res}); continue; }
  const res = osslParse(d, desc);
  results.push({op:desc, ...res});
}
const acc = results.filter(x=>x.parse==='accept').length;
const crash = results.filter(x=>x.parse==='CRASH').length;
const rej = results.filter(x=>x.parse==='reject').length;
console.log(JSON.stringify({total: results.length, accept: acc, reject: rej, CRASH: crash}));
// accept 的畸形结构若真被解析=可利用面; CRASH=内存安全候选
fs.writeFileSync('structure-mut-results.json', JSON.stringify(results, null, 1));

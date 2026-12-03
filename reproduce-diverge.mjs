import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
function mulberry32(a){return function(){a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;}}

// Case A: 空消息签名（base 0, case 12 无变异路径）
const keys0 = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('base0').digest()));
const emptyMsg = Buffer.alloc(0);
const sig0 = ml_dsa44.sign(emptyMsg, keys0.secretKey);
fs.writeFileSync('A-empty.sig', sig0); fs.writeFileSync('A-empty.msg', emptyMsg);
fs.writeFileSync('A-pub.spki.der', Buffer.concat([HDR, keys0.publicKey]));
execSync('openssl pkey -pubin -inform DER -in A-pub.spki.der -out A-pub.pem', {stdio:'pipe'});
let oA; try { execSync('openssl pkeyutl -verify -pubin -inkey A-pub.pem -rawin -in A-empty.msg -sigfile A-empty.sig', {stdio:'pipe'}); oA='accept'; } catch(e){ oA='reject'; }
console.log('CASE-A empty-msg interop: noble=accept openssl='+oA);

// Case B: stomp@772 精确复现（case 51）
const keys5 = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('base5').digest()));
const msg5 = Buffer.alloc(64); msg5.fill(0x42);
const sig5 = ml_dsa44.sign(msg5, keys5.secretKey);
const r51 = mulberry32(51*7919+13);
// 重放 mutate 到 op 0.60-0.72 分支: 需要复刻 fuzzer 的 rng 调用序列——直接用 batch 里存的 case 定义手动 stomp
// fuzzer: stomp pos = floor(r()*len), val = r()<0.5?0:0xff —— rng 状态难复刻，改用 batch 记录反推: 扫描两个候选值
let found = [];
for (const val of [0x00, 0xff]) {
  for (const pos of [772]) {
    const s = Buffer.from(sig5); s[pos] = val;
    const n = (()=>{try{return ml_dsa44.verify(s,msg5,keys5.publicKey)?'accept':'reject';}catch(e){return 'throw';}})();
    fs.writeFileSync('B.sig', s); fs.writeFileSync('B.msg', msg5);
    fs.writeFileSync('B-pub.spki.der', Buffer.concat([HDR, keys5.publicKey]));
    execSync('openssl pkey -pubin -inform DER -in B-pub.spki.der -out B-pub.pem', {stdio:'pipe'});
    let o; try { execSync('openssl pkeyutl -verify -pubin -inkey B-pub.pem -rawin -in B.msg -sigfile B.sig', {stdio:'pipe'}); o='accept'; } catch(e){ o='reject'; }
    found.push({pos, val, noble:n, openssl:o});
  }
}
console.log('CASE-B stomp@772:', JSON.stringify(found));

// census 语料签名矩阵: verdict feed 快照的 103 条真实判定作为 ML-DSA 签名语料
// 双实现对碰: noble sign -> openssl EVP verify (正向), 篡改 -> 全拒
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const feed = JSON.parse(fs.readFileSync('census-snapshot.json','utf8'));
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
const keys = ml_dsa44.keygen(Buffer.from(createHash('sha256').update('census-corpus-key-v1').digest()));
const sk = keys.secretKey, pk = keys.publicKey;
fs.writeFileSync('census-pub.spki.der', Buffer.concat([HDR, pk]));
execSync('openssl pkey -pubin -inform DER -in census-pub.spki.der -out census-pub.pem', {stdio:'pipe'});

const rows = [];
let accepted = 0, tamperCaught = 0;
feed.entries.forEach((e, i) => {
  const msg = Buffer.from(JSON.stringify(e), 'utf8');  // 每条真实判定=独立消息
  const rnd = Buffer.from(createHash('sha256').update('census-rnd-'+i).digest());
  const sig = ml_dsa44.sign(msg, sk, {extraEntropy: rnd});
  // openssl EVP 正向验证
  fs.writeFileSync('c.msg', msg); fs.writeFileSync('c.sig', sig);
  let o; try { execSync('./evp-verify census-pub.pem c.sig c.msg', {stdio:'pipe'}); o='accept'; } catch(e) { o='reject'; }
  const n = ml_dsa44.verify(sig, msg, pk) ? 'accept' : 'reject';
  if (o==='accept' && n==='accept') accepted++;
  // 篡改: msg 尾字节翻转
  const tm = Buffer.from(msg); tm[tm.length-1] ^= 1;
  fs.writeFileSync('c.msg', tm);
  let to; try { execSync('./evp-verify census-pub.pem c.sig c.msg', {stdio:'pipe'}); to='accept'; } catch(e) { to='reject'; }
  if (to==='reject') tamperCaught++;
  rows.push({i, target: e.target, verdict: e.verdict, msglen: msg.length, noble: n, openssl: o, tamper_openssl: to});
});
console.log(JSON.stringify({
  corpus_batch: feed.batch_id, entries: feed.entries.length,
  dual_accept: accepted, tamper_caught: tamperCaught,
  DIVERGE: rows.filter(r=>r.noble!==r.openssl).length
}));
fs.writeFileSync('census-signing-results.json', JSON.stringify({rows, batch_id: feed.batch_id, updated_at: feed.updated_at}, null, 1));
// 签名包哈希锁: 每条 (msg|sig) 的 SHA256
const lock = rows.map(r => {
  const e = feed.entries[r.i];
  const msg = Buffer.from(JSON.stringify(e));
  const rnd = Buffer.from(createHash('sha256').update('census-rnd-'+r.i).digest());
  const sig = ml_dsa44.sign(msg, sk, {extraEntropy: rnd});
  return createHash('sha256').update(Buffer.concat([msg, sig])).digest('hex') + '  entry-' + String(r.i).padStart(3,'0');
}).join('\n') + '\n';
fs.writeFileSync('census-signing/CENSUS-SIGN.sha256', lock, {recursive:true});
console.log('CENSUS-SIGN lock written,', lock.split('\n').length-1, 'entries');

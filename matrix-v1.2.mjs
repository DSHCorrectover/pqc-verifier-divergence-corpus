// v1.2: 第三实现(Python cryptography 51)接入跨实现对拍
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
const msg = Buffer.from('hello-ccs-receipt-vector');
fs.writeFileSync('t-msg.bin', msg);
const results = [];
const PKLEN = {'ML-DSA-44':1312,'ML-DSA-65':1952,'ML-DSA-87':2592,'SLH-DSA-SHA2-128s':32};
function spkiPrefix(d, alg){ return d.slice(0, d.length - PKLEN[alg]); }
function osslVerify(pkPem, sigFile){
  try { execSync(`openssl pkeyutl -verify -pubin -inkey ${pkPem} -rawin -in t-msg.bin -sigfile ${sigFile}`, {stdio:'pipe'}); return 'accept'; }
  catch(e){ return 'reject'; }
}
for (const [alg, mod] of [['ML-DSA-44',ml_dsa44],['ML-DSA-65',ml_dsa65],['ML-DSA-87',ml_dsa87],['SLH-DSA-SHA2-128s',slh_dsa_sha2_128s]]) {
  const keys = mod.keygen();
  const sig = mod.sign(msg, keys.secretKey);
  const spki = fs.readFileSync(`o-${alg}.spki.der`);
  const full = Buffer.concat([spkiPrefix(spki, alg), keys.publicKey]);
  fs.writeFileSync(`v12-${alg}.spki.der`, full);
  execSync(`openssl pkey -pubin -inform DER -in v12-${alg}.spki.der -out v12-${alg}.pem`);
  fs.writeFileSync(`v12-${alg}.sig`, Buffer.from(sig));
  const ossl = osslVerify(`v12-${alg}.pem`, `v12-${alg}.sig`);
  // python cryptography 侧
  let py;
  try {
    const pyCase = JSON.stringify({spki: full.toString('base64'), sig: Buffer.from(sig).toString("base64"), msg: msg.toString('base64')});
    fs.writeFileSync(`v12-${alg}.case.json`, pyCase);
    const out = execSync(`python3 verify-v12.py v12-${alg}.case.json`, {stdio:'pipe', encoding:'utf8'});
    py = out.trim();
  } catch(e){ py = 'throw'; }
  const nobleSelf = mod.verify(sig, msg, keys.publicKey) ? 'accept' : 'reject';
  results.push({id:`${alg}-interop3`, noble:nobleSelf, openssl:ossl, python:py,
    DIVERGE: !(nobleSelf===ossl && ossl===py)});
  // 篡改×3 三实现对拍
  const tam = { flip0: (()=>{const t=Buffer.from(sig); t[0]^=1; return t;})(),
    trunc: sig.slice(0, sig.length-1),
    flipEnd: (()=>{const t=Buffer.from(sig); t[t.length-1]^=1; return t;})() };
  for (const [tid, ts] of Object.entries(tam)) {
    fs.writeFileSync('t-sig.bin', ts);
    const ov = osslVerify(`v12-${alg}.pem`, 't-sig.bin');
    const nv = (()=>{try{ return mod.verify(ts, msg, keys.publicKey)?'accept':'reject';}catch(e){return 'throw';}})();
    const pyCase = JSON.stringify({spki: full.toString('base64'), sig: Buffer.from(ts).toString("base64"), msg: msg.toString('base64')});
    fs.writeFileSync('t-case.json', pyCase);
    let pyv; try { pyv = execSync(`python3 verify-v12.py t-case.json`, {stdio:'pipe', encoding:'utf8'}).trim(); } catch(e){ pyv='throw'; }
    results.push({id:`${alg}-${tid}-3way`, noble:nv, openssl:ov, python:pyv, DIVERGE: !(nv===ov && ov===pyv)});
  }
}
console.log(JSON.stringify(results, null, 1));
fs.writeFileSync('matrix-v12-results.json', JSON.stringify(results, null, 1));

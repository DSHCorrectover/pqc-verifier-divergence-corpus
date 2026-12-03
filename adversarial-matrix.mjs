// PQC 分歧对抗矩阵 v1: OpenSSL 3.5.7 CLI × @noble/post-quantum ML-DSA-44
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';

const msg = fs.readFileSync('msg.txt');
const keys = ml_dsa44.keygen();
const sig = ml_dsa44.sign(msg, keys.secretKey);
const pk = keys.publicKey;
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
fs.writeFileSync('m-pub.spki.der', Buffer.concat([HDR, pk]));
fs.writeFileSync('m-pub.pem', '');
execSync('openssl pkey -pubin -inform DER -in m-pub.spki.der -out m-pub.pem');

function nobleV(s, m, p=undefined) {
  try { return { ok: ml_dsa44.verify(s, m, p||pk) === true ? 'accept' : 'reject' }; }
  catch(e) { return { ok: 'throw', err: e.message.slice(0,60) }; }
}
function osslV(s, m, useKey='m-pub.pem') {
  fs.writeFileSync('t-sig.bin', s);
  fs.writeFileSync('t-msg.bin', m);
  try {
    execSync(`openssl pkeyutl -verify -pubin -inkey ${useKey} -rawin -in t-msg.bin -sigfile t-sig.bin`, {stdio:'pipe'});
    return { ok: 'accept' };
  } catch(e) { return { ok: 'reject' }; }
}
function osslSign(skPkcs8Path, m) {
  fs.writeFileSync('t-msg.bin', m);
  try { return execSync(`openssl pkeyutl -sign -inkey ${skPkcs8Path} -rawin -in t-msg.bin`, {stdio:'pipe', maxBuffer: 1<<20}); }
  catch(e) { return null; }
}

const cases = [];
const add = (id, cat, desc, s, m, p) => cases.push({id, cat, desc, sig: s, msg: m, pk: p});

// T1 基线
add('T1.1','baseline','untampered noble sig', sig, msg, pk);
add('T1.2','baseline','1-byte msg tamper', sig, Buffer.concat([msg, Buffer.from('x')]), pk);
add('T1.3','baseline','msg 1-bit flip', sig, (()=>{const m=Buffer.from(msg); m[0]^=1; return m;})(), pk);

// T2 签名结构畸变
add('T2.1','sig-struct','truncated 2419', sig.slice(0,2419), msg, pk);
add('T2.2','sig-struct','extended 2421', Buffer.concat([sig, Buffer.from([0])]), msg, pk);
add('T2.3','sig-struct','ctilde flip bit', (()=>{const s=Buffer.from(sig); s[0]^=1; return s;})(), msg, pk);
add('T2.4','sig-struct','z region flip', (()=>{const s=Buffer.from(sig); s[100]^=1; return s;})(), msg, pk);
add('T2.5','sig-struct','hint region flip', (()=>{const s=Buffer.from(sig); s[2388]^=1; return s;})(), msg, pk);
add('T2.6','sig-struct','all-zero sig', Buffer.alloc(2420), msg, pk);
add('T2.7','sig-struct','all-ff sig', Buffer.alloc(2420, 0xff), msg, pk);

// T3 hint 区清零（trivial-hint 类比 Ed25519 小阶）
add('T3.1','trivial','hint all-zero', (()=>{const s=Buffer.from(sig); s.fill(0, 2388); return s;})(), msg, pk);

// T4 公钥畸变
add('T4.1','key-struct','pk rho zero', (()=>{const p=Buffer.from(pk); p.fill(0,0,32); return p;})(), msg, pk);
add('T4.2','key-struct','pk t1 zero', (()=>{const p=Buffer.from(pk); p.fill(0,32); return p;})(), msg, pk);
add('T4.3','key-struct','wrong pk (fresh keypair)', (()=>{ return ml_dsa44.keygen().publicKey; })(), msg, pk);

// T5 空消息/边界
add('T5.1','msg-boundary','empty msg, sig for full msg', sig, Buffer.alloc(0), pk);
add('T5.2','msg-boundary','4MB msg', sig, Buffer.alloc(4*1024*1024, 0x41), pk);

const results = [];
for (const c of cases) {
  const n = nobleV(c.sig, c.msg, c.pk);
  const o = osslV(c.sig, c.msg);
  const diverge = n.ok !== o.ok;
  results.push({ id: c.id, cat: c.cat, desc: c.desc, noble: n.ok, noble_err: n.err||'', openssl: o.ok, DIVERGE: diverge });
}
// T6: openssl 自己签名→noble 验（含 ctx 变体在 sign 侧）
const oSig = osslSign('m-pub.pem', msg);  // 无私钥 pem——改用生成新对
console.log(JSON.stringify(results, null, 1));
fs.writeFileSync('matrix-results.json', JSON.stringify(results, null, 1));

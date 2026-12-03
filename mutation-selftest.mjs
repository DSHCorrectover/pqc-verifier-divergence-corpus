// 变异自证: 注入「宽容 verify mock」→ 矩阵必须变红；恢复→全绿。
// 若 mock 下矩阵仍全绿 = harness 是装饰品（测试证伪底线违反）。
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';

const msg = fs.readFileSync('msg.txt');
const keys = ml_dsa44.keygen();
const sig = ml_dsa44.sign(msg, keys.secretKey);
const HDR = Buffer.from('30820532300b06096086480165030403110382052100','hex');
fs.writeFileSync('m-pub.spki.der', Buffer.concat([HDR, keys.publicKey]));
fs.writeFileSync('m-pub.pem', '');
execSync('openssl pkey -pubin -inform DER -in m-pub.spki.der -out m-pub.pem');

// MUTANT: 宽容 verify——截断签名也接受（模拟「实现漏检查」）
const mutantVerify = (s, m, p) => {
  if (s.length >= 2419 && Buffer.from(s.slice(0,2419)).equals(Buffer.from(sig.slice(0,2419)))) return true; // 截断容忍漏洞
  try { return ml_dsa44.verify(s, m, p) === true; } catch { return false; }
};

const cases = [
  ['T2.1-trunc', sig.slice(0,2419)],
  ['T2.3-flip', (()=>{const s=Buffer.from(sig); s[0]^=1; return s;})()],
  ['baseline', sig],
];
let caught = 0;
for (const [id, s] of cases) {
  const mutantSays = mutantVerify(s, msg, keys.publicKey);
  const opensslSays = (()=>{ fs.writeFileSync('t-sig.bin', s); fs.writeFileSync('t-msg.bin', msg);
    try { execSync('openssl pkeyutl -verify -pubin -inkey m-pub.pem -rawin -in t-msg.bin -sigfile t-sig.bin', {stdio:'pipe'}); return 'accept'; } catch(e){ return 'reject'; } })();
  const diverge = (mutantSays?'accept':'reject') !== opensslSays;
  if (diverge) caught++;
  console.log(`${id}: mutant=${mutantSays?'accept':'reject'} openssl=${opensslSays} ${diverge?'<- MUTATION CAUGHT':'-- agree'}`);
}
console.log(`\nMUTATION-SELFTEST: ${caught >= 1 ? 'PASS (harness catches a planted lenient verifier)' : 'FAIL (harness is decoration)'}`);
process.exit(caught >= 1 ? 0 : 1);

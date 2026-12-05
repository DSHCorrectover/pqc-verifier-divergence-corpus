// Idempotent replay (2026-12-05): @noble/post-quantum ml_dsa44 malformed-secret-key probes
// Recorded state: 7/10 probe bytes ACCEPT (rho/tr/t0 regions unchecked), 3/10 REJECT (s1/s2 ETA checked).
// Full-chain anchor: sk[2048]=0xFF (t0 region) -> sign OK -> signature verifies against ORIGINAL pk = true.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import assert from 'node:assert';
const seed = new Uint8Array(32).fill(7);
const { secretKey, publicKey } = ml_dsa44.keygen(seed);
const msg = new TextEncoder().encode("correctover pqc baseline");
let acc = 0;
for (let k = 0; k < 2560; k += 256) {
  const sk2 = Uint8Array.from(secretKey); sk2[k] = 0xFF;
  try { ml_dsa44.sign(msg, sk2); acc++; } catch {}
}
console.log('accept=' + acc + '/10');
assert.equal(acc, 7, 'recorded accept-count drift — investigate noble version change');
const skBad = Uint8Array.from(secretKey); skBad[2048] = 0xFF;
const sigBad = ml_dsa44.sign(msg, skBad);
assert.equal(ml_dsa44.verify(sigBad, msg, publicKey), true, 't0-malformed chain anchor drift');
console.log('t0-malformed chain anchor: signature from out-of-range-t0 key verifies vs original pk = true (recorded state matches)');

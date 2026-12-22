// Correctness tests for the from-scratch primitives, cross-checked against Node's Web Crypto.
// Usage: node tools/test-core.mjs
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'assets', 'js');
globalThis.self = globalThis;
for (const f of ['core/util.js', 'core/sha256.js', 'core/aes.js', 'core/modes.js', 'core/bigint.js', 'core/rsa.js', 'core/ecc.js', 'core/substitution.js', 'data/english-ngrams.js']) {
  const p = path.join(root, f);
  if (fs.existsSync(p)) vm.runInThisContext(fs.readFileSync(p, 'utf8'), { filename: f });
}
const CL = globalThis.CL, U = CL.util, subtle = globalThis.crypto.subtle;
let pass = 0, fail = 0;
function check(name, cond, extra = '') { if (cond) pass++; else { fail++; console.log('FAIL', name, extra); } }
const hex = U.toHex, unhex = U.fromHex;

// --- SHA-256 / HMAC ---
check('sha256 abc', hex(CL.sha256(U.utf8('abc'))) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('sha256 empty', hex(CL.sha256(new Uint8Array(0))) === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
for (const n of [55, 56, 63, 64, 65, 1000, 100003]) {
  const d = U.randomBytes(n);
  const ref = new Uint8Array(await subtle.digest('SHA-256', d));
  check('sha256 len ' + n, hex(CL.sha256(d)) === hex(ref));
  const key = U.randomBytes(n % 3 ? 32 : 100);
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  check('hmac len ' + n, hex(CL.hmac(key, d)) === hex(new Uint8Array(await subtle.sign('HMAC', k, d))));
}

// --- AES FIPS-197 Appendix C ---
const pt = unhex('00112233445566778899aabbccddeeff');
const vec = [
  ['000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'],
  ['000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'],
  ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '8ea2b7ca516745bfeafc49904b496089']];
for (const [k, c] of vec) {
  const a = new CL.AES(unhex(k)), out = new Uint8Array(16), back = new Uint8Array(16);
  a.encryptBlock(pt, 0, out, 0); a.decryptBlock(out, 0, back, 0);
  check('aes enc ' + k.length * 4, hex(out) === c, hex(out));
  check('aes dec ' + k.length * 4, hex(back) === hex(pt));
  check('aes trace ' + k.length * 4, hex(CL.aesTrace(unhex(k), pt).output) === c);
}

// --- Modes vs Web Crypto ---
for (const n of [0, 1, 15, 16, 17, 100, 4096 + 7]) {
  const key = U.randomBytes(16), iv = U.randomBytes(16), nonce = U.randomBytes(12), data = U.randomBytes(n);
  const aes = new CL.AES(key);
  const kc = await subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt']);
  const kt = await subtle.importKey('raw', key, 'AES-CTR', false, ['encrypt']);
  const kg = await subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  const cbc = CL.modes.cbcEncrypt(aes, iv, data);
  check('cbc ' + n, hex(cbc) === hex(new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, kc, data))));
  check('cbc rt ' + n, hex(CL.modes.cbcDecrypt(aes, iv, cbc)) === hex(data));
  const ctr = CL.modes.ctrXor(aes, iv, data);
  check('ctr ' + n, hex(ctr) === hex(new Uint8Array(await subtle.encrypt({ name: 'AES-CTR', counter: iv, length: 128 }, kt, data))));
  const aad = U.randomBytes(n % 40);
  const g = CL.modes.gcmEncrypt(aes, nonce, data, aad);
  const ref = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, kg, data));
  check('gcm ' + n, hex(U.concat(g.ct, g.tag)) === hex(ref));
  check('gcm rt ' + n, hex(CL.modes.gcmDecrypt(aes, nonce, g.ct, g.tag, aad)) === hex(data));
  check('cfb rt ' + n, hex(CL.modes.cfbDecrypt(aes, iv, CL.modes.cfbEncrypt(aes, iv, data))) === hex(data));
  check('ofb rt ' + n, hex(CL.modes.ofbXor(aes, iv, CL.modes.ofbXor(aes, iv, data))) === hex(data));
  check('ecb rt ' + n, hex(CL.modes.ecbDecrypt(aes, CL.modes.ecbEncrypt(aes, data))) === hex(data));
  const ctx = CL.modes.newContext(key);
  for (const [name, s] of Object.entries(CL.modes.schemes)) {
    const m = s.encrypt(ctx, data);
    const r = s.decrypt(ctx, m);
    check('scheme rt ' + name + ' ' + n, r.ok && hex(r.pt) === hex(data), JSON.stringify(r.error));
    if (s.auth && n > 0) {
      const t = { ...m, ct: Uint8Array.from(m.ct) }; t.ct[0] ^= 1;
      check('scheme tamper ' + name, !s.decrypt(ctx, t).ok);
    }
  }
}
// SP 800-38A F.5.1 CTR-AES128 and F.3.13 CFB128 known-answer
{
  const aes = new CL.AES(unhex('2b7e151628aed2a6abf7158809cf4f3c'));
  const p = unhex('6bc1bee22e409f96e93d7e117393172a');
  check('ctr kat', hex(CL.modes.ctrXor(aes, unhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), p)) === '874d6191b620e3261bef6864990db6ce');
  check('cfb kat', hex(CL.modes.cfbEncrypt(aes, unhex('000102030405060708090a0b0c0d0e0f'), p)) === '3b3fd92eb72dad20333449f8e83cfb4a');
  check('ofb kat', hex(CL.modes.ofbXor(aes, unhex('000102030405060708090a0b0c0d0e0f'), p)) === '3b3fd92eb72dad20333449f8e83cfb4a');
}

if (CL.bn) await import('./test-pk.mjs').then(m => m.run(CL, check));
if (CL.subst) await import('./test-subst.mjs').then(m => m.run(CL, check)).catch(e => { if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e; });

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

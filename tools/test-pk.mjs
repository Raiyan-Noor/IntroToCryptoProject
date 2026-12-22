// Public-key tests: curve parameters, RSA/ECC round trips and interoperability with Web Crypto.
export async function run(CL, check) {
  const U = CL.util, B = CL.bn, subtle = globalThis.crypto.subtle;
  const hex = U.toHex;
  const T = (label, fn) => { const t0 = performance.now(); const r = fn(); console.log(`  ${label}: ${(performance.now() - t0).toFixed(1)} ms`); return r; };

  // Curve sanity: G on curve, (n−1)·G + G = ∞, n prime.
  for (const name of CL.ecc.names) {
    const c = CL.ecc.curve(name);
    check(name + ' G on curve', c.isOnCurve(c.G));
    check(name + ' order', c.add(c.mul(c.n - 1n, c.G), c.G) === null);
    check(name + ' n prime', B.isProbablePrime(c.n, 20));
    const k = c.generateKey();
    check(name + ' Q on curve', c.isOnCurve(k.Q));
    const msg = U.randomBytes(c.blockCapacity() * 2 + 5);
    check(name + ' elgamal rt', hex(c.decryptLong(k.d, c.encryptLong(k.Q, msg))) === hex(msg));
    check(name + ' ecies rt', hex(c.eciesDecrypt(k.d, c.eciesEncrypt(k.Q, msg))) === hex(msg));
    const sig = c.sign(k.d, msg);
    check(name + ' ecdsa', c.verify(k.Q, msg, sig) && !c.verify(k.Q, U.utf8('other'), sig));
    T(name + ' scalar mult', () => c.mul(B.randomBelow(c.n), c.G));

    if (['P-256', 'P-384', 'P-521'].includes(name)) {
      // ECDH interop: our scalar × their public == their scalar × our public (Web Crypto)
      const theirs = await subtle.generateKey({ name: 'ECDH', namedCurve: name }, true, ['deriveBits']);
      const tj = await subtle.exportKey('jwk', theirs.publicKey);
      const Qt = { x: B.fromBytes(b64u(tj.x)), y: B.fromBytes(b64u(tj.y)) };
      const ours = await subtle.importKey('jwk', { ...c.toJwk(k, false), key_ops: [] }, { name: 'ECDH', namedCurve: name }, true, []);
      const ref = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: ours }, theirs.privateKey, c.fieldBytes * 8));
      check(name + ' ecdh interop', hex(c.ecdh(k.d, Qt)) === hex(ref));
      // ECDSA interop both directions
      const pub = await subtle.importKey('jwk', { ...c.toJwk(k, false), key_ops: ['verify'] }, { name: 'ECDSA', namedCurve: name }, true, ['verify']);
      check(name + ' ecdsa → webcrypto', await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, c.sigBytes(sig), msg));
      const priv = await subtle.importKey('jwk', { ...c.toJwk(k, true), key_ops: ['sign'] }, { name: 'ECDSA', namedCurve: name }, true, ['sign']);
      const ws = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, msg));
      const L = c.orderBytes;
      check(name + ' webcrypto → ecdsa', c.verify(k.Q, msg, { r: B.fromBytes(ws.subarray(0, L)), s: B.fromBytes(ws.subarray(L)) }));
    }
  }

  // Curve with p ≡ 1 (mod 4) exercises Tonelli–Shanks.
  { const c = CL.ecc.curve('P-224'); const Q = c.liftX(c.G.x); check('tonelli', Q && (Q.y === c.G.y || Q.y === c.p - c.G.y)); }

  for (const bits of [1024, 2048, 3072]) {
    const key = T(`RSA-${bits} keygen`, () => CL.rsa.generateKey(bits));
    console.log('   stats', JSON.stringify(key.stats));
    check('rsa bits ' + bits, B.bitLength(key.n) === bits);
    const m = U.randomBytes(CL.rsa.maxOaep(key));
    const c = CL.rsa.oaepEncrypt(key, m);
    check('rsa oaep rt ' + bits, hex(T(`RSA-${bits} decrypt (CRT)`, () => CL.rsa.oaepDecrypt(key, c))) === hex(m));
    T(`RSA-${bits} decrypt (no CRT)`, () => CL.rsa.oaepDecrypt(key, c, true));
    const jwkPriv = CL.rsa.toJwk(key, true), jwkPub = CL.rsa.toJwk(key, false);
    const wPriv = await subtle.importKey('jwk', { ...jwkPriv, alg: 'RSA-OAEP-256' }, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    const wPub = await subtle.importKey('jwk', { ...jwkPub, alg: 'RSA-OAEP-256' }, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    check('rsa oaep → webcrypto ' + bits, hex(new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, wPriv, c))) === hex(m));
    const wc = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, wPub, m));
    check('webcrypto → rsa oaep ' + bits, hex(CL.rsa.oaepDecrypt(key, wc)) === hex(m));
    const sig = CL.rsa.sign(key, m);
    const vPub = await subtle.importKey('jwk', { ...jwkPub, alg: 'RS256' }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    check('rsa sig → webcrypto ' + bits, await subtle.verify('RSASSA-PKCS1-v1_5', vPub, sig, m));
    check('rsa verify ' + bits, CL.rsa.verify(key, m, sig) && !CL.rsa.verify(key, U.utf8('x'), sig));
    const long = U.randomBytes(1000);
    check('rsa long rt ' + bits, hex(CL.rsa.decryptLong(key, CL.rsa.encryptLong(key, long))) === hex(long));
    check('rsa hybrid rt ' + bits, hex(CL.rsa.hybridDecrypt(key, CL.rsa.hybridEncrypt(key, long))) === hex(long));
  }
}

function b64u(s) {
  return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
}

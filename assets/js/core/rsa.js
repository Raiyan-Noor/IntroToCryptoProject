/* RSA from scratch: key generation, OAEP (SHA-256/MGF1) encryption, CRT decryption,
 * PKCS#1 v1.5 signatures, and an RSA-OAEP + AES-CTR + HMAC hybrid for long messages.
 * Only CL.bn (own BigInt arithmetic), CL.sha256/CL.hmac and CL.AES (own) are used. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var U = CL.util, B = CL.bn;
  var HLEN = 32;

  function generateKey(bits, opt) {
    opt = opt || {};
    var e = 65537n, stats = { candidates: 0, sieved: 0, mrTests: 0 };
    var t0 = U.now();
    var coprimeE = function (c) { return B.gcd(e, c - 1n) === 1n; };
    for (;;) {
      var p = B.randomPrime(bits >> 1, { stats: stats, filter: coprimeE });
      var q = B.randomPrime(bits - (bits >> 1), { stats: stats, filter: coprimeE });
      if (p === q) continue;
      if (p < q) { var t = p; p = q; q = t; }
      var n = p * q;
      if (B.bitLength(n) !== bits) continue;
      var p1 = p - 1n, q1 = q - 1n;
      var lambda = p1 / B.gcd(p1, q1) * q1;                // Carmichael λ(n) = lcm(p−1, q−1)
      var d = B.modInv(e, lambda);
      return {
        bits: bits, k: Math.ceil(bits / 8), n: n, e: e, d: d, p: p, q: q,
        dp: d % p1, dq: d % q1, qinv: B.modInv(q, p),
        stats: stats, genMs: U.now() - t0
      };
    }
  }

  // RSAEP / RSADP primitives
  function encryptInt(key, m) { return B.modPow(m, key.e, key.n); }
  function decryptIntCRT(key, c) {                        // Garner / CRT: two half-size exponentiations
    var m1 = B.modPow(c % key.p, key.dp, key.p);
    var m2 = B.modPow(c % key.q, key.dq, key.q);
    var h = B.mod(key.qinv * (m1 - m2), key.p);
    return m2 + h * key.q;
  }
  function decryptIntPlain(key, c) { return B.modPow(c, key.d, key.n); }

  // ---- OAEP (RFC 8017 §7.1) with SHA-256 and an empty label ----
  var LHASH = null;
  function lHash() { return LHASH || (LHASH = CL.sha256(new Uint8Array(0))); }
  function maxOaep(key) { return key.k - 2 * HLEN - 2; }

  function oaepEncrypt(key, msg) {
    var k = key.k, mLen = msg.length;
    if (mLen > maxOaep(key)) throw new Error('message too long for one OAEP block');
    var db = new Uint8Array(k - HLEN - 1);
    db.set(lHash(), 0); db[k - mLen - HLEN - 2] = 0x01; db.set(msg, k - mLen - HLEN - 1);   // lHash ‖ PS ‖ 01 ‖ M
    var seed = U.randomBytes(HLEN);
    var dbMask = CL.mgf1(seed, db.length);
    for (var i = 0; i < db.length; i++) db[i] ^= dbMask[i];
    var seedMask = CL.mgf1(db, HLEN);
    for (i = 0; i < HLEN; i++) seed[i] ^= seedMask[i];
    var em = new Uint8Array(k); em.set(seed, 1); em.set(db, 1 + HLEN);                        // 00 ‖ maskedSeed ‖ maskedDB
    return B.toBytes(encryptInt(key, B.fromBytes(em)), k);
  }

  function oaepDecrypt(key, ct, noCRT) {
    var k = key.k, c = B.fromBytes(ct);
    if (ct.length !== k || c >= key.n) throw new Error('decryption error');
    var em = B.toBytes(noCRT ? decryptIntPlain(key, c) : decryptIntCRT(key, c), k);
    var seed = em.slice(1, 1 + HLEN), db = em.slice(1 + HLEN);
    var seedMask = CL.mgf1(db, HLEN), i;
    for (i = 0; i < HLEN; i++) seed[i] ^= seedMask[i];
    var dbMask = CL.mgf1(seed, db.length);
    for (i = 0; i < db.length; i++) db[i] ^= dbMask[i];
    // Single generic error for every failure (Manger's attack lesson).
    var bad = em[0] !== 0 || !U.ctEqual(db.subarray(0, HLEN), lHash());
    for (i = HLEN; i < db.length && db[i] === 0; i++);
    if (bad || i >= db.length || db[i] !== 1) throw new Error('decryption error');
    return db.slice(i + 1);
  }

  // Block-wise "pure public-key" encryption of a long message: one OAEP block per chunk.
  function encryptLong(key, data) {
    var cap = maxOaep(key), blocks = [];
    for (var i = 0; i < data.length || i === 0; i += cap) blocks.push(oaepEncrypt(key, data.subarray(i, i + cap)));
    return blocks;
  }
  function decryptLong(key, blocks) { return U.concat.apply(null, blocks.map(function (b) { return oaepDecrypt(key, b); })); }

  // ---- Hybrid: OAEP-wrapped session key, AES-128-CTR payload, HMAC-SHA256 tag ----
  function hybridEncrypt(key, data) {
    var sk = U.randomBytes(48), aes = new CL.AES(sk.subarray(0, 16)), mk = sk.subarray(16);
    var ct = CL.modes.ctrXor(aes, new Uint8Array(16), data);      // fresh key per message ⇒ zero nonce is safe
    return { wrapped: oaepEncrypt(key, sk), ct: ct, tag: CL.hmac(mk, ct) };
  }
  function hybridDecrypt(key, m) {
    var sk = oaepDecrypt(key, m.wrapped), mk = sk.subarray(16);
    if (!U.ctEqual(CL.hmac(mk, m.ct), m.tag)) throw new Error('tag mismatch');
    return CL.modes.ctrXor(new CL.AES(sk.subarray(0, 16)), new Uint8Array(16), m.ct);
  }

  // ---- RSASSA-PKCS1-v1_5 with SHA-256 ----
  var DI = U.fromHex('3031300d060960864801650304020105000420');
  function emsa(msg, k) {
    var t = U.concat(DI, CL.sha256(msg)), em = new Uint8Array(k);
    em[1] = 1; em.fill(0xff, 2, k - t.length - 1); em.set(t, k - t.length);   // 00 01 FF..FF 00 ‖ DigestInfo
    return em;
  }
  function sign(key, msg) { return B.toBytes(decryptIntCRT(key, B.fromBytes(emsa(msg, key.k))), key.k); }
  function verify(key, msg, sig) {
    var s = B.fromBytes(sig);
    if (sig.length !== key.k || s >= key.n) return false;
    return U.ctEqual(B.toBytes(encryptInt(key, s), key.k), emsa(msg, key.k));
  }

  function toJwk(key, priv) {
    var j = { kty: 'RSA', n: B.toBase64Url(key.n), e: B.toBase64Url(key.e), ext: true };
    if (priv) {
      j.d = B.toBase64Url(key.d); j.p = B.toBase64Url(key.p); j.q = B.toBase64Url(key.q);
      j.dp = B.toBase64Url(key.dp); j.dq = B.toBase64Url(key.dq); j.qi = B.toBase64Url(key.qinv);
    }
    return j;
  }
  function serialize(key) {
    var o = {}; ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qinv'].forEach(function (f) { o[f] = key[f].toString(16); });
    o.bits = key.bits; o.genMs = key.genMs; o.stats = key.stats;
    return o;
  }
  function deserialize(o) {
    var key = { bits: o.bits, k: Math.ceil(o.bits / 8), genMs: o.genMs, stats: o.stats };
    ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qinv'].forEach(function (f) { key[f] = BigInt('0x' + o[f]); });
    return key;
  }

  CL.rsa = {
    generateKey: generateKey, encryptInt: encryptInt, decryptIntCRT: decryptIntCRT, decryptIntPlain: decryptIntPlain,
    oaepEncrypt: oaepEncrypt, oaepDecrypt: oaepDecrypt, maxOaep: maxOaep, encryptLong: encryptLong, decryptLong: decryptLong,
    hybridEncrypt: hybridEncrypt, hybridDecrypt: hybridDecrypt, sign: sign, verify: verify,
    toJwk: toJwk, serialize: serialize, deserialize: deserialize
  };
})(typeof self !== 'undefined' ? self : globalThis);

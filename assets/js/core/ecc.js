/* Elliptic-curve cryptography from scratch over short-Weierstrass curves y² = x³ + ax + b (mod p).
 * Jacobian projective coordinates (X, Y, Z) ↔ affine (X/Z², Y/Z³) avoid a modular inversion per
 * group operation. Provides: key generation, EC-ElGamal encryption (Koblitz message encoding),
 * ECIES hybrid encryption, ECDH and ECDSA. Curve parameters: SEC 2 / FIPS 186-4. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var U = CL.util, B = CL.bn;

  function H(s) { return BigInt('0x' + s.replace(/\s+/g, '')); }
  var CURVES = {
    secp160r1: { level: 80, rsa: 1024,
      p: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 7FFFFFFF'), a: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 7FFFFFFC'),
      b: H('1C97BEFC 54BD7A8B 65ACF89F 81D4D4AD C565FA45'),
      Gx: H('4A96B568 8EF57328 46646989 68C38BB9 13CBFC82'), Gy: H('23A62855 3168947D 59DCC912 04235137 7AC5FB32'),
      n: H('01 00000000 00000000 0001F4C8 F927AED3 CA752257') },
    'P-224': { level: 112, rsa: 2048,
      p: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 00000000 00000001'),
      a: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFE'),
      b: H('B4050A85 0C04B3AB F5413256 5044B0B7 D7BFD8BA 270B3943 2355FFB4'),
      Gx: H('B70E0CBD 6BB4BF7F 321390B9 4A03C1D3 56C21122 343280D6 115C1D21'),
      Gy: H('BD376388 B5F723FB 4C22DFE6 CD4375A0 5A074764 44D58199 85007E34'),
      n: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFF16A2 E0B8F03E 13DD2945 5C5C2A3D') },
    'P-256': { level: 128, rsa: 3072,
      p: H('FFFFFFFF 00000001 00000000 00000000 00000000 FFFFFFFF FFFFFFFF FFFFFFFF'),
      a: H('FFFFFFFF 00000001 00000000 00000000 00000000 FFFFFFFF FFFFFFFF FFFFFFFC'),
      b: H('5AC635D8 AA3A93E7 B3EBBD55 769886BC 651D06B0 CC53B0F6 3BCE3C3E 27D2604B'),
      Gx: H('6B17D1F2 E12C4247 F8BCE6E5 63A440F2 77037D81 2DEB33A0 F4A13945 D898C296'),
      Gy: H('4FE342E2 FE1A7F9B 8EE7EB4A 7C0F9E16 2BCE3357 6B315ECE CBB64068 37BF51F5'),
      n: H('FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551') },
    'P-384': { level: 192, rsa: 7680,
      p: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFFFF 00000000 00000000 FFFFFFFF'),
      a: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFFFF 00000000 00000000 FFFFFFFC'),
      b: H('B3312FA7 E23EE7E4 988E056B E3F82D19 181D9C6E FE814112 0314088F 5013875A C656398D 8A2ED19D 2A85C8ED D3EC2AEF'),
      Gx: H('AA87CA22 BE8B0537 8EB1C71E F320AD74 6E1D3B62 8BA79B98 59F741E0 82542A38 5502F25D BF55296C 3A545E38 72760AB7'),
      Gy: H('3617DE4A 96262C6F 5D9E98BF 9292DC29 F8F41DBD 289A147C E9DA3113 B5F0B8C0 0A60B1CE 1D7E819D 7A431D7C 90EA0E5F'),
      n: H('FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF C7634D81 F4372DDF 581A0DB2 48B0A77A ECEC196A CCC52973') },
    'P-521': { level: 256, rsa: 15360,
      p: (1n << 521n) - 1n, a: (1n << 521n) - 4n,
      b: H('0051 953EB961 8E1C9A1F 929A21A0 B68540EE A2DA725B 99B315F3 B8B48991 8EF109E1 56193951 EC7E937B 1652C0BD 3BB1BF07 3573DF88 3D2C34F1 EF451FD4 6B503F00'),
      Gx: H('00C6 858E06B7 0404E9CD 9E3ECB66 2395B442 9C648139 053FB521 F828AF60 6B4D3DBA A14B5E77 EFE75928 FE1DC127 A2FFA8DE 3348B3C1 856A429B F97E7E31 C2E5BD66'),
      Gy: H('0118 39296A78 9A3BC004 5C8A5FB4 2C7D1BD9 98F54449 579B4468 17AFBD17 273E662C 97EE7299 5EF42640 C550B901 3FAD0761 353C7086 A272C240 88BE9476 9FD16650'),
      n: H('01FF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFA 51868783 BF2F966B 7FCC0148 F709A5D0 3BB5C9B8 899C47AE BB6FB71E 91386409') }
  };

  function Curve(name) {
    var c = CURVES[name];
    this.name = name; this.p = c.p; this.a = c.a; this.b = c.b; this.n = c.n;
    this.G = { x: c.Gx, y: c.Gy };
    this.level = c.level; this.rsaEquivalent = c.rsa;
    this.bits = B.bitLength(c.p); this.fieldBytes = Math.ceil(this.bits / 8);
    this.orderBytes = Math.ceil(B.bitLength(c.n) / 8);
  }
  var P = Curve.prototype;
  P.m = function (x) { var r = x % this.p; return r < 0n ? r + this.p : r; };

  P.isOnCurve = function (Q) {
    if (Q === null) return true;
    var p = this.p;
    return (Q.y * Q.y - (Q.x * Q.x * Q.x + this.a * Q.x + this.b)) % p === 0n;
  };

  // ---- Jacobian arithmetic. INF has Z = 0. ----
  var INF = { X: 1n, Y: 1n, Z: 0n };
  P.jDouble = function (Pt) {
    if (Pt.Z === 0n || Pt.Y === 0n) return INF;
    var p = this.p, X = Pt.X, Y = Pt.Y, Z = Pt.Z;
    var XX = X * X % p, YY = Y * Y % p, YYYY = YY * YY % p, ZZ = Z * Z % p;
    var S = 4n * X * YY % p;
    var M = (3n * XX + this.a * (ZZ * ZZ % p)) % p;
    var X3 = this.m(M * M - 2n * S);
    var Y3 = this.m(M * (S - X3) - 8n * YYYY);
    var Z3 = 2n * Y * Z % p;
    return { X: X3, Y: Y3, Z: Z3 };
  };
  // Mixed addition: Jacobian + affine (Z2 = 1) — the workhorse of double-and-add.
  P.jAddAffine = function (Pt, Q) {
    if (Q === null) return Pt;
    if (Pt.Z === 0n) return { X: Q.x, Y: Q.y, Z: 1n };
    var p = this.p, Z1Z1 = Pt.Z * Pt.Z % p;
    var U2 = Q.x * Z1Z1 % p, S2 = Q.y * Pt.Z % p * Z1Z1 % p;
    var Hh = this.m(U2 - Pt.X), r = this.m(S2 - Pt.Y);
    if (Hh === 0n) return r === 0n ? this.jDouble(Pt) : INF;
    var HH = Hh * Hh % p, HHH = Hh * HH % p, V = Pt.X * HH % p;
    var X3 = this.m(r * r - HHH - 2n * V);
    var Y3 = this.m(r * (V - X3) - Pt.Y * HHH);
    return { X: X3, Y: Y3, Z: Pt.Z * Hh % p };
  };
  P.jAdd = function (P1, P2) {
    if (P1.Z === 0n) return P2;
    if (P2.Z === 0n) return P1;
    var p = this.p, Z1Z1 = P1.Z * P1.Z % p, Z2Z2 = P2.Z * P2.Z % p;
    var U1 = P1.X * Z2Z2 % p, U2 = P2.X * Z1Z1 % p;
    var S1 = P1.Y * P2.Z % p * Z2Z2 % p, S2 = P2.Y * P1.Z % p * Z1Z1 % p;
    var Hh = this.m(U2 - U1), r = this.m(S2 - S1);
    if (Hh === 0n) return r === 0n ? this.jDouble(P1) : INF;
    var HH = Hh * Hh % p, HHH = Hh * HH % p, V = U1 * HH % p;
    var X3 = this.m(r * r - HHH - 2n * V);
    var Y3 = this.m(r * (V - X3) - S1 * HHH);
    return { X: X3, Y: Y3, Z: P1.Z * P2.Z % p * Hh % p };
  };
  P.toAffine = function (Pt) {
    if (Pt.Z === 0n) return null;                       // point at infinity
    var p = this.p, zi = B.modInv(Pt.Z, p), zi2 = zi * zi % p;
    return { x: Pt.X * zi2 % p, y: Pt.Y * zi2 % p * zi % p };
  };

  // Left-to-right double-and-add: the additive twin of square-and-multiply.
  P.mul = function (k, Q) {
    k = B.mod(k, this.n);
    var R = INF, bits = k.toString(2);
    for (var i = 0; i < bits.length; i++) {
      R = this.jDouble(R);
      if (bits.charCodeAt(i) === 49) R = this.jAddAffine(R, Q);
    }
    return this.toAffine(R);
  };
  // Shamir's trick: u1·P + u2·Q with one shared doubling chain (ECDSA verification).
  P.mulAdd = function (u1, P1, u2, Q) {
    var PQ = this.toAffine(this.jAddAffine({ X: P1.x, Y: P1.y, Z: 1n }, Q));
    var b1 = u1.toString(2), b2 = u2.toString(2), L = Math.max(b1.length, b2.length);
    b1 = b1.padStart(L, '0'); b2 = b2.padStart(L, '0');
    var R = INF;
    for (var i = 0; i < L; i++) {
      R = this.jDouble(R);
      var s = (b1.charCodeAt(i) === 49 ? 1 : 0) | (b2.charCodeAt(i) === 49 ? 2 : 0);
      if (s === 1) R = this.jAddAffine(R, P1); else if (s === 2) R = this.jAddAffine(R, Q); else if (s === 3) R = this.jAddAffine(R, PQ);
    }
    return this.toAffine(R);
  };
  P.add = function (A, Bp) {
    if (A === null) return Bp; if (Bp === null) return A;
    return this.toAffine(this.jAddAffine({ X: A.x, Y: A.y, Z: 1n }, Bp));
  };
  P.neg = function (A) { return A === null ? null : { x: A.x, y: this.m(-A.y) }; };
  P.liftX = function (x) {
    var rhs = this.m(x * x % this.p * x + this.a * x + this.b);
    var y = B.sqrtMod(rhs, this.p);
    return y === null ? null : { x: x, y: y };
  };

  P.generateKey = function () {
    var d = B.randomBelow(this.n);
    return { curve: this.name, d: d, Q: this.mul(d, this.G) };
  };

  // ---- EC-ElGamal with Koblitz encoding: message chunk → point, C = (kG, M + kQ) ----
  P.blockCapacity = function () { return this.fieldBytes - 3; };
  P.encodePoint = function (chunk) {
    var m = B.fromBytes(U.concat(new Uint8Array([1]), chunk));      // 0x01 marker keeps leading zeros
    for (var j = 0n; j < 256n; j++) {
      var M = this.liftX(m * 256n + j);
      if (M) return M;                                  // ~50% of x values lie on the curve
    }
    throw new Error('encoding failed');
  };
  P.decodePoint = function (M) {
    var b = B.toBytes(M.x >> 8n);
    return b.slice(1);
  };
  P.elgamalEncrypt = function (Q, chunk) {
    var M = this.encodePoint(chunk), k = B.randomBelow(this.n);
    return { C1: this.mul(k, this.G), C2: this.add(M, this.mul(k, Q)) };
  };
  P.elgamalDecrypt = function (d, c) {
    return this.decodePoint(this.add(c.C2, this.neg(this.mul(d, c.C1))));     // M = C2 − d·C1
  };
  P.encryptLong = function (Q, data) {
    var cap = this.blockCapacity(), out = [];
    for (var i = 0; i < data.length || i === 0; i += cap) out.push(this.elgamalEncrypt(Q, data.subarray(i, i + cap)));
    return out;
  };
  P.decryptLong = function (d, blocks) {
    var self = this;
    return U.concat.apply(null, blocks.map(function (c) { return self.elgamalDecrypt(d, c); }));
  };

  // ---- ECDH and ECIES (ephemeral ECDH → SHA-256 KDF → AES-128-CTR + HMAC-SHA256) ----
  P.ecdh = function (d, Qpeer) { return B.toBytes(this.mul(d, Qpeer).x, this.fieldBytes); };
  function kdf(z) {
    var k1 = CL.sha256(U.concat(z, new Uint8Array([0, 0, 0, 1]))), k2 = CL.sha256(U.concat(z, new Uint8Array([0, 0, 0, 2])));
    return { ek: k1.subarray(0, 16), mk: k2 };
  }
  P.eciesEncrypt = function (Q, data) {
    var r = B.randomBelow(this.n), R = this.mul(r, this.G), keys = kdf(this.ecdh(r, Q));
    var ct = CL.modes.ctrXor(new CL.AES(keys.ek), new Uint8Array(16), data);
    return { R: R, ct: ct, tag: CL.hmac(keys.mk, ct) };
  };
  P.eciesDecrypt = function (d, m) {
    var keys = kdf(this.ecdh(d, m.R));
    if (!U.ctEqual(CL.hmac(keys.mk, m.ct), m.tag)) throw new Error('tag mismatch');
    return CL.modes.ctrXor(new CL.AES(keys.ek), new Uint8Array(16), m.ct);
  };

  // ---- ECDSA with SHA-256 ----
  P.hashToInt = function (msg) {
    var e = B.fromBytes(CL.sha256(msg)), nb = B.bitLength(this.n);
    return nb < 256 ? e >> BigInt(256 - nb) : e;        // leftmost min(256, |n|) bits
  };
  P.sign = function (d, msg) {
    var n = this.n, e = this.hashToInt(msg);
    for (;;) {
      var k = B.randomBelow(n), R = this.mul(k, this.G), r = R.x % n;
      if (r === 0n) continue;
      var s = B.modInv(k, n) * (e + r * d) % n;
      if (s === 0n) continue;
      return { r: r, s: s };
    }
  };
  P.verify = function (Q, msg, sig) {
    var n = this.n, r = sig.r, s = sig.s;
    if (r < 1n || r >= n || s < 1n || s >= n) return false;
    var w = B.modInv(s, n), e = this.hashToInt(msg);
    var X = this.mulAdd(e * w % n, this.G, r * w % n, Q);
    return X !== null && X.x % n === r;
  };
  P.sigBytes = function (sig) { return U.concat(B.toBytes(sig.r, this.orderBytes), B.toBytes(sig.s, this.orderBytes)); };

  P.toJwk = function (key, priv) {
    var j = { kty: 'EC', crv: this.name, x: B.toBase64Url(key.Q.x, this.fieldBytes), y: B.toBase64Url(key.Q.y, this.fieldBytes), ext: true };
    if (priv) j.d = B.toBase64Url(key.d, this.fieldBytes);
    return j;
  };
  P.pointBytes = function (Q) { return U.concat(new Uint8Array([4]), B.toBytes(Q.x, this.fieldBytes), B.toBytes(Q.y, this.fieldBytes)); };

  var cache = {};
  CL.ecc = {
    CURVES: CURVES,
    curve: function (name) { return cache[name] || (cache[name] = new Curve(name)); },
    names: Object.keys(CURVES),
    Curve: Curve
  };
})(typeof self !== 'undefined' ? self : globalThis);

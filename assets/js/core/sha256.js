/* SHA-256 (FIPS 180-4) and HMAC-SHA-256 (RFC 2104), written from scratch.
 * Used by: RSA-OAEP / MGF1, ECDSA and ECIES key derivation (Part 2) and the
 * Encrypt-then-MAC modes (Part 3). Verified against Web Crypto in the self-tests. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};

  var K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

  var W = new Int32Array(64);

  // Compression function: one 64-byte block at msg[off..off+63] updates state H.
  function compress(H, msg, off) {
    var i, t1, t2;
    for (i = 0; i < 16; i++, off += 4)
      W[i] = (msg[off] << 24) | (msg[off + 1] << 16) | (msg[off + 2] << 8) | msg[off + 3];
    for (i = 16; i < 64; i++) {
      var x = W[i - 15], y = W[i - 2];
      var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], gg = H[6], h = H[7];
    for (i = 0; i < 64; i++) {
      var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      var ch = (e & f) ^ (~e & gg);
      t1 = (h + S1 + ch + K[i] + W[i]) | 0;
      var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      var maj = (a & b) ^ (a & c) ^ (b & c);
      t2 = (S0 + maj) | 0;
      h = gg; gg = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + gg) | 0; H[7] = (H[7] + h) | 0;
  }

  function sha256(data) {
    var H = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var n = data.length, full = n - (n % 64), off;
    for (off = 0; off < full; off += 64) compress(H, data, off);
    // Padding: 0x80, zeros, then the 64-bit big-endian bit length.
    var rest = n - full, tailLen = rest < 56 ? 64 : 128;
    var tail = new Uint8Array(tailLen);
    tail.set(data.subarray(full));
    tail[rest] = 0x80;
    var bits = n * 8, hi = Math.floor(bits / 4294967296);
    tail[tailLen - 8] = hi >>> 24; tail[tailLen - 7] = hi >>> 16; tail[tailLen - 6] = hi >>> 8; tail[tailLen - 5] = hi;
    tail[tailLen - 4] = bits >>> 24; tail[tailLen - 3] = bits >>> 16; tail[tailLen - 2] = bits >>> 8; tail[tailLen - 1] = bits;
    for (off = 0; off < tailLen; off += 64) compress(H, tail, off);
    var out = new Uint8Array(32);
    for (var i = 0; i < 8; i++) { out[i * 4] = H[i] >>> 24; out[i * 4 + 1] = H[i] >>> 16; out[i * 4 + 2] = H[i] >>> 8; out[i * 4 + 3] = H[i]; }
    return out;
  }

  // HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m))
  function hmac(key, msg) {
    if (key.length > 64) key = sha256(key);
    var ipad = new Uint8Array(64 + msg.length), opad = new Uint8Array(64 + 32);
    for (var i = 0; i < 64; i++) { var k = key[i] || 0; ipad[i] = k ^ 0x36; opad[i] = k ^ 0x5c; }
    ipad.set(msg, 64);
    opad.set(sha256(ipad), 64);
    return sha256(opad);
  }

  // MGF1 mask generation (RFC 8017 B.2.1), used by RSA-OAEP.
  function mgf1(seed, len) {
    var out = new Uint8Array(len), buf = new Uint8Array(seed.length + 4);
    buf.set(seed);
    for (var c = 0, off = 0; off < len; c++, off += 32) {
      buf[seed.length] = c >>> 24; buf[seed.length + 1] = c >>> 16; buf[seed.length + 2] = c >>> 8; buf[seed.length + 3] = c;
      var h = sha256(buf);
      out.set(h.subarray(0, Math.min(32, len - off)), off);
    }
    return out;
  }

  CL.sha256 = sha256;
  CL.hmac = hmac;
  CL.mgf1 = mgf1;
})(typeof self !== 'undefined' ? self : globalThis);

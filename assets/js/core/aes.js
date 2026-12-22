/* AES-128/192/256 (FIPS-197), written from scratch.
 * Two implementations of the same cipher:
 *   • CL.AES       — 32-bit T-table implementation used for all mode benchmarks (Part 3).
 *   • CL.aesTrace  — a literal, step-by-step reference (SubBytes, ShiftRows, MixColumns,
 *                    AddRoundKey on a 4×4 state) used by the round inspector (Part 1).
 * The S-box is generated, not pasted: multiplicative inverse in GF(2^8) + affine map. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};

  // ---------- GF(2^8) arithmetic and table generation ----------
  function xtime(a) { return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff; }
  function gmul(a, b) { var p = 0; while (b) { if (b & 1) p ^= a; a = xtime(a); b >>= 1; } return p; }

  var SBOX = new Uint8Array(256), INV = new Uint8Array(256);
  (function () {
    // p walks the multiplicative group with generator 3, q tracks its inverse (1/3 = 0xf6).
    var p = 1, q = 1;
    do {
      p = p ^ xtime(p);                                   // p ← p·3
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff; if (q & 0x80) q ^= 0x09; // q ← q/3
      var x = q ^ ((q << 1) | (q >>> 7)) ^ ((q << 2) | (q >>> 6)) ^ ((q << 3) | (q >>> 5)) ^ ((q << 4) | (q >>> 4));
      SBOX[p] = (x ^ 0x63) & 0xff;                        // affine transformation
    } while (p !== 1);
    SBOX[0] = 0x63;
    for (var i = 0; i < 256; i++) INV[SBOX[i]] = i;
  })();

  var Te0 = new Int32Array(256), Te1 = new Int32Array(256), Te2 = new Int32Array(256), Te3 = new Int32Array(256);
  var Td0 = new Int32Array(256), Td1 = new Int32Array(256), Td2 = new Int32Array(256), Td3 = new Int32Array(256);
  (function () {
    for (var x = 0; x < 256; x++) {
      var s = SBOX[x], s2 = xtime(s), s3 = s2 ^ s;
      // One table lookup = SubBytes + MixColumns for one byte of a column.
      var t = (s2 << 24) | (s << 16) | (s << 8) | s3;
      Te0[x] = t; Te1[x] = (t >>> 8) | (t << 24); Te2[x] = (t >>> 16) | (t << 16); Te3[x] = (t >>> 24) | (t << 8);
      var i = INV[x];
      var d = (gmul(i, 14) << 24) | (gmul(i, 9) << 16) | (gmul(i, 13) << 8) | gmul(i, 11);
      Td0[x] = d; Td1[x] = (d >>> 8) | (d << 24); Td2[x] = (d >>> 16) | (d << 16); Td3[x] = (d >>> 24) | (d << 8);
    }
  })();

  function subWord(w) {
    return (SBOX[w >>> 24] << 24) | (SBOX[(w >>> 16) & 255] << 16) | (SBOX[(w >>> 8) & 255] << 8) | SBOX[w & 255];
  }

  // ---------- Key expansion ----------
  function expandKey(key) {
    var Nk = key.length / 4;
    if (Nk !== 4 && Nk !== 6 && Nk !== 8) throw new Error('AES key must be 16, 24 or 32 bytes');
    var Nr = Nk + 6, total = 4 * (Nr + 1), w = new Int32Array(total), rcon = 1;
    for (var i = 0; i < Nk; i++) w[i] = (key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3];
    for (i = Nk; i < total; i++) {
      var t = w[i - 1];
      if (i % Nk === 0) { t = subWord((t << 8) | (t >>> 24)) ^ (rcon << 24); rcon = xtime(rcon); }
      else if (Nk > 6 && i % Nk === 4) t = subWord(t);
      w[i] = w[i - Nk] ^ t;
    }
    return { w: w, Nr: Nr };
  }

  // ---------- Fast cipher object ----------
  function AES(key) {
    var ks = expandKey(key), Nr = ks.Nr, ek = ks.w, dk = new Int32Array(ek.length);
    // Equivalent inverse cipher: reverse round keys, InvMixColumns on the inner ones.
    for (var r = 0; r <= Nr; r++) {
      for (var c = 0; c < 4; c++) {
        var w = ek[4 * (Nr - r) + c];
        if (r > 0 && r < Nr) w = Td0[SBOX[w >>> 24]] ^ Td1[SBOX[(w >>> 16) & 255]] ^ Td2[SBOX[(w >>> 8) & 255]] ^ Td3[SBOX[w & 255]];
        dk[4 * r + c] = w;
      }
    }
    this.Nr = Nr; this.ek = ek; this.dk = dk; this.keyBits = key.length * 8;
  }

  AES.prototype.encryptBlock = function (src, so, dst, d) {
    var ek = this.ek, Nr = this.Nr;
    var s0 = ((src[so] << 24) | (src[so + 1] << 16) | (src[so + 2] << 8) | src[so + 3]) ^ ek[0];
    var s1 = ((src[so + 4] << 24) | (src[so + 5] << 16) | (src[so + 6] << 8) | src[so + 7]) ^ ek[1];
    var s2 = ((src[so + 8] << 24) | (src[so + 9] << 16) | (src[so + 10] << 8) | src[so + 11]) ^ ek[2];
    var s3 = ((src[so + 12] << 24) | (src[so + 13] << 16) | (src[so + 14] << 8) | src[so + 15]) ^ ek[3];
    var t0, t1, t2, t3, k = 4;
    for (var r = 1; r < Nr; r++, k += 4) {
      t0 = Te0[s0 >>> 24] ^ Te1[(s1 >>> 16) & 255] ^ Te2[(s2 >>> 8) & 255] ^ Te3[s3 & 255] ^ ek[k];
      t1 = Te0[s1 >>> 24] ^ Te1[(s2 >>> 16) & 255] ^ Te2[(s3 >>> 8) & 255] ^ Te3[s0 & 255] ^ ek[k + 1];
      t2 = Te0[s2 >>> 24] ^ Te1[(s3 >>> 16) & 255] ^ Te2[(s0 >>> 8) & 255] ^ Te3[s1 & 255] ^ ek[k + 2];
      t3 = Te0[s3 >>> 24] ^ Te1[(s0 >>> 16) & 255] ^ Te2[(s1 >>> 8) & 255] ^ Te3[s2 & 255] ^ ek[k + 3];
      s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    // Final round: SubBytes + ShiftRows + AddRoundKey (no MixColumns).
    t0 = ((SBOX[s0 >>> 24] << 24) | (SBOX[(s1 >>> 16) & 255] << 16) | (SBOX[(s2 >>> 8) & 255] << 8) | SBOX[s3 & 255]) ^ ek[k];
    t1 = ((SBOX[s1 >>> 24] << 24) | (SBOX[(s2 >>> 16) & 255] << 16) | (SBOX[(s3 >>> 8) & 255] << 8) | SBOX[s0 & 255]) ^ ek[k + 1];
    t2 = ((SBOX[s2 >>> 24] << 24) | (SBOX[(s3 >>> 16) & 255] << 16) | (SBOX[(s0 >>> 8) & 255] << 8) | SBOX[s1 & 255]) ^ ek[k + 2];
    t3 = ((SBOX[s3 >>> 24] << 24) | (SBOX[(s0 >>> 16) & 255] << 16) | (SBOX[(s1 >>> 8) & 255] << 8) | SBOX[s2 & 255]) ^ ek[k + 3];
    dst[d] = t0 >>> 24; dst[d + 1] = t0 >>> 16; dst[d + 2] = t0 >>> 8; dst[d + 3] = t0;
    dst[d + 4] = t1 >>> 24; dst[d + 5] = t1 >>> 16; dst[d + 6] = t1 >>> 8; dst[d + 7] = t1;
    dst[d + 8] = t2 >>> 24; dst[d + 9] = t2 >>> 16; dst[d + 10] = t2 >>> 8; dst[d + 11] = t2;
    dst[d + 12] = t3 >>> 24; dst[d + 13] = t3 >>> 16; dst[d + 14] = t3 >>> 8; dst[d + 15] = t3;
  };

  AES.prototype.decryptBlock = function (src, so, dst, d) {
    var dk = this.dk, Nr = this.Nr;
    var s0 = ((src[so] << 24) | (src[so + 1] << 16) | (src[so + 2] << 8) | src[so + 3]) ^ dk[0];
    var s1 = ((src[so + 4] << 24) | (src[so + 5] << 16) | (src[so + 6] << 8) | src[so + 7]) ^ dk[1];
    var s2 = ((src[so + 8] << 24) | (src[so + 9] << 16) | (src[so + 10] << 8) | src[so + 11]) ^ dk[2];
    var s3 = ((src[so + 12] << 24) | (src[so + 13] << 16) | (src[so + 14] << 8) | src[so + 15]) ^ dk[3];
    var t0, t1, t2, t3, k = 4;
    for (var r = 1; r < Nr; r++, k += 4) {
      t0 = Td0[s0 >>> 24] ^ Td1[(s3 >>> 16) & 255] ^ Td2[(s2 >>> 8) & 255] ^ Td3[s1 & 255] ^ dk[k];
      t1 = Td0[s1 >>> 24] ^ Td1[(s0 >>> 16) & 255] ^ Td2[(s3 >>> 8) & 255] ^ Td3[s2 & 255] ^ dk[k + 1];
      t2 = Td0[s2 >>> 24] ^ Td1[(s1 >>> 16) & 255] ^ Td2[(s0 >>> 8) & 255] ^ Td3[s3 & 255] ^ dk[k + 2];
      t3 = Td0[s3 >>> 24] ^ Td1[(s2 >>> 16) & 255] ^ Td2[(s1 >>> 8) & 255] ^ Td3[s0 & 255] ^ dk[k + 3];
      s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    t0 = ((INV[s0 >>> 24] << 24) | (INV[(s3 >>> 16) & 255] << 16) | (INV[(s2 >>> 8) & 255] << 8) | INV[s1 & 255]) ^ dk[k];
    t1 = ((INV[s1 >>> 24] << 24) | (INV[(s0 >>> 16) & 255] << 16) | (INV[(s3 >>> 8) & 255] << 8) | INV[s2 & 255]) ^ dk[k + 1];
    t2 = ((INV[s2 >>> 24] << 24) | (INV[(s1 >>> 16) & 255] << 16) | (INV[(s0 >>> 8) & 255] << 8) | INV[s3 & 255]) ^ dk[k + 2];
    t3 = ((INV[s3 >>> 24] << 24) | (INV[(s2 >>> 16) & 255] << 16) | (INV[(s1 >>> 8) & 255] << 8) | INV[s0 & 255]) ^ dk[k + 3];
    dst[d] = t0 >>> 24; dst[d + 1] = t0 >>> 16; dst[d + 2] = t0 >>> 8; dst[d + 3] = t0;
    dst[d + 4] = t1 >>> 24; dst[d + 5] = t1 >>> 16; dst[d + 6] = t1 >>> 8; dst[d + 7] = t1;
    dst[d + 8] = t2 >>> 24; dst[d + 9] = t2 >>> 16; dst[d + 10] = t2 >>> 8; dst[d + 11] = t2;
    dst[d + 12] = t3 >>> 24; dst[d + 13] = t3 >>> 16; dst[d + 14] = t3 >>> 8; dst[d + 15] = t3;
  };

  // ---------- Literal reference implementation with a full trace ----------
  // State is 16 bytes in column-major order: state[r + 4c] = row r, column c.
  function subBytes(s) { for (var i = 0; i < 16; i++) s[i] = SBOX[s[i]]; }
  function shiftRows(s) {
    var t = s.slice();
    for (var r = 1; r < 4; r++) for (var c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
  }
  function mixColumns(s) {
    for (var c = 0; c < 4; c++) {
      var a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
      s[4 * c]     = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
      s[4 * c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
      s[4 * c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
      s[4 * c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    }
  }
  function addRoundKey(s, w, round) {
    for (var c = 0; c < 4; c++) {
      var k = w[4 * round + c];
      s[4 * c] ^= k >>> 24; s[4 * c + 1] ^= (k >>> 16) & 255; s[4 * c + 2] ^= (k >>> 8) & 255; s[4 * c + 3] ^= k & 255;
    }
  }
  function roundKeyBytes(w, round) {
    var out = new Uint8Array(16);
    for (var c = 0; c < 4; c++) { var k = w[4 * round + c]; out[4 * c] = k >>> 24; out[4 * c + 1] = k >>> 16; out[4 * c + 2] = k >>> 8; out[4 * c + 3] = k; }
    return out;
  }

  function aesTrace(key, block) {
    var ks = expandKey(key), w = ks.w, Nr = ks.Nr, s = Uint8Array.from(block), trace = [];
    function snap(round, step) { trace.push({ round: round, step: step, state: s.slice() }); }
    snap(0, 'input');
    addRoundKey(s, w, 0); snap(0, 'AddRoundKey');
    for (var r = 1; r <= Nr; r++) {
      subBytes(s); snap(r, 'SubBytes');
      shiftRows(s); snap(r, 'ShiftRows');
      if (r < Nr) { mixColumns(s); snap(r, 'MixColumns'); }
      addRoundKey(s, w, r); snap(r, 'AddRoundKey');
    }
    return { Nr: Nr, trace: trace, output: s, roundKeys: Array.from({ length: Nr + 1 }, function (_, i) { return roundKeyBytes(w, i); }) };
  }

  CL.AES = AES;
  CL.aesTrace = aesTrace;
  CL.aesInternals = { SBOX: SBOX, INV_SBOX: INV, xtime: xtime, gmul: gmul, expandKey: expandKey, subBytes: subBytes, shiftRows: shiftRows, mixColumns: mixColumns, addRoundKey: addRoundKey };
})(typeof self !== 'undefined' ? self : globalThis);

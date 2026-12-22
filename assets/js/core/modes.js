/* Block-cipher modes of operation over the from-scratch AES core (SP 800-38A/38D).
 * Confidentiality-only: ECB, CBC, CFB-128, OFB, CTR.
 * Authenticated:        AES-GCM (own GHASH), CBC+HMAC and CTR+HMAC (Encrypt-then-MAC).
 * Every scheme draws a fresh random IV / nonce per message unless one is passed in
 * explicitly (the attack demos pass one on purpose to show what goes wrong). */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var U = CL.util;

  // ---------- helpers ----------
  function pad(pt) {                                    // PKCS#7
    var n = 16 - (pt.length % 16), out = new Uint8Array(pt.length + n);
    out.set(pt); out.fill(n, pt.length);
    return out;
  }
  function unpad(p) {
    var n = p[p.length - 1];
    if (n < 1 || n > 16 || n > p.length) throw new Error('bad padding');
    for (var i = p.length - n; i < p.length; i++) if (p[i] !== n) throw new Error('bad padding');
    return p.subarray(0, p.length - n);
  }
  function inc128(c) { for (var i = 15; i >= 0; i--) { c[i] = (c[i] + 1) & 255; if (c[i]) break; } }
  function put64(b, o, x) {
    var hi = Math.floor(x / 4294967296), lo = x >>> 0;
    b[o] = hi >>> 24; b[o + 1] = hi >>> 16; b[o + 2] = hi >>> 8; b[o + 3] = hi;
    b[o + 4] = lo >>> 24; b[o + 5] = lo >>> 16; b[o + 6] = lo >>> 8; b[o + 7] = lo;
  }
  function inc32(c) { for (var i = 15; i >= 12; i--) { c[i] = (c[i] + 1) & 255; if (c[i]) break; } }

  // ---------- ECB: C_i = E_K(P_i) ----------
  function ecbEncrypt(aes, pt) {
    var p = pad(pt), out = new Uint8Array(p.length);
    for (var i = 0; i < p.length; i += 16) aes.encryptBlock(p, i, out, i);
    return out;
  }
  function ecbDecrypt(aes, ct) {
    if (ct.length % 16) throw new Error('ciphertext length');
    var out = new Uint8Array(ct.length);
    for (var i = 0; i < ct.length; i += 16) aes.decryptBlock(ct, i, out, i);
    return unpad(out);
  }
  // Raw ECB without padding (image demo encrypts whole pixel buffers).
  function ecbRaw(aes, data) {
    var out = new Uint8Array(data.length), n = data.length - (data.length % 16);
    for (var i = 0; i < n; i += 16) aes.encryptBlock(data, i, out, i);
    out.set(data.subarray(n), n);
    return out;
  }

  // ---------- CBC: C_i = E_K(P_i ⊕ C_{i-1}), C_0 = IV ----------
  function cbcEncrypt(aes, iv, pt, noPad) {
    var p = noPad ? pt : pad(pt), out = new Uint8Array(p.length), x = new Uint8Array(16), prev = iv, po = 0;
    for (var i = 0; i < p.length; i += 16) {
      for (var j = 0; j < 16; j++) x[j] = p[i + j] ^ prev[po + j];
      aes.encryptBlock(x, 0, out, i);
      prev = out; po = i;
    }
    return out;
  }
  function cbcDecrypt(aes, iv, ct, noPad) {
    if (ct.length % 16) throw new Error('ciphertext length');
    var out = new Uint8Array(ct.length), prev = iv, po = 0;
    for (var i = 0; i < ct.length; i += 16) {
      aes.decryptBlock(ct, i, out, i);
      for (var j = 0; j < 16; j++) out[i + j] ^= prev[po + j];
      prev = ct; po = i;
    }
    return noPad ? out : unpad(out);
  }

  // ---------- CFB-128: C_i = P_i ⊕ E_K(C_{i-1}) (stream-like, no padding) ----------
  function cfbEncrypt(aes, iv, pt) {
    var out = new Uint8Array(pt.length), ks = new Uint8Array(16), fb = Uint8Array.from(iv);
    for (var i = 0; i < pt.length; i += 16) {
      aes.encryptBlock(fb, 0, ks, 0);
      var n = Math.min(16, pt.length - i);
      for (var j = 0; j < n; j++) out[i + j] = fb[j] = pt[i + j] ^ ks[j];
    }
    return out;
  }
  function cfbDecrypt(aes, iv, ct) {
    var out = new Uint8Array(ct.length), ks = new Uint8Array(16), fb = Uint8Array.from(iv);
    for (var i = 0; i < ct.length; i += 16) {
      aes.encryptBlock(fb, 0, ks, 0);
      var n = Math.min(16, ct.length - i);
      for (var j = 0; j < n; j++) { out[i + j] = ct[i + j] ^ ks[j]; fb[j] = ct[i + j]; }
    }
    return out;
  }

  // ---------- OFB: O_i = E_K(O_{i-1}), C_i = P_i ⊕ O_i (same op both ways) ----------
  function ofbXor(aes, iv, data) {
    var out = new Uint8Array(data.length), o = Uint8Array.from(iv);
    for (var i = 0; i < data.length; i += 16) {
      aes.encryptBlock(o, 0, o, 0);
      var n = Math.min(16, data.length - i);
      for (var j = 0; j < n; j++) out[i + j] = data[i + j] ^ o[j];
    }
    return out;
  }

  // ---------- CTR: C_i = P_i ⊕ E_K(ctr + i) (same op both ways) ----------
  function ctrXor(aes, ctr0, data, inc) {
    inc = inc || inc128;
    var out = new Uint8Array(data.length), c = Uint8Array.from(ctr0), ks = new Uint8Array(16);
    for (var i = 0; i < data.length; i += 16) {
      aes.encryptBlock(c, 0, ks, 0);
      var n = Math.min(16, data.length - i);
      for (var j = 0; j < n; j++) out[i + j] = data[i + j] ^ ks[j];
      inc(c);
    }
    return out;
  }

  // ---------- GCM: CTR encryption + GHASH (multiplication in GF(2^128)) ----------
  // Shoup's 4-bit table method: 16 precomputed multiples of H, a nibble at a time.
  var LAST4 = [0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
               0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0];

  function ghashTable(h) {
    var T = new Int32Array(64);
    var v0 = (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3], v1 = (h[4] << 24) | (h[5] << 16) | (h[6] << 8) | h[7];
    var v2 = (h[8] << 24) | (h[9] << 16) | (h[10] << 8) | h[11], v3 = (h[12] << 24) | (h[13] << 16) | (h[14] << 8) | h[15];
    T[32] = v0; T[33] = v1; T[34] = v2; T[35] = v3;                // T[8] = H
    for (var i = 4; i > 0; i >>= 1) {                               // T[i] = T[2i]·x  (shift right, reduce)
      var lsb = v3 & 1;
      v3 = (v3 >>> 1) | (v2 << 31); v2 = (v2 >>> 1) | (v1 << 31); v1 = (v1 >>> 1) | (v0 << 31); v0 = v0 >>> 1;
      if (lsb) v0 ^= 0xe1000000;
      T[4 * i] = v0; T[4 * i + 1] = v1; T[4 * i + 2] = v2; T[4 * i + 3] = v3;
    }
    for (i = 2; i <= 8; i *= 2)
      for (var j = 1; j < i; j++)
        for (var w = 0; w < 4; w++) T[4 * (i + j) + w] = T[4 * i + w] ^ T[4 * j + w];
    return T;
  }

  function gmulH(Y, T) {                                            // Y ← Y·H, Y as 4 big-endian words
    var b = Y[3] & 255, idx = (b & 15) * 4, rem, lo, hi;
    var z0 = T[idx], z1 = T[idx + 1], z2 = T[idx + 2], z3 = T[idx + 3];
    for (var i = 15; i >= 0; i--) {
      b = (Y[i >> 2] >>> (24 - 8 * (i & 3))) & 255;
      lo = b & 15; hi = b >>> 4;
      if (i !== 15) {
        rem = z3 & 15;
        z3 = (z3 >>> 4) | (z2 << 28); z2 = (z2 >>> 4) | (z1 << 28); z1 = (z1 >>> 4) | (z0 << 28); z0 = (z0 >>> 4) ^ (LAST4[rem] << 16);
        idx = lo * 4; z0 ^= T[idx]; z1 ^= T[idx + 1]; z2 ^= T[idx + 2]; z3 ^= T[idx + 3];
      }
      rem = z3 & 15;
      z3 = (z3 >>> 4) | (z2 << 28); z2 = (z2 >>> 4) | (z1 << 28); z1 = (z1 >>> 4) | (z0 << 28); z0 = (z0 >>> 4) ^ (LAST4[rem] << 16);
      idx = hi * 4; z0 ^= T[idx]; z1 ^= T[idx + 1]; z2 ^= T[idx + 2]; z3 ^= T[idx + 3];
    }
    Y[0] = z0; Y[1] = z1; Y[2] = z2; Y[3] = z3;
  }

  function ghashUpdate(Y, T, data) {
    for (var i = 0; i < data.length; i += 16) {
      var n = Math.min(16, data.length - i), blk = data, o = i;
      if (n < 16) { blk = new Uint8Array(16); blk.set(data.subarray(i)); o = 0; }
      Y[0] ^= (blk[o] << 24) | (blk[o + 1] << 16) | (blk[o + 2] << 8) | blk[o + 3];
      Y[1] ^= (blk[o + 4] << 24) | (blk[o + 5] << 16) | (blk[o + 6] << 8) | blk[o + 7];
      Y[2] ^= (blk[o + 8] << 24) | (blk[o + 9] << 16) | (blk[o + 10] << 8) | blk[o + 11];
      Y[3] ^= (blk[o + 12] << 24) | (blk[o + 13] << 16) | (blk[o + 14] << 8) | blk[o + 15];
      gmulH(Y, T);
    }
  }

  function gcmCore(aes, iv, data, aad, encrypting) {
    if (iv.length !== 12) throw new Error('GCM nonce must be 96 bits');
    if (!aes._ghT) {                                                 // H = E_K(0^128), table cached per key
      var h = new Uint8Array(16);
      aes.encryptBlock(new Uint8Array(16), 0, h, 0);
      aes._ghT = ghashTable(h);
    }
    var T = aes._ghT;
    var j0 = new Uint8Array(16); j0.set(iv); j0[15] = 1;             // J0 = IV ‖ 0^31 ‖ 1
    var c1 = Uint8Array.from(j0); inc32(c1);
    var out = ctrXor(aes, c1, data, inc32);
    var ct = encrypting ? out : data;
    var Y = new Int32Array(4);
    ghashUpdate(Y, T, aad);
    ghashUpdate(Y, T, ct);
    var lens = new Uint8Array(16);                                   // [len(A)]_64 ‖ [len(C)]_64 in bits
    put64(lens, 0, aad.length * 8); put64(lens, 8, ct.length * 8);
    ghashUpdate(Y, T, lens);
    var ej = new Uint8Array(16), tag = new Uint8Array(16);
    aes.encryptBlock(j0, 0, ej, 0);
    for (var i = 0; i < 4; i++) {
      tag[4 * i] = (Y[i] >>> 24) ^ ej[4 * i]; tag[4 * i + 1] = ((Y[i] >>> 16) & 255) ^ ej[4 * i + 1];
      tag[4 * i + 2] = ((Y[i] >>> 8) & 255) ^ ej[4 * i + 2]; tag[4 * i + 3] = (Y[i] & 255) ^ ej[4 * i + 3];
    }
    return { out: out, tag: tag };
  }
  function gcmEncrypt(aes, iv, pt, aad) { var r = gcmCore(aes, iv, pt, aad || new Uint8Array(0), true); return { ct: r.out, tag: r.tag }; }
  function gcmDecrypt(aes, iv, ct, tag, aad) {
    var r = gcmCore(aes, iv, ct, aad || new Uint8Array(0), false);
    if (!U.ctEqual(r.tag, tag)) throw new Error('authentication tag mismatch');
    return r.out;                                                    // released only after the tag verifies
  }

  // ---------- Uniform scheme interface used by the experiments ----------
  // ctx = { aes, macKey }. encrypt → { iv, ct, tag? }. decrypt → { ok, pt? , error? }.
  function etm(inner) {
    return function (ctx, pt, iv) {
      var m = inner(ctx, pt, iv);
      m.tag = CL.hmac(ctx.macKey, U.concat(m.iv, m.ct));             // MAC over IV ‖ ciphertext
      return m;
    };
  }
  function verifyThen(innerDec) {
    return function (ctx, m) {
      var t = CL.hmac(ctx.macKey, U.concat(m.iv, m.ct));
      if (!U.ctEqual(t, m.tag)) return { ok: false, error: 'HMAC verification failed — message rejected before decryption' };
      return innerDec(ctx, m);
    };
  }
  function safe(fn) { return function (ctx, m) { try { return fn(ctx, m); } catch (e) { return { ok: false, error: e.message }; } }; }

  var cbcEnc = function (ctx, pt, iv) { iv = iv || U.randomBytes(16); return { iv: iv, ct: cbcEncrypt(ctx.aes, iv, pt) }; };
  var cbcDec = safe(function (ctx, m) { return { ok: true, pt: cbcDecrypt(ctx.aes, m.iv, m.ct) }; });
  var ctrEnc = function (ctx, pt, iv) { iv = iv || U.randomBytes(16); return { iv: iv, ct: ctrXor(ctx.aes, iv, pt) }; };
  var ctrDec = safe(function (ctx, m) { return { ok: true, pt: ctrXor(ctx.aes, m.iv, m.ct) }; });

  var schemes = {
    ECB: { label: 'AES-ECB', auth: false, ivLen: 0,
      encrypt: function (ctx, pt) { return { iv: new Uint8Array(0), ct: ecbEncrypt(ctx.aes, pt) }; },
      decrypt: safe(function (ctx, m) { return { ok: true, pt: ecbDecrypt(ctx.aes, m.ct) }; }) },
    CBC: { label: 'AES-CBC', auth: false, ivLen: 16, encrypt: cbcEnc, decrypt: cbcDec },
    CFB: { label: 'AES-CFB', auth: false, ivLen: 16,
      encrypt: function (ctx, pt, iv) { iv = iv || U.randomBytes(16); return { iv: iv, ct: cfbEncrypt(ctx.aes, iv, pt) }; },
      decrypt: safe(function (ctx, m) { return { ok: true, pt: cfbDecrypt(ctx.aes, m.iv, m.ct) }; }) },
    OFB: { label: 'AES-OFB', auth: false, ivLen: 16,
      encrypt: function (ctx, pt, iv) { iv = iv || U.randomBytes(16); return { iv: iv, ct: ofbXor(ctx.aes, iv, pt) }; },
      decrypt: safe(function (ctx, m) { return { ok: true, pt: ofbXor(ctx.aes, m.iv, m.ct) }; }) },
    CTR: { label: 'AES-CTR', auth: false, ivLen: 16, encrypt: ctrEnc, decrypt: ctrDec },
    'CBC-HMAC': { label: 'AES-CBC + HMAC-SHA256', auth: true, ivLen: 16, encrypt: etm(cbcEnc), decrypt: verifyThen(cbcDec) },
    'CTR-HMAC': { label: 'AES-CTR + HMAC-SHA256', auth: true, ivLen: 16, encrypt: etm(ctrEnc), decrypt: verifyThen(ctrDec) },
    GCM: { label: 'AES-GCM', auth: true, ivLen: 12,
      encrypt: function (ctx, pt, iv, aad) { iv = iv || U.randomBytes(12); var r = gcmEncrypt(ctx.aes, iv, pt, aad); return { iv: iv, ct: r.ct, tag: r.tag }; },
      decrypt: safe(function (ctx, m) { return { ok: true, pt: gcmDecrypt(ctx.aes, m.iv, m.ct, m.tag, m.aad) }; }) }
  };

  CL.modes = {
    pad: pad, unpad: unpad, inc128: inc128, inc32: inc32,
    ecbEncrypt: ecbEncrypt, ecbDecrypt: ecbDecrypt, ecbRaw: ecbRaw,
    cbcEncrypt: cbcEncrypt, cbcDecrypt: cbcDecrypt,
    cfbEncrypt: cfbEncrypt, cfbDecrypt: cfbDecrypt,
    ofbXor: ofbXor, ctrXor: ctrXor,
    gcmEncrypt: gcmEncrypt, gcmDecrypt: gcmDecrypt, gcmCore: gcmCore, ghashUpdate: ghashUpdate, ghashTable: ghashTable, gmulH: gmulH,
    etm: etm, verifyThen: verifyThen,
    schemes: schemes,
    newContext: function (keyBytes) { return { aes: new CL.AES(keyBytes || U.randomBytes(16)), macKey: U.randomBytes(32) }; }
  };
})(typeof self !== 'undefined' ? self : globalThis);

/* Experiment tasks. Runs inside the benchmark Web Worker (assets/js/worker.js) or, when a
 * worker is unavailable (page opened from disk), on the main thread. Every task reports
 * progress through `progress({done, total, label, row})` so charts can fill in live. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var U = CL.util;
  var tasks = CL.tasks = {};
  var tick = function () { return new Promise(function (r) { setTimeout(r, 0); }); };
  var subtle = g.crypto && g.crypto.subtle;

  function eqBytes(a, b) { a = new Uint8Array(a); b = new Uint8Array(b); if (a.length !== b.length) return false; for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }

  // =====================================================================================
  // PART 1 — AES vs DES (CryptoJS library) and symmetric vs public-key (Web Crypto)
  // =====================================================================================
  function wa(u8) {
    var words = new Array((u8.length + 3) >> 2).fill(0);
    for (var i = 0; i < u8.length; i++) words[i >>> 2] |= u8[i] << (24 - (i % 4) * 8);
    return g.CryptoJS.lib.WordArray.create(words, u8.length);
  }
  function cryptoJs(name, keyLen, ivLen) {
    return async function (data, opt) {
      var C = g.CryptoJS, cipher = C[name];
      var key = wa(U.randomBytes(keyLen)), iv = wa(U.randomBytes(ivLen)), pt = wa(data);
      var cfg = { iv: iv, mode: C.mode.CBC, padding: C.pad.Pkcs7 }, ct, out;
      var enc = U.benchSync(function () { ct = cipher.encrypt(pt, key, cfg).ciphertext; }, opt);
      var dec = U.benchSync(function () { out = cipher.decrypt({ ciphertext: ct }, key, cfg); }, opt);
      return { enc: enc.ms, dec: dec.ms, iters: enc.iters, ok: out.sigBytes === data.length && out.toString() === pt.toString(), head: ct.toString().slice(0, 64), ctLen: ct.sigBytes };
    };
  }
  var rsaNative = null;
  async function rsaKey() {
    if (!rsaNative) rsaNative = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['encrypt', 'decrypt']);
    return rsaNative;
  }
  var SYM = {
    'aes128': { fn: cryptoJs('AES', 16, 16) },
    'aes256': { fn: cryptoJs('AES', 32, 16) },
    'des': { fn: cryptoJs('DES', 8, 8) },
    '3des': { fn: cryptoJs('TripleDES', 24, 8) },
    'aes128-native': { fn: async function (data, opt) {
      var key = await subtle.generateKey({ name: 'AES-CBC', length: 128 }, false, ['encrypt', 'decrypt']), iv = U.randomBytes(16), ct, out;
      var enc = await U.benchAsync(async function () { ct = await subtle.encrypt({ name: 'AES-CBC', iv: iv }, key, data); }, opt);
      var dec = await U.benchAsync(async function () { out = await subtle.decrypt({ name: 'AES-CBC', iv: iv }, key, ct); }, opt);
      return { enc: enc.ms, dec: dec.ms, ok: eqBytes(out, data), head: U.toHex(new Uint8Array(ct).subarray(0, 32)), ctLen: ct.byteLength };
    } },
    'rsa2048': { fn: async function (data, opt) {          // pure public-key: one OAEP block per 190 bytes
      var kp = await rsaKey(), cap = 190, blocks, out;
      var enc = await U.benchAsync(async function () {
        blocks = [];
        for (var i = 0; i < data.length || i === 0; i += cap) blocks.push(await subtle.encrypt({ name: 'RSA-OAEP' }, kp.publicKey, data.subarray(i, i + cap)));
      }, opt);
      var dec = await U.benchAsync(async function () {
        out = [];
        for (var i = 0; i < blocks.length; i++) out.push(new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, kp.privateKey, blocks[i])));
      }, opt);
      return { enc: enc.ms, dec: dec.ms, blocks: blocks.length, ok: eqBytes(U.concat.apply(null, out), data), head: U.toHex(new Uint8Array(blocks[0]).subarray(0, 32)), ctLen: blocks.length * 256 };
    } },
    'hybrid': { fn: async function (data, opt) {           // RSA-OAEP wraps a fresh AES-128-GCM key
      var kp = await rsaKey(), msg, out;
      var enc = await U.benchAsync(async function () {
        var raw = U.randomBytes(16), iv = U.randomBytes(12);
        var k = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
        msg = { iv: iv, ct: await subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, data), wk: await subtle.encrypt({ name: 'RSA-OAEP' }, kp.publicKey, raw) };
      }, opt);
      var dec = await U.benchAsync(async function () {
        var raw = await subtle.decrypt({ name: 'RSA-OAEP' }, kp.privateKey, msg.wk);
        var k = await subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
        out = await subtle.decrypt({ name: 'AES-GCM', iv: msg.iv }, k, msg.ct);
      }, opt);
      return { enc: enc.ms, dec: dec.ms, ok: eqBytes(out, data), head: U.toHex(new Uint8Array(msg.wk).subarray(0, 32)), ctLen: msg.wk.byteLength + 12 + msg.ct.byteLength };
    } }
  };

  // Demo: the same input through every algorithm, rows reported as they finish.
  tasks['sym.demo'] = async function (p, progress) {
    var text = U.utf8(p.text || ' '), size = p.size || text.length, data = new Uint8Array(size);
    for (var i = 0; i < size; i++) data[i] = text[i % text.length];
    var rows = [], opt = { samples: 3, batchMs: 15, budgetMs: 600 };
    for (var a = 0; a < p.algos.length; a++) {
      progress({ done: a, total: p.algos.length, label: p.algos[a] });
      await tick();
      var r = await SYM[p.algos[a]].fn(data, opt);
      var row = { algo: p.algos[a], size: size, enc: r.enc, dec: r.dec, ok: r.ok, head: r.head, ctLen: r.ctLen, blocks: r.blocks };
      rows.push(row); progress({ done: a + 1, total: p.algos.length, row: row });
    }
    return rows;
  };

  tasks['sym.bench'] = async function (p, progress) {
    var rows = [], total = p.algos.length * p.sizes.length, done = 0;
    var opt = { samples: p.samples || 5, batchMs: 30, budgetMs: p.budgetMs || 3000 };
    for (var si = 0; si < p.sizes.length; si++) {
      var size = p.sizes[si], data = U.randomBytes(size);
      for (var ai = 0; ai < p.algos.length; ai++) {
        var a = p.algos[ai];
        if ((a === 'rsa2048') && size > (p.rsaMax || 65536)) { done++; continue; }
        progress({ done: done, total: total, label: a + ' · ' + U.fmtBytes(size) });
        await tick();
        var r = await SYM[a].fn(data, opt);
        var row = { algo: a, size: size, enc: r.enc, dec: r.dec, ok: r.ok, blocks: r.blocks };
        rows.push(row); done++;
        progress({ done: done, total: total, row: row });
      }
    }
    return rows;
  };

  // =====================================================================================
  // PART 2 — RSA vs ECC, implemented from scratch (CL.bn, CL.rsa, CL.ecc)
  // =====================================================================================
  var LEVELS = {
    80: { rsa: 1024, curve: 'secp160r1' }, 112: { rsa: 2048, curve: 'P-224' }, 128: { rsa: 3072, curve: 'P-256' },
    192: { rsa: 7680, curve: 'P-384' }, 256: { rsa: 15360, curve: 'P-521' }
  };
  CL.LEVELS = LEVELS;
  var keys = { rsa: {}, ecc: {} };

  tasks['pk.keygen'] = async function (p, progress) {
    var L = LEVELS[p.level], out = { level: p.level, rsaBits: L.rsa, curve: L.curve };
    var pre = CL.data && CL.data.rsaKeys && CL.data.rsaKeys[L.rsa];
    if (p.level >= 192 && !pre) throw new Error('No pre-generated RSA-' + L.rsa + ' key is bundled; run tools/gen-rsa-keys.mjs');
    if (pre && (p.level >= 192)) {
      keys.rsa[p.level] = CL.rsa.deserialize(pre);
      out.rsaMs = pre.genMs; out.rsaRuns = [pre.genMs]; out.pregen = true; out.rsaStats = pre.stats; out.env = pre.env;
    } else {
      var runs = [], stats = [];
      for (var i = 0; i < (p.runs || 3); i++) {
        progress({ label: 'RSA-' + L.rsa + ' key generation ' + (i + 1) + '/' + (p.runs || 3) });
        await tick();
        var k = CL.rsa.generateKey(L.rsa);
        runs.push(k.genMs); stats.push(k.stats); keys.rsa[p.level] = k;
      }
      out.rsaMs = U.median(runs); out.rsaRuns = runs; out.rsaStats = stats[stats.length - 1];
    }
    progress({ label: L.curve + ' key generation' });
    await tick();
    var c = CL.ecc.curve(L.curve), ek;
    var b = U.benchSync(function () { ek = c.generateKey(); }, { samples: 5, batchMs: 30, budgetMs: 1500 });
    keys.ecc[p.level] = ek; out.eccMs = b.ms;
    var rk = keys.rsa[p.level];
    out.rsaKey = { n: rk.n.toString(16), e: rk.e.toString(), d: rk.d.toString(16), p: rk.p.toString(16), q: rk.q.toString(16) };
    out.eccKey = { d: ek.d.toString(16), Qx: ek.Q.x.toString(16), Qy: ek.Q.y.toString(16) };
    return out;
  };

  tasks['pk.ops'] = async function (p, progress) {
    var L = LEVELS[p.level], rk = keys.rsa[p.level], ek = keys.ecc[p.level], c = CL.ecc.curve(L.curve);
    if (!rk || !ek) throw new Error('generate keys first');
    var opt = { samples: p.samples || 5, batchMs: 30, budgetMs: p.level >= 192 ? 6000 : 2500 };
    var msg = U.randomBytes(16), doc = U.utf8('CSE721 signed document'), r = { level: p.level }, ct, ec, sig, es;
    var steps = [
      ['rsaEnc', 'RSA-OAEP encrypt', function () { ct = CL.rsa.oaepEncrypt(rk, msg); }],
      ['rsaDec', 'RSA-OAEP decrypt (CRT)', function () { CL.rsa.oaepDecrypt(rk, ct); }],
      ['rsaDecPlain', 'RSA decrypt without CRT', function () { CL.rsa.oaepDecrypt(rk, ct, true); }],
      ['eccEnc', 'EC-ElGamal encrypt', function () { ec = c.elgamalEncrypt(ek.Q, msg); }],
      ['eccDec', 'EC-ElGamal decrypt', function () { c.elgamalDecrypt(ek.d, ec); }],
      ['rsaSign', 'RSA sign', function () { sig = CL.rsa.sign(rk, doc); }],
      ['rsaVerify', 'RSA verify', function () { CL.rsa.verify(rk, doc, sig); }],
      ['ecdsaSign', 'ECDSA sign', function () { es = c.sign(ek.d, doc); }],
      ['ecdsaVerify', 'ECDSA verify', function () { c.verify(ek.Q, doc, es); }],
      ['ecdh', 'ECDH shared secret', function () { c.ecdh(ek.d, ek.Q); }]
    ];
    if (p.encOnly) steps = steps.filter(function (st) { return /^(rsa|ecc)(Enc|Dec)$/.test(st[0]); });   // encryption and decryption only
    for (var i = 0; i < steps.length; i++) {
      if (steps[i][0] === 'rsaDecPlain' && p.level > 128 && !p.noCrtHeavy) continue;
      progress({ done: i, total: steps.length, label: steps[i][1] + ' · ' + p.level + '-bit level' });
      await tick();
      r[steps[i][0]] = U.benchSync(steps[i][2], opt).ms;
    }
    r.okRsa = U.toHex(CL.rsa.oaepDecrypt(rk, ct)) === U.toHex(msg) && (!sig || CL.rsa.verify(rk, doc, sig));
    r.okEcc = U.toHex(c.elgamalDecrypt(ek.d, ec)) === U.toHex(msg) && (!es || c.verify(ek.Q, doc, es));
    return r;
  };

  // Playground: encrypt a text with the keys held for this level, return everything to display.
  tasks['pk.demo'] = async function (p) {
    var L = LEVELS[p.level], rk = keys.rsa[p.level], ek = keys.ecc[p.level], c = CL.ecc.curve(L.curve), B = CL.bn;
    if (!rk || !ek) throw new Error('generate keys first');
    var data = U.utf8(p.text), t0 = U.now();
    var rb = CL.rsa.encryptLong(rk, data), t1 = U.now(), rd = CL.rsa.decryptLong(rk, rb), t2 = U.now();
    var eb = c.encryptLong(ek.Q, data), t3 = U.now(), ed = c.decryptLong(ek.d, eb), t4 = U.now();
    var again = CL.rsa.oaepEncrypt(rk, data.subarray(0, Math.min(data.length, CL.rsa.maxOaep(rk))));
    var sig = null;
    if (!p.noSig) {                                     // optional: also time signing and verifying
      var o = { samples: 3, batchMs: 10, budgetMs: 300 }, rs, es;
      var rSign = U.benchSync(function () { rs = CL.rsa.sign(rk, data); }, o).ms, rVer = U.benchSync(function () { CL.rsa.verify(rk, data, rs); }, o).ms;
      var eSign = U.benchSync(function () { es = c.sign(ek.d, data); }, o).ms, eVer = U.benchSync(function () { c.verify(ek.Q, data, es); }, o).ms;
      sig = { rsaSign: rSign, rsaVerify: rVer, eccSign: eSign, eccVerify: eVer, rsaBytes: rk.k, eccBytes: 2 * c.orderBytes,
        rsaOk: CL.rsa.verify(rk, data, rs), eccOk: c.verify(ek.Q, data, es), eccR: es.r.toString(16), rsaSig: U.toHex(rs) };
    }
    return {
      sig: sig,
      rsa: { blocks: rb.map(function (b) { return U.toHex(b); }), bytes: rb.length * rk.k, cap: CL.rsa.maxOaep(rk), dec: U.fromUtf8(rd), encMs: t1 - t0, decMs: t2 - t1, again: U.toHex(again) },
      ecc: { blocks: eb.map(function (b) { return { c1x: b.C1.x.toString(16), c2x: b.C2.x.toString(16) }; }), bytes: eb.length * 2 * (c.fieldBytes + 1), cap: c.blockCapacity(), dec: U.fromUtf8(ed), encMs: t3 - t2, decMs: t4 - t3 },
      textbook: { m: B.fromBytes(data.subarray(0, 8)).toString(16), c1: CL.rsa.encryptInt(rk, B.fromBytes(data.subarray(0, 8))).toString(16).slice(0, 48) }
    };
  };

  tasks['pk.sizes'] = async function (p, progress) {
    var L = LEVELS[p.level], rk = keys.rsa[p.level], ek = keys.ecc[p.level], c = CL.ecc.curve(L.curve);
    if (!rk || !ek) throw new Error('generate keys first');
    var opt = { samples: p.samples || 3, batchMs: 30, budgetMs: 2500 }, rows = [], total = p.sizes.length * 4, done = 0;
    for (var i = 0; i < p.sizes.length; i++) {
      var size = p.sizes[i], data = U.randomBytes(size), m;
      var schemes = [
        ['rsa-block', function () { m = CL.rsa.encryptLong(rk, data); }, function () { return CL.rsa.decryptLong(rk, m); }],
        ['ecc-block', function () { m = c.encryptLong(ek.Q, data); }, function () { return c.decryptLong(ek.d, m); }],
        ['rsa-hybrid', function () { m = CL.rsa.hybridEncrypt(rk, data); }, function () { return CL.rsa.hybridDecrypt(rk, m); }],
        ['ecies', function () { m = c.eciesEncrypt(ek.Q, data); }, function () { return c.eciesDecrypt(ek.d, m); }]
      ];
      for (var s = 0; s < schemes.length; s++) {
        if (p.blockMax && size > p.blockMax && /block/.test(schemes[s][0])) { done++; continue; }
        progress({ done: done, total: total, label: schemes[s][0] + ' · ' + U.fmtBytes(size) });
        await tick();
        var enc = U.benchSync(schemes[s][1], opt).ms, out, dec = U.benchSync(function () { out = schemes[s][2](); }, opt).ms;
        var row = { scheme: schemes[s][0], size: size, enc: enc, dec: dec, ok: U.toHex(out) === U.toHex(data), blocks: Array.isArray(m) ? m.length : 1 };
        rows.push(row); done++;
        progress({ done: done, total: total, row: row });
      }
    }
    return rows;
  };

  function b64u(s) { return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), function (ch) { return ch.charCodeAt(0); }); }

  // Interoperability: our from-scratch outputs checked by the platform's native implementation.
  tasks['pk.selftest'] = async function (p, progress) {
    var out = [], B = CL.bn, hex = U.toHex;
    function rec(name, pass, detail) { out.push({ name: name, pass: !!pass, detail: detail || '' }); progress({ row: out[out.length - 1] }); }
    rec('SHA-256("abc") matches FIPS 180-4 vector', hex(CL.sha256(U.utf8('abc'))) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    var d = U.randomBytes(1000);
    rec('SHA-256 of 1000 random bytes = Web Crypto digest', hex(CL.sha256(d)) === hex(new Uint8Array(await subtle.digest('SHA-256', d))));
    progress({ label: 'RSA-2048 key generation' }); await tick();
    var rk = keys.rsa[112] || CL.rsa.generateKey(2048), m = U.randomBytes(64);
    var wPriv = await subtle.importKey('jwk', Object.assign(CL.rsa.toJwk(rk, true), { alg: 'RSA-OAEP-256' }), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    var wPub = await subtle.importKey('jwk', Object.assign(CL.rsa.toJwk(rk, false), { alg: 'RSA-OAEP-256' }), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    rec('Our RSA-OAEP ciphertext decrypted by Web Crypto', hex(new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, wPriv, CL.rsa.oaepEncrypt(rk, m)))) === hex(m), 'RSA-2048, SHA-256');
    rec('Web Crypto RSA-OAEP ciphertext decrypted by our code', hex(CL.rsa.oaepDecrypt(rk, new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, wPub, m)))) === hex(m), 'CRT decryption');
    var vPub = await subtle.importKey('jwk', Object.assign(CL.rsa.toJwk(rk, false), { alg: 'RS256' }), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    rec('Our RSA PKCS#1 v1.5 signature verified by Web Crypto', await subtle.verify('RSASSA-PKCS1-v1_5', vPub, CL.rsa.sign(rk, m), m));
    var names = ['P-256', 'P-384', 'P-521'];
    for (var i = 0; i < names.length; i++) {
      var name = names[i], c = CL.ecc.curve(name), k = c.generateKey();
      progress({ label: name + ' interoperability' }); await tick();
      var theirs = await subtle.generateKey({ name: 'ECDH', namedCurve: name }, true, ['deriveBits']);
      var tj = await subtle.exportKey('jwk', theirs.publicKey);
      var Qt = { x: B.fromBytes(b64u(tj.x)), y: B.fromBytes(b64u(tj.y)) };
      var ours = await subtle.importKey('jwk', Object.assign(c.toJwk(k, false), { key_ops: [] }), { name: 'ECDH', namedCurve: name }, true, []);
      var ref = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: ours }, theirs.privateKey, c.fieldBytes * 8));
      rec(name + ' ECDH shared secret equals Web Crypto', hex(c.ecdh(k.d, Qt)) === hex(ref), 'our d × their Q = their d × our Q');
      var pub = await subtle.importKey('jwk', Object.assign(c.toJwk(k, false), { key_ops: ['verify'] }), { name: 'ECDSA', namedCurve: name }, true, ['verify']);
      rec(name + ' ECDSA signature verified by Web Crypto', await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, c.sigBytes(c.sign(k.d, m)), m));
    }
    ['secp160r1', 'P-224'].forEach(function (name) {
      var c = CL.ecc.curve(name);
      rec(name + ': G on curve and (n−1)·G + G = ∞', c.isOnCurve(c.G) && c.add(c.mul(c.n - 1n, c.G), c.G) === null, 'not in Web Crypto; checked algebraically');
    });
    return out;
  };

  // =====================================================================================
  // PART 3 — modes of operation (own AES core) and native Web Crypto reference
  // =====================================================================================
  tasks['modes.bench'] = async function (p, progress) {
    var rows = [], natives = p.native || [], total = p.sizes.length * (p.modes.length + natives.length), done = 0;
    var opt = { samples: p.samples || 5, batchMs: 30, budgetMs: 2500 };
    for (var si = 0; si < p.sizes.length; si++) {
      var size = p.sizes[si], data = U.randomBytes(size), key = U.randomBytes(16);
      for (var mi = 0; mi < p.modes.length; mi++) {
        var name = p.modes[mi], s = CL.modes.schemes[name], ctx = CL.modes.newContext(key), m, out;
        progress({ done: done, total: total, label: s.label + ' · ' + U.fmtBytes(size) }); await tick();
        var enc = U.benchSync(function () { m = s.encrypt(ctx, data); }, opt).ms;
        var dec = U.benchSync(function () { out = s.decrypt(ctx, m); }, opt).ms;
        var row = { mode: name, impl: 'own', size: size, enc: enc, dec: dec, ok: out.ok && eqBytes(out.pt, data) };
        rows.push(row); done++; progress({ done: done, total: total, row: row });
      }
      for (var ni = 0; ni < natives.length; ni++) {
        var alg = natives[ni], k = await subtle.importKey('raw', key, alg, false, ['encrypt', 'decrypt']);
        var params = alg === 'AES-CBC' ? { name: alg, iv: U.randomBytes(16) } : alg === 'AES-CTR' ? { name: alg, counter: U.randomBytes(16), length: 64 } : { name: alg, iv: U.randomBytes(12) };
        var ct, back;
        progress({ done: done, total: total, label: alg + ' (Web Crypto) · ' + U.fmtBytes(size) }); await tick();
        var e2 = (await U.benchAsync(async function () { ct = await subtle.encrypt(params, k, data); }, opt)).ms;
        var d2 = (await U.benchAsync(async function () { back = await subtle.decrypt(params, k, ct); }, opt)).ms;
        var row2 = { mode: alg.replace('AES-', ''), impl: 'native', size: size, enc: e2, dec: d2, ok: eqBytes(back, data) };
        rows.push(row2); done++; progress({ done: done, total: total, row: row2 });
      }
    }
    return rows;
  };

  // =====================================================================================
  // BONUS — substitution cipher: success rate against ciphertext length (held-out text)
  // =====================================================================================
  tasks['subst.experiment'] = async function (p, progress) {
    var S = CL.subst, passages = CL.data.heldOut.slice(0, p.trials || 8), rows = [], total = p.lengths.length * passages.length, done = 0;
    for (var li = 0; li < p.lengths.length; li++) {
      var L = p.lengths[li], acc = [], fq = [], ms = [], solved = 0;
      for (var pi = 0; pi < passages.length; pi++) {
        var text = '', n = 0, src = passages[pi];
        for (var i = 0; i < src.length && n < L; i++) { text += src[i]; if (/[a-z]/i.test(src[i])) n++; }
        var key = S.randomKey(), ct = S.encrypt(text, key);
        progress({ done: done, total: total, label: L + ' letters · passage ' + (pi + 1) }); await tick();
        var t0 = U.now(), r = S.solve(ct, { maxRestarts: p.maxRestarts || 40 }), t = U.now() - t0;
        var a = S.accuracy(text, ct, r.key);
        acc.push(a); fq.push(S.accuracy(text, ct, r.freqKey)); ms.push(t); if (a >= 0.99) solved++;
        done++;
      }
      var mean = function (x) { return x.reduce(function (s, v) { return s + v; }, 0) / x.length; };
      var row = { len: L, acc: mean(acc), freq: mean(fq), ms: U.median(ms), solved: solved / passages.length, min: Math.min.apply(null, acc) };
      rows.push(row); progress({ done: done, total: total, row: row });
    }
    return rows;
  };
})(typeof self !== 'undefined' ? self : globalThis);

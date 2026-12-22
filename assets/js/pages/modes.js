/* Q3 page logic: tamper lab, mode explorer, ECB image leak, benchmark, the integrity
 * attacks (payment attack, nonce reuse, padding oracle) and the correctness check. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE, M = CL.modes;
  UI.init('q3');
  var $ = function (id) { return document.getElementById(id); };
  var hex = U.toHex, unhex = U.fromHex;
  function x(n) { return n >= 100 ? Math.round(n).toLocaleString('en') : n >= 10 ? n.toFixed(0) : n.toFixed(1); }
  function printable(b) { return b >= 32 && b < 127 ? String.fromCharCode(b) : '·'; }
  function asText(bytes) { return Array.from(bytes, printable).join(''); }

  // ------------------------------------------------------------------ live demo: tamper lab
  var TL = [['ECB', 'ECB'], ['CBC', 'CBC'], ['CFB', 'CFB'], ['OFB', 'OFB'], ['CTR', 'CTR'], ['GCM', 'GCM'], ['CBC-HMAC', 'CBC + HMAC'], ['CTR-HMAC', 'CTR + HMAC']];
  var RULE = {
    ECB: 'C[i] = E(P[i]). No IV, no tag.', CBC: 'C[i] = E(P[i] ⊕ C[i−1]), C[0] = IV. No tag.', CFB: 'C[i] = P[i] ⊕ E(C[i−1]). No tag.',
    OFB: 'Keystream S[i] = E(S[i−1]), C = P ⊕ S. No tag.', CTR: 'C[i] = P[i] ⊕ E(IV + i). No tag.',
    GCM: 'CTR encryption plus a 16-byte GHASH tag over the ciphertext.', 'CBC-HMAC': 'CBC encryption plus a 32-byte HMAC-SHA256 tag over IV ‖ C.', 'CTR-HMAC': 'CTR encryption plus a 32-byte HMAC-SHA256 tag over IV ‖ C.'
  };
  var tl = { mode: 'CBC', ctx: M.newContext(), m: null, mask: null, pt: null, how: null };
  TL.forEach(function (t) {
    $('tl-modes').appendChild(UI.h('button', { type: 'button', role: 'radio', 'data-k': t[0], class: M.schemes[t[0]].auth ? 'auth' : '', text: t[1], onclick: function () { tl.mode = t[0]; tlEncrypt(); } }));
  });
  function xorInto(a, b) { var o = Uint8Array.from(a); for (var i = 0; i < o.length; i++) o[i] ^= b[i]; return o; }
  function tlEncrypt() {
    tl.pt = U.utf8($('tl-msg').value || ' ');
    tl.m = M.schemes[tl.mode].encrypt(tl.ctx, tl.pt);
    tl.mask = { iv: new Uint8Array(tl.m.iv.length), ct: new Uint8Array(tl.m.ct.length), tag: new Uint8Array(tl.m.tag ? tl.m.tag.length : 0) };
    tl.how = null; tlDraw();
  }
  function rowsOf(part, label, bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += 16) {
      var cells = '';
      for (var j = i; j < Math.min(i + 16, bytes.length); j++) {
        var v = bytes[j] ^ tl.mask[part][j];
        cells += '<button type="button" data-p="' + part + '" data-i="' + j + '" class="' + (tl.mask[part][j] ? 'flip' : '') + '" aria-label="' + label + ' byte ' + j + '">' + (v < 16 ? '0' : '') + v.toString(16) + '</button>';
      }
      out += '<div class="blockrow"><div class="nm">' + label + (bytes.length > 16 ? ' <small>bytes ' + i + '–' + (Math.min(i + 16, bytes.length) - 1) + '</small>' : '') + '</div><div class="cells">' + cells + '</div></div>';
    }
    return out;
  }
  function tlDraw() {
    var s = M.schemes[tl.mode], m = tl.m;
    $('tl-modes').querySelectorAll('button').forEach(function (b) { b.setAttribute('aria-checked', b.dataset.k === tl.mode ? 'true' : 'false'); });
    $('tl-rule').textContent = s.label + ': ' + RULE[tl.mode];
    $('tl-ct').innerHTML = (m.iv.length ? rowsOf('iv', m.iv.length === 12 ? 'Nonce' : 'IV', m.iv) : '') + rowsOf('ct', 'Ciphertext', m.ct) + (m.tag ? rowsOf('tag', 'Tag', m.tag) : '');
    var edited = ['iv', 'ct', 'tag'].reduce(function (n, k) { return n + Array.from(tl.mask[k]).filter(Boolean).length; }, 0);
    var r = s.decrypt(tl.ctx, { iv: xorInto(m.iv, tl.mask.iv), ct: xorInto(m.ct, tl.mask.ct), tag: m.tag ? xorInto(m.tag, tl.mask.tag) : undefined });
    var out = '';
    if (!r.ok) {
      var pad = /padding/i.test(r.error);
      out = '<div class="verdict ' + (pad ? 'verdict--err' : 'verdict--rej') + '"><b>' + (pad ? 'Error' : 'Rejected') + '</b><span>' + UI.esc(pad ? 'Decryption failed: invalid padding. The receiver got garbage, and this error message is itself a leak (padding oracle, below).' : r.error.replace(' — ', '. ').replace('authentication tag mismatch', 'Tag check failed, so nothing was decrypted or released.')) + '</span></div>';
      $('tl-sum').textContent = edited + ' byte' + (edited === 1 ? '' : 's') + ' edited, and the receiver ' + (pad ? 'hit a padding error.' : 'noticed.');
    } else {
      var changed = 0, cells = '';
      for (var i = 0; i < r.pt.length; i++) {
        var diff = r.pt[i] !== tl.pt[i];
        if (diff) changed++;
        cells += '<span class="' + (diff ? 'garb' : '') + '">' + UI.esc(printable(r.pt[i])) + '</span>';
      }
      var txt = asText(r.pt);
      out = '<div class="verdict ' + (edited ? 'verdict--acc' : 'verdict--ok') + '"><b>' + (edited ? 'Accepted' : 'Delivered') + '</b><span>' + (edited ? 'The receiver cannot tell the message was changed. It reads:' : 'Untouched ciphertext decrypts to the original message:') + ' <code>' + UI.esc(txt) + '</code></span></div>' +
        '<div class="blockrow"><div class="nm">Plaintext</div><div class="cells cells--txt">' + cells + '</div></div>';
      $('tl-sum').textContent = edited ? edited + ' byte' + (edited === 1 ? '' : 's') + ' edited → ' + changed + ' plaintext byte' + (changed === 1 ? '' : 's') + ' changed, and the message was accepted.' + (tl.how ? ' ' + tl.how : '') : 'Nothing edited yet.';
    }
    $('tl-out').innerHTML = out;
  }
  $('tl-ct').addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) return;
    var part = b.dataset.p, i = +b.dataset.i;
    tl.mask[part][i] = tl.mask[part][i] ? 0 : 1; tl.how = null; tlDraw();
  });
  function tlAttack() {
    var goal = U.utf8('990100'), pt = tl.pt, s = M.schemes[tl.mode];
    if (pt.length < 10) return;
    tl.mask.iv.fill(0); tl.mask.ct.fill(0); tl.mask.tag.fill(0);
    if (tl.mode === 'ECB') {
      var evil = Uint8Array.from(pt); evil.set(goal, 4);
      var other = s.encrypt(tl.ctx, evil);
      for (var i = 0; i < 16; i++) tl.mask.ct[i] = tl.m.ct[i] ^ other.ct[i];
      tl.how = 'ECB: block 1 was swapped for block 1 of another payment encrypted under the same key.';
    } else {
      var part = tl.mode === 'CBC' || tl.mode === 'CBC-HMAC' ? 'iv' : 'ct';
      for (var j = 0; j < 6; j++) tl.mask[part][4 + j] = pt[4 + j] ^ goal[j];
      tl.how = 'The attacker XORed (old digits ⊕ new digits) into ' + (part === 'iv' ? 'the IV' : 'the ciphertext') + ' at bytes 4–9.';
    }
    tlDraw();
  }
  $('tl-attack').addEventListener('click', tlAttack);
  $('tl-new').addEventListener('click', function () { tl.ctx = M.newContext(); tlEncrypt(); });
  $('tl-msg').addEventListener('input', tlEncrypt);
  tlEncrypt();

  // ------------------------------------------------------------------ mode explorer
  var INFO = {
    ECB: ['mode-ECB', [['Rule', 'C[i] = E<sub>K</sub>(P[i])'], ['Leaks', 'Equal plaintext blocks give equal ciphertext blocks (see the picture below).'], ['Tampering', 'Blocks can be reordered, replayed or spliced in from other messages.'], ['Verdict', '<span class="no">Do not use</span>']]],
    CBC: ['mode-CBC', [['Rule', 'C[i] = E<sub>K</sub>(P[i] ⊕ C[i−1]), C[0] = IV'], ['IV', 'Must be unpredictable (the BEAST attack used a predictable one).'], ['Tampering', 'Flipping an IV bit flips the same bit of P[1].'], ['Verdict', '<span class="mid">Only with a MAC</span>']]],
    'CBC-dec': ['mode-CBC-dec', [['Rule', 'P[i] = D<sub>K</sub>(C[i]) ⊕ C[i−1]'], ['Parallel', 'Yes: every C[i] is available at once.'], ['Padding', 'Checking the padding after decryption creates the padding oracle.']]],
    CFB: ['mode-CFB', [['Rule', 'C[i] = P[i] ⊕ E<sub>K</sub>(C[i−1])'], ['Properties', 'No padding; decryption parallel; recovers one block after an error.'], ['Verdict', '<span class="mid">Only with a MAC</span>']]],
    OFB: ['mode-OFB', [['Rule', 'S[i] = E<sub>K</sub>(S[i−1]), C[i] = P[i] ⊕ S[i]'], ['Properties', 'Keystream does not depend on the data; can be precomputed.'], ['Tampering', 'A flipped bit flips exactly that plaintext bit.'], ['Verdict', '<span class="mid">Only with a MAC</span>']]],
    CTR: ['mode-CTR', [['Rule', 'C[i] = P[i] ⊕ E<sub>K</sub>(ctr + i)'], ['Properties', 'Fully parallel, random access, no padding; encryption = decryption.'], ['Tampering', 'A flipped bit flips exactly that plaintext bit.'], ['Verdict', '<span class="mid">Only with a MAC</span>; never repeat a counter']]],
    GCM: ['mode-GCM', [['Rule', 'C = CTR<sub>K</sub>(P), T = GHASH<sub>H</sub>(A, C) ⊕ E<sub>K</sub>(J0)'], ['Security', 'Confidentiality and integrity in one mode (AEAD), one key, 128-bit tag.'], ['Nonce', '96 bits, never repeated under one key.'], ['Verdict', '<span class="yes">Recommended</span> (TLS 1.3 default)']]],
    ETM: ['mode-ETM', [['Rule', 'C = Enc<sub>K1</sub>(P), T = HMAC<sub>K2</sub>(IV ‖ C)'], ['Order', 'The tag is checked before anything is decrypted.'], ['Keys', 'Two independent keys: AES-128 and a 256-bit HMAC key.'], ['Verdict', '<span class="yes">Sound</span>: our CBC + HMAC and CTR + HMAC']]]
  };
  var NAMES = { ECB: 'ECB', CBC: 'CBC', 'CBC-dec': 'CBC decrypt', CFB: 'CFB', OFB: 'OFB', CTR: 'CTR', GCM: 'GCM', ETM: 'Encrypt-then-MAC' };
  function showMode(k) {
    $('mode-fig').innerHTML = CL.diagrams.render(INFO[k][0]);
    $('mode-kv').innerHTML = UI.kv(INFO[k][1]);
    $('mode-tabs').querySelectorAll('button').forEach(function (b) { b.setAttribute('aria-selected', b.dataset.k === k ? 'true' : 'false'); });
  }
  Object.keys(INFO).forEach(function (k) {
    $('mode-tabs').appendChild(UI.h('button', { type: 'button', role: 'tab', 'data-k': k, text: NAMES[k], onclick: function () { showMode(k); } }));
  });
  showMode('CBC');

  // ------------------------------------------------------------------ ECB image leak
  function builtinImage() {
    var c = document.createElement('canvas'); c.width = 192; c.height = 144;
    var g = c.getContext('2d');
    g.fillStyle = '#ffffff'; g.fillRect(0, 0, 192, 144);
    g.fillStyle = '#ff5f00'; g.fillRect(0, 0, 192, 28);
    g.fillStyle = '#141414'; g.font = '800 20px Archivo, Arial, sans-serif'; g.textBaseline = 'middle'; g.fillText('CSE721', 10, 15);
    g.fillStyle = '#141414'; g.fillRect(28, 76, 64, 52);
    g.strokeStyle = '#141414'; g.lineWidth = 10; g.beginPath(); g.arc(60, 76, 22, Math.PI, 0); g.stroke();
    g.fillStyle = '#ff5f00'; g.beginPath(); g.arc(60, 98, 8, 0, Math.PI * 2); g.fill(); g.fillRect(56, 100, 8, 16);
    g.fillStyle = '#257de0'; g.fillRect(112, 44, 64, 28);
    g.fillStyle = '#ff5f00'; g.beginPath(); g.moveTo(112, 128); g.lineTo(176, 128); g.lineTo(144, 80); g.closePath(); g.fill();
    return g.getImageData(0, 0, 192, 144);
  }
  function encryptPixels(img, mode, aes) {
    var data = new Uint8Array(img.data.buffer.slice(0)), out;
    var n = data.length - (data.length % 16), body = data.subarray(0, n);
    if (mode === 'ECB') out = M.ecbRaw(aes, body);
    else if (mode === 'CBC') out = M.cbcEncrypt(aes, U.randomBytes(16), body, true);
    else if (mode === 'CTR') out = M.ctrXor(aes, U.randomBytes(16), body);
    else out = M.gcmEncrypt(aes, U.randomBytes(12), body).ct;
    var res = new Uint8ClampedArray(data.length); res.set(out); res.set(data.subarray(n), n);
    for (var i = 3; i < res.length; i += 4) res[i] = 255;
    return new ImageData(res, img.width, img.height);
  }
  function showImages(host, img, modes, aes) {
    host.innerHTML = '';
    [['Original', null]].concat(modes.map(function (m) { return ['AES-' + m, m]; })).forEach(function (pair) {
      var c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
      c.getContext('2d').putImageData(pair[1] ? encryptPixels(img, pair[1], aes) : img, 0, 0);
      c.setAttribute('role', 'img'); c.setAttribute('aria-label', pair[0] + ' image');
      host.appendChild(UI.h('figure', {}, [c, UI.h('figcaption', { class: 'cond-line', html: '<b>' + pair[0] + '</b>' + (pair[1] === 'ECB' ? ' · equal blocks stay equal' : pair[1] ? ' · random IV' : ' · ' + img.width + ' × ' + img.height + ' px') })]));
    });
  }
  var labKey = new CL.AES(U.randomBytes(16)), labImg = null;
  function labDraw() { showImages($('lab-imgs'), labImg, ['ECB', 'CBC', 'GCM'], labKey); }
  (document.fonts ? document.fonts.ready : Promise.resolve()).then(function () {
    labImg = builtinImage(); labDraw();
    $('img-note').textContent = 'Flat-colour graphics leak the most. Photographs leak less, because neighbouring pixels rarely form identical 16-byte blocks.';
  });
  $('img-file').addEventListener('change', function () {
    var f = this.files && this.files[0]; if (!f) return;
    var im = new Image(), url = URL.createObjectURL(f);
    im.onload = function () {
      var w = Math.min(320, im.naturalWidth), h = Math.max(4, Math.round(im.naturalHeight * w / im.naturalWidth));
      w -= w % 4;
      var c = document.createElement('canvas'); c.width = w; c.height = h;
      var g = c.getContext('2d'); g.drawImage(im, 0, 0, w, h);
      labImg = g.getImageData(0, 0, w, h); URL.revokeObjectURL(url); labDraw();
      $('img-note').textContent = 'Your image, scaled to ' + w + ' × ' + h + ' px and encrypted locally. Nothing was uploaded.';
    };
    im.src = url;
  });
  $('img-reset').addEventListener('click', function () { labImg = builtinImage(); labDraw(); $('img-note').textContent = 'Built-in image.'; });
  $('img-rekey').addEventListener('click', function () { labKey = new CL.AES(U.randomBytes(16)); labDraw(); });

  // ------------------------------------------------------------------ correctness check
  $('st-run').addEventListener('click', async function () {
    var rows = [], st = UI.status($('st-status')), btn = this; btn.disabled = true; $('st-table').style.display = '';
    var rec = function (name, pass, detail) { rows.push({ name: name, pass: !!pass, detail: detail || '' }); };
    try {
      var K = unhex('2b7e151628aed2a6abf7158809cf4f3c'), p1 = unhex('6bc1bee22e409f96e93d7e117393172a'), iv = unhex('000102030405060708090a0b0c0d0e0f');
      var aes = new CL.AES(K), out = new Uint8Array(16);
      new CL.AES(unhex('000102030405060708090a0b0c0d0e0f')).encryptBlock(unhex('00112233445566778899aabbccddeeff'), 0, out, 0);
      rec('AES-128 block (FIPS-197 C.1)', hex(out) === '69c4e0d86a7b0430d8cdb78070b4c55a', 'own T-table AES');
      rec('ECB (SP 800-38A F.1.1)', hex(M.ecbRaw(aes, p1)) === '3ad77bb40d7a3660a89ecaf32466ef97', 'block 1');
      rec('CBC (SP 800-38A F.2.1)', hex(M.cbcEncrypt(aes, iv, p1, true)) === '7649abac8119b246cee98e9b12e9197d', 'block 1');
      rec('CFB-128 (SP 800-38A F.3.13)', hex(M.cfbEncrypt(aes, iv, p1)) === '3b3fd92eb72dad20333449f8e83cfb4a', 'block 1');
      rec('OFB (SP 800-38A F.4.1)', hex(M.ofbXor(aes, iv, p1)) === '3b3fd92eb72dad20333449f8e83cfb4a', 'block 1');
      rec('CTR (SP 800-38A F.5.1)', hex(M.ctrXor(aes, unhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), p1)) === '874d6191b620e3261bef6864990db6ce', 'block 1');
      var z = M.gcmEncrypt(new CL.AES(new Uint8Array(16)), new Uint8Array(12), new Uint8Array(16));
      rec('GCM (McGrew–Viega test case 2)', hex(z.ct) === '0388dace60b6a392f328c2b971b2fe78' && hex(z.tag) === 'ab6e47d42cec13bdf53a67b21257bddf', 'zero key, nonce and block');
      var sub = crypto.subtle, key = U.randomBytes(16), data = U.randomBytes(1000), aad = U.randomBytes(20), a2 = new CL.AES(key);
      var kc = await sub.importKey('raw', key, 'AES-CBC', false, ['encrypt', 'decrypt']);
      var kt = await sub.importKey('raw', key, 'AES-CTR', false, ['encrypt']);
      var kg = await sub.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']);
      var iv16 = U.randomBytes(16), iv12 = U.randomBytes(12);
      rec('CBC + PKCS#7 equals Web Crypto', hex(M.cbcEncrypt(a2, iv16, data)) === hex(new Uint8Array(await sub.encrypt({ name: 'AES-CBC', iv: iv16 }, kc, data))), '1000 random bytes');
      rec('CTR equals Web Crypto', hex(M.ctrXor(a2, iv16, data)) === hex(new Uint8Array(await sub.encrypt({ name: 'AES-CTR', counter: iv16, length: 128 }, kt, data))), '128-bit counter');
      var g = M.gcmEncrypt(a2, iv12, data, aad), w = new Uint8Array(await sub.encrypt({ name: 'AES-GCM', iv: iv12, additionalData: aad }, kg, data));
      rec('GCM ciphertext and tag equal Web Crypto', hex(U.concat(g.ct, g.tag)) === hex(w), 'with 20 bytes of associated data');
      rec('Web Crypto decrypts our GCM output', hex(new Uint8Array(await sub.decrypt({ name: 'AES-GCM', iv: iv12, additionalData: aad }, kg, U.concat(g.ct, g.tag)))) === hex(data));
      var mk = U.randomBytes(32), hk = await sub.importKey('raw', mk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      rec('HMAC-SHA256 equals Web Crypto', hex(CL.hmac(mk, data)) === hex(new Uint8Array(await sub.sign('HMAC', hk, data))));
      ['CBC-HMAC', 'CTR-HMAC', 'GCM'].forEach(function (n) {
        var s = M.schemes[n], ctx = M.newContext(key), m = s.encrypt(ctx, data); m.ct[500] ^= 1;
        var r = s.decrypt(ctx, m);
        rec(s.label + ' rejects one flipped bit', !r.ok, r.error || 'accepted!');
      });
      UI.renderTable($('st-table'), [{ key: 'name', label: 'Check' }, { key: 'detail', label: 'Detail', fmt: function (v) { return '<span class="muted">' + UI.esc(v) + '</span>'; } },
        { key: 'pass', label: 'Result', cls: 'c', fmt: function (v) { return v ? '<span class="pill pill--ok">Pass</span>' : '<span class="pill pill--bad">Fail</span>'; } }], rows);
      var ok = rows.filter(function (r) { return r.pass; }).length;
      st.done(ok + ' of ' + rows.length + ' checks passed' + (ok === rows.length ? ' ✓' : ' ✗'));
    } catch (e) { st.error('Error: ' + e.message); }
    btn.disabled = false;
  });

  // ------------------------------------------------------------------ benchmark
  var MODES = [
    { id: 'ECB', name: 'AES-ECB', auth: false }, { id: 'CBC', name: 'AES-CBC', auth: false }, { id: 'CFB', name: 'AES-CFB', auth: false },
    { id: 'OFB', name: 'AES-OFB', auth: false }, { id: 'CTR', name: 'AES-CTR', auth: false },
    { id: 'CBC-HMAC', name: 'AES-CBC + HMAC', auth: true }, { id: 'CTR-HMAC', name: 'AES-CTR + HMAC', auth: true }, { id: 'GCM', name: 'AES-GCM', auth: true }
  ];
  var NATIVE = [{ id: 'AES-CBC', key: 'CBC' }, { id: 'AES-CTR', key: 'CTR' }, { id: 'AES-GCM', key: 'GCM' }];
  var PRESET = { quick: [64, 1024, 16384, 65536], full: [64, 1024, 16384, 262144, 1048576] };
  var rows = [], status = UI.status($('status'));
  status.set('Ready. Full run: about 25 s. ' + (UI.usingWorker() ? 'Runs in a background worker.' : 'Runs on the main thread (page opened from disk).'));
  CH.empty($('ch-tp'), 'Throughput bars appear after the first sizes complete.');
  CH.empty($('ch-enc'), 'Encryption curves appear here.');
  CH.empty($('ch-dec'), 'Decryption curves appear here.');
  CH.empty($('ch-cost'), 'The cost of authentication appears here.');
  var rid = function (r) { return r.impl === 'native' ? 'native-' + r.mode : r.mode; };
  var NM = {}; MODES.forEach(function (m) { NM[m.id] = m.name; }); NATIVE.forEach(function (n) { NM['native-' + n.key] = n.id + ' (Web Crypto)'; });
  var LINES = [['GCM', 'AES-GCM', 'GCM', P.s1], ['CBC-HMAC', 'AES-CBC + HMAC', 'CBC-HMAC', P.s2], ['CTR-HMAC', 'AES-CTR + HMAC', 'CTR-HMAC', P.s3], ['CTR', 'AES-CTR (no integrity)', 'CTR', P.s4, true], ['native-GCM', 'AES-GCM (Web Crypto)', 'GCM native', P.s6, true]];
  function get(id, size) { return rows.find(function (r) { return rid(r) === id && r.size === size; }); }
  function draw() {
    var sizes = Array.from(new Set(rows.map(function (r) { return r.size; }))).sort(function (a, b) { return a - b; });
    if (!sizes.length) return;
    var big = sizes[sizes.length - 1];
    $('tp-cond').textContent = 'Encryption throughput at ' + U.fmtBytes(big) + ' · log scale';
    var tp = rows.filter(function (r) { return r.size === big; }).map(function (r) {
      var native = r.impl === 'native', auth = !native && M.schemes[r.mode].auth;
      return { label: NM[rid(r)], value: r.size / 1048576 / (r.enc / 1000), color: native ? P.s6 : auth ? P.s1 : P.s2, valueText: U.fmtRate(r.size, r.enc), bold: auth,
        tip: '<b>' + NM[rid(r)] + '</b>Encrypt ' + U.fmtBytes(r.size) + ': ' + CH.fmtMs(r.enc) + '<br>Decrypt: ' + CH.fmtMs(r.dec) + ' (' + U.fmtRate(r.size, r.dec) + ')' };
    }).sort(function (a, b) { return b.value - a.value; });
    CH.hbars($('ch-tp'), { rows: tp, x: { log: true, label: 'MiB/s (log scale)', fmt: function (v) { return +v.toPrecision(3) + ''; } }, labelW: 200,
      legend: [{ name: 'Confidentiality only', color: P.s2 }, { name: 'Authenticated', color: P.s1 }, { name: 'Native Web Crypto', color: P.s6 }], aria: 'Throughput by mode' });
    var xcfg = { log: true, label: 'Message size', fmt: CH.fmtBytesAxis, ticks: sizes.length > 1 ? sizes : [sizes[0] / 2, sizes[0] * 2] };
    var ser = function (field) {
      return LINES.map(function (d) { return { id: d[0], name: d[1], short: d[2], color: d[3], dash: d[4], points: rows.filter(function (r) { return rid(r) === d[0]; }).map(function (r) { return { x: r.size, y: r[field] }; }) }; }).filter(function (s) { return s.points.length; });
    };
    var tt = function (v) { return 'Message ' + U.fmtBytes(v); };
    CH.line($('ch-enc'), { series: ser('enc'), x: xcfg, y: { log: true, label: 'Encrypt time', fmt: CH.fmtMsAxis }, tipFmt: CH.fmtMs, tipTitle: tt, aria: 'Encryption time vs size' });
    CH.line($('ch-dec'), { series: ser('dec'), x: xcfg, y: { log: true, label: 'Decrypt + verify time', fmt: CH.fmtMsAxis }, tipFmt: CH.fmtMs, tipTitle: tt, aria: 'Decryption time vs size' });
    var cost = [['CBC-HMAC', 'CBC', 'CBC + HMAC vs CBC'], ['CTR-HMAC', 'CTR', 'CTR + HMAC vs CTR'], ['GCM', 'CTR', 'GCM vs CTR']].map(function (c) {
      var a = get(c[0], big), b = get(c[1], big); if (!a || !b) return null;
      var r = a.enc / b.enc;
      return { label: c[2], value: r, color: P.s1, valueText: x(r) + '× (' + (r >= 1 ? '+' : '') + Math.round((r - 1) * 100) + '%)', tip: '<b>' + c[2] + '</b>' + CH.fmtMs(a.enc) + ' vs ' + CH.fmtMs(b.enc) + ' at ' + U.fmtBytes(big) };
    }).filter(Boolean);
    if (cost.length) CH.hbars($('ch-cost'), { rows: cost, x: { log: false, label: 'Time relative to the unauthenticated base mode (1 = no extra cost)', fmt: function (v) { return v + '×'; } }, labelW: 200, aria: 'Authentication overhead' });
    var list = [];
    sizes.forEach(function (s) { list.push({ group: 'Message ' + U.fmtBytes(s) }); rows.filter(function (r) { return r.size === s; }).forEach(function (r) { list.push(r); }); });
    UI.renderTable($('results-table'), [
      { key: 'mode', label: 'Mode', fmt: function (v, r) { return NM[rid(r)]; } },
      { key: 'impl', label: 'Integrity', fmt: function (v, r) { return (r.impl === 'native' ? r.mode === 'GCM' : M.schemes[r.mode].auth) ? '<span class="yes">tag</span>' : '<span class="muted">none</span>'; } },
      { key: 'enc', label: 'Encrypt', cls: 'r', fmt: CH.fmtMs }, { key: 'dec', label: 'Decrypt', cls: 'r', fmt: CH.fmtMs },
      { key: 'enc', label: 'Enc rate', cls: 'r', fmt: function (v, r) { return U.fmtRate(r.size, v); } }, { key: 'dec', label: 'Dec rate', cls: 'r', fmt: function (v, r) { return U.fmtRate(r.size, v); } },
      { key: 'ok', label: '✓', cls: 'c', fmt: function (v) { return v ? '<span class="yes">✓</span>' : '<span class="no">✗</span>'; } }
    ], list);
  }
  function findings() {
    var sizes = Array.from(new Set(rows.map(function (r) { return r.size; }))).sort(function (a, b) { return a - b; });
    if (!sizes.length) return;
    var big = sizes[sizes.length - 1], small = sizes[0], out = [], rate = function (r) { return U.fmtRate(r.size, r.enc); };
    var ctr = get('CTR', big), cbc = get('CBC', big), gcm = get('GCM', big), ch = get('CBC-HMAC', big), th = get('CTR-HMAC', big);
    var auth = [gcm, ch, th].filter(Boolean).sort(function (a, b) { return a.enc - b.enc; });
    if (auth.length === 3) out.push('<b>Ranking at ' + U.fmtBytes(big) + ':</b> <em>' + NM[auth[0].mode] + '</em> ' + rate(auth[0]) + ', ' + NM[auth[1].mode] + ' ' + rate(auth[1]) + ', ' + NM[auth[2].mode] + ' ' + rate(auth[2]) + '.');
    var cost = [];
    if (gcm && ctr) cost.push('GCM <em>+' + Math.round((gcm.enc / ctr.enc - 1) * 100) + '%</em> over CTR');
    if (ch && cbc) cost.push('CBC + HMAC <em>+' + Math.round((ch.enc / cbc.enc - 1) * 100) + '%</em> over CBC');
    if (th && ctr) cost.push('CTR + HMAC <em>+' + Math.round((th.enc / ctr.enc - 1) * 100) + '%</em> over CTR');
    if (cost.length) out.push('<b>The price of integrity:</b> ' + cost.join(', ') + '. GHASH is one GF(2<sup>128</sup>) multiplication per block; HMAC hashes the ciphertext a second time.');
    var gs = get('GCM', small), hs = get('CTR-HMAC', small);
    if (gs && hs && small !== big && th && gcm && (gs.enc < hs.enc) !== (gcm.enc < th.enc)) out.push('For ' + U.fmtBytes(small) + ' messages the order flips: GCM ' + CH.fmtMs(gs.enc) + ', CTR + HMAC ' + CH.fmtMs(hs.enc) + '. HMAC has a fixed cost of four SHA-256 compressions however short the message.');
    var ng = get('native-GCM', big);
    if (ng && gcm) out.push('<b>Native</b> Web Crypto AES-GCM ran at ' + rate(ng) + ', <em>' + x(gcm.enc / ng.enc) + '×</em> our GCM: in production use the platform\'s hardware, constant-time AES.');
    UI.findings($('findings-out'), out);
  }
  $('run').addEventListener('click', async function () {
    var modes = MODES.map(function (m) { return m.id; }), natives = NATIVE.map(function (n) { return n.id; }), sizes = PRESET[$('preset').value];
    rows = []; this.disabled = true; $('stop').disabled = false;
    var t0 = performance.now();
    try {
      await UI.task('modes.bench', { modes: modes, native: natives, sizes: sizes, samples: 5 }, function (p) {
        if (p.row) { rows.push(p.row); draw(); }
        if (p.label) status.set('Measuring ' + p.label, p.total ? p.done / p.total : null);
      });
      status.done('Done in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s · ' + rows.length + ' measurements · all round trips ' + (rows.every(function (r) { return r.ok; }) ? 'verified ✓' : 'NOT verified ✗'));
    } catch (e) { status.error(e.message === 'Stopped' ? 'Stopped. Partial results are kept.' : 'Error: ' + e.message); }
    draw(); findings();
    this.disabled = false; $('stop').disabled = true;
  });
  $('stop').addEventListener('click', function () { UI.stopTasks(); });

  // ------------------------------------------------------------------ the payment attack against every mode
  var FLIP_MSG = 'PAY 000100 BDT TO ACC 4411-7782; REF 2026-12-22', FLIP_EVIL = 'PAY 990100 BDT TO ACC 9990-0001; REF 2026-12-20';
  $('flip-msg').textContent = FLIP_MSG;
  function runFlip() {
    var key = U.randomBytes(16), pt = U.utf8(FLIP_MSG), delta = new Uint8Array(6), list = [];
    for (var i = 0; i < 6; i++) delta[i] = '000100'.charCodeAt(i) ^ '990100'.charCodeAt(i);
    MODES.forEach(function (md) {
      var s = M.schemes[md.id], ctx = M.newContext(key), m = s.encrypt(ctx, pt), how;
      if (md.id === 'ECB') {
        var other = s.encrypt(ctx, U.utf8(FLIP_EVIL));
        m.ct.set(other.ct.subarray(0, 16), 0); how = 'Block 1 replaced by block 1 of another ciphertext under the same key';
      } else if (md.id === 'CBC' || md.id === 'CBC-HMAC') {
        for (var j = 0; j < 6; j++) m.iv[4 + j] ^= delta[j]; how = 'IV bytes 4–9 XOR (000100 ⊕ 990100)';
      } else {
        for (var k = 0; k < 6; k++) m.ct[4 + k] ^= delta[k]; how = 'Ciphertext bytes 4–9 XOR (000100 ⊕ 990100)';
      }
      var r = s.decrypt(ctx, m), txt = r.ok ? asText(r.pt) : '';
      var goal = r.ok && txt.indexOf('PAY 990100') === 0, exact = goal && txt.slice(10) === FLIP_MSG.slice(10);
      list.push({ mode: md.name, auth: md.auth, how: how, out: r.ok ? '<code>' + UI.esc(txt) + '</code>' : '<span class="muted">' + UI.esc(r.error) + '</span>',
        verdict: r.ok ? '<span class="pill pill--bad">Accepted</span>' : '<span class="pill pill--ok">Rejected</span>',
        goal: exact ? '<b class="no">Yes, exactly</b>' : goal ? '<b class="no">Yes</b>, rest garbled' : r.ok ? 'Garbled' : '<span class="yes">No</span>' });
    });
    UI.renderTable($('flip-table'), [{ key: 'mode', label: 'Mode', fmt: function (v, r) { return '<b>' + v + '</b>'; } }, { key: 'how', label: 'Tampering', fmt: function (v) { return '<span class="muted">' + v + '</span>'; } },
      { key: 'out', label: 'Receiver gets' }, { key: 'verdict', label: 'Receiver', cls: 'c' }, { key: 'goal', label: 'Attacker wins?' }], list);
  }
  $('flip-run').addEventListener('click', runFlip);

  // ------------------------------------------------------------------ nonce reuse
  function runNonce() {
    var key = U.randomBytes(16), aes = new CL.AES(key), p1 = U.utf8($('nr-p1').value), p2 = U.utf8($('nr-p2').value);
    var n16 = U.randomBytes(16), n12 = U.randomBytes(12), L = Math.min(p1.length, p2.length);
    var xorRecover = function (c1, c2) { var o = new Uint8Array(L); for (var i = 0; i < L; i++) o[i] = c1[i] ^ c2[i] ^ p1[i]; return o; };
    var c1 = M.ctrXor(aes, n16, p1), c2 = M.ctrXor(aes, n16, p2);
    var g1 = M.gcmEncrypt(aes, n12, p1).ct, g2 = M.gcmEncrypt(aes, n12, p2).ct;
    var f2 = M.ctrXor(aes, U.randomBytes(16), p2);
    var sh = function (b) { var h = hex(b); return h.length > 48 ? h.slice(0, 48) + '…' : h; };
    var x12 = new Uint8Array(L); for (var i = 0; i < L; i++) x12[i] = c1[i] ^ c2[i];
    $('nr-out').innerHTML = [
      ['C<sub>1</sub> (CTR)', '<code>' + sh(c1) + '</code>'], ['C<sub>2</sub> (CTR)', '<code>' + sh(c2) + '</code>'], ['C<sub>1</sub> ⊕ C<sub>2</sub>', '<code>' + sh(x12) + '</code> = P<sub>1</sub> ⊕ P<sub>2</sub>: the keystream has cancelled out'],
      ['Recovered (CTR)', '<code>' + UI.esc(asText(xorRecover(c1, c2))) + '</code> ' + (asText(xorRecover(c1, c2)) === asText(p2.subarray(0, L)) ? '<span class="no">secret fully read</span>' : '')],
      ['Recovered (GCM)', '<code>' + UI.esc(asText(xorRecover(g1, g2))) + '</code> ' + (asText(xorRecover(g1, g2)) === asText(p2.subarray(0, L)) ? '<span class="no">same failure, and the two tags would also let the attacker solve for H</span>' : '')],
      ['Fresh nonce', '<code>' + UI.esc(asText(xorRecover(c1, f2))) + '</code> <span class="yes">noise: nothing learned</span>']
    ].map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('') + (p2.length > L ? '<dt>Note</dt><dd>Only the first ' + L + ' bytes are recovered: the length of the known message.</dd>' : '');
  }
  $('nr-run').addEventListener('click', runNonce);
  runNonce();

  // ------------------------------------------------------------------ padding oracle
  var poBusy = false;
  async function paddingOracle(useMac) {
    if (poBusy) return; poBusy = true;
    var secret = U.utf8($('po-secret').value || 'secret'), ctx = M.newContext(), iv = U.randomBytes(16);
    var ct = M.cbcEncrypt(ctx.aes, iv, secret), tag = CL.hmac(ctx.macKey, U.concat(iv, ct));
    var queries = 0, padErr = 0, macErr = 0;
    function oracle(prev, block) {                      // the server: true = "OK", false = an error page
      queries++;
      if (useMac && !U.ctEqual(CL.hmac(ctx.macKey, U.concat(prev, block)), tag)) { macErr++; return false; }   // EtM: tag first
      try { M.cbcDecrypt(ctx.aes, prev, block); return true; } catch (e) { padErr++; return false; }
    }
    var blocks = [iv]; for (var i = 0; i < ct.length; i += 16) blocks.push(ct.subarray(i, i + 16));
    var n = ct.length, rec = new Array(n).fill(null), t0 = performance.now(), failed = false;
    var render = function (cur) {
      var s = '';
      for (var i = 0; i < n; i++) {
        var b = rec[i], ch = b == null ? '░' : b >= 32 && b < 127 ? b === 32 ? '\u00a0' : String.fromCharCode(b) : '\u2039' + b.toString(16).padStart(2, '0') + '\u203a';
        s += i === cur ? '<span class="x">' + UI.esc(ch) + '</span>' : b == null ? '<span style="color:#b5b5b5">' + ch + '</span>' : UI.esc(ch);
      }
      $('po-out').innerHTML = s;
      var got = rec.filter(function (v) { return v != null; }).length;
      $('po-stats').innerHTML = [['Target', useMac ? 'AES-CBC + HMAC-SHA256 (Encrypt-then-MAC)' : 'AES-CBC with PKCS#7, padding errors distinguishable'], ['Queries', queries.toLocaleString('en') + (got ? ' · ' + x(queries / got) + ' per recovered byte' : '')],
        ['Recovered', got + ' / ' + n + ' bytes (including ' + (n - secret.length) + ' padding bytes)'], ['Server said', useMac ? macErr.toLocaleString('en') + ' × “invalid MAC”, every time' : padErr.toLocaleString('en') + ' × “bad padding”, ' + (queries - padErr).toLocaleString('en') + ' × OK'],
        ['Time', CH.fmtMs(performance.now() - t0)]].map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('');
    };
    for (var b = blocks.length - 1; b >= 1 && !failed; b--) {
      var prev = blocks[b - 1], target = blocks[b], I = new Uint8Array(16);
      for (var pos = 15; pos >= 0; pos--) {
        var k = 16 - pos, fake = new Uint8Array(16), found = false;
        for (var j = pos + 1; j < 16; j++) fake[j] = I[j] ^ k;
        for (var guess = 0; guess < 256; guess++) {
          fake[pos] = guess;
          if (!oracle(fake, target)) continue;
          if (pos === 15) { var chk = Uint8Array.from(fake); chk[14] ^= 1; if (!oracle(chk, target)) continue; }
          I[pos] = guess ^ k; found = true; break;
        }
        if (!found) { failed = true; break; }
        rec[(b - 1) * 16 + pos] = I[pos] ^ prev[pos];
        render((b - 1) * 16 + pos);
        await new Promise(function (r) { setTimeout(r, 22); });
      }
    }
    render(-1);
    var st = $('po-stats');
    st.innerHTML += '<dt>Result</dt><dd>' + (failed ? '<span class="yes"><b>Attack failed.</b></span> No guess was ever accepted, so the oracle carries no information. The tag is checked before the padding.' : '<span class="no"><b>Plaintext recovered without the key</b></span>' + (asText(rec.slice(0, secret.length)) === asText(secret) ? ' and it matches the secret exactly.' : '.')) + '</dd>';
    poBusy = false;
  }
  $('po-cbc').addEventListener('click', function () { paddingOracle(false); });
  $('po-etm').addEventListener('click', function () { paddingOracle(true); });
  $('po-out').innerHTML = '<span class="muted">Press “Attack AES-CBC”. The attacker sees only the IV, the ciphertext and the server\u2019s answers.</span>';
})();

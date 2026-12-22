/* Q3 page logic for AES-ECB, AES-CBC, AES-CFB and AES-OFB: tamper lab, mode explorer,
 * image leak, benchmark and the reused-IV demo. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE, M = CL.modes;
  UI.init('q3');
  var $ = function (id) { return document.getElementById(id); };
  var hex = U.toHex;
  function x(n) { return n >= 100 ? Math.round(n).toLocaleString('en') : n >= 10 ? n.toFixed(0) : n.toFixed(1); }
  function printable(b) { return b >= 32 && b < 127 ? String.fromCharCode(b) : '·'; }
  function asText(bytes) { return Array.from(bytes, printable).join(''); }

  var MODES = [
    { id: 'ECB', name: 'AES-ECB', short: 'ECB', color: P.s5 },
    { id: 'CBC', name: 'AES-CBC', short: 'CBC', color: P.s1 },
    { id: 'CFB', name: 'AES-CFB', short: 'CFB', color: P.s2 },
    { id: 'OFB', name: 'AES-OFB', short: 'OFB', color: P.s3 }
  ];
  var NM = {}; MODES.forEach(function (m) { NM[m.id] = m.name; });

  // ------------------------------------------------------------------ live demo: tamper lab
  var RULE = {
    ECB: 'C[i] = E(P[i]). No IV, no tag.',
    CBC: 'C[i] = E(P[i] ⊕ C[i−1]), C[0] = IV. No tag.',
    CFB: 'C[i] = P[i] ⊕ E(C[i−1]), C[0] = IV. No tag.',
    OFB: 'Keystream S[i] = E(S[i−1]), S[0] = IV; C = P ⊕ S. No tag.'
  };
  var tl = { mode: 'CBC', ctx: M.newContext(), m: null, mask: null, pt: null, how: null };
  MODES.forEach(function (t) {
    $('tl-modes').appendChild(UI.h('button', { type: 'button', role: 'radio', 'data-k': t.id, text: t.short, onclick: function () { tl.mode = t.id; tlEncrypt(); } }));
  });
  function xorInto(a, b) { var o = Uint8Array.from(a); for (var i = 0; i < o.length; i++) o[i] ^= b[i]; return o; }
  function tlEncrypt() {
    tl.pt = U.utf8($('tl-msg').value || ' ');
    tl.m = M.schemes[tl.mode].encrypt(tl.ctx, tl.pt);
    tl.mask = { iv: new Uint8Array(tl.m.iv.length), ct: new Uint8Array(tl.m.ct.length) };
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
    $('tl-ct').innerHTML = (m.iv.length ? rowsOf('iv', 'IV', m.iv) : '') + rowsOf('ct', 'Ciphertext', m.ct);
    var edited = ['iv', 'ct'].reduce(function (n, k) { return n + Array.from(tl.mask[k]).filter(Boolean).length; }, 0);
    var r = s.decrypt(tl.ctx, { iv: xorInto(m.iv, tl.mask.iv), ct: xorInto(m.ct, tl.mask.ct) });
    var out = '';
    if (!r.ok) {
      out = '<div class="verdict verdict--err"><b>Error</b><span>Decryption failed: invalid padding. The edit hit the padding bytes in the last block; the receiver still has no way to tell an attack from a transmission error.</span></div>';
      $('tl-sum').textContent = edited + ' byte' + (edited === 1 ? '' : 's') + ' edited, and the receiver hit a padding error.';
    } else {
      var changed = 0, cells = '';
      for (var i = 0; i < r.pt.length; i++) {
        var diff = r.pt[i] !== tl.pt[i];
        if (diff) changed++;
        cells += '<span class="' + (diff ? 'garb' : '') + '">' + UI.esc(printable(r.pt[i])) + '</span>';
      }
      out = '<div class="verdict ' + (edited ? 'verdict--acc' : 'verdict--ok') + '"><b>' + (edited ? 'Accepted' : 'Delivered') + '</b><span>' + (edited ? 'The receiver cannot tell the message was changed. It reads:' : 'Untouched ciphertext decrypts to the original message:') + ' <code>' + UI.esc(asText(r.pt)) + '</code></span></div>' +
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
    tl.mask.iv.fill(0); tl.mask.ct.fill(0);
    if (tl.mode === 'ECB') {
      var evil = Uint8Array.from(pt); evil.set(goal, 4);
      var other = s.encrypt(tl.ctx, evil);
      for (var i = 0; i < 16; i++) tl.mask.ct[i] = tl.m.ct[i] ^ other.ct[i];
      tl.how = 'ECB: block 1 was swapped for block 1 of another payment encrypted under the same key.';
    } else {
      var part = tl.mode === 'CBC' ? 'iv' : 'ct';
      for (var j = 0; j < 6; j++) tl.mask[part][4 + j] = pt[4 + j] ^ goal[j];
      tl.how = 'The attacker XORed (000100 ⊕ 990100) into ' + (part === 'iv' ? 'the IV' : 'the ciphertext') + ' at bytes 4–9' + (tl.mode === 'CFB' ? '; CFB also garbles the next block.' : '.');
    }
    tlDraw();
  }
  $('tl-attack').addEventListener('click', tlAttack);
  $('tl-new').addEventListener('click', function () { tl.ctx = M.newContext(); tlEncrypt(); });
  $('tl-msg').addEventListener('input', tlEncrypt);
  tlEncrypt();

  // ------------------------------------------------------------------ mode explorer
  var INFO = {
    ECB: [['mode-ECB'], [['Rule', 'C[i] = E<sub>K</sub>(P[i])'], ['Leaks', 'Equal plaintext blocks give equal ciphertext blocks (see the picture below).'], ['Tampering', 'Blocks can be reordered, replayed or spliced in from other messages.'], ['Verdict', '<span class="no">Do not use</span> for more than one block']]],
    CBC: [['mode-CBC', 'mode-CBC-dec'], [['Rule', 'C[i] = E<sub>K</sub>(P[i] ⊕ C[i−1]), C[0] = IV'], ['IV', 'Must be unpredictable (the BEAST attack used a predictable one).'], ['Parallel', 'Encryption no; decryption yes, every C[i] is known.'], ['Tampering', 'Flipping an IV bit flips the same bit of P[1].'], ['Verdict', '<span class="mid">Only with a MAC</span>']]],
    CFB: [['mode-CFB'], [['Rule', 'C[i] = P[i] ⊕ E<sub>K</sub>(C[i−1])'], ['Properties', 'No padding; decryption parallel; recovers one block after an error.'], ['Tampering', 'A flipped bit flips that plaintext bit and garbles the next block.'], ['Verdict', '<span class="mid">Only with a MAC</span>']]],
    OFB: [['mode-OFB'], [['Rule', 'S[i] = E<sub>K</sub>(S[i−1]), C[i] = P[i] ⊕ S[i]'], ['Properties', 'Keystream does not depend on the data; can be precomputed; no padding.'], ['Tampering', 'A flipped bit flips exactly that plaintext bit.'], ['Verdict', '<span class="mid">Only with a MAC</span>; never repeat an IV']]]
  };
  function showMode(k) {
    $('mode-fig').innerHTML = INFO[k][0].map(function (d) { return CL.diagrams.render(d); }).join('');
    $('mode-kv').innerHTML = UI.kv(INFO[k][1]);
    $('mode-tabs').querySelectorAll('button').forEach(function (b) { b.setAttribute('aria-selected', b.dataset.k === k ? 'true' : 'false'); });
  }
  MODES.forEach(function (m) {
    $('mode-tabs').appendChild(UI.h('button', { type: 'button', role: 'tab', 'data-k': m.id, text: m.short, onclick: function () { showMode(m.id); } }));
  });
  showMode('ECB');

  // ------------------------------------------------------------------ image leak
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
    else if (mode === 'CFB') out = M.cfbEncrypt(aes, U.randomBytes(16), body);
    else out = M.ofbXor(aes, U.randomBytes(16), body);
    var res = new Uint8ClampedArray(data.length); res.set(out); res.set(data.subarray(n), n);
    for (var i = 3; i < res.length; i += 4) res[i] = 255;
    return new ImageData(res, img.width, img.height);
  }
  function showImages(host, img, aes) {
    host.innerHTML = '';
    [['Original', null]].concat(MODES.map(function (m) { return [m.name, m.id]; })).forEach(function (pair) {
      var c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
      c.getContext('2d').putImageData(pair[1] ? encryptPixels(img, pair[1], aes) : img, 0, 0);
      c.setAttribute('role', 'img'); c.setAttribute('aria-label', pair[0] + ' image');
      host.appendChild(UI.h('figure', {}, [c, UI.h('figcaption', { class: 'cond-line', html: '<b>' + pair[0] + '</b>' + (pair[1] === 'ECB' ? ' · equal blocks stay equal' : pair[1] ? ' · random IV' : ' · ' + img.width + ' × ' + img.height + ' px') })]));
    });
  }
  var labKey = new CL.AES(U.randomBytes(16)), labImg = null;
  function labDraw() { showImages($('lab-imgs'), labImg, labKey); }
  (document.fonts ? document.fonts.ready : Promise.resolve()).then(function () {
    labImg = builtinImage(); labDraw();
    $('img-note').textContent = 'Only ECB shows the picture. Flat-colour graphics leak the most; photographs leak less, because neighbouring pixels rarely form identical 16-byte blocks.';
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

  // ------------------------------------------------------------------ benchmark
  var PRESET = { quick: [64, 1024, 16384, 65536], full: [64, 1024, 16384, 262144, 1048576] };
  var rows = [], status = UI.status($('status'));
  status.set('Ready. Full run: about 15 s. ' + (UI.usingWorker() ? 'Runs in a background worker.' : 'Runs on the main thread (page opened from disk).'));
  CH.empty($('ch-tp'), 'Throughput bars appear after the first sizes complete.');
  CH.empty($('ch-enc'), 'Encryption curves appear here.');
  CH.empty($('ch-dec'), 'Decryption curves appear here.');
  function get(id, size) { return rows.find(function (r) { return r.mode === id && r.size === size; }); }
  function draw() {
    var sizes = Array.from(new Set(rows.map(function (r) { return r.size; }))).sort(function (a, b) { return a - b; });
    if (!sizes.length) return;
    var big = sizes[sizes.length - 1];
    $('tp-cond').textContent = 'Encryption throughput at ' + U.fmtBytes(big) + ' · higher is better';
    var tp = MODES.map(function (m) {
      var r = get(m.id, big); if (!r) return null;
      return { label: m.name, value: r.size / 1048576 / (r.enc / 1000), color: m.color, valueText: U.fmtRate(r.size, r.enc),
        tip: '<b>' + m.name + '</b>Encrypt ' + U.fmtBytes(r.size) + ': ' + CH.fmtMs(r.enc) + '<br>Decrypt: ' + CH.fmtMs(r.dec) + ' (' + U.fmtRate(r.size, r.dec) + ')' };
    }).filter(Boolean).sort(function (a, b) { return b.value - a.value; });
    CH.hbars($('ch-tp'), { rows: tp, x: { log: false, label: 'MiB/s', fmt: function (v) { return +v.toPrecision(3) + ''; } }, labelW: 160, aria: 'Throughput by mode' });
    var xcfg = { log: true, label: 'Message size', fmt: CH.fmtBytesAxis, ticks: sizes.length > 1 ? sizes : [sizes[0] / 2, sizes[0] * 2] };
    var ser = function (field) {
      return MODES.map(function (m) { return { id: m.id, name: m.name, short: m.short, color: m.color, points: rows.filter(function (r) { return r.mode === m.id; }).map(function (r) { return { x: r.size, y: r[field] }; }) }; }).filter(function (s) { return s.points.length; });
    };
    var tt = function (v) { return 'Message ' + U.fmtBytes(v); };
    CH.line($('ch-enc'), { series: ser('enc'), x: xcfg, y: { log: true, label: 'Encrypt time', fmt: CH.fmtMsAxis }, tipFmt: CH.fmtMs, tipTitle: tt, aria: 'Encryption time vs size' });
    CH.line($('ch-dec'), { series: ser('dec'), x: xcfg, y: { log: true, label: 'Decrypt time', fmt: CH.fmtMsAxis }, tipFmt: CH.fmtMs, tipTitle: tt, aria: 'Decryption time vs size' });
    var list = [];
    sizes.forEach(function (s) { list.push({ group: 'Message ' + U.fmtBytes(s) }); rows.filter(function (r) { return r.size === s; }).forEach(function (r) { list.push(r); }); });
    UI.renderTable($('results-table'), [
      { key: 'mode', label: 'Mode', fmt: function (v) { return NM[v]; } },
      { key: 'enc', label: 'Encrypt', cls: 'r', fmt: CH.fmtMs }, { key: 'dec', label: 'Decrypt', cls: 'r', fmt: CH.fmtMs },
      { key: 'enc', label: 'Enc rate', cls: 'r', fmt: function (v, r) { return U.fmtRate(r.size, v); } }, { key: 'dec', label: 'Dec rate', cls: 'r', fmt: function (v, r) { return U.fmtRate(r.size, v); } },
      { key: 'ok', label: '✓', cls: 'c', fmt: function (v) { return v ? '<span class="yes">✓</span>' : '<span class="no">✗</span>'; } }
    ], list);
  }
  function findings() {
    var sizes = Array.from(new Set(rows.map(function (r) { return r.size; }))).sort(function (a, b) { return a - b; });
    if (!sizes.length) return;
    var big = sizes[sizes.length - 1], out = [], rate = function (r, f) { return U.fmtRate(r.size, r[f]); };
    var at = MODES.map(function (m) { return get(m.id, big); }).filter(Boolean);
    if (at.length === 4) {
      var enc = at.slice().sort(function (a, b) { return a.enc - b.enc; }), dec = at.slice().sort(function (a, b) { return a.dec - b.dec; });
      out.push('<b>Encryption at ' + U.fmtBytes(big) + ':</b> ' + enc.map(function (r, i) { return (i ? '' : '<em>') + NM[r.mode] + (i ? '' : '</em>') + ' ' + rate(r, 'enc'); }).join(', ') + '. Fastest to slowest is only <em>' + x(enc[3].enc / enc[0].enc) + '×</em>: every mode does one AES call per 16-byte block, so AES dominates the cost.');
      out.push('<b>Decryption:</b> ' + dec.map(function (r) { return NM[r.mode] + ' ' + rate(r, 'dec'); }).join(', ') + '. ECB and CBC decrypt with the inverse cipher; CFB and OFB only ever run AES forwards.');
    }
    out.push('This test runs on one thread, so parallelism does not show. On hardware, ECB, CBC decryption and CFB decryption can process blocks in parallel; CBC and CFB encryption and all of OFB cannot.');
    out.push('Speed is not the deciding factor: none of the four protects integrity (see the demo above), and ECB leaks patterns.');
    UI.findings($('findings-out'), out);
  }
  $('run').addEventListener('click', async function () {
    var sizes = PRESET[$('preset').value];
    rows = []; this.disabled = true; $('stop').disabled = false;
    var t0 = performance.now();
    try {
      await UI.task('modes.bench', { modes: MODES.map(function (m) { return m.id; }), native: [], sizes: sizes, samples: 5 }, function (p) {
        if (p.row) { rows.push(p.row); draw(); }
        if (p.label) status.set('Measuring ' + p.label, p.total ? p.done / p.total : null);
      });
      status.done('Done in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s · ' + rows.length + ' measurements · all round trips ' + (rows.every(function (r) { return r.ok; }) ? 'verified ✓' : 'NOT verified ✗'));
    } catch (e) { status.error(e.message === 'Stopped' ? 'Stopped. Partial results are kept.' : 'Error: ' + e.message); }
    draw(); findings();
    this.disabled = false; $('stop').disabled = true;
  });
  $('stop').addEventListener('click', function () { UI.stopTasks(); });

  // ------------------------------------------------------------------ reused IV
  function runReuse() {
    var aes = new CL.AES(U.randomBytes(16)), p1 = U.utf8($('nr-p1').value), p2 = U.utf8($('nr-p2').value);
    var iv = U.randomBytes(16), L = Math.min(p1.length, p2.length);
    var recover = function (c1, c2) { var o = new Uint8Array(L); for (var i = 0; i < L; i++) o[i] = c1[i] ^ c2[i] ^ p1[i]; return o; };
    var o1 = M.ofbXor(aes, iv, p1), o2 = M.ofbXor(aes, iv, p2);
    var f1 = M.cfbEncrypt(aes, iv, p1), f2 = M.cfbEncrypt(aes, iv, p2);
    var fresh = M.ofbXor(aes, U.randomBytes(16), p2);
    var sh = function (b) { var h = hex(b); return h.length > 48 ? h.slice(0, 48) + '…' : h; };
    var x12 = new Uint8Array(L); for (var i = 0; i < L; i++) x12[i] = o1[i] ^ o2[i];
    var full = asText(recover(o1, o2)) === asText(p2.subarray(0, L));
    $('nr-out').innerHTML = [
      ['C<sub>1</sub> ⊕ C<sub>2</sub> (OFB)', '<code>' + sh(x12) + '</code> = P<sub>1</sub> ⊕ P<sub>2</sub>: the keystream has cancelled out'],
      ['Recovered (OFB)', '<code>' + UI.esc(asText(recover(o1, o2))) + '</code> ' + (full ? '<span class="no">secret fully read</span>' : '')],
      ['Recovered (CFB)', '<code>' + UI.esc(asText(recover(f1, f2))) + '</code> <span class="mid">first block leaks, then noise: the feedback differs after block 1</span>'],
      ['Fresh IV (OFB)', '<code>' + UI.esc(asText(recover(o1, fresh))) + '</code> <span class="yes">noise: nothing learned</span>']
    ].map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('') + (p2.length > L ? '<dt>Note</dt><dd>Only the first ' + L + ' bytes are recovered: the length of the known message.</dd>' : '');
  }
  $('nr-run').addEventListener('click', runReuse);
  runReuse();
})();

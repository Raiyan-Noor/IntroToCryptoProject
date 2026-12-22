/* Q1 page logic: live six-cipher demo, AES round inspector, benchmark, charts, findings. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE;
  UI.init('q1');
  var $ = function (id) { return document.getElementById(id); };
  function x(n) { return n >= 100 ? Math.round(n).toLocaleString('en') : n >= 10 ? n.toFixed(0) : n.toFixed(1); }

  var ALG = [
    { id: 'aes128', name: 'AES-128', color: P.s1, meta: '16 B block · 10 rounds' },
    { id: 'aes256', name: 'AES-256', color: P.s3, meta: '16 B block · 14 rounds' },
    { id: 'des', name: 'DES', color: P.s2, meta: '8 B block · 16 rounds' },
    { id: '3des', name: '3DES', color: P.s4, meta: '8 B block · 3 × 16 rounds' },
    { id: 'aes128-native', name: 'AES-128 native', short: 'AES native', color: P.s6, meta: 'Web Crypto, hardware AES' },
    { id: 'rsa2048', name: 'RSA-2048-OAEP', short: 'RSA-2048', color: P.s5, meta: 'public key · 190 B per block' },
    { id: 'hybrid', name: 'RSA + AES-GCM hybrid', short: 'Hybrid', color: P.s5, dash: true, meta: 'one RSA op + AES-GCM' }
  ];
  var A = {}; ALG.forEach(function (a) { A[a.id] = a; });

  // ------------------------------------------------------------------ live demo: the race
  var DEMO = ['aes128', 'aes256', 'des', '3des', 'rsa2048', 'hybrid'];
  var raceStatus = UI.status($('race-status')), raceRows = {};
  function raceSkeleton() {
    var el = $('race'); el.innerHTML = '';
    el.appendChild(UI.h('div', { class: 'race__row race__row--head', html: '<span>Cipher</span><span>Encrypt + decrypt time (log scale)</span><span class="r">Encrypt</span><span class="r">Decrypt</span><span class="c">OK</span>' }));
    DEMO.forEach(function (id) {
      var a = A[id], row = UI.h('div', { class: 'race__row' });
      row.innerHTML = '<div class="race__name"><b>' + a.name + '</b><small>' + a.meta + '</small></div>' +
        '<div class="race__lane"><div class="race__track"><i style="background:' + (a.dash ? 'repeating-linear-gradient(90deg,' + a.color + ' 0 12px,#f0a6bf 12px 16px)' : a.color) + '"></i><em></em></div><code class="race__ct">waiting…</code></div>' +
        '<span class="race__t" data-k="enc">–</span><span class="race__t" data-k="dec">–</span><span class="race__ok c"></span>';
      el.appendChild(row); raceRows[id] = row;
    });
  }
  function raceDraw(results) {
    var tot = results.map(function (r) { return r.enc + r.dec; });
    var hi = Math.max.apply(null, tot), lo = Math.min.apply(null, tot);
    var l0 = Math.floor(Math.log10(lo)) - 0.3, l1 = Math.log10(hi) + 0.05;
    var base = results.find(function (r) { return r.algo === 'aes128'; });
    results.forEach(function (r) {
      var row = raceRows[r.algo], t = r.enc + r.dec, f = Math.max(0.03, (Math.log10(t) - l0) / (l1 - l0));
      row.querySelector('.race__track i').style.transform = 'scaleX(' + f.toFixed(3) + ')';
      var em = row.querySelector('.race__track em');
      var inside = f > 0.6;
      em.style.left = inside ? '' : 'calc(' + (f * 100).toFixed(1) + '% + 8px)';
      em.style.right = inside ? 'calc(' + ((1 - f) * 100).toFixed(1) + '% + 8px)' : '';
      em.classList.toggle('in', inside);
      em.textContent = CH.fmtMs(t) + (base && r.algo !== 'aes128' ? ' · ' + (t >= base.enc + base.dec ? x(t / (base.enc + base.dec)) + '× AES-128' : x((base.enc + base.dec) / t) + '× faster') : '');
      row.querySelector('[data-k="enc"]').textContent = CH.fmtMs(r.enc);
      row.querySelector('[data-k="dec"]').textContent = CH.fmtMs(r.dec);
      row.querySelector('.race__ct').textContent = r.head.slice(0, 48) + '…  ' + U.fmtBytes(r.ctLen) + (r.blocks ? ' in ' + r.blocks + ' RSA blocks' : '');
      row.querySelector('.race__ok').innerHTML = r.ok ? '<span class="yes" title="Decryption returned the original input">✓</span>' : '<span class="no">✗</span>';
    });
    // log grid: one line per factor of 10
    var stops = [];
    for (var d = Math.ceil(l0); d <= l1; d++) stops.push(((d - l0) / (l1 - l0) * 100).toFixed(2) + '%');
    var grid = stops.map(function (s) { return 'linear-gradient(90deg, transparent calc(' + s + ' - 1px), #cfcfcf calc(' + s + ' - 1px), #cfcfcf ' + s + ', transparent ' + s + ')'; }).join(',');
    document.querySelectorAll('.race__track').forEach(function (tr) { tr.style.backgroundImage = grid; });
  }
  var raceBusy = false;
  async function race() {
    if (raceBusy) return; raceBusy = true; $('race-go').disabled = true;
    raceSkeleton();
    var size = +$('race-size').value, text = $('race-msg').value || ' ', n = size || U.utf8(text).length, results = [];
    raceStatus.set('Encrypting ' + U.fmtBytes(n) + ' with each cipher…', 0);
    try {
      await UI.task('sym.demo', { text: text, size: size, algos: DEMO }, function (p) {
        if (p.row) { results.push(p.row); raceDraw(results); }
        if (p.label) { raceStatus.set('Running ' + A[p.label].name + ' on ' + U.fmtBytes(n) + '…', p.done / p.total); raceRows[p.label].classList.add('on'); }
      });
      var aes = results.find(function (r) { return r.algo === 'aes128'; }), rsa = results.find(function (r) { return r.algo === 'rsa2048'; }), des = results.find(function (r) { return r.algo === 'des'; });
      raceStatus.done(U.fmtBytes(n) + ': DES took ' + x((des.enc + des.dec) / (aes.enc + aes.dec)) + '× as long as AES-128, block-wise RSA ' + x((rsa.enc + rsa.dec) / (aes.enc + aes.dec)) + '×. ' +
        (results.every(function (r) { return r.ok; }) ? 'Every cipher decrypted back to the input.' : 'A round trip failed.') + ' Try a bigger input size.');
    } catch (e) { raceStatus.error('Error: ' + e.message); }
    document.querySelectorAll('.race__row.on').forEach(function (r) { r.classList.remove('on'); });
    raceBusy = false; $('race-go').disabled = false;
  }
  $('race-go').addEventListener('click', race);
  $('race-size').addEventListener('change', race);
  $('race-msg').addEventListener('keydown', function (e) { if (e.key === 'Enter') race(); });
  raceSkeleton(); race();

  // ------------------------------------------------------------------ AES round inspector
  var VEC = {
    16: ['000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'],
    24: ['000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'],
    32: ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '8ea2b7ca516745bfeafc49904b496089']
  };
  var FIPS_PT = '00112233445566778899aabbccddeeff';
  var trace = null;
  var DESC = {
    input: 'The 16 plaintext bytes are loaded into the 4 × 4 state column by column.',
    AddRoundKey0: 'Key whitening: XOR with round key 0, the first four words of the expanded key.',
    SubBytes: 'Every byte goes through the S-box. This is the only non-linear step.',
    ShiftRows: 'Row r rotates left by r positions, so each column now mixes bytes from four columns.',
    MixColumns: 'Each column is multiplied by a fixed matrix over GF(2⁸). One changed byte changes all four.',
    AddRoundKey: 'XOR with this round’s key from the key schedule.'
  };
  function grid(el, bytes, prev, strong) {
    el.innerHTML = '';
    for (var r = 0; r < 4; r++) for (var c = 0; c < 4; c++) {
      var i = r + 4 * c, sp = document.createElement('span');
      sp.textContent = (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
      if (prev && prev[i] !== bytes[i]) sp.className = strong ? 'ch2' : 'ch';
      el.appendChild(sp);
    }
  }
  function loadTrace() {
    var key = U.fromHex($('insp-key').value), pt = U.fromHex($('insp-pt').value);
    var ks = +$('insp-ks').value;
    if (key.length !== ks || pt.length !== 16) { $('insp-out').textContent = 'Key must be ' + ks + ' bytes and the block 16 bytes (hex).'; return; }
    trace = CL.aesTrace(key, pt);
    var steps = $('insp-steps'); steps.innerHTML = '';
    for (var r = 0; r <= trace.Nr; r++) (function (r) {
      steps.appendChild(UI.h('button', { type: 'button', text: 'R' + r, 'aria-pressed': 'false', onclick: function () {
        $('insp-step').value = trace.trace.findIndex(function (t) { return t.round === r && t.step !== 'input'; }); show();
      } }));
    })(r);
    $('insp-step').max = trace.trace.length - 1;
    var hex = U.toHex(trace.output), vec = VEC[ks];
    $('insp-out').innerHTML = 'Ciphertext <code>' + hex + '</code>' +
      (U.toHex(key) === vec[0] && U.toHex(pt) === FIPS_PT ? ' · FIPS-197 expects <code>' + vec[1] + '</code> ' + (hex === vec[1] ? '<span class="yes">✓ match</span>' : '<span class="no">✗</span>') : '');
    show();
  }
  function show() {
    if (!trace) return;
    var i = +$('insp-step').value, t = trace.trace[i], prev = i > 0 ? trace.trace[i - 1].state : null;
    grid($('insp-state'), t.state, prev, t.step === 'MixColumns');
    grid($('insp-rk'), trace.roundKeys[t.round], null);
    $('insp-rk').style.opacity = t.step === 'AddRoundKey' ? 1 : 0.35;
    var final = t.round === trace.Nr;
    $('insp-title').textContent = 'Step ' + i + ' / ' + (trace.trace.length - 1) + ' · Round ' + t.round + (final && t.round > 0 ? ' (final)' : '') + ' · ' + (t.step === 'input' ? 'Input' : t.step);
    $('insp-desc').textContent = (t.step === 'AddRoundKey' && t.round === 0 ? DESC.AddRoundKey0 : DESC[t.step]) + (final && t.step === 'ShiftRows' ? ' The final round skips MixColumns.' : '');
    $('insp-steps').querySelectorAll('button').forEach(function (b, r) { b.setAttribute('aria-pressed', r === t.round ? 'true' : 'false'); });
  }
  function setVector() { var ks = +$('insp-ks').value; $('insp-key').value = VEC[ks][0]; $('insp-pt').value = FIPS_PT; $('insp-step').value = 0; loadTrace(); }
  $('insp-ks').addEventListener('change', setVector);
  $('insp-vec').addEventListener('click', setVector);
  $('insp-rand').addEventListener('click', function () { $('insp-key').value = U.toHex(U.randomBytes(+$('insp-ks').value)); $('insp-pt').value = U.toHex(U.randomBytes(16)); $('insp-step').value = 0; loadTrace(); });
  $('insp-key').addEventListener('change', loadTrace); $('insp-pt').addEventListener('change', loadTrace);
  $('insp-step').addEventListener('input', show);
  setVector();

  // ------------------------------------------------------------------ benchmark
  var PRESET = { quick: [16, 256, 4096, 65536], full: [16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576] };
  var rows = [], status = UI.status($('status'));
  status.set('Ready. Full run: about 30–60 s. ' + (UI.usingWorker() ? 'Runs in a background worker.' : 'Runs on the main thread (page opened from disk).'));
  CH.empty($('ch-enc'), 'Encryption curves appear here.');
  CH.empty($('ch-dec'), 'Decryption curves appear here.');
  CH.empty($('ch-pk'), 'Symmetric vs public key appears here.');
  CH.empty($('ch-tp'), 'Throughput bars appear here.');

  function series(ids, field) {
    return ids.filter(function (id) { return rows.some(function (r) { return r.algo === id; }); }).map(function (id) {
      var a = A[id];
      return { id: id, name: a.name, short: a.short, color: a.color, dash: a.dash, points: rows.filter(function (r) { return r.algo === id; }).map(function (r) { return { x: r.size, y: typeof field === 'function' ? field(r) : r[field] }; }) };
    });
  }
  function draw() {
    var sizes = Array.from(new Set(rows.map(function (r) { return r.size; }))).sort(function (a, b) { return a - b; });
    if (!sizes.length) return;
    var xcfg = { log: true, label: 'Input size', fmt: CH.fmtBytesAxis, ticks: sizes.length > 1 ? sizes : [sizes[0] / 2, sizes[0] * 2] };
    var ycfg = { log: true, label: 'Time per operation', fmt: CH.fmtMsAxis };
    var symIds = ['aes128', 'aes256', 'des', '3des', 'aes128-native'];
    var tip = function (y) { return CH.fmtMs(y); }, tt = function (v) { return 'Input ' + U.fmtBytes(v); };
    CH.line($('ch-enc'), { series: series(symIds, 'enc'), x: xcfg, y: ycfg, tipFmt: tip, tipTitle: tt, aria: 'Encryption time vs input size' });
    CH.line($('ch-dec'), { series: series(symIds, 'dec'), x: xcfg, y: ycfg, tipFmt: tip, tipTitle: tt, aria: 'Decryption time vs input size' });
    CH.line($('ch-pk'), { series: series(['aes128', 'aes128-native', 'rsa2048', 'hybrid'], function (r) { return r.enc + r.dec; }), x: xcfg, y: { log: true, label: 'Encrypt + decrypt', fmt: CH.fmtMsAxis }, tipFmt: tip, tipTitle: tt, aria: 'Symmetric vs public key time' });
    var tp = ALG.map(function (a) {
      var rs = rows.filter(function (r) { return r.algo === a.id; }); if (!rs.length) return null;
      var r = rs[rs.length - 1];
      return { label: (a.short || a.name) + ' · ' + U.fmtBytes(r.size), value: r.size / 1048576 / (r.enc / 1000), color: a.color, valueText: U.fmtRate(r.size, r.enc),
        tip: '<b>' + a.name + '</b>Encrypt ' + U.fmtBytes(r.size) + ' in ' + CH.fmtMs(r.enc) + '<br>Decrypt in ' + CH.fmtMs(r.dec) };
    }).filter(Boolean).sort(function (a, b) { return b.value - a.value; });
    CH.hbars($('ch-tp'), { rows: tp, x: { log: true, label: 'MiB/s (log scale)', fmt: function (v) { return v >= 1 ? +v.toPrecision(3) + '' : +v.toPrecision(2) + ''; } }, labelW: 170, aria: 'Throughput by algorithm' });
    var list = [];
    sizes.forEach(function (s) { list.push({ group: 'Input ' + U.fmtBytes(s) }); rows.filter(function (r) { return r.size === s; }).forEach(function (r) { list.push(r); }); });
    UI.renderTable($('results-table'), [
      { key: 'algo', label: 'Algorithm', fmt: function (v) { return A[v].name; } },
      { key: 'enc', label: 'Encrypt', cls: 'r', fmt: CH.fmtMs }, { key: 'dec', label: 'Decrypt', cls: 'r', fmt: CH.fmtMs },
      { key: 'enc', label: 'Throughput', cls: 'r', fmt: function (v, r) { return U.fmtRate(r.size, v); } },
      { key: 'blocks', label: 'RSA blocks', cls: 'r', fmt: function (v) { return v || ''; } },
      { key: 'ok', label: 'OK', cls: 'c', fmt: function (v) { return v ? '<span class="yes">✓</span>' : '<span class="no">✗</span>'; } }
    ], list);
  }
  function findings() {
    var get = function (a, s) { return rows.find(function (r) { return r.algo === a && r.size === s; }); };
    var sizes = Array.from(new Set(rows.map(function (r) { return r.size; }))).sort(function (a, b) { return a - b; });
    if (!sizes.length) return;
    var big = sizes[sizes.length - 1], small = sizes[0], out = [];
    var aes = get('aes128', big), des = get('des', big), tdes = get('3des', big), a256 = get('aes256', big), nat = get('aes128-native', big);
    if (aes && des) out.push('<b>DES is <em>' + x(des.enc / aes.enc) + '×</em> slower than AES-128</b> at ' + U.fmtBytes(big) + ' (' + CH.fmtMs(des.enc) + ' vs ' + CH.fmtMs(aes.enc) + '), and far weaker.');
    if (des && tdes) out.push('3DES took <em>' + x(tdes.enc / des.enc) + '×</em> DES. Expected about 3×: it is three DES passes.');
    if (aes && a256) out.push('AES-256 took <em>' + x(a256.enc / aes.enc) + '×</em> AES-128. Expected 14 / 10 = 1.4× from the round count.');
    var rsaSizes = rows.filter(function (r) { return r.algo === 'rsa2048'; }).map(function (r) { return r.size; });
    if (rsaSizes.length) {
      var rs = Math.max.apply(null, rsaSizes), rsa = get('rsa2048', rs), a2 = get('aes128', rs), hy = get('hybrid', rs);
      if (rsa && a2) out.push('<b>Public key is orders of magnitude slower:</b> at ' + U.fmtBytes(rs) + ' block-wise RSA-2048 needed ' + rsa.blocks + ' blocks and took <em>' + x(rsa.enc / a2.enc) + '×</em> (encrypt) and <em>' + x(rsa.dec / a2.dec) + '×</em> (decrypt) the AES-128 time. RSA decryption is ' + x(rsa.dec / rsa.enc) + '× slower than RSA encryption.');
      if (rsa && hy) out.push('The hybrid handled the same ' + U.fmtBytes(rs) + ' <em>' + x((rsa.enc + rsa.dec) / (hy.enc + hy.dec)) + '×</em> faster than block-wise RSA: one RSA operation, then AES.');
    }
    var aS = get('aes128', small), dS = get('des', small);
    if (aS && dS && small !== big) out.push('At ' + U.fmtBytes(small) + ' DES/AES was only ' + x(dS.enc / aS.enc) + '×: for tiny inputs fixed per-call costs (key schedule, setup) dominate.');
    if (aes && nat) out.push('Hardware AES through Web Crypto was another <em>' + x(aes.enc / nat.enc) + '×</em> faster than JavaScript AES.');
    UI.findings($('findings-out'), out);
  }
  $('run').addEventListener('click', async function () {
    var sizes = PRESET[$('preset').value];
    rows = []; this.disabled = true; $('stop').disabled = false;
    var t0 = performance.now();
    try {
      await UI.task('sym.bench', { algos: ALG.map(function (a) { return a.id; }), sizes: sizes, samples: 5, rsaMax: 65536 }, function (p) {
        if (p.row) { rows.push(p.row); draw(); }
        status.set('Measuring ' + (p.label ? (A[p.label.split(' · ')[0]] || {}).name + ' · ' + p.label.split(' · ')[1] : '…'), p.total ? p.done / p.total : null);
      });
      status.done('Done in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s · ' + rows.length + ' measurements · all round trips ' + (rows.every(function (r) { return r.ok; }) ? 'verified ✓' : 'NOT verified ✗'));
    } catch (e) { status.error(e.message === 'Stopped' ? 'Stopped. Partial results are kept.' : 'Error: ' + e.message); }
    draw(); findings();
    this.disabled = false; $('stop').disabled = true;
  });
  $('stop').addEventListener('click', function () { UI.stopTasks(); });
})();

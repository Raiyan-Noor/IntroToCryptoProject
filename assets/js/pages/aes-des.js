/* Q1 page logic: live AES / DES / RSA demo, benchmark across input sizes, charts, findings. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE;
  UI.init('q1');
  var $ = function (id) { return document.getElementById(id); };
  function x(n) { return n >= 100 ? Math.round(n).toLocaleString('en') : n >= 10 ? n.toFixed(0) : n.toFixed(1); }

  var ALG = [
    { id: 'aes128', name: 'AES-128', color: P.s1, meta: 'symmetric · 16 B block · 10 rounds' },
    { id: 'des', name: 'DES', color: P.s2, meta: 'symmetric · 8 B block · 16 rounds' },
    { id: 'rsa2048', name: 'RSA-2048-OAEP', short: 'RSA-2048', color: P.s5, meta: 'public key · 190 B per block' }
  ];
  var A = {}; ALG.forEach(function (a) { A[a.id] = a; });

  // ------------------------------------------------------------------ live demo: the race
  var DEMO = ['aes128', 'des', 'rsa2048'];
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

  // ------------------------------------------------------------------ benchmark
  var PRESET = { quick: [16, 256, 4096, 65536], full: [16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576] };
  var rows = [], status = UI.status($('status'));
  status.set('Ready. Full run: about 20–40 s. ' + (UI.usingWorker() ? 'Runs in a background worker.' : 'Runs on the main thread (page opened from disk).'));
  CH.empty($('ch-enc'), 'Encryption curves appear here.');
  CH.empty($('ch-dec'), 'Decryption curves appear here.');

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
    var ids = ALG.map(function (a) { return a.id; });
    var tip = function (y) { return CH.fmtMs(y); }, tt = function (v) { return 'Input ' + U.fmtBytes(v); };
    CH.line($('ch-enc'), { series: series(ids, 'enc'), x: xcfg, y: ycfg, tipFmt: tip, tipTitle: tt, aria: 'Encryption time vs input size' });
    CH.line($('ch-dec'), { series: series(ids, 'dec'), x: xcfg, y: ycfg, tipFmt: tip, tipTitle: tt, aria: 'Decryption time vs input size' });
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
    var aes = get('aes128', big), des = get('des', big);
    if (aes && des) out.push('<b>DES is <em>' + x(des.enc / aes.enc) + '×</em> slower than AES-128</b> at ' + U.fmtBytes(big) + ' (' + CH.fmtMs(des.enc) + ' vs ' + CH.fmtMs(aes.enc) + '), and far weaker.');
    var rsaSizes = rows.filter(function (r) { return r.algo === 'rsa2048'; }).map(function (r) { return r.size; });
    if (rsaSizes.length) {
      var rs = Math.max.apply(null, rsaSizes), rsa = get('rsa2048', rs), a2 = get('aes128', rs);
      if (rsa && a2) out.push('<b>Public key is orders of magnitude slower:</b> at ' + U.fmtBytes(rs) + ' block-wise RSA-2048 needed ' + rsa.blocks + ' blocks and took <em>' + x(rsa.enc / a2.enc) + '×</em> (encrypt) and <em>' + x(rsa.dec / a2.dec) + '×</em> (decrypt) the AES-128 time. RSA decryption is ' + x(rsa.dec / rsa.enc) + '× slower than RSA encryption.');
    }
    var aS = get('aes128', small), dS = get('des', small);
    if (aS && dS && small !== big) out.push('At ' + U.fmtBytes(small) + ' DES/AES was only ' + x(dS.enc / aS.enc) + '×: for tiny inputs fixed per-call costs (key schedule, setup) dominate.');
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

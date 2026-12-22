/* Q2 page logic: live RSA vs ECC demo, key-size chart, and the encryption / decryption
 * benchmark by security level. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE;
  UI.init('q2');
  var $ = function (id) { return document.getElementById(id); };
  var LV = [80, 112, 128, 192, 256], LEVELS = CL.LEVELS;
  var curve = function (lv) { return CL.ecc.curve(LEVELS[lv].curve); };
  function x(n) { return n >= 100 ? Math.round(n).toLocaleString('en') : n >= 10 ? n.toFixed(0) : n.toFixed(1); }
  var levelName = function (lv) { return lv + '-bit · RSA-' + LEVELS[lv].rsa + ' / ' + LEVELS[lv].curve; };

  // ------------------------------------------------------------------ live demo
  var pst = UI.status($('pg-status')), busy = false;
  function cmpCell(r, e, lowerWins, fmt) {
    var rw = lowerWins ? r < e : r > e;
    return ['<td class="r' + (rw ? ' hl' : '') + '">' + fmt(r) + '</td>', '<td class="r' + (!rw ? ' hl' : '') + '">' + fmt(e) + '</td>',
      '<td>' + (r === e ? 'equal' : (rw ? '<b>RSA</b> ' : '<b>ECC</b> ') + x(Math.max(r, e) / Math.min(r, e)) + '× ' + (fmt === CH.fmtMs ? 'faster' : 'smaller')) + '</td>'];
  }
  function keyHex(el, hex, bits, label) {
    hex = hex.padStart(Math.ceil(bits / 4), '0');
    el.innerHTML = '<span class="keyhex__lbl">' + label + '</span>' + hex.replace(/(.{8})/g, '$1 ').trim();
  }
  async function demo() {
    if (busy) return; busy = true; $('pg-go').disabled = true;
    var lv = +$('pg-level').value, L = LEVELS[lv], c = curve(lv), text = $('pg-in').value || ' ';
    $('k-rsa-name').textContent = 'RSA-' + L.rsa; $('k-ecc-name').textContent = L.curve;
    $('k-rsa-bits').textContent = 'public key ' + L.rsa + ' bits'; $('k-ecc-bits').textContent = 'public key ' + c.bits + ' bits';
    $('k-rsa').innerHTML = $('k-ecc').innerHTML = '<span class="muted">generating…</span>';
    try {
      pst.set(lv >= 192 ? 'Loading the bundled RSA-' + L.rsa + ' key and generating a ' + L.curve + ' key…' : 'Generating an RSA-' + L.rsa + ' key (prime search) and a ' + L.curve + ' key…', 0.1);
      var k = await UI.task('pk.keygen', { level: lv, runs: 1 }, function () {});
      keyHex($('k-rsa'), k.rsaKey.n, L.rsa, 'n =');
      keyHex($('k-ecc'), k.eccKey.Qx, c.bits, 'Q.x =');
      pst.set('Encrypting and decrypting…', 0.6);
      var d = await UI.task('pk.demo', { level: lv, text: text, noSig: true }, function () {});
      var n = U.utf8(text).length, rows = [];
      var row = function (name, cells) { return '<tr><th>' + name + '</th>' + cells.join('') + '</tr>'; };
      var bytes = function (v) { return v.toLocaleString('en') + ' B'; }, bits = function (v) { return v.toLocaleString('en') + ' bits'; };
      rows.push(row('Key generation' + (k.pregen ? ' <small>(RSA: offline)</small>' : ''), cmpCell(k.rsaMs, k.eccMs, true, CH.fmtMs)));
      rows.push(row('Public key size', cmpCell(L.rsa, c.bits, true, bits)));
      rows.push(row('Encrypt ' + n + ' B <small>' + d.rsa.blocks.length + ' vs ' + d.ecc.blocks.length + ' blocks</small>', cmpCell(d.rsa.encMs, d.ecc.encMs, true, CH.fmtMs)));
      rows.push(row('Decrypt', cmpCell(d.rsa.decMs, d.ecc.decMs, true, CH.fmtMs)));
      rows.push(row('Ciphertext size', cmpCell(d.rsa.bytes, d.ecc.bytes, true, bytes)));
      var okR = d.rsa.dec === text, okE = d.ecc.dec === text;
      rows.push('<tr><th>Decrypted correctly</th><td class="r">' + (okR ? '<span class="yes">✓ yes</span>' : '<span class="no">✗</span>') + '</td><td class="r">' + (okE ? '<span class="yes">✓ yes</span>' : '<span class="no">✗</span>') + '</td><td class="muted">both returned the original message</td></tr>');
      $('cmp').innerHTML = '<table><thead><tr><th></th><th class="r">RSA-' + L.rsa + '</th><th class="r">' + L.curve + '</th><th>Who wins</th></tr></thead><tbody>' + rows.join('') + '</tbody></table>';
      pst.done('Done at the ' + levelName(lv) + ' level. Orange cells mark the winner. Try a higher level: the RSA key grows much faster than the ECC key.');
    } catch (e) { pst.error('Error: ' + e.message); }
    busy = false; $('pg-go').disabled = false;
  }
  $('pg-go').addEventListener('click', demo);
  $('pg-level').addEventListener('change', demo);
  $('pg-in').addEventListener('keydown', function (e) { if (e.key === 'Enter') demo(); });
  demo();

  // ------------------------------------------------------------------ key-size chart
  CH.bars($('ch-keysize'), {
    categories: LV.map(function (l) { return l + '-bit\nRSA ' + x(LEVELS[l].rsa / curve(l).bits) + '× larger'; }),
    series: [
      { name: 'RSA modulus', color: P.s2, values: LV.map(function (l) { return LEVELS[l].rsa; }) },
      { name: 'ECC key', color: P.s1, values: LV.map(function (l) { return curve(l).bits; }) }
    ],
    y: { log: true, label: 'Key size (bits)' }, valueLabels: true, catLines: 2, maxBar: 34, height: 280,
    valFmt: function (v) { return String(v); }, tipFmt: function (v) { return v + ' bits'; }, aria: 'Key size by security level, RSA vs ECC'
  });

  // ------------------------------------------------------------------ benchmark
  var haveKey = function (lv) { return lv < 192 || !!(CL.data && CL.data.rsaKeys && CL.data.rsaKeys[LEVELS[lv].rsa]); };
  LV.forEach(function (lv) {
    $('levels-ck').appendChild(UI.h('label', { class: 'chk', title: 'RSA-' + LEVELS[lv].rsa + ' vs ' + LEVELS[lv].curve }, [UI.h('input', { type: 'checkbox', value: lv, checked: lv <= 128, disabled: !haveKey(lv) }), lv + '-bit']));
  });
  var KG = [], OPS = [], status = UI.status($('status'));
  status.set('Ready. 80–128 bits: about 10 s. Adding 192 and 256 bits: about half a minute more.');
  CH.empty($('ch-keygen'), 'Key generation bars appear here.');
  CH.empty($('ch-encdec'), 'Encryption and decryption curves appear here.');

  function lvSeries(defs) {
    return defs.map(function (d) {
      return { id: d[0], name: d[1], short: d[2], color: d[3], dash: d[4], points: OPS.filter(function (r) { return r[d[0]] != null; }).map(function (r) { return { x: r.level, y: r[d[0]] }; }) };
    }).filter(function (s) { return s.points.length; });
  }
  function draw() {
    if (KG.length) CH.bars($('ch-keygen'), {
      categories: KG.map(function (k) { return k.level + '-bit' + (k.pregen ? ' †' : '') + '\nRSA-' + k.rsaBits + ' · ' + k.curve; }),
      series: [{ name: 'RSA key generation', color: P.s2, values: KG.map(function (k) { return k.rsaMs; }) }, { name: 'ECC key generation', color: P.s1, values: KG.map(function (k) { return k.eccMs; }) }],
      y: { log: true, label: 'Time', fmt: CH.fmtMsAxis }, catLines: 2, maxBar: 40, valueLabels: true, valFmt: CH.fmtMs, tipFmt: CH.fmtMs, height: 290, aria: 'Key generation time by level'
    });
    if (OPS.length) {
      var lvs = OPS.map(function (r) { return r.level; });
      var xcfg = { log: false, label: 'Security level (bits)', ticks: lvs.length > 1 ? lvs : [lvs[0] - 16, lvs[0] + 16], fmt: function (v) { return v + ''; } };
      var tt = function (v) { return LEVELS[v] ? levelName(v) : v + '-bit'; };
      CH.line($('ch-encdec'), { series: lvSeries([['rsaEnc', 'RSA encrypt', 'RSA enc', P.s2], ['rsaDec', 'RSA decrypt (CRT)', 'RSA dec', P.s2, true], ['eccEnc', 'EC-ElGamal encrypt', 'ECC enc', P.s1], ['eccDec', 'EC-ElGamal decrypt', 'ECC dec', P.s1, true]]),
        x: xcfg, y: { log: true, label: 'Time per operation', fmt: CH.fmtMsAxis }, tipFmt: CH.fmtMs, tipTitle: tt, aria: 'Encryption and decryption time by level' });
    }
    var OPROWS = [['Key generation', 'rsaMs', 'eccMs', 'kg'], ['Encrypt one block (16 B)', 'rsaEnc', 'eccEnc'], ['Decrypt one block', 'rsaDec', 'eccDec']];
    var list = [];
    LV.forEach(function (lv) {
      var kg = KG.find(function (k) { return k.level === lv; }), op = OPS.find(function (o) { return o.level === lv; });
      if (!kg && !op) return;
      list.push({ group: levelName(lv) });
      OPROWS.forEach(function (d) {
        var src = d[3] ? kg : op; if (!src) return;
        var rv = d[1] ? src[d[1]] : null, ev = d[2] ? src[d[2]] : null;
        if (rv == null && ev == null) return;
        list.push({ op: d[0] + (d[3] && kg.pregen ? ' †' : ''), rsa: rv, ecc: ev, ratio: rv != null && ev != null ? (rv >= ev ? 'ECC ' + x(rv / ev) + '× faster' : 'RSA ' + x(ev / rv) + '× faster') : '' });
      });
    });
    UI.renderTable($('ops-table'), [
      { key: 'op', label: 'Operation' }, { key: 'rsa', label: 'RSA', cls: 'r', fmt: function (v) { return v == null ? null : CH.fmtMs(v); } },
      { key: 'ecc', label: 'ECC', cls: 'r', fmt: function (v) { return v == null ? null : CH.fmtMs(v); } }, { key: 'ratio', label: 'Comparison' }
    ], list);
  }

  function findings() {
    var out = [], ops = OPS.slice().sort(function (a, b) { return a.level - b.level; }), kgs = KG.filter(function (k) { return !k.pregen; });
    if (!ops.length) return;
    var lo = ops[0], hi = ops[ops.length - 1], ref = ops.find(function (o) { return o.level === 128; }) || hi;
    out.push('<b>Key size:</b> at ' + hi.level + ' bits RSA needs <em>' + LEVELS[hi.level].rsa + '</em> bits and ECC <em>' + curve(hi.level).bits + '</em>, ' + x(LEVELS[hi.level].rsa / curve(hi.level).bits) + '× smaller' + (hi !== lo ? ' (' + x(LEVELS[lo.level].rsa / curve(lo.level).bits) + '× at ' + lo.level + ' bits): the gap widens with security.' : '.'));
    var kL = kgs[kgs.length - 1];
    if (kL) out.push('<b>Key generation</b> at ' + kL.level + ' bits: RSA <em>' + CH.fmtMs(kL.rsaMs) + '</em>, ECC <em>' + CH.fmtMs(kL.eccMs) + '</em> (' + x(kL.rsaMs / kL.eccMs) + '×). RSA must find two large primes' + (kL.rsaStats ? ' (' + kL.rsaStats.candidates + ' candidates tried)' : '') + '; ECC picks one random number.');
    var pre = KG.filter(function (k) { return k.pregen; });
    if (pre.length) out.push('The bundled keys show where RSA ends up: ' + pre.map(function (k) { return 'RSA-' + k.rsaBits + ' took <em>' + CH.fmtMs(k.rsaMs) + '</em>'; }).join(', ') + ' to generate offline, against ' + pre.map(function (k) { return CH.fmtMs(k.eccMs); }).join(' and ') + ' for ' + pre.map(function (k) { return k.curve; }).join(' and ') + '.');
    out.push('<b>Decryption</b> (private key) at ' + ref.level + ' bits: RSA <em>' + CH.fmtMs(ref.rsaDec) + '</em> vs ECC <em>' + CH.fmtMs(ref.eccDec) + '</em>.' + (ref.rsaDec > ref.eccDec ? ' ECC wins.' : ' RSA wins.'));
    out.push('<b>Encryption</b> (public key) is RSA\'s strength: ' + CH.fmtMs(ref.rsaEnc) + ' vs ' + CH.fmtMs(ref.eccEnc) + ' at ' + ref.level + ' bits, because e = 65537 needs only 17 multiplications.');
    if (hi !== lo) out.push('<b>Scaling</b> ' + lo.level + ' → ' + hi.level + ' bits: RSA decryption grew <em>' + x(hi.rsaDec / lo.rsaDec) + '×</em>, ECC decryption <em>' + x(hi.eccDec / lo.eccDec) + '×</em>.');
    UI.findings($('findings-out'), out);
  }

  $('run').addEventListener('click', async function () {
    var levels = UI.checked($('levels-ck')).map(Number);
    if (!levels.length) { status.error('Select at least one security level.'); return; }
    KG = []; OPS = []; this.disabled = true; $('stop').disabled = false;
    var t0 = performance.now(), steps = levels.length * 2, step = 0;
    var prog = function (p) { if (p.label) status.set(p.label + '…', (step + (p.total ? p.done / p.total : 0)) / steps); };
    try {
      for (var i = 0; i < levels.length; i++) {
        KG.push(await UI.task('pk.keygen', { level: levels[i], runs: 3 }, prog)); step++; draw();
        OPS.push(await UI.task('pk.ops', { level: levels[i], samples: 5, encOnly: true }, prog)); step++; draw(); findings();
      }
      status.done('Done in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s · ' + OPS.length + ' levels · all decryptions ' + (OPS.every(function (o) { return o.okRsa && o.okEcc; }) ? 'verified ✓' : 'NOT verified ✗'));
    } catch (e) { status.error(e.message === 'Stopped' ? 'Stopped. Partial results are kept.' : 'Error: ' + e.message); }
    draw(); findings();
    this.disabled = false; $('stop').disabled = true;
  });
  $('stop').addEventListener('click', function () { UI.stopTasks(); });
})();

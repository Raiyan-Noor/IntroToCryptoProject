/* Q2 page logic: live RSA vs ECC demo, interactive curves, key-size chart,
 * benchmark by security level, findings, and the Web Crypto correctness check. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE;
  UI.init('q2');
  var $ = function (id) { return document.getElementById(id); };
  var LV = [80, 112, 128, 192, 256], LEVELS = CL.LEVELS;
  var curve = function (lv) { return CL.ecc.curve(LEVELS[lv].curve); };
  var NS = 'http://www.w3.org/2000/svg';
  function S(tag, attrs, parent) { var e = document.createElementNS(NS, tag); for (var k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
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
      pst.set('Encrypting, decrypting, signing and verifying…', 0.6);
      var d = await UI.task('pk.demo', { level: lv, text: text }, function () {});
      var n = U.utf8(text).length, rows = [];
      var row = function (name, cells) { return '<tr><th>' + name + '</th>' + cells.join('') + '</tr>'; };
      var bytes = function (v) { return v.toLocaleString('en') + ' B'; }, bits = function (v) { return v.toLocaleString('en') + ' bits'; };
      rows.push(row('Key generation' + (k.pregen ? ' <small>(RSA: offline)</small>' : ''), cmpCell(k.rsaMs, k.eccMs, true, CH.fmtMs)));
      rows.push(row('Public key size', cmpCell(L.rsa, c.bits, true, bits)));
      rows.push(row('Encrypt ' + n + ' B <small>' + d.rsa.blocks.length + ' vs ' + d.ecc.blocks.length + ' blocks</small>', cmpCell(d.rsa.encMs, d.ecc.encMs, true, CH.fmtMs)));
      rows.push(row('Decrypt', cmpCell(d.rsa.decMs, d.ecc.decMs, true, CH.fmtMs)));
      rows.push(row('Ciphertext size', cmpCell(d.rsa.bytes, d.ecc.bytes, true, bytes)));
      rows.push(row('Sign', cmpCell(d.sig.rsaSign, d.sig.eccSign, true, CH.fmtMs)));
      rows.push(row('Verify', cmpCell(d.sig.rsaVerify, d.sig.eccVerify, true, CH.fmtMs)));
      rows.push(row('Signature size', cmpCell(d.sig.rsaBytes, d.sig.eccBytes, true, bytes)));
      var okR = d.rsa.dec === text && d.sig.rsaOk, okE = d.ecc.dec === text && d.sig.eccOk;
      rows.push('<tr><th>Decrypted and verified</th><td class="r">' + (okR ? '<span class="yes">✓ yes</span>' : '<span class="no">✗</span>') + '</td><td class="r">' + (okE ? '<span class="yes">✓ yes</span>' : '<span class="no">✗</span>') + '</td><td class="muted">both returned the original message</td></tr>');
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

  // ------------------------------------------------------------------ point addition over the reals
  (function realCurve() {
    var a = -2, b = 2, host = $('ec-real'), out = $('ec-real-out');
    var W = 420, H = 380, X0 = -2.6, X1 = 3.4, Y0 = -5.2, Y1 = 5.2;
    var sx = function (v) { return (v - X0) / (X1 - X0) * W; }, sy = function (v) { return H - (v - Y0) / (Y1 - Y0) * H; };
    var f = function (t) { return t * t * t + a * t + b; };
    var root = -1.7; for (var i = 0; i < 40; i++) root -= f(root) / (3 * root * root + a);
    var svg = S('svg', { viewBox: '0 0 ' + W + ' ' + H, width: '100%', role: 'img', 'aria-label': 'Elliptic curve point addition', style: 'display:block;max-width:440px;background:#fff;border:1px solid #141414;user-select:none' }, host);
    var gG = S('g', {}, svg);
    for (var gx = Math.ceil(X0); gx <= X1; gx++) S('line', { x1: sx(gx), x2: sx(gx), y1: 0, y2: H, stroke: gx === 0 ? '#9a9a9a' : '#efefef' }, gG);
    for (var gy = Math.ceil(Y0); gy <= Y1; gy++) S('line', { y1: sy(gy), y2: sy(gy), x1: 0, x2: W, stroke: gy === 0 ? '#9a9a9a' : '#efefef' }, gG);
    var up = [], dn = [];
    for (var k = 0; k <= 400; k++) {
      var t = root + (X1 + 0.2 - root) * Math.pow(k / 400, 1.6), yy = Math.sqrt(Math.max(0, f(t)));
      up.push(sx(t).toFixed(1) + ' ' + sy(yy).toFixed(1)); dn.unshift(sx(t).toFixed(1) + ' ' + sy(-yy).toFixed(1));
    }
    S('path', { d: 'M' + dn.join('L') + 'L' + up.join('L'), fill: 'none', stroke: '#141414', 'stroke-width': 2.2 }, svg);
    var line = S('line', { stroke: '#c2410c', 'stroke-width': 1.5 }, svg);
    var refl = S('line', { stroke: '#c2410c', 'stroke-width': 1.2, 'stroke-dasharray': '4 4' }, svg);
    var mR = S('circle', { r: 6, fill: '#fff', stroke: '#c2410c', 'stroke-width': 2 }, svg);
    var Rp = S('circle', { r: 7, fill: '#ff5f00', stroke: '#141414', 'stroke-width': 1.5 }, svg);
    var lab = function (txt) { var t = S('text', { 'font-size': 14, 'font-weight': 800, fill: '#141414', 'paint-order': 'stroke', stroke: '#fff', 'stroke-width': 4 }, svg); t.textContent = txt; return t; };
    var lR = lab('P + Q'), lmR = lab('−(P + Q)');
    function onCurve(xv, sign) { return { x: xv, y: sign * Math.sqrt(Math.max(0, f(xv))) }; }
    var pts = { P: onCurve(-1.5, -1), Q: onCurve(0.5, 1) };
    var handles = {};
    ['P', 'Q'].forEach(function (n) {
      var g = S('g', { style: 'cursor:grab', tabindex: 0, role: 'slider', 'aria-label': 'Point ' + n + ' (arrow keys move it along the curve)' }, svg);
      S('circle', { r: 16, fill: 'transparent' }, g);
      S('circle', { r: 7, fill: '#141414', stroke: '#fff', 'stroke-width': 2 }, g);
      var t = S('text', { x: 10, y: -10, 'font-size': 15, 'font-weight': 800, fill: '#141414', 'paint-order': 'stroke', stroke: '#fff', 'stroke-width': 4 }, g); t.textContent = n;
      handles[n] = g;
      g.addEventListener('pointerdown', function (e) { g.setPointerCapture(e.pointerId); g.dragging = true; g.style.cursor = 'grabbing'; });
      g.addEventListener('pointerup', function () { g.dragging = false; g.style.cursor = 'grab'; });
      g.addEventListener('pointermove', function (e) {
        if (!g.dragging) return;
        var r = svg.getBoundingClientRect(), mx = (e.clientX - r.left) / r.width * W, my = (e.clientY - r.top) / r.height * H, best = null, bd = Infinity;
        for (var s = 0; s <= 600; s++) {
          var xv = root + (X1 - root) * s / 600;
          [1, -1].forEach(function (sg) { var p = onCurve(xv, sg), d = Math.hypot(sx(p.x) - mx, sy(p.y) - my); if (d < bd) { bd = d; best = p; } });
        }
        pts[n] = best; draw();
      });
      g.addEventListener('keydown', function (e) {
        var p = pts[n], dx = e.key === 'ArrowRight' || e.key === 'ArrowUp' ? 0.05 : e.key === 'ArrowLeft' || e.key === 'ArrowDown' ? -0.05 : 0;
        if (!dx) return; e.preventDefault();
        var sg = p.y >= 0 ? 1 : -1, nx = p.x + dx * sg;
        if (nx < root) { nx = root + 1e-4; sg = -sg; }
        pts[n] = onCurve(Math.min(X1 - 0.1, nx), sg); draw();
      });
    });
    var dbl = $('ec-double');
    dbl.addEventListener('change', draw);
    function fmt(v) { return (v < 0 ? '−' : '') + Math.abs(v).toFixed(3); }
    function draw() {
      var Pp = pts.P, Qp = dbl.checked ? pts.P : pts.Q, lam, inf = false;
      handles.Q.style.display = dbl.checked ? 'none' : '';
      if (dbl.checked || (Math.abs(Pp.x - Qp.x) < 1e-9 && Math.abs(Pp.y - Qp.y) < 1e-9)) {
        if (Math.abs(Pp.y) < 1e-9) inf = true; else lam = (3 * Pp.x * Pp.x + a) / (2 * Pp.y);
      } else if (Math.abs(Pp.x - Qp.x) < 1e-6) inf = true;
      else lam = (Qp.y - Pp.y) / (Qp.x - Pp.x);
      ['P', 'Q'].forEach(function (n) { handles[n].setAttribute('transform', 'translate(' + sx(pts[n].x) + ' ' + sy(pts[n].y) + ')'); });
      var rows = [['P', '(' + fmt(Pp.x) + ', ' + fmt(Pp.y) + ')'], [dbl.checked ? 'Q = P' : 'Q', '(' + fmt(Qp.x) + ', ' + fmt(Qp.y) + ')']];
      if (inf) {
        line.setAttribute('x1', sx(Pp.x)); line.setAttribute('x2', sx(Pp.x)); line.setAttribute('y1', 0); line.setAttribute('y2', H);
        [refl, mR, Rp, lR, lmR].forEach(function (e) { e.style.display = 'none'; });
        rows.push(['Line', 'vertical: it meets the curve at no third point'], ['P + Q', '<b>∞</b>, the point at infinity (the group identity), so Q = −P']);
      } else {
        var xr = lam * lam - Pp.x - Qp.x, yr = lam * (Pp.x - xr) - Pp.y;
        var L = function (xv) { return Pp.y + lam * (xv - Pp.x); };
        line.setAttribute('x1', sx(X0)); line.setAttribute('y1', sy(L(X0))); line.setAttribute('x2', sx(X1)); line.setAttribute('y2', sy(L(X1)));
        var vis = xr < X1 && Math.abs(yr) < Y1;
        [refl, mR, Rp, lR, lmR].forEach(function (e) { e.style.display = vis ? '' : 'none'; });
        if (vis) {
          refl.setAttribute('x1', sx(xr)); refl.setAttribute('x2', sx(xr)); refl.setAttribute('y1', sy(-yr)); refl.setAttribute('y2', sy(yr));
          mR.setAttribute('cx', sx(xr)); mR.setAttribute('cy', sy(-yr)); Rp.setAttribute('cx', sx(xr)); Rp.setAttribute('cy', sy(yr));
          var side = sx(xr) > W - 90 ? -1 : 1;
          [[lR, yr], [lmR, -yr]].forEach(function (q) { q[0].setAttribute('x', sx(xr) + (side > 0 ? 12 : -12)); q[0].setAttribute('text-anchor', side > 0 ? 'start' : 'end'); q[0].setAttribute('y', sy(q[1]) + (q[1] >= 0 ? -10 : 20)); });
        }
        rows.push(['Slope <i class="nc">λ</i>', fmt(lam) + (dbl.checked ? ' (tangent)' : '')], ['Third point', '(' + fmt(xr) + ', ' + fmt(-yr) + ')'],
          ['P + Q', '<b>(' + fmt(xr) + ', ' + fmt(yr) + ')</b>' + (vis ? '' : ' <span class="muted">(outside the plotted window)</span>')],
          ['Check', 'y² − (x³ − 2x + 2) = ' + (yr * yr - f(xr)).toExponential(1)]);
      }
      out.innerHTML = rows.map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('');
    }
    draw();
  })();

  // ------------------------------------------------------------------ the same rule over F_97
  (function finiteCurve() {
    var p = 97, a = 2, b = 3, host = $('ec-finite'), out = $('ec-finite-out');
    var mod = function (v) { return ((v % p) + p) % p; };
    var inv = function (v) { var r = 1, e = p - 2, bb = mod(v); while (e) { if (e & 1) r = r * bb % p; bb = bb * bb % p; e >>= 1; } return r; };
    function add(P1, P2) {
      if (!P1) return P2; if (!P2) return P1;
      if (P1.x === P2.x && mod(P1.y + P2.y) === 0) return null;
      var l = P1.x === P2.x ? mod((3 * P1.x * P1.x + a) * inv(2 * P1.y)) : mod((P2.y - P1.y) * inv(P2.x - P1.x));
      var xr = mod(l * l - P1.x - P2.x);
      return { x: xr, y: mod(l * (P1.x - xr) - P1.y) };
    }
    var all = [];
    for (var xx = 0; xx < p; xx++) for (var yy = 0; yy < p; yy++) if (mod(yy * yy - (xx * xx * xx + a * xx + b)) === 0) all.push({ x: xx, y: yy });
    var order = function (G) { var Q = G, n = 1; while (Q) { Q = add(Q, G); n++; } return n; };
    var G = all[0], best = 0;
    all.forEach(function (Pt) { var o = order(Pt); if (o > best) { best = o; G = Pt; } });
    var nG = best, N = all.length + 1;
    var mult = [null, G]; for (var i = 2; i < nG; i++) mult.push(add(mult[i - 1], G));
    var slider = $('ec-k'); slider.max = nG - 1;
    var W = 400, M = 26, cell = (W - 2 * M) / (p - 1);
    var px = function (v) { return M + v * cell; }, py = function (v) { return W - M - v * cell; };
    var svg = S('svg', { viewBox: '0 0 ' + W + ' ' + W, width: '100%', role: 'img', 'aria-label': 'Points of a toy elliptic curve over a finite field', style: 'display:block;max-width:440px;background:#fff;border:1px solid #141414' }, host);
    S('line', { x1: M, x2: W - M, y1: py(p / 2), y2: py(p / 2), stroke: '#efefef' }, svg);
    [0, 48, 96].forEach(function (t) {
      var a1 = S('text', { x: px(t), y: W - 8, 'font-size': 11, 'text-anchor': 'middle', fill: '#5a5a5a' }, svg); a1.textContent = t;
      var a2 = S('text', { x: 16, y: py(t) + 4, 'font-size': 11, 'text-anchor': 'middle', fill: '#5a5a5a' }, svg); a2.textContent = t;
    });
    all.forEach(function (Pt) { S('circle', { cx: px(Pt.x), cy: py(Pt.y), r: 2.6, fill: '#b5b5b5' }, svg); });
    var path = S('g', {}, svg), mark = S('g', {}, svg);
    function draw() {
      var k = +slider.value; path.innerHTML = ''; mark.innerHTML = '';
      for (var j = 2; j <= k; j++) {
        var A = mult[j - 1], Bp = mult[j];
        if (!A || !Bp) continue;
        S('line', { x1: px(A.x), y1: py(A.y), x2: px(Bp.x), y2: py(Bp.y), stroke: '#c2410c', 'stroke-width': 1, opacity: 0.25 + 0.75 * j / k }, path);
      }
      for (var j2 = 1; j2 <= k; j2++) {
        var Q = mult[j2]; if (!Q) continue;
        S('circle', { cx: px(Q.x), cy: py(Q.y), r: j2 === k ? 7 : 4, fill: j2 === k ? '#ff5f00' : '#c2410c', stroke: j2 === k ? '#141414' : '#fff', 'stroke-width': 1.5 }, mark);
      }
      var lb = function (Q, t) { var e = S('text', { x: px(Q.x) + 9, y: py(Q.y) - 8, 'font-size': 13, 'font-weight': 800, 'paint-order': 'stroke', stroke: '#fff', 'stroke-width': 4 }, mark); e.textContent = t; };
      lb(G, 'G'); if (k > 1 && mult[k]) lb(mult[k], k + 'G');
      var Q = mult[k];
      out.innerHTML = [['Points', N + ' (' + all.length + ' affine points + ∞)'], ['G', '(' + G.x + ', ' + G.y + '), order ' + nG],
        ['<i class="nc">k·G</i>', Q ? '<b>(' + Q.x + ', ' + Q.y + ')</b>' : '∞'],
        ['Recover <i class="nc">k</i>', 'Given only k·G, finding k means walking G, 2G, 3G, … Here at most ' + (nG - 1) + ' steps. On P-256 the best known attack needs about 2¹²⁸.']]
        .map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('');
    }
    slider.addEventListener('input', draw);
    draw();
  })();

  // ------------------------------------------------------------------ correctness check
  $('st-run').addEventListener('click', async function () {
    var btn = this, st = UI.status($('st-status')), rows = [];
    btn.disabled = true; st.set('Running interoperability checks…'); $('st-table').style.display = '';
    var render = function () {
      UI.renderTable($('st-table'), [
        { key: 'name', label: 'Check' }, { key: 'detail', label: 'Detail', fmt: function (v) { return '<span class="muted">' + v + '</span>'; } },
        { key: 'pass', label: 'Result', cls: 'c', fmt: function (v) { return v ? '<span class="pill pill--ok">Pass</span>' : '<span class="pill pill--bad">Fail</span>'; } }
      ], rows);
    };
    try {
      await UI.task('pk.selftest', {}, function (p) { if (p.row) { rows.push(p.row); render(); } if (p.label) st.set(p.label + '…'); });
      var ok = rows.filter(function (r) { return r.pass; }).length;
      st.done(ok + ' of ' + rows.length + ' checks passed' + (ok === rows.length ? ' ✓ Web Crypto accepts our ciphertexts and signatures, and we accept its.' : ' ✗'));
    } catch (e) { st.error('Error: ' + e.message); }
    btn.disabled = false;
  });

  // ------------------------------------------------------------------ benchmark
  var haveKey = function (lv) { return lv < 192 || !!(CL.data && CL.data.rsaKeys && CL.data.rsaKeys[LEVELS[lv].rsa]); };
  LV.forEach(function (lv) {
    $('levels-ck').appendChild(UI.h('label', { class: 'chk', title: 'RSA-' + LEVELS[lv].rsa + ' vs ' + LEVELS[lv].curve }, [UI.h('input', { type: 'checkbox', value: lv, checked: lv <= 128, disabled: !haveKey(lv) }), lv + '-bit']));
  });
  var KG = [], OPS = [], status = UI.status($('status'));
  status.set('Ready. 80–128 bits: about 15 s. Adding 192 and 256 bits: about a minute more.');
  CH.empty($('ch-keygen'), 'Key generation bars appear here.');
  CH.empty($('ch-encdec'), 'Encryption and decryption curves appear here.');
  CH.empty($('ch-sign'), 'Signature curves appear here.');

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
      CH.line($('ch-sign'), { series: lvSeries([['rsaSign', 'RSA sign', 'RSA sign', P.s2], ['rsaVerify', 'RSA verify', 'RSA verify', P.s2, true], ['ecdsaSign', 'ECDSA sign', 'ECDSA sign', P.s1], ['ecdsaVerify', 'ECDSA verify', 'ECDSA verify', P.s1, true]]),
        x: xcfg, y: { log: true, label: 'Time per operation', fmt: CH.fmtMsAxis }, tipFmt: CH.fmtMs, tipTitle: tt, aria: 'Signature time by level' });
    }
    var OPROWS = [['Key generation', 'rsaMs', 'eccMs', 'kg'], ['Encrypt one block (16 B)', 'rsaEnc', 'eccEnc'], ['Decrypt one block', 'rsaDec', 'eccDec'], ['Decrypt without CRT', 'rsaDecPlain', null],
      ['Sign', 'rsaSign', 'ecdsaSign'], ['Verify', 'rsaVerify', 'ecdsaVerify'], ['Key agreement (ECDH)', null, 'ecdh']];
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
    out.push('<b>Private-key operations</b> at ' + ref.level + ' bits: decryption RSA <em>' + CH.fmtMs(ref.rsaDec) + '</em> vs ECC <em>' + CH.fmtMs(ref.eccDec) + '</em>; signing RSA <em>' + CH.fmtMs(ref.rsaSign) + '</em> vs ECDSA <em>' + CH.fmtMs(ref.ecdsaSign) + '</em>.' + (ref.rsaDec > ref.eccDec ? ' ECC wins.' : ''));
    out.push('<b>Public-key operations</b> are RSA\'s strength: encrypt ' + CH.fmtMs(ref.rsaEnc) + ' vs ' + CH.fmtMs(ref.eccEnc) + ', verify ' + CH.fmtMs(ref.rsaVerify) + ' vs ' + CH.fmtMs(ref.ecdsaVerify) + ' at ' + ref.level + ' bits, because e = 65537 needs only 17 multiplications.');
    if (hi !== lo) out.push('<b>Scaling</b> ' + lo.level + ' → ' + hi.level + ' bits: RSA decryption grew <em>' + x(hi.rsaDec / lo.rsaDec) + '×</em>, ECC decryption <em>' + x(hi.eccDec / lo.eccDec) + '×</em>.');
    var crt = ops.filter(function (o) { return o.rsaDecPlain; });
    if (crt.length) out.push('CRT made RSA decryption ' + crt.map(function (o) { return x(o.rsaDecPlain / o.rsaDec) + '×'; }).join(', ') + ' faster at ' + crt.map(function (o) { return o.level; }).join(', ') + ' bits.');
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
        OPS.push(await UI.task('pk.ops', { level: levels[i], samples: 5 }, prog)); step++; draw(); findings();
      }
      status.done('Done in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s · ' + OPS.length + ' levels · all decryptions and signatures ' + (OPS.every(function (o) { return o.okRsa && o.okEcc; }) ? 'verified ✓' : 'NOT verified ✗'));
    } catch (e) { status.error(e.message === 'Stopped' ? 'Stopped. Partial results are kept.' : 'Error: ' + e.message); }
    draw(); findings();
    this.disabled = false; $('stop').disabled = true;
  });
  $('stop').addEventListener('click', function () { UI.stopTasks(); });
})();

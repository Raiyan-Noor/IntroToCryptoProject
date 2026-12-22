/* Bonus page logic: live substitution breaker with animation, English statistics,
 * Caesar χ² attack, and the success-rate-vs-length experiment. */
(function () {
  'use strict';
  var UI = CL.ui, U = CL.util, CH = CL.charts, P = CH.PALETTE, S = CL.subst, E = CL.data.english;
  UI.init('bonus');
  var $ = function (id) { return document.getElementById(id); };
  var A = S.ALPHA;
  function pct(v) { return v === 1 ? '100%' : (v * 100).toFixed(1) + '%'; }

  // ------------------------------------------------------------------ statistics
  CH.bars($('ch-english'), {
    categories: A.split(''), series: [{ name: 'English', color: P.s1, values: E.letterFreq }],
    y: { label: '% of letters', fmt: function (v) { return v + '%'; } },
    tipFmt: function (v) { return v.toFixed(2) + '%'; }, height: 250, maxBar: 14, aria: 'English letter frequencies'
  });

  // ------------------------------------------------------------------ live attack
  var SAMPLE = 'In the summer of 1586 Mary, Queen of Scots, wrote to Anthony Babington in a cipher she believed was safe. ' +
    'Every letter passed through the hands of Francis Walsingham, whose secretary Thomas Phelippes counted how often each symbol appeared ' +
    'and matched the most common ones to the most common letters of the language. He was soon reading the correspondence as fast as it arrived, ' +
    'including her reply approving the plot against Elizabeth. The cipher had hidden the words but not their statistics, and that was enough to send her to the scaffold.';
  $('sp-pt').value = SAMPLE;
  var state = { key: null, pt: null, ct: null }, run = null, status = UI.status($('sp-status'));
  function encryptNew() {
    state.key = S.randomKey(); state.pt = $('sp-pt').value; state.ct = S.encrypt(state.pt, state.key);
    $('sp-ct').value = state.ct; rankChart(); keymap(null); $('sp-out').innerHTML = '<span class="muted">Press “Break it”.</span>'; $('sp-stats').innerHTML = '';
    CH.empty($('ch-climb'), 'The fitness trace appears while the breaker runs.');
    status.set('Encrypted with a fresh random key. The breaker will see only the ciphertext.');
  }
  function known() { return state.ct != null && $('sp-ct').value === state.ct; }

  function rankChart() {
    var C = S.letters($('sp-ct').value); if (C.length < 1) return;
    var cnt = S.counts(C), order = A.split('').map(function (_, i) { return i; }).sort(function (a, b) { return cnt[b] - cnt[a] || a - b; });
    var eng = S.englishOrder();
    CH.bars($('ch-rank'), {
      categories: eng.map(function (e, r) { return A[e] + '\n' + A[order[r]].toLowerCase(); }),
      series: [{ name: 'English', color: P.s1, values: eng.map(function (e) { return E.letterFreq[e]; }) }, { name: 'Ciphertext', color: P.s2, values: order.map(function (c) { return cnt[c] / C.length * 100; }) }],
      y: { label: '% of letters', fmt: function (v) { return v + '%'; } }, catLines: 2, height: 260, maxBar: 12, tipFmt: function (v) { return v.toFixed(1) + '%'; }, aria: 'Rank frequency comparison'
    });
    $('rank-cond').textContent = 'Sorted by frequency: English (upper case) vs this ' + C.length + '-letter ciphertext (lower case)';
  }

  function keymap(recKey) {
    var k = known(), present = new Array(26).fill(false);
    S.letters(k ? state.pt : S.decrypt($('sp-ct').value, recKey || S.ALPHA)).forEach(function (i) { present[i] = true; });
    var h = '<div class="h">Plain</div>' + A.split('').map(function (c) { return '<div>' + c.toLowerCase() + '</div>'; }).join('');
    if (k) h += '<div class="h">True key</div>' + state.key.split('').map(function (c, i) { return '<div class="' + (present[i] ? '' : 'na') + '">' + c + '</div>'; }).join('');
    h += '<div class="h">Recovered</div>' + A.split('').map(function (_, i) {
      if (!recKey) return '<div class="na">·</div>';
      var cls = !present[i] ? 'na' : k ? (recKey[i] === state.key[i] ? 'ok' : 'bad') : 'ok';
      return '<div class="' + cls + '">' + recKey[i] + '</div>';
    }).join('');
    $('sp-keymap').innerHTML = h;
  }
  function showDecryption(key) {
    var d = S.decrypt($('sp-ct').value, key), k = known(), out = '', wrong = 0, total = 0;
    for (var i = 0; i < d.length; i++) {
      var ch = d[i], isL = /[a-z]/i.test(ch);
      if (isL) total++;
      if (k && isL && ch.toUpperCase() !== state.pt[i].toUpperCase()) { out += '<span class="x">' + UI.esc(ch) + '</span>'; wrong++; }
      else out += UI.esc(ch);
    }
    $('sp-out').innerHTML = out;
    return k ? 1 - wrong / Math.max(1, total) : null;
  }
  function climbChart(trace, truth, done) {
    var series = [
      { id: 'cur', name: 'Key being climbed', short: 'Current', color: P.s2, points: trace.map(function (t) { return { x: t.iter, y: t.cur }; }) },
      { id: 'best', name: 'Best key so far', short: 'Best', color: P.s1, points: trace.map(function (t) { return { x: t.iter, y: t.best }; }) }
    ];
    if (truth != null && trace.length) series.push({ id: 'truth', name: 'True plaintext', short: 'English', color: P.s3, dash: true, points: [{ x: trace[0].iter, y: truth }, { x: trace[trace.length - 1].iter, y: truth }] });
    CH.line($('ch-climb'), { series: series, x: { label: 'Iterations (key swaps tried)', fmt: function (v) { return v >= 1000 ? +(v / 1000).toPrecision(3) + 'k' : String(v); } },
      y: { label: 'Fitness per quadgram', zero: false, fmt: function (v) { return v.toFixed(1); } }, marks: false, animate: done, height: 250,
      tipFmt: function (v) { return v.toFixed(3); }, tipTitle: function (v) { return 'Iteration ' + v.toLocaleString('en'); }, aria: 'Fitness during the search' });
  }

  function breakIt() {
    if (run) run.cancel = true;
    var ct = $('sp-ct').value, C = S.letters(ct);
    if (C.length < 20) { status.error('Need at least 20 letters of ciphertext.'); return; }
    var solver = new S.Solver(ct), n = C.length - 3, k = known(), t0 = performance.now(), trace = [], frame = 0, me = { cancel: false };
    var truth = k ? S.textScore(state.pt) / n : null, budget = +$('sp-speed').value;
    var freqAcc = k ? S.accuracy(state.pt, ct, S.decToKey(solver.freqDec)) : null;
    run = me; $('sp-go').disabled = true;
    var push = function () { var c = solver.current(); trace.push({ iter: solver.iter, cur: c.score / n, best: Math.max(solver.best.score, c.score) / n }); };
    push();
    function stats(final) {
      var key = S.decToKey(final ? solver.best.dec : solver.current().dec), acc = showDecryption(key);
      $('sp-stats').innerHTML = [['Iterations', solver.iter.toLocaleString('en') + ' swaps tried'], ['Climbs', (solver.restart + (final ? 0 : 1)) + (final ? ' (stopped: ' + (solver.hits >= solver.agree ? solver.agree + ' climbs agreed' : 'limit reached') + ')' : '')],
        ['Fitness', (solver.best.score / n).toFixed(3) + ' per quadgram' + (truth != null ? ' · true plaintext ' + truth.toFixed(3) : '')],
        ['Accuracy', acc == null ? 'unknown (ciphertext was pasted, no reference plaintext)' : '<b>' + pct(acc) + '</b> of letters correct' + (freqAcc != null ? ' · frequency analysis alone: ' + pct(freqAcc) : '')],
        ['Time', CH.fmtMs(performance.now() - t0) + (budget ? ' (slowed down for display)' : '')]].map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('');
      if (final) {
        keymap(key);
        status.done(acc == null ? 'Done. The best key is shown below; judge the plaintext yourself.' : acc === 1 ? 'Broken: every letter recovered.' : 'Done: ' + pct(acc) + ' of letters recovered. Try a longer text or run again.');
      }
      return key;
    }
    function finish() { push(); climbChart(trace, truth, true); stats(true); $('sp-go').disabled = false; run = null; }
    if (!budget) {
      while (!solver.done) { solver.step(250); push(); }
      finish(); return;
    }
    status.set('Climbing…');
    (function loop() {
      if (me.cancel) { $('sp-go').disabled = false; return; }
      solver.step(budget); push(); frame++;
      stats(false);
      if (frame % 4 === 0) climbChart(trace, truth, false);
      status.set('Climb ' + (solver.restart + 1) + ' · ' + solver.iter.toLocaleString('en') + ' swaps tried…');
      if (solver.done) finish(); else requestAnimationFrame(loop);
    })();
  }
  $('sp-enc').addEventListener('click', encryptNew);
  $('sp-go').addEventListener('click', breakIt);
  $('sp-ct').addEventListener('input', function () { rankChart(); });
  encryptNew();
  breakIt();

  // ------------------------------------------------------------------ Caesar
  function caesar() {
    var sh = +$('cz-shift').value; $('cz-val').textContent = sh;
    var pt = $('sp-pt').value || SAMPLE, ct = S.caesar(pt, sh), res = S.caesarCrack(ct);
    var best = res.reduce(function (a, b) { return b.chi2 < a.chi2 ? b : a; }), sorted = res.slice().sort(function (a, b) { return a.chi2 - b.chi2; });
    $('cz-out').innerHTML = [['Ciphertext', '<code>' + UI.esc(ct.slice(0, 90)) + '…</code>'],
      ['Smallest <i class="nc">χ²</i>', 'shift <b>' + best.shift + '</b> (χ² = ' + best.chi2.toFixed(1) + '; next best ' + sorted[1].chi2.toFixed(0) + ' at shift ' + sorted[1].shift + ') ' + (best.shift === sh ? '<span class="yes">✓ correct</span>' : '<span class="no">✗</span>')],
      ['Decrypted', '<code>' + UI.esc(S.caesar(ct, (26 - best.shift) % 26).slice(0, 90)) + '…</code>']].map(function (r) { return '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>'; }).join('');
    CH.bars($('ch-chi'), { categories: res.map(function (r) { return String(r.shift); }), series: [{ name: 'χ² against English', color: P.s2, values: res.map(function (r) { return r.chi2; }) }],
      y: { log: true, label: 'χ² (log scale)', fmt: function (v) { return v >= 1000 ? v / 1000 + 'k' : String(v); } }, height: 230, maxBar: 18, tipFmt: function (v) { return v.toFixed(1); }, aria: 'Chi squared by shift' });
  }
  $('cz-shift').addEventListener('input', caesar);
  caesar();

  // ------------------------------------------------------------------ experiment
  var LENS = [30, 50, 75, 100, 150, 200, 300, 500], TRIALS = 8, rows = [], st = UI.status($('status'));
  st.set('Ready. 64 ciphertexts from 30 to 500 letters; takes a few seconds.');
  CH.empty($('ch-acc'), 'Accuracy curves appear as lengths complete.');
  function drawExp() {
    var ls = rows.map(function (r) { return r.len; });
    CH.line($('ch-acc'), {
      series: [
        { id: 'acc', name: 'Hill climbing, mean accuracy', short: 'Hill climbing', color: P.s1, points: rows.map(function (r) { return { x: r.len, y: r.acc * 100 }; }) },
        { id: 'solved', name: 'Passages fully broken (≥ 99%)', short: 'Fully broken', color: P.s3, dash: true, points: rows.map(function (r) { return { x: r.len, y: r.solved * 100 }; }) },
        { id: 'freq', name: 'Frequency analysis only', short: 'Frequency only', color: P.s2, points: rows.map(function (r) { return { x: r.len, y: r.freq * 100 }; }) }
      ],
      x: { log: true, label: 'Ciphertext length (letters)', ticks: ls.length > 1 ? ls : [ls[0] / 2, ls[0] * 2], fmt: function (v) { return String(v); } },
      y: { label: 'Letters correct (%)', zero: false, min: 0, max: 100, fmt: function (v) { return v + '%'; } }, height: 320,
      tipFmt: function (v) { return v.toFixed(1) + '%'; }, tipTitle: function (v) { return v + ' letters'; }, aria: 'Accuracy vs length'
    });
    UI.renderTable($('acc-table'), [
      { key: 'len', label: 'Letters', cls: 'r' }, { key: 'acc', label: 'Hill climbing (mean)', cls: 'r', fmt: pct, hl: function (r) { return r.acc >= 0.95; } },
      { key: 'min', label: 'Worst passage', cls: 'r', fmt: pct }, { key: 'solved', label: 'Fully broken', cls: 'r', fmt: function (v) { return Math.round(v * 100) + '%'; } },
      { key: 'freq', label: 'Frequency only', cls: 'r', fmt: pct }, { key: 'ms', label: 'Median time', cls: 'r', fmt: CH.fmtMs }
    ], rows);
  }
  function findings() {
    if (!rows.length) return;
    var out = [], first95 = rows.find(function (r) { return r.acc >= 0.95; }), allSolved = rows.find(function (r, i) { return rows.slice(i).every(function (q) { return q.solved === 1; }); });
    var lo = rows[0], hi = rows[rows.length - 1], fmax = Math.max.apply(null, rows.map(function (r) { return r.freq; }));
    if (first95) out.push('<b>Enough ciphertext:</b> mean accuracy first reached 95% at <em>' + first95.len + ' letters</em> (' + pct(first95.acc) + ')' + (allSolved ? '; every passage was broken completely from <em>' + allSolved.len + ' letters</em> on.' : '.'));
    out.push('At ' + lo.len + ' letters the breaker averaged <em>' + pct(lo.acc) + '</em>' + (lo.len < 60 ? ': close to the 28-letter unicity distance many keys give English-looking text, and the model cannot tell them apart.' : '.'));
    out.push('Frequency analysis alone never exceeded <em>' + pct(fmax) + '</em>. Letter counts identify the commonest letters but not the order of the close ones, so the quadgram search does the real work.');
    out.push('At ' + hi.len + ' letters a complete break took a median of <em>' + CH.fmtMs(hi.ms) + '</em>, out of a key space of 2<sup>88</sup>.');
    UI.findings($('findings-out'), out);
  }
  $('run').addEventListener('click', async function () {
    var lens = LENS;
    rows = []; this.disabled = true; $('stop').disabled = false;
    var t0 = performance.now();
    try {
      await UI.task('subst.experiment', { lengths: lens, trials: TRIALS, maxRestarts: 40 }, function (p) {
        if (p.row) { rows.push(p.row); drawExp(); findings(); }
        if (p.label) st.set('Breaking ' + p.label, p.total ? p.done / p.total : null);
      });
      st.done('Done in ' + ((performance.now() - t0) / 1000).toFixed(1) + ' s · ' + rows.length * TRIALS + ' ciphertexts broken');
    } catch (e) { st.error(e.message === 'Stopped' ? 'Stopped. Partial results are kept.' : 'Error: ' + e.message); }
    drawExp(); findings();
    this.disabled = false; $('stop').disabled = true;
  });
  $('stop').addEventListener('click', function () { UI.stopTasks(); });
})();

/* Monoalphabetic substitution cipher and its cryptanalysis.
 *   1. Frequency analysis gives a first key (rank-match cipher letters to English letters).
 *   2. Hill climbing over the 26! key space: swap two letters of the key, keep the swap if the
 *      candidate plaintext looks more like English (quadgram log-likelihood), restart from
 *      random keys to escape local maxima, stop when several restarts agree on the best key.
 * Keys are written as 26-letter strings: key[i] is the cipher letter for plaintext letter i. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

  function randomKey() {
    var a = A.split(''), r = new Uint32Array(26);
    g.crypto.getRandomValues(r);
    for (var i = 25; i > 0; i--) { var j = r[i] % (i + 1), t = a[i]; a[i] = a[j]; a[j] = t; }
    return a.join('');
  }
  function invert(key) { var inv = new Array(26); for (var i = 0; i < 26; i++) inv[key.charCodeAt(i) - 65] = A[i]; return inv.join(''); }
  function apply(text, map) {
    var out = '';
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      if (c >= 65 && c <= 90) out += map[c - 65];
      else if (c >= 97 && c <= 122) out += map[c - 97].toLowerCase();
      else out += text[i];
    }
    return out;
  }
  function encrypt(text, key) { return apply(text, key); }
  function decrypt(text, key) { return apply(text, invert(key)); }
  function letters(text) {
    var out = [], u = text.toUpperCase();
    for (var i = 0; i < u.length; i++) { var c = u.charCodeAt(i) - 65; if (c >= 0 && c < 26) out.push(c); }
    return Uint8Array.from(out);
  }
  function counts(idx) { var c = new Array(26).fill(0); for (var i = 0; i < idx.length; i++) c[idx[i]]++; return c; }

  // ---- Fitness: log10 P(text) under a quadgram model, unseen quadgrams get a floor ----
  var QT = null, FLOOR = 0;
  function table() {
    if (QT) return QT;
    var E = CL.data.english, N = E.quadTotal;
    FLOOR = Math.log10(0.01 / N);
    QT = new Float32Array(456976).fill(FLOOR);
    for (var i = 0; i < E.counts.length; i++) {
      var q = E.quads, o = 4 * i;
      var ix = (q.charCodeAt(o) - 65) * 17576 + (q.charCodeAt(o + 1) - 65) * 676 + (q.charCodeAt(o + 2) - 65) * 26 + (q.charCodeAt(o + 3) - 65);
      QT[ix] = Math.log10(E.counts[i] / N);
    }
    return QT;
  }
  // dec[c] = plaintext letter for cipher letter c
  function score(C, dec) {
    var T = table(), s = 0, n = C.length - 3;
    var a = dec[C[0]], b = dec[C[1]], c = dec[C[2]];
    for (var i = 0; i < n; i++) {
      var d = dec[C[i + 3]];
      s += T[a * 17576 + b * 676 + c * 26 + d];
      a = b; b = c; c = d;
    }
    return s;
  }
  function textScore(text) { var C = letters(text), id = []; for (var i = 0; i < 26; i++) id.push(i); return score(C, id); }

  // ---- Step 1: frequency analysis ----
  function englishOrder() {
    var f = CL.data.english.letterFreq;
    return A.split('').map(function (_, i) { return i; }).sort(function (x, y) { return f[y] - f[x]; });
  }
  function frequencyKey(C) {
    var cnt = counts(C), order = A.split('').map(function (_, i) { return i; }).sort(function (x, y) { return cnt[y] - cnt[x] || x - y; });
    var eng = englishOrder(), dec = new Array(26);
    for (var r = 0; r < 26; r++) dec[order[r]] = eng[r];        // r-th most common cipher letter ↦ r-th most common English letter
    return dec;
  }
  function decToKey(dec) { var k = new Array(26); for (var c = 0; c < 26; c++) k[dec[c]] = A[c]; return k.join(''); }

  // ---- Step 2: hill climbing with random restarts ----
  function rnd(n) { return (Math.random() * n) | 0; }
  function shuffled() { var a = []; for (var i = 0; i < 26; i++) a.push(i); for (i = 25; i > 0; i--) { var j = rnd(i + 1), t = a[i]; a[i] = a[j]; a[j] = t; } return a; }

  function Solver(ciphertext, opt) {
    opt = opt || {};
    this.C = letters(ciphertext);
    this.limit = opt.limit || 1200;              // consecutive non-improving swaps before a restart
    this.maxRestarts = opt.maxRestarts || 40;
    this.agree = opt.agree || 3;                 // stop once this many restarts hit the same best score
    this.iter = 0; this.restart = 0; this.hits = 0; this.done = false;
    this.parent = frequencyKey(this.C);          // first climb starts from the frequency-analysis key
    this.parentScore = score(this.C, this.parent);
    this.stale = 0;
    this.best = { dec: this.parent.slice(), score: this.parentScore, restart: 0 };
    this.freqDec = this.parent.slice(); this.freqScore = this.parentScore;
    this.trace = [{ iter: 0, score: this.parentScore, best: this.parentScore }];
    this.restarts = [];
  }
  Solver.prototype.step = function (budget) {
    var C = this.C, p = this.parent;
    for (var k = 0; k < budget && !this.done; k++) {
      this.iter++;
      var a = rnd(26), b = rnd(26);
      if (a === b) continue;
      var t = p[a]; p[a] = p[b]; p[b] = t;       // try swapping two key letters
      var s = score(C, p);
      if (s > this.parentScore) { this.parentScore = s; this.stale = 0; }
      else { t = p[a]; p[a] = p[b]; p[b] = t; this.stale++; }   // undo
      if (this.stale >= this.limit) { this._endClimb(); p = this.parent; }   // restart swaps in a fresh key
    }
    return this;
  };
  Solver.prototype._endClimb = function () {
    var s = this.parentScore;
    this.restarts.push({ restart: this.restart, score: s, iter: this.iter });
    if (s > this.best.score + 1e-6) { this.best = { dec: this.parent.slice(), score: s, restart: this.restart }; this.hits = 1; }
    else if (Math.abs(s - this.best.score) < 1e-6) this.hits++;
    this.trace.push({ iter: this.iter, score: s, best: this.best.score });
    this.restart++;
    if (this.hits >= this.agree || this.restart >= this.maxRestarts) { this.done = true; return; }
    this.parent = shuffled(); this.parentScore = score(this.C, this.parent); this.stale = 0;
  };
  Solver.prototype.current = function () { return { dec: this.parent, score: this.parentScore }; };
  Solver.prototype.keyOf = function (dec) { return decToKey(dec); };

  function solve(ciphertext, opt) {
    var s = new Solver(ciphertext, opt);
    while (!s.done) s.step(5000);
    return { key: decToKey(s.best.dec), score: s.best.score, iterations: s.iter, restarts: s.restart, freqKey: decToKey(s.freqDec) };
  }

  // Fraction of letters in the ciphertext that a recovered key decrypts correctly.
  function accuracy(plaintext, ciphertext, key) {
    var a = letters(plaintext), d = letters(decrypt(ciphertext, key)), ok = 0;
    for (var i = 0; i < a.length; i++) if (a[i] === d[i]) ok++;
    return a.length ? ok / a.length : 0;
  }

  // ---- Special case: Caesar shift, broken by χ² against English letter frequencies ----
  function caesar(text, shift) { var k = ''; for (var i = 0; i < 26; i++) k += A[(i + shift) % 26]; return encrypt(text, k); }
  function caesarCrack(ciphertext) {
    var C = letters(ciphertext), cnt = counts(C), f = CL.data.english.letterFreq, out = [];
    for (var s = 0; s < 26; s++) {
      var chi = 0;
      for (var p = 0; p < 26; p++) { var exp = f[p] / 100 * C.length, obs = cnt[(p + s) % 26]; chi += (obs - exp) * (obs - exp) / (exp || 1e-9); }
      out.push({ shift: s, chi2: chi });
    }
    return out;
  }

  CL.subst = {
    ALPHA: A, randomKey: randomKey, invert: invert, encrypt: encrypt, decrypt: decrypt, letters: letters, counts: counts,
    score: score, textScore: textScore, table: table, frequencyKey: frequencyKey, decToKey: decToKey, englishOrder: englishOrder,
    Solver: Solver, solve: solve, accuracy: accuracy, caesar: caesar, caesarCrack: caesarCrack,
    floor: function () { table(); return FLOOR; }
  };
})(typeof self !== 'undefined' ? self : globalThis);

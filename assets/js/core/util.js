/* CSE721 project: shared utilities (bytes, formatting, timing harness).
 * Classic script: attaches to the global CL namespace so the same file runs in
 * the page, inside the benchmark Web Worker, and under Node for the test suite. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};

  function randomBytes(n) {
    var out = new Uint8Array(n);
    for (var i = 0; i < n; i += 65536) g.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
    return out;
  }

  function toHex(u8, sep) {
    var s = '';
    for (var i = 0; i < u8.length; i++) {
      s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16);
      if (sep && i < u8.length - 1) s += sep;
    }
    return s;
  }

  function fromHex(h) {
    h = h.replace(/[^0-9a-fA-F]/g, '');
    var out = new Uint8Array(h.length >> 1);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }

  var enc = new TextEncoder(), dec = new TextDecoder('utf-8', { fatal: false });
  function utf8(s) { return enc.encode(s); }
  function fromUtf8(u8) { return dec.decode(u8); }

  function concat() {
    var len = 0, i;
    for (i = 0; i < arguments.length; i++) len += arguments[i].length;
    var out = new Uint8Array(len), off = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], off); off += arguments[i].length; }
    return out;
  }

  /* Constant-time comparison: the loop always runs to the end, so the time taken
   * does not reveal the position of the first differing byte (tag forgery defence). */
  function ctEqual(a, b) {
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function toBase64(u8) {
    var s = '';
    for (var i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  }

  function fmtTime(ms) {
    if (ms == null || !isFinite(ms)) return '—';
    if (ms < 0.001) return (ms * 1e6).toFixed(0) + ' ns';
    if (ms < 1) return (ms * 1e3).toPrecision(3) + ' µs';
    if (ms < 1000) return ms.toPrecision(3) + ' ms';
    return (ms / 1000).toPrecision(3) + ' s';
  }

  function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return +(n / 1024).toFixed(n % 1024 ? 1 : 0) + ' KiB';
    return +(n / 1048576).toFixed(n % 1048576 ? 1 : 0) + ' MiB';
  }

  function fmtRate(bytes, ms) {
    var mbps = bytes / 1048576 / (ms / 1000);
    if (!isFinite(mbps)) return '—';
    if (mbps >= 100) return mbps.toFixed(0) + ' MiB/s';
    if (mbps >= 1) return mbps.toFixed(1) + ' MiB/s';
    if (mbps >= 0.001) return (mbps * 1024).toPrecision(3) + ' KiB/s';
    return (mbps * 1048576).toPrecision(3) + ' B/s';
  }

  function median(a) {
    var s = a.slice().sort(function (x, y) { return x - y; });
    var m = s.length >> 1;
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
  }

  var now = (g.performance && g.performance.now) ? function () { return g.performance.now(); } : function () { return Date.now(); };

  /* Timing harness.
   * Browsers coarsen performance.now() (≈0.1 ms without cross-origin isolation), so a
   * fast operation is timed in a batch of `iters` repetitions and divided. One warm-up
   * call lets the JIT compile the code path first. We take `samples` batches and
   * report the median per-operation time (robust to GC pauses and tab scheduling). */
  function benchSync(fn, opt) {
    opt = opt || {};
    var samples = opt.samples || 5, batchMs = opt.batchMs || 25, budget = opt.budgetMs || 4000;
    var t0 = now(); fn(); var first = now() - t0;           // warm-up (also a rough estimate)
    var iters = 1;
    if (first < batchMs) {
      var t;
      for (;;) {
        t0 = now(); for (var i = 0; i < iters; i++) fn(); t = now() - t0;
        if (t >= batchMs || iters >= 1e7) break;
        iters = t < 0.5 ? iters * 8 : Math.ceil(iters * (batchMs / t) * 1.1);
      }
    }
    var per = Math.max(first, 1e-6);
    samples = Math.max(1, Math.min(samples, Math.floor(budget / Math.max(per * iters, 1e-3))));
    var res = [];
    for (var s = 0; s < samples; s++) {
      t0 = now(); for (var j = 0; j < iters; j++) fn();
      res.push((now() - t0) / iters);
    }
    return { ms: median(res), min: Math.min.apply(null, res), max: Math.max.apply(null, res), iters: iters, samples: res.length };
  }

  async function benchAsync(fn, opt) {
    opt = opt || {};
    var samples = opt.samples || 5, batchMs = opt.batchMs || 25, budget = opt.budgetMs || 4000;
    var t0 = now(); await fn(); var first = now() - t0;
    var iters = 1, i;
    if (first < batchMs) {
      var t;
      for (;;) {
        t0 = now(); for (i = 0; i < iters; i++) await fn(); t = now() - t0;
        if (t >= batchMs || iters >= 1e6) break;
        iters = t < 0.5 ? iters * 8 : Math.ceil(iters * (batchMs / t) * 1.1);
      }
    }
    samples = Math.max(1, Math.min(samples, Math.floor(budget / Math.max(first * iters, 1e-3))));
    var res = [];
    for (var s = 0; s < samples; s++) {
      t0 = now(); for (i = 0; i < iters; i++) await fn();
      res.push((now() - t0) / iters);
    }
    return { ms: median(res), min: Math.min.apply(null, res), max: Math.max.apply(null, res), iters: iters, samples: res.length };
  }

  CL.util = {
    randomBytes: randomBytes, toHex: toHex, fromHex: fromHex, utf8: utf8, fromUtf8: fromUtf8,
    concat: concat, ctEqual: ctEqual, toBase64: toBase64,
    fmtTime: fmtTime, fmtBytes: fmtBytes, fmtRate: fmtRate, median: median, now: now,
    benchSync: benchSync, benchAsync: benchAsync
  };
})(typeof self !== 'undefined' ? self : globalThis);

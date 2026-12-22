/* Datasheet-style SVG charts ("typical performance characteristics").
 * line(): multi-series, log or linear axes, direct end labels, crosshair tooltip.
 * bars(): grouped columns.  hbars(): horizontal bars with values at the tip.
 * Charts re-render on container resize; clicking a legend entry hides a series. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var NS = 'http://www.w3.org/2000/svg';
  var C = CL.charts = {};

  C.PALETTE = { s1: '#e8590c', s2: '#257de0', s3: '#0b8f7a', s4: '#6a4ce2', s5: '#d6336c', s6: '#9a6a00', ink: '#141414' };

  function S(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function T(parent, x, y, str, attrs) { var t = S('text', Object.assign({ x: x, y: y }, attrs || {}), parent); t.textContent = str; return t; }

  function logTicks(min, max) {
    var lo = Math.floor(Math.log10(min)), hi = Math.ceil(Math.log10(max));
    if (hi === lo) hi = lo + 1;
    var major = [], minor = [];
    for (var e = lo; e <= hi; e++) {
      major.push(Math.pow(10, e));
      if (e < hi) for (var m = 2; m < 10; m++) minor.push(m * Math.pow(10, e));
    }
    return { min: Math.pow(10, lo), max: Math.pow(10, hi), major: major, minor: minor };
  }
  function linTicks(min, max, n) {
    if (min === max) { max = min + 1; }
    var span = max - min, step = Math.pow(10, Math.floor(Math.log10(span / n))), err = span / n / step;
    if (err >= 7.5) step *= 10; else if (err >= 3.5) step *= 5; else if (err >= 1.5) step *= 2;
    var lo = Math.floor(min / step) * step, hi = Math.ceil(max / step) * step, major = [];
    for (var v = lo; v <= hi + step / 2; v += step) major.push(+v.toPrecision(12));
    return { min: lo, max: hi, major: major, minor: [] };
  }
  function scale(ax, a, b) {
    if (ax.log) { var l0 = Math.log10(ax.t.min), l1 = Math.log10(ax.t.max); return function (v) { return a + (Math.log10(v) - l0) / (l1 - l0) * (b - a); }; }
    return function (v) { return a + (v - ax.t.min) / (ax.t.max - ax.t.min) * (b - a); };
  }
  function defaultFmt(v) {
    if (v >= 1e9) return +(v / 1e9).toPrecision(3) + 'G';
    if (v >= 1e6) return +(v / 1e6).toPrecision(3) + 'M';
    if (v >= 1e4) return +(v / 1e3).toPrecision(3) + 'K';
    if (v >= 1) return String(+v.toPrecision(4));
    return String(+v.toPrecision(2));
  }

  function legend(el, items, onToggle) {
    var lg = el.querySelector('.legend');
    if (!lg) { lg = document.createElement('div'); lg.className = 'legend'; el.insertBefore(lg, el.firstChild); }
    lg.innerHTML = '';
    items.forEach(function (it) {
      var b = document.createElement('button');
      b.type = 'button'; b.setAttribute('aria-pressed', it.hidden ? 'false' : 'true');
      b.innerHTML = '<span class="key ' + (it.dash ? 'dash ' : '') + (it.square ? 'sq' : '') + '" style="color:' + it.color + ';border-color:' + it.color + (it.square ? ';background:' + it.color : '') + '"></span>' + CL.ui.esc(it.name);
      if (onToggle) b.addEventListener('click', function () { onToggle(it.id); }); else b.disabled = true;
      lg.appendChild(b);
    });
  }

  function host(el) {
    var svgHost = el.querySelector('.svg-host');
    if (!svgHost) {
      el.innerHTML = ''; el.classList.add('chart');
      svgHost = document.createElement('div'); svgHost.className = 'svg-host'; el.appendChild(svgHost);
      var tip = document.createElement('div'); tip.className = 'tip'; el.appendChild(tip);
    }
    if (!el._ro && 'ResizeObserver' in g) {
      var lastW = 0;
      el._ro = new ResizeObserver(function () { var w = el.clientWidth; if (Math.abs(w - lastW) > 4 && el._render) { lastW = w; el._render(false); } });
      el._ro.observe(el);
    }
    return svgHost;
  }

  C.empty = function (el, text) {
    el.classList.add('chart'); el._render = null;
    el.innerHTML = '<div class="empty">' + text + '</div>';
  };

  // ------------------------------------------------------------------ line
  C.line = function (el, cfg) {
    el._hidden = el._hidden || {};
    el._render = function (animate) { renderLine(el, cfg, animate); };
    el._render(cfg.animate !== false);
  };

  function renderLine(el, cfg, animate) {
    var svgHost = host(el), tip = el.querySelector('.tip');
    var all = cfg.series.filter(function (s) { return s.points.some(function (p) { return p.y != null && isFinite(p.y) && (!cfg.y.log || p.y > 0); }); });
    legend(el, all.map(function (s) { return { id: s.id, name: s.name, color: s.color, dash: s.dash, hidden: el._hidden[s.id] }; }),
      function (id) { el._hidden[id] = !el._hidden[id]; renderLine(el, cfg, false); });
    var vis = all.filter(function (s) { return !el._hidden[s.id]; });
    var W = Math.max(300, svgHost.clientWidth || el.clientWidth), Hh = cfg.height || 320;
    var narrow = W < 560;
    var m = { l: 62, r: cfg.endLabels === false || narrow ? 18 : 118, t: 10, b: 48 };
    svgHost.innerHTML = '';
    var svg = S('svg', { width: W, height: Hh, viewBox: '0 0 ' + W + ' ' + Hh, role: 'img', 'aria-label': cfg.aria || 'chart' }, svgHost);
    var pts = [];
    vis.forEach(function (s) { s.points.forEach(function (p) { if (p.y != null && isFinite(p.y) && (!cfg.y.log || p.y > 0)) pts.push(p); }); });
    if (!pts.length) { svgHost.innerHTML = '<div class="empty">No visible series.</div>'; return; }
    var xs = pts.map(function (p) { return p.x; }), ys = pts.map(function (p) { return p.y; });
    var xa = { log: cfg.x.log }, ya = { log: cfg.y.log };
    xa.t = cfg.x.ticks ? { min: Math.min.apply(null, cfg.x.ticks), max: Math.max.apply(null, cfg.x.ticks), major: cfg.x.ticks, minor: [] } :
      (cfg.x.log ? logTicks(Math.min.apply(null, xs), Math.max.apply(null, xs)) : linTicks(Math.min.apply(null, xs), Math.max.apply(null, xs), 6));
    var ymn = cfg.y.min != null ? cfg.y.min : Math.min.apply(null, ys), ymx = cfg.y.max != null ? cfg.y.max : Math.max.apply(null, ys), ypad = (ymx - ymn) * 0.06 || 1;
    ya.t = cfg.y.log ? logTicks(ymn, ymx) : cfg.y.zero === false ? linTicks(cfg.y.min != null ? ymn : ymn - ypad, cfg.y.max != null ? ymx : ymx + ypad, 5) : linTicks(0, ymx * 1.05, 5);
    var x0 = m.l, x1 = W - m.r, y0 = Hh - m.b, y1 = m.t;
    var sx = scale(xa, x0, x1), sy = scale(ya, y0, y1);
    var xf = cfg.x.fmt || defaultFmt, yf = cfg.y.fmt || defaultFmt;

    var grid = S('g', {}, svg);
    ya.t.minor.forEach(function (v) { S('line', { x1: x0, x2: x1, y1: sy(v), y2: sy(v), stroke: '#f1f1f1' }, grid); });
    xa.t.minor.forEach(function (v) { S('line', { y1: y0, y2: y1, x1: sx(v), x2: sx(v), stroke: '#f1f1f1' }, grid); });
    var ax = S('g', { class: 'ax' }, svg);
    ya.t.major.forEach(function (v) {
      S('line', { x1: x0, x2: x1, y1: sy(v), y2: sy(v), stroke: '#dcdcdc' }, grid);
      T(ax, x0 - 8, sy(v) + 4, yf(v), { 'text-anchor': 'end' });
    });
    var xMaj = xa.t.major, every = Math.ceil(xMaj.length / Math.max(2, Math.floor((x1 - x0) / 58)));
    xMaj.forEach(function (v, i) {
      S('line', { y1: y0, y2: y1, x1: sx(v), x2: sx(v), stroke: '#dcdcdc' }, grid);
      if (i % every === 0) T(ax, sx(v), y0 + 18, xf(v), { 'text-anchor': 'middle' });
    });
    S('rect', { x: x0, y: y1, width: x1 - x0, height: y0 - y1, fill: 'none', stroke: '#141414' }, svg);
    T(svg, (x0 + x1) / 2, Hh - 6, cfg.x.label, { class: 'ax-title', 'text-anchor': 'middle' });
    var yt = T(svg, 0, 0, cfg.y.label, { class: 'ax-title', 'text-anchor': 'middle', transform: 'translate(14 ' + ((y0 + y1) / 2) + ') rotate(-90)' });

    var lines = S('g', {}, svg), marks = S('g', {}, svg), ends = [];
    vis.forEach(function (s) {
      var ps = s.points.filter(function (p) { return p.y != null && isFinite(p.y) && (!cfg.y.log || p.y > 0); }).sort(function (a, b) { return a.x - b.x; });
      if (!ps.length) return;
      var d = ps.map(function (p, i) { return (i ? 'L' : 'M') + sx(p.x).toFixed(1) + ' ' + sy(p.y).toFixed(1); }).join('');
      var path = S('path', { d: d, fill: 'none', stroke: s.color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round', 'stroke-dasharray': s.dash ? '7 5' : null }, lines);
      if (animate && !s.dash && path.getTotalLength) {
        var L = path.getTotalLength();
        path.style.strokeDasharray = L; path.style.strokeDashoffset = L;
        path.getBoundingClientRect();
        path.style.transition = 'stroke-dashoffset 900ms cubic-bezier(0.16,1,0.3,1)';
        path.style.strokeDashoffset = 0;
        setTimeout(function () { path.style.strokeDasharray = ''; }, 950);
      }
      if (cfg.marks !== false) ps.forEach(function (p) { S('circle', { cx: sx(p.x), cy: sy(p.y), r: 4, fill: s.color, stroke: '#fff', 'stroke-width': 2 }, marks); });
      var lp = ps[ps.length - 1];
      ends.push({ s: s, x: sx(lp.x), y: sy(lp.y), ty: sy(lp.y) });
    });
    // direct end labels with simple collision relaxation and leader lines
    if (m.r > 40) {
      ends.sort(function (a, b) { return a.y - b.y; });
      for (var it = 0; it < 40; it++) for (var i = 1; i < ends.length; i++) {
        var gap = ends[i].ty - ends[i - 1].ty;
        if (gap < 15) { var push = (15 - gap) / 2; ends[i].ty += push; ends[i - 1].ty -= push; }
      }
      ends.forEach(function (e) {
        var lx = x1 + 10;
        if (Math.abs(e.ty - e.y) > 3 || e.x < x1 - 2) S('path', { d: 'M' + (e.x + 6) + ' ' + e.y + 'L' + (lx - 3) + ' ' + e.ty, stroke: '#9a9a9a', fill: 'none' }, svg);
        T(svg, lx, e.ty + 4, e.s.short || e.s.name, { class: 'endlbl' });
      });
    }

    // crosshair + tooltip
    var xsU = Array.from(new Set(pts.map(function (p) { return p.x; }))).sort(function (a, b) { return a - b; });
    var cross = S('line', { y1: y1, y2: y0, stroke: '#141414', 'stroke-width': 1, 'stroke-dasharray': '3 3', visibility: 'hidden' }, svg);
    var hl = S('g', {}, svg);
    var hit = S('rect', { x: x0, y: y1, width: x1 - x0, height: y0 - y1, fill: 'transparent' }, svg);
    function move(ev) {
      var r = svg.getBoundingClientRect(), mx = ev.clientX - r.left, best = null, bd = Infinity;
      xsU.forEach(function (x) { var d = Math.abs(sx(x) - mx); if (d < bd) { bd = d; best = x; } });
      if (best == null) return;
      cross.setAttribute('x1', sx(best)); cross.setAttribute('x2', sx(best)); cross.setAttribute('visibility', 'visible');
      hl.innerHTML = '';
      var rows = [];
      vis.forEach(function (s) {
        var p = s.points.find(function (q) { return q.x === best && q.y != null; });
        if (!p) return;
        S('circle', { cx: sx(p.x), cy: sy(p.y), r: 6, fill: s.color, stroke: '#fff', 'stroke-width': 2 }, hl);
        rows.push({ s: s, p: p });
      });
      rows.sort(function (a, b) { return b.p.y - a.p.y; });
      tip.innerHTML = '<b>' + (cfg.tipTitle ? cfg.tipTitle(best) : cfg.x.label + ' ' + xf(best)) + '</b>' + rows.map(function (rw) {
        return '<div class="row"><i style="background:' + rw.s.color + '"></i><span>' + CL.ui.esc(rw.s.name) + '</span><span>' + (cfg.tipFmt ? cfg.tipFmt(rw.p.y, rw.p) : yf(rw.p.y)) + '</span></div>';
      }).join('');
      tip.style.display = 'block';
      var tw = tip.offsetWidth, left = sx(best) + 14;
      if (left + tw > W) left = sx(best) - tw - 14;
      tip.style.left = Math.max(0, left) + 'px'; tip.style.top = (y1 + 8 + (el.querySelector('.legend') ? el.querySelector('.legend').offsetHeight + 10 : 0)) + 'px';
    }
    hit.addEventListener('mousemove', move);
    hit.addEventListener('mouseleave', function () { tip.style.display = 'none'; cross.setAttribute('visibility', 'hidden'); hl.innerHTML = ''; });
  }

  // ------------------------------------------------------------------ grouped columns
  C.bars = function (el, cfg) {
    el._hidden = el._hidden || {};
    el._render = function () { renderBars(el, cfg); };
    el._render();
  };
  function barPath(x, y, w, h, r) {
    if (h <= 0) return '';
    r = Math.min(r, w / 2, h);
    return 'M' + x + ' ' + (y + h) + 'V' + (y + r) + 'Q' + x + ' ' + y + ' ' + (x + r) + ' ' + y + 'H' + (x + w - r) + 'Q' + (x + w) + ' ' + y + ' ' + (x + w) + ' ' + (y + r) + 'V' + (y + h) + 'Z';
  }
  function renderBars(el, cfg) {
    var svgHost = host(el), tip = el.querySelector('.tip');
    legend(el, cfg.series.map(function (s) { return { id: s.name, name: s.name, color: s.color, square: true, hidden: el._hidden[s.name] }; }),
      cfg.series.length > 1 ? function (id) { el._hidden[id] = !el._hidden[id]; renderBars(el, cfg); } : null);
    var vis = cfg.series.filter(function (s) { return !el._hidden[s.name]; });
    var W = Math.max(300, svgHost.clientWidth || el.clientWidth), Hh = cfg.height || 300;
    var m = { l: 62, r: 14, t: 12, b: cfg.catLines === 2 ? 58 : 44 };
    svgHost.innerHTML = '';
    var svg = S('svg', { width: W, height: Hh, viewBox: '0 0 ' + W + ' ' + Hh, role: 'img', 'aria-label': cfg.aria || 'bar chart' }, svgHost);
    var vals = [];
    vis.forEach(function (s) { s.values.forEach(function (v) { if (v != null && isFinite(v) && (!cfg.y.log || v > 0)) vals.push(v); }); });
    if (!vals.length) { svgHost.innerHTML = '<div class="empty">No data yet.</div>'; return; }
    var ya = { log: cfg.y.log };
    ya.t = cfg.y.log ? logTicks(Math.min.apply(null, vals), Math.max.apply(null, vals)) : linTicks(0, Math.max.apply(null, vals) * 1.08, 5);
    var x0 = m.l, x1 = W - m.r, y0 = Hh - m.b, y1 = m.t, sy = scale(ya, y0, y1), yf = cfg.y.fmt || defaultFmt;
    var grid = S('g', {}, svg), ax = S('g', { class: 'ax' }, svg);
    ya.t.minor.forEach(function (v) { S('line', { x1: x0, x2: x1, y1: sy(v), y2: sy(v), stroke: '#f1f1f1' }, grid); });
    ya.t.major.forEach(function (v) { S('line', { x1: x0, x2: x1, y1: sy(v), y2: sy(v), stroke: '#dcdcdc' }, grid); T(ax, x0 - 8, sy(v) + 4, yf(v), { 'text-anchor': 'end' }); });
    T(svg, 0, 0, cfg.y.label, { class: 'ax-title', 'text-anchor': 'middle', transform: 'translate(14 ' + ((y0 + y1) / 2) + ') rotate(-90)' });
    var n = cfg.categories.length, gw = (x1 - x0) / n, ns = vis.length;
    var bw = Math.max(3, Math.min(cfg.maxBar || 24, (gw * 0.78 - (ns - 1) * 2) / ns));
    var groupW = ns * bw + (ns - 1) * 2;
    var base = cfg.y.log ? y0 : sy(0);
    cfg.categories.forEach(function (cat, ci) {
      var gx = x0 + gw * ci + (gw - groupW) / 2;
      var lines = String(cat).split('\n');
      lines.forEach(function (ln, li) { T(ax, x0 + gw * ci + gw / 2, y0 + 17 + li * 14, ln, { 'text-anchor': 'middle', 'font-weight': li === 0 && lines.length > 1 ? 700 : null }); });
      vis.forEach(function (s, si) {
        var v = s.values[ci];
        if (v == null || !isFinite(v) || (cfg.y.log && v <= 0)) return;
        var x = gx + si * (bw + 2), top = sy(v);
        var p = S('path', { d: barPath(x, top, bw, base - top, 4), fill: s.color }, svg);
        if (cfg.valueLabels && bw >= 16) T(svg, x + bw / 2, top - 5, (cfg.valFmt || yf)(v), { class: 'barlbl', 'text-anchor': 'middle' });
        var hitR = S('rect', { x: x - 1, y: y1, width: bw + 2, height: y0 - y1, fill: 'transparent' }, svg);
        hitR.addEventListener('mousemove', function (ev) {
          var r = el.getBoundingClientRect();
          tip.innerHTML = '<b>' + String(cat).replace('\n', ' · ') + '</b><div class="row"><i style="background:' + s.color + '"></i><span>' + CL.ui.esc(s.name) + '</span><span>' + (cfg.tipFmt || yf)(v) + '</span></div>';
          tip.style.display = 'block';
          var left = ev.clientX - r.left + 14; if (left + tip.offsetWidth > W) left -= tip.offsetWidth + 28;
          tip.style.left = left + 'px'; tip.style.top = (ev.clientY - r.top - 20) + 'px';
          p.setAttribute('opacity', 0.8);
        });
        hitR.addEventListener('mouseleave', function () { tip.style.display = 'none'; p.removeAttribute('opacity'); });
      });
    });
    S('line', { x1: x0, x2: x1, y1: base, y2: base, stroke: '#141414' }, svg);
    S('line', { x1: x0, x2: x0, y1: y1, y2: y0, stroke: '#141414' }, svg);
  }

  // ------------------------------------------------------------------ horizontal bars
  C.hbars = function (el, cfg) {
    el._render = function () { renderH(el, cfg); };
    el._render();
  };
  function renderH(el, cfg) {
    var svgHost = host(el), tip = el.querySelector('.tip');
    if (cfg.legend) legend(el, cfg.legend.map(function (l) { return { id: l.name, name: l.name, color: l.color, square: true }; }), null);
    var rows = cfg.rows.filter(function (r) { return r.value != null && isFinite(r.value) && r.value > 0; });
    var W = Math.max(300, svgHost.clientWidth || el.clientWidth), rowH = 30, labelW = Math.min(cfg.labelW || 190, W * 0.42);
    var m = { l: labelW, r: 86, t: 6, b: 40 }, Hh = m.t + m.b + rows.length * rowH;
    svgHost.innerHTML = '';
    var svg = S('svg', { width: W, height: Hh, viewBox: '0 0 ' + W + ' ' + Hh, role: 'img', 'aria-label': cfg.aria || 'bar chart' }, svgHost);
    if (!rows.length) { svgHost.innerHTML = '<div class="empty">No data yet.</div>'; return; }
    var vals = rows.map(function (r) { return r.value; });
    var xa = { log: cfg.x.log };
    xa.t = cfg.x.log ? logTicks(Math.min.apply(null, vals), Math.max.apply(null, vals)) : linTicks(0, Math.max.apply(null, vals) * 1.02, 5);
    var x0 = m.l, x1 = W - m.r, sx = scale(xa, x0, x1), xf = cfg.x.fmt || defaultFmt, y0 = Hh - m.b;
    var grid = S('g', {}, svg), ax = S('g', { class: 'ax' }, svg);
    xa.t.major.forEach(function (v) { S('line', { x1: sx(v), x2: sx(v), y1: m.t, y2: y0, stroke: '#e4e4e4' }, grid); T(ax, sx(v), y0 + 17, xf(v), { 'text-anchor': 'middle' }); });
    T(svg, (x0 + x1) / 2, Hh - 6, cfg.x.label, { class: 'ax-title', 'text-anchor': 'middle' });
    var base = cfg.x.log ? x0 : sx(0);
    rows.forEach(function (r, i) {
      var y = m.t + i * rowH, bh = 18, by = y + (rowH - bh) / 2, xv = sx(r.value);
      T(svg, x0 - 10, y + rowH / 2 + 4, r.label, { 'text-anchor': 'end', 'font-size': 13, 'font-weight': r.bold ? 700 : 500 });
      var p = S('path', { d: 'M' + base + ' ' + by + 'H' + (xv - 4) + 'Q' + xv + ' ' + by + ' ' + xv + ' ' + (by + 4) + 'V' + (by + bh - 4) + 'Q' + xv + ' ' + (by + bh) + ' ' + (xv - 4) + ' ' + (by + bh) + 'H' + base + 'Z', fill: r.color }, svg);
      T(svg, xv + 6, by + bh / 2 + 4, r.valueText || xf(r.value), { class: 'barlbl', 'font-weight': 700 });
      var hit = S('rect', { x: 0, y: y, width: W, height: rowH, fill: 'transparent' }, svg);
      hit.addEventListener('mousemove', function (ev) {
        if (!r.tip) return;
        var rc = el.getBoundingClientRect();
        tip.innerHTML = r.tip; tip.style.display = 'block';
        tip.style.left = Math.min(ev.clientX - rc.left + 14, W - tip.offsetWidth) + 'px'; tip.style.top = (ev.clientY - rc.top + 14) + 'px';
        p.setAttribute('opacity', 0.8);
      });
      hit.addEventListener('mouseleave', function () { tip.style.display = 'none'; p.removeAttribute('opacity'); });
    });
    S('line', { x1: base, x2: base, y1: m.t, y2: y0, stroke: '#141414' }, svg);
  }

  C.fmtMs = function (v) {
    if (v >= 120000) return +(v / 60000).toPrecision(3) + ' min';
    if (v >= 1000) return +(v / 1000).toPrecision(3) + ' s';
    if (v >= 1) return +v.toPrecision(3) + ' ms';
    if (v >= 0.001) return +(v * 1000).toPrecision(3) + ' µs';
    return +(v * 1e6).toPrecision(3) + ' ns';
  };
  C.fmtMsAxis = function (v) {
    if (v >= 1000) return (v / 1000) + ' s';
    if (v >= 1) return v + ' ms';
    if (v >= 0.001) return +(v * 1000).toPrecision(3) + ' µs';
    return +(v * 1e6).toPrecision(3) + ' ns';
  };
  C.fmtBytesAxis = function (v) {
    if (v >= 1048576) return (v / 1048576) + ' MiB';
    if (v >= 1024) return (v / 1024) + ' KiB';
    return v + ' B';
  };
})(typeof self !== 'undefined' ? self : globalThis);

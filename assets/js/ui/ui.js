/* Page runtime: chrome (top bar + footer), code listings with live source, a tiny
 * highlighter, and the benchmark task runner (Web Worker, main-thread fallback). */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var UI = CL.ui = {};

  var PARTS = [
    { id: 'q1', href: 'index.html', tag: 'Q1', fn: 'AES vs DES' },
    { id: 'q2', href: 'rsa-ecc.html', tag: 'Q2', fn: 'RSA vs ECC' },
    { id: 'q3', href: 'modes.html', tag: 'Q3', fn: 'Block-cipher modes' },
    { id: 'bonus', href: 'substitution.html', tag: 'Bonus', fn: 'Substitution breaker' }
  ];
  UI.PARTS = PARTS;
  UI.AUTHOR = 'Raiyan Noor';

  function h(tag, attrs, kids) {
    var e = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (k === 'class') e.className = attrs[k];
      else if (k === 'text') e.textContent = attrs[k];
      else if (k === 'html') e.innerHTML = attrs[k];
      else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] !== false && attrs[k] != null) e.setAttribute(k, attrs[k] === true ? '' : attrs[k]);
    }
    (kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }
  UI.h = h;
  UI.esc = function (s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); };

  // ---------- chrome: top bar with the four questions, footer ----------
  UI.chrome = function (current) {
    var top = document.getElementById('top');
    if (top) {
      top.className = 'top';
      top.innerHTML = '<div class="top__in"><a class="top__brand" href="index.html"><b>CSE721</b><span class="long">Cryptography project</span></a><nav aria-label="Questions"></nav><div class="top__who">' + UI.AUTHOR + '</div></div>';
      var nav = top.querySelector('nav');
      PARTS.forEach(function (p) {
        nav.appendChild(h('a', { href: p.href, 'aria-current': p.id === current ? 'page' : null, html: '<small>' + p.tag + '</small><span>' + p.fn + '</span>' }));
      });
    }
    var foot = document.getElementById('foot');
    if (foot) {
      foot.className = 'foot wrap';
      var i = PARTS.findIndex(function (p) { return p.id === current; }), next = PARTS[(i + 1) % PARTS.length];
      foot.innerHTML = '<a class="foot__next" href="' + next.href + '"><small>Next · ' + next.tag + '</small><span>' + next.fn + ' →</span></a>' +
        '<div class="foot__meta">CSE721 Introduction to Cryptography · ' + UI.AUTHOR + '<br>Everything runs in this browser tab. There is no server.</div>';
    }
  };

  // ---------- syntax highlighting ----------
  var JS_RE = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|('(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")|\b(0x[0-9a-fA-F]+n?|\d+(?:\.\d+)?n?)\b|\b(function|var|let|const|return|if|else|for|while|do|new|this|break|continue|throw|try|catch|typeof|of|in|null|true|false|undefined|outer)\b|([A-Za-z_$][\w$]*)(?=\s*\()/g;
  var PS_RE = /(\/\/[^\n]*|▹[^\n]*)|("[^"\n]*")|\b(\d+)\b|\b(function|procedure|algorithm|input|output|for|to|downto|each|if|then|else|return|while|do|repeat|until|end|and|or|not|mod|in|break|let|from|with|step)\b|(←|⊕|‖|⊗|·|≠|≤|≥|×)/g;
  function tokenize(code, re, cls) {
    var out = [], last = 0, m;
    re.lastIndex = 0;
    while ((m = re.exec(code))) {
      if (m.index > last) out.push(['', code.slice(last, m.index)]);
      for (var i = 1; i <= 5; i++) if (m[i] !== undefined) { out.push([cls[i - 1], m[0]]); break; }
      last = re.lastIndex;
    }
    if (last < code.length) out.push(['', code.slice(last)]);
    return out;
  }
  UI.highlight = function (code, lang) {
    var toks = lang === 'js' ? tokenize(code, JS_RE, ['tk-c', 'tk-s', 'tk-n', 'tk-k', 'tk-f']) : tokenize(code, PS_RE, ['tk-c', 'tk-s', 'tk-n', 'tk-k', 'tk-op']);
    var lines = [[]];
    toks.forEach(function (t) {
      t[1].split('\n').forEach(function (part, i) {
        if (i > 0) lines.push([]);
        if (part) lines[lines.length - 1].push(t[0] ? '<span class="' + t[0] + '">' + UI.esc(part) + '</span>' : UI.esc(part));
      });
    });
    return lines.map(function (l) { return '<span class="ln">' + (l.join('') || ' ') + '</span>'; }).join('');
  };
  function dedent(src) {
    var lines = src.replace(/\t/g, '  ').split('\n'), min = Infinity;
    lines.slice(1).forEach(function (l) { if (l.trim()) min = Math.min(min, l.match(/^ */)[0].length); });
    if (!isFinite(min)) return src;
    return [lines[0]].concat(lines.slice(1).map(function (l) { return l.slice(min); })).join('\n');
  }
  function resolve(path) { return path.split('.').reduce(function (o, k) { return o && o[k]; }, g); }

  /* <div class="listing" data-title="..." data-src="CL.bn.modPow,CL.bn.modInv">
   *   <script type="text/plain">pseudocode…</script></div> */
  UI.listings = function (root) {
    (root || document).querySelectorAll('.listing:not([data-ready])').forEach(function (L) {
      L.setAttribute('data-ready', '');
      var pseudo = L.querySelector('script[type="text/plain"]');
      var ps = pseudo ? pseudo.textContent.replace(/^\n+|\s+$/g, '') : null;
      var srcs = (L.dataset.src || '').split(',').filter(Boolean);
      var head = h('div', { class: 'listing__head' }, [h('div', { class: 'listing__title', html: '<b>' + L.dataset.title + '</b>' })]);
      var pre = h('pre', { class: 'code', tabindex: '0' });
      var tabs = h('div', { class: 'tabs', role: 'tablist' });
      var views = [];
      if (ps) views.push(['Pseudocode', function () { return UI.highlight(ps, 'ps'); }]);
      if (srcs.length) views.push(['Our JavaScript', function () {
        return UI.highlight(srcs.map(function (s) {
          var f = resolve(s.trim());
          return '// ' + s.trim() + '  (the code this page runs)\n' + (f ? dedent(f.toString()) : '/* not loaded */');
        }).join('\n\n'), 'js');
      }]);
      views.forEach(function (v, i) {
        var b = h('button', { role: 'tab', 'aria-selected': i === 0 ? 'true' : 'false', text: v[0], onclick: function () {
          tabs.querySelectorAll('button').forEach(function (x) { x.setAttribute('aria-selected', 'false'); });
          b.setAttribute('aria-selected', 'true'); pre.innerHTML = v[1]();
        } });
        tabs.appendChild(b);
      });
      if (views.length > 1) head.appendChild(tabs);
      L.innerHTML = ''; L.appendChild(head); L.appendChild(pre);
      if (views.length) pre.innerHTML = views[0][1]();
    });
  };

  // ---------- status line ----------
  UI.status = function (el) {
    el.classList.add('status');
    el.innerHTML = '<span class="msg"></span><span class="pct num"></span><div class="status__bar"><i></i></div>';
    var msg = el.querySelector('.msg'), pct = el.querySelector('.pct'), bar = el.querySelector('i');
    return {
      set: function (text, frac) {
        el.classList.remove('err'); msg.textContent = text;
        if (frac == null) { pct.textContent = ''; } else { pct.textContent = Math.round(frac * 100) + '%'; bar.style.transform = 'scaleX(' + Math.max(0, Math.min(1, frac)).toFixed(3) + ')'; }
      },
      error: function (text) { el.classList.add('err'); msg.textContent = text; },
      done: function (text) { el.classList.remove('err'); msg.textContent = text; pct.textContent = ''; bar.style.transform = 'scaleX(1)'; }
    };
  };

  // ---------- task runner ----------
  var worker = null, broken = false, seq = 0, pending = {}, ready = false;
  function workerURL() {
    var s = document.querySelector('script[src*="ui/ui.js"]');
    return s ? s.src.replace(/ui\/ui\.js.*$/, 'worker.js') : 'assets/js/worker.js';
  }
  function getWorker() {
    if (broken) return null;
    if (worker) return worker;
    try {
      if (location.protocol === 'file:') throw new Error('file protocol');
      worker = new Worker(workerURL());
    } catch (e) { broken = true; return null; }
    worker.onmessage = function (e) {
      var d = e.data;
      if (d.ready) { ready = true; return; }
      var p = pending[d.id]; if (!p) return;
      if (d.progress !== undefined) { if (p.onProgress) p.onProgress(d.progress); return; }
      delete pending[d.id];
      if (d.error) p.reject(new Error(d.error)); else p.resolve(d.result);
    };
    worker.onerror = function (e) {
      if (ready) return;
      e.preventDefault && e.preventDefault();
      broken = true; worker = null;
      var list = pending; pending = {};
      Object.keys(list).forEach(function (id) { var p = list[id]; runInline(p.name, p.params, p.onProgress).then(p.resolve, p.reject); });
    };
    return worker;
  }
  function runInline(name, params, onProgress) {
    if (!CL.tasks || !CL.tasks[name]) return Promise.reject(new Error('Task ' + name + ' unavailable'));
    return new Promise(function (r) { setTimeout(r, 30); }).then(function () { return CL.tasks[name](params, onProgress || function () {}); });
  }
  UI.task = function (name, params, onProgress) {
    var w = getWorker();
    if (!w) return runInline(name, params, onProgress);
    return new Promise(function (resolve, reject) {
      var id = ++seq;
      pending[id] = { resolve: resolve, reject: reject, onProgress: onProgress, name: name, params: params };
      w.postMessage({ id: id, task: name, params: params });
    });
  };
  UI.stopTasks = function () {
    if (worker) { worker.terminate(); worker = null; ready = false; }
    var list = pending; pending = {};
    Object.keys(list).forEach(function (id) { list[id].reject(new Error('Stopped')); });
  };
  UI.usingWorker = function () { return !!getWorker(); };

  UI.tick = function () { return new Promise(function (r) { setTimeout(r, 0); }); };
  UI.checked = function (container) { return Array.from(container.querySelectorAll('input:checked')).map(function (i) { return i.value; }); };
  UI.kv = function (rows) { return rows.map(function (r) { return '<dt>' + r[0] + '</dt><dd' + (r[2] ? ' class="mono"' : '') + '>' + r[1] + '</dd>'; }).join(''); };
  UI.findings = function (el, items) {
    el.innerHTML = items.length ? '<ol class="findings">' + items.map(function (s) { return '<li>' + s + '</li>'; }).join('') + '</ol>' : '<p class="muted">Not enough results yet.</p>';
  };

  // Simple table renderer: cols = [{key, label, cls, fmt}]
  UI.renderTable = function (el, cols, rows, opt) {
    opt = opt || {};
    var html = '<table><thead><tr>' + cols.map(function (c) { return '<th class="' + (c.cls || '') + '">' + c.label + '</th>'; }).join('') + '</tr></thead><tbody>';
    rows.forEach(function (r) {
      if (r.group) { html += '<tr class="group"><td colspan="' + cols.length + '">' + r.group + '</td></tr>'; return; }
      html += '<tr>' + cols.map(function (c) {
        var v = c.fmt ? c.fmt(r[c.key], r) : r[c.key];
        return '<td class="' + (c.cls || '') + (c.hl && c.hl(r) ? ' hl' : '') + '">' + (v == null ? '—' : v) + '</td>';
      }).join('') + '</tr>';
    });
    el.innerHTML = html + '</tbody></table>';
  };

  UI.init = function (current) {
    UI.chrome(current);
    UI.listings();
    if (CL.diagrams) CL.diagrams.mount();
  };
})(typeof self !== 'undefined' ? self : globalThis);

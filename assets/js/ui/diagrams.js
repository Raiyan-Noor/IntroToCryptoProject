/* Functional block diagrams, drawn as SVG strings in one grammar:
 * white boxes with ink strokes, orange key material, XOR nodes, arrowed wires.
 * <div data-diagram="name"></div> placeholders are filled by CL.diagrams.mount(). */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var D = {}, uid = 0, M = 'm';

  function wrap(w, h, title, body) {
    M = 'dg' + (++uid);
    var inner = body();
    return '<svg class="dg" viewBox="0 0 ' + w + ' ' + h + '" role="img" aria-label="' + title + '"><title>' + title + '</title><defs>' +
      '<marker id="' + M + 'a" viewBox="0 0 10 10" refX="9.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#141414"/></marker>' +
      '<marker id="' + M + 'o" viewBox="0 0 10 10" refX="9.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#c2410c"/></marker>' +
      '</defs>' + inner.replace(/@A/g, M + 'a').replace(/@O/g, M + 'o') + '</svg>';
  }
  // text with sub/superscripts: "P_1", "K_{mac}", "m^e", "2^{128}"; tracks the baseline so no stray spaces
  function rich(str) {
    var out = '', cur = 0, re = /_\{([^}]*)\}|_(\w)|\^\{([^}]*)\}|\^(\w)/g, last = 0, m;
    function esc(x) { return x.replace(/&/g, '&amp;').replace(/</g, '&lt;'); }
    function plain(x) { if (!x) return; if (cur) { out += '<tspan dy="' + (-cur) + '">' + esc(x) + '</tspan>'; cur = 0; } else out += esc(x); }
    str = String(str);
    while ((m = re.exec(str))) {
      plain(str.slice(last, m.index));
      var sub = m[1] !== undefined || m[2] !== undefined, txt = m[1] || m[2] || m[3] || m[4], target = sub ? 4 : -6;
      out += '<tspan dy="' + (target - cur) + '" font-size="0.72em">' + esc(txt) + '</tspan>'; cur = target;
      last = re.lastIndex;
    }
    plain(str.slice(last));
    return out;
  }
  function t(x, y, s, cls, extra) { return '<text x="' + x + '" y="' + y + '" class="' + (cls || '') + '"' + (extra || '') + '>' + rich(s) + '</text>'; }
  function box(x, y, w, h, label, cls, sub) {
    var s = '<rect class="box ' + (cls || '') + '" x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '"/>';
    var tc = cls && cls.indexOf('box--ink') >= 0 ? ' t-w' : cls && cls.indexOf('box--key') >= 0 ? ' t-ink' : '';
    if (sub) return s + t(x + w / 2, y + h / 2 - 7, label, 't-c t-b' + tc) + t(x + w / 2, y + h / 2 + 9, sub, 't-c t-s' + tc);
    return s + t(x + w / 2, y + h / 2, label, 't-c t-b' + tc);
  }
  function wire(d, cls, noArrow) { return '<path class="wire ' + (cls || '') + '" d="' + d + '"' + (noArrow ? '' : ' marker-end="url(#' + (cls && cls.indexOf('wire--key') >= 0 ? '@O' : '@A') + ')"') + '/>'; }
  function xor(cx, cy, r) {
    r = r || 10;
    return '<circle class="xor" cx="' + cx + '" cy="' + cy + '" r="' + r + '"/><path class="wire" d="M' + (cx - r) + ' ' + cy + 'H' + (cx + r) + 'M' + cx + ' ' + (cy - r) + 'V' + (cy + r) + '"/>';
  }
  function dot(cx, cy) { return '<circle cx="' + cx + '" cy="' + cy + '" r="3" fill="#141414"/>'; }
  function grp(x, y, w, h, label, bottom) { return '<rect class="grp" x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '"/>' + (label ? t(x + 8, bottom ? y + h - 7 : y + 15, label, 't-s') : ''); }

  // ------------------------------------------------------------------ Part 1
  D['sym-overview'] = function () {
    return wrap(900, 236, 'Functional block diagram: symmetric, public-key and hybrid encryption paths', function () {
      var s = '';
      s += t(10, 22, 'SYMMETRIC', 't-k') + t(10, 38, 'AES · DES · 3DES (CBC)', 't-s');
      s += box(190, 8, 120, 40, 'Plaintext', '', 'n bytes') + wire('M310 28H362');
      s += box(362, 8, 220, 40, 'Block cipher × ⌈n / b⌉', '', 'b = 16 B (AES) · 8 B (DES)') + wire('M582 28H646');
      s += box(646, 8, 120, 40, 'Ciphertext', '', '≈ n bytes');
      s += box(400, 64, 144, 24, 'Shared key K', 'box--key') + wire('M472 64V50', 'wire--key');
      s += t(10, 112, 'PUBLIC KEY', 't-k') + t(10, 128, 'RSA-2048-OAEP', 't-s');
      s += box(190, 98, 120, 40, 'Plaintext', '', 'n bytes') + wire('M310 118H340');
      s += box(340, 98, 110, 40, 'Split', '', '190-B chunks') + wire('M450 118H478');
      s += box(478, 98, 150, 40, 'm^e mod n', '', 'per chunk, 2048-bit') + wire('M628 118H646');
      s += box(646, 98, 120, 40, 'Ciphertext', '', '256 B per chunk');
      s += box(784, 98, 106, 40, 'Public key', 'box--key', '(n, e)') + wire('M784 118H770', 'wire--key', true) + wire('M776 118V146H553V140', 'wire--key');
      s += t(10, 196, 'HYBRID', 't-k') + t(10, 212, 'how TLS / PGP do it', 't-s');
      s += box(190, 176, 150, 44, 'RSA-OAEP(k)', '', 'one 2048-bit op') + t(353, 198, '+', 't-c t-b') + box(366, 176, 200, 44, 'AES-GCM_k(Plaintext)', '', 'fast, authenticated') + wire('M566 198H646');
      s += box(646, 176, 120, 44, 'Envelope', '', 'wrapped k ‖ C ‖ tag');
      s += box(784, 176, 106, 44, 'Session key k', 'box--key', '16 random B') + wire('M784 198H776V232H270V222', 'wire--key');
      return s;
    });
  };

  D['aes-round'] = function () {
    return wrap(900, 300, 'AES encryption: round structure and key schedule', function () {
      var s = '', y = 80, y2 = 214;
      function chip(cx, cy, label) { return box(cx - 22, cy - 10, 44, 20, label, 'box--key'); }
      s += box(10, y - 22, 104, 44, 'Plaintext', '', '128 bits') + wire('M114 ' + y + 'H146') + xor(156, y);
      s += chip(156, 24, 'K_0') + wire('M156 34V70', 'wire--key');
      s += grp(190, 8, 520, 126, 'ROUNDS 1 … Nr−1   (Nr = 10 / 12 / 14 for 128 / 192 / 256-bit keys)');
      s += wire('M166 ' + y + 'H204') + box(204, y - 22, 110, 44, 'SubBytes', '', 'S-box on 16 bytes') + wire('M314 ' + y + 'H338');
      s += box(338, y - 22, 110, 44, 'ShiftRows', '', 'row r rotates r') + wire('M448 ' + y + 'H472');
      s += box(472, y - 22, 116, 44, 'MixColumns', '', 'matrix over GF(2⁸)') + wire('M588 ' + y + 'H630') + xor(640, y);
      s += chip(640, 36, 'K_r') + wire('M640 46V70', 'wire--key');
      s += dot(680, y) + wire('M650 ' + y + 'H680V120H259V104');
      s += t(470, 111, 'state feeds the next round', 't-c t-s');
      s += wire('M680 ' + y + 'H740V156H165V192');
      s += grp(96, 176, 380, 100, 'FINAL ROUND (no MixColumns)', true);
      s += box(110, y2 - 20, 110, 40, 'SubBytes') + wire('M220 ' + y2 + 'H252') + box(252, y2 - 20, 110, 40, 'ShiftRows') + wire('M362 ' + y2 + 'H408') + xor(418, y2);
      s += chip(418, 250, 'K_{Nr}') + wire('M418 240V224', 'wire--key');
      s += wire('M428 ' + y2 + 'H500') + box(500, y2 - 22, 110, 44, 'Ciphertext', 'box--ink', '128 bits');
      s += box(640, 192, 104, 44, 'Cipher key', 'box--key', '16 / 24 / 32 B') + wire('M744 214H760') + box(760, 192, 130, 44, 'KeyExpansion', '', 'RotWord · SubWord · Rcon');
      s += wire('M825 236V254');
      s += box(640, 254, 250, 26, 'round keys K_0, K_1, … K_{Nr}', 'box--soft');
      return s;
    });
  };

  D['des-feistel'] = function () {
    return wrap(900, 432, 'DES: 16-round Feistel network and the F-function', function () {
      var s = '';
      s += box(150, 10, 130, 36, '64-bit block') + wire('M215 46V62') + box(150, 62, 130, 32, 'IP', '', 'initial permutation');
      s += wire('M180 94V108H120V124') + wire('M250 94V108H310V124');
      s += box(70, 124, 100, 32, 'L_0', '', '32 bits') + box(260, 124, 100, 32, 'R_0', '', '32 bits');
      s += box(189, 164, 54, 20, 'K_1', 'box--key') + wire('M216 184V196', 'wire--key');
      s += wire('M120 156V200') + xor(120, 210) + wire('M310 156V210H247');
      s += box(185, 196, 62, 28, 'F', 'box--soft') + wire('M185 210H132');
      s += wire('M120 220V236L310 272V288') + wire('M310 210V236L120 272V288');
      s += box(70, 288, 100, 32, 'L_1 = R_0') + box(250, 288, 120, 32, 'R_1 = L_0 ⊕ F(R_0, K_1)');
      s += t(215, 344, '⋮  rounds 2 … 16 use K_2 … K_{16}', 't-c t-s');
      s += t(215, 360, 'no swap after round 16', 't-c t-s');
      s += box(150, 374, 130, 32, 'FP = IP^{−1}', '', 'final permutation') + wire('M215 406V426');
      s += grp(430, 8, 460, 300, 'F(R, K): THE ROUND FUNCTION');
      s += box(450, 36, 96, 36, 'R', '', '32 bits') + wire('M546 54H572') + box(572, 36, 120, 36, 'E', '', 'expand 32 → 48') + wire('M692 54H734') + xor(744, 54);
      s += box(790, 36, 84, 36, 'K_i', 'box--key', '48 bits') + wire('M790 54H756', 'wire--key');
      s += wire('M744 64V96H660V112');
      for (var i = 0; i < 8; i++) s += box(452 + i * 53, 112, 46, 40, 'S' + (i + 1), i % 2 ? '' : 'box--soft', '6→4');
      s += t(660, 172, 'eight S-boxes: the only non-linear step', 't-c t-s');
      s += wire('M660 180V196') + box(592, 196, 136, 36, 'P', '', 'permute 32 bits') + wire('M660 232V252') + t(660, 270, 'F(R, K): 32 bits, XORed into L', 't-c t-s');
      s += grp(430, 322, 460, 96, 'KEY SCHEDULE');
      s += box(446, 352, 84, 40, 'Key', 'box--key', '64 → 56 bits') + wire('M530 372H548') + box(548, 352, 70, 40, 'PC-1') + wire('M618 372H636');
      s += box(636, 352, 110, 40, 'C_i, D_i ⟲', '', 'rotate 1 or 2') + wire('M746 372H764') + box(764, 352, 70, 40, 'PC-2', '', '56 → 48');
      s += wire('M834 372H882V100H850V74', 'wire--key');
      return s;
    });
  };

  D['hybrid'] = function () {
    return wrap(900, 190, 'Hybrid encryption: public key wraps a symmetric session key', function () {
      var s = '';
      s += t(10, 20, 'SENDER', 't-k');
      s += box(10, 34, 120, 40, 'Session key k', 'box--key', 'random 128 bits') + wire('M130 54H170');
      s += box(170, 34, 170, 40, 'RSA-OAEP_{pk}(k)', '', 'or ECIES: ephemeral ECDH');
      s += box(10, 100, 120, 40, 'Message M', '', 'any length') + wire('M130 120H170') + box(170, 100, 170, 40, 'AES_k(M) + tag', '', 'GCM / CTR + HMAC');
      s += wire('M70 74V88H255V100', 'wire--key');
      s += wire('M340 54H380V82H404') + wire('M340 120H380V92H404');
      s += box(404, 64, 130, 46, 'Envelope', 'box--ink', 'wrapped k ‖ C ‖ tag') + wire('M534 87H574');
      s += t(580, 20, 'RECEIVER', 't-k');
      s += box(574, 34, 150, 40, 'RSA-OAEP_{sk}', '', 'unwrap k (1 private op)') + box(574, 100, 150, 40, 'verify tag, AES_k^{−1}', '', 'cost ∝ length') + wire('M724 120H760');
      s += wire('M649 74V100', 'wire--key');
      s += box(760, 100, 130, 40, 'Message M');
      s += t(10, 176, 'Public-key cost is paid once per message; the per-byte cost is symmetric.', 't-s');
      return s;
    });
  };

  // ------------------------------------------------------------------ Part 2
  D['rsa-flow'] = function () {
    return wrap(900, 300, 'RSA key generation, OAEP encryption and CRT decryption', function () {
      var s = '';
      s += t(10, 18, 'KEY GENERATION', 't-k');
      s += box(10, 28, 96, 44, 'CSPRNG', '', 'random odd x') + wire('M106 50H126');
      s += box(126, 28, 168, 44, 'Prime search', '', 'sieve 2048 primes + Miller–Rabin') + wire('M294 50H314');
      s += box(314, 28, 140, 44, 'n = p·q', '', 'λ = lcm(p−1, q−1)') + wire('M454 50H474');
      s += box(474, 28, 150, 44, 'd = e^{−1} mod λ', '', 'extended Euclid, e = 65537') + wire('M624 50H650');
      s += box(650, 28, 110, 44, 'Public', 'box--key', '(n, e)') + box(770, 28, 120, 44, 'Private', 'box--key', 'd, p, q, d_P, d_Q, q_{inv}');
      s += t(10, 112, 'ENCRYPT', 't-k');
      s += box(10, 122, 96, 44, 'M', '', '≤ k − 66 bytes') + wire('M106 144H126');
      s += box(126, 122, 200, 44, 'OAEP pad', '', 'seed ⊕ MGF1, lHash ‖ PS ‖ 01 ‖ M') + wire('M326 144H346');
      s += box(346, 122, 140, 44, 'c = m^e mod n', '', '17 squarings (e = 2¹⁶+1)') + wire('M486 144H506') + box(506, 122, 90, 44, 'c', 'box--ink', 'k bytes');
      s += wire('M705 72V144H486', 'wire--key');
      s += t(10, 208, 'DECRYPT', 't-k');
      s += box(10, 218, 90, 44, 'c', 'box--ink') + wire('M100 240H120');
      s += box(120, 218, 136, 44, 'm_1 = c^{d_P} mod p', '', 'half-size exponent') + box(120, 266, 136, 30, 'm_2 = c^{d_Q} mod q', 'box--soft');
      s += wire('M256 240H280') + box(280, 218, 210, 44, 'm = m_2 + q·(q_{inv}(m_1 − m_2) mod p)', '', 'Garner / CRT recombination') + wire('M490 240H510');
      s += box(510, 218, 170, 44, 'OAEP unpad', '', 'one generic error on failure') + wire('M680 240H700') + box(700, 218, 80, 44, 'M');
      s += wire('M830 72V284H256', 'wire--key') + t(600, 290, '≈ 4× faster than c^d mod n', 't-s');
      return s;
    });
  };

  D['ecc-flow'] = function () {
    return wrap(900, 214, 'EC-ElGamal encryption with Koblitz message encoding', function () {
      var s = '';
      s += t(10, 18, 'ENCRYPT', 't-k');
      s += box(10, 28, 110, 44, 'chunk m', '', '≤ field − 3 bytes') + wire('M120 50H140');
      s += box(140, 28, 200, 44, 'Koblitz encode', '', 'x = m·256 + j, y = √(x³+ax+b)') + wire('M340 50H360');
      s += box(360, 28, 70, 44, 'P_M') + wire('M430 50H506') + box(506, 28, 150, 44, 'C_2 = P_M + k·Q', '', 'point addition');
      s += box(360, 96, 110, 40, 'random k', 'box--key') + wire('M470 116H506') + box(506, 96, 150, 40, 'C_1 = k·G', '', 'double-and-add') + wire('M415 96V82H581V72', 'wire--key');
      s += box(690, 54, 120, 44, 'Ciphertext', 'box--ink', '(C_1, C_2): two points') + wire('M656 50H676V70H690') + wire('M656 116H676V82H690');
      s += t(10, 168, 'DECRYPT', 't-k');
      s += box(10, 176, 200, 32, 'S = d·C_1  (= k·d·G = k·Q)', '') + wire('M210 192H230') + box(230, 176, 170, 32, 'P_M = C_2 − S') + wire('M400 192H420') + box(420, 176, 160, 32, 'm = ⌊x / 256⌋');
      s += t(600, 196, 'one scalar multiplication per block', 't-s');
      return s;
    });
  };

  // ------------------------------------------------------------------ Part 3: modes
  var COLS = [170, 420, 670];
  function blockHead(cx, i) { return t(cx, 14, 'BLOCK ' + (i + 1), 't-c t-s'); }
  function E(cx, y, label, keyLeft) {
    var s = box(cx - 48, y, 96, 40, label || 'AES_K');
    if (keyLeft !== false) s += box(cx - 104, y + 9, 34, 22, 'K', 'box--key') + wire('M' + (cx - 70) + ' ' + (y + 20) + 'H' + (cx - 48), 'wire--key');
    return s;
  }
  D['mode-ECB'] = function () {
    return wrap(820, 250, 'ECB mode encryption', function () {
      var s = '';
      COLS.forEach(function (cx, i) {
        s += blockHead(cx, i) + box(cx - 45, 22, 90, 34, 'P_' + (i + 1)) + wire('M' + cx + ' 56V96') + E(cx, 96) + wire('M' + cx + ' 136V190') + box(cx - 45, 190, 90, 34, 'C_' + (i + 1), 'box--ink');
      });
      s += t(410, 244, 'Every block is encrypted independently: equal plaintext blocks give equal ciphertext blocks.', 't-c t-s');
      return s;
    });
  };
  D['mode-CBC'] = function () {
    return wrap(820, 260, 'CBC mode encryption', function () {
      var s = box(16, 66, 64, 30, 'IV', 'box--soft') + wire('M80 81H' + (COLS[0] - 10));
      COLS.forEach(function (cx, i) {
        s += blockHead(cx, i) + box(cx - 45, 22, 90, 34, 'P_' + (i + 1)) + wire('M' + cx + ' 56V71') + xor(cx, 81) + wire('M' + cx + ' 91V112') + E(cx, 112) + wire('M' + cx + ' 152V206');
        s += box(cx - 45, 206, 90, 34, 'C_' + (i + 1), 'box--ink');
        if (i < 2) s += dot(cx, 178) + wire('M' + cx + ' 178H' + (cx + 125) + 'V81H' + (COLS[i + 1] - 10));
      });
      s += t(410, 256, 'Random, unpredictable IV · padding required · encryption is sequential', 't-c t-s');
      return s;
    });
  };
  D['mode-CBC-dec'] = function (opt) {
    opt = opt || {};
    return wrap(820, 262, 'CBC mode decryption', function () {
      var s = box(16, 168, 64, 30, 'IV', 'box--soft') + wire('M80 183H' + (COLS[0] - 10));
      COLS.forEach(function (cx, i) {
        var flip = opt.flip === i;
        s += blockHead(cx, i) + box(cx - 45, 22, 90, 34, 'C_' + (i + 1), flip ? 'box--key' : 'box--ink') + wire('M' + cx + ' 56V96') + E(cx, 96, 'AES_K^{−1}') + wire('M' + cx + ' 136V173') + xor(cx, 183);
        s += wire('M' + cx + ' 193V214') + box(cx - 45, 214, 90, 34, 'P_' + (i + 1), opt.flip === i ? 'box--key' : opt.flip === i - 1 ? 'box--soft' : '');
        if (i < 2) s += dot(cx, 76) + wire('M' + cx + ' 76H' + (cx + 125) + 'V183H' + (COLS[i + 1] - 10));
      });
      if (opt.flip != null) s += t(410, 258, 'Flipping a bit of C_' + (opt.flip + 1) + ' garbles P_' + (opt.flip + 1) + ' entirely and flips the same bit of P_' + (opt.flip + 2) + '.', 't-c t-s');
      else s += t(410, 258, 'Decryption parallelises · one bad ciphertext block affects two plaintext blocks', 't-c t-s');
      return s;
    });
  };
  D['mode-CFB'] = function () {
    return wrap(820, 262, 'CFB mode encryption', function () {
      var s = box(COLS[0] - 40, 22, 80, 30, 'IV', 'box--soft') + wire('M' + COLS[0] + ' 52V76');
      COLS.forEach(function (cx, i) {
        s += blockHead(cx, i).replace('y="14"', 'y="14"') + E(cx, 76) + wire('M' + cx + ' 116V152') + xor(cx, 162);
        s += box(cx - 112, 147, 58, 30, 'P_' + (i + 1)) + wire('M' + (cx - 54) + ' 162H' + (cx - 10));
        s += wire('M' + cx + ' 172V210') + box(cx - 45, 210, 90, 34, 'C_' + (i + 1), 'box--ink');
        if (i < 2) s += dot(cx, 192) + wire('M' + cx + ' 192H' + (cx + 100) + 'V40H' + COLS[i + 1] + 'V76');
      });
      s += t(410, 258, 'Self-synchronising stream mode · no padding · only the AES encryption direction is needed', 't-c t-s');
      return s;
    });
  };
  D['mode-OFB'] = function () {
    return wrap(820, 262, 'OFB mode encryption', function () {
      var s = box(COLS[0] - 40, 22, 80, 30, 'IV', 'box--soft') + wire('M' + COLS[0] + ' 52V76');
      COLS.forEach(function (cx, i) {
        s += blockHead(cx, i) + E(cx, 76) + wire('M' + cx + ' 116V152') + xor(cx, 162);
        s += box(cx - 112, 147, 58, 30, 'P_' + (i + 1)) + wire('M' + (cx - 54) + ' 162H' + (cx - 10));
        s += wire('M' + cx + ' 172V210') + box(cx - 45, 210, 90, 34, 'C_' + (i + 1), 'box--ink');
        s += t(cx + 8, 136, 'O_' + (i + 1), 't-s');
        if (i < 2) s += dot(cx, 128) + wire('M' + cx + ' 128H' + (cx + 100) + 'V40H' + COLS[i + 1] + 'V76');
      });
      s += t(410, 258, 'Keystream independent of the data · reusing an IV reuses the keystream', 't-c t-s');
      return s;
    });
  };
  D['mode-CTR'] = function () {
    return wrap(820, 262, 'CTR mode encryption', function () {
      var s = '';
      COLS.forEach(function (cx, i) {
        s += blockHead(cx, i) + box(cx - 66, 22, 132, 32, 'nonce ‖ ctr+' + i, 'box--soft') + wire('M' + cx + ' 54V76') + E(cx, 76) + wire('M' + cx + ' 116V152') + xor(cx, 162);
        s += box(cx - 112, 147, 58, 30, 'P_' + (i + 1)) + wire('M' + (cx - 54) + ' 162H' + (cx - 10));
        s += wire('M' + cx + ' 172V210') + box(cx - 45, 210, 90, 34, 'C_' + (i + 1), 'box--ink');
      });
      s += t(410, 258, 'Fully parallel · random access · no padding · never reuse a (key, nonce) pair', 't-c t-s');
      return s;
    });
  };
  D['mode-GCM'] = function () {
    return wrap(860, 440, 'GCM authenticated encryption: CTR plus GHASH', function () {
      var s = '', c0 = 96, c1 = 330, c2 = 560, yg = 330;
      s += box(c0 - 56, 22, 112, 32, 'J_0 = IV ‖ 0³¹1', 'box--soft') + wire('M' + c0 + ' 54V76') + E(c0, 76, 'AES_K', false);
      [c1, c2].forEach(function (cx, i) {
        s += box(cx - 56, 22, 112, 32, 'J_0 + ' + (i + 1), 'box--soft') + wire('M' + cx + ' 54V76') + E(cx, 76, 'AES_K', false) + wire('M' + cx + ' 116V150') + xor(cx, 160);
        s += box(cx - 118, 145, 60, 30, 'P_' + (i + 1)) + wire('M' + (cx - 58) + ' 160H' + (cx - 10));
        s += wire('M' + cx + ' 170V200') + box(cx - 45, 200, 90, 32, 'C_' + (i + 1), 'box--ink') + wire('M' + cx + ' 232V' + (yg - 10));
      });
      s += box(700, 70, 132, 52, 'H = AES_K(0^{128})', 'box--key', 'hash key');
      // GHASH chain
      s += t(16, yg - 52, 'GHASH: multiply-accumulate in GF(2^{128})', 't-s');
      s += box(16, yg - 17, 70, 34, 'A', '', 'AAD') + wire('M86 ' + yg + 'H124') + box(124, yg - 17, 56, 34, '· H', 'box--key');
      s += wire('M180 ' + yg + 'H' + (c1 - 10)) + xor(c1, yg) + wire('M' + (c1 + 10) + ' ' + yg + 'H' + (c1 + 44)) + box(c1 + 44, yg - 17, 56, 34, '· H', 'box--key');
      s += wire('M' + (c1 + 100) + ' ' + yg + 'H' + (c2 - 10)) + xor(c2, yg) + wire('M' + (c2 + 10) + ' ' + yg + 'H' + (c2 + 34)) + box(c2 + 34, yg - 17, 56, 34, '· H', 'box--key');
      s += wire('M' + (c2 + 90) + ' ' + yg + 'H676') + xor(686, yg) + box(636, yg - 74, 100, 34, 'len(A) ‖ len(C)', 'box--soft') + wire('M686 ' + (yg - 40) + 'V' + (yg - 10));
      s += wire('M696 ' + yg + 'H714') + box(714, yg - 17, 56, 34, '· H', 'box--key') + wire('M770 ' + yg + 'H788') + xor(798, yg);
      s += wire('M' + c0 + ' 116V410H798V' + (yg + 10)) + t(c0 + 8, 400, 'AES_K(J_0)', 't-s');
      s += wire('M808 ' + yg + 'H822V' + (yg + 40)) + box(782, yg + 40, 70, 34, 'Tag T', 'box--ink');
      s += t(430, 434, 'The receiver recomputes T over (A, C) and releases plaintext only if the tags match.', 't-c t-s');
      return s;
    });
  };
  D['mode-ETM'] = function () {
    return wrap(860, 200, 'Encrypt-then-MAC composition', function () {
      var s = '';
      s += t(10, 18, 'SENDER', 't-k');
      s += box(10, 28, 92, 40, 'P') + wire('M102 48H124') + box(124, 28, 170, 40, 'AES-CBC or AES-CTR', '', 'key K_{enc}, fresh IV') + wire('M294 48H316');
      s += box(316, 28, 92, 40, 'IV ‖ C', 'box--ink') + wire('M408 48H430') + box(430, 28, 170, 40, 'HMAC-SHA256', '', 'key K_{mac}') + wire('M600 48H622');
      s += box(622, 28, 228, 40, 'send IV ‖ C ‖ T', 'box--ink', 'T = 32-byte tag');
      s += t(10, 108, 'RECEIVER', 't-k');
      s += box(10, 118, 150, 40, 'recompute T′', '', 'HMAC over IV ‖ C') + wire('M160 138H184');
      s += '<path class="box" d="M230 116L278 138L230 160L182 138Z"/>' + t(230, 138, 'T′ = T?', 't-c t-b');
      s += wire('M278 138H330') + t(296, 130, 'yes', 't-s') + box(330, 118, 160, 40, 'decrypt C', '', 'only now') + wire('M490 138H514') + box(514, 118, 80, 40, 'P');
      s += wire('M230 160V184H330') + t(238, 178, 'no', 't-s') + box(330, 168, 160, 28, 'reject, no output', 'box--key');
      s += t(640, 128, 'MAC covers the IV too; keys are', 't-s') + t(640, 144, 'independent; compare in constant', 't-s') + t(640, 160, 'time; never decrypt before verifying.', 't-s');
      return s;
    });
  };

  // ------------------------------------------------------------------ Bonus
  D['hill-climb'] = function () {
    function dia(cx, cy, w, h, a, b) {
      return '<path class="box" d="M' + (cx - w) + ' ' + cy + 'L' + cx + ' ' + (cy - h) + 'L' + (cx + w) + ' ' + cy + 'L' + cx + ' ' + (cy + h) + 'Z"/>' +
        (b ? t(cx, cy - 7, a, 't-c t-b') + t(cx, cy + 9, b, 't-c t-s') : t(cx, cy, a, 't-c t-b'));
    }
    return wrap(900, 306, 'Hill-climbing attack on the substitution key', function () {
      var s = '';
      s += box(10, 20, 100, 44, 'Ciphertext', 'box--ink') + wire('M110 42H130');
      s += box(130, 20, 140, 44, 'Frequency analysis', '', 'rank-match → key_0') + wire('M270 42H290');
      s += box(290, 20, 140, 44, 'fitness(key)', 'box--key', 'Σ log_{10} P(quadgram)') + wire('M430 42H450');
      s += box(450, 20, 120, 44, 'swap 2 letters', '', 'key → key′') + wire('M570 42H600');
      s += dia(650, 42, 50, 28, 'better?') + wire('M700 42H740') + t(708, 34, 'yes', 't-s') + box(740, 20, 110, 44, 'keep key′', '', 'reset fail count');
      s += wire('M795 64V96H510V64') + t(640, 110, 'next swap', 't-s');
      s += wire('M650 70V122') + t(658, 96, 'no: undo', 't-s');
      s += dia(650, 150, 76, 28, '1200 fails', 'in a row?') + wire('M726 150H826V100') + t(740, 142, 'no', 't-s');
      s += wire('M650 178V196') + t(658, 192, 'yes', 't-s') + box(580, 196, 140, 36, 'local maximum', 'box--soft');
      s += wire('M580 214H546') + dia(470, 214, 76, 30, '3 restarts', 'agree?');
      s += wire('M394 214H340') + t(352, 206, 'no', 't-s') + box(190, 196, 150, 36, 'random restart key');
      s += wire('M265 196V110H360V64');
      s += wire('M470 244V262') + t(478, 258, 'yes', 't-s') + box(410, 262, 120, 36, 'best key', 'box--ink');
      s += t(16, 292, 'Each climb is greedy; restarts make it unlikely that every climb stalls in the same wrong optimum.', 't-s');
      return s;
    });
  };

  CL.diagrams = {
    D: D,
    render: function (name, opt) { return D[name] ? D[name](opt) : ''; },
    mount: function (root) {
      (root || document).querySelectorAll('[data-diagram]').forEach(function (el) {
        var opt = el.dataset.opt ? JSON.parse(el.dataset.opt) : undefined;
        el.innerHTML = CL.diagrams.render(el.dataset.diagram, opt);
      });
    }
  };
})(typeof self !== 'undefined' ? self : globalThis);

/* Number theory on native BigInt — no crypto library involved.
 * modular exponentiation, extended Euclid, Miller–Rabin, prime generation with a
 * small-prime sieve, modular square roots (Tonelli–Shanks). Only randomness comes
 * from the platform (crypto.getRandomValues), as any implementation would. */
(function (g) {
  'use strict';
  var CL = g.CL = g.CL || {};
  var U = CL.util;

  function bitLength(x) { return x === 0n ? 0 : x.toString(2).length; }
  function byteLength(x) { return Math.ceil(bitLength(x) / 8); }
  function fromBytes(u8) { return u8.length ? BigInt('0x' + U.toHex(u8)) : 0n; }
  function toBytes(x, len) {
    var h = x.toString(16);
    if (h.length % 2) h = '0' + h;
    var b = U.fromHex(h);
    if (len === undefined || b.length === len) return b;
    if (b.length > len) throw new Error('integer too large');
    var out = new Uint8Array(len); out.set(b, len - b.length);
    return out;
  }
  function mod(a, m) { var r = a % m; return r < 0n ? r + m : r; }

  // Left-to-right binary exponentiation ("square-and-multiply").
  function modPow(base, exp, m) {
    if (m === 1n) return 0n;
    var result = 1n, bits = exp.toString(2);
    base = mod(base, m);
    for (var i = 0; i < bits.length; i++) {
      result = (result * result) % m;                 // square for every bit
      if (bits.charCodeAt(i) === 49) result = (result * base) % m;   // multiply when bit = 1
    }
    return result;
  }

  function gcd(a, b) { while (b) { var t = a % b; a = b; b = t; } return a < 0n ? -a : a; }

  // Extended Euclid: returns a⁻¹ mod m.
  function modInv(a, m) {
    var r0 = mod(a, m), r1 = m, s0 = 1n, s1 = 0n, q, t;
    while (r1 !== 0n) {
      q = r0 / r1;
      t = r0 - q * r1; r0 = r1; r1 = t;
      t = s0 - q * s1; s0 = s1; s1 = t;
    }
    if (r0 !== 1n) throw new Error('not invertible');
    return mod(s0, m);
  }

  function randomBits(bits) {                          // exactly `bits` long (top bit set)
    var nb = Math.ceil(bits / 8), b = U.randomBytes(nb), extra = nb * 8 - bits;
    b[0] &= 0xff >>> extra;
    b[0] |= 0x80 >>> extra;
    return fromBytes(b);
  }
  function randomBelow(n) {                            // uniform in [1, n-1] by rejection
    var bits = bitLength(n), nb = Math.ceil(bits / 8), extra = nb * 8 - bits;
    for (;;) {
      var b = U.randomBytes(nb); b[0] &= 0xff >>> extra;
      var x = fromBytes(b);
      if (x > 0n && x < n) return x;
    }
  }

  var SMALL_PRIMES = (function () {
    var N = 17863, sieve = new Uint8Array(N + 1), out = [];       // first 2048 primes
    for (var i = 2; i <= N; i++) {
      if (sieve[i]) continue;
      out.push(i);
      for (var j = i * i; j <= N; j += i) sieve[j] = 1;
    }
    return out;
  })();
  var SMALL_BIG = SMALL_PRIMES.map(BigInt);

  // Miller–Rabin: write n−1 = 2^s·d, then test random bases a.
  function millerRabin(n, rounds) {
    var d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    outer: for (var i = 0; i < rounds; i++) {
      var a = randomBelow(n - 3n) + 1n;                // a ∈ [2, n−2]
      var x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      for (var r = 1; r < s; r++) {
        x = (x * x) % n;
        if (x === n - 1n) continue outer;
      }
      return false;                                    // a is a witness: n is composite
    }
    return true;                                       // probably prime
  }

  function isProbablePrime(n, rounds) {
    if (n < 2n) return false;
    for (var i = 0; i < 64; i++) {
      if (n === SMALL_BIG[i]) return true;
      if (n % SMALL_BIG[i] === 0n) return false;
    }
    return millerRabin(n, rounds || 24);
  }

  // Rounds for a 2^-100 error bound on random candidates (FIPS 186-5, Table B.1 spirit).
  function mrRounds(bits) { return bits >= 1536 ? 4 : bits >= 1024 ? 5 : bits >= 512 ? 8 : bits >= 256 ? 16 : 27; }

  /* Random prime of exactly `bits` bits with the top two bits set (so p·q has full length).
   * Incremental search: residues of the start value modulo 2048 small primes are kept, so
   * most candidates are rejected with Number arithmetic before any Miller–Rabin test. */
  function randomPrime(bits, opt) {
    opt = opt || {};
    var stats = opt.stats || { candidates: 0, sieved: 0, mrTests: 0 };
    var rounds = mrRounds(bits), top = 1n << BigInt(bits);
    for (;;) {
      var x = randomBits(bits) | (1n << BigInt(bits - 2)) | 1n;
      var res = new Int32Array(SMALL_PRIMES.length);
      for (var i = 0; i < SMALL_PRIMES.length; i++) res[i] = Number(x % SMALL_BIG[i]);
      for (var delta = 0; delta < 1 << 20; delta += 2) {
        stats.candidates++;
        var ok = true;
        for (i = 0; i < SMALL_PRIMES.length; i++) {
          if ((res[i] + delta) % SMALL_PRIMES[i] === 0) { ok = false; break; }
        }
        if (!ok) { stats.sieved++; continue; }
        var c = x + BigInt(delta);
        if (c >= top) break;
        if (opt.filter && !opt.filter(c)) continue;
        stats.mrTests++;
        if (millerRabin(c, rounds)) { stats.bits = bits; return c; }
      }
    }
  }

  // Square root modulo a prime p (returns null when a is a non-residue).
  function sqrtMod(a, p) {
    a = mod(a, p);
    if (a === 0n) return 0n;
    if (p % 4n === 3n) {                               // fast path: y = a^((p+1)/4)
      var y = modPow(a, (p + 1n) >> 2n, p);
      return (y * y) % p === a ? y : null;
    }
    if (modPow(a, (p - 1n) >> 1n, p) !== 1n) return null;   // Euler's criterion
    var q = p - 1n, s = 0n;                             // Tonelli–Shanks
    while ((q & 1n) === 0n) { q >>= 1n; s++; }
    var z = 2n;
    while (modPow(z, (p - 1n) >> 1n, p) !== p - 1n) z++;
    var m = s, c = modPow(z, q, p), t = modPow(a, q, p), r = modPow(a, (q + 1n) >> 1n, p);
    while (t !== 1n) {
      var i = 0n, tt = t;
      while (tt !== 1n) { tt = (tt * tt) % p; i++; }
      var b = modPow(c, 1n << (m - i - 1n), p);
      m = i; c = (b * b) % p; t = (t * c) % p; r = (r * b) % p;
    }
    return r;
  }

  function toBase64Url(x, len) {
    return U.toBase64(toBytes(x, len)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  CL.bn = {
    bitLength: bitLength, byteLength: byteLength, fromBytes: fromBytes, toBytes: toBytes, mod: mod,
    modPow: modPow, gcd: gcd, modInv: modInv, randomBits: randomBits, randomBelow: randomBelow,
    millerRabin: millerRabin, isProbablePrime: isProbablePrime, randomPrime: randomPrime, mrRounds: mrRounds,
    sqrtMod: sqrtMod, toBase64Url: toBase64Url, SMALL_PRIMES: SMALL_PRIMES
  };
})(typeof self !== 'undefined' ? self : globalThis);

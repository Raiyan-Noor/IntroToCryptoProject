// Substitution breaker: accuracy on held-out passages at several ciphertext lengths.
export async function run(CL, check) {
  const S = CL.subst;
  const k = S.randomKey();
  check('subst rt', S.decrypt(S.encrypt('Hello, World!', k), k) === 'Hello, World!');
  check('caesar', S.caesarCrack(S.caesar('the quick brown fox jumps over the lazy dog and keeps running far away', 7)).sort((a, b) => a.chi2 - b.chi2)[0].shift === 7);
  for (const L of [60, 100, 150, 250, 400, 800]) {
    let acc = 0, fq = 0, t0 = performance.now(), it = 0;
    for (const p of CL.data.heldOut) {
      let text = '', n = 0;
      for (const ch of p) { text += ch; if (/[a-z]/i.test(ch)) n++; if (n >= L) break; }
      const key = S.randomKey(), ct = S.encrypt(text, key);
      const r = S.solve(ct);
      acc += S.accuracy(text, ct, r.key); fq += S.accuracy(text, ct, r.freqKey); it += r.iterations;
    }
    const n = CL.data.heldOut.length;
    console.log(`  len ${L}: hill-climb ${(acc / n * 100).toFixed(1)}%  freq-only ${(fq / n * 100).toFixed(1)}%  ${((performance.now() - t0) / n).toFixed(0)} ms/solve  ${(it / n) | 0} iters`);
    if (L >= 250) check('subst solve ' + L, acc / n > 0.95);
  }
}

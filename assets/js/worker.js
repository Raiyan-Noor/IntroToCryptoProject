/* Benchmark worker: keeps long measurements off the UI thread so the page stays responsive
 * and timings are not disturbed by rendering. Loads exactly the same scripts as the pages. */
importScripts(
  'vendor/crypto-js.min.js',
  'core/util.js', 'core/sha256.js', 'core/aes.js', 'core/modes.js',
  'core/bigint.js', 'core/rsa.js', 'core/ecc.js', 'core/substitution.js',
  'data/english-ngrams.js', 'data/rsa-keys.js',
  'tasks.js'
);

self.onmessage = async function (e) {
  var d = e.data;
  try {
    var result = await self.CL.tasks[d.task](d.params || {}, function (p) { self.postMessage({ id: d.id, progress: p }); });
    self.postMessage({ id: d.id, result: result });
  } catch (err) {
    self.postMessage({ id: d.id, error: (err && err.message) || String(err) });
  }
};
self.postMessage({ ready: true });

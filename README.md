# CSE721 Introduction to Cryptography: project demo site

A static website with one page per project question. Each page opens on a live demo, followed by a short explanation with diagrams, measurements and the code. Everything runs in the browser; there is no backend.

| Page | Question | Live demo at the top | Implementation |
|---|---|---|---|
| `index.html` | Q1: AES vs DES, symmetric vs public-key cost as input grows | One message encrypted and decrypted by six ciphers, timed | CryptoJS 4.2 (AES, DES, 3DES), Web Crypto (native AES, RSA-2048-OAEP, hybrid) |
| `rsa-ecc.html` | Q2: RSA vs ECC key size and speed at equal security | Keys generated at a chosen level, then encrypt, decrypt, sign, verify side by side | From scratch on `BigInt`: Miller–Rabin, RSA-OAEP, CRT, PKCS#1 signatures; five curves with EC-ElGamal, ECIES, ECDH, ECDSA |
| `modes.html` | Q3: three authenticated modes, performance, integrity, correct usage | Tamper with an encrypted payment under eight modes | Own AES with ECB, CBC, CFB, OFB, CTR, CBC-HMAC, CTR-HMAC and GCM; ECB image leak, nonce reuse, padding oracle |
| `substitution.html` | Bonus: break a substitution cipher | Breaker recovering the key from ciphertext alone | Frequency analysis, quadgram fitness, hill climbing with restarts, Caesar χ² |

## Run locally

```sh
python -m http.server 8000
# open http://localhost:8000
```

Opening the HTML files directly from disk also works. Browsers block Web Workers on `file://`, so the measurements then run on the main thread.

## Publish on GitHub Pages

1. Push the repository to GitHub.
2. Go to **Settings → Pages**, choose **Deploy from a branch**, then branch `main` and folder `/ (root)`.
3. The site appears at `https://<user>.github.io/<repository>/`.

There is no build step. `.nojekyll` makes Pages serve the files as they are.

## Tests and data

```sh
node tools/test-core.mjs                  # known-answer and interoperability tests (Node 20+)
node tools/build-ngrams.mjs <corpus dir>  # rebuild assets/js/data/english-ngrams.js
node tools/gen-rsa-keys.mjs 7680 15360    # regenerate the bundled large RSA keys (about 30 minutes)
```

The corpus directory holds plain-text Project Gutenberg books: #1342, #1661, #98, #2701 and #345 for training, plus #84 (*Frankenstein*), which is held out to supply the test passages.

The test suite checks AES against FIPS-197; the modes against NIST SP 800-38A and the GCM specification vectors; RSA-OAEP, PKCS#1 signatures, ECDH and ECDSA against Web Crypto in both directions; and the substitution breaker's accuracy on held-out text.

## Layout

```
assets/css/datasheet.css     styles (white, ink rules, signal orange)
assets/js/core/              algorithms: util, sha256, aes, modes, bigint, rsa, ecc, substitution
assets/js/data/              English quadgram model, pre-generated RSA-7680/15360 keys
assets/js/tasks.js           experiments, run in assets/js/worker.js
assets/js/ui/                page chrome, charts, block diagrams
assets/js/pages/             per-page logic
tools/                       tests and data generators
```

The algorithm code is for teaching. It is checked against standard test vectors but is not constant-time, so do not use it to protect real data.

Prepared by Raiyan Noor.

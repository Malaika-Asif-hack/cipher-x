# Online wallet checkout update

See [WALLET_AND_FEATURE_GUIDE.md](docs/WALLET_AND_FEATURE_GUIDE.md) for the required JazzCash/Easypaisa demo receipt workflow, administrator review, feature locations, research and current validation.

# Checkout and image recovery update

See [NEW_FEATURES.md](docs/NEW_FEATURES.md) for current checkout fields, test payment details, image recovery, run instructions and suggested next features. Older guides and sample results describe the previous version.

# CIPHER-X v2
### A working shopping portal and a guided classical cryptography lab

Python / Flask / SQLite. Implements **Vigenère → Columnar Transposition**, single modes and double hybrid, exact UTF-8 file recovery, an authenticated order vault, measured statistics, real frequency analysis and PDF evidence.

**New in v2:** guided attack replay, circular recovery meters, character-by-character result highlighting, visual frequency invariants, balanced comparison experiments, clearer mode-specific controls, server-managed shop keys, authenticated new order records, file-reference verification and input validation fixes.

## Run on Windows

1. Extract the ZIP. Open the inner `cipher-x` folder containing `app.py` in VS Code.
2. Right-click that folder → **Open in Integrated Terminal**.
3. Run one command at a time:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

4. Open **http://127.0.0.1:5000** in your browser. Keep the terminal open.
5. Stop with **Ctrl+C**. Next time, only run the final command.

Python 3.11 or newer is required. If `py` is unavailable, try `python`. You do not need Node.js, a paid service, an API key or Shopify. Internet is required to install dependencies; the interface works offline afterward.

If VS Code displays Restricted Mode, trust this project folder before running terminal commands. See `docs/UPGRADE.md` if you already have v1 open.

macOS/Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

## Start with the new visual lab

Open **Security experiments → Learn step by step**.

1. Keep **Campus** and **Long passage** selected. Click **Try to recover the message**.
2. Two circular meters show **character recovery** and **ASCII-letter recovery**. Timing is an actual backend measurement.
3. Click **Next step** to inspect ciphertext, letter groups and candidate shifts. Lower chi-square means closer to English letter frequencies; it is not a probability or confidence percentage.
4. The replay reveals each candidate key letter. At the end, the evaluator reveals the real key and checks the result. The attacker function itself receives only ciphertext and the supplied key length.
5. Scroll down to the recovered message. Correct and different characters are marked; use **Show original message** to compare.
6. Try **Delivery → Short passage** for a measured partial-recovery example. Success is not guaranteed.
7. **What patterns survive?** displays matching frequency bars and meters for preserved letter counts and changed output positions.
8. **Compare modes** uses balanced tiny-domain experiments. The cards show exact recovery, character recovery, search coverage, inconclusive rate and execution time. A zero result with ambiguity means this scorer cannot decide; it does not mean the cipher is secure.

The teaching replay happens **after** the computation. Its animation time is not attack execution time. There is no fabricated progress percentage or security-strength score.

## Try the complete shop workflow

1. Open **Demo storefront**, add products, enter a fictional note and submit.
2. The server calculates prices, applies its configured encryption mode and stores ciphertext. Shoppers never enter encryption keys.
3. Open **Order vault**. On first use, choose an administrator password of at least 12 characters. No preset password exists.
4. Click **Authenticate & recover order**. New records are MAC-checked before decryption and checked against a keyed plaintext reference afterward.
5. In **Shop encryption settings**, change the mode for future orders. Existing records keep their original mode. Studio experiments do not change shop settings.

New order cipher keys and MAC secrets are generated locally and kept in `instance/order-secrets.json`, outside SQLite. They are not included in exports or this ZIP. Preserve your entire `instance/` folder if you want to keep existing orders recoverable.

**Legacy orders:** databases from v1 are migrated without deleting records. Their original keys must still be supplied through the studio, and they remain explicitly labeled as legacy and unauthenticated. They retain the older unkeyed reference-hash limitations; they are not silently relabeled as protected v2 records. A separate local migration allowlist prevents newly created records from being downgraded simply by removing their MAC column.

## Text studio, files, reports and performance

- Choose a mode; only its required keys are shown and validated. Studio public example keys are `LEMON` / `ZEBRAS`, with `ORANGE` / `CIPHER` for round two.
- **Encrypt & analyze** shows real stage statistics, timing, SHA-256 round-trip verification, repeated trigrams, periodicity and a first-round columnar matrix for hybrid modes.
- Changes to input, keys or mode mark results as outdated and disable PDF export until refreshed.
- Raw text decryption is unverified without a trusted original. For files, encrypt/decrypt with the same settings and use **Verify that a recovered file matches your original** to compare exact bytes.
- UTF-8 files up to 1 MB are supported. BOM, CRLF, tabs, NUL, Urdu and emoji round-trip exactly through the file endpoint.
- **Performance** compares all four modes with independent public demo keys. It measures 1 KB, 10 KB, 100 KB and 1 MB with one warm-up and three repetitions. CSV is downloadable. Timings exclude HTTP and file I/O; file processing reports read/decode, algorithm and encoding separately.
- **PDF report** recomputes evidence from the analyzed configuration, adds the balanced comparison and quick public-key benchmarks, and excludes input text and secret keys.
- **Image & byte lab** is a separate modulo-256 experimental extension, using the first studio key pair. Encrypt an image/file to `.cxbytes`, then select that container to recover bytes. Rename the recovered `.bin` to its original extension. The grayscale preview is generated from ciphertext bytes, not an encrypted valid PNG/JPG.

## Scientific methodology

**Guided frequency attack:** known key length is explicitly supplied. The attacker groups the ASCII-letter ciphertext stream by key position and tests all 26 Caesar shifts for each group using English chi-square. The best shift in each group forms a candidate key. No secret key or original text is supplied to `recover_vigenere`. The evaluator alone measures correctness. Short samples and unusual language can lead to wrong guesses. This is a limited instructional attack, not an advanced cryptanalysis toolkit.

**Mode comparison:** the published domains are Vigenère `{A,B,C}` and columnar `{AB,BA}`, repeated across two rounds for double hybrid. Every domain key is evaluated against each of 12 distinct English passages: 36 / 24 / 72 / 432 cases for Vigenère / columnar / hybrid / double. The chosen budget bounds guesses per case. There are no random draws deciding which keys are used. Candidates with the same best score but different recovered texts cause abstention. Abstentions count as zero exact success and zero character recovery, and their rate is shown separately. Search coverage counts key configurations, not distinct transformations; some configurations can be equivalent. These are fixed-corpus observations, not population estimates or a security ranking.

**Statistics:** frequency, entropy, index of coincidence, repeated trigrams and lag evidence use the case-folded ASCII-letter stream. Nonletters are excluded from statistics but retained in encryption. Columnar transposition preserves the input's complete character multiset, so its single-letter frequencies, entropy and coincidence are invariant. Entropy is bits per ASCII letter. Empty input has zero entropy and coincidence; fewer than two letters gives zero coincidence.

## Cipher conventions

- Vigenère shifts ASCII A–Z/a–z modulo 26, preserving case. All other characters are unchanged and do not advance the key.
- Columnar transposition rearranges all Unicode characters (or all bytes in byte mode), uses ragged rows without padding, sorts uppercase key letters and breaks duplicates by original position.
- Text keys are 1–64 ASCII letters. Weak zero-shift and one-column configurations get explanatory warnings; intentional educational experiments are allowed.
- Hybrid: V1 → C1; double: V1 → C1 → V2 → C2. Decryption reverses every stage in reverse order. More rounds do not imply proportionally greater security.
- Byte variant: repeated ASCII key-byte addition modulo 256, then byte transposition. It supports one hybrid round and is separate from standard text Vigenère.

## Tests and reproducible evidence

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe run_experiments.py
```

This release passed **64 automated tests**, plus browser checks of the new guided attack, percentage meters, partial recovery, replay candidates, frequency invariants, comparison cards, mode-specific keys, stale results, PDF download, authenticated shop recovery and a 390px viewport.

`run_experiments.py` regenerates CSV, attack JSON, statistics, environment metadata and `sample-report.pdf` in `examples/results/`. Included files are actual measurements from the build environment. Re-run on your own computer before quoting timings. v2 comparison results replace the old seed-dependent experiment.

## Source map

| File | Responsibility |
|---|---|
| `app.py` | Flask routes, validation, auth and SQLite integration |
| `cipherx/engine.py` | Reusable text and byte ciphers |
| `cipherx/analysis.py` | Statistics, avalanche and benchmarking |
| `cipherx/cryptanalysis.py` | Blinded frequency attack, synthetic evaluator and balanced comparison |
| `cipherx/order_security.py` | Server-side local secrets and keyed record/reference checks |
| `cipherx/reporting.py` | Key-free PDF export |
| `static/lab.js` | Guided replay, accessible percentage meters and comparison views |
| `static/app.js` | Shared application and shop/studio interactions |
| `templates/index.html`, `static/style.css` | Responsive application interface |
| `tests/`, `docs/`, `examples/` | Validation, architecture/viva guide and measured evidence |

## Limits and local operation

Classical encryption is not appropriate protection for real customers. Use fictional data only. No payments are processed. Checkout accepts fictional addresses and fixed test card details only; full card numbers and CVVs are never retained. HMAC authenticates records and keyed references remove the exposed plaintext-hash oracle for **new** orders; HMAC does not make the underlying classical cipher modern encryption. The local secret files must remain private. Theft of the complete local filesystem is outside this demonstration's protection model.

The server binds to loopback with debug off. Passwords are hashed; write requests require CSRF; queries are parameterized; the browser renders untrusted content as text. First-run admin setup assumes control of the computer. There is no production deployment, login-rate limiting, password-reset service or multiuser tenant isolation. The byte container's embedded unprotected SHA-256 remains a reference check, not authenticated encryption.

Still deferred: AI, browser extension, advanced hybrid cracking, AES-GCM comparison, history UI, systematic weakness sweeps, key-change avalanche and pixel correlation. The visualizer currently illustrates the first hybrid round. Benchmark spread/hardware-detail enhancements remain future work. See `docs/PROJECT_GUIDE.md` and `docs/UPGRADE.md`.

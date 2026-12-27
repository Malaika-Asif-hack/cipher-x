# CIPHER-X 3.0 — Secure Digital Commerce & Cryptographic Security Platform

Crypto-agile, tamper-evident secure orders for small online sellers.

COMSATS University Islamabad — Introduction to Cybersecurity (CYC205)

![CIPHER-X security command center](screenshots/portfolio/02_CIPHER-X_Security_Command_Center.png)

> Academic cybersecurity prototype for authorized, local demonstrations. Not intended for real payment processing.

## Run on Windows

Tested with Python 3.14 on 64-bit Windows. From this directory in PowerShell:

```powershell
./Setup-Final.ps1
./Launch-Final.ps1
```

Open **http://localhost:5000/secure** (use the name `localhost`; passkeys do not work on a bare IP address). Under Role accounts initialize owner with a new local password, then create courier/accountant/auditor accounts. No fixed runtime password or private keys are distributed. The server is localhost-only, debug disabled. The original workspace remains at `/`; its storefront also creates modern AES-GCM records.

Setup installs pinned Python dependencies in `.venv`. If local OCR is missing, it downloads the pinned Tesseract runtime and English model, verifies their SHA-256 values, and extracts them with the supplied licensed 7-Zip helper. It does not execute an installer or change a system installation. Internet access is required for first setup; OCR itself runs offline afterwards. You may instead set `CIPHERX_TESSERACT` to an independently installed executable.

## Run on Linux

The application was also launched using Python 3.12 and Chromium on Linux. Install Tesseract OCR with your operating system's package manager, then run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open **http://localhost:5000/secure**. Set `CIPHERX_TESSERACT` if Tesseract is installed in a nonstandard location. The default OCR worker limit is one thread to prevent excessive resource use; it can be overridden with `OMP_THREAD_LIMIT`.

The public repository exposes the system architecture, threat model, demonstration guide and measured evidence from the Reports & downloads screen. Private academic reports appear only if explicitly placed in the local project directory.

## Integrated behavior

- Receipt triage uses SHA-256, 64-bit pHash/Hamming distance, local OCR, amount comparison and reused transaction IDs. Warnings are advisory; duplicates are consistently stored as flagged submissions.
- New orders use separate fresh AES-256-GCM delivery/payment keys and authenticated order/compartment metadata. Receipt bytes and analysis are encrypted. Full card numbers/CVVs are never stored.
- Owner can recover both compartments; courier delivery; accountant payment/receipts; auditor audit history only. Backend checks reject forbidden requests. Manual payment decisions require review acknowledgment.
- Key inventory and owner-only transactional migration use real X25519/ML-KEM-768 library operations. Envelopes, including receipt analysis, migrate while payload ciphertext remains unchanged.
- Chained HMAC audit records and a separately stored authenticated checkpoint support verification and block writes on contradictory history. Isolated AES/audit labs modify synthetic copies only.
- **Passkeys (WebAuthn/FIDO2):** phishing-resistant, username-less sign-in with PIN/biometric verification. Accounts can become passkey-only, so a stolen password alone no longer opens them; owners must hold two passkeys, and the owner can revoke a lost device. Every passkey event is in the audit chain. See `docs/PASSKEYS.md`.
- **Transparency log:** every audit record is also a leaf of an RFC 9162 Merkle tree with Ed25519-signed checkpoints, inclusion proofs and consistency proofs. The auditor's browser verifies them with the public key and exposes a host that rewrites and re-signs history, because the auditor's earlier saved checkpoint no longer fits. See `docs/TRANSPARENCY_LOG.md`.
- **CipherSearch (searchable encryption):** staff can find an encrypted order by exact customer name, phone number, e-mail address, order ID or wallet transaction ID without decrypting the database. Each searchable value also gets an HMAC-SHA256 blind-index token (HKDF-derived per-field keys from a separate, versioned `search-keys.json`); a search looks the token up, checks the role, then decrypts only the matching record with the existing AES-256-GCM code. The index table holds tokens and random handles, never a name, phone number or order ID; audit entries never hold a term or a token. Owner tools index existing orders and rotate the key (full re-index, old key destroyed). The panel is at the top of the Secure order vault. See `docs/CIPHERSEARCH.md`.
- **Feature atlas (frontend only):** the "Distinctive features — where to find them" panel on the classical page is now a grid of 15 animated cards, one for every feature of CIPHER-X 3.0 (9 in the secure workspace, 6 in the classical lab). Each card has its own small drawing, says where the feature lives and opens it; chips filter by workspace. Drawings run only while on screen and stop for users who prefer reduced motion. Files: `static/feature-atlas.css`, `static/feature-atlas.js`, the panel in `templates/index.html`.
- **Security Command Center and emerald theme (frontend only):** the Overview page shows a live protection score, a five-axis coverage radar, audit activity, key-suite mix, the newest hash-chain records, security alerts and sign-in activity. Every number is read from existing endpoints for the signed-in role; owner-only data shows `n/a` to other roles, and nothing is simulated. A dark-emerald design system (CSS tokens, motion with a reduced-motion fallback, self-hosted Inter) now covers every page, including the classical workspace. See `docs/UI_THEME.md`.
- **Animated hero banner (classical page `/`):** replaces the old text block (big heading, copy and two buttons) and fills the top of the page across its whole width: a dotted world map with travelling packets between nodes, a phone with a drawing line chart, a laptop → encrypted message → server flow and a letter-frequency chart that flattens after encryption. The page keeps its heading for screen readers (visually hidden). On phones the banner shows its middle part at a readable size. Pure decoration (no live data), CSS-only animation, a still picture for reduced-motion users. See `docs/UI_THEME.md`.
- **Overview strip on the classical page:** the three midterm boxes (cipher modes, SHA-256, "measured") now read as the six things CIPHER-X 3.0 is built from: AES-256-GCM, X25519 + ML-KEM-768 key envelopes, passkeys, the HMAC audit chain, the Merkle/Ed25519 transparency log and FraudShield receipt checks, with a link to the secure workspace. `tests/test_overview_strip.py` ties every claim to the source file that implements it.
- Original classical encryption/decryption, file and image recovery, original products, legacy recovery and supported benchmark workflows remain available. See `docs/BASELINE_AND_REGRESSION.md` for the explicit legacy test configuration.

For Ali's Rs. 7,700 walkthrough add one notebook and one headphones item. Use the four `source-00-*` fictional receipt images described in `docs/DEMONSTRATION_GUIDE.md`.

## Verified evidence

- Supported automated selection: **86 passed; 11 deselected**. Exact latest time is in `results/final-tests.txt` and JUnit XML.
- Receipt dataset: 200 images, 40 source groups; 12 groups tune the threshold and 28 groups supply 140 held-out queries. SHA-256 recall: 25%. pHash recall: 100%, with **53.6% false-positive rate** on similar independent templates. Both OCR fields were correct on 140/140 held-out synthetic English images.
- Transactional SQLite migration: 1,000 orders / 4,000 envelopes; about 4.22 seconds in the saved run. Recovery verified for all 1,000; payload ciphertext unchanged.
- Audit trials: 100 and 1,000 events; modification, deletion, reordering and checkpoint-contradicting truncation detected in the exercised cases.
- Passkeys: 39 additional automated tests (software authenticator, mutation-checked) and 16 real-Chrome checks with a virtual authenticator, `scripts/passkey_browser_validation.py`; the full suite passes together. Verified without a physical security key.
- Transparency log: 30 additional automated tests (published Merkle vectors, exhaustive proofs for tree sizes 1–40, host-compromise and rollback attacks, Node cross-check of the browser verifier; 26 of 27 mutations caught, the survivor is an equivalent mutant) and 20 real-Chrome checks, `scripts/transparency_browser_validation.py`. Full suite: 166 passed. The saved-checkpoint defence needs the auditor to have saved a checkpoint earlier; the log key is host-held.
- CipherSearch: 53 additional automated tests (token construction checked against an independent HMAC-SHA256/HKDF implementation, a plaintext scan of the blind-index table and the SQLite file, only the matching record decrypted, role matrix for every field, audit trail free of terms and tokens, tampered index and ciphertext, migration, key rotation, crash recovery, missing and corrupt key file), 24 of 24 deliberate faults caught by `scripts/cipher_search_mutation_check.py`, 57 real-Chrome checks, `scripts/cipher_search_browser_validation.py`, and a real-search walkthrough, `scripts/cipher_search_demo.py` (output saved in `docs/cipher-search-demo-output.txt`).
- Feature atlas: 15 additional automated tests (every card links to a page that exists, every claim is tied to the code that implements it, no inline style or script, motion optional), 10 of 10 deliberate faults caught by `scripts/feature_atlas_mutation_check.py`, and 50 real-Chrome checks in `scripts/feature_atlas_browser_validation.py` (animations run only on screen, filters, all 15 links, keyboard, contrast, tablet and phone, reduced motion).
- Hero banner: 9 additional automated tests (the pieces fit the picture and do not overlap, the arrows connect laptop, message and server, arcs end on nodes, one packet per arc, chart numbers are the English letter frequencies, only transform/opacity/dash-offset are animated, reduced-motion block, same-site assets only) and 35 real-Chrome checks, `scripts/hero_browser_validation.py`.
- Command Center and theme: 12 additional automated tests (every previous element id kept, no inline script/style, CSP unchanged, no audit write while polling, role-by-role endpoint access, generated classical theme up to date), 54 Node checks of the score/alert logic (15 of 15 deliberate faults caught) and 46 real-Chrome checks, `scripts/dashboard_browser_validation.py`: numbers equal the API, a key migration raises the score by its 20-point weight, a tampered audit record turns the dashboard red, phone/tablet layouts, reduced motion, WCAG AA text contrast on all 18 pages. Full suite: 190 passed.
- Real Chromium desktop/mobile validation, actual screenshots, five-algorithm timing CSV/JSON and charts are included. No results are invented or presented as production accuracy.

## Portfolio validation (27 December 2026)

The supported selection returned 244 passing tests and two initial failures; both failed cases passed their focused reruns after restoring the source packaging utility and limiting OCR worker threads. Twelve tests were deselected by the documented supported selection. The entire selection was not rerun after those focused corrections.

Three completed browser suites passed **138/138 checks** (landing page 35, command center 46, CipherSearch 57). A separate live workflow on six synthetic orders verified encrypted order search, receipt triage, signed audit checkpoints and migration of 30 key envelopes. See [validation evidence](results/portfolio-validation.json) and [live screenshots](screenshots/portfolio/). The broader browser workflow was not rerun in full after the OCR environment fix.

## Reproduce checks

```powershell
./.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
./scripts/run_supported_tests.ps1
./scripts/run_evaluations.ps1
./.venv/Scripts/python.exe -m playwright install chromium
./.venv/Scripts/python.exe scripts/browser_validation.py
./.venv/Scripts/python.exe scripts/passkey_browser_validation.py
./.venv/Scripts/python.exe scripts/transparency_browser_validation.py
./.venv/Scripts/python.exe scripts/dashboard_browser_validation.py
./.venv/Scripts/python.exe scripts/hero_browser_validation.py
./.venv/Scripts/python.exe scripts/feature_atlas_browser_validation.py
./.venv/Scripts/python.exe scripts/feature_atlas_mutation_check.py
./.venv/Scripts/python.exe scripts/cipher_search_browser_validation.py
./.venv/Scripts/python.exe scripts/cipher_search_demo.py
./.venv/Scripts/python.exe scripts/cipher_search_mutation_check.py
```

Browser validation uses a disposable fictional database and random credentials. It validates report downloads, so retain the generated deliverables before running it. `scripts/initialize_database.py` performs additive initialization without resetting data. The receipt generator/evaluator is `scripts/evaluate_receipts.py`; `evaluate_database.py` generates/migrates 1,000 synthetic orders in a disposable SQLite database.


## Deliverables

- `docs/ARCHITECTURE.md`, `SECURITY_AND_THREAT_MODEL.md`, baseline inventory and route inventory.
- `datasets/receipts/manifest.json` and 200 fictional images.
- `results/` measured CSV/JSON/XML and chart PNGs; `screenshots/` actual browser captures.
- `requirements.txt`, `requirements-dev.txt`, environmental lock, setup/launch and reproducibility scripts.

## Limits and scope

This is a local educational prototype, not a production payment platform. The host holds all role keys; passkeys protect sign-in, not those keys. Passkeys work on `http://localhost:5000` only until a domain, HTTPS and the `CIPHERX_PASSKEY_*` settings are configured. Users within each role share a recipient identity; courier assignment, per-person revocation and hardware key custody are not implemented. CipherSearch supports exact matches only, and its blind index reveals which records share a value; someone who steals both the database and `search-keys.json` can test guesses for low-entropy values such as phone numbers. Payload and wrapped-key fields are logically separate JSON, not physically separate stores. The real-primitive hybrid composition is application-specific and not independently reviewed or standardized.

Static-key HMAC logs are tamper-evident, not forward-secure. The checkpoint protects against contradictory database history relative to the preserved file, not a host attacker who controls keys and both stores; a crash may leave an older anchored prefix. HTTP localhost cookies omit Secure transport; an HTTPS deployment must enable Secure cookies. The implementation targets one local process, not distributed hosting.

OCR is tested on fictional English images only and confidence is heuristic. pHash false alarms on similar layouts are substantial. Receipt warnings never establish payment settlement or detect every edit. No provider is contacted and no real payment is processed.

Existing supplied attack/key-recovery modules were preserved unchanged but not enhanced or executed. Eleven attack-related/attack-dependent tests and frequency-attack screenshots are excluded from validated scope. Historical midterm documents and `docs/MIDTERM_README.md` are retained as historical material; this README and the final report describe the current build.

This public repository contains the application, synthetic demo data, technical documentation and saved evaluations. Private academic submission documents and document-generation helpers are not included. Live databases, private keys, session secrets, caches, virtual environments, and downloaded OCR runtimes are excluded.

# CIPHER-X v2 / Project proposal, architecture and delivery guide

## Proposal and problem statement

Classical cipher assignments often demonstrate transformations without connecting them to an application or testing their limitations. CIPHER-X integrates Vigenère followed by Columnar Transposition into a fictional shopping workflow and exposes the resulting data to measurable statistical and bounded attack experiments. It demonstrates reversible substitution/permutation, software integration, reproducibility and honest security evaluation.

The local educational system is intended for a student developer, evaluator and fictional customer. It is not a payment platform or a production security service.

## Objectives

1. Implement and reverse the teacher's required Vigenère → Columnar pipeline.
2. Recover uploaded UTF-8 files exactly, including whitespace and Unicode.
3. Integrate encryption before storing synthetic order content in SQLite.
4. Provide an authenticated administrator workflow to recover records.
5. Compare plaintext, intermediate and final ASCII-letter statistics correctly.
6. Evaluate a limited ciphertext-only guesser using the three agreed metrics.
7. Measure algorithm-only and file-processing costs separately.
8. Export reproducible evidence without retaining secret keys in reports.

## Final scope and requirement traceability

| Category | Requirement | Implementation / demonstration |
|---|---|---|
| Mandatory R1–R3 | Vigenère, columnar, hybrid and inverse | `engine.py`; Encryption studio; independent vectors and round-trip tests |
| Mandatory R4 | Graphical file input/output | UTF-8 file controls; encrypt/decrypt download; `/api/file` |
| Mandatory R5 | Ciphertext statistics | A–Z chart, entropy, coincidence, repeated trigrams, lag evidence |
| Mandatory R6 | Simple frequency-analysis investigation | Real known-length Vigenère frequency attack, invariant visualization and ambiguity-aware bounded comparison |
| Mandatory R7 | Time analysis | Per-operation timings, separate read/decode/encode, repeated 1 KB–1 MB suite |
| Application R8 | Real workflow | Catalog → cart → synthetic checkout → ciphertext storage → admin recovery |
| Confirmed add-on | Double hybrid | Two independent key pairs; inverse order tested |
| Confirmed add-on | Three attack metrics | Success rate, mean attack time, positional recovery accuracy |
| Confirmed add-on | Integrity and visualizer | SHA-256 references; first-round matrix and column readout |
| Confirmed add-on | Reports/comparison | Four-mode benchmark, CSV, PDF with measured findings |
| Optional delivered | Byte/image lab, avalanche, forensics | Separate byte container and preview, one-letter bit change, trigrams/lags |
| Optional deferred | More research | Automated key/length sweeps, history, key-change avalanche, pixel correlation |
| Deferred | Extension, AI, advanced cracking, AES | Excluded from this release |

## Architecture

```mermaid
flowchart TD
    UI[Browser interface] --> Portal[Flask shopping workflow]
    UI --> Lab[Research routes]
    Portal --> Engine[Reusable Python cipher engine]
    Engine --> DB[(SQLite ciphertext records)]
    Admin[Authenticated admin] --> Retrieval[Retrieve and decrypt]
    DB --> Retrieval
    Retrieval --> Engine
    Engine --> Analysis[Statistics and controlled experiments]
    Lab --> Engine
    Lab --> Analysis
    Analysis --> PDF[PDF and CSV evidence]
```

The engine does not depend on Flask, SQLite or the browser. HTTP routes orchestrate the application. The analyst view is a dashboard rather than a separate login role. Statistical analysis can run directly on original/intermediate/ciphertext; it is not dependent on prior decryption.

### Encryption and recovery

| Mode | Encrypt | Decrypt |
|---|---|---|
| Vigenère | V1 | inverse V1 |
| Columnar | C1 | inverse C1 |
| Hybrid | V1 → C1 | inverse C1 → inverse V1 |
| Double hybrid | V1 → C1 → V2 → C2 | inverse C2 → inverse V2 → inverse C1 → inverse V1 |

### Database

`settings(name PRIMARY KEY, value)` stores the admin password hash and shop mode. Orders store id, UTC timestamp, mode, ciphertext, fictional total, record MAC and a keyed plaintext reference. New rows have no unkeyed plaintext SHA-256. Cipher keys and the MAC secret are stored outside SQLite in a local instance file. The MAC binds the id, timestamp, mode, total and ciphertext. A separate purpose-specific keyed tag checks recovered content. Legacy SHA-256 rows remain explicitly labeled and are restricted by a local migration allowlist. JSON punctuation and digits can still leak through the classical cipher; HMAC does not fix classical confidentiality.

### Administrator flow

First local visit → create password → password hash saved → session authorizes vault access → retrieve record → authenticate stored record → reverse pipeline using server-managed keys → compare keyed content reference → show recovered JSON. Legacy orders require the original studio keys and carry no record-authentication claim.

## Beginner development roadmap

The supplied code already implements these milestones. Use them as a learning sequence rather than attempting every module at once.

| Milestone | Read / run | Acceptance condition |
|---|---|---|
| 1. Cipher basics | `engine.py`: Vigenère | ATTACKATDAWN + LEMON gives LXFOPVEFRNHR |
| 2. Permutation | `columnar` | Known vector, ragged rows and repeated-key round trips pass |
| 3. Integration | `transform`, `Keys` | All four modes recover punctuation, Unicode and empty input |
| 4. Scientific analysis | `analysis.py` | Hybrid/Vigenère letter histograms match exactly |
| 5. Application | `app.py`, storefront | Checkout produces ciphertext; vault recovery needs auth and keys |
| 6. Experiments | Run attacks and benchmarks | All metrics measured, with budget, seed and limitations recorded |
| 7. Evidence | `run_experiments.py` | CSV/JSON/PDF generated with machine metadata |
| 8. Polish | Browser UI and tests | Responsive views, actionable errors, all tests pass |

## Functional requirements

- Four reversible text modes, two independently supplied key pairs for double mode.
- UTF-8 input, downloadable output and exact byte recovery for supported text.
- Synthetic catalog, cart with quantities, server-side price calculation and order confirmation.
- Local admin password creation, sign-in/sign-out and protected record retrieval.
- Explicit rejection of invalid keys, wrong decryption keys against a reference, unsupported text encoding and oversized files.
- Statistics and visualizer preview capped to avoid a huge matrix view.
- Guided known-length Vigenère frequency attack; bounded comparison budget of 1–36; balanced evaluation of every key configuration against 12 distinct English passages; explicit inconclusive results.
- Quick/full benchmarks and CSV; PDF with measured results and limitations.
- Separate optional binary container workflow and labeled ciphertext preview.

## Nonfunctional requirements

- Python 3.11+, one Flask process, SQLite, local browser; no frontend build tool.
- Reusable core, readable modules, deterministic correctness and attack-case generation.
- Algorithm timings use `perf_counter`; include means and medians for repeated runs.
- Reports and database rows exclude secret keys; shop secrets live in a private local instance file. Source text is not exported to PDF.
- Password hashing, session access checks, parameterized SQL, CSRF and safe output rendering.
- Works locally with no internet after package installation. Browser supports modern JavaScript.
- The system offers educational reliability, not production confidentiality or high availability.

## Testing methodology

Independent known-answer vectors prevent an encrypt/decrypt pair from sharing the same undetected mistake. Parametrized round-trip tests cover modes, lengths, mixed case, whitespace, empty strings and Unicode. Randomized ragged-column tests use a fixed seed and duplicate key letters. Statistical tests assert the invariants rather than assuming improvement. Flask integration tests exercise authentication, CSRF, full order recovery, bad keys, cart rejection, UTF-8 bytes, byte containers, analysis, PDF generation and timing endpoints. A headless browser smoke test during release additionally exercised navigation, encryption/decryption, storefront-to-vault recovery, attacks, quick benchmarks and a narrow viewport.

The included automated tests verify mechanics; they do not prove cryptographic security. Timings are observations with runtime noise. The 12-passage English comparison corpus is intentionally small and is not representative of arbitrary languages or messages. The guided presets overlap parts of that educational corpus and are not an independent validation dataset.

## Results and interpretation

Use the **actual included** CSV/JSON in `examples/results/`. Read `environment.json` to identify the measurement environment. Re-run on your own machine before putting numbers in a final presentation. Preserve method, seed, guess budget, sample sizes and repeats with the results.

Expected mathematical finding: Vigenère stage and its hybrid final ciphertext have equal single-letter frequencies, entropy and coincidence. This is an invariant, not a favorable experimental surprise. Pattern order changes, but that alone does not establish greater security. A letter-frequency ranker cannot choose reliably among transposition permutations with the same count distribution. Double hybrid has a larger candidate domain in this experiment and may consume more processing time; neither fact proves modern security.

## Viva preparation

**Why this scenario?** It demonstrates encryption as part of application data storage and authorized retrieval, rather than only a standalone calculator.

**Why substitute before transposing?** It is the required order: Vigenère changes letters, columnar rearranges the resulting characters.

**How do you handle duplicate transposition-key letters?** Sort by uppercase key character and then original position. For BALLOON, repeated letters keep their left-to-right relative ordering.

**How do ragged rows decrypt?** For n characters and k columns, each column gets floor(n/k) characters plus one for its original index below n mod k. Assign ciphertext slices in sorted column order, then read rows.

**Does transposition improve entropy?** Not single-character Shannon entropy. Its character multiset is unchanged. N-gram arrangement may differ.

**Is double hybrid twice as secure?** No. More transformations or guesses in a tiny experiment do not imply a modern security guarantee.

**What are the two attacks?** The guided activity groups ciphertext letters by a supplied key length, tests 26 shifts per group with chi-square and assembles a candidate Vigenère key. Separately, the mode comparison enumerates a published tiny key domain and ranks by chi-square, abstaining if equal scores produce different plaintexts. Neither receives ground-truth plaintext or the actual key.

**How is success measured?** Exact string equality across cases. Accuracy is positional matching characters divided by original length. The guided view additionally reports ASCII-letter-only accuracy. In the balanced comparison, an inconclusive attempt counts as zero recovery; ambiguity is reported separately. Timing covers the attacker call, excluding encryption, answer evaluation and the teaching replay.

**What do the checks prove?** Comparing a recovered file against a trusted original verifies exact bytes. New order MACs authenticate the stored record with a secret outside SQLite, and keyed references verify recovered content without exposing an unkeyed plaintext-hash oracle. Legacy orders and byte containers still have unprotected reference hashes. HMAC is not encryption.

**Can this secure real orders?** No. The shopping records are fictional. Real services require authenticated modern cryptography, key management, HTTPS and deployment controls.

**What distinguishes the byte variant?** It shifts every byte modulo 256, then transposes bytes. Standard text Vigenère shifts ASCII letters modulo 26 only. Encrypted PNG/JPG bytes cease to be a valid image, so the preview is generated separately.

**Why are benchmark numbers different next time?** Scheduling, hardware, Python/runtime version and system load. Repeated measurements and environment metadata make that variation visible.

## Five-minute demo script

- 0:00–0:40: State the teacher's requirement and show the hybrid pipeline.
- 0:40–1:40: Add a product and place an encrypted synthetic order.
- 1:40–2:20: Sign into vault, authenticate and recover a new order; explain that local shop secrets are outside the database.
- 2:20–3:20: Analyze sample text; explain equal Vigenère/hybrid single-letter statistics and show matrix.
- 3:20–4:10: Show the guided frequency attack and recovery meters; explain the known-key-length assumption and a partial-recovery example. Use the comparison tab to show ambiguity.
- 4:10–5:00: Show benchmark CSV and PDF, summarize actual limitations and optional extensions.

## Academic submission checklist

Fill in your own name, student ID, course, teacher and submission date. This package contains a technical proposal/guide and experiment evidence; adapt it to your university's report template. Review code until you can explain it. Capture screenshots on your own installation if required. Do not claim the deferred features. Do not claim an external approval, public deployment or GitHub publication; none was performed by this project build.


## v2 interface and evaluation notes

The main security-lab view has three tabs: Learn step by step, What patterns survive, and Compare modes. Circular percentage meters describe recovered characters/letters or fully recovered cases; search coverage has a separate linear meter. Execution time uses milliseconds. There is no security-strength percentage. The replay is explicitly labeled as post-computation teaching and has next/previous/auto controls.

The bounded comparison no longer uses random key draws or first-candidate tie-break success. It evaluates 12 distinct fixed passages against every domain key: 36, 24, 72 and 432 cases. Equivalent key configurations are disclosed; coverage is a configuration count, not an effective-security estimate. Tied different plaintexts cause abstention. These fixed-corpus observations are not population statistics, so no population confidence interval is implied.

`cipherx/cryptanalysis.py` separates blinded attacker logic from the synthetic evaluator. `cipherx/order_security.py` holds local secret/MAC operations. `static/lab.js` implements the guided view and accessible meters. Runtime dependencies and development tools are split into separate requirements files. See README for the authoritative v2 workflow and UPGRADE.md for database migration.

# CIPHER-X 3.0 — supported-scope release status

The requested defensive deliverables are implemented, evaluated and packaged. Original inputs remain unchanged. See the final report's acceptance checklist for the evidence and explicit scope boundary.

| Item | Verified evidence |
|---|---|
| Existing and modern storefront integration | Both submit new AES-GCM records; default `/api/orders` also uses modern storage |
| Independent delivery/payment encryption | Functional and tamper tests; no sensitive plaintext in modern SQLite rows |
| Role permissions and envelopes | Owner/courier/accountant/auditor UI and direct forbidden requests; genuine library X25519/ML-KEM |
| Receipt OCR | Project-local Tesseract 5.5.3; English model; functional amount/ID extraction |
| Receipt evaluation | 200 fictional images; 40 source groups; source-separated tuning/evaluation; CSV/JSON/charts |
| Database migration | 1,000 synthetic SQLite orders / 4,000 envelopes; 4.225 s saved measurement; unchanged payloads and successful recovery |
| Receipt-analysis migration and rollback | Automated transactional tests; analysis ciphertext unchanged |
| Audit integrity/checkpoints | Independent checkpoint file; 100/1,000-event experiments and database-rollback write-freeze test |
| Desktop and mobile | 13 actual Chromium checks; zero script errors; no horizontal overflow on checked 390px layouts |
| Screenshots | 38 actual running-application captures; no generated mockups or automation overlays |
| Supported tests | 86 passed; 11 explicitly deselected; latest exact duration in `results/final-tests.txt` |
| Passkey (WebAuthn/FIDO2) sign-in | Server-verified registration and username-less sign-in; passkey-only accounts refuse a correct password; owner two-passkey rule and revoke; audit entries; 39 tests (mutation-checked) and 16 real-Chrome checks with a virtual authenticator, strict CSP left on |
| Transparency log (RFC 9162 Merkle tree) | Ed25519-signed checkpoints, inclusion and consistency proofs verified in the auditor's browser and by an independent script; host-compromise rewrite and rollback detected against a saved checkpoint; 30 tests (published vectors, exhaustive proofs, mutation-checked) and 20 real-Chrome checks |
| Security Command Center and emerald theme | Frontend only: live score, radar, activity, key suites, hash-chain view, alerts and sign-in table from existing endpoints, role-aware (`n/a` where a role may not read); animations with reduced-motion fallback; all 11 secure pages and 7 classical pages themed; 12 tests, 54 Node logic checks (15/15 mutants caught), 46 real-Chrome checks, WCAG AA contrast verified; full suite 190 passed; animated full-width hero banner on the classical page replacing the old text block (decorative, CSS-only, still for reduced motion) and an Overview strip that lists what 3.0 is built from, each claim tied to its source file: 12 tests, 35 real-Chrome checks |
| Report and viva | Word documents and native-Word PDF exports; live walkthrough on pages 4–9, updated TOC, page numbers, figures and actual results |
| Setup/reproducibility | Pinned requirements; isolated virtual environment; verified project-local OCR extraction; evaluation and database scripts |
| Submission | Sanitized ZIP, file manifest, archive integrity and extracted-copy smoke verification |

## Material limitations

- pHash achieved 100% recall but **53.6% false-positive rate** on the 28 independent held-out similar-template receipts. It is advisory, not proof of fraud or genuine payment.
- OCR field accuracy was 140/140 on synthetic English images; no broad real-world or Urdu OCR accuracy is claimed.
- The host holds role keys; role members share one identity per role. There is no per-courier assignment, per-person revocation or hardware keystore.
- Payload and envelopes are separate fields inside JSON, not physically separate stores. The real-primitive hybrid composition is application-specific and not independently reviewed or standardized.
- Audit logging is static-key tamper evidence, not forward-secure logging. A full host compromise can replace keys and both history stores. The separate file anchors its preserved prefix; a crash can leave a newer tail unanchored.
- Passkeys protect sign-in only; the host still holds all role keys. Checked with software and Chrome virtual authenticators, not a physical key. `localhost`/HTTP profile; a deployment needs a domain, HTTPS, `Secure` cookies and `CIPHERX_PASSKEY_*` settings. An owner who loses every passkey while passkey-only is on needs host access to recover.
- Transparency log: the Ed25519 log key is host-held, so a compromised host can sign a rewritten log; detection relies on a checkpoint the auditor saved earlier (no independent witnesses are deployed). Verified in Chrome 159 and Node 22 only.
- Command Center: the protection score measures how much of this application's own protection is switched on (audit chain, checkpoint, signed log head, hybrid key share, passkey coverage); it is not a vulnerability assessment or risk rating. The audit trail records neither IP address nor device, so there is no map or location history. It refreshes every 20 seconds while the Overview is open. Ed25519 checks in the browser verified in Chrome 159 only.
- Single-process localhost prototype, manual payment review, no real provider integration, no production certification. HTTPS deployment needs Secure cookies and further operational controls.
- Supplied attack/key-recovery code was preserved unchanged, not enhanced or validated. Eleven dependent tests and frequency-attack screenshots are outside supported scope.

The archive intentionally excludes runtime private keys, session secrets, databases, virtual environments, caches, downloaded OCR runtimes/installers and page-review intermediates. First setup downloads verified OCR components; subsequent OCR is local/offline.

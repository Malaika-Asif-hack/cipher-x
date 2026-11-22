# CIPHER-X v2 / Release validation

Validated in the build environment on 24 October 2026.

- **64 pytest tests passed.** Independent cipher vectors, randomized ragged/duplicate-key round trips, Unicode/BOM/CRLF/NUL, file and byte operations, auth/CSRF, statistics, analysis/report routes and benchmarks remain covered.
- New regressions cover mode-specific keys/stages, malformed JSON structures, missing report mode, a real key-recovery example and a partial-recovery example, explicit ambiguity abstention, balanced comparison counts, server-owned shop keys, removal of exposed plaintext SHA-256 for new orders, MAC tampering/downgrade rejection, file-reference mismatches and legacy database migration.
- A headless Chromium browser ran the actual scripts and server. Guided default recovery was 100%; Delivery/120 characters was 79.2% character recovery (75.5% letters), consistent with the evaluator.
- Browser checks passed for key-candidate replay, percentage meter values, frequency-preservation activity, four comparison cards, hidden unused key fields, stale-result detection, PDF download and authenticated new order recovery.
- No uncaught JavaScript exceptions or HTTP 500 responses were observed in the browser walkthrough.
- Desktop (1440px) and mobile (390px) views were visually inspected. The narrow layout had no horizontal page overflow.
- Teaching replay is labeled as replay; execution timing is measured separately. Meters have accessible numeric values, descriptions and labels; comparison details and frequency counts have table alternatives.
- `examples/results/` contains actual measurements and regenerated balanced comparison evidence; these are machine-specific observations.

Browser screenshots were used for internal visual QA, not packaged as user deliverables. Node/Playwright is not a runtime dependency.

Known scope limits remain: classical confidentiality, local-only development server, no login throttling, legacy unauthenticated records, byte-container hash unauthenticated, small fixed English evaluation corpus, no production key-management service, no advanced hybrid cracker, AI, browser extension or AES-GCM reference mode. Test success does not prove cryptographic security.

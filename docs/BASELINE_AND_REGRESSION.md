# Baseline and regression evidence

The original inputs are `LABMID-CIPHER-X (1).zip` and `CIPHER-X_End-Semester_Project_Report.docx` in the parent workspace. Their SHA-256 values are recorded in `results/environment.json`. They were not overwritten. The original ZIP contains live instance material; extraction deliberately omitted it, cached bytecode and old example experiment outputs.

Before modifying application behavior, 64 supported original tests passed in 8.07 seconds. Eleven tests were deselected: attack/frequency tests and report tests that invoke those operations. This is a selected baseline, not a complete baseline pass.

Feature inventory: four classical modes and recovery; staged text transformation/statistics; UTF-8 text-file recovery and SHA checks; modulo-256 image containers, previews and filename recovery; original product catalog/cart/server pricing; COD/test-card/wallet validation; encrypted receipt recovery; legacy HMAC records, administrator password hashing and CSRF; benchmark CSV/report infrastructure. Existing attack modules remain unchanged and outside supported validation. Actual routes are listed in `route-inventory.json`.

Compatibility change: the original test client's configuration now explicitly sets `LEGACY_EDUCATIONAL_CHECKOUT=True`. The original legacy assertions stay intact and continue checking legacy behavior. New tests verify that ordinary `/api/orders` and `/api/v3/orders` creation use AES-GCM. This prevents production/default downgrade while retaining the regression workflow.

Final selection includes original supported tests and the new envelope, API and defensive-workflow tests. The exact command, pass count and time are in `results/final-tests.txt`; JUnit details are in `results/final-tests.xml`. Browser validation and screenshots use a temporary fictional database with randomly generated credentials, which is discarded after testing.

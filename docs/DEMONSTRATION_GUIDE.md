# Reproducible 5–10 minute demonstration

1. Run `Setup-Final.ps1`, then `Launch-Final.ps1`; open `http://localhost:5000/secure`.
2. Under Role accounts, initialize owner with a new local password. Create courier, accountant and auditor accounts using your own demonstration passwords.
3. In the storefront add one research notebook and one headphones item. Cart total is Rs. 7,700. Choose wallet payment and upload `datasets/receipts/source-00-independent.png`. Its transaction ID is `DEMO000000`.
4. Submit more fictional orders using `source-00-exact.png`, `source-00-resized.png` and `source-00-modified_amount.png`. FraudShield displays exact, visual, amount and repeated-ID warnings. State that warnings are not proof of settlement and pHash has high false alarms on similar templates.
5. Owner opens both vault compartments. Accountant opens payment, reviews the recovered image and explicitly acknowledges the merchant-record check before approving/rejecting. Courier opens only delivery. The Verify role access boundary button sends an actual forbidden request for a non-owner role.
6. Owner refreshes key inventory and presses Migrate Cryptographic Keys. Read the measured duration, envelope count and payload-preserved result. Verify recovery afterwards.
7. Verify the audit chain and separate checkpoint. Use the isolated synthetic modification/deletion/reordering/truncation demo; do not edit operational history.
8. In AES-GCM lab recover a fictional message, then modify the tag in the isolated test copy. Authentication fails.
9. Open Reports & downloads. Show measured CSV/JSON results and discuss the receipt false-positive rate, host trust, shared role identities and application-specific hybrid composition.

For a repeatable automated capture, install development requirements and Chromium, then run `scripts/browser_validation.py`. It creates/discards a separate database and refreshes the screenshot directory. The Word viva guide includes likely questions and easy answers.

## Command Center demonstration (about 1 minute)

1. Signed out, open `http://localhost:5000/secure`: the dashboard is locked and shows no numbers. Sign in as the owner and return to **Overview**.
2. Point at the score ring and the radar: five real checks (audit chain, checkpoint, signed log head, hybrid key share, passkey coverage). The next-step list under the ring says what would raise the score; its Open buttons jump to the page that fixes it.
3. Open **Key management**, press Migrate, come back: the hybrid share becomes 100 % and the score rises by 20.
4. Sign in as the auditor: owner-only tiles show a dash instead of a number, and the note says the score is based on 3 of 5 checks. A courier sees no telemetry at all.
5. Optional: change one audit record in the database and press Refresh: the ring turns red and says INTEGRITY FAILURE.

Automated version: `python scripts/dashboard_browser_validation.py`.

## Transparency-log demonstration (about 2 minutes)

1. Sign in as the owner or auditor and open **Audit trail**. In **Transparency log**, press **Get signed checkpoint**: the browser verifies the Ed25519 signature.
2. Press **Save as my witness**. This is the auditor's own copy; the server cannot change it.
3. Create a user or two, then press **Verify nothing was rewritten**: a consistency proof shows the log only grew.
4. Enter an event number and press **Verify one event**: five checks pass, including the Merkle inclusion proof.
5. In **Host-compromise demonstration** choose *Rewrite history and re-sign* and run it. The HMAC check and the signature check pass; only the append-only check fails. This is the point: a host that holds every key cannot hide the rewrite from an auditor who kept a checkpoint.
6. State the limits: the log key is host-held; detection needs a saved checkpoint; independent witnesses are future work.

Automated version: `python scripts/transparency_browser_validation.py` (also plays the attacker against the real database and shows the browser rejecting a lying server).

## Passkey demonstration (about 2 minutes)

Open `http://localhost:5000/secure` (not 127.0.0.1).

1. Sign in as the courier with the password. In **Passkeys**, confirm the password and press **Add a passkey on this device**; approve with Windows Hello, a phone or a security key.
2. Sign out and press **Sign in with a passkey**. No username or password is typed.
3. Press **Require a passkey for my account**, sign out, and try the courier password: it is refused although it is correct. This is the phishing defence.
4. As the owner, add two passkeys, enable passkey-only, and show **Team passkeys → Revoke all** as the lost-phone recovery. Open the audit trail to show the passkey events.
5. State the limits: passkeys protect sign-in, not the host-held role keys; verified with virtual authenticators; localhost profile.

Automated version: `python scripts/passkey_browser_validation.py`.

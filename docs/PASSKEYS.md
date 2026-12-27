# Passkeys (WebAuthn / FIDO2) — phishing-resistant sign-in

## The problem this closes

CIPHER-X encrypts each order with AES-256-GCM and splits access by role: the courier can open delivery data, the accountant payment data, the owner both, the auditor neither. All of that sits behind one door: the **sign-in**. A password can be phished, reused or guessed. If an attacker obtains the accountant's password, the server will happily decrypt every payment compartment for them, and no amount of strong encryption at rest changes that.

Passkeys replace "something you can type" with a key pair held by the user's device:

| | Password | Passkey |
|---|---|---|
| What the server stores | a salted hash of a secret the user knows | the **public** key only |
| What a database leak gives an attacker | hashes to crack offline | nothing that can sign in |
| Fake login page | captures a working password | the browser signs only for the real site name, so the capture is useless |
| Reuse across sites | common | impossible, every site gets its own key pair |
| Proof of the person | none | PIN, fingerprint or face on the device (user verification) |

## What was added

| Piece | File |
|---|---|
| Server logic, tables, routes | `cipherx/passkeys.py` (installed from `cipherx/secure_app.py`) |
| Browser side (`navigator.credentials`) | `static/passkeys.js` |
| UI (sign-in button, Passkeys panel, owner team table) | `templates/final.html`, `static/final.css` |
| Tests | `tests/test_passkeys.py` (39), `scripts/passkey_browser_validation.py` (16 real-Chrome checks) |
| Dependency | `webauthn==3.1.0` (py_webauthn) |

Design decisions, each with its reason:

1. **Discoverable credentials, user verification required.** Sign-in needs no username, so the login page cannot be used to find out which accounts exist, and every sign-in proves the person (PIN / biometric), not just possession of the device.
2. **Server-side, single-use, five-minute challenges.** Sessions are client-side cookies, so removing a challenge from the cookie would not stop a replay of an old cookie. The challenge row is deleted from the database the moment it is consumed.
3. **Relying party fixed by configuration**, never taken from the request's `Host` header. Defaults: `rp_id = localhost`, origin `http://localhost:5000`.
4. **Re-enter the current password to add, remove or change passkeys**, with its own five-attempt lock-out. A hijacked session cannot quietly plant a permanent credential.
5. **Passkey-only accounts.** Once an account turns this on, the *correct password alone is refused* (HTTP 403, logged). This is what removes the phishing fallback; without it, a passkey would only be an optional extra.
6. **Lock-out protection.** An owner needs two passkeys before switching passwords off, and cannot drop below two while it is on. Other roles need one.
7. **Lost phone recovery.** The owner can revoke all passkeys of another account, which also clears its passkey-only flag so the person can sign in by password and enrol a new device.
8. **Sign counter check** detects a cloned authenticator; a counter that does not increase is refused.
9. **Everything is in the tamper-evident audit chain:** `passkey registered`, `passkey sign-in`, `passkey sign-in failed` (denied), `passkey removed`, `passkey-only sign-in enabled/disabled`, `passkeys revoked`, `password login refused: passkey required`. Only a 16-character prefix of a credential ID is logged.
10. Attestation is `none`: any authenticator is accepted, and nothing about its make or model is collected.

## Running it

Passkeys are bound to a site name, so open **http://localhost:5000/secure** (not `127.0.0.1`; a browser refuses passkeys on a bare IP address, and the UI says so).

1. Role accounts → initialise the owner, create a courier.
2. Sign in as the courier → *Passkeys* panel → confirm the password → **Add a passkey on this device**. Windows Hello, a phone or a security key will ask for PIN / fingerprint / face.
3. Sign out → **Sign in with a passkey** (leave username and password empty).
4. *Require a passkey for my account* → sign out → try the courier password. It is now refused even though it is correct.
5. As the owner: add two passkeys, switch passkey-only on, then use *Team passkeys → Revoke all* to simulate a lost phone.

For a different host name or HTTPS deployment set `CIPHERX_PASSKEY_RP_ID` and `CIPHERX_PASSKEY_ORIGINS` (comma-separated), or the matching `PASSKEY_RP_ID` / `PASSKEY_ORIGINS` app config keys, and enable `SESSION_COOKIE_SECURE`.

## Evidence

- `pytest tests/test_passkeys.py`: **39 passed.** The tests use a software authenticator that signs real WebAuthn messages; py_webauthn and the routes are not mocked. They cover: registration, username-less sign-in, role limits after a passkey sign-in, wrong origin / wrong port / wrong relying-party id / no user verification, challenge replay (including replay of an old cookie), expired challenge, cloned key (sign counter), unknown credential vs bad signature giving the same answer (no account enumeration), foreign user handle, malformed bodies, passkey-only enforcement, owner two-passkey rule, removal limits, cross-user removal, revoke, rate-limited password confirmation, audit entries, audit freeze still working, CSRF still enforced, configuration-only relying party (forged `Host`), and persistence across restart.
- The tests were mutation-checked: 11 deliberate breakages of the security-critical lines (accepting a foreign origin, ignoring the sign counter, not requiring user verification, not deleting a used challenge, allowing password login for passkey-only accounts, skipping the password re-check, and others) each make at least one test fail. One break (the used challenge row) first went unnoticed and exposed a missing test, which was added.
- `scripts/passkey_browser_validation.py`: **16 of 16** checks in real Chrome with Chrome's virtual authenticator, the real UI and the strict Content-Security-Policy (`script-src 'self'`) left on. It also shows the real browser refusing the passkey when the page is opened as `127.0.0.1`. Screenshots: `screenshots/passkeys-1-register.png`, `passkeys-2-owner-team.png`, `passkeys-3-signin.png`.
- The full suite, including the original 97 tests, passes together.

## Limits (state these plainly)

- **Passkeys protect sign-in, not the keys on the server.** The host still holds every role's private key (`modern-host-keys.json`), and role separation is enforced by server rules. A compromised host defeats it, passkeys or not. Per-user key custody is future work.
- Verified with a software authenticator and Chrome's virtual authenticator. It has **not** been exercised with a physical security key or a particular phone in this work; try Windows Hello on the demonstration machine before the presentation.
- Local demonstration profile: `localhost` over HTTP. A real deployment needs a domain, HTTPS, `Secure` cookies and the configuration keys above.
- After sign-in the session is the same 30-minute cookie as before. Passkeys do not address theft of an already-signed-in session.
- A synced passkey (iCloud Keychain, Google Password Manager, a password manager) is only as safe as that account. The UI shows whether a passkey is `SYNCED` or `THIS DEVICE ONLY`.
- Recovery when an **owner** loses every passkey while passkey-only is on: the interface cannot help, by design. With access to the server's files, clear the flag in the database (`instance/cipherx.sqlite3`): `UPDATE modern_passkey_users SET required=0 WHERE name='owner';`. The two-passkey rule exists to make this unlikely.
- Not a replacement for rate limiting, CSRF or the audit trail; those remain as they were.

## Sources

- NIST SP 800-63B-4, *Digital Identity Guidelines: Authentication and Authenticator Management* (final, July 2025). Covers syncable authenticators such as synced passkeys and requires AAL2 services to offer a phishing-resistant option. https://pages.nist.gov/800-63-4/sp800-63b.html
- W3C, *Web Authentication: An API for accessing Public Key Credentials*. https://www.w3.org/TR/webauthn-3/
- FIDO Alliance, *Passkeys*. https://fidoalliance.org/passkeys/
- py_webauthn (the verification library used): https://github.com/duo-labs/py_webauthn

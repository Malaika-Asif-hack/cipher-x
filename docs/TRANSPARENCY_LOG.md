# Transparency log (Merkle tree with signed checkpoints)

## The problem it fixes

The HMAC audit chain (`cipherx/audit.py`) detects an edited, deleted or re-ordered event, but only for someone who holds the secret HMAC key, and anyone who holds that key can rewrite history and re-sign it. The earlier documents already say so: *"Audit logging is static-key tamper evidence … A full host compromise can replace keys and both history stores."* An auditor therefore had to trust the server's own answer to "is the log intact?".

## What was added

Every audit record is now also a leaf of a Merkle tree. The hashing and proof rules are those of RFC 9162 (Certificate Transparency v2.0), the design used by public certificate logs and by Sigstore Rekor.

| Piece | What it gives the auditor |
|---|---|
| Signed checkpoint | Tree size + root hash, signed with Ed25519. Verifiable with a **public** key. |
| Inclusion proof | A short proof that one specific event is in the tree. |
| Consistency proof | A short proof that today's tree contains an older tree the auditor saved, unchanged. |
| Witness (saved checkpoint) | The auditor's own copy of an older checkpoint. The server cannot change it. |

The auditor's browser (or `scripts/verify_transparency.py` on another machine) does the checking. The server only supplies evidence.

## How it works in the application

- `cipherx/transparency.py` builds the tree from `modern_audit` on request. A leaf is `SHA-256(0x00 || canonical JSON of the stored record)`, which includes the HMAC tag. An inner node is `SHA-256(0x01 || left || right)`. The different prefixes stop a leaf from being passed off as an inner node.
- The Ed25519 log key is created on first start in `instance/transparency-key.json` (permissions 0600). It is a different key from the HMAC key and from the role keys. It is never sent anywhere; only the public key and key id are published.
- Checkpoint signature input: `"CIPHER-X/tlog-checkpoint/v1\n" + origin + "\n" + size + "\n" + root + "\n" + timestamp + "\n"`. The context string and origin stop a signature from being replayed for another purpose or another log.
- Read-only routes for the owner and auditor roles (couriers and accountants receive 403):
  - `GET /api/v3/transparency/checkpoint`
  - `GET /api/v3/transparency/inclusion/<sequence>`
  - `GET /api/v3/transparency/consistency/<saved size>`
- `POST /api/v3/lab/transparency` runs an isolated, fictional host-compromise story. It never reads or writes the real audit trail.
- The page **Audit trail → Transparency log** performs the checks in the browser with WebCrypto (`static/transparency.js`). The first public key is pinned (trust on first use) when the auditor saves a witness checkpoint. A new checkpoint replaces the witness only after a consistency proof shows it extends the old one; a rewritten log is refused.

## The attack it is built to expose

An attacker with full control of the host (database, `modern-host-keys.json`, the checkpoint file and even the Ed25519 key) edits an old event, recomputes the whole HMAC chain, and replaces the preserved checkpoint. Everything the server can check about itself then passes. The attacker cannot change the checkpoint the auditor saved earlier. The old root is no longer a prefix of the new tree, so the consistency proof fails. Deleting recent events fails too, because the log becomes shorter than the saved checkpoint.

`tests/test_transparency.py` and `scripts/transparency_browser_validation.py` carry out this attack against the real application and the real UI.

## Limits (stated plainly)

- The log key is on the same host. A compromised host can sign a rewritten log. What exposes the rewrite is the checkpoint the auditor **already saved**. With no earlier saved checkpoint, a total rewrite cannot be detected by this mechanism (a test documents this). A real deployment would add independent witnesses that countersign checkpoints, as Sigstore and Certificate Transparency do.
- A proof does not bind the tree size by itself (RFC 9162); the signed checkpoint does. The verifiers therefore check that the proof's size matches the signed checkpoint's size.
- Role private keys are still held by the host. This feature protects the history of events, not the keys.
- The log is rebuilt from the database on each request (suitable for this prototype's size), not a tile-based production log.
- The browser verifier needs a browser whose WebCrypto supports Ed25519. It was verified here in Chrome 159 and in Node 22; other browsers were not tested.

## Verification performed

| Check | Result |
|---|---|
| Published Merkle test vectors (empty tree to 8 leaves, 9 roots) | 9 of 9 reproduced exactly (Python, and `verify_transparency.py selftest`) |
| Exhaustive proofs, tree sizes 1–40 | Every valid inclusion and consistency proof accepted; all single-bit tampering, truncation, extension and forged-history cases rejected |
| Proof stretched to a larger claimed tree | Rejected in all 500+ generated cases |
| Browser verifier (`static/transparency.js`) vs Python | Same accept/reject result on every generated case under Node 22 (hundreds of accepts and rejects) |
| Host-compromise tests | HMAC audit and write guard fooled; consistency against the saved checkpoint fails; rollback fails |
| Real Chrome 159, strict CSP on | 20 of 20 checks, `scripts/transparency_browser_validation.py` |
| Mutation checks | 26 of 27 deliberate faults caught; the survivor is an equivalent mutant (an extra proof item changes the hash anyway) |
| Whole suite | 166 passed (136 earlier + 30 new) |

## Running it

```powershell
./.venv/Scripts/python.exe -m pytest tests/test_transparency.py
./.venv/Scripts/python.exe scripts/transparency_browser_validation.py
./.venv/Scripts/python.exe scripts/verify_transparency.py selftest
```

Offline check of saved evidence (the JSON files are the raw API responses; `--public-key` is the key pinned earlier, `--saved` the witness checkpoint):

```powershell
python scripts/verify_transparency.py consistency con.json --public-key <hex> --saved saved-checkpoint.json
```

## Sources

- RFC 9162, *Certificate Transparency Version 2.0*, sections 2.1.1 (hashing), 2.1.3.2 (inclusion verification), 2.1.4.2 (consistency verification). https://www.rfc-editor.org/rfc/rfc9162.html
- Sigstore Rekor v2, a public signature transparency log that is tile-based and folds witnessing into the log, as described in NVIDIA's AICR contributor guide (a secondary source; the primary Sigstore posts were not opened here). https://docs.nvidia.com/aicr/latest/contributor-guide/rekor-v-2-signing
- C2SP signed-note/checkpoint conventions inspired the checkpoint layout (origin, size, root). The exact byte format here is CIPHER-X's own and is not interoperable with other logs.

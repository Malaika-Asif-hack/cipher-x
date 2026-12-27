# CipherSearch: searchable encryption with HMAC-SHA256 blind indexes

## The problem this closes

CIPHER-X seals every customer record with AES-256-GCM, so the database cannot be searched with SQL: the customer's name, phone number and e-mail address exist only inside ciphertext. Before CipherSearch the only way to find "the order of Ali" was to open orders one by one. Decrypting the whole database for every search would defeat the point of encrypting it.

CipherSearch lets staff find an order by an **exact value** (customer name, phone number, e-mail address, order ID, wallet transaction reference) while the database stays encrypted. The server finds candidates from keyed hashes, then decrypts only the record it found, and only if the signed-in role may read it.

## How a search works

1. **Normalise** the typed value so harmless differences do not matter: case, extra spaces (names), separators `( ) - ` and spaces (phone numbers), upper/lower case (e-mail, order and transaction IDs).
2. **Derive a field key** with HKDF-SHA256 from the secret *search key*, so the same value in two fields gives two unrelated tokens.
3. **Compute the token** `HMAC-SHA256(field key, value)` (64 hex characters).
4. **Look it up** with one indexed query on `modern_search_index` (field, key version, token). No encrypted record is touched yet.
5. **Check the role** against the field before any decryption (customer fields: owner and courier; wallet transaction ID: owner and accountant; order ID: owner, courier, accountant; auditor: none).
6. **Decrypt only the match**, with the existing AES-256-GCM envelope code (`modern_crypto.recover`), and only the compartment(s) that role may open. A search with no match decrypts nothing.
7. **Verify the hit**: the decrypted record must really contain the searched value. A tampered index entry therefore cannot show a different customer.
8. **Audit** the search without the term and without the token.

## What is stored, and where

| Item | Location | Contains |
|---|---|---|
| Search keys | `search-keys.json` next to the database (mode 0600, created exclusively, never packaged, never returned by an API) | versioned 256-bit keys; retired keys are wiped |
| `modern_search_index` | SQLite | `field`, `version`, `token` (HMAC hex), `handle` (random 16 hex). **No original value.** |
| `modern_search_docs` | SQLite | `handle` -> `order_id` (so the blind-index table does not even contain order IDs) |
| `modern_search_meta` | SQLite | the key version the index belongs to |
| Orders, receipts | unchanged | AES-256-GCM ciphertext (CipherSearch never modifies them) |

Searchable fields (`cipherx/cipher_search.py`, `FIELDS`): customer name, phone number, order ID, e-mail address, wallet transaction ID. A new field is one entry in that table.

## Keys, versions and rotation

* The first key is created at start-up if no key file exists. Each key has a version; the active version is also recorded in the database, and every index row carries the version it was built with.
* **Rotate search key** (owner, confirmation required) creates version N+1, re-indexes **every** order inside one database transaction (decrypting each order once as the owner), switches the active version, deletes all old-version rows and **destroys the old key material**.
* Crash safety: the new key is written (as `pending`) before any row uses it; the database switch is one transaction; the key file is promoted afterwards. If the process stops between those steps, the next start finishes or discards the rotation automatically. Version numbers are never reused.
* If the key file is missing or invalid, search is disabled (HTTP 503) but orders can still be placed. A damaged file is kept as `search-keys.json.invalid`; rotating the key rebuilds everything.
* Existing orders (created before CipherSearch) are indexed by **Index existing orders** (owner, repeatable, changes nothing that is already indexed). New orders are indexed in the same transaction that stores them, so an order and its index entries are saved or rolled back together.

## API

| Route | Roles | Purpose |
|---|---|---|
| `GET /api/v3/search/status` | owner, courier, accountant, auditor | state, key version and key ID, indexed / not indexed orders, entries per field (no key material) |
| `POST /api/v3/search` `{field, term}` | owner, courier, accountant (per field) | exact-match search; returns matches (decrypted compartments the role may read), counts and timing |
| `POST /api/v3/search/migrate` | owner | index orders that are not indexed yet |
| `POST /api/v3/search/rotate` `{confirm:true}` | owner | new key version, full re-index, old key destroyed |

Search is a POST (CSRF-protected, JSON body) so the typed value never appears in a URL or access log. At most 20 matches are returned (`truncated` says if there were more). Receipt image bytes are never copied into search results.

## Audit events (no terms, no tokens)

`cipher search` (resource `field:<name>`), `cipher search opened: delivery|payment` (resource = the order that was opened), `cipher search denied` (field name only), `cipher search record failed authentication` (a tampered ciphertext; result `denied`), `search index migrated`, `search key rotated`. All run under the existing audit-integrity guard and appear in the HMAC chain and transparency log.

## Dashboard

*Secure order vault* now starts with a **CipherSearch** panel: field selector, search box, Search button, results (decrypted record(s) of the match, how many records were opened out of how many orders exist), a blind-index status block (key version and ID, indexed orders, entries) and, for the owner, **Index existing orders** and **Rotate search key**. Fields a role may not search are disabled. Values are shown as text only, never as HTML.

## Honest limits

* **Equality only.** No partial, prefix, range or fuzzy search. "Ali" does not find "Ali Raza". Phone numbers are compared after removing separators, so `0300 1234567` and `+92 300 1234567` are different values.
* **A blind index leaks equality.** Anyone with the database can see which orders share a value (equal tokens in a field) and, with enough observations, which orders each search touches. It does not reveal the values themselves.
* **Low-entropy values can be guessed if the key leaks.** Anyone who steals the search key *and* the database can test candidate phone numbers or names offline. That is why the key is a separate private file and never leaves the host. In this prototype the host also holds the role keys, so a complete host compromise defeats everything (see `docs/ARCHITECTURE.md`).
* **Order IDs** are the row keys of `modern_orders` and appear in the audit trail, so they are not secret from someone who can read the database. CipherSearch keeps them out of the blind-index table, but cannot hide them elsewhere.
* Rotation and indexing decrypt records as the owner, because a keyed hash cannot be recomputed from other hashes.
* Search requests pass through the existing audit-integrity guard, which verifies the whole audit chain on every POST; this overhead already applies to every POST and grows with the audit trail.

## Verification

| Check | Where | Result |
|---|---|---|
| 53 automated tests (token construction against an independent HMAC implementation, no plaintext in the index table or the database file, only matching records decrypted, role matrix, audit contents, tampered index/ciphertext, migration, rotation, crash recovery, missing/corrupt key file, CSP, no key material in responses) | `tests/test_cipher_search.py` | pass |
| 24 deliberate faults (role check removed, plaintext stored, one key for all fields, hit not verified, term written to the audit trail, old key kept, ...) | `scripts/cipher_search_mutation_check.py` | 24 of 24 caught |
| 57 real-Chrome checks (every role, migration, rotation, HTML-injection safety, phone layout, contrast, no CSP violations) | `scripts/cipher_search_browser_validation.py` | pass |
| Real search against encrypted records with a plaintext scan of the blind-index table and the SQLite file | `scripts/cipher_search_demo.py`, saved output `docs/cipher-search-demo-output.txt` | 23 of 23 |

Run the walkthrough yourself:

```powershell
./.venv/Scripts/python.exe scripts/cipher_search_demo.py
```

"""Mutation check for CipherSearch: break the code on purpose and confirm the tests notice.

Each mutant changes one security-relevant line (a role check, the token filter, the audit
call, the key wipe ...).  The test file must fail for every one of them; a surviving mutant
means a claim is not actually tested.  Files are restored after every run.

Usage:   python scripts/cipher_search_mutation_check.py [name-fragment ...]
Output:  KILLED / SURVIVED per mutant; exit status 1 if any mutant survived.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEARCH = "cipherx/cipher_search.py"
APP = "cipherx/secure_app.py"

MUTANTS = [
    ("role check removed from search", SEARCH, 'if session["role"] not in spec.roles:', "if False:"),
    (
        "token filter removed (every record is a hit)",
        SEARCH,
        "WHERE i.field=? AND i.version=? AND i.token=? ORDER BY",
        "WHERE i.field=? AND i.version=? AND ? IS NOT NULL ORDER BY",
    ),
    ("search decrypts every order, not just matches", SEARCH, "order_ids = [r[0] for r in handles]", 'order_ids = [r[0] for r in conn.execute("SELECT id FROM modern_orders")]'),
    ("plaintext stored instead of the HMAC token", SEARCH, "(name, version, blind_token(master, name, normalised), handle),", "(name, version, normalised, handle),"),
    ("one key for every field (no HKDF separation)", SEARCH, "info=FIELD_INFO + field.encode(),", "info=FIELD_INFO,"),
    (
        "hit not verified against the decrypted record",
        SEARCH,
        "verified = hmac.compare_digest(\n                            spec.normalise(stored).encode(), normalised.encode()\n                        )",
        "verified = True",
    ),
    ("search term written to the audit trail", SEARCH, 'log(conn, "cipher search", "field:" + name)', 'log(conn, "cipher search", "field:" + name + ":" + str(body.get("term")))'),
    ("per-record audit entry removed", SEARCH, 'log(conn, "cipher search opened: " + compartment, order_id)', "pass"),
    ("denied search not audited", SEARCH, 'log(conn, "cipher search denied", "field:" + name, "denied")', "pass"),
    ("old index rows kept after rotation", SEARCH, 'conn.execute("DELETE FROM modern_search_index WHERE version != ?", (new,))', 'conn.execute("SELECT 1")'),
    ("old key material kept after rotation", SEARCH, 'update(status="retired", key=None, retired=now())', 'update(status="retired", retired=now())'),
    ("key file created world-readable", SEARCH, "os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600", "os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644"),
    ("migration repeats work on indexed orders", SEARCH, "WHERE i.handle IS NULL ORDER BY o.id", "WHERE 1=1 ORDER BY o.id"),
    ("phone hyphens not ignored", SEARCH, 'r"[ ()\\-]"', 'r"[ ()]"'),
    ("receipt image copied into search results", SEARCH, 'receipt["data"] = "[encrypted receipt image not shown in search results]"', "pass"),
    ("result cap not reported", SEARCH, "(name, version, token, MAX_RESULTS + 1),", "(name, version, token, MAX_RESULTS),"),
    ("interrupted rotation not finished on restart", SEARCH, "self._promote(recorded)  # the database finished; the key file did not", "pass"),
    ("key length not validated", SEARCH, "len(crypto.unb64(entry[\"key\"])) != KEY_BYTES", "False"),
    ("search term echoed in the response", SEARCH, "label=spec.label,\n            key_version=version,", "label=spec.label,\n            term=normalised,\n            key_version=version,"),
    ("key material added to the status response", SEARCH, "key_id=key_id(master),\n            key_created", "key_id=key_id(master),\n            key=crypto.b64(master),\n            key_created"),
    ("rotation needs no confirmation", SEARCH, 'if request.get_json().get("confirm") is not True:', "if False:"),
    ("courier may rotate the key", SEARCH, '@allowed("owner")\n    def cipher_search_rotate', '@allowed("owner", "courier")\n    def cipher_search_rotate'),
    ("courier may run the index migration", SEARCH, '@allowed("owner")\n    def cipher_search_migrate', '@allowed("owner", "courier")\n    def cipher_search_migrate'),
    ("new orders not indexed", APP, "searcher.index_order(conn, oid, customer, payment)", "pass"),
]


def run(selected):
    survivors = []
    for name, relative, old, new in MUTANTS:
        if selected and not any(s.lower() in name.lower() for s in selected):
            continue
        path = ROOT / relative
        original = path.read_text(encoding="utf-8")
        if original.count(old) != 1:
            print(f"ERROR    {name}: the target text occurs {original.count(old)} times")
            survivors.append(name)
            continue
        try:
            path.write_text(original.replace(old, new), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "tests/test_cipher_search.py", "-x", "-q", "-p", "no:cacheprovider"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=600,
            )
        finally:
            path.write_text(original, encoding="utf-8")
        killed = result.returncode != 0
        failing = next((line for line in result.stdout.splitlines() if line.startswith("FAILED")), "")
        print(("KILLED   " if killed else "SURVIVED ") + name + (f"  <- {failing[7:90]}" if failing else ""), flush=True)
        if not killed:
            survivors.append(name)
    print(f"\n{len(MUTANTS) if not selected else 'selected'} mutants run, {len(survivors)} survived")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))

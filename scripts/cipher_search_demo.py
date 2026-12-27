"""CipherSearch demonstration on a disposable installation (real server, real SQLite file).

Shows, with evidence printed from the database itself:
  1. customer records are stored only as AES-256-GCM ciphertext,
  2. a search is answered from HMAC-SHA256 blind-index tokens and decrypts only the match,
  3. role checks come before any decryption,
  4. the blind-index table never contains a name, phone number, e-mail address,
     transaction reference or order ID in plaintext,
  5. the audit trail never contains a search term or a token,
  6. rotating the search key re-indexes everything and destroys the old key.

Usage:   python scripts/cipher_search_demo.py [--save docs/cipher-search-demo-output.txt]
Output:  the walkthrough, then PASS/FAIL checks; exit status 1 on any failure.
"""

import argparse
import base64
import http.cookiejar
import io
import json
import os
import re
import socket
import sqlite3
import stat
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from PIL import Image  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402
from cipherx import cipher_search as cs  # noqa: E402
from cipherx import modern_crypto  # noqa: E402

PASSWORD = "fictional-password-123"
PEOPLE = [
    ("Ali Raza", "0300-1234567", "ali.raza@example.com", None),
    ("Sara Khan", "0321 5550101", "sara.khan@example.com", None),
    ("Bilal Ahmed", "(0333) 987-6543", "bilal@example.com", None),
    ("Hina Malik", "+92 300 7770202", "hina.malik@example.com", "DEMO-JC-7788"),
    ("Omar Siddiqui", "0345 1112223", "omar@example.com", None),
    ("Ayesha Noor", "0312-4445556", "ayesha.noor@example.com", "DEMO-EP-4521"),
]


class Client:
    """A browser-like HTTP client: its own cookies, CSRF token and signed-in role."""

    def __init__(self, base):
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        page = self.opener.open(base + "/secure").read().decode()
        self.csrf = re.search(r'name="csrf" content="([^"]+)"', page).group(1)

    def call(self, path, data=None):
        request = urllib.request.Request(
            self.base + "/api/v3/" + path,
            data=None if data is None else json.dumps(data).encode(),
            method="GET" if data is None else "POST",
            headers={"Content-Type": "application/json", "X-CSRF-Token": self.csrf},
        )
        try:
            with self.opener.open(request) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as error:
            return error.code, json.load(error)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", help="also write the output to this file")
    args = parser.parse_args()
    lines, results = [], []

    def say(text=""):
        print(text)
        lines.append(text)

    def heading(text):
        say("\n" + text)
        say("-" * len(text))

    def check(label, ok):
        results.append(bool(ok))
        say(("PASS  " if ok else "FAIL  ") + label)

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    decrypts = []
    real_recover = modern_crypto.recover

    def counting_recover(record, identities, order_id, compartment, role):
        decrypts.append((order_id, compartment, role))
        return real_recover(record, identities, order_id, compartment, role)

    modern_crypto.recover = counting_recover

    with tempfile.TemporaryDirectory(prefix="cipher-search-demo-") as folder:
        database = Path(folder) / "demo.sqlite3"
        app = create_app({"DATABASE": str(database)})
        server = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"
        try:
            sql = lambda q, a=(): sqlite3.connect(database).execute(q, a).fetchall()  # noqa: E731
            owner = Client(base)
            owner.call("setup", dict(password=PASSWORD))
            for role in ("courier", "accountant", "auditor"):
                owner.call("users", dict(name=role, password=PASSWORD, role=role))
            staff = {"owner": owner}
            for role in ("courier", "accountant", "auditor"):
                staff[role] = Client(base)
                staff[role].call("login", dict(name=role, password=PASSWORD))

            heading("1. Place six fictional orders (each is sealed with AES-256-GCM)")
            png = io.BytesIO()
            Image.new("RGB", (10, 10), "green").save(png, format="PNG")
            receipt = dict(filename="r.png", data=base64.b64encode(png.getvalue()).decode())
            ids = {}
            for name, phone, email, reference in PEOPLE:
                body = dict(
                    customer=dict(name=name, email=email, phone=phone, address="12 Fictional Street", city="Demo City", postal_code="44000", country="Pakistan"),
                    payment={"method": "cod"},
                    items=[{"id": 1, "qty": 1}],
                )
                if reference:
                    body["payment"] = dict(method="online_wallet", provider="jazzcash", sender_name=name, transaction_id=reference)
                    body["receipt"] = receipt
                code, reply = Client(base).call("orders", body)
                assert code == 200, reply
                ids[name] = reply["id"]
                say(f"   {name:<14} -> order {reply['id']}")

            heading("2. What the database holds for 'Ali Raza' (raw SQLite columns)")
            delivery = sql("SELECT delivery FROM modern_orders WHERE id=?", (ids["Ali Raza"],))[0][0]
            record = json.loads(delivery)
            say(f"   modern_orders.delivery = {{aad, nonce, ciphertext, envelopes}}")
            say(f"   nonce      : {record['nonce']}")
            say(f"   ciphertext : {record['ciphertext'][:64]}...  ({len(modern_crypto.unb64(record['ciphertext']))} bytes)")
            say("   roles able to open it: " + ", ".join(sorted(record["envelopes"])))
            say("\n   modern_search_index rows for that order (field, version, token, handle):")
            handle = sql("SELECT handle FROM modern_search_docs WHERE order_id=?", (ids["Ali Raza"],))[0][0]
            for field, version, token, h in sql("SELECT field,version,token,handle FROM modern_search_index WHERE handle=? ORDER BY field", (handle,)):
                say(f"   {field:<14} v{version}  {token[:32]}...  {h}")

            heading("3. Search by phone as the owner (typed differently from how it was stored)")
            decrypts.clear()
            code, reply = staff["owner"].call("search", dict(field="phone", term="0300 1234567"))
            say(f"   HTTP {code}: {reply['count']} match, key v{reply['key_version']}")
            for match in reply["matches"]:
                customer = match["records"]["delivery"]["customer"]
                say(f"   order {match['order_id']}  ->  {customer['name']} / {customer['email']}")
            stats = reply["stats"]
            say(f"   orders in database: {stats['orders_in_database']}; index lookups: {stats['index_lookups']}; "
                f"compartments decrypted: {stats['compartments_decrypted']} (server-side counter: {len(decrypts)})")
            check("the search returned exactly the right customer", reply["count"] == 1 and reply["matches"][0]["order_id"] == ids["Ali Raza"])
            check(f"only 1 of {2 * len(PEOPLE)} sealed records was decrypted", len(decrypts) == 1 and decrypts[0][:2] == (ids["Ali Raza"], "delivery"))

            decrypts.clear()
            code, reply = staff["owner"].call("search", dict(field="customer_name", term="Nobody Here"))
            check("a search with no match decrypts nothing", reply["count"] == 0 and not decrypts)
            code, reply = staff["owner"].call("search", dict(field="customer_name", term="  AYESHA   noor "))
            check("name search ignores case and spacing", reply["count"] == 1 and reply["matches"][0]["order_id"] == ids["Ayesha Noor"])
            code, reply = staff["owner"].call("search", dict(field="customer_name", term="Ayesha"))
            check("matching is exact: a partial name finds nothing", reply["count"] == 0)

            heading("4. Roles are checked before anything is decrypted")
            decrypts.clear()
            code, _ = staff["courier"].call("search", dict(field="transaction_id", term="DEMO-JC-7788"))
            check("courier may not search payment fields (403)", code == 403 and not decrypts)
            code, _ = staff["accountant"].call("search", dict(field="phone", term="0300 1234567"))
            check("accountant may not search customer fields (403)", code == 403 and not decrypts)
            code, _ = staff["auditor"].call("search", dict(field="order_id", term=ids["Ali Raza"]))
            check("auditor may not search at all (403)", code == 403 and not decrypts)
            code, reply = staff["courier"].call("search", dict(field="order_id", term=ids["Hina Malik"]))
            check("courier finds an order by ID but is given only the delivery record", code == 200 and list(reply["matches"][0]["records"]) == ["delivery"])
            code, reply = staff["accountant"].call("search", dict(field="transaction_id", term="demo-jc-7788"))
            check("accountant finds the wallet order and sees only the payment record", code == 200 and list(reply["matches"][0]["records"]) == ["payment"])

            heading("5. Is any original value stored in plaintext in the blind-index table?")
            index = sql("SELECT field,version,token,handle FROM modern_search_index")
            docs = sql("SELECT handle,order_id FROM modern_search_docs")
            say(f"   modern_search_index: {len(index)} rows; modern_search_docs: {len(docs)} rows")
            sensitive = []
            for name, phone, email, reference in PEOPLE:
                sensitive += [name, name.lower(), phone, re.sub(r"[ ()\-]", "", phone), email, email.split("@")[0]]
                if reference:
                    sensitive += [reference, reference.lower()]
            sensitive += list(ids.values()) + ["Fictional Street", "Demo City", "Pakistan", "example.com"]
            flat = " ".join(str(cell) for row in index for cell in row).lower()
            found = [v for v in sensitive if v.lower() in flat]
            say(f"   {len(set(sensitive))} sensitive values tested (names, phones, e-mails, transaction references, order IDs, address parts)")
            say(f"   occurrences found in the blind-index table: {len(found)}")
            say("   sample rows:  " + " | ".join(f"{f}:{t[:12]}.." for f, _, t, _ in index[:4]))
            check("no sensitive value appears anywhere in modern_search_index", not found)
            check("every token is a 64-character HMAC-SHA256 hex digest", all(re.fullmatch(r"[0-9a-f]{64}", t) for _, _, t, _ in index))
            check("handles are random 16-hex values, not order IDs", all(re.fullmatch(r"[0-9a-f]{16}", h) and h not in ids.values() for _, _, _, h in index))
            raw = database.read_bytes().decode("latin-1").lower()
            leaked = [v for v in sensitive if v.lower() in raw and v not in ids.values()]
            say(f"   customer values readable in the whole SQLite file: {len(leaked)} (order IDs are the row keys, so they are visible there by design)")
            check("no name, phone, e-mail, reference or address is readable anywhere in the SQLite file", not leaked)

            key_path = database.parent / "search-keys.json"
            key_file = json.loads(key_path.read_text())
            master = modern_crypto.unb64(key_file["keys"]["1"]["key"])
            expected = cs.blind_token(master, "phone", "03001234567")
            stored = [r[0] for r in sql("SELECT token FROM modern_search_index WHERE field='phone'")]
            check("the stored phone token equals HMAC-SHA256(derived key, '03001234567')", expected in stored)
            mode = "n/a on Windows" if os.name == "nt" else oct(stat.S_IMODE(key_path.stat().st_mode))
            say(f"   search key: {key_path.name} (separate file, mode {mode}), version {key_file['active']}, key id {cs.key_id(master)}")
            check("the search key is not stored in the database file", key_file["keys"]["1"]["key"] not in database.read_bytes().decode("latin-1"))

            heading("6. Audit trail: what was recorded about those searches")
            code, audit = owner.call("audit")
            blob = json.dumps(audit["records"]).lower()
            events = [(r["body"]["event"], r["body"]["role"], r["body"].get("resource")) for r in audit["records"] if r["body"]["event"].startswith("cipher")]
            for event, role, resource in events[:6]:
                say(f"   {event:<34} role={role:<10} resource={resource}")
            say(f"   ... {len(events)} cipher-search events in total; chain verification passed: {audit['verification']['passed']}")
            terms = ["0300", "1234567", "ali raza", "ayesha", "nobody here", "demo-jc-7788", "ali.raza@"]
            check("no search term appears in the audit trail", not [t for t in terms if t in blob])
            check("no blind-index token appears in the audit trail", not [t for _, _, t, _ in index if t in blob])
            check("the audit chain and independent checkpoint still verify", audit["verification"]["passed"] and audit["checkpoint"]["passed"])

            heading("7. Rotate the search key (owner): new key, every order re-indexed, old key destroyed")
            before = {t for _, _, t, _ in index}
            code, reply = owner.call("search/rotate", dict(confirm=True))
            say(f"   HTTP {code}: v{reply['previous_version']} -> v{reply['key_version']}, {reply['orders_reindexed']} orders re-indexed, old key destroyed: {reply['old_key_destroyed']}")
            after = sql("SELECT version,token FROM modern_search_index")
            data = json.loads(key_path.read_text())
            check("all index rows now belong to the new key version", {v for v, _ in after} == {2})
            check("no old token survives the rotation", not before & {t for _, t in after})
            check("the retired key material is gone from the key file", data["keys"]["1"]["key"] is None and key_file["keys"]["1"]["key"] not in key_path.read_text())
            code, reply = staff["owner"].call("search", dict(field="phone", term="0300 1234567"))
            check("search keeps working after the rotation (same customer found)", reply["count"] == 1 and reply["key_version"] == 2)
        finally:
            server.shutdown()
            modern_crypto.recover = real_recover

    passed = sum(results)
    say(f"\n{passed}/{len(results)} checks passed")
    if args.save:
        Path(args.save).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

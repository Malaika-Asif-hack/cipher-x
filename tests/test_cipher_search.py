"""CipherSearch: HMAC-SHA256 blind-index search over AES-256-GCM encrypted orders."""

import base64
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
from pathlib import Path

import pytest
from PIL import Image

from app import create_app
from cipherx import audit as audit_module
from cipherx import cipher_search as cs
from cipherx import modern_crypto

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "fictional-password-123"

ALI = dict(name="Ali Raza", phone="0300-1234567", email="ali@example.com")
SARA = dict(name="Sara Khan", phone="03005550101", email="sara@example.com")
ZED = dict(name="Zed Malik", phone="+92 300 7770202", email="zed@example.com")


class Env:
    """A disposable installation with a signed-in owner and one account per role."""

    def __init__(self, tmp_path, database=None, **config):
        self.db = Path(database or tmp_path / "search.sqlite3")
        self.app = create_app({"TESTING": True, "DATABASE": str(self.db), **config})
        self.client = self.app.test_client()
        self.client.get("/secure")
        with self.client.session_transaction() as s:
            token = s["csrf"]
        self.client.environ_base["HTTP_X_CSRF_TOKEN"] = token
        self.ids = {}

    def post(self, path, data=None):
        return self.client.post("/api/v3/" + path, json={} if data is None else data)

    def get(self, path):
        return self.client.get("/api/v3/" + path)

    def start(self):
        assert self.post("setup", {"password": PASSWORD}).status_code == 200
        for role in ("courier", "accountant", "auditor"):
            assert self.post("users", dict(name=role, password=PASSWORD, role=role)).status_code == 200
        return self

    def login(self, name):
        self.post("logout")
        assert self.post("login", dict(name=name, password=PASSWORD)).status_code == 200

    def order(self, who, wallet=None, status=200):
        body = dict(
            customer=dict(
                name=who["name"],
                email=who["email"],
                phone=who["phone"],
                address="12 Fictional Street",
                city="Demo City",
                postal_code="44000",
                country="Pakistan",
            ),
            payment={"method": "cod"},
            items=[{"id": 1, "qty": 1}],
        )
        if wallet:
            stream = io.BytesIO()
            Image.new("RGB", (10, 10), "green").save(stream, format="PNG")
            body["payment"] = dict(method="online_wallet", provider="jazzcash", sender_name="Sender", transaction_id=wallet)
            body["receipt"] = dict(filename="r.png", data=base64.b64encode(stream.getvalue()).decode())
        reply = self.post("orders", body)
        assert reply.status_code == status, reply.json
        if status == 200:
            self.ids[who["name"]] = reply.json["id"]
            return reply.json["id"]

    def search(self, field, term):
        return self.post("search", dict(field=field, term=term))

    def sql(self, query, args=()):
        connection = sqlite3.connect(self.db)
        try:
            rows = connection.execute(query, args).fetchall()
            connection.commit()
            return rows
        finally:
            connection.close()

    @property
    def key_file(self):
        return self.db.parent / "search-keys.json"

    def keys(self):
        return json.loads(self.key_file.read_text())

    def restart(self):
        other = Env(None, database=self.db)
        other.ids = self.ids
        return other


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path).start()
    e.order(ALI)
    e.order(SARA)
    return e


def test_every_normalisation_makes_equal_values_equal():
    same = [
        ("customer_name", ["Ali Raza", "  ali   RAZA ", "ALI RAZA", "Ａｌｉ Ｒａｚａ"]),
        ("phone", ["0300-1234567", "0300 1234567", "(0300) 123-4567", "03001234567"]),
        ("email", ["Ali@Example.com", " ali@example.COM "]),
        ("order_id", ["ABCDEF0123456789abcdef01", "abcdef0123456789abcdef01"]),
        ("transaction_id", ["demo-jc-7788", " DEMO-JC-7788 "]),
    ]
    for field, variants in same:
        forms = {cs.FIELDS[field].normalise(v) for v in variants}
        assert len(forms) == 1, (field, forms)
    # different values stay different
    assert cs.normalise_name("Ali") != cs.normalise_name("Ali Raza")
    assert cs.normalise_phone("0300-1234567") != cs.normalise_phone("+92 300 1234567")


@pytest.mark.parametrize(
    "field,value",
    [
        ("customer_name", ""),
        ("customer_name", "   "),
        ("customer_name", "x" * 161),
        ("customer_name", None),
        ("customer_name", 5),
        ("phone", "abc"),
        ("phone", "12"),
        ("email", "no-at-sign"),
        ("order_id", "123"),
        ("order_id", "z" * 24),
        ("transaction_id", "ab"),
    ],
)
def test_invalid_search_values_are_rejected_before_any_lookup(env, field, value):
    before = len(env.get("audit").json["records"])
    reply = env.search(field, value)
    assert reply.status_code == 400 and "error" in reply.json
    assert len(env.get("audit").json["records"]) == before, "invalid input must not touch the audit trail"


def test_token_is_hmac_sha256_of_the_normalised_value_under_a_derived_field_key(env):
    master = modern_crypto.unb64(env.keys()["keys"]["1"]["key"])

    def independent(field, normalised):
        # HKDF-SHA256 extract-and-expand written with plain HMAC, then HMAC-SHA256 of the value
        prk = hmac.new(b"\x00" * 32, master, hashlib.sha256).digest()
        okm = hmac.new(prk, cs.FIELD_INFO + field.encode() + b"\x01", hashlib.sha256).digest()
        message = cs.TOKEN_INFO + field.encode() + b"\x00" + normalised.encode()
        return hmac.new(okm, message, hashlib.sha256).hexdigest()

    assert cs.blind_token(master, "phone", "03001234567") == independent("phone", "03001234567")
    stored = {r[0] for r in env.sql("SELECT token FROM modern_search_index WHERE field='phone'")}
    assert independent("phone", "03001234567") in stored
    assert independent("customer_name", "ali raza") in {r[0] for r in env.sql("SELECT token FROM modern_search_index WHERE field='customer_name'")}


def test_tokens_depend_on_key_and_field_and_are_64_hex_characters():
    k1, k2 = os.urandom(32), os.urandom(32)
    assert cs.blind_token(k1, "phone", "0300") == cs.blind_token(k1, "phone", "0300")
    assert cs.blind_token(k1, "phone", "0300") != cs.blind_token(k2, "phone", "0300")
    assert cs.blind_token(k1, "phone", "0300") != cs.blind_token(k1, "email", "0300"), "equal values in two fields must not share a token"
    assert re.fullmatch(r"[0-9a-f]{64}", cs.blind_token(k1, "phone", "0300"))


def test_search_key_lives_in_its_own_private_file_outside_the_database(env):
    path = env.key_file
    assert path.exists() and path.name == "search-keys.json"
    assert path != env.db
    data = env.keys()
    assert data["format"] == cs.KEY_FORMAT and data["active"] == 1
    assert data["keys"]["1"]["status"] == "active" and len(modern_crypto.unb64(data["keys"]["1"]["key"])) == 32
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    host_keys = json.loads((env.db.parent / "modern-host-keys.json").read_text())
    assert "search" not in json.dumps(host_keys).lower(), "the search key is separate from the role keys"
    master = data["keys"]["1"]["key"]
    assert master not in env.db.read_bytes().decode("latin-1"), "key material must not be inside SQLite"
    with pytest.raises(FileExistsError):
        cs.KeyStore(path).create(1)  # an existing key file is never overwritten


def test_the_blind_index_table_never_holds_a_sensitive_value(env):
    env.order(ZED, wallet="DEMO-JC-7788")
    secrets_in_play = [
        "Ali Raza", "Sara Khan", "Zed Malik", "ali raza", "sara khan", "zed malik",
        "0300-1234567", "03001234567", "1234567", "03005550101", "5550101", "+92 300 7770202", "+923007770202", "7770202",
        "ali@example.com", "sara@example.com", "zed@example.com", "example.com",
        "DEMO-JC-7788", "demo-jc-7788", "Fictional Street", "Demo City", "Pakistan",
    ] + list(env.ids.values())
    index = env.sql("SELECT * FROM modern_search_index")
    docs = env.sql("SELECT * FROM modern_search_docs")
    flat = " ".join(str(c) for row in index for c in row).lower()
    for value in secrets_in_play:
        assert value.lower() not in flat, f"{value!r} found in the blind-index table"
    for field, version, token, handle in index:
        assert re.fullmatch(r"[0-9a-f]{64}", token) and re.fullmatch(r"[0-9a-f]{16}", handle) and version == 1
    assert {r[0] for r in index} == {"customer_name", "phone", "order_id", "email", "transaction_id"}
    handles = {r[3] for r in index}
    assert handles == {r[0] for r in docs} and len(docs) == 3
    # the table that does map handles to orders holds order identifiers and nothing else
    assert {r[1] for r in docs} == set(env.ids.values())
    # one entry per searchable value: 4 for the cash orders, 5 for the wallet order
    assert len(index) == 4 + 4 + 5


def test_no_customer_value_is_readable_anywhere_in_the_database_file(env):
    env.order(ZED, wallet="DEMO-JC-7788")
    env.search("phone", "0300 1234567")
    raw = env.db.read_bytes().decode("latin-1").lower()
    for value in ("ali raza", "sara khan", "zed malik", "1234567", "5550101", "7770202", "ali@example", "sara@example", "zed@example", "demo-jc-7788", "fictional street", "demo city"):
        assert value not in raw, f"{value!r} is readable in the database file"


def test_search_finds_the_right_record_and_returns_it_decrypted_for_an_authorized_role(env):
    reply = env.search("phone", "0300 1234567")
    assert reply.status_code == 200
    body = reply.json
    assert body["count"] == 1 and body["key_version"] == 1 and not body["truncated"]
    match = body["matches"][0]
    assert match["order_id"] == env.ids["Ali Raza"] and match["status"] == "pending"
    assert list(match["records"]) == ["delivery"]
    assert match["records"]["delivery"]["customer"]["name"] == "Ali Raza"
    assert "payment" not in match["records"]
    assert "term" not in body and "token" not in json.dumps(body).lower()


def test_search_decrypts_only_matching_records_not_the_whole_database(tmp_path, monkeypatch):
    e = Env(tmp_path).start()
    for n in range(30):
        e.order(dict(name=f"Customer {n:02d}", phone=f"0301{n:07d}", email=f"c{n}@example.com"))
    calls = []
    real = modern_crypto.recover
    monkeypatch.setattr(modern_crypto, "recover", lambda *a, **k: calls.append(a[2:4]) or real(*a, **k))
    reply = e.search("phone", "0301 0000017")
    assert reply.status_code == 200 and reply.json["count"] == 1
    assert calls == [(e.ids["Customer 17"], "delivery")], "exactly one compartment of one record may be decrypted"
    stats = reply.json["stats"]
    assert stats["orders_in_database"] == 30 and stats["compartments_decrypted"] == 1 and stats["index_lookups"] == 1
    calls.clear()
    assert e.search("phone", "03999999999").json["count"] == 0
    assert calls == [], "a search with no hit decrypts nothing"


def test_matching_is_exact_not_partial(env):
    assert env.search("customer_name", "Ali").json["count"] == 0
    assert env.search("customer_name", "Ali Raz").json["count"] == 0
    assert env.search("phone", "0300").json["count"] == 0
    assert env.search("customer_name", "ali raza").json["count"] == 1
    assert env.search("email", "ALI@EXAMPLE.COM").json["count"] == 1
    assert env.search("phone", "(0300) 123 4567").json["count"] == 1


def test_one_value_in_one_field_is_not_found_through_another_field(env):
    assert env.search("email", "Ali Raza").status_code == 400
    assert env.search("customer_name", "ali@example.com").json["count"] == 0
    assert env.search("phone", "03001234567").json["count"] == 1


def test_orders_sharing_a_value_are_all_returned_with_a_cap(tmp_path):
    e = Env(tmp_path).start()
    for n in range(cs.MAX_RESULTS + 2):
        e.order(dict(name="Twin Name", phone=f"0302{n:07d}", email=f"t{n}@example.com"))
    reply = e.search("customer_name", "twin name").json
    assert reply["count"] == cs.MAX_RESULTS and reply["truncated"] is True
    assert reply["stats"]["compartments_decrypted"] == cs.MAX_RESULTS
    assert len({m["order_id"] for m in reply["matches"]}) == cs.MAX_RESULTS


def test_order_id_search_opens_only_what_each_role_may_read(env):
    oid = env.ids["Ali Raza"]
    owner = env.search("order_id", oid.upper()).json
    assert sorted(owner["matches"][0]["records"]) == ["delivery", "payment"]
    env.login("courier")
    courier = env.search("order_id", oid).json
    assert list(courier["matches"][0]["records"]) == ["delivery"] and courier["stats"]["compartments_decrypted"] == 1
    env.login("accountant")
    accountant = env.search("order_id", oid).json
    assert list(accountant["matches"][0]["records"]) == ["payment"]
    assert env.search("order_id", "0" * 24).json["count"] == 0


def test_role_matrix_for_every_field(env):
    env.order(ZED, wallet="DEMO-JC-7788")
    terms = dict(customer_name="ali raza", phone="03001234567", email="ali@example.com", order_id=env.ids["Ali Raza"], transaction_id="DEMO-JC-7788")
    expected = {
        "owner": dict(customer_name=200, phone=200, email=200, order_id=200, transaction_id=200),
        "courier": dict(customer_name=200, phone=200, email=200, order_id=200, transaction_id=403),
        "accountant": dict(customer_name=403, phone=403, email=403, order_id=200, transaction_id=200),
        "auditor": dict(customer_name=403, phone=403, email=403, order_id=403, transaction_id=403),
    }
    for role, fields in expected.items():
        env.login(role)
        for field, code in fields.items():
            assert env.search(field, terms[field]).status_code == code, (role, field)
    env.post("logout")
    assert env.search("phone", terms["phone"]).status_code == 403, "signed-out users cannot search"


def test_a_denied_field_search_is_audited_without_the_term(env):
    env.login("courier")
    assert env.search("transaction_id", "SECRET-TERM-77").status_code == 403
    env.login("owner")
    records = env.get("audit").json["records"]
    denied = [r["body"] for r in records if r["body"]["event"] == "cipher search denied"]
    assert denied and denied[-1]["result"] == "denied" and denied[-1]["role"] == "courier"
    assert denied[-1]["resource"] == "field:transaction_id"
    assert "secret-term-77" not in json.dumps(records).lower()


def test_search_requires_a_csrf_token_and_a_json_object(env):
    raw = env.app.test_client()
    raw.get("/secure")
    assert raw.post("/api/v3/search", json=dict(field="phone", term="x")).status_code == 403
    assert env.post("search", dict(term="x")).status_code == 400  # no field
    assert env.search("nonsense", "x").status_code == 400
    assert env.client.post("/api/v3/search", data="[]", content_type="application/json").status_code == 400


def test_audit_trail_records_searches_but_never_terms_or_tokens(env):
    env.search("phone", "0300 1234567")
    env.search("customer_name", "No Such Person")
    env.search("order_id", env.ids["Sara Khan"])
    audit = env.get("audit").json
    assert audit["verification"]["passed"] and audit["checkpoint"]["passed"]
    events = [(r["body"]["event"], r["body"].get("resource")) for r in audit["records"] if r["body"]["event"].startswith("cipher")]
    assert ("cipher search", "field:phone") in events and ("cipher search", "field:customer_name") in events
    assert ("cipher search opened: delivery", env.ids["Ali Raza"]) in events
    assert ("cipher search opened: payment", env.ids["Sara Khan"]) in events
    blob = json.dumps(audit["records"]).lower()
    for term in ("0300", "1234567", "ali raza", "no such person", "sara khan", "ali@example"):
        assert term not in blob, term
    for (token,) in env.sql("SELECT token FROM modern_search_index"):
        assert token not in blob
    master = env.keys()["keys"]["1"]["key"]
    assert master.lower() not in blob


def test_no_response_ever_contains_search_key_material(env):
    master = env.keys()["keys"]["1"]["key"]
    responses = [
        env.get("search/status"),
        env.search("phone", "0300 1234567"),
        env.post("search/migrate"),
        env.post("search/rotate", dict(confirm=True)),
        env.get("search/status"),
        env.get("audit"),
        env.get("keys"),
    ]
    for r in responses:
        assert master not in r.get_data(as_text=True)
        assert re.search(r"[A-Za-z0-9+/]{43}=", json.dumps(r.json)) is None, "no 32-byte base64 value may be returned"
    new_master = env.keys()["keys"]["2"]["key"]
    assert new_master not in env.get("search/status").get_data(as_text=True)


def test_tampered_index_entry_cannot_reveal_a_different_customer(env):
    ali, sara = env.ids["Ali Raza"], env.ids["Sara Khan"]
    handles = {o: env.sql("SELECT handle FROM modern_search_docs WHERE order_id=?", (o,))[0][0] for o in (ali, sara)}
    env.sql("UPDATE modern_search_index SET handle=? WHERE handle=? AND field='phone'", (handles[sara], handles[ali]))
    reply = env.search("phone", "03001234567").json
    assert reply["count"] == 0, "a poisoned index entry must not return a record that lacks the searched value"
    assert "Sara" not in json.dumps(reply)


def test_a_tampered_encrypted_record_is_reported_and_audited_not_hidden(env):
    oid = env.ids["Ali Raza"]
    record = json.loads(env.sql("SELECT delivery FROM modern_orders WHERE id=?", (oid,))[0][0])
    raw = bytearray(modern_crypto.unb64(record["ciphertext"]))
    raw[0] ^= 1
    record["ciphertext"] = modern_crypto.b64(bytes(raw))
    env.sql("UPDATE modern_orders SET delivery=? WHERE id=?", (json.dumps(record), oid))
    reply = env.search("phone", "03001234567")
    assert reply.status_code == 200 and reply.json["count"] == 1
    assert reply.json["matches"][0]["records"]["delivery"] == {"error": "Encrypted record failed authentication"}
    audit = env.get("audit").json["records"]
    assert any(r["body"]["event"] == "cipher search record failed authentication" and r["body"]["result"] == "denied" and r["body"]["resource"] == oid for r in audit)


def test_receipt_images_are_not_copied_into_search_results(tmp_path):
    e = Env(tmp_path).start()
    e.order(ZED, wallet="DEMO-JC-7788")
    reply = e.search("transaction_id", "demo-jc-7788")
    payment = reply.json["matches"][0]["records"]["payment"]["payment"]
    assert payment["receipt"]["data"].startswith("[encrypted receipt image not shown")
    assert payment["transaction_id"] == "DEMO-JC-7788" and payment["provider"] == "jazzcash"


def test_search_migrate_and_rotate_never_modify_the_encrypted_records(env):
    snapshot = env.sql("SELECT * FROM modern_orders ORDER BY id")
    receipts = env.sql("SELECT * FROM modern_receipts")
    env.search("phone", "0300 1234567")
    assert env.post("search/migrate").status_code == 200
    assert env.post("search/rotate", dict(confirm=True)).status_code == 200
    assert env.sql("SELECT * FROM modern_orders ORDER BY id") == snapshot
    assert env.sql("SELECT * FROM modern_receipts") == receipts


def test_existing_orders_become_searchable_through_the_owner_migration(env):
    env.sql("DELETE FROM modern_search_index")
    env.sql("DELETE FROM modern_search_docs")
    status = env.get("search/status").json
    assert status["state"] == "ready" and status["orders"] == 2 and status["indexed"] == 0 and status["unindexed"] == 2
    assert env.search("phone", "0300 1234567").json["count"] == 0, "not searchable before the migration"
    env.login("courier")
    assert env.post("search/migrate").status_code == 403
    env.login("owner")
    first = env.post("search/migrate").json
    assert first["newly_indexed"] == 2 and first["already_indexed"] == 0 and first["orders"] == 2
    assert env.search("phone", "0300 1234567").json["count"] == 1
    assert env.search("customer_name", "sara khan").json["count"] == 1
    second = env.post("search/migrate").json
    assert second["newly_indexed"] == 0 and second["already_indexed"] == 2, "running it again changes nothing"
    assert env.get("search/status").json["unindexed"] == 0
    assert len(env.sql("SELECT * FROM modern_search_index")) == 8
    events = [r["body"]["event"] for r in env.get("audit").json["records"]]
    assert events.count("search index migrated") == 2


def test_an_installation_that_predates_cipher_search_upgrades_on_restart(tmp_path):
    e = Env(tmp_path).start()
    e.order(ALI)
    for table in ("modern_search_index", "modern_search_docs", "modern_search_meta"):
        e.sql(f"DROP TABLE {table}")
    e.key_file.unlink()
    again = e.restart()
    again.login("owner")
    status = again.get("search/status").json
    assert status["state"] == "ready" and status["key_version"] == 1 and status["unindexed"] == 1
    assert again.post("search/migrate").json["newly_indexed"] == 1
    assert again.search("customer_name", "ali raza").json["count"] == 1
    assert again.get("audit").json["verification"]["passed"], "the audit chain of the old installation still verifies"


def test_orders_created_after_install_are_indexed_in_the_same_transaction(env, monkeypatch):
    assert env.get("search/status").json["unindexed"] == 0
    count = len(env.sql("SELECT * FROM modern_search_index"))

    def broken(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(audit_module, "append", broken)
    with pytest.raises(RuntimeError):
        env.order(ZED)
    monkeypatch.undo()
    assert len(env.sql("SELECT * FROM modern_orders")) == 2, "the failed order was rolled back"
    assert len(env.sql("SELECT * FROM modern_search_index")) == count, "its index entries were rolled back with it"
    assert len(env.sql("SELECT * FROM modern_search_docs")) == 2


def test_rotation_issues_a_new_key_version_reindexes_everything_and_destroys_the_old_key(env):
    old = env.keys()["keys"]["1"]["key"]
    old_tokens = {r[0] for r in env.sql("SELECT token FROM modern_search_index")}
    status = env.get("search/status").json
    reply = env.post("search/rotate", dict(confirm=True))
    assert reply.status_code == 200
    body = reply.json
    assert body["previous_version"] == 1 and body["key_version"] == 2 and body["orders_reindexed"] == 2 and body["old_key_destroyed"]
    assert body["key_id"] != status["key_id"]
    data = env.keys()
    assert data["active"] == 2 and data["keys"]["2"]["status"] == "active"
    assert data["keys"]["1"]["status"] == "retired" and data["keys"]["1"]["key"] is None and "retired" in data["keys"]["1"]
    assert old not in json.dumps(data), "the retired key material is gone from the key file"
    rows = env.sql("SELECT version, token FROM modern_search_index")
    assert {r[0] for r in rows} == {2} and len(rows) == 8
    assert not old_tokens & {r[1] for r in rows}, "no old token survives the rotation"
    assert env.sql("SELECT value FROM modern_search_meta WHERE name='active_version'") == [("2",)]
    assert env.search("phone", "0300 1234567").json["key_version"] == 2
    assert env.search("customer_name", "sara khan").json["count"] == 1
    again = env.post("search/rotate", dict(confirm=True)).json
    assert again["key_version"] == 3
    final = env.get("search/status").json
    assert final["key_version"] == 3 and [v["version"] for v in final["retired_versions"]] == [1, 2]
    assert [r["body"]["event"] for r in env.get("audit").json["records"]].count("search key rotated") == 2


def test_rotation_is_owner_only_needs_confirmation_and_works_with_no_orders(tmp_path):
    e = Env(tmp_path).start()
    assert e.post("search/rotate", dict(confirm=True)).json["orders_reindexed"] == 0
    for role in ("courier", "accountant", "auditor"):
        e.login(role)
        assert e.post("search/rotate", dict(confirm=True)).status_code == 403
    e.login("owner")
    assert e.post("search/rotate").status_code == 400
    assert e.post("search/rotate", dict(confirm="yes")).status_code == 400
    assert e.get("search/status").json["key_version"] == 2


def test_new_orders_after_a_rotation_use_the_new_key(env):
    env.post("search/rotate", dict(confirm=True))
    env.order(ZED)
    assert {r[0] for r in env.sql("SELECT DISTINCT version FROM modern_search_index")} == {2}
    assert env.search("customer_name", "zed malik").json["count"] == 1


def test_a_failure_during_reindexing_leaves_the_old_key_and_index_working(env, monkeypatch):
    searcher = env.app.extensions["cipher_search"]
    real, seen = searcher._write, []

    def flaky(conn, order_id, *rest):
        seen.append(order_id)
        if len(seen) == 2:
            raise RuntimeError("disk full")
        return real(conn, order_id, *rest)

    monkeypatch.setattr(searcher, "_write", flaky)
    with pytest.raises(RuntimeError):
        env.post("search/rotate", dict(confirm=True))
    monkeypatch.undo()
    assert env.get("search/status").json["key_version"] == 1
    assert {r[0] for r in env.sql("SELECT DISTINCT version FROM modern_search_index")} == {1}
    assert env.search("phone", "0300 1234567").json["count"] == 1
    assert env.keys()["active"] == 1 and any(e["status"] == "pending" for e in env.keys()["keys"].values())
    assert env.post("search/rotate", dict(confirm=True)).json["key_version"] == 3, "a retry starts cleanly; version numbers are never reused"
    assert not any(e["status"] == "pending" for e in env.keys()["keys"].values())
    assert env.search("customer_name", "ali raza").json["count"] == 1


def test_a_crash_after_the_database_commit_is_finished_on_restart(env, monkeypatch):
    searcher = env.app.extensions["cipher_search"]

    def crash(version):
        raise RuntimeError("power loss before the key file was updated")

    monkeypatch.setattr(searcher, "_promote", crash)
    with pytest.raises(RuntimeError):
        env.post("search/rotate", dict(confirm=True))
    monkeypatch.undo()
    assert env.keys()["active"] == 1, "the key file still says version 1 ..."
    assert env.sql("SELECT value FROM modern_search_meta WHERE name='active_version'") == [("2",)], "... the database already moved to 2"
    again = env.restart()
    again.login("owner")
    status = again.get("search/status").json
    assert status["state"] == "ready" and status["key_version"] == 2 and status["unindexed"] == 0
    assert again.keys()["keys"]["1"]["key"] is None
    assert {r[0] for r in again.sql("SELECT DISTINCT version FROM modern_search_index")} == {2}
    assert again.search("customer_name", "sara khan").json["count"] == 1


def test_a_missing_key_file_disables_search_until_the_owner_rotates(env):
    env.key_file.unlink()
    again = env.restart()
    again.login("owner")
    status = again.get("search/status").json
    assert status["state"] == "unavailable" and "rotate" in status["message"]
    reply = again.search("phone", "0300 1234567")
    assert reply.status_code == 503 and "rotate" in reply.json["error"]
    assert again.order(ZED) is not None, "orders can still be placed while search is unavailable"
    assert again.get("search/status").json["unindexed"] == 3
    again.login("courier")
    assert again.post("search/rotate", dict(confirm=True)).status_code == 403
    again.login("owner")
    assert again.post("search/rotate", dict(confirm=True)).json["orders_reindexed"] == 3
    assert again.get("search/status").json["state"] == "ready"
    assert again.search("customer_name", "zed malik").json["count"] == 1
    assert again.search("phone", "0300 1234567").json["count"] == 1


def test_a_corrupt_key_file_is_kept_aside_and_never_silently_replaced(env):
    env.key_file.write_text("this is not a key file")
    status = env.get("search/status").json
    assert status["state"] == "unavailable"
    assert env.search("phone", "0300 1234567").status_code == 503
    assert env.key_file.read_text() == "this is not a key file", "nothing overwrites the damaged file by itself"
    assert env.post("search/rotate", dict(confirm=True)).status_code == 200
    assert (env.db.parent / "search-keys.json.invalid").read_text() == "this is not a key file"
    assert env.search("phone", "0300 1234567").json["count"] == 1


@pytest.mark.parametrize(
    "damage",
    [
        lambda d: d.update(format="other"),
        lambda d: d.update(active=7),
        lambda d: d["keys"]["1"].update(status="unknown"),
        lambda d: d["keys"]["1"].update(key="AAAA"),
        lambda d: d["keys"]["1"].update(status="retired"),
    ],
)
def test_the_key_file_is_validated_on_every_use(env, damage):
    data = env.keys()
    damage(data)
    env.key_file.write_text(json.dumps(data))
    assert env.get("search/status").json["state"] == "unavailable"
    assert env.search("phone", "0300 1234567").status_code == 503


def test_status_reports_counts_to_every_role_without_key_material(env):
    for role in ("owner", "courier", "accountant", "auditor"):
        env.login(role)
        body = env.get("search/status").json
        assert body["state"] == "ready" and body["orders"] == 2 and body["indexed"] == 2 and body["algorithm"] == "HMAC-SHA256"
        assert body["entries"] == {"customer_name": 2, "phone": 2, "order_id": 2, "email": 2}
        assert {f["name"]: f["searchable"] for f in body["fields"]}["transaction_id"] == (role in ("owner", "accountant"))
        assert "search-keys.json" in body["key_storage"] and "/" not in body["key_storage"].replace("(separate file, outside the database)", "")
    env.post("logout")
    assert env.get("search/status").status_code == 403


def test_existing_features_still_work_around_cipher_search(env):
    oid = env.ids["Ali Raza"]
    assert env.post("migrate").json["verified"]  # envelope migration to the hybrid suite
    assert env.post(f"orders/{oid}/delivery").json["data"]["customer"]["name"] == "Ali Raza"
    assert env.search("phone", "0300 1234567").json["count"] == 1, "search still works after the key-envelope migration"
    assert env.get("audit").json["verification"]["passed"]
    assert env.get("keys").json["suites"][modern_crypto.SUITES[1]] > 0


# ---------------------------------------------------------------- interface and packaging
def test_panel_is_inside_the_vault_page_and_obeys_the_strict_csp(tmp_path):
    page = Env(tmp_path).client.get("/secure")
    html = page.get_data(as_text=True)
    vault = html[html.index('<section id="vault"') : html.index('<section id="fraud"')]
    for part in ('id="cs-panel"', 'id="cs-form"', 'id="cs-field"', 'id="cs-term"', 'id="cs-search"', 'id="cs-results"', 'id="cs-status"', 'id="cs-migrate"', 'id="cs-rotate"'):
        assert part in vault, part
    assert vault.index('id="cs-panel"') < vault.index('id="orders"'), "the search panel comes first in the vault"
    assert "/static/cipher-search.css" in html and "/static/cipher-search.js" in html
    assert " style=" not in html and "onclick=" not in html and "<script>" not in html
    assert re.findall(r'<option value="([a-z_]+)"', vault)[:5] == list(cs.FIELDS)
    csp = page.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_script_never_renders_stored_values_as_html_or_keeps_the_search_term():
    code = (ROOT / "static" / "cipher-search.js").read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "location.search", "history.", ".style.", "setAttribute('style'"):
        assert bad not in code, bad
    assert "textContent" in code or "node(" in code
    assert "refreshCipherSearch" in (ROOT / "static" / "final.js").read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_script_parses_in_node():
    assert subprocess.run(["node", "--check", str(ROOT / "static" / "cipher-search.js")], capture_output=True).returncode == 0


def test_the_key_file_is_never_packaged():
    packager = (ROOT / "scripts" / "package_submission.py").read_text(encoding="utf-8")
    assert '"search-keys" not in name' in packager
    gitignore = ROOT / ".gitignore"
    if gitignore.exists():
        assert "search-keys" in gitignore.read_text()

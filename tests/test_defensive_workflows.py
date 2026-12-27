import base64
import copy
import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from app import create_app
from cipherx import modern_crypto as m
from cipherx.fraudshield import analyze

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def client(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "secure.sqlite3")})
    c = app.test_client()
    c.get("/secure")
    with c.session_transaction() as s:
        token = s["csrf"]
    c.environ_base["HTTP_X_CSRF_TOKEN"] = token
    c.post("/api/v3/setup", json={"password": "synthetic-test-password"})
    return c


def body():
    return dict(
        customer=dict(
            name="Ali",
            email="ali@example.com",
            phone="03000000000",
            address="12 Fictional Street",
            city="Demo",
            postal_code="44000",
            country="Pakistan",
        ),
        payment={"method": "cod"},
        items=[{"id": 1, "qty": 1}, {"id": 3, "qty": 1}],
    )


def test_ocr_and_receipt_warnings():
    raw = (ROOT / "datasets/receipts/source-00-independent.png").read_bytes()
    ref = analyze(raw, 7700)
    assert ref["amount"] == "7700.00" and ref["transaction_id"] == "DEMO000000"
    duplicate = analyze(raw, 7700, [dict(order_id="fictional-order", **ref)])
    assert "Exact duplicate detected" in duplicate["warnings"]
    assert "Transaction ID previously used" in duplicate["warnings"]
    modified = analyze(
        (ROOT / "datasets/receipts/source-00-modified_amount.png").read_bytes(),
        7700,
        [dict(order_id="fictional-order", **ref)],
    )
    assert "Payment amount mismatch" in modified["warnings"]
    assert "Visually similar receipt detected" in modified["warnings"]
    with pytest.raises(ValueError):
        analyze(b"not an image", 7700)


def test_default_storefront_modern_and_sensitive_storage(client):
    r = client.post("/api/orders", json=body())
    assert r.status_code == 200
    assert r.json["algorithm"] == "AES-256-GCM-v1"
    path = client.application.config["DATABASE"]
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT count(*) FROM orders").fetchone()[0] == 0
        raw = "".join(map(str, conn.execute("SELECT * FROM modern_orders").fetchone()))
        assert "12 Fictional Street" not in raw and "ali@example.com" not in raw


def test_receipt_migration_and_rollback(client, monkeypatch):
    d = body()
    d["receipt"] = {
        "data": base64.b64encode(
            (ROOT / "datasets/receipts/source-00-independent.png").read_bytes()
        ).decode()
    }
    r = client.post("/api/v3/orders", json=d)
    assert r.status_code == 200
    path = client.application.config["DATABASE"]
    with sqlite3.connect(path) as conn:
        before = conn.execute("SELECT delivery,payment FROM modern_orders").fetchone()
        receipt = conn.execute("SELECT analysis FROM modern_receipts").fetchone()[0]
    original = m.migrate

    def fail(*args, **kw):
        raise ValueError("Synthetic failure before commit")

    monkeypatch.setattr(m, "migrate", fail)
    assert client.post("/api/v3/migrate", json={}).status_code == 400
    with sqlite3.connect(path) as conn:
        assert (
            conn.execute("SELECT delivery,payment FROM modern_orders").fetchone()
            == before
        )
    monkeypatch.setattr(m, "migrate", original)
    result = client.post("/api/v3/migrate", json={})
    assert result.json["envelopes"] == 6
    with sqlite3.connect(path) as conn:
        after = conn.execute("SELECT delivery,payment FROM modern_orders").fetchone()
        updated = conn.execute("SELECT analysis FROM modern_receipts").fetchone()[0]
    for a, b in zip(before, after):
        assert json.loads(a)["ciphertext"] == json.loads(b)["ciphertext"]
    assert json.loads(receipt)["ciphertext"] == json.loads(updated)["ciphertext"]
    assert client.post("/api/v3/migrate", json={}).json["envelopes"] == 0


def test_checkpoint_database_rollback_and_write_freeze(client):
    path = client.application.config["DATABASE"]
    client.post("/api/v3/orders", json=body())
    with sqlite3.connect(path) as conn:
        conn.execute(
            "DELETE FROM modern_audit WHERE sequence=(SELECT max(sequence) FROM modern_audit)"
        )
        conn.execute(
            "DELETE FROM modern_checkpoints WHERE sequence=(SELECT max(sequence) FROM modern_checkpoints)"
        )
    assert not client.get("/api/v3/audit").json["checkpoint"]["passed"]
    assert client.post("/api/v3/orders", json=body()).status_code == 409


def test_rate_limit_and_csrf(client):
    for i in range(5):
        assert (
            client.post(
                "/api/v3/login", json={"name": "fictional-unknown", "password": "wrong"}
            ).status_code
            == 401
        )
    assert (
        client.post(
            "/api/v3/login", json={"name": "fictional-unknown", "password": "wrong"}
        ).status_code
        == 429
    )
    assert (
        client.post(
            "/api/v3/logout", json={}, headers={"X-CSRF-Token": "wrong"}
        ).status_code
        == 403
    )


@pytest.mark.parametrize("field", ["ciphertext", "tag", "nonce", "aad"])
def test_isolated_aes_modifications(client, field):
    r = client.post("/api/v3/lab/aes", json={"tamper": field})
    assert r.json["tamper_rejected"] and r.json["isolated"]


def test_wrong_recipient_and_suite():
    identities = {r: m.recipient() for r in ("owner", "courier", "accountant")}
    record = m.seal({"fictional": True}, identities, "demo", "delivery", m.SUITES[1])
    wrong = copy.deepcopy(identities)
    wrong["courier"] = m.recipient()
    with pytest.raises((InvalidTag, ValueError)):
        m.recover(record, wrong, "demo", "delivery", "courier")
    record["envelopes"]["owner"]["metadata"]["suite"] = "unsupported"
    with pytest.raises(ValueError):
        m.recover(record, identities, "demo", "delivery", "owner")

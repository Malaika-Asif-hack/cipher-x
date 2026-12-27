import io
import json
import random
import string
import pytest
from cipherx.engine import (
    Keys,
    MODES,
    transform,
    vigenere,
    columnar,
    byte_transform,
    digest,
)
from cipherx.analysis import stats, attack_suite, analyze, benchmark
from app import create_app


@pytest.mark.parametrize(
    "text,expected",
    [
        ("ATTACKATDAWN", "LXFOPVEFRNHR"),
        ("Attack at dawn!", "Lxfopv ef rnhr!"),
        ("", ""),
        ("123 Ελληνικά 😀", "123 Ελληνικά 😀"),
    ],
)
def test_vigenere_vectors(text, expected):
    assert vigenere(text, "LEMON") == expected
    assert vigenere(expected, "LEMON", True) == text


def test_independent_columnar_vector():
    assert (
        columnar("WEAREDISCOVEREDFLEEATONCE", "ZEBRAS") == "EVLNACDTESEAROFODEECWIREE"
    )


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "text",
    [
        "",
        "A",
        "123",
        "Hello, world!\r\n\t",
        "é Urdu اردو 😀\x00",
        "A" * 107,
        "ATTACKATDAWN",
    ],
)
def test_round_trip(mode, text):
    keys = Keys(columnar="BALLOON", columnar2="AAA")
    assert transform(transform(text, mode, keys), mode, keys, True) == text


def test_randomized_ragged_rows():
    rng = random.Random(14)
    for n in range(130):
        text = "".join(rng.choice(string.printable + "😀é") for _ in range(n))
        key = "".join(rng.choice("ABC") for _ in range(rng.randint(1, 40)))
        assert columnar(columnar(text, key), key, True) == text


@pytest.mark.parametrize("key", ["", "12", "é", "A" * 65])
def test_invalid_keys(key):
    with pytest.raises(ValueError):
        vigenere("A", key)
    with pytest.raises(ValueError):
        columnar("A", key)


def test_statistics_invariants():
    r = analyze("The quick brown fox jumps over the lazy dog. " * 8, "hybrid", Keys())
    a, b = r["statistics"]["Vigenere stage"], r["statistics"]["Final ciphertext"]
    assert a["frequencies"] == b["frequencies"]
    assert a["entropy"] == pytest.approx(b["entropy"])
    assert a["ic"] == b["ic"]
    assert stats("AAAA")["entropy"] == 0
    assert stats("AAAA")["ic"] == 1
    assert stats("123")["letters"] == 0


def test_bytes():
    for raw in [b"", bytes(range(256)) * 3, b"\x00\xff\r\n"]:
        assert byte_transform(byte_transform(raw, Keys()), Keys(), True) == raw


def test_attacks_reproducible_metrics():
    a, b = attack_suite(), attack_suite()
    for x, y in zip(a["rows"], b["rows"]):
        for k in ["success_rate", "accuracy", "search_space", "attempts"]:
            assert x[k] == y[k]
        assert x["attack_ms"] >= 0
        assert 0 <= x["accuracy"] <= 100
    assert [x["search_space"] for x in a["rows"]] == [3, 2, 6, 36]


@pytest.fixture
def client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "LEGACY_EDUCATIONAL_CHECKOUT": True,
            "DATABASE": str(tmp_path / "test.db"),
            "SECRET_KEY": "test-only",
        }
    )
    c = app.test_client()
    c.get("/")
    with c.session_transaction() as s:
        token = s["csrf"]
    c.environ_base["HTTP_X_CSRF_TOKEN"] = token
    return c


def customer():
    return dict(
        name="Taylor Example",
        email="taylor@example.com",
        phone="0300 0000000",
        address="12 Fictional Road",
        city="Demo City",
        postal_code="44000",
        country="Pakistan",
    )


def keys():
    return {
        "vigenere": "LEMON",
        "columnar": "ZEBRAS",
        "vigenere2": "ORANGE",
        "columnar2": "CIPHER",
    }


def test_all_page_and_auth_routes(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/api/orders").status_code == 401
    assert client.post("/api/setup", json={"password": "short"}).status_code == 400
    assert (
        client.post("/api/setup", json={"password": "test-password-123"}).status_code
        == 200
    )
    assert (
        client.post("/api/setup", json={"password": "test-password-123"}).status_code
        == 400
    )
    assert client.post("/api/logout", json={}).status_code == 200
    assert client.post("/api/login", json={"password": "incorrect"}).status_code == 401
    assert (
        client.post("/api/login", json={"password": "test-password-123"}).status_code
        == 200
    )


@pytest.mark.parametrize("mode", MODES)
def test_order_workflow(client, mode):
    client.post("/api/setup", json={"password": "test-password-123"})
    client.post("/api/order-settings", json={"mode": mode})
    r = client.post(
        "/api/orders",
        json={
            "mode": mode,
            "keys": keys(),
            "customer": customer(),
            "payment": {"method": "cod"},
            "items": [{"id": 1, "qty": 2}],
            "note": "Fictional note 😀",
        },
    )
    assert r.status_code == 200
    oid = r.json["id"]
    assert r.json["total"] == 2400
    rows = client.get("/api/orders").json["orders"]
    assert len(rows) == 1
    assert "Fictional note" not in rows[0]["ciphertext"]
    assert "keys" not in rows[0]
    recovered = client.post(f"/api/orders/{oid}/decrypt", json={"keys": keys()})
    assert recovered.json["verified"]
    assert recovered.json["payload"]["note"] == "Fictional note 😀"
    bad = keys()
    bad["vigenere"] = "WRONG"
    bad["columnar"] = "WRONG"
    assert client.post(f"/api/orders/{oid}/decrypt", json={"keys": bad}).json[
        "verified"
    ]


def test_file_exact_bytes(client):
    raw = b"\xef\xbb\xbfFirst Line\r\nSecond\tline\x00" + "اردو 😀".encode()

    def call(raw, operation):
        return client.post(
            "/api/file",
            data={
                "file": (io.BytesIO(raw), "sample.txt"),
                "keys": json.dumps(keys()),
                "mode": "double",
                "operation": operation,
            },
        )

    encrypted = call(raw, "encrypt")
    assert encrypted.status_code == 200
    decrypted = call(encrypted.json["output"].encode(), "decrypt")
    assert decrypted.json["output"].encode() == raw
    assert call(b"\xff", "encrypt").status_code == 400


def test_byte_container(client):
    raw = bytes(range(256))

    def call(raw, operation, k=None):
        return client.post(
            "/api/bytes",
            data={
                "file": (io.BytesIO(raw), "sample"),
                "keys": json.dumps(k or keys()),
                "operation": operation,
            },
        )

    r = call(raw, "encrypt")
    assert r.status_code == 200
    container = r.json["container"].encode()
    out = call(container, "decrypt")
    assert out.json["verified"]
    import base64

    assert base64.b64decode(out.json["data"]) == raw
    wrong = keys()
    wrong["vigenere"] = "WRONG"
    assert call(container, "decrypt", wrong).status_code == 400


def test_api_analysis_report_benchmark(client):
    d = {
        "mode": "hybrid",
        "keys": keys(),
        "text": "The students meet in the library. " * 5,
    }
    r = client.post("/api/experiment", json=d)
    assert r.json["verified"]
    ct = r.json["ciphertext"]
    out = client.post("/api/experiment", json={**d, "text": ct, "operation": "decrypt"})
    assert out.json["recovered"] == d["text"]
    assert len(client.post("/api/attacks", json={"budget": 12}).json["rows"]) == 4
    assert client.post("/api/attacks", json={"budget": 10000}).status_code == 400
    b = client.post("/api/benchmark", json=d)
    assert len(b.json["rows"]) == 8
    pdf = client.post("/api/report", json=d)
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")


def test_csrf_and_input_validation(client):
    client.environ_base.pop("HTTP_X_CSRF_TOKEN")
    assert client.post("/api/orders", json={}).status_code == 403


def test_invalid_cart(client):
    for items in [
        [],
        [{"id": 999, "qty": 1}],
        [{"id": 1, "qty": -1}],
        [{"id": 1, "qty": True}],
    ]:
        assert (
            client.post(
                "/api/orders",
                json={
                    "customer": customer(),
                    "payment": {"method": "cod"},
                    "items": items,
                    "keys": keys(),
                    "mode": "hybrid",
                },
            ).status_code
            == 400
        )


@pytest.mark.parametrize(
    "mode,selected",
    [("vigenere", {"vigenere": "LEMON"}), ("columnar", {"columnar": "ZEBRAS"})],
)
def test_only_selected_keys_are_needed(client, mode, selected):
    result = client.post(
        "/api/experiment",
        json={"text": "Attack at dawn!", "mode": mode, "keys": selected},
    )
    assert result.status_code == 200
    assert set(result.json["statistics"]) == {"Plaintext", "Final ciphertext"}
    assert result.json["visualizer"] is None
    assert result.json["verified"]


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"text": 123},
        {"keys": []},
        {
            "customer": customer(),
            "payment": {"method": "cod"},
            "items": ["not-an-object"],
        },
        {"password": 123},
    ],
)
def test_malformed_inputs_return_actionable_400(client, body):
    endpoint = "/api/orders" if "items" in body else "/api/experiment"
    result = client.post(endpoint, json=body)
    assert result.status_code == 400
    assert isinstance(result.json["error"], str)


def test_report_missing_mode_uses_default(client):
    result = client.post(
        "/api/report", json={"text": "Synthetic message.", "keys": keys()}
    )
    assert result.status_code == 200
    assert result.data.startswith(b"%PDF")


def test_real_frequency_attack_and_partial_example(client):
    from cipherx.cryptanalysis import recover_vigenere, learning_demo

    original = learning_demo()["original"]
    ciphertext = vigenere(original, "AZURE")
    recovered = recover_vigenere(ciphertext, 5)
    assert recovered["key"] == "AZURE"
    assert recovered["recovered"] == original
    assert recovered["attempts"] == 130
    for step in recovered["steps"]:
        assert len(step["candidates"]) == 4
        assert step["candidates"][0]["score"] <= step["candidates"][1]["score"]
    full = client.post("/api/attack-demo", json={"sample": "campus", "length": 1400})
    assert full.json["accuracy"] == 100
    partial = client.post(
        "/api/attack-demo", json={"sample": "delivery", "length": 120}
    )
    assert not partial.json["exact"]
    assert 0 < partial.json["letter_accuracy"] < 100
    assert client.post("/api/attack-demo", json={"length": 999999}).status_code == 400


def test_ambiguous_frequency_guesses_are_not_lucky_successes():
    from cipherx.cryptanalysis import ranked_guess, balanced_comparison

    for key in ("AB", "BA"):
        ct = columnar(
            "The fictional campus library contains many interesting books.", key
        )
        result = ranked_guess(ct, "columnar", 2)
        assert result["ambiguous"]
        assert result["recovered"] == ""
    rows = balanced_comparison(12)["rows"]
    assert [row["cases"] for row in rows] == [36, 24, 72, 432]
    assert rows[1]["success_rate"] == 0
    assert rows[1]["ambiguous_rate"] == 100
    assert rows[-1]["coverage"] == pytest.approx(100 / 3)


def test_new_orders_do_not_publish_plaintext_hash_or_use_shopper_keys(client):
    import sqlite3

    client.post("/api/setup", json={"password": "test-password-123"})
    client.post("/api/order-settings", json={"mode": "double"})
    response = client.post(
        "/api/orders",
        json={
            "mode": "vigenere",
            "keys": {"vigenere": "A"},
            "customer": customer(),
            "payment": {"method": "cod"},
            "items": [{"id": 1, "qty": 1}],
        },
    )
    assert response.json["mode"] == "double"
    oid = response.json["id"]
    connection = sqlite3.connect(client.application.config["DATABASE"])
    row = connection.execute(
        "SELECT sha256,record_mac,plaintext_tag FROM orders WHERE id=?", (oid,)
    ).fetchone()
    assert row[0] is None
    assert len(row[1]) == len(row[2]) == 64
    assert client.post(f"/api/orders/{oid}/decrypt", json={}).json["authenticated"]
    connection.execute("UPDATE orders SET total=total+1 WHERE id=?", (oid,))
    connection.commit()
    result = client.post(f"/api/orders/{oid}/decrypt", json={})
    assert result.status_code == 400
    assert "authentication failed" in result.json["error"]
    connection.execute("UPDATE orders SET record_mac=NULL WHERE id=?", (oid,))
    connection.commit()
    assert client.post(f"/api/orders/{oid}/decrypt", json={}).status_code == 400
    connection.close()


def test_file_reference_verification_and_mismatch(client):
    def compare(right):
        return client.post(
            "/api/verify-files",
            data={
                "original": (io.BytesIO(b"Hello\r\n"), "original.txt"),
                "recovered": (io.BytesIO(right), "recovered.txt"),
            },
        )

    assert compare(b"Hello\r\n").json["verified"]
    assert not compare(b"Hello\n").json["verified"]


def test_legacy_database_migrates_without_losing_orders(tmp_path):
    import sqlite3

    database = tmp_path / "legacy.sqlite3"
    original = json.dumps({"note": "Fictional legacy order"})
    connection = sqlite3.connect(database)
    connection.execute(
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, created TEXT, mode TEXT, ciphertext TEXT, sha256 TEXT, total INTEGER)"
    )
    connection.execute(
        "INSERT INTO orders VALUES(1,?,?,?,?,?)",
        (
            "2026-10-24",
            "hybrid",
            transform(original, "hybrid", Keys()),
            digest(original.encode()),
            1200,
        ),
    )
    connection.commit()
    connection.close()
    app = create_app({"TESTING": True, "DATABASE": str(database), "SECRET_KEY": "test"})
    client = app.test_client()
    client.get("/")
    with client.session_transaction() as session:
        client.environ_base["HTTP_X_CSRF_TOKEN"] = session["csrf"]
    client.post("/api/setup", json={"password": "test-password-123"})
    row = client.get("/api/orders").json["orders"][0]
    assert row["legacy"]
    recovered = client.post("/api/orders/1/decrypt", json={"keys": keys()})
    assert recovered.json["verified"]
    assert not recovered.json["authenticated"]


def test_checkout_required_and_card_not_retained(client):
    client.post("/api/setup", json={"password": "test-password-123"})
    body = dict(
        items=[dict(id=1, qty=1)],
        customer=customer(),
        payment=dict(
            method="demo_card",
            cardholder="Taylor Example",
            card_number="4242 4242 4242 4242",
            expiry="12/30",
            cvv="123",
        ),
    )
    response = client.post("/api/orders", json=body)
    assert response.status_code == 200
    payload = client.post(f"/api/orders/{response.json['id']}/decrypt", json={}).json[
        "payload"
    ]
    assert payload["customer"] == customer()
    assert payload["payment"]["last4"] == "4242"
    assert "card_number" not in payload["payment"] and "cvv" not in payload["payment"]
    body["payment"]["card_number"] = "4000 0000 0000 0000"
    assert client.post("/api/orders", json=body).status_code == 400
    del body["customer"]
    assert client.post("/api/orders", json=body).status_code == 400


def test_image_recovery_preview_filename_and_wrong_key(client):
    from PIL import Image

    stream = io.BytesIO()
    Image.new("RGB", (8, 8), "red").save(stream, format="PNG")
    original = stream.getvalue()
    encrypted = client.post(
        "/api/bytes",
        data=dict(
            file=(io.BytesIO(original), "photo.png"),
            keys=json.dumps(keys()),
            operation="encrypt",
        ),
    ).json
    assert encrypted["image_preview"].startswith("data:image/png;base64,")

    def recover(k):
        return client.post(
            "/api/bytes",
            data=dict(
                file=(io.BytesIO(encrypted["container"].encode()), "image.cxbytes"),
                keys=json.dumps(k),
                operation="decrypt",
            ),
        )

    result = recover(keys()).json
    import base64

    assert base64.b64decode(result["data"]) == original
    assert result["filename"] == "photo.png"
    assert result["image_preview"] and result["algorithm_ms"] >= 0
    bad = keys()
    bad["vigenere"] = "WRONG"
    assert recover(bad).status_code == 400


def test_order_photo_scenario_authentication_and_tampering(client):
    import base64
    import sqlite3
    from PIL import Image

    stream = io.BytesIO()
    Image.new("RGB", (12, 12), "blue").save(stream, format="PNG")
    raw = stream.getvalue()
    body = dict(
        customer=customer(),
        payment=dict(method="cod"),
        items=[dict(id=1, qty=1)],
        receipt=dict(filename="demo-receipt.png", data=base64.b64encode(raw).decode()),
    )
    response = client.post("/api/orders", json=body)
    assert response.status_code == 200
    assert response.json["receipt_attached"]
    oid = response.json["id"]
    endpoint = f"/api/orders/{oid}/receipt/decrypt"
    assert client.post(endpoint, json={}).status_code == 401
    client.post("/api/setup", json=dict(password="test-password-123"))
    recovered = client.post(endpoint, json={})
    assert recovered.status_code == 200
    assert base64.b64decode(recovered.json["data"]) == raw
    assert recovered.json["filename"] == "demo-receipt.png"
    assert recovered.json["verified"] and recovered.json["image_preview"]
    assert client.post("/api/orders/999/receipt/decrypt", json={}).status_code == 404
    database = client.application.config["DATABASE"]
    with sqlite3.connect(database) as conn:
        stored = conn.execute(
            "SELECT ciphertext FROM receipts WHERE order_id=?", (oid,)
        ).fetchone()[0]
        assert stored != raw
        conn.execute(
            "UPDATE receipts SET ciphertext=? WHERE order_id=?", (b"changed", oid)
        )
    assert client.post(endpoint, json={}).status_code == 400
    body["receipt"]["data"] = base64.b64encode(b"not an image").decode()
    assert client.post("/api/orders", json=body).status_code == 400


def wallet_body(provider="jazzcash", reference="DEMO-JC-1001"):
    import base64
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (10, 10), "green").save(buf, format="PNG")
    return dict(
        customer=customer(),
        payment=dict(
            method="online_wallet",
            provider=provider,
            sender_name="Alex Demo",
            transaction_id=reference,
        ),
        delivery_method="pickup",
        items=[dict(id=1, qty=2)],
        receipt=dict(
            filename="sample.png", data=base64.b64encode(buf.getvalue()).decode()
        ),
    )


@pytest.mark.parametrize("provider", ["jazzcash", "easypaisa"])
def test_wallet_receipt_required_duplicate_and_review(client, provider):
    body = wallet_body(provider)
    missing = dict(body)
    missing.pop("receipt")
    assert client.post("/api/orders", json=missing).status_code == 400
    body["receipt"]["data"] = "invalid"
    assert client.post("/api/orders", json=body).status_code == 400
    body = wallet_body(provider)
    response = client.post("/api/orders", json=body)
    assert response.status_code == 200
    assert response.json["payment_status"] == "pending_verification"
    oid = response.json["id"]
    assert client.post("/api/orders", json=body).status_code == 400
    endpoint = f"/api/orders/{oid}/payment-review"
    assert client.post(endpoint, json={}).status_code == 401
    client.post("/api/setup", json=dict(password="test-password-123"))
    assert len(client.get("/api/orders").json["orders"]) == 1
    recovered = client.post(f"/api/orders/{oid}/decrypt", json={}).json
    assert recovered["payload"]["delivery_method"] == "pickup"
    assert recovered["payload"]["payment"]["provider"] == provider
    assert recovered["payment_review"] is None
    decision = dict(
        decision="approved",
        note="Demo merchant record matches recipient, reference and Rs 2400.",
        checked_merchant_record=True,
    )
    missing_confirmation = dict(decision, checked_merchant_record=False)
    assert client.post(endpoint, json=missing_confirmation).status_code == 400
    assert (
        client.post(endpoint, json=dict(decision, decision="invented")).status_code
        == 400
    )
    assert client.post(endpoint, json=decision).status_code == 200
    assert (
        client.post(endpoint, json=dict(decision, decision="rejected")).status_code
        == 400
    )
    assert (
        client.post(f"/api/orders/{oid}/decrypt", json={}).json["payment_review"][
            "decision"
        ]
        == "approved"
    )


@pytest.mark.parametrize(
    "field,value", [("provider", "other"), ("transaction_id", "!"), ("sender_name", "")]
)
def test_wallet_invalid_fields(client, field, value):
    body = wallet_body()
    body["payment"][field] = value
    assert client.post("/api/orders", json=body).status_code == 400


def test_wallet_rejection_persists_after_restart(client):
    response = client.post("/api/orders", json=wallet_body(reference="DEMO-REJECT-1"))
    oid = response.json["id"]
    client.post("/api/setup", json=dict(password="test-password-123"))
    assert (
        client.post(
            f"/api/orders/{oid}/payment-review",
            json=dict(
                decision="rejected",
                note="Demo recipient mismatch.",
                checked_merchant_record=True,
            ),
        ).status_code
        == 200
    )
    app = create_app(
        dict(
            TESTING=True,
            DATABASE=client.application.config["DATABASE"],
            SECRET_KEY="test-only",
        )
    )
    c = app.test_client()
    c.get("/")
    with c.session_transaction() as session:
        token = session["csrf"]
    c.environ_base["HTTP_X_CSRF_TOKEN"] = token
    c.post("/api/login", json=dict(password="test-password-123"))
    recovered = c.post(f"/api/orders/{oid}/decrypt", json={}).json
    assert recovered["payment_review"]["decision"] == "rejected"
    assert c.post(f"/api/orders/{oid}/receipt/decrypt", json={}).json["verified"]


def test_tampered_receipt_cannot_be_approved(client):
    import sqlite3

    response = client.post("/api/orders", json=wallet_body(reference="DEMO-TAMPER"))
    oid = response.json["id"]
    client.post("/api/setup", json=dict(password="test-password-123"))
    with sqlite3.connect(client.application.config["DATABASE"]) as conn:
        conn.execute(
            "UPDATE receipts SET ciphertext=? WHERE order_id=?", (b"fake", oid)
        )
    assert (
        client.post(
            f"/api/orders/{oid}/payment-review",
            json=dict(
                decision="approved",
                note="Attempt review.",
                checked_merchant_record=True,
            ),
        ).status_code
        == 400
    )


def test_checkout_feature_discovery_markup(client):
    from html.parser import HTMLParser

    class Elements(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids = []

        def handle_starttag(self, tag, attrs):
            self.ids += [value for key, value in attrs if key == "id"]

    markup = client.get("/").get_data(as_text=True)
    parser = Elements()
    parser.feed(markup)
    assert len(parser.ids) == len(set(parser.ids))
    for element in [
        "wallet-fields",
        "wallet-provider",
        "wallet-reference",
        "wallet-sender",
        "order-receipt",
        "delivery-method",
        "frequency-chart",
        "analysis-panel",
        "photo-mode",
        "photo-decrypt-pane",
    ]:
        assert element in parser.ids
    assert "Frequency analysis &amp;" in markup or "Frequency analysis &" in markup
    assert "Distinctive features" in markup

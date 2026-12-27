"""CIPHER-X local educational web application. Run: python app.py."""

import base64
from functools import wraps
from contextlib import contextmanager
import io
import json
from pathlib import Path
import secrets
import sqlite3
from time import perf_counter
from datetime import datetime, timezone
from flask import Flask, render_template, request, session, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from cipherx.engine import Keys, MODES, transform, byte_transform, digest
from cipherx.analysis import analyze, attack_suite, benchmark
from cipherx.reporting import create_report
from cipherx.cryptanalysis import learning_demo, learning_summary
from cipherx.checkout import checkout_details
from werkzeug.utils import secure_filename
from cipherx.order_security import load_local_secrets, tag, matches

PRODUCTS = [
    dict(
        id=1,
        name="Research notebook",
        category="STATIONERY",
        price=1200,
        icon="▤",
        color="mint",
        description="A place for your next breakthrough.",
    ),
    dict(
        id=2,
        name="Campus cotton tee",
        category="APPAREL",
        price=2400,
        icon="T",
        color="peach",
        description="Everyday comfort. Experimental spirit.",
    ),
    dict(
        id=3,
        name="Studio headphones",
        category="TECH",
        price=6500,
        icon="Ω",
        color="lavender",
        description="Find focus in your own frequency.",
    ),
    dict(
        id=4,
        name="Everyday tote",
        category="ACCESSORIES",
        price=1800,
        icon="∪",
        color="sand",
        description="Carry ideas, books, and everything else.",
    ),
]


def create_app(test_config=None):
    """Build the local teaching app and migrate existing demo records safely."""
    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=3 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        DATABASE=str(Path(app.instance_path) / "cipherx.sqlite3"),
    )
    Path(app.instance_path).mkdir(exist_ok=True)
    secret_path = Path(app.instance_path) / "session.key"
    if not secret_path.exists():
        secret_path.write_text(secrets.token_hex(32))
        secret_path.chmod(0o600)
    app.secret_key = secret_path.read_text()
    if test_config:
        app.config.update(test_config)
    # Test databases get isolated secrets; ordinary runs keep secrets in instance/.
    order_keys, mac_secret = load_local_secrets(Path(app.config["DATABASE"]).parent)

    @contextmanager
    def db():
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    with db() as conn:
        conn.executescript(
            "CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, created TEXT, mode TEXT, ciphertext TEXT, sha256 TEXT, total INTEGER);"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS receipts (order_id INTEGER PRIMARY KEY, filename TEXT, ciphertext BLOB, reference TEXT, record_mac TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS wallet_references (provider TEXT, reference TEXT, order_id INTEGER, UNIQUE(provider,reference))"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS payment_reviews (order_id INTEGER PRIMARY KEY, decision TEXT, note TEXT, created TEXT)"
        )
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(orders)")}
        for name in ("record_mac", "plaintext_tag"):
            if name not in columns:
                conn.execute(f"ALTER TABLE orders ADD COLUMN {name} TEXT")

    legacy_path = Path(app.config["DATABASE"]).parent / "legacy-order-ids.json"
    if not legacy_path.exists():
        with db() as conn:
            legacy_ids = [
                row["id"]
                for row in conn.execute(
                    "SELECT id FROM orders WHERE record_mac IS NULL"
                )
            ]
        legacy_path.write_text(json.dumps(legacy_ids), encoding="utf-8")
    legacy_ids = set(json.loads(legacy_path.read_text(encoding="utf-8")))

    def order_mode():
        with db() as conn:
            row = conn.execute(
                "SELECT value FROM settings WHERE name='order_mode'"
            ).fetchone()
        return row["value"] if row else "hybrid"

    def configured():
        with db() as conn:
            return conn.execute(
                "SELECT value FROM settings WHERE name='admin_hash'"
            ).fetchone()

    def admin(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not session.get("admin"):
                return jsonify(error="Sign in as administrator first."), 401
            return fn(*a, **kw)

        return wrapper

    def payload_keys(data):
        raw = data.get("keys", {})
        if not isinstance(raw, dict):
            raise ValueError("Keys must be an object containing text values.")
        if any(not isinstance(value, str) for value in raw.values()):
            raise ValueError("Every key must be text.")
        return Keys(
            **{
                k: raw.get(k, "")
                for k in ("vigenere", "columnar", "vigenere2", "columnar2")
            }
        )

    def json_body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("Send a JSON object with the required fields.")
        for field in ("text", "mode", "operation", "password"):
            if field in data and not isinstance(data[field], str):
                raise ValueError(f"{field.capitalize()} must be text.")
        if "mode" in data and data["mode"] not in MODES:
            raise ValueError("Choose a supported encryption mode.")
        if "keys" in data:
            payload_keys(data)
        return data

    @app.before_request
    def csrf():
        if request.method == "POST" and (
            not session.get("csrf")
            or request.headers.get("X-CSRF-Token") != session.get("csrf")
        ):
            return jsonify(error="Session expired. Reload this page."), 403

    @app.after_request
    def headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        return response

    @app.errorhandler(ValueError)
    def invalid(e):
        return jsonify(error=str(e)), 400

    @app.errorhandler(413)
    def too_large(e):
        return jsonify(error="Maximum request size is 3 MB; use files up to 1 MB."), 413

    @app.get("/")
    def index():
        session.setdefault("csrf", secrets.token_hex(24))
        return render_template("index.html", csrf=session["csrf"], products=PRODUCTS)

    @app.get("/api/status")
    def status():
        return jsonify(
            configured=bool(configured()),
            admin=bool(session.get("admin")),
            order_mode=order_mode(),
        )

    @app.post("/api/setup")
    def setup():
        if configured():
            raise ValueError("Administrator is already configured. Use sign in.")
        password = json_body().get("password", "")
        if len(password) < 12 or len(password) > 256:
            raise ValueError("Choose a password with 12-256 characters.")
        with db() as conn:
            conn.execute(
                "INSERT INTO settings VALUES ('admin_hash',?)",
                (generate_password_hash(password),),
            )
        session["admin"] = True
        return jsonify(ok=True)

    @app.post("/api/login")
    def login():
        row = configured()
        if not row or not check_password_hash(
            row["value"], json_body().get("password", "")
        ):
            return jsonify(error="Incorrect administrator password."), 401
        session["admin"] = True
        return jsonify(ok=True)

    @app.post("/api/logout")
    def logout():
        session.pop("admin", None)
        return jsonify(ok=True)

    @app.post("/api/experiment")
    def run():
        d = json_body()
        text = d.get("text", "")
        if len(text.encode()) > 1048576:
            raise ValueError("Text must be at most 1 MB.")
        keys = payload_keys(d)
        mode = d.get("mode", "hybrid")
        if d.get("operation") == "decrypt":
            start = perf_counter()
            recovered = transform(text, mode, keys, True)
            return jsonify(
                recovered=recovered, decrypt_ms=(perf_counter() - start) * 1000
            )
        result = analyze(text, mode, keys)
        result["input_bytes"] = len(text.encode())
        return jsonify(result)

    @app.post("/api/verify-files")
    def verify_files():
        """Compare recovered bytes with an original supplied as a trusted reference."""
        original = request.files.get("original")
        recovered = request.files.get("recovered")
        if not original or not recovered:
            raise ValueError("Choose both the original file and recovered file.")
        left, right = original.read(), recovered.read()
        if max(len(left), len(right)) > 1048576:
            raise ValueError("Each file must be at most 1 MB.")
        return jsonify(
            verified=left == right,
            original_sha256=digest(left),
            recovered_sha256=digest(right),
        )

    @app.post("/api/file")
    def file():
        start = perf_counter()
        f = request.files.get("file")
        if not f:
            raise ValueError("Select a UTF-8 text file.")
        raw = f.read()
        if len(raw) > 1048576:
            raise ValueError("File must be at most 1 MB.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(
                "Text mode accepts UTF-8 only. Use the byte laboratory for binary files."
            )
        read_ms = (perf_counter() - start) * 1000
        keys = payload_keys({"keys": json.loads(request.form["keys"])})
        mode = request.form.get("mode", "hybrid")
        start = perf_counter()
        output = transform(text, mode, keys, request.form.get("operation") == "decrypt")
        algorithm_ms = (perf_counter() - start) * 1000
        start = perf_counter()
        out = output.encode("utf-8")
        encode_ms = (perf_counter() - start) * 1000
        return jsonify(
            output=output,
            sha256=digest(raw),
            output_sha256=digest(out),
            read_decode_ms=read_ms,
            algorithm_ms=algorithm_ms,
            encode_ms=encode_ms,
            total_processing_ms=read_ms + algorithm_ms + encode_ms,
        )

    @app.post("/api/order-settings")
    @admin
    def order_settings():
        data = json_body()
        mode = data.get("mode", "hybrid")
        if mode not in MODES:
            raise ValueError("Choose a valid encryption mode.")
        with db() as conn:
            conn.execute(
                "INSERT INTO settings(name,value) VALUES('order_mode',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (mode,),
            )
        return jsonify(mode=mode)

    @app.post("/api/orders")
    def order():
        if not app.config.get('LEGACY_EDUCATIONAL_CHECKOUT', False):
            return app.view_functions['secure.create']()
        d = json_body()
        items = d.get("items", [])
        if not isinstance(items, list) or not items or len(items) > 20:
            raise ValueError("Add a product to the cart (maximum 20 lines).")
        lines = []
        total = 0
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(
                    "Every cart item must contain a product id and quantity."
                )
            pid = item.get("id")
            qty = item.get("qty")
            if type(pid) != int or type(qty) != int or not 1 <= qty <= 20:
                raise ValueError("Invalid cart quantity.")
            product = next((p for p in PRODUCTS if p["id"] == pid), None)
            if not product:
                raise ValueError("Unknown product.")
            lines.append(
                {
                    "product": product["name"],
                    "quantity": qty,
                    "unit_price": product["price"],
                }
            )
            total += qty * product["price"]
        note = d.get("note", "")
        if not isinstance(note, str) or len(note) > 500:
            raise ValueError("Demo note must be at most 500 characters.")
        customer, payment = checkout_details(d)
        delivery = d.get("delivery_method", "standard")
        if delivery not in ("standard", "pickup"):
            raise ValueError("Choose standard delivery or campus pickup.")
        receipt = d.get("receipt")
        receipt_values = None
        if receipt is not None:
            if not isinstance(receipt, dict):
                raise ValueError("Choose a valid demo receipt image.")
            try:
                raw_receipt = base64.b64decode(receipt["data"], validate=True)
            except (ValueError, TypeError, KeyError):
                raise ValueError("Invalid receipt image data.")
            if len(raw_receipt) > 1048576 or not image_preview(raw_receipt):
                raise ValueError("Receipt must be a readable image up to 1 MB.")
            receipt_name = (
                secure_filename(str(receipt.get("filename", "receipt.png")))
                or "receipt.png"
            )
            receipt_start = perf_counter()
            receipt_ct = byte_transform(raw_receipt, order_keys)
            receipt_ms = (perf_counter() - receipt_start) * 1000
            receipt_reference = tag(
                mac_secret, "receipt-original-v1", [digest(raw_receipt)]
            )
            receipt_values = receipt_name, receipt_ct, receipt_reference
        payload = json.dumps(
            dict(
                customer=customer,
                delivery_method=delivery,
                payment=payment,
                total=total,
                currency="PKR",
                receipt_attached=receipt_values is not None,
                note=note,
                items=lines,
            ),
            ensure_ascii=False,
        )
        mode = order_mode()
        start = perf_counter()
        ciphertext = transform(payload, mode, order_keys)
        encrypt_ms = (perf_counter() - start) * 1000
        created = datetime.now(timezone.utc).isoformat(timespec="seconds")
        record_mac = ""
        reference = tag(mac_secret, "plaintext-reference-v1", [payload])
        with db() as conn:
            cursor = conn.execute(
                "INSERT INTO orders(created,mode,ciphertext,sha256,total,record_mac,plaintext_tag) VALUES(?,?,?,?,?,?,?)",
                (created, mode, ciphertext, None, total, record_mac, reference),
            )
            oid = cursor.lastrowid
            if payment["method"] == "online_wallet":
                try:
                    conn.execute(
                        "INSERT INTO wallet_references VALUES(?,?,?)",
                        (
                            payment["provider"],
                            tag(
                                mac_secret,
                                "wallet-reference-v1",
                                [payment["provider"], payment["transaction_id"]],
                            ),
                            oid,
                        ),
                    )
                except sqlite3.IntegrityError:
                    raise ValueError(
                        "This wallet transaction reference is already attached to an order. Use a new reference."
                    )
            record_mac = tag(
                mac_secret,
                "ciphertext-record-v1",
                [oid, created, mode, total, ciphertext],
            )
            conn.execute("UPDATE orders SET record_mac=? WHERE id=?", (record_mac, oid))
            if receipt_values:
                name, ciphertext_bytes, reference_bytes = receipt_values
                receipt_mac = tag(
                    mac_secret,
                    "receipt-record-v1",
                    [
                        oid,
                        name,
                        base64.b64encode(ciphertext_bytes).decode(),
                        reference_bytes,
                    ],
                )
                conn.execute(
                    "INSERT INTO receipts VALUES(?,?,?,?,?)",
                    (oid, name, ciphertext_bytes, reference_bytes, receipt_mac),
                )
        return jsonify(
            id=oid,
            total=total,
            mode=mode,
            ciphertext=ciphertext,
            encrypt_ms=encrypt_ms,
            payment_status=payment["status"],
            receipt_attached=receipt_values is not None,
            receipt_encrypt_ms=receipt_ms if receipt_values else None,
        )

    @app.post("/api/orders/<int:oid>/receipt/decrypt")
    @admin
    def recover_receipt(oid):
        with db() as conn:
            row = conn.execute(
                "SELECT * FROM receipts WHERE order_id=?", (oid,)
            ).fetchone()
        if not row:
            return jsonify(error="No receipt attached to this order."), 404
        expected = tag(
            mac_secret,
            "receipt-record-v1",
            [
                oid,
                row["filename"],
                base64.b64encode(row["ciphertext"]).decode(),
                row["reference"],
            ],
        )
        if not matches(expected, row["record_mac"]):
            raise ValueError("Receipt authentication failed: stored data has changed.")
        start = perf_counter()
        raw = byte_transform(row["ciphertext"], order_keys, True)
        elapsed = (perf_counter() - start) * 1000
        if not matches(
            tag(mac_secret, "receipt-original-v1", [digest(raw)]), row["reference"]
        ):
            raise ValueError("Receipt recovery verification failed.")
        return jsonify(
            data=base64.b64encode(raw).decode(),
            filename=row["filename"],
            image_preview=image_preview(raw),
            verified=True,
            decrypt_ms=elapsed,
        )

    @app.get("/api/orders")
    @admin
    def orders():
        with db() as conn:
            rows = conn.execute(
                "SELECT * FROM orders ORDER BY id DESC LIMIT 100"
            ).fetchall()
        return jsonify(
            orders=[
                {k: row[k] for k in ("id", "created", "mode", "ciphertext", "total")}
                | {"legacy": not bool(row["record_mac"]) and row["id"] in legacy_ids}
                for row in rows
            ]
        )

    @app.post("/api/orders/<int:oid>/decrypt")
    @admin
    def decrypt_order(oid):
        with db() as conn:
            row = conn.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
        if not row:
            return jsonify(error="Order not found."), 404
        legacy = not bool(row["record_mac"]) and oid in legacy_ids
        if not legacy:
            expected = tag(
                mac_secret,
                "ciphertext-record-v1",
                [oid, row["created"], row["mode"], row["total"], row["ciphertext"]],
            )
            if not isinstance(row["record_mac"], str) or not matches(
                expected, row["record_mac"]
            ):
                raise ValueError(
                    "Record authentication failed. The stored record has changed or local secrets do not match."
                )
        keys = payload_keys(json_body()) if legacy else order_keys
        start = perf_counter()
        text = transform(row["ciphertext"], row["mode"], keys, True)
        elapsed = (perf_counter() - start) * 1000
        if legacy:
            if digest(text.encode()) != row["sha256"]:
                raise ValueError(
                    "Legacy reference mismatch. Enter the original keys in the studio."
                )
        elif not matches(
            tag(mac_secret, "plaintext-reference-v1", [text]), row["plaintext_tag"]
        ):
            raise ValueError("Recovered content does not match the keyed reference.")
        payload = json.loads(text)
        with db() as conn:
            review = conn.execute(
                "SELECT decision,note,created FROM payment_reviews WHERE order_id=?",
                (oid,),
            ).fetchone()
        return jsonify(
            payment_review=dict(review) if review else None,
            payload=payload,
            verified=True,
            authenticated=not legacy,
            legacy=legacy,
            decrypt_ms=elapsed,
        )

    @app.post("/api/orders/<int:oid>/payment-review")
    @admin
    def payment_review(oid):
        recovered = decrypt_order(oid)
        if isinstance(recovered, tuple):
            return recovered
        payload = recovered.get_json()["payload"]
        if payload.get("payment", {}).get("method") != "online_wallet":
            raise ValueError("Only online wallet orders require wallet payment review.")
        receipt_check = recover_receipt(oid)
        if isinstance(receipt_check, tuple):
            return receipt_check
        data = json_body()
        decision, note = data.get("decision"), data.get("note", "")
        if (
            decision not in ("approved", "rejected")
            or not isinstance(note, str)
            or not 1 <= len(note.strip()) <= 300
        ):
            raise ValueError(
                "Choose approve/reject and enter a review note (1–300 characters)."
            )
        if data.get("checked_merchant_record") is not True:
            raise ValueError(
                "Confirm that you checked the merchant transaction record, amount and reference; a screenshot alone is not payment proof."
            )
        with db() as conn:
            if not conn.execute(
                "SELECT order_id FROM receipts WHERE order_id=?", (oid,)
            ).fetchone():
                raise ValueError("A receipt is required before payment review.")
            try:
                conn.execute(
                    "INSERT INTO payment_reviews VALUES(?,?,?,?)",
                    (
                        oid,
                        decision,
                        note.strip(),
                        datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    ),
                )
            except sqlite3.IntegrityError:
                raise ValueError("This order already has a final payment review.")
        return jsonify(decision=decision, simulated=True)

    @app.post("/api/attack-demo")
    def attack_demo():
        data = json_body()
        return jsonify(
            learning_demo(data.get("sample", "campus"), data.get("length", 1400))
        )

    @app.post("/api/attacks")
    def attacks():
        budget = json_body().get("budget", 12)
        if type(budget) != int or not 1 <= budget <= 36:
            raise ValueError("Budget must be between 1 and 36.")
        return jsonify(attack_suite(budget))

    @app.post("/api/benchmark")
    def bench():
        d = json_body()
        sizes = (1024, 10240, 102400, 1048576) if d.get("full") else (1024, 10240)
        return jsonify(
            rows=benchmark(Keys(), sizes=sizes),
            method="Algorithm only; perf_counter; three repeats and one warm-up. Fixed ASCII input. File I/O and HTTP excluded.",
        )

    @app.post("/api/report")
    def report():
        d = json_body()
        text = d.get("text", "")
        if len(text.encode()) > 1048576:
            raise ValueError("Text must be at most 1 MB.")
        mode = d.get("mode", "hybrid")
        selected_keys = payload_keys(d)
        r = analyze(text, mode, selected_keys)
        r["input_bytes"] = len(text.encode())
        # Comparisons use independent public demonstration keys, not unused fields.
        pdf = create_report(
            mode,
            r,
            attack_suite(12),
            benchmark(Keys(), sizes=(1024, 10240)),
            guided=learning_summary(),
        )
        return send_file(
            io.BytesIO(pdf),
            mimetype="application/pdf",
            as_attachment=True,
            download_name="CIPHER-X-report.pdf",
        )

    def image_preview(raw):
        from PIL import Image, UnidentifiedImageError

        try:
            with Image.open(io.BytesIO(raw)) as img:
                if img.width * img.height > 16000000:
                    return None
                img.thumbnail((640, 640))
                buf = io.BytesIO()
                img.convert("RGBA").save(buf, format="PNG")
                return (
                    "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
                )
        except (OSError, ValueError, Image.DecompressionBombError):
            return None

    @app.post("/api/bytes")
    def bytes_lab():
        from PIL import Image

        start = perf_counter()
        f = request.files.get("file")
        if not f:
            raise ValueError("Choose an image or byte container.")
        raw = f.read()
        if len(raw) > 1500000:
            raise ValueError("File is too large.")
        keys = payload_keys({"keys": json.loads(request.form["keys"])})
        if request.form.get("operation") == "decrypt":
            try:
                envelope = json.loads(raw)
                if envelope["format"] != "cipherx-bytes-v1":
                    raise ValueError()
                ct = base64.b64decode(envelope["ciphertext"], validate=True)
                original_hash = envelope["sha256"]
            except (ValueError, KeyError, TypeError):
                raise ValueError("Select a valid CIPHER-X byte container.")
            algorithm_start = perf_counter()
            out = byte_transform(ct, keys, True)
            algorithm_ms = (perf_counter() - algorithm_start) * 1000
            if digest(out) != original_hash:
                raise ValueError("Hash mismatch. Check keys or container content.")
            return jsonify(
                data=base64.b64encode(out).decode(),
                filename=secure_filename(
                    str(envelope.get("filename", "recovered-original.bin"))
                )
                or "recovered-original.bin",
                algorithm_ms=algorithm_ms,
                image_preview=image_preview(out),
                verified=True,
                sha256=digest(out),
                processing_ms=(perf_counter() - start) * 1000,
            )
        if len(raw) > 1048576:
            raise ValueError("Input must be at most 1 MB.")
        algorithm_start = perf_counter()
        ct = byte_transform(raw, keys)
        algorithm_ms = (perf_counter() - algorithm_start) * 1000
        envelope = json.dumps(
            dict(
                format="cipherx-bytes-v1",
                filename=secure_filename(f.filename or "original.bin"),
                ciphertext=base64.b64encode(ct).decode(),
                sha256=digest(raw),
            )
        )
        preview = ct[:65536].ljust(65536, b"\0")
        image = Image.frombytes("L", (256, 256), preview)
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        return jsonify(
            container=envelope,
            algorithm_ms=algorithm_ms,
            image_preview=image_preview(raw),
            preview="data:image/png;base64,"
            + base64.b64encode(buf.getvalue()).decode(),
            sha256=digest(raw),
            processing_ms=(perf_counter() - start) * 1000,
        )

    from cipherx.secure_app import install
    install(app, PRODUCTS)
    return app


if __name__ == "__main__":
    print(
        "CIPHER-X: open http://localhost:5000 in your browser. Local demonstration only."
    )
    create_app().run(host="127.0.0.1", port=5000, debug=False)

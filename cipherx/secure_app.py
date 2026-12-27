"""Defensive prototype API; separate modern tables preserve legacy records."""

import base64
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from threading import RLock
from time import perf_counter, time

from cryptography.exceptions import InvalidTag
from flask import (
    Blueprint,
    g,
    jsonify,
    render_template,
    request,
    send_from_directory,
    session,
)
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit
from . import cipher_search
from . import modern_crypto as crypto
from . import passkeys
from . import transparency
from .checkout import checkout_details
from .fraudshield import analyze


def install(app, products):
    bp = Blueprint("secure", __name__)
    root = Path(app.config["DATABASE"]).parent
    path = root / "modern-host-keys.json"
    if not path.exists():
        with path.open("x", encoding="utf-8") as f:
            json.dump(
                dict(
                    identities={
                        r: crypto.recipient()
                        for r in ("owner", "courier", "accountant")
                    },
                    audit=crypto.b64(os.urandom(32)),
                ),
                f,
            )
        path.chmod(0o600)
    keys = json.loads(path.read_text())
    identities = keys["identities"]
    audit_key = crypto.unb64(keys["audit"])

    @contextmanager
    def connect():
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    lock = RLock()
    checkpoint_path = root / "checkpoints" / "audit-head.json"
    checkpoint_path.parent.mkdir(exist_ok=True)
    with connect() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS modern_users(name TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS modern_orders(id TEXT PRIMARY KEY, delivery TEXT NOT NULL, payment TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS modern_receipts(order_id TEXT PRIMARY KEY, analysis TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS modern_audit(sequence INTEGER PRIMARY KEY, record TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS modern_checkpoints(sequence INTEGER PRIMARY KEY, record TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS modern_login_attempts(name TEXT PRIMARY KEY, attempts INTEGER NOT NULL, until REAL NOT NULL);
        """)
        if (
            not checkpoint_path.exists()
            and not conn.execute("SELECT 1 FROM modern_audit LIMIT 1").fetchone()
        ):
            checkpoint_path.write_text(json.dumps(audit.checkpoint([], audit_key)))
    searcher = cipher_search.CipherSearch(
        root, connect, identities, app.config.get("SEARCH_KEY_FILE")
    )
    app.extensions["cipher_search"] = searcher

    def external_verification(records):
        if not checkpoint_path.exists():
            return dict(passed=False, reason="Independent checkpoint is missing")
        try:
            cp = json.loads(checkpoint_path.read_text())
            seq = cp["body"]["sequence"]
            if type(seq) is not int or seq < 0:
                raise ValueError("Invalid sequence")
        except (ValueError, KeyError, TypeError):
            return dict(passed=False, reason="Independent checkpoint is malformed")
        return audit.verify(records[:seq], audit_key, cp)

    @app.before_request
    def modern_guard():
        if not request.path.startswith("/api/v3/") and request.path != "/api/orders":
            return
        if request.method == "POST":
            if not isinstance(request.get_json(silent=True), dict):
                raise ValueError("Request must contain a JSON object")
            lock.acquire()
            g.modern_lock = True
            with connect() as conn:
                records = [
                    json.loads(r[0])
                    for r in conn.execute(
                        "SELECT record FROM modern_audit ORDER BY sequence"
                    )
                ]
                latest = conn.execute(
                    "SELECT record FROM modern_checkpoints ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
            check = external_verification(records)
            if (
                not check["passed"]
                or latest
                and not audit.verify(records, audit_key, json.loads(latest[0]))[
                    "passed"
                ]
            ):
                return jsonify(
                    error="Audit integrity check failed; writes are blocked"
                ), 409

    @app.after_request
    def preserve_checkpoint(response):
        if getattr(g, "modern_lock", False) and response.status_code < 400:
            with connect() as conn:
                row = conn.execute(
                    "SELECT record FROM modern_checkpoints ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
            if row:
                temporary = checkpoint_path.with_suffix(".tmp")
                temporary.write_text(row[0])
                os.replace(temporary, checkpoint_path)
        return response

    @app.teardown_request
    def release_lock(error):
        if getattr(g, "modern_lock", False):
            g.modern_lock = False
            lock.release()

    @bp.errorhandler(InvalidTag)
    def authentication_error(error):
        return jsonify(error="Encrypted record authentication failed"), 409

    @bp.errorhandler(sqlite3.IntegrityError)
    def conflict(error):
        return jsonify(error="The requested record already exists"), 409

    @bp.errorhandler(KeyError)
    @bp.errorhandler(TypeError)
    def invalid_request(error):
        return jsonify(error="Invalid or missing request fields"), 400

    def log(conn, event, resource=None, result="success"):
        records = [
            json.loads(r[0])
            for r in conn.execute("SELECT record FROM modern_audit ORDER BY sequence")
        ]
        audit.append(
            records,
            audit_key,
            event,
            session.get("user", "shopper"),
            session.get("role", "customer"),
            datetime.now(timezone.utc).isoformat(),
            resource=resource,
            result=result,
        )
        conn.execute(
            "INSERT INTO modern_audit VALUES(?,?)",
            (len(records), json.dumps(records[-1])),
        )
        conn.execute(
            "INSERT INTO modern_checkpoints VALUES(?,?)",
            (len(records), json.dumps(audit.checkpoint(records, audit_key))),
        )

    def allowed(*roles):
        def decorator(fn):
            @wraps(fn)
            def wrapped(*args, **kwargs):
                if session.get("role") not in roles:
                    return jsonify(error="Role is not authorized"), 403
                return fn(*args, **kwargs)

            return wrapped

        return decorator

    @bp.get("/secure")
    def home():
        session.setdefault("csrf", secrets.token_hex(24))
        project_dir = Path(__file__).resolve().parents[1]
        reports = [(name, label) for name, label in (
            ("CIPHER-X_Final_Project_Report.docx", "Word report"),
            ("CIPHER-X_Final_Project_Report.pdf", "PDF report"),
            ("CIPHER-X_Viva_Preparation.docx", "Demonstration guide"),
        ) if (project_dir / name).is_file()]
        return render_template("final.html", csrf=session["csrf"], available_reports=reports)

    @bp.get("/api/v3/status")
    def status():
        with connect() as conn:
            configured = (
                conn.execute("SELECT 1 FROM modern_users LIMIT 1").fetchone()
                is not None
            )
        return jsonify(
            configured=configured,
            user=session.get("user"),
            role=session.get("role"),
            products=products,
        )

    @bp.post("/api/v3/setup")
    def setup():
        d = request.get_json()
        password = d.get("password", "")
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise ValueError("Password must have 12–256 characters")
        with connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM modern_users LIMIT 1").fetchone():
                raise ValueError("Already configured")
            conn.execute(
                "INSERT INTO modern_users VALUES(?,?,?)",
                ("owner", generate_password_hash(password), "owner"),
            )
            session.update(user="owner", role="owner")
            session.permanent = True
            log(conn, "owner setup")
        return jsonify(ok=True)

    @bp.post("/api/v3/login")
    def login():
        d = request.get_json()
        name = d.get("name", "")
        password = d.get("password", "")
        if (
            not isinstance(name, str)
            or not isinstance(password, str)
            or len(name) > 64
            or len(password) > 256
        ):
            raise ValueError("Invalid credentials")
        with connect() as conn:
            attempt = conn.execute(
                "SELECT * FROM modern_login_attempts WHERE name=?", (name,)
            ).fetchone()
        if attempt and attempt["until"] > time() and attempt["attempts"] >= 5:
            return jsonify(error="Too many attempts; retry in five minutes"), 429
        with connect() as conn:
            row = conn.execute(
                "SELECT * FROM modern_users WHERE name=?", (d.get("name"),)
            ).fetchone()
        if not row or not check_password_hash(row["password"], password):
            with connect() as conn:
                count = (
                    attempt["attempts"] + 1
                    if attempt and attempt["until"] > time()
                    else 1
                )
                conn.execute(
                    "INSERT OR REPLACE INTO modern_login_attempts VALUES(?,?,?)",
                    (name, count, time() + 300),
                )
                log(conn, "login failed", result="denied")
            return jsonify(error="Invalid credentials"), 401
        with connect() as conn:
            conn.execute("DELETE FROM modern_login_attempts WHERE name=?", (name,))
            passkey_only = passkeys.is_required(conn, row["name"])
        if passkey_only:
            # A correct password is not enough here: this is what makes a phished
            # password useless against accounts that have switched to passkeys.
            with connect() as conn:
                log(conn, "password login refused: passkey required", result="denied")
            return (
                jsonify(error="This account requires a passkey. Use 'Sign in with passkey'."),
                403,
            )
        session.update(user=row["name"], role=row["role"])
        session.permanent = True
        with connect() as conn:
            log(conn, "login")
        return jsonify(ok=True)

    @bp.post("/api/v3/logout")
    def logout():
        with connect() as conn:
            log(conn, "logout")
        session.pop("user", None)
        session.pop("role", None)
        return jsonify(ok=True)

    @bp.post("/api/v3/users")
    @allowed("owner")
    def users():
        d = request.get_json()
        role = d.get("role")
        name = d.get("name", "")
        password = d.get("password", "")
        if (
            role not in ("courier", "accountant", "auditor")
            or not isinstance(name, str)
            or not 1 <= len(name) <= 64
            or not isinstance(password, str)
            or not 12 <= len(password) <= 256
        ):
            raise ValueError("Invalid user or role")
        with connect() as conn:
            conn.execute(
                "INSERT INTO modern_users VALUES(?,?,?)",
                (name, generate_password_hash(password), role),
            )
            log(conn, "user created")
        return jsonify(ok=True)

    @bp.post("/api/v3/orders")
    def create():
        start = perf_counter()
        d = request.get_json()
        customer, payment = checkout_details(d)
        total = 0
        items = d.get("items", [])
        if not isinstance(items, list) or not 1 <= len(items) <= 20:
            raise ValueError("Cart must contain 1–20 lines")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Cart lines must be objects")
            p = next((p for p in products if p["id"] == item.get("id")), None)
            qty = item.get("qty")
            if p is None or type(qty) != int or not 1 <= qty <= 20:
                raise ValueError("Invalid product or quantity")
            total += p["price"] * qty
        oid = secrets.token_hex(12)
        receipt = d.get("receipt")
        analysis = None
        if d.get("delivery_method", "standard") not in ("standard", "pickup"):
            raise ValueError("Invalid delivery method")
        with connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if receipt:
                if not isinstance(receipt, dict) or not isinstance(
                    receipt.get("data"), str
                ):
                    raise ValueError("Invalid receipt")
                raw = base64.b64decode(receipt["data"], validate=True)
                refs = [
                    dict(
                        order_id=r["order_id"],
                        **crypto.recover(
                            json.loads(r["analysis"]),
                            identities,
                            r["order_id"],
                            "payment",
                            "owner",
                        ),
                    )
                    for r in conn.execute("SELECT * FROM modern_receipts")
                ]
                analysis = analyze(raw, total, refs)
                payment["receipt"] = dict(data=crypto.b64(raw), filename="receipt")
                conn.execute(
                    "INSERT INTO modern_receipts VALUES(?,?)",
                    (
                        oid,
                        json.dumps(crypto.seal(analysis, identities, oid, "payment")),
                    ),
                )
            elif payment.get("method") == "online_wallet":
                raise ValueError("Wallet receipt required")
            delivery = crypto.seal(
                dict(
                    customer=customer,
                    delivery_method=d.get("delivery_method", "standard"),
                ),
                identities,
                oid,
                "delivery",
            )
            encrypted = crypto.seal(
                dict(payment=payment, total=total, items=items),
                identities,
                oid,
                "payment",
            )
            conn.execute(
                "INSERT INTO modern_orders VALUES(?,?,?,?)",
                (oid, json.dumps(delivery), json.dumps(encrypted), "pending"),
            )
            searcher.index_order(conn, oid, customer, payment)
            log(conn, "secure order created", oid)
        return jsonify(
            id=oid,
            total=total,
            algorithm="AES-256-GCM-v1",
            mode="AES-256-GCM",
            encrypt_ms=(perf_counter() - start) * 1000,
            payment_status=payment["status"],
            receipt_attached=bool(receipt),
            receipt_encrypt_ms=0,
            warnings=analysis["warnings"] if analysis else [],
        )

    @bp.get("/api/v3/orders")
    @allowed("owner", "courier", "accountant")
    def orders():
        with connect() as conn:
            rows = conn.execute("SELECT id,status FROM modern_orders").fetchall()
        return jsonify(orders=[dict(r) for r in rows])

    @bp.post("/api/v3/orders/<oid>/<compartment>")
    @allowed("owner", "courier", "accountant")
    def recover(oid, compartment):
        if (
            compartment not in crypto.PERMISSIONS
            or session["role"] not in crypto.PERMISSIONS[compartment]
        ):
            return jsonify(error="Compartment access denied"), 403
        with connect() as conn:
            row = conn.execute(
                "SELECT * FROM modern_orders WHERE id=?", (oid,)
            ).fetchone()
            if not row:
                return jsonify(error="Order not found"), 404
            data = crypto.recover(
                json.loads(row[compartment]),
                identities,
                oid,
                compartment,
                session["role"],
            )
            log(conn, "compartment accessed: " + compartment, oid)
        return jsonify(data=data)

    @bp.post("/api/v3/orders/<oid>/status")
    @allowed("owner", "courier", "accountant")
    def update(oid):
        state = request.get_json().get("status")
        permitted = (
            ("approved", "rejected")
            if session["role"] == "accountant"
            else ("dispatched", "delivered")
            if session["role"] == "courier"
            else ("approved", "rejected", "dispatched", "delivered")
        )
        if state not in permitted:
            return jsonify(error="Status not authorized"), 403
        if (
            state in ("approved", "rejected")
            and request.get_json().get("checked_merchant_record") is not True
        ):
            raise ValueError("Confirm manual merchant-record review first")
        with connect() as conn:
            if (
                conn.execute(
                    "UPDATE modern_orders SET status=? WHERE id=?", (state, oid)
                ).rowcount
                != 1
            ):
                return jsonify(error="Order not found"), 404
            log(conn, "order status " + state, oid)
        return jsonify(ok=True)

    @bp.get("/api/v3/fraudshield")
    @allowed("owner", "accountant")
    def fraud():
        with connect() as conn:
            rows = [
                dict(
                    order_id=r["order_id"],
                    analysis=crypto.recover(
                        json.loads(r["analysis"]),
                        identities,
                        r["order_id"],
                        "payment",
                        session["role"],
                    ),
                )
                for r in conn.execute("SELECT * FROM modern_receipts")
            ]
        return jsonify(
            receipts=rows,
            total=len(rows),
            flagged=sum(bool(r["analysis"]["warnings"]) for r in rows),
        )

    @bp.post("/api/v3/migrate")
    @allowed("owner")
    def migrate():
        count = 0
        envelopes = 0
        start = perf_counter()
        with connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for row in conn.execute("SELECT * FROM modern_orders").fetchall():
                updates = {}
                for c in ("delivery", "payment"):
                    record = json.loads(row[c])
                    crypto.recover(record, identities, row["id"], c, "owner")
                    if all(
                        e["metadata"]["suite"] == crypto.SUITES[1]
                        for e in record["envelopes"].values()
                    ):
                        updates[c] = json.dumps(record)
                        continue
                    updates[c] = json.dumps(
                        crypto.migrate(record, identities, row["id"], c)
                    )
                    envelopes += len(record["envelopes"])
                conn.execute(
                    "UPDATE modern_orders SET delivery=?,payment=? WHERE id=?",
                    (updates["delivery"], updates["payment"], row["id"]),
                )
                count += 1
            for row in conn.execute("SELECT * FROM modern_receipts").fetchall():
                record = json.loads(row["analysis"])
                crypto.recover(record, identities, row["order_id"], "payment", "owner")
                if any(
                    e["metadata"]["suite"] != crypto.SUITES[1]
                    for e in record["envelopes"].values()
                ):
                    migrated = crypto.migrate(
                        record, identities, row["order_id"], "payment"
                    )
                    conn.execute(
                        "UPDATE modern_receipts SET analysis=? WHERE order_id=?",
                        (json.dumps(migrated), row["order_id"]),
                    )
                    envelopes += 2
            log(conn, "key migration")
        return jsonify(
            orders=count,
            envelopes=envelopes,
            verified=True,
            duration_ms=(perf_counter() - start) * 1000,
            previous_algorithm=crypto.SUITES[0],
            new_algorithm=crypto.SUITES[1],
            payload_unchanged=True,
        )

    @bp.get("/api/v3/audit")
    @allowed("owner", "auditor")
    def verify():
        start = perf_counter()
        with connect() as conn:
            records = [
                json.loads(r[0])
                for r in conn.execute(
                    "SELECT record FROM modern_audit ORDER BY sequence"
                )
            ]
            cp = conn.execute(
                "SELECT record FROM modern_checkpoints ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
        return jsonify(
            records=records,
            verification=audit.verify(records, audit_key, json.loads(cp[0]))
            if cp
            else {"passed": True, "verified": 0},
            checkpoint=external_verification(records),
            duration_ms=(perf_counter() - start) * 1000,
        )

    @bp.get("/api/v3/keys")
    @allowed("owner")
    def key_status():
        suites = {s: 0 for s in crypto.SUITES}
        with connect() as conn:
            records = [
                json.loads(r[c])
                for r in conn.execute("SELECT * FROM modern_orders")
                for c in ("delivery", "payment")
            ]
            records += [
                json.loads(r[0])
                for r in conn.execute("SELECT analysis FROM modern_receipts")
            ]
        for r in records:
            for e in r["envelopes"].values():
                suites[e["metadata"]["suite"]] += 1
        return jsonify(
            suites=suites,
            x25519_public_bytes=32,
            mlkem_public_bytes=1184,
            hybrid_public_bytes=1216,
            mlkem_encapsulation_bytes=1088,
        )

    @bp.post("/api/v3/lab/aes")
    def aes_demo():
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        d = request.get_json()
        text = d.get("text", "Fictional order: Ali, PKR 7700")
        if not isinstance(text, str) or len(text) > 10000:
            raise ValueError("Use up to 10,000 fictional characters")
        key = os.urandom(32)
        nonce = os.urandom(12)
        aad = b"CIPHER-X/isolated-demo/v1"
        start = perf_counter()
        encrypted = AESGCM(key).encrypt(nonce, text.encode(), aad)
        enc = (perf_counter() - start) * 1000
        start = perf_counter()
        recovered = AESGCM(key).decrypt(nonce, encrypted, aad).decode()
        dec = (perf_counter() - start) * 1000
        target = d.get("tamper", "none")
        altered = bytearray(encrypted)
        if target == "ciphertext":
            altered[0] ^= 1
        elif target == "tag":
            altered[-1] ^= 1
        elif target == "nonce":
            nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
        elif target == "aad":
            aad += b"changed"
        elif target != "none":
            raise ValueError("Unknown isolated modification")
        rejected = False
        try:
            AESGCM(key).decrypt(nonce, bytes(altered), aad)
        except InvalidTag:
            rejected = True
        return jsonify(
            plaintext=text,
            ciphertext=crypto.b64(encrypted[:-16]),
            nonce=crypto.b64(nonce),
            tag=crypto.b64(encrypted[-16:]),
            encrypt_ms=enc,
            decrypt_ms=dec,
            recovered=recovered,
            tamper=target,
            tamper_rejected=rejected,
            isolated=True,
        )

    @bp.post("/api/v3/lab/audit")
    def audit_demo():
        import copy

        records = []
        key = os.urandom(32)
        for i in range(10):
            audit.append(records, key, "fictional event", "demo", "owner", str(i))
        cp = audit.checkpoint(records, key)
        changed = copy.deepcopy(records)
        modification = request.get_json().get("change", "modify")
        if modification == "modify":
            changed[3]["body"]["result"] = "changed"
        elif modification == "delete":
            del changed[3]
        elif modification == "reorder":
            changed[3], changed[4] = changed[4], changed[3]
        elif modification == "truncate":
            changed.pop()
        else:
            raise ValueError("Unknown isolated modification")
        return jsonify(
            original=audit.verify(records, key, cp),
            modified=audit.verify(changed, key, cp),
            change=modification,
            records=changed,
            isolated=True,
        )

    @bp.get("/api/v3/results")
    def results():
        folder = Path(__file__).resolve().parents[1] / "results"
        import xml.etree.ElementTree as ET

        evidence = {}
        test_path = folder / "final-tests.xml"
        if test_path.exists():
            suite = ET.parse(test_path).getroot().find("testsuite")
            evidence["automated_tests"] = dict(
                tests=int(suite.get("tests")),
                failures=int(suite.get("failures")),
                errors=int(suite.get("errors")),
                seconds=float(suite.get("time")),
            )
        for name in ("receipt-evaluation", "database-migration", "browser-validation"):
            path = folder / (name + ".json")
            if path.exists():
                evidence[name] = json.loads(path.read_text())
        return jsonify(
            evidence=evidence,
            files=[
                p.name
                for p in folder.glob("*")
                if p.is_file() and p.suffix in (".json", ".csv", ".png", ".xml")
            ],
        )

    @bp.get("/downloads/<name>")
    def downloads(name):
        folder = Path(__file__).resolve().parents[1]
        if name in (
            "CIPHER-X_Final_Project_Report.docx",
            "CIPHER-X_Final_Project_Report.pdf",
            "CIPHER-X_Viva_Preparation.docx",
        ):
            return send_from_directory(folder, name, as_attachment=True)
        if name in ("ARCHITECTURE.md", "SECURITY_AND_THREAT_MODEL.md", "DEMONSTRATION_GUIDE.md"):
            return send_from_directory(folder / "docs", name, as_attachment=True)
        if Path(name).suffix not in (".json", ".csv", ".png", ".xml"):
            return jsonify(error="Download not available"), 404
        return send_from_directory(folder / "results", name, as_attachment=True)

    passkeys.install(app, bp, connect, log, allowed)
    transparency.install(app, bp, connect, allowed, root)
    cipher_search.install(bp, searcher, connect, log, allowed)
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
    app.register_blueprint(bp)

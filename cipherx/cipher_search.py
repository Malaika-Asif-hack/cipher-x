"""CipherSearch: exact-match search over AES-256-GCM encrypted orders (blind indexing).

How it works, in one paragraph
------------------------------
Customer details live only inside AES-256-GCM sealed records, so the database cannot be
searched with SQL.  When an order is stored, CipherSearch also stores one *blind index
token* per searchable value: ``HMAC-SHA256(field key, normalised value)``.  The field key
is derived (HKDF-SHA256) from a separate secret *search key* that lives in its own file
outside SQLite.  A search turns the typed value into the same token, finds matching rows
with one indexed lookup, and only then decrypts the matching records, and only the
compartments the signed-in role may open.  Non-matching records are never decrypted.

What the index table contains
-----------------------------
``modern_search_index`` holds (field, key version, token, opaque handle).  It never holds
a name, phone number, e-mail address, transaction reference or order ID.  The handle is a
random value; ``modern_search_docs`` maps handle -> order row, so the blind-index table
itself does not even contain the order identifiers.

Honest limits (also in docs/CIPHERSEARCH.md)
--------------------------------------------
* Equality only: no prefix, partial or fuzzy search.
* A blind index reveals which records share a value (equal tokens) and which records a
  query touched.  It hides the values themselves from anybody who has only the database.
* The search key lives on the same host as the role keys.  Someone who steals the key file
  and the database can test guesses offline (a phone number has little entropy), so the
  key file is a separate 0600 file that is never packaged or returned by the API.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from time import perf_counter

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import jsonify, request, session

from . import modern_crypto as crypto

KEY_FORMAT = "cipherx-search-keys-v1"
KEY_BYTES = 32
ALGORITHM = "HMAC-SHA256"
KEY_DERIVATION = "HKDF-SHA256 per field"
MAX_RESULTS = 20
MAX_TERM = 160
FIELD_INFO = b"CIPHER-X/CipherSearch/field-key/v1\x00"
TOKEN_INFO = b"CIPHER-X/CipherSearch/token/v1\x00"
KEY_ID_INFO = b"CIPHER-X/CipherSearch/key-id/v1"
SEARCH_ROLES = ("owner", "courier", "accountant")
VIEW_ROLES = SEARCH_ROLES + ("auditor",)

SCHEMA = """
CREATE TABLE IF NOT EXISTS modern_search_meta(name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS modern_search_docs(handle TEXT PRIMARY KEY, order_id TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS modern_search_index(
    field TEXT NOT NULL,
    version INTEGER NOT NULL,
    token TEXT NOT NULL,
    handle TEXT NOT NULL,
    PRIMARY KEY(field, version, token, handle)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS modern_search_by_handle ON modern_search_index(handle);
"""


class SearchUnavailable(Exception):
    """The search key or index cannot be used right now (message is safe to show)."""


# ------------------------------------------------------------------ normalisation
def _clean(value, what):
    if not isinstance(value, str):
        raise ValueError(f"Enter {what} to search for.")
    text = " ".join(unicodedata.normalize("NFKC", value).split())
    if not 1 <= len(text) <= MAX_TERM:
        raise ValueError(f"Enter {what} (1–{MAX_TERM} characters).")
    return text


def normalise_name(value):
    return _clean(value, "a customer name").casefold()


def normalise_email(value):
    text = _clean(value, "an e-mail address").casefold()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", text):
        raise ValueError("Enter a complete e-mail address.")
    return text


def normalise_phone(value):
    text = re.sub(r"[ ()\-]", "", _clean(value, "a phone number"))
    if not re.fullmatch(r"[+0-9]{4,24}", text):
        raise ValueError("Enter a phone number using digits, spaces, + ( ) or -.")
    return text


def normalise_order_id(value):
    text = _clean(value, "an order ID").lower()
    if not re.fullmatch(r"[0-9a-f]{24}", text):
        raise ValueError("An order ID has 24 letters and digits (0-9, a-f).")
    return text


def normalise_transaction(value):
    text = _clean(value, "a transaction reference").upper()
    if not re.fullmatch(r"[A-Z0-9-]{4,64}", text):
        raise ValueError("A transaction reference has 4–64 letters, digits or hyphens.")
    return text


class Field:
    def __init__(self, label, compartment, path, normalise, roles):
        self.label = label
        self.compartment = compartment
        self.path = path
        self.normalise = normalise
        self.roles = roles

    def extract(self, order_id, delivery, payment):
        """The raw stored value, or None, from already-decrypted compartment data."""
        if self.path is None:
            return order_id
        value = delivery if self.compartment == "delivery" else payment
        for part in self.path:
            value = value.get(part) if isinstance(value, dict) else None
        return value


FIELDS = {
    "customer_name": Field(
        "Customer name",
        "delivery",
        ("customer", "name"),
        normalise_name,
        crypto.PERMISSIONS["delivery"],
    ),
    "phone": Field(
        "Phone number",
        "delivery",
        ("customer", "phone"),
        normalise_phone,
        crypto.PERMISSIONS["delivery"],
    ),
    "order_id": Field("Order ID", None, None, normalise_order_id, SEARCH_ROLES),
    "email": Field(
        "E-mail address",
        "delivery",
        ("customer", "email"),
        normalise_email,
        crypto.PERMISSIONS["delivery"],
    ),
    "transaction_id": Field(
        "Wallet transaction ID",
        "payment",
        ("payment", "transaction_id"),
        normalise_transaction,
        crypto.PERMISSIONS["payment"],
    ),
}


# ------------------------------------------------------------------ blind index tokens
def field_key(master, field):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=None,
        info=FIELD_INFO + field.encode(),
    ).derive(master)


def blind_token(master, field, normalised):
    message = TOKEN_INFO + field.encode() + b"\x00" + normalised.encode("utf-8")
    return hmac.new(field_key(master, field), message, hashlib.sha256).hexdigest()


def key_id(master):
    return hmac.new(master, KEY_ID_INFO, hashlib.sha256).hexdigest()[:12]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ separate key file
class KeyStore:
    """Versioned search keys in a file of their own (never in SQLite, never returned)."""

    def __init__(self, path):
        self.path = Path(path)

    def exists(self):
        return self.path.exists()

    def create(self, version):
        data = dict(
            format=KEY_FORMAT,
            active=version,
            keys={
                str(version): dict(
                    key=crypto.b64(os.urandom(KEY_BYTES)),
                    status="active",
                    created=now(),
                )
            },
        )
        descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        return data

    def load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            keys = data["keys"]
            active = data["active"]
            if (
                data["format"] != KEY_FORMAT
                or type(active) is not int
                or not isinstance(keys, dict)
                or str(active) not in keys
            ):
                raise ValueError("shape")
            for version, entry in keys.items():
                if not version.isdigit() or entry["status"] not in (
                    "active",
                    "pending",
                    "retired",
                ):
                    raise ValueError("entry")
                if entry["status"] != "retired":
                    if len(crypto.unb64(entry["key"])) != KEY_BYTES:
                        raise ValueError("key")
                elif entry.get("key") is not None:
                    raise ValueError("retired key material")
            if keys[str(active)]["status"] != "active" or sum(
                e["status"] == "active" for e in keys.values()
            ) != 1:
                raise ValueError("active")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise SearchUnavailable(
                "The search key file is missing or invalid; the owner must rotate the search key"
            ) from None
        return data

    def save(self, data):
        temporary = self.path.with_name(self.path.name + ".tmp")
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, self.path)


# ------------------------------------------------------------------ the engine
class CipherSearch:
    def __init__(self, root, connect, identities, key_file=None):
        self.connect = connect
        self.identities = identities
        self.store = KeyStore(key_file or Path(root) / "search-keys.json")
        self.lock = RLock()
        with connect() as conn:
            conn.executescript(SCHEMA)
            self._startup(conn)

    # ---- state ---------------------------------------------------------------
    @staticmethod
    def _meta(conn):
        row = conn.execute(
            "SELECT value FROM modern_search_meta WHERE name='active_version'"
        ).fetchone()
        return int(row[0]) if row else None

    @staticmethod
    def _set_meta(conn, version):
        conn.execute(
            "INSERT OR REPLACE INTO modern_search_meta VALUES('active_version',?)",
            (str(version),),
        )

    def _startup(self, conn):
        """Create the first key; finish or tidy a rotation that was interrupted."""
        if not self.store.exists():
            newest = conn.execute(
                "SELECT COALESCE(MAX(version),0) FROM modern_search_index"
            ).fetchone()[0]
            newest = max(newest, self._meta(conn) or 0)
            self.store.create(newest + 1)
        try:
            data = self.store.load()
        except SearchUnavailable:
            return
        active, recorded = data["active"], self._meta(conn)
        if recorded is None:
            self._set_meta(conn, active)
        elif recorded != active:
            entry = data["keys"].get(str(recorded))
            if entry and entry["status"] == "pending":
                self._promote(recorded)  # the database finished; the key file did not
            else:
                return  # key file replaced: usable only after the owner rotates the key
        self._tidy(conn, self.store.load())

    def _tidy(self, conn, data):
        """Drop rows of other key versions and key entries that never became active."""
        conn.execute(
            "DELETE FROM modern_search_index WHERE version != ?", (data["active"],)
        )
        if any(e["status"] == "pending" for e in data["keys"].values()):
            data["keys"] = {
                v: e for v, e in data["keys"].items() if e["status"] != "pending"
            }
            self.store.save(data)

    def _promote(self, version):
        data = self.store.load()
        old = str(data["active"])
        data["keys"][old].update(status="retired", key=None, retired=now())
        data["keys"][str(version)]["status"] = "active"
        data["active"] = version
        self.store.save(data)

    def require_ready(self, conn):
        data = self.store.load()
        active = data["active"]
        if self._meta(conn) != active:
            raise SearchUnavailable(
                "The search index does not match the search key; the owner must rotate the search key"
            )
        return active, crypto.unb64(data["keys"][str(active)]["key"])

    # ---- writing index rows --------------------------------------------------
    def _write(self, conn, order_id, delivery, payment, version, master):
        row = conn.execute(
            "SELECT handle FROM modern_search_docs WHERE order_id=?", (order_id,)
        ).fetchone()
        handle = row[0] if row else secrets.token_hex(8)
        if not row:
            conn.execute(
                "INSERT INTO modern_search_docs VALUES(?,?)", (handle, order_id)
            )
        written = 0
        for name, spec in FIELDS.items():
            raw = spec.extract(order_id, delivery, payment)
            if raw is None:
                continue
            try:
                normalised = spec.normalise(raw)
            except ValueError:
                continue  # an odd stored value is simply not searchable
            conn.execute(
                "INSERT OR IGNORE INTO modern_search_index VALUES(?,?,?,?)",
                (name, version, blind_token(master, name, normalised), handle),
            )
            written += 1
        return written

    def index_order(self, conn, order_id, customer, payment):
        """Called inside the order-creation transaction with the values being sealed."""
        try:
            version, master = self.require_ready(conn)
        except SearchUnavailable:
            return False  # the order is still stored; it shows as 'not indexed'
        self._write(
            conn,
            order_id,
            dict(customer=customer),
            dict(payment=payment),
            version,
            master,
        )
        return True

    def _plain(self, row):
        owner = "owner"
        delivery = crypto.recover(
            json.loads(row["delivery"]), self.identities, row["id"], "delivery", owner
        )
        payment = crypto.recover(
            json.loads(row["payment"]), self.identities, row["id"], "payment", owner
        )
        return delivery, payment

    # ---- searching -----------------------------------------------------------
    def search(self, conn, role, name, normalised):
        start = perf_counter()
        spec = FIELDS[name]
        version, master = self.require_ready(conn)
        token = blind_token(master, name, normalised)
        handles = conn.execute(
            "SELECT d.order_id FROM modern_search_index i "
            "JOIN modern_search_docs d ON d.handle=i.handle "
            "WHERE i.field=? AND i.version=? AND i.token=? ORDER BY d.order_id LIMIT ?",
            (name, version, token, MAX_RESULTS + 1),
        ).fetchall()
        order_ids = [r[0] for r in handles]
        truncated = len(order_ids) > MAX_RESULTS
        matches, opened, decrypted = [], [], 0
        for order_id in order_ids[:MAX_RESULTS]:
            row = conn.execute(
                "SELECT id,status,delivery,payment FROM modern_orders WHERE id=?",
                (order_id,),
            ).fetchone()
            if row is None:
                continue
            if spec.compartment is None:
                # The order ID is the searched value: confirm it before decrypting anything.
                if not hmac.compare_digest(order_id.encode(), normalised.encode()):
                    continue
                targets = [c for c in crypto.PERMISSIONS if role in crypto.PERMISSIONS[c]]
                verified = True
            else:
                targets = [spec.compartment]
                verified = False
            match = dict(order_id=order_id, status=row["status"], records={})
            for compartment in targets:
                if role not in crypto.PERMISSIONS[compartment]:
                    continue  # the role check precedes every decrypt
                decrypted += 1
                try:
                    data = crypto.recover(
                        json.loads(row[compartment]),
                        self.identities,
                        order_id,
                        compartment,
                        role,
                    )
                except InvalidTag:
                    opened.append((order_id, compartment, False))
                    match["records"][compartment] = dict(
                        error="Encrypted record failed authentication"
                    )
                    verified = True  # surface the integrity problem instead of hiding it
                    continue
                opened.append((order_id, compartment, True))
                if compartment == spec.compartment:
                    # A hit must really contain the searched value (rules out index tampering).
                    stored = spec.extract(order_id, *self._shape(compartment, data))
                    try:
                        verified = hmac.compare_digest(
                            spec.normalise(stored).encode(), normalised.encode()
                        )
                    except ValueError:
                        verified = False
                    if not verified:
                        break
                match["records"][compartment] = self._redact(data)
            if verified and match["records"]:
                matches.append(match)
        return dict(
            field=name,
            label=spec.label,
            key_version=version,
            count=len(matches),
            truncated=truncated,
            matches=matches,
            opened=opened,
            stats=dict(
                orders_in_database=conn.execute(
                    "SELECT COUNT(*) FROM modern_orders"
                ).fetchone()[0],
                index_lookups=1,
                compartments_decrypted=decrypted,
                duration_ms=round((perf_counter() - start) * 1000, 3),
            ),
        )

    @staticmethod
    def _shape(compartment, data):
        """(delivery, payment) arguments for Field.extract from one decrypted record."""
        return (data, {}) if compartment == "delivery" else ({}, data)

    @staticmethod
    def _redact(data):
        data = json.loads(json.dumps(data))
        receipt = data.get("payment", {}).get("receipt") if isinstance(data, dict) else None
        if isinstance(receipt, dict) and "data" in receipt:
            receipt["data"] = "[encrypted receipt image not shown in search results]"
        return data

    # ---- reporting -----------------------------------------------------------
    def status(self, conn, role):
        orders = conn.execute("SELECT COUNT(*) FROM modern_orders").fetchone()[0]
        out = dict(
            algorithm=ALGORITHM,
            key_derivation=KEY_DERIVATION,
            key_storage=self.store.path.name + " (separate file, outside the database)",
            orders=orders,
            fields=[
                dict(
                    name=name,
                    label=spec.label,
                    compartment=spec.compartment or "order",
                    searchable=role in spec.roles,
                )
                for name, spec in FIELDS.items()
            ],
            max_results=MAX_RESULTS,
        )
        try:
            version, master = self.require_ready(conn)
        except SearchUnavailable as error:
            out.update(state="unavailable", message=str(error), indexed=0, unindexed=orders)
            return out
        data = self.store.load()
        indexed = conn.execute(
            "SELECT COUNT(*) FROM modern_orders o "
            "JOIN modern_search_docs d ON d.order_id=o.id "
            "JOIN modern_search_index i ON i.handle=d.handle "
            "AND i.field='order_id' AND i.version=?",
            (version,),
        ).fetchone()[0]
        out.update(
            state="ready",
            key_version=version,
            key_id=key_id(master),
            key_created=data["keys"][str(version)]["created"],
            indexed=indexed,
            unindexed=orders - indexed,
            entries={
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT field,COUNT(*) FROM modern_search_index WHERE version=? GROUP BY field",
                    (version,),
                )
            },
            retired_versions=[
                dict(version=int(v), created=e["created"], retired=e.get("retired"))
                for v, e in sorted(data["keys"].items(), key=lambda x: int(x[0]))
                if e["status"] == "retired"
            ],
        )
        return out

    # ---- owner operations ----------------------------------------------------
    def migrate(self, conn):
        """Index orders that have no index entries yet (safe to run repeatedly)."""
        start = perf_counter()
        version, master = self.require_ready(conn)
        rows = conn.execute(
            "SELECT o.id,o.delivery,o.payment FROM modern_orders o "
            "LEFT JOIN modern_search_docs d ON d.order_id=o.id "
            "LEFT JOIN modern_search_index i ON i.handle=d.handle "
            "AND i.field='order_id' AND i.version=? WHERE i.handle IS NULL ORDER BY o.id",
            (version,),
        ).fetchall()
        for row in rows:
            delivery, payment = self._plain(row)
            self._write(conn, row["id"], delivery, payment, version, master)
        total = conn.execute("SELECT COUNT(*) FROM modern_orders").fetchone()[0]
        return dict(
            newly_indexed=len(rows),
            already_indexed=total - len(rows),
            orders=total,
            key_version=version,
            duration_ms=round((perf_counter() - start) * 1000, 3),
        )

    def _fresh_store(self):
        """Start a new key file when the old one is missing or unreadable."""
        with self.connect() as conn:
            newest = conn.execute(
                "SELECT COALESCE(MAX(version),0) FROM modern_search_index"
            ).fetchone()[0]
            newest = max(newest, self._meta(conn) or 0)
        if self.store.exists():
            self.store.path.replace(self.store.path.with_name(self.store.path.name + ".invalid"))
        return self.store.create(newest + 1)

    def rotate(self, log):
        """New search key, new version, every order re-indexed, old key destroyed."""
        start = perf_counter()
        with self.lock:
            try:
                data = self.store.load()
            except SearchUnavailable:
                data = self._fresh_store()
            old = data["active"]
            new = max(int(v) for v in data["keys"]) + 1
            master = os.urandom(KEY_BYTES)
            keys = {v: e for v, e in data["keys"].items() if e["status"] != "pending"}
            keys[str(new)] = dict(key=crypto.b64(master), status="pending", created=now())
            data["keys"] = keys
            self.store.save(data)  # the new key is durable before any index row uses it
            count = 0
            with self.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM modern_search_index WHERE version=?", (new,))
                for row in conn.execute(
                    "SELECT id,delivery,payment FROM modern_orders ORDER BY id"
                ).fetchall():
                    delivery, payment = self._plain(row)
                    self._write(conn, row["id"], delivery, payment, new, master)
                    count += 1
                self._set_meta(conn, new)
                log(conn, "search key rotated")
            self._promote(new)
            with self.connect() as conn:
                conn.execute("DELETE FROM modern_search_index WHERE version != ?", (new,))
        return dict(
            previous_version=old,
            key_version=new,
            key_id=key_id(master),
            orders_reindexed=count,
            old_key_destroyed=True,
            duration_ms=round((perf_counter() - start) * 1000, 3),
        )


# ------------------------------------------------------------------ HTTP routes
def install(bp, engine, connect, log, allowed):
    """Register the CipherSearch routes on the existing secure blueprint."""

    @bp.errorhandler(SearchUnavailable)
    def unavailable(error):
        return jsonify(error=str(error)), 503

    @bp.get("/api/v3/search/status")
    @allowed(*VIEW_ROLES)
    def cipher_search_status():
        with connect() as conn:
            return jsonify(engine.status(conn, session["role"]))

    @bp.post("/api/v3/search")
    @allowed(*SEARCH_ROLES)
    def cipher_search():
        body = request.get_json()
        name = body.get("field")
        spec = FIELDS.get(name) if isinstance(name, str) else None
        if spec is None:
            raise ValueError("Choose a field to search.")
        if session["role"] not in spec.roles:
            with connect() as conn:
                log(conn, "cipher search denied", "field:" + name, "denied")
            return jsonify(error="Your role is not authorized to search this field"), 403
        normalised = spec.normalise(body.get("term"))
        with connect() as conn:
            result = engine.search(conn, session["role"], name, normalised)
            log(conn, "cipher search", "field:" + name)
            for order_id, compartment, ok in result.pop("opened"):
                if ok:
                    log(conn, "cipher search opened: " + compartment, order_id)
                else:
                    log(
                        conn,
                        "cipher search record failed authentication",
                        order_id,
                        "denied",
                    )
        return jsonify(result)

    @bp.post("/api/v3/search/migrate")
    @allowed("owner")
    def cipher_search_migrate():
        with connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            result = engine.migrate(conn)
            log(conn, "search index migrated")
        return jsonify(result)

    @bp.post("/api/v3/search/rotate")
    @allowed("owner")
    def cipher_search_rotate():
        if request.get_json().get("confirm") is not True:
            raise ValueError("Confirm that every order will be re-indexed.")
        return jsonify(engine.rotate(log))

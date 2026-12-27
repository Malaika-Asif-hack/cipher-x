"""Passkeys (WebAuthn / FIDO2): phishing-resistant sign-in for CIPHER-X staff.

Why this exists
    The encryption layers protect orders at rest, but an attacker who phishes a
    courier's or accountant's password can still ask the server to decrypt that
    role's compartment. A passkey is a key pair held by the user's device. The
    browser signs a challenge only for the real site name, so a look-alike site
    never receives a signature that works on the real site.

Design decisions
    * Discoverable credentials: sign-in needs no username, so the login page
      cannot be used to find out which accounts have a passkey.
    * User verification (PIN, fingerprint or face) is always required.
    * Challenges are random, stored in the database, single use, and expire after
      five minutes.
    * Only the public key is stored. A leaked database cannot sign in.
    * Adding, removing or changing the policy of a passkey needs the current
      password again, so a hijacked session cannot add a persistent credential.
    * "Passkey-only" accounts refuse password sign-in, which is what removes the
      phishing fallback. Owners must hold two passkeys before enabling it.
    * Attestation is not requested (any authenticator is accepted).
"""

import json
import os
import secrets
from datetime import datetime, timezone
from time import time

from flask import jsonify, request, session
from werkzeug.security import check_password_hash
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

CHALLENGE_SECONDS = 300
MAX_PASSKEYS = 5
MAX_OPEN_CHALLENGES = 500
ROLES = ("owner", "courier", "accountant", "auditor")

SCHEMA = """
CREATE TABLE IF NOT EXISTS modern_passkeys(
    credential_id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL,
    sign_count INTEGER NOT NULL, label TEXT NOT NULL, created TEXT NOT NULL,
    last_used TEXT, device_type TEXT NOT NULL, backed_up INTEGER NOT NULL,
    transports TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS modern_passkey_users(
    name TEXT PRIMARY KEY, handle TEXT NOT NULL, required INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS modern_passkey_challenges(
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT, label TEXT,
    challenge TEXT NOT NULL, expires REAL NOT NULL);
"""


def settings(app):
    """Relying-party identity. Never taken from the request: a forged Host header
    must not be able to change which origin the server trusts."""
    raw = os.environ.get("CIPHERX_PASSKEY_ORIGINS")
    origins = app.config.get("PASSKEY_ORIGINS") or (
        [o.strip() for o in raw.split(",") if o.strip()]
        if raw
        else ["http://localhost:5000"]
    )
    return dict(
        rp_id=app.config.get("PASSKEY_RP_ID")
        or os.environ.get("CIPHERX_PASSKEY_RP_ID")
        or "localhost",
        origins=list(origins),
        rp_name="CIPHER-X",
    )


def minimum_passkeys(role):
    """The owner needs a spare passkey before password sign-in can be switched off."""
    return 2 if role == "owner" else 1


def stamp():
    return datetime.now(timezone.utc).isoformat()


def user_handle(conn, name):
    """Stable random identifier for the passkey's user.id (never the username)."""
    row = conn.execute(
        "SELECT handle FROM modern_passkey_users WHERE name=?", (name,)
    ).fetchone()
    if row:
        return row["handle"]
    handle = bytes_to_base64url(os.urandom(32))
    conn.execute(
        "INSERT INTO modern_passkey_users(name,handle) VALUES(?,?)", (name, handle)
    )
    return handle


def is_required(conn, name):
    row = conn.execute(
        "SELECT required FROM modern_passkey_users WHERE name=?", (name,)
    ).fetchone()
    return bool(row and row["required"])


def count_passkeys(conn, name):
    return conn.execute(
        "SELECT COUNT(*) FROM modern_passkeys WHERE name=?", (name,)
    ).fetchone()[0]


def open_challenge(conn, kind, name, challenge, label=None):
    """Store a new single-use challenge and bind it to this browser session."""
    now = time()
    conn.execute("DELETE FROM modern_passkey_challenges WHERE expires<?", (now,))
    previous = session.pop("passkey_challenge", None)
    if previous:
        conn.execute("DELETE FROM modern_passkey_challenges WHERE id=?", (previous,))
    total = conn.execute("SELECT COUNT(*) FROM modern_passkey_challenges").fetchone()[0]
    if total >= MAX_OPEN_CHALLENGES:  # anonymous callers cannot grow the table forever
        conn.execute(
            "DELETE FROM modern_passkey_challenges WHERE id IN "
            "(SELECT id FROM modern_passkey_challenges ORDER BY expires LIMIT ?)",
            (total - MAX_OPEN_CHALLENGES + 1,),
        )
    challenge_id = secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO modern_passkey_challenges VALUES(?,?,?,?,?,?)",
        (
            challenge_id,
            kind,
            name,
            label,
            bytes_to_base64url(challenge),
            now + CHALLENGE_SECONDS,
        ),
    )
    session["passkey_challenge"] = challenge_id


def take_challenge(conn, kind, name):
    """Consume the session's challenge. It is deleted whether or not it is valid."""
    challenge_id = session.pop("passkey_challenge", None)
    if not challenge_id:
        return None
    row = conn.execute(
        "SELECT * FROM modern_passkey_challenges WHERE id=?", (challenge_id,)
    ).fetchone()
    conn.execute("DELETE FROM modern_passkey_challenges WHERE id=?", (challenge_id,))
    if (
        row is None
        or row["kind"] != kind
        or row["name"] != name
        or row["expires"] < time()
    ):
        return None
    return row


def clean_label(value):
    label = "Passkey" if value in (None, "") else value
    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 40:
        raise ValueError("Passkey name must have 1–40 characters")
    return label.strip()


def install(app, bp, connect, log, allowed):
    """Register the passkey routes on the existing secure blueprint."""
    cfg = settings(app)
    anyone = allowed(*ROLES)
    with connect() as conn:
        conn.executescript(SCHEMA)

    def confirm_password(name, password):
        """Re-check the current password (with its own lock-out). None means OK."""
        key = "confirm:" + name
        with connect() as conn:
            attempt = conn.execute(
                "SELECT * FROM modern_login_attempts WHERE name=?", (key,)
            ).fetchone()
            if attempt and attempt["until"] > time() and attempt["attempts"] >= 5:
                return jsonify(error="Too many attempts; retry in five minutes"), 429
            row = conn.execute(
                "SELECT password FROM modern_users WHERE name=?", (name,)
            ).fetchone()
            if (
                row
                and isinstance(password, str)
                and len(password) <= 256
                and check_password_hash(row["password"], password)
            ):
                conn.execute("DELETE FROM modern_login_attempts WHERE name=?", (key,))
                return None
            count = (
                attempt["attempts"] + 1 if attempt and attempt["until"] > time() else 1
            )
            conn.execute(
                "INSERT OR REPLACE INTO modern_login_attempts VALUES(?,?,?)",
                (key, count, time() + 300),
            )
            log(conn, "passkey password confirmation failed", result="denied")
        return jsonify(error="Password confirmation failed"), 401

    def denied_login(event):
        with connect() as conn:
            log(conn, event, result="denied")
        return jsonify(error="Passkey sign-in failed"), 401

    # ------------------------------------------------------------ read-only
    @bp.get("/api/v3/passkeys")
    @anyone
    def my_passkeys():
        name, role = session["user"], session["role"]
        with connect() as conn:
            rows = conn.execute(
                "SELECT credential_id,label,created,last_used,device_type,backed_up "
                "FROM modern_passkeys WHERE name=? ORDER BY created",
                (name,),
            ).fetchall()
            required = is_required(conn, name)
        return jsonify(
            user=name,
            rp_id=cfg["rp_id"],
            origins=cfg["origins"],
            minimum=minimum_passkeys(role),
            maximum=MAX_PASSKEYS,
            required=required,
            passkeys=[
                dict(
                    id=r["credential_id"],
                    label=r["label"],
                    created=r["created"],
                    last_used=r["last_used"],
                    device_type=r["device_type"],
                    backed_up=bool(r["backed_up"]),
                )
                for r in rows
            ],
        )

    @bp.get("/api/v3/passkeys/users")
    @allowed("owner")
    def overview():
        with connect() as conn:
            rows = conn.execute(
                "SELECT u.name, u.role, "
                "(SELECT COUNT(*) FROM modern_passkeys p WHERE p.name=u.name) AS passkeys, "
                "COALESCE((SELECT required FROM modern_passkey_users g WHERE g.name=u.name),0) AS required "
                "FROM modern_users u ORDER BY u.name"
            ).fetchall()
        return jsonify(
            users=[
                dict(
                    name=r["name"],
                    role=r["role"],
                    passkeys=r["passkeys"],
                    required=bool(r["required"]),
                )
                for r in rows
            ]
        )

    # --------------------------------------------------------- registration
    @bp.post("/api/v3/passkeys/register/begin")
    @anyone
    def register_begin():
        d = request.get_json()
        name = session["user"]
        label = clean_label(d.get("label"))
        denied = confirm_password(name, d.get("password"))
        if denied:
            return denied
        with connect() as conn:
            existing = [
                r["credential_id"]
                for r in conn.execute(
                    "SELECT credential_id FROM modern_passkeys WHERE name=?", (name,)
                )
            ]
            if len(existing) >= MAX_PASSKEYS:
                raise ValueError(f"At most {MAX_PASSKEYS} passkeys per account")
            options = generate_registration_options(
                rp_id=cfg["rp_id"],
                rp_name=cfg["rp_name"],
                user_id=base64url_to_bytes(user_handle(conn, name)),
                user_name=name,
                user_display_name=name,
                attestation=AttestationConveyancePreference.NONE,
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.REQUIRED,
                    user_verification=UserVerificationRequirement.REQUIRED,
                ),
                exclude_credentials=[
                    PublicKeyCredentialDescriptor(id=base64url_to_bytes(c))
                    for c in existing
                ],
            )
            open_challenge(conn, "register", name, options.challenge, label)
        return jsonify(options=json.loads(options_to_json(options)))

    @bp.post("/api/v3/passkeys/register/complete")
    @anyone
    def register_complete():
        d = request.get_json()
        name = session["user"]
        credential = d.get("credential")
        if not isinstance(credential, dict):
            raise ValueError("Invalid passkey response")
        with connect() as conn:
            challenge = take_challenge(conn, "register", name)
        if challenge is None:
            return jsonify(error="The passkey request expired. Start again."), 400
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge["challenge"]),
                expected_rp_id=cfg["rp_id"],
                expected_origin=cfg["origins"],
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, KeyError, TypeError):
            with connect() as conn:
                log(conn, "passkey registration failed", result="denied")
            return jsonify(error="Passkey registration could not be verified"), 400
        response = credential.get("response")
        transports = [
            t
            for t in (response.get("transports") if isinstance(response, dict) else [])
            or []
            if isinstance(t, str) and len(t) <= 16
        ][:8]
        credential_id = bytes_to_base64url(verified.credential_id)
        with connect() as conn:
            if count_passkeys(conn, name) >= MAX_PASSKEYS:
                raise ValueError(f"At most {MAX_PASSKEYS} passkeys per account")
            conn.execute(
                "INSERT INTO modern_passkeys VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    credential_id,
                    name,
                    bytes_to_base64url(verified.credential_public_key),
                    verified.sign_count,
                    challenge["label"] or "Passkey",
                    stamp(),
                    None,
                    verified.credential_device_type.value,
                    int(verified.credential_backed_up),
                    json.dumps(transports),
                ),
            )
            log(conn, "passkey registered", credential_id[:16])
        return jsonify(
            ok=True,
            id=credential_id,
            device_type=verified.credential_device_type.value,
            backed_up=bool(verified.credential_backed_up),
        )

    # -------------------------------------------------------------- sign-in
    @bp.post("/api/v3/passkeys/login/begin")
    def login_begin():
        options = generate_authentication_options(
            rp_id=cfg["rp_id"],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        with connect() as conn:
            open_challenge(conn, "login", None, options.challenge)
        return jsonify(options=json.loads(options_to_json(options)))

    @bp.post("/api/v3/passkeys/login/complete")
    def login_complete():
        d = request.get_json()
        credential = d.get("credential")
        if not isinstance(credential, dict):
            raise ValueError("Invalid passkey response")
        credential_id = credential.get("id")
        with connect() as conn:
            challenge = take_challenge(conn, "login", None)
            row = (
                conn.execute(
                    "SELECT p.*, u.role, g.handle FROM modern_passkeys p "
                    "JOIN modern_users u ON u.name=p.name "
                    "JOIN modern_passkey_users g ON g.name=p.name "
                    "WHERE p.credential_id=?",
                    (credential_id,),
                ).fetchone()
                if isinstance(credential_id, str)
                else None
            )
        if challenge is None:
            return jsonify(error="The passkey request expired. Start again."), 400
        if row is None:  # same answer as a bad signature: no account enumeration
            return denied_login("passkey sign-in failed")
        response = credential.get("response")
        handle = response.get("userHandle") if isinstance(response, dict) else None
        try:
            if handle and handle != row["handle"]:
                raise ValueError("Passkey belongs to a different user")
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge["challenge"]),
                expected_rp_id=cfg["rp_id"],
                expected_origin=cfg["origins"],
                credential_public_key=base64url_to_bytes(row["public_key"]),
                credential_current_sign_count=row["sign_count"],
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, KeyError, TypeError):
            return denied_login("passkey sign-in failed")
        with connect() as conn:
            conn.execute(
                "UPDATE modern_passkeys SET sign_count=?, last_used=?, backed_up=? "
                "WHERE credential_id=?",
                (
                    verified.new_sign_count,
                    stamp(),
                    int(verified.credential_backed_up),
                    credential_id,
                ),
            )
            session.update(user=row["name"], role=row["role"])
            session.permanent = True
            log(conn, "passkey sign-in")
        return jsonify(ok=True, user=row["name"], role=row["role"])

    # ------------------------------------------------------------ management
    @bp.post("/api/v3/passkeys/remove")
    @anyone
    def remove():
        d = request.get_json()
        name, role = session["user"], session["role"]
        credential_id = d.get("credential_id")
        if not isinstance(credential_id, str) or len(credential_id) > 512:
            raise ValueError("Invalid passkey")
        denied = confirm_password(name, d.get("password"))
        if denied:
            return denied
        with connect() as conn:
            if not conn.execute(
                "SELECT 1 FROM modern_passkeys WHERE credential_id=? AND name=?",
                (credential_id, name),
            ).fetchone():
                return jsonify(error="Passkey not found"), 404
            need = minimum_passkeys(role)
            if is_required(conn, name) and count_passkeys(conn, name) - 1 < need:
                raise ValueError(
                    f"Passkey-only sign-in needs at least {need}. Turn it off first."
                )
            conn.execute(
                "DELETE FROM modern_passkeys WHERE credential_id=?", (credential_id,)
            )
            log(conn, "passkey removed", credential_id[:16])
        return jsonify(ok=True)

    @bp.post("/api/v3/passkeys/policy")
    @anyone
    def policy():
        d = request.get_json()
        actor, role = session["user"], session["role"]
        target = d.get("name", actor)
        required = d.get("required")
        if type(required) is not bool or not isinstance(target, str):
            raise ValueError("Invalid request")
        if target != actor and role != "owner":
            return jsonify(error="Role is not authorized"), 403
        denied = confirm_password(actor, d.get("password"))
        if denied:
            return denied
        with connect() as conn:
            user = conn.execute(
                "SELECT role FROM modern_users WHERE name=?", (target,)
            ).fetchone()
            if not user:
                return jsonify(error="User not found"), 404
            need = minimum_passkeys(user["role"])
            if required and count_passkeys(conn, target) < need:
                raise ValueError(
                    f"Register at least {need} passkey{'s' if need > 1 else ''} first"
                )
            user_handle(conn, target)
            conn.execute(
                "UPDATE modern_passkey_users SET required=? WHERE name=?",
                (int(required), target),
            )
            log(
                conn,
                "passkey-only sign-in " + ("enabled" if required else "disabled"),
                target,
            )
        return jsonify(ok=True, name=target, required=required)

    @bp.post("/api/v3/passkeys/revoke")
    @allowed("owner")
    def revoke():
        d = request.get_json()
        target = d.get("name")
        if not isinstance(target, str) or target == session["user"]:
            raise ValueError("Choose another account; remove your own passkeys directly")
        denied = confirm_password(session["user"], d.get("password"))
        if denied:
            return denied
        with connect() as conn:
            if not conn.execute(
                "SELECT 1 FROM modern_users WHERE name=?", (target,)
            ).fetchone():
                return jsonify(error="User not found"), 404
            removed = conn.execute(
                "DELETE FROM modern_passkeys WHERE name=?", (target,)
            ).rowcount
            conn.execute(
                "UPDATE modern_passkey_users SET required=0 WHERE name=?", (target,)
            )
            log(conn, "passkeys revoked", target)
        return jsonify(ok=True, removed=removed)

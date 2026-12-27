"""Passkey (WebAuthn / FIDO2) sign-in, tested against a software authenticator.

The authenticator below behaves like a real security key or phone: it holds a
private key, signs the server's challenge together with the origin the browser
reports, and increments a sign counter. The server code under test is the real
one; nothing about py_webauthn or the routes is mocked.
"""

import hashlib
import json
import os
import sqlite3
import struct

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import base64url_to_bytes as unb64
from webauthn.helpers import bytes_to_base64url as b64

from app import create_app

ORIGIN = "http://localhost:5000"
RP_ID = "localhost"
PASSWORD = "fictional-password-123"
UP, UV, BE, BS, AT = 0x01, 0x04, 0x08, 0x10, 0x40


class SoftwareAuthenticator:
    """A tiny stand-in for a phone, Windows Hello or a YubiKey."""

    def __init__(self, synced=False):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.counter = 0
        self.user_handle = None
        self.synced = synced

    def _flags(self, base):
        return base | (BE | BS if self.synced else 0)

    @staticmethod
    def _auth_data(rp_id, flags, counter, attested=b""):
        return (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([flags])
            + struct.pack(">I", counter)
            + attested
        )

    def register(self, options, origin=ORIGIN, rp_id=None, uv=True):
        pk = options["publicKey"] if "publicKey" in options else options
        rp_id = rp_id or pk["rp"]["id"]
        self.user_handle = pk["user"]["id"]
        numbers = self.private.public_key().public_numbers()
        cose = cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )
        attested = (
            b"\0" * 16
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + cose
        )
        flags = self._flags(UP | AT | (UV if uv else 0))
        auth_data = self._auth_data(rp_id, flags, 0, attested)
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": pk["challenge"],
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode()
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64(client_data),
                "attestationObject": b64(
                    cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
                ),
                "transports": ["internal"],
            },
        }

    def sign_in(
        self,
        options,
        origin=ORIGIN,
        rp_id=None,
        uv=True,
        counter=None,
        handle="own",
    ):
        pk = options["publicKey"] if "publicKey" in options else options
        rp_id = rp_id or pk["rpId"]
        self.counter = self.counter + 1 if counter is None else counter
        flags = self._flags(UP | (UV if uv else 0))
        auth_data = self._auth_data(rp_id, flags, self.counter)
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": pk["challenge"],
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode()
        signature = self.private.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64(client_data),
                "authenticatorData": b64(auth_data),
                "signature": b64(signature),
                "userHandle": self.user_handle if handle == "own" else handle,
            },
        }


class Site:
    """One Flask app plus helpers to act as different browsers."""

    def __init__(self, tmp_path, **extra):
        self.config = {
            "TESTING": True,
            "DATABASE": str(tmp_path / "test.sqlite3"),
            **extra,
        }
        self.app = create_app(self.config)
        self.database = self.config["DATABASE"]

    def browser(self):
        client = self.app.test_client()
        client.get("/secure")
        with client.session_transaction() as s:
            client.environ_base["HTTP_X_CSRF_TOKEN"] = s["csrf"]
        return client

    @staticmethod
    def post(client, path, data=None):
        return client.post("/api/v3/" + path, json={} if data is None else data)

    def password_login(self, name, password=PASSWORD):
        client = self.browser()
        response = self.post(client, "login", {"name": name, "password": password})
        return client, response

    def rows(self, sql, args=()):
        conn = sqlite3.connect(self.database)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def audit_events(self):
        return [
            json.loads(r["record"])["body"]
            for r in self.rows("SELECT record FROM modern_audit ORDER BY sequence")
        ]

    def add_passkey(self, client, authenticator, label="Test key", **kwargs):
        begin = self.post(
            client, "passkeys/register/begin", {"label": label, "password": PASSWORD}
        )
        assert begin.status_code == 200, begin.json
        credential = authenticator.register(begin.json["options"], **kwargs)
        return self.post(client, "passkeys/register/complete", {"credential": credential})

    def passkey_login(self, authenticator, client=None, **kwargs):
        client = client or self.browser()
        begin = self.post(client, "passkeys/login/begin")
        assert begin.status_code == 200, begin.json
        credential = authenticator.sign_in(begin.json["options"], **kwargs)
        return client, self.post(client, "passkeys/login/complete", {"credential": credential})


@pytest.fixture()
def site(tmp_path):
    site = Site(tmp_path)
    owner = site.browser()
    assert site.post(owner, "setup", {"password": PASSWORD}).status_code == 200
    for role in ("courier", "accountant", "auditor"):
        assert (
            site.post(
                owner, "users", {"name": role, "password": PASSWORD, "role": role}
            ).status_code
            == 200
        )
    site.owner = owner
    return site


# --------------------------------------------------------------------------
# Registration and sign-in
# --------------------------------------------------------------------------


def test_options_ask_for_discoverable_user_verified_credentials(site):
    begin = site.post(
        site.owner, "passkeys/register/begin", {"label": "Laptop", "password": PASSWORD}
    )
    pk = begin.json["options"]
    assert pk["rp"] == {"id": "localhost", "name": "CIPHER-X"}
    assert pk["authenticatorSelection"]["residentKey"] == "required"
    assert pk["authenticatorSelection"]["userVerification"] == "required"
    assert pk["attestation"] == "none"
    # The WebAuthn user handle is random and opaque, never the account name.
    assert pk["user"]["name"] == "owner"
    assert unb64(pk["user"]["id"]) != b"owner" and len(unb64(pk["user"]["id"])) == 32


def test_register_then_sign_in_without_typing_a_username(site):
    courier, response = site.password_login("courier")
    assert response.status_code == 200
    key = SoftwareAuthenticator()
    registered = site.add_passkey(courier, key, label="Courier phone")
    assert registered.status_code == 200 and registered.json["ok"]

    listing = courier.get("/api/v3/passkeys").json
    assert [p["label"] for p in listing["passkeys"]] == ["Courier phone"]
    assert listing["passkeys"][0]["last_used"] is None
    assert "public_key" not in json.dumps(listing)

    stranger, response = site.passkey_login(key)  # a brand new browser
    assert response.status_code == 200
    assert response.json == {"ok": True, "user": "courier", "role": "courier"}
    assert stranger.get("/api/v3/status").json["role"] == "courier"
    after = stranger.get("/api/v3/passkeys").json["passkeys"][0]
    assert after["last_used"] is not None
    assert site.rows("SELECT sign_count FROM modern_passkeys")[0]["sign_count"] == 1


def test_passkey_session_keeps_role_boundaries(site):
    courier, _ = site.password_login("courier")
    key = SoftwareAuthenticator()
    site.add_passkey(courier, key)
    signed_in, response = site.passkey_login(key)
    assert response.status_code == 200
    assert site.post(signed_in, "migrate").status_code == 403
    assert signed_in.get("/api/v3/keys").status_code == 403
    assert signed_in.get("/api/v3/passkeys/users").status_code == 403


def test_only_the_public_key_is_stored(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    row = site.rows("SELECT * FROM modern_passkeys")[0]
    stored = " ".join(str(row[k]) for k in row.keys())
    private_bytes = key.private.private_numbers().private_value.to_bytes(32, "big")
    assert b64(private_bytes) not in stored
    assert row["device_type"] == "single_device" and row["backed_up"] == 0


def test_synced_passkey_is_labelled_as_such(site):
    key = SoftwareAuthenticator(synced=True)
    response = site.add_passkey(site.owner, key)
    assert response.json["device_type"] == "multi_device" and response.json["backed_up"]


def test_registration_needs_the_current_password(site):
    for wrong in ("not-the-password", "", None):
        response = site.post(
            site.owner, "passkeys/register/begin", {"label": "x", "password": wrong}
        )
        assert response.status_code == 401
    assert site.audit_events()[-1]["event"] == "passkey password confirmation failed"


def test_password_confirmation_is_rate_limited(site):
    for _ in range(5):
        site.post(site.owner, "passkeys/register/begin", {"password": "bad-password"})
    response = site.post(
        site.owner, "passkeys/register/begin", {"password": PASSWORD}
    )
    assert response.status_code == 429


def test_signed_out_visitors_cannot_register_or_manage(site):
    stranger = site.browser()
    for path in (
        "passkeys/register/begin",
        "passkeys/register/complete",
        "passkeys/remove",
        "passkeys/policy",
        "passkeys/revoke",
    ):
        assert site.post(stranger, path, {}).status_code == 403
    assert stranger.get("/api/v3/passkeys").status_code == 403


def test_same_authenticator_cannot_be_registered_twice(site):
    key = SoftwareAuthenticator()
    assert site.add_passkey(site.owner, key).status_code == 200
    begin = site.post(
        site.owner, "passkeys/register/begin", {"label": "again", "password": PASSWORD}
    )
    excluded = begin.json["options"]["excludeCredentials"]
    assert [e["id"] for e in excluded] == [b64(key.credential_id)]


def test_passkey_limit_per_account(site):
    for _ in range(5):
        assert site.add_passkey(site.owner, SoftwareAuthenticator()).status_code == 200
    response = site.post(
        site.owner, "passkeys/register/begin", {"label": "6th", "password": PASSWORD}
    )
    assert response.status_code == 400


# --------------------------------------------------------------------------
# Attacks that passkeys must stop
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tamper",
    [
        dict(origin="https://cipherx-login.evil.example"),  # phishing site
        dict(origin="http://localhost:5001"),  # another local port
        dict(rp_id="evil.example"),  # proxy using its own rpId
        dict(uv=False),  # no PIN / biometric
    ],
    ids=["phishing-origin", "wrong-port", "wrong-rp-id", "no-user-verification"],
)
def test_sign_in_is_refused_when_the_ceremony_is_wrong(site, tamper):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    client, response = site.passkey_login(key, **tamper)
    assert response.status_code == 401
    assert response.json == {"error": "Passkey sign-in failed"}
    assert client.get("/api/v3/status").json["user"] is None
    last = site.audit_events()[-1]
    assert (last["event"], last["result"]) == ("passkey sign-in failed", "denied")


def test_registration_from_a_phishing_origin_is_refused(site):
    begin = site.post(
        site.owner, "passkeys/register/begin", {"label": "x", "password": PASSWORD}
    )
    credential = SoftwareAuthenticator().register(
        begin.json["options"], origin="https://evil.example"
    )
    response = site.post(site.owner, "passkeys/register/complete", {"credential": credential})
    assert response.status_code == 400
    assert site.rows("SELECT * FROM modern_passkeys") == []


def test_registration_without_user_verification_is_refused(site):
    begin = site.post(
        site.owner, "passkeys/register/begin", {"label": "x", "password": PASSWORD}
    )
    credential = SoftwareAuthenticator().register(begin.json["options"], uv=False)
    response = site.post(site.owner, "passkeys/register/complete", {"credential": credential})
    assert response.status_code == 400 and site.rows("SELECT * FROM modern_passkeys") == []


def test_a_challenge_works_only_once(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    client = site.browser()
    begin = site.post(client, "passkeys/login/begin")
    credential = key.sign_in(begin.json["options"])
    first = site.post(client, "passkeys/login/complete", {"credential": credential})
    assert first.status_code == 200
    replay = site.post(client, "passkeys/login/complete", {"credential": credential})
    assert replay.status_code == 400  # challenge already consumed


def test_a_replayed_old_cookie_cannot_reuse_a_consumed_challenge(site):
    """Sessions are client-side cookies, so popping the id from the session is not
    enough. The single-use rule must live in the database."""
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    client = site.browser()
    begin = site.post(client, "passkeys/login/begin")
    credential = key.sign_in(begin.json["options"])
    with client.session_transaction() as s:
        old_cookie_value = s["passkey_challenge"]
    assert site.post(client, "passkeys/login/complete", {"credential": credential}).status_code == 200
    # An attacker who recorded the pre-login cookie and the assertion replays both.
    site.post(client, "logout")
    with client.session_transaction() as s:
        s["passkey_challenge"] = old_cookie_value
    replay = site.post(client, "passkeys/login/complete", {"credential": credential})
    assert replay.status_code == 400
    assert client.get("/api/v3/status").json["user"] is None


def test_an_answer_recorded_in_another_browser_cannot_be_replayed(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    victim = site.browser()
    begin = site.post(victim, "passkeys/login/begin")
    stolen = key.sign_in(begin.json["options"])
    attacker = site.browser()
    site.post(attacker, "passkeys/login/begin")  # attacker has its own challenge
    response = site.post(attacker, "passkeys/login/complete", {"credential": stolen})
    assert response.status_code == 401
    assert attacker.get("/api/v3/status").json["user"] is None


def test_expired_challenge_is_refused(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    client = site.browser()
    begin = site.post(client, "passkeys/login/begin")
    conn = sqlite3.connect(site.database)
    with conn:
        conn.execute("UPDATE modern_passkey_challenges SET expires=1")
    conn.close()
    credential = key.sign_in(begin.json["options"])
    response = site.post(client, "passkeys/login/complete", {"credential": credential})
    assert response.status_code == 400


def test_cloned_authenticator_is_detected_by_the_sign_counter(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    assert site.passkey_login(key, counter=5)[1].status_code == 200
    # A copy of the key that was used elsewhere presents an old counter value.
    response = site.passkey_login(key, counter=5)[1]
    assert response.status_code == 401
    assert site.passkey_login(key, counter=6)[1].status_code == 200


def test_unknown_credential_gets_the_same_answer_as_a_bad_signature(site):
    known = SoftwareAuthenticator()
    site.add_passkey(site.owner, known)
    unknown = SoftwareAuthenticator()
    unknown.user_handle = b64(os.urandom(32))
    bad = site.passkey_login(unknown)[1]
    bad_sig = SoftwareAuthenticator()
    bad_sig.credential_id = known.credential_id
    bad_sig.user_handle = known.user_handle
    forged = site.passkey_login(bad_sig)[1]  # right id, wrong private key
    assert (bad.status_code, bad.json) == (forged.status_code, forged.json)
    assert bad.status_code == 401


def test_credential_presented_with_someone_elses_user_handle_is_refused(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    _, response = site.passkey_login(key, handle=b64(os.urandom(32)))
    assert response.status_code == 401


def test_malformed_requests_are_rejected_cleanly(site):
    client = site.browser()
    site.post(client, "passkeys/login/begin")
    for body in (
        {},
        {"credential": "text"},
        {"credential": {}},
        {"credential": {"id": 5, "response": []}},
        {"credential": {"id": "AAAA", "response": {"userHandle": 3}}},
    ):
        response = site.post(client, "passkeys/login/complete", body)
        assert response.status_code in (400, 401), body
        site.post(client, "passkeys/login/begin")


# --------------------------------------------------------------------------
# Passkey-only accounts, removal and recovery
# --------------------------------------------------------------------------


def test_passkey_only_blocks_password_login_even_with_the_right_password(site):
    courier, _ = site.password_login("courier")
    key = SoftwareAuthenticator()
    site.add_passkey(courier, key)
    policy = site.post(courier, "passkeys/policy", {"required": True, "password": PASSWORD})
    assert policy.status_code == 200 and policy.json["required"] is True

    phished, response = site.password_login("courier")  # attacker has the password
    assert response.status_code == 403
    assert phished.get("/api/v3/status").json["user"] is None
    assert site.audit_events()[-1]["event"] == "password login refused: passkey required"

    _, response = site.passkey_login(key)
    assert response.status_code == 200  # the real owner of the passkey still gets in


def test_other_accounts_are_unaffected_by_someone_elses_policy(site):
    courier, _ = site.password_login("courier")
    site.add_passkey(courier, SoftwareAuthenticator())
    site.post(courier, "passkeys/policy", {"required": True, "password": PASSWORD})
    assert site.password_login("accountant")[1].status_code == 200


def test_passkey_only_needs_a_passkey_first_and_two_for_the_owner(site):
    courier, _ = site.password_login("courier")
    assert site.post(
        courier, "passkeys/policy", {"required": True, "password": PASSWORD}
    ).status_code == 400
    # The owner needs a spare passkey so that losing one device is not a lock-out.
    site.add_passkey(site.owner, SoftwareAuthenticator())
    assert site.post(
        site.owner, "passkeys/policy", {"required": True, "password": PASSWORD}
    ).status_code == 400
    site.add_passkey(site.owner, SoftwareAuthenticator())
    assert site.post(
        site.owner, "passkeys/policy", {"required": True, "password": PASSWORD}
    ).status_code == 200


def test_cannot_remove_below_the_minimum_while_passkey_only(site):
    first, second = SoftwareAuthenticator(), SoftwareAuthenticator()
    site.add_passkey(site.owner, first)
    site.add_passkey(site.owner, second)
    site.post(site.owner, "passkeys/policy", {"required": True, "password": PASSWORD})
    response = site.post(
        site.owner,
        "passkeys/remove",
        {"credential_id": b64(first.credential_id), "password": PASSWORD},
    )
    assert response.status_code == 400
    site.post(site.owner, "passkeys/policy", {"required": False, "password": PASSWORD})
    assert site.post(
        site.owner,
        "passkeys/remove",
        {"credential_id": b64(first.credential_id), "password": PASSWORD},
    ).status_code == 200
    assert site.passkey_login(first)[1].status_code == 401  # removed key is dead
    assert site.passkey_login(second)[1].status_code == 200


def test_users_cannot_remove_or_change_each_others_passkeys(site):
    courier, _ = site.password_login("courier")
    key = SoftwareAuthenticator()
    site.add_passkey(courier, key)
    accountant, _ = site.password_login("accountant")
    response = site.post(
        accountant,
        "passkeys/remove",
        {"credential_id": b64(key.credential_id), "password": PASSWORD},
    )
    assert response.status_code == 404
    response = site.post(
        accountant,
        "passkeys/policy",
        {"name": "courier", "required": True, "password": PASSWORD},
    )
    assert response.status_code == 403
    assert site.passkey_login(key)[1].status_code == 200


def test_owner_can_revoke_a_lost_phone_and_reopen_password_login(site):
    courier, _ = site.password_login("courier")
    key = SoftwareAuthenticator()
    site.add_passkey(courier, key)
    site.post(courier, "passkeys/policy", {"required": True, "password": PASSWORD})
    assert site.password_login("courier")[1].status_code == 403

    revoked = site.post(
        site.owner, "passkeys/revoke", {"name": "courier", "password": PASSWORD}
    )
    assert revoked.status_code == 200 and revoked.json["removed"] == 1
    assert site.passkey_login(key)[1].status_code == 401
    assert site.password_login("courier")[1].status_code == 200  # recovery path


def test_only_the_owner_can_revoke_and_not_their_own_account(site):
    courier, _ = site.password_login("courier")
    assert site.post(
        courier, "passkeys/revoke", {"name": "owner", "password": PASSWORD}
    ).status_code == 403
    assert site.post(
        site.owner, "passkeys/revoke", {"name": "owner", "password": PASSWORD}
    ).status_code == 400
    assert site.post(
        site.owner, "passkeys/revoke", {"name": "nobody", "password": PASSWORD}
    ).status_code == 404


def test_owner_overview_lists_accounts_without_secrets(site):
    courier, _ = site.password_login("courier")
    site.add_passkey(courier, SoftwareAuthenticator())
    overview = site.owner.get("/api/v3/passkeys/users").json["users"]
    summary = {u["name"]: (u["passkeys"], u["required"]) for u in overview}
    assert summary["courier"] == (1, False) and summary["owner"] == (0, False)
    assert set(overview[0]) == {"name", "role", "passkeys", "required"}


def test_malformed_policy_values_are_rejected(site):
    for body in ({"required": "yes"}, {"required": 1}, {"required": None}, {}):
        response = site.post(site.owner, "passkeys/policy", {**body, "password": PASSWORD})
        assert response.status_code in (400,), body


# --------------------------------------------------------------------------
# Audit trail and integration with the existing safeguards
# --------------------------------------------------------------------------


def test_every_passkey_event_is_in_the_tamper_evident_audit_log(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key, label="Laptop")
    site.passkey_login(key)
    site.passkey_login(key, origin="https://evil.example")
    site.post(
        site.owner,
        "passkeys/remove",
        {"credential_id": b64(key.credential_id), "password": PASSWORD},
    )
    events = [(e["event"], e["result"]) for e in site.audit_events()]
    for expected in (
        ("passkey registered", "success"),
        ("passkey sign-in", "success"),
        ("passkey sign-in failed", "denied"),
        ("passkey removed", "success"),
    ):
        assert expected in events
    verification = site.owner.get("/api/v3/audit").json["verification"]
    assert verification["passed"]
    serialized = json.dumps(site.audit_events())
    assert b64(key.credential_id) not in serialized  # only a short prefix is logged


def test_failed_passkey_attempts_do_not_break_later_writes(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    site.passkey_login(key, origin="https://evil.example")
    # The audit guard still accepts the next write, so the failure was logged cleanly.
    assert site.post(site.owner, "migrate").status_code == 200
    assert site.owner.get("/api/v3/audit").json["verification"]["passed"]


def test_tampering_with_the_audit_log_still_freezes_passkey_writes(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    conn = sqlite3.connect(site.database)
    with conn:
        conn.execute("DELETE FROM modern_audit WHERE sequence=(SELECT MAX(sequence) FROM modern_audit)")
    conn.close()
    response = site.post(
        site.owner, "passkeys/register/begin", {"label": "x", "password": PASSWORD}
    )
    assert response.status_code == 409


def test_csrf_is_still_required_on_passkey_routes(site):
    client = site.app.test_client()
    client.get("/secure")  # no CSRF header set
    for path in ("passkeys/login/begin", "passkeys/login/complete"):
        assert client.post("/api/v3/" + path, json={}).status_code == 403


def test_relying_party_is_configuration_not_the_request(tmp_path):
    site = Site(
        tmp_path,
        PASSKEY_RP_ID="shop.example.com",
        PASSKEY_ORIGINS=["https://shop.example.com"],
    )
    owner = site.browser()
    site.post(owner, "setup", {"password": PASSWORD})
    options = site.post(
        owner, "passkeys/register/begin", {"label": "x", "password": PASSWORD}
    ).json["options"]
    assert options["rp"]["id"] == "shop.example.com"
    # A forged Host header cannot move the trusted origin.
    owner.environ_base["HTTP_HOST"] = "evil.example"
    again = site.post(
        owner, "passkeys/register/begin", {"label": "y", "password": PASSWORD}
    ).json["options"]
    assert again["rp"]["id"] == "shop.example.com"
    key = SoftwareAuthenticator()
    credential = key.register(again, origin="https://evil.example")
    assert site.post(owner, "passkeys/register/complete", {"credential": credential}).status_code == 400
    assert site.passkey_login(SoftwareAuthenticator(), rp_id="shop.example.com")[1].status_code in (400, 401)


def test_passkeys_survive_an_app_restart(site):
    key = SoftwareAuthenticator()
    site.add_passkey(site.owner, key)
    site.passkey_login(key)
    restarted = Site.__new__(Site)
    restarted.config = site.config
    restarted.database = site.database
    restarted.app = create_app(site.config)
    assert restarted.passkey_login(key)[1].status_code == 200

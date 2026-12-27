"""Versioned local prototype envelopes. Operational keys never enter API output."""

import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768

SUITES = ("X25519-HKDF-SHA256-AES256GCM-v1", "X25519-MLKEM768-HKDF-SHA256-AES256GCM-v1")
PERMISSIONS = {"delivery": ("owner", "courier"), "payment": ("owner", "accountant")}


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def b64(value):
    return base64.b64encode(value).decode()


def unb64(value):
    return base64.b64decode(value, validate=True)


def recipient():
    x = X25519PrivateKey.generate()
    pk, sk = ml_kem_768.keygen()
    return {
        "x": b64(
            x.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ),
        "pk": b64(pk),
        "sk": b64(sk),
    }


def derive(secret, metadata):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"CIPHER-X/envelope/v1\0" + canonical(metadata),
    ).derive(secret)


def wrap(key, identity, order_id, compartment, role, suite):
    if suite not in SUITES or role not in PERMISSIONS[compartment]:
        raise ValueError("Unsupported suite or unauthorized recipient")
    private = X25519PrivateKey.generate()
    public = X25519PrivateKey.from_private_bytes(unb64(identity["x"])).public_key()
    shared = private.exchange(public)
    metadata = dict(
        order_id=order_id,
        compartment=compartment,
        role=role,
        suite=suite,
        ephemeral=b64(
            private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        ),
    )
    if suite == SUITES[1]:
        ct, pq = ml_kem_768.encaps(unb64(identity["pk"]))
        metadata["kem"] = b64(ct)
        shared += pq
    nonce = os.urandom(12)
    return dict(
        metadata=metadata,
        nonce=b64(nonce),
        ciphertext=b64(
            AESGCM(derive(shared, metadata)).encrypt(nonce, key, canonical(metadata))
        ),
    )


def unwrap(envelope, identity, order_id, compartment, role):
    m = envelope["metadata"]
    if (
        (m["order_id"], m["compartment"], m["role"]) != (order_id, compartment, role)
        or m["suite"] not in SUITES
        or role not in PERMISSIONS[compartment]
    ):
        raise ValueError("Envelope context rejected")
    private = X25519PrivateKey.from_private_bytes(unb64(identity["x"]))
    shared = private.exchange(X25519PublicKey.from_public_bytes(unb64(m["ephemeral"])))
    if m["suite"] == SUITES[1]:
        shared += ml_kem_768.decaps(unb64(identity["sk"]), unb64(m["kem"]))
    return AESGCM(derive(shared, m)).decrypt(
        unb64(envelope["nonce"]), unb64(envelope["ciphertext"]), canonical(m)
    )


def seal(data, identities, order_id, compartment, suite=SUITES[0]):
    key, nonce = os.urandom(32), os.urandom(12)
    aad = dict(order_id=order_id, compartment=compartment, algorithm="AES-256-GCM-v1")
    return dict(
        aad=aad,
        nonce=b64(nonce),
        ciphertext=b64(AESGCM(key).encrypt(nonce, canonical(data), canonical(aad))),
        envelopes={
            role: wrap(key, identities[role], order_id, compartment, role, suite)
            for role in PERMISSIONS[compartment]
        },
    )


def recover(record, identities, order_id, compartment, role):
    if role not in PERMISSIONS[compartment]:
        raise PermissionError("Role cannot decrypt this compartment")
    if record["aad"] != dict(
        order_id=order_id, compartment=compartment, algorithm="AES-256-GCM-v1"
    ):
        raise ValueError("Payload context rejected")
    key = unwrap(
        record["envelopes"][role], identities[role], order_id, compartment, role
    )
    return json.loads(
        AESGCM(key).decrypt(
            unb64(record["nonce"]),
            unb64(record["ciphertext"]),
            canonical(record["aad"]),
        )
    )


def migrate(record, identities, order_id, compartment):
    """Return a new record; caller commits atomically after all envelopes verify."""
    key = unwrap(
        record["envelopes"]["owner"],
        identities["owner"],
        order_id,
        compartment,
        "owner",
    )
    envelopes = {}
    for role in PERMISSIONS[compartment]:
        envelopes[role] = wrap(
            key, identities[role], order_id, compartment, role, SUITES[1]
        )
        if (
            unwrap(envelopes[role], identities[role], order_id, compartment, role)
            != key
        ):
            raise ValueError("Migration verification failed")
    return {**record, "envelopes": envelopes}

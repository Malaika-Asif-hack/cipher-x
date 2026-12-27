"""Transparency log over the audit trail.

Why this exists
    The HMAC audit chain (``audit.py``) detects edits only for someone who holds the
    HMAC key, and anyone who holds that key (a compromised host) can rewrite history
    and re-sign it so that the chain still verifies. A *transparency log* lets a
    separate party check the history with a **public** key and a checkpoint **they
    kept themselves**:

    * every audit record is a leaf of a Merkle tree (hashing rules of RFC 9162,
      the Certificate Transparency design also used by Sigstore Rekor);
    * the server signs a checkpoint (tree size + root hash) with an Ed25519 key;
    * an *inclusion proof* shows one record is in the tree;
    * a *consistency proof* shows today's tree extends an older tree the auditor
      already holds, i.e. nothing was edited, removed or re-ordered since.

What it does not do
    The log key lives on the same host, so a compromised host can sign a rewritten
    log. What exposes the rewrite is the checkpoint the auditor kept earlier: the old
    root no longer fits inside the new tree. Without a kept checkpoint (a "witness"),
    a complete rewrite cannot be detected by this mechanism.
"""

import hashlib
import json
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from flask import jsonify, request

from . import audit
from .modern_crypto import canonical

ORIGIN = "cipherx-audit-log/v1"
CHECKPOINT_CONTEXT = b"CIPHER-X/tlog-checkpoint/v1\n"
HASH_BYTES = 32


# --------------------------------------------------------------------------
# Merkle tree hashing (RFC 9162, section 2.1)
# --------------------------------------------------------------------------


def sha256(data):
    return hashlib.sha256(data).digest()


def leaf_hash(data):
    return sha256(b"\x00" + data)


def node_hash(left, right):
    return sha256(b"\x01" + left + right)


EMPTY_ROOT = sha256(b"")


def split_point(n):
    """Largest power of two strictly smaller than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


class Tree:
    """An append-only Merkle tree over already-hashed leaves."""

    def __init__(self, leaves):
        self.leaves = list(leaves)
        self._memo = {}

    def __len__(self):
        return len(self.leaves)

    def _mth(self, lo, hi):
        n = hi - lo
        if n == 0:
            return EMPTY_ROOT
        if n == 1:
            return self.leaves[lo]
        value = self._memo.get((lo, hi))
        if value is None:
            k = split_point(n)
            value = node_hash(self._mth(lo, lo + k), self._mth(lo + k, hi))
            self._memo[(lo, hi)] = value
        return value

    def root(self, size=None):
        size = len(self) if size is None else size
        if not 0 <= size <= len(self):
            raise ValueError("Tree size out of range")
        return self._mth(0, size)

    def inclusion_proof(self, index, size=None):
        size = len(self) if size is None else size
        if not 0 <= index < size <= len(self):
            raise ValueError("Leaf index out of range")
        return self._path(index, 0, size)

    def _path(self, m, lo, hi):
        n = hi - lo
        if n == 1:
            return []
        k = split_point(n)
        if m < k:
            return self._path(m, lo, lo + k) + [self._mth(lo + k, hi)]
        return self._path(m - k, lo + k, hi) + [self._mth(lo, lo + k)]

    def consistency_proof(self, first, second=None):
        second = len(self) if second is None else second
        if not 0 <= first <= second <= len(self):
            raise ValueError("Tree sizes out of range")
        if first in (0, second):
            return []
        return self._subproof(first, 0, second, True)

    def _subproof(self, m, lo, hi, complete):
        n = hi - lo
        if m == n:
            return [] if complete else [self._mth(lo, hi)]
        k = split_point(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, complete) + [self._mth(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self._mth(lo, lo + k)]


def verify_inclusion(index, size, leaf, path, root):
    """RFC 9162 section 2.1.3.2. All hashes are 32-byte values."""
    if not (0 <= index < size) or leaf is None or root is None:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first, second, first_root, second_root, proof):
    """RFC 9162 section 2.1.4.2: is the tree of size ``first`` a prefix of ``second``?"""
    if not 0 <= first <= second:
        return False
    if first == second:
        return first_root == second_root and not proof
    if first == 0:
        return first_root == EMPTY_ROOT and not proof
    proof = list(proof)
    if first & (first - 1) == 0:  # exact power of two: its root is the first node
        proof = [first_root] + proof
    if not proof:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0


# --------------------------------------------------------------------------
# Signed checkpoints
# --------------------------------------------------------------------------


def checkpoint_message(origin, size, root_hex, timestamp):
    return CHECKPOINT_CONTEXT + f"{origin}\n{size}\n{root_hex}\n{timestamp}\n".encode()


class LogKey:
    """Ed25519 key that signs checkpoints. Stored with owner-only permissions."""

    def __init__(self, private):
        self.private = private
        raw = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.public_hex = raw.hex()
        self.key_id = sha256(raw).hex()[:16]

    @classmethod
    def load_or_create(cls, path):
        try:
            with path.open("x", encoding="utf-8") as f:
                seed = os.urandom(32)
                json.dump({"ed25519_seed": seed.hex()}, f)
            path.chmod(0o600)
        except FileExistsError:
            seed = bytes.fromhex(json.loads(path.read_text())["ed25519_seed"])
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def checkpoint(self, size, root, now=None):
        timestamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        root_hex = root.hex()
        signature = self.private.sign(
            checkpoint_message(ORIGIN, size, root_hex, timestamp)
        )
        return dict(
            kind="checkpoint",
            origin=ORIGIN,
            size=size,
            root=root_hex,
            timestamp=timestamp,
            key_id=self.key_id,
            public_key=self.public_hex,
            signature=signature.hex(),
        )


def verify_checkpoint(cp, public_key_hex):
    """True only for a well-formed checkpoint signed by exactly this public key."""
    try:
        if cp["origin"] != ORIGIN or type(cp["size"]) is not int or cp["size"] < 0:
            return False
        root = bytes.fromhex(cp["root"])
        if len(root) != HASH_BYTES or cp["root"] != root.hex():
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(cp["signature"]),
            checkpoint_message(cp["origin"], cp["size"], cp["root"], cp["timestamp"]),
        )
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False


# --------------------------------------------------------------------------
# Flask integration
# --------------------------------------------------------------------------


def leaf_inputs(records):
    """The exact bytes hashed for each audit record (body and HMAC tag)."""
    return [canonical(r) for r in records]


def demonstration(scenario):
    """Isolated story: a host that holds every key rewrites history. Nothing here
    touches the real audit trail."""
    if scenario not in ("honest", "rewrite", "rollback"):
        raise ValueError("Unknown isolated scenario")
    hmac_key = os.urandom(32)  # known to the attacker: this is a host compromise
    log_key = LogKey(Ed25519PrivateKey.generate())  # ...and so is the log key
    records = []
    for i in range(6):
        audit.append(records, hmac_key, "fictional event", "demo", "owner", str(i))
    witness_tree = Tree([leaf_hash(x) for x in leaf_inputs(records)])
    saved = log_key.checkpoint(len(witness_tree), witness_tree.root())  # auditor keeps this

    if scenario == "honest":
        for i in range(6, 10):
            audit.append(records, hmac_key, "fictional event", "demo", "owner", str(i))
        story = "Four genuine events were appended."
    elif scenario == "rewrite":
        rewritten = records[:2]
        changed = json.loads(json.dumps(records[2]["body"]))
        changed["result"] = "denied (edited later)"
        changed["previous"] = rewritten[-1]["tag"]
        rewritten.append(dict(body=changed, tag=audit.sign(hmac_key, changed)))
        for old in records[3:]:  # the attacker re-signs every later link too
            body = dict(old["body"], previous=rewritten[-1]["tag"])
            rewritten.append(dict(body=body, tag=audit.sign(hmac_key, body)))
        for i in range(6, 10):
            audit.append(rewritten, hmac_key, "fictional event", "demo", "owner", str(i))
        records = rewritten
        story = "Event 3 was edited, the whole HMAC chain was re-signed, and four events were appended."
    else:
        records = records[:4]
        story = "The last two events the auditor had seen were deleted."

    current_tree = Tree([leaf_hash(x) for x in leaf_inputs(records)])
    current = log_key.checkpoint(len(current_tree), current_tree.root())
    hmac_checkpoint = audit.checkpoint(records, hmac_key)
    saved_size = saved["size"]
    if current["size"] < saved_size:
        append_only = False
        proof_note = "The log is shorter than the checkpoint the auditor kept."
    else:
        proof = current_tree.consistency_proof(saved_size)
        append_only = verify_consistency(
            saved_size,
            current["size"],
            bytes.fromhex(saved["root"]),
            bytes.fromhex(current["root"]),
            proof,
        )
        proof_note = f"{len(proof)} proof hashes checked against the auditor's saved root."
    checks = [
        dict(
            name="HMAC audit chain verifies (needs the secret key)",
            passed=audit.verify(records, hmac_key, hmac_checkpoint)["passed"],
        ),
        dict(
            name="Checkpoint signature is valid (public key)",
            passed=verify_checkpoint(current, log_key.public_hex),
        ),
        dict(name="Log is append-only since the auditor's saved checkpoint", passed=append_only),
    ]
    return dict(
        scenario=scenario,
        story=story,
        saved=dict(size=saved["size"], root=saved["root"]),
        current=dict(size=current["size"], root=current["root"]),
        checks=checks,
        note=proof_note,
        detected=not append_only,
        isolated=True,
    )


def install(app, bp, connect, allowed, root):
    key = LogKey.load_or_create(root / "transparency-key.json")
    reader = allowed("owner", "auditor")

    def build():
        with connect() as conn:
            rows = conn.execute(
                "SELECT record FROM modern_audit ORDER BY sequence"
            ).fetchall()
        inputs = leaf_inputs([json.loads(r[0]) for r in rows])
        return inputs, Tree([leaf_hash(x) for x in inputs])

    @bp.get("/api/v3/transparency/checkpoint")
    @reader
    def current_checkpoint():
        _, tree = build()
        return jsonify(key.checkpoint(len(tree), tree.root()))

    @bp.get("/api/v3/transparency/inclusion/<int:sequence>")
    @reader
    def inclusion(sequence):
        inputs, tree = build()
        if not 1 <= sequence <= len(tree):
            return jsonify(error="No such audit record"), 404
        index = sequence - 1
        return jsonify(
            kind="inclusion",
            sequence=sequence,
            leaf_index=index,
            tree_size=len(tree),
            leaf_input=inputs[index].decode(),
            leaf_hash=tree.leaves[index].hex(),
            path=[h.hex() for h in tree.inclusion_proof(index)],
            checkpoint=key.checkpoint(len(tree), tree.root()),
        )

    @bp.get("/api/v3/transparency/consistency/<int:first>")
    @reader
    def consistency(first):
        _, tree = build()
        if first > len(tree):
            return jsonify(error="That tree size is larger than the current log"), 400
        return jsonify(
            kind="consistency",
            first_size=first,
            second_size=len(tree),
            first_root=tree.root(first).hex(),
            proof=[h.hex() for h in tree.consistency_proof(first)],
            checkpoint=key.checkpoint(len(tree), tree.root()),
        )

    @bp.post("/api/v3/lab/transparency")
    def lab_transparency():
        data = request.get_json(silent=True)
        try:
            return jsonify(demonstration((data or {}).get("scenario", "rewrite")))
        except ValueError as error:
            return jsonify(error=str(error)), 400

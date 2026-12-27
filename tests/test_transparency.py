"""Transparency log: Merkle proofs (RFC 9162), signed checkpoints, API and attacks.

The checks that matter most are the host-compromise tests. They give the attacker
every secret the server has (the HMAC audit key, the database, the checkpoint file)
and show that the HMAC audit still passes while the auditor's saved checkpoint
exposes the rewrite.
"""

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import create_app
from cipherx import audit
from cipherx import transparency as T

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "fictional-password-123"

spec = importlib.util.spec_from_file_location("verify_transparency", ROOT / "scripts" / "verify_transparency.py")
standalone = importlib.util.module_from_spec(spec)
spec.loader.exec_module(standalone)

VECTOR_INPUTS = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43", bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]


def tree_of(n, tag=b"leaf"):
    return T.Tree([T.leaf_hash(tag + str(i).encode()) for i in range(n)])


def flip(h):
    return bytes([h[0] ^ 1]) + h[1:]


# --------------------------------------------------------------------------
# Merkle tree: published vectors and exhaustive proofs
# --------------------------------------------------------------------------


def test_tree_reproduces_the_published_merkle_roots():
    roots = [line for line in standalone.VECTOR_ROOTS]
    tree = T.Tree([T.leaf_hash(x) for x in VECTOR_INPUTS])
    for n in range(9):
        assert tree.root(n).hex() == roots[n], f"tree of {n}"
    assert T.EMPTY_ROOT == hashlib.sha256(b"").digest()


def test_hashing_uses_distinct_domain_prefixes():
    # Without 0x00/0x01 prefixes a leaf could be passed off as an inner node.
    assert T.leaf_hash(b"x") == hashlib.sha256(b"\x00x").digest()
    a, b = T.leaf_hash(b"a"), T.leaf_hash(b"b")
    assert T.node_hash(a, b) == hashlib.sha256(b"\x01" + a + b).digest()
    assert T.leaf_hash(a + b) != T.node_hash(a, b)


def test_every_inclusion_proof_verifies_and_every_tampering_fails():
    for n in range(1, 41):
        tree = tree_of(n)
        root = tree.root()
        for i in range(n):
            path = tree.inclusion_proof(i)
            leaf = tree.leaves[i]
            assert T.verify_inclusion(i, n, leaf, path, root), (i, n)
            assert not T.verify_inclusion(i, n, T.leaf_hash(b"other"), path, root)
            assert not T.verify_inclusion(i, n, leaf, path, flip(root))
            assert not T.verify_inclusion(i, n, leaf, path + [leaf], root)
            if path:
                assert not T.verify_inclusion(i, n, leaf, path[:-1], root)
                assert not T.verify_inclusion(i, n, leaf, [flip(path[0])] + path[1:], root)
            if n > 1:
                assert not T.verify_inclusion((i + 1) % n, n, leaf, path, root) or tree.leaves[(i + 1) % n] == leaf
            # The proof alone does not bind the tree size (RFC 9162): the signed checkpoint does.
    assert not T.verify_inclusion(5, 5, b"\0" * 32, [], b"\0" * 32)


def test_every_consistency_proof_verifies_and_forged_history_fails():
    for n in range(1, 41):
        tree = tree_of(n)
        for m in range(0, n + 1):
            old_root = tree.root(m)
            proof = tree.consistency_proof(m)
            assert T.verify_consistency(m, n, old_root, tree.root(), proof), (m, n)
            if 0 < m < n:
                forged = T.Tree([T.leaf_hash(b"forged")] + tree.leaves[1:m]).root()
                assert not T.verify_consistency(m, n, forged, tree.root(), proof)
                assert not T.verify_consistency(m, n, old_root, flip(tree.root()), proof)
                assert not T.verify_consistency(m, n, old_root, tree.root(), proof[:-1])
                assert not T.verify_consistency(m, n, old_root, tree.root(), proof + [old_root])
                for j in range(len(proof)):
                    bad = list(proof)
                    bad[j] = flip(bad[j])
                    assert not T.verify_consistency(m, n, old_root, tree.root(), bad)
    # A longer log can never be "consistent" with a shorter claim that is bigger.
    assert not T.verify_consistency(5, 4, b"\0" * 32, b"\0" * 32, [])
    assert not T.verify_consistency(2, 2, tree_of(2).root(), tree_of(3).root(2), [b"x" * 32])


def wrong_size_cases():
    """Proofs presented against a larger claimed tree than they were made for."""
    for n in range(1, 21):
        small = tree_of(n)
        for bigger in range(n + 1, 34):
            large = tree_of(bigger)
            for i in range(n):
                if len(large.inclusion_proof(i)) > len(small.inclusion_proof(i)):
                    yield ("inclusion", i, n, bigger, small)
            for m in range(1, n):
                if len(large.consistency_proof(m)) > len(small.consistency_proof(m)):
                    yield ("consistency", m, n, bigger, small)


def test_a_proof_cannot_be_stretched_to_a_larger_claimed_tree():
    count = 0
    for kind, i, n, bigger, small in wrong_size_cases():
        count += 1
        if kind == "inclusion":
            assert not T.verify_inclusion(i, bigger, small.leaves[i], small.inclusion_proof(i), small.root())
        else:
            assert not T.verify_consistency(i, bigger, small.root(i), small.root(), small.consistency_proof(i))
    assert count > 500


def test_a_checkpoint_signed_for_another_log_is_rejected():
    key = T.LogKey(Ed25519PrivateKey.generate())
    cp = key.checkpoint(3, tree_of(3).root())
    foreign = dict(cp, origin="someone-elses-log/v1")
    foreign["signature"] = key.private.sign(T.checkpoint_message(foreign["origin"], foreign["size"], foreign["root"], foreign["timestamp"])).hex()
    assert not T.verify_checkpoint(foreign, key.public_hex)
    assert T.verify_checkpoint(cp, key.public_hex)


def test_a_rewritten_event_changes_the_root_and_breaks_consistency():
    original = tree_of(12)
    rewritten = T.Tree(original.leaves[:5] + [T.leaf_hash(b"edited")] + original.leaves[6:] + [T.leaf_hash(b"new")])
    proof = rewritten.consistency_proof(10)
    assert not T.verify_consistency(10, 13, original.root(10), rewritten.root(), proof)
    honest = T.Tree(original.leaves + [T.leaf_hash(b"new")])
    assert T.verify_consistency(10, 13, original.root(10), honest.root(), honest.consistency_proof(10))


def test_tree_rejects_out_of_range_requests():
    tree = tree_of(4)
    with pytest.raises(ValueError):
        tree.inclusion_proof(4)
    with pytest.raises(ValueError):
        tree.consistency_proof(5)
    with pytest.raises(ValueError):
        tree.root(5)


# --------------------------------------------------------------------------
# Signed checkpoints and the log key
# --------------------------------------------------------------------------


def test_checkpoint_signature_covers_every_field():
    key = T.LogKey(Ed25519PrivateKey.generate())
    cp = key.checkpoint(7, tree_of(7).root())
    assert T.verify_checkpoint(cp, key.public_hex)
    for field, value in (("size", 8), ("root", "00" * 32), ("timestamp", "2030-01-01T00:00:00Z"), ("origin", "other/v1"), ("signature", "00" * 64)):
        assert not T.verify_checkpoint(dict(cp, **{field: value}), key.public_hex), field
    other = T.LogKey(Ed25519PrivateKey.generate())
    assert not T.verify_checkpoint(cp, other.public_hex)
    assert not T.verify_checkpoint({k: v for k, v in cp.items() if k != "signature"}, key.public_hex)
    assert not T.verify_checkpoint(dict(cp, size="7"), key.public_hex)
    assert not T.verify_checkpoint(dict(cp, size=True), key.public_hex)
    assert not T.verify_checkpoint(dict(cp, root=cp["root"].upper()), key.public_hex)
    assert not T.verify_checkpoint(cp, "not hex")


def test_key_is_created_once_with_owner_only_permissions(tmp_path):
    path = tmp_path / "transparency-key.json"
    first = T.LogKey.load_or_create(path)
    second = T.LogKey.load_or_create(path)
    assert first.public_hex == second.public_hex and first.key_id == second.key_id
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert T.LogKey.load_or_create(tmp_path / "other.json").public_hex != first.public_hex


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------


class Site:
    def __init__(self, tmp_path):
        self.path = tmp_path
        self.database = str(tmp_path / "test.sqlite3")
        self.app = create_app({"TESTING": True, "DATABASE": self.database})

    def browser(self):
        client = self.app.test_client()
        client.get("/secure")
        with client.session_transaction() as s:
            client.environ_base["HTTP_X_CSRF_TOKEN"] = s["csrf"]
        return client

    @staticmethod
    def post(client, path, data=None):
        return client.post("/api/v3/" + path, json={} if data is None else data)

    def login(self, name):
        client = self.browser()
        assert self.post(client, "login", {"name": name, "password": PASSWORD}).status_code == 200
        return client

    def rows(self, sql, args=()):
        conn = sqlite3.connect(self.database)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def execute(self, sql, args=()):
        conn = sqlite3.connect(self.database)
        try:
            with conn:
                conn.execute(sql, args)
        finally:
            conn.close()


@pytest.fixture()
def site(tmp_path):
    site = Site(tmp_path)
    owner = site.browser()
    assert site.post(owner, "setup", {"password": PASSWORD}).status_code == 200
    for role in ("courier", "accountant", "auditor"):
        assert site.post(owner, "users", {"name": role, "password": PASSWORD, "role": role}).status_code == 200
    site.owner = owner
    return site


def get(client, path):
    return client.get("/api/v3/transparency/" + path)


def test_only_owner_and_auditor_may_read_the_log(site):
    for name in ("owner", "auditor"):
        client = site.owner if name == "owner" else site.login("auditor")
        for path in ("checkpoint", "inclusion/1", "consistency/1"):
            assert get(client, path).status_code == 200, (name, path)
    for name in ("courier", "accountant"):
        client = site.login(name)
        for path in ("checkpoint", "inclusion/1", "consistency/1"):
            assert get(client, path).status_code == 403, (name, path)
    anonymous = site.browser()
    assert get(anonymous, "checkpoint").status_code in (401, 403)


def test_the_log_is_read_only_over_http(site):
    for path in ("checkpoint", "inclusion/1", "consistency/1"):
        assert site.post(site.owner, "transparency/" + path).status_code in (404, 405)


def test_checkpoint_matches_the_audit_trail(site):
    cp = get(site.owner, "checkpoint").json
    rows = site.rows("SELECT record FROM modern_audit ORDER BY sequence")
    assert cp["size"] == len(rows) and cp["origin"] == T.ORIGIN and cp["kind"] == "checkpoint"
    leaves = [T.leaf_hash(T.canonical(json.loads(r["record"]))) for r in rows]
    assert cp["root"] == T.Tree(leaves).root().hex()
    assert T.verify_checkpoint(cp, cp["public_key"])
    assert cp["key_id"] == hashlib.sha256(bytes.fromhex(cp["public_key"])).hexdigest()[:16]


def test_every_event_has_a_verifiable_inclusion_proof(site):
    size = get(site.owner, "checkpoint").json["size"]
    assert size >= 4
    for sequence in range(1, size + 1):
        inc = get(site.owner, f"inclusion/{sequence}").json
        record = json.loads(inc["leaf_input"])
        assert record["body"]["sequence"] == sequence
        leaf = T.leaf_hash(inc["leaf_input"].encode())
        assert leaf.hex() == inc["leaf_hash"]
        assert T.verify_inclusion(inc["leaf_index"], inc["tree_size"], leaf, [bytes.fromhex(x) for x in inc["path"]], bytes.fromhex(inc["checkpoint"]["root"]))
        assert T.verify_checkpoint(inc["checkpoint"], inc["checkpoint"]["public_key"])


def test_inclusion_leaf_is_the_stored_record_with_its_hmac_tag(site):
    stored = json.loads(site.rows("SELECT record FROM modern_audit WHERE sequence=2")[0]["record"])
    inc = get(site.owner, "inclusion/2").json
    assert json.loads(inc["leaf_input"]) == stored and "tag" in stored


def test_unknown_sequences_and_sizes_are_rejected(site):
    assert get(site.owner, "inclusion/0").status_code == 404
    assert get(site.owner, "inclusion/9999").status_code == 404
    too_big = get(site.owner, "consistency/9999")
    assert too_big.status_code == 400 and "larger than the current log" in too_big.json["error"]
    assert get(site.owner, "inclusion/-1").status_code == 404


def test_log_extends_consistently_as_events_are_added(site):
    old = get(site.owner, "checkpoint").json
    for i in range(5):
        assert site.post(site.owner, "users", {"name": f"extra{i}", "password": PASSWORD, "role": "courier"}).status_code == 200
    con = get(site.owner, f"consistency/{old['size']}").json
    new = con["checkpoint"]
    assert new["size"] == old["size"] + 5
    assert con["first_root"] == old["root"]
    assert T.verify_consistency(old["size"], new["size"], bytes.fromhex(old["root"]), bytes.fromhex(new["root"]), [bytes.fromhex(x) for x in con["proof"]])
    assert T.verify_consistency(0, new["size"], T.EMPTY_ROOT, bytes.fromhex(new["root"]), [])


def test_key_is_stable_across_restart_and_kept_out_of_the_hmac_key_file(site):
    before = get(site.owner, "checkpoint").json["public_key"]
    restarted = create_app({"TESTING": True, "DATABASE": site.database})
    client = restarted.test_client()
    client.get("/secure")
    with client.session_transaction() as s:
        client.environ_base["HTTP_X_CSRF_TOKEN"] = s["csrf"]
    assert client.post("/api/v3/login", json={"name": "owner", "password": PASSWORD}).status_code == 200
    assert get(client, "checkpoint").json["public_key"] == before
    host_keys = (site.path / "modern-host-keys.json").read_text()
    seed = json.loads((site.path / "transparency-key.json").read_text())["ed25519_seed"]
    assert seed not in host_keys
    assert seed not in json.dumps(get(site.owner, "checkpoint").json)


# --------------------------------------------------------------------------
# Host compromise: the attacker holds every server secret
# --------------------------------------------------------------------------


def hmac_key(site):
    return base64.b64decode(json.loads((site.path / "modern-host-keys.json").read_text())["audit"])


def rewrite_everything(site, keep, mutate=None, append=0):
    """What a host-level attacker can do: edit the database, re-sign the whole HMAC
    chain with the real key, and replace the preserved checkpoint file."""
    key = hmac_key(site)
    records = [json.loads(r["record"]) for r in site.rows("SELECT record FROM modern_audit ORDER BY sequence")][:keep]
    if mutate:
        mutate(records)
    rebuilt = []
    for r in records:
        body = dict(r["body"], sequence=len(rebuilt) + 1, previous=rebuilt[-1]["tag"] if rebuilt else "0" * 64)
        rebuilt.append(dict(body=body, tag=audit.sign(key, body)))
    for i in range(append):
        audit.append(rebuilt, key, "attacker appended", "mallory", "owner", "2026-01-01T00:00:00Z")
    site.execute("DELETE FROM modern_audit")
    site.execute("DELETE FROM modern_checkpoints")
    for i, r in enumerate(rebuilt, 1):
        site.execute("INSERT INTO modern_audit VALUES(?,?)", (i, json.dumps(r)))
        site.execute("INSERT INTO modern_checkpoints VALUES(?,?)", (i, json.dumps(audit.checkpoint(rebuilt[:i], key))))
    (site.path / "checkpoints" / "audit-head.json").write_text(json.dumps(audit.checkpoint(rebuilt, key)))
    return rebuilt


def auditor_witness(site):
    return get(site.owner, "checkpoint").json


def append_only(site, witness):
    """The auditor's check: does today's log still contain the saved checkpoint?"""
    current = get(site.owner, "checkpoint").json
    if current["size"] < witness["size"]:
        return False, current
    con = get(site.owner, f"consistency/{witness['size']}").json
    ok = T.verify_checkpoint(con["checkpoint"], witness["public_key"]) and T.verify_consistency(
        witness["size"], con["checkpoint"]["size"], bytes.fromhex(witness["root"]),
        bytes.fromhex(con["checkpoint"]["root"]), [bytes.fromhex(x) for x in con["proof"]],
    )
    return ok, current


def test_honest_growth_passes_the_witness_check(site):
    witness = auditor_witness(site)
    site.post(site.owner, "users", {"name": "later", "password": PASSWORD, "role": "courier"})
    assert append_only(site, witness)[0]


def test_rewriting_history_defeats_hmac_but_not_the_saved_checkpoint(site):
    witness = auditor_witness(site)

    def edit(records):
        records[1]["body"]["result"] = "denied (edited by attacker)"

    rewrite_everything(site, keep=len(site.rows("SELECT 1 FROM modern_audit")), mutate=edit, append=2)

    # The server's own integrity checks are fooled: HMAC chain, checkpoint file and the
    # write guard all accept the rewritten history.
    report = site.owner.get("/api/v3/audit").json
    assert report["verification"]["passed"] and report["checkpoint"]["passed"]
    assert site.post(site.owner, "users", {"name": "after", "password": PASSWORD, "role": "courier"}).status_code == 200

    # The transparency log is signed with a valid key and looks healthy by itself...
    current = get(site.owner, "checkpoint").json
    assert T.verify_checkpoint(current, witness["public_key"])
    # ...but it does not contain what the auditor saved earlier.
    ok, _ = append_only(site, witness)
    assert not ok


def test_rewriting_the_last_event_only_is_also_caught(site):
    witness = auditor_witness(site)

    def edit(records):
        records[-1]["body"]["event"] = "nothing happened here"

    rewrite_everything(site, keep=witness["size"], mutate=edit)
    assert site.owner.get("/api/v3/audit").json["verification"]["passed"]
    assert not append_only(site, witness)[0]


def test_deleting_recent_events_is_caught_as_rollback(site):
    witness = auditor_witness(site)
    rewrite_everything(site, keep=witness["size"] - 2)
    assert site.owner.get("/api/v3/audit").json["verification"]["passed"]
    ok, current = append_only(site, witness)
    assert not ok and current["size"] < witness["size"]
    # The server cannot be talked into building a proof for a size it no longer has.
    assert get(site.owner, f"consistency/{witness['size']}").status_code == 400


def test_replacing_events_while_keeping_the_same_length_is_caught(site):
    witness = auditor_witness(site)
    rewrite_everything(site, keep=witness["size"], mutate=lambda r: r[0]["body"].update(actor="someone-else"))
    assert not append_only(site, witness)[0]


def test_without_a_saved_checkpoint_a_full_rewrite_cannot_be_detected(site):
    """The honest limit: the log key lives on the same host."""
    rewrite_everything(site, keep=len(site.rows("SELECT 1 FROM modern_audit")), mutate=lambda r: r[1]["body"].update(result="edited"))
    cp = get(site.owner, "checkpoint").json
    assert T.verify_checkpoint(cp, cp["public_key"])  # looks perfectly valid
    witness_taken_after = cp
    assert append_only(site, witness_taken_after)[0]  # nothing to compare with


# --------------------------------------------------------------------------
# Isolated demonstration route
# --------------------------------------------------------------------------


def test_demonstration_scenarios_and_isolation(site):
    before = [r["record"] for r in site.rows("SELECT record FROM modern_audit ORDER BY sequence")]
    cp_before = get(site.owner, "checkpoint").json
    results = {s: site.post(site.owner, "lab/transparency", {"scenario": s}).json for s in ("honest", "rewrite", "rollback")}
    assert [c["passed"] for c in results["honest"]["checks"]] == [True, True, True] and not results["honest"]["detected"]
    for name in ("rewrite", "rollback"):
        hmac_ok, signature_ok, append_ok = (c["passed"] for c in results[name]["checks"])
        assert hmac_ok and signature_ok and not append_ok and results[name]["detected"], name
        assert results[name]["isolated"] is True
    assert [r["record"] for r in site.rows("SELECT record FROM modern_audit ORDER BY sequence")] == before
    assert get(site.owner, "checkpoint").json["root"] == cp_before["root"]


def test_demonstration_rejects_unknown_scenarios_and_bad_bodies(site):
    assert site.post(site.owner, "lab/transparency", {"scenario": "drop table"}).status_code == 400
    assert site.owner.post("/api/v3/lab/transparency", data="[1]", content_type="application/json").status_code in (400, 422)


# --------------------------------------------------------------------------
# Independent verifier and browser verifier
# --------------------------------------------------------------------------


def run_verifier(*args):
    return subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "verify_transparency.py"), *args], capture_output=True, text=True)


def test_standalone_verifier_has_no_dependency_on_the_application():
    source = (ROOT / "scripts" / "verify_transparency.py").read_text()
    imports = [l for l in source.splitlines() if l.startswith(("import ", "from "))]
    assert not any("cipherx" in l or "flask" in l for l in imports)
    result = run_verifier("selftest")
    assert result.returncode == 0 and result.stdout.count("PASS") == 9 and "NOT VERIFIED" not in result.stdout


def test_standalone_verifier_accepts_real_evidence_and_rejects_tampering(site, tmp_path):
    saved = auditor_witness(site)
    site.post(site.owner, "users", {"name": "later", "password": PASSWORD, "role": "courier"})
    files = {
        "saved.json": saved,
        "cp.json": get(site.owner, "checkpoint").json,
        "inc.json": get(site.owner, "inclusion/3").json,
        "con.json": get(site.owner, f"consistency/{saved['size']}").json,
    }
    for name, value in files.items():
        (tmp_path / name).write_text(json.dumps(value))
    pub = saved["public_key"]
    good = [
        run_verifier("checkpoint", str(tmp_path / "cp.json"), "--public-key", pub),
        run_verifier("inclusion", str(tmp_path / "inc.json"), "--public-key", pub),
        run_verifier("consistency", str(tmp_path / "con.json"), "--public-key", pub, "--saved", str(tmp_path / "saved.json")),
    ]
    assert [r.returncode for r in good] == [0, 0, 0], [r.stdout for r in good]
    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    assert run_verifier("checkpoint", str(tmp_path / "cp.json"), "--public-key", wrong_key).returncode == 1

    tampered = json.loads(json.dumps(files["inc.json"]))
    tampered["leaf_input"] = tampered["leaf_input"].replace("user created", "user deleted")
    (tmp_path / "bad-inc.json").write_text(json.dumps(tampered))
    assert run_verifier("inclusion", str(tmp_path / "bad-inc.json"), "--public-key", pub).returncode == 1

    forged = dict(saved, root=T.leaf_hash(b"forged").hex())
    (tmp_path / "forged.json").write_text(json.dumps(forged))
    assert run_verifier("consistency", str(tmp_path / "con.json"), "--public-key", pub, "--saved", str(tmp_path / "forged.json")).returncode == 1


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_browser_verifier_agrees_with_python_on_every_proof():
    cases, expected = [], []
    key = T.LogKey(Ed25519PrivateKey.generate())
    for n in range(1, 25):
        tree = tree_of(n)
        root = tree.root()
        for i in range(n):
            path = tree.inclusion_proof(i)
            for ok, p, r in ((True, path, root), (False, path, flip(root)), (False, [flip(h) for h in path[:1]] + path[1:], root)):
                if not ok and not path and r == root:
                    continue
                cases.append(dict(kind="inclusion", index=i, size=n, leaf=tree.leaves[i].hex(), path=[h.hex() for h in p], root=r.hex()))
                expected.append(T.verify_inclusion(i, n, tree.leaves[i], p, r))
                assert expected[-1] == ok
        for m in range(0, n + 1):
            proof = tree.consistency_proof(m)
            variants = [(tree.root(m), tree.root(), proof), (flip(tree.root(m)) if m else tree.root(m), tree.root(), proof), (tree.root(m), tree.root(), proof + [root])]
            for fr, sr, pr in variants:
                cases.append(dict(kind="consistency", first=m, second=n, first_root=fr.hex(), second_root=sr.hex(), proof=[h.hex() for h in pr]))
                expected.append(T.verify_consistency(m, n, fr, sr, pr))
    for kind, i, n, bigger, small in wrong_size_cases():
        if kind == "inclusion":
            cases.append(dict(kind="inclusion", index=i, size=bigger, leaf=small.leaves[i].hex(), path=[h.hex() for h in small.inclusion_proof(i)], root=small.root().hex()))
        else:
            cases.append(dict(kind="consistency", first=i, second=bigger, first_root=small.root(i).hex(), second_root=small.root().hex(), proof=[h.hex() for h in small.consistency_proof(i)]))
        expected.append(False)
    cp = key.checkpoint(9, tree_of(9).root())
    foreign = dict(cp, origin="someone-elses-log/v1")
    foreign["signature"] = key.private.sign(T.checkpoint_message(foreign["origin"], foreign["size"], foreign["root"], foreign["timestamp"])).hex()
    cases.append(dict(kind="checkpoint", checkpoint=foreign, public_key=key.public_hex))
    expected.append(False)
    for candidate, public in ((cp, key.public_hex), (dict(cp, size=10), key.public_hex), (dict(cp, root="00" * 32), key.public_hex), (dict(cp, timestamp="2030-01-01T00:00:00Z"), key.public_hex), (dict(cp, origin="other/v1"), key.public_hex), (cp, T.LogKey(Ed25519PrivateKey.generate()).public_hex)):
        cases.append(dict(kind="checkpoint", checkpoint=candidate, public_key=public))
        expected.append(T.verify_checkpoint(candidate, public))
    text = '{"body":{"event":"naïve → ✓"},"tag":"x"}'
    cases.append(dict(kind="leaf", data=text))
    expected.append(T.leaf_hash(text.encode()).hex())
    result = subprocess.run(["node", str(ROOT / "tests" / "node_check_transparency.js")], input=json.dumps(dict(cases=cases)), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == expected
    assert expected.count(True) > 300 and expected.count(False) > 300


def test_page_ships_the_panel_and_script_without_inline_code(site):
    page = site.browser().get("/secure").get_data(as_text=True)
    for marker in ("tlog-panel", "tlog-consistency", "tlog-inclusion", "tlog-demo", "/static/transparency.js"):
        assert marker in page
    assert "<script>" not in page and "onclick=" not in page
    assert site.browser().get("/static/transparency.js").status_code == 200

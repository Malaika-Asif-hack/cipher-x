#!/usr/bin/env python3
"""Independent offline verifier for the CIPHER-X transparency log.

This file imports nothing from the ``cipherx`` package on purpose: an auditor can
copy this one file to their own machine, with only Python and ``cryptography``
installed, and check evidence without trusting any of the server's code.

Usage (JSON files are the raw API responses, saved by curl or the browser):

    python verify_transparency.py selftest
    python verify_transparency.py checkpoint  cp.json   --public-key HEX
    python verify_transparency.py inclusion   inc.json  --public-key HEX
    python verify_transparency.py consistency con.json  --public-key HEX --saved saved-cp.json

``--public-key`` is the log key the auditor pinned earlier. ``--saved`` is the
checkpoint the auditor kept earlier (the witness): the proof is checked against that
root, not against the "first_root" the server reports. Exit status 0 means verified.
"""

import argparse
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ORIGIN = "cipherx-audit-log/v1"
CONTEXT = b"CIPHER-X/tlog-checkpoint/v1\n"
EMPTY = hashlib.sha256(b"").digest()


def h(data):
    return hashlib.sha256(data).digest()


def leaf(data):
    return h(b"\x00" + data)


def node(left, right):
    return h(b"\x01" + left + right)


def verify_checkpoint(cp, public_key_hex):
    try:
        root = bytes.fromhex(cp["root"])
        if cp["origin"] != ORIGIN or type(cp["size"]) is not int or cp["size"] < 0:
            return False
        if len(root) != 32 or cp["root"] != root.hex():
            return False
        message = CONTEXT + f"{cp['origin']}\n{cp['size']}\n{cp['root']}\n{cp['timestamp']}\n".encode()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(cp["signature"]), message
        )
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False


def verify_inclusion(index, size, leaf_hash, path, root):
    """RFC 9162 section 2.1.3.2."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf_hash
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first, second, first_root, second_root, proof):
    """RFC 9162 section 2.1.4.2."""
    if not 0 <= first <= second:
        return False
    if first == second:
        return first_root == second_root and not proof
    if first == 0:
        return first_root == EMPTY and not proof
    proof = list(proof)
    if first & (first - 1) == 0:
        proof.insert(0, first_root)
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
            fr, sr = node(c, fr), node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0


# Published Merkle test vectors (certificate-transparency / transparency-dev test data).
VECTOR_INPUTS = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    bytes(range(0x50, 0x58)),
    bytes(range(0x60, 0x70)),
]
VECTOR_ROOTS = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def merkle_root(leaves):
    if not leaves:
        return EMPTY
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def selftest():
    leaves = [leaf(x) for x in VECTOR_INPUTS]
    return [(n, merkle_root(leaves[:n]).hex() == VECTOR_ROOTS[n]) for n in range(9)]


def report(checks):
    for name, ok in checks:
        print(("PASS  " if ok else "FAIL  ") + name)
    verdict = all(ok for _, ok in checks)
    print("VERIFIED" if verdict else "NOT VERIFIED")
    return 0 if verdict else 1


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("kind", choices=["selftest", "checkpoint", "inclusion", "consistency"])
    parser.add_argument("file", nargs="?")
    parser.add_argument("--public-key", help="pinned Ed25519 log public key (hex)")
    parser.add_argument("--saved", help="checkpoint JSON the auditor kept earlier (witness)")
    args = parser.parse_args(argv)

    if args.kind == "selftest":
        return report([(f"published root for a tree of {n} leaves", ok) for n, ok in selftest()])
    if not args.file or not args.public_key:
        parser.error("a JSON file and --public-key are required")
    data = load(args.file)

    if args.kind == "checkpoint":
        return report([("Ed25519 signature on checkpoint", verify_checkpoint(data, args.public_key))])

    cp = data["checkpoint"]
    checks = [("Ed25519 signature on checkpoint", verify_checkpoint(cp, args.public_key))]
    root = bytes.fromhex(cp["root"])
    if args.kind == "inclusion":
        text = data["leaf_input"].encode("utf-8")
        computed = leaf(text)
        body = json.loads(data["leaf_input"])["body"]
        checks += [
            ("leaf hash recomputed from the event text", computed.hex() == data["leaf_hash"]),
            ("event text carries the requested sequence", body["sequence"] == data["sequence"]),
            ("checkpoint size matches proof size", cp["size"] == data["tree_size"]),
            (
                "Merkle inclusion proof",
                verify_inclusion(
                    data["leaf_index"], data["tree_size"], computed,
                    [bytes.fromhex(x) for x in data["path"]], root,
                ),
            ),
        ]
    else:
        if not args.saved:
            parser.error("--saved is required for a consistency proof")
        saved = load(args.saved)
        checks += [
            ("saved checkpoint is signed by the pinned key", verify_checkpoint(saved, args.public_key)),
            ("log is not shorter than the saved checkpoint", cp["size"] >= saved["size"]),
            ("proof was produced for the saved size", data["first_size"] == saved["size"]),
            ("checkpoint size matches proof size", cp["size"] == data["second_size"]),
            (
                "consistency proof against the SAVED root",
                verify_consistency(
                    saved["size"], cp["size"], bytes.fromhex(saved["root"]), root,
                    [bytes.fromhex(x) for x in data["proof"]],
                ),
            ),
        ]
    return report(checks)


if __name__ == "__main__":
    sys.exit(main())

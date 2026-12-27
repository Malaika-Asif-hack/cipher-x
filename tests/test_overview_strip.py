"""The classical Overview strip must describe the project as it is now, and every technology it names must really be in the code.

The strip used to describe the midterm version (cipher modes, SHA-256, "measured"). It now lists the six things CIPHER-X 3.0 is
built from. Each claim is tied to the source file that implements it, so the page cannot keep advertising something that has been
removed or renamed.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def html():
    return (ROOT / "templates" / "index.html").read_text(encoding="utf-8")


@pytest.fixture()
def cells(html):
    start = html.index('<div class="metrics overview-metrics">')
    block = html[start : html.index("</div>\n", html.index("RECEIPT CHECKS", start))]
    found = re.findall(r'<div><span class="metric-label">([^<]+)</span><strong>([^<]+)</strong><small>([^<]+)</small></div>', block)
    return {label: (value, note) for label, value, note in found}


def source(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_strip_has_the_six_current_facts_and_none_of_the_old_midterm_ones(html, cells):
    assert list(cells) == ["ENCRYPTION", "KEY SHARING", "SIGN-IN", "AUDIT TRAIL", "TRANSPARENCY LOG", "RECEIPT CHECKS"]
    assert [v for v, _ in cells.values()] == ["AES-256-GCM", "X25519 + ML-KEM-768", "Passkeys", "HMAC chain", "Merkle + Ed25519", "FraudShield"]
    for old in ("CIPHER MODES", "Single, hybrid &amp; double hybrid", "Single, hybrid & double hybrid", "No fabricated security scores", "<strong>Measured</strong>", "<strong>04</strong>"):
        assert old not in html, old
    assert 'href="/secure"' in html.split('class="metrics overview-metrics"')[0].rsplit("overview-heading", 1)[1], "a link to the secure workspace sits in the heading"


def test_every_claim_in_the_strip_is_backed_by_the_code(cells):
    crypto, passkeys, audit = source("cipherx/modern_crypto.py"), source("cipherx/passkeys.py"), source("cipherx/audit.py")
    transparency, fraud = source("cipherx/transparency.py"), source("cipherx/fraudshield.py")
    # AES-256-GCM with fresh keys, authenticated
    assert "AESGCM" in crypto and "AES256GCM" in crypto and "Fresh" in cells["ENCRYPTION"][1]
    # hybrid classical + post-quantum envelopes
    assert "X25519" in crypto and "MLKEM768" in crypto, "the suite names"
    assert "from pqcrypto.kem import ml_kem_768" in crypto, "a real ML-KEM-768 library, not just the name"
    assert all(f"ml_kem_768.{op}(" in crypto for op in ("keygen", "encaps", "decaps")), "key generation, wrapping and unwrapping all use it"
    # passkeys: WebAuthn / FIDO2, owners need two, lost devices can be revoked
    assert "WebAuthn / FIDO2" in passkeys and "Owners must hold two passkeys" in passkeys and "/api/v3/passkeys/revoke" in passkeys
    assert "WebAuthn / FIDO2" in cells["SIGN-IN"][1] and "owners keep two" in cells["SIGN-IN"][1]
    # chained HMAC records with a separately supplied checkpoint
    assert "HMAC chain" in audit and "checkpoint" in audit.lower()
    # RFC 9162 Merkle tree, Ed25519-signed checkpoints, verified in the browser
    assert "RFC 9162" in transparency and "Merkle" in transparency
    assert "from cryptography.hazmat.primitives.asymmetric.ed25519 import" in transparency, "a real Ed25519 implementation"
    assert "Ed25519PrivateKey.generate()" in transparency and "Ed25519PublicKey.from_public_bytes" in transparency, "it signs and it verifies"
    assert (ROOT / "static" / "transparency.js").exists() and "RFC 9162" in cells["TRANSPARENCY LOG"][1]
    # receipt checks: SHA-256, pHash, OCR, reused transaction ids, warnings
    assert "hashlib.sha256" in fraud and "imagehash.phash" in fraud and "tesseract" in fraud.lower()
    assert "transaction_id" in fraud and "warnings" in fraud
    for word in ("SHA-256", "pHash", "OCR", "transaction IDs", "warnings"):
        assert word in cells["RECEIPT CHECKS"][1], word


def test_strip_styles_reflow_without_border_rules():
    css = (ROOT / "static" / "hero.css").read_text(encoding="utf-8")
    assert re.search(r"\.overview-metrics\{[^}]*gap:1px[^}]*background:var\(--line\)", css), "dividers come from a 1px gap over the line colour"
    assert re.search(r"@media \(max-width:1100px\)\{\.overview-metrics\{grid-template-columns:repeat\(2,1fr\)\}\}", css)
    assert re.search(r"@media \(max-width:650px\)\{[^@]*\.overview-metrics\{grid-template-columns:1fr\}", css)

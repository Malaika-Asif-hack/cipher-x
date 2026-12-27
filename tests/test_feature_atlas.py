"""The feature atlas ("Distinctive features — where to find them") on the classical page.

The panel must list every feature the project has, send each card to a page that exists, and keep every claim tied to the code that
implements it. It must also stay inside the strict CSP (no inline script or style, no event attributes), be decoration-only for
screen readers, and keep motion optional.
"""

import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from app import create_app

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


@pytest.fixture()
def client(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "atlas.sqlite3")}).test_client()


@pytest.fixture()
def html(client):
    return client.get("/").get_data(as_text=True)


@pytest.fixture()
def panel(html):
    start = html.index('<div class="panel fa-panel" id="feature-atlas">')
    return html[start : html.index('<div class="section-heading"><h2>One platform', start)]


class Cards(HTMLParser):
    """Collects each .fa-card link with its attributes, title, text, place and icon."""

    def __init__(self):
        super().__init__()
        self.cards, self.chips, self._card, self._tag, self.ids = [], [], None, None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        classes = (a.get("class") or "").split()
        if tag == "a" and "fa-card" in classes:
            self._card = {"attrs": a, "h3": "", "p": "", "where": "", "svg": None, "badge": ""}
            self.cards.append(self._card)
        elif tag == "button" and "fa-chip" in classes:
            self.chips.append({"attrs": a, "text": ""})
            self._tag = "chip"
        elif self._card is not None:
            if tag == "svg" and "pin" not in classes:
                self._card["svg"] = a
            if tag in ("h3", "p"):
                self._tag = tag
            elif "fa-where" in classes:
                self._tag = "where"
            elif "fa-badge" in classes:
                self._tag = "badge"

    def handle_endtag(self, tag):
        if tag == "a":
            self._card = None
        if tag in ("h3", "p", "span", "button"):
            self._tag = None

    def handle_data(self, data):
        if self._tag == "chip" and self.chips:
            self.chips[-1]["text"] += data
        elif self._card is not None and self._tag in ("h3", "p", "where", "badge"):
            self._card["where" if self._tag == "where" else self._tag] += data


@pytest.fixture()
def parsed(panel):
    parser = Cards()
    parser.feed(panel)
    return parser


def titles(parsed):
    return [c["h3"] for c in parsed.cards]


def test_the_panel_keeps_its_heading_and_replaces_the_plain_cards(html, panel):
    assert "Distinctive features — where to find them" in html and html.count("Distinctive features") == 1
    assert "feature-card" not in panel, "the old plain cards are gone from the panel"
    assert html.index('class="metrics overview-metrics"') < html.index('id="feature-atlas"') < html.index("One platform. Two perspectives.")


def test_there_is_one_card_for_each_feature_in_two_groups(parsed):
    assert len(parsed.cards) == 15 and len(set(titles(parsed))) == 15
    groups = [c["attrs"]["data-fa-group"] for c in parsed.cards]
    assert groups.count("secure") == 9 and groups.count("classic") == 6
    assert groups == ["secure"] * 9 + ["classic"] * 6, "secure-workspace features first, then the classical lab"
    assert titles(parsed)[:9] == [
        "CipherSearch", "Passkey sign-in", "Transparency log", "Security command center", "AES-256-GCM encryption",
        "Hybrid post-quantum keys", "FraudShield", "Tamper-evident audit trail", "Role-based order vault",
    ]
    assert [c["badge"] for c in parsed.cards] == ["NEW"] * 4 + ["CORE"] * 5 + ["LAB"] * 6


def test_the_six_original_features_are_all_still_there_with_their_original_wording(parsed):
    by_title = {c["h3"]: c["p"] for c in parsed.cards}
    assert by_title["Practical checkout"] == "Customer details, delivery choice, wallet receipt requirement and encrypted order storage."
    assert by_title["Administrator recovery & payment review"].startswith("Authenticate orders, decrypt attached photos")
    assert by_title["Frequency analysis & hybrid visualizer"].startswith("Click Encrypt & analyze")
    assert by_title["Guided attacks & four-mode comparison"] == "Try a frequency attack, compare patterns and test limited search budgets."
    assert by_title["Time analysis & benchmark exports"] == "Measure encryption and decryption separately and download CSV results."
    assert by_title["Photo encryption & decryption"] == "Recover the exact original image, verify bytes and measure both operations."


def test_the_chips_state_the_real_counts(parsed):
    chips = {c["attrs"]["data-filter"]: c["text"] for c in parsed.chips}
    assert set(chips) == {"all", "secure", "classic"}
    assert chips["all"].endswith("15") and chips["secure"].endswith("9") and chips["classic"].endswith("6")
    assert [c["attrs"]["aria-pressed"] for c in parsed.chips] == ["true", "false", "false"]


def test_each_card_has_a_title_a_text_a_place_and_a_hidden_drawing(parsed):
    for card in parsed.cards:
        assert card["h3"].strip() and len(card["p"].strip()) > 40 and card["where"].strip(), card["h3"]
        assert card["svg"] is not None and card["svg"].get("aria-hidden") == "true" and card["svg"].get("focusable") == "false", card["h3"]
        assert card["where"].strip().split(" · ")[0].replace("↗", "").strip() in ("Secure workspace", "Classical lab")


def test_every_link_opens_a_page_that_exists(client, parsed):
    classic = set(re.findall(r'<section[^>]*\sid="([a-z0-9-]+)"', read("templates/index.html")))
    secure = set(re.findall(r'<section[^>]*\sid="([a-z0-9-]+)"', read("templates/final.html")))
    assert {"shop", "vault", "engine", "attacks", "benchmarks", "bytes"} <= classic and {"vault", "auth", "audit", "overview", "aes", "keys", "fraud"} <= secure
    assert client.get("/secure").status_code == 200
    for card in parsed.cards:
        attrs, group = card["attrs"], card["attrs"]["data-fa-group"]
        if group == "secure":
            assert attrs["href"].startswith("/secure#") and attrs["href"].split("#")[1] in secure, card["h3"]
            assert "data-go" not in attrs
        else:
            target = attrs["data-go"]
            assert target in classic and attrs["href"] == "#" + target, card["h3"]
    assert {c["attrs"]["data-go"] for c in parsed.cards if "data-go" in c["attrs"]} == {"shop", "vault", "engine", "attacks", "benchmarks", "bytes"}


def test_every_claim_on_a_card_is_backed_by_the_code(parsed):
    text = {c["h3"]: c["p"] for c in parsed.cards}
    crypto, passkeys, audit = read("cipherx/modern_crypto.py"), read("cipherx/passkeys.py"), read("cipherx/audit.py")
    transparency, fraud, search = read("cipherx/transparency.py"), read("cipherx/fraudshield.py"), read("cipherx/cipher_search.py")
    # CipherSearch: HMAC tokens, searched by those fields, decrypted only after the role check
    assert "HMAC" in text["CipherSearch"] and "role check" in text["CipherSearch"]
    assert "hmac.new" in search or "hmac.digest" in search or "HMAC-SHA256" in search
    for field in ("customer_name", "phone", "email", "order_id", "transaction_id"):
        assert field in search, field
    # passkeys: WebAuthn / FIDO2, two for owners, revoke
    assert "WebAuthn / FIDO2" in text["Passkey sign-in"] and "WebAuthn / FIDO2" in passkeys
    assert "Owners must hold two passkeys" in passkeys and "/api/v3/passkeys/revoke" in passkeys
    # transparency log: RFC 9162, Ed25519 checkpoints, verified in the browser
    assert "RFC 9162" in text["Transparency log"] and "RFC 9162" in transparency and "Ed25519PrivateKey" in transparency
    assert (STATIC / "transparency.js").exists()
    # command center: protection score, audit activity, crypto agility, alerts are real panels of the dashboard page
    final = read("templates/final.html")
    for word in ("Protection score", "Audit activity", "Crypto-agility", "Recent security alerts"):
        assert word in final, word
    assert (STATIC / "dashboard.js").exists()
    # AES-256-GCM with fresh keys, tamper detection
    assert "AESGCM" in crypto and "AES256GCM" in crypto and "fresh keys" in text["AES-256-GCM encryption"]
    assert "InvalidTag" in read("cipherx/secure_app.py"), "a failed authentication tag is turned into a refusal, not a silent result"
    # hybrid key envelopes
    assert "X25519" in crypto and "MLKEM768" in crypto and "ml_kem_768" in crypto and "X25519 + ML-KEM-768" in text["Hybrid post-quantum keys"]
    # FraudShield checks
    assert "hashlib.sha256" in fraud and "imagehash.phash" in fraud and "tesseract" in fraud.lower() and "transaction_id" in fraud
    for word in ("SHA-256", "pHash", "OCR", "transaction IDs"):
        assert word in text["FraudShield"], word
    # audit trail: chained HMAC and a checkpoint
    assert "HMAC" in audit and "checkpoint" in audit.lower() and "HMAC-chained" in text["Tamper-evident audit trail"]
    # role-based vault: the four roles
    for role in ("owner", "courier", "accountant", "auditor"):
        assert role in crypto.lower() or role in read("cipherx/secure_app.py").lower(), role
        assert role in text["Role-based order vault"].lower()


def test_the_markup_stays_inside_the_strict_csp(panel, parsed):
    assert not re.findall(r"\sstyle\s*=", panel) and not re.findall(r"\son[a-z]+\s*=", panel)
    assert "<script" not in panel and "<style" not in panel and "javascript:" not in panel
    assert re.findall(r'\sid="([^"]+)"', panel) == ["feature-atlas"], "no ids inside the drawings, so none can clash with the page"
    assert not re.findall(r'(?:src|href)="https?://', panel), "no outside resources"
    assert len(parsed.ids) == len(set(parsed.ids))


def test_the_page_links_the_stylesheet_and_script(html):
    assert html.index("/static/hero.css") < html.index('<link rel="stylesheet" href="/static/feature-atlas.css">')
    assert '<script defer src="/static/feature-atlas.js"></script>' in html
    assert html.index("/static/lab.js") < html.index("/static/feature-atlas.js")
    assert html.count("feature-atlas.css") == 1 and html.count("feature-atlas.js") == 1


def test_assets_are_served_with_the_right_types(client):
    css, js = client.get("/static/feature-atlas.css"), client.get("/static/feature-atlas.js")
    assert css.status_code == js.status_code == 200
    assert css.headers["Content-Type"].startswith("text/css") and "javascript" in js.headers["Content-Type"]
    assert "style-src 'self'" in client.get("/").headers["Content-Security-Policy"]


def test_every_drawing_has_its_own_styles_and_every_animation_has_keyframes():
    css = read("static/feature-atlas.css")
    markup = read("templates/index.html")
    used = re.findall(r'class="fa-icon fa-i-([a-z]+)"', markup)
    assert len(used) == 15 and len(set(used)) == 15, "every card has its own drawing"
    for name in used:
        assert f".fa-i-{name} " in css or f".fa-i-{name}{{" in css, name
    names = set(re.findall(r"@keyframes ([a-z0-9-]+)", css))
    wanted = set(re.findall(r"animation:\s*([a-z0-9-]+)\s", css)) - {"none"}
    assert wanted <= names, wanted - names


def test_motion_is_optional_and_cheap():
    css = read("static/feature-atlas.css")
    assert "@media (prefers-reduced-motion:reduce)" in css
    block = css[css.index("@media (prefers-reduced-motion:reduce)") :]
    for selector in (".fa-panel::before", ".fa-card", ".fa-icon *", ".fa-badge"):
        assert selector in block, selector
    assert "animation:none!important" in block and ".fa-ready .fa-card{opacity:1;transform:none}" in block
    assert ".fa-ready .fa-card:not(.fa-live) .fa-icon *" in css and "animation-play-state:paused" in css, "off-screen drawings rest"
    # only transform, opacity and a few paint-only properties are animated; nothing that changes layout
    animated = set()
    for block in re.findall(r"@keyframes [a-z0-9-]+\{(.*?)\}(?=\n|@)", css):
        animated.update(re.findall(r"[{;]\s*([a-z-]+)\s*:", "{" + block))
    assert animated, "keyframes were found"
    assert animated <= {"transform", "opacity", "stroke-dashoffset", "fill", "stroke", "background-position", "box-shadow", "left", "fill-opacity"}, animated
    assert not animated & {"width", "height", "top", "margin", "padding", "font-size"}


def test_script_only_touches_classes_and_hidden_and_runs_without_the_network():
    js = read("static/feature-atlas.js")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "localStorage", "sessionStorage", "fetch(", "XMLHttpRequest",
                      "document.write", "setAttribute('style'", ".style.", ".cssText", "location."):
        assert forbidden not in js, forbidden
    assert "fa-seen" in js and "fa-live" in js and "fa-pop" in js and "prefers-reduced-motion" in js and "IntersectionObserver" in js
    assert "hidden" in js and "aria-pressed" in js and "textContent" in js


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_script_parses_in_node():
    assert subprocess.run(["node", "--check", str(STATIC / "feature-atlas.js")], capture_output=True, check=False).returncode == 0


def test_existing_hooks_of_the_classical_page_are_untouched(html):
    # the guided story cards below the panel, the strip above it and the hero keep their markup, and data-go still reaches app.js
    assert 'class="hero-scene"' in html and 'class="metrics overview-metrics"' in html
    assert html.count('data-go="shop"') >= 2 and 'data-go="engine"' in html
    assert html.count("One platform. Two perspectives.") == 1 and "An honest security experiment." in html

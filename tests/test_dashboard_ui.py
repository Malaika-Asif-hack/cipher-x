"""Tests for the Security Command Center and the emerald theme (frontend only).

The dashboard may not change behaviour: every id, route and API stays, the strict
CSP stays, and reading the telemetry never writes to the audit chain.
"""

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app import create_app

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "fictional-password-123"
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

# Every id the previous secure template had. The redesign must not remove or rename one.
ORIGINAL_IDS = ['adduser', 'aes', 'aes-result', 'aes-run', 'aes-tamper', 'aes-text', 'audit', 'audit-change', 'audit-demo', 'audit-demo-result', 'audit-summary', 'audit-verify', 'auth', 'breadcrumb', 'card-cvv', 'card-expiry', 'card-fields', 'card-number', 'cardholder', 'cart', 'cart-total', 'checkout', 'checkout-form', 'confirmation', 'customer-address', 'customer-city', 'customer-country', 'customer-email', 'customer-name', 'customer-phone', 'customer-postal_code', 'delivery', 'fraud', 'fraud-metrics', 'fraud-receipts', 'fraud-refresh', 'identity', 'key-refresh', 'key-summary', 'keys', 'login', 'logout', 'migrate', 'migration-result', 'newpass', 'newuser', 'notice', 'orderlist', 'orders', 'output', 'overview', 'passkey-hint', 'passkey-login', 'passkey-panel', 'password', 'payment-method', 'pk-add', 'pk-admin', 'pk-label', 'pk-list', 'pk-password', 'pk-policy', 'pk-state', 'pk-users', 'place-order', 'products', 'provider', 'receipt', 'recovered', 'reports', 'research', 'result-files', 'results-refresh', 'role', 'sender', 'setup', 'store', 'timeline', 'tlog-checkpoint', 'tlog-consistency', 'tlog-demo', 'tlog-demo-panel', 'tlog-demo-result', 'tlog-forget', 'tlog-inclusion', 'tlog-panel', 'tlog-result', 'tlog-save', 'tlog-scenario', 'tlog-seq', 'transaction-id', 'user-management', 'username', 'vault', 'wallet-fields', 'workspace-state']
ORIGINAL_PAGES = ["aes", "audit", "auth", "checkout", "fraud", "keys", "overview", "reports", "research", "store", "vault"]
NEW_IDS = [
    "command-center", "cc-title", "cc-live-text", "cc-refresh", "cc-dot", "cc-gauge-bar", "cc-score", "cc-grade", "cc-next",
    "cc-score-note", "cc-radar", "cc-factors", "kpi-records", "kpi-orders", "kpi-envelopes", "kpi-passkeys", "kpi-denied",
    "kpi-flagged", "cc-spark", "cc-suites", "cc-chain", "cc-chain-badge", "cc-alerts", "cc-logins", "cc-lock", "cc-lock-action",
]
SPEC_COLOURS = [  # Premium Cybersecurity Dashboard specification
    "#030609", "#050b10", "#020508", "#07110f", "#091713", "#0c1b17", "#10251d", "#00ff88", "#00e676", "#69ffb4", "#00a86b",
    "#f1f7f4", "#a2b5ac", "#64766f", "#142820", "rgba(0, 255, 136, 0.15)", "rgba(0, 255, 136, 0.3)", "#ffc857", "#ff4d5a", "#45b8ff",
]


@pytest.fixture()
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "ui.sqlite3")})


def session(app):
    client = app.test_client()
    client.get("/secure")
    with client.session_transaction() as s:
        client.environ_base["HTTP_X_CSRF_TOKEN"] = s["csrf"]
    return client


def post(client, path, data=None):
    return client.post("/api/v3/" + path, json=data or {})


def seeded(app):
    client = session(app)
    assert post(client, "setup", {"password": PASSWORD}).status_code == 200
    for role in ("courier", "accountant", "auditor"):
        assert post(client, "users", {"name": role, "password": PASSWORD, "role": role}).status_code == 200
    customer = {"name": "Ali", "email": "ali@example.com", "phone": "03000000000", "address": "Fictional Street", "city": "Demo", "postal_code": "44000", "country": "Pakistan"}
    order = {"customer": customer, "payment": {"method": "cod"}, "items": [{"id": 1, "qty": 1}]}
    assert post(client, "orders", order).status_code == 200
    return client


def sign_in(client, name):
    post(client, "logout")
    assert post(client, "login", {"name": name, "password": PASSWORD}).status_code == 200


# ----------------------------------------------------------------- structure
def test_the_redesign_keeps_every_existing_id_page_and_route(app):
    html = app.test_client().get("/secure").get_data(as_text=True)
    found = re.findall(r'\bid="([^"]+)"', html)
    assert len(found) == len(set(found)), "duplicate ids"
    assert not [i for i in ORIGINAL_IDS if i not in found]
    assert not [i for i in NEW_IDS if i not in found]
    assert sorted(set(re.findall(r'data-page="([^"]+)"', html))) == ORIGINAL_PAGES
    assert sorted(set(re.findall(r'data-go="([^"]+)"', html))) == ["auth", "checkout", "store", "vault"]
    # the existing application scripts still load, before the dashboard
    order = [html.index(f"/static/{name}.js") for name in ("final", "passkeys", "transparency", "dashboard")]
    assert order == sorted(order)


@pytest.mark.parametrize("template", ["final.html", "index.html"])
def test_templates_have_no_inline_script_style_or_handler_and_no_remote_resource(template):
    html = (ROOT / "templates" / template).read_text(encoding="utf-8")
    assert not re.findall(r"<script(?![^>]*\bsrc=)", html), "inline script"
    assert not re.findall(r"<style\b", html), "inline style element"
    assert not re.findall(r'\sstyle\s*=', html), "inline style attribute"
    assert not re.findall(r'\son[a-z]+\s*=', html), "inline event handler"
    assert not re.findall(r'(?:src|href)=["\']https?://', html), "remote resource"


def test_static_files_make_no_remote_request():
    for name in ("final.css", "classic-theme.css", "dashboard.js"):
        text = (ROOT / "static" / name).read_text(encoding="utf-8")
        assert "@import" not in text
        assert not re.findall(r"url\(\s*[\"']?https?:", text)
        assert not re.findall(r"fetch\(\s*[\"']https?:", text)
    js = (ROOT / "static" / "dashboard.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "document.write" not in js, "text goes in through textContent only"
    assert "eval(" not in js and "new Function" not in js


def test_csp_is_unchanged_and_new_assets_are_served(app):
    client = app.test_client()
    for path in ("/secure", "/"):
        assert client.get(path).headers["Content-Security-Policy"] == CSP
    for path, kind in (("/static/dashboard.js", "javascript"), ("/static/final.css", "css"), ("/static/classic-theme.css", "css"),
                       ("/static/fonts/inter-latin-wght-normal.woff2", "font")):
        response = client.get(path)
        assert response.status_code == 200 and len(response.data) > 1000, path
        assert kind in response.headers["Content-Type"], (path, response.headers["Content-Type"])
    assert client.get("/static/fonts/Inter-OFL-LICENSE.txt").status_code == 200, "font licence ships with the font"


# --------------------------------------------------------------------- theme
def test_theme_tokens_follow_the_specification():
    css = (ROOT / "static" / "final.css").read_text(encoding="utf-8").lower()
    root_block = css[css.index(":root"): css.index("}", css.index(":root"))]
    for colour in SPEC_COLOURS:
        assert colour in root_block, colour
    assert "--r: 12px" in root_block, "card radius within the 10-14px range"
    assert "prefers-reduced-motion: reduce" in css


def test_classic_theme_is_generated_and_up_to_date():
    spec = importlib.util.spec_from_file_location("build_classic_theme", ROOT / "scripts" / "build_classic_theme.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    nodes = module.parse((ROOT / "static" / "style.css").read_text(encoding="utf-8"))
    expected = module.HEADER + module.emit(nodes) + "\n" + module.HAND_TUNED
    assert (ROOT / "static" / "classic-theme.css").read_text(encoding="utf-8") == expected, "run: python scripts/build_classic_theme.py"
    assert "prefers-reduced-motion" in expected
    # the original stylesheet is only layered over, never edited
    assert (ROOT / "static" / "style.css").stat().st_size > 20000
    assert "classic-theme.css" in (ROOT / "templates" / "index.html").read_text(encoding="utf-8")


def test_colour_transform_moves_light_surfaces_dark_and_dark_text_light():
    spec = importlib.util.spec_from_file_location("build_classic_theme", ROOT / "scripts" / "build_classic_theme.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def lightness(hex_colour):
        r, g, b = (int(hex_colour[i : i + 2], 16) / 255 for i in (1, 3, 5))
        return (max(r, g, b) + min(r, g, b)) / 2

    assert lightness(module.move("#ffffff", "bg")) < 0.12
    assert lightness(module.move("#f5f7f8", "bg")) < 0.12
    assert lightness(module.move("#182f3d", "text")) > 0.8, "ink becomes light"
    assert lightness(module.move("#6d7f88", "text")) > 0.6, "muted text stays readable"
    assert lightness(module.move("#dfe7e9", "line")) < 0.2
    assert module.move("#102935", "bg") == module.move("#102935", "bg"), "deterministic"
    assert lightness(module.move("#142d3c", "bg")) < 0.25, "already-dark surfaces stay dark"
    assert module.move("#ffffff88", "bg").endswith("88") or len(module.move("#ffffff88", "bg")) == 9, "alpha is kept"


# ------------------------------------------------------------------ the data
def test_node_cross_check_of_the_dashboard_logic():
    if shutil.which("node") is None:
        pytest.skip("Node.js is not installed")
    result = subprocess.run(["node", str(ROOT / "tests" / "node_check_dashboard.js")], check=False, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "checks passed" in result.stdout


def test_reading_the_telemetry_never_writes_to_the_audit_chain(app):
    client = seeded(app)
    sign_in(client, "owner")
    before = len(client.get("/api/v3/audit").json["records"])
    for _ in range(5):
        for path in ("status", "audit", "transparency/checkpoint", "keys", "passkeys/users", "orders", "fraudshield"):
            assert client.get("/api/v3/" + path).status_code == 200, path
    assert len(client.get("/api/v3/audit").json["records"]) == before, "polling must not grow the audit trail"


def test_the_dashboard_only_asks_for_endpoints_each_role_may_read(app):
    client = seeded(app)
    owner_only = ("keys", "passkeys/users", "orders", "fraudshield")
    shared = ("status", "audit", "transparency/checkpoint")
    sign_in(client, "owner")
    assert all(client.get("/api/v3/" + p).status_code == 200 for p in shared + owner_only)
    sign_in(client, "auditor")
    assert all(client.get("/api/v3/" + p).status_code == 200 for p in shared)
    assert all(client.get("/api/v3/" + p).status_code == 403 for p in owner_only), "auditor sees n/a, not data"
    for role in ("courier", "accountant"):
        sign_in(client, role)
        assert client.get("/api/v3/status").status_code == 200
        assert client.get("/api/v3/audit").status_code == 403 and client.get("/api/v3/transparency/checkpoint").status_code == 403
    post(client, "logout")
    assert client.get("/api/v3/status").json["role"] is None
    assert client.get("/api/v3/audit").status_code in (401, 403)


def test_the_response_fields_the_dashboard_reads_exist(app):
    client = seeded(app)
    sign_in(client, "owner")
    audit = client.get("/api/v3/audit").json
    assert {"records", "verification", "checkpoint", "duration_ms"} <= set(audit)
    assert {"passed"} <= set(audit["verification"]) and {"passed"} <= set(audit["checkpoint"])
    first = audit["records"][0]
    assert {"sequence", "event", "actor", "role", "result", "timestamp"} <= set(first["body"]) and "tag" in first
    keys = client.get("/api/v3/keys").json
    assert {"suites", "x25519_public_bytes", "hybrid_public_bytes", "mlkem_encapsulation_bytes"} <= set(keys)
    assert all(isinstance(v, int) for v in keys["suites"].values())
    assert all({"name", "passkeys", "role"} <= set(u) for u in client.get("/api/v3/passkeys/users").json["users"])
    assert {"flagged", "total"} <= set(client.get("/api/v3/fraudshield").json)
    assert isinstance(client.get("/api/v3/orders").json["orders"], list)
    checkpoint = client.get("/api/v3/transparency/checkpoint").json
    assert {"origin", "size", "root", "timestamp", "signature", "public_key"} <= set(checkpoint)
    status = client.get("/api/v3/status").json
    assert {"configured", "role", "user"} <= set(status)

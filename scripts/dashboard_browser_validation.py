"""Real Chrome check of the Security Command Center and the emerald theme.

It drives the real UI against the real server on a disposable database and checks that
what the dashboard shows is what the API says, that it degrades correctly for each role,
that it reacts to real changes (a key migration, a tampered audit record), that reading
it never writes to the audit trail, that the strict CSP is never violated, that it fits
phones, that reduced-motion users get the final state without animation, and that text
contrast meets WCAG AA on every page.

Usage:   python scripts/dashboard_browser_validation.py
Browser: Playwright's Chromium by default. Set CHROME_PATH to use an installed Chrome.
Output:  PASS/FAIL lines, screenshots/dashboard-*.png, and exit status 1 on any failure.
"""

import json
import logging
import os
import socket
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402

PASSWORD = "fictional-password-123"
WEIGHTS = {"chain": 25, "checkpoint": 15, "signed": 20, "hybrid": 20, "passkeys": 20}

CONTRAST_JS = """
() => {
  const parse = c => { const m = c.match(/rgba?\\(([^)]+)\\)/); if (!m) return null; const p = m[1].split(/[,\\/ ]+/).filter(Boolean).map(Number); return {r:p[0],g:p[1],b:p[2],a:p.length>3?p[3]:1}; };
  const over = (t, b) => ({ r: t.r*t.a + b.r*(1-t.a), g: t.g*t.a + b.g*(1-t.a), b: t.b*t.a + b.b*(1-t.a), a: 1 });
  const lum = c => { const f = v => { v/=255; return v<=0.03928? v/12.92 : Math.pow((v+0.055)/1.055,2.4); }; return 0.2126*f(c.r)+0.7152*f(c.g)+0.0722*f(c.b); };
  const bgOf = el => { const st=[]; for (let n=el; n; n=n.parentElement) { const c = parse(getComputedStyle(n).backgroundColor); if (c && c.a>0) { st.push(c); if (c.a>=1) break; } } let base={r:3,g:6,b:9,a:1}; for (let i=st.length-1;i>=0;i--) base=over(st[i],base); return base; };
  const bad = [];
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let t;
  while ((t = w.nextNode())) {
    if (!t.textContent.trim()) continue;
    const el = t.parentElement;
    if (!el || ['SCRIPT','STYLE','OPTION'].includes(el.tagName)) continue;
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') continue;
    let a = el, hidden = false; while (a) { if (a.hidden) { hidden = true; break; } a = a.parentElement; }
    if (hidden) continue;
    const bg = bgOf(el); const fg = over(parse(cs.color), bg);
    const L1 = lum(fg), L2 = lum(bg); const ratio = (Math.max(L1,L2)+0.05)/(Math.min(L1,L2)+0.05);
    const size = parseFloat(cs.fontSize), bold = parseInt(cs.fontWeight) >= 700;
    const need = (size >= 24 || (size >= 18.66 && bold)) ? 3 : 4.5;
    if (ratio < need) bad.push(el.tagName + '.' + el.className + ' ' + ratio.toFixed(2) + ' "' + t.textContent.trim().slice(0, 30) + '"');
  }
  return bad;
}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def seed(app):
    client = app.test_client()
    client.get("/secure")
    with client.session_transaction() as s:
        client.environ_base["HTTP_X_CSRF_TOKEN"] = s["csrf"]

    def post(path, data=None):
        return client.post("/api/v3/" + path, json=data or {})

    post("setup", {"password": PASSWORD})
    for role in ("courier", "accountant", "auditor"):
        post("users", {"name": role, "password": PASSWORD, "role": role})
    customer = {"name": "Ali", "email": "ali@example.com", "phone": "03000000000", "address": "Fictional Street", "city": "Demo", "postal_code": "44000", "country": "Pakistan"}
    for _ in range(3):
        post("orders", {"customer": customer, "payment": {"method": "cod"}, "items": [{"id": 1, "qty": 1}, {"id": 3, "qty": 1}]})
    post("logout")
    for _ in range(4):  # four denied sign-ins from an anonymous visitor
        post("login", {"name": "courier", "password": "not-the-password-1"})
    post("login", {"name": "courier", "password": PASSWORD})
    post("logout")
    post("login", {"name": "owner", "password": PASSWORD})
    post("logout")


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    port = free_port()
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    results, problems = [], []

    def check(label, ok, detail=""):
        results.append((label, bool(ok)))
        print(("PASS " if ok else "FAIL ") + label + (f"  [{detail}]" if detail and not ok else ""))

    with tempfile.TemporaryDirectory(prefix="cipherx-dashboard-") as name:
        folder = Path(name)
        database = str(folder / "dashboard.sqlite3")
        app = create_app({"DATABASE": database})
        seed(app)
        server = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://localhost:{port}"
        try:
            with sync_playwright() as p:
                chrome = os.environ.get("CHROME_PATH")
                browser = p.chromium.launch(headless=True, **({"executable_path": chrome, "args": ["--no-sandbox"]} if chrome else {}))
                context = browser.new_context(viewport={"width": 1440, "height": 950})
                page = context.new_page()
                page.on("pageerror", lambda e: problems.append("pageerror: " + str(e)))
                page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
                page.on("response", lambda r: problems.append(f"HTTP {r.status} {r.url}") if r.status >= 400 else None)

                def text(selector):
                    return page.inner_text(selector).strip()

                def wait_state(state, timeout=8000):
                    page.wait_for_selector(f'#command-center[data-state="{state}"]', timeout=timeout)

                def api(path):
                    return page.evaluate("async p => (await (await fetch('/api/v3/' + p, {credentials: 'same-origin'})).json())", path)

                def sign_in(user):
                    page.click('[data-page="auth"]')
                    page.fill("#username", user)
                    page.fill("#password", PASSWORD)
                    page.click("#login")
                    page.wait_for_selector("#identity")
                    for _ in range(60):
                        if user in text("#identity"):
                            break
                        page.wait_for_timeout(100)
                    page.click('[data-page="overview"]')

                def sign_out():
                    page.click('[data-page="auth"]')
                    page.click("#logout")
                    page.wait_for_timeout(300)
                    page.click('[data-page="overview"]')

                def settle(ms=2600):
                    page.wait_for_timeout(ms)

                def expected_score(audit, keys, users, signed=True):
                    chain = 100 if audit["verification"]["passed"] else 0
                    cp = 100 if audit["checkpoint"]["passed"] else 0
                    parts = {"chain": chain, "checkpoint": cp}
                    if signed is not None:
                        parts["signed"] = 100 if signed else 0
                    if keys is not None:
                        total = sum(keys["suites"].values())
                        hybrid = sum(v for k, v in keys["suites"].items() if "MLKEM" in k)
                        if total:
                            parts["hybrid"] = round(100 * hybrid / total)
                    if users is not None and users:
                        parts["passkeys"] = round(100 * sum(1 for u in users if u["passkeys"] > 0) / len(users))
                    weight = sum(WEIGHTS[k] for k in parts)
                    return round(sum(WEIGHTS[k] * v for k, v in parts.items()) / weight)

                # ---- 1. signed out
                page.goto(base + "/secure")
                wait_state("locked")
                check("signed out: the command center is locked, with a sign-in button", page.is_visible("#cc-lock") and page.is_visible("#cc-lock-action"))
                check("signed out: no number is shown", text("#cc-score") == "--" and text("#kpi-records") == "\u2014")
                check("signed out: the identity pill still says 'Signed out'", text("#identity") == "Signed out")
                page.screenshot(path=str(shots / "dashboard-1-locked.png"))
                page.click("#cc-lock-action")
                check("the lock button opens the sign-in page", page.is_visible("#login"))

                # ---- 2. owner sees live data that matches the API
                sign_in("owner")
                wait_state("live")
                settle()
                audit, keys = api("audit"), api("keys")
                users = api("passkeys/users")["users"]
                orders = api("orders")["orders"]
                fraud = api("fraudshield")
                numbers = {
                    "records": int(text("#kpi-records").replace(",", "")),
                    "orders": int(text("#kpi-orders").replace(",", "")),
                    "envelopes": int(text("#kpi-envelopes").replace(",", "")),
                    "passkeys": int(text("#kpi-passkeys").replace(",", "")),
                    "denied": int(text("#kpi-denied").replace(",", "")),
                    "flagged": int(text("#kpi-flagged").replace(",", "")),
                }
                want = {
                    "records": len(audit["records"]),
                    "orders": len(orders),
                    "envelopes": sum(keys["suites"].values()),
                    "passkeys": sum(u["passkeys"] for u in users),
                    "denied": sum(1 for r in audit["records"] if r["body"]["result"] == "denied"),
                    "flagged": fraud["flagged"],
                }
                check("owner: every KPI tile equals the API value", numbers == want, f"{numbers} vs {want}")
                before = int(text("#cc-score"))
                check("owner: the score equals the documented formula over the API data", before == expected_score(audit, keys, users), f"{before} vs {expected_score(audit, keys, users)}")
                check("owner: all five checks are read (no 'n/a')", "n/a" not in text("#cc-factors"))
                check("owner: chain badge says verified and the live indicator is on", text("#cc-chain-badge") == "Chain verified" and "Live" in text("#cc-live-text"))
                shown = page.locator("#cc-chain .node").count()
                check("owner: the chain shows real records (newest sequence is the last node)", f"#{audit['records'][-1]['body']['sequence']}" in page.locator("#cc-chain .node").last.inner_text() and shown >= 4)
                check("owner: denied sign-ins appear as alerts, three or more by one actor are critical", page.locator("#cc-alerts .alert.crit").count() >= 1)
                logins = page.locator("#cc-logins tr")
                check("owner: sign-in table lists real events", logins.count() >= 5 and "Password" in text("#cc-logins") and "Denied" in text("#cc-logins"))
                check("owner: the crypto-agility card shows both suites and the key sizes", "Hybrid" in text("#cc-suites") and "1,216 B" in text("#cc-suites"))
                page.screenshot(path=str(shots / "dashboard-2-owner.png"), full_page=True)

                # ---- 3. reading never writes to the audit trail
                count = len(api("audit")["records"])
                for _ in range(3):
                    page.click("#cc-refresh")
                    page.wait_for_timeout(500)
                check("refreshing the dashboard adds no audit record", len(api("audit")["records"]) == count)

                # ---- 4. the dashboard follows real changes: migrate keys
                page.click('[data-page="keys"]')
                page.click("#migrate")
                for _ in range(60):
                    if "Migration verified" in text("#notice"):
                        break
                    page.wait_for_timeout(100)
                page.click('[data-page="overview"]')
                settle(3000)
                keys_after = api("keys")
                after = int(text("#cc-score"))
                check("after Migrate every envelope is hybrid", keys_after["suites"].get("X25519-MLKEM768-HKDF-SHA256-AES256GCM-v1", 0) == sum(keys_after["suites"].values()) > 0)
                check("after Migrate the score rises by the 20-point hybrid weight", after == before + 20, f"{before} -> {after}")
                check("after Migrate the hybrid factor reads 100%", "Hybrid keys100%" in text("#cc-factors").replace("\n", ""))
                check("the 'Open' next-step button jumps to the page that fixes it", page.locator("#cc-next button").count() == 1)
                page.click("#cc-next button")
                check("  ...Role accounts (passkeys) is where the remaining gap is fixed", page.is_visible("#passkey-panel") and page.evaluate("location.hash") == "#auth")
                page.click('[data-page="overview"]')

                # ---- 5. a different role sees only what it may read
                sign_out()
                sign_in("auditor")
                wait_state("live")
                settle()
                check("auditor: dashboard is live", "Live" in text("#cc-live-text"))
                check("auditor: owner-only tiles say '\u2014', not a made-up number", text("#kpi-orders") == "\u2014" and text("#kpi-envelopes") == "\u2014" and text("#kpi-passkeys") == "\u2014")
                check("auditor: the note says how many checks the role can read", "3 of 5" in text("#cc-score-note"))
                check("auditor: key suites card says owner-only", "owner role only" in text("#cc-suites"))
                auditor_audit = api("audit")
                check("auditor: the score is computed from the three visible checks", int(text("#cc-score")) == expected_score(auditor_audit, None, None), text("#cc-score"))
                page.screenshot(path=str(shots / "dashboard-3-auditor.png"))
                sign_out()
                sign_in("courier")
                wait_state("restricted")
                check("courier: telemetry is withheld with an explanation", "Not available for your role" in text("#cc-lock-title") and not page.is_visible("#cc-lock-action"))
                check("courier: no number leaks into the hidden cards", text("#cc-score") == "--")
                sign_out()
                wait_state("locked")
                check("after sign-out the dashboard locks again", page.is_visible("#cc-lock"))

                # ---- 6. reduced motion: final state at once, no animation (before the tamper test: a broken chain blocks new sign-ins)
                quiet = browser.new_context(viewport={"width": 1440, "height": 950}, reduced_motion="reduce")
                q = quiet.new_page()
                q.on("console", lambda m: problems.append("quiet " + m.text) if m.type in ("error", "warning") else None)
                q.goto(base + "/secure")
                q.click('[data-page="auth"]')
                q.fill("#username", "auditor")
                q.fill("#password", PASSWORD)
                q.click("#login")
                q.wait_for_timeout(300)
                q.click('[data-page="overview"]')
                q.wait_for_selector('#command-center[data-state="live"]', timeout=8000)
                q.wait_for_timeout(250)
                check("reduced motion: the number is already final 250 ms after it loads", q.inner_text("#cc-score").strip().isdigit())
                names = q.evaluate("Array.from(document.querySelectorAll('.cc-card, .alert, .chain .node, .live-dot')).map(e => getComputedStyle(e).animationName)")
                check("reduced motion: no element is animating", names and all(n == "none" for n in names), str(set(names)))
                durations = q.evaluate("getComputedStyle(document.getElementById('cc-gauge-bar')).transitionDuration")
                check("reduced motion: the gauge has no transition", durations in ("0s", "0s, 0s"), durations)
                quiet.close()

                # ---- 7. normal motion really animates
                sign_in("owner")
                wait_state("live")
                names = page.evaluate("Array.from(document.querySelectorAll('.live-dot.ok')).map(e => getComputedStyle(e, '::after').animationName)")
                check("normal motion: the live indicator pulses", any(n != "none" for n in names), str(names))
                durations = page.evaluate("getComputedStyle(document.getElementById('cc-gauge-bar')).transitionDuration")
                check("normal motion: the gauge sweeps with a transition", any(d not in ("0s",) for d in durations.split(", ")), durations)

                # ---- 8. a tampered audit record turns the dashboard red
                sign_in("owner")
                wait_state("live")
                settle(1500)
                good = int(text("#cc-score"))
                conn = sqlite3.connect(database)
                with conn:
                    row = conn.execute("SELECT sequence, record FROM modern_audit WHERE sequence = 3").fetchone()
                    record = json.loads(row[1])
                    record["body"]["actor"] = "intruder"
                    conn.execute("UPDATE modern_audit SET record = ? WHERE sequence = 3", (json.dumps(record),))
                conn.close()
                page.click("#cc-refresh")
                settle(2200)
                check("tampering: the grade becomes INTEGRITY FAILURE", text("#cc-grade") == "INTEGRITY FAILURE")
                check("tampering: the chain badge says verification failed", text("#cc-chain-badge") == "Verification failed")
                check("tampering: the first alert is the critical integrity failure", "Audit verification failed" in page.locator("#cc-alerts .alert").first.inner_text() and page.locator("#cc-alerts .alert.crit").count() >= 1)
                check("tampering: the audit-chain factor drops to 0%", "Audit chain0%" in text("#cc-factors").replace("\n", ""))
                check("tampering: the score falls below the healthy value", int(text("#cc-score")) < good, f"{good} -> {text('#cc-score')}")
                page.screenshot(path=str(shots / "dashboard-4-tampered.png"))

                # ---- 9. the other pages keep working under the new theme
                page.click('[data-page="audit"]')
                page.click("#audit-verify")
                page.wait_for_timeout(500)
                check("audit page still reports the tampered chain", "failed" in text("#audit-summary").lower())
                page.click('[data-page="checkout"]')
                check("checkout page still renders its form", page.is_visible("#checkout-form"))

                # ---- 10. responsive layouts
                page.click('[data-page="overview"]')
                settle(1500)
                for width, height, label in ((390, 844, "phone"), (820, 1100, "tablet")):
                    page.set_viewport_size({"width": width, "height": height})
                    page.wait_for_timeout(700)
                    overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                    check(f"{label} ({width}px): no horizontal page scroll", overflow <= 1, f"overflow {overflow}px")
                    cards = page.evaluate("Array.from(document.querySelectorAll('.cc-card')).filter(c => c.getBoundingClientRect().right > window.innerWidth + 1).length")
                    check(f"{label} ({width}px): every card fits the screen", cards == 0, f"{cards} cards overflow")
                    if label == "phone":
                        page.screenshot(path=str(shots / "dashboard-5-phone.png"), full_page=True)
                page.set_viewport_size({"width": 1440, "height": 950})

                # ---- 11. contrast on every secure page and the classical workspace
                low = []
                for target in ("overview", "store", "checkout", "vault", "fraud", "keys", "audit", "aes", "research", "reports", "auth"):
                    page.click(f'[data-page="{target}"]')
                    page.wait_for_timeout(450)
                    low += [f"{target}: {item}" for item in page.evaluate(CONTRAST_JS)]
                check("WCAG AA text contrast on all 11 secure pages", not low, "; ".join(low[:4]))
                page.goto(base + "/")
                page.wait_for_timeout(800)
                low = []
                for target in ("overview", "shop", "vault", "engine", "attacks", "benchmarks", "bytes"):
                    page.click(f'[data-page="{target}"]')
                    page.wait_for_timeout(450)
                    low += [f"{target}: {item}" for item in page.evaluate(CONTRAST_JS)]
                check("WCAG AA text contrast on the 7 classical pages", not low, "; ".join(low[:4]))
                page.screenshot(path=str(shots / "dashboard-6-classic.png"))
                check("the classical workspace uses the dark theme", page.evaluate("getComputedStyle(document.body).backgroundColor") != "rgb(245, 247, 248)")

                # ---- 12. the strict CSP and the console
                check("no console error, warning, page error or HTTP error in the whole run", not problems, "; ".join(problems[:3]))

                browser.close()
        finally:
            server.shutdown()

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

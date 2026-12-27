"""Real Chrome / Chromium check of the CipherSearch panel on a disposable database.

Drives the real UI against the real server: sign in as every role, search encrypted orders
through the page, rotate the search key, index "existing" orders, and confirm the page never
renders stored values as HTML. Strict CSP violations show up as console errors.

Usage:   python scripts/cipher_search_browser_validation.py
Browser: Playwright's Chromium by default. Set CHROME_PATH to use an installed Chrome.
Output:  PASS/FAIL lines, screenshots/cipher-search-*.png, exit status 1 on any failure.
"""

import base64
import io
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from PIL import Image  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402
from dashboard_browser_validation import CONTRAST_JS  # noqa: E402

PASSWORD = "fictional-password-123"
XSS_NAME = "<b>Bold</b> <i>Zed</i>"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def receipt_png():
    stream = io.BytesIO()
    Image.new("RGB", (10, 10), "green").save(stream, format="PNG")
    return base64.b64encode(stream.getvalue()).decode()


def customer(name, phone, email):
    return dict(
        name=name,
        email=email,
        phone=phone,
        address="12 Fictional Street",
        city="Demo City",
        postal_code="44000",
        country="Pakistan",
    )


def main():
    port = free_port()
    base = f"http://localhost:{port}"
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    results, errors = [], []

    def check(label, ok, detail=""):
        results.append((label, bool(ok)))
        print(("PASS " if ok else "FAIL ") + label + (f"  [{detail}]" if detail and not ok else ""))

    with tempfile.TemporaryDirectory(prefix="cipherx-search-") as folder:
        database = Path(folder) / "browser.sqlite3"
        app = create_app({"DATABASE": str(database)})
        server = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as p:
                chrome = os.environ.get("CHROME_PATH")
                browser = p.chromium.launch(
                    headless=True,
                    **({"executable_path": chrome, "args": ["--no-sandbox"]} if chrome else {}),
                )
                context = browser.new_context(viewport={"width": 1380, "height": 1000})
                page = context.new_page()
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on(
                    "console",
                    lambda m: errors.append(m.text)
                    if m.type == "error" and "Failed to load resource" not in m.text
                    else None,
                )

                def text(selector):
                    box = page.locator(selector)
                    return box.inner_text() if box.count() and box.first.is_visible() else ""

                def poll(read, ok, timeout=8.0):
                    end = time.time() + timeout
                    while time.time() < end:
                        value = read()
                        if ok(value):
                            return value
                        time.sleep(0.1)
                    raise TimeoutError("timed out; last value: " + repr(read()))

                def api(path, data=None):
                    return page.evaluate(
                        """async ([path, data]) => {
                            const r = await fetch('/api/v3/' + path, {
                              method: data === null ? 'GET' : 'POST',
                              headers: {'Content-Type': 'application/json',
                                        'X-CSRF-Token': document.querySelector('meta[name=csrf]').content},
                              body: data === null ? undefined : JSON.stringify(data)});
                            return {status: r.status, body: await r.json()};
                        }""",
                        [path, data],
                    )

                def identity_is(part):
                    poll(lambda: text("#identity"), lambda v: part in v)

                def sign_in(name):
                    page.click('[data-page="auth"]')
                    page.wait_for_selector("#identity")
                    if "Signed out".lower() not in text("#identity").lower():
                        page.click("#logout")
                        identity_is("Signed out")
                    page.fill("#username", name)
                    page.fill("#password", PASSWORD)
                    page.click("#login")
                    identity_is(f"{name} / {name}")
                    page.click('[data-page="vault"]')
                    page.wait_for_selector("#cs-panel")
                    poll(lambda: text("#cs-status"), lambda v: "Blind index status".lower() in v.lower())

                def search(field, term):
                    page.select_option("#cs-field", field)
                    page.fill("#cs-term", term)
                    page.click("#cs-search")
                    poll(lambda: text("#cs-results"), lambda v: "index lookup".lower() in v.lower())
                    return text("#cs-results")

                # ---- 1. signed out ------------------------------------------------
                page.goto(f"{base}/secure#vault")
                page.wait_for_selector("#cs-panel")
                check("CipherSearch panel is on the vault page", page.locator("#vault #cs-panel").count() == 1)
                check("signed out: search box and button are disabled", page.is_disabled("#cs-term") and page.is_disabled("#cs-search"))
                check("signed out: the hint asks the user to sign in", "Sign in".lower() in text("#cs-hint").lower())
                check("signed out: no index status is shown", not page.locator("#cs-status").is_visible())

                # ---- 2. owner and team --------------------------------------------
                page.click('[data-page="auth"]')
                page.fill("#password", PASSWORD)
                page.click("#setup")
                identity_is("owner / owner")
                for role in ("courier", "accountant", "auditor"):
                    page.fill("#newuser", role)
                    page.fill("#newpass", PASSWORD)
                    page.select_option("#role", role)
                    page.click("#adduser")
                    poll(lambda: page.input_value("#newpass"), lambda v: v == "")
                    poll(lambda: text("#notice"), lambda v: "Role account created".lower() in v.lower())
                orders = [
                    dict(customer=customer("Ali Raza", "0300-1234567", "ali@example.com"), payment={"method": "cod"}, items=[{"id": 1, "qty": 1}]),
                    dict(customer=customer("Sara Khan", "03005550101", "sara@example.com"), payment={"method": "cod"}, items=[{"id": 3, "qty": 1}]),
                    dict(
                        customer=customer(XSS_NAME, "+92 300 7770202", "zed@example.com"),
                        payment=dict(method="online_wallet", provider="jazzcash", sender_name="Zed", transaction_id="demo-jc-7788"),
                        receipt=dict(filename="receipt.png", data=receipt_png()),
                        items=[{"id": 1, "qty": 2}],
                    ),
                ]
                ids = []
                for body in orders:
                    reply = api("orders", body)
                    check("order stored: " + body["customer"]["name"][:8], reply["status"] == 200, str(reply))
                    ids.append(reply["body"].get("id"))

                # ---- 3. owner searches --------------------------------------------
                sign_in("owner")
                status = text("#cs-status")
                check("owner: status shows the key version and 3 of 3 orders indexed", "v1".lower() in status.lower() and "3 / 3".lower() in status.lower(), status)
                check("owner: the owner-only buttons are shown", page.locator("#cs-admin").is_visible())
                check("owner: rotate is disabled until the confirmation box is ticked", page.is_disabled("#cs-rotate"))
                check("owner: nothing to migrate, so the migrate button is disabled", page.is_disabled("#cs-migrate"))
                found = search("phone", "0300 1234567")
                check("phone search finds exactly one order", "1 match".lower() in found.lower() and found.count("Order ") == 1, found)
                check("the match shows the decrypted customer", "Ali Raza".lower() in found.lower() and "ali@example.com".lower() in found.lower())
                check("the summary says one record was opened out of 3 orders", "1 encrypted record opened out of 3 orders".lower() in found.lower(), found)
                check("other customers are not shown", "Sara Khan".lower() not in found.lower() and "Zed".lower() not in found.lower())
                page.screenshot(path=str(shots / "cipher-search-1-owner-phone.png"), full_page=True)

                found = search("customer_name", "  SARA   khan ")
                check("name search ignores case and extra spaces", "1 match".lower() in found.lower() and "03005550101".lower() in found.lower(), found)
                found = search("phone", "03009999999")
                check("an unknown value shows an empty state and opens no record", "0 matches".lower() in found.lower() and "0 encrypted records opened".lower() in found.lower() and "No order has that exact value".lower() in found.lower(), found)

                found = search("customer_name", XSS_NAME.upper())
                check("a stored value that looks like HTML is found", "1 match".lower() in found.lower(), found)
                check("stored HTML is shown as text, never as markup", page.locator("#cs-results b, #cs-results i").count() == 0 and XSS_NAME in page.inner_text("#cs-results"), found)

                found = search("transaction_id", "DEMO-JC-7788")
                check("owner can search the wallet transaction ID", "1 match".lower() in found.lower() and "Payment record".lower() in found.lower(), found)
                check("the receipt image is not sent with search results", "encrypted receipt image not shown".lower() in found.lower() or "receipt".lower() not in found.lower().lower() or "data".lower() not in found.lower().lower())

                found = search("order_id", ids[0].upper())
                check("order ID search (owner) opens delivery and payment", "Delivery record".lower() in found.lower() and "Payment record".lower() in found.lower() and "2 encrypted records opened".lower() in found.lower(), found)
                found = search("order_id", ids[0][:-1] + ("0" if ids[0][-1] != "0" else "1"))
                check("a wrong order ID finds nothing", "0 matches".lower() in found.lower(), found)
                try:
                    page.select_option("#cs-field", "email")
                    page.fill("#cs-term", "not an e-mail")
                    page.click("#cs-search")
                    poll(lambda: text("#notice"), lambda v: "e-mail".lower() in v.lower().lower())
                    check("an invalid value is rejected with a clear message", True)
                except TimeoutError as error:
                    check("an invalid value is rejected with a clear message", False, str(error))

                # ---- 4. audit trail carries no search terms or tokens --------------
                audit = api("audit")["body"]
                blob = json.dumps(audit["records"])
                events = sorted({r["body"]["event"] for r in audit["records"] if r["body"]["event"].startswith("cipher")})
                check("search events are in the audit trail", "cipher search" in events and any(e.startswith("cipher search opened") for e in events), str(events))
                leaked = [t for t in ("Ali Raza", "0300", "1234567", "sara", "ali@example.com", "DEMO-JC-7788", "Zed") if t.lower() in blob.lower()]
                check("audit records contain no search term or personal value", not leaked, str(leaked))
                tokens = [row[0] for row in sqlite3.connect(database).execute("SELECT token FROM modern_search_index")]
                check("audit records contain no blind-index token", tokens and not [t for t in tokens if t in blob])

                # ---- 5. existing (pre-feature) orders become searchable ------------
                connection = sqlite3.connect(database)
                connection.execute("DELETE FROM modern_search_index")
                connection.execute("DELETE FROM modern_search_docs")
                connection.commit()
                connection.close()
                sign_in("owner")
                check("old orders: the hint says 3 orders are not indexed", "3 orders are not indexed".lower() in text("#cs-hint").lower(), text("#cs-hint"))
                found = search("phone", "03005550101")
                check("old orders are not found before the migration (honest result)", "0 matches".lower() in found.lower(), found)
                check("the migrate button is now enabled", not page.is_disabled("#cs-migrate"))
                page.click("#cs-migrate")
                poll(lambda: text("#notice"), lambda v: "Indexed 3 existing orders".lower() in v.lower())
                poll(lambda: text("#cs-status"), lambda v: "3 / 3".lower() in v.lower())
                found = search("phone", "03005550101")
                check("after the migration the old order is found", "1 match".lower() in found.lower() and "Sara Khan".lower() in found.lower(), found)
                check("migrating again has nothing left to do", page.is_disabled("#cs-migrate"))

                # ---- 6. key rotation ------------------------------------------------
                before = text("#cs-status")
                page.check("#cs-confirm")
                check("rotate becomes enabled after the confirmation", not page.is_disabled("#cs-rotate"))
                page.click("#cs-rotate")
                poll(lambda: text("#notice"), lambda v: "rotated to v2".lower() in v.lower())
                poll(lambda: text("#cs-status"), lambda v: "v2".lower() in v.lower())
                after = text("#cs-status")
                check("rotation shows the new key version and key ID", "v2".lower() in after.lower() and before.split("id ")[1][:12].lower() not in after.lower(), after)
                check("rotation leaves every order indexed", "3 / 3".lower() in after.lower())
                found = search("customer_name", "ali raza")
                check("search keeps working after the rotation", "1 match".lower() in found.lower() and "Ali Raza".lower() in found.lower(), found)
                page.screenshot(path=str(shots / "cipher-search-2-after-rotation.png"), full_page=True)

                # ---- 7. other roles ------------------------------------------------
                sign_in("courier")
                options = page.evaluate("Array.from(document.querySelectorAll('#cs-field option')).map(o => [o.value, o.disabled, o.textContent])")
                disabled = {value for value, off, _ in options if off}
                check("courier: only the wallet transaction field is unavailable", disabled == {"transaction_id"}, str(options))
                check("courier: the owner-only buttons are hidden", not page.locator("#cs-admin").is_visible())
                found = search("phone", "0300 1234567")
                check("courier: finds the order and sees only the delivery record", "Delivery record".lower() in found.lower() and "Payment record".lower() not in found.lower() and "Ali Raza".lower() in found.lower(), found)
                found = search("order_id", ids[0])
                check("courier: an order ID search opens only the delivery record", "Delivery record".lower() in found.lower() and "Payment record".lower() not in found.lower() and "1 encrypted record opened".lower() in found.lower(), found)

                sign_in("accountant")
                options = page.evaluate("Array.from(document.querySelectorAll('#cs-field option')).map(o => [o.value, o.disabled])")
                disabled = {value for value, off in options if off}
                check("accountant: customer fields are unavailable", disabled == {"customer_name", "phone", "email"}, str(options))
                found = search("transaction_id", "demo-jc-7788")
                check("accountant: finds the wallet order and sees only the payment record", "payment record" in found.lower() and "delivery record" not in found.lower() and "zed@example.com" not in found and "7770202" not in found, found)
                reply = api("search", {"field": "phone", "term": "03005550101"})
                check("accountant: the server refuses a customer-field search (403)", reply["status"] == 403, str(reply))

                sign_in("auditor")
                check("auditor: can see the index status", "Blind index status".lower() in text("#cs-status").lower())
                check("auditor: search is disabled", page.is_disabled("#cs-term") and page.is_disabled("#cs-search"))
                check("auditor: the hint explains why", "cannot search".lower() in text("#cs-hint").lower(), text("#cs-hint"))
                reply = api("search", {"field": "order_id", "term": ids[0]})
                check("auditor: the server refuses a search (403)", reply["status"] == 403)

                # ---- 8. sign-out clears decrypted results -------------------------
                sign_in("owner")
                search("phone", "0300 1234567")
                check("results are visible before sign-out", "Ali Raza".lower() in text("#cs-results").lower())
                page.click('[data-page="auth"]')
                page.click("#logout")
                identity_is("Signed out")
                page.click('[data-page="vault"]')
                check("sign-out clears decrypted results from the page", "Ali Raza".lower() not in page.inner_text("#vault").lower())
                check("sign-out disables the search again", page.is_disabled("#cs-term") and page.is_disabled("#cs-search"))

                # ---- 9. layout, contrast, CSP ---------------------------------------
                sign_in("owner")
                search("phone", "0300 1234567")
                low = page.evaluate(CONTRAST_JS)
                check("WCAG AA contrast on the vault page with results shown", not low, "; ".join(low[:4]))
                for width, height, label in ((390, 844, "phone"), (820, 1100, "tablet")):
                    page.set_viewport_size({"width": width, "height": height})
                    page.wait_for_timeout(500)
                    overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                    check(f"{label} ({width}px): no horizontal page scroll", overflow <= 1, f"overflow {overflow}px")
                    wide = page.evaluate("Array.from(document.querySelectorAll('#cs-panel *')).filter(n => n.getBoundingClientRect().right > window.innerWidth + 1).length")
                    check(f"{label} ({width}px): everything in the panel fits", wide == 0, f"{wide} elements overflow")
                    if label == "phone":
                        page.screenshot(path=str(shots / "cipher-search-3-phone.png"), full_page=True)
                page.set_viewport_size({"width": 1380, "height": 1000})
                inline = page.evaluate("Array.from(document.querySelectorAll('#cs-panel [style]')).filter(n => n.getAttribute('style').trim() !== '').map(n => n.tagName + '#' + n.id + '.' + n.className + ' ' + n.getAttribute('style'))")
                check("no inline style attributes in the panel (strict CSP)", not inline, str(inline))
                check("no console errors or CSP violations", not errors, "; ".join(errors[:3]))
                browser.close()
        finally:
            server.shutdown()

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

"""Real Chrome / Chromium check of passkey (WebAuthn) sign-in on a disposable database.

Chrome's DevTools protocol provides a *virtual authenticator*: a software security key
that behaves like Windows Hello, a phone or a YubiKey (CTAP2, resident keys, PIN/biometric
verification). The real UI and the real server run unchanged; only the hardware is virtual.

Usage:   python scripts/passkey_browser_validation.py
Browser: Playwright's Chromium by default. Set CHROME_PATH to use an installed Chrome.
Output:  PASS/FAIL lines, screenshots/passkeys-*.png, and exit status 1 on any failure.
"""

import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402

PASSWORD = "fictional-password-123"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    port = free_port()
    origin = f"http://localhost:{port}"
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    results, errors = [], []

    def check(label, ok, detail=""):
        results.append((label, bool(ok)))
        print(("PASS " if ok else "FAIL ") + label + (f"  [{detail}]" if detail and not ok else ""))

    with tempfile.TemporaryDirectory(prefix="cipherx-passkeys-") as folder:
        app = create_app(
            {
                "DATABASE": str(Path(folder) / "browser.sqlite3"),
                "PASSKEY_RP_ID": "localhost",
                "PASSKEY_ORIGINS": [origin],
            }
        )
        server = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as p:
                chrome = os.environ.get("CHROME_PATH")
                browser = p.chromium.launch(
                    headless=True,
                    **({"executable_path": chrome, "args": ["--no-sandbox"]} if chrome else {}),
                )
                context = browser.new_context(viewport={"width": 1380, "height": 900})
                page = context.new_page()
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on(
                    "console",
                    lambda m: errors.append(m.text)
                    if m.type == "error" and "Failed to load resource" not in m.text
                    else None,
                )
                cdp = context.new_cdp_session(page)
                cdp.send("WebAuthn.enable")

                def new_authenticator():
                    return cdp.send(
                        "WebAuthn.addVirtualAuthenticator",
                        {
                            "options": {
                                "protocol": "ctap2",
                                "transport": "internal",
                                "hasResidentKey": True,
                                "hasUserVerification": True,
                                "isUserVerified": True,
                                "automaticPresenceSimulation": True,
                            }
                        },
                    )["authenticatorId"]

                device_one = new_authenticator()

                def text(selector):
                    box = page.locator(selector)
                    return box.inner_text() if box.is_visible() else ""

                def poll(read, ok, timeout=8.0):
                    end = time.time() + timeout
                    while time.time() < end:
                        value = read()
                        if ok(value):
                            return value
                        time.sleep(0.1)
                    raise TimeoutError("timed out; last value: " + repr(read()))

                def identity_is(part):
                    poll(lambda: text("#identity"), lambda v: part in v)

                def notice_has(part):
                    poll(lambda: text("#notice"), lambda v: part in v)

                def open_auth(host="localhost"):
                    page.goto(f"http://{host}:{port}/secure#auth")
                    page.wait_for_selector("#identity")

                def password_login(name):
                    page.fill("#username", name)
                    page.fill("#password", PASSWORD)
                    page.click("#login")

                open_auth()
                check("passkey button is shown on the sign-in page", page.locator("#passkey-login").is_visible())
                check("passkey panel is hidden while signed out", not page.locator("#passkey-panel").is_visible())

                page.fill("#password", PASSWORD)
                page.click("#setup")
                identity_is("owner / owner")
                page.fill("#newuser", "courier")
                page.fill("#newpass", PASSWORD)
                page.select_option("#role", "courier")
                page.click("#adduser")
                notice_has("Role account created")
                check("owner sees the team table with both accounts", page.locator("#pk-users tr").count() == 2)

                page.click("#logout")
                identity_is("Signed out")
                password_login("courier")
                identity_is("courier / courier")
                check("a courier does not see the owner-only team table", not page.locator("#pk-admin").is_visible())
                page.fill("#pk-password", PASSWORD)
                page.fill("#pk-label", "Courier phone")
                page.click("#pk-add")
                notice_has("Passkey added")
                check("the new passkey is listed", text("#pk-list li strong").startswith("Courier phone"))
                stored = cdp.send("WebAuthn.getCredentials", {"authenticatorId": device_one})["credentials"]
                check("the device holds exactly one resident credential", len(stored) == 1)
                page.screenshot(path=str(shots / "passkeys-1-register.png"))

                page.click("#logout")
                identity_is("Signed out")
                check("passkey panel disappears after sign-out", not page.locator("#passkey-panel").is_visible())
                page.fill("#username", "")
                page.click("#passkey-login")
                identity_is("courier / courier")
                check("sign-in works with no username and no password", True)

                page.fill("#pk-password", PASSWORD)
                page.click("#pk-policy")
                notice_has("Passkey-only sign-in is on")
                page.click("#logout")
                identity_is("Signed out")
                password_login("courier")
                notice_has("requires a passkey")
                check("the correct password alone is refused for a passkey-only account", text("#identity") == "Signed out")
                page.click("#passkey-login")
                identity_is("courier / courier")
                check("the passkey still signs in", True)
                page.click("#logout")
                identity_is("Signed out")

                page.goto(f"http://127.0.0.1:{port}/secure#auth")
                page.wait_for_selector("#identity")
                page.click("#passkey-login")
                message = poll(lambda: text("#notice"), lambda v: len(v) > 0)
                check(
                    "the browser itself refuses the passkey on a different site name (127.0.0.1)",
                    "localhost" in message and text("#identity") == "Signed out",
                    message,
                )
                open_auth()

                password_login("owner")
                identity_is("owner / owner")
                page.fill("#pk-password", PASSWORD)
                page.fill("#pk-label", "Owner laptop")
                page.click("#pk-add")
                notice_has("Passkey added")
                page.fill("#pk-password", PASSWORD)
                page.click("#pk-policy")
                notice_has("at least 2")
                check("an owner cannot switch to passkey-only with a single passkey", True)
                cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": device_one})
                new_authenticator()  # a second device: a spare key
                page.fill("#pk-password", PASSWORD)
                page.fill("#pk-label", "Owner security key")
                page.click("#pk-add")
                notice_has("Passkey added")
                check("the owner now holds two passkeys", page.locator("#pk-list li strong").count() == 2)
                page.fill("#pk-password", PASSWORD)
                page.click("#pk-policy")
                notice_has("Passkey-only sign-in is on")
                page.screenshot(path=str(shots / "passkeys-2-owner-team.png"), full_page=True)

                row = page.locator("#pk-users tr", has_text="courier")
                check("team table shows the courier as passkey-only", "yes" in row.inner_text())
                page.fill("#pk-password", PASSWORD)
                row.get_by_role("button", name="Revoke all").click()
                notice_has("Removed 1 passkey")
                page.click("#logout")
                identity_is("Signed out")
                password_login("courier")
                identity_is("courier / courier")
                check("after the owner revokes a lost phone, the courier can sign in by password again", True)
                page.click("#logout")
                identity_is("Signed out")

                open_auth()
                page.screenshot(path=str(shots / "passkeys-3-signin.png"))
                check("no JavaScript errors or CSP violations", not errors, "; ".join(errors[:3]))
                browser.close()
        finally:
            server.shutdown()

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} real-browser passkey checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

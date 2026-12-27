"""Real Chrome check of the transparency log on a disposable database.

The auditor's browser verifies everything itself (WebCrypto Ed25519 + SHA-256). This
script drives the real UI against the real server, then plays a host-level attacker:
it edits the database, re-signs the whole HMAC audit chain with the server's own key
and replaces the preserved checkpoint file. The server's HMAC audit still says "passed";
the auditor's saved checkpoint is what exposes the rewrite. It also makes the "server"
lie in transit (a modified response) to show the browser verifier rejecting it.

Usage:   python scripts/transparency_browser_validation.py
Browser: Playwright's Chromium by default. Set CHROME_PATH to use an installed Chrome.
Output:  PASS/FAIL lines, screenshots/transparency-*.png, and exit status 1 on any failure.
"""

import base64
import json
import logging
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
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402
from cipherx import audit  # noqa: E402

PASSWORD = "fictional-password-123"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def host_compromise(folder, database, keep, mutate=None):
    """A host-level attacker with every secret rewrites the audit trail consistently."""
    key = base64.b64decode(json.loads((folder / "modern-host-keys.json").read_text())["audit"])
    conn = sqlite3.connect(database)
    try:
        with conn:
            records = [json.loads(r[0]) for r in conn.execute("SELECT record FROM modern_audit ORDER BY sequence")][:keep]
            if mutate:
                mutate(records)
            rebuilt = []
            for r in records:
                body = dict(r["body"], sequence=len(rebuilt) + 1, previous=rebuilt[-1]["tag"] if rebuilt else "0" * 64)
                rebuilt.append(dict(body=body, tag=audit.sign(key, body)))
            conn.execute("DELETE FROM modern_audit")
            conn.execute("DELETE FROM modern_checkpoints")
            for i, r in enumerate(rebuilt, 1):
                conn.execute("INSERT INTO modern_audit VALUES(?,?)", (i, json.dumps(r)))
                conn.execute("INSERT INTO modern_checkpoints VALUES(?,?)", (i, json.dumps(audit.checkpoint(rebuilt[:i], key))))
    finally:
        conn.close()
    (folder / "checkpoints" / "audit-head.json").write_text(json.dumps(audit.checkpoint(rebuilt, key)))
    return len(rebuilt)


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    port = free_port()
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    results, errors = [], []

    def check(label, ok, detail=""):
        results.append((label, bool(ok)))
        print(("PASS " if ok else "FAIL ") + label + (f"  [{detail}]" if detail and not ok else ""))

    with tempfile.TemporaryDirectory(prefix="cipherx-tlog-") as name:
        folder = Path(name)
        database = str(folder / "browser.sqlite3")
        app = create_app({"DATABASE": database})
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
                    return box.inner_text() if box.is_visible() else ""

                def poll(read, ok, timeout=10.0):
                    end = time.time() + timeout
                    while time.time() < end:
                        value = read()
                        if ok(value):
                            return value
                        time.sleep(0.1)
                    raise TimeoutError("timed out; last value: " + repr(read()))

                def press(button, expect, box="#tlog-result"):
                    page.locator("#tlog-result").evaluate("n => n.replaceChildren()")
                    page.click(button)
                    return poll(lambda: text(box), lambda v: expect in v)

                def add_user(name, role="courier"):
                    page.click('[data-page="auth"]')
                    page.fill("#newuser", name)
                    page.fill("#newpass", PASSWORD)
                    page.select_option("#role", role)
                    page.click("#adduser")
                    poll(lambda: text("#notice"), lambda v: "Role account created" in v)
                    page.click('[data-page="audit"]')

                page.goto(f"http://localhost:{port}/secure#auth")
                page.wait_for_selector("#identity")
                page.fill("#password", PASSWORD)
                page.click("#setup")
                poll(lambda: text("#identity"), lambda v: "owner / owner" in v)
                add_user("auditor", "auditor")
                add_user("courier")

                page.click('[data-page="audit"]')
                check("transparency panel is on the audit page", page.locator("#tlog-panel").is_visible())

                out = press("#tlog-checkpoint", "authentic")
                check("browser verifies the Ed25519 checkpoint signature", "✓ Ed25519 signature valid" in out)
                check("first use is flagged as not yet pinned", "not pinned yet" in out)

                out = press("#tlog-consistency", "Save a checkpoint first")
                check("consistency check refuses to run with no witness", "Save a checkpoint first" in out)

                out = press("#tlog-save", "Saved in this browser")
                check("witness checkpoint is saved with the key pinned", "public key pinned" in out)
                saved_size = int(out.split("Saved size ")[1].split(",")[0])

                add_user("later1")
                add_user("later2")
                out = press("#tlog-consistency", "Append-only")
                check(
                    "honest growth: proof against the saved root verifies",
                    "all %d entries you saw are still there" % saved_size in out and "✗" not in out,
                    out,
                )

                page.reload()
                page.wait_for_selector("#identity")
                page.click('[data-page="audit"]')
                out = press("#tlog-consistency", "Append-only")
                check("the witness survives a page reload", "Append-only" in out)

                page.fill("#tlog-seq", "2")
                out = press("#tlog-inclusion", "exact event")
                check(
                    "one event is proven to be in the signed log (5 checks pass)",
                    out.count("✓") >= 5 and "✗" not in out and "user created" in out,
                    out,
                )
                page.screenshot(path=str(shots / "transparency-1-verified.png"))

                out = press("#tlog-save", "Saved in this browser")
                check("saving a newer checkpoint first proves it extends the old one", "extends the saved one" in out and "✗" not in out)

                # ---- a lying server: the response is altered in transit
                def lie(route):
                    response = route.fetch()
                    body = response.json()
                    body["size"] = body["size"] + 1
                    route.fulfill(response=response, body=json.dumps(body))

                page.route("**/api/v3/transparency/checkpoint", lie)
                out = press("#tlog-consistency", "bad signature")
                check("a checkpoint altered in transit is rejected by the browser", "✗" in out and "bad signature" in out)
                page.unroute("**/api/v3/transparency/checkpoint")

                def lie_event(route):
                    response = route.fetch()
                    body = response.json()
                    body["leaf_input"] = body["leaf_input"].replace("user created", "user deleted")
                    route.fulfill(response=response, body=json.dumps(body))

                page.route("**/api/v3/transparency/inclusion/*", lie_event)
                out = press("#tlog-inclusion", "Verification failed")
                check("an event whose text was altered in transit is rejected", "✗ Leaf hash recomputed here" in out)
                page.unroute("**/api/v3/transparency/inclusion/*")

                # ---- host compromise: edit history, re-sign everything with the real key
                size_now = int(poll(lambda: text("#tlog-result"), lambda v: True) and sqlite3.connect(database).execute("SELECT COUNT(*) FROM modern_audit").fetchone()[0])

                def edit(records):
                    records[1]["body"]["result"] = "denied (edited by attacker)"

                host_compromise(folder, database, keep=size_now, mutate=edit)
                page.click("#audit-verify")
                summary = poll(lambda: text("#audit-summary"), lambda v: "Audit verification" in v)
                check("the server's own HMAC audit is fooled and says PASSED", "Audit verification passed" in summary, summary)
                out = press("#tlog-consistency", "HISTORY REWRITTEN")
                check("the saved checkpoint exposes the rewrite", "✗ Consistency proof against YOUR saved root" in out)
                check("the new checkpoint is validly signed, so only the witness catches it", "✓ Current checkpoint signed by the pinned key" in out)
                page.screenshot(path=str(shots / "transparency-2-rewrite-detected.png"))
                out = press("#tlog-save", "Refused")
                check("the browser refuses to replace the witness with a rewritten log", "Refused" in out and "NOT replaced" in out)
                out = press("#tlog-consistency", "HISTORY REWRITTEN")
                check("the original witness is still there afterwards", "HISTORY REWRITTEN" in out)

                # ---- rollback: recent events deleted
                press("#tlog-forget", "Nothing is pinned")
                out = press("#tlog-save", "Saved in this browser")
                before = int(out.split("Saved size ")[1].split(",")[0])
                host_compromise(folder, database, keep=before - 2)
                out = press("#tlog-consistency", "ROLLBACK DETECTED")
                check("deleting recent events is detected as a rollback", "✗ Log is not shorter" in out, out)

                # ---- isolated demonstration
                page.select_option("#tlog-scenario", "rewrite")
                page.click("#tlog-demo")
                demo = poll(lambda: text("#tlog-demo-result"), lambda v: "Rewriting detected" in v)
                check(
                    "isolated demo: HMAC passes, signature passes, append-only fails",
                    demo.count("✓") == 2 and demo.count("✗") == 1,
                    demo,
                )
                page.screenshot(path=str(shots / "transparency-3-demo.png"))
                page.select_option("#tlog-scenario", "honest")
                page.click("#tlog-demo")
                demo = poll(lambda: text("#tlog-demo-result"), lambda v: "No tampering" in v)
                check("isolated demo: honest appends pass all three checks", demo.count("✓") == 3 and "✗" not in demo)

                check("no console or page errors with the strict CSP on", not errors, "; ".join(errors[:3]))
                browser.close()
        finally:
            server.shutdown()

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

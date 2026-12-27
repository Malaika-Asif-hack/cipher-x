"""Real headless Chromium E2E checks and screenshots on a disposable database."""

import json
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import threading
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright, expect
from app import create_app

ROOT = Path(__file__).resolve().parents[1]


def main():
    start = perf_counter()
    checks = []
    errors = []
    screenshots = []
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cipherx-browser-") as folder:
        database = Path(folder) / "browser.sqlite3"
        app = create_app({"DATABASE": str(database), "TESTING": True})
        server = make_server("127.0.0.1", 0, app, threaded=False)
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(
                    viewport={"width": 1440, "height": 1050}, device_scale_factor=1
                )
                page = context.new_page()
                page.on("pageerror", lambda err: errors.append(str(err)))

                def shot(name, selector=None):
                    target = page.locator(selector) if selector else page
                    target.screenshot(
                        path=str(shots / (name + ".png")), animations="disabled"
                    )
                    screenshots.append(name + ".png")

                def nav(name):
                    page.locator(f'nav [data-page="{name}"]').click()
                    expect(page.locator("#" + name)).to_be_visible()

                def wait_notice(text):
                    expect(page.locator("#notice")).to_contain_text(text)

                def payloads():
                    connection = sqlite3.connect(database)
                    try:
                        return {
                            order_id: [
                                {
                                    key: record[key]
                                    for key in ("aad", "nonce", "ciphertext")
                                }
                                for record in (
                                    json.loads(delivery),
                                    json.loads(payment),
                                )
                            ]
                            for order_id, delivery, payment in connection.execute(
                                "SELECT id, delivery, payment FROM modern_orders"
                            )
                        }
                    finally:
                        connection.close()

                page.goto(origin + "/secure")
                expect(page.locator("#workspace-state")).to_contain_text("First run")
                shot("01-overview")
                checks.append("overview loaded without script errors")
                password = secrets.token_urlsafe(20)
                nav("auth")
                page.fill("#password", password)
                page.click("#setup")
                wait_notice("Owner initialized")
                for role in ("courier", "accountant", "auditor"):
                    page.fill("#newuser", role)
                    page.fill("#newpass", password)
                    page.select_option("#role", role)
                    page.click("#adduser")
                    wait_notice("Role account created")
                    expect(page.locator("#newpass")).to_have_value("")
                checks.append("owner setup and three role accounts created through UI")

                def place(variant, provider="jazzcash"):
                    nav("store")
                    page.locator("#products article").nth(0).get_by_role(
                        "button"
                    ).click()
                    page.locator("#products article").nth(2).get_by_role(
                        "button"
                    ).click()
                    nav("checkout")
                    expect(page.locator("#cart-total")).to_have_text("Rs. 7,700")
                    page.select_option("#payment-method", "online_wallet")
                    page.select_option("#provider", provider)
                    page.set_input_files(
                        "#receipt",
                        str(
                            ROOT
                            / "datasets/receipts"
                            / (
                                "source-00-"
                                + variant
                                + (".jpg" if variant == "compressed" else ".png")
                            )
                        ),
                    )
                    if variant == "independent":
                        shot("03-checkout-wallet")
                        shot("27-ali-cart", "#checkout .columns > div.panel")
                    with page.expect_response(
                        lambda response: (
                            response.url.endswith("/api/v3/orders")
                            and response.request.method == "POST"
                        )
                    ) as submitted:
                        page.click("#place-order")
                    result = submitted.value.json()
                    assert submitted.value.ok and result["total"] == 7700
                    assert result["algorithm"] == "AES-256-GCM-v1"
                    wait_notice("Encrypted order saved")
                    expect(page.locator("#confirmation")).to_contain_text(
                        "Secure order created"
                    )

                nav("store")
                shot("02-storefront")
                place("independent")
                shot("04-encrypted-order-confirmation", "#confirmation")
                place("exact")
                place("resized", "easypaisa")
                place("modified_amount", "easypaisa")
                checks.append(
                    "four wallet orders created including exact, resized, changed-amount receipts"
                )
                nav("fraud")
                page.click("#fraud-refresh")
                expect(page.locator("#fraud-receipts")).to_contain_text(
                    "Exact duplicate detected"
                )
                expect(page.locator("#fraud-receipts")).to_contain_text(
                    "Visually similar receipt detected"
                )
                expect(page.locator("#fraud-receipts")).to_contain_text(
                    "Payment amount mismatch"
                )
                expect(page.locator("#fraud-receipts")).to_contain_text(
                    "Transaction ID previously used"
                )
                shot("05-fraudshield-dashboard")
                shot("06-exact-duplicate", "#fraud-receipts article:nth-child(2)")
                shot("07-visual-similarity", "#fraud-receipts article:nth-child(3)")
                shot(
                    "08-amount-and-transaction-warnings",
                    "#fraud-receipts article:nth-child(4)",
                )
                checks.append(
                    "all four warning categories displayed from actual OCR and matching"
                )
                nav("vault")
                page.click("#orders")
                expect(page.locator("#orderlist article")).to_have_count(4)
                page.locator("#orderlist article").first.get_by_role(
                    "button", name="Open delivery", exact=True
                ).click()
                expect(page.locator("#recovered")).to_contain_text("Ali")
                shot("09-owner-dashboard")
                shot("28-owner-order-controls", "#orderlist article:first-child")
                page.locator("#orderlist article").first.get_by_role(
                    "button", name="Open payment", exact=True
                ).click()
                expect(page.locator("#recovered img")).to_be_visible()
                expect(page.locator("#recovered img")).to_have_js_property(
                    "complete", True
                )
                assert page.locator("#recovered img").evaluate(
                    "(image) => image.naturalWidth > 0"
                )
                expect(page.locator("#recovered")).to_contain_text("7700")
                shot("36-recovered-payment-receipt", "#recovered img")
                page.locator("#recovered input[type=checkbox]").check()
                page.get_by_role("button", name="Approve payment", exact=True).click()
                wait_notice("Manual review saved")
                shot("10-payment-review", "#recovered")
                nav("keys")
                page.click("#key-refresh")
                expect(page.locator("#key-summary")).to_contain_text(
                    '"X25519-HKDF-SHA256-AES256GCM-v1": 24'
                )
                shot("29-envelope-inventory-before", "#key-summary")
                shot("11-key-inventory")
                before = payloads()
                assert len(before) == 4
                page.click("#migrate")
                expect(page.locator("#migration-result")).to_contain_text(
                    '"verified": true'
                )
                expect(page.locator("#migration-result")).to_contain_text(
                    '"envelopes": 24'
                )
                expect(page.locator("#migration-result")).to_contain_text(
                    '"payload_unchanged": true'
                )
                assert payloads() == before
                shot("30-envelope-migration-result", "#migration-result")
                shot("12-key-migration")
                page.click("#key-refresh")
                expect(page.locator("#key-summary")).to_contain_text(
                    '"X25519-MLKEM768-HKDF-SHA256-AES256GCM-v1": 24'
                )
                shot("31-envelope-inventory-after", "#key-summary")
                checks.append(
                    "owner recovery, manual approval, 24 receipt-inclusive envelopes migrated and all four delivery/payment ciphertexts verified unchanged in SQLite"
                )
                nav("audit")
                page.click("#audit-verify")
                expect(page.locator("#audit-summary")).to_contain_text(
                    "Audit verification passed"
                )
                expect(page.locator("#audit-summary")).to_contain_text(
                    "independent checkpoint verified"
                )
                expect(page.locator("#timeline")).to_contain_text("key migration")
                expect(page.locator("#timeline")).to_contain_text(
                    "order status approved"
                )
                shot("32-audit-verified-checkpoint", "#audit-summary")
                shot("13-audit-timeline")
                page.click("#audit-demo")
                expect(page.locator("#audit-demo-result")).to_contain_text(
                    '"passed": false'
                )
                shot("14-audit-tamper", "#audit .panel:last-child")
                nav("aes")
                page.click("#aes-run")
                expect(page.locator("#aes-result")).to_contain_text(
                    '"tamper_rejected": false'
                )
                expect(page.locator("#aes-result")).to_contain_text(
                    '"recovered": "Fictional order: Ali, PKR 7700"'
                )
                shot("33-aes-recovery-detail", "#aes-result")
                shot("15-aes-authenticated")
                page.select_option("#aes-tamper", "tag")
                page.click("#aes-run")
                expect(page.locator("#aes-result")).to_contain_text(
                    '"tamper_rejected": true'
                )
                shot("34-aes-tag-rejection", "#notice")
                shot("16-aes-tamper-rejected")
                checks.append(
                    "isolated AES authentication and audit tamper demonstrations executed"
                )
                oid = page.evaluate(
                    "async()=>{const r=await fetch('/api/v3/orders');return (await r.json()).orders[0].id}"
                )
                for role, compartment in [
                    ("courier", "delivery"),
                    ("accountant", "payment"),
                    ("auditor", None),
                ]:
                    nav("auth")
                    page.click("#logout")
                    expect(page.locator("#identity")).to_have_text("Signed out")
                    page.fill("#username", role)
                    page.fill("#password", password)
                    page.click("#login")
                    wait_notice("Signed in")
                    expect(page.locator("#identity")).to_contain_text(role)
                    if compartment:
                        nav("vault")
                        page.click("#orders")
                        page.locator("#orderlist article").first.get_by_role(
                            "button", name="Open " + compartment, exact=True
                        ).click()
                        expect(page.locator("#recovered")).to_be_visible()
                        if role == "courier":
                            expect(page.locator("#recovered")).to_contain_text(
                                "Fictional Street"
                            )
                            expect(
                                page.locator("#orderlist").get_by_role(
                                    "button", name="Open payment", exact=True
                                )
                            ).to_have_count(0)
                        else:
                            expect(page.locator("#recovered img")).to_be_visible()
                            expect(
                                page.locator("#orderlist").get_by_role(
                                    "button", name="Open delivery", exact=True
                                )
                            ).to_have_count(0)
                        shot(
                            "35-" + role + "-order-controls",
                            "#orderlist article:first-child",
                        )
                        shot("17-" + role + "-dashboard")
                    denied = page.evaluate(
                        """async ({oid,compartment})=>{const r=await fetch('/api/v3/orders/'+oid+'/'+compartment,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name=csrf]').content},body:'{}'});return {status:r.status,body:await r.json()}}""",
                        dict(
                            oid=oid,
                            compartment="payment" if role == "courier" else "delivery",
                        ),
                    )
                    assert denied["status"] == 403
                    checks.append(
                        role + " unauthorized compartment request rejected (403)"
                    )
                    if role == "courier":
                        page.click("#boundary")
                        wait_notice("Compartment access denied")
                        shot("18-unauthorized-access-rejected", "#notice")
                    if role == "auditor":
                        nav("audit")
                        page.click("#audit-verify")
                        expect(page.locator("#audit-summary")).to_contain_text("passed")
                        shot("19-auditor-dashboard")
                # Inspect responsive layouts on the actual application; no horizontal overflow.
                page.set_viewport_size({"width": 390, "height": 844})
                nav("overview")
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                shot("20-mobile-overview")
                nav("store")
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                shot("21-mobile-storefront")
                checks.append(
                    "390px mobile overview and storefront have no horizontal overflow"
                )
                page.set_viewport_size({"width": 1440, "height": 1050})
                page.goto(origin + "/#engine")
                expect(page.locator("#engine")).to_be_visible()
                shot("22-classical-studio")
                page.goto(origin + "/#bytes")
                expect(page.locator("#bytes")).to_be_visible()
                page.set_input_files(
                    "#byte-file",
                    str(ROOT / "datasets/receipts/source-00-independent.png"),
                )
                with page.expect_download() as download:
                    page.click("#encrypt-bytes")
                container = Path(folder) / "demo.cxbytes"
                download.value.save_as(str(container))
                page.select_option("#photo-mode", "decrypt")
                page.set_input_files("#decrypt-photo-file", str(container))
                with page.expect_download():
                    page.click("#decrypt-bytes")
                expect(page.locator("#byte-status")).to_contain_text(
                    "Exact recovery verified"
                )
                shot("23-image-exact-recovery")
                checks.append(
                    "legacy image container encrypted and exactly recovered in browser"
                )
                page.goto(origin + "/#shop")
                page.locator('.add[data-id="1"]').click()
                page.locator('.add[data-id="3"]').click()
                for name, value in dict(
                    name="Ali",
                    email="ali@example.com",
                    phone="03000000000",
                    address="12 Fictional Street",
                    city="Demo City",
                    postal_code="44000",
                    country="Pakistan",
                ).items():
                    page.fill("#customer-" + name, value)
                page.click("#checkout")
                expect(page.locator("#order-confirm")).to_contain_text("AES-256-GCM")
                expect(page.locator("#order-confirm a")).to_have_attribute(
                    "href", "/secure"
                )
                shot("26-original-storefront-modern-order", "#order-confirm")
                checks.append(
                    "original storefront UI creates modern AES-GCM order and links to secure vault"
                )
                page.goto(origin + "/secure#reports")
                page.click("#results-refresh")
                expect(page.locator("#test-evidence")).to_contain_text('"failures": 0')
                shot("24-actual-test-results", "#test-evidence")
                images = page.locator("#result-files img")
                expect(images).to_have_count(3)
                for i in range(3):
                    expect(images.nth(i)).to_be_visible()
                shot("25-performance-comparison", "#result-files img:nth-of-type(3)")
                documents = ["ARCHITECTURE.md", "SECURITY_AND_THREAT_MODEL.md", "DEMONSTRATION_GUIDE.md"]
                documents += [name for name in (
                    "CIPHER-X_Final_Project_Report.docx",
                    "CIPHER-X_Final_Project_Report.pdf",
                    "CIPHER-X_Viva_Preparation.docx",
                ) if (ROOT / name).is_file()]
                for name in documents:
                    response = context.request.get(origin + "/downloads/" + name)
                    assert response.status == 200 and len(response.body()) > 1000
                checks.append(
                    "actual test evidence, benchmark charts and available document downloads verified"
                )
                assert not errors, errors
                context.close()
                browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
    result = dict(
        passed=True,
        checks=checks,
        check_count=len(checks),
        screenshots=screenshots,
        script_errors=errors,
        duration_seconds=perf_counter() - start,
        browser="Playwright Chromium headless",
        desktop="1440x1050",
        mobile="390x844",
        database="disposable fictional data; keys not distributed",
    )
    (ROOT / "results/browser-validation.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

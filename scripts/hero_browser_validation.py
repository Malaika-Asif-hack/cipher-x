"""Real Chrome check of the animated hero scene on the classical page (`/`).

It checks that the page opens at the top (not scrolled under the header), that the
banner is the first thing on the page and spans the width, that the old text block is
gone but a screen-reader heading remains, that the scene draws and really animates,
that reduced-motion users get a still picture, that phones see the middle of it at a
readable size, that the strict CSP is never violated and that nothing fails to load.

Usage:   python scripts/hero_browser_validation.py
Browser: Playwright's Chromium by default. Set CHROME_PATH to use an installed Chrome.
Output:  PASS/FAIL lines, screenshots/hero-*.png, and exit status 1 on any failure.
"""

import logging
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402

STRIP = """() => { const cells = [...document.querySelectorAll('.overview-metrics > div')];
  return { n: cells.length, columns: new Set(cells.map(c => Math.round(c.getBoundingClientRect().left))).size,
           values: cells.map(c => c.querySelector('strong').textContent),
           clipped: cells.filter(c => [...c.querySelectorAll('strong, small, .metric-label')].some(e => e.scrollWidth > e.clientWidth + 1)).length }; }"""
PACKET_ANIMATION = """() => [...document.querySelectorAll('.hs-pkt')].map(e => getComputedStyle(e).animationName)"""
STILL = """() => ({
  scene: getComputedStyle(document.querySelector('.hero-scene')).animationName,
  bar: getComputedStyle(document.querySelector('.hs-bar')).animationName,
  ring: getComputedStyle(document.querySelector('.hs-ring')).animationName,
  packets: [...document.querySelectorAll('.hs-pkt, .hs-flow-pkt')].every(e => getComputedStyle(e).display === 'none'),
  cipher: getComputedStyle(document.querySelector('.hs-type-rect')).transform,
})"""


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    results, problems = [], []

    def check(label, ok, detail=""):
        results.append((label, bool(ok)))
        print(("PASS " if ok else "FAIL ") + label + (f"  [{detail}]" if detail and not ok else ""))

    with tempfile.TemporaryDirectory(prefix="cipherx-hero-") as name:
        app = create_app({"DATABASE": str(Path(name) / "hero.sqlite3")})
        server = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://localhost:{port}"
        with sync_playwright() as p:
            chrome = os.environ.get("CHROME_PATH")
            browser = p.chromium.launch(headless=True, **({"executable_path": chrome, "args": ["--no-sandbox"]} if chrome else {}))

            def open_page(width, height, motion="no-preference", scale=1):
                context = browser.new_context(viewport={"width": width, "height": height}, reduced_motion=motion, device_scale_factor=scale)
                page = context.new_page()
                page.on("pageerror", lambda e: problems.append("pageerror: " + str(e)))
                page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
                page.on("response", lambda r: problems.append(f"HTTP {r.status} {r.url}") if r.status >= 400 else None)
                page.goto(base + "/")
                page.wait_for_selector(".hero-scene")
                return context, page

            # ---- desktop, normal motion
            context, page = open_page(1494, 900)
            page.wait_for_timeout(1500)
            check("page opens at the top, not scrolled down under the header", page.evaluate("window.scrollY") == 0, page.evaluate("window.scrollY"))
            check("address stays '/' on first load", page.evaluate("location.hash") == "")
            box = page.locator(".hero-scene").bounding_box()
            main_box = page.locator("main").bounding_box()
            check("banner is the first thing on the page and spans the width", box and box["y"] < 160 and box["width"] > 0.9 * main_box["width"] - 80 and box["width"] > 900, (box, main_box))
            check("banner is wider than tall (a banner, not a card)", box and box["width"] > 2 * box["height"], box)
            check("old text block is gone (no visible heading, copy or buttons)", all(page.get_by_text(t, exact=True).count() == 0 for t in ("Explore the demo portal ↗", "Open encryption studio", "SUBSTITUTION × TRANSPOSITION")) and page.get_by_text("A working storefront. A reusable cipher engine.").count() == 0)
            heading = page.evaluate("(() => { const h = document.querySelector('#overview h1'); const r = h.getBoundingClientRect(); return {text: h.textContent, w: r.width, h: r.height}; })()")
            check("the page keeps one real heading for screen readers, invisible on screen", heading["text"].startswith("Cryptography.") and heading["w"] <= 1 and heading["h"] <= 1, heading)
            pieces = page.evaluate("""() => { const s = document.querySelector('.hero-scene').getBoundingClientRect();
              return [...document.querySelectorAll('#hs-chart-card, #hs-phone, #hs-laptop, #hs-chip-group, #hs-server, #hs-map')].map(e => {
                const r = e.getBoundingClientRect(); return {id: e.id, inside: r.left >= s.left && r.right <= s.right && r.top >= s.top && r.bottom <= s.bottom}; }); }""")
            check("map, chart card, phone, laptop, message and server are all inside the banner", len(pieces) == 6 and all(p["inside"] for p in pieces), pieces)
            check("old Hybrid Pipeline card is gone", page.locator(".cipher-art").count() == 0)
            check("three map layers loaded as images", page.evaluate("[...document.querySelectorAll('.hero-scene image')].length") == 3)
            loaded = page.evaluate(
                "Promise.all([...document.querySelectorAll('.hero-scene image')].map(i => fetch(i.getAttribute('href')).then(r => r.ok && r.headers.get('content-type').includes('svg'))))"
            )
            check("map layers are served as SVG", all(loaded), loaded)
            strip = page.evaluate(STRIP)
            check("Overview strip shows the six current facts, three per row", strip["n"] == 6 and strip["columns"] == 3 and strip["values"][0] == "AES-256-GCM" and strip["values"][5] == "FraudShield", strip)
            check("Overview strip: no text is cut off", strip["clipped"] == 0, strip)
            check("old midterm strip is gone", page.get_by_text("CIPHER MODES", exact=True).count() == 0 and page.get_by_text("No fabricated security scores").count() == 0)
            names = page.evaluate(PACKET_ANIMATION)
            check("all 10 packets are animating", len(names) == 10 and all(n == "hs-flow" for n in names), names)
            check("frequency bars animate", page.evaluate("getComputedStyle(document.querySelector('.hs-bar')).animationName") == "hs-bars")

            before = page.evaluate("[...document.querySelectorAll('.hs-pkt')].map(e => getComputedStyle(e).strokeDashoffset)")
            page.wait_for_timeout(700)
            after = page.evaluate("[...document.querySelectorAll('.hs-pkt')].map(e => getComputedStyle(e).strokeDashoffset)")
            check("packets really move (dash offset changes over time)", before != after, (before[:2], after[:2]))
            heights = []
            for _ in range(5):
                heights.append(page.evaluate("(() => { const r = document.querySelectorAll('.hs-bar')[4].getBoundingClientRect(); return Math.round(r.height * 10) / 10; })()"))
                page.wait_for_timeout(1900)
            check("the tallest bar (letter E) changes height as the chart morphs", max(heights) - min(heights) > 10, heights)
            page.screenshot(path=str(shots / "hero-1-desktop.png"))
            page.locator(".hero-scene").screenshot(path=str(shots / "hero-2-scene.png"))
            scrolled = page.evaluate("window.scrollY")
            check("scrolling is untouched by the animation", scrolled == 0, scrolled)
            # navigation still works and keeps the address in step
            page.click('button.feature-card[data-go="shop"]')
            check("a feature card on Overview still opens the storefront", page.evaluate("location.hash") == "#shop" and page.is_visible("#shop"))
            page.click('.nav[data-page="overview"]')
            check("going back to Overview shows the scene again", page.is_visible(".hero-scene"))
            context.close()

            # ---- direct link keeps working
            context, page = open_page(1494, 900)
            page.goto(base + "/#engine")
            page.wait_for_selector("#engine:not([hidden])")
            check("a link such as /#engine still opens that page", page.is_visible("#engine"))
            context.close()

            # ---- reduced motion
            context, page = open_page(1494, 900, motion="reduce")
            page.wait_for_timeout(800)
            still = page.evaluate(STILL)
            check("reduced motion: nothing animates", still["scene"] == still["bar"] == still["ring"] == "none", still)
            check("reduced motion: moving packets are hidden", still["packets"], still)
            check("reduced motion: the ciphertext is already fully shown", still["cipher"] in ("none", "matrix(1, 0, 0, 1, 0, 0)"), still["cipher"])
            page.screenshot(path=str(shots / "hero-3-reduced-motion.png"))
            context.close()

            # ---- phone and tablet
            for label, width in (("phone", 390), ("tablet", 820)):
                context, page = open_page(width, 900)
                page.wait_for_timeout(600)
                overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                scene = page.locator(".hero-scene").bounding_box()
                check(f"{label} {width}px: no horizontal overflow", overflow <= 0, overflow)
                check(f"{label} {width}px: scene fits the screen", scene and scene["x"] >= 0 and scene["x"] + scene["width"] <= width + 0.5, scene)
                strip = page.evaluate(STRIP)
                check(f"{label} {width}px: Overview strip reflows to {1 if label == 'phone' else 2} column(s) with nothing cut off", strip["n"] == 6 and strip["columns"] == (1 if label == "phone" else 2) and strip["clipped"] == 0, strip)
                chip = page.locator(".hs-chip").bounding_box()
                check(f"{label} {width}px: the encrypted message is inside the visible part of the banner", chip and scene["x"] <= chip["x"] and chip["x"] + chip["width"] <= scene["x"] + scene["width"] + 0.5, (chip, scene))
                text = page.evaluate("parseFloat(getComputedStyle(document.querySelector('.hs-mono')).fontSize) * document.querySelector('.hs-mono').getBoundingClientRect().width / document.querySelector('.hs-mono').getBBox().width")
                check(f"{label} {width}px: the message text is drawn at a readable size (at least 12 px)", text >= 12, round(text, 1))
                if label == "phone":
                    page.screenshot(path=str(shots / "hero-4-phone.png"))
                context.close()
            browser.close()
        server.shutdown()
    check("no console error, warning, page error or HTTP error in the whole run", not problems, problems[:4])
    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

"""Real Chrome check of the animated feature atlas ("Distinctive features") on the classical page (`/`).

It checks that all 15 cards draw with their icons, that the drawings really animate and rest while off screen, that reduced-motion
users get still pictures, that the filter chips and every link (the 6 classical pages and the 9 secure-workspace pages) work,
that keyboard users can reach and open a card, that text keeps WCAG AA contrast and is never clipped, that phones and tablets
reflow without sideways scrolling, and that the strict CSP is never violated.

Usage:   python scripts/feature_atlas_browser_validation.py
Browser: Playwright's Chromium by default. Set CHROME_PATH to use an installed Chrome.
Output:  PASS/FAIL lines, screenshots/feature-atlas-*.png, and exit status 1 on any failure.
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
sys.path.insert(0, str(ROOT / "scripts"))
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import create_app  # noqa: E402
from dashboard_browser_validation import CONTRAST_JS  # noqa: E402

# the shared contrast audit, limited to the atlas panel
ATLAS_CONTRAST_JS = CONTRAST_JS.replace("document.body", "document.querySelector('#feature-atlas')")
assert "#feature-atlas" in ATLAS_CONTRAST_JS
SECURE_TARGETS = ["vault", "auth", "audit", "overview", "aes", "keys", "fraud", "audit", "vault"]
CLASSIC_TARGETS = ["shop", "vault", "engine", "attacks", "benchmarks", "bytes"]

LAYOUT_JS = """() => { const cards = [...document.querySelectorAll('#feature-atlas .fa-card')].filter(c => !c.hidden);
  return { n: cards.length, columns: new Set(cards.map(c => Math.round(c.getBoundingClientRect().left))).size,
    clipped: cards.filter(c => [...c.querySelectorAll('h3, p, .fa-where span')].some(e => e.scrollWidth > e.clientWidth + 1)).length,
    iconSizes: cards.map(c => Math.round(c.querySelector('.fa-icon svg').getBoundingClientRect().width)) }; }"""
ANIMATED_ICONS = """() => [...document.querySelectorAll('#feature-atlas .fa-card')].map(c => {
  const running = c.querySelector('.fa-icon').getAnimations({subtree: true}).filter(a => a.playState === 'running').length;
  return running; })"""
ANY_ANIMATION = """() => document.querySelector('#feature-atlas').getAnimations({subtree: true}).length"""
LIVE = """() => [...document.querySelectorAll('#feature-atlas .fa-card')].map(c => c.classList.contains('fa-live'))"""
OPACITIES = """() => [...document.querySelectorAll('#feature-atlas .fa-card')].map(c => getComputedStyle(c).opacity)"""
PLAY_STATES = """() => [...document.querySelectorAll('#feature-atlas .fa-card')].map(c => {
  const a = c.querySelector('.fa-icon').getAnimations({subtree: true})[0]; return a ? a.playState : 'none'; })"""
INLINE_STYLE = """() => [...document.querySelectorAll('#feature-atlas [style]')].filter(e => e.getAttribute('style').trim()).length"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    port = free_port()
    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    results, problems = [], []

    def check(label, ok, detail=""):
        results.append((label, bool(ok)))
        print(("PASS " if ok else "FAIL ") + label + (f"  [{detail}]" if detail and not ok else ""))

    with tempfile.TemporaryDirectory(prefix="cipherx-atlas-") as name:
        app = create_app({"DATABASE": str(Path(name) / "atlas.sqlite3")})
        server = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://localhost:{port}"
        with sync_playwright() as p:
            chrome = os.environ.get("CHROME_PATH")
            browser = p.chromium.launch(headless=True, **({"executable_path": chrome, "args": ["--no-sandbox"]} if chrome else {}))

            def open_page(width, height, motion="no-preference", path="/"):
                context = browser.new_context(viewport={"width": width, "height": height}, reduced_motion=motion)
                page = context.new_page()
                page.on("pageerror", lambda e: problems.append("pageerror: " + str(e)))
                page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
                page.on("response", lambda r: problems.append(f"HTTP {r.status} {r.url}") if r.status >= 400 else None)
                page.goto(base + path)
                page.wait_for_selector("#feature-atlas")
                return context, page

            def reveal_all(page):
                for i in range(page.locator("#feature-atlas .fa-card").count()):
                    page.locator("#feature-atlas .fa-card").nth(i).scroll_into_view_if_needed()
                    page.wait_for_timeout(90)

            # ---- desktop, normal motion
            context, page = open_page(1600, 1000)
            check("the panel keeps its heading", page.locator("#feature-atlas h2").inner_text() == "Distinctive features — where to find them")
            check("15 cards, 9 from the secure workspace and 6 from the classical lab",
                  page.locator("#feature-atlas .fa-card").count() == 15
                  and page.locator('#feature-atlas [data-fa-group="secure"]').count() == 9
                  and page.locator('#feature-atlas [data-fa-group="classic"]').count() == 6)
            check("the old plain two-column feature cards are gone from the panel", page.locator("#feature-atlas .feature-card").count() == 0)
            states_before = page.evaluate(LIVE)
            check("cards below the fold are not drawing yet", not all(states_before), str(states_before))
            reveal_all(page)
            page.locator("#feature-atlas").scroll_into_view_if_needed()
            page.wait_for_timeout(1200)
            layout = page.evaluate(LAYOUT_JS)
            check("three columns on a wide screen", layout["columns"] == 3, str(layout))
            check("no text is clipped inside any card", layout["clipped"] == 0, str(layout["clipped"]))
            check("every icon is drawn at a readable size", all(size >= 54 for size in layout["iconSizes"]), str(layout["iconSizes"]))
            page.locator("#feature-atlas .fa-card").first.scroll_into_view_if_needed()
            page.wait_for_timeout(600)
            page.screenshot(path=str(shots / "feature-atlas-desktop-1.png"))
            page.evaluate("window.scrollBy(0, 760)")
            page.wait_for_timeout(900)
            page.screenshot(path=str(shots / "feature-atlas-desktop-2.png"))
            check("the panel itself shows a sweeping top line", page.evaluate(
                "getComputedStyle(document.querySelector('#feature-atlas'), '::before').animationName") == "fa-line")

            # the drawings really move, and only while their card is on screen
            page.locator("#feature-atlas").scroll_into_view_if_needed()
            page.wait_for_timeout(700)
            visible = page.evaluate("""() => [...document.querySelectorAll('#feature-atlas .fa-card')].map(c => {
                const r = c.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; })""")
            running = page.evaluate(ANIMATED_ICONS)
            live = page.evaluate(LIVE)
            check("every card that is on screen has a running animation in its icon",
                  all(r > 0 for r, v in zip(running, visible) if v), str(list(zip(running, visible))))
            check("on-screen cards are marked live", all(l for l, v in zip(live, visible) if v))
            page.evaluate("window.scrollTo(0, 0)")
            page.wait_for_timeout(700)
            off = page.evaluate("""() => [...document.querySelectorAll('#feature-atlas .fa-card')].filter(c => {
                const r = c.getBoundingClientRect(); return r.top > innerHeight + 300; }).map(c => c.classList.contains('fa-live'))""")
            check("cards far below the fold rest (not live)", len(off) > 0 and not any(off), str(off))
            check("no card carries an inline style", page.evaluate(INLINE_STYLE) == 0)

            # the drawings are decoration only
            check("every icon is hidden from screen readers",
                  page.evaluate("[...document.querySelectorAll('#feature-atlas .fa-icon svg')].every(s => s.getAttribute('aria-hidden') === 'true')"))
            check("every card reads as a link with a title, a text and a place",
                  page.evaluate("""() => [...document.querySelectorAll('#feature-atlas .fa-card')].every(c => c.tagName === 'A'
                    && c.querySelector('h3').textContent.trim() && c.querySelector('p').textContent.trim() && c.querySelector('.fa-where').textContent.trim())"""))

            # hover lifts a card
            card = page.locator("#feature-atlas .fa-card").nth(4)
            card.scroll_into_view_if_needed()
            card.hover()
            page.wait_for_timeout(450)
            lifted = page.evaluate("(() => { const c = document.querySelectorAll('#feature-atlas .fa-card')[4]; return getComputedStyle(c).transform; })()")
            check("a hovered card lifts", lifted not in ("none", "matrix(1, 0, 0, 1, 0, 0)"), lifted)

            # filter chips
            page.locator("#feature-atlas").scroll_into_view_if_needed()
            page.click('#feature-atlas .fa-chip[data-filter="secure"]')
            page.wait_for_timeout(300)
            shown = page.evaluate("[...document.querySelectorAll('#feature-atlas .fa-card')].filter(c => !c.hidden).map(c => c.dataset.faGroup)")
            check("the Secure workspace chip shows only its 9 cards", len(shown) == 9 and set(shown) == {"secure"}, str(shown))
            check("the count line follows", page.locator("#feature-atlas .fa-count").inner_text() == "Showing 9 of 15 features")
            check("the chip announces its state", page.get_attribute('#feature-atlas .fa-chip[data-filter="secure"]', "aria-pressed") == "true"
                  and page.get_attribute('#feature-atlas .fa-chip[data-filter="all"]', "aria-pressed") == "false")
            page.click('#feature-atlas .fa-chip[data-filter="classic"]')
            page.wait_for_timeout(300)
            shown = page.evaluate("[...document.querySelectorAll('#feature-atlas .fa-card')].filter(c => !c.hidden).map(c => c.dataset.faGroup)")
            check("the Classical lab chip shows only its 6 cards", len(shown) == 6 and set(shown) == {"classic"}, str(shown))
            page.click('#feature-atlas .fa-chip[data-filter="all"]')
            page.wait_for_timeout(700)
            check("All brings back all 15, fully visible",
                  page.locator("#feature-atlas .fa-card:not([hidden])").count() == 15
                  and page.locator("#feature-atlas .fa-count").inner_text() == "Showing all 15 features")
            reveal_all(page)
            page.wait_for_timeout(700)
            check("every card is fully opaque again after filtering", all(float(o) > 0.99 for o in page.evaluate(OPACITIES)), str(page.evaluate(OPACITIES)))

            # contrast with every card shown
            page.locator("#feature-atlas").scroll_into_view_if_needed()
            page.wait_for_timeout(500)
            low = page.evaluate(ATLAS_CONTRAST_JS)
            check("WCAG AA contrast for every piece of atlas text", not low, "; ".join(low[:4]))

            # keyboard
            page.evaluate("document.querySelector('#feature-atlas .fa-chip[data-filter=\"all\"]').focus()")
            page.keyboard.press("Tab")
            page.keyboard.press("Tab")
            page.keyboard.press("Tab")
            focus = page.evaluate("document.activeElement.className + '|' + document.activeElement.tagName")
            check("Tab moves from the chips to the first card", "fa-card" in focus and focus.endswith("|A"), focus)
            outline = page.evaluate("getComputedStyle(document.activeElement).outlineStyle")
            check("the focused card shows a visible focus ring", outline != "none", outline)
            context.close()

            # ---- every classical card opens its page
            for target in CLASSIC_TARGETS:
                context, page = open_page(1600, 1000)
                page.locator(f'#feature-atlas .fa-card[data-go="{target}"]').first.scroll_into_view_if_needed()
                page.locator(f'#feature-atlas .fa-card[data-go="{target}"]').first.click()
                page.wait_for_timeout(250)
                visible = page.evaluate(f"!document.getElementById('{target}').hidden && document.getElementById('overview').hidden")
                check(f"the classical card for '{target}' opens that page", visible)
                context.close()

            # ---- every secure card opens its page in the secure workspace
            for index, target in enumerate(SECURE_TARGETS):
                context, page = open_page(1600, 1000)
                card = page.locator('#feature-atlas [data-fa-group="secure"]').nth(index)
                card.scroll_into_view_if_needed()
                card.click()
                page.wait_for_url(f"**/secure#{target}")
                page.wait_for_selector(f"section#{target}:not([hidden])")
                check(f"secure card {index + 1} opens /secure#{target}", page.evaluate(f"!document.getElementById('{target}').hidden"))
                if index == 0:
                    check("CipherSearch opens on the page that holds the CipherSearch panel", page.locator("#cs-panel").is_visible())
                context.close()

            # ---- reduced motion: nothing moves, everything is visible
            context, page = open_page(1600, 1000, motion="reduce")
            page.locator("#feature-atlas").scroll_into_view_if_needed()
            page.wait_for_timeout(600)
            check("reduced motion: no animation anywhere in the panel", page.evaluate(ANY_ANIMATION) == 0, str(page.evaluate(ANY_ANIMATION)))
            check("reduced motion: every card is visible at once", all(float(o) > 0.99 for o in page.evaluate(OPACITIES)))
            check("reduced motion: the finished drawings are shown (key badge, stamp, tick)",
                  page.evaluate("""() => ['.fa-i-passkey .badge', '.fa-i-receipt .stamp', '.fa-i-shield .tick'].every(s => {
                    const e = document.querySelector('#feature-atlas ' + s); const cs = getComputedStyle(e);
                    return cs.opacity === '1' && (cs.transform === 'none' || cs.transform === 'matrix(1, 0, 0, 1, 0, 0)'); })"""))
            page.screenshot(path=str(shots / "feature-atlas-still.png"))
            context.close()

            # ---- tablet and phone
            for width, height, label, columns in ((820, 1100, "tablet", 2), (390, 844, "phone", 1)):
                context, page = open_page(width, height)
                reveal_all(page)
                page.locator("#feature-atlas").scroll_into_view_if_needed()
                page.wait_for_timeout(700)
                overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                layout = page.evaluate(LAYOUT_JS)
                check(f"{label} ({width}px): no sideways page scroll", overflow <= 1, f"overflow {overflow}px")
                check(f"{label}: {columns} column(s) of cards", layout["columns"] == columns, str(layout))
                check(f"{label}: no clipped text", layout["clipped"] == 0, str(layout["clipped"]))
                if label == "phone":
                    page.locator("#feature-atlas .fa-card").first.scroll_into_view_if_needed()
                    page.wait_for_timeout(500)
                    page.screenshot(path=str(shots / "feature-atlas-phone.png"))
                context.close()

            browser.close()
        server.shutdown()

    check("no console error, CSP violation, page error or failed request", not problems, "; ".join(sorted(set(problems))[:6]))
    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

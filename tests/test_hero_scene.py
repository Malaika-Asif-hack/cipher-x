"""Tests for the animated hero scene on the classical page (frontend only).

The scene is decoration: it must not need a script, must obey the strict CSP, must
not fetch anything from another site, must stand still for people who ask for less
motion, and its links and nodes must line up (an arc that ends in empty space looks
broken).
"""

import re
from pathlib import Path

import pytest

from app import create_app

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"
MAP_LAYERS = ("hero-map-base.svg", "hero-map-glow-a.svg", "hero-map-glow-b.svg")


def keyframe_blocks(css):
    """(name, body) of every @keyframes rule, found by matching braces."""
    found = []
    for match in re.finditer(r"@keyframes\s+([\w-]+)\s*\{", css):
        depth, i = 1, match.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
        found.append((match.group(1), css[match.end() : i - 1]))
    return found


@pytest.fixture()
def html():
    return (ROOT / "templates" / "index.html").read_text(encoding="utf-8")


@pytest.fixture()
def scene(html):
    start = html.index('<div class="hero-scene"')
    return html[start : html.index("</svg></div>", start) + len("</svg></div>")]


def test_the_scene_replaces_the_old_card_and_is_described_for_screen_readers(html, scene):
    assert 'class="cipher-art"' not in html and "HYBRID PIPELINE" not in html
    assert 'role="img"' in scene and 'aria-label="Animated illustration' in scene
    assert 'aria-hidden="true"' in scene, "the drawing itself is hidden; the label speaks for it"
    assert '<link rel="stylesheet" href="/static/hero.css">' in html
    # the big text block (eyebrow, heading, paragraph, both buttons) is gone; the banner is the first thing on the page
    for gone in ("Explore the demo portal", "Open encryption studio", "SUBSTITUTION × TRANSPOSITION", "A working storefront. A reusable cipher engine."):
        assert gone not in html, gone
    assert '<section class="page" id="overview"><h1 class="hs-sr">Cryptography. Out of the textbook.</h1><div class="hero-scene"' in html
    assert html.index('class="hero-scene"') < html.index('class="metrics overview-metrics"')
    # the feature cards still carry the data-go links that app.js uses to open the storefront and the studio
    assert 'data-go="shop"' in html and 'data-go="engine"' in html


def test_scene_uses_only_same_site_images_and_no_inline_styling(scene):
    assert not re.findall(r'\sstyle\s*=', scene) and not re.findall(r'\son[a-z]+\s*=', scene)
    assert "<script" not in scene and "<style" not in scene
    for ref in re.findall(r'(?:href|src)="([^"#]+)"', scene):
        assert ref.startswith("/static/hero-map-"), ref
    for ref in re.findall(r"url\(#([^)]+)\)", scene):
        assert f'id="{ref}"' in scene, f"gradient/clip {ref} is referenced but not defined"
    ids = re.findall(r'\sid="([^"]+)"', scene)
    assert len(ids) == len(set(ids)) and all(i.startswith("hs-") for i in ids)


NATIVE_SIZES = {  # width, height of each piece before the banner scales it
    "hs-chart-card": (148, 104),
    "hs-phone": (46, 82),
    "hs-laptop": (86, 56),
    "hs-chip-group": (312, 68),
    "hs-server": (62, 60),
}


def placed_boxes(scene):
    """(left, top, right, bottom) of the map and of each piece, in the scene's own 1200-wide coordinates."""
    boxes = {}
    for name, tx, ty, k in re.findall(r'<g id="(hs-[\w-]+)" transform="translate\(([\d.]+) ([\d.]+)\) scale\(([\d.]+)\)', scene):
        tx, ty, k = float(tx), float(ty), float(k)
        w, h = NATIVE_SIZES.get(name, (600, 300))  # the map is 600 x 300 before scaling
        boxes[name] = (tx, ty, tx + w * k, ty + h * k)
    return boxes


def test_banner_pieces_fit_the_picture_do_not_overlap_and_the_flow_connects_them(scene):
    width, height = map(int, re.search(r'viewBox="0 0 (\d+) (\d+)"', scene).groups())
    assert (width, height) == (1200, 512), "a wide banner"
    boxes = placed_boxes(scene)
    assert set(boxes) == set(NATIVE_SIZES) | {"hs-map"}
    for name, (l, t, r, b) in boxes.items():
        assert 8 <= l and r <= width - 8 and 8 <= t and b <= height - 8, (name, boxes[name])
    names = sorted(boxes)
    for i, a in enumerate(names):
        for c in names[i + 1 :]:
            A, C = boxes[a], boxes[c]
            assert A[2] <= C[0] or C[2] <= A[0] or A[3] <= C[1] or C[3] <= A[1], f"{a} overlaps {c}"
    # laptop -> message -> server: two arrows on one line through the middle of all three pieces
    lines = re.findall(r'<path class="hs-flow-line" d="M([\d.]+) ([\d.]+)H([\d.]+)"', scene)
    packets = re.findall(r'<path class="hs-flow-pkt(?: hs-flow-pkt-2)?" pathLength="100" d="M([\d.]+) ([\d.]+)H([\d.]+)"', scene)
    assert len(lines) == 2 and lines == packets, "each arrow has a packet on exactly the same line"
    (x1, y1, x2), (x3, y3, x4) = [tuple(map(float, line)) for line in lines]
    laptop, chip, server = boxes["hs-laptop"], boxes["hs-chip-group"], boxes["hs-server"]
    assert laptop[2] <= x1 < x2 <= chip[0] and chip[2] <= x3 < x4 <= server[0], "arrows run between the pieces, left to right"
    for piece in (laptop, chip, server):
        assert abs((piece[1] + piece[3]) / 2 - y1) < 3 and abs(y1 - y3) < 0.01, "arrows leave from the middle of each piece"


def test_every_arc_has_one_packet_and_ends_on_a_node(scene):
    arcs = re.findall(r'<path class="hs-arc" d="([^"]+)"', scene)
    packets = re.findall(r'<path class="hs-pkt" pathLength="100" d="([^"]+)"', scene)
    assert arcs and arcs == packets, "each arc needs a packet that follows exactly the same curve"
    nodes = {
        (float(x), float(y))
        for x, y in re.findall(r'<g transform="translate\(([\d.]+) ([\d.]+)\)"><circle class="hs-ring', scene)
    }
    assert len(nodes) == 11
    for d in arcs:
        start = re.match(r"M([\d.]+) ([\d.]+)Q", d)
        end = re.search(r" ([\d.]+) ([\d.]+)$", d)
        for x, y in (start.groups(), end.groups()):
            assert (float(x), float(y)) in nodes, f"{d}: end point {x},{y} is not a node"
    css = (STATIC / "hero.css").read_text(encoding="utf-8")
    delays = {int(n) for n in re.findall(r"\.hs-pkt:nth-of-type\((\d+)\)", css)}
    assert delays == set(range(len(arcs) + 1, 2 * len(arcs) + 1)), "packets are the 11th to 20th paths; each has its own timing"


def test_the_frequency_chart_has_one_set_of_numbers_per_bar(scene):
    bars = len(re.findall(r'class="hs-bar"', scene))
    css = (STATIC / "hero.css").read_text(encoding="utf-8")
    plain = dict(re.findall(r"\.hs-bar:nth-child\((\d+)\)\{--p:([\d.]+);--c:[\d.]+\}", css))
    cipher = dict(re.findall(r"\.hs-bar:nth-child\((\d+)\)\{--p:[\d.]+;--c:([\d.]+)\}", css))
    assert bars == 16 == len(plain) == len(cipher)
    # English letter frequencies A..P (per cent): E is the tallest, J the shortest
    english = [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4, 6.7, 7.5, 1.9]
    heights = [float(plain[str(i + 1)]) for i in range(16)]
    for got, want in zip(heights, english, strict=True):
        assert got == pytest.approx(want / 12.7, abs=0.02), (got, want)
    flat = [float(cipher[str(i + 1)]) for i in range(16)]
    assert max(flat) - min(flat) < 0.1 < max(heights) - min(heights), "ciphertext bars are nearly level, plaintext bars are not"


def test_stylesheet_is_cheap_and_has_a_still_picture_for_reduced_motion():
    css = (STATIC / "hero.css").read_text(encoding="utf-8")
    assert "@import" not in css and not re.findall(r"url\(\s*[\"']?https?:", css)
    allowed = {"transform", "opacity", "stroke-dashoffset"}
    blocks = keyframe_blocks(css)
    assert len(blocks) >= 12, "the scene's animations are all defined as keyframes"
    for name, body in blocks:
        used = set(re.findall(r"([a-z-]+)\s*:", body))
        assert used <= allowed, (name, used - allowed)
    reduced = css[css.index("@media (prefers-reduced-motion:reduce)") :]
    assert "animation:none!important" in reduced and "transition:none!important" in reduced
    assert ".hs-pkt" in reduced and "display:none" in reduced, "no moving packets in the still picture"
    # the visible heading is gone, but a real one stays for screen readers
    assert re.search(r"\.hs-sr\{[^}]*clip:rect\(0 0 0 0\)[^}]*\}", css)
    # a wide banner is not tilted in 3D, and small screens show the middle of it instead of shrinking it
    assert "perspective" not in css and "rotateY" not in css
    assert re.search(r"@media \(max-width:900px\)\{\s*\.hero-scene svg\{[^}]*min-height:260px", css)


def test_map_layers_are_valid_dotted_maps_that_line_up():
    for name in MAP_LAYERS:
        text = (STATIC / name).read_text(encoding="utf-8")
        assert 'viewBox="0 0 600 300"' in text, name
        # No script and nothing fetched from elsewhere. A namespace *name* such as xmlns:c2pa="http://c2pa.org/manifest" (a
        # provenance block that tools may add to image files) is not a fetch, so only real references are rejected.
        assert "<script" not in text and "javascript:" not in text, name
        assert not re.search(r"""(?:href|src)\s*=\s*["']\s*(?:https?:)?//""", text), name
        assert not re.search(r"""url\(\s*["']?\s*(?:https?:)?//""", text), name
        assert "<image" not in text and "<use" not in text and "<foreignObject" not in text, name
        dots = re.findall(r"M([\d.]+) ([\d.]+)h0", text)
        assert dots, name
        assert all(0 <= float(x) <= 600 and 0 <= float(y) <= 300 for x, y in dots), name
    counts = {n: len(re.findall(r"h0", (STATIC / n).read_text(encoding="utf-8"))) for n in MAP_LAYERS}
    assert counts["hero-map-base.svg"] > 1500 and counts["hero-map-glow-a.svg"] > 100 and counts["hero-map-glow-b.svg"] > 100


def test_assets_are_served_with_the_strict_csp_left_on(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "hero.sqlite3")})
    client = app.test_client()
    page = client.get("/")
    assert page.status_code == 200 and b"hero-scene" in page.data
    assert "style-src 'self'" in page.headers["Content-Security-Policy"] and "'unsafe-inline'" not in page.headers["Content-Security-Policy"]
    css = client.get("/static/hero.css")
    assert css.status_code == 200 and "css" in css.headers["Content-Type"]
    for name in MAP_LAYERS:
        response = client.get("/static/" + name)
        assert response.status_code == 200 and "svg" in response.headers["Content-Type"], name


def test_opening_the_page_no_longer_adds_a_fragment_that_scrolls_it_down():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "const quietStart=firstGo&&page==='overview'&&!location.hash;" in js, "first call of go() on a plain '/' must not write #overview into the address"
    assert "if(!quietStart&&location.hash!=='#'+page)" in js
    # later navigation still keeps the address in step with the page
    assert "history.replaceState(null,'','#'+page)" in js

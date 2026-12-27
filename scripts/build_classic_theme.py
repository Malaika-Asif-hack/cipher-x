"""Build static/classic-theme.css: the emerald dark theme for the classical workspace.

The classical workspace (templates/index.html + static/style.css) was drawn as a
light interface. Rather than rewrite 400 rules by hand, this script reads
static/style.css and writes an *override layer* that contains only the
declarations that carry a colour, with each colour moved onto the dark-emerald
palette used by the rest of the application:

  * light surfaces become dark surfaces,
  * dark text becomes light text (the order of emphasis is kept),
  * blue/teal hues move to the emerald hue,
  * colours that are already dark or already mid-tone chart colours are left
    alone apart from the hue shift.

static/style.css itself is never modified. Re-run after editing it:

    python scripts/build_classic_theme.py
"""

import colorsys
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "static" / "style.css"
TARGET = ROOT / "static" / "classic-theme.css"

COLOUR = re.compile(r"#[0-9a-fA-F]{8}\b|#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3,4}\b|rgba?\([^)]*\)|(?<![-\w])white(?![-\w])")
BACKGROUND = {"background", "background-color", "background-image"}
TEXT = {"color", "-webkit-text-fill-color", "text-decoration-color", "fill", "stroke"}
LINE = re.compile(r"^(border|outline)(-[a-z]+)*$")


def parse(text):
    """Yield ("rule", selector, body) and ("at", header, children) from nested CSS."""
    nodes, i, n = [], 0, len(text)
    while i < n:
        j = text.find("{", i)
        if j < 0:
            break
        head = text[i:j].strip()
        depth, k = 1, j + 1
        while k < n and depth:
            depth += {"{": 1, "}": -1}.get(text[k], 0)
            k += 1
        body = text[j + 1 : k - 1]
        if head.startswith("@media"):
            nodes.append(("at", head, parse(body)))
        elif head.startswith("@"):
            pass  # keyframes and other at-rules carry no theme colours here
        else:
            nodes.append(("rule", head, body))
        i = k
    return nodes


def to_rgba(token):
    t = token.lower()
    if t == "white":
        return 255, 255, 255, 1.0
    if t.startswith("#"):
        h = t[1:]
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        r, g, b = (int(h[x : x + 2], 16) for x in (0, 2, 4))
        a = int(h[6:8], 16) / 255 if len(h) == 8 else 1.0
        return r, g, b, a
    parts = [p.strip() for p in re.split(r"[,\s/]+", t[t.index("(") + 1 : -1]) if p.strip()]
    r, g, b = (float(parts[x].rstrip("%")) * (2.55 if parts[x].endswith("%") else 1) for x in range(3))
    a = float(parts[3].rstrip("%")) / (100 if parts[3].endswith("%") else 1) if len(parts) > 3 else 1.0
    return int(r), int(g), int(b), a


def to_css(r, g, b, a):
    if a >= 0.999:
        return f"#{r:02x}{g:02x}{b:02x}"
    return f"#{r:02x}{g:02x}{b:02x}{round(a * 255):02x}"


def move(token, kind):
    r, g, b, a = to_rgba(token)
    h, l, s = colorsys.rgb_to_hls(r / 255, g / 255, b / 255)
    h, l = h * 360, l * 100
    grey = s < 0.35
    if grey:
        h, s = 160, min(s, 0.3)
    elif 140 <= h <= 215:
        h = h + (155 - h) * 0.7
    if kind == "bg" and l >= 70:
        l = 4 + (100 - l) * 0.45
        s = max(s, 0.34) if grey else min(s, 0.45)
    elif kind == "text" and l <= 55:
        l = 100 - l * 0.55
        s = 0.14 if grey else max(s, 0.45)
    elif kind == "line" and l >= 60:
        l = 8 + (100 - l) * 0.25
        s = max(s, 0.34) if grey else min(s, 0.4)
    rr, gg, bb = colorsys.hls_to_rgb(h / 360, max(0, min(100, l)) / 100, max(0, min(1, s)))
    return to_css(round(rr * 255), round(gg * 255), round(bb * 255), a)


def kind_of(prop):
    if prop in BACKGROUND:
        return "bg"
    if prop in TEXT:
        return "text"
    if LINE.match(prop):
        return "line"
    return None


def split_decls(body):
    out, buf, depth = [], "", 0
    for ch in body:
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if ch == ";" and depth == 0:
            out.append(buf)
            buf = ""
        else:
            buf += ch
    if buf.strip():
        out.append(buf)
    return out


def recolour(value, kind):
    return COLOUR.sub(lambda m: move(m.group(0), kind), value)


def themed(body):
    kept = []
    for d in split_decls(body):
        if ":" not in d:
            continue
        prop, value = d.split(":", 1)
        prop, value = prop.strip().lower(), value.strip()
        kind = kind_of(prop)
        if not kind or not COLOUR.search(value):
            continue
        new = recolour(value, kind)
        if new != value:
            kept.append(f"{prop}:{new}")
    return ";".join(kept)


def emit(nodes, indent=""):
    lines = []
    for node in nodes:
        if node[0] == "rule":
            body = themed(node[2])
            if body:
                lines.append(f"{indent}{node[1]}{{{body}}}")
        else:
            inner = emit(node[2], indent + "  ")
            if inner:
                lines.append(f"{indent}{node[1]}{{\n{inner}\n{indent}}}")
    return "\n".join(lines)


HEADER = """/*
 * Classical workspace / emerald dark theme.
 * GENERATED by scripts/build_classic_theme.py from static/style.css; do not edit
 * the generated part by hand. Hand-tuned rules are in the block at the end.
 */
@font-face{font-family:"Inter";font-style:normal;font-weight:100 900;font-display:swap;src:url("/static/fonts/inter-latin-wght-normal.woff2") format("woff2-variations"),url("/static/fonts/inter-latin-wght-normal.woff2") format("woff2")}
:root{color-scheme:dark;--bg:#030609;--ink:#f1f7f4;--muted:#a2b5ac;--teal:#00e676;--line:#142820;--nav:#020508;--white:#07110f;--em:#00ff88;--mint:#69ffb4;--deep:#00a86b}
"""

HAND_TUNED = """
/* ---- hand-tuned: the parts a colour transform cannot decide ---- */
html{scroll-behavior:smooth}
#image-preview{max-width:100%}
body{background:radial-gradient(1100px 520px at 88% -8%,rgba(0,255,136,.07),transparent 70%),radial-gradient(900px 520px at 4% 110%,rgba(0,168,107,.06),transparent 70%),var(--bg);background-attachment:fixed;-webkit-font-smoothing:antialiased}
::selection{background:rgba(0,255,136,.28);color:#f1f7f4}
*{scrollbar-width:thin;scrollbar-color:#1c3a2d transparent}
.sidebar{background:#020508;border-right:1px solid #142820}
.brand-icon{border-color:rgba(0,255,136,.5);color:#00ff88;box-shadow:0 0 18px rgba(0,255,136,.15)}
.brand-icon span{color:#69ffb4}
.accent{color:#00ff88}
.nav{transition:background .22s,color .22s,transform .22s}
.nav:hover{background:#091713;color:#f1f7f4;transform:translateX(2px)}
.nav.active{background:linear-gradient(90deg,rgba(0,255,136,.1),rgba(0,255,136,.02));color:#f1f7f4;box-shadow:inset 0 0 0 1px rgba(0,168,107,.28)}
.nav.active span{color:#00ff88}
header{position:sticky;top:0;z-index:10;background:rgba(3,6,9,.72);-webkit-backdrop-filter:blur(14px) saturate(140%);backdrop-filter:blur(14px) saturate(140%);border-bottom:1px solid #142820}
.pill{border-color:rgba(0,168,107,.4);background:rgba(0,255,136,.06);color:#69ffb4}
.status-dot{background:#00e676;box-shadow:0 0 8px rgba(0,230,118,.7)}
h1{letter-spacing:-.035em}
.eyebrow{color:#69ffb4}
.primary,button.primary{background:#00e676;border-color:#00e676;color:#02140c;font-weight:650}
.primary:hover,button.primary:hover{background:#00ff88;border-color:#00ff88;box-shadow:0 6px 22px rgba(0,255,136,.2);transform:translateY(-1px)}
.secondary{background:transparent;border:1px solid #1f4a37;color:#f1f7f4}
.secondary:hover{background:#10251d;border-color:#00a86b;color:#69ffb4}
button,.primary,.secondary{transition:background .22s,border-color .22s,box-shadow .22s,transform .22s}
button:focus-visible,a:focus-visible,summary:focus-visible{outline:2px solid #69ffb4;outline-offset:3px}
::file-selector-button{background:#10251d;color:#f1f7f4;border:1px solid #1f4a37;border-radius:6px;padding:6px 12px;margin-right:12px;font:inherit;cursor:pointer;transition:background .22s,border-color .22s}
::file-selector-button:hover{background:#163a2b;border-color:#00a86b}
input,select,textarea{transition:border-color .22s,box-shadow .22s}
input:focus,select:focus,textarea:focus{outline:none;border-color:#00ff88;box-shadow:0 0 0 3px rgba(0,255,136,.14)}
.panel,.feature-card,.metrics,.product,.order-card,.mission-panel,.comparison-card,.percentage-card,.replay-panel,.recovery-panel{box-shadow:0 8px 28px rgba(0,0,0,.35);transition:border-color .22s,box-shadow .22s,transform .22s,background .22s}
.panel:hover,.feature-card:hover,.product:hover,.mission-panel:hover,.comparison-card:hover{border-color:rgba(0,168,107,.55);box-shadow:0 10px 34px rgba(0,0,0,.4),0 0 28px rgba(0,255,136,.15)}
.feature-card:hover,.product:hover{transform:translateY(-2px)}
#notice{background:#0c1b17;border:1px solid rgba(0,168,107,.55);border-left:3px solid #00ff88;color:#f1f7f4}
.page:not([hidden]){animation:classic-page-in .5s cubic-bezier(.2,.7,.2,1) backwards}
@keyframes classic-page-in{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
"""


def main():
    nodes = parse(SOURCE.read_text(encoding="utf-8"))
    TARGET.write_text(HEADER + emit(nodes) + "\n" + HAND_TUNED, encoding="utf-8")
    print(f"wrote {TARGET.relative_to(ROOT)} ({TARGET.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

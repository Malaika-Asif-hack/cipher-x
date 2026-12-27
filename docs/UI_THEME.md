# Security Command Center and emerald theme

A frontend-only change. No route, API, database or cryptographic code was touched, every previous element id and `data-page` still exists, and the strict Content-Security-Policy is unchanged (no inline script, no inline style attribute, no remote font or CDN).

## What was added

| Where | What |
|---|---|
| `/secure` Overview | **Security Command Center**: protection score ring, five-axis coverage radar, six KPI tiles, audit-activity curve, crypto-agility (suite mix and key sizes), verifiable-history chain view, recent security alerts, sign-in activity table |
| Every `/secure` page | Dark emerald design system: design tokens in `static/final.css`, icons in the sidebar, glass header, page and card entrance motion, glow on hover, focus rings |
| Classical workspace `/` | The same palette, applied by `static/classic-theme.css`, which `scripts/build_classic_theme.py` generates from the untouched `static/style.css` |

The palette, radii and typography follow the supplied "Premium Cybersecurity Dashboard" specification (`#030609` background, `#07110F` cards, `#00FF88` / `#00E676` / `#69FFB4` / `#00A86B` accents, `#FFC857` / `#FF4D5A` / `#45B8FF` status colours, 12 px radius, Inter). Change a token in the `:root` block of `final.css` and the whole app follows.

## Where every number comes from

Nothing on the dashboard is simulated. `static/dashboard.js` reads only endpoints that already existed, and only those the signed-in role is allowed to read (so it never triggers a 403):

| Widget | Endpoint | Roles |
|---|---|---|
| Audit chain, checkpoint, activity curve, chain view, alerts, sign-in table, "denied" tile | `GET /api/v3/audit` | owner, auditor |
| Signed log head (Ed25519 verified in the browser, against the pinned witness key if one is saved) | `GET /api/v3/transparency/checkpoint` | owner, auditor |
| Hybrid key share, key-suite card, "key envelopes" tile | `GET /api/v3/keys` | owner |
| Passkey coverage, "passkeys" tile | `GET /api/v3/passkeys/users` | owner |
| "Orders" tile | `GET /api/v3/orders` | owner |
| "Flagged receipts" tile | `GET /api/v3/fraudshield` | owner |

A courier or accountant sees a locked panel explaining why. An auditor sees the checks it can read and a dash (`n/a`) elsewhere. These reads write nothing to the audit trail (a test proves it), and the page refreshes every 20 seconds only while Overview is open and the browser tab is visible.

## The protection score

`score = round(sum(weight x value) / sum(weight))` over the checks the role can read:

| Check | Weight | Value |
|---|---|---|
| Audit chain verified | 25 | 100 or 0 |
| Independent checkpoint matches | 15 | 100 or 0 |
| Signed log head verifies | 20 | 100 or 0 (unavailable if the browser lacks Ed25519) |
| Hybrid key share | 20 | envelopes using X25519 + ML-KEM-768 / all envelopes |
| Passkey coverage | 20 | accounts with at least one passkey / all accounts |

Grades: 90+ HARDENED, 70+ STRONG, 40+ PARTIAL, below EXPOSED; any failed integrity check shows INTEGRITY FAILURE whatever the number.

It measures how much of this application's own protection is switched on. It is **not** a penetration test, vulnerability scan or risk rating, and the page says so.

## Animated hero banner on the classical page

The overview of the classical workspace (`/`) opens with an inline SVG banner (`.hero-scene` in `templates/index.html`, styled and animated by `static/hero.css`). It replaces the old text block (eyebrow, big heading, paragraph and the two buttons) and spans the full width of the page; the page keeps a visually hidden `h1` (`.hs-sr`) so screen readers and the page outline still have their heading. The picture is 1200 x 512 units: letter-frequency card on the left, the map in the middle, the phone on the right, and the laptop, message and server in a row underneath. On screens up to 900 px wide the banner is cropped to its middle part (map and message) instead of being shrunk until the text is unreadable.

| Part | What it is |
|---|---|
| Dotted world map | Three stacked image layers `static/hero-map-*.svg`, generated from public-domain Natural Earth land data by `scripts/build_hero_map.mjs` (build-time tool, not needed to run the app). Two sparse layers twinkle out of phase |
| Nodes and arcs | 11 decorative nodes, 10 arcs, one bright packet per arc. They are not real servers or traffic |
| Letter-frequency card | 16 bars (A to P) at the usual English letter frequencies, which flatten to near-equal bars and back every 9 seconds, the way a polyalphabetic cipher hides letter statistics |
| Phone | Draws a line chart in a loop |
| Laptop, message, server | Flow `ATTACK AT DAWN` to `LXFOPV EF RNHR` (Vigenère, key LEMON), with the ciphertext typing in |

Only `transform`, `opacity` and `stroke-dashoffset` are animated (no 3D tilt). With `prefers-reduced-motion` the scene is a still picture. A test checks that every piece fits the picture without overlapping another, that the two arrows join laptop, message and server on one line, that every arc ends on a node and has its own packet, that the chart numbers are the real English frequencies, and that nothing leaves the site.

### Overview strip under the banner

Below the banner, the Overview shows "Inside CIPHER-X 3.0" (with a link to `/secure`) and six facts in a 3 x 2 grid: AES-256-GCM, X25519 + ML-KEM-768, passkeys, HMAC chain, Merkle + Ed25519 and FraudShield. They replace the three midterm boxes. Each is a plain statement about the code, not a measured number, and `tests/test_overview_strip.py` checks that the source file behind each claim still contains it (for example the real `ml_kem_768` import and the Ed25519 sign/verify calls). The grid reflows to 2 columns under 1100 px and 1 column under 650 px.

Related fix in `static/app.js`: opening `/` used to write `#overview` into the address on the first call, and Chrome then scrolled the page about 130 px down (under the sticky header). The first call on a plain `/` now leaves the address alone; clicking a link such as `/#engine` still works.

## Not included, on purpose

The reference image has a world map, IP addresses and location history. The audit trail records no IP address or device, so a map would have to be invented. It was left out rather than faked; the sign-in table and the alert list show the real fields (account, role, method, result, time).

## Motion

Page transitions, staggered card entrance, count-up numbers, the sweeping gauge, the drawing curve and radar, the flowing chain links and the live-indicator pulse are CSS or `requestAnimationFrame`. With `prefers-reduced-motion: reduce` every animation and transition is switched off and numbers appear in their final state at once (checked in Chrome).

## Tests

| What | How |
|---|---|
| Structure, CSP, ids, no inline code, no remote resource, token values, generated theme up to date, role access, no audit writes | `pytest tests/test_dashboard_ui.py` (12 tests) |
| Score, grade, alert, table and chart logic | `node tests/node_check_dashboard.js` (54 checks; 15 of 15 deliberate faults caught) |
| Hero banner and Overview strip: 9 tests in `tests/test_hero_scene.py`, 3 in `tests/test_overview_strip.py`; real Chrome (page opens at the top, banner first and full width, old text gone, packets and bars really animate, reduced motion is still, phone and tablet fit and stay readable, console clean) | `python scripts/hero_browser_validation.py` (35 checks) |
| Real Chrome: numbers equal the API, Migrate raises the score by 20, tampering turns it red, role views, phone and tablet, reduced motion, console and CSP clean, WCAG AA contrast on all 18 pages | `python scripts/dashboard_browser_validation.py` (46 checks) |

Verified in Chrome 159 on Linux. Other browsers were not tested. The classical workspace was recoloured by a lightness transform and checked page by page for contrast; its less common states (for example every message of the guided attack) were not each inspected by eye.

## Re-theming

1. Edit the tokens at the top of `static/final.css`.
2. Edit `HEADER` / `HAND_TUNED` in `scripts/build_classic_theme.py` for the classical workspace, then run `python scripts/build_classic_theme.py`. A test fails if `classic-theme.css` is out of date.

The Inter variable font (SIL Open Font License, licence file alongside) is served from `static/fonts/`, so nothing is fetched from the internet.

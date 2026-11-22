"""PDF export, deliberately excluding text and secret keys."""

from io import BytesIO
from xml.sax.saxutils import escape
from datetime import datetime, timezone
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.graphics.shapes import Drawing, Rect, String


def create_report(mode, result, attacks=None, benchmarks=None, guided=None):
    buf = BytesIO()
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(
        buf,
        pagesize=(595, 842),
        rightMargin=42,
        leftMargin=42,
        topMargin=42,
        bottomMargin=42,
    )
    story = []

    def p(text, style="BodyText"):
        styles[style].spaceAfter = 8
        if style.startswith("Heading"):
            styles[style].keepWithNext = True
        story.append(Paragraph(escape(str(text)), styles[style]))

    def table(rows):
        t = Table(rows, hAlign="LEFT", repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#173143")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
                    ("TOPPADDING", (0, 0), (-1, -1), 9),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [colors.HexColor("#f0f5f6"), colors.white],
                    ),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(t)
        story.append(Spacer(1, 15))

    p("CIPHER-X", "Title")
    p("Hybrid encryption | Experiment report", "Heading2")
    p("Generated " + datetime.now(timezone.utc).isoformat(timespec="seconds"))
    p(
        "Educational classical cryptography. Synthetic data only. Keys and input text are excluded from this export."
    )
    p("Experiment configuration", "Heading2")
    table(
        [
            ["Mode", "Encrypt (ms)", "Decrypt (ms)", "Round trip"],
            [
                mode,
                f"{result['encrypt_ms']:.4f}",
                f"{result['decrypt_ms']:.4f}",
                str(result["verified"]),
            ],
        ]
    )
    p(
        "Times above are one algorithm-only observation; use the benchmark for repeated measurements. UTF-8 bytes: "
        + str(result["input_bytes"])
    )
    p("SHA-256 original: " + result["sha256"])
    p("SHA-256 recovered: " + result["recovered_sha256"])
    p("Statistical comparison", "Heading2")
    table(
        [["Representation", "Letters", "Entropy (bits/letter)", "Index of coincidence"]]
        + [
            [k, str(s["letters"]), f"{s['entropy']:.5f}", f"{s['ic']:.5f}"]
            for k, s in result["statistics"].items()
        ]
    )
    d = Drawing(500, 155)
    palette = ["#5c7996", "#14a895", "#d29b35"]
    maximum = max(
        1, max(v for s in result["statistics"].values() for v in s["frequencies"])
    )
    for series, (label, s) in enumerate(result["statistics"].items()):
        d.add(
            Rect(
                5 + series * 160,
                140,
                8,
                8,
                fillColor=colors.HexColor(palette[series]),
                strokeColor=None,
            )
        )
        d.add(String(17 + series * 160, 140, label, fontSize=8))
        for i, count in enumerate(s["frequencies"]):
            d.add(
                Rect(
                    5 + i * 18 + series * 5,
                    20,
                    4,
                    count / maximum * 100,
                    fillColor=colors.HexColor(palette[series]),
                    strokeColor=None,
                )
            )
    for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
        d.add(String(5 + i * 18, 7, c, fontSize=7))
    story.append(d)
    p(
        "Bars show ASCII letter counts (A-Z), case folded. Transposition preserves all character counts, so Vigenere and hybrid single-letter entropy and coincidence are identical. It changes sequence order, not this distribution."
    )
    p("Avalanche experiment", "Heading2")
    a = result["avalanche"]
    p(
        f"One ASCII plaintext letter changed: {a['input_changed']}. Changed output characters: {a['changed_characters']}; changed bits: {a['changed_bits']}; UTF-8 bit change: {a['bit_percent']:.4f}%."
    )
    if guided:
        p("Guided frequency attack - independent reference example", "Heading2")
        p(
            "Fixed fictional campus passage, 1,400 characters. This example is separate from the input experiment above. The attacker receives the exact key length, but no original text or secret key. It ranks all 26 shifts per key position using English chi-square."
        )
        p(
            f"Character recovery: {guided['accuracy']:.2f}%; ASCII-letter recovery: {guided['letter_accuracy']:.2f}%; exact recovery: {guided['exact']}; shifts tested: {guided['attempts']}; computation: {guided['attack_ms']:.3f} ms. Replay time is excluded. Success on this sample does not guarantee other recoveries."
        )
    if attacks:
        p("Controlled attack experiment", "Heading2")
        p(attacks["method"])
        p(
            f"Balanced evaluation: {attacks['cases']}; maximum guesses per case: {attacks['budget']}. No random key draws. Inconclusive attempts count as zero recovery."
        )
        table(
            [["Mode", "Exact %", "Chars %", "Unclear %", "Mean ms", "Cases"]]
            + [
                [
                    row["mode"],
                    f"{row['success_rate']:.2f}",
                    f"{row['accuracy']:.2f}",
                    f"{row['ambiguous_rate']:.2f}",
                    f"{row['attack_ms']:.3f}",
                    str(row["cases"]),
                ]
                for row in attacks["rows"]
            ]
        )
        p(
            "Unclear means tied best scores yield different candidate messages. Failure to choose a message does not establish cipher security."
        )
    if benchmarks:
        p("Repeated algorithm-only benchmark", "Heading2")
        table(
            [["Mode", "Bytes", "Runs", "Enc mean ms", "Dec mean ms"]]
            + [
                [
                    r["mode"],
                    str(r["bytes"]),
                    str(r["repeats"]),
                    f"{r['encrypt_mean_ms']:.3f}",
                    f"{r['decrypt_mean_ms']:.3f}",
                ]
                for r in benchmarks
            ]
        )
        p(
            "One warm-up per configuration; fixed ASCII sample; perf_counter; three repeats. File I/O, HTTP transport and chart rendering are excluded. Machine-specific observations, not universal speed claims."
        )
    p("Findings and limitations", "Heading2")
    p(
        "Classical ciphers leak structure and are not modern protection for customer information. More rounds do not imply twice the security. Chi-square ranking cannot distinguish permutations with identical letter counts. A failed bounded attack does not establish security. SHA-256 comparison uses a reference hash and does not authenticate an attacker-controlled file or hash."
    )

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(42, 25, "CIPHER-X / Reproducible educational experiments")
        canvas.drawRightString(553, 25, str(doc.page))

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()

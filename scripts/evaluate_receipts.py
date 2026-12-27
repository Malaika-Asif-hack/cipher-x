"""Reproducible synthetic receipt generation and source-group-held-out evaluation."""

import csv
import hashlib
import io
import json
from pathlib import Path
import random
import sys
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PIL import Image, ImageDraw, ImageFont
import imagehash
from cipherx.fraudshield import analyze

ROOT = Path(__file__).resolve().parents[1]
FONT = Path("C:/Windows/Fonts/arial.ttf")


def receipt(group, amount, transaction):
    rng = random.Random(7200 + group)
    image = Image.new("RGB", (900, 700), (245, 248, 252))
    draw = ImageDraw.Draw(image)
    accent = rng.choice(["#185e70", "#374c8c", "#594078", "#326044"])
    draw.rounded_rectangle(
        (30, 25, 870, 670), 20, fill="white", outline=accent, width=3
    )
    draw.rectangle((32, 27, 868, 140), fill=accent)
    font = lambda size: ImageFont.truetype(str(FONT), size)
    draw.text((65, 54), "FICTIONAL PAYMENT RECEIPT", font=font(33), fill="white")
    provider = "JazzCash" if group % 2 else "Easypaisa"
    for y, text in [
        (170, provider + " - synthetic demonstration"),
        (235, f"Amount: PKR {amount:,.2f}"),
        (300, "Transaction ID: " + transaction),
        (365, f"Date: 2026-12-{group % 27 + 1:02d}"),
        (430, "Recipient: CIPHER-X Demo Shop"),
        (585, "DEMO ONLY - NO MONEY TRANSFERRED"),
    ]:
        draw.text((65, y), text, font=font(29 if y < 580 else 25), fill="#172435")
    # Distinct decorative marks represent normal provider/template variation.
    for i in range(7):
        x = rng.randrange(70, 800)
        y = rng.randrange(485, 560)
        draw.rectangle(
            (x, y, x + rng.randrange(8, 32), y + rng.randrange(8, 28)), fill=accent
        )
    return image


def encode(image, kind="PNG", **kwargs):
    output = io.BytesIO()
    image.save(output, format=kind, **kwargs)
    return output.getvalue()


def generate():
    folder = ROOT / "datasets" / "receipts"
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    for group in range(40):
        amount = 7700 if group == 0 else 1500 + group * 137
        tx = f"DEMO{group:06d}"
        if group in (10, 20, 30):
            tx = f"DEMO{group - 1:06d}"
        original = receipt(group, amount, tx)
        raw = encode(original)
        variants = {
            "independent": raw,
            "exact": raw,
            "resized": encode(original.resize((720, 560))),
            "compressed": encode(original, "JPEG", quality=55),
            "modified_amount": encode(receipt(group, amount + 500, tx)),
        }
        for variant, data in variants.items():
            name = f"source-{group:02d}-{variant}" + (
                ".jpg" if variant == "compressed" else ".png"
            )
            (folder / name).write_bytes(data)
            rows.append(
                dict(
                    file=name,
                    source_group=group,
                    split="tuning" if group < 12 else "evaluation",
                    variant=variant,
                    expected_total=amount,
                    printed_amount=amount + 500
                    if variant == "modified_amount"
                    else amount,
                    transaction_id=tx,
                    repeated_transaction=group in (10, 20, 30),
                    similarity_positive=variant != "independent",
                )
            )
    (folder / "manifest.json").write_text(json.dumps(rows, indent=2))
    return rows


def metrics(labels, predictions):
    tp = sum(y and p for y, p in zip(labels, predictions))
    tn = sum(not y and not p for y, p in zip(labels, predictions))
    fp = sum(not y and p for y, p in zip(labels, predictions))
    fn = sum(y and not p for y, p in zip(labels, predictions))
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    return dict(
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=2 * precision * recall / (precision + recall) if precision + recall else 0,
        false_positive_rate=fp / (fp + tn) if fp + tn else 0,
    )


def main():
    rows = generate()
    folder = ROOT / "datasets" / "receipts"
    records = []
    for i, row in enumerate(rows):
        data = (folder / row["file"]).read_bytes()
        result = analyze(data, row["expected_total"])
        records.append({**row, **result})
        if i % 25 == 0:
            print(f"OCR {i + 1}/200", flush=True)
    for split in ("tuning", "evaluation"):
        reference = [
            r for r in records if r["split"] == split and r["variant"] == "independent"
        ]
        for row in [r for r in records if r["split"] == split]:
            candidates = [r for r in reference if r["file"] != row["file"]]
            row["nearest_hamming"] = min(
                imagehash.hex_to_hash(row["phash"]) - imagehash.hex_to_hash(r["phash"])
                for r in candidates
            )
            row["sha_match"] = any(row["sha256"] == r["sha256"] for r in candidates)
    tuning = [r for r in records if r["split"] == "tuning"]
    evaluation = [r for r in records if r["split"] == "evaluation"]
    thresholds = [
        dict(
            threshold=t,
            **metrics(
                [r["similarity_positive"] for r in tuning],
                [r["nearest_hamming"] <= t for r in tuning],
            ),
        )
        for t in range(33)
    ]
    best = max(
        thresholds, key=lambda r: (r["f1"], -r["false_positive_rate"], -r["threshold"])
    )["threshold"]
    result = dict(
        dataset_images=200,
        source_groups=40,
        tuning_groups=12,
        evaluation_groups=28,
        evaluation_queries=len(evaluation),
        threshold=best,
        split_rule="source groups 0–11 tuning; 12–39 evaluation; no shared source receipt",
        sha256=metrics(
            [r["similarity_positive"] for r in evaluation],
            [r["sha_match"] for r in evaluation],
        ),
        phash=metrics(
            [r["similarity_positive"] for r in evaluation],
            [r["nearest_hamming"] <= best for r in evaluation],
        ),
        ocr_amount_correct=sum(
            r["amount"] is not None and float(r["amount"]) == r["printed_amount"]
            for r in evaluation
        ),
        average_processing_ms=sum(r["processing_ms"] for r in evaluation)
        / len(evaluation),
        limitations="Synthetic provider-like templates only. Similarity positive means source-derived copy, not confirmed fraud. Reference sources are available for matching, never shared across tuning/evaluation. OCR evaluated independently of duplicate scores.",
    )
    # Preserve ground truth transaction identifiers independently of OCR output.
    truth = {r["file"]: r for r in rows}
    result["ocr_transaction_correct"] = sum(
        r["transaction_id"] == truth[r["file"]]["transaction_id"] for r in evaluation
    )
    result["ocr_evaluated"] = len(evaluation)
    output = ROOT / "results"
    output.mkdir(exist_ok=True)
    (output / "receipt-evaluation.json").write_text(json.dumps(result, indent=2))
    (output / "receipt-thresholds.json").write_text(json.dumps(thresholds, indent=2))
    fields = [
        "file",
        "source_group",
        "split",
        "variant",
        "similarity_positive",
        "nearest_hamming",
        "sha_match",
        "amount",
        "transaction_id",
        "ocr_confidence",
        "processing_ms",
    ]
    with (output / "receipt-evaluation.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(10, 4))
    for ax, name in zip(axes, ("sha256", "phash")):
        m = result[name]
        matrix = [[m["tn"], m["fp"]], [m["fn"], m["tp"]]]
        ax.imshow(matrix, cmap="Blues")
        ax.set(
            title=name.upper(),
            xlabel="Predicted: independent / derived",
            ylabel="Actual: independent / derived",
        )
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        for y in range(2):
            for x in range(2):
                ax.text(x, y, str(matrix[y][x]), ha="center", va="center", fontsize=18)
    fig.tight_layout()
    fig.savefig(output / "receipt-confusion.png", dpi=180)
    plt.close(fig)
    names = ["Precision", "Recall", "F1", "False-positive rate"]
    fig, ax = plt.subplots(figsize=(8, 4))
    for offset, method in [(-0.18, "sha256"), (0.18, "phash")]:
        ax.bar(
            [i + offset for i in range(4)],
            [
                result[method][k]
                for k in ("precision", "recall", "f1", "false_positive_rate")
            ],
            width=0.36,
            label=method.upper(),
        )
    ax.set_xticks(range(4), names)
    ax.set_ylim(0, 1.1)
    ax.legend()
    fig.tight_layout()
    fig.savefig(output / "receipt-comparison.png", dpi=180)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

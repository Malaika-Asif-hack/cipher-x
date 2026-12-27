"""Functional timing comparison, not an assessment of cryptographic hardness."""

import csv
import json
import os
from pathlib import Path
import sys
from statistics import mean
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cipherx.engine import transform, Keys, MODES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main():
    rows = []
    for size in (1024, 10240, 102400, 1048576):
        text = ("Fictional CIPHER-X order. " * ((size // 25) + 2))[:size]
        text = (text + " " * size)[:size]
        for mode in (*MODES, "AES-256-GCM"):
            enc = []
            dec = []
            overhead = 0
            for repeat in range(3):
                if mode == "AES-256-GCM":
                    key = os.urandom(32)
                    nonce = os.urandom(12)
                    aad = b"CIPHER-X-benchmark-v1"
                    start = perf_counter()
                    ct = AESGCM(key).encrypt(nonce, text.encode(), aad)
                    enc.append((perf_counter() - start) * 1000)
                    start = perf_counter()
                    recovered = AESGCM(key).decrypt(nonce, ct, aad).decode()
                    dec.append((perf_counter() - start) * 1000)
                    overhead = len(ct) + len(nonce) - size
                else:
                    start = perf_counter()
                    ct = transform(text, mode, Keys())
                    enc.append((perf_counter() - start) * 1000)
                    start = perf_counter()
                    recovered = transform(ct, mode, Keys(), True)
                    dec.append((perf_counter() - start) * 1000)
                    overhead = len(ct.encode()) - size
                assert recovered == text
            rows.append(
                dict(
                    mode=mode,
                    bytes=size,
                    repeats=3,
                    encrypt_ms=mean(enc),
                    decrypt_ms=mean(dec),
                    encrypt_mib_s=size / (1024**2) / (mean(enc) / 1000),
                    ciphertext_overhead_bytes=overhead,
                    round_trip=True,
                    authenticated=mode == "AES-256-GCM",
                )
            )
    Path("results/performance.json").write_text(json.dumps(rows, indent=2))
    with Path("results/performance.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(8, 4))
    for mode in (*MODES, "AES-256-GCM"):
        selected = [r for r in rows if r["mode"] == mode]
        ax.plot(
            [r["bytes"] for r in selected],
            [r["encrypt_ms"] for r in selected],
            marker="o",
            label=mode,
        )
    ax.set(
        xscale="log",
        yscale="log",
        xlabel="Input bytes",
        ylabel="Mean encryption time (ms)",
        title="Three measured runs per input and algorithm",
    )
    ax.legend()
    fig.tight_layout()
    fig.savefig("results/performance.png", dpi=180)
    print("Measured 20 algorithm/size combinations, 3 repeats each.")


if __name__ == "__main__":
    main()

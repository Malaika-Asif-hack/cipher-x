"""Reproduce evidence without starting the web app: python run_experiments.py."""

from pathlib import Path
import csv
import json
import platform
from datetime import datetime, timezone
from cipherx.engine import Keys
from cipherx.analysis import analyze, benchmark, attack_suite
from cipherx.reporting import create_report
from cipherx.cryptanalysis import learning_summary

if __name__ == "__main__":
    out = Path("examples/results")
    out.mkdir(parents=True, exist_ok=True)
    text = Path("examples/sample.txt").read_text(encoding="utf-8")
    keys = Keys()
    print("Running all four modes, 1 KB through 1 MB, three repetitions each…")
    rows = benchmark(keys)
    attacks = attack_suite()
    guided = learning_summary()
    (out / "guided-frequency.json").write_text(
        json.dumps(guided, indent=2), encoding="utf-8"
    )
    result = analyze(text, "hybrid", keys)
    result["input_bytes"] = len(text.encode())
    metadata = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "system": platform.platform(),
        "processor": platform.processor(),
        "method": "One warm-up; three repetitions; perf_counter; algorithm-only, excluding I/O. Fixed ASCII sample. Public demo configuration as documented in README.",
    }
    (out / "environment.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    with (out / "benchmarks.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    (out / "attacks.json").write_text(json.dumps(attacks, indent=2), encoding="utf-8")
    safe = {
        k: v
        for k, v in result.items()
        if k not in ("ciphertext", "recovered", "visualizer")
    }
    (out / "statistics.json").write_text(json.dumps(safe, indent=2), encoding="utf-8")
    (out / "sample-report.pdf").write_bytes(
        create_report("hybrid", result, attacks, rows, guided=guided)
    )
    print(
        "Saved actual measurements and PDF in examples/results/. Timings vary by machine."
    )

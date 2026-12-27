"""Mutation check for the feature atlas: break it in ten realistic ways and confirm tests/test_feature_atlas.py notices each one.

Usage:  python scripts/feature_atlas_mutation_check.py
Every file is restored afterwards, even if the run is interrupted. Exit status 1 if any mutant survives.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE, CSS, JS = ROOT / "templates" / "index.html", ROOT / "static" / "feature-atlas.css", ROOT / "static" / "feature-atlas.js"

MUTANTS = [
    ("a card points at a page that does not exist", TEMPLATE, 'href="/secure#fraud"', 'href="/secure#nowhere"'),
    ("a card loses its data-go link", TEMPLATE, 'href="#bytes" data-go="bytes"', 'href="#bytes"'),
    ("a drawing is no longer hidden from screen readers", TEMPLATE, '<svg viewBox="0 0 64 64" focusable="false" aria-hidden="true"><g class="rows">', '<svg viewBox="0 0 64 64" focusable="false"><g class="rows">'),
    ("an inline style appears in a card", TEMPLATE, '<a class="fa-card" data-fa-group="secure" href="/secure#auth">', '<a class="fa-card" style="color:red" data-fa-group="secure" href="/secure#auth">'),
    ("a card claims MD5 instead of SHA-256", TEMPLATE, "checked with SHA-256, pHash", "checked with MD5, pHash"),
    ("an original feature text is reworded", TEMPLATE, "Measure encryption and decryption separately and download CSV results.", "Time things."),
    ("the reduced-motion rules are removed", CSS, "@media (prefers-reduced-motion:reduce){", "@media (min-width:1px){"),
    ("an animation loses its keyframes", CSS, "@keyframes fa-glint{", "@keyframes fa-glint-gone{"),
    ("a drawing animates layout", CSS, "@keyframes fa-beat{0%,100%{transform:scale(1)}", "@keyframes fa-beat{0%,100%{width:1px}"),
    ("the script writes HTML", JS, "count.textContent = filter", "count.innerHTML = filter"),
]


def main():
    originals = {path: path.read_text(encoding="utf-8") for path in (TEMPLATE, CSS, JS)}
    survivors = []
    try:
        for label, path, old, new in MUTANTS:
            text = originals[path]
            if text.count(old) != 1:
                print(f"SKIP {label}: pattern found {text.count(old)} times")
                survivors.append(label)
                continue
            path.write_text(text.replace(old, new), encoding="utf-8")
            run = subprocess.run([sys.executable, "-m", "pytest", "tests/test_feature_atlas.py", "-q", "-x", "-p", "no:cacheprovider"],
                                 cwd=ROOT, capture_output=True, text=True, check=False)
            killed = run.returncode != 0
            print(("KILLED   " if killed else "SURVIVED ") + label)
            if not killed:
                survivors.append(label)
            path.write_text(text, encoding="utf-8")
    finally:
        for path, text in originals.items():
            path.write_text(text, encoding="utf-8")
    print(f"\n{len(MUTANTS) - len(survivors)} of {len(MUTANTS)} mutants caught")
    sys.exit(1 if survivors else 0)


if __name__ == "__main__":
    main()

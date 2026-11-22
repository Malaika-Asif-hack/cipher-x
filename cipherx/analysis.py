"""Measured statistics and controlled, bounded educational experiments."""

from collections import Counter
from itertools import product
from math import log2
from statistics import mean, median
from time import perf_counter
import string
from .engine import Keys, MODES, transform, vigenere, experiment

ENGLISH = [
    8.167,
    1.492,
    2.782,
    4.253,
    12.702,
    2.228,
    2.015,
    6.094,
    6.966,
    0.153,
    0.772,
    4.025,
    2.406,
    6.749,
    7.507,
    1.929,
    0.095,
    5.987,
    6.327,
    9.056,
    2.758,
    0.978,
    2.360,
    0.150,
    1.974,
    0.074,
]


def letters(text):
    return "".join(c.upper() for c in text if c in string.ascii_letters)


def stats(text):
    s = letters(text)
    counts, n = Counter(s), len(s)
    return dict(
        length=len(text),
        letters=n,
        entropy=-sum((v / n) * log2(v / n) for v in counts.values()) if n else 0,
        ic=sum(v * (v - 1) for v in counts.values()) / (n * (n - 1)) if n > 1 else 0,
        frequencies=[counts[c] for c in string.ascii_uppercase],
        repeated_trigrams=[
            {"sequence": k, "count": v}
            for k, v in Counter(s[i : i + 3] for i in range(max(0, n - 2))).most_common(
                8
            )
            if v > 1
        ],
        periodicity=[
            {"lag": lag, "matches": sum(a == b for a, b in zip(s, s[lag:])) / (n - lag)}
            for lag in range(1, min(13, n))
        ],
    )


def analyze(text, mode, keys):
    result = experiment(text, mode, keys)
    representations = {"Plaintext": stats(text)}
    intermediate = ""
    if mode in ("hybrid", "double"):
        intermediate = vigenere(text, keys.vigenere)
        representations["Vigenere stage"] = stats(intermediate)
    representations["Final ciphertext"] = stats(result["ciphertext"])
    result["statistics"] = representations
    changed = text
    for i, c in enumerate(text):
        if c in string.ascii_letters:
            changed = text[:i] + ("B" if c == "A" else "A") + text[i + 1 :]
            break
    other = transform(changed, mode, keys)
    a, b = result["ciphertext"].encode(), other.encode()
    bits = sum((x ^ y).bit_count() for x, y in zip(a, b))
    result["avalanche"] = dict(
        changed_characters=sum(x != y for x, y in zip(result["ciphertext"], other)),
        changed_bits=bits,
        bit_percent=bits / (len(a) * 8) * 100 if a else 0,
        input_changed=changed != text,
    )
    result["visualizer"] = None
    if mode in ("hybrid", "double"):
        from .engine import column_order

        width = len(keys.columnar)
        result["visualizer"] = dict(
            intermediate=intermediate[:240],
            matrix=[
                list(intermediate[i : i + width])
                for i in range(0, min(len(intermediate), 240), width)
            ],
            headers=list(keys.columnar.upper()),
            order=[i + 1 for i in column_order(keys.columnar)],
            preview_truncated=len(intermediate) > 240,
        )
    result["warnings"] = []
    if mode in ("vigenere", "hybrid", "double") and all(
        c.upper() == "A" for c in keys.vigenere
    ):
        result["warnings"].append(
            "The first Vigenere key uses zero shifts, so that stage leaves letters unchanged."
        )
    if mode in ("columnar", "hybrid", "double") and len(keys.columnar) == 1:
        result["warnings"].append(
            "A one-column transposition does not rearrange the text."
        )
    return result


def chi_score(text):
    s = letters(text)
    if not s:
        return float("inf")
    counts = Counter(s)
    n = len(s)
    return sum(
        (counts[c] - n * f / 100) ** 2 / (n * f / 100)
        for c, f in zip(string.ascii_uppercase, ENGLISH)
    )


def candidates(mode):
    """Attacker knows only this published tiny domain, not the selected key."""
    v = ("A", "B", "C")
    c = ("AB", "BA")
    if mode == "vigenere":
        return [Keys(vigenere=x) for x in v]
    if mode == "columnar":
        return [Keys(columnar=y) for y in c]
    if mode == "hybrid":
        return [Keys(vigenere=x, columnar=y) for x, y in product(v, c)]
    return [Keys(x, y, z, w) for x, y, z, w in product(v, c, v, c)]


def attack(ciphertext, mode, budget):
    """Compatibility wrapper around ambiguity-aware bounded guessing."""
    from .cryptanalysis import ranked_guess

    result = ranked_guess(ciphertext, mode, budget)
    return result["recovered"], result["attempts"]


def attack_suite(budget=12, cases=12, seed=41):
    """Compatibility entry point; balanced enumeration supersedes random draws."""
    from .cryptanalysis import balanced_comparison

    return balanced_comparison(budget)


def benchmark(keys, sizes=(1024, 10240, 102400, 1048576), repeats=3):
    rows = []
    sample = (
        "The research team compares classical ciphers using fictional shopping orders. "
    )
    for size in sizes:
        text = (sample * (size // len(sample) + 1))[:size]
        for mode in MODES:
            transform(text, mode, keys)  # warm-up
            enc, dec = [], []
            for _ in range(repeats):
                r = experiment(text, mode, keys)
                assert r["verified"]
                enc.append(r["encrypt_ms"])
                dec.append(r["decrypt_ms"])
            rows.append(
                dict(
                    mode=mode,
                    bytes=size,
                    repeats=repeats,
                    encrypt_mean_ms=mean(enc),
                    decrypt_mean_ms=mean(dec),
                    encrypt_median_ms=median(enc),
                    decrypt_median_ms=median(dec),
                )
            )
    return rows

"""Reusable classical ciphers. No Flask or database dependencies."""

from dataclasses import dataclass
from time import perf_counter
import hashlib
import string

MODES = ("vigenere", "columnar", "hybrid", "double")


@dataclass(frozen=True)
class Keys:
    vigenere: str = "LEMON"
    columnar: str = "ZEBRAS"
    vigenere2: str = "ORANGE"
    columnar2: str = "CIPHER"


def validate(mode, keys):
    if mode not in MODES:
        raise ValueError("Choose vigenere, columnar, hybrid, or double.")
    for key in ([keys.vigenere] if mode in ("vigenere", "hybrid", "double") else []) + (
        [keys.vigenere2] if mode == "double" else []
    ):
        if not key or any(c not in string.ascii_letters for c in key) or len(key) > 64:
            raise ValueError("Vigenere keys must contain 1-64 ASCII letters.")
    for key in ([keys.columnar] if mode in ("columnar", "hybrid", "double") else []) + (
        [keys.columnar2] if mode == "double" else []
    ):
        if not key or len(key) > 64 or any(c not in string.ascii_letters for c in key):
            raise ValueError("Columnar keys must contain 1-64 ASCII letters.")


def vigenere(text, key, decrypt=False):
    validate("vigenere", Keys(vigenere=key))
    shifts = [ord(c.upper()) - 65 for c in key]
    result, index = [], 0
    for c in text:
        if c in string.ascii_letters:
            base = 65 if c.isupper() else 97
            shift = shifts[index % len(shifts)] * (-1 if decrypt else 1)
            result.append(chr((ord(c) - base + shift) % 26 + base))
            index += 1
        else:
            result.append(c)
    return "".join(result)


def column_order(key):
    validate("columnar", Keys(columnar=key))
    return sorted(range(len(key)), key=lambda i: (key[i].upper(), i))


def columnar(data, key, decrypt=False):
    """Ragged rows, no padding. Works on str or bytes; stable duplicate keys."""
    order, width = column_order(key), len(key)
    if not decrypt:
        parts = [data[i::width] for i in order]
        return (b"" if isinstance(data, bytes) else "").join(parts)
    columns, start = {}, 0
    for i in order:
        size = len(data) // width + (i < len(data) % width)
        columns[i] = data[start : start + size]
        start += size
    values = [columns[i % width][i // width] for i in range(len(data))]
    return bytes(values) if isinstance(data, bytes) else "".join(values)


def transform(text, mode, keys, decrypt=False):
    validate(mode, keys)
    stages = [("v", keys.vigenere)] if mode == "vigenere" else [("c", keys.columnar)]
    if mode in ("hybrid", "double"):
        stages = [("v", keys.vigenere), ("c", keys.columnar)]
    if mode == "double":
        stages += [("v", keys.vigenere2), ("c", keys.columnar2)]
    for kind, key in reversed(stages) if decrypt else stages:
        text = (
            vigenere(text, key, decrypt)
            if kind == "v"
            else columnar(text, key, decrypt)
        )
    return text


def byte_transform(data, keys, decrypt=False):
    """Experimental modulo-256 substitution + ragged transposition."""
    validate("hybrid", keys)
    shifts = keys.vigenere.encode("ascii")
    if decrypt:
        data = columnar(data, keys.columnar, True)
    data = bytes(
        (v + (-1 if decrypt else 1) * shifts[i % len(shifts)]) % 256
        for i, v in enumerate(data)
    )
    return data if decrypt else columnar(data, keys.columnar)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def experiment(text, mode, keys):
    start = perf_counter()
    ciphertext = transform(text, mode, keys)
    encrypt_ms = (perf_counter() - start) * 1000
    start = perf_counter()
    recovered = transform(ciphertext, mode, keys, True)
    decrypt_ms = (perf_counter() - start) * 1000
    return dict(
        ciphertext=ciphertext,
        recovered=recovered,
        encrypt_ms=encrypt_ms,
        decrypt_ms=decrypt_ms,
        sha256=digest(text.encode()),
        recovered_sha256=digest(recovered.encode()),
        verified=text == recovered,
    )

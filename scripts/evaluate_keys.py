"""Measured key generation, wrapping, unwrapping and serialized storage sizes."""

import json
from pathlib import Path
from statistics import mean
import sys
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cipherx import modern_crypto as m
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pqcrypto.kem import ml_kem_768


def timed(fn, n=100):
    values = []
    for i in range(n):
        start = perf_counter()
        fn()
        values.append((perf_counter() - start) * 1000)
    return dict(
        mean_ms=mean(values), minimum_ms=min(values), maximum_ms=max(values), repeats=n
    )


identity = m.recipient()
key = b"\x01" * 32
rows = []
for suite in m.SUITES:
    envelope = m.wrap(key, identity, "synthetic", "delivery", "owner", suite)
    rows.append(
        dict(
            suite=suite,
            wrap=timed(
                lambda: m.wrap(key, identity, "synthetic", "delivery", "owner", suite)
            ),
            unwrap=timed(
                lambda: m.unwrap(envelope, identity, "synthetic", "delivery", "owner")
            ),
            serialized_envelope_bytes=len(m.canonical(envelope)),
        )
    )
result = dict(
    x25519_key_generation=timed(X25519PrivateKey.generate),
    mlkem_key_generation=timed(ml_kem_768.keygen),
    x25519_public_key_bytes=32,
    mlkem_public_key_bytes=ml_kem_768.PUBLIC_KEY_SIZE,
    hybrid_public_material_bytes=32 + ml_kem_768.PUBLIC_KEY_SIZE,
    mlkem_ciphertext_bytes=ml_kem_768.CIPHERTEXT_SIZE,
    suites=rows,
)
Path("results/key-performance.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))

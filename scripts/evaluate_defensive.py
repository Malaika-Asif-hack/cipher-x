"""Measured component evaluation; does not claim application integration."""

import copy
import json
import os
from pathlib import Path
import sys
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cipherx import modern_crypto as m, audit
from pqcrypto.kem import ml_kem_768


def main():
    start = perf_counter()
    identities = {r: m.recipient() for r in ("owner", "courier", "accountant")}
    keygen_ms = (perf_counter() - start) * 1000
    start = perf_counter()
    orders = [
        {
            c: m.seal({"fictional": True, "number": i}, identities, i, c)
            for c in ("delivery", "payment")
        }
        for i in range(1000)
    ]
    creation_ms = (perf_counter() - start) * 1000
    start = perf_counter()
    count = 0
    for i, order in enumerate(orders):
        for c, record in order.items():
            updated = m.migrate(record, identities, i, c)
            assert record["ciphertext"] == updated["ciphertext"]
            for role in m.PERMISSIONS[c]:
                assert m.recover(updated, identities, i, c, role) == {
                    "fictional": True,
                    "number": i,
                }
            count += len(updated["envelopes"])
    migration_ms = (perf_counter() - start) * 1000
    results = dict(
        orders=1000,
        envelopes=count,
        recipient_key_generation_ms=keygen_ms,
        order_creation_ms=creation_ms,
        migration_and_recovery_ms=migration_ms,
        x25519_public_key_bytes=32,
        mlkem_public_key_bytes=ml_kem_768.PUBLIC_KEY_SIZE,
        mlkem_ciphertext_bytes=ml_kem_768.CIPHERTEXT_SIZE,
        audit=[],
    )
    for n in (100, 1000):
        records = []
        key = os.urandom(32)
        start = perf_counter()
        for i in range(n):
            audit.append(records, key, "synthetic", "demo", "owner", str(i))
        generation_ms = (perf_counter() - start) * 1000
        cp = audit.checkpoint(records, key)
        start = perf_counter()
        assert audit.verify(records, key, cp)["passed"]
        verification_ms = (perf_counter() - start) * 1000
        outcomes = {}
        for change in ("modify", "delete", "reorder", "truncate"):
            altered = copy.deepcopy(records)
            if change == "modify":
                altered[3]["body"]["result"] = "changed"
            elif change == "delete":
                del altered[3]
            elif change == "reorder":
                altered[3], altered[4] = altered[4], altered[3]
            else:
                altered.pop()
            outcomes[change] = not audit.verify(altered, key, cp)["passed"]
        results["audit"].append(
            dict(
                records=n,
                generation_ms=generation_ms,
                verification_ms=verification_ms,
                detected=outcomes,
                storage_bytes=len(m.canonical(records)),
            )
        )
    Path("results").mkdir(exist_ok=True)
    Path("results/defensive-components.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

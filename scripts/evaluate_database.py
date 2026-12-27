"""Actual transactional migration of 1,000 synthetic SQLite orders."""

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app
from cipherx import modern_crypto as m


def main():
    with tempfile.TemporaryDirectory(prefix="cipherx-evaluation-") as folder:
        path = Path(folder) / "evaluation.sqlite3"
        app = create_app({"TESTING": True, "DATABASE": str(path)})
        client = app.test_client()
        client.get("/secure")
        with client.session_transaction() as session:
            token = session["csrf"]
        client.environ_base["HTTP_X_CSRF_TOKEN"] = token
        client.post("/api/v3/setup", json={"password": "synthetic-evaluation-password"})
        identities = json.loads((Path(folder) / "modern-host-keys.json").read_text())[
            "identities"
        ]
        before = {}
        start = perf_counter()
        with sqlite3.connect(path) as conn:
            for i in range(1000):
                oid = f"SYNTHETIC-{i:04d}"
                records = {
                    c: m.seal({"fictional": True, "order": i}, identities, oid, c)
                    for c in ("delivery", "payment")
                }
                before[oid] = [
                    records[c]["ciphertext"] for c in ("delivery", "payment")
                ]
                conn.execute(
                    "INSERT INTO modern_orders VALUES(?,?,?,?)",
                    (
                        oid,
                        json.dumps(records["delivery"]),
                        json.dumps(records["payment"]),
                        "pending",
                    ),
                )
        conn.close()
        generation_ms = (perf_counter() - start) * 1000
        response = client.post("/api/v3/migrate", json={})
        assert response.status_code == 200
        verified = 0
        with sqlite3.connect(path) as conn:
            for oid, delivery, payment, status in conn.execute(
                "SELECT * FROM modern_orders"
            ):
                records = [json.loads(delivery), json.loads(payment)]
                assert before[oid] == [r["ciphertext"] for r in records]
                for compartment, record in zip(("delivery", "payment"), records):
                    for role in m.PERMISSIONS[compartment]:
                        assert m.recover(record, identities, oid, compartment, role)[
                            "fictional"
                        ]
                verified += 1
        conn.close()
        result = dict(
            **response.json,
            generated_orders=1000,
            generation_ms=generation_ms,
            recovery_verified=verified,
            audit_verified=client.get("/api/v3/audit").json["verification"]["passed"],
        )
    Path("results/database-migration.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

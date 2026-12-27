import copy
import os

import pytest
from cryptography.exceptions import InvalidTag

from cipherx import audit
from cipherx import modern_crypto as m


@pytest.fixture(scope="module")
def identities():
    return {role: m.recipient() for role in ("owner", "courier", "accountant")}


@pytest.mark.parametrize("suite", m.SUITES)
@pytest.mark.parametrize(
    "compartment,role", [("delivery", "courier"), ("payment", "accountant")]
)
def test_envelope(identities, suite, compartment, role):
    record = m.seal({"fictional": "Ali"}, identities, 1, compartment, suite)
    assert m.recover(record, identities, 1, compartment, role) == {"fictional": "Ali"}
    with pytest.raises(PermissionError):
        m.recover(record, identities, 1, compartment, "auditor")
    with pytest.raises(ValueError):
        m.recover(record, identities, 2, compartment, role)
    migrated = m.migrate(record, identities, 1, compartment)
    assert migrated["ciphertext"] == record["ciphertext"]
    assert m.recover(migrated, identities, 1, compartment, role) == {"fictional": "Ali"}


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "aad"])
def test_modified_payload(identities, field):
    record = m.seal({"fictional": True}, identities, 1, "payment")
    if field == "aad":
        record[field]["order_id"] = 2
    else:
        raw = bytearray(m.unb64(record[field]))
        raw[-1] ^= 1
        record[field] = m.b64(raw)
    with pytest.raises((InvalidTag, ValueError)):
        m.recover(record, identities, 1, "payment", "owner")


@pytest.mark.parametrize("change", ["modify", "delete", "reorder", "truncate"])
def test_audit(change):
    records = []
    key = os.urandom(32)
    for i in range(10):
        audit.append(records, key, "synthetic", "demo", "owner", str(i))
    cp = audit.checkpoint(records, key)
    assert audit.verify(records, key, cp)["passed"]
    changed = copy.deepcopy(records)
    if change == "modify":
        changed[3]["body"]["result"] = "changed"
    elif change == "delete":
        del changed[3]
    elif change == "reorder":
        changed[3], changed[4] = changed[4], changed[3]
    else:
        changed.pop()
    assert not audit.verify(changed, key, cp)["passed"]

"""HMAC chain with authenticated checkpoints supplied separately by the caller."""

import hashlib
import hmac

from .modern_crypto import canonical


def sign(key, value):
    return hmac.new(key, canonical(value), hashlib.sha256).hexdigest()


def append(
    records, key, event, actor, role, timestamp, result="success", resource=None
):
    body = dict(
        sequence=len(records) + 1,
        previous=records[-1]["tag"] if records else "0" * 64,
        event=event,
        actor=actor,
        role=role,
        timestamp=timestamp,
        result=result,
    )
    if resource is not None:
        body["resource"] = resource
    records.append(dict(body=body, tag=sign(key, body)))


def checkpoint(records, key):
    body = dict(sequence=len(records), head=records[-1]["tag"] if records else "0" * 64)
    return dict(body=body, tag=sign(key, {"checkpoint": body}))


def verify(records, key, preserved):
    try:
        return _verify(records, key, preserved)
    except (KeyError, TypeError, ValueError, IndexError):
        return dict(passed=False, reason="Malformed audit record or checkpoint")


def _verify(records, key, preserved):
    previous = "0" * 64
    for i, record in enumerate(records, 1):
        body = record["body"]
        if (
            body["sequence"] != i
            or body["previous"] != previous
            or not hmac.compare_digest(record["tag"], sign(key, body))
        ):
            return dict(
                passed=False,
                first_failure=i,
                reason="Sequence, link or authentication mismatch",
            )
        previous = record["tag"]
    if not hmac.compare_digest(
        preserved["tag"], sign(key, {"checkpoint": preserved["body"]})
    ):
        return dict(passed=False, reason="Checkpoint authentication failed")
    if preserved["body"] != dict(sequence=len(records), head=previous):
        return dict(passed=False, reason="Checkpoint differs from chain head")
    return dict(passed=True, verified=len(records))

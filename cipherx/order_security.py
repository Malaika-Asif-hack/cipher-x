"""Local demo key storage and MACs; classical confidentiality remains weak.

Secrets live outside SQLite. MACs authenticate records and keyed references
avoid publishing a plaintext SHA-256 dictionary oracle. This is not AEAD.
"""

import hashlib
import hmac
import json
import secrets
from pathlib import Path

from .engine import Keys


def load_local_secrets(directory: Path) -> tuple[Keys, bytes]:
    """Create reusable local demo secrets once; never include them in exports."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "order-secrets.json"
    if not path.exists():
        values = {
            name: "".join(
                secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(12)
            )
            for name in ("vigenere", "columnar", "vigenere2", "columnar2")
        }
        values["mac_secret"] = secrets.token_hex(32)
        # Exclusive creation avoids accidentally overwriting secrets on restart.
        try:
            with path.open("x", encoding="utf-8") as handle:
                json.dump(values, handle)
            path.chmod(0o600)
        except FileExistsError:
            pass
    values = json.loads(path.read_text(encoding="utf-8"))
    return Keys(
        **{
            key: values[key]
            for key in ("vigenere", "columnar", "vigenere2", "columnar2")
        }
    ), bytes.fromhex(values["mac_secret"])


def tag(secret: bytes, purpose: str, values: list) -> str:
    """Authenticate a purpose-separated, unambiguous JSON representation."""
    data = json.dumps(
        [purpose, values], ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hmac.new(secret, data, hashlib.sha256).hexdigest()


def matches(expected: str, actual: str) -> bool:
    """Constant-time comparison of keyed tags."""
    return hmac.compare_digest(expected, actual)

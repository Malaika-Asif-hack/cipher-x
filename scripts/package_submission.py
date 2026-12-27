"""Create a sanitized reproducible ZIP, verify hashes and smoke-test its extraction."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ZIP = ROOT.parent / os.environ.get("CIPHERX_ZIP_NAME", "CIPHER-X-3.0-source.zip")
excluded = {
    ".venv",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "instance",
    "tmp",
    "validation",
}


def included(path):
    rel = path.relative_to(ROOT)
    if any(part in excluded for part in rel.parts):
        return False
    if rel.parts[:2] in (("tools", "ocr"), ("tools", "downloads")):
        return False
    if (path.name.startswith(".env") or path.name == "tesseract-installer.exe"
        or path.suffix in (".pyc", ".log", ".sqlite3", ".db", ".key")
        or any(secret in path.name for secret in ("host-keys", "order-secrets", "transparency-key", "search-keys"))):
        return False
    if path.suffix.lower() in (".docx", ".pptx", ".pdf") and not rel.parts[0] in ("docs", "examples"):
        return False
    return path.is_file()


def main():
    files = sorted(p for p in ROOT.rglob("*") if included(p))
    manifest = {
        str(p.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(
            p.read_bytes()
        ).hexdigest()
        for p in files
        if p.name != "submission-manifest.json"
    }
    (ROOT / "submission-manifest.json").write_text(json.dumps(manifest, indent=2))
    files = sorted(p for p in ROOT.rglob("*") if included(p))
    with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=8) as archive:
        for path in files:
            archive.write(
                path, "CIPHER-X/" + str(path.relative_to(ROOT)).replace("\\", "/")
            )
    with zipfile.ZipFile(ZIP) as archive:
        assert archive.testzip() is None
        for name in archive.namelist():
            parts = Path(name).parts
            assert not any(p in excluded for p in parts)
            assert not name.endswith((".sqlite3", ".db", ".key", ".pyc"))
            assert "host-keys" not in name and "order-secrets" not in name
            assert "transparency-key" not in name
            assert "search-keys" not in name
        for name, digest in manifest.items():
            assert (
                hashlib.sha256(archive.read("CIPHER-X/" + name)).hexdigest()
                == digest
            )
        temp_root = ROOT / "tmp"
        temp_root.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="submission-smoke-", dir=temp_root
        ) as folder:
            assert Path(folder).resolve().parent == temp_root.resolve()
            archive.extractall(folder)
            extracted = Path(folder) / "CIPHER-X"
            code = """import tempfile
from pathlib import Path
from app import create_app
with tempfile.TemporaryDirectory() as folder:
 app=create_app({'TESTING':True,'DATABASE':str(Path(folder)/'smoke.sqlite3')})
 c=app.test_client()
 assert c.get('/secure').status_code==200
 with c.session_transaction() as s: token=s['csrf']
 c.environ_base['HTTP_X_CSRF_TOKEN']=token
 assert c.post('/api/v3/setup',json={'password':'synthetic-package-smoke'}).status_code==200
 assert c.get('/api/v3/audit').json['checkpoint']['passed']
 assert c.get('/downloads/ARCHITECTURE.md').status_code==200
 print('Extracted source smoke test passed')
"""
            result = subprocess.run(
                [sys.executable, "-c", code],
                cwd=extracted,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if result.returncode:
                raise RuntimeError(result.stderr)
            print(result.stdout.strip())
    result = dict(
        zip=ZIP.name,
        bytes=ZIP.stat().st_size,
        sha256=hashlib.sha256(ZIP.read_bytes()).hexdigest(),
        files=len(files),
        manifest_verified=True,
        excluded_secrets_and_caches=True,
        extracted_smoke_passed=True,
        ocr_runtime="downloaded and SHA-256 verified by Setup-OCR.ps1",
    )
    ZIP.with_suffix(".validation.json").write_text(
        json.dumps(result, indent=2)
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

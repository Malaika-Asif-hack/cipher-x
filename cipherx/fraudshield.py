"""Local receipt triage; warnings never confirm a payment."""

import hashlib
import io
import os
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from time import perf_counter

import imagehash
import pytesseract
from PIL import Image, ImageOps


def configure_ocr():
    # Bound Tesseract threads by default to avoid oversubscription/timeouts on small hosts.
    os.environ.setdefault("OMP_THREAD_LIMIT", "1")
    candidate = os.environ.get("CIPHERX_TESSERACT")
    local = Path(__file__).resolve().parents[1] / "tools" / "ocr" / "tesseract.exe"
    if candidate or local.exists():
        pytesseract.pytesseract.tesseract_cmd = candidate or str(local)


configure_ocr()


def analyze(raw, total, references=(), threshold=2):
    start = perf_counter()
    if len(raw) > 1048576:
        raise ValueError("Receipt exceeds 1 MB")
    try:
        with Image.open(io.BytesIO(raw)) as source:
            if (
                source.format not in ("PNG", "JPEG")
                or source.width * source.height > 16000000
            ):
                raise ValueError("Receipt must be PNG/JPEG up to 16 million pixels")
            source.load()
            image = ImageOps.exif_transpose(source).convert("RGB")
    except (OSError, Image.DecompressionBombError) as exc:
        raise ValueError("Receipt is not a valid PNG/JPEG image") from exc
    sha = hashlib.sha256(raw).hexdigest()
    ph = imagehash.phash(image)
    warnings = []
    matches = []
    for ref in references:
        distance = ph - imagehash.hex_to_hash(ref["phash"])
        if ref["sha256"] == sha or distance <= threshold:
            kind = (
                "Exact duplicate detected"
                if ref["sha256"] == sha
                else "Visually similar receipt detected"
            )
            warnings.append(kind)
            matches.append(
                dict(order_id=ref["order_id"], reason=kind, hamming_distance=distance)
            )
    text = ""
    ocr_status = "available"
    confidence = 0
    try:
        words = pytesseract.image_to_data(
            image, config="--psm 6", timeout=15, output_type=pytesseract.Output.DICT
        )
        accepted = [
            (word, float(score))
            for word, score in zip(words["text"], words["conf"])
            if word.strip() and float(score) >= 40
        ]
        text = " ".join(word for word, score in accepted)
        confidence = (
            sum(score for word, score in accepted) / len(accepted) if accepted else 0
        )
    except (pytesseract.TesseractNotFoundError, RuntimeError):
        ocr_status = "unavailable"
    amount_match = re.search(
        r"(?:amount|total|PKR|Rs\.?)[\s:]*([\d,]+(?:\.\d{1,2})?)", text, re.I
    )
    tx_match = re.search(
        r"(?:transaction\s*(?:id)?|reference)[\s:#]*([A-Z0-9-]{6,64})", text, re.I
    )
    amount = None
    if amount_match:
        try:
            amount = Decimal(amount_match.group(1).replace(",", ""))
        except InvalidOperation:
            pass
    tx = re.sub("[^A-Z0-9]", "", tx_match.group(1).upper()) if tx_match else None
    if amount is None or tx is None or confidence < 60:
        warnings.append("OCR could not reliably read the receipt")
    if amount is not None and amount != Decimal(str(total)):
        warnings.append("Payment amount mismatch")
    if tx and any(ref.get("transaction_id") == tx for ref in references):
        warnings.append("Transaction ID previously used")
    return dict(
        sha256=sha,
        phash=str(ph),
        threshold=threshold,
        matches=matches,
        amount=str(amount) if amount is not None else None,
        transaction_id=tx,
        ocr_status=ocr_status,
        ocr_confidence=round(confidence, 2),
        warnings=sorted(set(warnings)),
        manual_review=True,
        processing_ms=(perf_counter() - start) * 1000,
    )

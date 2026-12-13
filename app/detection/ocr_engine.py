"""Unified Offline OCR Engine (RapidOCR ONNX + Tesseract fallback + Scanned PDF Renderer)."""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from threading import Lock
from typing import Any

from PIL import Image, ImageOps

try:
    import cv2
    import numpy as np
except Exception:  # pragma: no cover - optional in serverless deploy
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]

try:
    from rapidocr_onnxruntime import RapidOCR
except Exception:  # pragma: no cover - optional runtime guard
    RapidOCR = None  # type: ignore[assignment]

try:
    import pypdfium2 as pdfium
except Exception:  # pragma: no cover
    pdfium = None  # type: ignore[assignment]

_OCR_LOCK = Lock()
_RAPID_OCR_INSTANCE: Any = None

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
UPI_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl)\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)\d{3,5}[\s.-]?\d{3,5}(?!\d)")
AMOUNT_RE = re.compile(r"(?:₹|rs\.?|inr|\$|usd|€|eur|£)\s?\d[\d,]*(?:\.\d{1,2})?", re.IGNORECASE)


def find_tesseract_binary() -> str | None:
    """Locate Tesseract executable on PATH or standard Windows install paths."""
    found = shutil.which("tesseract")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        os.path.join(os.getenv("LOCALAPPDATA", ""), "Programs", "Tesseract-OCR", "tesseract.exe"),
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def _get_rapid_ocr() -> Any:
    global _RAPID_OCR_INSTANCE
    if RapidOCR is None:
        return None
    if _RAPID_OCR_INSTANCE is None:
        with _OCR_LOCK:
            if _RAPID_OCR_INSTANCE is None:
                _RAPID_OCR_INSTANCE = RapidOCR()
    return _RAPID_OCR_INSTANCE


def get_ocr_capabilities() -> dict[str, Any]:
    has_ocr_deps = cv2 is not None and np is not None
    return {
        "rapidocr_available": RapidOCR is not None and has_ocr_deps,
        "tesseract_available": find_tesseract_binary() is not None,
        "scanned_pdf_ocr_available": ((RapidOCR is not None and has_ocr_deps) or find_tesseract_binary() is not None) and pdfium is not None,
    }


def extract_structured_entities(text: str) -> dict[str, list[str]]:
    """Extract URLs, UPI IDs, emails, phone numbers, and payment amounts from OCR/document text."""
    if not text:
        return {"urls": [], "upi_ids": [], "emails": [], "phones": [], "amounts": []}

    urls = list(dict.fromkeys(u.rstrip(".,!?;:)") for u in URL_RE.findall(text)))[:10]
    upi_ids = list(dict.fromkeys(UPI_RE.findall(text)))[:10]
    upi_lower = {u.lower() for u in upi_ids}
    emails = [e for e in dict.fromkeys(EMAIL_RE.findall(text)) if e.lower() not in upi_lower][:10]
    phones = [
        p.strip() for p in dict.fromkeys(PHONE_RE.findall(text))
        if sum(ch.isdigit() for ch in p) >= 8
    ][:10]
    amounts = list(dict.fromkeys(AMOUNT_RE.findall(text)))[:10]
    return {
        "urls": urls,
        "upi_ids": upi_ids,
        "emails": emails,
        "phones": phones,
        "amounts": amounts,
    }


def _run_rapidocr_on_array(rgb_or_bgr: np.ndarray) -> tuple[str, float, int]:
    engine = _get_rapid_ocr()
    if engine is None:
        return "", 0.0, 0

    prepared = _prepare_ocr_array(rgb_or_bgr)
    with _OCR_LOCK:
        result, _ = engine(prepared)

    # Upscale small low-res screenshots and retry if first pass missed small text
    if not result:
        h, w = prepared.shape[:2]
        if max(h, w) < 2400:
            upscaled = cv2.resize(prepared, None, fx=1.5, fy=1.5, interpolation=cv2.INTER_CUBIC)
            with _OCR_LOCK:
                result, _ = engine(upscaled)

    if not result:
        return "", 0.0, 0

    ranked: list[tuple[float, float, str, float]] = []
    for item in result:
        if len(item) < 3:
            continue
        txt = str(item[1]).strip()
        if not txt:
            continue
        conf = float(item[2] or 0.0)
        box = item[0]
        ys = [float(point[1]) for point in box] if box else [0.0]
        xs = [float(point[0]) for point in box] if box else [0.0]
        ranked.append((min(ys), min(xs), txt, conf))

    ranked.sort(key=lambda entry: (round(entry[0] / 12.0) * 12.0, entry[1]))
    lines = [entry[2] for entry in ranked]
    confs = [entry[3] for entry in ranked]
    avg_conf = round((sum(confs) / len(confs)) * 100, 1) if confs else 0.0
    return "\n".join(lines), avg_conf, len(lines)


def _run_tesseract_on_bytes(image_bytes: bytes) -> str:
    tesseract_bin = find_tesseract_binary()
    if not tesseract_bin:
        return ""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
            tmp.write(image_bytes)
            tmp_path = Path(tmp.name)
        proc = subprocess.run(
            [tesseract_bin, str(tmp_path), "stdout", "--psm", "6"],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except Exception:
        return ""
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _prepare_ocr_array(rgb_arr: np.ndarray) -> np.ndarray:
    """Normalize OCR input for tiny, pale, or low-contrast screenshots."""
    if rgb_arr.size == 0:
        return rgb_arr

    h, w = rgb_arr.shape[:2]
    if max(h, w) < 1200:
        scale = min(3.0, max(1.5, 1200.0 / max(h, w)))
        rgb_arr = cv2.resize(rgb_arr, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)

    bgr = cv2.cvtColor(rgb_arr, cv2.COLOR_RGB2BGR)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    if float(gray.mean()) > 235:
        clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
        enhanced = clahe.apply(gray)
        return cv2.cvtColor(enhanced, cv2.COLOR_GRAY2RGB)
    return rgb_arr


def extract_text_from_image_bytes(image_bytes: bytes) -> dict[str, Any]:
    """Extract readable text from PNG/JPEG/WEBP bytes using RapidOCR with Tesseract fallback."""
    text = ""
    engine_name = "none"
    confidence = 0.0
    line_count = 0

    try:
        if np is None or cv2 is None:
            rgb_arr = None
        else:
            with Image.open(io.BytesIO(image_bytes)) as img:
                oriented = ImageOps.exif_transpose(img).convert("RGB")
                rgb_arr = np.array(oriented)
    except Exception:
        rgb_arr = None

    if rgb_arr is not None and getattr(rgb_arr, "size", 0) > 0 and RapidOCR is not None and cv2 is not None:
        text, confidence, line_count = _run_rapidocr_on_array(rgb_arr)
        if text:
            engine_name = "rapidocr_onnx"

    if not text:
        tess_text = _run_tesseract_on_bytes(image_bytes)
        if tess_text:
            text = tess_text
            engine_name = "tesseract_ocr"
            line_count = len([ln for ln in tess_text.splitlines() if ln.strip()])
            confidence = 75.0

    clean_text = "\n".join(line.strip() for line in text.splitlines() if line.strip())
    return {
        "text": clean_text,
        "engine": engine_name,
        "confidence": confidence,
        "line_count": line_count,
        "entities": extract_structured_entities(clean_text),
    }


def extract_text_from_scanned_pdf_pages(
    pdf_bytes: bytes,
    page_numbers: list[int] | None = None,
    max_pages: int = 6,
) -> tuple[dict[int, str], str]:
    """
    Render specified 1-based PDF pages via pypdfium2 and run offline OCR.
    Returns ({page_num: extracted_text}, engine_used).
    """
    if pdfium is None or (RapidOCR is None and find_tesseract_binary() is None):
        return {}, "none"

    results: dict[int, str] = {}
    engine_used = "rapidocr_onnx" if RapidOCR is not None else "tesseract_ocr"

    doc = pdfium.PdfDocument(pdf_bytes)
    try:
        total_pages = len(doc)
        targets = page_numbers if page_numbers is not None else list(range(1, min(total_pages, max_pages) + 1))
        for pno in targets[:max_pages]:
            idx = pno - 1
            if idx < 0 or idx >= total_pages:
                continue
            page = doc[idx]
            bitmap = page.render(scale=2.0)
            pil_img = bitmap.to_pil().convert("RGB")
            buf = io.BytesIO()
            pil_img.save(buf, format="PNG")
            ocr_out = extract_text_from_image_bytes(buf.getvalue())
            if ocr_out["text"]:
                results[pno] = ocr_out["text"]
                engine_used = ocr_out["engine"]
    finally:
        doc.close()

    return results, engine_used

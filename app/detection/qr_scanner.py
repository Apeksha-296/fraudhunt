"""QR Code Extraction & Payload Fraud Scanner (Quishing & UPI Trap Detection)."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlparse

try:
    import cv2
    import numpy as np
except Exception:  # pragma: no cover
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]

from app.detection.message_scanner import analyze_message
from app.detection.screenshot_scanner import validate_and_sanitize_image
from app.detection.url_scanner import analyze_url


def decode_qr_from_image_bytes(image_bytes: bytes) -> list[str]:
    """Decode one or more QR codes from raw image bytes using OpenCV."""
    if cv2 is None or np is None:
        return []
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []

    detector = cv2.QRCodeDetector()
    decoded: list[str] = []

    try:
        ok, texts, _, _ = detector.detectAndDecodeMulti(img)
        if ok and texts is not None:
            for item in texts:
                val = str(item).strip()
                if val and val not in decoded:
                    decoded.append(val)
    except Exception:
        pass

    if not decoded:
        try:
            text, _, _ = detector.detectAndDecode(img)
            val = str(text or "").strip()
            if val:
                decoded.append(val)
        except Exception:
            pass

    return decoded


def analyze_qr_payload(payload: str) -> dict[str, Any]:
    """Analyze a decoded QR string (URL, UPI payment URI, phone, or plain text)."""
    cleaned = payload.strip()
    lower = cleaned.lower()
    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = [
        "QR codes hide their destination until scanned ('Quishing'), making it harder to spot spoofed domains beforehand."
    ]
    unavailable_data: list[str] = []
    category = "QR Code Inspection"
    metadata: dict[str, Any] = {"qr_payload": cleaned[:500]}

    if lower.startswith("upi://pay"):
        parsed = urlparse(cleaned)
        qs = parse_qs(parsed.query)
        pa = (qs.get("pa") or [""])[0]
        pn = (qs.get("pn") or [""])[0]
        am = (qs.get("am") or [""])[0]
        tn = (qs.get("tn") or [""])[0]
        metadata["upi_details"] = {"payee_vpa": pa, "payee_name": pn, "amount": am, "note": tn}

        category = "UPI Payment QR Code"
        score += 28
        evidence.append({
            "title": "UPI Payment Request Embedded in QR",
            "detail": (
                f"Scanning this QR initiates an outgoing payment to '{pa or 'unknown VPA'}'"
                + (f" ({pn})" if pn else "")
                + (f" for amount {am}" if am else "")
                + ". Remember: you NEVER scan a QR code or enter a PIN to RECEIVE money."
            ),
            "severity": "warning",
            "source": "qr_upi_parser",
        })

        note_lower = f"{pn} {tn}".lower()
        if any(w in note_lower for w in ("refund", "cashback", "prize", "lottery", "reward", "kyc", "receive", "claim")):
            score += 46
            category = "UPI Receive-Money / Refund QR Scam"
            evidence.append({
                "title": "Deceptive 'Refund / Receive Money' Lure in QR Note",
                "detail": "QR payment note mentions refund, prize, or KYC—a classic UPI trick where scanning actually debits your account.",
                "severity": "danger",
                "source": "qr_upi_parser",
            })
        elif am:
            evidence.append({
                "title": "Pre-Filled Payment Amount Detected",
                "detail": f"QR pre-fills an amount of {am}. Confirm you intend to pay this exact merchant before approving.",
                "severity": "info",
                "source": "qr_upi_parser",
            })

    elif lower.startswith(("http://", "https://", "www.")):
        url_res = analyze_url(cleaned, check_redirects=False)
        score = max(18, url_res["base_score"] + 10)  # Slight bump because QR masks destination
        category = f"QR Link — {url_res['scam_category']}"
        evidence.append({
            "title": "QR Code Points to Web Link",
            "detail": f"Decoded URL: {url_res['normalized_url']}",
            "severity": "info",
            "source": "qr_decoder",
        })
        evidence.extend(url_res["evidence"])
        assumptions.extend(url_res["assumptions"])
        unavailable_data.extend(url_res["unavailable_data"])
        metadata["url_details"] = url_res["metadata"]

    else:
        msg_res = analyze_message(cleaned, check_embedded_urls=False)
        score = msg_res["base_score"]
        category = msg_res["scam_category"] if score >= 20 else "QR Text / Data Payload"
        evidence.append({
            "title": "QR Text Payload Decoded",
            "detail": f"Decoded content: {cleaned[:240]}",
            "severity": "info",
            "source": "qr_decoder",
        })
        evidence.extend(msg_res["evidence"])
        assumptions.extend(msg_res["assumptions"])
        unavailable_data.extend(msg_res["unavailable_data"])

    return {
        "scan_type": "qr",
        "base_score": max(0, min(100, score)),
        "scam_category": category,
        "extracted_text": cleaned,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": metadata,
    }


def analyze_qr_image(file_bytes: bytes, filename: str = "qr.png") -> dict[str, Any]:
    """Validate an uploaded QR image, decode QR payloads, and analyze them."""
    sanitized_bytes, img_meta = validate_and_sanitize_image(file_bytes, filename)
    decoded_list = decode_qr_from_image_bytes(sanitized_bytes)

    if not decoded_list:
        return {
            "scan_type": "qr",
            "base_score": 10,
            "scam_category": "Unreadable / No QR Code Found",
            "extracted_text": None,
            "evidence": [
                {
                    "title": "No Readable QR Code Detected",
                    "detail": "Image was validated safely, but OpenCV could not locate a clear QR code. Try cropping closer or pasting the decoded link.",
                    "severity": "info",
                    "source": "qr_decoder",
                }
            ],
            "assumptions": ["Blurry, angled, or low-contrast QR images may fail local decoding."],
            "unavailable_data": ["No QR payload could be extracted from this image."],
            "metadata": {**img_meta, "qr_count": 0},
        }

    primary = analyze_qr_payload(decoded_list[0])
    primary["metadata"] = {**img_meta, **primary["metadata"], "qr_count": len(decoded_list), "all_qr_payloads": decoded_list}
    if len(decoded_list) > 1:
        primary["evidence"].insert(0, {
            "title": f"Multiple QR Codes Found ({len(decoded_list)})",
            "detail": f"Analyzed primary payload; additional payloads detected: {', '.join(decoded_list[1:3])}",
            "severity": "warning",
            "source": "qr_decoder",
        })
    return primary

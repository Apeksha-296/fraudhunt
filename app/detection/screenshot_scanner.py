"""Screenshot & Image Validation, Sanitization, Forensics, QR Decoding, and Offline/Vision OCR Analysis."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

import httpx
from PIL import Image, UnidentifiedImageError

try:
    import cv2
    import numpy as np
except Exception:  # pragma: no cover - optional in serverless deploy
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]

from app.ai.ollama_client import inspect_ollama, ollama_generate_json
from app.config import settings
from app.detection.message_scanner import analyze_message
from app.detection.ocr_engine import extract_structured_entities, extract_text_from_image_bytes

ALLOWED_FORMATS = {"PNG", "JPEG", "WEBP"}
AI_IMAGE_TOOL_HINTS = (
    "stable diffusion", "midjourney", "dall-e", "dalle",
    "comfyui", "automatic1111", "adobe firefly", "photoshop",
)


def validate_and_sanitize_image(file_bytes: bytes, filename: str = "upload.png") -> tuple[bytes, dict[str, Any]]:
    """
    Validate image magic bytes/structure via Pillow, inspect EXIF software hints,
    strip EXIF/metadata, and re-encode cleanly to PNG bytes to neutralize embedded payloads.
    """
    if not file_bytes:
        raise ValueError("Uploaded image is empty.")
    if len(file_bytes) > settings.max_upload_bytes:
        max_mb = settings.max_upload_bytes / (1024 * 1024)
        raise ValueError(f"Image exceeds maximum allowed size of {max_mb:.1f} MB.")

    try:
        with Image.open(io.BytesIO(file_bytes)) as probe:
            fmt = (probe.format or "").upper()
            if fmt not in ALLOWED_FORMATS:
                raise ValueError("Only PNG, JPEG, and WEBP images are supported.")
            probe.verify()

        with Image.open(io.BytesIO(file_bytes)) as img:
            width, height = img.size
            if width < 20 or height < 20 or width > 8000 or height > 8000:
                raise ValueError("Image dimensions are outside safe supported bounds (20px–8000px).")
            exif = img.getexif()
            exif_present = bool(exif)
            software_tag = str(exif.get(305, "") or "").strip() if exif else ""
            raw_info_text = " ".join(
                f"{k}:{v}" for k, v in (img.info or {}).items() if isinstance(v, (str, bytes))
            )[:500]

            clean_img = img.convert("RGB")
            out_buf = io.BytesIO()
            clean_img.save(out_buf, format="PNG", optimize=True)
            sanitized_bytes = out_buf.getvalue()
    except UnidentifiedImageError as exc:
        raise ValueError("Uploaded file is not a valid image.") from exc

    meta = {
        "original_filename": Path(filename).name[:100],
        "original_format": fmt,
        "width": width,
        "height": height,
        "exif_stripped": exif_present,
        "software_tag": software_tag,
        "png_text_hint": raw_info_text[:200],
        "sanitized_size_bytes": len(sanitized_bytes),
    }
    return sanitized_bytes, meta


def _inspect_image_forensics(png_bytes: bytes, img_meta: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    """Inspect metadata hints and pixel sharpness/texture variance for tampering cues."""
    score_add = 0
    ev: list[dict[str, Any]] = []

    hint_blob = f"{img_meta.get('software_tag', '')} {img_meta.get('png_text_hint', '')}".lower()
    matched_tools = [t for t in AI_IMAGE_TOOL_HINTS if t in hint_blob]
    if matched_tools:
        score_add += 22
        ev.append({
            "title": "Editing / Generative Tool Marker in Image Metadata",
            "detail": (
                f"Metadata referenced '{', '.join(matched_tools)}' before EXIF stripping "
                "(could indicate an edited payment receipt or synthetic image)."
            ),
            "severity": "warning",
            "source": "heuristic:image_forensics",
        })

    if cv2 is not None and np is not None:
        arr = np.frombuffer(png_bytes, dtype=np.uint8)
        bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if bgr is not None:
            gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
            lap_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
            img_meta["sharpness_variance"] = round(lap_var, 2)

    return score_add, ev


def _extract_with_vision_ai(
    png_bytes: bytes,
    use_ollama: bool = True,
    preferred_vision_model: str = "",
) -> dict[str, Any] | None:
    """Try Local Ollama Vision (if vision model installed), then Gemini / OpenAI Vision APIs."""
    prompt = (
        "Inspect this screenshot/image carefully. Identify visual scam indicators (fake bank alert, UPI collect screen, "
        "altered receipt, phishing login page, fake job/offer chat, AI-generated face) and extract any visible text. "
        "Return strict JSON with keys: extracted_text (string), visual_indicators (list of short strings), "
        "suspected_category (string), risk_adjustment (integer 0 to 35)."
    )

    if use_ollama:
        ollama_status = inspect_ollama(preferred_vision=preferred_vision_model)
        v_model = ollama_status.get("selected_vision_model", "")
        if ollama_status["running"] and v_model:
            data = ollama_generate_json(prompt, v_model, ollama_status["host"], image_bytes=png_bytes, timeout=28.0)
            if data:
                return {"provider": f"ollama_vision ({v_model})", "data": data}

    b64 = base64.b64encode(png_bytes).decode("ascii")

    if settings.gemini_api_key:
        try:
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{settings.gemini_model}:generateContent?key={settings.gemini_api_key}"
            )
            payload = {
                "contents": [{
                    "parts": [
                        {"text": prompt},
                        {"inline_data": {"mime_type": "image/png", "data": b64}},
                    ]
                }],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
            }
            resp = httpx.post(url, json=payload, timeout=15.0)
            resp.raise_for_status()
            text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
            return {"provider": "gemini_vision", "data": json.loads(text)}
        except Exception:
            pass

    if settings.openai_api_key:
        try:
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                json={
                    "model": settings.openai_model,
                    "response_format": {"type": "json_object"},
                    "messages": [{
                        "role": "user",
                        "content": [
                            {"type": "text", "text": prompt},
                            {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}},
                        ],
                    }],
                    "temperature": 0.1,
                },
                timeout=15.0,
            )
            resp.raise_for_status()
            text = resp.json()["choices"][0]["message"]["content"]
            return {"provider": "openai_vision", "data": json.loads(text)}
        except Exception:
            pass

    return None


def analyze_screenshot(
    file_bytes: bytes,
    filename: str = "screenshot.png",
    context_text: str | None = None,
    use_ollama: bool = True,
    preferred_vision_model: str = "",
) -> dict[str, Any]:
    """Validate image, strip EXIF, decode embedded QR codes, run offline RapidOCR + Vision AI, and assess fraud."""
    sanitized_bytes, img_meta = validate_and_sanitize_image(file_bytes, filename)

    evidence: list[dict[str, Any]] = [
        {
            "title": "Image Validated & Metadata Stripped",
            "detail": (
                f"Verified {img_meta['original_format']} image ({img_meta['width']}×{img_meta['height']}px) "
                "and re-encoded safely without executing embedded data."
            ),
            "severity": "info",
            "source": "upload_sanitizer",
        }
    ]
    assumptions: list[str] = []
    unavailable_data: list[str] = []

    score, forensic_ev = _inspect_image_forensics(sanitized_bytes, img_meta)
    evidence.extend(forensic_ev)

    # 1. Embedded QR decoding
    from app.detection.qr_scanner import analyze_qr_payload, decode_qr_from_image_bytes

    qr_payloads = decode_qr_from_image_bytes(sanitized_bytes)
    img_meta["qr_payloads"] = qr_payloads
    if qr_payloads:
        qr_res = analyze_qr_payload(qr_payloads[0])
        score = max(score, qr_res["base_score"])
        evidence.extend(qr_res["evidence"])

    # 2. Local offline OCR (RapidOCR ONNX -> Tesseract fallback) — always fast & local
    ocr_res = extract_text_from_image_bytes(sanitized_bytes)
    ocr_text = ocr_res["text"]
    ocr_source = ocr_res["engine"]
    img_meta["ocr_confidence"] = ocr_res["confidence"]
    img_meta["ocr_line_count"] = ocr_res["line_count"]

    if ocr_text:
        evidence.append({
            "title": f"Image Text Extracted ({ocr_source})",
            "detail": (
                f"Extracted {len(ocr_text)} character(s) across {ocr_res['line_count']} text region(s) "
                f"(mean OCR confidence {ocr_res['confidence']}%)."
            ),
            "severity": "info",
            "source": ocr_source,
        })

    # 3. Optional Vision AI enrichment
    vision_result = _extract_with_vision_ai(
        sanitized_bytes,
        use_ollama=use_ollama,
        preferred_vision_model=preferred_vision_model,
    )
    vision_text = ""
    category = "Image / Screenshot Inspection"

    if vision_result:
        vdata = vision_result["data"]
        v_provider = vision_result["provider"]
        ocr_source = f"{ocr_source}+{v_provider}" if ocr_text else v_provider
        vision_text = str(vdata.get("extracted_text", "")).strip()
        for ind in vdata.get("visual_indicators", [])[:5]:
            evidence.append({
                "title": "AI Visual Indicator",
                "detail": str(ind),
                "severity": "warning",
                "source": f"ai_assessment:{v_provider}",
            })
        score += int(max(0, min(35, vdata.get("risk_adjustment", 0))))
        if vdata.get("suspected_category"):
            category = str(vdata["suspected_category"])

    extracted_combined = ocr_text or vision_text
    if not extracted_combined:
        unavailable_data.append(
            "No readable text regions were detected inside this image by local OCR (image may be purely visual, blurry, or blank)."
        )

    combined_text = "\n".join(
        part for part in [extracted_combined, (context_text or "").strip(), "\n".join(qr_payloads)] if part
    ).strip()

    entities = extract_structured_entities(combined_text)
    img_meta["extracted_entities"] = entities

    if entities["emails"] or entities["phones"] or entities["amounts"] or entities["upi_ids"] or entities["urls"]:
        summary_bits = []
        if entities["urls"]:
            summary_bits.append(f"URLs: {', '.join(entities['urls'][:3])}")
        if entities["upi_ids"]:
            summary_bits.append(f"UPI IDs: {', '.join(entities['upi_ids'][:3])}")
        if entities["emails"]:
            summary_bits.append(f"Emails: {', '.join(entities['emails'][:3])}")
        if entities["phones"]:
            summary_bits.append(f"Phones: {', '.join(entities['phones'][:3])}")
        if entities["amounts"]:
            summary_bits.append(f"Amounts: {', '.join(entities['amounts'][:3])}")
        evidence.append({
            "title": "Entities Extracted from Screenshot",
            "detail": " | ".join(summary_bits),
            "severity": "info",
            "source": "entity_extraction",
        })

    if combined_text:
        if not extracted_combined and context_text:
            ocr_source = "user_supplied_text"
            evidence.append({
                "title": "Image Context Text Provided",
                "detail": "Analyzed the text/caption supplied alongside the uploaded image.",
                "severity": "info",
                "source": "user_context",
            })

        msg_analysis = analyze_message(combined_text, check_embedded_urls=False)
        score = max(score, msg_analysis["base_score"])
        if msg_analysis["scam_category"] != "Low-Signal Message":
            category = msg_analysis["scam_category"]
        evidence.extend(msg_analysis["evidence"])
        assumptions.extend(msg_analysis["assumptions"])
        unavailable_data.extend(msg_analysis["unavailable_data"])
    else:
        assumptions.append(
            "Without extractable OCR text or a pasted caption, FraudHunt can only validate the image file, "
            "QR codes, and metadata."
        )

    img_meta["ocr_source"] = ocr_source
    score = max(0, min(100, score))

    return {
        "scan_type": "screenshot",
        "base_score": score,
        "scam_category": category,
        "extracted_text": combined_text or None,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": img_meta,
    }

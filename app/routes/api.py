"""REST API routes for FraudHunt."""

from __future__ import annotations

import io
import shutil
import struct
import tempfile
import uuid
from pathlib import Path
from typing import Any, Literal

try:
    import cv2
    import numpy as np
except Exception:  # pragma: no cover - optional in serverless deploy
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response, StreamingResponse
from PIL import Image, ImageDraw

from app.agents.pipeline import run_agent_pipeline
from app.ai.ollama_client import inspect_ollama, pull_ollama_model, test_ollama_inference
from app.chat_export import build_chat_json, build_chat_pdf, build_chat_txt
from app.chat_service import regenerate_last_turn, send_chat_turn, stream_chat_turn_sse
from app.config import settings
from app.db import db, utc_now_iso
from app.detection.document_scanner import analyze_document
from app.detection.email_scanner import analyze_email
from app.detection.message_scanner import analyze_message
from app.detection.ocr_engine import find_tesseract_binary, get_ocr_capabilities
from app.detection.phone_scanner import analyze_phone_number
from app.detection.qr_scanner import analyze_qr_image, analyze_qr_payload
from app.detection.screenshot_scanner import analyze_screenshot
from app.detection.url_scanner import analyze_url
from app.detection.video_scanner import analyze_video
from app.detection.website_scanner import analyze_website
from app.education_data import EDUCATION_GUIDES, search_education_guides
from app.models import (
    AppSettingsUpdate,
    ChatConversationCreate,
    ChatConversationUpdate,
    DemoScanRequest,
    EmailScanRequest,
    MessageScanRequest,
    OllamaPullRequest,
    PhoneScanRequest,
    QrTextScanRequest,
    ScamReportRequest,
    ScanResult,
    UrlScanRequest,
    WebsiteScanRequest,
)
from app.report_builder import build_html_report, build_json_report, build_text_report
from app.security import SlidingWindowRateLimiter, redact_sensitive_text

router = APIRouter(prefix="/api", tags=["fraudhunt"])
scan_rate_limiter = SlidingWindowRateLimiter(max_requests=settings.rate_limit_per_min, window_seconds=60)


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "local"


def _persist_if_enabled(scan_payload: dict[str, Any], raw_input: str) -> dict[str, Any]:
    app_cfg = db.get_settings()
    should_redact = bool(app_cfg.get("redact_sensitive_data", True))
    should_save = bool(app_cfg.get("store_scan_history", True))

    preview = redact_sensitive_text(raw_input) if should_redact else raw_input
    scan_payload["raw_preview"] = preview[:450]
    if scan_payload.get("extracted_text") and should_redact:
        scan_payload["extracted_text"] = redact_sensitive_text(scan_payload["extracted_text"])
    scan_payload["saved_to_history"] = should_save

    if should_save:
        db.save_scan(scan_payload)
    return scan_payload


def _execute_pipeline_and_save(
    scan_type: str,
    primary_agent_name: str,
    primary_role: str,
    detector_fn,
    input_summary: str,
    raw_input: str,
    is_demo: bool = False,
) -> dict[str, Any]:
    app_cfg = db.get_settings()
    fast_mode = bool(app_cfg.get("fast_scan_mode", True))
    use_ollama = bool(app_cfg.get("use_local_ollama", True)) and not fast_mode
    pref_text = str(app_cfg.get("ollama_text_model") or "")

    # Run primary detector once and capture detection dict for metadata/extracted_text
    captured: dict[str, Any] = {}

    def _wrapped():
        res = detector_fn()
        captured.update(res)
        return res

    analysis = run_agent_pipeline(
        primary_agent_name=primary_agent_name,
        primary_role=primary_role,
        detector_fn=_wrapped,
        input_preview=raw_input,
        is_demo=is_demo,
        use_ollama=use_ollama,
        preferred_text_model=pref_text,
    )

    scan_id = f"fh_{uuid.uuid4().hex[:12]}"
    record = {
        "id": scan_id,
        "scan_type": scan_type,
        "input_summary": input_summary[:180],
        "raw_preview": raw_input[:450],
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "confidence_score": analysis["confidence_score"],
        "confidence_level": analysis["confidence_level"],
        "confidence_reason": analysis["confidence_reason"],
        "scam_category": analysis["scam_category"],
        "summary": analysis["summary"],
        "explanation": analysis["explanation"],
        "evidence": analysis["evidence"],
        "assumptions": analysis["assumptions"],
        "unavailable_data": analysis["unavailable_data"],
        "recommendations": analysis["recommendations"],
        "safe_practices": analysis["safe_practices"],
        "agent_breakdown": analysis["agent_breakdown"],
        "extracted_text": captured.get("extracted_text"),
        "metadata": captured.get("metadata", {}),
        "analysis_mode": analysis["analysis_mode"],
        "is_demo": is_demo,
        "created_at": utc_now_iso(),
    }
    return _persist_if_enabled(record, raw_input)


def _generate_demo_screenshot_png() -> bytes:
    img = Image.new("RGB", (760, 420), color=(248, 250, 252))
    draw = ImageDraw.Draw(img)
    draw.rectangle([24, 24, 736, 92], fill=(220, 38, 38))
    draw.text((44, 48), "URGENT BANK SECURITY ALERT - KYC SUSPENDED", fill=(255, 255, 255))
    lines = [
        "Dear Customer,",
        "Your bank account and UPI service will be BLOCKED within 2 hours.",
        "Complete verification immediately at: http://sbi-kyc-update-alert.xyz/otp",
        "Enter your 6-digit OTP and UPI PIN to avoid permanent freeze.",
    ]
    y = 128
    for line in lines:
        draw.text((44, y), line, fill=(15, 23, 42))
        y += 46
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _generate_demo_pdf_bytes() -> bytes:
    """Create a minimal valid PDF invoice lure in memory for the PDF demo."""
    text = (
        "URGENT TAX & KYC FINAL NOTICE: Your account has pending customs & refund verification. "
        "Pay registration fee immediately at http://tax-refund-claim-portal.xyz/pay"
    )
    stream = f"BT /F1 12 Tf 40 720 Td ({text}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction << /S /URI /URI (http://tax-refund-claim-portal.xyz/pay) >> >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
    ]
    out = b"%PDF-1.4\n" + b"".join(objs) + b"%%EOF"
    return out


def _generate_demo_avi_bytes() -> bytes:
    """Create a tiny valid AVI video clip (or minimal RIFF container in slim cloud deploy) for demo."""
    if cv2 is None or np is None:
        return b"RIFF\x24\x00\x00\x00AVI LIST\x10\x00\x00\x00hdrlavih\x00\x00\x00\x00synthesia!"
    tmp = tempfile.NamedTemporaryFile(suffix=".avi", delete=False)
    tmp_path = Path(tmp.name)
    tmp.close()
    try:
        fourcc = cv2.VideoWriter_fourcc(*"MJPG")
        writer = cv2.VideoWriter(str(tmp_path), fourcc, 6.0, (160, 120))
        for i in range(8):
            frame = np.full((120, 160, 3), 40 + (i * 25) % 180, dtype=np.uint8)
            cv2.rectangle(frame, (45, 25), (115, 95), (220, 220, 220), -1)
            cv2.putText(frame, "CRYPTO LIVE", (20, 65), cv2.FONT_HERSHEY_SIMPLEX, 0.5, (0, 0, 220), 2)
            writer.write(frame)
        writer.release()
        raw = tmp_path.read_bytes()
        # Append synthetic encoder marker note after RIFF payload safely inside chunk padding
        return raw + struct.pack("<4sI", b"JUNK", 10) + b"synthesia!"
    finally:
        tmp_path.unlink(missing_ok=True)


@router.get("/health")
def health_status() -> dict[str, Any]:
    """Return service health, active AI/OCR/Threat-Intel flags, and 5-state Ollama diagnostics."""
    app_cfg = db.get_settings()
    ollama = inspect_ollama(
        preferred_text=str(app_cfg.get("ollama_text_model") or ""),
        preferred_vision=str(app_cfg.get("ollama_vision_model") or ""),
    )
    ocr_caps = get_ocr_capabilities()
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "capabilities": {
            "ollama_running": ollama["running"],
            "ollama_models_count": len(ollama["installed_models"]),
            "ollama_state": ollama["state_code"],
            "gemini_ai": bool(settings.gemini_api_key),
            "openai_ai": bool(settings.openai_api_key),
            "rapidocr_onnx": ocr_caps["rapidocr_available"],
            "scanned_pdf_ocr": ocr_caps["scanned_pdf_ocr_available"],
            "tesseract_ocr": bool(find_tesseract_binary()),
            "opencv_qr_video": cv2 is not None,
            "ffmpeg_available": bool(shutil.which("ffmpeg")),
            "google_safe_browsing": bool(settings.google_safe_browsing_api_key),
            "google_web_risk": bool(settings.google_web_risk_api_key),
            "virustotal": bool(settings.virustotal_api_key),
        },
        "ollama": ollama,
    }


@router.get("/ollama/status")
def get_ollama_status() -> dict[str, Any]:
    app_cfg = db.get_settings()
    return inspect_ollama(
        preferred_text=str(app_cfg.get("ollama_text_model") or ""),
        preferred_vision=str(app_cfg.get("ollama_vision_model") or ""),
        force_refresh=True,
    )


@router.post("/ollama/test")
def run_ollama_inference_test() -> dict[str, Any]:
    app_cfg = db.get_settings()
    return test_ollama_inference(preferred_text=str(app_cfg.get("ollama_text_model") or ""))


@router.post("/ollama/pull")
def pull_ollama_with_permission(payload: OllamaPullRequest) -> dict[str, Any]:
    try:
        return pull_ollama_model(payload.model, confirm_permission=payload.confirm_permission)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Ollama pull failed: {exc}") from exc


@router.post("/scan/url", response_model=ScanResult)
def scan_url(payload: UrlScanRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    app_cfg = db.get_settings()
    try:
        return _execute_pipeline_and_save(
            scan_type="url",
            primary_agent_name="UrlDomainAgent",
            primary_role="URL Lexical, Typosquatting & Redirect Analysis",
            detector_fn=lambda: analyze_url(
                payload.url,
                check_redirects=bool(app_cfg.get("allow_live_website_fetch", True)),
            ),
            input_summary=payload.url,
            raw_input=payload.url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/message", response_model=ScanResult)
def scan_message(payload: MessageScanRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    first_line = payload.message.splitlines()[0].strip()
    summary_label = f"{first_line[:110]}..." if len(first_line) > 110 else first_line
    return _execute_pipeline_and_save(
        scan_type="message",
        primary_agent_name="MessageScamAgent",
        primary_role="SMS, WhatsApp & Chat Social Engineering Analysis",
        detector_fn=lambda: analyze_message(payload.message, sender=payload.sender, check_embedded_urls=False),
        input_summary=summary_label,
        raw_input=payload.message,
    )


@router.post("/scan/email", response_model=ScanResult)
def scan_email(payload: EmailScanRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    summary_label = payload.subject or payload.sender or payload.body.splitlines()[0].strip()[:100]
    raw_preview = f"Subject: {payload.subject or '(none)'} | From: {payload.sender or '(unknown)'} | {payload.body[:280]}"
    return _execute_pipeline_and_save(
        scan_type="email",
        primary_agent_name="EmailSecurityAgent",
        primary_role="Sender Domain, Header Auth (SPF/DKIM/DMARC), Links & Attachment Analysis",
        detector_fn=lambda: analyze_email(
            body=payload.body,
            subject=payload.subject,
            sender=payload.sender,
            reply_to=payload.reply_to,
            headers_raw=payload.headers_raw,
            attachment_names=payload.attachment_names,
        ),
        input_summary=f"Email: {summary_label[:140]}",
        raw_input=raw_preview,
    )


@router.post("/scan/website", response_model=ScanResult)
def scan_website(payload: WebsiteScanRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    app_cfg = db.get_settings()
    allow_fetch = (
        payload.allow_live_fetch
        if payload.allow_live_fetch is not None
        else bool(app_cfg.get("allow_live_website_fetch", True))
    )
    try:
        return _execute_pipeline_and_save(
            scan_type="website",
            primary_agent_name="UrlDomainAgent",
            primary_role="Website Content, Form & Security Header Inspection",
            detector_fn=lambda: analyze_website(payload.url, allow_live_fetch=allow_fetch),
            input_summary=payload.url,
            raw_input=payload.url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/screenshot", response_model=ScanResult)
async def scan_screenshot(
    request: Request,
    file: UploadFile = File(...),
    context_text: str | None = Form(default=None),
) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    content_type = (file.content_type or "").lower()
    if content_type and not content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Only image files (PNG, JPEG, WEBP) are allowed.")

    file_bytes = await file.read(settings.max_upload_bytes + 1)
    if len(file_bytes) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Uploaded image exceeds the 5 MB size limit.")

    app_cfg = db.get_settings()
    filename = (file.filename or "screenshot.png").strip()[:100]
    raw_preview = f"Image: {filename}" + (f" | Note: {context_text.strip()[:200]}" if context_text and context_text.strip() else "")

    try:
        return _execute_pipeline_and_save(
            scan_type="screenshot",
            primary_agent_name="ImageOcrQrAgent",
            primary_role="Image Sanitization, OCR, Forensics & QR Extraction",
            detector_fn=lambda: analyze_screenshot(
                file_bytes=file_bytes,
                filename=filename,
                context_text=context_text,
                use_ollama=bool(app_cfg.get("use_local_ollama", True)),
                preferred_vision_model=str(app_cfg.get("ollama_vision_model") or ""),
            ),
            input_summary=f"Image: {filename}",
            raw_input=raw_preview,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/document", response_model=ScanResult)
async def scan_document(
    request: Request,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    file_bytes = await file.read(settings.max_document_bytes + 1)
    if len(file_bytes) > settings.max_document_bytes:
        raise HTTPException(status_code=413, detail="Uploaded document exceeds the 10 MB size limit.")

    filename = (file.filename or "document.pdf").strip()[:120]
    try:
        return _execute_pipeline_and_save(
            scan_type="document",
            primary_agent_name="DocumentAgent",
            primary_role="PDF/Document Safe Parser, Trigger & Phishing Link Inspector",
            detector_fn=lambda: analyze_document(file_bytes=file_bytes, filename=filename),
            input_summary=f"Document: {filename}",
            raw_input=f"Document: {filename}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/phone", response_model=ScanResult)
def scan_phone(payload: PhoneScanRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    return _execute_pipeline_and_save(
        scan_type="phone",
        primary_agent_name="PhoneNumberAgent",
        primary_role="Number Format, Prefix Risk & Caller-Claim Inspection",
        detector_fn=lambda: analyze_phone_number(payload.phone_number, context=payload.context),
        input_summary=f"Phone: {payload.phone_number}",
        raw_input=f"{payload.phone_number}" + (f" ({payload.context[:180]})" if payload.context else ""),
    )


@router.post("/scan/video", response_model=ScanResult)
async def scan_video(
    request: Request,
    file: UploadFile = File(...),
    context_text: str | None = Form(default=None),
) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    file_bytes = await file.read(settings.max_video_bytes + 1)
    if len(file_bytes) > settings.max_video_bytes:
        raise HTTPException(status_code=413, detail="Uploaded video exceeds the 25 MB size limit.")

    app_cfg = db.get_settings()
    filename = (file.filename or "clip.mp4").strip()[:100]
    try:
        return _execute_pipeline_and_save(
            scan_type="video",
            primary_agent_name="VideoDeepfakeAgent",
            primary_role="Keyframe Extraction, Visual Forensics & Deepfake Cue Analysis",
            detector_fn=lambda: analyze_video(
                file_bytes=file_bytes,
                filename=filename,
                context_text=context_text,
                use_ollama=bool(app_cfg.get("use_local_ollama", True)),
                preferred_vision_model=str(app_cfg.get("ollama_vision_model") or ""),
            ),
            input_summary=f"Video: {filename}",
            raw_input=f"Video: {filename}" + (f" | Context: {context_text[:180]}" if context_text else ""),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/qr-image", response_model=ScanResult)
async def scan_qr_image(
    request: Request,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    file_bytes = await file.read(settings.max_upload_bytes + 1)
    if len(file_bytes) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Uploaded QR image exceeds the 5 MB size limit.")
    filename = (file.filename or "qr.png").strip()[:100]
    try:
        return _execute_pipeline_and_save(
            scan_type="qr",
            primary_agent_name="ImageOcrQrAgent",
            primary_role="QR Code Decoder, Quishing & UPI Payment Trap Inspector",
            detector_fn=lambda: analyze_qr_image(file_bytes=file_bytes, filename=filename),
            input_summary=f"QR Image: {filename}",
            raw_input=f"QR Image: {filename}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/qr-text", response_model=ScanResult)
def scan_qr_text(payload: QrTextScanRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    return _execute_pipeline_and_save(
        scan_type="qr",
        primary_agent_name="ImageOcrQrAgent",
        primary_role="QR Payload, Quishing & UPI Payment Trap Inspector",
        detector_fn=lambda: analyze_qr_payload(payload.payload),
        input_summary=f"QR: {payload.payload[:120]}",
        raw_input=payload.payload,
    )


@router.post("/scan/demo", response_model=ScanResult)
def run_demo_scan(payload: DemoScanRequest, request: Request) -> dict[str, Any]:
    """Run a realistic end-to-end demo scan clearly labeled as a demo scenario."""
    scan_rate_limiter.check(_client_key(request))

    if payload.scenario == "phishing_url":
        sample = "http://paypa1-security-verify.xyz/login/update-kyc?redirect=http://evil-drop.click"
        return _execute_pipeline_and_save(
            "url", "UrlDomainAgent", "URL Lexical, Typosquatting & Redirect Analysis",
            lambda: analyze_url(sample, check_redirects=False),
            sample, sample, is_demo=True,
        )

    if payload.scenario == "safe_url":
        sample = "https://www.google.com/safetycenter/"
        return _execute_pipeline_and_save(
            "url", "UrlDomainAgent", "URL Lexical, Typosquatting & Redirect Analysis",
            lambda: analyze_url(sample, check_redirects=False),
            sample, sample, is_demo=True,
        )

    if payload.scenario == "bank_sms":
        sample = (
            "URGENT: Your SBI Bank KYC is suspended today! Your account will be blocked in 2 hours. "
            "Update PAN & OTP immediately at http://sbi-kyc-help.top/verify or call +91-9811002233."
        )
        return _execute_pipeline_and_save(
            "message", "MessageScamAgent", "SMS, WhatsApp & Social Engineering Analysis",
            lambda: analyze_message(sample, sender="+919811002233", check_embedded_urls=False),
            "Demo Bank KYC SMS Scam", sample, is_demo=True,
        )

    if payload.scenario == "fake_email":
        subj = "CONGRATULATIONS: Selected for Global Merit Scholarship & Campus Internship"
        snd = "National Scholarship Desk <scholarships-desk@gmail.com>"
        rep = "processing-verify@proton.me"
        hdrs = "Authentication-Results: spf=fail dkim=none dmarc=fail"
        body = (
            "Dear Student, You are shortlisted for a Rs 75,000 scholarship grant. "
            "Pay a refundable Rs 999 verification fee at http://merit-grant-verify.xyz/claim within 24 hours."
        )
        return _execute_pipeline_and_save(
            "email", "EmailSecurityAgent", "Sender Domain, Header Auth & Recruitment Analysis",
            lambda: analyze_email(body=body, subject=subj, sender=snd, reply_to=rep, headers_raw=hdrs, attachment_names="Grant_Offer_Form.html"),
            "Demo Email: Fake Scholarship Grant Lure", f"From: {snd} | {subj}", is_demo=True,
        )

    if payload.scenario == "fake_website":
        sample = "http://apple-support-verify-billing.icu/signin"

        def _fake_site():
            det = analyze_website(sample, allow_live_fetch=False)
            det["evidence"].append({
                "title": "Simulated Clone Page Form Signal (Demo)",
                "detail": "Demo simulation: fake Apple billing page requesting card CVV and Apple ID password.",
                "severity": "danger",
                "source": "demo_simulation",
            })
            det["base_score"] = max(det["base_score"], 86)
            return det

        return _execute_pipeline_and_save(
            "website", "UrlDomainAgent", "Website Content & Security Header Inspection",
            _fake_site, sample, sample, is_demo=True,
        )

    if payload.scenario == "fake_pdf_invoice":
        pdf_bytes = _generate_demo_pdf_bytes()
        return _execute_pipeline_and_save(
            "document", "DocumentAgent", "PDF/Document Safe Parser & Link Inspector",
            lambda: analyze_document(pdf_bytes, "demo_urgent_tax_notice.pdf"),
            "Demo PDF: Urgent Tax/KYC Notice", "demo_urgent_tax_notice.pdf", is_demo=True,
        )

    if payload.scenario == "scam_phone":
        return _execute_pipeline_and_save(
            "phone", "PhoneNumberAgent", "Number Format & Caller-Claim Inspection",
            lambda: analyze_phone_number(
                "+1-876-555-0199",
                context="Caller claimed to be bank fraud support asking for my 6-digit OTP to cancel a transfer.",
            ),
            "Demo Phone: +1-876-555-0199 (OTP Scam)",
            "+1-876-555-0199 — Bank fraud impersonation asking for OTP",
            is_demo=True,
        )

    if payload.scenario == "qr_upi_trap":
        upi_qr = "upi://pay?pa=refund-desk@okicici&pn=Customer%20Refund%20Claim&am=4999&tn=Scan%20to%20receive%20cashback"
        return _execute_pipeline_and_save(
            "qr", "ImageOcrQrAgent", "QR Payload & UPI Payment Trap Inspector",
            lambda: analyze_qr_payload(upi_qr),
            "Demo QR: Fake UPI Refund Collect Trap", upi_qr, is_demo=True,
        )

    if payload.scenario == "deepfake_video_cue":
        avi_bytes = _generate_demo_avi_bytes()
        return _execute_pipeline_and_save(
            "video", "VideoDeepfakeAgent", "Keyframe Extraction & Deepfake Cue Analysis",
            lambda: analyze_video(
                avi_bytes,
                filename="demo_crypto_giveaway.avi",
                context_text="Watch this urgent celebrity crypto giveaway! Send 0.1 BTC to double your money!",
                use_ollama=False,
            ),
            "Demo Video: Synthetic Crypto Giveaway Clip",
            "demo_crypto_giveaway.avi",
            is_demo=True,
        )

    # payment_screenshot
    png_bytes = _generate_demo_screenshot_png()
    demo_ocr_text = (
        "URGENT BANK SECURITY ALERT - KYC SUSPENDED\n"
        "Your bank account and UPI service will be BLOCKED within 2 hours.\n"
        "Complete verification immediately at: http://sbi-kyc-update-alert.xyz/otp\n"
        "Enter your 6-digit OTP and UPI PIN to avoid permanent freeze."
    )
    return _execute_pipeline_and_save(
        "screenshot", "ImageOcrQrAgent", "Image Sanitization, OCR & Forensics",
        lambda: analyze_screenshot(png_bytes, filename="demo_bank_alert.png", context_text=demo_ocr_text, use_ollama=False),
        "Demo Screenshot: Fake Bank KYC Alert", "Demo Screenshot (demo_bank_alert.png)", is_demo=True,
    )


@router.get("/scans")
def list_scans(
    q: str = Query(default="", max_length=200),
    scan_type: str = Query(default="all"),
    risk_level: str = Query(default="all"),
    sort: str = Query(default="newest"),
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=10, ge=1, le=50),
) -> dict[str, Any]:
    return db.list_scans(q=q, scan_type=scan_type, risk_level=risk_level, sort=sort, page=page, page_size=page_size)


@router.get("/scans/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return scan


@router.get("/scans/{scan_id}/ai-insight")
def stream_scan_ai_insight(scan_id: str) -> StreamingResponse:
    """Stream concise local Ollama plain-language insight asynchronously for instant-mode scans."""
    import json
    from app.ai.ollama_client import ollama_chat_stream

    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    app_cfg = db.get_settings()

    def _gen():
        if not app_cfg.get("use_local_ollama", True):
            yield f"data: {json.dumps({'type': 'skip', 'reason': 'ollama_disabled'})}\n\n"
            return
        ol = inspect_ollama(preferred_text=str(app_cfg.get("ollama_text_model") or ""))
        model = ol.get("selected_text_model", "")
        if not ol["service_running"] or not model:
            yield f"data: {json.dumps({'type': 'skip', 'reason': 'ollama_unavailable'})}\n\n"
            return

        ev_titles = ", ".join(e.get("title", "") for e in (scan.get("evidence") or [])[:4]) or "none"
        prompt = (
            f"Explain this FraudHunt {scan['scan_type']} scan to a non-technical user in 2 crisp sentences "
            f"(why risky or what to verify, never guarantee 100% safety).\n"
            f"Risk: {scan['risk_level']} ({scan['risk_score']}/100) | Category: {scan['scam_category']}\n"
            f"Input: {str(scan['raw_preview'])[:180]}\n"
            f"Signals: {ev_titles}"
        )
        yield f"data: {json.dumps({'type': 'meta', 'model': model})}\n\n"
        chunks: list[str] = []
        for ev in ollama_chat_stream(
            messages=[{"role": "user", "content": prompt}],
            model_name=model,
            host=ol["host"],
            num_predict=95,
        ):
            if ev.get("token"):
                chunks.append(ev["token"])
                yield f"data: {json.dumps({'type': 'token', 'token': ev['token']})}\n\n"
            elif ev.get("error"):
                yield f"data: {json.dumps({'type': 'error', 'error': ev['error']})}\n\n"
                return

        text = "".join(chunks).strip()
        if text:
            mode_label = f"ollama ({model}) (demo)" if scan.get("is_demo") else f"ollama ({model})"
            db.update_scan_ai_insight(scan_id, text, mode_label)
            yield f"data: {json.dumps({'type': 'done', 'explanation': text, 'analysis_mode': mode_label})}\n\n"

    return StreamingResponse(_gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@router.get("/scans/{scan_id}/report")
def download_scan_report(
    scan_id: str,
    fmt: Literal["html", "txt", "json"] = Query(default="html"),
) -> Response:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    if fmt == "json":
        body = build_json_report(scan)
        media_type = "application/json"
        ext = "json"
    elif fmt == "txt":
        body = build_text_report(scan)
        media_type = "text/plain; charset=utf-8"
        ext = "txt"
    else:
        body = build_html_report(scan)
        media_type = "text/html; charset=utf-8"
        ext = "html"

    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="fraudhunt-report-{scan_id}.{ext}"'},
    )


@router.post("/report/export")
def export_ephemeral_report(
    scan: ScanResult,
    fmt: Literal["html", "txt", "json"] = Query(default="html"),
) -> Response:
    scan_dict = scan.model_dump()
    if fmt == "json":
        body = build_json_report(scan_dict)
        media_type = "application/json"
        ext = "json"
    elif fmt == "txt":
        body = build_text_report(scan_dict)
        media_type = "text/plain; charset=utf-8"
        ext = "txt"
    else:
        body = build_html_report(scan_dict)
        media_type = "text/html; charset=utf-8"
        ext = "html"

    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="fraudhunt-report-{scan.id}.{ext}"'},
    )


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str) -> dict[str, Any]:
    deleted = db.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return {"deleted": True, "id": scan_id}


@router.delete("/scans")
def clear_scan_history() -> dict[str, Any]:
    count = db.clear_scans()
    return {"cleared": True, "deleted_count": count}


@router.get("/dashboard")
def dashboard_stats() -> dict[str, Any]:
    return db.get_dashboard_stats()


@router.post("/reports")
def create_scam_report(payload: ScamReportRequest, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    summary_val = payload.content_summary.strip()
    if payload.report_type not in {"phone", "url", "website", "qr"}:
        summary_val = redact_sensitive_text(summary_val)
    report = {
        "id": f"rep_{uuid.uuid4().hex[:12]}",
        "scan_id": payload.scan_id,
        "report_type": payload.report_type,
        "content_summary": summary_val,
        "scam_category": payload.scam_category,
        "description": redact_sensitive_text(payload.description),
        "reporter_contact": payload.reporter_contact,
        "status": "received",
        "created_at": utc_now_iso(),
    }
    db.save_report(report)
    return report


@router.get("/reports")
def list_scam_reports() -> dict[str, Any]:
    return {"items": db.list_reports()}


@router.get("/education")
def get_education_guides(
    q: str = Query(default="", max_length=120),
    category: str = Query(default="all", max_length=80),
) -> dict[str, Any]:
    categories = sorted({g["category"] for g in EDUCATION_GUIDES})
    return {
        "items": search_education_guides(query=q, category=category),
        "categories": categories,
    }


@router.get("/settings")
def get_app_settings() -> dict[str, Any]:
    return db.get_settings()


@router.put("/settings")
def update_app_settings(payload: AppSettingsUpdate) -> dict[str, Any]:
    updates = payload.model_dump(exclude_none=True)
    return db.update_settings(updates)


# ==================== FRAUDHUNT AI CHATBOT & EXPORTS ====================

@router.get("/chat/conversations")
def list_chat_conversations() -> dict[str, Any]:
    return {"items": db.list_conversations()}


@router.post("/chat/conversations")
def create_chat_conversation(payload: ChatConversationCreate) -> dict[str, Any]:
    conv_id = f"chat_{uuid.uuid4().hex[:12]}"
    title = (payload.title or "").strip() or "New Fraud Analysis Chat"
    return db.create_conversation(
        conv_id=conv_id,
        title=title,
        linked_scan_id=payload.linked_scan_id,
        language=payload.language,
    )


@router.patch("/chat/conversations/{conv_id}")
def update_chat_conversation(conv_id: str, payload: ChatConversationUpdate) -> dict[str, Any]:
    updated = db.update_conversation(
        conv_id=conv_id,
        title=payload.title,
        linked_scan_id=payload.linked_scan_id,
        language=payload.language,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return updated


@router.delete("/chat/conversations/{conv_id}")
def delete_chat_conversation(conv_id: str) -> dict[str, Any]:
    if not db.delete_conversation(conv_id):
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return {"deleted": True, "id": conv_id}


@router.get("/chat/conversations/{conv_id}/messages")
def get_chat_messages(conv_id: str) -> dict[str, Any]:
    conv = db.get_conversation(conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return {"conversation": conv, "messages": db.list_chat_messages(conv_id)}


@router.delete("/chat/conversations/{conv_id}/messages")
def clear_chat_messages(conv_id: str) -> dict[str, Any]:
    if not db.get_conversation(conv_id):
        raise HTTPException(status_code=404, detail="Conversation not found.")
    count = db.clear_chat_messages(conv_id)
    return {"cleared": True, "deleted_count": count}


@router.post("/chat/conversations/{conv_id}/send")
async def post_chat_message(
    conv_id: str,
    request: Request,
    message: str = Form(default=""),
    scan_id: str | None = Form(default=None),
    language: str | None = Form(default=None),
    file: UploadFile | None = File(default=None),
) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    file_bytes: bytes | None = None
    filename: str | None = None
    if file is not None and (file.filename or "").strip():
        file_bytes = await file.read(settings.max_document_bytes + 1)
        if len(file_bytes) > settings.max_document_bytes:
            raise HTTPException(status_code=413, detail="Chat attachment exceeds maximum size limit.")
        filename = file.filename
    try:
        return send_chat_turn(
            conv_id=conv_id,
            user_text=message,
            scan_id=scan_id,
            language=language,
            attachment_bytes=file_bytes,
            attachment_filename=filename,
        )
    except ValueError as exc:
        code = 404 if "not found" in str(exc).lower() else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.post("/chat/conversations/{conv_id}/send-stream")
async def post_chat_message_stream(
    conv_id: str,
    request: Request,
    message: str = Form(default=""),
    scan_id: str | None = Form(default=None),
    language: str | None = Form(default=None),
    file: UploadFile | None = File(default=None),
) -> StreamingResponse:
    scan_rate_limiter.check(_client_key(request))
    file_bytes: bytes | None = None
    filename: str | None = None
    if file is not None and (file.filename or "").strip():
        file_bytes = await file.read(settings.max_document_bytes + 1)
        if len(file_bytes) > settings.max_document_bytes:
            raise HTTPException(status_code=413, detail="Chat attachment exceeds maximum size limit.")
        filename = file.filename
    if not db.get_conversation(conv_id):
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return StreamingResponse(
        stream_chat_turn_sse(
            conv_id=conv_id,
            user_text=message,
            scan_id=scan_id,
            language=language,
            attachment_bytes=file_bytes,
            attachment_filename=filename,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/chat/conversations/{conv_id}/regenerate")
def post_chat_regenerate(conv_id: str, request: Request) -> dict[str, Any]:
    scan_rate_limiter.check(_client_key(request))
    try:
        return regenerate_last_turn(conv_id)
    except ValueError as exc:
        code = 404 if "not found" in str(exc).lower() else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.get("/chat/conversations/{conv_id}/export")
def export_chat_transcript(
    conv_id: str,
    fmt: Literal["pdf", "txt", "json"] = Query(default="pdf"),
) -> Response:
    conv = db.get_conversation(conv_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    messages = db.list_chat_messages(conv_id)

    if fmt == "json":
        body: bytes | str = build_chat_json(conv, messages)
        media_type = "application/json"
    elif fmt == "txt":
        body = build_chat_txt(conv, messages)
        media_type = "text/plain; charset=utf-8"
    else:
        body = build_chat_pdf(conv, messages)
        media_type = "application/pdf"

    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="fraudhunt-chat-{conv_id}.{fmt}"'},
    )

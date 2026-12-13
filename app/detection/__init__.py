"""Detection module exports for FraudHunt v2."""

from .document_scanner import analyze_document
from .email_scanner import analyze_email
from .message_scanner import analyze_message
from .phone_scanner import analyze_phone_number
from .qr_scanner import analyze_qr_image, analyze_qr_payload
from .screenshot_scanner import analyze_screenshot
from .ssrf_guard import check_public_host, normalize_url, safe_fetch_url
from .url_scanner import analyze_url
from .video_scanner import analyze_video
from .website_scanner import analyze_website

__all__ = [
    "analyze_document",
    "analyze_email",
    "analyze_message",
    "analyze_phone_number",
    "analyze_qr_image",
    "analyze_qr_payload",
    "analyze_screenshot",
    "check_public_host",
    "normalize_url",
    "safe_fetch_url",
    "analyze_url",
    "analyze_video",
    "analyze_website",
]

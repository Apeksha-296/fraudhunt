"""Security utilities: rate limiting, privacy redaction, and HTTP security headers."""

from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

# Patterns for optional privacy redaction before persisting scan previews
_OTP_PATTERN = re.compile(r"\b(\d{4,8})\b")
_CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_EMAIL_PATTERN = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_PATTERN = re.compile(r"(?<!\d)(\+?\d[\d\s\-()]{7,}\d)(?!\d)")


def redact_sensitive_text(text: str) -> str:
    """Mask potential PII (emails, phone numbers, card numbers, OTP-like digits) for storage."""
    if not text:
        return text
    redacted = _CARD_PATTERN.sub("[REDACTED-CARD]", text)
    redacted = _EMAIL_PATTERN.sub(r"\1***\2", redacted)
    redacted = _PHONE_PATTERN.sub("[REDACTED-PHONE]", redacted)

    def _mask_code(match: re.Match[str]) -> str:
        val = match.group(1)
        # Keep 4-digit years like 2024-2029 readable, mask likely OTPs/PINs
        if len(val) == 4 and val.startswith(("19", "20")):
            return val
        return "*" * len(val)

    return _OTP_PATTERN.sub(_mask_code, redacted)


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding window rate limiter."""

    def __init__(self, max_requests: int = 45, window_seconds: int = 60) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Please wait a moment before running another scan.",
                )
            bucket.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP headers to all responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        return response

"""Pydantic schemas for FraudHunt API requests and responses."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator

ScanType = Literal["url", "message", "email", "screenshot", "website", "document", "phone", "video", "qr"]
RiskLevel = Literal["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
ConfidenceLevel = Literal["Low", "Medium", "High"]


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Suspicious URL to inspect")

    @field_validator("url")
    @classmethod
    def clean_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty")
        return cleaned


class MessageScanRequest(BaseModel):
    message: str = Field(..., min_length=4, max_length=12000, description="SMS, email, or chat message text")
    sender: str | None = Field(default=None, max_length=160, description="Optional sender name, handle, or phone")

    @field_validator("message")
    @classmethod
    def clean_message(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 4:
            raise ValueError("Message must contain at least 4 characters")
        return cleaned


class EmailScanRequest(BaseModel):
    subject: str | None = Field(default=None, max_length=300, description="Email subject line")
    sender: str | None = Field(default=None, max_length=240, description="From header or sender email address")
    reply_to: str | None = Field(default=None, max_length=240, description="Optional Reply-To address")
    headers_raw: str | None = Field(default=None, max_length=8000, description="Optional raw email headers (SPF/DKIM/DMARC)")
    body: str = Field(..., min_length=4, max_length=20000, description="Email body text or .eml content")
    attachment_names: str | None = Field(default=None, max_length=500, description="Optional comma-separated attachment filenames")

    @field_validator("body")
    @classmethod
    def clean_body(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 4:
            raise ValueError("Email body must contain at least 4 characters")
        return cleaned


class WebsiteScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Website URL or domain to inspect")
    allow_live_fetch: bool | None = Field(
        default=None,
        description="Optional override for safe server-side inspection when permitted by settings",
    )

    @field_validator("url")
    @classmethod
    def clean_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Website URL cannot be empty")
        return cleaned


class PhoneScanRequest(BaseModel):
    phone_number: str = Field(..., min_length=5, max_length=40, description="Suspicious phone number")
    context: str | None = Field(default=None, max_length=2000, description="Optional caller claim or SMS context")

    @field_validator("phone_number")
    @classmethod
    def clean_phone(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("Phone number is too short")
        return cleaned


class QrTextScanRequest(BaseModel):
    payload: str = Field(..., min_length=3, max_length=4096, description="Decoded QR code URL or payment URI")

    @field_validator("payload")
    @classmethod
    def clean_payload(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("QR payload cannot be empty")
        return cleaned


class DemoScanRequest(BaseModel):
    scenario: Literal[
        "phishing_url",
        "bank_sms",
        "fake_email",
        "fake_website",
        "payment_screenshot",
        "safe_url",
        "fake_pdf_invoice",
        "scam_phone",
        "qr_upi_trap",
        "deepfake_video_cue",
    ]


class OllamaPullRequest(BaseModel):
    model: str = Field(..., min_length=2, max_length=80)
    confirm_permission: bool = Field(
        default=False,
        description="Must be explicitly true to authorize downloading a local Ollama model",
    )


class EvidenceItem(BaseModel):
    title: str
    detail: str
    severity: Literal["info", "warning", "danger", "positive"] = "info"
    source: str = "heuristic"


class AgentStepBreakdown(BaseModel):
    agent_name: str
    role: str
    status: Literal["completed", "fallback", "unavailable", "skipped"] = "completed"
    confidence: int = Field(default=60, ge=0, le=100)
    summary: str
    duration_ms: int = 0
    findings_count: int = 0


class ScanResult(BaseModel):
    id: str
    scan_type: ScanType
    input_summary: str
    raw_preview: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    confidence_score: int = Field(default=65, ge=0, le=100)
    confidence_level: ConfidenceLevel = "Medium"
    confidence_reason: str = ""
    scam_category: str
    summary: str
    explanation: str
    evidence: list[EvidenceItem]
    assumptions: list[str]
    unavailable_data: list[str]
    recommendations: list[str]
    safe_practices: list[str] = Field(default_factory=list)
    agent_breakdown: list[AgentStepBreakdown] = Field(default_factory=list)
    extracted_text: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    analysis_mode: str
    is_demo: bool = False
    saved_to_history: bool = True
    created_at: str


class ScamReportRequest(BaseModel):
    scan_id: str | None = Field(default=None, max_length=64)
    report_type: ScanType | Literal["other"] = "other"
    content_summary: str = Field(..., min_length=3, max_length=500)
    scam_category: str = Field(..., min_length=2, max_length=120)
    description: str = Field(..., min_length=5, max_length=3000)
    reporter_contact: str | None = Field(default=None, max_length=160)

    @field_validator("content_summary", "scam_category", "description")
    @classmethod
    def strip_required(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned


class AppSettingsUpdate(BaseModel):
    redact_sensitive_data: bool | None = None
    store_scan_history: bool | None = None
    allow_live_website_fetch: bool | None = None
    use_local_ollama: bool | None = None
    fast_scan_mode: bool | None = None
    ollama_text_model: str | None = None
    ollama_vision_model: str | None = None
    theme: Literal["light", "dark", "system"] | None = None


class ChatConversationCreate(BaseModel):
    title: str | None = Field(default=None, max_length=140)
    linked_scan_id: str | None = Field(default=None, max_length=64)
    language: Literal["English", "Hindi", "Kannada"] = "English"


class ChatConversationUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=140)
    linked_scan_id: str | None = Field(default=None, max_length=64)
    language: Literal["English", "Hindi", "Kannada"] | None = None


class ChatSendRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=8000)
    scan_id: str | None = Field(default=None, max_length=64)
    language: Literal["English", "Hindi", "Kannada"] | None = None

"""Server-side configuration loader for FraudHunt."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _default_db_path() -> Path:
    env_path = os.getenv("FRAUDHUNT_DB_PATH", "").strip()
    if env_path:
        p = Path(env_path)
        return p if p.is_absolute() else BASE_DIR / p
    if os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
        return Path("/tmp/fraudhunt.db")
    return BASE_DIR / "data/fraudhunt.db"


@dataclass(frozen=True)
class Settings:
    """Immutable application settings sourced from environment variables."""

    app_name: str = "FraudHunt"
    app_version: str = "2.0.0"
    env: str = os.getenv("FRAUDHUNT_ENV", "development")
    host: str = os.getenv("FRAUDHUNT_HOST", "127.0.0.1")
    port: int = int(os.getenv("FRAUDHUNT_PORT", "8000"))
    db_path: Path = _default_db_path()
    rate_limit_per_min: int = int(os.getenv("FRAUDHUNT_RATE_LIMIT_PER_MIN", "45"))
    max_upload_bytes: int = int(os.getenv("FRAUDHUNT_MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))
    max_document_bytes: int = int(os.getenv("FRAUDHUNT_MAX_DOCUMENT_BYTES", str(10 * 1024 * 1024)))
    max_video_bytes: int = int(os.getenv("FRAUDHUNT_MAX_VIDEO_BYTES", str(25 * 1024 * 1024)))
    max_fetch_bytes: int = 512 * 1024  # 512 KB cap for safe website inspection
    fetch_timeout_seconds: float = 3.0

    # Local or remote Ollama settings (credentials remain server-side)
    ollama_host: str = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").strip().rstrip("/")
    ollama_api_key: str = os.getenv("OLLAMA_API_KEY", "").strip()
    ollama_basic_auth_user: str = os.getenv("OLLAMA_BASIC_AUTH_USER", "")
    ollama_basic_auth_password: str = os.getenv("OLLAMA_BASIC_AUTH_PASSWORD", "")
    ollama_cf_access_client_id: str = os.getenv("OLLAMA_CF_ACCESS_CLIENT_ID", "").strip()
    ollama_cf_access_client_secret: str = os.getenv("OLLAMA_CF_ACCESS_CLIENT_SECRET", "").strip()
    ollama_text_model: str = os.getenv("OLLAMA_TEXT_MODEL", "").strip()
    ollama_vision_model: str = os.getenv("OLLAMA_VISION_MODEL", "").strip()

    # Optional external AI keys (never sent to frontend)
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "").strip()
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()

    # Optional external threat intel keys
    google_safe_browsing_api_key: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    google_web_risk_api_key: str = os.getenv("GOOGLE_WEB_RISK_API_KEY", "").strip()
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()


settings = Settings()

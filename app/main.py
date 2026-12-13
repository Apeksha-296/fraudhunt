"""FraudHunt FastAPI Entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from threading import Thread

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.ai.ollama_client import warmup_ollama_model
from app.config import settings
from app.db import db
from app.routes.api import router as api_router
from app.security import SecurityHeadersMiddleware

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init()
    cfg = db.get_settings()
    if cfg.get("use_local_ollama", True):
        Thread(
            target=warmup_ollama_model,
            args=(str(cfg.get("ollama_text_model") or ""),),
            daemon=True,
        ).start()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Unified Fraud Detection & Prevention Platform",
        lifespan=lifespan,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(api_router)

    if FRONTEND_DIR.exists():
        app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index():
            return FileResponse(FRONTEND_DIR / "index.html")

    return app


app = create_app()

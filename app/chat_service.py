"""FraudHunt AI Chatbot Orchestration Service (Real Ollama Integration + Multimodal File Extraction)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from app.ai.ollama_client import inspect_ollama, ollama_chat, ollama_chat_stream
from app.config import settings
from app.db import db, utc_now_iso
from app.detection.document_scanner import SUPPORTED_DOC_EXTENSIONS, analyze_document
from app.detection.screenshot_scanner import ALLOWED_FORMATS, analyze_screenshot

LANGUAGE_GUIDANCE = {
    "English": "Respond clearly in simple, everyday English.",
    "Hindi": "Respond in clear, simple Hindi (Devanagari script; keep technical terms understandable).",
    "Kannada": "Respond in clear, simple Kannada (ಕನ್ನಡ ಲಿಪಿ; keep technical terms understandable).",
}


def extract_chat_attachment(file_bytes: bytes, filename: str) -> dict[str, Any]:
    """
    Safely parse uploaded image (PNG/JPEG/WEBP) or document (PDF/DOCX/TXT/EML/CSV/HTML/MD)
    for chatbot inspection using FraudHunt's OCR and document scanners without executing files.
    """
    clean_name = Path(filename or "upload").name[:120]
    ext = Path(clean_name).suffix.lower()

    if ext in {".png", ".jpg", ".jpeg", ".webp"}:
        if len(file_bytes) > settings.max_upload_bytes:
            raise ValueError("Uploaded image exceeds the 5 MB attachment limit.")
        res = analyze_screenshot(file_bytes, filename=clean_name, use_ollama=False)
        return {
            "attachment_name": clean_name,
            "attachment_type": "image",
            "extracted_text": (res.get("extracted_text") or "").strip(),
            "heuristic_summary": (
                f"OCR/Image Heuristic Score: {res['base_score']}/100 ({res['scam_category']}). "
                f"OCR Source: {res['metadata'].get('ocr_source', 'none')}."
            ),
            "evidence": res.get("evidence", [])[:5],
        }

    if ext in SUPPORTED_DOC_EXTENSIONS:
        res = analyze_document(file_bytes, filename=clean_name)
        return {
            "attachment_name": clean_name,
            "attachment_type": f"document ({ext})",
            "extracted_text": (res.get("extracted_text") or "").strip(),
            "heuristic_summary": (
                f"Document Heuristic Score: {res['base_score']}/100 ({res['scam_category']}). "
                f"Links found: {len(res['metadata'].get('links_found', []))}."
            ),
            "evidence": res.get("evidence", [])[:5],
        }

    supported_list = ", ".join(sorted(SUPPORTED_DOC_EXTENSIONS | {".png", ".jpg", ".jpeg", ".webp"}))
    raise ValueError(f"Unsupported chat attachment format '{ext}'. Supported: {supported_list}.")


def _build_system_prompt(scan_context: dict[str, Any] | None, language: str) -> str:
    lang_note = LANGUAGE_GUIDANCE.get(language, LANGUAGE_GUIDANCE["English"])
    base = (
        "You are FraudHunt AI, a fast cybersecurity assistant helping non-technical users check SMS, emails, URLs, jobs, payments, screenshots, PDFs, and calls. "
        "Keep answers crisp (2-4 short sentences or 3 bullets max). Cite detected clues honestly; never invent WHOIS/owner facts or promise 100% safety. "
        f"{lang_note}"
    )

    if scan_context:
        ev_brief = [
            f"- [{e.get('severity', 'info').upper()}] {e.get('title')}: {e.get('detail')}"
            for e in scan_context.get("evidence", [])[:6]
        ]
        scan_block = (
            "\n\nACTIVE FRAUDHUNT SCAN CONTEXT (use this to answer follow-up questions accurately):\n"
            f"Scan ID: {scan_context.get('id')}\n"
            f"Channel: {scan_context.get('scan_type')}\n"
            f"Risk: {scan_context.get('risk_level')} ({scan_context.get('risk_score')}/100) | Confidence: {scan_context.get('confidence_level')} ({scan_context.get('confidence_score')}%)\n"
            f"Category: {scan_context.get('scam_category')}\n"
            f"Input Preview: {scan_context.get('raw_preview')}\n"
            f"Summary: {scan_context.get('summary')}\n"
            f"Evidence:\n" + ("\n".join(ev_brief) if ev_brief else "- None")
        )
        if scan_context.get("extracted_text"):
            scan_block += f"\nExtracted Text:\n{str(scan_context['extracted_text'])[:1500]}"
        base += scan_block

    return base


def _build_ollama_context_and_check(
    conv: dict[str, Any],
    override_scan_id: str | None = None,
    override_language: str | None = None,
) -> tuple[list[dict[str, str]] | None, str | None, str | None, str | None, str | None]:
    """Return (messages, host, model_name, err_code, err_message)."""
    app_cfg = db.get_settings()
    language = override_language or conv.get("language") or "English"
    scan_id = override_scan_id or conv.get("linked_scan_id")
    scan_context = db.get_scan(scan_id) if scan_id else None

    system_prompt = _build_system_prompt(scan_context, language)
    history = db.list_chat_messages(conv["id"])

    ollama_messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
    recent = history[-6:]
    for idx, msg in enumerate(recent):
        if msg["role"] not in {"user", "assistant"} or msg.get("status") == "error":
            continue
        content = msg["content"]
        if msg.get("attachment_name"):
            limit = 1800 if idx == len(recent) - 1 else 700
            att_body = (msg.get("attachment_text") or "")[:limit]
            content = f"{content}\n\n[Attached File: {msg['attachment_name']}]\n{att_body}"
        ollama_messages.append({"role": msg["role"], "content": content})

    if not app_cfg.get("use_local_ollama", True):
        return (
            None, None, None, "ollama_disabled_in_settings",
            "Local Ollama integration is disabled in Settings. Enable 'Use Local Ollama AI' to chat with FraudHunt AI.",
        )

    status = inspect_ollama(preferred_text=str(app_cfg.get("ollama_text_model") or ""))
    if not status["service_running"]:
        return (
            None, None, None, status.get("error") or "service_unavailable",
            "Local Ollama service is currently unavailable. Please start Ollama (http://localhost:11434) and click Regenerate.",
        )

    model_name = status.get("selected_text_model", "")
    if not model_name:
        return (
            None, None, None, "no_models_installed",
            "Ollama is running, but no local LLM model is installed yet. Install llama3.2:1b in Settings first.",
        )

    return ollama_messages, status["host"], model_name, None, None


def _call_ollama_for_conversation(
    conv: dict[str, Any],
    override_scan_id: str | None = None,
    override_language: str | None = None,
) -> dict[str, Any]:
    ollama_messages, host, model_name, err_code, err_msg = _build_ollama_context_and_check(
        conv, override_scan_id=override_scan_id, override_language=override_language,
    )
    if err_msg or ollama_messages is None or not host or not model_name:
        err_record = db.add_chat_message({
            "id": f"msg_{uuid.uuid4().hex[:12]}",
            "conversation_id": conv["id"],
            "role": "assistant",
            "content": err_msg or "Ollama unavailable.",
            "status": "error",
            "error_detail": err_code or "unavailable",
            "created_at": utc_now_iso(),
        })
        return {"ok": False, "error": err_msg, "assistant_message": err_record}

    reply_text, err = ollama_chat(
        messages=ollama_messages,
        model_name=model_name,
        host=host,
        timeout=65.0,
    )
    if reply_text is None:
        err_out = err or f"Ollama model '{model_name}' failed to generate a response."
        err_record = db.add_chat_message({
            "id": f"msg_{uuid.uuid4().hex[:12]}",
            "conversation_id": conv["id"],
            "role": "assistant",
            "content": err_out,
            "model_name": model_name,
            "status": "error",
            "error_detail": err_out,
            "created_at": utc_now_iso(),
        })
        return {"ok": False, "error": err_out, "assistant_message": err_record}

    assistant_record = db.add_chat_message({
        "id": f"msg_{uuid.uuid4().hex[:12]}",
        "conversation_id": conv["id"],
        "role": "assistant",
        "content": reply_text,
        "model_name": model_name,
        "status": "ok",
        "created_at": utc_now_iso(),
    })
    return {"ok": True, "assistant_message": assistant_record, "model": model_name}


def _persist_user_chat_turn(
    conv_id: str,
    user_text: str,
    scan_id: str | None = None,
    language: str | None = None,
    attachment_bytes: bytes | None = None,
    attachment_filename: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    conv = db.get_conversation(conv_id)
    if not conv:
        raise ValueError("Conversation not found.")

    cleaned_text = user_text.strip()
    if not cleaned_text and not attachment_bytes:
        raise ValueError("Please enter a message or attach a file.")
    if not cleaned_text:
        cleaned_text = f"Please analyze this attached file ({attachment_filename}) for fraud or scam indicators."

    if scan_id and not conv.get("linked_scan_id"):
        conv = db.update_conversation(conv_id, linked_scan_id=scan_id) or conv
    if language and language != conv.get("language"):
        conv = db.update_conversation(conv_id, language=language) or conv

    if conv.get("message_count", 0) == 0 and conv.get("title") in {"New Fraud Analysis Chat", "Untitled Chat"}:
        auto_title = cleaned_text.splitlines()[0][:55].strip()
        if len(cleaned_text) > 55:
            auto_title += "..."
        conv = db.update_conversation(conv_id, title=auto_title) or conv

    att_info: dict[str, Any] | None = None
    att_text_stored: str | None = None
    if attachment_bytes is not None and attachment_filename:
        att_info = extract_chat_attachment(attachment_bytes, attachment_filename)
        parts = [att_info["heuristic_summary"]]
        if att_info["extracted_text"]:
            parts.append(f"Extracted Text:\n{att_info['extracted_text'][:4000]}")
        else:
            parts.append("No text could be extracted automatically from this attachment.")
        att_text_stored = "\n".join(parts)

    user_msg = db.add_chat_message({
        "id": f"msg_{uuid.uuid4().hex[:12]}",
        "conversation_id": conv_id,
        "role": "user",
        "content": cleaned_text,
        "attachment_name": att_info["attachment_name"] if att_info else None,
        "attachment_type": att_info["attachment_type"] if att_info else None,
        "attachment_text": att_text_stored,
        "status": "ok",
        "created_at": utc_now_iso(),
    })
    return conv, user_msg


def send_chat_turn(
    conv_id: str,
    user_text: str,
    scan_id: str | None = None,
    language: str | None = None,
    attachment_bytes: bytes | None = None,
    attachment_filename: str | None = None,
) -> dict[str, Any]:
    """Persist user message (+ optional OCR/doc attachment), query real Ollama, and return turn result."""
    conv, user_msg = _persist_user_chat_turn(
        conv_id=conv_id,
        user_text=user_text,
        scan_id=scan_id,
        language=language,
        attachment_bytes=attachment_bytes,
        attachment_filename=attachment_filename,
    )
    result = _call_ollama_for_conversation(conv, override_scan_id=scan_id, override_language=language)
    return {"conversation": db.get_conversation(conv_id), "user_message": user_msg, **result}


def stream_chat_turn_sse(
    conv_id: str,
    user_text: str,
    scan_id: str | None = None,
    language: str | None = None,
    attachment_bytes: bytes | None = None,
    attachment_filename: str | None = None,
):
    """Yield SSE events (`user`, `token`, `done` / `error`) for instant low-latency AI chat UI."""
    conv, user_msg = _persist_user_chat_turn(
        conv_id=conv_id,
        user_text=user_text,
        scan_id=scan_id,
        language=language,
        attachment_bytes=attachment_bytes,
        attachment_filename=attachment_filename,
    )
    yield f"data: {json.dumps({'type': 'user', 'user_message': user_msg})}\n\n"

    ollama_messages, host, model_name, err_code, err_msg = _build_ollama_context_and_check(
        conv, override_scan_id=scan_id, override_language=language,
    )
    if err_msg or ollama_messages is None or not host or not model_name:
        err_record = db.add_chat_message({
            "id": f"msg_{uuid.uuid4().hex[:12]}",
            "conversation_id": conv_id,
            "role": "assistant",
            "content": err_msg or "Ollama unavailable.",
            "status": "error",
            "error_detail": err_code or "unavailable",
            "created_at": utc_now_iso(),
        })
        yield f"data: {json.dumps({'type': 'error', 'error': err_msg, 'assistant_message': err_record})}\n\n"
        return

    yield f"data: {json.dumps({'type': 'meta', 'model': model_name})}\n\n"
    full_chunks: list[str] = []
    for ev in ollama_chat_stream(ollama_messages, model_name=model_name, host=host):
        if ev.get("token"):
            full_chunks.append(ev["token"])
            yield f"data: {json.dumps({'type': 'token', 'token': ev['token']})}\n\n"
        elif ev.get("error"):
            err_record = db.add_chat_message({
                "id": f"msg_{uuid.uuid4().hex[:12]}",
                "conversation_id": conv_id,
                "role": "assistant",
                "content": ev["error"],
                "model_name": model_name,
                "status": "error",
                "error_detail": ev["error"],
                "created_at": utc_now_iso(),
            })
            yield f"data: {json.dumps({'type': 'error', 'error': ev['error'], 'assistant_message': err_record})}\n\n"
            return

    final_text = "".join(full_chunks).strip() or "No response content generated."
    assistant_record = db.add_chat_message({
        "id": f"msg_{uuid.uuid4().hex[:12]}",
        "conversation_id": conv_id,
        "role": "assistant",
        "content": final_text,
        "model_name": model_name,
        "status": "ok",
        "created_at": utc_now_iso(),
    })
    yield f"data: {json.dumps({'type': 'done', 'assistant_message': assistant_record})}\n\n"


def regenerate_last_turn(conv_id: str) -> dict[str, Any]:
    """Remove the latest assistant reply (or error) and re-run real Ollama on the last user message."""
    conv = db.get_conversation(conv_id)
    if not conv:
        raise ValueError("Conversation not found.")
    msgs = db.list_chat_messages(conv_id)
    if not msgs:
        raise ValueError("No messages in this conversation to regenerate.")

    if msgs[-1]["role"] == "assistant":
        db.delete_chat_message(msgs[-1]["id"])
        msgs = msgs[:-1]

    if not any(m["role"] == "user" for m in msgs):
        raise ValueError("No user prompt found to regenerate from.")

    result = _call_ollama_for_conversation(conv)
    return {
        "conversation": db.get_conversation(conv_id),
        **result,
    }


# Silence unused import warning for ALLOWED_FORMATS documented check
_ = ALLOWED_FORMATS

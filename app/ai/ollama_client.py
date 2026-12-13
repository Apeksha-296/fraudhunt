"""Ollama service diagnostics, chat, and structured JSON client."""

from __future__ import annotations

import base64
import json
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import settings

_OLLAMA_CACHE: dict[str, Any] = {
    "ts": 0.0,
    "host": None,
    "raw_models": [],
    "loaded_models": [],
    "version": None,
    "error": None,
}
_LAST_INFERENCE_CHECK: dict[str, Any] = {"ok": None, "model": None, "ts": 0.0, "error": None}

VISION_MODEL_HINTS = ("vision", "llava", "moondream", "minicpm-v", "bakllava", "qwen2-vl", "qwen2.5vl", "gemma3")


def _request_headers() -> dict[str, str]:
    """Return server-side auth headers for Ollama Cloud or a protected remote server."""
    headers: dict[str, str] = {}
    if settings.ollama_api_key:
        headers["Authorization"] = f"Bearer {settings.ollama_api_key}"
    elif settings.ollama_basic_auth_user or settings.ollama_basic_auth_password:
        raw_credentials = f"{settings.ollama_basic_auth_user}:{settings.ollama_basic_auth_password}"
        encoded = base64.b64encode(raw_credentials.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"
    if settings.ollama_cf_access_client_id and settings.ollama_cf_access_client_secret:
        headers["CF-Access-Client-Id"] = settings.ollama_cf_access_client_id
        headers["CF-Access-Client-Secret"] = settings.ollama_cf_access_client_secret
    return headers


def _is_ollama_cloud(host: str | None = None) -> bool:
    hostname = urlparse(host or settings.ollama_host).hostname
    return hostname in {"ollama.com", "www.ollama.com"}


def _parse_model_json(raw_text: str) -> dict[str, Any] | None:
    """Parse JSON output, allowing a cloud model to wrap the object in prose or fences."""
    try:
        data = json.loads(raw_text)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        start = raw_text.find("{")
        if start < 0:
            return None
        try:
            data, _ = json.JSONDecoder().raw_decode(raw_text[start:])
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

RECOMMENDED_MODELS: list[dict[str, str]] = [
    {
        "name": "llama3.2:1b",
        "purpose": "text",
        "size_hint": "~1.3 GB",
        "description": "Ultra-lightweight instruction model tailored for 8 GB RAM laptops and fast scam reasoning.",
    },
    {
        "name": "qwen2.5:1.5b",
        "purpose": "text",
        "size_hint": "~1.0 GB",
        "description": "Compact multilingual model (~986 MB) with strong JSON output and English/Hindi phrasing.",
    },
    {
        "name": "qwen2.5:3b",
        "purpose": "text",
        "size_hint": "~1.9 GB",
        "description": "Higher-accuracy 3B reasoning model for detailed fraud explanations (fits 8 GB RAM).",
    },
    {
        "name": "llama3.2:3b",
        "purpose": "text",
        "size_hint": "~2.0 GB",
        "description": "Fast, balanced 3B text reasoning for SMS, URL, email, and document scam explanations.",
    },
    {
        "name": "moondream:latest",
        "purpose": "vision",
        "size_hint": "~1.7 GB",
        "description": "Ultra-lightweight vision model for reading screenshots, payment alerts, and video frames.",
    },
]


def _is_vision_model(name: str, details: dict[str, Any] | None = None) -> bool:
    lower = name.lower()
    if any(hint in lower for hint in VISION_MODEL_HINTS):
        return True
    families = (details or {}).get("families") or []
    return any("clip" in str(f).lower() or "mllama" in str(f).lower() for f in families)


def invalidate_ollama_cache() -> None:
    _OLLAMA_CACHE["ts"] = 0.0


def inspect_ollama(preferred_text: str = "", preferred_vision: str = "", force_refresh: bool = False) -> dict[str, Any]:
    """
    Detect Ollama status across 5 clear operational states without downloading anything automatically:
    1. service_running (Ollama installed & daemon responding)
    2. model_installed (selected/any model present in `ollama list`)
    3. model_loaded (currently loaded in RAM/VRAM via `/api/ps`)
    4. inference_verified (whether recent inference test succeeded)
    5. state_code ('model_loaded' | 'inference_ready' | 'model_installed' | 'no_models_installed' | 'service_unavailable')
    """
    now = time.monotonic()
    if not force_refresh and (now - float(_OLLAMA_CACHE["ts"])) < 8.0:
        active_host = _OLLAMA_CACHE["host"]
        raw_models = list(_OLLAMA_CACHE["raw_models"])
        loaded_models = list(_OLLAMA_CACHE["loaded_models"])
        version = _OLLAMA_CACHE["version"]
        error = _OLLAMA_CACHE["error"]
    else:
        candidate_hosts = [settings.ollama_host]
        if "127.0.0.1" in settings.ollama_host:
            candidate_hosts.append(settings.ollama_host.replace("127.0.0.1", "localhost"))

        active_host = None
        raw_models = []
        loaded_models = []
        version = None
        error = None

        for host in candidate_hosts:
            try:
                resp = httpx.get(f"{host}/api/tags", headers=_request_headers(), timeout=3.0)
                resp.raise_for_status()
                raw_models = resp.json().get("models", [])
                active_host = host
                error = None
                if not _is_ollama_cloud(host):
                    try:
                        ps_resp = httpx.get(f"{host}/api/ps", headers=_request_headers(), timeout=1.5)
                        if ps_resp.status_code == 200:
                            loaded_models = [
                                str(m.get("name", "")).strip()
                                for m in ps_resp.json().get("models", [])
                                if m.get("name")
                            ]
                    except Exception:
                        pass
                    try:
                        ver_resp = httpx.get(f"{host}/api/version", headers=_request_headers(), timeout=1.5)
                        if ver_resp.status_code == 200:
                            version = ver_resp.json().get("version")
                    except Exception:
                        pass
                break
            except httpx.ConnectTimeout as exc:
                error = f"{type(exc).__name__}: {exc}"
                break
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"

        _OLLAMA_CACHE.update({
            "ts": now,
            "host": active_host,
            "raw_models": raw_models,
            "loaded_models": loaded_models,
            "version": version,
            "error": error,
        })

    installed_models: list[dict[str, Any]] = []
    text_models: list[str] = []
    vision_models: list[str] = []

    for m in raw_models:
        name = str(m.get("name", "")).strip()
        if not name:
            continue
        details = m.get("details") or {}
        capabilities = {str(item).lower() for item in (m.get("capabilities") or [])}
        is_vision = _is_vision_model(name, details) or "vision" in capabilities
        size_bytes = int(m.get("size") or 0)
        installed_models.append({
            "name": name,
            "size_gb": round(size_bytes / (1024 ** 3), 2) if size_bytes else 0.0,
            "family": details.get("family", ""),
            "parameter_size": details.get("parameter_size", ""),
            "quantization": details.get("quantization_level", ""),
            "supports_vision": is_vision,
            "loaded": name in loaded_models,
        })
        if is_vision:
            vision_models.append(name)
        else:
            text_models.append(name)

    if not text_models and vision_models:
        text_models = list(vision_models)

    installed_names = {m["name"] for m in installed_models}
    selected_text = (
        preferred_text
        if preferred_text in installed_names
        else (
            settings.ollama_text_model
            if settings.ollama_text_model in installed_names
            else (text_models[0] if text_models else "")
        )
    )
    selected_vision = (
        preferred_vision
        if preferred_vision in installed_names
        else (
            settings.ollama_vision_model
            if settings.ollama_vision_model in installed_names
            else (vision_models[0] if vision_models else "")
        )
    )

    service_running = active_host is not None
    model_installed = bool(installed_models and selected_text)
    model_loaded = bool(selected_text and selected_text in loaded_models)
    inf_ok = (
        _LAST_INFERENCE_CHECK["ok"] is True
        and _LAST_INFERENCE_CHECK["model"] == selected_text
        and selected_text != ""
    )

    if not service_running:
        state_code = "service_unavailable"
        state_label = "Ollama service unavailable or connection failed"
    elif not installed_models:
        state_code = "no_models_installed"
        state_label = "Ollama running, but no models are installed yet"
    elif model_loaded and inf_ok:
        state_code = "inference_ready"
        state_label = f"Model loaded & inference verified ({selected_text})"
    elif model_loaded:
        state_code = "model_loaded"
        state_label = f"Model loaded in memory ({selected_text})"
    elif inf_ok:
        state_code = "inference_verified"
        state_label = f"Model installed & verified ({selected_text})"
    else:
        state_code = "model_installed"
        state_label = f"Model installed & ready on demand ({selected_text})"

    suggestions = (
        []
        if _is_ollama_cloud()
        else [{**rec, "installed": rec["name"] in installed_names} for rec in RECOMMENDED_MODELS]
    )

    return {
        "running": service_running,
        "service_running": service_running,
        "version": version,
        "host": active_host or settings.ollama_host,
        "installed_models": installed_models,
        "loaded_models": loaded_models,
        "text_models": text_models,
        "vision_models": vision_models,
        "selected_text_model": selected_text,
        "selected_vision_model": selected_vision,
        "has_any_model": len(installed_models) > 0,
        "model_installed": model_installed,
        "model_loaded": model_loaded,
        "inference_verified": inf_ok,
        "last_inference_error": _LAST_INFERENCE_CHECK.get("error"),
        "state_code": state_code,
        "state_label": state_label,
        "recommended_models": suggestions,
        "error": None if service_running else f"Ollama not reachable at {settings.ollama_host} ({error})",
    }


def pull_ollama_model(model_name: str, confirm_permission: bool = False) -> dict[str, Any]:
    """Pull an Ollama model ONLY when the user explicitly grants permission."""
    if _is_ollama_cloud():
        raise ValueError("Ollama Cloud models are selected directly; they do not need to be pulled here.")
    if not confirm_permission:
        raise PermissionError("Explicit user permission is required before downloading an Ollama model.")

    cleaned = model_name.strip()
    allowed = {m["name"] for m in RECOMMENDED_MODELS}
    if cleaned not in allowed:
        raise ValueError(f"Model '{cleaned}' is not in the curated lightweight recommendation list.")

    status = inspect_ollama(force_refresh=True)
    if not status["running"]:
        raise RuntimeError("Ollama service is not reachable.")

    resp = httpx.post(
        f"{status['host']}/api/pull",
        json={"name": cleaned, "stream": False},
        timeout=600.0,
    )
    resp.raise_for_status()
    invalidate_ollama_cache()
    return {"pulled": True, "model": cleaned, "status": resp.json()}


def ollama_generate_json(
    prompt: str,
    model_name: str,
    host: str,
    image_bytes: bytes | None = None,
    timeout: float = 16.0,
) -> dict[str, Any] | None:
    """Invoke Ollama for compact structured JSON, with a prompt-based cloud fallback."""
    if not model_name or not host:
        return None

    try:
        if _is_ollama_cloud(host):
            content = prompt + "\n\nReturn one valid JSON object only. Do not use markdown fences or add prose."
            message: dict[str, Any] = {"role": "user", "content": content}
            if image_bytes:
                message["images"] = [base64.b64encode(image_bytes).decode("ascii")]
            resp = httpx.post(
                f"{host}/api/chat",
                headers=_request_headers(),
                json={
                    "model": model_name,
                    "messages": [message],
                    "stream": False,
                    "options": {"temperature": 0.15, "num_predict": 240},
                },
                timeout=timeout,
            )
            resp.raise_for_status()
            raw_text = str((resp.json().get("message") or {}).get("content") or "").strip()
        else:
            payload: dict[str, Any] = {
                "model": model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "keep_alive": "20m",
                "options": {"temperature": 0.15, "num_predict": 160, "num_ctx": 1536},
            }
            if image_bytes:
                payload["images"] = [base64.b64encode(image_bytes).decode("ascii")]
            resp = httpx.post(
                f"{host}/api/generate",
                headers=_request_headers(),
                json=payload,
                timeout=timeout,
            )
            resp.raise_for_status()
            raw_text = str(resp.json().get("response") or "").strip()
        if not raw_text:
            return None
        data = _parse_model_json(raw_text)
        if data is None:
            return None
        _LAST_INFERENCE_CHECK.update({"ok": True, "model": model_name, "ts": time.monotonic(), "error": None})
        invalidate_ollama_cache()
        return data
    except Exception as exc:
        _LAST_INFERENCE_CHECK.update({"ok": False, "model": model_name, "ts": time.monotonic(), "error": str(exc)})
        return None


def ollama_chat(
    messages: list[dict[str, str]],
    model_name: str,
    host: str,
    timeout: float = 65.0,
) -> tuple[str | None, str | None]:
    """
    Send a multi-turn chat conversation to the configured Ollama API endpoint.
    Returns (assistant_text, error_message). Never returns fabricated responses on failure.
    """
    if not host:
        return None, "Ollama service is not reachable."
    if not model_name:
        return None, "No Ollama model is installed or selected."

    try:
        resp = httpx.post(
            f"{host}/api/chat",
            headers=_request_headers(),
            json={
                "model": model_name,
                "messages": messages,
                "stream": False,
                "keep_alive": "20m",
                "options": {"temperature": 0.25, "num_predict": 260, "num_ctx": 2048},
            },
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        content = str((data.get("message") or {}).get("content") or "").strip()
        if not content:
            err = "Ollama returned an empty response."
            _LAST_INFERENCE_CHECK.update({"ok": False, "model": model_name, "ts": time.monotonic(), "error": err})
            return None, err
        _LAST_INFERENCE_CHECK.update({"ok": True, "model": model_name, "ts": time.monotonic(), "error": None})
        invalidate_ollama_cache()
        return content, None
    except httpx.TimeoutException:
        err = f"Timed out waiting for Ollama model '{model_name}'. Try a shorter question or retry."
        _LAST_INFERENCE_CHECK.update({"ok": False, "model": model_name, "ts": time.monotonic(), "error": err})
        return None, err
    except Exception as exc:
        err = f"Ollama inference failed ({type(exc).__name__}: {exc})"
        _LAST_INFERENCE_CHECK.update({"ok": False, "model": model_name, "ts": time.monotonic(), "error": err})
        return None, err


def ollama_chat_stream(
    messages: list[dict[str, str]],
    model_name: str,
    host: str,
    timeout: float = 120.0,
    num_predict: int = 160,
):
    """Stream concise response tokens live from local Ollama `/api/chat`."""
    if not host or not model_name:
        yield {"error": "Ollama service or model is unavailable."}
        return

    try:
        with httpx.stream(
            "POST",
            f"{host}/api/chat",
            headers=_request_headers(),
            json={
                "model": model_name,
                "messages": messages,
                "stream": True,
                "keep_alive": "20m",
                "options": {"temperature": 0.2, "num_predict": num_predict, "num_ctx": 1024},
            },
            timeout=httpx.Timeout(timeout, connect=5.0),
        ) as resp:
            resp.raise_for_status()
            any_token = False
            for line in resp.iter_lines():
                if not line:
                    continue
                chunk = json.loads(line)
                token = str((chunk.get("message") or {}).get("content") or "")
                if token:
                    any_token = True
                    yield {"token": token}
                if chunk.get("done"):
                    if any_token:
                        _LAST_INFERENCE_CHECK.update({"ok": True, "model": model_name, "ts": time.monotonic(), "error": None})
                        invalidate_ollama_cache()
                    yield {"done": True}
                    return
    except Exception as exc:
        err = f"Ollama streaming failed ({type(exc).__name__}: {exc})"
        _LAST_INFERENCE_CHECK.update({"ok": False, "model": model_name, "ts": time.monotonic(), "error": err})
        yield {"error": err}


def warmup_ollama_model(preferred_text: str = "") -> None:
    """Quietly pre-load the selected Ollama text model into RAM so first request replies quickly."""
    if _is_ollama_cloud():
        return
    try:
        status = inspect_ollama(preferred_text=preferred_text, force_refresh=True)
        model = status.get("selected_text_model", "")
        if status["running"] and model and not status.get("model_loaded"):
            httpx.post(
                f"{status['host']}/api/generate",
                headers=_request_headers(),
                json={"model": model, "prompt": "", "keep_alive": "20m", "stream": False},
                timeout=25.0,
            )
            invalidate_ollama_cache()
    except Exception:
        pass


def test_ollama_inference(preferred_text: str = "") -> dict[str, Any]:
    """Run an explicit lightweight test prompt against the active Ollama model."""
    status = inspect_ollama(preferred_text=preferred_text, force_refresh=True)
    if not status["service_running"]:
        return {"ok": False, "state_code": "service_unavailable", "error": status["error"]}
    model = status["selected_text_model"]
    if not model:
        return {
            "ok": False,
            "state_code": "no_models_installed",
            "error": "Ollama is running, but no models are installed yet.",
        }

    t0 = time.perf_counter()
    reply, err = ollama_chat(
        messages=[{"role": "user", "content": "Reply in one short sentence: confirm FraudHunt Ollama AI is ready."}],
        model_name=model,
        host=status["host"],
        timeout=35.0,
    )
    latency_ms = int((time.perf_counter() - t0) * 1000)
    updated = inspect_ollama(preferred_text=preferred_text, force_refresh=True)
    return {
        "ok": reply is not None,
        "model": model,
        "latency_ms": latency_ms,
        "reply": reply,
        "error": err,
        "ollama": updated,
    }

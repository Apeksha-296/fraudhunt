"""Video Frame Extraction & Deepfake / Manipulation Heuristic Scanner."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any

try:
    import cv2
    import numpy as np
except Exception:  # pragma: no cover - optional in serverless deploy
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]

from app.ai.ollama_client import inspect_ollama, ollama_generate_json
from app.config import settings
from app.detection.message_scanner import analyze_message

SUPPORTED_VIDEO_EXTS = {".mp4", ".webm", ".mov", ".avi"}
AI_VIDEO_SIGNATURES = (
    b"synthesia", b"heygen", b"runway", b"d-id", b"deepfacelab",
    b"faceswap", b"roop", b"elevenlabs", b"kling", b"sora",
)


def _validate_video_magic(data: bytes, ext: str) -> None:
    if len(data) < 16:
        raise ValueError("Uploaded video file is too small or corrupted.")
    head = data[:64]
    if ext in {".mp4", ".mov"} and b"ftyp" not in head:
        raise ValueError("Invalid MP4/MOV video container signature.")
    if ext == ".webm" and not head.startswith(b"\x1a\x45\xdf\xa3"):
        raise ValueError("Invalid WebM video container signature.")
    if ext == ".avi" and not (head.startswith(b"RIFF") and b"AVI " in head[:16]):
        raise ValueError("Invalid AVI video container signature.")


def analyze_video(
    file_bytes: bytes,
    filename: str = "clip.mp4",
    context_text: str | None = None,
    use_ollama: bool = True,
    preferred_vision_model: str = "",
) -> dict[str, Any]:
    """
    Validate video safely, extract intelligent keyframes via OpenCV, inspect forensic/deepfake
    visual cues & metadata, and optionally query local Ollama Vision on the clearest frame.
    """
    if not file_bytes:
        raise ValueError("Uploaded video is empty.")
    if len(file_bytes) > settings.max_video_bytes:
        max_mb = settings.max_video_bytes / (1024 * 1024)
        raise ValueError(f"Video exceeds maximum allowed size of {max_mb:.1f} MB.")

    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_VIDEO_EXTS:
        raise ValueError(f"Unsupported video format '{ext}'. Supported: MP4, WEBM, MOV, AVI.")
    _validate_video_magic(file_bytes, ext)

    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = [
        "Automated frame forensics cannot definitively prove or disprove a deepfake on its own; compression and re-encoding can mimic blending artifacts."
    ]
    unavailable_data: list[str] = [
        "Dedicated neural audio/lip-sync deepfake classifiers are not bundled locally; analysis focuses on visual frame statistics, metadata, and optional Vision AI."
    ]
    category = "Video & Deepfake Inspection"

    # 1. Container metadata signature check
    lower_sample = (file_bytes[:131072] + file_bytes[-65536:]).lower()
    matched_ai_sigs = [sig.decode("ascii") for sig in AI_VIDEO_SIGNATURES if sig in lower_sample]
    if matched_ai_sigs:
        score += 48
        category = "Synthetic / AI-Generated Video Indicator"
        evidence.append({
            "title": "AI Video Generator Signature in Container Metadata",
            "detail": f"Found synthetic media tool marker(s) in file metadata: {', '.join(matched_ai_sigs)}.",
            "severity": "danger",
            "source": "video_metadata",
        })

    # 2. Extract keyframes and compute forensic metrics via OpenCV (when installed)
    tmp_path: Path | None = None
    frame_meta: dict[str, Any] = {}
    best_frame_jpeg: bytes | None = None

    if cv2 is None or np is None:
        frame_meta["sampled_frames"] = 0
        frame_meta["frame_extractor"] = "metadata_only"
        unavailable_data.append(
            "OpenCV keyframe decoder is not installed in this cloud environment; inspected container magic bytes, metadata markers, and supplied context."
        )
    else:
        try:
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
                tmp.write(file_bytes)
                tmp_path = Path(tmp.name)

            cap = cv2.VideoCapture(str(tmp_path))
            if not cap.isOpened():
                raise ValueError("Could not decode video stream safely.")

            fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
            frame_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
            width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
            height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
            duration_sec = round(frame_count / fps, 2) if fps > 0 and frame_count > 0 else 0.0

            frame_meta = {
                "width": width,
                "height": height,
                "fps": round(fps, 2),
                "frame_count": frame_count,
                "duration_seconds": duration_sec,
                "frame_extractor": "ffmpeg+opencv" if shutil.which("ffmpeg") else "opencv",
            }

            sample_indices = (
                sorted({int(i * (frame_count - 1) / 7) for i in range(8)})
                if frame_count >= 8
                else list(range(max(1, min(frame_count, 8))))
            )

            center_sharpness: list[float] = []
            border_sharpness: list[float] = []
            frame_hist_deltas: list[float] = []
            prev_gray: Any = None
            best_sharp_val = -1.0

            for idx in sample_indices:
                if frame_count > 0:
                    cap.set(cv2.CAP_PROP_POS_FRAMES, idx)
                ok, frame = cap.read()
                if not ok or frame is None:
                    continue

                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                h, w = gray.shape
                y1, y2 = int(h * 0.25), int(h * 0.75)
                x1, x2 = int(w * 0.25), int(w * 0.75)
                center = gray[y1:y2, x1:x2]

                lap_center = float(cv2.Laplacian(center, cv2.CV_64F).var()) if center.size else 0.0
                lap_full = float(cv2.Laplacian(gray, cv2.CV_64F).var())
                center_sharpness.append(lap_center)
                border_sharpness.append(max(0.1, lap_full))

                if lap_full > best_sharp_val:
                    best_sharp_val = lap_full
                    ok_enc, enc_buf = cv2.imencode(".jpg", frame)
                    if ok_enc:
                        best_frame_jpeg = enc_buf.tobytes()

                if prev_gray is not None and prev_gray.shape == gray.shape:
                    diff = float(np.mean(np.abs(gray.astype(np.float32) - prev_gray.astype(np.float32))))
                    frame_hist_deltas.append(diff)
                prev_gray = gray

            cap.release()

            frame_meta["sampled_frames"] = len(center_sharpness)
            evidence.append({
                "title": "Video Stream & Keyframes Inspected",
                "detail": (
                    f"Decoded {width}×{height} video ({duration_sec}s, {round(fps, 1)} FPS) "
                    f"and sampled {len(center_sharpness)} keyframes."
                ),
                "severity": "info",
                "source": "video_frames",
            })

            if center_sharpness and border_sharpness:
                avg_c = float(np.mean(center_sharpness))
                avg_b = float(np.mean(border_sharpness))
                ratio = avg_c / max(1.0, avg_b)
                frame_meta["center_to_frame_sharpness_ratio"] = round(ratio, 2)
                if ratio < 0.35 or ratio > 3.2:
                    score += 24
                    evidence.append({
                        "title": "Subject-to-Background Sharpness Mismatch",
                        "detail": (
                            f"Central subject sharpness differs sharply from surrounding frame texture (ratio {ratio:.2f}), "
                            "which can occur in face-swap blending or heavy beauty filters."
                        ),
                        "severity": "warning",
                        "source": "frame_forensics",
                    })

            if len(frame_hist_deltas) >= 3:
                jitter = float(np.std(frame_hist_deltas))
                frame_meta["temporal_delta_std"] = round(jitter, 2)
                if jitter > 28.0:
                    score += 18
                    evidence.append({
                        "title": "Temporal Frame Instability Detected",
                        "detail": "Large abrupt luminance/pixel shifts across sampled keyframes (possible splicing or frame synthesis artifacts).",
                        "severity": "warning",
                        "source": "frame_forensics",
                    })
        finally:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    # 3. Optional Ollama Vision analysis on best extracted keyframe
    if use_ollama and best_frame_jpeg:
        ollama_status = inspect_ollama(preferred_vision=preferred_vision_model)
        v_model = ollama_status.get("selected_vision_model", "")
        if ollama_status["running"] and v_model:
            v_prompt = (
                "Inspect this video keyframe for signs of deepfake manipulation, synthetic avatars, "
                "or scam content (e.g., celebrity crypto giveaway overlay, fake news broadcast, unnatural skin/eye blending). "
                "Return strict JSON: {suspicious_visual_cues: [strings], visual_text: string, risk_adjustment: int (0-35)}"
            )
            v_res = ollama_generate_json(v_prompt, v_model, ollama_status["host"], image_bytes=best_frame_jpeg)
            if v_res:
                adj = int(max(0, min(35, v_res.get("risk_adjustment", 0))))
                score += adj
                for cue in (v_res.get("suspicious_visual_cues") or [])[:4]:
                    evidence.append({
                        "title": f"Ollama Vision ({v_model}) Frame Cue",
                        "detail": str(cue),
                        "severity": "warning" if adj < 20 else "danger",
                        "source": f"ollama:{v_model}",
                    })
                if v_res.get("visual_text"):
                    context_text = "\n".join(p for p in [str(v_res["visual_text"]), context_text or ""] if p)
        else:
            unavailable_data.append(
                "No local Ollama Vision model installed for frame-level visual reasoning (visual cues checked via OpenCV statistics only)."
            )

    # 4. Optional context / spoken transcript text check
    if context_text and context_text.strip():
        msg_res = analyze_message(context_text.strip(), check_embedded_urls=False)
        score = max(score, msg_res["base_score"])
        if msg_res["scam_category"] != "Low-Signal Message":
            category = f"Video Scam — {msg_res['scam_category']}"
        evidence.extend(msg_res["evidence"])
        assumptions.extend(msg_res["assumptions"])

    return {
        "scan_type": "video",
        "base_score": max(0, min(100, score)),
        "scam_category": category,
        "extracted_text": context_text.strip() if context_text and context_text.strip() else None,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": {"filename": Path(filename).name[:100], "size_bytes": len(file_bytes), **frame_meta},
    }

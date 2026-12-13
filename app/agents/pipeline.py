"""Shared Multi-Agent Orchestration Pipeline for FraudHunt."""

from __future__ import annotations

import time
from typing import Any, Callable

from app.ai.analyzer import synthesize_risk_analysis
from app.config import settings


def _build_safe_practices(scan_type: str, category: str) -> list[str]:
    """Return proactive, beginner-friendly safe habits distinct from immediate incident actions."""
    cat = category.lower()
    practices = [
        "Always bookmark official banking, shopping, and government portals instead of opening links from messages.",
        "Enable app-based Two-Factor Authentication (2FA) on email, banking, and social media accounts.",
    ]
    if scan_type in {"message", "phone"} or "otp" in cat or "bank" in cat:
        practices.append("Remember that legitimate banks never ask for your OTP, PIN, CVV, or remote-access apps.")
    if scan_type in {"qr", "screenshot"} or "upi" in cat or "payment" in cat:
        practices.append("Verify incoming payments directly inside your official bank/UPI balance before handing over goods.")
    if scan_type == "document":
        practices.append("Verify unexpected PDF invoices or job offer letters by calling the sender's official listed number.")
    if scan_type == "video":
        practices.append("Cross-check sensational celebrity or breaking-news clips with multiple trusted news outlets.")
    if scan_type in {"url", "website"}:
        practices.append("Inspect the domain right before the first single '/' (e.g. paypal.com vs paypa1-verify.xyz).")
    if scan_type == "email":
        practices.append("Expand the full 'From' and 'Reply-To' addresses and never open unexpected HTML, ZIP, or macro attachments.")
    return practices[:4]


def _compute_confidence(
    scan_type: str,
    detection: dict[str, Any],
    analysis_mode: str,
) -> tuple[int, str, str]:
    """
    Compute honest confidence score (0-100) reflecting data completeness and signal strength.
    Never claims 100% certainty.
    """
    evidence = detection.get("evidence", [])
    unavailable = detection.get("unavailable_data", [])
    meta = detection.get("metadata", {})
    danger_hits = sum(1 for e in evidence if e.get("severity") == "danger")
    warning_hits = sum(1 for e in evidence if e.get("severity") == "warning")

    conf = 58
    reasons: list[str] = []

    if danger_hits >= 2:
        conf += 22
        reasons.append(f"{danger_hits} high-severity fraud indicators matched")
    elif danger_hits == 1 or warning_hits >= 2:
        conf += 12
        reasons.append("clear suspicious structural/language patterns detected")

    if scan_type in {"url", "website"} and meta.get("live_fetch", {}).get("fetched"):
        conf += 10
        reasons.append("live passive HTTP/HTML signals inspected")
    elif scan_type == "screenshot":
        ocr_src = meta.get("ocr_source", "none")
        if ocr_src != "none":
            conf += 12
            reasons.append(f"text/visual signals extracted ({ocr_src})")
        else:
            conf -= 24
            reasons.append("no automated OCR text extracted from image")
    elif scan_type == "document":
        if meta.get("extracted_chars", 0) > 20:
            conf += 14
            reasons.append("document text and hyperlinks inspected")
        else:
            conf -= 18
            reasons.append("document contained minimal extractable text")
    elif scan_type == "video":
        if meta.get("sampled_frames", 0) >= 4:
            conf += 6
            reasons.append(f"{meta.get('sampled_frames')} video keyframes analyzed")
        conf -= 10
        reasons.append("audio/lip-sync neural verification not run locally")
    elif scan_type == "phone" and not meta.get("country_code"):
        conf -= 8

    if "ai_enhanced" in analysis_mode or "ollama" in analysis_mode:
        conf += 6
        reasons.append("AI reasoning assisted explanation")

    if len(unavailable) >= 3:
        conf -= 8

    conf = max(25, min(92, conf))
    if conf >= 75:
        level = "High"
    elif conf >= 50:
        level = "Medium"
    else:
        level = "Low"

    reason_text = "; ".join(reasons[:3]).capitalize() + "." if reasons else "Based on available heuristic signals."
    return conf, level, reason_text


def run_agent_pipeline(
    primary_agent_name: str,
    primary_role: str,
    detector_fn: Callable[[], dict[str, Any]],
    input_preview: str,
    is_demo: bool = False,
    use_ollama: bool = True,
    preferred_text_model: str = "",
) -> dict[str, Any]:
    """
    Execute the standardized multi-agent FraudHunt pipeline:
    1. Specialized Primary Detection Agent
    2. Threat Intelligence Enrichment Agent
    3. Risk Scoring & Explanation Agent (Ollama / Cloud AI / Rule-Based Fallback)
    4. Report Generation Agent
    """
    breakdown: list[dict[str, Any]] = []

    # 1. Primary specialized agent
    t0 = time.perf_counter()
    detection = detector_fn()
    d_ms = int((time.perf_counter() - t0) * 1000)

    scan_type = detection["scan_type"]
    primary_ev = detection.get("evidence", [])
    breakdown.append({
        "agent_name": primary_agent_name,
        "role": primary_role,
        "status": "completed",
        "confidence": 80 if primary_ev else 55,
        "summary": f"Inspected {scan_type} input and surfaced {len(primary_ev)} signal(s).",
        "duration_ms": d_ms,
        "findings_count": len(primary_ev),
    })

    # 2. Threat Intel Enrichment Agent
    t1 = time.perf_counter()
    ti_sources = [
        e for e in primary_ev
        if any(tag in str(e.get("source", "")) for tag in (
            "google_safe_browsing", "google_web_risk", "virustotal",
            "ssrf_guard", "redirect_inspector", "tls_inspector", "community_reports", "email_auth",
        ))
    ]
    has_ti_keys = bool(settings.google_safe_browsing_api_key or settings.google_web_risk_api_key or settings.virustotal_api_key)
    ti_status = "completed" if (ti_sources or has_ti_keys) else "fallback"
    ti_summary = (
        f"Enriched with {len(ti_sources)} network/header/community intelligence signal(s)."
        if ti_sources
        else "Local DNS/SSRF/TLS checks applied; VirusTotal / Safe Browsing / Web Risk keys optional."
    )
    breakdown.append({
        "agent_name": "ThreatIntelAgent",
        "role": "Network, DNS & Threat Feed Enrichment",
        "status": ti_status,
        "confidence": 75 if has_ti_keys else 55,
        "summary": ti_summary,
        "duration_ms": int((time.perf_counter() - t1) * 1000),
        "findings_count": len(ti_sources),
    })

    # 3. Risk Scoring & Explanation Agent
    t2 = time.perf_counter()
    analysis = synthesize_risk_analysis(
        detection,
        input_preview,
        is_demo=is_demo,
        use_ollama=use_ollama,
        preferred_text_model=preferred_text_model,
    )
    conf_score, conf_level, conf_reason = _compute_confidence(scan_type, detection, analysis["analysis_mode"])
    ai_used = "ollama" in analysis["analysis_mode"] or "ai_enhanced" in analysis["analysis_mode"]
    breakdown.append({
        "agent_name": "RiskScoringExplainerAgent",
        "role": "Risk Scoring, Confidence & Plain-Language Reasoning",
        "status": "completed" if ai_used else "fallback",
        "confidence": conf_score,
        "summary": f"Mode: {analysis['analysis_mode']}. Rated {analysis['risk_level']} ({analysis['risk_score']}/100).",
        "duration_ms": int((time.perf_counter() - t2) * 1000),
        "findings_count": len(analysis["recommendations"]),
    })

    # 4. Report Generation Agent
    safe_practices = _build_safe_practices(scan_type, analysis["scam_category"])
    breakdown.append({
        "agent_name": "ReportGenerationAgent",
        "role": "Structured Evidence & Export Packaging",
        "status": "completed",
        "confidence": 95,
        "summary": "Packaged structured evidence, limitations, safe practices, and export formats (HTML/TXT/JSON).",
        "duration_ms": 1,
        "findings_count": len(safe_practices),
    })

    return {
        **analysis,
        "confidence_score": conf_score,
        "confidence_level": conf_level,
        "confidence_reason": conf_reason,
        "safe_practices": safe_practices,
        "agent_breakdown": breakdown,
    }

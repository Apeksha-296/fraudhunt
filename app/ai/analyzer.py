"""Modular Hybrid Risk Analysis Layer: Local Ollama + Cloud AI + Deterministic Fallback."""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.ai.ollama_client import inspect_ollama, ollama_generate_json
from app.config import settings
from app.models import RiskLevel


def score_to_risk_level(score: int) -> RiskLevel:
    """
    Map numeric risk score (0-100) strictly to Low / Medium / High / Critical.
    Never classifies unverified content as 'SAFE' solely due to absent warning signs.
    """
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _build_recommendations(scan_type: str, risk_level: RiskLevel, category: str) -> list[str]:
    """Generate clear, plain-language action items tailored to risk level and scan type."""
    cat_lower = category.lower()
    recs: list[str] = []

    if risk_level in {"CRITICAL", "HIGH"}:
        if scan_type in {"url", "website", "qr"}:
            recs.append("Do not click, open, scan to pay, or enter passwords, OTPs, or card details.")
        elif scan_type == "document":
            recs.append("Do not enable macros, click links inside the document, or pay fees requested in it.")
        elif scan_type == "video":
            recs.append("Treat claims or financial offers in this video as unverified—do not transfer money or click bio links.")
        elif scan_type == "phone":
            recs.append("Hang up or block the number immediately—do not call back unknown international or premium numbers.")
        elif scan_type == "email":
            recs.append("Do not reply, download attachments, or click sign-in buttons inside this email.")
        else:
            recs.append("Do not reply, click any links, or call phone numbers listed in this message.")

        if "otp" in cat_lower or "bank" in cat_lower or "kyc" in cat_lower:
            recs.append("Never share OTPs or PINs. Open your bank's official app or call the number on your card directly.")
        if "upi" in cat_lower or "payment" in cat_lower:
            recs.append("Decline any payment/collect request—receiving money NEVER requires entering a PIN or scanning a QR code.")
        if "job" in cat_lower or "scholarship" in cat_lower or "recruitment" in cat_lower:
            recs.append("Legitimate employers and universities never demand upfront registration fees via Telegram/WhatsApp or UPI.")
        if "tech support" in cat_lower:
            recs.append("Do not install remote-access software (AnyDesk, TeamViewer) for unsolicited callers.")
        recs.append("Block the sender/domain and report it using FraudHunt's Report Scam button or your national cybercrime portal.")
    elif risk_level == "MEDIUM":
        recs.append("Pause and verify independently through an official website or app you open yourself.")
        recs.append("Do not share sensitive personal details, passwords, OTPs, or money until confirmed legitimate.")
        recs.append("Double-check domain spelling, sender headers, or document origin.")
    else:
        recs.append("Only low heuristic signals appeared, which does NOT guarantee safety—verify the source independently before logging in or paying.")
        recs.append("Treat any unexpected request for OTPs, urgent transfers, fees, or remote access as suspicious.")

    return recs


def _build_fallback_narrative(
    scan_type: str,
    score: int,
    risk_level: RiskLevel,
    category: str,
    evidence: list[dict[str, Any]],
) -> tuple[str, str]:
    """Generate honest, non-technical summary and explanation without fabricated AI claims."""
    risky_items = [e["title"] for e in evidence if e.get("severity") in {"danger", "warning"}]

    if risk_level in {"CRITICAL", "HIGH"}:
        summary = f"High-risk {category.lower()} indicators detected ({score}/100)."
        top_reasons = "; ".join(risky_items[:3]) if risky_items else "multiple fraud heuristics"
        explanation = (
            f"This {scan_type} triggered strong warning signs commonly seen in {category.lower()} scams, "
            f"including: {top_reasons}. Treat it as dangerous until verified through an official channel."
        )
    elif risk_level == "MEDIUM":
        summary = f"Suspicious signals found — verify before trusting ({score}/100)."
        top_reasons = "; ".join(risky_items[:2]) if risky_items else "unusual patterns"
        explanation = (
            f"FraudHunt spotted warning signals ({top_reasons}). While heuristic warnings do not prove intent with certainty, "
            "do not click, pay, or share sensitive details without independent verification."
        )
    else:
        summary = f"Low detected heuristic signals — verify independently ({score}/100)."
        explanation = (
            f"Automated checks found few or no common scam signatures in this {scan_type}, "
            "but absence of warning signs NEVER guarantees safety—newly created phishing links, clean-looking texts, or spoofed senders can evade static rules."
        )
    return summary, explanation


def _call_llm(
    prompt: str,
    use_ollama: bool = True,
    preferred_text_model: str = "",
) -> tuple[str | None, dict[str, Any] | None]:
    """Try Local Ollama (when installed & running), then optional Gemini / OpenAI."""
    if use_ollama:
        ollama_status = inspect_ollama(preferred_text=preferred_text_model)
        model_name = ollama_status.get("selected_text_model", "")
        if ollama_status["running"] and model_name:
            data = ollama_generate_json(prompt, model_name, ollama_status["host"], timeout=16.0)
            if data:
                return f"ollama ({model_name})", data

    if settings.gemini_api_key:
        try:
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{settings.gemini_model}:generateContent?key={settings.gemini_api_key}"
            )
            resp = httpx.post(
                url,
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
                },
                timeout=10.0,
            )
            resp.raise_for_status()
            raw = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
            return f"ai_enhanced ({settings.gemini_model})", json.loads(raw)
        except Exception:
            pass

    if settings.openai_api_key:
        try:
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                json={
                    "model": settings.openai_model,
                    "response_format": {"type": "json_object"},
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.2,
                },
                timeout=10.0,
            )
            resp.raise_for_status()
            raw = resp.json()["choices"][0]["message"]["content"]
            return f"ai_enhanced ({settings.openai_model})", json.loads(raw)
        except Exception:
            pass

    return None, None


def synthesize_risk_analysis(
    detection: dict[str, Any],
    input_preview: str,
    is_demo: bool = False,
    use_ollama: bool = True,
    preferred_text_model: str = "",
) -> dict[str, Any]:
    """
    Combine deterministic heuristic/threat-intel signals with Local Ollama or Cloud AI explanation.
    Falls back cleanly to deterministic rule-based synthesis if no AI model is available.
    """
    scan_type = detection["scan_type"]
    score = int(detection["base_score"])
    category = detection["scam_category"]
    evidence = list(detection["evidence"])
    assumptions = list(detection["assumptions"])
    unavailable_data = list(detection["unavailable_data"])

    risk_level = score_to_risk_level(score)
    summary, explanation = _build_fallback_narrative(scan_type, score, risk_level, category, evidence)
    recommendations = _build_recommendations(scan_type, risk_level, category)
    analysis_mode = "demo_simulation" if is_demo else "rule_based_fallback"

    ai_prompt = (
        "You are FraudHunt, a cybersecurity assistant explaining scan results clearly to everyday users. "
        "Based ONLY on the detected evidence below (never invent live WHOIS, blocklist hits, or certainty, and NEVER claim an item is guaranteed safe), "
        "return strict JSON with keys: "
        "summary (1 short sentence), "
        "explanation (2-3 plain-language sentences clearly distinguishing detected clues and limitations), "
        "scam_category (concise category label), "
        "score_adjustment (integer between -8 and +15), "
        "recommendations (list of 3-4 clear safety actions).\n\n"
        f"Scan type: {scan_type}\n"
        f"Input preview: {input_preview[:500]}\n"
        f"Baseline score: {score}/100 ({risk_level})\n"
        f"Baseline category: {category}\n"
        f"Detected evidence: {json.dumps(evidence[:8])}\n"
        f"Unavailable data: {json.dumps(unavailable_data[:5])}"
    )

    provider_label, ai_data = _call_llm(
        ai_prompt,
        use_ollama=use_ollama,
        preferred_text_model=preferred_text_model,
    )
    if ai_data and provider_label:
        raw_adj = int(max(-8, min(15, ai_data.get("score_adjustment", 0))))
        has_danger = any(e.get("severity") == "danger" for e in evidence)
        if has_danger and score >= 40 and raw_adj < 0:
            raw_adj = max(raw_adj, -4)
        score = max(0, min(100, score + raw_adj))
        if has_danger and detection["base_score"] >= 45:
            score = max(score, 45)
        risk_level = score_to_risk_level(score)
        summary = str(ai_data.get("summary") or summary)[:240]
        explanation = str(ai_data.get("explanation") or explanation)[:1200]
        category = str(ai_data.get("scam_category") or category)[:120]
        ai_recs = ai_data.get("recommendations")
        if isinstance(ai_recs, list) and ai_recs:
            recommendations = [str(r)[:240] for r in ai_recs[:5]]
        evidence.append({
            "title": f"AI Assessment ({provider_label})",
            "detail": f"Local/LLM reasoning adjusted risk by {raw_adj:+d} point(s) based on textual context.",
            "severity": "info",
            "source": f"ai_assessment:{provider_label}",
        })
        analysis_mode = f"{provider_label} (demo)" if is_demo else provider_label
    else:
        unavailable_data.append(
            "No local Ollama model or external LLM key generated narrative synthesis for this run; "
            "used FraudHunt's deterministic rule-based engine."
        )

    assumptions.append(
        "Automated risk scores are decision aids, never a guarantee of safety. Always verify sensitive requests through official apps or portals."
    )

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "scam_category": category,
        "summary": summary,
        "explanation": explanation,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "recommendations": recommendations,
        "analysis_mode": analysis_mode,
    }

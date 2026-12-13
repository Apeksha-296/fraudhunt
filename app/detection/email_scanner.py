"""Dedicated Email Fraud, Phishing, Header (SPF/DKIM/DMARC), and Attachment Scanner."""

from __future__ import annotations

import email
import re
from email.utils import parseaddr
from typing import Any

from app.detection.message_scanner import URL_EXTRACT_RE, analyze_message
from app.detection.url_scanner import KNOWN_BRANDS, analyze_url

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "proton.me", "protonmail.com", "rediffmail.com", "yandex.com", "aol.com", "gmx.com",
}

RISKY_ATTACHMENT_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".lnk", ".iso", ".img", ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".html", ".htm",
}

EMAIL_SCHOLARSHIP_RECRUITMENT_RE = re.compile(
    r"(?:scholarship\s+(?:award|selected|grant)|university\s+grant|stipend|internship\s+selection|"
    r"hr\s+onboarding|job\s+offer|appointment\s+letter|campus\s+placement)",
    re.IGNORECASE,
)


def _extract_domain(addr_str: str | None) -> tuple[str, str, str]:
    """Return (display_name, email_addr, domain)."""
    if not addr_str:
        return "", "", ""
    display, addr = parseaddr(addr_str)
    if "@" not in addr:
        m = re.search(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", addr_str)
        if m:
            addr = m.group(0)
            domain = m.group(1).lower()
        else:
            domain = ""
    else:
        domain = addr.split("@", 1)[1].lower().strip("> ")
    return display.strip(), addr.strip(), domain


def analyze_email(
    body: str,
    subject: str | None = None,
    sender: str | None = None,
    reply_to: str | None = None,
    headers_raw: str | None = None,
    attachment_names: str | None = None,
) -> dict[str, Any]:
    """Inspect email headers (From/Reply-To/SPF/DKIM/DMARC), attachments, links, and phishing/recruitment lures."""
    raw_body = body.strip()
    parsed_headers = headers_raw or ""
    parsed_subject = (subject or "").strip()
    parsed_sender = (sender or "").strip()
    parsed_reply_to = (reply_to or "").strip()

    # Support full raw .eml paste when user pastes RFC822 headers directly in body
    if re.search(r"^(From|Return-Path|Received-SPF|Subject|Authentication-Results):", raw_body, re.MULTILINE):
        try:
            msg_obj = email.message_from_string(raw_body)
            if not parsed_sender and msg_obj.get("From"):
                parsed_sender = str(msg_obj.get("From"))
            if not parsed_reply_to and msg_obj.get("Reply-To"):
                parsed_reply_to = str(msg_obj.get("Reply-To"))
            if not parsed_subject and msg_obj.get("Subject"):
                parsed_subject = str(msg_obj.get("Subject"))
            hdr_lines = [f"{k}: {v}" for k, v in msg_obj.items()]
            parsed_headers = "\n".join([parsed_headers, "\n".join(hdr_lines)]).strip()
            if msg_obj.is_multipart():
                parts = [
                    p.get_payload(decode=True).decode("utf-8", errors="replace")
                    for p in msg_obj.walk()
                    if p.get_content_type() == "text/plain" and p.get_payload(decode=True)
                ]
                if parts:
                    raw_body = "\n".join(parts).strip()
            else:
                payload = msg_obj.get_payload(decode=True)
                if isinstance(payload, bytes):
                    raw_body = payload.decode("utf-8", errors="replace").strip()
        except Exception:
            pass

    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = [
        "Email display names and 'From' addresses can be spoofed unless SPF, DKIM, and DMARC headers verify the sending server."
    ]
    unavailable_data: list[str] = []

    disp_name, sender_addr, sender_domain = _extract_domain(parsed_sender)
    _, reply_addr, reply_domain = _extract_domain(parsed_reply_to)

    # 1. Sender & Reply-To spoofing / mismatch checks
    if sender_domain:
        evidence.append({
            "title": "Sender Identity Inspected",
            "detail": f"From: {sender_addr or parsed_sender} (domain: {sender_domain}).",
            "severity": "info",
            "source": "heuristic:email_sender",
        })

        # Display name claims another brand or domain
        disp_lower = disp_name.lower()
        for brand, official_domains in KNOWN_BRANDS.items():
            official_match = any(sender_domain == d or sender_domain.endswith(f".{d}") for d in official_domains)
            if brand in f"{disp_lower} {parsed_subject.lower()}".lower() and not official_match:
                score += 36
                evidence.append({
                    "title": f"Sender Claims '{brand.title()}' From Unofficial Domain",
                    "detail": f"Email references '{brand.title()}' yet originates from '{sender_domain}', not an official domain.",
                    "severity": "danger",
                    "source": "heuristic:email_sender",
                })
                break

        # Free webmail pretending to be official bank, HR, university, or government
        combined_header_text = f"{disp_name} {parsed_subject} {raw_body[:500]}".lower()
        if sender_domain in FREE_WEBMAIL_DOMAINS and any(
            k in combined_header_text
            for k in ("bank", "support", "security desk", "kyc", "hr department", "scholarship committee", "irs", "customs", "university")
        ):
            score += 28
            evidence.append({
                "title": "Official / Institutional Claim from Free Webmail",
                "detail": f"Message impersonates an institution or HR/banking team while using a free email domain ({sender_domain}).",
                "severity": "danger",
                "source": "heuristic:email_sender",
            })

    if reply_domain and sender_domain and reply_domain != sender_domain:
        score += 24
        evidence.append({
            "title": "From / Reply-To Domain Mismatch",
            "detail": f"Email arrives from '{sender_domain}' but directs replies to '{reply_domain}' ({reply_addr}).",
            "severity": "danger",
            "source": "heuristic:email_headers",
        })

    # 2. Header authentication inspection (SPF / DKIM / DMARC)
    hdr_lower = parsed_headers.lower()
    if parsed_headers.strip():
        auth_fails = []
        for proto in ("spf", "dkim", "dmarc"):
            if re.search(rf"{proto}\s*=\s*(?:fail|softfail|permerror|temperror)", hdr_lower):
                auth_fails.append(proto.upper())
        if auth_fails:
            score += 32
            evidence.append({
                "title": f"Email Authentication Failure ({', '.join(auth_fails)})",
                "detail": f"Email headers show failed {'/'.join(auth_fails)} validation—strong sign of spoofing or forged sender.",
                "severity": "danger",
                "source": "threat_intel:email_auth",
            })
        elif any(k in hdr_lower for k in ("spf=pass", "dkim=pass", "dmarc=pass")):
            evidence.append({
                "title": "Header Authentication Signals Present",
                "detail": "Pasted headers include pass markers for sender authentication (note: compromised or lookalike domains can still pass SPF/DKIM).",
                "severity": "positive",
                "source": "threat_intel:email_auth",
            })
    else:
        unavailable_data.append(
            "Full raw email headers (Authentication-Results / SPF / DKIM / DMARC) were not provided; sender server verification could not run."
        )

    # 3. Attachment inspection
    att_list = [a.strip() for a in (attachment_names or "").split(",") if a.strip()]
    risky_atts = [a for a in att_list if any(a.lower().endswith(ext) for ext in RISKY_ATTACHMENT_EXTS)]
    if risky_atts:
        score += 30
        evidence.append({
            "title": "High-Risk Attachment Filename(s)",
            "detail": f"Mentions executable, macro, script, or archive attachments ({', '.join(risky_atts[:5])}) often used in malware delivery.",
            "severity": "danger",
            "source": "heuristic:attachments",
        })

    # 4. Content & embedded URLs via message analyzer
    full_text = "\n".join(p for p in [parsed_subject, raw_body] if p)
    msg_res = analyze_message(full_text, sender=parsed_sender or None, check_embedded_urls=False)
    score = max(score, msg_res["base_score"]) if score < 25 else min(100, score + int(msg_res["base_score"] * 0.55))

    # Avoid duplicating plain-text unavailable note if headers were already handled
    for ev in msg_res["evidence"]:
        if ev["title"] == "No Common Scam Keywords Detected" and score >= 25:
            continue
        evidence.append(ev)

    if EMAIL_SCHOLARSHIP_RECRUITMENT_RE.search(full_text):
        lower_full = full_text.lower()
        if any(f in lower_full for f in ("fee", "deposit", "gift card", "telegram", "whatsapp", "urgent", "bank details")):
            score = min(100, score + 18)
            evidence.append({
                "title": "Fake Recruitment / Scholarship Lure",
                "detail": "Combines job, internship, or scholarship selection claims with fees, chat-app onboarding, or sensitive data requests.",
                "severity": "danger",
                "source": "heuristic:email_patterns",
            })

    links = [u.rstrip(".,!?;:)") for u in URL_EXTRACT_RE.findall(full_text)]
    for link in links[:3]:
        try:
            u_res = analyze_url(link, check_redirects=False)
            if u_res["base_score"] >= 35:
                score = max(score, min(100, u_res["base_score"]))
        except ValueError:
            pass

    score = max(0, min(100, score))
    if score >= 40 and msg_res["scam_category"] != "Low-Signal Message":
        category = f"Email — {msg_res['scam_category']}"
    elif auth_fails := [e for e in evidence if "Authentication Failure" in e["title"] or "Mismatch" in e["title"]]:
        category = "Spoofed / Phishing Email"
    elif EMAIL_SCHOLARSHIP_RECRUITMENT_RE.search(full_text) and score >= 35:
        category = "Fake Recruitment / Scholarship Email"
    elif score >= 40:
        category = "Suspicious Phishing Email"
    else:
        category = "Low-Signal Email Inspection"

    return {
        "scan_type": "email",
        "base_score": score,
        "scam_category": category,
        "extracted_text": full_text[:4000] if parsed_headers or parsed_subject else None,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": {
            "sender": sender_addr or parsed_sender or None,
            "sender_domain": sender_domain or None,
            "reply_to_domain": reply_domain or None,
            "subject": parsed_subject or None,
            "attachments": att_list,
            "links_found": links[:10],
            "headers_provided": bool(parsed_headers.strip()),
        },
    }

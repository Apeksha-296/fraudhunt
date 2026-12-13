"""Message, SMS, Email, and Chat Fraud Detection Scanner."""

from __future__ import annotations

import re
from typing import Any

from app.detection.url_scanner import analyze_url

URL_EXTRACT_RE = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)
UPI_ID_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl)\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}(?!\d)")

CATEGORY_RULES: list[dict[str, Any]] = [
    {
        "category": "OTP / Verification Code Scam",
        "weight": 34,
        "patterns": [
            r"\botp\b", r"one[\s-]*time[\s-]*password", r"verification\s+code",
            r"share\s+(?:the\s+)?code", r"tell\s+me\s+the\s+otp", r"2fa\s+code",
        ],
        "description": "Mentions OTPs or verification codes, which scammers try to trick victims into sharing.",
    },
    {
        "category": "Fake Bank / KYC Suspension Scam",
        "weight": 32,
        "patterns": [
            r"\bkyc\b", r"account\s+(?:has\s+been\s+)?(?:suspended|blocked|frozen|locked|deactivated)",
            r"pan\s+card", r"update\s+your\s+(?:bank|kyc|account)", r"unauthorized\s+(?:login|transaction)",
            r"debit\s+card\s+blocked", r"netbanking",
        ],
        "description": "Uses fake bank or KYC suspension threats to panic recipients into clicking malicious links.",
    },
    {
        "category": "UPI / Payment Fraud",
        "weight": 32,
        "patterns": [
            r"\bupi\b", r"collect\s+request", r"enter\s+(?:your\s+)?(?:upi\s+)?pin",
            r"scan\s+(?:this\s+)?qr\s+to\s+receive", r"receive\s+money", r"cashback\s+pending",
            r"approve\s+(?:payment|request)", r"refund\s+initiated",
        ],
        "description": "Contains payment/UPI collect lures. Remember: you NEVER enter a PIN or scan a QR code to receive money.",
    },
    {
        "category": "Fake Job, Internship & Scholarship Scam",
        "weight": 34,
        "patterns": [
            r"part[\s-]*time\s+job", r"work\s+from\s+home", r"daily\s+(?:income|earning|payout)",
            r"like\s+(?:youtube|instagram)\s+videos", r"registration\s+fee", r"security\s+deposit",
            r"telegram\s+(?:hr|manager|task)", r"internship.*(?:fee|deposit|telegram|whatsapp|selected)",
            r"pay\s+(?:rs\.?|₹|\$|inr)?\s*\d+.*(?:fee|deposit|registration)",
            r"scholarship\s+(?:award|selected|grant).*(?:fee|deposit|verify)", r"processing\s+fee.*(?:scholarship|internship|job)",
        ],
        "description": "Matches upfront-fee fake job, internship, or scholarship scam language.",
    },
    {
        "category": "Lottery / Prize / Giveaway Scam",
        "weight": 30,
        "patterns": [
            r"congratulations[,!]?\s+you\s+(?:have\s+)?won", r"lucky\s+(?:draw|winner)",
            r"claim\s+your\s+(?:prize|reward|gift)", r"lottery\s+winner", r"processing\s+fee\s+to\s+claim",
        ],
        "description": "Promises unexpected prizes or lottery winnings, typically followed by a fee or phishing link.",
    },
    {
        "category": "Investment / Crypto Scam",
        "weight": 30,
        "patterns": [
            r"guaranteed\s+(?:returns|profit)", r"double\s+your\s+money", r"risk[\s-]*free\s+trading",
            r"crypto\s+(?:signals|giveaway|mining)", r"vip\s+trading\s+group", r"100%\s+profit",
        ],
        "description": "Promises guaranteed or unrealistic investment/crypto returns.",
    },
    {
        "category": "Tech Support / Remote Access Scam",
        "weight": 32,
        "patterns": [
            r"anydesk", r"teamviewer", r"quicksupport", r"rustdesk",
            r"your\s+(?:pc|computer|device)\s+(?:is|has\s+been)\s+infected",
            r"call\s+microsoft\s+support", r"virus\s+detected",
        ],
        "description": "Mentions remote-access apps or fake virus alerts commonly used by tech-support scammers.",
    },
    {
        "category": "Delivery / Parcel / Customs Scam",
        "weight": 26,
        "patterns": [
            r"package\s+(?:on\s+hold|cannot\s+be\s+delivered)", r"customs\s+(?:duty|fee|clearance)",
            r"incomplete\s+address", r"redelivery\s+fee", r"parcel\s+detained",
        ],
        "description": "Mimics courier or postal delivery failure notices requesting small fees or personal details.",
    },
]

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bwithin\s+\d+\s+(?:mins?|minutes?|hours?)\b",
    r"\blast\s+warning\b", r"\bfinal\s+notice\b", r"\btoday\s+only\b",
    r"\bact\s+now\b", r"\bexpires?\s+(?:soon|today)\b", r"\blegal\s+action\b",
]

SECRECY_OR_PRESSURE_PATTERNS = [
    r"do\s+not\s+share\s+with\s+anyone", r"keep\s+confidential",
    r"click\s+(?:here|below|the\s+link)", r"tap\s+the\s+link",
]


def analyze_message(message: str, sender: str | None = None, check_embedded_urls: bool = False) -> dict[str, Any]:
    """Analyze SMS, email, or chat text for social engineering, scam patterns, and embedded links."""
    text = message.strip()
    lower = text.lower()

    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = []
    unavailable_data: list[str] = []
    matched_categories: list[tuple[str, int]] = []

    # 1. Category pattern matching
    for rule in CATEGORY_RULES:
        hits = [pat for pat in rule["patterns"] if re.search(pat, lower)]
        if hits:
            cat_score = rule["weight"] + min(15, (len(hits) - 1) * 7)
            score += cat_score
            matched_categories.append((rule["category"], cat_score))
            evidence.append({
                "title": f"{rule['category']} Indicators",
                "detail": rule["description"],
                "severity": "danger",
                "source": "message_patterns",
            })

    # 2. Urgency & pressure language
    urgency_hits = [p for p in URGENCY_PATTERNS if re.search(p, lower)]
    if urgency_hits:
        score += min(20, 8 + 4 * len(urgency_hits))
        evidence.append({
            "title": "High-Urgency / Fear Pressure Language",
            "detail": "Uses urgent deadlines or threats (e.g., immediate suspension/legal action) to prevent you from verifying.",
            "severity": "warning",
            "source": "social_engineering",
        })

    if any(re.search(p, lower) for p in SECRECY_OR_PRESSURE_PATTERNS):
        score += 10
        evidence.append({
            "title": "Call-to-Action / Secrecy Cue",
            "detail": "Pushes you to click a link quickly or avoid consulting others.",
            "severity": "warning",
            "source": "social_engineering",
        })

    # 3. UPI IDs & phone numbers
    upi_ids = UPI_ID_RE.findall(text)
    if upi_ids:
        score += 12
        evidence.append({
            "title": "UPI Payment Handle Detected",
            "detail": f"Found UPI ID(s): {', '.join(upi_ids[:3])}. Verify recipient identity before sending or approving funds.",
            "severity": "warning",
            "source": "entity_extraction",
        })

    phones = PHONE_RE.findall(text)
    if phones and score > 0:
        evidence.append({
            "title": "Callback Phone Number Included",
            "detail": "Message asks or prompts contact via an unverified phone number. Never call numbers inside suspicious texts.",
            "severity": "info",
            "source": "entity_extraction",
        })

    # 4. Embedded URL extraction & analysis
    raw_urls = URL_EXTRACT_RE.findall(text)
    cleaned_urls = [u.rstrip(".,!?;:)") for u in raw_urls]
    url_results: list[dict[str, Any]] = []
    max_url_score = 0

    for u in cleaned_urls[:3]:
        try:
            u_res = analyze_url(u, check_redirects=check_embedded_urls)
            url_results.append(u_res)
            max_url_score = max(max_url_score, u_res["base_score"])
            for ev in u_res["evidence"]:
                if ev["severity"] in {"danger", "warning"}:
                    evidence.append({
                        "title": f"Embedded Link: {ev['title']}",
                        "detail": f"({u}) {ev['detail']}",
                        "severity": ev["severity"],
                        "source": "embedded_url",
                    })
        except ValueError:
            continue

    if cleaned_urls:
        if max_url_score >= 30:
            score += min(35, int(max_url_score * 0.6))
        elif score >= 20:
            score += 10
            evidence.append({
                "title": "Suspicious Message Contains Link",
                "detail": f"Combines urgent/scam phrasing with a clickable URL ({cleaned_urls[0]}).",
                "severity": "warning",
                "source": "embedded_url",
            })

    # 5. Sender metadata note
    if sender:
        sender_clean = sender.strip()
        if sender_clean.startswith("+") or sender_clean.replace("-", "").isdigit():
            if any(k in lower for k in ("bank", "sbi", "hdfc", "paypal", "amazon", "irs", "customs")):
                score += 15
                evidence.append({
                    "title": "Brand Message from Personal Phone Number",
                    "detail": f"Sender '{sender_clean}' looks like a regular phone number claiming to represent an organization.",
                    "severity": "danger",
                    "source": "sender_check",
                })

    if not evidence:
        evidence.append({
            "title": "No Common Scam Keywords Detected",
            "detail": "Message text did not trigger standard phishing, OTP, payment, or urgent lure rules.",
            "severity": "positive",
            "source": "message_patterns",
        })

    unavailable_data.append("Carrier/header sender authentication (SPF/DKIM/DMARC or telecom DLT sender verification) is not available from plain text.")
    assumptions.append("Text-only analysis cannot verify whether a known contact's account was hijacked unless verified out-of-band.")

    score = max(0, min(100, score))
    if matched_categories:
        matched_categories.sort(key=lambda x: x[1], reverse=True)
        primary_category = matched_categories[0][0]
    elif max_url_score >= 40:
        primary_category = "Phishing Link in Message"
    elif score >= 25:
        primary_category = "Suspicious Social Engineering Message"
    else:
        primary_category = "Low-Signal Message"

    return {
        "scan_type": "message",
        "base_score": score,
        "scam_category": primary_category,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": {
            "embedded_urls": cleaned_urls,
            "upi_ids": upi_ids,
            "sender": sender,
            "char_length": len(text),
        },
    }

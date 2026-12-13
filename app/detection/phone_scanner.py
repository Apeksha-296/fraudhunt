"""Phone Number Normalization, Carrier/Region Inspection, Prefix Risk, and Community Report Scanner."""

from __future__ import annotations

import re
from typing import Any

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, number_type

from app.db import db
from app.detection.message_scanner import analyze_message

NANP_TOLL_FREE = {"800", "888", "877", "866", "855", "844", "833"}
NANP_HIGH_RISK_PREFIXES = {"900", "876", "809", "473", "284", "649"}

NUMBER_TYPE_LABELS = {
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE: "Fixed Line / Landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.TOLL_FREE: "Toll-Free",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate (High Billing Risk)",
    PhoneNumberType.VOIP: "VoIP / Virtual Number",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.UAN: "Universal Access Number",
    PhoneNumberType.PAGER: "Pager",
}


def analyze_phone_number(raw_number: str, context: str | None = None) -> dict[str, Any]:
    """
    Normalize phone number via `phonenumbers`, identify country/line type, check community reports,
    and inspect caller claims without ever fabricating personal ownership attribution.
    """
    cleaned = raw_number.strip()
    digits = re.sub(r"\D", "", cleaned)

    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = [
        "Caller ID numbers can be spoofed by scammers; a recognizable local or official-looking number never proves identity alone.",
        "FraudHunt never attributes a phone number to a named individual or declares it definitively fraudulent without verified evidence.",
    ]
    unavailable_data: list[str] = [
        "Live telecom carrier HLR status and private subscriber ownership registries are not accessible without authorized telecom APIs."
    ]

    e164 = cleaned
    region_code: str | None = None
    country_code: str | None = None
    geo_label = "Unknown region"
    carrier_label = ""
    line_type_label = "Unknown"
    is_valid = False

    try:
        default_region = None if cleaned.startswith("+") else "IN"
        parsed = phonenumbers.parse(cleaned, default_region)
        is_valid = phonenumbers.is_valid_number(parsed)
        if parsed.country_code:
            country_code = str(parsed.country_code)
        region_code = phonenumbers.region_code_for_number(parsed) or None
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        geo_label = geocoder.description_for_number(parsed, "en") or (region_code or "Unknown region")
        carrier_label = carrier.name_for_number(parsed, "en") or ""
        ntype = number_type(parsed)
        line_type_label = NUMBER_TYPE_LABELS.get(ntype, "Other / Unclassified")

        if ntype == PhoneNumberType.PREMIUM_RATE:
            score += 40
            evidence.append({
                "title": "Premium-Rate Number Classification",
                "detail": "Number falls under a premium-rate prefix where callbacks can incur elevated charges ('Wangiri' trap).",
                "severity": "danger",
                "source": "heuristic:phonenumbers",
            })
        elif ntype == PhoneNumberType.VOIP:
            score += 18
            evidence.append({
                "title": "VoIP / Virtual Number Range",
                "detail": "Number matches a VoIP range; virtual numbers are inexpensive to obtain anonymously for scam outreach.",
                "severity": "warning",
                "source": "heuristic:phonenumbers",
            })
        elif ntype == PhoneNumberType.TOLL_FREE:
            score += 12
            evidence.append({
                "title": "Toll-Free Prefix Detected",
                "detail": "Toll-free ranges are commonly rented or spoofed in fake tech-support and refund scams.",
                "severity": "info",
                "source": "heuristic:phonenumbers",
            })
    except Exception:
        pass

    if len(digits) < 7 or len(digits) > 15 or not is_valid:
        score += 22 if len(digits) < 7 or len(digits) > 15 else 10
        evidence.append({
            "title": "Invalid or Unusual Phone Format",
            "detail": f"Contains {len(digits)} digit(s); standardized international validation did not confirm a normal public subscriber format.",
            "severity": "warning",
            "source": "heuristic:phone_format",
        })

    detail_bits = [f"Normalized: {e164}", f"Region: {geo_label}", f"Type: {line_type_label}"]
    if carrier_label:
        detail_bits.append(f"Original carrier prefix: {carrier_label}")
    evidence.append({
        "title": "Phone Normalization & Metadata",
        "detail": " | ".join(detail_bits),
        "severity": "info",
        "source": "extraction:phonenumbers",
    })

    # NANP high-risk prefix check (+1)
    if country_code == "1" and len(digits) >= 11:
        area = digits[1:4]
        if area in NANP_HIGH_RISK_PREFIXES:
            score += 42
            evidence.append({
                "title": f"High-Risk International Rate Area Code (+1-{area})",
                "detail": f"Area code '{area}' is frequently misused in one-ring callback ('Wangiri') toll-fraud schemes.",
                "severity": "danger",
                "source": "heuristic:phone_prefix",
            })
        elif area in NANP_TOLL_FREE and score < 15:
            score += 15

    # Sequential / repeating synthetic digit check
    if re.search(r"(\d)\1{4,}", digits) or any(seq in digits for seq in ("123456", "654321", "000000")):
        score += 18
        evidence.append({
            "title": "Synthetic / Patterned Digit Sequence",
            "detail": "Number contains repeated or sequential digits often seen in spoofed caller IDs.",
            "severity": "warning",
            "source": "heuristic:phone_format",
        })

    # Community reports DB check
    community_matches = db.find_matching_reports(e164) or db.find_matching_reports(digits[-10:] if len(digits) >= 10 else digits)
    if community_matches:
        score += min(35, 22 + 5 * len(community_matches))
        evidence.append({
            "title": f"Community Scam Report Match ({len(community_matches)})",
            "detail": (
                f"Matched {len(community_matches)} user-submitted FraudHunt community report(s) referencing this number "
                f"(e.g., '{community_matches[0].get('scam_category', 'Scam')}'). Community reports are user-submitted and unverified."
            ),
            "severity": "danger",
            "source": "threat_intel:community_reports",
        })

    category = "Phone Number Risk Check"
    if context and context.strip():
        ctx_res = analyze_message(context.strip(), sender=e164, check_embedded_urls=False)
        score = max(score, ctx_res["base_score"])
        if ctx_res["base_score"] >= 35:
            score = min(100, score + 10)
            category = f"Suspicious Caller — {ctx_res['scam_category']}"
        evidence.extend(ctx_res["evidence"])
        assumptions.extend(ctx_res["assumptions"])
        unavailable_data.extend(ctx_res["unavailable_data"])

        lower_ctx = context.lower()
        if any(b in lower_ctx for b in ("bank", "police", "irs", "customs", "fedex", "amazon", "microsoft", "support")):
            if cleaned.startswith("+") and country_code not in {"1", "91", "44"}:
                score += 20
                evidence.append({
                    "title": "Official Claim from Unexpected Foreign Country Code",
                    "detail": f"Context claims domestic official/bank support while prefix resolves to {geo_label} (+{country_code}).",
                    "severity": "danger",
                    "source": "heuristic:caller_context",
                })
    else:
        assumptions.append("Without caller context (what they asked or texted), number formatting alone cannot confirm scam intent.")

    return {
        "scan_type": "phone",
        "base_score": max(0, min(100, score)),
        "scam_category": category,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": {
            "raw_number": cleaned,
            "normalized_e164": e164,
            "digits": digits,
            "region": geo_label,
            "region_code": region_code,
            "country_code": country_code,
            "line_type": line_type_label,
            "carrier": carrier_label or None,
            "valid_format": is_valid,
            "community_reports_matched": len(community_matches),
        },
    }

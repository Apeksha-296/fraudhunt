"""URL & Domain Fraud Detection Scanner."""

from __future__ import annotations

import base64
import ipaddress
import math
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from app.config import settings
from app.detection.ssrf_guard import check_public_host, normalize_url, safe_fetch_url

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "loan", "tk", "ml", "ga", "cf", "gq",
    "icu", "work", "support", "zip", "mov", "buzz", "rest", "surf", "cam",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy",
    "is.gd", "buff.ly", "cutt.ly", "shorturl.at", "tiny.cc",
}

SUSPICIOUS_PATH_KEYWORDS = {
    "login", "signin", "verify", "verification", "kyc", "update", "secure",
    "security", "account", "unlock", "suspended", "confirm", "wallet",
    "claim", "reward", "prize", "refund", "otp", "upi", "webscr", "billing",
}

KNOWN_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "accounts.google.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "whatsapp": ["whatsapp.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "irs": ["irs.gov"],
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(label: str) -> str:
    return (
        label.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _check_external_intel(url: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Query optional external threat intelligence APIs (Google Safe Browsing, Google Web Risk, VirusTotal)."""
    evidence: list[dict[str, Any]] = []
    unavailable: list[str] = []

    if settings.google_safe_browsing_api_key:
        try:
            endpoint = (
                "https://safebrowsing.googleapis.com/v4/threatMatches:find"
                f"?key={settings.google_safe_browsing_api_key}"
            )
            payload = {
                "client": {"clientId": "fraudhunt", "clientVersion": "2.0.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }
            resp = httpx.post(endpoint, json=payload, timeout=5.0)
            resp.raise_for_status()
            matches = resp.json().get("matches", [])
            if matches:
                types = ", ".join({m.get("threatType", "THREAT") for m in matches})
                evidence.append({
                    "title": "Google Safe Browsing Flagged",
                    "detail": f"Verified threat feed flagged this URL for: {types}.",
                    "severity": "danger",
                    "source": "threat_intel:google_safe_browsing",
                })
            else:
                evidence.append({
                    "title": "Google Safe Browsing Check",
                    "detail": "No match in Google Safe Browsing at scan time (unflagged links can still be brand-new scams).",
                    "severity": "positive",
                    "source": "threat_intel:google_safe_browsing",
                })
        except Exception as exc:
            unavailable.append(f"Google Safe Browsing lookup failed ({type(exc).__name__}).")
    elif settings.google_web_risk_api_key:
        try:
            resp = httpx.get(
                "https://webrisk.googleapis.com/v1/uris:search",
                params={
                    "key": settings.google_web_risk_api_key,
                    "uri": url,
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                },
                timeout=5.0,
            )
            resp.raise_for_status()
            threat = resp.json().get("threat")
            if threat and threat.get("threatTypes"):
                evidence.append({
                    "title": "Google Web Risk Flagged",
                    "detail": f"Verified Web Risk feed flagged URL for: {', '.join(threat['threatTypes'])}.",
                    "severity": "danger",
                    "source": "threat_intel:google_web_risk",
                })
            else:
                evidence.append({
                    "title": "Google Web Risk Check",
                    "detail": "No active Web Risk match at scan time (does not guarantee safety).",
                    "severity": "positive",
                    "source": "threat_intel:google_web_risk",
                })
        except Exception as exc:
            unavailable.append(f"Google Web Risk lookup failed ({type(exc).__name__}).")
    else:
        unavailable.append("Google Safe Browsing / Web Risk API key not configured; live blocklist lookup skipped.")

    if settings.virustotal_api_key:
        try:
            url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
            resp = httpx.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": settings.virustotal_api_key},
                timeout=6.0,
            )
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                harmless = int(stats.get("harmless", 0))
                if mal > 0 or susp > 0:
                    evidence.append({
                        "title": f"VirusTotal Multi-Engine Alert ({mal} malicious, {susp} suspicious)",
                        "detail": f"VirusTotal security vendors flagged this URL ({mal} malicious, {susp} suspicious, {harmless} clean).",
                        "severity": "danger" if mal >= 1 else "warning",
                        "source": "threat_intel:virustotal",
                    })
                else:
                    evidence.append({
                        "title": "VirusTotal Reputation Check",
                        "detail": f"0 security vendors flagged this cached URL ({harmless} clean). New phishing links may still be unindexed.",
                        "severity": "positive",
                        "source": "threat_intel:virustotal",
                    })
            elif resp.status_code == 404:
                unavailable.append("URL has no prior cached report in VirusTotal (submission skipped to avoid leaking private URLs).")
            else:
                unavailable.append(f"VirusTotal lookup returned HTTP {resp.status_code}.")
        except Exception as exc:
            unavailable.append(f"VirusTotal lookup failed ({type(exc).__name__}).")
    else:
        unavailable.append("VirusTotal API key not configured; multi-engine reputation lookup skipped.")

    return evidence, unavailable


def _inspect_tls_certificate(host: str, port: int = 443) -> tuple[dict[str, Any] | None, str | None]:
    """Perform a non-executing TLS handshake to check certificate validity and expiry on HTTPS hosts."""
    if not host:
        return None, None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=1.8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return None, None
                not_after = cert.get("notAfter")
                issuer_tuples = cert.get("issuer", ())
                issuer = ", ".join(f"{k}={v}" for tup in issuer_tuples for k, v in tup if k in {"organizationName", "commonName"})
                days_left = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                return {"issuer": issuer or "Unknown CA", "days_until_expiry": days_left}, None
    except ssl.SSLCertVerificationError as exc:
        return None, f"TLS certificate verification failed: {exc.reason}"
    except Exception:
        return None, None


def analyze_url(raw_url: str, check_redirects: bool = True) -> dict[str, Any]:
    """Perform comprehensive lexical, structural, brand-lookalike, and optional live URL inspection."""
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()

    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = []
    unavailable_data: list[str] = []
    detected_brands: list[str] = []

    # 1. HTTPS vs HTTP
    if parsed.scheme.lower() == "http":
        score += 18
        evidence.append({
            "title": "Unencrypted HTTP Link",
            "detail": "The link uses plain HTTP instead of HTTPS. Legitimate banks and login pages use HTTPS encryption.",
            "severity": "warning",
            "source": "url_structure",
        })
    else:
        evidence.append({
            "title": "HTTPS Protocol Used",
            "detail": "The URL uses HTTPS encryption. Note: scam sites can also obtain free HTTPS certificates.",
            "severity": "info",
            "source": "url_structure",
        })

    # 2. Raw IP address host
    is_ip_host = False
    try:
        ipaddress.ip_address(host)
        is_ip_host = True
    except ValueError:
        pass

    if is_ip_host:
        score += 35
        evidence.append({
            "title": "Raw IP Address Instead of Domain",
            "detail": f"The link points directly to an IP address ({host}) rather than a recognizable domain name.",
            "severity": "danger",
            "source": "url_structure",
        })

    # 3. '@' credential deception
    if "@" in parsed.netloc:
        score += 35
        evidence.append({
            "title": "Misleading '@' Symbol in Address",
            "detail": "URLs containing '@' can disguise the real destination server after the '@' sign.",
            "severity": "danger",
            "source": "url_structure",
        })

    # 4. Punycode / IDN homograph check
    if "xn--" in host:
        score += 28
        evidence.append({
            "title": "Internationalized (Punycode) Domain",
            "detail": "Domain uses 'xn--' encoding, which attackers sometimes abuse to mimic lookalike letters.",
            "severity": "danger",
            "source": "domain_analysis",
        })

    # 5. Subdomain & TLD analysis
    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if parts else ""
    if not is_ip_host and len(parts) >= 4:
        score += 16
        evidence.append({
            "title": "Excessive Subdomain Depth",
            "detail": f"Domain has {len(parts)} labels ({host}), a common trick to push fake brand names to the left.",
            "severity": "warning",
            "source": "domain_analysis",
        })

    if tld in SUSPICIOUS_TLDS:
        score += 20
        evidence.append({
            "title": f"High-Risk Top-Level Domain (.{tld})",
            "detail": f"The '.{tld}' domain extension is frequently seen in disposable phishing campaigns.",
            "severity": "warning",
            "source": "domain_analysis",
        })

    # 6. URL Shortener
    if host in URL_SHORTENERS:
        score += 22
        evidence.append({
            "title": "Shortened Link Hides Destination",
            "detail": f"Uses '{host}', which masks the final destination URL until visited.",
            "severity": "warning",
            "source": "url_structure",
        })

    # 7. Brand impersonation & typosquatting
    registrable = ".".join(parts[-2:]) if len(parts) >= 2 else host
    domain_labels = parts[:-1] if len(parts) >= 2 else parts
    joined_labels = ".".join(domain_labels)

    for brand, official_domains in KNOWN_BRANDS.items():
        if any(host == d or host.endswith(f".{d}") for d in official_domains):
            continue

        if brand in joined_labels or brand in path_and_query:
            score += 34
            detected_brands.append(brand)
            evidence.append({
                "title": f"Possible '{brand.title()}' Impersonation",
                "detail": f"Contains the brand name '{brand}' on an unverified domain ({registrable}), not an official {brand.title()} domain.",
                "severity": "danger",
                "source": "brand_check",
            })
            continue

        # Typosquatting check on main domain label
        main_label = parts[-2] if len(parts) >= 2 else host
        normalized_label = _normalize_homoglyphs(main_label)
        dist = _levenshtein(normalized_label, brand)
        if len(brand) >= 5 and (dist == 1 or (normalized_label == brand and main_label != brand)):
            score += 36
            detected_brands.append(brand)
            evidence.append({
                "title": f"Lookalike / Typosquatted Domain for '{brand.title()}'",
                "detail": f"Domain label '{main_label}' closely mimics '{brand}' (possible character substitution or typo trap).",
                "severity": "danger",
                "source": "brand_check",
            })

    # 8. Suspicious path / query keywords & hyphen density
    matched_keywords = sorted({kw for kw in SUSPICIOUS_PATH_KEYWORDS if re.search(rf"\b{kw}\b|[-_/]{kw}", path_and_query + " " + host)})
    if matched_keywords:
        add = min(24, 8 * len(matched_keywords))
        score += add
        evidence.append({
            "title": "Sensitive Action Keywords in URL",
            "detail": f"URL contains high-risk terms often used in credential harvesting: {', '.join(matched_keywords[:6])}.",
            "severity": "warning" if add < 16 else "danger",
            "source": "lexical_analysis",
        })

    if host.count("-") >= 3:
        score += 14
        evidence.append({
            "title": "Multiple Hyphens in Domain",
            "detail": f"Domain contains {host.count('-')} hyphens, common in impersonation domains like 'secure-bank-verify-login'.",
            "severity": "warning",
            "source": "domain_analysis",
        })

    query_params = parse_qs(parsed.query)
    if any(k.lower() in {"redirect", "next", "url", "target", "continue"} for k in query_params):
        score += 12
        evidence.append({
            "title": "Open-Redirect Style Query Parameter",
            "detail": "Link carries a forwarding parameter (e.g., redirect/next/url) that can bounce visitors elsewhere.",
            "severity": "warning",
            "source": "url_structure",
        })

    if len(normalized) > 110 or _shannon_entropy(parsed.path + parsed.query) > 4.4:
        score += 10
        evidence.append({
            "title": "Unusually Long or Obfuscated URL",
            "detail": "High character randomness or excessive URL length can hide tracking tokens or deceptive paths.",
            "severity": "info",
            "source": "url_structure",
        })

    # 9. SSRF-safe DNS & redirect check
    dns_safe, dns_reason, resolved_ips = check_public_host(host)
    fetch_info: dict[str, Any] = {"dns_checked": True, "resolved_ips": resolved_ips}
    if not dns_safe and dns_reason:
        if "Blocked" in dns_reason:
            score += 30
            evidence.append({
                "title": "Restricted or Local Address Target",
                "detail": dns_reason,
                "severity": "danger",
                "source": "ssrf_guard",
            })
        else:
            unavailable_data.append(dns_reason)
    elif check_redirects:
        fetch_report = safe_fetch_url(normalized)
        fetch_info["redirect_chain"] = fetch_report.redirect_chain
        fetch_info["final_url"] = fetch_report.final_url
        if fetch_report.fetched:
            if len(fetch_report.redirect_chain) > 1:
                score += 14
                evidence.append({
                    "title": f"Redirect Chain Detected ({len(fetch_report.redirect_chain)} hops)",
                    "detail": f"Link redirects through multiple addresses ending at {fetch_report.final_url}.",
                    "severity": "warning",
                    "source": "redirect_inspector",
                })
            if not fetch_report.uses_https:
                score += 15
                evidence.append({
                    "title": "Final Destination Lacks HTTPS",
                    "detail": f"After redirection, final destination ({fetch_report.final_url}) is unencrypted HTTP.",
                    "severity": "warning",
                    "source": "redirect_inspector",
                })
        elif fetch_report.error:
            unavailable_data.append(fetch_report.error)

        if parsed.scheme.lower() == "https":
            cert_info, cert_err = _inspect_tls_certificate(host, parsed.port or 443)
            fetch_info["tls_certificate"] = cert_info
            if cert_err:
                score += 24
                evidence.append({
                    "title": "TLS / SSL Certificate Problem",
                    "detail": cert_err,
                    "severity": "danger",
                    "source": "threat_intel:tls_inspector",
                })
            elif cert_info:
                evidence.append({
                    "title": "Valid TLS Certificate Observed",
                    "detail": f"Issued by {cert_info['issuer']} (expires in {cert_info['days_until_expiry']} days). Note: valid HTTPS does not confirm website honesty.",
                    "severity": "info",
                    "source": "threat_intel:tls_inspector",
                })

    # 10. Optional external threat feeds
    ext_evidence, ext_unavailable = _check_external_intel(normalized)
    for item in ext_evidence:
        if item["severity"] == "danger":
            score += 45
        evidence.append(item)
    unavailable_data.extend(ext_unavailable)

    unavailable_data.append("Domain registration age (WHOIS/RDAP) was not verified live in this lightweight scan.")
    assumptions.append("Static URL patterns cannot detect compromised legitimate websites or brand-new clean-looking phishing links.")

    score = max(0, min(100, score))

    if detected_brands:
        category = "Brand Impersonation / Phishing URL"
    elif host in URL_SHORTENERS:
        category = "Obfuscated / Shortened Link"
    elif score >= 40:
        category = "Suspicious Phishing Link"
    else:
        category = "Low-Signal Link Inspection"

    return {
        "scan_type": "url",
        "normalized_url": normalized,
        "host": host,
        "base_score": score,
        "scam_category": category,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": fetch_info,
    }

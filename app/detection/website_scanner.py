"""Website Content & Security Signal Scanner (SSRF-protected, non-executing)."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

from app.detection.ssrf_guard import safe_fetch_url
from app.detection.url_scanner import KNOWN_BRANDS, analyze_url


class _PassiveHTMLInspector(HTMLParser):
    """Extract passive metadata from HTML without executing scripts or loading external assets."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_parts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.current_form: dict[str, Any] | None = None
        self.password_inputs = 0
        self.sensitive_inputs = 0
        self.meta_description = ""
        self.text_snippets: list[str] = []
        self._skip_text = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t in {"script", "style"}:
            self._skip_text = True
        elif t == "meta" and attr_map.get("name", "").lower() == "description":
            self.meta_description = attr_map.get("content", "")[:240]
        elif t == "form":
            self.current_form = {"action": attr_map.get("action", ""), "method": attr_map.get("method", "get")}
            self.forms.append(self.current_form)
        elif t == "input":
            input_type = attr_map.get("type", "").lower()
            input_name = f"{attr_map.get('name', '')} {attr_map.get('id', '')} {attr_map.get('placeholder', '')}".lower()
            if input_type == "password":
                self.password_inputs += 1
            if any(w in input_name for w in ("card", "cvv", "ssn", "pin", "otp", "routing", "account", "seed", "mnemonic")):
                self.sensitive_inputs += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t in {"script", "style"}:
            self._skip_text = False
        elif t == "form":
            self.current_form = None

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        elif not self._skip_text:
            stripped = data.strip()
            if stripped and len(self.text_snippets) < 60:
                self.text_snippets.append(stripped[:200])


def analyze_website(raw_url: str, allow_live_fetch: bool = True) -> dict[str, Any]:
    """Combine URL/domain analysis with passive SSRF-safe HTTP/HTML inspection."""
    url_analysis = analyze_url(raw_url, check_redirects=False)
    normalized_url = url_analysis["normalized_url"]
    host = url_analysis["host"]

    score = url_analysis["base_score"]
    evidence = list(url_analysis["evidence"])
    assumptions = list(url_analysis["assumptions"])
    unavailable_data = list(url_analysis["unavailable_data"])
    metadata: dict[str, Any] = dict(url_analysis["metadata"])
    category = url_analysis["scam_category"]

    if not allow_live_fetch:
        unavailable_data.append("Live website fetching is disabled in Settings; only URL & domain structure were inspected.")
        return {
            "scan_type": "website",
            "normalized_url": normalized_url,
            "host": host,
            "base_score": score,
            "scam_category": category,
            "evidence": evidence,
            "assumptions": assumptions,
            "unavailable_data": unavailable_data,
            "metadata": metadata,
        }

    fetch_report = safe_fetch_url(normalized_url)
    metadata["live_fetch"] = {
        "fetched": fetch_report.fetched,
        "status_code": fetch_report.status_code,
        "final_url": fetch_report.final_url,
        "redirect_count": max(0, len(fetch_report.redirect_chain) - 1),
    }

    if not fetch_report.fetched:
        unavailable_data.append(fetch_report.error or "Target website could not be reached for passive HTML inspection.")
        return {
            "scan_type": "website",
            "normalized_url": normalized_url,
            "host": host,
            "base_score": score,
            "scam_category": category,
            "evidence": evidence,
            "assumptions": assumptions,
            "unavailable_data": unavailable_data,
            "metadata": metadata,
        }

    final_host = (urlparse(fetch_report.final_url or normalized_url).hostname or host).lower()
    if len(fetch_report.redirect_chain) > 1:
        score += 12
        evidence.append({
            "title": f"Website Redirected ({len(fetch_report.redirect_chain) - 1} hop(s))",
            "detail": f"Final destination after redirects: {fetch_report.final_url}",
            "severity": "warning",
            "source": "website_http",
        })

    # Security headers check
    headers = fetch_report.headers
    missing_sec_headers = [
        h for h in ("strict-transport-security", "content-security-policy", "x-frame-options")
        if h not in headers
    ]
    if missing_sec_headers and fetch_report.uses_https:
        evidence.append({
            "title": "Missing Defensive Browser Headers",
            "detail": f"Site omits {', '.join(missing_sec_headers)} (common on hastily built sites, though not proof of fraud alone).",
            "severity": "info",
            "source": "website_http",
        })

    if fetch_report.html_snippet:
        parser = _PassiveHTMLInspector()
        parser.feed(fetch_report.html_snippet)
        title = " ".join(parser.title_parts).strip()[:160]
        visible_text = " ".join(parser.text_snippets).lower()
        combined_text = f"{title.lower()} {parser.meta_description.lower()} {visible_text}"
        metadata["page_title"] = title
        metadata["forms_found"] = len(parser.forms)

        # Brand mismatch check between page content and actual host
        for brand, official_domains in KNOWN_BRANDS.items():
            if any(final_host == d or final_host.endswith(f".{d}") for d in official_domains):
                continue
            if re.search(rf"\b{brand}\b", title.lower()) or combined_text.count(brand) >= 2:
                score += 36
                category = f"Fake {brand.title()} Impersonation Website"
                evidence.append({
                    "title": f"Content Claims '{brand.title()}' on Unofficial Domain",
                    "detail": f"Page title/text references '{brand.title()}', but the domain is '{final_host}'.",
                    "severity": "danger",
                    "source": "website_content",
                })
                break

        # Password/card harvesting forms on suspicious or HTTP pages
        if parser.password_inputs > 0 or parser.sensitive_inputs > 0:
            if not fetch_report.uses_https:
                score += 35
                evidence.append({
                    "title": "Password or Financial Form Over Unencrypted HTTP",
                    "detail": "Page requests sensitive credentials without HTTPS encryption.",
                    "severity": "danger",
                    "source": "website_content",
                })
            elif score >= 25:
                score += 20
                evidence.append({
                    "title": "Credential or Payment Form on Suspicious Domain",
                    "detail": f"Detected {parser.password_inputs} password field(s) and {parser.sensitive_inputs} sensitive financial/OTP field(s).",
                    "severity": "danger",
                    "source": "website_content",
                })

        # External form submission check
        for form in parser.forms:
            action = (form.get("action") or "").strip()
            if action.startswith(("http://", "https://")):
                action_host = (urlparse(action).hostname or "").lower()
                if action_host and action_host != final_host:
                    score += 18
                    evidence.append({
                        "title": "Form Submits Data to Different Domain",
                        "detail": f"A form on '{final_host}' sends input directly to '{action_host}'.",
                        "severity": "warning",
                        "source": "website_content",
                    })
                    break

        # Obfuscated JS patterns (never executed)
        lower_html = fetch_report.html_snippet.lower()
        if any(sig in lower_html for sig in ("eval(atob(", "fromcharcode(", "unescape(")):
            score += 20
            evidence.append({
                "title": "Obfuscated Script Pattern Detected",
                "detail": "Static inspection found obfuscated JavaScript helpers (eval/atob/fromCharCode), sometimes used to hide phishing forms.",
                "severity": "warning",
                "source": "website_content",
            })

    assumptions.append("Passive HTML inspection does not execute client-side JavaScript, so dynamically rendered phishing forms may not appear in raw HTML.")
    score = max(0, min(100, score))

    if score >= 60 and category == "Low-Signal Link Inspection":
        category = "Suspected Phishing / Malicious Website"

    return {
        "scan_type": "website",
        "normalized_url": normalized_url,
        "host": host,
        "base_score": score,
        "scam_category": category,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": metadata,
    }

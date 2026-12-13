"""SSRF protection and safe HTTP inspection utilities."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import httpx

from app.config import settings

ALLOWED_SCHEMES = {"http", "https"}


@dataclass
class FetchReport:
    """Result of a guarded server-side HTTP inspection."""

    attempted: bool = False
    fetched: bool = False
    final_url: str | None = None
    status_code: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    html_snippet: str = ""
    uses_https: bool = False
    error: str | None = None


def normalize_url(raw_url: str) -> str:
    """Normalize and validate URL scheme (http/https only)."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    if "://" not in cleaned:
        # Reject dangerous schemes written without // like javascript:alert(1)
        lowered = cleaned.lower()
        if any(lowered.startswith(prefix) for prefix in ("javascript:", "data:", "vbscript:", "file:", "ftp:")):
            raise ValueError("Unsupported or unsafe URL scheme.")
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError(f"Only http and https URLs are supported (got '{parsed.scheme}').")
    if not parsed.hostname:
        raise ValueError("URL must include a valid domain or host.")
    return cleaned


def _is_blocked_ip(ip_str: str) -> bool:
    """Return True if the IP belongs to loopback, private, link-local, or reserved space."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True

    # Explicit CGNAT (100.64.0.0/10) check
    if isinstance(ip_obj, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip_obj in cgnat:
            return True

    return False


def check_public_host(hostname: str) -> tuple[bool, str | None, list[str]]:
    """
    Validate that a hostname does not resolve to local, private, or metadata IPs.
    Returns (is_safe, block_reason, resolved_ips).
    """
    host = hostname.strip().rstrip(".").lower()
    if not host:
        return False, "Empty hostname.", []

    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".localhost")):
        return False, f"Blocked internal/local hostname '{host}'.", []

    # Direct IP check first
    try:
        ipaddress.ip_address(host)
        if _is_blocked_ip(host):
            return False, f"Blocked private or non-public IP address '{host}'.", [host]
        return True, None, [host]
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution unavailable or domain does not resolve ({exc}).", []

    resolved_ips = sorted({entry[4][0] for entry in addr_info if entry[4]})
    if not resolved_ips:
        return False, "Domain returned no IP addresses.", []

    for ip in resolved_ips:
        if _is_blocked_ip(ip):
            return False, f"Hostname resolves to restricted non-public IP ({ip}).", resolved_ips

    return True, None, resolved_ips


def safe_fetch_url(
    url: str,
    max_bytes: int | None = None,
    timeout: float | None = None,
    max_redirects: int = 5,
) -> FetchReport:
    """
    Safely fetch a URL for passive header/HTML inspection with SSRF protection on every hop.
    Never executes scripts or renders active content.
    """
    report = FetchReport(attempted=True)
    max_bytes = max_bytes or settings.max_fetch_bytes
    timeout = timeout or settings.fetch_timeout_seconds

    current_url = url
    visited: list[str] = []

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            headers={
                "User-Agent": "FraudHunt-SecurityInspector/1.0 (+passive-read-only)",
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
            },
        ) as client:
            for _ in range(max_redirects + 1):
                parsed = urlparse(current_url)
                if parsed.scheme.lower() not in ALLOWED_SCHEMES or not parsed.hostname:
                    report.error = "Blocked invalid or unsupported URL scheme during inspection."
                    return report

                is_safe, reason, _ = check_public_host(parsed.hostname)
                if not is_safe:
                    report.error = reason
                    return report

                visited.append(current_url)
                with client.stream("GET", current_url) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                        next_url = urljoin(current_url, resp.headers["location"])
                        if next_url in visited:
                            report.error = "Redirect loop detected."
                            report.redirect_chain = visited
                            return report
                        current_url = next_url
                        continue

                    report.fetched = True
                    report.final_url = str(resp.url)
                    report.status_code = resp.status_code
                    report.redirect_chain = visited
                    report.uses_https = urlparse(report.final_url).scheme.lower() == "https"
                    report.headers = {k.lower(): v for k, v in resp.headers.items()}
                    report.content_type = report.headers.get("content-type", "")

                    if "html" in report.content_type.lower() or "text" in report.content_type.lower():
                        chunks: list[bytes] = []
                        total = 0
                        for chunk in resp.iter_bytes():
                            if total + len(chunk) > max_bytes:
                                chunks.append(chunk[: max_bytes - total])
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                        report.html_snippet = b"".join(chunks).decode("utf-8", errors="replace")
                    return report

            report.error = f"Exceeded maximum redirect hops ({max_redirects})."
            report.redirect_chain = visited
            return report

    except httpx.HTTPError as exc:
        report.redirect_chain = visited
        report.error = f"Live network fetch unavailable ({type(exc).__name__}: {exc})."
        return report
    except Exception as exc:  # pragma: no cover - defensive guard
        report.redirect_chain = visited
        report.error = f"Safe inspection halted ({type(exc).__name__})."
        return report

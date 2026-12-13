"""Clean downloadable report builder (HTML, TXT, JSON) with safe escaping."""

from __future__ import annotations

import html
import json
from typing import Any


def build_html_report(scan: dict[str, Any]) -> str:
    """Render a standalone, self-contained, XSS-safe HTML security report."""
    esc = html.escape
    risk_level = scan["risk_level"]
    color_map = {
        "SAFE": "#16a34a",
        "LOW": "#2563eb",
        "MEDIUM": "#d97706",
        "HIGH": "#ea580c",
        "CRITICAL": "#dc2626",
    }
    badge_color = color_map.get(risk_level, "#475569")

    evidence_rows = "".join(
        f"<li><strong>[{esc(e.get('severity', 'info').upper())}] {esc(e.get('title', ''))}:</strong> "
        f"{esc(e.get('detail', ''))}</li>"
        for e in scan.get("evidence", [])
    ) or "<li>No specific evidence recorded.</li>"

    assumptions_rows = "".join(
        f"<li>{esc(a)}</li>" for a in scan.get("assumptions", [])
    ) or "<li>None recorded.</li>"

    unavailable_rows = "".join(
        f"<li>{esc(u)}</li>" for u in scan.get("unavailable_data", [])
    ) or "<li>None recorded.</li>"

    rec_rows = "".join(
        f"<li>{esc(r)}</li>" for r in scan.get("recommendations", [])
    )

    practice_rows = "".join(
        f"<li>{esc(p)}</li>" for p in scan.get("safe_practices", [])
    )

    agent_rows = "".join(
        f"<tr><td>{esc(a.get('agent_name', ''))}</td><td>{esc(a.get('role', ''))}</td>"
        f"<td>{esc(a.get('status', ''))}</td><td>{int(a.get('confidence', 0))}%</td>"
        f"<td>{esc(a.get('summary', ''))}</td></tr>"
        for a in scan.get("agent_breakdown", [])
    )

    extracted_block = ""
    if scan.get("extracted_text"):
        extracted_block = (
            "<section><h2>Extracted Content / Payload</h2>"
            f"<pre>{esc(scan['extracted_text'])}</pre></section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>FraudHunt Scan Report — {esc(scan['id'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.55; }}
    .card {{ max-width: 900px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 32px; box-shadow: 0 8px 24px rgba(15,23,42,0.06); }}
    header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid #e2e8f0; padding-bottom: 18px; margin-bottom: 22px; gap: 16px; }}
    .brand {{ font-weight: 800; font-size: 20px; color: #0f172a; }}
    .meta {{ color: #475569; font-size: 13px; margin-top: 4px; }}
    .badge {{ background: {badge_color}; color: #ffffff; padding: 8px 14px; border-radius: 999px; font-weight: 700; font-size: 14px; white-space: nowrap; }}
    h1 {{ font-size: 22px; margin: 0 0 8px; }}
    h2 {{ font-size: 15px; text-transform: uppercase; letter-spacing: .04em; color: #334155; margin: 24px 0 8px; }}
    .box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; margin-top: 10px; }}
    ul {{ padding-left: 20px; margin: 8px 0; }}
    li {{ margin-bottom: 6px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
    th {{ background: #f8fafc; color: #475569; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; white-space: pre-wrap; word-break: break-word; font-size: 13px; }}
    footer {{ margin-top: 28px; padding-top: 14px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; }}
  </style>
</head>
<body>
  <article class="card">
    <header>
      <div>
        <div class="brand">FraudHunt Security Report</div>
        <div class="meta">Scan ID: {esc(scan['id'])} &bull; Type: {esc(scan['scan_type'].upper())} &bull; Date: {esc(scan['created_at'])}</div>
        <div class="meta">Engine Mode: {esc(scan['analysis_mode'])} &bull; Confidence: {esc(str(scan.get('confidence_level', 'Medium')))} ({int(scan.get('confidence_score', 65))}%)</div>
      </div>
      <div class="badge">{esc(risk_level)} ({int(scan['risk_score'])}/100)</div>
    </header>

    <h1>{esc(scan['scam_category'])}</h1>
    <p><strong>Summary:</strong> {esc(scan['summary'])}</p>
    <div class="box"><strong>Analyzed Input:</strong> {esc(scan['raw_preview'])}</div>
    <div class="box"><strong>Confidence Assessment:</strong> {esc(scan.get('confidence_level', 'Medium'))} ({int(scan.get('confidence_score', 65))}%) &mdash; {esc(scan.get('confidence_reason', ''))}</div>

    <section>
      <h2>Plain-Language Explanation</h2>
      <p>{esc(scan['explanation'])}</p>
    </section>

    <section>
      <h2>Detected Evidence</h2>
      <ul>{evidence_rows}</ul>
    </section>

    <section>
      <h2>Recommended Actions</h2>
      <ul>{rec_rows}</ul>
    </section>

    <section>
      <h2>Safe Practices</h2>
      <ul>{practice_rows}</ul>
    </section>

    <section>
      <h2>Agent Analysis Breakdown</h2>
      <table>
        <thead><tr><th>Agent</th><th>Role</th><th>Status</th><th>Confidence</th><th>Summary</th></tr></thead>
        <tbody>{agent_rows}</tbody>
      </table>
    </section>

    <section>
      <h2>Assumptions &amp; Limitations</h2>
      <ul>{assumptions_rows}</ul>
    </section>

    <section>
      <h2>Unavailable Data / Unverified Signals</h2>
      <ul>{unavailable_rows}</ul>
    </section>

    {extracted_block}

    <footer>
      Generated by FraudHunt — Unified Fraud Detection &amp; Prevention Platform. Automated scans assist your judgment and do not guarantee 100% safety.
    </footer>
  </article>
</body>
</html>
"""


def build_text_report(scan: dict[str, Any]) -> str:
    """Render a clean plain-text report for easy sharing or archiving."""
    lines = [
        "==================================================",
        "           FRAUDHUNT SECURITY SCAN REPORT         ",
        "==================================================",
        f"Scan ID       : {scan['id']}",
        f"Scan Type     : {scan['scan_type'].upper()}",
        f"Timestamp     : {scan['created_at']}",
        f"Engine Mode   : {scan['analysis_mode']}",
        f"Risk Score    : {scan['risk_score']}/100 ({scan['risk_level']})",
        f"Confidence    : {scan.get('confidence_level', 'Medium')} ({scan.get('confidence_score', 65)}%)",
        f"Category      : {scan['scam_category']}",
        "",
        "ANALYZED INPUT:",
        f"  {scan['raw_preview']}",
        "",
        "SUMMARY:",
        f"  {scan['summary']}",
        "",
        "EXPLANATION:",
        f"  {scan['explanation']}",
        "",
        "DETECTED EVIDENCE:",
    ]
    for ev in scan.get("evidence", []):
        lines.append(f"  - [{ev.get('severity', 'info').upper()}] {ev.get('title')}: {ev.get('detail')}")

    lines.append("")
    lines.append("RECOMMENDED ACTIONS:")
    for rec in scan.get("recommendations", []):
        lines.append(f"  * {rec}")

    if scan.get("safe_practices"):
        lines.append("")
        lines.append("SAFE PRACTICES:")
        for sp in scan["safe_practices"]:
            lines.append(f"  * {sp}")

    if scan.get("agent_breakdown"):
        lines.append("")
        lines.append("AGENT ANALYSIS BREAKDOWN:")
        for ag in scan["agent_breakdown"]:
            lines.append(f"  - {ag.get('agent_name')} [{ag.get('status')}, {ag.get('confidence')}%]: {ag.get('summary')}")

    lines.append("")
    lines.append("ASSUMPTIONS & LIMITATIONS:")
    for item in scan.get("assumptions", []):
        lines.append(f"  - {item}")

    lines.append("")
    lines.append("UNAVAILABLE DATA:")
    for item in scan.get("unavailable_data", []):
        lines.append(f"  - {item}")

    if scan.get("extracted_text"):
        lines.extend(["", "EXTRACTED CONTENT:", scan["extracted_text"]])

    lines.append("==================================================")
    return "\n".join(lines)


def build_json_report(scan: dict[str, Any]) -> str:
    """Return formatted JSON report."""
    return json.dumps(scan, indent=2)

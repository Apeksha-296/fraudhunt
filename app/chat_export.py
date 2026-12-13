"""Dedicated Chat Export Builder (PDF with Page Numbers, TXT, and Structured JSON)."""

from __future__ import annotations

import json
import os
from typing import Any

from app.db import utc_now_iso

WINDOWS_UNICODE_FONTS = (
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Fonts\DejaVuSans.ttf",
)


def _latin_safe(text: str) -> str:
    """Transliterate characters unsupported by core PDF Helvetica cleanly."""
    return (
        text.replace("\u2022", "-")
        .replace("\u2014", "--")
        .replace("\u2013", "-")
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


def build_chat_json(conversation: dict[str, Any], messages: list[dict[str, Any]]) -> str:
    """Preserve complete conversation metadata, timestamps, roles, and attachments in JSON."""
    payload = {
        "export_type": "fraudhunt_chat_transcript",
        "exported_at": utc_now_iso(),
        "conversation": {
            "id": conversation["id"],
            "title": conversation["title"],
            "language": conversation.get("language", "English"),
            "linked_scan_id": conversation.get("linked_scan_id"),
            "created_at": conversation["created_at"],
            "updated_at": conversation["updated_at"],
        },
        "messages": [
            {
                "id": m["id"],
                "role": m["role"],
                "content": m["content"],
                "timestamp": m["created_at"],
                "attachment_name": m.get("attachment_name"),
                "attachment_type": m.get("attachment_type"),
                "model_name": m.get("model_name"),
                "status": m.get("status", "ok"),
            }
            for m in messages
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_chat_txt(conversation: dict[str, Any], messages: list[dict[str, Any]]) -> str:
    """Render clean plain-text chat transcript with timestamps, roles, and filenames."""
    exported_at = utc_now_iso()
    lines = [
        "================================================================",
        "              FRAUDHUNT AI — CONVERSATION EXPORT                ",
        "================================================================",
        f"Conversation Title : {conversation['title']}",
        f"Conversation ID    : {conversation['id']}",
        f"Language           : {conversation.get('language', 'English')}",
        f"Linked Scan ID     : {conversation.get('linked_scan_id') or 'None'}",
        f"Created At         : {conversation['created_at']}",
        f"Exported At        : {exported_at}",
        "----------------------------------------------------------------",
        "",
    ]

    for m in messages:
        role_label = "USER" if m["role"] == "user" else "FRAUDHUNT AI"
        model_info = f" [{m['model_name']}]" if m.get("model_name") else ""
        lines.append(f"[{m['created_at']}] {role_label}{model_info}:")
        if m.get("attachment_name"):
            lines.append(f"  Attachment: {m['attachment_name']} ({m.get('attachment_type') or 'file'})")
        lines.append(m["content"])
        if m.get("attachment_text"):
            lines.append("  --- Extracted Attachment Summary ---")
            lines.append("  " + m["attachment_text"][:1000].replace("\n", "\n  "))
        lines.append("")

    if not messages:
        lines.append("(No messages in this conversation.)")

    lines.append("================================================================")
    return "\n".join(lines)


def build_chat_pdf(conversation: dict[str, Any], messages: list[dict[str, Any]]) -> bytes:
    """Render a cleanly formatted PDF chat transcript with readable fonts and page numbers."""
    from fpdf import FPDF

    class _FraudHuntChatPDF(FPDF):
        def __init__(self, conv_title: str, exp_at: str, font_family_name: str) -> None:
            super().__init__()
            self.conv_title = conv_title
            self.exported_at = exp_at
            self.fh_font = font_family_name
            self.alias_nb_pages()

        def _safe_txt(self, s: str) -> str:
            return s if self.fh_font != "Helvetica" else _latin_safe(s)

        def header(self) -> None:
            self.set_x(self.l_margin)
            self.set_font(self.fh_font, "B", 13)
            self.set_text_color(29, 78, 216)
            self.cell(self.epw, 8, self._safe_txt("FraudHunt AI - Conversation Transcript"), new_x="LMARGIN", new_y="NEXT")
            self.set_x(self.l_margin)
            self.set_font(self.fh_font, "", 9)
            self.set_text_color(90, 100, 118)
            sub = f"Conversation: {self.conv_title[:68]}   |   Exported: {self.exported_at[:19]}"
            self.cell(self.epw, 5, self._safe_txt(sub), new_x="LMARGIN", new_y="NEXT")
            self.set_draw_color(210, 220, 235)
            self.line(self.l_margin, self.get_y() + 2, self.w - self.r_margin, self.get_y() + 2)
            self.ln(5)

        def footer(self) -> None:
            self.set_y(-14)
            self.set_x(self.l_margin)
            self.set_font(self.fh_font, "", 8)
            self.set_text_color(120, 130, 145)
            txt = f"FraudHunt AI Security Transcript  -  Page {self.page_no()} of {{nb}}"
            self.cell(self.epw, 8, self._safe_txt(txt), align="C")

    exported_at = utc_now_iso()
    pdf = _FraudHuntChatPDF(conversation["title"], exported_at, "Helvetica")

    font_path = next((p for p in WINDOWS_UNICODE_FONTS if os.path.isfile(p)), None)
    use_unicode_ttf = False
    if font_path:
        try:
            pdf.add_font("FHUni", "", font_path)
            pdf.add_font("FHUni", "B", font_path)
            pdf.fh_font = "FHUni"
            use_unicode_ttf = True
        except Exception:
            pdf.fh_font = "Helvetica"
            use_unicode_ttf = False

    def _safe(s: str) -> str:
        return s if use_unicode_ttf else _latin_safe(s)

    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    pdf.set_x(pdf.l_margin)
    pdf.set_font(pdf.fh_font, "", 9)
    pdf.set_text_color(71, 85, 105)
    meta_line = (
        f"Chat ID: {conversation['id']}  |  Language: {conversation.get('language', 'English')}  "
        f"|  Linked Scan: {conversation.get('linked_scan_id') or 'None'}"
    )
    pdf.multi_cell(pdf.epw, 5, _safe(meta_line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    if not messages:
        pdf.set_x(pdf.l_margin)
        pdf.set_font(pdf.fh_font, "", 10)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(pdf.epw, 8, _safe("No messages recorded in this conversation yet."), new_x="LMARGIN", new_y="NEXT")

    for m in messages:
        is_user = m["role"] == "user"
        role_title = "USER" if is_user else f"FRAUDHUNT AI{(' (' + m['model_name'] + ')') if m.get('model_name') else ''}"

        pdf.set_x(pdf.l_margin)
        pdf.set_fill_color(238, 244, 255) if is_user else pdf.set_fill_color(244, 247, 250)
        pdf.set_font(pdf.fh_font, "B", 9)
        pdf.set_text_color(29, 78, 216) if is_user else pdf.set_text_color(15, 23, 42)
        pdf.cell(pdf.epw, 6.5, _safe(f"{role_title}  |  {m['created_at'][:19]}"), fill=True, new_x="LMARGIN", new_y="NEXT")

        if m.get("attachment_name"):
            pdf.set_x(pdf.l_margin)
            pdf.set_font(pdf.fh_font, "B", 8.5)
            pdf.set_text_color(180, 83, 9)
            pdf.multi_cell(
                pdf.epw, 5, _safe(f"Attachment: {m['attachment_name']} ({m.get('attachment_type') or 'file'})"),
                new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR",
            )

        pdf.set_x(pdf.l_margin)
        pdf.set_font(pdf.fh_font, "", 10)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(
            pdf.epw, 5.5, _safe(m["content"] or " "),
            new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR",
        )
        pdf.ln(3.5)

    return bytes(pdf.output())

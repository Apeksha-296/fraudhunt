"""Safe PDF & Document Fraud Scanner (pypdf + Scanned-PDF RapidOCR + python-docx; never executes active content)."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from docx import Document as DocxDocument
from pypdf import PdfReader

from app.config import settings
from app.detection.message_scanner import URL_EXTRACT_RE, analyze_message
from app.detection.ocr_engine import extract_structured_entities, extract_text_from_scanned_pdf_pages
from app.detection.url_scanner import analyze_url

SUPPORTED_DOC_EXTENSIONS = {".pdf", ".txt", ".md", ".csv", ".eml", ".html", ".htm", ".docx"}
MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024

PDF_DANGEROUS_TOKENS = {
    b"/JavaScript": "Embedded JavaScript action inside PDF",
    b"/JS": "Embedded JS action tag inside PDF",
    b"/OpenAction": "Automatic OpenAction trigger when PDF opens",
    b"/AA": "Additional automatic trigger action (/AA)",
    b"/Launch": "Attempt to launch an external program (/Launch)",
    b"/EmbeddedFile": "Hidden embedded file attachment inside PDF",
    b"/SubmitForm": "PDF form submission action",
}

PDF_URI_RE = re.compile(rb"/URI\s*\(([^)]{4,500})\)")


def _extract_pdf_multipage(file_bytes: bytes) -> tuple[str, list[str], list[str], dict[str, Any]]:
    """
    Safely parse PDF pages via pypdf, check dangerous active directives, extract URI annotations,
    and automatically OCR image-only/scanned pages using pypdfium2 + RapidOCR.
    """
    if not file_bytes.lstrip().startswith(b"%PDF-"):
        raise ValueError("File does not have a valid %PDF header.")

    dangerous_hits: list[str] = []
    for token, desc in PDF_DANGEROUS_TOKENS.items():
        if token in file_bytes:
            dangerous_hits.append(f"{token.decode('ascii')}: {desc}")

    extracted_uris: list[str] = []
    for match in PDF_URI_RE.findall(file_bytes):
        uri = match.decode("latin-1", errors="replace").strip()
        if uri and uri not in extracted_uris:
            extracted_uris.append(uri)

    page_texts: dict[int, str] = {}
    empty_pages: list[int] = []
    total_pages = 0

    try:
        reader = PdfReader(io.BytesIO(file_bytes), strict=False)
        total_pages = len(reader.pages)
        for idx, page in enumerate(reader.pages[:15], start=1):
            try:
                txt = (page.extract_text() or "").strip()
            except Exception:
                txt = ""
            if len(txt) >= 12:
                page_texts[idx] = txt
            else:
                empty_pages.append(idx)

            # Extract link annotations safely
            try:
                annots = page.get("/Annots") or []
                for annot in annots:
                    obj = annot.get_object()
                    a_dict = obj.get("/A") if hasattr(obj, "get") else None
                    if a_dict and "/URI" in a_dict:
                        uri_val = str(a_dict["/URI"]).strip()
                        if uri_val and uri_val not in extracted_uris:
                            extracted_uris.append(uri_val)
            except Exception:
                pass
    except Exception:
        # Fallback to minimal PDF literal stream text if malformed demo PDF
        raw_literals = re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", file_bytes)
        joined = " ".join(m.decode("latin-1", errors="replace") for m in raw_literals).strip()
        if joined:
            total_pages = 1
            page_texts[1] = joined
        else:
            total_pages = 1
            empty_pages = [1]

    ocr_pages_used: list[int] = []
    ocr_engine = "none"
    if empty_pages:
        ocr_map, ocr_engine = extract_text_from_scanned_pdf_pages(file_bytes, page_numbers=empty_pages[:6])
        for pno, o_txt in ocr_map.items():
            page_texts[pno] = o_txt
            ocr_pages_used.append(pno)

    ordered_sections = [
        f"--- Page {pno}{' (OCR)' if pno in ocr_pages_used else ''} ---\n{page_texts[pno]}"
        for pno in sorted(page_texts.keys())
        if page_texts[pno].strip()
    ]
    combined = "\n\n".join(ordered_sections).strip()

    pdf_meta = {
        "total_pages": total_pages,
        "text_pages": sorted(set(page_texts.keys()) - set(ocr_pages_used)),
        "ocr_pages": sorted(ocr_pages_used),
        "ocr_engine": ocr_engine if ocr_pages_used else "none",
    }
    return combined, extracted_uris, dangerous_hits, pdf_meta


def _extract_docx_text_and_links(file_bytes: bytes) -> tuple[str, list[str], dict[str, Any]]:
    """Safely extract paragraphs, tables, and hyperlinks from a .docx container without running macros."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(file_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid DOCX file archive.") from exc

    with zf:
        total_size = sum(info.file_size for info in zf.infolist())
        if total_size > MAX_DECOMPRESSED_BYTES * 4:
            raise ValueError("DOCX uncompressed content exceeds safe inspection limits.")
        has_macros = any("vbaproject" in name.lower() for name in zf.namelist())
        links: list[str] = []
        if "word/_rels/document.xml.rels" in zf.namelist():
            rels_bytes = zf.read("word/_rels/document.xml.rels")
            rels_root = ET.fromstring(rels_bytes)
            for rel in rels_root:
                target = rel.attrib.get("Target", "")
                if target.startswith(("http://", "https://")) and target not in links:
                    links.append(target)

    doc = DocxDocument(io.BytesIO(file_bytes))
    chunks: list[str] = []
    for p in doc.paragraphs:
        if p.text.strip():
            chunks.append(p.text.strip())
    for table in doc.tables:
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells if c.text.strip()]
            if cells:
                chunks.append(" | ".join(cells))

    return "\n".join(chunks).strip(), links, {"has_macros": has_macros, "paragraphs": len(doc.paragraphs), "tables": len(doc.tables)}


def analyze_document(file_bytes: bytes, filename: str) -> dict[str, Any]:
    """Validate and inspect PDFs (including scanned PDFs via RapidOCR), DOCX, EML, or text docs safely."""
    if not file_bytes:
        raise ValueError("Uploaded document is empty.")
    if len(file_bytes) > settings.max_document_bytes:
        max_mb = settings.max_document_bytes / (1024 * 1024)
        raise ValueError(f"Document exceeds maximum allowed size of {max_mb:.1f} MB.")

    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_DOC_EXTENSIONS:
        raise ValueError(
            f"Unsupported document format '{ext or 'unknown'}'. "
            f"Supported: {', '.join(sorted(SUPPORTED_DOC_EXTENSIONS))}."
        )

    score = 0
    evidence: list[dict[str, Any]] = []
    assumptions: list[str] = []
    unavailable_data: list[str] = []
    extracted_text = ""
    found_links: list[str] = []
    extra_meta: dict[str, Any] = {}

    if ext == ".pdf":
        extracted_text, pdf_uris, dangerous_hits, pdf_meta = _extract_pdf_multipage(file_bytes)
        extra_meta.update(pdf_meta)
        found_links.extend(pdf_uris)
        if dangerous_hits:
            score += min(45, 22 * len(dangerous_hits))
            evidence.append({
                "title": "Potentially Dangerous Active PDF Elements",
                "detail": "PDF contains active triggers rarely needed in normal receipts or offer letters: "
                + "; ".join(dangerous_hits[:4]),
                "severity": "danger",
                "source": "heuristic:pdf_structure",
            })
        else:
            evidence.append({
                "title": "No Active PDF Scripts or Auto-Launch Triggers",
                "detail": "Static PDF check found no /JavaScript, /OpenAction, or /Launch directives.",
                "severity": "positive",
                "source": "heuristic:pdf_structure",
            })

        if pdf_meta.get("ocr_pages"):
            evidence.append({
                "title": f"Scanned PDF OCR Applied ({pdf_meta['ocr_engine']})",
                "detail": f"Rendered and extracted text via OCR on page(s): {', '.join(map(str, pdf_meta['ocr_pages']))}.",
                "severity": "info",
                "source": pdf_meta["ocr_engine"],
            })
        if not extracted_text:
            unavailable_data.append(
                "PDF yielded no extractable text or readable OCR blocks across scanned pages."
            )
    elif ext == ".docx":
        extracted_text, doc_links, docx_meta = _extract_docx_text_and_links(file_bytes)
        extra_meta.update(docx_meta)
        found_links.extend(doc_links)
        if docx_meta.get("has_macros"):
            score += 40
            evidence.append({
                "title": "Embedded Macro Project Inside Document",
                "detail": "Document archive contains a VBA macro project (not executed), common in malware/phishing lures.",
                "severity": "danger",
                "source": "heuristic:docx_structure",
            })
    else:
        raw_text = file_bytes.decode("utf-8", errors="replace")
        if ext in {".html", ".htm"}:
            found_links.extend(URL_EXTRACT_RE.findall(raw_text))
            extracted_text = re.sub(r"<[^>]+>", " ", raw_text)
            extracted_text = re.sub(r"\s+", " ", extracted_text).strip()
        else:
            extracted_text = raw_text.strip()

    if extracted_text:
        for u in URL_EXTRACT_RE.findall(extracted_text):
            cleaned = u.rstrip(".,!?;:)")
            if cleaned not in found_links:
                found_links.append(cleaned)

    entities = extract_structured_entities(extracted_text)
    extra_meta["extracted_entities"] = entities

    category = "Document Inspection"
    if extracted_text:
        msg_res = analyze_message(extracted_text[:14000], check_embedded_urls=False)
        score = max(score, msg_res["base_score"])
        if msg_res["scam_category"] != "Low-Signal Message":
            category = f"Document — {msg_res['scam_category']}"
        evidence.extend(msg_res["evidence"])
        assumptions.extend(msg_res["assumptions"])
        unavailable_data.extend(msg_res["unavailable_data"])

        lower_doc = extracted_text.lower()
        if any(w in lower_doc for w in ("scholarship", "grant award", "tuition waiver", "offer letter", "appointment letter")):
            if any(f in lower_doc for f in ("registration fee", "processing fee", "security deposit", "visa fee", "pay now", "upi")):
                score = min(100, score + 22)
                category = "Document — Fake Offer / Scholarship Fee Scam"
                evidence.append({
                    "title": "Offer / Scholarship Document Requests Upfront Fee",
                    "detail": "Combines formal offer/scholarship claims with a fee or deposit request—a hallmark of student/job scams.",
                    "severity": "danger",
                    "source": "heuristic:document_patterns",
                })

    max_link_score = 0
    for link in found_links[:5]:
        try:
            u_res = analyze_url(link, check_redirects=False)
            max_link_score = max(max_link_score, u_res["base_score"])
            for ev in u_res["evidence"]:
                if ev["severity"] in {"danger", "warning"}:
                    evidence.append({
                        "title": f"Document Link: {ev['title']}",
                        "detail": f"({link}) {ev['detail']}",
                        "severity": ev["severity"],
                        "source": "heuristic:document_link",
                    })
        except ValueError:
            continue

    if max_link_score >= 35:
        score = max(score, min(100, int(max_link_score * 0.85) + 10))
        if category == "Document Inspection":
            category = "Document Containing Suspicious Link"

    assumptions.append("Static document parsing never executes macros, external templates, or embedded scripts.")

    return {
        "scan_type": "document",
        "base_score": max(0, min(100, score)),
        "scam_category": category,
        "extracted_text": extracted_text[:6000] if extracted_text else None,
        "evidence": evidence,
        "assumptions": assumptions,
        "unavailable_data": unavailable_data,
        "metadata": {
            "filename": Path(filename).name[:120],
            "extension": ext,
            "size_bytes": len(file_bytes),
            "links_found": found_links[:10],
            "extracted_chars": len(extracted_text),
            **extra_meta,
        },
    }

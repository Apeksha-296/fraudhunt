"""Comprehensive unit and end-to-end API tests for FraudHunt."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import cv2
import numpy as np
from docx import Document as DocxDocument
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

from app.db import db
from app.detection.ssrf_guard import check_public_host, normalize_url
from app.main import app
from app.routes.api import scan_rate_limiter


def _make_png_with_text(lines: list[str], width: int = 760, height: int = 260) -> bytes:
    img = Image.new("RGB", (width, height), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype(r"C:\Windows\Fonts\arial.ttf", 26)
    except Exception:
        font = ImageFont.load_default()
    y = 28
    for line in lines:
        draw.text((24, y), line, fill=(10, 10, 10), font=font)
        y += 48
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_pdf_bytes(text: str, extra_dict: bytes = b"") -> bytes:
    stream = f"BT /F1 12 Tf 40 720 Td ({text}) Tj ET".encode("latin-1")
    return (
        b"%PDF-1.4\n"
        + b"1 0 obj << /Type /Catalog "
        + extra_dict
        + b" >> endobj\n"
        + f"2 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
        + stream
        + b"\nendstream endobj\n%%EOF"
    )


def _make_scanned_image_pdf(lines: list[str]) -> bytes:
    img = Image.open(io.BytesIO(_make_png_with_text(lines))).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PDF")
    return buf.getvalue()


def _make_docx_bytes(paragraphs: list[str]) -> bytes:
    doc = DocxDocument()
    for p in paragraphs:
        doc.add_paragraph(p)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _make_avi_bytes() -> bytes:
    tmp = tempfile.NamedTemporaryFile(suffix=".avi", delete=False)
    tmp_path = Path(tmp.name)
    tmp.close()
    try:
        fourcc = cv2.VideoWriter_fourcc(*"MJPG")
        writer = cv2.VideoWriter(str(tmp_path), fourcc, 5.0, (120, 90))
        for i in range(6):
            frame = np.full((90, 120, 3), 50 + i * 20, dtype=np.uint8)
            writer.write(frame)
        writer.release()
        return tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)


class FraudHuntTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        db.db_path = Path(self.tmp_dir.name) / "test_fraudhunt.db"
        db.init()
        db.update_settings({"use_local_ollama": False})
        scan_rate_limiter.reset()
        self.client = TestClient(app)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_01_v1_db_migration(self) -> None:
        v1_path = Path(self.tmp_dir.name) / "v1_legacy.db"
        conn = sqlite3.connect(v1_path)
        conn.execute(
            """
            CREATE TABLE scans (
                id TEXT PRIMARY KEY, scan_type TEXT, input_summary TEXT, raw_preview TEXT,
                risk_score INTEGER, risk_level TEXT, scam_category TEXT, summary TEXT,
                explanation TEXT, evidence_json TEXT, assumptions_json TEXT,
                unavailable_json TEXT, recommendations_json TEXT, extracted_text TEXT,
                metadata_json TEXT, analysis_mode TEXT, is_demo INTEGER, created_at TEXT
            )
            """
        )
        conn.commit()
        conn.close()

        db.db_path = v1_path
        db.init()
        with db.connect() as c:
            cols = {r["name"] for r in c.execute("PRAGMA table_info(scans)").fetchall()}
            tables = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        self.assertIn("confidence_score", cols)
        self.assertIn("agent_breakdown_json", cols)
        self.assertIn("chat_conversations", tables)
        self.assertIn("chat_messages", tables)

    def test_02_frontend_responsive_css_and_health(self) -> None:
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("FraudHunt AI", home.text)
        self.assertIn("chat-fab", home.text)
        self.assertEqual(home.headers.get("x-content-type-options"), "nosniff")

        css = self.client.get("/static/styles.css")
        self.assertEqual(css.status_code, 200)
        self.assertIn("@media (max-width: 720px)", css.text)

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        body = health.json()
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["capabilities"]["rapidocr_onnx"])
        self.assertTrue(body["capabilities"]["scanned_pdf_ocr"])
        self.assertIn("state_code", body["ollama"])

    def test_03_ollama_permission_gate_and_5_states(self) -> None:
        status = self.client.get("/api/ollama/status")
        self.assertEqual(status.status_code, 200)
        sdata = status.json()
        self.assertIn("service_running", sdata)
        self.assertIn("model_installed", sdata)
        self.assertIn("model_loaded", sdata)
        self.assertIn("inference_verified", sdata)

        denied = self.client.post(
            "/api/ollama/pull",
            json={"model": "llama3.2:1b", "confirm_permission": False},
        )
        self.assertEqual(denied.status_code, 403)

    def test_04_ssrf_guard_blocks_internal_hosts(self) -> None:
        with self.assertRaises(ValueError):
            normalize_url("javascript:alert(1)")
        with self.assertRaises(ValueError):
            normalize_url("file:///etc/passwd")

        for host in ("localhost", "127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.5"):
            ok, reason, _ = check_public_host(host)
            self.assertFalse(ok, f"Expected {host} to be blocked")
            self.assertIsNotNone(reason)

    def test_05_urls_and_never_falsely_safe(self) -> None:
        self.client.put("/api/settings", json={"allow_live_website_fetch": False})

        phish = self.client.post(
            "/api/scan/url",
            json={"url": "http://paypa1-security-verify.xyz/login?redirect=http://evil.click"},
        )
        self.assertEqual(phish.status_code, 200)
        self.assertGreaterEqual(phish.json()["risk_score"], 60)
        self.assertIn(phish.json()["risk_level"], ("HIGH", "CRITICAL"))

        legit = self.client.post(
            "/api/scan/url",
            json={"url": "https://www.wikipedia.org/wiki/Cybersecurity"},
        )
        self.assertEqual(legit.status_code, 200)
        ldata = legit.json()
        # Requirement: Never classify unverified URL as SAFE; use LOW + honest caveats
        self.assertEqual(ldata["risk_level"], "LOW")
        self.assertNotIn("guaranteed safe", ldata["summary"].lower())

        site = self.client.post(
            "/api/scan/website",
            json={"url": "http://apple-verify-account.top/billing", "allow_live_fetch": False},
        )
        self.assertEqual(site.status_code, 200)
        self.assertGreaterEqual(site.json()["risk_score"], 60)

    def test_06_sms_legitimate_and_email_and_phone_scanners(self) -> None:
        scam_sms = self.client.post(
            "/api/scan/message",
            json={
                "message": "URGENT: Your bank KYC is suspended! Share OTP 482910 or pay via UPI test@okicici at http://sbi-kyc.xyz",
                "sender": "+919876543210",
            },
        )
        self.assertEqual(scam_sms.status_code, 200)
        self.assertGreaterEqual(scam_sms.json()["risk_score"], 65)
        self.assertNotIn("482910", scam_sms.json()["raw_preview"])

        legit_sms = self.client.post(
            "/api/scan/message",
            json={"message": "Hi, are we still meeting at the library at 4 PM today for the group project?"},
        )
        self.assertEqual(legit_sms.status_code, 200)
        self.assertEqual(legit_sms.json()["risk_level"], "LOW")

        email_res = self.client.post(
            "/api/scan/email",
            json={
                "subject": "Selected for Global Merit Scholarship",
                "sender": "Scholarship Desk <grants@gmail.com>",
                "reply_to": "claim-now@proton.me",
                "headers_raw": "Authentication-Results: spf=fail dmarc=fail",
                "attachment_names": "Award_Form.html",
                "body": "Congratulations! Pay Rs 500 registration fee at http://grant-verify-portal.xyz/pay within 24 hours.",
            },
        )
        self.assertEqual(email_res.status_code, 200)
        edata = email_res.json()
        self.assertEqual(edata["scan_type"], "email")
        self.assertGreaterEqual(edata["risk_score"], 75)

        # Report a phone number and verify community matching picks it up
        self.client.post(
            "/api/reports",
            json={
                "report_type": "phone",
                "content_summary": "+18765550199",
                "scam_category": "OTP Callback Fraud",
                "description": "Caller impersonated bank security and asked for OTP.",
            },
        )
        phone = self.client.post(
            "/api/scan/phone",
            json={
                "phone_number": "+1-876-555-0199",
                "context": "Caller claimed to be bank support demanding my OTP immediately.",
            },
        )
        self.assertEqual(phone.status_code, 200)
        pdata = phone.json()
        self.assertEqual(pdata["scan_type"], "phone")
        self.assertGreaterEqual(pdata["metadata"]["community_reports_matched"], 1)
        self.assertGreaterEqual(pdata["risk_score"], 70)

    def test_07_real_ocr_screenshot_pdf_scanned_pdf_and_docx(self) -> None:
        # 1) Actual RapidOCR test on generated alert PNG
        png_bytes = _make_png_with_text([
            "URGENT BANK KYC SUSPENDED",
            "Share OTP 994411 at http://sbi-kyc.xyz",
        ])
        scr_res = self.client.post(
            "/api/scan/screenshot",
            files={"file": ("bank_alert.png", png_bytes, "image/png")},
        )
        self.assertEqual(scr_res.status_code, 200)
        sdata = scr_res.json()
        self.assertIn("rapidocr", sdata["metadata"]["ocr_source"])
        self.assertTrue(sdata["extracted_text"])
        self.assertIn("KYC", sdata["extracted_text"].upper())
        self.assertGreaterEqual(sdata["risk_score"], 45)

        # 2) Text PDF with dangerous OpenAction trigger
        pdf_bytes = _make_pdf_bytes(
            "URGENT KYC SUSPENDED pay fee at http://bank-kyc-help.xyz",
            extra_dict=b"/OpenAction << /S /JavaScript >>",
        )
        doc_res = self.client.post(
            "/api/scan/document",
            files={"file": ("notice.pdf", pdf_bytes, "application/pdf")},
        )
        self.assertEqual(doc_res.status_code, 200)
        self.assertGreaterEqual(doc_res.json()["risk_score"], 60)

        # 3) Image-only Scanned PDF OCR via pypdfium2 + RapidOCR
        scanned_pdf = _make_scanned_image_pdf([
            "OFFER LETTER INTERNSHIP",
            "Pay security deposit Rs 1500 to proceed",
        ])
        scanned_res = self.client.post(
            "/api/scan/document",
            files={"file": ("scanned_offer.pdf", scanned_pdf, "application/pdf")},
        )
        self.assertEqual(scanned_res.status_code, 200)
        sc_data = scanned_res.json()
        self.assertEqual(sc_data["metadata"]["ocr_pages"], [1])
        self.assertIn("Page 1 (OCR)", sc_data["extracted_text"])

        # 4) DOCX Upload
        docx_bytes = _make_docx_bytes([
            "Congratulations! You received an internship offer.",
            "Please pay the Rs 999 registration fee via UPI offer@okicici to confirm.",
        ])
        docx_res = self.client.post(
            "/api/scan/document",
            files={"file": ("offer.docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        )
        self.assertEqual(docx_res.status_code, 200)
        self.assertGreaterEqual(docx_res.json()["risk_score"], 50)

        # 5) Invalid executable rejection
        bad_doc = self.client.post(
            "/api/scan/document",
            files={"file": ("payload.exe", b"MZ\x90\x00", "application/octet-stream")},
        )
        self.assertEqual(bad_doc.status_code, 400)

    def test_08_chatbot_context_unavailable_handling_and_exports(self) -> None:
        # Create a scan to link as context
        scan = self.client.post(
            "/api/scan/message",
            json={"message": "Earn daily income! Pay Rs 500 registration fee on Telegram HR chat."},
        ).json()

        conv = self.client.post(
            "/api/chat/conversations",
            json={"title": "Internship Check", "linked_scan_id": scan["id"], "language": "English"},
        ).json()
        conv_id = conv["id"]

        # Test Ollama unavailable / disabled handling: conversation MUST be preserved, NO fake AI answers
        turn = self.client.post(
            f"/api/chat/conversations/{conv_id}/send",
            data={"message": "Is this internship offer genuine?", "scan_id": scan["id"]},
        )
        self.assertEqual(turn.status_code, 200)
        tdata = turn.json()
        self.assertFalse(tdata["ok"])
        self.assertEqual(tdata["assistant_message"]["status"], "error")
        self.assertIn("Ollama", tdata["assistant_message"]["content"])

        # Follow-up question with DOCX file attachment
        docx_bytes = _make_docx_bytes(["Remote internship deposit required immediately."])
        turn2 = self.client.post(
            f"/api/chat/conversations/{conv_id}/send",
            data={"message": "What makes you think this attachment is suspicious?"},
            files={"file": ("offer.docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        )
        self.assertEqual(turn2.status_code, 200)
        self.assertEqual(turn2.json()["user_message"]["attachment_name"], "offer.docx")

        # Streaming endpoint should return SSE events even when Ollama is offline
        stream_res = self.client.post(
            f"/api/chat/conversations/{conv_id}/send-stream",
            data={"message": "Quick stream check"},
        )
        self.assertEqual(stream_res.status_code, 200)
        self.assertIn("text/event-stream", stream_res.headers["content-type"])
        self.assertIn("data:", stream_res.text)

        # Separate Chat Exports: PDF, TXT, JSON
        pdf_exp = self.client.get(f"/api/chat/conversations/{conv_id}/export?fmt=pdf")
        self.assertEqual(pdf_exp.status_code, 200)
        self.assertEqual(pdf_exp.headers["content-type"], "application/pdf")
        self.assertTrue(pdf_exp.content.startswith(b"%PDF-"))

        txt_exp = self.client.get(f"/api/chat/conversations/{conv_id}/export?fmt=txt")
        self.assertEqual(txt_exp.status_code, 200)
        self.assertIn("FRAUDHUNT AI", txt_exp.text)
        self.assertIn("offer.docx", txt_exp.text)

        json_exp = self.client.get(f"/api/chat/conversations/{conv_id}/export?fmt=json")
        self.assertEqual(json_exp.status_code, 200)
        parsed = json.loads(json_exp.text)
        self.assertEqual(parsed["export_type"], "fraudhunt_chat_transcript")
        self.assertEqual(len(parsed["messages"]), 6)

        # Rename & delete conversation
        ren = self.client.patch(f"/api/chat/conversations/{conv_id}", json={"title": "Renamed Internship Chat"})
        self.assertEqual(ren.status_code, 200)
        self.assertEqual(ren.json()["title"], "Renamed Internship Chat")

        dele = self.client.delete(f"/api/chat/conversations/{conv_id}")
        self.assertEqual(dele.status_code, 200)

    def test_09_qr_video_demos_history_and_reports(self) -> None:
        vid = self.client.post(
            "/api/scan/video",
            files={"file": ("clip.avi", _make_avi_bytes(), "video/x-msvideo")},
            data={"context_text": "Guaranteed 100% profit crypto giveaway—send BTC now!"},
        )
        self.assertEqual(vid.status_code, 200)
        self.assertGreaterEqual(vid.json()["metadata"]["sampled_frames"], 1)

        scenarios = (
            "phishing_url", "bank_sms", "fake_email", "payment_screenshot",
            "fake_website", "safe_url", "fake_pdf_invoice", "scam_phone",
            "qr_upi_trap", "deepfake_video_cue",
        )
        for sc in scenarios:
            r = self.client.post("/api/scan/demo", json={"scenario": sc})
            self.assertEqual(r.status_code, 200, f"Demo {sc} failed")

        hist = self.client.get("/api/scans?scan_type=email").json()
        self.assertEqual(hist["total"], 1)

        scan_id = hist["items"][0]["id"]
        rep_html = self.client.get(f"/api/scans/{scan_id}/report?fmt=html")
        self.assertEqual(rep_html.status_code, 200)
        self.assertIn("Agent Analysis Breakdown", rep_html.text)


if __name__ == "__main__":
    unittest.main()

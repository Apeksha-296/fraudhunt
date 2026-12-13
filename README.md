# FraudHunt — Unified Digital Fraud Detection & Prevention Platform

FraudHunt is a lightweight, full-width, privacy-conscious cybersecurity web application that helps everyday users detect scams across **9 channels** using modular AI agents, local **Ollama** inference, offline **RapidOCR**, document/media parsers, and a context-aware **FraudHunt AI Chatbot** with dedicated PDF, TXT, and JSON chat exports.

**Live demo:** [fraudhunt.vercel.app](https://fraudhunt.vercel.app)

---

## Project Structure

```text
fraudhunt/
├── app/
│   ├── main.py                      # FastAPI entrypoint, static assets, security headers middleware
│   ├── config.py                    # Server-side .env settings loader (keys never sent to browser)
│   ├── db.py                        # SQLite persistence & automatic v1->v2+chat schema migration
│   ├── models.py                    # Pydantic v2 request/response schemas across 9 channels & chat
│   ├── security.py                  # Sliding-window rate limiter, PII redaction, CSP/XSS headers
│   ├── report_builder.py            # Scan report exports (HTML, TXT, JSON)
│   ├── chat_service.py              # FraudHunt AI chatbot orchestration & attachment parsing
│   ├── chat_export.py               # Separate Chat Transcript exports (PDF w/ page numbers, TXT, JSON)
│   ├── education_data.py            # Searchable Scam Learning Hub guides
│   ├── agents/
│   │   └── pipeline.py              # 4-stage modular agent pipeline & confidence calculation
│   ├── ai/
│   │   ├── ollama_client.py         # 5-state Ollama detector, /api/chat client & model pull gate
│   │   └── analyzer.py              # Hybrid risk scoring (LOW/MEDIUM/HIGH/CRITICAL) + AI synthesis
│   ├── detection/
│   │   ├── ocr_engine.py            # Shared RapidOCR ONNX + Tesseract fallback + scanned PDF OCR
│   │   ├── url_scanner.py           # Lexical, typosquatting, TLS cert, Safe Browsing, Web Risk, VirusTotal
│   │   ├── website_scanner.py       # SSRF-guarded passive HTML, form action & header analyzer
│   │   ├── message_scanner.py       # SMS, WhatsApp, chat lures, UPI & callback extraction
│   │   ├── email_scanner.py         # Sender/Reply-To spoof check, SPF/DKIM/DMARC headers & attachments
│   │   ├── screenshot_scanner.py    # Pillow sanitization (EXIF strip), QR decode, RapidOCR & Vision AI
│   │   ├── document_scanner.py      # Non-executing pypdf, scanned-PDF OCR & python-docx parser
│   │   ├── phone_scanner.py         # libphonenumbers normalization, prefix risk & community report match
│   │   ├── video_scanner.py         # Magic-byte check, OpenCV/FFmpeg frame forensics & deepfake cues
│   │   ├── qr_scanner.py            # OpenCV QR decoding + UPI collect-request trap analyzer
│   │   └── ssrf_guard.py            # Blocks loopback/private/metadata IPs & non-HTTP schemes
│   └── routes/
│       └── api.py                   # REST API endpoints (/api/scan/*, /api/chat/*, /api/ollama/*)
├── frontend/
│   ├── index.html                   # SPA shell + persistent floating FraudHunt AI widget
│   ├── styles.css                   # Responsive Light/Dark UI themes
│   └── js/
│       ├── app.js                   # Hash router across all 15 workspace views & widget controller
│       ├── api.js                   # Fetch wrapper for scans, Ollama diagnostics, chat & exports
│       ├── chatbot.js               # Dedicated AI Chat workspace + floating drawer + chat exports
│       ├── charts.js                # Animated SVG risk gauge & live dashboard charts
│       └── views.js                 # All page templates & event bindings
├── tests/
│   └── test_fraudhunt.py            # End-to-end automated verification suite
├── .env.example                     # Example environment variables
└── requirements.txt                 # Python dependencies
```

---

## Core Capabilities & Detection Modules

1. **URL & Website Scanners (`/api/scan/url`, `/api/scan/website`)**:
   - Detects lookalike domains (Levenshtein + homoglyph substitution), punycode (`xn--`), risky TLDs, open redirects, hidden HTML password/card forms, obfuscated JS, and invalid/expired TLS certificates.
   - Strict SSRF guard (`app/detection/ssrf_guard.py`) blocks `localhost`, `127.0.0.1`, `169.254.169.254`, private LAN ranges, and `file://`/`javascript://` URIs.
   - Supports optional external intelligence via `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, or `GOOGLE_WEB_RISK_API_KEY`.
2. **Message / SMS Scanner (`/api/scan/message`)**:
   - Flags OTP theft, bank KYC suspension threats, UPI collect/PIN traps, fake job/internship/scholarship fee scams, lottery/crypto lures, and callback numbers/links.
3. **Email Scanner (`/api/scan/email`)**:
   - Analyzes `From` vs `Reply-To` mismatches, free webmail domains impersonating institutions, `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), raw `.eml` headers, high-risk attachment extensions, and phishing lures.
4. **Offline OCR (`app/detection/ocr_engine.py`)**:
   - Uses **`rapidocr-onnxruntime`** (`ONNX Runtime` on CPU) out of the box—no external binary needed—with optional local **`tesseract`** fallback.
   - Extracts visible text, URLs, UPI IDs, emails, phone numbers, and payment amounts from **PNG, JPEG, WEBP**, and **image-only scanned PDFs** (rendered cleanly via **`pypdfium2`**).
5. **Document & PDF Scanner (`/api/scan/document`)**:
   - Parses multi-page PDFs with **`pypdf`** + page references (`--- Page N ---`), detects dangerous `/JavaScript`, `/OpenAction`, `/Launch`, and `/EmbeddedFile` tags, OCRs scanned pages automatically, and inspects **DOCX** paragraphs, tables, links, and macro presence safely without executing files.
6. **Phone Number Checker (`/api/scan/phone`)**:
   - Uses **`phonenumbers`** for E.164 normalization, region/carrier hints, and line type (`VoIP`, `Toll-Free`, `Premium Rate`), plus checks community scam reports stored locally. Never fabricates subscriber identity.
7. **Video & Deepfake Cue Scanner (`/api/scan/video`)**:
   - Validates container magic bytes (`MP4`, `WEBM`, `MOV`, `AVI`), samples keyframes (OpenCV, plus optional FFmpeg when installed), checks subject-to-frame sharpness ratios, temporal flicker, synthetic generator markers, and optional Vision AI frame cues.
8. **QR Code Scanner (`/api/scan/qr-image`, `/api/scan/qr-text`)**:
   - Decodes QR payloads via OpenCV and catches malicious links or `upi://pay` refund/collect traps.
9. **FraudHunt AI Chatbot (`/api/chat/*`) & Separate Chat Exports**:
   - Real local **Ollama** `/api/chat` integration across **English**, **Hindi**, and **Kannada** (honestly surfaces an error and retains the thread if Ollama is offline—never uses fake responses).
   - Full page + persistent floating drawer widget, multiple named conversations (rename/delete/clear/copy/regenerate), context-aware scan linkage, direct attachment upload (Image/PDF/DOCX/TXT), and dedicated transcript exports in **PDF** (via `fpdf2` with page numbers), **TXT**, and **JSON**.

---

## Setup & Installation Instructions

### 1. Python Dependencies
```powershell
cd C:\Users\ngo\.gemini\antigravity\scratch\fraudhunt
python -m pip install -r requirements.txt -r requirements-local.txt
```
*(Core web/API/PDF/DOCX/Email dependencies live in `requirements.txt` so cloud serverless deployments stay lightweight; `requirements-local.txt` adds offline `RapidOCR` + `pypdfium2` + `OpenCV` for desktop and Docker environments.)*

### 2. Local Ollama AI Setup
1. Install Ollama Desktop (tested on `0.40.18`, API at `http://localhost:11434`).
2. Pull the lightweight model suited for 8 GB RAM laptops:
   ```powershell
   ollama pull llama3.2:1b
   ollama list
   ```
   *(If a network resets over IPv6 when pulling from `registry.ollama.ai`, test IPv4 DNS/proxy routing or import a verified GGUF with `ollama create`; do not disable Windows Defender or firewall.)*
3. Configure `.env` (optional—auto-detected in Settings too):
   ```env
   OLLAMA_HOST=http://127.0.0.1:11434
   OLLAMA_TEXT_MODEL=llama3.2:1b
   ```

### 3. OCR & Optional Binary Setup
- **Offline RapidOCR + Scanned PDF OCR:** Works automatically once `requirements-local.txt` (`rapidocr-onnxruntime`, `onnxruntime`, `pypdfium2`) is installed.
- **Optional Tesseract Fallback (Windows):**
  ```powershell
  winget install UB-Mannheim.TesseractOCR
  ```
- **Optional FFmpeg Binary (Windows):**
  ```powershell
  winget install Gyan.FFmpeg
  ```

---

## Running FraudHunt Locally

```powershell
cd C:\Users\ngo\.gemini\antigravity\scratch\fraudhunt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000** in your browser.

---

## Deploying to Vercel / Render / Docker

### Option A — Deploy on Vercel (Zero Config)
1. Push this repository to **GitHub**.
2. Go to **https://vercel.com/new**, import your GitHub repository, and click **Deploy**.
3. Vercel detects the FastAPI app in `app/main.py`; FastAPI serves both the API and `frontend/` assets. The database uses `/tmp/fraudhunt.db`, so its contents are ephemeral on serverless deployments.
4. *(Optional)* In Vercel Project Settings → Environment Variables, set `GEMINI_API_KEY`, `OPENAI_API_KEY`, `VIRUSTOTAL_API_KEY`, or `GOOGLE_SAFE_BROWSING_API_KEY`.
5. **Connect your own Ollama server:** Vercel cannot reach `127.0.0.1` on your computer. Keep Ollama bound to localhost and put it behind a protected HTTPS tunnel or reverse proxy; never expose port `11434` without authentication. A Cloudflare Tunnel with an Access Service Auth token is one option ([Cloudflare service-token setup](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)). Set `OLLAMA_HOST` to that HTTPS URL in Vercel Environment Variables, then set the matching authentication variables: `OLLAMA_CF_ACCESS_CLIENT_ID` and `OLLAMA_CF_ACCESS_CLIENT_SECRET` for Cloudflare Access Service Auth, `OLLAMA_API_KEY` for a bearer-token proxy, or `OLLAMA_BASIC_AUTH_USER` and `OLLAMA_BASIC_AUTH_PASSWORD` for HTTP Basic Auth. Set `OLLAMA_TEXT_MODEL` to a model installed on your server (for example, `llama3.2:1b`), and optionally set `OLLAMA_VISION_MODEL`. Keep all credentials in Vercel only, never in GitHub or browser code, then redeploy.
6. The deployed site is public. Visitors can submit requests that use your configured Ollama server. Protect the Vercel site with access controls before connecting personal compute if it should only be used by you.
7. **Ollama Cloud alternative:** Set `OLLAMA_HOST=https://ollama.com`, `OLLAMA_API_KEY` to an API key created at [ollama.com/settings/keys](https://ollama.com/settings/keys), and `OLLAMA_TEXT_MODEL=gemma4:31b`. Keep the key in Vercel Environment Variables only. Cloud inference uses Ollama account usage/credits. Cloud models do not support structured outputs, so FraudHunt requests JSON in the prompt and validates the returned object. [Ollama Cloud API](https://docs.ollama.com/quickstart)

### Option B — Deploy Full OCR + OpenCV Stack (Docker / Render)
Use `Dockerfile` or `render.yaml` to run the complete stack including offline RapidOCR, scanned PDF rendering, and OpenCV video/QR inspection with persistent SQLite storage.

---

## Running Automated Verification Tests

```powershell
cd C:\Users\ngo\.gemini\antigravity\scratch\fraudhunt
python -m ruff check app tests
python -m unittest discover -s tests -v
```

---

## Database Schema & Migrations

SQLite file (`data/fraudhunt.db`) initializes and migrates automatically on startup (`app/db.py`):
- `scans`: Scan records (`scan_type`, `risk_score`, `risk_level`, confidence fields, JSON evidence/assumptions/unavailable data, `agent_breakdown_json`, `extracted_text`, `created_at`). Legacy v1 schemas are upgraded non-destructively via `ALTER TABLE`.
- `scam_reports`: Community-submitted scam reports searchable by phone/content scanners.
- `app_settings`: Persisted privacy, theme, live-fetch, and local Ollama preferences.
- `chat_conversations` & `chat_messages`: Multi-conversation FraudHunt AI history, scan context references, attachments, model tags, and error statuses.

---

## Known Limitations
- Heuristic URL, email, document, and video signals cannot guarantee any unflagged link or file is 100% safe—FraudHunt therefore classifies low-signal items as `LOW` (never `SAFE`) and highlights unverified data (e.g., WHOIS age or absent SPF/DKIM headers).
- Video analysis inspects visual frame forensics and metadata rather than dedicated neural lip-sync/audio-spoof weights.
- Non-English chatbot fluency (Hindi/Kannada) depends on the active Ollama model (`llama3.2:1b` is English-primary; switching `OLLAMA_TEXT_MODEL` to `qwen2.5:1.5b` or `qwen2.5:3b` improves multilingual quality).
- External threat feeds (`VirusTotal`, `Google Safe Browsing`, `Google Web Risk`) run only when their free/API keys are supplied in `.env`.

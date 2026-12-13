/**
 * View templates and event wiring for FraudHunt pages.
 */

import { api } from "./api.js";
import {
  renderRiskDistributionBars,
  renderRiskGauge,
  renderTrendSvg,
  renderTypeBreakdownBars,
} from "./charts.js";

const SCAN_ICONS = {
  url:        `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M12.5 7.5a3.5 3.5 0 0 1 0 5l-2 2a3.5 3.5 0 0 1-5-5l1-1"/><path d="M7.5 12.5a3.5 3.5 0 0 1 0-5l2-2a3.5 3.5 0 0 1 5 5l-1 1"/></svg>`,
  message:    `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M17 4H3a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1h2v3l4-3h8a1 1 0 0 0 1-1V5a1 1 0 0 0-1-1z"/></svg>`,
  email:      `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="2" y="4" width="16" height="12" rx="2"/><path d="M2 6l8 5 8-5"/></svg>`,
  screenshot: `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="2" y="4" width="16" height="12" rx="2"/><circle cx="7.5" cy="9" r="1.5"/><path d="M2 14l4-4 3 3 3-3 6 5"/></svg>`,
  document:   `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M12 2H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V6z"/><path d="M12 2v4h4"/><path d="M7 9h6M7 12h6M7 15h4"/></svg>`,
  phone:      `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M5 2h4l2 5-2.5 1.5a11 11 0 0 0 3 3L13 9l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 2 4a2 2 0 0 1 2-2z"/></svg>`,
  video:      `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="2" y="5" width="12" height="10" rx="2"/><path d="M14 8l5-3v10l-5-3"/></svg>`,
  qr:         `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="2" y="2" width="6" height="6" rx="1"/><rect x="12" y="2" width="6" height="6" rx="1"/><rect x="2" y="12" width="6" height="6" rx="1"/><path d="M12 12h2v2h-2zM16 12h2M14 14v2M16 16h2v2"/></svg>`,
  website:    `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="10" cy="10" r="8"/><path d="M2 10h16M10 2a13 13 0 0 1 3 8 13 13 0 0 1-3 8 13 13 0 0 1-3-8 13 13 0 0 1 3-8z"/></svg>`,
};

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDate(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso || "";
  }
}

const CYBER_HERO_SVG = `
  <div class="hero-visual" aria-hidden="true">
    <div class="float-chip chip-1"><span style="color:var(--safe);">&#9679;</span> Zero-Exec Sandbox</div>
    <div class="float-chip chip-3"><span style="color:var(--primary);">&#9679;</span> Multi-Agent AI</div>
    <div class="float-chip chip-2"><span style="color:var(--medium);">&#9679;</span> QR, PDF &amp; Deepfake</div>
    <svg class="hero-svg float-slow" viewBox="0 0 240 220" fill="none">
      <circle cx="120" cy="110" r="88" stroke="var(--primary)" stroke-opacity="0.2" stroke-width="1.5" stroke-dasharray="5 5"/>
      <circle cx="120" cy="110" r="64" stroke="var(--accent)" stroke-opacity="0.28" stroke-width="1.5"/>
      <g class="radar-sweep">
        <path d="M120 110 L120 22 A88 88 0 0 1 196 66 Z" fill="var(--primary)" fill-opacity="0.14"/>
      </g>
      <path d="M120 34L66 57v44c0 39 23 73 54 83 31-10 54-44 54-83V57l-54-23z" fill="var(--surface)" stroke="var(--primary)" stroke-width="3"/>
      <path d="M120 48L78 66v34c0 31 18 59 42 68 24-9 42-37 42-68V66l-42-18z" fill="var(--primary)" fill-opacity="0.12"/>
      <path d="M104 111l11 11 23-24" stroke="var(--safe)" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  </div>
`;

/* ==================== HOME / LANDING VIEW ==================== */
export async function renderHomeView(root, state, actions) {
  const mode = state.scanMode || "url";

  const modes = [
    { id: "url", title: "URL Link", sub: "Phishing & redirects" },
    { id: "message", title: "SMS / Text", sub: "WhatsApp & chat" },
    { id: "email", title: "Email", sub: "Headers, sender & lures" },
    { id: "screenshot", title: "Image / OCR", sub: "Offline RapidOCR & QR" },
    { id: "document", title: "PDF / Document", sub: "PDF, Scanned OCR, DOCX" },
    { id: "phone", title: "Phone Number", sub: "Caller & prefix check" },
    { id: "video", title: "Video / Deepfake", sub: "Frames & AI cues" },
    { id: "qr", title: "QR Code", sub: "Image or QR payload" },
    { id: "website", title: "Website", sub: "HTML, forms & TLS" },
  ];

  let inputHtml = "";
  if (mode === "url") {
    inputHtml = `
      <label class="small muted" for="scan-url-input">Paste a suspicious web link to inspect</label>
      <div class="input-row">
        <input id="scan-url-input" class="input" type="text" placeholder="e.g. https://paypa1-verify-alert.xyz/login" value="${escapeHtml(state.draftUrl || "")}" required />
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan URL</button>
      </div>
    `;
  } else if (mode === "website") {
    inputHtml = `
      <label class="small muted" for="scan-website-input">Enter a website address to inspect safely</label>
      <div class="input-row">
        <input id="scan-website-input" class="input" type="text" placeholder="e.g. https://example-outlet-sale.top" value="${escapeHtml(state.draftWebsite || "")}" required />
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan Website</button>
      </div>
    `;
  } else if (mode === "email") {
    inputHtml = `
      <label class="small muted" for="scan-email-subject">Inspect suspicious email details, sender domain, and optional headers (.eml supported in body)</label>
      <div class="grid-2">
        <input id="scan-email-subject" class="input" type="text" placeholder="Email Subject (e.g. Scholarship Award Selection)" value="${escapeHtml(state.draftEmailSubject || "")}" />
        <input id="scan-email-sender" class="input" type="text" placeholder="From Address (e.g. hr-desk@gmail.com)" value="${escapeHtml(state.draftEmailSender || "")}" />
      </div>
      <div class="grid-2">
        <input id="scan-email-reply" class="input" type="text" placeholder="Optional Reply-To Address" value="${escapeHtml(state.draftEmailReply || "")}" />
        <input id="scan-email-attachments" class="input" type="text" placeholder="Optional Attachment Names (e.g. offer.pdf, login.html)" value="${escapeHtml(state.draftEmailAtt || "")}" />
      </div>
      <textarea id="scan-email-headers" class="textarea" style="min-height:68px;" placeholder="Optional Raw Email Headers (Authentication-Results, Received-SPF, DKIM, DMARC)...">${escapeHtml(state.draftEmailHeaders || "")}</textarea>
      <textarea id="scan-email-body" class="textarea" placeholder="Paste the full email body or raw .eml source here..." required>${escapeHtml(state.draftEmailBody || "")}</textarea>
      <div style="display:flex;justify-content:flex-end;">
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan Email</button>
      </div>
    `;
  } else if (mode === "message") {
    inputHtml = `
      <label class="small muted" for="scan-msg-input">Paste the suspicious SMS, WhatsApp message, or email</label>
      <textarea id="scan-msg-input" class="textarea" placeholder="Paste text here (e.g. 'Your bank KYC is suspended, share OTP or click link...')" required>${escapeHtml(state.draftMessage || "")}</textarea>
      <div class="input-row">
        <input id="scan-sender-input" class="input" type="text" placeholder="Optional: sender phone number or email" value="${escapeHtml(state.draftSender || "")}" />
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan Message</button>
      </div>
    `;
  } else if (mode === "phone") {
    inputHtml = `
      <label class="small muted" for="scan-phone-input">Enter the suspicious phone number and optional call/SMS context</label>
      <div class="input-row">
        <input id="scan-phone-input" class="input" type="text" placeholder="e.g. +1-876-555-0199 or +91 98..." value="${escapeHtml(state.draftPhone || "")}" required />
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Check Number</button>
      </div>
      <textarea id="scan-phone-context" class="textarea" style="min-height:76px;" placeholder="Optional: What did the caller or message claim? (e.g. 'Claimed to be bank support asking for my OTP')">${escapeHtml(state.draftPhoneCtx || "")}</textarea>
    `;
  } else if (mode === "document") {
    inputHtml = `
      <label class="small muted">Upload a suspicious PDF, DOCX, EML, HTML, or TXT file (max 10 MB — never executed)</label>
      <div id="doc-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Choose or drop document">
        <div><strong>Click to upload a document</strong> or drag and drop here</div>
        <div class="small muted" style="margin-top:4px;">Supports .pdf, .docx, .txt, .eml, .csv, .md, .html</div>
        <input id="scan-doc-input" type="file" accept=".pdf,.docx,.txt,.eml,.csv,.md,.html,.htm" class="hidden" />
        <div id="doc-preview-area"></div>
      </div>
      <div style="display:flex;justify-content:flex-end;">
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan Document</button>
      </div>
    `;
  } else if (mode === "video") {
    inputHtml = `
      <label class="small muted">Upload a short video clip (MP4, WEBM, MOV, AVI — max 25 MB) for frame &amp; deepfake cue checks</label>
      <div id="video-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Choose or drop video">
        <div><strong>Click to upload a video</strong> or drag and drop here</div>
        <div class="small muted" style="margin-top:4px;">Extracts keyframes safely via OpenCV and checks blending/metadata cues.</div>
        <input id="scan-video-input" type="file" accept="video/mp4,video/webm,video/quicktime,video/x-msvideo,.mp4,.webm,.mov,.avi" class="hidden" />
        <div id="video-preview-area"></div>
      </div>
      <textarea id="scan-video-context" class="textarea" style="min-height:72px;" placeholder="Optional: describe what is spoken or claimed in the video (e.g. 'Celebrity promising 2x crypto giveaway')">${escapeHtml(state.draftVideoCtx || "")}</textarea>
      <div style="display:flex;justify-content:flex-end;">
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Analyze Video</button>
      </div>
    `;
  } else if (mode === "qr") {
    inputHtml = `
      <label class="small muted">Upload a QR code image OR paste a decoded QR / UPI payload</label>
      <div id="qr-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Choose or drop QR image">
        <div><strong>Click to upload a QR image</strong> (PNG, JPEG, WEBP)</div>
        <div class="small muted" style="margin-top:4px;">Automatically decodes QR links and UPI payment traps before you scan with your phone.</div>
        <input id="scan-qr-input" type="file" accept="image/png,image/jpeg,image/webp" class="hidden" />
        <div id="qr-preview-area"></div>
      </div>
      <div class="input-row">
        <input id="scan-qr-text" class="input" type="text" placeholder="Or paste decoded QR link / upi://pay?... payload here" value="${escapeHtml(state.draftQrText || "")}" />
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan QR</button>
      </div>
    `;
  } else {
    inputHtml = `
      <label class="small muted">Upload a suspicious image or screenshot (PNG, JPEG, WEBP — max 5 MB)</label>
      <div id="screenshot-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Choose or drop image">
        <div><strong>Click to upload</strong> or drag and drop an image here</div>
        <div class="small muted" style="margin-top:4px;">Strips EXIF metadata, decodes QR codes, and runs OCR / Vision analysis.</div>
        <input id="scan-file-input" type="file" accept="image/png,image/jpeg,image/webp" class="hidden" />
        <div id="file-preview-area"></div>
      </div>
      <textarea id="scan-img-context" class="textarea" style="min-height:72px;" placeholder="Optional: paste any text visible in the image (helpful when local Vision AI / Tesseract is off).">${escapeHtml(state.draftContext || "")}</textarea>
      <div style="display:flex;justify-content:flex-end;">
        <button id="run-scan-btn" class="btn btn-primary" type="submit">Scan Image</button>
      </div>
    `;
  }

  root.innerHTML = `
    <section class="card hero-card">
      <div class="hero-split">
        <div>
          <div class="hero-pill">
            <span>AI Fraud Defense</span>
            <span id="ollama-hero-badge" class="badge badge-neutral">Checking Ollama...</span>
          </div>
          <h1 class="hero-title">Detect &amp; Prevent Fraud <span>Instantly.</span></h1>
          <p class="hero-sub">
            Scan suspicious links, texts, emails, screenshots, PDFs, phone numbers, QR codes, and videos with offline OCR and Ollama AI.
          </p>
          <div class="flex-wrap">
            <a href="#/chat" class="btn btn-primary btn-sm">Open FraudHunt AI</a>
            <a href="#/dashboard" class="btn btn-secondary btn-sm">Dashboard</a>
            <a href="#/learn" class="btn btn-secondary btn-sm">Scam Guides</a>
          </div>
        </div>
        ${CYBER_HERO_SVG}
      </div>

      <div class="mode-grid" role="tablist" aria-label="Scan types">
        ${modes
          .map(
            (m) => `
          <button type="button" class="mode-btn ${mode === m.id ? "active" : ""}" data-mode="${m.id}" role="tab" aria-selected="${mode === m.id}">
            <span class="mode-btn-title">${SCAN_ICONS[m.id] || ""}${m.title}</span>
            <span class="mode-btn-sub">${m.sub}</span>
          </button>
        `
          )
          .join("")}
      </div>

      <form id="main-scan-form" class="scanner-form">
        ${inputHtml}
      </form>

      <div id="scan-error" class="error-banner hidden" style="margin-top:14px;"></div>

      <div id="scan-loading" class="loading-banner hidden" role="status">
        <span class="radar-dot" aria-hidden="true"></span>
        <div>
          <strong>Hunting for threats...</strong>
          <div class="small muted">Running multi-agent security &amp; risk analysis.</div>
        </div>
      </div>

      <div class="demo-bar">
        <span class="demo-label">Quick Demos:</span>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="phishing_url">Phishing URL</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="bank_sms">Bank SMS</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="fake_email">Fake Email</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="payment_screenshot">Screenshot OCR</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="fake_pdf_invoice">PDF Notice</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="scam_phone">Phone</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="qr_upi_trap">UPI QR</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="deepfake_video_cue">Video Cue</button>
        <button type="button" class="btn btn-secondary btn-sm demo-trigger" data-demo="safe_url">Official Link</button>
      </div>
    </section>

    <section class="grid-4 section-gap">
      <article class="card card-hover feature-card">
        <div class="feature-icon-row">
          <span class="feature-icon-box">${SCAN_ICONS.url}</span>
          <span class="badge risk-LOW">9 Channels</span>
        </div>
        <h3>Multimodal Scanning</h3>
        <p>Links, SMS, emails, PDFs, phones, QR &amp; video.</p>
      </article>
      <article class="card card-hover feature-card">
        <div class="feature-icon-row">
          <span class="feature-icon-box">${SCAN_ICONS.screenshot}</span>
          <span class="badge risk-LOW">RapidOCR</span>
        </div>
        <h3>Image &amp; PDF OCR</h3>
        <p>Extracts links, UPIs &amp; phone numbers offline.</p>
      </article>
      <article class="card card-hover feature-card">
        <div class="feature-icon-row">
          <span class="feature-icon-box">${SCAN_ICONS.message}</span>
          <span class="badge badge-neutral">Ollama AI</span>
        </div>
        <h3>FraudHunt AI Chat</h3>
        <p>Context-aware follow-ups &amp; PDF/TXT/JSON export.</p>
      </article>
      <article class="card card-hover feature-card">
        <div class="feature-icon-row">
          <span class="feature-icon-box">${SCAN_ICONS.website}</span>
          <span class="badge risk-MEDIUM">Privacy First</span>
        </div>
        <h3>Zero-Exec Sandbox</h3>
        <p>No macro execution, PII redaction &amp; honest confidence.</p>
      </article>
    </section>
  `;

  // Update Ollama badge asynchronously without blocking first paint
  api.ollamaStatus().then((ol) => {
    const badge = root.querySelector("#ollama-hero-badge");
    if (!badge) return;
    if (ol.running && ol.has_any_model) {
      badge.className = "badge risk-LOW";
      badge.textContent = ol.state_label || `Ollama Ready (${ol.installed_models.length} model)`;
    } else if (ol.running) {
      badge.className = "badge risk-MEDIUM";
      badge.textContent = "Ollama Detected (0 models — click Settings)";
    } else {
      badge.className = "badge badge-neutral";
      badge.textContent = "Rule-Based Engine Active (Ollama Offline)";
    }
  }).catch(() => {});

  root.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.scanMode = btn.dataset.mode;
      renderHomeView(root, state, actions);
    });
  });

  // Reusable dropzone helper
  const setupDropzone = (zoneSel, inputSel, previewSel, stateKey, isImage) => {
    const zone = root.querySelector(zoneSel);
    const input = root.querySelector(inputSel);
    const preview = root.querySelector(previewSel);
    if (!zone || !input || !preview) return;

    const showFile = (file) => {
      state[stateKey] = file;
      if (!file) {
        preview.innerHTML = "";
        return;
      }
      if (isImage) {
        const reader = new FileReader();
        reader.onload = () => {
          preview.innerHTML = `
            <div class="small" style="margin-top:8px;"><strong>${escapeHtml(file.name)}</strong> (${Math.round(file.size / 1024)} KB)</div>
            <img class="dropzone-preview" src="${reader.result}" alt="Preview" />
          `;
        };
        reader.readAsDataURL(file);
      } else {
        preview.innerHTML = `<div class="small" style="margin-top:10px;">Selected: <strong>${escapeHtml(file.name)}</strong> (${Math.max(1, Math.round(file.size / 1024))} KB)</div>`;
      }
    };

    if (state[stateKey]) showFile(state[stateKey]);

    zone.addEventListener("click", () => input.click());
    zone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); }
    });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("dragover"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault(); zone.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) showFile(e.dataTransfer.files[0]);
    });
    input.addEventListener("change", () => {
      if (input.files && input.files[0]) showFile(input.files[0]);
    });
  };

  if (mode === "screenshot") setupDropzone("#screenshot-dropzone", "#scan-file-input", "#file-preview-area", "selectedFile", true);
  if (mode === "document") setupDropzone("#doc-dropzone", "#scan-doc-input", "#doc-preview-area", "selectedDoc", false);
  if (mode === "video") setupDropzone("#video-dropzone", "#scan-video-input", "#video-preview-area", "selectedVideo", false);
  if (mode === "qr") setupDropzone("#qr-dropzone", "#scan-qr-input", "#qr-preview-area", "selectedQrFile", true);

  const form = root.querySelector("#main-scan-form");
  const loadingEl = root.querySelector("#scan-loading");
  const errorEl = root.querySelector("#scan-error");

  const setBusy = (busy) => {
    loadingEl.classList.toggle("hidden", !busy);
    root.querySelectorAll("button").forEach((b) => (b.disabled = busy));
  };

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    errorEl.classList.add("hidden");
    setBusy(true);
    try {
      let result;
      if (mode === "url") {
        state.draftUrl = root.querySelector("#scan-url-input").value;
        result = await api.scanUrl(state.draftUrl);
      } else if (mode === "website") {
        state.draftWebsite = root.querySelector("#scan-website-input").value;
        result = await api.scanWebsite(state.draftWebsite);
      } else if (mode === "email") {
        state.draftEmailSubject = root.querySelector("#scan-email-subject").value;
        state.draftEmailSender = root.querySelector("#scan-email-sender").value;
        state.draftEmailReply = root.querySelector("#scan-email-reply").value;
        state.draftEmailAtt = root.querySelector("#scan-email-attachments").value;
        state.draftEmailHeaders = root.querySelector("#scan-email-headers").value;
        state.draftEmailBody = root.querySelector("#scan-email-body").value;
        result = await api.scanEmail({
          subject: state.draftEmailSubject || null,
          sender: state.draftEmailSender || null,
          reply_to: state.draftEmailReply || null,
          attachment_names: state.draftEmailAtt || null,
          headers_raw: state.draftEmailHeaders || null,
          body: state.draftEmailBody,
        });
      } else if (mode === "message") {
        state.draftMessage = root.querySelector("#scan-msg-input").value;
        state.draftSender = root.querySelector("#scan-sender-input").value;
        result = await api.scanMessage(state.draftMessage, state.draftSender);
      } else if (mode === "phone") {
        state.draftPhone = root.querySelector("#scan-phone-input").value;
        state.draftPhoneCtx = root.querySelector("#scan-phone-context").value;
        result = await api.scanPhone(state.draftPhone, state.draftPhoneCtx);
      } else if (mode === "document") {
        if (!state.selectedDoc) throw new Error("Please select a document (.pdf, .docx, .txt, .eml) to scan.");
        result = await api.scanDocument(state.selectedDoc);
      } else if (mode === "video") {
        if (!state.selectedVideo) throw new Error("Please select a video (.mp4, .webm, .mov, .avi) to inspect.");
        state.draftVideoCtx = root.querySelector("#scan-video-context").value;
        result = await api.scanVideo(state.selectedVideo, state.draftVideoCtx);
      } else if (mode === "qr") {
        const qrText = root.querySelector("#scan-qr-text").value.trim();
        state.draftQrText = qrText;
        if (state.selectedQrFile) {
          result = await api.scanQrImage(state.selectedQrFile);
        } else if (qrText) {
          result = await api.scanQrText(qrText);
        } else {
          throw new Error("Please upload a QR image or paste a decoded QR payload.");
        }
      } else {
        if (!state.selectedFile) throw new Error("Please select a PNG, JPEG, or WEBP image to scan.");
        state.draftContext = root.querySelector("#scan-img-context").value;
        result = await api.scanScreenshot(state.selectedFile, state.draftContext);
      }
      actions.openScanResult(result);
    } catch (err) {
      errorEl.textContent = err.message || "Scan failed.";
      errorEl.classList.remove("hidden");
    } finally {
      setBusy(false);
    }
  });

  root.querySelectorAll(".demo-trigger").forEach((btn) => {
    btn.addEventListener("click", async () => {
      errorEl.classList.add("hidden");
      setBusy(true);
      try {
        const result = await api.runDemo(btn.dataset.demo);
        actions.openScanResult(result);
      } catch (err) {
        errorEl.textContent = err.message || "Could not run demo scan.";
        errorEl.classList.remove("hidden");
      } finally {
        setBusy(false);
      }
    });
  });
}

/* ==================== SCAN RESULTS VIEW ==================== */
export async function renderResultView(root, scanId, state, actions) {
  root.innerHTML = `<div class="card"><div class="loading-banner"><span class="radar-dot"></span><strong>Loading detailed scan report...</strong></div></div>`;

  let scan = state.lastScan && state.lastScan.id === scanId ? state.lastScan : null;
  if (!scan && scanId) {
    try {
      scan = await api.getScan(scanId);
      state.lastScan = scan;
    } catch (err) {
      root.innerHTML = `
        <div class="card empty-state">
          <h2>Scan Result Not Found</h2>
          <p>${escapeHtml(err.message)}</p>
          <a href="#/" class="btn btn-primary">Back to Scanner</a>
        </div>
      `;
      return;
    }
  }

  if (!scan) { window.location.hash = "#/"; return; }

  const confScore = scan.confidence_score ?? 65;
  const confLevel = scan.confidence_level || "Medium";

  const evidenceLayerLabel = (src = "") => {
    if (src.includes("threat_intel")) return "Threat Intel";
    if (src.includes("ai_assessment") || src.includes("ollama")) return "AI Assessment";
    if (src.includes("extraction") || src.includes("ocr")) return "Extracted Data";
    return "Heuristic Signal";
  };

  const evidenceHtml = (scan.evidence || [])
    .map((ev) => `
      <li class="evidence-item sev-${escapeHtml(ev.severity || "info")}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:3px;">
          <div class="evidence-title" style="margin:0;">${escapeHtml(ev.title)}</div>
          <span class="badge badge-neutral" style="font-size:0.7rem;">${escapeHtml(evidenceLayerLabel(ev.source || ""))}</span>
        </div>
        <div class="evidence-detail">${escapeHtml(ev.detail)}</div>
      </li>
    `).join("");

  const recsHtml = (scan.recommendations || [])
    .map((rec) => `<li class="check-item"><span aria-hidden="true">&#10003;</span><span>${escapeHtml(rec)}</span></li>`)
    .join("");

  const practicesHtml = (scan.safe_practices || [])
    .map((sp) => `<li class="check-item"><span aria-hidden="true">&#9733;</span><span>${escapeHtml(sp)}</span></li>`)
    .join("");

  const agentsHtml = (scan.agent_breakdown || [])
    .map((ag) => `
      <div class="agent-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">
          <strong class="small">${escapeHtml(ag.agent_name)}</strong>
          <span class="badge ${ag.status === "completed" ? "risk-SAFE" : "badge-neutral"}">${escapeHtml(ag.status)}</span>
        </div>
        <div class="small muted" style="margin-bottom:6px;">${escapeHtml(ag.role)}</div>
        <div class="small">${escapeHtml(ag.summary)}</div>
        <div class="small muted" style="margin-top:8px;">Confidence: ${ag.confidence}% &bull; ${ag.duration_ms} ms</div>
      </div>
    `).join("");

  const assumptionsHtml = (scan.assumptions || []).map((a) => `<li>${escapeHtml(a)}</li>`).join("");
  const unavailableHtml = (scan.unavailable_data || []).map((u) => `<li>${escapeHtml(u)}</li>`).join("");

  root.innerHTML = `
    <div class="page-header">
      <div>
        <div class="flex-wrap" style="margin-bottom:6px;">
          <span class="badge badge-neutral">${escapeHtml(scan.scan_type.toUpperCase())} SCAN</span>
          <span id="scan-mode-badge" class="badge badge-neutral">${escapeHtml(scan.analysis_mode)}</span>
          ${scan.is_demo ? `<span class="badge risk-MEDIUM">DEMO SCENARIO</span>` : ""}
        </div>
        <h1>${escapeHtml(scan.scam_category)}</h1>
      </div>
      <div class="flex-wrap">
        <button id="btn-ask-ai" class="btn btn-primary" type="button">Ask FraudHunt AI</button>
        <button id="btn-download-html" class="btn btn-secondary" type="button">Report HTML</button>
        <button id="btn-download-txt" class="btn btn-secondary" type="button">TXT</button>
        <button id="btn-download-json" class="btn btn-secondary" type="button">JSON</button>
        <button id="btn-report-scam" class="btn btn-danger" type="button">Report Scam</button>
        <a href="#/" class="btn btn-secondary">Scan Again</a>
      </div>
    </div>

    <section class="card result-hero">
      ${renderRiskGauge(scan.risk_score, scan.risk_level)}
      <div>
        <p style="font-size:1.15rem;font-weight:750;margin:0 0 8px;">${escapeHtml(scan.summary)}</p>
        <div id="scan-ai-status" class="small muted hidden" style="margin-bottom:6px;"></div>
        <p id="scan-explanation-text" class="muted" style="margin:0 0 14px;">${escapeHtml(scan.explanation)}</p>

        <div style="margin-bottom:14px;">
          <div class="small"><strong>Analysis Confidence:</strong> ${escapeHtml(confLevel)} (${confScore}%)</div>
          <div class="conf-bar-track"><div class="conf-bar-fill ${confScore < 40 ? "conf-low" : confScore < 70 ? "conf-mid" : "conf-high"}" style="width:${confScore}%;"></div></div>
          <div class="small muted">${escapeHtml(scan.confidence_reason || "Based on available signals.")}</div>
        </div>

        <div class="code-box"><strong>Inspected Content:</strong> ${escapeHtml(scan.raw_preview)}</div>
        <div class="small muted" style="margin-top:10px;">
          Scan ID: <code>${escapeHtml(scan.id)}</code> &bull; ${escapeHtml(formatDate(scan.created_at))}
          ${scan.saved_to_history ? "" : " &bull; <em>Not saved to history (Privacy Setting)</em>"}
        </div>
      </div>
    </section>

    <section class="grid-2 section-gap">
      <div class="card">
        <h2 style="margin-top:0;font-size:1.1rem;">Evidence &amp; Suspicious Indicators</h2>
        <ul class="evidence-list">${evidenceHtml || `<li class="muted">No signals recorded.</li>`}</ul>
      </div>

      <div style="display:flex;flex-direction:column;gap:18px;">
        <div class="card">
          <h2 style="margin-top:0;font-size:1.1rem;">Recommended Actions</h2>
          <ul class="plain-list">${recsHtml}</ul>
        </div>
        ${practicesHtml ? `
          <div class="card">
            <h2 style="margin-top:0;font-size:1.1rem;">Safe Practices</h2>
            <ul class="plain-list">${practicesHtml}</ul>
          </div>
        ` : ""}
      </div>
    </section>

    ${agentsHtml ? `
      <section class="card section-gap">
        <h2 style="margin-top:0;font-size:1.08rem;">Multi-Agent Analysis Breakdown</h2>
        <div class="agent-grid">${agentsHtml}</div>
      </section>
    ` : ""}

    ${scan.extracted_text ? `
      <section class="card section-gap">
        <h2 style="margin-top:0;font-size:1.05rem;">Extracted Content / Payload</h2>
        <div class="code-box">${escapeHtml(scan.extracted_text)}</div>
      </section>
    ` : ""}

    <section class="grid-2 section-gap">
      <div class="card">
        <h2 style="margin-top:0;font-size:1.05rem;">Assumptions &amp; Limitations</h2>
        <ul style="padding-left:18px;margin:0;color:var(--text-muted);font-size:0.92rem;">
          ${assumptionsHtml || "<li>None</li>"}
        </ul>
      </div>
      <div class="card">
        <h2 style="margin-top:0;font-size:1.05rem;">Unavailable / Unverified Data</h2>
        <ul style="padding-left:18px;margin:0;color:var(--text-muted);font-size:0.92rem;">
          ${unavailableHtml || "<li>All signals were checked.</li>"}
        </ul>
      </div>
    </section>
  `;

  root.querySelector("#btn-ask-ai").addEventListener("click", () => {
    actions.openChatWithScan(scan);
  });

  // Stream live Ollama insight asynchronously if not already Ollama-synthesized
  if (scan.saved_to_history && !String(scan.analysis_mode || "").includes("ollama")) {
    const aiStatusEl = root.querySelector("#scan-ai-status");
    const explEl = root.querySelector("#scan-explanation-text");
    const modeBadge = root.querySelector("#scan-mode-badge");
    let streamed = "";
    if (aiStatusEl) {
      aiStatusEl.textContent = "Streaming live Ollama AI explanation...";
      aiStatusEl.classList.remove("hidden");
    }
    api.streamScanInsight(scan.id, (ev) => {
      if (ev.type === "meta" && aiStatusEl) {
        aiStatusEl.textContent = `Live AI Insight (${ev.model}):`;
      } else if (ev.type === "token" && ev.token && explEl) {
        if (!streamed) explEl.classList.add("chat-streaming");
        streamed += ev.token;
        explEl.textContent = streamed;
      } else if (ev.type === "done") {
        if (explEl) explEl.classList.remove("chat-streaming");
        if (modeBadge && ev.analysis_mode) modeBadge.textContent = ev.analysis_mode;
        scan.explanation = ev.explanation || streamed;
        scan.analysis_mode = ev.analysis_mode || scan.analysis_mode;
      } else if (ev.type === "skip" || ev.type === "error") {
        if (explEl) explEl.classList.remove("chat-streaming");
        if (aiStatusEl) aiStatusEl.classList.add("hidden");
      }
    });
  }

  root.querySelector("#btn-download-html").addEventListener("click", async () => {
    try { await api.exportScanReport(scan, "html"); actions.toast("HTML report downloaded."); }
    catch (err) { actions.toast(err.message); }
  });
  root.querySelector("#btn-download-txt").addEventListener("click", async () => {
    try { await api.exportScanReport(scan, "txt"); actions.toast("TXT report downloaded."); }
    catch (err) { actions.toast(err.message); }
  });
  root.querySelector("#btn-download-json").addEventListener("click", async () => {
    try { await api.exportScanReport(scan, "json"); actions.toast("JSON report downloaded."); }
    catch (err) { actions.toast(err.message); }
  });

  root.querySelector("#btn-report-scam").addEventListener("click", () => {
    state.prefillReport = {
      scan_id: scan.id,
      report_type: scan.scan_type,
      content_summary: scan.input_summary,
      scam_category: scan.scam_category,
      description: `Reported from FraudHunt scan ${scan.id} (Risk: ${scan.risk_level} ${scan.risk_score}/100).`,
    };
    window.location.hash = "#/report";
  });
}

/* ==================== DASHBOARD VIEW ==================== */
export async function renderDashboardView(root) {
  root.innerHTML = `<div class="card"><div class="loading-banner"><span class="radar-dot"></span><strong>Loading live dashboard statistics...</strong></div></div>`;
  try {
    const data = await api.dashboard();
    const recentRows = (data.recent_scans || [])
      .map(
        (s) => `
      <tr class="clickable" data-scan-id="${escapeHtml(s.id)}">
        <td><span class="badge badge-neutral">${escapeHtml(s.scan_type.toUpperCase())}</span></td>
        <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(s.input_summary)}</td>
        <td>${escapeHtml(s.scam_category)}</td>
        <td><span class="badge risk-${escapeHtml(s.risk_level)}">${escapeHtml(s.risk_level)} (${s.risk_score})</span></td>
        <td class="small muted">${s.confidence_score ?? 65}%</td>
        <td class="small muted">${escapeHtml(formatDate(s.created_at))}</td>
      </tr>
    `
      ).join("");

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>Security Dashboard</h1>
          <div class="small muted">Live threat telemetry from local scan history.</div>
        </div>
        <div class="flex-wrap">
          <a href="#/chat" class="btn btn-secondary">FraudHunt AI</a>
          <a href="#/" class="btn btn-primary">+ New Scan</a>
        </div>
      </div>

      <div class="quick-scan-strip">
        <a href="#/scan/url" class="btn btn-secondary btn-sm">${SCAN_ICONS.url} URL</a>
        <a href="#/scan/message" class="btn btn-secondary btn-sm">${SCAN_ICONS.message} SMS</a>
        <a href="#/scan/email" class="btn btn-secondary btn-sm">${SCAN_ICONS.email} Email</a>
        <a href="#/scan/screenshot" class="btn btn-secondary btn-sm">${SCAN_ICONS.screenshot} OCR Image</a>
        <a href="#/scan/document" class="btn btn-secondary btn-sm">${SCAN_ICONS.document} PDF / DOCX</a>
        <a href="#/scan/phone" class="btn btn-secondary btn-sm">${SCAN_ICONS.phone} Phone</a>
        <a href="#/scan/qr" class="btn btn-secondary btn-sm">${SCAN_ICONS.qr} QR</a>
        <a href="#/scan/video" class="btn btn-secondary btn-sm">${SCAN_ICONS.video} Video</a>
      </div>

      <section class="grid-4">
        <div class="card stat-card">
          <div class="kpi-icon-row"><span class="stat-label">Total Scans</span>${SCAN_ICONS.website}</div>
          <span class="stat-value">${data.total_scans}</span>
        </div>
        <div class="card stat-card stat-threat">
          <div class="kpi-icon-row"><span class="stat-label">Threats (Med–Crit)</span>${SCAN_ICONS.email}</div>
          <span class="stat-value" style="color:var(--critical);">${data.threats_detected}</span>
        </div>
        <div class="card stat-card stat-safe">
          <div class="kpi-icon-row"><span class="stat-label">Low-Signal Scans</span>${SCAN_ICONS.url}</div>
          <span class="stat-value" style="color:var(--safe);">${data.safe_scans}</span>
        </div>
        <div class="card stat-card stat-info">
          <div class="kpi-icon-row"><span class="stat-label">Avg. Confidence</span>${SCAN_ICONS.document}</div>
          <span class="stat-value" style="color:var(--primary);">${data.average_confidence || 0}% <span class="small muted" style="font-size:0.95rem;">(${data.reports_submitted} rep)</span></span>
        </div>
      </section>

      <section class="grid-3 section-gap">
        <div class="card">
          <h2 style="margin-top:0;font-size:1.05rem;">Risk Distribution</h2>
          ${renderRiskDistributionBars(data.risk_distribution)}
        </div>
        <div class="card">
          <h2 style="margin-top:0;font-size:1.05rem;">Scans by Channel</h2>
          ${renderTypeBreakdownBars(data.type_distribution)}
        </div>
        <div class="card">
          <h2 style="margin-top:0;font-size:1.05rem;">Recent Safety Trend</h2>
          ${renderTrendSvg(data.daily_trend)}
        </div>
      </section>

      <section class="card section-gap">
        <div class="page-header" style="margin-bottom:10px;">
          <h2 style="margin:0;font-size:1.1rem;">Recent Scan Activity</h2>
          <a href="#/history" class="small">See all &rarr;</a>
        </div>
        ${
          recentRows
            ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Type</th><th>Content</th><th>Category</th><th>Risk</th><th>Conf.</th><th>Time</th></tr></thead><tbody>${recentRows}</tbody></table></div>`
            : `<div class="empty-state"><p>No scans yet. Try running a scan or demo from the home page.</p><a href="#/" class="btn btn-primary btn-sm">Go to Scanner</a></div>`
        }
      </section>
    `;

    root.querySelectorAll("tr.clickable").forEach((row) => {
      row.addEventListener("click", () => {
        window.location.hash = `#/results/${row.dataset.scanId}`;
      });
    });
  } catch (err) {
    root.innerHTML = `<div class="error-banner">${escapeHtml(err.message)}</div>`;
  }
}

/* ==================== SCAN HISTORY VIEW ==================== */
export async function renderHistoryView(root, state, actions) {
  const filters = state.historyFilters || { q: "", scan_type: "all", risk_level: "all", sort: "newest", page: 1 };
  state.historyFilters = filters;

  const loadList = async () => {
    const tbody = root.querySelector("#history-body");
    const paginationEl = root.querySelector("#history-pagination");
    tbody.innerHTML = `<tr><td colspan="6" class="muted">Loading history...</td></tr>`;
    try {
      const res = await api.listScans({ ...filters, page_size: 12 });
      if (!res.items.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No matching scans found.</td></tr>`;
        paginationEl.innerHTML = "";
        return;
      }

      tbody.innerHTML = res.items
        .map(
          (s) => `
        <tr class="clickable" data-id="${escapeHtml(s.id)}">
          <td><span class="badge badge-neutral">${escapeHtml(s.scan_type.toUpperCase())}</span></td>
          <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(s.input_summary)}</td>
          <td>${escapeHtml(s.scam_category)}</td>
          <td><span class="badge risk-${escapeHtml(s.risk_level)}">${escapeHtml(s.risk_level)} (${s.risk_score})</span></td>
          <td class="small muted">${escapeHtml(formatDate(s.created_at))}</td>
          <td>
            <button type="button" class="btn btn-secondary btn-sm delete-one" data-id="${escapeHtml(s.id)}">Delete</button>
          </td>
        </tr>
      `
        ).join("");

      tbody.querySelectorAll("tr.clickable").forEach((row) => {
        row.addEventListener("click", (e) => {
          if (e.target.closest(".delete-one")) return;
          window.location.hash = `#/results/${row.dataset.id}`;
        });
      });

      tbody.querySelectorAll(".delete-one").forEach((btn) => {
        btn.addEventListener("click", async (e) => {
          e.stopPropagation();
          await api.deleteScan(btn.dataset.id);
          actions.toast("Scan deleted.");
          loadList();
        });
      });

      paginationEl.innerHTML = `
        <span class="small muted">Page ${res.page} of ${res.total_pages} (${res.total} total)</span>
        <div class="flex-wrap">
          <button id="prev-page" class="btn btn-secondary btn-sm" type="button" ${res.page <= 1 ? "disabled" : ""}>Previous</button>
          <button id="next-page" class="btn btn-secondary btn-sm" type="button" ${res.page >= res.total_pages ? "disabled" : ""}>Next</button>
        </div>
      `;
      paginationEl.querySelector("#prev-page").addEventListener("click", () => {
        filters.page = Math.max(1, filters.page - 1);
        loadList();
      });
      paginationEl.querySelector("#next-page").addEventListener("click", () => {
        filters.page = Math.min(res.total_pages, filters.page + 1);
        loadList();
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6"><div class="error-banner">${escapeHtml(err.message)}</div></td></tr>`;
    }
  };

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1>Scan History</h1>
        <div class="small muted">Search, filter, or export past security checks across all 8 channels.</div>
      </div>
      <button id="clear-history-btn" class="btn btn-danger" type="button">Clear History</button>
    </div>

    <div class="card">
      <div class="filter-bar">
        <input id="hist-q" class="input" type="search" placeholder="Search URLs, messages, categories..." value="${escapeHtml(filters.q)}" />
        <select id="hist-type" class="select" aria-label="Filter by scan type">
          <option value="all">All Types</option>
          <option value="url">URL</option>
          <option value="message">Message / SMS</option>
          <option value="email">Email</option>
          <option value="screenshot">Image / OCR</option>
          <option value="document">Document / PDF</option>
          <option value="phone">Phone</option>
          <option value="video">Video</option>
          <option value="qr">QR Code</option>
          <option value="website">Website</option>
        </select>
        <select id="hist-risk" class="select" aria-label="Filter by risk level">
          <option value="all">All Risks</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
          <option value="SAFE">SAFE</option>
        </select>
        <select id="hist-sort" class="select" aria-label="Sort scans">
          <option value="newest">Newest First</option>
          <option value="oldest">Oldest First</option>
          <option value="highest_risk">Highest Risk</option>
          <option value="lowest_risk">Lowest Risk</option>
        </select>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Type</th><th>Content</th><th>Category</th><th>Risk</th><th>Date</th><th>Action</th></tr></thead>
          <tbody id="history-body"></tbody>
        </table>
      </div>

      <div id="history-pagination" style="display:flex;justify-content:space-between;align-items:center;margin-top:16px;flex-wrap:wrap;gap:10px;"></div>
    </div>
  `;

  root.querySelector("#hist-type").value = filters.scan_type;
  root.querySelector("#hist-risk").value = filters.risk_level;
  root.querySelector("#hist-sort").value = filters.sort;

  let timer;
  root.querySelector("#hist-q").addEventListener("input", (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      filters.q = e.target.value;
      filters.page = 1;
      loadList();
    }, 220);
  });

  ["#hist-type", "#hist-risk", "#hist-sort"].forEach((sel) => {
    root.querySelector(sel).addEventListener("change", () => {
      filters.scan_type = root.querySelector("#hist-type").value;
      filters.risk_level = root.querySelector("#hist-risk").value;
      filters.sort = root.querySelector("#hist-sort").value;
      filters.page = 1;
      loadList();
    });
  });

  root.querySelector("#clear-history-btn").addEventListener("click", () => {
    actions.confirm(
      "Clear All Scan History?",
      "This permanently deletes every saved scan from the local database.",
      async () => {
        await api.clearScans();
        actions.toast("Scan history cleared.");
        loadList();
      }
    );
  });

  loadList();
}

/* ==================== SCAM LEARNING HUB VIEW ==================== */
export async function renderLearnView(root) {
  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1>Scam Learning Hub</h1>
        <div class="small muted">Short, practical guides to spot online scams, QR traps, and deepfakes before they catch you.</div>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px;">
      <div class="filter-bar" style="margin-bottom:0;">
        <input id="learn-search" class="input" type="search" placeholder="Search scams (e.g. OTP, UPI, QR, deepfake, job, phishing)..." />
        <select id="learn-category" class="select" aria-label="Filter scam topics">
          <option value="all">All Categories</option>
        </select>
      </div>
    </div>
    <div id="learn-grid" class="grid-3"></div>
  `;

  const searchEl = root.querySelector("#learn-search");
  const catEl = root.querySelector("#learn-category");
  const gridEl = root.querySelector("#learn-grid");
  let categoriesPopulated = false;

  const loadGuides = async () => {
    const res = await api.getEducation(searchEl.value, catEl.value);
    if (!categoriesPopulated) {
      res.categories.forEach((c) => {
        const opt = document.createElement("option");
        opt.value = c;
        opt.textContent = c;
        catEl.appendChild(opt);
      });
      categoriesPopulated = true;
    }

    if (!res.items.length) {
      gridEl.innerHTML = `<div class="card empty-state" style="grid-column:1/-1;">No guides matched your search.</div>`;
      return;
    }

    gridEl.innerHTML = res.items
      .map(
        (g) => `
      <article class="card card-hover">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
          <span class="badge badge-neutral">${escapeHtml(g.category)}</span>
          <span class="badge risk-${g.severity === "Critical" ? "CRITICAL" : g.severity === "High" ? "HIGH" : "MEDIUM"}">${escapeHtml(g.severity)} Risk</span>
        </div>
        <h2 style="margin:0 0 6px;font-size:1.06rem;">${escapeHtml(g.title)}</h2>
        <p class="muted" style="margin:0 0 8px;font-size:0.88rem;">${escapeHtml(g.short_summary)}</p>
        <div class="flex-wrap" style="gap:6px;">
          <span class="badge badge-neutral">${g.red_flags.length} Red Flags</span>
          <span class="badge risk-LOW">${g.safety_tips.length} Safety Tips</span>
        </div>
        <details class="guide-details">
          <summary><span>Inspect Example &amp; Checklist</span><span>&#9662;</span></summary>
          <p style="font-size:0.86rem;margin:0 0 8px;"><strong>Pattern:</strong> ${escapeHtml(g.how_it_works)}</p>
          <div class="code-box" style="margin-bottom:10px;font-size:0.82rem;"><strong>Example:</strong> ${escapeHtml(g.example)}</div>
          <div style="margin-bottom:8px;">
            <strong class="small" style="color:var(--critical);">Red Flags:</strong>
            <ul style="margin:4px 0 0;padding-left:18px;font-size:0.84rem;color:var(--text-muted);">
              ${g.red_flags.map((rf) => `<li>${escapeHtml(rf)}</li>`).join("")}
            </ul>
          </div>
          <div>
            <strong class="small" style="color:var(--safe);">Stay Safe:</strong>
            <ul style="margin:4px 0 0;padding-left:18px;font-size:0.84rem;">
              ${g.safety_tips.map((st) => `<li>${escapeHtml(st)}</li>`).join("")}
            </ul>
          </div>
        </details>
      </article>
    `
      ).join("");
  };

  let timer;
  searchEl.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(loadGuides, 200);
  });
  catEl.addEventListener("change", loadGuides);
  loadGuides();
}

/* ==================== REPORT SCAM VIEW ==================== */
export async function renderReportView(root, state, actions) {
  const pre = state.prefillReport || {};
  state.prefillReport = null;

  root.innerHTML = `
    <div class="page-header">
      <div>
        <h1>Report a Scam</h1>
        <div class="small muted">Log suspicious links, phone numbers, QR codes, or documents to document fraud attempts.</div>
      </div>
    </div>

    <div class="grid-2">
      <section class="card">
        <h2 style="margin-top:0;font-size:1.1rem;">Submit Scam Details</h2>
        <form id="scam-report-form" class="scanner-form">
          <div>
            <label class="small muted" for="rep-type">Scam Channel</label>
            <select id="rep-type" class="select">
              <option value="url">Suspicious URL</option>
              <option value="message">SMS / WhatsApp / Chat</option>
              <option value="email">Email / Phishing Letter</option>
              <option value="website">Fake Website</option>
              <option value="screenshot">Image / Screenshot</option>
              <option value="document">PDF / Document</option>
              <option value="phone">Phone Number</option>
              <option value="video">Video / Deepfake</option>
              <option value="qr">QR Code</option>
              <option value="other">Other</option>
            </select>
          </div>
          <div>
            <label class="small muted" for="rep-category">Scam Category</label>
            <input id="rep-category" class="input" type="text" placeholder="e.g. Fake Bank KYC, UPI Fraud, Job Scam" value="${escapeHtml(pre.scam_category || "")}" required />
          </div>
          <div>
            <label class="small muted" for="rep-summary">Suspicious Link / Phone / Summary</label>
            <input id="rep-summary" class="input" type="text" placeholder="e.g. http://fake-bank-kyc.xyz or +91-98..." value="${escapeHtml(pre.content_summary || "")}" required />
          </div>
          <div>
            <label class="small muted" for="rep-desc">What happened?</label>
            <textarea id="rep-desc" class="textarea" placeholder="Describe what the scammer asked for or sent..." required>${escapeHtml(pre.description || "")}</textarea>
          </div>
          <div>
            <label class="small muted" for="rep-contact">Optional Contact (for reference)</label>
            <input id="rep-contact" class="input" type="text" placeholder="Optional email or leave blank" />
          </div>
          <div id="report-error" class="error-banner hidden"></div>
          <button class="btn btn-primary" type="submit">Submit Scam Report</button>
        </form>
      </section>

      <section class="card">
        <h2 style="margin-top:0;font-size:1.1rem;">Recent Submitted Reports</h2>
        <div id="reports-list" class="muted small">Loading reports...</div>
      </section>
    </div>
  `;

  if (pre.report_type) root.querySelector("#rep-type").value = pre.report_type;

  const loadReports = async () => {
    const listEl = root.querySelector("#reports-list");
    const res = await api.listReports();
    if (!res.items.length) {
      listEl.innerHTML = `<div class="empty-state">No scam reports submitted yet.</div>`;
      return;
    }
    listEl.innerHTML = `
      <ul class="evidence-list">
        ${res.items.map((r) => `
          <li class="evidence-item sev-warning">
            <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
              <span class="evidence-title">${escapeHtml(r.scam_category)}</span>
              <span class="badge badge-neutral">${escapeHtml(r.report_type.toUpperCase())}</span>
            </div>
            <div class="evidence-detail" style="margin-bottom:4px;"><strong>Content:</strong> ${escapeHtml(r.content_summary)}</div>
            <div class="evidence-detail">${escapeHtml(r.description)}</div>
            <div class="small muted" style="margin-top:4px;">${escapeHtml(formatDate(r.created_at))}</div>
          </li>
        `).join("")}
      </ul>
    `;
  };

  root.querySelector("#scam-report-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = root.querySelector("#report-error");
    errEl.classList.add("hidden");
    try {
      await api.submitReport({
        scan_id: pre.scan_id || null,
        report_type: root.querySelector("#rep-type").value,
        scam_category: root.querySelector("#rep-category").value,
        content_summary: root.querySelector("#rep-summary").value,
        description: root.querySelector("#rep-desc").value,
        reporter_contact: root.querySelector("#rep-contact").value || null,
      });
      actions.toast("Scam report saved.");
      root.querySelector("#scam-report-form").reset();
      loadReports();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  loadReports();
}

/* ==================== SETTINGS & OLLAMA VIEW ==================== */
export async function renderSettingsView(root, state, actions) {
  root.innerHTML = `<div class="card"><div class="loading-banner"><span class="radar-dot"></span><strong>Loading settings &amp; checking Ollama...</strong></div></div>`;
  try {
    const [cfg, health] = await Promise.all([api.getSettings(), api.health()]);
    const caps = health.capabilities || {};
    const ol = health.ollama || {};

    const capBadge = (active, label) =>
      `<span class="badge ${active ? "risk-SAFE" : "badge-neutral"}">${label}: ${active ? "Active" : "Fallback / Off"}</span>`;

    const installedOpts = (models, selected) =>
      `<option value="">Auto-select</option>` +
      models.map((m) => `<option value="${escapeHtml(m)}" ${m === selected ? "selected" : ""}>${escapeHtml(m)}</option>`).join("");

    const recommendedHtml = (ol.recommended_models || [])
      .map((rec) => `
        <div class="evidence-item sev-${rec.installed ? "positive" : "info"}" style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
          <div style="flex:1;min-width:220px;">
            <div class="evidence-title">
              <code>${escapeHtml(rec.name)}</code>
              <span class="badge badge-neutral">${escapeHtml(rec.purpose.toUpperCase())}</span>
              <span class="small muted">${escapeHtml(rec.size_hint)}</span>
            </div>
            <div class="evidence-detail">${escapeHtml(rec.description)}</div>
            <div class="small muted" style="margin-top:4px;">CLI: <code>ollama pull ${escapeHtml(rec.name)}</code></div>
          </div>
          <div>
            ${
              rec.installed
                ? `<span class="badge risk-SAFE">Installed</span>`
                : `<button type="button" class="btn btn-secondary btn-sm ollama-pull-btn" data-model="${escapeHtml(rec.name)}" data-size="${escapeHtml(rec.size_hint)}" ${ol.running ? "" : "disabled"}>Install with Permission</button>`
            }
          </div>
        </div>
      `).join("");

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>Settings, Ollama AI &amp; Privacy</h1>
          <div class="small muted">Manage appearance and privacy, and check the configured Ollama service.</div>
        </div>
      </div>

      <div class="grid-2">
        <section class="card">
          <h2 style="margin-top:0;font-size:1.1rem;">Appearance &amp; Privacy</h2>

          <div class="setting-row">
            <div>
              <strong>Theme Preference</strong>
              <div class="small muted">Switch between Light Mode, Dark Mode, or System default.</div>
            </div>
            <select id="set-theme" class="select" style="width:140px;">
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </div>

          <div class="setting-row">
            <div>
              <strong>Use Ollama AI When Available</strong>
              <div class="small muted">Enrich scan and chat responses using the configured local or hosted Ollama service.</div>
            </div>
            <label class="switch">
              <input id="set-ollama" type="checkbox" />
              <span class="slider"></span>
            </label>
          </div>

          <div class="setting-row">
            <div>
              <strong>Redact Sensitive Data Before Saving</strong>
              <div class="small muted">Mask phone numbers, emails, card digits, and OTP codes in saved history.</div>
            </div>
            <label class="switch">
              <input id="set-redact" type="checkbox" />
              <span class="slider"></span>
            </label>
          </div>

          <div class="setting-row">
            <div>
              <strong>Save Scan History Locally</strong>
              <div class="small muted">Store past scans in SQLite for Dashboard and History views.</div>
            </div>
            <label class="switch">
              <input id="set-history" type="checkbox" />
              <span class="slider"></span>
            </label>
          </div>

          <div class="setting-row">
            <div>
              <strong>Allow Safe Website Inspection</strong>
              <div class="small muted">Permits SSRF-guarded passive HTTP/HTML inspection on websites &amp; redirects.</div>
            </div>
            <label class="switch">
              <input id="set-fetch" type="checkbox" />
              <span class="slider"></span>
            </label>
          </div>
        </section>

        <section class="card">
          <h2 style="margin-top:0;font-size:1.1rem;">Ollama Service Diagnostics &amp; Models</h2>
          <div class="flex-wrap" style="margin-bottom:10px;">
            <span class="badge ${ol.service_running ? "risk-LOW" : "risk-CRITICAL"}">
              1. Service: ${ol.service_running ? `Running v${escapeHtml(ol.version || "")}` : "Offline"}
            </span>
            <span class="badge ${ol.model_installed ? "risk-LOW" : "risk-MEDIUM"}">
              2. Model Installed: ${ol.model_installed ? escapeHtml(ol.selected_text_model) : "None"}
            </span>
            <span class="badge ${ol.model_loaded ? "risk-LOW" : "badge-neutral"}">
              3. Loaded in RAM: ${ol.model_loaded ? "Yes" : "On-Demand / Idle"}
            </span>
            <span class="badge ${ol.inference_verified ? "risk-LOW" : "badge-neutral"}">
              4. Inference: ${ol.inference_verified ? "Verified OK" : "Untested"}
            </span>
          </div>
          <div class="small muted" style="margin-bottom:12px;">
            Status: <strong>${escapeHtml(ol.state_label || "Checking...")}</strong>
            <button id="test-ollama-btn" class="btn btn-secondary btn-sm" type="button" style="margin-left:8px;" ${ol.service_running && ol.has_any_model ? "" : "disabled"}>Test Live Inference</button>
          </div>
          <div class="small muted" style="margin-bottom:12px;">
            Endpoint: <code>${escapeHtml(ol.host || "Not configured")}</code>. Set its URL and credentials in the hosting environment.
          </div>
          <div id="ollama-test-output" class="code-box hidden" style="margin-bottom:12px;"></div>

          <div class="grid-2" style="margin-bottom:14px;">
            <div>
              <label class="small muted" for="set-ol-text">Preferred Text Model</label>
              <select id="set-ol-text" class="select">${installedOpts(ol.text_models || [], cfg.ollama_text_model || ol.selected_text_model)}</select>
            </div>
            <div>
              <label class="small muted" for="set-ol-vision">Preferred Vision Model</label>
              <select id="set-ol-vision" class="select">${installedOpts(ol.vision_models || [], cfg.ollama_vision_model || ol.selected_vision_model)}</select>
            </div>
          </div>

          <div class="evidence-list" style="margin-bottom:14px;">
            ${recommendedHtml}
          </div>
        </section>
      </div>

      <section class="card section-gap">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;">
          <div>
            <h2 style="margin:0 0 8px;font-size:1.05rem;">Engine Capabilities &amp; Data</h2>
            <div class="flex-wrap">
              ${capBadge(caps.ollama_running, "Ollama Service")}
              ${capBadge(caps.rapidocr_onnx, "RapidOCR ONNX")}
              ${capBadge(caps.scanned_pdf_ocr, "Scanned PDF OCR")}
              ${capBadge(caps.tesseract_ocr, "Tesseract OCR")}
              ${capBadge(caps.opencv_qr_video, "OpenCV QR & Video")}
              ${capBadge(caps.ffmpeg_available, "FFmpeg")}
              ${capBadge(caps.virustotal, "VirusTotal")}
              ${capBadge(caps.google_safe_browsing || caps.google_web_risk, "Safe Browsing / Web Risk")}
              ${capBadge(caps.gemini_ai, "Gemini AI")}
              ${capBadge(caps.openai_ai, "OpenAI")}
            </div>
          </div>
          <button id="set-clear-data" class="btn btn-danger" type="button">Clear All Saved Scan Data</button>
        </div>
      </section>
    `;

    root.querySelector("#set-theme").value = localStorage.getItem("fh-theme") || cfg.theme || "system";
    root.querySelector("#set-ollama").checked = Boolean(cfg.use_local_ollama);
    root.querySelector("#set-redact").checked = Boolean(cfg.redact_sensitive_data);
    root.querySelector("#set-history").checked = Boolean(cfg.store_scan_history);
    root.querySelector("#set-fetch").checked = Boolean(cfg.allow_live_website_fetch);

    const saveSetting = async (patch) => {
      await api.updateSettings(patch);
      actions.toast("Settings updated.");
    };

    root.querySelector("#set-theme").addEventListener("change", (e) => {
      actions.setTheme(e.target.value);
      saveSetting({ theme: e.target.value });
    });
    root.querySelector("#set-ollama").addEventListener("change", (e) => saveSetting({ use_local_ollama: e.target.checked }));
    root.querySelector("#set-redact").addEventListener("change", (e) => saveSetting({ redact_sensitive_data: e.target.checked }));
    root.querySelector("#set-history").addEventListener("change", (e) => saveSetting({ store_scan_history: e.target.checked }));
    root.querySelector("#set-fetch").addEventListener("change", (e) => saveSetting({ allow_live_website_fetch: e.target.checked }));
    root.querySelector("#set-ol-text").addEventListener("change", (e) => saveSetting({ ollama_text_model: e.target.value }));
    root.querySelector("#set-ol-vision").addEventListener("change", (e) => saveSetting({ ollama_vision_model: e.target.value }));

    const testBtn = root.querySelector("#test-ollama-btn");
    const testOut = root.querySelector("#ollama-test-output");
    if (testBtn && testOut) {
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true;
        testBtn.textContent = "Testing...";
        try {
          const res = await api.ollamaTest();
          testOut.classList.remove("hidden");
          testOut.textContent = res.ok
            ? `Model '${res.model}' verified in ${res.latency_ms} ms:\n${res.reply}`
            : `Inference check failed (${res.state_code}): ${res.error}`;
          actions.toast(res.ok ? "Ollama inference verified!" : "Ollama inference failed.");
        } catch (err) {
          testOut.classList.remove("hidden");
          testOut.textContent = err.message;
        } finally {
          testBtn.disabled = false;
          testBtn.textContent = "Test Live Inference";
        }
      });
    }

    root.querySelectorAll(".ollama-pull-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const model = btn.dataset.model;
        const size = btn.dataset.size;
        actions.confirm(
          `Install Ollama Model '${model}'?`,
          `This will ask the configured Ollama server to download '${model}' (${size}). Continue only if you want to store this model on that server.`,
          async () => {
            btn.disabled = true;
            btn.textContent = "Downloading...";
            try {
              await api.ollamaPull(model, true);
              actions.toast(`Installed '${model}' successfully.`);
              renderSettingsView(root, state, actions);
            } catch (err) {
              btn.disabled = false;
              btn.textContent = "Install with Permission";
              actions.toast(err.message);
            }
          }
        );
      });
    });

    root.querySelector("#set-clear-data").addEventListener("click", () => {
      actions.confirm(
        "Clear All Saved Scan Data?",
        "This removes all scan history from the database while keeping your settings intact.",
        async () => {
          await api.clearScans();
          actions.toast("All scan data cleared.");
        }
      );
    });
  } catch (err) {
    root.innerHTML = `<div class="error-banner">${escapeHtml(err.message)}</div>`;
  }
}

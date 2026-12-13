/**
 * FraudHunt API client wrapper (Multimodal Scanners + 5-State Ollama + Chatbot + Exports).
 */

async function request(path, options = {}, timeoutMs = 40000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(path, { ...options, signal: controller.signal });
    const contentType = res.headers.get("content-type") || "";
    const isJson = contentType.includes("application/json");
    const data = isJson ? await res.json() : await res.text();

    if (!res.ok) {
      const detail = isJson && data && data.detail ? data.detail : `Request failed (${res.status})`;
      throw new Error(detail);
    }
    return data;
  } catch (err) {
    if (err.name === "AbortError") {
      throw new Error("Request took too long. The Ollama service may still be responding—please try again.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  health: () => request("/api/health"),
  ollamaStatus: () => request("/api/ollama/status"),
  ollamaTest: () => request("/api/ollama/test", { method: "POST" }),
  ollamaPull: (model, confirmPermission) =>
    request("/api/ollama/pull", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model, confirm_permission: confirmPermission }),
    }),

  scanUrl: (url) =>
    request("/api/scan/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    }),

  scanMessage: (message, sender = "") =>
    request("/api/scan/message", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, sender: sender || null }),
    }),

  scanEmail: (payload) =>
    request("/api/scan/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  scanWebsite: (url) =>
    request("/api/scan/website", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    }),

  scanScreenshot: (file, contextText = "") => {
    const form = new FormData();
    form.append("file", file);
    if (contextText.trim()) form.append("context_text", contextText.trim());
    return request("/api/scan/screenshot", { method: "POST", body: form });
  },

  scanDocument: (file) => {
    const form = new FormData();
    form.append("file", file);
    return request("/api/scan/document", { method: "POST", body: form });
  },

  scanPhone: (phoneNumber, context = "") =>
    request("/api/scan/phone", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone_number: phoneNumber, context: context || null }),
    }),

  scanVideo: (file, contextText = "") => {
    const form = new FormData();
    form.append("file", file);
    if (contextText.trim()) form.append("context_text", contextText.trim());
    return request("/api/scan/video", { method: "POST", body: form });
  },

  scanQrImage: (file) => {
    const form = new FormData();
    form.append("file", file);
    return request("/api/scan/qr-image", { method: "POST", body: form });
  },

  scanQrText: (payload) =>
    request("/api/scan/qr-text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload }),
    }),

  runDemo: (scenario) =>
    request("/api/scan/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario }),
    }),

  getScan: (id) => request(`/api/scans/${encodeURIComponent(id)}`),

  streamScanInsight: (scanId, onEvent) => {
    const es = new EventSource(`/api/scans/${encodeURIComponent(scanId)}/ai-insight`);
    es.onmessage = (evt) => {
      try {
        const data = JSON.parse(evt.data);
        onEvent(data);
        if (data.type === "done" || data.type === "skip" || data.type === "error") {
          es.close();
        }
      } catch {
        es.close();
      }
    };
    es.onerror = () => es.close();
    return () => es.close();
  },

  listScans: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    });
    return request(`/api/scans?${qs.toString()}`);
  },

  deleteScan: (id) => request(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  clearScans: () => request("/api/scans", { method: "DELETE" }),
  dashboard: () => request("/api/dashboard"),

  submitReport: (payload) =>
    request("/api/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  listReports: () => request("/api/reports"),

  getEducation: (q = "", category = "all") =>
    request(`/api/education?q=${encodeURIComponent(q)}&category=${encodeURIComponent(category)}`),

  getSettings: () => request("/api/settings"),

  updateSettings: (payload) =>
    request("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  exportScanReport: async (scan, fmt = "html") => {
    const res = await fetch(`/api/report/export?fmt=${encodeURIComponent(fmt)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(scan),
    });
    if (!res.ok) throw new Error("Could not generate scan report.");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `fraudhunt-report-${scan.id}.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  /* ---------- FraudHunt AI Chatbot ---------- */
  listConversations: () => request("/api/chat/conversations"),

  createConversation: (title = "", linkedScanId = null, language = "English") =>
    request("/api/chat/conversations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: title || null,
        linked_scan_id: linkedScanId || null,
        language,
      }),
    }),

  updateConversation: (convId, patch) =>
    request(`/api/chat/conversations/${encodeURIComponent(convId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    }),

  deleteConversation: (convId) =>
    request(`/api/chat/conversations/${encodeURIComponent(convId)}`, { method: "DELETE" }),

  getConversationMessages: (convId) =>
    request(`/api/chat/conversations/${encodeURIComponent(convId)}/messages`),

  clearConversationMessages: (convId) =>
    request(`/api/chat/conversations/${encodeURIComponent(convId)}/messages`, { method: "DELETE" }),

  sendChatMessage: (convId, { message = "", scanId = null, language = null, file = null }) => {
    const form = new FormData();
    form.append("message", message);
    if (scanId) form.append("scan_id", scanId);
    if (language) form.append("language", language);
    if (file) form.append("file", file);
    return request(`/api/chat/conversations/${encodeURIComponent(convId)}/send`, {
      method: "POST",
      body: form,
    }, 70000);
  },

  sendChatMessageStream: async (convId, { message = "", scanId = null, language = null, file = null }, onEvent) => {
    const form = new FormData();
    form.append("message", message);
    if (scanId) form.append("scan_id", scanId);
    if (language) form.append("language", language);
    if (file) form.append("file", file);

    const res = await fetch(`/api/chat/conversations/${encodeURIComponent(convId)}/send-stream`, {
      method: "POST",
      body: form,
    });
    if (!res.ok || !res.body) {
      const txt = await res.text();
      throw new Error(txt || `Chat stream failed (${res.status})`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n\n");
      buffer = lines.pop() || "";
      for (const block of lines) {
        const line = block.trim();
        if (!line.startsWith("data:")) continue;
        try {
          const ev = JSON.parse(line.slice(5).trim());
          onEvent(ev);
        } catch {
          // Ignore malformed chunk
        }
      }
    }
  },

  regenerateChat: (convId) =>
    request(`/api/chat/conversations/${encodeURIComponent(convId)}/regenerate`, { method: "POST" }),

  exportChatUrl: (convId, fmt = "pdf") =>
    `/api/chat/conversations/${encodeURIComponent(convId)}/export?fmt=${encodeURIComponent(fmt)}`,
};

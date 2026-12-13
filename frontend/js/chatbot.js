/**
 * FraudHunt AI Chatbot UI Module (Full Page + Persistent Floating Widget + PDF/TXT/JSON Exports).
 */

import { api } from "./api.js";

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtTime(iso) {
  try {
    return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

async function ensureActiveConversation(state) {
  const res = await api.listConversations();
  const items = res.items || [];
  state.chatConversations = items;

  if (state.activeChatId && items.some((c) => c.id === state.activeChatId)) {
    return state.activeChatId;
  }
  if (items.length > 0) {
    state.activeChatId = items[0].id;
    return state.activeChatId;
  }
  const created = await api.createConversation(
    "New Fraud Analysis Chat",
    state.lastScan?.id || null,
    state.chatLanguage || "English"
  );
  state.chatConversations = [created];
  state.activeChatId = created.id;
  return created.id;
}

function renderMessageListHtml(messages) {
  if (!messages || !messages.length) {
    return `
      <div class="empty-state" style="padding:24px 12px;">
        <p style="margin:0 0 6px;"><strong>Ask FraudHunt AI anything about a suspicious link, SMS, email, offer letter, or image.</strong></p>
        <div class="small muted">You can attach screenshots, PDFs, DOCX, or TXT files directly below, or switch between English, Hindi, and Kannada.</div>
      </div>
    `;
  }

  return messages
    .map((m, idx) => {
      const isUser = m.role === "user";
      const isErr = m.status === "error";
      const isLastAssistant = !isUser && idx === messages.length - 1;
      const roleLabel = isUser ? "You" : `FraudHunt AI${m.model_name ? ` (${m.model_name})` : ""}`;
      return `
        <div class="chat-bubble ${isUser ? "user" : "assistant"} ${isErr ? "error" : ""}">
          <div class="chat-msg-meta">
            <strong>${esc(roleLabel)}</strong>
            <span>${esc(fmtTime(m.created_at))}</span>
          </div>
          ${
            m.attachment_name
              ? `<div class="badge badge-neutral" style="margin-bottom:6px;">Attachment: ${esc(m.attachment_name)}</div>`
              : ""
          }
          <div class="chat-msg-body">${esc(m.content)}</div>
          ${
            !isUser
              ? `
            <div class="chat-msg-actions">
              <button type="button" class="btn btn-secondary btn-sm copy-msg-btn" data-msg-idx="${idx}">Copy</button>
              ${isLastAssistant ? `<button type="button" class="btn btn-secondary btn-sm regen-msg-btn">Regenerate</button>` : ""}
            </div>
          `
              : ""
          }
        </div>
      `;
    })
    .join("");
}

function wireChatPane(container, conv, messages, state, actions, reloadFn) {
  const msgContainer = container.querySelector(".chat-messages");
  if (msgContainer) msgContainer.scrollTop = msgContainer.scrollHeight;

  let attachedFile = null;
  const fileInput = container.querySelector(".chat-file-input");
  const attachBtn = container.querySelector(".chat-attach-btn");
  const fileLabel = container.querySelector(".chat-file-label");
  const form = container.querySelector(".chat-form");
  const textarea = container.querySelector(".chat-input-box");
  const langSelect = container.querySelector(".chat-lang-select");
  const errBox = container.querySelector(".chat-error-banner");
  const sendBtn = container.querySelector(".chat-send-btn");

  if (attachBtn && fileInput) {
    attachBtn.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      attachedFile = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
      if (fileLabel) {
        fileLabel.textContent = attachedFile ? `Attached: ${attachedFile.name}` : "";
      }
    });
  }

  if (langSelect) {
    langSelect.value = conv.language || state.chatLanguage || "English";
    langSelect.addEventListener("change", async () => {
      state.chatLanguage = langSelect.value;
      await api.updateConversation(conv.id, { language: langSelect.value });
      actions.toast(`Chat language set to ${langSelect.value}`);
    });
  }

  container.querySelectorAll(".copy-msg-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const m = messages[Number(btn.dataset.msgIdx)];
      if (!m) return;
      try {
        await navigator.clipboard.writeText(m.content);
        actions.toast("Response copied to clipboard.");
      } catch {
        actions.toast("Copy failed—please select text manually.");
      }
    });
  });

  const regenBtn = container.querySelector(".regen-msg-btn");
  if (regenBtn) {
    regenBtn.addEventListener("click", async () => {
      regenBtn.disabled = true;
      regenBtn.textContent = "Thinking...";
      if (errBox) errBox.classList.add("hidden");
      try {
        await api.regenerateChat(conv.id);
        await reloadFn();
      } catch (err) {
        if (errBox) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
        }
      } finally {
        regenBtn.disabled = false;
      }
    });
  }

  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = textarea.value.trim();
      if (!text && !attachedFile) return;

      if (errBox) errBox.classList.add("hidden");
      sendBtn.disabled = true;
      sendBtn.textContent = "Replying...";
      textarea.disabled = true;

      // Render optimistic user bubble + streaming assistant bubble right away
      const emptyPlaceholder = msgContainer.querySelector(".empty-state");
      if (emptyPlaceholder) emptyPlaceholder.remove();

      const uBubble = document.createElement("div");
      uBubble.className = "chat-bubble user";
      uBubble.innerHTML = `
        <div class="chat-msg-meta"><strong>You</strong><span>Now</span></div>
        ${attachedFile ? `<div class="badge badge-neutral" style="margin-bottom:6px;">Attachment: ${esc(attachedFile.name)}</div>` : ""}
        <div class="chat-msg-body">${esc(text || `Analyzing ${attachedFile?.name || "file"}...`)}</div>
      `;
      msgContainer.appendChild(uBubble);

      const aBubble = document.createElement("div");
      aBubble.className = "chat-bubble assistant";
      aBubble.innerHTML = `
        <div class="chat-msg-meta"><strong class="stream-model-tag">FraudHunt AI</strong><span>Live</span></div>
        <div class="chat-msg-body chat-streaming">Thinking with local Ollama AI...</div>
      `;
      msgContainer.appendChild(aBubble);
      msgContainer.scrollTop = msgContainer.scrollHeight;

      const bodyEl = aBubble.querySelector(".chat-msg-body");
      const tagEl = aBubble.querySelector(".stream-model-tag");
      let fullReply = "";

      try {
        const sentFile = attachedFile;
        attachedFile = null;
        if (fileInput) fileInput.value = "";
        if (fileLabel) fileLabel.textContent = "";
        textarea.value = "";

        await api.sendChatMessageStream(
          conv.id,
          {
            message: text,
            scanId: conv.linked_scan_id || state.lastScan?.id || null,
            language: langSelect ? langSelect.value : state.chatLanguage || "English",
            file: sentFile,
          },
          (ev) => {
            if (ev.type === "meta" && ev.model) {
              tagEl.textContent = `FraudHunt AI (${ev.model})`;
            } else if (ev.type === "token" && ev.token) {
              fullReply += ev.token;
              bodyEl.textContent = fullReply;
              msgContainer.scrollTop = msgContainer.scrollHeight;
            } else if (ev.type === "error") {
              aBubble.classList.add("error");
              bodyEl.classList.remove("chat-streaming");
              bodyEl.textContent = ev.error || "Local Ollama service error.";
              actions.toast(ev.error || "Ollama unavailable.");
            }
          }
        );
        bodyEl.classList.remove("chat-streaming");
        await reloadFn();
      } catch (err) {
        bodyEl.classList.remove("chat-streaming");
        if (errBox) {
          errBox.textContent = err.message || "Could not send message.";
          errBox.classList.remove("hidden");
        }
      } finally {
        sendBtn.disabled = false;
        sendBtn.textContent = "Send";
        textarea.disabled = false;
        textarea.focus();
      }
    });

    // Support Enter to send (Shift+Enter for newline)
    textarea.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        form.requestSubmit();
      }
    });
  }
}

export async function renderChatPage(root, convIdFromRoute, state, actions) {
  if (convIdFromRoute) state.activeChatId = convIdFromRoute;
  root.innerHTML = `<div class="card"><div class="loading-banner"><span class="radar-dot"></span><strong>Loading FraudHunt AI workspace...</strong></div></div>`;

  try {
    const activeId = await ensureActiveConversation(state);
    const [convPayload, ollama] = await Promise.all([
      api.getConversationMessages(activeId),
      api.ollamaStatus(),
    ]);
    const conv = convPayload.conversation;
    const messages = convPayload.messages || [];
    const list = state.chatConversations || [];

    const sidebarHtml = list
      .map(
        (c) => `
      <div class="chat-conv-item ${c.id === conv.id ? "active" : ""}" data-conv-id="${esc(c.id)}">
        <div style="min-width:0;flex:1;">
          <div style="font-weight:650;font-size:0.86rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(c.title)}</div>
          <div class="small muted">${c.message_count || 0} msg(s)${c.linked_scan_id ? " • Scan linked" : ""}</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm rename-conv-btn" data-conv-id="${esc(c.id)}" title="Rename">&#9998;</button>
        <button type="button" class="btn btn-secondary btn-sm delete-conv-btn" data-conv-id="${esc(c.id)}" title="Delete">&times;</button>
      </div>
    `
      )
      .join("");

    const aiBadgeClass = ollama.service_running && ollama.has_any_model ? "risk-LOW" : "risk-MEDIUM";
    const activeScanId = conv.linked_scan_id || state.lastScan?.id || "";

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>FraudHunt AI Assistant</h1>
          <div class="flex-wrap" style="margin-top:4px;">
            <span class="badge ${aiBadgeClass}">${esc(ollama.state_label || "Checking Ollama")}</span>
            ${activeScanId ? `<span class="badge badge-neutral">Scan Context: ${esc(activeScanId)}</span>` : ""}
          </div>
        </div>
        <div class="flex-wrap">
          <a href="${esc(api.exportChatUrl(conv.id, "pdf"))}" class="btn btn-secondary btn-sm" download>Export PDF</a>
          <a href="${esc(api.exportChatUrl(conv.id, "txt"))}" class="btn btn-secondary btn-sm" download>Export TXT</a>
          <a href="${esc(api.exportChatUrl(conv.id, "json"))}" class="btn btn-secondary btn-sm" download>Export JSON</a>
        </div>
      </div>

      <div class="chat-layout">
        <aside class="chat-sidebar">
          <button id="new-chat-btn" class="btn btn-primary" type="button" style="width:100%;">+ New Conversation</button>
          <div class="small muted">Saved Conversations</div>
          <div class="chat-conv-list">${sidebarHtml}</div>
        </aside>

        <section class="chat-main">
          <div class="chat-topbar">
            <div style="min-width:0;">
              <strong id="active-chat-title">${esc(conv.title)}</strong>
              <div class="small muted">Real local Ollama inference • Never fabricates AI answers when offline</div>
            </div>
            <div class="flex-wrap">
              <select class="select chat-lang-select" style="padding:6px 10px;width:auto;" aria-label="Assistant language">
                <option value="English">English</option>
                <option value="Hindi">Hindi (हिन्दी)</option>
                <option value="Kannada">Kannada (ಕನ್ನಡ)</option>
              </select>
              <button id="clear-chat-btn" class="btn btn-secondary btn-sm" type="button">Clear Chat</button>
            </div>
          </div>

          <div class="chat-messages">${renderMessageListHtml(messages)}</div>

          <form class="chat-composer chat-form">
            <div class="chat-error-banner error-banner hidden"></div>
            <div class="small muted chat-file-label"></div>
            <textarea class="textarea chat-input-box" style="min-height:66px;" placeholder="Ask about a suspicious message, offer letter, URL, phone call, or upload an image/PDF/DOCX..."></textarea>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div class="flex-wrap">
                <input type="file" class="chat-file-input hidden" accept=".png,.jpg,.jpeg,.webp,.pdf,.docx,.txt,.eml,.csv,.md,.html" />
                <button type="button" class="btn btn-secondary btn-sm chat-attach-btn">Attach Image / PDF / DOCX</button>
              </div>
              <button type="submit" class="btn btn-primary chat-send-btn">Send</button>
            </div>
          </form>
        </section>
      </div>
    `;

    root.querySelector("#new-chat-btn").addEventListener("click", async () => {
      const created = await api.createConversation("New Fraud Analysis Chat", state.lastScan?.id || null, state.chatLanguage || "English");
      state.activeChatId = created.id;
      renderChatPage(root, created.id, state, actions);
    });

    root.querySelectorAll(".chat-conv-item").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.closest("button")) return;
        state.activeChatId = el.dataset.convId;
        renderChatPage(root, state.activeChatId, state, actions);
      });
    });

    root.querySelectorAll(".rename-conv-btn").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const cid = btn.dataset.convId;
        const current = list.find((x) => x.id === cid)?.title || "";
        const nextTitle = window.prompt("Rename conversation:", current);
        if (nextTitle && nextTitle.trim()) {
          await api.updateConversation(cid, { title: nextTitle.trim() });
          actions.toast("Conversation renamed.");
          renderChatPage(root, cid, state, actions);
        }
      });
    });

    root.querySelectorAll(".delete-conv-btn").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const cid = btn.dataset.convId;
        actions.confirm("Delete Conversation?", "This removes all messages and exports for this chat permanently.", async () => {
          await api.deleteConversation(cid);
          if (state.activeChatId === cid) state.activeChatId = null;
          actions.toast("Conversation deleted.");
          renderChatPage(root, null, state, actions);
        });
      });
    });

    root.querySelector("#clear-chat-btn").addEventListener("click", () => {
      actions.confirm("Clear Chat Messages?", "Keep the conversation thread but remove all messages inside it?", async () => {
        await api.clearConversationMessages(conv.id);
        actions.toast("Conversation cleared.");
        renderChatPage(root, conv.id, state, actions);
      });
    });

    wireChatPane(root.querySelector(".chat-main"), conv, messages, state, actions, () =>
      renderChatPage(root, conv.id, state, actions)
    );
  } catch (err) {
    root.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
  }
}

export async function renderWidgetChat(widgetBody, contextPill, state, actions) {
  widgetBody.innerHTML = `<div class="muted small" style="padding:16px;">Loading FraudHunt AI...</div>`;
  try {
    const activeId = await ensureActiveConversation(state);
    if (state.lastScan?.id) {
      await api.updateConversation(activeId, { linked_scan_id: state.lastScan.id });
    }
    const payload = await api.getConversationMessages(activeId);
    const conv = payload.conversation;
    const messages = payload.messages || [];

    if (contextPill) {
      contextPill.textContent = conv.linked_scan_id
        ? `Context: Scan ${conv.linked_scan_id}`
        : "Connected to local Ollama";
    }

    widgetBody.innerHTML = `
      <div class="chat-messages">${renderMessageListHtml(messages)}</div>
      <form class="chat-composer chat-form">
        <div class="chat-error-banner error-banner hidden"></div>
        <div class="small muted chat-file-label"></div>
        <textarea class="textarea chat-input-box" style="min-height:52px;" placeholder="Ask a follow-up question or attach a file..."></textarea>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
          <div class="flex-wrap" style="gap:6px;">
            <input type="file" class="chat-file-input hidden" accept=".png,.jpg,.jpeg,.webp,.pdf,.docx,.txt,.eml" />
            <button type="button" class="btn btn-secondary btn-sm chat-attach-btn">+ File</button>
            <select class="select chat-lang-select" style="padding:4px 8px;width:auto;font-size:0.8rem;">
              <option value="English">EN</option>
              <option value="Hindi">HI</option>
              <option value="Kannada">KN</option>
            </select>
          </div>
          <button type="submit" class="btn btn-primary btn-sm chat-send-btn">Send</button>
        </div>
      </form>
    `;

    wireChatPane(widgetBody, conv, messages, state, actions, () =>
      renderWidgetChat(widgetBody, contextPill, state, actions)
    );
  } catch (err) {
    widgetBody.innerHTML = `<div class="error-banner" style="margin:12px;">${esc(err.message)}</div>`;
  }
}

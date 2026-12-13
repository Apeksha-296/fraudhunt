/**
 * FraudHunt SPA router, theme controller, floating chatbot widget, and UI shell orchestration.
 */

import { api } from "./api.js";
import { renderChatPage, renderWidgetChat } from "./chatbot.js";
import {
  renderDashboardView,
  renderHistoryView,
  renderHomeView,
  renderLearnView,
  renderReportView,
  renderResultView,
  renderSettingsView,
} from "./views.js";

const appRoot = document.getElementById("app-root");
const navLinks = document.getElementById("nav-links");
const mobileMenuBtn = document.getElementById("mobile-menu-btn");
const themeToggleBtn = document.getElementById("theme-toggle");
const themeIconEl = document.getElementById("theme-icon");
const toastContainer = document.getElementById("toast-container");
const modalBackdrop = document.getElementById("confirm-modal");
const modalTitle = document.getElementById("modal-title");
const modalMessage = document.getElementById("modal-message");
const modalCancel = document.getElementById("modal-cancel");
const modalConfirm = document.getElementById("modal-confirm");

const chatFab = document.getElementById("chat-fab");
const chatDrawer = document.getElementById("chat-drawer");
const widgetCloseBtn = document.getElementById("widget-close-btn");
const widgetBody = document.getElementById("widget-chat-body");
const widgetContextPill = document.getElementById("widget-context-pill");

const VALID_SCAN_MODES = new Set([
  "url", "message", "email", "screenshot", "document", "phone", "video", "qr", "website",
]);

const state = {
  scanMode: "url",
  lastScan: null,
  prefillReport: null,
  historyFilters: null,
  activeChatId: null,
  chatConversations: [],
  chatLanguage: "English",
  widgetOpen: false,
};

let pendingConfirmAction = null;

function applyTheme(preference) {
  let effective = preference;
  if (preference === "system" || !preference) {
    effective = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", effective);
  themeIconEl.innerHTML =
    effective === "dark"
      ? `<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`
      : `<svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`;
}

const actions = {
  toast(message) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    toastContainer.appendChild(el);
    setTimeout(() => el.remove(), 3600);
  },

  confirm(title, message, onConfirm) {
    modalTitle.textContent = title;
    modalMessage.textContent = message;
    pendingConfirmAction = onConfirm;
    modalBackdrop.classList.remove("hidden");
    modalConfirm.focus();
  },

  openScanResult(scan) {
    state.lastScan = scan;
    window.location.hash = `#/results/${scan.id}`;
  },

  async openChatWithScan(scan) {
    try {
      const conv = await api.createConversation(
        `Scan: ${scan.scam_category || scan.scan_type}`,
        scan.id,
        state.chatLanguage || "English"
      );
      state.activeChatId = conv.id;
      window.location.hash = `#/chat/${conv.id}`;
    } catch (err) {
      actions.toast(err.message || "Could not open chat.");
    }
  },

  setTheme(pref) {
    localStorage.setItem("fh-theme", pref);
    applyTheme(pref);
  },
};

function setWidgetOpen(open) {
  state.widgetOpen = open;
  chatDrawer.classList.toggle("hidden", !open);
  chatFab.classList.toggle("hidden", open);
  if (open) {
    renderWidgetChat(widgetBody, widgetContextPill, state, actions);
  }
}

chatFab.addEventListener("click", () => setWidgetOpen(true));
widgetCloseBtn.addEventListener("click", () => setWidgetOpen(false));

modalCancel.addEventListener("click", () => {
  modalBackdrop.classList.add("hidden");
  pendingConfirmAction = null;
});

modalConfirm.addEventListener("click", async () => {
  modalBackdrop.classList.add("hidden");
  if (pendingConfirmAction) {
    const fn = pendingConfirmAction;
    pendingConfirmAction = null;
    await fn();
  }
});

themeToggleBtn.addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "dark" ? "light" : "dark";
  actions.setTheme(next);
});

mobileMenuBtn.addEventListener("click", () => {
  const isOpen = navLinks.classList.toggle("open");
  mobileMenuBtn.setAttribute("aria-expanded", String(isOpen));
});

function setActiveNav(routeKey) {
  document.querySelectorAll(".nav-link").forEach((link) => {
    link.classList.toggle("active", link.dataset.route === routeKey);
  });
  navLinks.classList.remove("open");
  mobileMenuBtn.setAttribute("aria-expanded", "false");
}

function route() {
  const hash = window.location.hash || "#/";
  const path = hash.replace(/^#/, "");

  if (path.startsWith("/results/")) {
    const id = path.slice("/results/".length);
    setActiveNav("home");
    renderResultView(appRoot, id, state, actions);
    return;
  }
  if (path === "/chat" || path.startsWith("/chat/")) {
    const convId = path.startsWith("/chat/") ? path.slice("/chat/".length) : null;
    setActiveNav("chat");
    setWidgetOpen(false);
    renderChatPage(appRoot, convId, state, actions);
    return;
  }
  if (path.startsWith("/scan/")) {
    const mode = path.slice("/scan/".length);
    state.scanMode = VALID_SCAN_MODES.has(mode) ? mode : "url";
    setActiveNav("home");
    renderHomeView(appRoot, state, actions);
    return;
  }
  if (path === "/dashboard") {
    setActiveNav("dashboard");
    renderDashboardView(appRoot);
    return;
  }
  if (path === "/history") {
    setActiveNav("history");
    renderHistoryView(appRoot, state, actions);
    return;
  }
  if (path === "/learn") {
    setActiveNav("learn");
    renderLearnView(appRoot);
    return;
  }
  if (path === "/report") {
    setActiveNav("report");
    renderReportView(appRoot, state, actions);
    return;
  }
  if (path === "/settings") {
    setActiveNav("settings");
    renderSettingsView(appRoot, state, actions);
    return;
  }

  setActiveNav("home");
  renderHomeView(appRoot, state, actions);
}

applyTheme(localStorage.getItem("fh-theme") || "system");
window.addEventListener("hashchange", route);
route();

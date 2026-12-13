/**
 * Lightweight, accessible SVG visualizations for FraudHunt.
 */

const RISK_COLORS = {
  SAFE: "var(--safe)",
  LOW: "var(--low)",
  MEDIUM: "var(--medium)",
  HIGH: "var(--high)",
  CRITICAL: "var(--critical)",
};

export function renderRiskGauge(score, riskLevel) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const color = RISK_COLORS[riskLevel] || "var(--primary)";
  const radius = 78;
  const circumference = Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  return `
    <div class="gauge-wrap" role="img" aria-label="Risk score ${clamped} out of 100, rated ${riskLevel}">
      <svg viewBox="0 0 200 122" width="210" height="128">
        <path
          d="M 22 100 A 78 78 0 0 1 178 100"
          fill="none"
          stroke="var(--border)"
          stroke-width="16"
          stroke-linecap="round"
        />
        <path
          class="gauge-arc-fill"
          d="M 22 100 A 78 78 0 0 1 178 100"
          fill="none"
          stroke="${color}"
          stroke-width="16"
          stroke-linecap="round"
          stroke-dasharray="${circumference.toFixed(2)}"
          stroke-dashoffset="${offset.toFixed(2)}"
          style="--circ:${circumference.toFixed(2)};"
        />
        <text x="100" y="84" text-anchor="middle" font-size="32" font-weight="800" fill="currentColor">${clamped}</text>
        <text x="100" y="106" text-anchor="middle" font-size="12" font-weight="600" fill="var(--text-muted)">RISK / 100</text>
      </svg>
      <span class="badge risk-${riskLevel}" style="font-size:0.9rem;padding:6px 14px;">${riskLevel} RISK</span>
    </div>
  `;
}

export function renderRiskDistributionBars(dist = {}) {
  const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  if ((dist.SAFE || 0) > 0) levels.push("SAFE");
  const total = levels.reduce((acc, lvl) => acc + (dist[lvl] || 0), 0);

  if (total === 0) {
    return `<p class="muted small">Run your first scan to see risk distribution.</p>`;
  }

  return levels
    .map((lvl) => {
      const count = dist[lvl] || 0;
      const pct = Math.round((count / total) * 100);
      return `
        <div style="margin-bottom:10px;">
          <div style="display:flex;justify-content:space-between;font-size:0.85rem;margin-bottom:4px;">
            <span><strong>${lvl}</strong></span>
            <span class="muted">${count} (${pct}%)</span>
          </div>
          <div style="height:10px;border-radius:999px;background:var(--surface-alt);overflow:hidden;">
            <div style="height:100%;width:${pct}%;background:${RISK_COLORS[lvl]};border-radius:999px;"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

export function renderTypeBreakdownBars(typeDist = {}) {
  const types = [
    { key: "url", label: "URL Checks" },
    { key: "message", label: "Messages / SMS" },
    { key: "email", label: "Emails & Headers" },
    { key: "screenshot", label: "Images / Screenshots" },
    { key: "document", label: "Documents / PDFs" },
    { key: "phone", label: "Phone Numbers" },
    { key: "video", label: "Videos / Deepfake" },
    { key: "qr", label: "QR Codes" },
    { key: "website", label: "Websites" },
  ];
  const total = types.reduce((acc, t) => acc + (typeDist[t.key] || 0), 0);
  if (total === 0) {
    return `<p class="muted small">No scans recorded yet.</p>`;
  }

  return types
    .filter((t) => (typeDist[t.key] || 0) > 0)
    .map((t) => {
      const count = typeDist[t.key] || 0;
      const pct = Math.round((count / total) * 100);
      return `
        <div style="margin-bottom:9px;">
          <div style="display:flex;justify-content:space-between;font-size:0.84rem;margin-bottom:4px;">
            <span>${t.label}</span>
            <span class="muted">${count} (${pct}%)</span>
          </div>
          <div style="height:9px;border-radius:999px;background:var(--surface-alt);overflow:hidden;">
            <div style="height:100%;width:${pct}%;background:var(--primary);border-radius:999px;"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

export function renderTrendSvg(dailyTrend = []) {
  if (!dailyTrend.length) {
    return `<p class="muted small">Trend chart will populate as scans are recorded across days.</p>`;
  }
  const maxVal = Math.max(1, ...dailyTrend.map((d) => d.total || 0));
  const width = 460;
  const height = 160;
  const barSlot = width / dailyTrend.length;
  const barWidth = Math.min(34, barSlot * 0.55);

  const bars = dailyTrend
    .map((d, idx) => {
      const totalH = Math.round(((d.total || 0) / maxVal) * 105);
      const threatH = Math.round(((d.threats || 0) / maxVal) * 105);
      const x = idx * barSlot + (barSlot - barWidth) / 2;
      const label = (d.day || "").slice(5);
      return `
        <g>
          <rect x="${x.toFixed(1)}" y="${(124 - totalH).toFixed(1)}" width="${barWidth.toFixed(1)}" height="${totalH}" rx="4" fill="var(--primary)" opacity="0.35"/>
          <rect x="${x.toFixed(1)}" y="${(124 - threatH).toFixed(1)}" width="${barWidth.toFixed(1)}" height="${threatH}" rx="4" fill="var(--critical)" opacity="0.88"/>
          <text x="${(x + barWidth / 2).toFixed(1)}" y="146" text-anchor="middle" font-size="11" fill="var(--text-muted)">${label}</text>
        </g>
      `;
    })
    .join("");

  return `
    <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;" role="img" aria-label="Daily scans and threats trend">
      <line x1="8" y1="124" x2="${width - 8}" y2="124" stroke="var(--border)" stroke-width="1"/>
      ${bars}
    </svg>
    <div class="flex-wrap small muted" style="margin-top:6px;">
      <span><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:var(--primary);opacity:0.45;"></span> Total Scans</span>
      <span><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:var(--critical);"></span> Threats Detected</span>
    </div>
  `;
}

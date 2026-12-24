import { buildGraphLayout, validateClientUrl } from "./graph_logic.js";

let currentUser = null;
let lastReport = null;

const el = (id) => document.getElementById(id);

async function apiFetch(path, options = {}) {
  const resp = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await resp.json().catch(() => ({}));
  return { ok: resp.ok, status: resp.status, data };
}

function showStatus(node, msg, kind) {
  node.classList.remove("hidden", "alert-ok", "alert-error", "alert-warn");
  node.classList.add(kind === "error" ? "alert-error" : kind === "warn" ? "alert-warn" : "alert-ok");
  // Remediates Lab 11 SAST ESLint & DAST-M03 (CWE-79 DOM XSS): use textContent instead of innerHTML.
  node.textContent = msg;
}

function renderCanvasGraph(report) {
  const canvas = el("redirect-canvas");
  const ctx = canvas.getContext("2d");
  const layout = buildGraphLayout(report);
  canvas.width = layout.width;
  canvas.height = layout.height;

  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  // Header summary inside canvas
  ctx.fillStyle = "#0f2942";
  ctx.font = "bold 14px 'Segoe UI', Arial, sans-serif";
  ctx.fillText(
    `Статус: ${report.status}  |  Хопів: ${report.hop_count}  |  Загальний час: ${report.total_duration_ms} мс`,
    24,
    30
  );

  // Draw orthogonal edges
  ctx.strokeStyle = "#111827";
  ctx.fillStyle = "#111827";
  ctx.lineWidth = 1.6;
  for (const edge of layout.edges) {
    ctx.beginPath();
    ctx.moveTo(edge.fromX, edge.fromY);
    ctx.lineTo(edge.toX, edge.toY);
    ctx.stroke();

    // Arrowhead
    ctx.beginPath();
    ctx.moveTo(edge.toX - 7, edge.toY - 4);
    ctx.lineTo(edge.toX, edge.toY);
    ctx.lineTo(edge.toX - 7, edge.toY + 4);
    ctx.closePath();
    ctx.fill();

    ctx.font = "bold 11px Consolas, monospace";
    ctx.fillText(edge.label, (edge.fromX + edge.toX) / 2 - 14, edge.fromY - 8);
  }

  // Draw hop nodes
  for (const n of layout.nodes) {
    ctx.save();
    ctx.fillStyle = n.style.fill;
    ctx.strokeStyle = n.style.stroke;
    ctx.lineWidth = 2;
    if (n.style.dashed) ctx.setLineDash([6, 3]);
    ctx.fillRect(n.x, n.y, n.w, n.h);
    ctx.strokeRect(n.x, n.y, n.w, n.h);
    ctx.restore();

    ctx.fillStyle = n.style.stroke;
    ctx.font = "bold 12px Consolas, monospace";
    ctx.fillText(`#${n.index}  ${n.style.label}`, n.x + 8, n.y + 20);

    ctx.fillStyle = "#111827";
    ctx.font = "bold 12px 'Segoe UI', Arial, sans-serif";
    ctx.fillText(`[${n.scheme}] ${n.host}`, n.x + 8, n.y + 42);

    ctx.fillStyle = "#374151";
    ctx.font = "11px Consolas, monospace";
    ctx.fillText(n.path, n.x + 8, n.y + 62);

    ctx.fillStyle = "#4b5563";
    ctx.font = "11px 'Segoe UI', Arial, sans-serif";
    ctx.fillText(`${n.durationMs} мс${n.crossDomain ? " • новий домен" : ""}`, n.x + 8, n.y + 82);
  }

  // Legend footer
  ctx.fillStyle = "#4b5563";
  ctx.font = "11px 'Segoe UI', Arial, sans-serif";
  ctx.fillText("Легенда: суцільна рамка = 3xx/200 OK; пунктирна рамка = Meta-Refresh / Downgrade / Помилка", 24, canvas.height - 14);
}

function renderHopsTable(report) {
  const tbody = el("hops-tbody");
  // Remediates Lab 11 SAST ESLint no-restricted-properties (CWE-79): clear DOM without innerHTML.
  tbody.replaceChildren();
  for (const hop of report.hops || []) {
    const tr = document.createElement("tr");
    let serverHdr = "";
    // Remediates Lab 11 SAST eslint-plugin-security detect-object-injection: iterate own entries safely.
    for (const [k, vals] of Object.entries(hop.headers || {})) {
      if (k.toLowerCase() === "server" && Array.isArray(vals) && vals.length > 0) {
        serverHdr = String(vals[0] || "");
      }
    }
    const cells = [
      String(hop.hop_index),
      `${hop.status_code}${hop.redirect_type ? " (" + hop.redirect_type + ")" : ""}`,
      hop.url,
      hop.resolved_ip || "—",
      hop.location || (serverHdr ? `Server: ${serverHdr}` : "—"),
      hop.explanation || "—",
      String(hop.response_time_ms),
      (hop.warnings || []).join("; ") || "—",
    ];
    for (const val of cells) {
      const td = document.createElement("td");
      td.textContent = val;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

async function loadHistory() {
  const res = await apiFetch("/api/history");
  if (!res.ok) return;
  const tbody = el("history-tbody");
  tbody.textContent = "";
  for (const item of res.data.items || []) {
    const tr = document.createElement("tr");
    tr.title = "Натисніть, щоб відкрити повний звіт перевірки";
    tr.style.cursor = "pointer";
    for (const val of [item.id, item.target_url, item.final_url, item.status, item.hop_count, item.total_duration_ms]) {
      const td = document.createElement("td");
      td.textContent = String(val);
      tr.appendChild(td);
    }
    tr.addEventListener("click", async () => {
      const det = await apiFetch(`/api/history/${item.id}`);
      if (!det.ok) {
        showStatus(el("analyze-status"), det.data.message || "Не вдалося відкрити звіт", "error");
        return;
      }
      lastReport = det.data;
      el("export-json-btn").disabled = false;
      el("result-card").classList.remove("hidden");
      renderCanvasGraph(lastReport);
      renderHopsTable(lastReport);
    });
    tbody.appendChild(tr);
  }
}

async function loadAdminPanels() {
  if (!currentUser || currentUser.role !== "admin") return;
  const [blRes, auditRes] = await Promise.all([
    apiFetch("/api/admin/blacklist"),
    apiFetch("/api/admin/audit"),
  ]);
  if (blRes.ok) {
    const tbody = el("blacklist-tbody");
    tbody.textContent = "";
    for (const rule of blRes.data.items || []) {
      const tr = document.createElement("tr");
      for (const val of [rule.id, rule.entry, rule.entry_type, rule.reason]) {
        const td = document.createElement("td");
        td.textContent = String(val);
        tr.appendChild(td);
      }
      const actTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary";
      btn.textContent = "Видалити";
      btn.addEventListener("click", async () => {
        await apiFetch(`/api/admin/blacklist/${rule.id}`, { method: "DELETE" });
        await loadAdminPanels();
      });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }
  if (auditRes.ok) {
    const tbody = el("audit-tbody");
    tbody.textContent = "";
    for (const row of auditRes.data.items || []) {
      const tr = document.createElement("tr");
      for (const val of [row.id, row.timestamp, row.user_id, row.action, row.target_url, row.result_status]) {
        const td = document.createElement("td");
        td.textContent = String(val);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }
}

function syncUI() {
  if (currentUser) {
    el("login-section").classList.add("hidden");
    el("app-section").classList.remove("hidden");
    el("user-panel").classList.remove("hidden");
    el("user-badge").textContent = `${currentUser.username} (${currentUser.role})`;
    if (currentUser.role === "admin") {
      el("admin-section").classList.remove("hidden");
      loadAdminPanels();
    } else {
      el("admin-section").classList.add("hidden");
    }
    loadHistory();
  } else {
    el("login-section").classList.remove("hidden");
    el("app-section").classList.add("hidden");
    el("user-panel").classList.add("hidden");
    el("admin-section").classList.add("hidden");
  }
}

el("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const username = el("login-username").value.trim();
  const password = el("login-password").value;
  const res = await apiFetch("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    showStatus(el("login-error"), res.data.message || "Помилка входу", "error");
    return;
  }
  el("login-error").classList.add("hidden");
  currentUser = res.data;
  syncUI();
});

el("logout-btn").addEventListener("click", async () => {
  await apiFetch("/api/auth/logout", { method: "POST" });
  currentUser = null;
  lastReport = null;
  el("result-card").classList.add("hidden");
  syncUI();
});

el("analyze-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const rawUrl = el("target-url").value.trim();
  const check = validateClientUrl(rawUrl);
  if (!check.valid) {
    showStatus(el("analyze-status"), check.error, "error");
    return;
  }
  const payload = {
    url: rawUrl,
    max_hops: Number(el("max-hops").value) || 15,
    timeout_sec: Number(el("timeout-sec").value) || 3,
    user_agent: el("user-agent").value.trim(),
  };
  const res = await apiFetch("/api/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    showStatus(el("analyze-status"), `[HTTP ${res.status}] ${res.data.message || "Помилка аналізу"}`, "error");
    return;
  }
  lastReport = res.data;
  el("export-json-btn").disabled = false;
  el("result-card").classList.remove("hidden");
  const kind = lastReport.status === "OK" ? "ok" : "warn";
  showStatus(
    el("analyze-status"),
    `Аналіз завершено: ${lastReport.status} — ${lastReport.target_url} (${lastReport.hop_count} хопів, ${lastReport.total_duration_ms} мс)`,
    kind
  );
  renderCanvasGraph(lastReport);
  renderHopsTable(lastReport);
  await loadHistory();
  if (currentUser?.role === "admin") await loadAdminPanels();
});

el("export-json-btn").addEventListener("click", () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `redirect-report-${lastReport.id || "latest"}.json`;
  link.click();
});

el("refresh-history-btn").addEventListener("click", loadHistory);

el("blacklist-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  await apiFetch("/api/admin/blacklist", {
    method: "POST",
    body: JSON.stringify({
      entry: el("bl-entry").value.trim(),
      entry_type: el("bl-type").value,
      reason: el("bl-reason").value.trim(),
    }),
  });
  el("bl-entry").value = "";
  el("bl-reason").value = "";
  await loadAdminPanels();
});

(async () => {
  const me = await apiFetch("/api/auth/me");
  if (me.ok) currentUser = me.data;
  syncUI();
})();

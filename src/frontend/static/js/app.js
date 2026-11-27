/* Member 2 Frontend SPA Controller — Connects to Member 1 Flask + Member 3/4/5 APIs */

const state = {
  student: null,
  files: [],
  backups: [],
  alerts: [],
  restorations: [],
  events: [],
  status: null,
  activeView: "dashboard",
  labTotpTimer: null,
};

function esc(value) {
  const s = value === null || value === undefined ? "" : String(value);
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function shortHash(h) {
  if (!h) return "—";
  return `${h.slice(0, 10)}…${h.slice(-6)}`;
}

function fmtBytes(bytes) {
  if (bytes === null || bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtTime(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function toast(message, kind = "info") {
  const root = document.getElementById("toast-root");
  while (root.children.length >= 2) {
    root.firstElementChild.remove();
  }
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3000);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    credentials: "same-origin",
    ...options,
  });
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = { ok: false, error: { code: "INVALID_RESPONSE", message: "Unexpected server response." } };
  }
  if (!res.ok || !body.ok) {
    const msg = body?.error?.message || `Request failed (${res.status})`;
    const err = new Error(msg);
    err.code = body?.error?.code;
    err.correlationId = body?.correlation_id;
    throw err;
  }
  return body;
}

/* Client-side RFC 6238 TOTP generator ONLY for local lab authenticator setup */
function base32ToBytes(b32) {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = b32.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alpha.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function computeWebTotp(secretB32) {
  const keyBytes = base32ToBytes(secretB32);
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf));
  const offset = sig[sig.length - 1] & 0x0f;
  const code =
    (((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, "0");
}

function startLabTotpPreview(secretB32) {
  stopLabTotpPreview();
  const display = document.getElementById("lab-live-totp");
  const update = async () => {
    try {
      display.textContent = await computeWebTotp(secretB32);
    } catch {
      display.textContent = "------";
    }
  };
  update();
  state.labTotpTimer = setInterval(update, 5000);
}

function stopLabTotpPreview() {
  if (state.labTotpTimer) {
    clearInterval(state.labTotpTimer);
    state.labTotpTimer = null;
  }
}

/* Auth View Management */
function showAuthMode(mode) {
  document.getElementById("tab-login").classList.toggle("active", mode === "login");
  document.getElementById("tab-register").classList.toggle("active", mode === "register");
  document.getElementById("login-form").classList.toggle("hidden", mode !== "login");
  document.getElementById("register-form").classList.toggle("hidden", mode !== "register");
  document.getElementById("twofa-panel").classList.add("hidden");
  document.getElementById("auth-tabs").classList.remove("hidden");
}

function showTwoFactorPrompt(totpSetup = null) {
  document.getElementById("auth-tabs").classList.add("hidden");
  document.getElementById("login-form").classList.add("hidden");
  document.getElementById("register-form").classList.add("hidden");
  document.getElementById("twofa-panel").classList.remove("hidden");

  const setupBox = document.getElementById("totp-setup-box");
  const detailsEl = document.getElementById("manual-2fa-details");
  const qrStage = document.getElementById("qr-stage-box");
  const qrImg = document.getElementById("totp-qr-img");
  if (detailsEl) detailsEl.open = false;

  if (totpSetup?.secret_b32) {
    setupBox.classList.remove("hidden");
    if (totpSetup.qr_data_uri) {
      qrImg.src = totpSetup.qr_data_uri;
      qrStage.classList.remove("hidden");
      document.getElementById("qr-account-label").textContent = `StudentVault (${state.student?.student_id || "2FA Setup"})`;
    } else {
      qrStage.classList.add("hidden");
    }
    document.getElementById("totp-secret-display").textContent = totpSetup.secret_b32;
    startLabTotpPreview(totpSetup.secret_b32);
  } else {
    setupBox.classList.add("hidden");
    qrImg.removeAttribute("src");
    stopLabTotpPreview();
  }
  document.getElementById("twofa-code").focus();
}

function enterAppShell() {
  stopLabTotpPreview();
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  document.getElementById("sidebar-name").textContent = state.student.full_name;
  document.getElementById("sidebar-id").textContent = state.student.student_id;
  document.getElementById("sidebar-avatar").textContent = (state.student.full_name || "S").charAt(0).toUpperCase();
  refreshAllData();
}

function enterAuthShell(mode = "login") {
  state.student = null;
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
  showAuthMode(mode);
}

/* Navigation */
const VIEW_TITLES = {
  dashboard: "Overview",
  files: "My Files",
  backups: "Backup History",
  threats: "Threat Monitoring",
  recovery: "Recovery Center",
  settings: "Profile & Settings",
};

function switchView(viewName) {
  state.activeView = viewName;
  document.getElementById("page-title").textContent = VIEW_TITLES[viewName] || "Overview";
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view").forEach((el) => {
    el.classList.toggle("hidden", el.id !== `view-${viewName}`);
    el.classList.toggle("active", el.id === `view-${viewName}`);
  });
  if (viewName === "settings" && state.student) {
    loadSettingsQr();
  }
}

async function loadSettingsQr() {
  try {
    const res = await api("/api/auth/2fa/qr");
    document.getElementById("settings-qr-img").src = res.data.qr_data_uri;
    document.getElementById("settings-totp-secret").textContent = res.data.secret_b32;
    document.getElementById("settings-qr-label").textContent = `StudentVault (${state.student.email})`;
  } catch {
    // non-fatal if 2FA state is still updating
  }
}

/* Data Refresh & Rendering */
async function refreshAllData() {
  if (!state.student) return;
  const sid = encodeURIComponent(state.student.student_id);
  try {
    const [dashRes, filesRes, histRes, alertsRes, restRes, eventsRes, statusRes] = await Promise.all([
      api(`/api/backup/dashboard?student_id=${sid}`),
      api(`/api/backup/files?student_id=${sid}`),
      api(`/api/backup/history?student_id=${sid}&limit=150`),
      api(`/api/threats/alerts?student_id=${sid}`),
      api(`/api/backup/restorations?student_id=${sid}&limit=100`),
      api(`/api/backup/events?student_id=${sid}&limit=40`),
      api("/api/backup/status"),
    ]);

    state.files = filesRes.data.files || [];
    state.backups = histRes.data.backups || [];
    state.alerts = alertsRes.data.alerts || [];
    state.restorations = restRes.data.restorations || [];
    state.events = eventsRes.data.events || [];
    state.status = statusRes.data;

    renderDashboard(dashRes.data);
    renderFiles();
    renderBackups();
    renderThreats();
    renderRecovery();
    renderSettings();
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderDashboard(dash) {
  document.getElementById("stat-files").textContent = dash.total_files ?? 0;
  document.getElementById("stat-versions").textContent = dash.total_backup_versions ?? 0;
  document.getElementById("stat-locked").textContent = dash.threat_locked_files ?? 0;
  document.getElementById("stat-restorations").textContent = dash.successful_restorations ?? 0;

  const openAlerts = state.alerts.filter((a) => a.status !== "RESOLVED").length;
  const pill = document.getElementById("vault-health-pill");
  const heading = document.getElementById("welcome-heading");
  const badge = document.getElementById("nav-threat-badge");

  if (openAlerts > 0 || (dash.threat_locked_files ?? 0) > 0) {
    pill.textContent = "Attention Required";
    pill.className = "pill pill-red";
    heading.textContent = `${state.student.full_name}, ${openAlerts} threat alert(s) need attention.`;
    badge.textContent = String(openAlerts || dash.threat_locked_files);
    badge.classList.remove("hidden");
  } else {
    pill.textContent = "Vault Protected";
    pill.className = "pill pill-green";
    heading.textContent = `Welcome back, ${state.student.full_name}. Your vault is protected.`;
    badge.classList.add("hidden");
  }

  const list = document.getElementById("dash-events-list");
  if (!state.events.length) {
    list.innerHTML = '<div class="muted-text small">No activity recorded yet. Upload a document to start.</div>';
    return;
  }
  list.innerHTML = state.events
    .slice(0, 8)
    .map(
      (ev) => `
      <div class="list-row">
        <div>
          <strong>${esc(ev.event_type)}</strong>
          <div class="muted-text tiny">Corr: <span class="mono">${esc(ev.correlation_id)}</span>${ev.file_id ? ` · File: <span class="mono">${esc(ev.file_id)}</span>` : ""}</div>
        </div>
        <div class="text-right">
          <span class="pill ${ev.outcome === "SUCCESS" || ev.outcome === "VERIFIED" ? "pill-green" : ev.outcome === "DENIED" || ev.outcome === "BLOCKED" || ev.outcome === "TAMPERED_LIVE_FILE" ? "pill-red" : "pill-blue"}">${esc(ev.outcome)}</span>
          <div class="muted-text tiny">${esc(fmtTime(ev.timestamp))}</div>
        </div>
      </div>`
    )
    .join("");
}

function renderFiles() {
  const tbody = document.getElementById("files-tbody");
  if (!state.files.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted-text">No documents uploaded yet. Upload a synthetic file above to auto-create encrypted v1.</td></tr>';
    return;
  }
  tbody.innerHTML = state.files
    .map((f) => {
      const statusBadge = f.threat_locked
        ? '<span class="pill pill-red">Threat Locked</span>'
        : '<span class="pill pill-green">Protected</span>';
      return `
      <tr>
        <td>
          <strong>${esc(f.filename)}</strong>
          <div class="muted-text tiny mono">${esc(f.file_id)}</div>
        </td>
        <td><span class="pill pill-blue">v${esc(f.latest_version_number)}</span></td>
        <td>${statusBadge}</td>
        <td class="mono small" title="${esc(f.last_known_good_sha256)}">${esc(shortHash(f.last_known_good_sha256))}</td>
        <td class="muted-text small">${esc(fmtTime(f.updated_at))}</td>
        <td>
          <div class="row-actions">
            <button class="btn btn-subtle btn-sm" type="button" data-action="verify" data-fid="${esc(f.file_id)}">Verify</button>
            <button class="btn btn-subtle btn-sm" type="button" data-action="backup" data-fid="${esc(f.file_id)}">Backup</button>
            <button class="btn btn-subtle btn-sm" type="button" data-action="edit" data-fid="${esc(f.file_id)}">Edit</button>
            <button class="btn btn-ghost btn-sm" type="button" data-action="goto-recover" data-fid="${esc(f.file_id)}">Recover</button>
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

function renderBackups() {
  const filter = document.getElementById("backup-filter-trigger").value;
  const rows = filter === "all" ? state.backups : state.backups.filter((b) => b.trigger_reason === filter);
  const tbody = document.getElementById("backups-tbody");
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="muted-text">No backup snapshots match this filter.</td></tr>';
    return;
  }
  tbody.innerHTML = rows
    .map(
      (b) => `
      <tr>
        <td><strong>${esc(b.filename)}</strong><div class="muted-text tiny mono">${esc(b.file_id)}</div></td>
        <td><span class="pill pill-blue">v${esc(b.version_number)}</span></td>
        <td><span class="pill ${b.status === "ACTIVE" ? "pill-green" : "pill-amber"}">${esc(b.trigger_reason)}</span></td>
        <td class="mono small" title="${esc(b.plaintext_sha256)}">${esc(shortHash(b.plaintext_sha256))}</td>
        <td class="small">${esc(fmtBytes(b.size_bytes))}</td>
        <td class="small">${esc(b.storage_backend)}</td>
        <td class="muted-text small">${esc(fmtTime(b.created_at))}</td>
        <td class="text-right">
          <button class="btn btn-subtle btn-sm" type="button" data-action="pin" data-fid="${esc(b.file_id)}" data-vid="${esc(b.version_id)}" data-pinned="${b.is_pinned ? "1" : "0"}">
            ${b.is_pinned ? "Pinned" : "Pin"}
          </button>
        </td>
      </tr>`
    )
    .join("");
}

function renderKillChainReplay(det) {
  const card = document.getElementById("kill-chain-card");
  const alert = det?.alert || det;
  const metrics = alert?.metrics || {};
  const timeline = det?.attack_timeline || metrics.attack_timeline;
  if (!timeline || !timeline.length) {
    card.classList.add("hidden");
    return;
  }
  card.classList.remove("hidden");
  document.getElementById("kill-chain-title").textContent = alert?.title || "Live Attack Kill-Chain Replay";
  document.getElementById("kill-chain-summary").textContent = alert?.summary || "";

  const poisonBlocked = det?.backup_poison_blocked ?? metrics.backup_poison_blocked;
  const poisonCode = det?.poison_block_error_code ?? metrics.poison_block_error_code;
  const pill = document.getElementById("poison-proof-pill");
  pill.classList.toggle("hidden", !poisonBlocked);
  if (poisonBlocked) {
    pill.textContent = `Backup Poison Blocked (${poisonCode || "409"})`;
  }

  const recBtn = document.getElementById("replay-recover-btn");
  const isUnresolved = alert && alert.status !== "RESOLVED";
  recBtn.classList.toggle("hidden", !isUnresolved);
  recBtn.dataset.aid = alert?.alert_id || "";

  document.getElementById("kill-chain-stages").innerHTML = timeline
    .map(
      (s) => `
      <div class="stage-card">
        <div class="stage-top">
          <span class="stage-num">STAGE ${esc(s.stage)}</span>
          <span class="pill ${s.status === "BLOCKED" || s.status === "RECOVERED" ? "pill-green" : "pill-amber"}">${esc(s.status)}</span>
        </div>
        <div class="stage-phase">${esc(s.phase)}</div>
        <div class="stage-detail"><strong>Real Attack:</strong> ${esc(s.real_world_tactic)}</div>
        <div class="stage-defense"><strong>Vault Defense:</strong> ${esc(s.vault_control)}</div>
      </div>`
    )
    .join("");

  const eBefore = det?.entropy_before ?? metrics.entropy_before ?? 0;
  const eAfter = det?.entropy_after ?? metrics.max_entropy ?? 0;
  document.getElementById("entropy-before-badge").textContent = `Entropy: ${Number(eBefore).toFixed(2)} b/B`;
  document.getElementById("entropy-after-badge").textContent = `Entropy: ${Number(eAfter).toFixed(2)} b/B`;
  document.getElementById("before-preview-code").textContent =
    det?.before_preview || metrics.before_preview || "(Clean encrypted snapshot safely stored in Vault)";
  document.getElementById("after-preview-code").textContent =
    det?.after_preview || metrics.after_preview || "(No altered bytes recorded)";
}

function renderThreats() {
  const sel = document.getElementById("sim-file-select");
  sel.innerHTML = state.files.length
    ? state.files.map((f) => `<option value="${esc(f.file_id)}">${esc(f.filename)} (${esc(f.file_id)})</option>`).join("")
    : '<option value="">Upload a file first</option>';

  if (state.alerts.length && state.alerts[0]?.metrics?.attack_timeline) {
    renderKillChainReplay({ alert: state.alerts[0] });
  } else {
    document.getElementById("kill-chain-card").classList.add("hidden");
  }

  const alertsBody = document.getElementById("alerts-tbody");
  if (!state.alerts.length) {
    alertsBody.innerHTML = '<tr><td colspan="6" class="muted-text">No threat alerts generated. All monitored files are clean.</td></tr>';
  } else {
    alertsBody.innerHTML = state.alerts
      .map((a) => {
        const pillCls = a.status === "RESOLVED" ? "pill-green" : "pill-red";
        return `
        <tr>
          <td><strong>${esc(a.title)}</strong><div class="muted-text tiny">${esc(a.summary)}</div></td>
          <td class="mono small">${esc(a.rule_id)}</td>
          <td><span class="pill ${pillCls}">${esc(a.status)}</span></td>
          <td class="mono small">${esc((a.affected_file_ids || []).join(", "))}</td>
          <td class="muted-text small">${esc(fmtTime(a.created_at))}</td>
          <td class="text-right">
            ${
              a.status !== "RESOLVED"
                ? `<button class="btn btn-primary btn-sm" type="button" data-action="resolve-alert" data-aid="${esc(a.alert_id)}">Quarantine &amp; Recover</button>`
                : '<span class="muted-text tiny">Resolved</span>'
            }
          </td>
        </tr>`;
      })
      .join("");
  }

  const evList = document.getElementById("threat-events-list");
  evList.innerHTML = state.events.length
    ? state.events
        .slice(0, 15)
        .map(
          (ev) => `
        <div class="list-row">
          <div>
            <strong>${esc(ev.event_type)}</strong> <span class="muted-text tiny mono">${esc(ev.correlation_id)}</span>
          </div>
          <div>
            <span class="pill pill-blue">${esc(ev.outcome)}</span>
            <span class="muted-text tiny">${esc(fmtTime(ev.timestamp))}</span>
          </div>
        </div>`
        )
        .join("")
    : '<div class="muted-text small">No security events recorded yet.</div>';
}

async function loadVersionsForRecovery(fileId) {
  const vSel = document.getElementById("rec-version-select");
  vSel.innerHTML = '<option value="latest_verified">Latest Verified Known-Good</option>';
  if (!fileId) return;
  try {
    const res = await api(`/api/backup/versions/${encodeURIComponent(fileId)}`);
    for (const v of res.data.versions || []) {
      const opt = document.createElement("option");
      opt.value = v.version_id;
      opt.textContent = `v${v.version_number} (${v.trigger_reason}) — ${shortHash(v.plaintext_sha256)} [${v.status}]`;
      vSel.appendChild(opt);
    }
  } catch (err) {
    toast(err.message, "error");
  }
}

function renderRecovery() {
  const fSel = document.getElementById("rec-file-select");
  const prev = fSel.value;
  fSel.innerHTML = state.files.length
    ? state.files.map((f) => `<option value="${esc(f.file_id)}">${esc(f.filename)} (${esc(f.file_id)})</option>`).join("")
    : '<option value="">No tracked files</option>';
  if (prev && state.files.some((f) => f.file_id === prev)) {
    fSel.value = prev;
  }
  loadVersionsForRecovery(fSel.value);

  const tbody = document.getElementById("restorations-tbody");
  if (!state.restorations.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted-text">No file restorations performed yet.</td></tr>';
    return;
  }
  tbody.innerHTML = state.restorations
    .map(
      (r) => `
      <tr>
        <td><strong>${esc(r.filename)}</strong><div class="muted-text tiny mono">${esc(r.restoration_id)}</div></td>
        <td>${r.restored_version_number ? `v${esc(r.restored_version_number)}` : "—"}</td>
        <td><span class="pill ${r.status === "SUCCESS" ? "pill-green" : "pill-red"}">${esc(r.status)}</span></td>
        <td class="mono small">${esc(shortHash(r.pre_restore_live_sha256))}</td>
        <td class="mono small">${esc(shortHash(r.restored_sha256))}</td>
        <td class="mono tiny">${esc(r.quarantine_evidence_path || "None")}</td>
        <td class="muted-text small">${esc(fmtTime(r.restored_at))}</td>
      </tr>`
    )
    .join("");
}

function renderSettings() {
  if (!state.student) return;
  document.getElementById("set-full-name").value = state.student.full_name || "";
  document.getElementById("set-department").value = state.student.department || "";
  document.getElementById("set-auto-upload").checked = Boolean(state.student.auto_backup_on_upload);
  document.getElementById("set-auto-edit").checked = Boolean(state.student.auto_backup_on_edit);
  document.getElementById("set-auto-recover").checked = Boolean(state.student.auto_recover_on_threat);
  document.getElementById("set-2fa-enabled").checked = Boolean(state.student.two_factor_enabled);

  if (state.status) {
    document.getElementById("system-status-panel").innerHTML = `
      <div class="kv-row"><span>Storage Adapter</span><strong class="mono">${esc(state.status.storage?.backend)}</strong></div>
      <div class="kv-row"><span>Cloud/Floci Verified</span><strong>${state.status.storage?.cloud_verified ? "Yes" : "No (Local Adapter)"}</strong></div>
      <div class="kv-row"><span>Key Provider</span><strong class="mono">${esc(state.status.key_provider?.provider)}</strong></div>
      <div class="kv-row"><span>Active Key ID</span><strong class="mono">${esc(state.status.key_provider?.active_key_id)}</strong></div>
      <div class="kv-row"><span>Max Versions / File</span><strong>${esc(state.status.max_versions_per_file)}</strong></div>
      <div class="kv-row"><span>2FA Required for Recovery</span><strong>${state.status.require_2fa_for_recovery ? "Enforced" : "Optional"}</strong></div>
    `;
  }
}

/* Event Listeners */
document.querySelectorAll("[data-auth-mode]").forEach((btn) => {
  btn.addEventListener("click", () => showAuthMode(btn.dataset.authMode));
});

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier: document.getElementById("login-identifier").value.trim(),
        password: document.getElementById("login-password").value,
      }),
    });
    state.student = res.data.student;
    if (res.data.requires_2fa) {
      showTwoFactorPrompt(null);
      toast("Password verified. Complete 2FA to unlock vault.", "info");
    } else {
      enterAppShell();
      toast("Signed in.", "success");
    }
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        student_id: document.getElementById("reg-student-id").value.trim(),
        department: document.getElementById("reg-department").value.trim(),
        full_name: document.getElementById("reg-full-name").value.trim(),
        email: document.getElementById("reg-email").value.trim(),
        password: document.getElementById("reg-password").value,
      }),
    });
    state.student = res.data.student;
    showTwoFactorPrompt(res.data.totp_setup);
    toast("Account created. Verify your 6-digit 2FA token.", "success");
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("copy-totp-secret-btn").addEventListener("click", async () => {
  const txt = document.getElementById("totp-secret-display").textContent;
  await navigator.clipboard.writeText(txt);
  toast("Setup key copied.", "success");
});

document.getElementById("fill-lab-totp-btn").addEventListener("click", async () => {
  const secret = document.getElementById("totp-secret-display").textContent;
  if (!secret) return;
  const code = await computeWebTotp(secret);
  document.getElementById("twofa-code").value = code;
  document.getElementById("lab-live-totp").textContent = code;
});

document.getElementById("twofa-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/auth/verify-2fa", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: document.getElementById("twofa-code").value.trim() }),
    });
    state.student = res.data.student;
    document.getElementById("twofa-code").value = "";
    enterAppShell();
    toast("2FA verified. Welcome to Student Vault.", "success");
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("twofa-back-btn").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  enterAuthShell("login");
});

document.getElementById("logout-btn").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  enterAuthShell("login");
  toast("Signed out securely.", "info");
});

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});
document.querySelectorAll("[data-jump-view]").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.jumpView));
});

document.getElementById("refresh-all-btn").addEventListener("click", refreshAllData);
document.getElementById("backup-filter-trigger").addEventListener("change", renderBackups);
document.getElementById("rec-file-select").addEventListener("change", (e) => loadVersionsForRecovery(e.target.value));

document.getElementById("upload-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("file-input");
  if (!input.files.length) return;
  const fd = new FormData();
  fd.append("file", input.files[0]);
  fd.append("student_id", state.student.student_id);
  try {
    const res = await api("/api/backup/upload", { method: "POST", body: fd });
    input.value = "";
    toast(`Uploaded & backed up v${res.data.version.version_number} (AES-256-GCM).`, "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

async function runScan(autoRecover = false) {
  try {
    const res = await api("/api/threats/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ student_id: state.student.student_id, auto_recover: autoRecover }),
    });
    if (res.data.status === "CLEAN") {
      toast("Integrity scan complete: all files verified.", "success");
    } else {
      renderKillChainReplay(res.data);
      toast(`Threat scan detected drift (${res.data.status}). Backups locked.`, "error");
    }
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
}

document.getElementById("dash-scan-btn").addEventListener("click", () => runScan(false));
document.getElementById("threat-scan-btn").addEventListener("click", () => runScan(false));

document.getElementById("dash-sweep-btn").addEventListener("click", async () => {
  try {
    const res = await api("/api/backup/sweep", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ student_id: state.student.student_id }),
    });
    toast(`Sweep scanned ${res.data.scanned_files} file(s): ${res.data.backups_created} created, ${res.data.unchanged_skipped} unchanged.`, "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("files-verify-all-btn").addEventListener("click", async () => {
  try {
    const res = await api("/api/backup/verify-all", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ student_id: state.student.student_id }),
    });
    const alerts = (res.data.reports || []).filter((r) => r.status !== "VERIFIED").length;
    toast(alerts ? `${alerts} file(s) failed integrity verification!` : "All files verified against encrypted SHA-256.", alerts ? "error" : "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

/* Delegated table actions */
document.getElementById("files-tbody").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const fid = btn.dataset.fid;
  const action = btn.dataset.action;

  if (action === "verify") {
    try {
      const res = await api(`/api/backup/verify/${encodeURIComponent(fid)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const st = res.data.status;
      toast(`Integrity check: ${st}`, st === "VERIFIED" ? "success" : "error");
      await refreshAllData();
    } catch (err) {
      toast(err.message, "error");
    }
  } else if (action === "backup") {
    try {
      const res = await api("/api/backup/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ file_id: fid, trigger_reason: "manual" }),
      });
      toast(`Created backup snapshot v${res.data.version.version_number}.`, "success");
      await refreshAllData();
    } catch (err) {
      toast(err.message, "error");
    }
  } else if (action === "edit") {
    try {
      const res = await api(`/api/files/${encodeURIComponent(fid)}/preview`);
      if (!res.data.is_text) {
        toast("Inline editing is enabled for UTF-8 text/code documents.", "error");
        return;
      }
      document.getElementById("edit-file-id").value = fid;
      document.getElementById("edit-modal-title").textContent = `Edit ${res.data.filename}`;
      document.getElementById("edit-file-content").value = res.data.preview_text;
      document.getElementById("edit-modal").classList.remove("hidden");
    } catch (err) {
      toast(err.message, "error");
    }
  } else if (action === "goto-recover") {
    switchView("recovery");
    document.getElementById("rec-file-select").value = fid;
    await loadVersionsForRecovery(fid);
  }
});

document.getElementById("backups-tbody").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action='pin']");
  if (!btn) return;
  const pinnedNow = btn.dataset.pinned === "1";
  try {
    await api(`/api/backup/versions/${encodeURIComponent(btn.dataset.fid)}/${encodeURIComponent(btn.dataset.vid)}/pin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pinned: !pinnedNow }),
    });
    toast(!pinnedNow ? "Version pinned." : "Version unpinned.", "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("alerts-tbody").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action='resolve-alert']");
  if (!btn) return;
  try {
    await api(`/api/threats/alerts/${encodeURIComponent(btn.dataset.aid)}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ recover_files: true }),
    });
    toast("Tampered files quarantined & verified clean copies restored.", "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("replay-recover-btn").addEventListener("click", async (e) => {
  const aid = e.currentTarget.dataset.aid;
  if (!aid) return;
  try {
    await api(`/api/threats/alerts/${encodeURIComponent(aid)}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ recover_files: true }),
    });
    toast("Malware quarantined & verified clean files restored.", "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

/* Authorized edit modal */
function closeEditModal() {
  document.getElementById("edit-modal").classList.add("hidden");
}
document.getElementById("edit-modal-close").addEventListener("click", closeEditModal);
document.getElementById("edit-cancel-btn").addEventListener("click", closeEditModal);

document.getElementById("edit-file-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fid = document.getElementById("edit-file-id").value;
  const text = document.getElementById("edit-file-content").value;
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const b64 = btoa(binary);
  try {
    const res = await api(`/api/backup/files/${encodeURIComponent(fid)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content_b64: b64 }),
    });
    closeEditModal();
    toast(`Saved & auto-backed up v${res.data.version.version_number}.`, "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

/* Safe Ransomware Simulation */
document.getElementById("sim-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fid = document.getElementById("sim-file-select").value;
  if (!fid) {
    toast("Upload a synthetic file first.", "error");
    return;
  }
  const mode = document.getElementById("sim-mode-select").value;
  const autoRecover = document.getElementById("sim-auto-recover").checked;
  try {
    const res = await api("/api/threats/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        student_id: state.student.student_id,
        mode,
        file_ids: mode === "mass_burst_sim" ? null : [fid],
        auto_recover: autoRecover,
      }),
    });
    const det = res.data.detection_response;
    const status = det?.status;
    renderKillChainReplay(det);
    toast(`Simulation '${mode}' detected -> ${status}.`, status === "RESOLVED" ? "success" : "error");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

/* Recovery Center */
document.getElementById("recover-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fid = document.getElementById("rec-file-select").value;
  if (!fid) return;
  const vid = document.getElementById("rec-version-select").value;
  const target = document.getElementById("rec-target-path").value.trim() || null;
  const quarantine = document.getElementById("rec-quarantine").checked;

  try {
    const res = await api("/api/backup/recover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        file_id: fid,
        version_id: vid,
        target_relative_path: target,
        quarantine_corrupted: quarantine,
      }),
    });
    const r = res.data;
    const banner = document.getElementById("recovery-proof-banner");
    banner.classList.remove("hidden");
    banner.innerHTML = `<strong>Verified Recovery Complete:</strong> Restored v${esc(r.restored_version_number)} (${esc(r.filename)}) · SHA-256 <span class="mono">${esc(shortHash(r.restored_sha256))}</span> matched known-good baseline.${r.quarantine_evidence_path ? ` Tampered file quarantined to <span class="mono">${esc(r.quarantine_evidence_path)}</span>.` : ""}`;
    toast(`Restored v${r.restored_version_number} & verified SHA-256.`, "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

/* Settings */
document.getElementById("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/auth/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        full_name: document.getElementById("set-full-name").value.trim(),
        department: document.getElementById("set-department").value.trim(),
        auto_backup_on_upload: document.getElementById("set-auto-upload").checked,
        auto_backup_on_edit: document.getElementById("set-auto-edit").checked,
        auto_recover_on_threat: document.getElementById("set-auto-recover").checked,
        two_factor_enabled: document.getElementById("set-2fa-enabled").checked,
      }),
    });
    state.student = res.data.student;
    document.getElementById("sidebar-name").textContent = state.student.full_name;
    toast("Settings updated.", "success");
    await refreshAllData();
  } catch (err) {
    toast(err.message, "error");
  }
});

document.getElementById("rotate-2fa-btn").addEventListener("click", async () => {
  try {
    const res = await api("/api/auth/2fa/rotate", { method: "POST" });
    state.student = res.data.student;
    document.getElementById("settings-qr-img").src = res.data.qr_data_uri;
    document.getElementById("settings-totp-secret").textContent = res.data.secret_b32;
    toast("New 2FA QR secret generated — scan with your authenticator.", "success");
  } catch (err) {
    toast(err.message, "error");
  }
});

/* Bootstrap session check */
(async function init() {
  try {
    const res = await api("/api/auth/me");
    state.student = res.data.student;
    if (res.data.requires_2fa) {
      showTwoFactorPrompt(null);
    } else if (res.data.authenticated) {
      enterAppShell();
    } else {
      enterAuthShell("login");
    }
  } catch {
    enterAuthShell("login");
  }
})();

import {
  MiniTerminalBuffer,
  advanceCastReplay,
  detectNonShellReplPrompt,
  detectSensitivePrompt,
  escapeHtml,
  extractActiveCommandPrefix,
  extractCommandFromPromptRow,
  getCommandSuggestions,
  isMaskedEchoChunk,
  isNormalShellPrompt,
  isSensitiveCommandLine,
  shouldReconnectTerminalOnKeydown,
  stripAnsiForEcho,
} from "./terminal.js";

const $ = (id) => document.getElementById(id);
const textEncoder = new TextEncoder();
const SUGGEST_MODES = ["popup", "ghost", "off"];

function loadSuggestMode() {
  try {
    const raw = localStorage.getItem("sshward_suggest_mode");
    return SUGGEST_MODES.includes(raw) ? raw : "popup";
  } catch (_) {
    return "popup";
  }
}

function saveSuggestMode(mode) {
  try {
    localStorage.setItem("sshward_suggest_mode", mode);
  } catch (_) {}
}

function loadSavedHistory() {
  try {
    const raw = JSON.parse(localStorage.getItem("sshward_cmd_history") || "[]");
    return Array.isArray(raw)
      ? raw.filter((x) => typeof x === "string" && x.trim().length >= 2 && !isSensitiveCommandLine(x)).slice(0, 200)
      : [];
  } catch (_) {
    return [];
  }
}

function saveCommandHistory(cmd) {
  const clean = String(cmd || "").trim();
  if (clean.length < 2 || isSensitiveCommandLine(clean)) return;
  state.cmdHistory = [clean, ...state.cmdHistory.filter((x) => x !== clean)].slice(0, 200);
  try {
    localStorage.setItem("sshward_cmd_history", JSON.stringify(state.cmdHistory));
  } catch (_) {}
}

const state = {
  token: localStorage.getItem("sshward_token") || "",
  themeMode: localStorage.getItem("sshward_theme") || "dark",
  themeAccent: localStorage.getItem("sshward_accent") || "cyan",
  currentUser: null,
  currentView: "workbench",
  sidebarHidden: false,
  assetRailCollapsed: false,
  autoCollapseOnInput: true,
  suggestMode: loadSuggestMode(),
  sftpOpen: false,

  assets: [],
  credentials: [],
  sessions: [],
  audits: [],
  auditEvents: [],
  users: [],
  rules: [],

  tagFilter: "ALL",
  assetSearch: "",
  openTabIds: [],
  activeTabAssetId: null,
  terminals: new Map(), // assetId -> { ws, status, sessionId, tuiMode, blockedCount, lastErrorShown, buffer, lineBuf, pendingRender }
  sftpState: new Map(), // assetId -> { cwd, entries }

  termFocused: false,
  imeComposing: false,
  suggestItems: [],
  suggestIndex: 0,
  suggestDismissed: false,
  suggestPopupOpen: false,
  suggestTimer: null,
  lastPtySize: { cols: 120, rows: 36 },

  cmdHistory: loadSavedHistory(),
  cmdkSelected: 0,

  auditSubtab: "player",
  auditSettings: { enabled: true, retention_days: 90 },
  activeRecordId: null,
  parsedCast: null,
  playerPlaying: false,
  playerSpeed: 1,
  playerTime: 0,
  playerRaw: false,

  editingHops: [],
  assetCredMode: "existing",
  editingGrantsUserId: null,
  tempGrants: {},
  deferredInstallPrompt: null,

  appVersion: "",
  updateInfo: null,
  updatePollTimer: null,
  updateRestartPollTimer: null,
  blockRefreshTimer: null,
  updateSawDisconnect: false,
  updateModalLocked: false,
};

const viewMeta = {
  workbench: ["终端工作台", "点击资产建立实时 WebSocket 终端，SFTP 自动绑定当前活动标签页"],
  sessions: ["在线会话", "1 秒级持续时长刷新，支持管理员带原因强制踢出活跃会话"],
  audits: ["审计录像", "Asciicast v2 倍速回放、Resize 同步及安全事件时间线"],
  assets: ["资产管理", "可视化 ProxyJump 跳板链编排、凭证绑定与 TOFU 指纹管理"],
  vault: ["凭证管理", "KEK/DEK 信封加密存储，支持类型切换与密钥轮换"],
  users: ["用户权限", "按资产勾选 SSH 登录与 SFTP 权限，禁用账号立即吊销 JWT"],
  rules: ["安全规则", "实时分词预检，支持保存后热更新生效"],
};

function applyTheme(mode, accent) {
  const validMode = mode === "light" ? "light" : "dark";
  const validAccent = ["cyan", "emerald", "violet", "amber", "rose"].includes(accent) ? accent : "cyan";
  state.themeMode = validMode;
  state.themeAccent = validAccent;
  document.documentElement.dataset.theme = validMode;
  document.documentElement.dataset.accent = validAccent;
  const metaTheme = $("meta-theme-color");
  if (metaTheme) {
    metaTheme.setAttribute("content", validMode === "light" ? "#f1f5f9" : "#090d16");
  }
  try {
    localStorage.setItem("sshward_theme", validMode);
    localStorage.setItem("sshward_accent", validAccent);
  } catch (_) {}
  document.querySelectorAll("[data-theme-mode]").forEach((btn) => {
    btn.classList.toggle("btn-toggle-active", btn.dataset.themeMode === validMode);
  });
  document.querySelectorAll("[data-theme-accent]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.themeAccent === validAccent);
  });
}

function showToast(msg, variant = "info") {
  const stack = $("toast-stack");
  const el = document.createElement("div");
  el.className = `toast ${variant}`;
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function forceLogout(reason) {
  state.token = "";
  state.currentUser = null;
  state.updateModalLocked = false;
  if (state.updatePollTimer) {
    clearInterval(state.updatePollTimer);
    state.updatePollTimer = null;
  }
  if (state.updateRestartPollTimer) {
    clearInterval(state.updateRestartPollTimer);
    state.updateRestartPollTimer = null;
  }
  if (state.blockRefreshTimer) {
    clearTimeout(state.blockRefreshTimer);
    state.blockRefreshTimer = null;
  }
  closeAllOverlays();
  localStorage.removeItem("sshward_token");
  for (const rt of state.terminals.values()) {
    rt.connectSeq = (rt.connectSeq || 0) + 1;
    if (rt.echoNoEchoTimer) {
      clearTimeout(rt.echoNoEchoTimer);
      rt.echoNoEchoTimer = null;
    }
    if (rt.ws) {
      rt.ws.onopen = null;
      rt.ws.onmessage = null;
      rt.ws.onerror = null;
      rt.ws.onclose = null;
      try { rt.ws.close(); } catch (_) {}
      rt.ws = null;
    }
  }
  clearSuggestionsUI();
  state.terminals.clear();
  state.openTabIds = [];
  state.activeTabAssetId = null;
  $("console-view").classList.add("hidden");
  $("login-view").classList.remove("hidden");
  if (reason) $("login-error").textContent = reason;
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.token) headers.set("Authorization", `Bearer ${state.token}`);
  if (options.body && typeof options.body === "string" && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401 && path !== "/api/v1/auth/login") {
    forceLogout("登录状态已过期，请重新登录");
    throw new Error("未认证或令牌已过期");
  }
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const raw = await resp.text();
      if (raw) {
        try {
          const parsed = JSON.parse(raw);
          msg = parsed.error || raw;
        } catch (_) {
          msg = raw;
        }
      }
    } catch (_) {}
    throw new Error(msg);
  }
  if (resp.status === 204) return null;
  const ct = resp.headers.get("content-type") || "";
  return ct.includes("application/json") ? resp.json() : resp.text();
}

function getAsset(id) {
  return state.assets.find((a) => a.id === id);
}

function getCred(id) {
  return state.credentials.find((c) => c.id === id);
}

function formatDurationSec(unixTs) {
  const sec = Math.max(0, Math.floor(Date.now() / 1000) - Number(unixTs || 0));
  const h = Math.floor(sec / 3600);
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  return h > 0 ? `${h}:${m}:${s}` : `${m}:${s}`;
}

function formatUnix(ts) {
  if (!ts) return "-";
  return new Date(Number(ts) * 1000).toLocaleString();
}

function formatBytes(n) {
  const v = Number(n || 0);
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(2)} MB`;
}

function stripAnsiForDisplay(raw) {
  return stripAnsiForEcho(raw);
}

function updateBadges() {
  $("badge-tabs").textContent = String(state.openTabIds.length);
  $("badge-sessions").textContent = String(state.sessions.length);
  $("badge-events").textContent = String(state.auditEvents.length);
  $("badge-assets").textContent = String(state.assets.length);
  $("badge-creds").textContent = String(state.credentials.length);
  $("events-count-inline").textContent = String(state.auditEvents.length);
}

/* Layout & Auto-Collapse */
function applyLayoutPanels() {
  const sidebar = $("sidebar");
  sidebar.classList.toggle("nav-hidden", state.sidebarHidden);

  const rail = $("wb-asset-rail");
  if (rail) rail.classList.toggle("collapsed", state.assetRailCollapsed);

  const topbarBtn = $("btn-topbar-sidebar");
  if (topbarBtn) {
    topbarBtn.textContent = state.sidebarHidden ? "☰ 展开导航" : "☰ 收起导航";
    topbarBtn.classList.toggle("btn-toggle-active", state.sidebarHidden);
  }

  const railBtn = $("btn-toggle-asset-rail");
  if (railBtn) railBtn.classList.toggle("btn-toggle-active", !state.assetRailCollapsed);

  const autoBtn = $("btn-auto-collapse");
  if (autoBtn) {
    autoBtn.textContent = state.autoCollapseOnInput ? "⚡ 自动收起: 开" : "⚡ 自动收起: 关";
    autoBtn.classList.toggle("btn-toggle-active", state.autoCollapseOnInput);
  }

  updateSuggestToolbarButton();

  const isMax = state.sidebarHidden && state.assetRailCollapsed;
  const maxBtn = $("btn-toggle-maximize");
  if (maxBtn) {
    maxBtn.textContent = isMax ? "⤢ 恢复侧栏" : "⛶ 最大化";
    maxBtn.classList.toggle("btn-toggle-active", isMax);
  }
}

function collapseForTerminalFocus() {
  if (!state.autoCollapseOnInput || state.currentView !== "workbench") return;
  if (!state.sidebarHidden || !state.assetRailCollapsed) {
    state.sidebarHidden = true;
    state.assetRailCollapsed = true;
    applyLayoutPanels();
  }
}

function toggleMaximizeTerminal() {
  const isMax = state.sidebarHidden && state.assetRailCollapsed;
  state.sidebarHidden = !isMax;
  state.assetRailCollapsed = !isMax;
  applyLayoutPanels();
}

async function switchView(view) {
  const navBtn = document.querySelector(`.nav-item[data-view="${view}"]`);
  if (navBtn && navBtn.disabled) {
    showToast("Operator 角色无权访问治理/审计页面", "warn");
    return;
  }
  state.currentView = view;
  if (view !== "workbench" && state.sidebarHidden) {
    state.sidebarHidden = false;
    applyLayoutPanels();
  }
  document.querySelectorAll(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.view === view);
  });
  document.querySelectorAll(".view-pane").forEach((el) => {
    el.classList.toggle("active", el.id === `view-${view}`);
  });
  const [title, sub] = viewMeta[view];
  $("topbar-title").textContent = title;
  $("topbar-subtitle").textContent = sub;

  try {
    await refreshCurrentView();
  } catch (err) {
    showToast(`加载数据失败: ${err.message}`, "danger");
  }
}

async function refreshCurrentView() {
  if (!state.currentUser) return;
  const isAdmin = state.currentUser.role === "admin";
  if (state.currentView === "workbench") {
    await loadAssets();
    if (isAdmin) await loadCredentials().catch(() => {});
    renderWorkbenchAll();
  } else if (state.currentView === "sessions") {
    await loadSessions();
  } else if (state.currentView === "audits") {
    await Promise.all([loadAudits(), isAdmin ? loadAuditEvents() : Promise.resolve()]);
  } else if (state.currentView === "assets") {
    await Promise.all([loadAssets(), isAdmin ? loadCredentials() : Promise.resolve()]);
  } else if (state.currentView === "vault") {
    await Promise.all([loadCredentials(), loadAssets()]);
  } else if (state.currentView === "users") {
    await Promise.all([loadUsers(), loadAssets()]);
  } else if (state.currentView === "rules") {
    await loadRules();
  }
}

/* Overlays */
function closeAllOverlays() {
  if (state.updateModalLocked) return;
  $("backdrop").classList.remove("open");
  document.querySelectorAll(".slide-drawer, .modal").forEach((el) => el.classList.remove("open"));
  if (state.updatePollTimer) {
    clearInterval(state.updatePollTimer);
    state.updatePollTimer = null;
  }
}

function hasOpenOverlay() {
  return Boolean(
    $("backdrop")?.classList.contains("open")
    || !$("term-context-menu")?.classList.contains("hidden")
    || !$("theme-popover")?.classList.contains("hidden"),
  );
}

function isOtherInteractiveControl(target) {
  if (!target || typeof target.closest !== "function") return false;
  const ime = $("term-ime-input");
  const out = $("term-output");
  if (target === ime || target === out || (out && out.contains(target))) {
    return false;
  }
  return Boolean(target.closest("input, textarea, select, button, a, [contenteditable='true']"));
}

function openDrawer(id) {
  closeAllOverlays();
  $("backdrop").classList.add("open");
  $(id).classList.add("open");
}

function openModal(id) {
  closeAllOverlays();
  $("backdrop").classList.add("open");
  $(id).classList.add("open");
}

function openConfirmModal({ title, bodyHtml, confirmLabel = "确认", confirmClass = "btn-primary", showCancel = true, onConfirm = () => {} }) {
  $("confirm-title").textContent = title;
  $("confirm-body").innerHTML = bodyHtml;
  $("confirm-footer").innerHTML = `${showCancel ? `<button type="button" class="btn" id="confirm-cancel-btn">取消</button>` : ""}
    <button type="button" class="btn ${confirmClass}" id="confirm-ok-btn">${escapeHtml(confirmLabel)}</button>`;
  const cancelBtn = $("confirm-cancel-btn");
  if (cancelBtn) cancelBtn.onclick = closeAllOverlays;
  $("confirm-ok-btn").onclick = async () => {
    try {
      await onConfirm();
      closeAllOverlays();
    } catch (err) {
      showToast(err.message, "danger");
    }
  };
  openModal("modal-confirm");
}

/* Data Loaders */
async function loadAssets() {
  state.assets = await api("/api/v1/assets");
  renderWorkbenchRail();
  renderAssetsTable();
  updateBadges();
}

async function loadCredentials() {
  state.credentials = await api("/api/v1/credentials");
  renderVaultTable();
  renderAssetsTable();
  updateBadges();
}

async function loadSessions() {
  const [sessions, audits] = await Promise.all([
    api("/api/v1/sessions/active"),
    api("/api/v1/audits?limit=100").catch(() => []),
  ]);
  state.sessions = sessions;
  const totalBlocked = audits.reduce((acc, a) => acc + Number(a.blocked_count || 0), 0);
  $("kpi-blocked-total").textContent = String(totalBlocked);
  renderSessions();
  updateBadges();
}

async function loadAuditSettings() {
  try {
    state.auditSettings = await api("/api/v1/audits/settings");
  } catch (_) {}
  renderAuditSettings();
  renderAuditRecordList();
}

async function loadAudits() {
  const [audits, settings] = await Promise.all([
    api("/api/v1/audits?limit=50"),
    api("/api/v1/audits/settings").catch(() => null),
  ]);
  state.audits = audits;
  if (settings) state.auditSettings = settings;
  renderAuditSettings();
  renderAuditRecordList();
  updateBadges();
}

async function loadAuditEvents() {
  state.auditEvents = await api("/api/v1/audits/events?limit=100");
  renderAuditEvents();
  updateBadges();
}

async function loadUsers() {
  state.users = await api("/api/v1/users");
  renderUsersTable();
}

async function loadRules() {
  state.rules = await api("/api/v1/security/rules");
  renderRulesTable();
  renderSandboxResult();
}

/* Workbench & WebSocket Terminal */
function renderWorkbenchRail() {
  const allTags = new Set(["ALL"]);
  state.assets.forEach((a) => (a.tags || []).forEach((t) => allTags.add(t)));
  const tagHost = $("wb-tag-filters");
  tagHost.innerHTML = Array.from(allTags).map((tag) =>
    `<button class="tag-chip ${state.tagFilter === tag ? "active" : ""}" data-tag="${escapeHtml(tag)}">${escapeHtml(tag === "ALL" ? "全部" : tag)}</button>`
  ).join("");
  tagHost.querySelectorAll(".tag-chip").forEach((btn) => {
    btn.onclick = () => {
      state.tagFilter = btn.dataset.tag;
      renderWorkbenchRail();
    };
  });

  const q = state.assetSearch.trim().toLowerCase();
  const filtered = state.assets.filter((a) => {
    const matchTag = state.tagFilter === "ALL" || (a.tags || []).includes(state.tagFilter);
    const matchQuery = !q
      || a.name.toLowerCase().includes(q)
      || a.host.toLowerCase().includes(q)
      || (a.tags || []).some((t) => t.toLowerCase().includes(q));
    return matchTag && matchQuery;
  });

  $("wb-asset-list").innerHTML = filtered.map((a) => {
    const active = a.id === state.activeTabAssetId;
    const rt = state.terminals.get(a.id);
    const hops = (a.proxy_chain || []).length;
    return `
      <div class="asset-item ${active ? "active-tab" : ""}" data-open-asset="${escapeHtml(a.id)}">
        <div class="asset-item-top">
          <span>${escapeHtml(a.name)}</span>
          <span class="pill ${a.host_fingerprint ? "pill-green" : "pill-amber"}" style="font-size:10.5px;">
            ${a.host_fingerprint ? "TOFU" : "待验证"}
          </span>
        </div>
        <div class="asset-host mono">${escapeHtml(a.host)}:${escapeHtml(a.port)}</div>
        <div class="asset-meta">
          ${hops ? `<span class="pill pill-accent" style="font-size:10.5px;">${hops} 跳 ProxyJump</span>` : `<span class="pill" style="font-size:10.5px;">直连</span>`}
          ${rt?.status === "open" ? `<span class="pill pill-green" style="font-size:10.5px;">● 在线</span>` : ""}
        </div>
      </div>`;
  }).join("") || `<div style="padding:16px; color:var(--text-muted); text-align:center;">暂无可用资产</div>`;

  $("wb-asset-list").querySelectorAll("[data-open-asset]").forEach((el) => {
    el.onclick = () => openAssetTerminal(el.dataset.openAsset);
  });
}

async function openAssetTerminal(assetId) {
  if (!state.openTabIds.includes(assetId)) {
    state.openTabIds.push(assetId);
  }
  state.activeTabAssetId = assetId;
  await switchView("workbench");

  let rt = state.terminals.get(assetId);
  if (!rt) {
    rt = {
      assetId,
      ws: null,
      connectSeq: 0,
      hasConnectedBefore: false,
      status: "connecting",
      sessionId: "",
      tuiMode: false,
      blockedCount: 0,
      lastErrorShown: false,
      buffer: new MiniTerminalBuffer(state.lastPtySize.cols, state.lastPtySize.rows),
      lineBuf: "",
      lineSyncBroken: false,
      lineEchoConfirmed: false,
      lineContainsSecret: false,
      sensitiveMode: false,
      sensitiveReason: "",
      replMode: false,
      echoQueue: [],
      echoNoEchoTimer: null,
      pendingRender: false,
      renderScheduled: false,
      forceScrollBottom: true,
    };
    state.terminals.set(assetId, rt);
  }
  if (!rt.ws || rt.ws.readyState === WebSocket.CLOSED || rt.ws.readyState === WebSocket.CLOSING) {
    await connectTerminalWs(assetId, { preserveHistory: rt.hasConnectedBefore });
  } else {
    renderWorkbenchAll();
  }
  focusTerminalIme();
}

function reconnectActiveTerminal({ force = false } = {}) {
  const assetId = state.activeTabAssetId;
  const rt = assetId ? state.terminals.get(assetId) : null;
  if (!assetId || !rt) return false;
  if (!force && rt.status === "connecting") return false;
  connectTerminalWs(assetId, { preserveHistory: true, force });
  focusTerminalIme();
  return true;
}

async function connectTerminalWs(assetId, { preserveHistory = false, force = false } = {}) {
  const asset = getAsset(assetId);
  const rt = state.terminals.get(assetId);
  if (!asset || !rt) return false;
  if (!force && rt.status === "connecting") return false;

  rt.connectSeq = (rt.connectSeq || 0) + 1;
  const seq = rt.connectSeq;

  if (rt.ws) {
    rt.ws.onopen = null;
    rt.ws.onmessage = null;
    rt.ws.onerror = null;
    rt.ws.onclose = null;
    try { rt.ws.close(); } catch (_) {}
    rt.ws = null;
  }
  rt.status = "connecting";
  rt.tuiMode = false;
  rt.lastErrorShown = false;
  rt.replMode = false;
  rt.forceScrollBottom = true;
  resetInputLineState(rt, { clearSensitive: true });
  if (preserveHistory) {
    rt.buffer.prepareForReconnect();
  } else {
    rt.buffer.clear();
  }
  rt.buffer.writeSystemLine(
    preserveHistory
      ? `[SSHWard] 正在重新连接 ${asset.name} (${asset.host}:${asset.port})，签发一次性 WebSocket Ticket...`
      : `[SSHWard] 正在为 ${asset.name} (${asset.host}:${asset.port}) 签发一次性 WebSocket Ticket...`,
    "sys",
  );
  renderWorkbenchAll();

  try {
    const ticketResp = await api("/api/v1/sessions/ticket", {
      method: "POST",
      body: JSON.stringify({ asset_id: assetId }),
    });
    if (state.terminals.get(assetId) !== rt || rt.connectSeq !== seq) {
      return false;
    }
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const url = `${proto}://${location.host}/ws/terminal/${encodeURIComponent(assetId)}?ticket=${encodeURIComponent(ticketResp.ticket)}`;
    const socket = new WebSocket(url);
    socket.binaryType = "arraybuffer";
    rt.ws = socket;

    const decoder = new TextDecoder("utf-8", { fatal: false });
    socket.onopen = () => {
      if (state.terminals.get(assetId) !== rt || rt.ws !== socket || rt.connectSeq !== seq) return;
      rt.hasConnectedBefore = true;
      rt.status = "open";
      syncTerminalGridSize(true);
      renderWorkbenchAll();
      focusTerminalIme();
    };

    socket.onmessage = (ev) => {
      if (state.terminals.get(assetId) !== rt || rt.ws !== socket || rt.connectSeq !== seq) return;
      if (typeof ev.data === "string") {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "connected") {
            rt.sessionId = msg.session_id || "";
            rt.buffer.writeSystemLine(`[SSHWard] SSH 会话已就绪 (session_id=${rt.sessionId})`, "sys");
            loadAssets().catch(() => {});
          } else if (msg.type === "kicked") {
            rt.lastErrorShown = true;
            rt.buffer.writeSystemLine(`[SSHWARD KICKED] ${msg.reason || "Terminated by admin"}`, "err");
            showToast(`${asset.name} 会话已被管理员中断`, "danger");
          } else if (msg.type === "timeout") {
            rt.lastErrorShown = true;
            rt.buffer.writeSystemLine(`[SSHWARD TIMEOUT] ${msg.reason || "Session idle timeout"}`, "warn");
          } else if (msg.type === "error") {
            rt.lastErrorShown = true;
            rt.buffer.writeSystemLine(`[SSHWARD ERROR] ${msg.message || "Unknown error"}`, "err");
            showToast(msg.message || "SSH 连接错误", "danger");
          }
        } catch (_) {
          rt.buffer.writeSystemLine(`[CTRL] ${ev.data}`, "sys");
        }
      } else {
        const chunk = decoder.decode(ev.data, { stream: true });
        const blockedHits = countBlockedMarkers(chunk);
        if (blockedHits > 0) {
          rt.blockedCount += blockedHits;
          resetInputLineState(rt, { clearSensitive: true });
          showToast(
            blockedHits > 1
              ? `${asset.name} 触发 ${blockedHits} 次实时高危命令阻断`
              : `${asset.name} 触发实时高危命令阻断`,
            "danger",
          );
          if (state.currentUser?.role === "admin") {
            clearTimeout(state.blockRefreshTimer);
            state.blockRefreshTimer = setTimeout(() => {
              state.blockRefreshTimer = null;
              if (state.token && state.currentUser?.role === "admin") {
                Promise.all([loadSessions(), loadAuditEvents()]).catch(() => {});
              }
            }, 250);
          }
        }
        const wasTui = rt.tuiMode;
        rt.buffer.feed(chunk);
        rt.tuiMode = rt.buffer.altScreen;
        if (rt.tuiMode) {
          if (state.activeTabAssetId === assetId) clearSuggestionsUI();
        } else {
          if (wasTui) {
            resetInputLineState(rt, { clearSensitive: false });
          }
          observeRemoteOutputForInput(rt, chunk);
        }
      }
      if (state.activeTabAssetId === assetId) {
        scheduleTerminalRender(rt);
      }
    };

    socket.onerror = () => {
      if (state.terminals.get(assetId) !== rt || rt.ws !== socket || rt.connectSeq !== seq) return;
      rt.lastErrorShown = true;
      rt.buffer.writeSystemLine("[SSHWARD ERROR] WebSocket 通道异常，请检查网络、凭证认证方式或服务端日志。", "err");
      if (state.activeTabAssetId === assetId) scheduleTerminalRender(rt);
    };

    socket.onclose = (ev) => {
      if (state.terminals.get(assetId) !== rt || rt.ws !== socket || rt.connectSeq !== seq) return;
      rt.ws = null;
      rt.status = "closed";
      rt.tuiMode = false;
      rt.forceScrollBottom = true;
      resetInputLineState(rt, { clearSensitive: true });
      const reasonSuffix = ev && (ev.code !== 1000 || ev.reason)
        ? ` (code=${ev.code}${ev.reason ? `, reason=${ev.reason}` : ""})`
        : "";
      rt.buffer.writeSystemLine(`[SSHWard] 终端 WebSocket 连接已关闭${reasonSuffix}。按 Enter 键可直接重新连接。`, "warn");
      if (ev && ev.code === 1006 && !rt.lastErrorShown) {
        rt.buffer.writeSystemLine(
          "[提示] 若服务器拒绝认证，请确认凭证认证方式（Private Key / Password）与目标主机配置匹配。",
          "warn",
        );
      }
      renderWorkbenchAll();
      const activeEl = document.activeElement;
      if (
        state.currentView === "workbench"
        && state.activeTabAssetId === assetId
        && !hasOpenOverlay()
        && (
          activeEl === document.body
          || activeEl === $("term-output")
          || activeEl === $("term-ime-input")
          || activeEl === $("btn-term-disconnect")
        )
      ) {
        focusTerminalIme();
      }
    };
    return true;
  } catch (err) {
    if (state.terminals.get(assetId) !== rt || rt.connectSeq !== seq) {
      return false;
    }
    rt.ws = null;
    rt.status = "error";
    rt.forceScrollBottom = true;
    rt.buffer.writeSystemLine(`[SSHWard] 建连失败: ${err.message}（按 Enter 键可重试连接）`, "err");
    showToast(`建连失败: ${err.message}`, "danger");
    renderWorkbenchAll();
    return false;
  }
}

function closeTerminalTab(assetId) {
  const rt = state.terminals.get(assetId);
  if (rt) {
    rt.connectSeq = (rt.connectSeq || 0) + 1;
  }
  if (rt?.echoNoEchoTimer) {
    clearTimeout(rt.echoNoEchoTimer);
    rt.echoNoEchoTimer = null;
  }
  if (rt?.ws) {
    rt.ws.onopen = null;
    rt.ws.onmessage = null;
    rt.ws.onerror = null;
    rt.ws.onclose = null;
    try { rt.ws.close(); } catch (_) {}
    rt.ws = null;
  }
  state.terminals.delete(assetId);
  state.openTabIds = state.openTabIds.filter((id) => id !== assetId);
  if (state.activeTabAssetId === assetId) {
    state.activeTabAssetId = state.openTabIds[0] || null;
  }
  clearSuggestionsUI();
  renderWorkbenchAll();
}

function getTerminalSelectedText() {
  const sel = window.getSelection();
  if (!sel || sel.rangeCount === 0 || sel.isCollapsed) return "";
  const out = $("term-output");
  if (!out) return "";
  if (!out.contains(sel.anchorNode) && !out.contains(sel.focusNode)) return "";
  return sel.toString();
}

async function copyTextToClipboard(text) {
  if (!text) {
    showToast("当前没有可复制的内容", "warn");
    return false;
  }
  let ok = false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch (_) {}
  }
  if (!ok) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    ta.remove();
  }
  if (ok) {
    showToast(`已复制 ${text.length} 个字符到剪贴板`, "success");
  } else {
    showToast("浏览器拒绝写入剪贴板，请使用 Ctrl+C / ⌘C 手动复制", "warn");
  }
  return ok;
}

async function readClipboardText() {
  if (navigator.clipboard?.readText) {
    try {
      return await navigator.clipboard.readText();
    } catch (_) {
      return null;
    }
  }
  return null;
}

function updatePasteModalMeta() {
  const txt = $("paste-modal-text").value;
  const lines = txt ? txt.split(/\r\n|\r|\n/).length : 0;
  $("paste-modal-meta").textContent = `${lines} 行 · ${txt.length} 字符`;
}

function openPasteModal(initialText = "") {
  $("paste-modal-text").value = initialText;
  $("paste-append-enter").checked = !/[\r\n]$/.test(initialText) && initialText.includes("\n");
  updatePasteModalMeta();
  openModal("modal-paste");
  setTimeout(() => {
    const ta = $("paste-modal-text");
    ta.focus();
    ta.setSelectionRange(ta.value.length, ta.value.length);
  }, 40);
}

function focusTerminalIme() {
  if (state.currentView !== "workbench" || !state.activeTabAssetId) return;
  const ime = $("term-ime-input");
  if (!ime) return;
  ime.focus({ preventScroll: true });
  state.termFocused = true;
  collapseForTerminalFocus();
  scheduleTerminalRender(state.terminals.get(state.activeTabAssetId));
}

function measureTerminalGrid() {
  const out = $("term-output");
  if (!out || out.clientWidth < 100 || out.clientHeight < 60) {
    return state.lastPtySize;
  }
  const probe = document.createElement("span");
  probe.textContent = "MMMMMMMMMM";
  probe.style.cssText = "position:absolute;visibility:hidden;white-space:pre;font-family:var(--font-mono);font-size:13px;line-height:1.5;";
  out.appendChild(probe);
  const charW = probe.getBoundingClientRect().width / 10 || 7.8;
  const lineH = probe.getBoundingClientRect().height || 19.5;
  probe.remove();

  const cols = Math.max(40, Math.min(240, Math.floor((out.clientWidth - 36) / charW)));
  const rows = Math.max(12, Math.min(100, Math.floor((out.clientHeight - 30) / lineH)));
  return { cols, rows };
}

function syncTerminalGridSize(forceSend = false) {
  const size = measureTerminalGrid();
  const changed = size.cols !== state.lastPtySize.cols || size.rows !== state.lastPtySize.rows;
  state.lastPtySize = size;
  const rt = state.terminals.get(state.activeTabAssetId);
  if (!rt) return;
  const bufChanged = rt.buffer.resize(size.cols, size.rows);
  if ((changed || bufChanged || forceSend) && rt.ws?.readyState === WebSocket.OPEN) {
    try {
      rt.ws.send(JSON.stringify({ type: "resize", cols: size.cols, rows: size.rows }));
    } catch (_) {}
  }
  if (bufChanged) renderTerminalLiveOnly();
}

function sendRawToActiveTerminal(text) {
  const rt = state.terminals.get(state.activeTabAssetId);
  if (!rt?.ws || rt.ws.readyState !== WebSocket.OPEN) {
    showToast("当前终端未连接，请按 Enter 键或点击「重连」恢复连接", "warn");
    return false;
  }
  rt.ws.send(textEncoder.encode(text));
  return true;
}

function updateSuggestToolbarButton() {
  const btn = $("btn-toggle-suggest");
  if (!btn) return;
  const rt = state.terminals.get(state.activeTabAssetId);
  if (rt?.sensitiveMode) {
    btn.textContent = "🔒 密码保护";
    btn.classList.remove("btn-toggle-active");
    btn.classList.add("btn-sensitive-lock");
    btn.title = "检测到密码/口令/验证码输入，已自动禁止命令联想与历史记录";
    return;
  }
  btn.classList.remove("btn-sensitive-lock");
  if (state.suggestMode === "popup") {
    btn.textContent = "✨ 联想: 浮窗";
    btn.classList.add("btn-toggle-active");
    btn.title = "行内幽灵提示 + 停顿浮窗（点击切换模式，Ctrl+Space 手动唤起）";
  } else if (state.suggestMode === "ghost") {
    btn.textContent = "✨ 联想: 行内";
    btn.classList.add("btn-toggle-active");
    btn.title = "仅行内幽灵提示（点击切换模式，Ctrl+Space 展开列表）";
  } else {
    btn.textContent = "✨ 联想: 关";
    btn.classList.remove("btn-toggle-active");
    btn.title = "已关闭命令联想（点击切换模式）";
  }
}

function clearSuggestionsUI() {
  if (state.suggestTimer) {
    clearTimeout(state.suggestTimer);
    state.suggestTimer = null;
  }
  state.suggestItems = [];
  state.suggestIndex = 0;
  state.suggestPopupOpen = false;
  renderSuggestPopup();
}

function resetInputLineState(rt, { clearSensitive = true } = {}) {
  if (!rt) return;
  rt.lineBuf = "";
  rt.lineSyncBroken = false;
  rt.lineEchoConfirmed = false;
  rt.lineContainsSecret = false;
  rt.echoQueue = [];
  if (rt.echoNoEchoTimer) {
    clearTimeout(rt.echoNoEchoTimer);
    rt.echoNoEchoTimer = null;
  }
  if (clearSensitive) {
    rt.sensitiveMode = false;
    rt.sensitiveReason = "";
  }
  if (state.terminals.get(state.activeTabAssetId) === rt) {
    state.suggestDismissed = false;
    clearSuggestionsUI();
    updateSuggestToolbarButton();
  }
}

function enterSensitiveMode(rt, reason = "prompt") {
  if (!rt) return;
  const changed = !rt.sensitiveMode || rt.sensitiveReason !== reason;
  rt.sensitiveMode = true;
  if (!rt.sensitiveReason || reason === "prompt" || reason === "masked-echo") {
    rt.sensitiveReason = reason;
  }
  rt.lineBuf = "";
  rt.lineEchoConfirmed = false;
  rt.lineContainsSecret = true;
  if (reason !== "no-echo") {
    rt.echoQueue = [];
  }
  if (rt.echoNoEchoTimer) {
    clearTimeout(rt.echoNoEchoTimer);
    rt.echoNoEchoTimer = null;
  }
  if (state.terminals.get(state.activeTabAssetId) === rt) {
    clearSuggestionsUI();
    if (changed) {
      updateSuggestToolbarButton();
      scheduleTerminalRender(rt);
    }
  }
}

function recordPrintableInput(rt, text) {
  if (!rt || !text || rt.tuiMode) return;
  if (!rt.sensitiveMode && detectSensitivePrompt(rt.buffer.getRecentPromptContext()).sensitive) {
    enterSensitiveMode(rt, "prompt");
    return;
  }
  if (rt.sensitiveMode) {
    // 密码/口令/OTP 输入期间绝不记录行缓冲，不触发任何联想
    return;
  }

  for (const ch of text) {
    if (ch === "\r" || ch === "\n") {
      if (!rt.sensitiveMode && !rt.lineContainsSecret && !rt.replMode) {
        const cmdToSave = (!rt.lineSyncBroken && rt.lineEchoConfirmed)
          ? rt.lineBuf
          : extractCommandFromPromptRow(rt.buffer.getCursorRowText(), rt.buffer.getCursorRowText());
        if (cmdToSave && !isSensitiveCommandLine(cmdToSave)) {
          saveCommandHistory(cmdToSave);
        }
      }
      resetInputLineState(rt, { clearSensitive: true });
      continue;
    }

    rt.lineBuf += ch;
    if (isSensitiveCommandLine(rt.lineBuf)) {
      rt.lineContainsSecret = true;
    }

    if (!rt.lineSyncBroken && !rt.lineContainsSecret) {
      rt.echoQueue.push({ ch, sentAt: Date.now() });
      if (rt.echoQueue.length > 64) {
        rt.echoQueue.splice(0, rt.echoQueue.length - 64);
      }
      if (rt.echoNoEchoTimer) clearTimeout(rt.echoNoEchoTimer);
      rt.echoNoEchoTimer = setTimeout(() => {
        rt.echoNoEchoTimer = null;
        if (!rt.tuiMode && !rt.sensitiveMode && rt.echoQueue.length >= 2 && !rt.lineEchoConfirmed) {
          enterSensitiveMode(rt, "no-echo");
        }
      }, 800);
    }
  }

  if (state.terminals.get(state.activeTabAssetId) === rt) {
    if (rt.lineContainsSecret) {
      clearSuggestionsUI();
    } else {
      scheduleSuggestionsUpdate(rt);
    }
  }
}

function observeRemoteOutputForInput(rt, chunk) {
  if (!rt || rt.tuiMode) return;
  const visible = stripAnsiForEcho(chunk);
  const hasNewline = visible.includes("\n");
  const promptCtx = rt.buffer.getRecentPromptContext();
  const sens = detectSensitivePrompt(promptCtx);

  if (detectNonShellReplPrompt(promptCtx.cursorPrefixText)) {
    rt.replMode = true;
  } else if (hasNewline || isNormalShellPrompt(promptCtx.cursorPrefixText)) {
    rt.replMode = false;
  }

  if (sens.sensitive && !(rt.lineEchoConfirmed && rt.lineBuf.length > 0 && !hasNewline)) {
    enterSensitiveMode(rt, "prompt");
    return;
  }

  if (rt.sensitiveMode) {
    if (rt.sensitiveReason === "prompt") {
      // Prompt 锁定态仅在换行或切回正常 Shell 提示符时解除；同行的明文回显（如 MFA/OTP）绝不解除锁定
      if ((hasNewline || isNormalShellPrompt(promptCtx.cursorPrefixText)) && rt.echoQueue.length === 0) {
        rt.sensitiveMode = false;
        rt.sensitiveReason = "";
        rt.lineContainsSecret = false;
        if (state.terminals.get(state.activeTabAssetId) === rt) {
          updateSuggestToolbarButton();
        }
      }
      return;
    }
    if (rt.sensitiveReason === "masked-echo") {
      if (hasNewline || isNormalShellPrompt(promptCtx.cursorPrefixText)) {
        rt.sensitiveMode = false;
        rt.sensitiveReason = "";
        rt.lineContainsSecret = false;
        if (state.terminals.get(state.activeTabAssetId) === rt) {
          updateSuggestToolbarButton();
        }
      }
      return;
    }
  }

  const wasEchoConfirmed = rt.lineEchoConfirmed;
  let resyncedFromBuffer = false;
  const echoChars = visible.replace(/[\x00-\x1f\x7f]/g, "");
  const bufferCmd = extractCommandFromPromptRow(promptCtx.cursorPrefixRaw, promptCtx.cursorRowText);
  const bufferMatchesLine = rt.lineBuf.length > 0
    && bufferCmd !== null
    && bufferCmd.length > 0
    && bufferCmd.endsWith(rt.lineBuf);
  if (rt.echoQueue.length > 0 && (echoChars.length > 0 || bufferMatchesLine)) {
    if (isMaskedEchoChunk(echoChars, rt.echoQueue.map((q) => q.ch))) {
      enterSensitiveMode(rt, "masked-echo");
      return;
    }

    let matchedAny = false;
    for (const ech of echoChars) {
      const idx = rt.echoQueue.findIndex((item) => item.ch === ech);
      if (idx !== -1) {
        rt.echoQueue.splice(0, idx + 1);
        matchedAny = true;
      }
    }
    if (!matchedAny && bufferMatchesLine) {
      rt.echoQueue = [];
      matchedAny = true;
    }
    if (matchedAny) {
      if (rt.sensitiveMode && rt.sensitiveReason === "no-echo") {
        rt.sensitiveMode = false;
        rt.sensitiveReason = "";
        if (bufferCmd !== null) {
          rt.lineBuf = bufferCmd;
          resyncedFromBuffer = true;
        }
        rt.lineContainsSecret = isSensitiveCommandLine(rt.lineBuf);
        if (state.terminals.get(state.activeTabAssetId) === rt) {
          updateSuggestToolbarButton();
        }
      }
      rt.lineEchoConfirmed = true;
      if (rt.echoQueue.length === 0 && rt.echoNoEchoTimer) {
        clearTimeout(rt.echoNoEchoTimer);
        rt.echoNoEchoTimer = null;
      }
    }
  } else if (
    rt.sensitiveMode
    && rt.sensitiveReason === "no-echo"
    && (hasNewline || isNormalShellPrompt(promptCtx.cursorPrefixText))
  ) {
    rt.sensitiveMode = false;
    rt.sensitiveReason = "";
    rt.lineContainsSecret = false;
    if (state.terminals.get(state.activeTabAssetId) === rt) {
      updateSuggestToolbarButton();
    }
  }

  if (!rt.sensitiveMode && !rt.replMode && !rt.tuiMode && rt.lineSyncBroken) {
    if (bufferCmd !== null) {
      rt.lineBuf = bufferCmd;
      rt.lineSyncBroken = false;
      rt.lineContainsSecret = isSensitiveCommandLine(bufferCmd);
      rt.lineEchoConfirmed = bufferCmd.length > 0;
      rt.echoQueue = [];
      resyncedFromBuffer = true;
    }
  }

  if (state.terminals.get(state.activeTabAssetId) === rt && ((!wasEchoConfirmed && rt.lineEchoConfirmed) || resyncedFromBuffer)) {
    if (rt.lineContainsSecret) {
      clearSuggestionsUI();
    } else {
      scheduleSuggestionsUpdate(rt);
    }
  }
}

function positionImeInput() {
  const ime = $("term-ime-input");
  const stage = $("term-stage");
  const cursor = $("term-output")?.querySelector(".term-cursor");
  if (!ime || !stage) return;
  if (!cursor) {
    ime.style.left = "16px";
    ime.style.top = "14px";
    return;
  }
  const stageRect = stage.getBoundingClientRect();
  const curRect = cursor.getBoundingClientRect();
  if (stageRect.width < 20 || stageRect.height < 20) return;
  const left = Math.max(0, Math.min(stageRect.width - 12, curRect.left - stageRect.left));
  const top = Math.max(0, Math.min(stageRect.height - 22, curRect.top - stageRect.top));
  ime.style.left = `${Math.round(left)}px`;
  ime.style.top = `${Math.round(top)}px`;
}

function positionSuggestPopup() {
  const popup = $("term-suggest-popup");
  const stage = $("term-stage");
  if (!popup || popup.classList.contains("hidden") || !stage) return;

  const stageRect = stage.getBoundingClientRect();
  const cursor = $("term-output")?.querySelector(".term-cursor");
  if (!cursor || stageRect.width < 40 || stageRect.height < 40) {
    popup.style.left = "16px";
    popup.style.bottom = "14px";
    popup.style.top = "auto";
    return;
  }

  const curRect = cursor.getBoundingClientRect();
  const popupRect = popup.getBoundingClientRect();
  const ph = popupRect.height || 180;
  const pw = popupRect.width || Math.min(520, stageRect.width - 24);
  const relTop = curRect.top - stageRect.top;
  const relBottom = curRect.bottom - stageRect.top;
  const relLeft = curRect.left - stageRect.left;

  const spaceBelow = stageRect.height - relBottom - 10;
  const spaceAbove = relTop - 10;
  const rawTop = (spaceBelow >= ph || spaceBelow >= spaceAbove)
    ? relBottom + 6
    : relTop - ph - 6;
  const top = Math.max(8, Math.min(Math.max(8, stageRect.height - ph - 8), rawTop));
  const left = Math.max(10, Math.min(stageRect.width - pw - 10, relLeft));

  popup.style.top = `${Math.round(top)}px`;
  popup.style.left = `${Math.round(left)}px`;
  popup.style.bottom = "auto";
}

function renderSuggestPopup() {
  const popup = $("term-suggest-popup");
  if (!popup) return;
  const rt = state.terminals.get(state.activeTabAssetId);
  const showPopup = state.suggestMode !== "off"
    && state.suggestPopupOpen
    && rt
    && !rt.tuiMode
    && !rt.sensitiveMode
    && !rt.lineContainsSecret
    && rt.status === "open"
    && !state.suggestDismissed
    && state.suggestItems.length > 0;

  if (!showPopup) {
    popup.classList.add("hidden");
    popup.innerHTML = "";
    return;
  }
  if (state.suggestIndex >= state.suggestItems.length) state.suggestIndex = 0;

  const listHtml = state.suggestItems.map((item, idx) => `
    <button type="button" class="term-suggest-item ${idx === state.suggestIndex ? "active" : ""}" data-suggest-idx="${idx}">
      <div style="min-width:0; display:flex; flex-direction:column;">
        <span class="mono" style="font-size:12.5px; color:var(--text-primary);">${escapeHtml(item.cmd)}</span>
        <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(item.desc)}</span>
      </div>
      <span class="pill ${item.source === "历史" ? "pill-accent" : ""}" style="font-size:10.5px;">${escapeHtml(item.source)}</span>
    </button>`).join("");

  popup.innerHTML = `
    <div class="term-suggest-list">${listHtml}</div>
    <div class="term-suggest-footer">
      <span>→ / Alt+Enter 采纳 · Alt+↑↓ 切换 · Ctrl+Space 唤起 · Esc 本行静默 · Tab 归还远端</span>
      <span>${state.suggestIndex + 1} / ${state.suggestItems.length}</span>
    </div>`;
  popup.classList.remove("hidden");
  positionSuggestPopup();

  popup.querySelectorAll("[data-suggest-idx]").forEach((btn) => {
    btn.onmousedown = (e) => e.preventDefault();
    btn.onclick = () => {
      const idx = Number(btn.dataset.suggestIdx);
      const picked = state.suggestItems[idx];
      if (picked) acceptSuggestion(picked);
    };
  });
}

function scheduleSuggestionsUpdate(rt, { immediate = false, manual = false } = {}) {
  if (state.suggestTimer) {
    clearTimeout(state.suggestTimer);
    state.suggestTimer = null;
  }

  if (
    state.suggestMode === "off"
    || !rt
    || state.terminals.get(state.activeTabAssetId) !== rt
    || rt.status !== "open"
    || rt.tuiMode
    || rt.sensitiveMode
    || rt.lineContainsSecret
  ) {
    clearSuggestionsUI();
    scheduleTerminalRender(rt);
    return;
  }

  if (manual) {
    if (rt.lineSyncBroken) {
      clearSuggestionsUI();
      scheduleTerminalRender(rt);
      return;
    }
    state.suggestDismissed = false;
    const items = getCommandSuggestions(rt.lineBuf, state.cmdHistory, 6, {
      minLength: 1,
      allowSubstring: true,
      includeCatalog: !rt.replMode,
    });
    state.suggestItems = items;
    state.suggestIndex = 0;
    state.suggestPopupOpen = items.length > 0;
    renderSuggestPopup();
    scheduleTerminalRender(rt);
    return;
  }

  if (rt.lineSyncBroken || rt.replMode || state.suggestDismissed || !rt.lineEchoConfirmed) {
    clearSuggestionsUI();
    scheduleTerminalRender(rt);
    return;
  }

  const prefixItems = getCommandSuggestions(rt.lineBuf, state.cmdHistory, 6, {
    minLength: 2,
    allowSubstring: false,
    includeCatalog: true,
  });
  let popupItems = [];
  if (
    state.suggestMode === "popup"
    && prefixItems.length === 0
    && extractActiveCommandPrefix(rt.lineBuf).trim().length >= 3
  ) {
    popupItems = getCommandSuggestions(rt.lineBuf, state.cmdHistory, 6, {
      minLength: 3,
      allowSubstring: true,
      includeCatalog: true,
    });
  }
  const items = prefixItems.length > 0 ? prefixItems : popupItems;
  state.suggestItems = items;
  state.suggestIndex = 0;
  scheduleTerminalRender(rt);

  if (state.suggestMode !== "popup") {
    if (state.suggestPopupOpen) {
      state.suggestPopupOpen = false;
      renderSuggestPopup();
    }
    return;
  }

  if (items.length === 0) {
    if (state.suggestPopupOpen) {
      state.suggestPopupOpen = false;
      renderSuggestPopup();
    }
    return;
  }

  if (state.suggestPopupOpen || immediate) {
    state.suggestPopupOpen = true;
    renderSuggestPopup();
    return;
  }

  state.suggestTimer = setTimeout(() => {
    state.suggestTimer = null;
    if (
      state.terminals.get(state.activeTabAssetId) !== rt
      || state.suggestMode !== "popup"
      || rt.tuiMode
      || rt.sensitiveMode
      || rt.lineContainsSecret
      || rt.lineSyncBroken
      || rt.replMode
      || state.suggestDismissed
      || !rt.lineEchoConfirmed
      || state.suggestItems.length === 0
    ) {
      return;
    }
    state.suggestPopupOpen = true;
    renderSuggestPopup();
    scheduleTerminalRender(rt);
  }, 150);
}

function acceptSuggestion(item) {
  const rt = state.terminals.get(state.activeTabAssetId);
  if (!rt || !item || rt.sensitiveMode || rt.tuiMode) return;
  if (item.suffix) {
    if (sendRawToActiveTerminal(item.suffix)) {
      rt.lineBuf += item.suffix;
      rt.lineEchoConfirmed = true;
      rt.lineContainsSecret = isSensitiveCommandLine(rt.lineBuf);
    }
  } else {
    const active = extractActiveCommandPrefix(rt.lineBuf);
    const bs = "\x7f".repeat([...active].length);
    if (sendRawToActiveTerminal(`${bs}${item.cmd}`)) {
      rt.lineBuf = rt.lineBuf.slice(0, rt.lineBuf.length - active.length) + item.cmd;
      rt.lineEchoConfirmed = true;
      rt.lineContainsSecret = isSensitiveCommandLine(rt.lineBuf);
    }
  }
  state.suggestDismissed = false;
  clearSuggestionsUI();
  scheduleTerminalRender(rt, { forceScroll: true });
  focusTerminalIme();
}

function handlePastedText(text) {
  if (!text) return;
  const rt = state.terminals.get(state.activeTabAssetId);
  const promptSens = rt ? detectSensitivePrompt(rt.buffer.getRecentPromptContext()).sensitive : false;
  if (rt && (rt.sensitiveMode || promptSens)) {
    enterSensitiveMode(rt, "prompt");
    if (sendRawToActiveTerminal(text)) {
      showToast("已向终端粘贴内容", "success");
      focusTerminalIme();
    }
    return;
  }
  if (/[\r\n]/.test(text)) {
    openPasteModal(text);
    return;
  }
  if (sendRawToActiveTerminal(text)) {
    if (rt && !rt.tuiMode) {
      recordPrintableInput(rt, text);
    }
    showToast(`已粘贴 ${text.length} 个字符到终端`, "success");
    focusTerminalIme();
  }
}

async function handleTerminalCopy({ all = false } = {}) {
  const selected = all ? "" : getTerminalSelectedText();
  if (selected) {
    await copyTextToClipboard(selected);
    return;
  }
  const rt = state.terminals.get(state.activeTabAssetId);
  const full = rt ? rt.buffer.getPlainText() : ($("term-output")?.textContent || "");
  await copyTextToClipboard(full);
}

async function triggerTerminalPaste() {
  if (!state.activeTabAssetId) {
    showToast("请先打开一个终端标签页", "warn");
    return;
  }
  const text = await readClipboardText();
  if (text === null) {
    openPasteModal("");
    showToast("当前环境需在弹窗内按 Ctrl+V / ⌘V 粘贴确认", "info");
    return;
  }
  if (!text) {
    showToast("系统剪贴板为空", "warn");
    return;
  }
  handlePastedText(text);
}

function hideTermContextMenu() {
  $("term-context-menu")?.classList.add("hidden");
}

function flushTerminalRender(rt) {
  const asset = getAsset(state.activeTabAssetId);
  if (!rt || !asset || state.terminals.get(state.activeTabAssetId) !== rt) return;
  const out = $("term-output");
  if (!out) return;
  if (getTerminalSelectedText().length > 0) {
    rt.pendingRender = true;
    return;
  }
  rt.pendingRender = false;
  const wasNearBottom = out.scrollHeight - out.scrollTop - out.clientHeight <= 24;
  const activeGhost = (
    state.suggestMode !== "off"
    && !state.suggestDismissed
    && !rt.tuiMode
    && !rt.sensitiveMode
    && !rt.lineContainsSecret
    && !rt.lineSyncBroken
    && !rt.replMode
    && rt.lineEchoConfirmed
    && rt.status === "open"
  )
    ? (state.suggestItems[state.suggestIndex]?.suffix || "")
    : "";

  rt.buffer.syncToDom(out, {
    focused: state.termFocused,
    ghostSuffix: activeGhost,
  });

  if (wasNearBottom || rt.forceScrollBottom) {
    out.scrollTop = out.scrollHeight;
    rt.forceScrollBottom = false;
  }

  positionImeInput();
  if (state.suggestPopupOpen) {
    positionSuggestPopup();
  }

  const tuiBadge = $("wb-tui-badge");
  tuiBadge.className = `pill ${rt.tuiMode ? "pill-purple" : ""}`;
  tuiBadge.textContent = rt.tuiMode ? "TUI 旁路: ON" : "TUI 旁路: 待机";
  const blockedBadge = $("wb-blocked-badge");
  blockedBadge.className = `pill ${rt.blockedCount > 0 ? "pill-red" : ""}`;
  blockedBadge.textContent = `已阻断 ${rt.blockedCount} 次`;
  updateSuggestToolbarButton();
}

function scheduleTerminalRender(rt, { forceScroll = false } = {}) {
  if (!rt) return;
  if (forceScroll) rt.forceScrollBottom = true;
  if (rt.renderScheduled) return;
  rt.renderScheduled = true;
  requestAnimationFrame(() => {
    rt.renderScheduled = false;
    flushTerminalRender(rt);
  });
}

function renderTerminalLiveOnly({ forceScroll = false } = {}) {
  const rt = state.terminals.get(state.activeTabAssetId);
  if (!rt) return;
  if (forceScroll) rt.forceScrollBottom = true;
  flushTerminalRender(rt);
}

function renderWorkbenchTabsAndTerminal() {
  const tabsBar = $("wb-tabs-bar");
  tabsBar.innerHTML = state.openTabIds.map((id) => {
    const a = getAsset(id);
    if (!a) return "";
    const rt = state.terminals.get(id);
    const active = id === state.activeTabAssetId;
    const dotColor = rt?.status === "open" ? (rt.tuiMode ? "var(--purple)" : "var(--green)") : "var(--text-muted)";
    return `
      <div class="term-tab ${active ? "active" : ""}" data-tab-id="${escapeHtml(id)}">
        <span style="color:${dotColor};">●</span>
        <span>${escapeHtml(a.name)}</span>
        <button class="term-tab-close" data-close-tab="${escapeHtml(id)}" title="关闭终端标签">×</button>
      </div>`;
  }).join("") || `<span style="padding:0 10px; color:var(--text-muted); font-size:12px;">暂无打开的终端标签页 — 请从左侧资产列表或 ⌘K 建连</span>`;

  tabsBar.querySelectorAll(".term-tab").forEach((tab) => {
    tab.onclick = (e) => {
      if (e.target.dataset.closeTab) return;
      state.activeTabAssetId = tab.dataset.tabId;
      state.suggestDismissed = false;
      clearSuggestionsUI();
      renderWorkbenchAll();
      focusTerminalIme();
    };
  });
  tabsBar.querySelectorAll("[data-close-tab]").forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      closeTerminalTab(btn.dataset.closeTab);
    };
  });

  const activeId = state.activeTabAssetId;
  const asset = getAsset(activeId);
  const rt = state.terminals.get(activeId);
  const reconnectBtn = $("btn-term-reconnect");
  const disconnectBtn = $("btn-term-disconnect");
  if (!asset || !rt) {
    $("wb-jump-chain").innerHTML = `<span style="color:var(--text-muted);">未选中终端标签页</span>`;
    $("wb-conn-badge").className = "pill";
    $("wb-conn-badge").textContent = "未连接";
    $("wb-tofu-badge").className = "pill";
    $("wb-tofu-badge").textContent = "TOFU";
    $("wb-tui-badge").className = "pill";
    $("wb-tui-badge").textContent = "TUI 旁路: 待机";
    $("wb-blocked-badge").className = "pill";
    $("wb-blocked-badge").textContent = "已阻断 0 次";
    delete $("term-output").dataset.termBufId;
    $("term-output").textContent = "请选择左侧资产或按 ⌘K / Ctrl+K 建立 SSH 终端连接，然后直接在此终端区域键入命令（支持 → / Alt+Enter 补全、选中复制与粘贴）。";
    $("btn-toggle-sftp").disabled = true;
    if (reconnectBtn) {
      reconnectBtn.disabled = true;
      reconnectBtn.textContent = "重连";
      reconnectBtn.title = "重新连接当前标签页";
    }
    if (disconnectBtn) {
      disconnectBtn.disabled = true;
    }
    $("sftp-drawer").classList.remove("open");
    clearSuggestionsUI();
    updateSuggestToolbarButton();
    return;
  }

  const chainNames = ["Gateway", ...(asset.proxy_chain || []).map((id) => getAsset(id)?.name || id), asset.name];
  $("wb-jump-chain").innerHTML = chainNames.map((n, idx) =>
    `${idx > 0 ? `<span class="hop-arrow">→</span>` : ""}<span class="hop-chip">${escapeHtml(n)}</span>`
  ).join("");

  const connEl = $("wb-conn-badge");
  if (rt.status === "open") {
    connEl.className = "pill pill-green";
    connEl.textContent = "WebSocket 已连接";
  } else if (rt.status === "connecting") {
    connEl.className = "pill pill-amber";
    connEl.textContent = "连接中...";
  } else {
    connEl.className = "pill pill-red";
    connEl.textContent = "已断开";
  }

  if (reconnectBtn) {
    reconnectBtn.disabled = rt.status === "connecting";
    reconnectBtn.textContent = rt.status === "connecting" ? "连接中..." : "重连";
    reconnectBtn.title = (rt.status === "closed" || rt.status === "error")
      ? "重新连接当前标签页（也可在终端区直接按 Enter 键重连）"
      : "重新连接当前标签页";
  }
  if (disconnectBtn) {
    disconnectBtn.disabled = rt.status !== "open" && rt.status !== "connecting";
  }

  const tofuEl = $("wb-tofu-badge");
  tofuEl.className = `pill ${asset.host_fingerprint ? "pill-green" : "pill-amber"}`;
  tofuEl.textContent = asset.host_fingerprint ? `TOFU ${asset.host_fingerprint.slice(0, 14)}…` : "TOFU 待首次绑定";

  $("btn-toggle-sftp").disabled = false;
  $("sftp-drawer").classList.toggle("open", state.sftpOpen);
  updateSuggestToolbarButton();
  scheduleSuggestionsUpdate(rt, { immediate: true });
  renderTerminalLiveOnly({ forceScroll: true });
}

/* Linked SFTP Drawer */
async function loadSftpDir(assetId, dirPath) {
  const asset = getAsset(assetId);
  if (!asset) return;
  $("sftp-bound-asset").textContent = `已自动绑定: ${asset.name} (${asset.host})`;
  $("sftp-path-input").value = dirPath;
  $("sftp-list").innerHTML = `<div style="padding:16px; color:var(--text-muted); text-align:center;">正在列举目录 ${escapeHtml(dirPath)}...</div>`;
  try {
    const entries = await api(`/api/v1/sftp/${encodeURIComponent(assetId)}/ls?path=${encodeURIComponent(dirPath)}`);
    state.sftpState.set(assetId, { cwd: dirPath, entries });
    renderSftpDrawer();
  } catch (err) {
    $("sftp-list").innerHTML = `<div class="callout danger" style="margin:8px;">SFTP 列举失败: ${escapeHtml(err.message)}</div>`;
  }
}

function renderSftpDrawer() {
  const assetId = state.activeTabAssetId;
  const asset = getAsset(assetId);
  if (!asset) return;
  $("sftp-bound-asset").textContent = `已自动绑定: ${asset.name} (${asset.host})`;
  const sftp = state.sftpState.get(assetId);
  if (!sftp) {
    if (state.sftpOpen) loadSftpDir(assetId, "/");
    return;
  }

  const cwd = sftp.cwd || "/";
  $("sftp-path-input").value = cwd;
  const parts = cwd === "/" ? [""] : cwd.split("/");
  let acc = "";
  $("sftp-breadcrumb").innerHTML = parts.map((seg, idx) => {
    acc = idx === 0 ? "/" : `${acc === "/" ? "" : acc}/${seg}`;
    return `${idx > 0 ? `<span style="color:var(--text-muted);">/</span>` : ""}<button class="crumb-btn" data-sftp-cd="${escapeHtml(acc)}">${escapeHtml(idx === 0 ? "/" : seg)}</button>`;
  }).join("");
  $("sftp-breadcrumb").querySelectorAll("[data-sftp-cd]").forEach((btn) => {
    btn.onclick = () => loadSftpDir(assetId, btn.dataset.sftpCd);
  });

  const parentDir = cwd === "/" ? null : (cwd.split("/").slice(0, -1).join("/") || "/");
  let html = "";
  if (parentDir) {
    html += `<div class="sftp-row"><button class="sftp-name-btn" data-sftp-cd="${escapeHtml(parentDir)}">📁 .. (返回上级)</button></div>`;
  }
  const sorted = [...(sftp.entries || [])].sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || a.name.localeCompare(b.name));
  html += sorted.map((f) => {
    const full = cwd === "/" ? `/${f.name}` : `${cwd.replace(/\/$/, "")}/${f.name}`;
    if (f.is_dir) {
      return `
        <div class="sftp-row">
          <button class="sftp-name-btn" data-sftp-cd="${escapeHtml(full)}">📁 ${escapeHtml(f.name)}/</button>
          <span style="font-size:11px; color:var(--text-muted);">目录</span>
        </div>`;
    }
    return `
      <div class="sftp-row">
        <div style="min-width:0;">
          <div class="sftp-name-btn" style="cursor:default;">
            <span>📄</span>
            <span style="overflow:hidden; text-overflow:ellipsis;">${escapeHtml(f.name)}</span>
          </div>
          <div style="font-size:11px; color:var(--text-muted);" class="mono">${escapeHtml(formatBytes(f.size))}</div>
        </div>
        <div style="display:flex; gap:5px; flex-shrink:0;">
          <button class="btn btn-sm" data-sftp-dl="${escapeHtml(full)}">下载</button>
          <button class="btn btn-sm btn-danger" data-sftp-rm="${escapeHtml(full)}">删除</button>
        </div>
      </div>`;
  }).join("") || `<div style="padding:16px; color:var(--text-muted); text-align:center;">空目录</div>`;

  $("sftp-list").innerHTML = html;

  $("sftp-list").querySelectorAll("[data-sftp-cd]").forEach((b) => {
    b.onclick = () => loadSftpDir(assetId, b.dataset.sftpCd);
  });
  $("sftp-list").querySelectorAll("[data-sftp-dl]").forEach((b) => {
    b.onclick = async () => {
      const targetPath = b.dataset.sftpDl;
      try {
        const resp = await fetch(`/api/v1/sftp/${encodeURIComponent(assetId)}/download?path=${encodeURIComponent(targetPath)}`, {
          headers: { Authorization: `Bearer ${state.token}` },
        });
        if (!resp.ok) throw new Error(await resp.text());
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = targetPath.split("/").pop() || "download";
        a.click();
        URL.revokeObjectURL(url);
        showToast(`已下载 ${targetPath}`, "success");
      } catch (err) {
        showToast(`下载失败: ${err.message}`, "danger");
      }
    };
  });
  $("sftp-list").querySelectorAll("[data-sftp-rm]").forEach((b) => {
    b.onclick = () => {
      const targetPath = b.dataset.sftpRm;
      openConfirmModal({
        title: "确认删除远端文件",
        bodyHtml: `确定从 <strong>${escapeHtml(asset.name)}</strong> 删除 <span class="mono">${escapeHtml(targetPath)}</span> 吗？（若命中服务端敏感路径保护将被拒绝）`,
        confirmLabel: "确认删除",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/v1/sftp/${encodeURIComponent(assetId)}/rm?path=${encodeURIComponent(targetPath)}`, {
            method: "DELETE",
          });
          showToast(`已删除 ${targetPath}`, "warn");
          await loadSftpDir(assetId, cwd);
        },
      });
    };
  });
}

function renderWorkbenchAll() {
  renderWorkbenchRail();
  renderWorkbenchTabsAndTerminal();
  if (state.sftpOpen && state.activeTabAssetId) {
    renderSftpDrawer();
  }
  updateBadges();
}

/* Sessions */
function renderSessions() {
  $("kpi-active-sessions").textContent = String(state.sessions.length);
  $("sessions-tbody").innerHTML = state.sessions.map((s) => {
    const asset = getAsset(s.asset_id);
    const hops = asset
      ? [...(asset.proxy_chain || []).map((id) => getAsset(id)?.name || id), asset.name].join(" → ")
      : s.asset_id;
    return `
      <tr>
        <td class="mono">${escapeHtml(s.id)}</td>
        <td><strong>${escapeHtml(s.username)}</strong></td>
        <td>
          <div>${escapeHtml(asset?.name || s.asset_id)}</div>
          <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(hops)}</div>
        </td>
        <td class="mono">${escapeHtml(s.client_ip)}</td>
        <td class="mono" data-ses-started="${escapeHtml(s.started_at)}">${escapeHtml(formatDurationSec(s.started_at))}</td>
        <td><button class="btn btn-sm btn-danger" data-kick-ses="${escapeHtml(s.id)}">踢出会话</button></td>
      </tr>`;
  }).join("") || `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:24px;">当前无活跃会话</td></tr>`;

  $("sessions-tbody").querySelectorAll("[data-kick-ses]").forEach((btn) => {
    btn.onclick = () => {
      const ses = state.sessions.find((x) => x.id === btn.dataset.kickSes);
      if (!ses) return;
      const assetName = getAsset(ses.asset_id)?.name || ses.asset_id;
      openConfirmModal({
        title: `强制踢出会话 ${ses.id}`,
        bodyHtml: `
          <div>将中断用户 <strong>${escapeHtml(ses.username)}</strong> 到 <strong>${escapeHtml(assetName)}</strong> 的 SSH 会话。</div>
          <div class="form-group">
            <label class="form-label">踢出原因</label>
            <input type="text" id="kick-reason-input" value="Terminated by admin" />
          </div>`,
        confirmLabel: "确认踢出",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          const reason = $("kick-reason-input")?.value?.trim() || "Terminated by admin";
          await api(`/api/v1/sessions/${encodeURIComponent(ses.id)}/kick`, {
            method: "POST",
            body: JSON.stringify({ reason }),
          });
          showToast(`已下发强踢指令: ${ses.id}`, "warn");
          await loadSessions();
        },
      });
    };
  });
}

/* Audits & Asciicast v2 Player */
function parseCastJsonl(raw) {
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  let width = 120;
  let height = 36;
  const events = [];
  const blockedAt = [];
  let maxTime = 0;

  for (let i = 0; i < lines.length; i += 1) {
    try {
      const parsed = JSON.parse(lines[i]);
      if (i === 0 && !Array.isArray(parsed) && parsed.version === 2) {
        width = Number(parsed.width) || 120;
        height = Number(parsed.height) || 36;
        continue;
      }
      if (Array.isArray(parsed) && parsed.length >= 3) {
        const t = Number(parsed[0]) || 0;
        const kind = String(parsed[1]);
        const payload = String(parsed[2] ?? "");
        maxTime = Math.max(maxTime, t);
        if (kind === "r") {
          const [c, r] = payload.split("x").map(Number);
          events.push({ t, type: "r", cols: c || width, rows: r || height });
        } else if (kind === "o") {
          if (payload.includes("[SSHWARD BLOCKED]") || payload.includes("[BASTION BLOCKED]")) blockedAt.push(t);
          events.push({ t, type: "o", data: payload });
        }
      }
    } catch (_) {}
  }

  return { raw, width, height, events, blockedAt, duration: Math.max(maxTime, 0.1) };
}

function renderAuditSettings() {
  const enabled = Boolean(state.auditSettings?.enabled ?? true);
  const days = Number(state.auditSettings?.retention_days ?? 90);
  const retentionLabel = days === 0 ? "永久保留" : `保留 ${days} 天`;
  const pill = $("audit-policy-status-pill");
  if (pill) {
    pill.textContent = `${enabled ? "● 已启用" : "○ 已关闭"} · ${retentionLabel}`;
    pill.className = `pill ${enabled ? "pill-green" : "pill-amber"}`;
  }
  const toggle = $("audit-enabled-toggle");
  if (toggle) toggle.checked = enabled;
  const daysInput = $("audit-retention-days");
  if (daysInput) daysInput.value = String(days);
  syncAuditPresetButtons(days);
}

function syncAuditPresetButtons(days) {
  document.querySelectorAll("[data-retention-preset]").forEach((btn) => {
    btn.classList.toggle("btn-toggle-active", Number(btn.dataset.retentionPreset) === Number(days));
  });
}

async function selectAuditRecord(sessionId) {
  state.activeRecordId = sessionId;
  state.playerPlaying = false;
  state.playerTime = 0;
  renderAuditRecordList();
  const rec = state.audits.find((a) => a.id === sessionId);
  if (rec && !rec.recording_path) {
    state.parsedCast = null;
    $("player-title").textContent = "Asciicast v2 播放器";
    $("player-meta").textContent = `Session ${sessionId} · 未录制`;
    $("player-size-badge").textContent = "-";
    $("cast-screen").textContent = "该会话创建时未开启审计录像，无可回放内容。";
    return;
  }
  try {
    const raw = await api(`/api/v1/audits/${encodeURIComponent(sessionId)}/cast`);
    state.parsedCast = parseCastJsonl(raw);
    state.playerTime = state.parsedCast.duration;
    renderPlayerFrame();
  } catch (err) {
    state.parsedCast = null;
    $("cast-screen").textContent = `无法加载录像文件: ${err.message}`;
  }
}

function formatAuditStatus(status) {
  if (status === "active") return "进行中";
  if (status === "closed") return "已结束";
  if (status === "kicked") return "已踢出";
  return status || "-";
}

function formatRuleAction(action) {
  const normalized = String(action || "block").toLowerCase();
  if (normalized === "block") return "阻断";
  if (normalized === "allow") return "放行";
  return action;
}

function countBlockedMarkers(text) {
  if (!text) return 0;
  return text.split("[SSHWARD BLOCKED]").length - 1;
}

function renderAuditRecordList() {
  const retentionDays = Number(state.auditSettings?.retention_days || 0);
  const nowSec = Date.now() / 1000;
  $("audit-record-list").innerHTML = state.audits.map((rec) => {
    const active = rec.id === state.activeRecordId;
    const assetName = getAsset(rec.asset_id)?.name || rec.asset_id;
    const notRecorded = !rec.recording_path;
    const expired = !notRecorded && retentionDays > 0 && nowSec > Number(rec.started_at) + retentionDays * 86400;
    return `
      <div class="asset-item ${active ? "active-tab" : ""}" data-rec-id="${escapeHtml(rec.id)}">
        <div class="asset-item-top">
          <span>${escapeHtml(assetName)}</span>
          <span class="pill ${rec.status === "kicked" ? "pill-amber" : rec.status === "active" ? "pill-green" : ""}">${escapeHtml(formatAuditStatus(rec.status))}</span>
        </div>
        <div class="mono" style="font-size:11.5px; color:var(--text-muted); margin-top:3px;">${escapeHtml(rec.id.slice(0, 12))} · ${escapeHtml(formatUnix(rec.started_at))}</div>
        <div class="asset-meta">
          ${notRecorded ? `<span class="pill">未录像</span>` : ""}
          ${expired ? `<span class="pill pill-amber">已过期</span>` : ""}
          ${rec.blocked_count > 0 ? `<span class="pill pill-red">阻断 ${rec.blocked_count}</span>` : `<span class="pill pill-green">无阻断</span>`}
          ${rec.dropped_frames > 0 ? `<span class="pill pill-amber">丢帧 ${rec.dropped_frames}</span>` : ""}
        </div>
      </div>`;
  }).join("") || `<div style="padding:16px; color:var(--text-muted); text-align:center;">暂无审计录像记录</div>`;

  $("audit-record-list").querySelectorAll("[data-rec-id]").forEach((el) => {
    el.onclick = () => selectAuditRecord(el.dataset.recId);
  });
}

function renderPlayerFrame() {
  const c = state.parsedCast;
  if (!c) return;
  const rec = state.audits.find((a) => a.id === state.activeRecordId);
  const assetName = rec ? (getAsset(rec.asset_id)?.name || rec.asset_id) : state.activeRecordId;
  $("player-title").textContent = `Asciicast v2 播放器 — ${assetName}`;
  $("player-meta").textContent = `会话 ${state.activeRecordId} · 状态 ${formatAuditStatus(rec?.status)}`;
  $("btn-player-play").textContent = state.playerPlaying ? "⏸ 暂停" : "▶ 播放";
  $("player-time-label").textContent = `${state.playerTime.toFixed(1)}s / ${c.duration.toFixed(1)}s`;
  $("player-scrubber").max = String(c.duration);
  $("player-scrubber").value = String(state.playerTime);

  const frame = advanceCastReplay(c, state.playerTime);
  $("player-size-badge").textContent = `${frame.cols}x${frame.rows}`;
  const castScreen = $("cast-screen");
  if (frame.changed || !c._screenInitialized) {
    const wasNearBottom = castScreen.scrollHeight - castScreen.scrollTop - castScreen.clientHeight <= 24;
    if (frame.applied === 0) {
      castScreen.innerHTML = `<div class="term-vrow" style="color:var(--text-muted);">(点击播放或拖动进度条查看终端录像输出)</div>`;
    } else if (frame.html !== null) {
      castScreen.innerHTML = frame.html;
    } else {
      castScreen.innerHTML = c._replayBuf.renderHtml({ focused: false });
    }
    if (!c._screenInitialized || frame.rebuilt || wasNearBottom) {
      castScreen.scrollTop = castScreen.scrollHeight;
    }
    c._screenInitialized = true;
  }

  if (!c._metaRendered) {
    $("cast-raw-box").textContent = c.raw;
    const track = $("timeline-track");
    track.querySelectorAll(".timeline-marker").forEach((m) => m.remove());
    c.blockedAt.forEach((sec) => {
      const pin = document.createElement("div");
      pin.className = "timeline-marker";
      pin.style.left = `${(sec / c.duration) * 100}%`;
      pin.title = `高危命令阻断发生于 ${sec.toFixed(1)}s (点击跳转)`;
      pin.onclick = () => {
        state.playerTime = sec;
        renderPlayerFrame();
      };
      track.appendChild(pin);
    });
    c._metaRendered = true;
  }
}

function renderAuditEvents() {
  const filter = $("event-filter-type").value;
  const rows = state.auditEvents.filter((e) => filter === "all" || e.event_type === filter);
  $("audit-events-tbody").innerHTML = rows.map((e) => {
    const assetName = e.asset_id ? (getAsset(e.asset_id)?.name || e.asset_id) : "-";
    const cls = e.event_type.includes("blocked") || e.event_type.includes("denied")
      ? "pill-red"
      : e.event_type.includes("kick") || e.event_type.includes("reset")
        ? "pill-amber"
        : "pill-accent";
    return `
      <tr>
        <td class="mono" style="font-size:12px;">${escapeHtml(formatUnix(e.created_at))}</td>
        <td><span class="pill ${cls} mono">${escapeHtml(e.event_type)}</span></td>
        <td class="mono">${escapeHtml(e.user_id)}</td>
        <td>${escapeHtml(assetName)}</td>
        <td class="mono">${escapeHtml(e.client_ip)}</td>
        <td class="mono" style="font-size:12px;">${escapeHtml(e.detail_json)}</td>
      </tr>`;
  }).join("") || `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:24px;">暂无审计事件</td></tr>`;
}

/* Assets & ProxyJump Builder */
function renderAssetsTable() {
  $("assets-tbody").innerHTML = state.assets.map((a) => {
    const cred = getCred(a.credential_id);
    const hops = a.proxy_chain || [];
    const hopsHtml = hops.length
      ? hops.map((id) => `<span class="hop-chip">${escapeHtml(getAsset(id)?.name || id)}</span>`).join(` <span class="hop-arrow">→</span> `)
      : `<span style="color:var(--text-muted);">直连目标</span>`;
    return `
      <tr>
        <td>
          <div style="font-weight:700;">${escapeHtml(a.name)}</div>
          <div style="display:flex; gap:4px; margin-top:4px;">${(a.tags || []).map((t) => `<span class="pill" style="font-size:10.5px;">${escapeHtml(t)}</span>`).join("")}</div>
        </td>
        <td class="mono">${escapeHtml(a.host)}:${escapeHtml(a.port)}</td>
        <td><span class="pill pill-accent">${escapeHtml(cred ? `${cred.name} (v${cred.version})` : a.credential_id)}</span></td>
        <td>${hopsHtml}</td>
        <td>
          ${a.host_fingerprint
            ? `<span class="pill pill-green mono" title="${escapeHtml(a.host_fingerprint)}">${escapeHtml(a.host_fingerprint.slice(0, 16))}…</span>`
            : `<span class="pill pill-amber">TOFU 待首次绑定</span>`}
        </td>
        <td>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button class="btn btn-sm btn-primary" data-asset-connect="${escapeHtml(a.id)}">连接</button>
            <button class="btn btn-sm" data-asset-edit="${escapeHtml(a.id)}">编辑</button>
            ${a.host_fingerprint ? `<button class="btn btn-sm" data-asset-reset="${escapeHtml(a.id)}">重置指纹</button>` : ""}
            <button class="btn btn-sm btn-danger" data-asset-del="${escapeHtml(a.id)}">删除</button>
          </div>
        </td>
      </tr>`;
  }).join("") || `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:24px;">暂无资产</td></tr>`;

  $("assets-tbody").querySelectorAll("[data-asset-connect]").forEach((b) => {
    b.onclick = () => openAssetTerminal(b.dataset.assetConnect);
  });
  $("assets-tbody").querySelectorAll("[data-asset-edit]").forEach((b) => {
    b.onclick = () => openAssetDrawer(b.dataset.assetEdit);
  });
  $("assets-tbody").querySelectorAll("[data-asset-reset]").forEach((b) => {
    b.onclick = () => {
      const a = getAsset(b.dataset.assetReset);
      if (!a) return;
      openConfirmModal({
        title: `重置 TOFU 主机指纹 — ${a.name}`,
        bodyHtml: `重置后将清空记录的公钥指纹，下次建连重新信任并记录「重置指纹」审计事件。`,
        confirmLabel: "确认重置",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/v1/assets/${encodeURIComponent(a.id)}/host-key/reset`, { method: "POST" });
          showToast(`已重置 ${a.name} 的 TOFU 主机指纹`, "warn");
          await loadAssets();
        },
      });
    };
  });
  $("assets-tbody").querySelectorAll("[data-asset-del]").forEach((b) => {
    b.onclick = () => {
      const a = getAsset(b.dataset.assetDel);
      if (!a) return;
      openConfirmModal({
        title: `删除资产 — ${a.name}`,
        bodyHtml: `确认删除资产 <strong>${escapeHtml(a.name)}</strong> (${escapeHtml(a.host)}) 吗？`,
        confirmLabel: "删除",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/v1/assets/${encodeURIComponent(a.id)}`, { method: "DELETE" });
          showToast(`已删除资产 ${a.name}`, "warn");
          await loadAssets();
        },
      });
    };
  });
}

function renderHopBuilder() {
  const curId = $("asset-edit-id").value;
  const candidates = state.assets.filter((a) => a.id !== curId && !state.editingHops.includes(a.id));
  $("asset-add-hop-select").innerHTML = candidates.length
    ? candidates.map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.name)} (${escapeHtml(a.host)})</option>`).join("")
    : `<option value="">无更多可选跳板机</option>`;

  $("asset-hop-list").innerHTML = state.editingHops.length
    ? state.editingHops.map((id, idx) => {
        const hop = getAsset(id);
        return `
          <div class="jump-builder-hop">
            <div>
              <span class="pill pill-accent" style="margin-right:6px;">Hop ${idx + 1}</span>
              <span class="mono">${escapeHtml(hop?.name || id)}</span>
            </div>
            <div style="display:flex; gap:4px;">
              <button type="button" class="btn btn-sm" data-hop-up="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button>
              <button type="button" class="btn btn-sm" data-hop-down="${idx}" ${idx === state.editingHops.length - 1 ? "disabled" : ""}>↓</button>
              <button type="button" class="btn btn-sm btn-danger" data-hop-del="${idx}">✕</button>
            </div>
          </div>`;
      }).join("")
    : `<div style="color:var(--text-muted); font-size:12px;">空跳板链（由 SSHWard 直连）</div>`;

  $("asset-hop-list").querySelectorAll("[data-hop-up]").forEach((b) => {
    b.onclick = () => {
      const i = Number(b.dataset.hopUp);
      [state.editingHops[i - 1], state.editingHops[i]] = [state.editingHops[i], state.editingHops[i - 1]];
      renderHopBuilder();
    };
  });
  $("asset-hop-list").querySelectorAll("[data-hop-down]").forEach((b) => {
    b.onclick = () => {
      const i = Number(b.dataset.hopDown);
      [state.editingHops[i], state.editingHops[i + 1]] = [state.editingHops[i + 1], state.editingHops[i]];
      renderHopBuilder();
    };
  });
  $("asset-hop-list").querySelectorAll("[data-hop-del]").forEach((b) => {
    b.onclick = () => {
      state.editingHops.splice(Number(b.dataset.hopDel), 1);
      renderHopBuilder();
    };
  });
}

function resetAssetInlineCredFields() {
  $("asset-cred-kind").value = "password";
  $("asset-cred-username").value = "";
  $("asset-cred-password").value = "";
  $("asset-cred-private-key").value = "";
  $("asset-cred-passphrase").value = "";
  $("asset-cred-name").value = "";
}

function syncAssetInlineCredTypeUi() {
  const kind = $("asset-cred-kind").value;
  const isPassword = kind === "password";
  $("asset-cred-password-group").classList.toggle("hidden", !isPassword);
  $("asset-cred-key-group").classList.toggle("hidden", isPassword);
  $("asset-cred-passphrase-group").classList.toggle("hidden", isPassword);
}

function setAssetCredMode(mode) {
  const next = mode === "inline" ? "inline" : "existing";
  state.assetCredMode = next;
  document.querySelectorAll("[data-asset-cred-mode]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.assetCredMode === next);
  });
  $("asset-cred-existing-panel").classList.toggle("hidden", next !== "existing");
  $("asset-cred-inline-panel").classList.toggle("hidden", next !== "inline");
}

function syncAssetTerminalLangUi() {
  const isCustom = $("asset-terminal-lang-mode").value === "custom";
  $("asset-terminal-lang").classList.toggle("hidden", !isCustom);
}

function openAssetDrawer(assetId = null) {
  const asset = assetId ? getAsset(assetId) : null;
  $("drawer-asset-title").textContent = asset ? `编辑资产 — ${asset.name}` : "新建 SSH 资产";
  $("asset-edit-id").value = asset?.id || "";
  $("asset-name").value = asset?.name || "";
  $("asset-host").value = asset?.host || "";
  $("asset-port").value = String(asset?.port || 22);
  $("asset-tags").value = asset ? (asset.tags || []).join(",") : "";
  if (asset?.terminal_lang === null || asset?.terminal_lang === undefined) {
    $("asset-terminal-lang-mode").value = "inherit";
    $("asset-terminal-lang").value = "";
  } else if (asset.terminal_lang === "") {
    $("asset-terminal-lang-mode").value = "disable";
    $("asset-terminal-lang").value = "";
  } else {
    $("asset-terminal-lang-mode").value = "custom";
    $("asset-terminal-lang").value = asset.terminal_lang;
  }
  syncAssetTerminalLangUi();
  $("asset-cred-select").innerHTML = state.credentials.length
    ? state.credentials.map((c) =>
        `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)} (${escapeHtml(c.username)} · ${escapeHtml(c.auth_type)} · v${c.version})</option>`
      ).join("")
    : `<option value="">暂无已有凭证，可切换至“直接填写凭证”</option>`;
  if (asset) $("asset-cred-select").value = asset.credential_id;
  resetAssetInlineCredFields();
  syncAssetInlineCredTypeUi();
  setAssetCredMode(!asset && state.credentials.length === 0 ? "inline" : "existing");
  state.editingHops = asset ? [...(asset.proxy_chain || [])] : [];
  renderHopBuilder();
  openDrawer("drawer-asset");
}

/* Vault */
function syncCredFormTypeUi() {
  const isEdit = Boolean($("cred-edit-id").value);
  const kind = $("cred-kind").value;
  const origKind = $("cred-orig-kind").value;
  const switched = isEdit && origKind && kind !== origKind;

  const secretLabel = $("cred-secret-label");
  const secretInput = $("cred-secret");
  const passGroup = $("cred-passphrase-group");
  const hint = $("cred-kind-hint");

  if (kind === "password") {
    secretLabel.textContent = isEdit
      ? (switched ? "新 SSH 登录密码（切换类型必填）" : "新 SSH 登录密码（仅改名留空）")
      : "SSH 登录密码";
    secretInput.placeholder = "输入远端 SSH 用户密码";
    passGroup.classList.add("hidden");
  } else {
    secretLabel.textContent = isEdit
      ? (switched ? "新私钥 PEM 内容（切换类型必填）" : "新私钥 PEM 内容（仅改名留空）")
      : "私钥 PEM 内容";
    secretInput.placeholder = "-----BEGIN OPENSSH PRIVATE KEY----- ...";
    passGroup.classList.remove("hidden");
  }

  if (switched) {
    hint.textContent = `已从 ${origKind} 切换为 ${kind}，保存时请务必填写新的${kind === "password" ? "登录密码" : "私钥 PEM 内容"}。`;
    hint.classList.remove("hidden");
  } else {
    hint.classList.add("hidden");
  }
}

function renderVaultTable() {
  $("vault-tbody").innerHTML = state.credentials.map((c) => {
    const refCount = state.assets.filter((a) => a.credential_id === c.id).length;
    return `
      <tr>
        <td><strong>${escapeHtml(c.name)}</strong></td>
        <td><span class="pill">${escapeHtml(c.auth_type)}</span></td>
        <td class="mono">${escapeHtml(c.username)}</td>
        <td><span class="pill pill-accent mono">KEK v${escapeHtml(c.key_version)} · 记录 v${escapeHtml(c.version)}</span></td>
        <td class="mono">${refCount} 台资产</td>
        <td>
          <div style="display:flex; gap:6px;">
            <button class="btn btn-sm" data-cred-rotate="${escapeHtml(c.id)}">轮换 / 编辑</button>
            <button class="btn btn-sm btn-danger" data-cred-del="${escapeHtml(c.id)}">删除</button>
          </div>
        </td>
      </tr>`;
  }).join("") || `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:24px;">暂无凭证</td></tr>`;

  $("vault-tbody").querySelectorAll("[data-cred-rotate]").forEach((b) => {
    b.onclick = () => {
      const c = getCred(b.dataset.credRotate);
      if (!c) return;
      $("drawer-cred-title").textContent = `轮换 / 修改凭证 — ${c.name} (v${c.version})`;
      $("cred-edit-id").value = c.id;
      $("cred-orig-kind").value = c.auth_type;
      $("cred-name").value = c.name;
      $("cred-kind").value = c.auth_type;
      $("cred-kind").disabled = false;
      $("cred-username").value = c.username;
      $("cred-secret").value = "";
      $("cred-passphrase").value = "";
      syncCredFormTypeUi();
      openDrawer("drawer-cred");
    };
  });

  $("vault-tbody").querySelectorAll("[data-cred-del]").forEach((b) => {
    b.onclick = () => {
      const c = getCred(b.dataset.credDel);
      if (!c) return;
      openConfirmModal({
        title: `删除凭证 — ${c.name}`,
        bodyHtml: `确认删除凭证 <strong>${escapeHtml(c.name)}</strong> 吗？（如有资产正在引用将被拒绝）`,
        confirmLabel: "删除",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/v1/credentials/${encodeURIComponent(c.id)}`, { method: "DELETE" });
          showToast(`已删除凭证 ${c.name}`, "warn");
          await loadCredentials();
        },
      });
    };
  });
}

/* Users & RBAC Matrix */
function renderUsersTable() {
  $("users-tbody").innerHTML = state.users.map((u) => {
    const isSelf = state.currentUser?.id === u.id;
    return `
      <tr>
        <td><strong>${escapeHtml(u.username)}</strong></td>
        <td><span class="pill ${u.role === "admin" ? "pill-accent" : ""}">${escapeHtml(u.role)}</span></td>
        <td>${u.totp_enabled ? `<span class="pill pill-green">已启用</span>` : `<span class="pill pill-amber">未启用</span>`}</td>
        <td>
          <label class="switch">
            <input type="checkbox" data-toggle-user="${escapeHtml(u.id)}" ${!u.disabled ? "checked" : ""} ${isSelf ? "disabled" : ""} />
            <span class="slider"></span>
          </label>
        </td>
        <td>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button class="btn btn-sm" data-user-grants="${escapeHtml(u.id)}" ${u.role === "admin" ? "disabled" : ""}>资产授权矩阵</button>
            <button class="btn btn-sm" data-user-passwd="${escapeHtml(u.id)}">改密</button>
            ${u.totp_enabled ? `<button class="btn btn-sm" data-user-reset-totp="${escapeHtml(u.id)}">重置 TOTP</button>` : ""}
            <button class="btn btn-sm btn-danger" data-user-del="${escapeHtml(u.id)}" ${isSelf ? "disabled" : ""}>删除</button>
          </div>
        </td>
      </tr>`;
  }).join("");

  $("users-tbody").querySelectorAll("[data-toggle-user]").forEach((chk) => {
    chk.onchange = async () => {
      const id = chk.dataset.toggleUser;
      const disabled = !chk.checked;
      try {
        await api(`/api/v1/users/${encodeURIComponent(id)}`, {
          method: "PATCH",
          body: JSON.stringify({ disabled }),
        });
        showToast(disabled ? "已禁用用户（其 JWT 鉴权已立即失效）" : "已重新启用用户", disabled ? "warn" : "success");
        await loadUsers();
      } catch (err) {
        showToast(err.message, "danger");
        await loadUsers();
      }
    };
  });

  $("users-tbody").querySelectorAll("[data-user-reset-totp]").forEach((btn) => {
    btn.onclick = () => {
      const u = state.users.find((x) => x.id === btn.dataset.userResetTotp);
      if (!u) return;
      openConfirmModal({
        title: `重置 TOTP — ${u.username}`,
        bodyHtml: `确认清除用户 <strong>${escapeHtml(u.username)}</strong> 的 TOTP 密钥吗？`,
        confirmLabel: "确认重置",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/v1/users/${encodeURIComponent(u.id)}`, {
            method: "PATCH",
            body: JSON.stringify({ reset_totp: true }),
          });
          showToast(`已重置 ${u.username} 的 TOTP`, "warn");
          await loadUsers();
        },
      });
    };
  });

  $("users-tbody").querySelectorAll("[data-user-del]").forEach((btn) => {
    btn.onclick = () => {
      const u = state.users.find((x) => x.id === btn.dataset.userDel);
      if (!u) return;
      openConfirmModal({
        title: `删除用户 — ${u.username}`,
        bodyHtml: `确认永久删除用户 <strong>${escapeHtml(u.username)}</strong> 吗？`,
        confirmLabel: "删除",
        confirmClass: "btn-danger",
        onConfirm: async () => {
          await api(`/api/v1/users/${encodeURIComponent(u.id)}`, { method: "DELETE" });
          showToast(`已删除用户 ${u.username}`, "warn");
          await loadUsers();
        },
      });
    };
  });

  $("users-tbody").querySelectorAll("[data-user-passwd]").forEach((btn) => {
    btn.onclick = () => {
      const u = state.users.find((x) => x.id === btn.dataset.userPasswd);
      if (!u) return;
      openConfirmModal({
        title: `重置账号密码 — ${u.username}`,
        bodyHtml: `
          <div class="callout">为账号 <strong>${escapeHtml(u.username)}</strong> 设置新的登录密码（至少 6 位）。</div>
          <div class="form-group">
            <label class="form-label">新密码</label>
            <input type="password" id="admin-reset-pwd-1" minlength="6" placeholder="至少 6 位字符" />
          </div>
          <div class="form-group">
            <label class="form-label">确认新密码</label>
            <input type="password" id="admin-reset-pwd-2" minlength="6" placeholder="再次输入新密码" />
          </div>`,
        confirmLabel: "确认更新密码",
        onConfirm: async () => {
          const p1 = $("admin-reset-pwd-1").value;
          const p2 = $("admin-reset-pwd-2").value;
          if (p1.length < 6) throw new Error("新密码长度不能少于 6 位");
          if (p1 !== p2) throw new Error("两次输入的新密码不一致");
          await api(`/api/v1/users/${encodeURIComponent(u.id)}`, {
            method: "PATCH",
            body: JSON.stringify({ password: p1 }),
          });
          showToast(`已重置 ${u.username} 的登录密码`, "success");
        },
      });
    };
  });

  $("users-tbody").querySelectorAll("[data-user-grants]").forEach((btn) => {
    btn.onclick = () => openGrantsDrawer(btn.dataset.userGrants);
  });
}

async function openGrantsDrawer(userId) {
  const u = state.users.find((x) => x.id === userId);
  if (!u) return;
  state.editingGrantsUserId = userId;
  state.tempGrants = {};
  $("grants-user-subtitle").textContent = `用户: ${u.username} (${u.role})`;
  $("grants-search").value = "";
  try {
    const entries = await api(`/api/v1/users/${encodeURIComponent(userId)}/grants`);
    for (const g of entries) {
      state.tempGrants[g.asset_id] = { connect: true, sftp: Boolean(g.allow_sftp) };
    }
    renderGrantsMatrix();
    openDrawer("drawer-grants");
  } catch (err) {
    showToast(`获取授权失败: ${err.message}`, "danger");
  }
}

function renderGrantsMatrix() {
  const q = $("grants-search").value.trim().toLowerCase();
  const filtered = state.assets.filter((a) => !q || a.name.toLowerCase().includes(q) || a.host.toLowerCase().includes(q));
  $("grants-matrix-tbody").innerHTML = filtered.map((a) => {
    const g = state.tempGrants[a.id] || { connect: false, sftp: false };
    return `
      <tr>
        <td>
          <div style="font-weight:600;">${escapeHtml(a.name)}</div>
          <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(a.host)}</div>
        </td>
        <td><input type="checkbox" data-grant-connect="${escapeHtml(a.id)}" ${g.connect ? "checked" : ""} /></td>
        <td><input type="checkbox" data-grant-sftp="${escapeHtml(a.id)}" ${g.sftp ? "checked" : ""} ${!g.connect ? "disabled" : ""} /></td>
      </tr>`;
  }).join("") || `<tr><td colspan="3" style="text-align:center; color:var(--text-muted);">暂无资产</td></tr>`;

  $("grants-matrix-tbody").querySelectorAll("[data-grant-connect]").forEach((chk) => {
    chk.onchange = () => {
      const id = chk.dataset.grantConnect;
      const cur = state.tempGrants[id] || { connect: false, sftp: false };
      cur.connect = chk.checked;
      if (!cur.connect) cur.sftp = false;
      state.tempGrants[id] = cur;
      renderGrantsMatrix();
    };
  });
  $("grants-matrix-tbody").querySelectorAll("[data-grant-sftp]").forEach((chk) => {
    chk.onchange = () => {
      const id = chk.dataset.grantSftp;
      const cur = state.tempGrants[id] || { connect: true, sftp: false };
      cur.sftp = chk.checked;
      state.tempGrants[id] = cur;
    };
  });
}

/* Guardrail Rules Sandbox */
function evaluateCommandFilter(cmdLine) {
  const segments = cmdLine.split(/&&|\|\||;|\|/).map((s) => s.trim()).filter(Boolean);
  for (const seg of segments) {
    for (const rule of state.rules) {
      try {
        const rx = new RegExp(rule.pattern, "i");
        if (rx.test(seg)) {
          return { blocked: true, rule, segment: seg, segments };
        }
      } catch (_) {}
    }
  }
  return { blocked: false, segments };
}

function renderSandboxResult() {
  const cmd = $("sandbox-cmd-input").value;
  const box = $("sandbox-result-box");
  const res = evaluateCommandFilter(cmd);
  if (res.blocked) {
    box.className = "callout danger";
    box.innerHTML = `<strong>拦截结果: 已阻断（发送 Ctrl+C 中断）</strong> · 子命令 ${res.segments.length} 段 · 命中规则 <strong>${escapeHtml(res.rule.name)}</strong> (<span class="mono">${escapeHtml(res.segment)}</span>)`;
  } else {
    box.className = "callout";
    box.innerHTML = `<strong>放行结果: 允许放行</strong> · 已拆分子命令 (${res.segments.length} 段): <span class="mono">${escapeHtml(res.segments.join(" | ") || "(空)")}</span>`;
  }
}

function renderRulesTable() {
  $("rules-tbody").innerHTML = state.rules.map((r, idx) => `
    <tr>
      <td><strong>${escapeHtml(r.name)}</strong></td>
      <td class="mono" style="font-size:12px; color:var(--accent);">${escapeHtml(r.pattern)}</td>
      <td><span class="pill pill-red">${escapeHtml(formatRuleAction(r.action))}</span></td>
      <td><button class="btn btn-sm btn-danger" data-del-rule="${idx}">移除</button></td>
    </tr>`).join("") || `<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:24px;">当前无阻断规则</td></tr>`;

  $("rules-tbody").querySelectorAll("[data-del-rule]").forEach((b) => {
    b.onclick = () => {
      state.rules.splice(Number(b.dataset.delRule), 1);
      renderRulesTable();
      renderSandboxResult();
    };
  });
}

/* Command Palette */
function renderCmdkList() {
  const q = $("cmdk-input").value.trim().toLowerCase();
  const list = state.assets.filter((a) =>
    !q || a.name.toLowerCase().includes(q) || a.host.toLowerCase().includes(q) || (a.tags || []).some((t) => t.toLowerCase().includes(q))
  );
  if (state.cmdkSelected >= list.length) state.cmdkSelected = 0;
  $("cmdk-results").innerHTML = list.map((a, idx) => `
    <div class="cmdk-item ${idx === state.cmdkSelected ? "selected" : ""}" data-cmdk-asset="${escapeHtml(a.id)}">
      <div>
        <div style="font-weight:700;">${escapeHtml(a.name)}</div>
        <div class="mono" style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(a.host)}:${escapeHtml(a.port)} · ${(a.proxy_chain || []).length ? `${a.proxy_chain.length} 跳 ProxyJump` : "直连"}</div>
      </div>
      <span class="pill pill-green">Enter 连接</span>
    </div>`).join("") || `<div style="padding:14px; color:var(--text-muted); text-align:center;">未找到匹配资产</div>`;

  $("cmdk-results").querySelectorAll("[data-cmdk-asset]").forEach((el) => {
    el.onclick = () => {
      closeAllOverlays();
      openAssetTerminal(el.dataset.cmdkAsset);
    };
  });
}

/* Online Self-Update */
const UPDATE_PHASE_LABELS = {
  idle: "空闲",
  checking: "正在检查更新...",
  downloading: "正在下载发行包...",
  verifying: "正在校验 SHA-256...",
  extracting: "正在解压可执行文件...",
  installing: "正在校验并原子替换...",
  restarting: "正在等待服务重启...",
  failed: "更新失败",
};

function isActiveUpdatePhase(phase) {
  return ["checking", "downloading", "verifying", "extracting", "installing", "restarting"].includes(phase);
}

const OFFLINE_BACKEND_MSG = "无法连接 SSHWard 后端服务，请确认服务已启动或正在重启";

function isNetworkFetchError(err) {
  return err instanceof TypeError || /failed to fetch|networkerror|load failed/i.test(String(err?.message || ""));
}

async function fetchHealthzVersion() {
  try {
    const resp = await fetch("/healthz", { cache: "no-store" });
    if (!resp.ok) return false;
    const data = await resp.json();
    if (data?.version) {
      state.appVersion = String(data.version);
      const label = `v${state.appVersion}`;
      const verEl = $("sidebar-version");
      if (verEl) verEl.textContent = label;
      const loginVerEl = $("login-version");
      if (loginVerEl) loginVerEl.textContent = label;
    }
    const loginErr = $("login-error");
    if (loginErr && loginErr.textContent === OFFLINE_BACKEND_MSG) {
      loginErr.textContent = "";
    }
    return true;
  } catch (_) {
    const loginErr = $("login-error");
    if (!state.currentUser && loginErr && !loginErr.textContent) {
      loginErr.textContent = OFFLINE_BACKEND_MSG;
    }
    return false;
  }
}

function updateTopbarUpdateButton() {
  const btn = $("btn-check-update");
  if (!btn) return;
  if (state.updateInfo?.update_available && state.updateInfo?.latest_version) {
    btn.textContent = `⬆ 发现新版本 v${state.updateInfo.latest_version}`;
    btn.classList.add("btn-update-available");
  } else {
    btn.textContent = "⬆ 检查更新";
    btn.classList.remove("btn-update-available");
  }
}

function setUpdateModalLocked(locked) {
  state.updateModalLocked = locked;
  $("btn-update-close").disabled = locked;
  $("btn-update-modal-x").disabled = locked;
  $("btn-update-recheck").disabled = locked;
}

function renderUpdateProgress(status) {
  const panel = $("update-progress-panel");
  const errBox = $("update-error-box");
  if (!status || status.phase === "idle") {
    panel.classList.add("hidden");
    errBox.classList.add("hidden");
    setUpdateModalLocked(false);
    return;
  }

  panel.classList.remove("hidden");
  const active = isActiveUpdatePhase(status.phase);
  setUpdateModalLocked(active);

  $("update-phase-label").textContent = UPDATE_PHASE_LABELS[status.phase] || status.phase;
  $("update-status-message").textContent = status.message || "-";

  const dl = Number(status.downloaded_bytes || 0);
  const total = status.total_bytes ? Number(status.total_bytes) : null;
  let pct = 0;
  if (status.phase === "checking") pct = 8;
  else if (status.phase === "downloading") {
    pct = total && total > 0 ? Math.min(72, Math.max(12, Math.round((dl / total) * 70))) : 35;
  } else if (status.phase === "verifying") pct = 78;
  else if (status.phase === "extracting") pct = 86;
  else if (status.phase === "installing") pct = 94;
  else if (status.phase === "restarting") pct = 100;
  else if (status.phase === "failed") pct = 100;

  $("update-progress-fill").style.width = `${pct}%`;
  $("update-bytes-label").textContent = total
    ? `${formatBytes(dl)} / ${formatBytes(total)}`
    : (dl > 0 ? formatBytes(dl) : "-");

  if (status.error) {
    errBox.textContent = status.error;
    errBox.classList.remove("hidden");
  } else {
    errBox.classList.add("hidden");
  }

  if (active) {
    $("btn-update-apply").disabled = true;
  }
}

function renderUpdateModal() {
  const info = state.updateInfo;
  if (!info) return;

  $("update-current-ver").textContent = `v${info.current_version}`;
  $("update-latest-ver").textContent = info.latest_version ? `v${info.latest_version}` : "-";
  $("update-platform").textContent = info.platform || "-";

  const pill = $("update-avail-pill");
  if (info.update_available) {
    pill.textContent = "有新版本";
    pill.className = "pill pill-green";
  } else if (info.latest_version) {
    pill.textContent = "已是最新";
    pill.className = "pill pill-accent";
  } else {
    pill.textContent = "未知";
    pill.className = "pill";
  }

  const metaParts = [];
  if (info.asset_name) metaParts.push(info.asset_name);
  if (info.asset_size) metaParts.push(formatBytes(info.asset_size));
  if (info.published_at) metaParts.push(new Date(info.published_at).toLocaleString());
  $("update-meta-row").textContent = metaParts.join(" · ") || "-";

  $("update-notes-body").textContent = (info.release_notes || "").trim() || "该发行版未提供更新日志。";
  const link = $("update-release-link");
  if (info.release_url && /^https:\/\//i.test(info.release_url)) {
    link.href = info.release_url;
    link.classList.remove("hidden");
  } else {
    link.href = "#";
    link.classList.add("hidden");
  }

  const warnBox = $("update-warn-box");
  if (info.cannot_update_reason) {
    warnBox.textContent = info.cannot_update_reason;
    warnBox.classList.remove("hidden");
  } else {
    warnBox.classList.add("hidden");
  }

  const active = isActiveUpdatePhase(info.status?.phase);
  $("btn-update-apply").disabled = active || !(info.update_available && info.can_self_update);
  renderUpdateProgress(info.status);
}

async function checkForUpdates({ silent = false } = {}) {
  if (!silent) {
    $("update-notes-body").textContent = "正在连接发布服务器检查最新版本...";
    $("update-warn-box").classList.add("hidden");
    $("btn-update-apply").disabled = true;
  }
  try {
    const info = await api("/api/v1/system/update/check");
    state.updateInfo = info;
    updateTopbarUpdateButton();
    if (!silent) renderUpdateModal();
    if (isActiveUpdatePhase(info.status?.phase)) {
      startUpdatePolling();
    }
    return info;
  } catch (err) {
    if (!silent) {
      $("update-notes-body").textContent = `检查更新失败: ${err.message}`;
      showToast(`检查更新失败: ${err.message}`, "danger");
    }
    return null;
  }
}

function startRestartReconnectPoll(targetVersion) {
  if (state.updateRestartPollTimer) return;
  const previousVersion = state.appVersion || state.updateInfo?.current_version || "";
  state.updateSawDisconnect = false;
  let attempts = 0;

  state.updateRestartPollTimer = setInterval(async () => {
    attempts += 1;
    if (attempts > 60) {
      clearInterval(state.updateRestartPollTimer);
      state.updateRestartPollTimer = null;
      setUpdateModalLocked(false);
      $("update-error-box").textContent = "等待服务重启超时，请手动刷新页面或检查服务端状态。";
      $("update-error-box").classList.remove("hidden");
      return;
    }
    try {
      const resp = await fetch("/healthz", { cache: "no-store" });
      if (!resp.ok) {
        state.updateSawDisconnect = true;
        return;
      }
      const data = await resp.json();
      const newVer = data?.version ? String(data.version) : "";
      if ((newVer && newVer !== previousVersion) || (state.updateSawDisconnect && attempts >= 2)) {
        clearInterval(state.updateRestartPollTimer);
        state.updateRestartPollTimer = null;
        setUpdateModalLocked(false);
        showToast(`SSHWard 已更新至 v${targetVersion || newVer || "新版本"}，即将刷新页面`, "success");
        setTimeout(() => window.location.reload(), 600);
      }
    } catch (_) {
      state.updateSawDisconnect = true;
    }
  }, 1500);
}

function startUpdatePolling() {
  if (state.updatePollTimer) return;
  state.updatePollTimer = setInterval(async () => {
    try {
      const resp = await fetch("/api/v1/system/update/status", {
        headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
        cache: "no-store",
      });
      if (!resp.ok) {
        if (resp.status >= 500) {
          clearInterval(state.updatePollTimer);
          state.updatePollTimer = null;
          startRestartReconnectPoll(state.updateInfo?.latest_version || "");
        }
        return;
      }
      const status = await resp.json();
      if (state.updateInfo) state.updateInfo.status = status;
      renderUpdateProgress(status);

      if (status.phase === "restarting") {
        clearInterval(state.updatePollTimer);
        state.updatePollTimer = null;
        startRestartReconnectPoll(status.target_version || state.updateInfo?.latest_version || "");
      } else if (status.phase === "failed" || status.phase === "idle") {
        clearInterval(state.updatePollTimer);
        state.updatePollTimer = null;
        if (state.updateInfo) {
          $("btn-update-apply").disabled = !(state.updateInfo.update_available && state.updateInfo.can_self_update);
        }
      }
    } catch (_) {
      clearInterval(state.updatePollTimer);
      state.updatePollTimer = null;
      $("update-phase-label").textContent = "服务正在重启，等待重新上线...";
      $("update-status-message").textContent = "正在探测 /healthz 接口，服务恢复后将自动刷新页面。";
      startRestartReconnectPoll(state.updateInfo?.latest_version || "");
    }
  }, 1000);
}

async function openUpdateModal() {
  $("update-current-ver").textContent = state.appVersion ? `v${state.appVersion}` : "-";
  openModal("modal-update");
  await checkForUpdates({ silent: false });
}

/* Console Bootstrap */
async function enterConsole(user) {
  state.currentUser = user;
  $("login-view").classList.add("hidden");
  $("console-view").classList.remove("hidden");

  const isAdmin = user.role === "admin";
  document.querySelectorAll(".admin-only").forEach((el) => {
    el.classList.toggle("hidden", !isAdmin);
    if (el.classList.contains("nav-item")) el.disabled = !isAdmin;
  });

  $("sidebar-avatar").textContent = user.username.slice(0, 2).toUpperCase();
  $("sidebar-username").textContent = user.username;
  $("sidebar-role-text").textContent = `${isAdmin ? "Admin" : "Operator"} · ${user.totp_enabled ? "TOTP 2FA 已启用" : "密码登录"}`;

  fetchHealthzVersion();
  applyLayoutPanels();
  await switchView("workbench");
  if (isAdmin) {
    Promise.all([loadSessions(), loadAuditEvents()]).catch(() => {});
    checkForUpdates({ silent: true }).catch(() => {});
  }
}

/* Bind Events */
function bindEvents() {
  $("login-form").onsubmit = async (e) => {
    e.preventDefault();
    $("login-error").textContent = "";
    try {
      const data = await api("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("login-user").value.trim(),
          password: $("login-pass").value,
          totp_code: $("login-totp").value.trim() || null,
        }),
      });
      state.token = data.token;
      localStorage.setItem("sshward_token", state.token);
      $("login-pass").value = "";
      $("login-totp").value = "";
      await enterConsole(data.user);
    } catch (err) {
      $("login-error").textContent = isNetworkFetchError(err) ? OFFLINE_BACKEND_MSG : err.message;
    }
  };

  $("btn-change-password").onclick = () => {
    $("pwd-current").value = "";
    $("pwd-new").value = "";
    $("pwd-confirm").value = "";
    openModal("modal-password");
    setTimeout(() => $("pwd-current").focus(), 40);
  };
  $("form-password").onsubmit = async (e) => {
    e.preventDefault();
    const current_password = $("pwd-current").value;
    const new_password = $("pwd-new").value;
    const confirm_password = $("pwd-confirm").value;
    if (new_password.length < 6) {
      showToast("新密码长度至少 6 位", "danger");
      return;
    }
    if (new_password !== confirm_password) {
      showToast("两次输入的新密码不一致", "danger");
      return;
    }
    try {
      await api("/api/v1/auth/password", {
        method: "POST",
        body: JSON.stringify({ current_password, new_password }),
      });
      $("pwd-current").value = "";
      $("pwd-new").value = "";
      $("pwd-confirm").value = "";
      closeAllOverlays();
      showToast("密码修改成功，请妥善保管新密码", "success");
    } catch (err) {
      showToast(`修改密码失败: ${err.message}`, "danger");
    }
  };
  $("btn-logout").onclick = () => forceLogout("");

  // Theme & Accent Switcher + Chrome App Install
  $("btn-install-pwa").onclick = async () => {
    const promptEv = state.deferredInstallPrompt;
    if (!promptEv) return;
    try {
      await promptEv.prompt();
      const choice = await promptEv.userChoice;
      state.deferredInstallPrompt = null;
      if (choice?.outcome === "accepted") {
        $("btn-install-pwa").classList.add("hidden");
      }
    } catch (err) {
      showToast(`应用安装触发失败: ${err.message}`, "warn");
    }
  };
  $("btn-theme-menu").onclick = (e) => {
    e.stopPropagation();
    $("theme-popover").classList.toggle("hidden");
  };
  $("btn-check-update").onclick = () => openUpdateModal();
  $("btn-update-recheck").onclick = () => checkForUpdates({ silent: false });
  $("btn-update-close").onclick = closeAllOverlays;
  $("btn-update-modal-x").onclick = closeAllOverlays;
  $("btn-update-apply").onclick = async () => {
    try {
      $("btn-update-apply").disabled = true;
      const status = await api("/api/v1/system/update/apply", { method: "POST" });
      if (state.updateInfo) state.updateInfo.status = status;
      renderUpdateProgress(status);
      startUpdatePolling();
    } catch (err) {
      setUpdateModalLocked(false);
      if (state.updateInfo) {
        $("btn-update-apply").disabled = !(state.updateInfo.update_available && state.updateInfo.can_self_update);
      }
      showToast(`启动在线更新失败: ${err.message}`, "danger");
    }
  };
  document.querySelectorAll("[data-theme-mode]").forEach((btn) => {
    btn.onclick = () => applyTheme(btn.dataset.themeMode, state.themeAccent);
  });
  document.querySelectorAll("[data-theme-accent]").forEach((btn) => {
    btn.onclick = () => applyTheme(state.themeMode, btn.dataset.themeAccent);
  });

  $("btn-topbar-sidebar").onclick = () => {
    state.sidebarHidden = !state.sidebarHidden;
    applyLayoutPanels();
  };
  $("btn-toggle-asset-rail").onclick = () => {
    state.assetRailCollapsed = !state.assetRailCollapsed;
    applyLayoutPanels();
  };
  $("btn-auto-collapse").onclick = () => {
    state.autoCollapseOnInput = !state.autoCollapseOnInput;
    applyLayoutPanels();
    showToast(
      state.autoCollapseOnInput ? "已开启：终端输入聚焦时自动收起左侧栏" : "已关闭：终端输入时保持侧栏展开",
      "info"
    );
  };
  $("btn-toggle-maximize").onclick = toggleMaximizeTerminal;

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => switchView(btn.dataset.view);
  });

  $("btn-refresh-view").onclick = async () => {
    try {
      await refreshCurrentView();
      showToast("已刷新当前视图", "success");
    } catch (err) {
      showToast(err.message, "danger");
    }
  };

  $("backdrop").onclick = closeAllOverlays;
  document.querySelectorAll("[data-close-modal]").forEach((b) => (b.onclick = closeAllOverlays));
  document.querySelectorAll("[data-close-drawer]").forEach((b) => (b.onclick = closeAllOverlays));

  // Cmd+K
  $("btn-open-cmdk").onclick = () => {
    $("cmdk-input").value = "";
    state.cmdkSelected = 0;
    renderCmdkList();
    openModal("modal-cmdk");
    setTimeout(() => $("cmdk-input").focus(), 40);
  };
  $("cmdk-input").oninput = () => {
    state.cmdkSelected = 0;
    renderCmdkList();
  };
  $("cmdk-input").onkeydown = (e) => {
    const items = $("cmdk-results").querySelectorAll("[data-cmdk-asset]");
    if (!items.length) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      state.cmdkSelected = (state.cmdkSelected + 1) % items.length;
      renderCmdkList();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      state.cmdkSelected = (state.cmdkSelected - 1 + items.length) % items.length;
      renderCmdkList();
    } else if (e.key === "Enter") {
      e.preventDefault();
      items[state.cmdkSelected]?.click();
    }
  };

  document.addEventListener("click", (e) => {
    if (!$("term-context-menu").contains(e.target)) {
      hideTermContextMenu();
    }
    if (!$("theme-popover").contains(e.target) && e.target !== $("btn-theme-menu")) {
      $("theme-popover").classList.add("hidden");
    }
  });

  document.addEventListener("keydown", (e) => {
    const keyLower = e.key.toLowerCase();
    if ((e.metaKey || e.ctrlKey) && keyLower === "k") {
      if (!state.currentUser) return;
      e.preventDefault();
      $("btn-open-cmdk").click();
    } else if ((e.metaKey || e.ctrlKey) && e.key === "\\") {
      if (!state.currentUser) return;
      e.preventDefault();
      if (state.currentView === "workbench") {
        toggleMaximizeTerminal();
      } else {
        state.sidebarHidden = !state.sidebarHidden;
        applyLayoutPanels();
      }
    } else if (state.currentView === "workbench" && (e.ctrlKey || e.metaKey) && e.shiftKey && keyLower === "c") {
      e.preventDefault();
      handleTerminalCopy({ all: false });
    } else if (state.currentView === "workbench" && (e.ctrlKey || e.metaKey) && e.shiftKey && keyLower === "v") {
      e.preventDefault();
      triggerTerminalPaste();
    } else if (e.key === "Escape") {
      hideTermContextMenu();
      $("theme-popover").classList.add("hidden");
      closeAllOverlays();
    } else {
      const rt = state.activeTabAssetId ? state.terminals.get(state.activeTabAssetId) : null;
      if (shouldReconnectTerminalOnKeydown({
        key: e.key,
        ctrlKey: e.ctrlKey,
        metaKey: e.metaKey,
        altKey: e.altKey,
        shiftKey: e.shiftKey,
        repeat: e.repeat,
        isComposing: e.isComposing,
        keyCode: e.keyCode,
        status: rt?.status || "",
        currentView: state.currentView,
        hasActiveTab: Boolean(rt),
        hasOpenOverlay: hasOpenOverlay(),
        targetIsOtherControl: isOtherInteractiveControl(e.target),
      })) {
        e.preventDefault();
        reconnectActiveTerminal({ force: false });
      }
    }
  });

  // Workbench & Terminal
  $("wb-asset-search").oninput = (e) => {
    state.assetSearch = e.target.value;
    renderWorkbenchRail();
  };

  $("btn-toggle-sftp").onclick = () => {
    state.sftpOpen = !state.sftpOpen;
    renderWorkbenchTabsAndTerminal();
    if (state.sftpOpen && state.activeTabAssetId) {
      const existing = state.sftpState.get(state.activeTabAssetId);
      loadSftpDir(state.activeTabAssetId, existing?.cwd || "/");
    }
  };
  $("btn-close-sftp").onclick = () => {
    state.sftpOpen = false;
    renderWorkbenchTabsAndTerminal();
  };

  // Terminal Direct Interactive I/O (IME + Keyboard + Autocomplete + Copy/Paste)
  const ime = $("term-ime-input");
  let resizeTimer = null;
  if (typeof ResizeObserver !== "undefined" && $("term-output")) {
    const ro = new ResizeObserver(() => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => syncTerminalGridSize(false), 80);
    });
    ro.observe($("term-output"));
  }

  document.addEventListener("selectionchange", () => {
    const rt = state.terminals.get(state.activeTabAssetId);
    if (rt?.pendingRender && getTerminalSelectedText().length === 0) {
      renderTerminalLiveOnly();
    }
  });

  $("term-output").addEventListener("click", () => {
    hideTermContextMenu();
    if (state.activeTabAssetId && getTerminalSelectedText().length === 0) {
      focusTerminalIme();
    }
  });

  $("term-output").addEventListener("contextmenu", (e) => {
    if (!state.activeTabAssetId) return;
    e.preventDefault();
    const menu = $("term-context-menu");
    const hasSel = getTerminalSelectedText().length > 0;
    $("ctx-term-copy-sel").disabled = !hasSel;
    menu.classList.remove("hidden");
    const x = Math.min(e.clientX, window.innerWidth - 190);
    const y = Math.min(e.clientY, window.innerHeight - 170);
    menu.style.left = `${Math.max(8, x)}px`;
    menu.style.top = `${Math.max(8, y)}px`;
  });

  ime.addEventListener("focus", () => {
    state.termFocused = true;
    collapseForTerminalFocus();
    scheduleTerminalRender(state.terminals.get(state.activeTabAssetId));
  });

  ime.addEventListener("blur", () => {
    state.termFocused = false;
    scheduleTerminalRender(state.terminals.get(state.activeTabAssetId));
  });

  ime.addEventListener("compositionstart", () => {
    state.imeComposing = true;
  });

  ime.addEventListener("compositionend", (e) => {
    state.imeComposing = false;
    const txt = e.data || ime.value;
    ime.value = "";
    if (txt && sendRawToActiveTerminal(txt)) {
      const rt = state.terminals.get(state.activeTabAssetId);
      if (rt && !rt.tuiMode) {
        recordPrintableInput(rt, txt);
      }
      scheduleTerminalRender(rt, { forceScroll: true });
    }
  });

  ime.addEventListener("input", () => {
    if (state.imeComposing) return;
    const txt = ime.value;
    ime.value = "";
    if (!txt) return;
    if (sendRawToActiveTerminal(txt)) {
      const rt = state.terminals.get(state.activeTabAssetId);
      if (rt && !rt.tuiMode) {
        recordPrintableInput(rt, txt);
      }
      scheduleTerminalRender(rt, { forceScroll: true });
    }
  });

  ime.addEventListener("paste", (e) => {
    if (!state.activeTabAssetId) return;
    const txt = e.clipboardData?.getData("text/plain") || "";
    if (txt) {
      e.preventDefault();
      ime.value = "";
      handlePastedText(txt);
    }
  });

  ime.addEventListener("keydown", (e) => {
    if (state.imeComposing || e.isComposing || e.keyCode === 229) return;
    const rt = state.terminals.get(state.activeTabAssetId);
    if (!rt) return;

    const key = e.key;
    const keyLower = key.toLowerCase();

    // Global / clipboard shortcuts take priority
    if ((e.metaKey || e.ctrlKey) && (keyLower === "k" || key === "\\")) {
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && (keyLower === "c" || keyLower === "v")) {
      return;
    }
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && keyLower === "c" && getTerminalSelectedText().length > 0) {
      e.preventDefault();
      handleTerminalCopy({ all: false });
      return;
    }
    if (e.metaKey && !e.ctrlKey && keyLower === "v") {
      return; // let paste event fire naturally
    }

    // Ctrl+Space manually invokes suggestion popup (when not in TUI / sensitive mode)
    if (e.ctrlKey && !e.metaKey && !e.altKey && (e.code === "Space" || key === " ")) {
      e.preventDefault();
      if (state.suggestMode === "off") {
        showToast("当前命令联想已关闭，可在工具栏点击切换开启", "info");
        return;
      }
      if (rt.lineSyncBroken) {
        clearSuggestionsUI();
        showToast("当前行已交由远端补全或行内编辑，回车后恢复本地联想", "info");
        return;
      }
      if (!rt.tuiMode && !rt.sensitiveMode && !rt.lineContainsSecret && rt.status === "open") {
        scheduleSuggestionsUpdate(rt, { immediate: true, manual: true });
      }
      return;
    }

    const suggestAllowed = state.suggestMode !== "off"
      && !rt.tuiMode
      && !rt.sensitiveMode
      && !rt.lineContainsSecret
      && rt.status === "open";
    const hasSuggestList = suggestAllowed && state.suggestPopupOpen && !state.suggestDismissed && state.suggestItems.length > 0;
    const canAcceptGhost = suggestAllowed
      && !rt.lineSyncBroken
      && !rt.replMode
      && !state.suggestDismissed
      && rt.lineEchoConfirmed
      && Boolean(state.suggestItems[state.suggestIndex]?.suffix);

    if (hasSuggestList && e.altKey && (key === "ArrowDown" || key === "ArrowUp")) {
      e.preventDefault();
      const delta = key === "ArrowDown" ? 1 : -1;
      state.suggestIndex = (state.suggestIndex + delta + state.suggestItems.length) % state.suggestItems.length;
      renderSuggestPopup();
      scheduleTerminalRender(rt);
      return;
    }

    if (e.altKey && !e.ctrlKey && !e.metaKey && key === "Enter" && suggestAllowed && !state.suggestDismissed && state.suggestItems.length > 0) {
      if (hasSuggestList || canAcceptGhost) {
        e.preventDefault();
        acceptSuggestion(state.suggestItems[state.suggestIndex]);
        return;
      }
    }

    if (canAcceptGhost && !e.altKey && !e.ctrlKey && !e.metaKey && key === "ArrowRight") {
      e.preventDefault();
      acceptSuggestion(state.suggestItems[state.suggestIndex]);
      return;
    }

    if (
      suggestAllowed
      && !state.suggestDismissed
      && (state.suggestPopupOpen || (canAcceptGhost && state.suggestItems.length > 0))
      && key === "Escape"
    ) {
      e.preventDefault();
      e.stopPropagation();
      state.suggestDismissed = true;
      clearSuggestionsUI();
      scheduleTerminalRender(rt);
      return;
    }

    // Ctrl + letter control characters
    if (e.ctrlKey && !e.metaKey && !e.altKey && key.length === 1 && keyLower >= "a" && keyLower <= "z") {
      e.preventDefault();
      const code = keyLower.charCodeAt(0) - 96;
      sendRawToActiveTerminal(String.fromCharCode(code));
      if (code === 0x03 || code === 0x04 || code === 0x15) {
        resetInputLineState(rt, { clearSensitive: true });
        scheduleTerminalRender(rt);
      } else if (!rt.tuiMode && (code === 0x01 || code === 0x05 || code === 0x0b || code === 0x12 || code === 0x17)) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
      return;
    }

    if (key === "Enter") {
      e.preventDefault();
      e.stopPropagation();
      if (shouldReconnectTerminalOnKeydown({
        key,
        ctrlKey: e.ctrlKey,
        metaKey: e.metaKey,
        altKey: e.altKey,
        shiftKey: e.shiftKey,
        repeat: e.repeat,
        isComposing: e.isComposing,
        keyCode: e.keyCode,
        status: rt.status,
        currentView: state.currentView,
        hasActiveTab: true,
        hasOpenOverlay: hasOpenOverlay(),
        targetIsOtherControl: false,
      })) {
        reconnectActiveTerminal({ force: false });
        return;
      }
      if (rt.status !== "open") {
        return;
      }
      sendRawToActiveTerminal("\r");
      if (!rt.tuiMode) {
        if (!rt.sensitiveMode && !rt.lineContainsSecret && !rt.replMode) {
          const cmdToSave = (!rt.lineSyncBroken && rt.lineEchoConfirmed)
            ? rt.lineBuf
            : extractCommandFromPromptRow(rt.buffer.getCursorRowText(), rt.buffer.getCursorRowText());
          if (cmdToSave && !isSensitiveCommandLine(cmdToSave)) {
            saveCommandHistory(cmdToSave);
          }
        }
        resetInputLineState(rt, { clearSensitive: true });
        scheduleTerminalRender(rt, { forceScroll: true });
      }
    } else if (key === "Backspace") {
      e.preventDefault();
      sendRawToActiveTerminal("\x7f");
      if (!rt.tuiMode && !rt.sensitiveMode) {
        if (rt.lineBuf.length > 0) {
          const chars = [...rt.lineBuf];
          chars.pop();
          rt.lineBuf = chars.join("");
        }
        if (rt.echoQueue.length > 0) {
          rt.echoQueue.pop();
        }
        rt.lineContainsSecret = isSensitiveCommandLine(rt.lineBuf);
        if (!rt.lineBuf || rt.lineContainsSecret) {
          rt.lineEchoConfirmed = false;
          clearSuggestionsUI();
        } else if (!rt.lineSyncBroken && !state.suggestDismissed) {
          scheduleSuggestionsUpdate(rt);
        }
        scheduleTerminalRender(rt, { forceScroll: true });
      }
    } else if (key === "Tab") {
      // Tab 永久归还远端 Shell 原生补全
      e.preventDefault();
      sendRawToActiveTerminal("\t");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      sendRawToActiveTerminal("\x1b");
    } else if (key === "ArrowUp") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[A");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "ArrowDown") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[B");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "ArrowRight") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[C");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "ArrowLeft") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[D");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "Home") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[H");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "End") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[F");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "Delete") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[3~");
      if (!rt.tuiMode) {
        rt.lineSyncBroken = true;
        clearSuggestionsUI();
        scheduleTerminalRender(rt);
      }
    } else if (key === "PageUp") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[5~");
    } else if (key === "PageDown") {
      e.preventDefault();
      sendRawToActiveTerminal("\x1b[6~");
    }
  });

  $("btn-term-copy").onclick = () => handleTerminalCopy({ all: false });
  $("btn-term-paste").onclick = () => triggerTerminalPaste();
  $("ctx-term-copy-sel").onclick = () => {
    hideTermContextMenu();
    handleTerminalCopy({ all: false });
  };
  $("ctx-term-copy-all").onclick = () => {
    hideTermContextMenu();
    handleTerminalCopy({ all: true });
  };
  $("ctx-term-paste").onclick = () => {
    hideTermContextMenu();
    triggerTerminalPaste();
  };
  $("ctx-term-clear").onclick = () => {
    hideTermContextMenu();
    const rt = state.terminals.get(state.activeTabAssetId);
    if (!rt) return;
    rt.buffer.clear();
    resetInputLineState(rt, { clearSensitive: false });
    renderTerminalLiveOnly();
    focusTerminalIme();
  };

  $("paste-modal-text").addEventListener("input", updatePasteModalMeta);
  $("btn-paste-send-pty").onclick = () => {
    const ta = $("paste-modal-text");
    const raw = ta.value;
    if (!raw) {
      showToast("请先粘贴需要发送的内容", "warn");
      return;
    }
    let normalized = raw.replace(/\r\n/g, "\r").replace(/\n/g, "\r");
    if ($("paste-append-enter").checked && !normalized.endsWith("\r")) {
      normalized += "\r";
    }
    const rt = state.terminals.get(state.activeTabAssetId);
    const isSensitive = Boolean(
      rt && (rt.sensitiveMode || detectSensitivePrompt(rt.buffer.getRecentPromptContext()).sensitive),
    );
    if (sendRawToActiveTerminal(normalized)) {
      ta.value = "";
      updatePasteModalMeta();
      if (rt) {
        if (isSensitive) {
          enterSensitiveMode(rt, "prompt");
        } else if (!rt.tuiMode) {
          rt.lineSyncBroken = true;
          clearSuggestionsUI();
        }
      }
      closeAllOverlays();
      focusTerminalIme();
      showToast(isSensitive ? "已向终端发送内容" : `已向终端发送 ${raw.length} 个字符`, "success");
    }
  };
  $("btn-term-ctrlc").onclick = () => {
    const rt = state.terminals.get(state.activeTabAssetId);
    if (rt?.ws && rt.ws.readyState === WebSocket.OPEN) {
      rt.ws.send(new Uint8Array([0x03]));
      resetInputLineState(rt, { clearSensitive: true });
      scheduleTerminalRender(rt);
      focusTerminalIme();
    }
  };
  $("btn-term-reconnect").onclick = () => {
    reconnectActiveTerminal({ force: true });
  };
  $("btn-term-disconnect").onclick = () => {
    const assetId = state.activeTabAssetId;
    const rt = assetId ? state.terminals.get(assetId) : null;
    if (!rt) return;
    if (rt.ws) {
      try { rt.ws.close(); } catch (_) {}
    } else if (rt.status === "connecting") {
      rt.connectSeq = (rt.connectSeq || 0) + 1;
      rt.status = "closed";
      rt.tuiMode = false;
      rt.forceScrollBottom = true;
      resetInputLineState(rt, { clearSensitive: true });
      rt.buffer.writeSystemLine("[SSHWard] 已取消当前建连。按 Enter 键可直接重新连接。", "warn");
      renderWorkbenchAll();
    }
    focusTerminalIme();
  };

  // Suggest mode switcher & Linked SFTP
  $("btn-toggle-suggest").onclick = () => {
    const rt = state.terminals.get(state.activeTabAssetId);
    if (rt?.sensitiveMode) {
      showToast("当前处于密码/口令输入保护状态，已自动禁止命令联想", "warn");
      return;
    }
    const idx = SUGGEST_MODES.indexOf(state.suggestMode);
    state.suggestMode = SUGGEST_MODES[(idx + 1) % SUGGEST_MODES.length];
    saveSuggestMode(state.suggestMode);
    state.suggestDismissed = false;
    applyLayoutPanels();
    scheduleSuggestionsUpdate(rt, { immediate: true });
    scheduleTerminalRender(rt);
    const labelMap = {
      popup: "已切换为「行内 + 停顿浮窗」联想（→ / Alt+Enter 采纳，Tab 归还远端）",
      ghost: "已切换为「仅行内幽灵提示」（→ 采纳，Ctrl+Space 展开列表）",
      off: "已关闭本地命令联想",
    };
    showToast(labelMap[state.suggestMode], "info");
  };

  $("btn-sftp-refresh").onclick = () => {
    if (!state.activeTabAssetId) return;
    const cwd = state.sftpState.get(state.activeTabAssetId)?.cwd || "/";
    loadSftpDir(state.activeTabAssetId, cwd);
  };
  $("btn-sftp-go").onclick = () => {
    if (!state.activeTabAssetId) return;
    loadSftpDir(state.activeTabAssetId, $("sftp-path-input").value.trim() || "/");
  };
  $("btn-sftp-upload").onclick = () => $("sftp-file-input").click();
  $("sftp-file-input").onchange = async (e) => {
    const file = e.target.files?.[0];
    const assetId = state.activeTabAssetId;
    if (!file || !assetId) return;
    const cwd = state.sftpState.get(assetId)?.cwd || "/";
    const fullPath = `${cwd.replace(/\/$/, "")}/${file.name}`;
    try {
      await api(`/api/v1/sftp/${encodeURIComponent(assetId)}/upload?path=${encodeURIComponent(fullPath)}`, {
        method: "POST",
        body: file,
      });
      showToast(`已上传 ${fullPath}`, "success");
      await loadSftpDir(assetId, cwd);
    } catch (err) {
      showToast(`上传失败: ${err.message}`, "danger");
    } finally {
      $("sftp-file-input").value = "";
    }
  };

  // Audits & Player
  document.querySelectorAll("[data-audit-tab]").forEach((btn) => {
    btn.onclick = () => {
      state.auditSubtab = btn.dataset.auditTab;
      document.querySelectorAll("[data-audit-tab]").forEach((b) => b.classList.toggle("active", b === btn));
      $("audit-player-panel").classList.toggle("hidden", state.auditSubtab !== "player");
      $("audit-events-panel").classList.toggle("hidden", state.auditSubtab !== "events");
    };
  });
  $("event-filter-type").onchange = renderAuditEvents;
  $("audit-retention-days").oninput = () => {
    const val = Number($("audit-retention-days").value);
    syncAuditPresetButtons(Number.isFinite(val) ? val : -1);
  };
  document.querySelectorAll("[data-retention-preset]").forEach((btn) => {
    btn.onclick = () => {
      const days = Number(btn.dataset.retentionPreset);
      $("audit-retention-days").value = String(days);
      syncAuditPresetButtons(days);
    };
  });
  $("btn-save-audit-settings").onclick = async () => {
    const enabled = Boolean($("audit-enabled-toggle").checked);
    const rawDays = $("audit-retention-days").value.trim();
    const retention_days = Number(rawDays);
    if (!Number.isInteger(retention_days) || retention_days < 0 || retention_days > 3650) {
      showToast("有效时间须为 0 ~ 3650 的整数（0 表示永久保留）", "danger");
      return;
    }
    try {
      const res = await api("/api/v1/audits/settings", {
        method: "PUT",
        body: JSON.stringify({ enabled, retention_days }),
      });
      state.auditSettings = {
        enabled: Boolean(res.enabled),
        retention_days: Number(res.retention_days),
      };
      renderAuditSettings();
      renderAuditRecordList();
      const purgedMsg = res.purged_files > 0 ? `，已清理 ${res.purged_files} 个过期录像` : "";
      showToast(
        `录像策略已保存: ${res.enabled ? "已启用" : "已关闭"} / ${res.retention_days === 0 ? "永久保留" : `${res.retention_days} 天`}${purgedMsg}`,
        "success",
      );
      if (state.currentUser?.role === "admin") {
        await loadAuditEvents();
      }
    } catch (err) {
      showToast(`保存录像策略失败: ${err.message}`, "danger");
    }
  };
  $("btn-player-play").onclick = () => {
    if (!state.parsedCast) return;
    if (state.playerTime >= state.parsedCast.duration) state.playerTime = 0;
    state.playerPlaying = !state.playerPlaying;
    renderPlayerFrame();
  };
  $("btn-player-reset").onclick = () => {
    state.playerPlaying = false;
    state.playerTime = 0;
    renderPlayerFrame();
  };
  $("player-scrubber").oninput = (e) => {
    state.playerTime = parseFloat(e.target.value);
    renderPlayerFrame();
  };
  document.querySelectorAll(".speed-btn").forEach((btn) => {
    btn.onclick = () => {
      state.playerSpeed = Number(btn.dataset.speed);
      document.querySelectorAll(".speed-btn").forEach((b) => b.classList.toggle("btn-toggle-active", b === btn));
    };
  });
  $("btn-toggle-raw-cast").onclick = () => {
    state.playerRaw = !state.playerRaw;
    $("cast-screen").classList.toggle("hidden", state.playerRaw);
    $("cast-raw-box").classList.toggle("hidden", !state.playerRaw);
    $("btn-toggle-raw-cast").textContent = state.playerRaw ? "返回终端视图" : "查看 .cast JSONL";
  };

  // Assets Drawer
  $("btn-new-asset").onclick = () => openAssetDrawer(null);
  document.querySelectorAll("[data-asset-cred-mode]").forEach((btn) => {
    btn.onclick = () => setAssetCredMode(btn.dataset.assetCredMode);
  });
  $("asset-cred-kind").onchange = syncAssetInlineCredTypeUi;
  $("asset-terminal-lang-mode").onchange = syncAssetTerminalLangUi;
  $("btn-add-hop").onclick = () => {
    const hopId = $("asset-add-hop-select").value;
    if (!hopId) return;
    const curId = $("asset-edit-id").value;
    const hopAsset = getAsset(hopId);
    if (curId && (hopAsset?.proxy_chain || []).includes(curId)) {
      showToast("检测到 ProxyJump 循环依赖，不可添加该跳板", "danger");
      return;
    }
    state.editingHops.push(hopId);
    renderHopBuilder();
  };
  $("btn-save-asset").onclick = async () => {
    const id = $("asset-edit-id").value;
    const name = $("asset-name").value.trim();
    const host = $("asset-host").value.trim();
    const port = Number($("asset-port").value);
    const tags = $("asset-tags").value.split(",").map((s) => s.trim()).filter(Boolean);
    if (!name || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      showToast("请完整填写资产名称、主机地址和有效端口 (1-65535)", "danger");
      return;
    }

    const langMode = $("asset-terminal-lang-mode").value;
    let terminal_lang = null;
    if (langMode === "disable") {
      terminal_lang = "";
    } else if (langMode === "custom") {
      const customLang = $("asset-terminal-lang").value.trim();
      if (!customLang || !/^[A-Za-z0-9._@-]+$/.test(customLang)) {
        showToast("请填写有效的终端 Locale（仅允许字母、数字及 ._@-）", "danger");
        return;
      }
      terminal_lang = customLang;
    }

    const payload = {
      name,
      host,
      port,
      proxy_chain: state.editingHops,
      tags,
      terminal_lang,
    };

    if (state.assetCredMode === "inline") {
      const auth_type = $("asset-cred-kind").value;
      const username = $("asset-cred-username").value.trim();
      const credName = $("asset-cred-name").value.trim();
      const secret = auth_type === "password"
        ? $("asset-cred-password").value
        : $("asset-cred-private-key").value;
      const passphrase = auth_type === "private_key"
        ? ($("asset-cred-passphrase").value || null)
        : null;
      const secretMissing = auth_type === "password" ? !secret : !secret.trim();
      if (!username || secretMissing) {
        showToast(
          auth_type === "password"
            ? "请填写 SSH 登录用户名与登录密码"
            : "请填写 SSH 登录用户名与私钥 PEM 内容",
          "danger",
        );
        return;
      }
      payload.credential = {
        name: credName || null,
        auth_type,
        username,
        secret,
        passphrase,
      };
    } else {
      const credential_id = $("asset-cred-select").value;
      if (!credential_id) {
        showToast("请选择已有凭证，或切换至“直接填写凭证”", "danger");
        return;
      }
      payload.credential_id = credential_id;
    }

    try {
      if (id) {
        await api(`/api/v1/assets/${encodeURIComponent(id)}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        showToast(`已更新资产 ${name}`, "success");
      } else {
        await api("/api/v1/assets", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        showToast(`已创建资产 ${name}`, "success");
      }
      resetAssetInlineCredFields();
      closeAllOverlays();
      await Promise.all([loadCredentials(), loadAssets()]);
    } catch (err) {
      showToast(`保存资产失败: ${err.message}`, "danger");
    }
  };

  // Vault Drawer
  $("cred-kind").onchange = syncCredFormTypeUi;
  $("btn-new-cred").onclick = () => {
    $("drawer-cred-title").textContent = "新增凭证 (独立 DEK 加密)";
    $("cred-edit-id").value = "";
    $("cred-orig-kind").value = "";
    $("cred-name").value = "";
    $("cred-kind").value = "private_key";
    $("cred-kind").disabled = false;
    $("cred-username").value = "";
    $("cred-secret").value = "";
    $("cred-passphrase").value = "";
    syncCredFormTypeUi();
    openDrawer("drawer-cred");
  };
  $("btn-save-cred").onclick = async () => {
    const id = $("cred-edit-id").value;
    const origKind = $("cred-orig-kind").value;
    const name = $("cred-name").value.trim();
    const auth_type = $("cred-kind").value;
    const username = $("cred-username").value.trim();
    const secret = $("cred-secret").value;
    const passphrase = $("cred-passphrase").value;
    const switchingType = Boolean(id && origKind && auth_type !== origKind);
    if (!name || !username || (!id && !secret.trim()) || (switchingType && !secret.trim())) {
      showToast(
        switchingType ? "切换认证方式后请重新填写对应的密码或私钥内容" : "请填写凭证名称、SSH 用户名与密钥内容",
        "danger",
      );
      return;
    }
    try {
      if (id) {
        await api(`/api/v1/credentials/${encodeURIComponent(id)}`, {
          method: "PUT",
          body: JSON.stringify({
            name,
            auth_type,
            username,
            secret: secret || null,
            passphrase: auth_type === "password" ? null : (passphrase || null),
          }),
        });
        showToast(`凭证 ${name} 已更新并驱逐关联连接池`, "success");
      } else {
        await api("/api/v1/credentials", {
          method: "POST",
          body: JSON.stringify({
            name,
            auth_type,
            username,
            secret,
            passphrase: auth_type === "password" ? null : (passphrase || null),
          }),
        });
        showToast(`凭证 ${name} 已加密入库`, "success");
      }
      $("cred-secret").value = "";
      $("cred-passphrase").value = "";
      closeAllOverlays();
      await loadCredentials();
    } catch (err) {
      showToast(`保存凭证失败: ${err.message}`, "danger");
    }
  };

  // Users & Grants
  $("grants-search").oninput = renderGrantsMatrix;
  $("btn-grants-select-all").onclick = () => {
    state.assets.forEach((a) => {
      state.tempGrants[a.id] = { connect: true, sftp: state.tempGrants[a.id]?.sftp || false };
    });
    renderGrantsMatrix();
  };
  $("btn-save-grants").onclick = async () => {
    const userId = state.editingGrantsUserId;
    if (!userId) return;
    const grants = Object.entries(state.tempGrants)
      .filter(([, g]) => g.connect)
      .map(([asset_id, g]) => ({ asset_id, allow_sftp: Boolean(g.sftp) }));
    try {
      await api(`/api/v1/users/${encodeURIComponent(userId)}/grants`, {
        method: "PUT",
        body: JSON.stringify({ grants }),
      });
      closeAllOverlays();
      showToast("资产授权矩阵已保存", "success");
    } catch (err) {
      showToast(`保存授权失败: ${err.message}`, "danger");
    }
  };

  $("btn-new-user").onclick = () => {
    $("new-user-name").value = "";
    $("new-user-pass").value = "";
    $("new-user-role").value = "operator";
    $("new-user-totp").checked = false;
    openDrawer("drawer-new-user");
  };
  $("btn-save-new-user").onclick = async () => {
    const username = $("new-user-name").value.trim();
    const password = $("new-user-pass").value;
    const role = $("new-user-role").value;
    const enable_totp = $("new-user-totp").checked;
    if (!username || password.length < 6) {
      showToast("用户名不能为空且密码不少于 6 位", "danger");
      return;
    }
    try {
      const resp = await api("/api/v1/users", {
        method: "POST",
        body: JSON.stringify({ username, password, role, enable_totp }),
      });
      closeAllOverlays();
      await loadUsers();
      if (resp.totp_secret_base32) {
        openConfirmModal({
          title: `用户 ${resp.user.username} 已创建（请保存 TOTP 密钥）`,
          bodyHtml: `<div class="callout">Base32 Secret: <strong class="mono">${escapeHtml(resp.totp_secret_base32)}</strong><br/>请将其录入验证器 App，关闭后不可再次查看。</div>`,
          confirmLabel: "我已妥善保存",
          showCancel: false,
        });
      } else {
        showToast(`已创建用户 ${resp.user.username}`, "success");
      }
    } catch (err) {
      showToast(`创建用户失败: ${err.message}`, "danger");
    }
  };

  // Rules Sandbox
  $("sandbox-cmd-input").oninput = renderSandboxResult;
  $("btn-hot-reload-rules").onclick = async () => {
    try {
      const res = await api("/api/v1/security/rules", {
        method: "PUT",
        body: JSON.stringify(state.rules),
      });
      showToast(`已热更新 ${res.rule_count} 条高危拦截规则`, "success");
      await loadRules();
    } catch (err) {
      showToast(`热更新失败: ${err.message}`, "danger");
    }
  };
  $("btn-add-rule").onclick = () => {
    openConfirmModal({
      title: "添加命令拦截规则",
      bodyHtml: `
        <div class="form-group">
          <label class="form-label">规则名称</label>
          <input type="text" id="new-rule-name" placeholder="例如 block-iptables" />
        </div>
        <div class="form-group">
          <label class="form-label">正则模式 (Rust regex 语法)</label>
          <input type="text" id="new-rule-regex" class="mono" placeholder="(?:^|\\s)iptables\\s+-F" />
        </div>`,
      confirmLabel: "添加到草稿列表",
      onConfirm: () => {
        const name = $("new-rule-name").value.trim();
        const pattern = $("new-rule-regex").value.trim();
        if (!name || !pattern) return;
        state.rules.push({ name, pattern, action: "block" });
        renderRulesTable();
        renderSandboxResult();
        showToast("已添加到列表，请点击“保存并热更新”使其在服务端生效", "info");
      },
    });
  };
}

/* Timers */
setInterval(() => {
  document.querySelectorAll("[data-ses-started]").forEach((cell) => {
    cell.textContent = formatDurationSec(cell.dataset.sesStarted);
  });
}, 1000);

setInterval(() => {
  if (!state.playerPlaying || !state.parsedCast) return;
  state.playerTime += 0.1 * state.playerSpeed;
  if (state.playerTime >= state.parsedCast.duration) {
    state.playerTime = state.parsedCast.duration;
    state.playerPlaying = false;
  }
  renderPlayerFrame();
}, 100);

function initPwaSupport() {
  const standaloneQuery = window.matchMedia("(display-mode: standalone)");
  const wcoQuery = window.matchMedia("(display-mode: window-controls-overlay)");
  const syncWcoInsets = () => {
    const root = document.documentElement;
    const wco = navigator.windowControlsOverlay;
    if (wco?.visible && typeof wco.getTitlebarAreaRect === "function") {
      const rect = wco.getTitlebarAreaRect();
      if (rect && rect.width > 0) {
        const leftInset = Math.max(0, Math.round(rect.x || 0));
        const rightInset = Math.max(0, Math.round(window.innerWidth - ((rect.x || 0) + rect.width)));
        const barHeight = Math.max(0, Math.round(rect.height || 0));
        root.classList.add("pwa-wco-active");
        root.style.setProperty("--wco-inset-left", `${leftInset}px`);
        root.style.setProperty("--wco-inset-right", `${rightInset}px`);
        root.style.setProperty("--wco-bar-height", `${barHeight}px`);
        return;
      }
    }
    root.classList.remove("pwa-wco-active");
    root.style.removeProperty("--wco-inset-left");
    root.style.removeProperty("--wco-inset-right");
    root.style.removeProperty("--wco-bar-height");
  };
  const syncStandaloneFlag = () => {
    const isStandalone = Boolean(
      standaloneQuery.matches || wcoQuery.matches || window.navigator.standalone === true,
    );
    document.documentElement.classList.toggle("pwa-standalone", isStandalone);
    if (isStandalone) {
      $("btn-install-pwa")?.classList.add("hidden");
    }
    syncWcoInsets();
  };
  syncStandaloneFlag();
  standaloneQuery.addEventListener?.("change", syncStandaloneFlag);
  wcoQuery.addEventListener?.("change", syncStandaloneFlag);
  navigator.windowControlsOverlay?.addEventListener?.("geometrychange", syncWcoInsets);
  window.addEventListener("resize", syncWcoInsets);

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    state.deferredInstallPrompt = e;
    if (!document.documentElement.classList.contains("pwa-standalone")) {
      $("btn-install-pwa")?.classList.remove("hidden");
    }
  });

  window.addEventListener("appinstalled", () => {
    state.deferredInstallPrompt = null;
    $("btn-install-pwa")?.classList.add("hidden");
    showToast("SSHWard 已安装为桌面应用", "success");
  });
}

/* Boot */
applyTheme(state.themeMode, state.themeAccent);
initPwaSupport();
bindEvents();
fetchHealthzVersion();
if (state.token) {
  api("/api/v1/auth/me")
    .then((user) => enterConsole(user))
    .catch((err) => {
      if (isNetworkFetchError(err)) {
        const loginErr = $("login-error");
        if (loginErr) loginErr.textContent = OFFLINE_BACKEND_MSG;
        return;
      }
      forceLogout("");
    });
}

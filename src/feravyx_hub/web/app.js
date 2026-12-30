/* FERAVYX Agent Hub: agents, projects, instructions and reports. */
(() => {
  "use strict";

  const BASE = window.location.pathname.startsWith("/agenthub") ? "/agenthub" : "";
  const PALETTE = {
    antigravity: "#4B4ACF", claude_01: "#C2410C", claude_02: "#D7264F", codex: "#0E7C86",
    chatgpt: "#13804A", gemini: "#1A6EDB",
  };
  const EXTRA_COLOURS = ["#7C3AED", "#B45309", "#0369A1", "#BE185D", "#4D7C0F"];
  const DONE = new Set(["completed", "cancelled", "failed", "rejected"]);
  const APPROVALS = [
    ["deploy", "Deploying to production"], ["github", "Posting to GitHub"], ["paid", "Creating paid resources"],
    ["delete", "Deleting files or data"], ["secrets", "Using passwords or keys"],
  ];
  const STEP_LABELS = ["Build", "Verify", "Review", "Accept"];

  const state = {
    csrf: "", me: null, status: null, projects: [], reports: [],
    tab: "instructions", open: null, draft: null, draftFor: null, confirmDelete: false,
    timer: null, busy: false,
  };
  const $ = (id) => document.getElementById(id);

  // ---------------- Small helpers ----------------
  // Minimal, safe Markdown for instructions and reports: everything is escaped first, then only
  // headings, bold, inline code and code blocks get markup. No links or HTML from the text survive.
  function md(v) {
    let inFence = false;
    return esc(v).split("\n").map((line) => {
      if (/^\s*```/.test(line)) { inFence = !inFence; return null; }
      if (inFence) return `<code>${line}</code>`;
      const h = line.match(/^(#{1,4})\s+(.*)$/);
      let out = h ? `<b class="md-h">${h[2]}</b>` : line.replace(/^(\s*)[-*]\s+/, "$1\u2022 ");
      out = out.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>");
      return out;
    }).filter((l) => l !== null).join("\n");
  }
  const esc = (v) => String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  function when(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    const s = Math.round((Date.now() - d.getTime()) / 1000);
    if (s >= 0 && s < 60) return "just now";
    if (s >= 60 && s < 3600) return `${Math.floor(s / 60)} min ago`;
    const sameDay = new Date().toDateString() === d.toDateString();
    return sameDay ? `Today ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
      : d.toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  }
  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $("toast-region").appendChild(el);
    setTimeout(() => el.remove(), kind === "error" ? 6000 : 3000);
  }
  const icon = {
    chevron: '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 18 6-6-6-6"/></svg>',
    back: '<svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>',
    plus: '<svg aria-hidden="true" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
    sliders: '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/></svg>',
    arrow: '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
    check: '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#13804A" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5L20 7"/></svg>',
    x: '<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M6 6l12 12M18 6 6 18"/></svg>',
  };

  // ---------------- API ----------------
  async function api(method, path, body = null, { retried = false } = {}) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 20000);
    const headers = { Accept: "application/json" };
    if (body !== null) headers["Content-Type"] = "application/json";
    if (state.csrf && method !== "GET") headers["X-CSRF-Token"] = state.csrf;
    let resp, data = {};
    try {
      resp = await fetch(`${BASE}${path}`, {
        method, headers, credentials: "include", signal: ctl.signal,
        body: body !== null ? JSON.stringify(body) : undefined,
      });
      const text = await resp.text();
      try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text }; }
    } catch (err) {
      throw new Error(err && err.name === "AbortError" ? "The Hub did not answer within 20 seconds. Please try again." : "Cannot reach the Hub.");
    } finally {
      clearTimeout(timer);
    }
    if (!resp.ok) {
      // A sensitive action needs a fresh passkey check: ask once, then retry.
      if (resp.status === 403 && data.error === "passkey_required" && !retried && state.me && state.me.has_passkeys) {
        await passkeyStepUp();
        return api(method, path, body, { retried: true });
      }
      const err = new Error(data.message || data.error || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.code = data.error || "";
      throw err;
    }
    return data;
  }

  async function act(btn, label, fn, okMsg) {
    if (btn && btn.disabled) return undefined;
    const html = btn ? btn.innerHTML : "";
    if (btn) { btn.disabled = true; btn.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>${esc(label)}</span>`; }
    try {
      const res = await fn();
      if (okMsg) toast(okMsg);
      return res;
    } catch (err) {
      if (err && err.status === 401) { showAuth("Your session ended. Please sign in again."); return undefined; }
      toast((err && err.message) || "Something went wrong.", "error");
      return undefined;
    } finally {
      if (btn && btn.isConnected) { btn.disabled = false; btn.innerHTML = html; }
    }
  }

  // ---------------- Passkeys (WebAuthn) ----------------
  function b64ToBuf(s) {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
    const a = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a.buffer;
  }
  function bufToB64(buf) {
    let bin = "";
    for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function requirePasskeySupport() {
    if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
    if (/^(127\.0\.0\.1|\[::1\])$/.test(window.location.hostname)) {
      throw new Error("Passkeys do not work on 127.0.0.1. Use password sign-in here, or open the Hub on feravyx.com.");
    }
  }
  async function getAssertion(begin) {
    const o = begin.options;
    o.challenge = b64ToBuf(o.challenge);
    if (Array.isArray(o.allowCredentials)) o.allowCredentials = o.allowCredentials.map((c) => ({ ...c, id: b64ToBuf(c.id) }));
    const cred = await navigator.credentials.get({ publicKey: o });
    if (!cred) throw new Error("Passkey check was cancelled.");
    return {
      challenge_id: begin.challenge_id, credential_id: cred.id,
      client_data_json: bufToB64(cred.response.clientDataJSON),
      authenticator_data: bufToB64(cred.response.authenticatorData),
      signature: bufToB64(cred.response.signature),
    };
  }
  async function createCredential(begin) {
    const o = begin.options;
    o.challenge = b64ToBuf(o.challenge);
    o.user = { ...o.user, id: b64ToBuf(o.user.id) };
    if (Array.isArray(o.excludeCredentials)) o.excludeCredentials = o.excludeCredentials.map((c) => ({ ...c, id: b64ToBuf(c.id) }));
    const cred = await navigator.credentials.create({ publicKey: o });
    if (!cred) throw new Error("Passkey creation was cancelled.");
    return {
      challenge_id: begin.challenge_id,
      client_data_json: bufToB64(cred.response.clientDataJSON),
      attestation_object: bufToB64(cred.response.attestationObject),
    };
  }
  async function signInWithPasskey(btn) {
    await act(btn, "Checking passkey…", async () => {
      requirePasskeySupport();
      const begin = await api("POST", "/api/v1/auth/passkey/login/begin", {});
      const done = await api("POST", "/api/v1/auth/passkey/login/complete", await getAssertion(begin));
      state.csrf = done.csrf_token || "";
      await enterApp();
    }, "Signed in for 7 days");
  }
  async function passkeyStepUp() {
    requirePasskeySupport();
    const begin = await api("POST", "/api/v1/auth/passkey/step-up/begin", { purpose: "step_up" }, { retried: true });
    await api("POST", "/api/v1/auth/passkey/step-up/complete", await getAssertion(begin), { retried: true });
  }
  async function enrollPasskey(btn, enrollmentToken, after = openHubSettings) {
    await act(btn, "Creating passkey…", async () => {
      requirePasskeySupport();
      const begin = await api("POST", "/api/v1/auth/passkey/register/begin", { label: "Passkey", enrollment_token: enrollmentToken || "" });
      const done = await api("POST", "/api/v1/auth/passkey/register/complete", { ...(await createCredential(begin)), label: "Passkey" });
      await loadMe();
      showRecoveryCodes(done.recovery_codes, after);
    }, "Passkey added");
  }
  // Recovery codes are returned once, when the first passkey is added. They are shown here and never stored.
  function showRecoveryCodes(codes, after) {
    if (!codes || !codes.length) { after(); return; }
    openSheet("Save your recovery codes", `
      <p class="help">If you lose your passkey, your password and one of these codes let you add a new one. Each code works once. Write them down or keep them in a password manager. They will not be shown again.</p>
      <div class="glass codes">${codes.map((c) => `<code>${esc(c)}</code>`).join("")}</div>
      <button class="btn btn-dark" type="button" id="btn-codes-saved">I have saved them</button>`, (body) => {
      body.querySelector("#btn-codes-saved").onclick = () => { closeSheet(); after(); };
    }, { locked: true });
  }

  // ---------------- Auth views ----------------
  function showAuth(msg = "") {
    if (state.timer) clearInterval(state.timer);
    $("app-shell").classList.add("hidden");
    closeUnlockedSheet();
    $("auth-view").classList.remove("hidden");
    // On the owner's own computer the password signs in; on the public site it is only for first-time setup
    // (the server refuses it once a passkey exists).
    const local = ["127.0.0.1", "[::1]"].includes(window.location.hostname);
    $("password-summary").textContent = local ? "Password sign-in (this computer only)" : "First-time setup with a password";
    $("setup-panel").classList.add("hidden");
    $("btn-passkey-signin").classList.remove("hidden");
    $("auth-sub").textContent = "Sign in with your passkey. You stay signed in for 7 days.";
    $("auth-error").textContent = msg;
    $("auth-error").classList.toggle("hidden", !msg);
  }
  async function loadMe() {
    state.me = await api("GET", "/api/v1/auth/me");
    state.csrf = state.me.csrf_token || state.csrf;
  }
  async function enterApp() {
    await loadMe();
    if (state.me.actor_type !== "owner") throw new Error("This page is for the owner account.");
    if (state.me.passkey_required && !state.me.has_passkeys) { showSetup(); return; }
    $("auth-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    await refresh();
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(() => { if (!document.hidden && !isEditing()) refresh(); }, 10000);
  }
  // Signed in with the password but no passkey exists yet: the only thing to do is add one.
  function showSetup() {
    showAuth();
    $("setup-panel").classList.remove("hidden");
    $("btn-passkey-signin").classList.add("hidden");
    $("auth-sub").textContent = "Signed in with your password. One step left.";
    $("password-signin").open = false;
  }
  async function signOut(btn, everywhere = false) {
    await act(btn, "Signing out…", async () => {
      try { await api("POST", everywhere ? "/api/v1/auth/logout-everywhere" : "/api/v1/auth/logout", {}); } catch { /* already signed out */ }
      state.csrf = ""; state.me = null;
      showAuth();
    }, "Signed out");
  }

  // ---------------- Data ----------------
  async function refresh() {
    try {
      const [st, pr, rep] = await Promise.all([
        api("GET", "/api/v1/supervisor/status"),
        api("GET", "/api/v1/projects"),
        api("GET", "/api/v1/reports"),
      ]);
      state.status = st;
      state.projects = pr.projects || [];
      state.reports = rep.reports || [];
      render();
    } catch (err) {
      if (err.status === 401 || err.status === 403) showAuth(err.status === 403 ? err.message : "Please sign in.");
      else toast(err.message, "error");
    }
  }
  const isEditing = () => routeParts()[0] === "project" || !$("sheet-backdrop").classList.contains("hidden");

  // Plain names for how each agent works (the internal adapter names end in _cli, which is misleading).
  const APP_NAMES = {
    claude_cli: "Claude desktop app", codex_cli: "Codex in the ChatGPT desktop app", antigravity_cli: "Antigravity desktop app",
    gemini_cli: "Gemini", mcp_oauth_client: "ChatGPT connector", planner_interface: "ChatGPT", simulated: "Test agent",
  };
  function agents() {
    const st = state.status || {};
    const mon = new Map((st.agent_monitor || []).map((m) => [m.agent_id, m]));
    let extra = 0;
    return (st.agents || []).filter((a) => !a.revoked_at).map((a) => {
      const m = mon.get(a.id) || {};
      const meta = a.metadata || {};
      const label = a.display_name || a.name;
      const colour = PALETTE[a.name] || EXTRA_COLOURS[extra++ % EXTRA_COLOURS.length];
      const known = { antigravity: "A", claude_01: "C1", claude_02: "C2", codex: "Cx", chatgpt: "G", gemini: "Ge" };
      const initials = known[a.name] || label.replace(/[^A-Za-z0-9]/g, "").slice(0, 2);
      return { ...a, m, label, colour, initials, app: meta.app || APP_NAMES[a.adapter_type] || a.adapter_type, account: meta.account || "", planner: meta.role === "planner" || m.role === "planner" };
    });
  }
  const agentById = (id) => agents().find((a) => a.id === id);
  const agentName = (id) => {
    const a = agentById(id);
    if (a) return a.label;
    if (id && id.startsWith("own_")) return "You";
    const gone = ((state.status || {}).agents || []).find((x) => x.id === id);
    return gone ? `${gone.display_name || gone.name} (removed)` : (id ? "A removed agent" : "\u2014");
  };
  const projectById = (id) => state.projects.find((p) => p.id === id);
  const isStopped = (a) => Boolean(((state.status || {}).controls || {})[`agent:${a.id}:paused`]?.active) || a.status === "paused";
  const globalPaused = () => Boolean(((state.status || {}).controls || {})["global:paused"]?.active);

  function agentStatus(a) {
    const m = a.m || {};
    if (a.disabled) return ["Not allowed", "#8E8E93", "Will not start until you allow it"];
    if (isStopped(a)) return ["Stopped", "#FF9F0A", "Paused by you"];
    if (a.planner) return ["Planner", "#0A84FF", "Wake it in its app and say \u201cCheck FERAVYX\u201d"];
    const cur = m.current_assignment;
    if (cur && ["running", "stalled", "interrupted"].includes(m.state)) {
      return [m.state === "running" ? "Working" : "Needs attention", m.state === "running" ? "#30D158" : "#FF453A",
        `${m.current_project ? "On " + m.current_project + ": " : ""}${cur.title || ""}`];
    }
    if (m.state === "blocked") return ["Blocked", "#FF453A", m.next_action || m.blocker_detail || "Waiting"];
    if (m.connection === "offline" || m.state === "offline") {
      const age = m.heartbeat_age_seconds;
      if (age != null && age <= 1800) return ["Ready", "#0A84FF", `Checks in from its app \u00b7 last ${when(m.last_heartbeat_at)}`];
      return ["Not checked in", "#8E8E93", "Picks up work at the next check from its desktop app"];
    }
    const queued = m.queued_count ? `${m.queued_count} instruction${m.queued_count > 1 ? "s" : ""} waiting` : "Picks up the next instruction at its next check-in";
    return ["Idle", "#0A84FF", queued];
  }

  // Colours are set through the CSSOM because the Hub's CSP forbids inline style attributes.
  function paint(root) { root.querySelectorAll("[data-c]").forEach((el) => el.style.setProperty("--c", el.dataset.c)); }

  // ---------------- Routing ----------------
  function routeParts() { return (window.location.hash.replace(/^#\/?/, "") || "agents").split("/"); }
  function go(hash) { if (window.location.hash !== hash) window.location.hash = hash; else render(); }
  window.addEventListener("hashchange", () => { state.open = null; state.confirmDelete = false; render(); window.scrollTo(0, 0); });

  function render() {
    if (!state.status) return;
    const ag = agents().filter((a) => !a.planner);
    const working = ag.filter((a) => agentStatus(a)[0] === "Working").length;
    const ready = ag.filter((a) => ["Working", "Ready", "Idle"].includes(agentStatus(a)[0])).length;
    $("summary-line").textContent = `${working} working \u00b7 ${ready} ready`;
    const banner = $("paused-banner");
    if (globalPaused()) {
      banner.classList.remove("hidden");
      banner.innerHTML = `<span>All agents are paused. No new work starts.</span><button class="btn btn-primary" id="btn-banner-resume" type="button">Resume all</button>`;
      $("btn-banner-resume").onclick = (e) => setGlobalPause(e.currentTarget, false);
    } else banner.classList.add("hidden");
    renderAttention();

    const [page, id] = routeParts();
    const view = $("view");
    if (page === "agent" && agentById(id)) view.innerHTML = renderAgentPage(agentById(id));
    else if (page === "project") view.innerHTML = renderProjectPage(id);
    else view.innerHTML = renderHome(page === "projects" ? "projects" : "agents");
    paint(view);
    wireView();
  }

  // Work the owner has to look at: approvals, permission requests, blockers and interrupted runs.
  const ATTENTION = new Set(["pending_approval", "waiting_for_permission", "blocked", "interrupted"]);
  function renderAttention() {
    const el = $("attention-banner");
    const items = ((state.status || {}).assignments || []).filter((t) => ATTENTION.has(t.status));
    if (!items.length) { el.classList.add("hidden"); el.innerHTML = ""; return; }
    const links = items.slice(0, 4).map((t) => {
      const [badge, tone] = badgeFor(t.status);
      return `<button class="chip" type="button" data-go="#/agent/${esc(t.target_agent_id)}"><span class="pill ${tone}">${esc(badge)}</span>${esc(agentName(t.target_agent_id))}: ${esc(t.title || "Instruction")}</button>`;
    }).join("");
    el.innerHTML = `<span class="bold">${items.length === 1 ? "1 item needs you" : `${items.length} items need you`}</span><div class="chips">${links}</div>`;
    el.classList.remove("hidden");
    el.querySelectorAll("[data-go]").forEach((b) => { b.onclick = () => go(b.dataset.go); });
  }

  // ---------------- Home ----------------
  function renderHome(section) {
    const tabs = `<div class="glass segmented" role="tablist" aria-label="Home sections">
      <button role="tab" type="button" data-go="#/agents" aria-selected="${section === "agents"}">AI Agents</button>
      <button role="tab" type="button" data-go="#/projects" aria-selected="${section === "projects"}">Projects</button></div>`;
    if (section === "projects") {
      const summaries = new Map(((state.status || {}).projects || []).map((p) => [p.id, p]));
      const cards = state.projects.map((p) => {
        const s = summaries.get(p.id) || {};
        const lead = agentById((p.settings || {}).lead_agent_id);
        const [label, tone] = { active: ["Active", "tone-green"], paused: ["Paused", "tone-amber"], finished: ["Finished", "tone-blue"] }[p.status] || [p.status, "tone-grey"];
        const workingNames = (s.working_agents || []).map((w) => (typeof w === "string" ? w : w.display_name || w.name)).filter(Boolean);
        const line = workingNames.length ? `${workingNames.join(", ")} working now` : s.active ? `${s.active} open instruction${s.active > 1 ? "s" : ""}` : "No open instructions";
        const team = (p.members || []).map((m) => agentById(m.agent_id)).filter(Boolean)
          .map((a) => `<span class="av" data-c="${a.colour}" title="${esc(a.label)}">${esc(a.initials)}</span>`).join("");
        return `<button class="glass card project-card" type="button" data-go="#/project/${esc(p.id)}">
          <div class="row"><span class="title grow">${esc(p.name)}</span><span class="pill ${tone}">${esc(label)}</span></div>
          <div class="line">${esc(line)}</div>
          <div class="row"><span class="meta">Responsible</span>${lead ? `<span class="av" data-c="${lead.colour}">${esc(lead.initials)}</span><b>${esc(lead.label)}</b>` : `<span class="meta">not set</span>`}</div>
          <div class="chips"><span class="meta">Team</span>${team || '<span class="meta">nobody yet</span>'}</div>
        </button>`;
      }).join("");
      return `${tabs}<div class="grid">${cards}<button class="glass add-card" type="button" data-go="#/project/new">${icon.plus}New project</button></div>
        <p class="note">The responsible agent reads every report in its project and writes the next instruction. Only team members can receive work in a project.</p>`;
    }
    const cards = agents().map((a) => {
      const [label, dot, line] = agentStatus(a);
      const stopped = isStopped(a);
      return `<div class="glass agent-card tinted" data-c="${a.colour}">
        <button class="open" type="button" data-go="#/agent/${esc(a.id)}" aria-label="Open ${esc(a.label)}">
          <div class="row"><div class="avatar" data-c="${a.colour}">${esc(a.initials)}</div>
            <div class="grow"><div class="title">${esc(a.label)}</div><div class="meta">${esc(a.app)}</div></div>${icon.chevron}</div>
          <div class="status"><span class="dot" data-c="${dot}"></span>${esc(label)}</div>
          <div class="line">${esc(line)}</div>
        </button>
        <div class="actions">
          <button class="btn ${a.disabled ? "allow-off" : "allow-on"}" type="button" data-allow="${esc(a.id)}" aria-pressed="${!a.disabled}">${a.disabled ? "Not allowed" : "\u2713 Allowed"}</button>
          <button class="btn ${stopped ? "btn-primary" : "btn-danger"}" type="button" data-stop="${esc(a.id)}" ${a.disabled || a.planner ? "disabled" : ""}>${stopped ? "Resume" : "Stop"}</button>
        </div></div>`;
    }).join("");
    return `${tabs}<div class="grid">${cards}</div>
      <p class="note">Allowed agents pick up a new instruction at their next check-in. Stop pauses one agent; Resume continues it. Use the settings button to pause everything.</p>`;
  }

  // ---------------- Agent page ----------------
  function itemHtml(key, { title, by, at, text, badge, tone, saved }) {
    const expanded = state.open === key;
    return `<button class="item ${expanded ? "" : "collapsed"}" type="button" data-toggle="${esc(key)}" aria-expanded="${expanded}">
      <div class="head"><span class="name">${esc(title)}</span><span class="pill ${tone}">${esc(badge)}</span></div>
      <div class="meta">From ${esc(by)} \u00b7 ${esc(when(at))}</div>
      <div class="text">${md(text)}</div>
      ${saved ? `<div class="saved">${icon.check}<span>Local copy: ${esc(saved)}</span></div>` : ""}
      <span class="more">${expanded ? "Show less" : "Show full text"}</span></button>`;
  }
  // Owner decisions on the current instruction: approve or reject one that waits for an OK, cancel any other.
  function instructionActions(t) {
    if (state.confirmCancel === t.id) {
      return `<div class="chips actions"><b>Cancel “${esc(t.title)}”?</b>
        <button class="btn btn-secondary" type="button" data-cancel-keep>Keep it</button>
        <button class="btn btn-danger" type="button" data-cancel-confirm="${esc(t.id)}">Cancel instruction</button></div>`;
    }
    const approve = t.status === "pending_approval"
      ? `<button class="btn btn-primary" type="button" data-approve="${esc(t.id)}">Approve</button>
         <button class="btn btn-secondary" type="button" data-reject="${esc(t.id)}">Reject</button>`
      : `<button class="btn btn-danger-outline" type="button" data-cancel="${esc(t.id)}">Cancel instruction…</button>`;
    return `<div class="chips actions">${approve}</div>`;
  }
  function badgeFor(status) {
    const map = {
      queued: ["Waiting", "tone-blue"], pending_approval: ["Needs your OK", "tone-amber"], claimed: ["Starting", "tone-green"],
      running: ["Working", "tone-green"], completed: ["Done", "tone-blue"], failed: ["Failed", "tone-red"], cancelled: ["Cancelled", "tone-grey"], rejected: ["Rejected", "tone-grey"],
      blocked: ["Blocked", "tone-red"], paused: ["Paused", "tone-amber"], waiting_for_permission: ["Needs permission", "tone-amber"],
      waiting_for_usage: ["Waiting for usage", "tone-amber"], partial: ["Partial", "tone-amber"], interrupted: ["Interrupted", "tone-red"],
      retrying: ["Retrying", "tone-amber"],
    };
    return map[status] || [String(status || "").replace(/_/g, " "), "tone-grey"];
  }
  function renderAgentPage(a) {
    const [label, dot, line] = agentStatus(a);
    const stopped = isStopped(a);
    const all = ((state.status || {}).assignments || []).filter((t) => t.target_agent_id === a.id)
      .sort((x, y) => String(y.created_at).localeCompare(String(x.created_at)));
    const asgById = new Map(((state.status || {}).assignments || []).map((t) => [t.id, t]));
    const localDir = `~/FERAVYX/${a.name}`;
    let current, previous, empty;
    if (state.tab === "reports") {
      const reps = state.reports.filter((r) => (asgById.get(r.assignment_id) || {}).target_agent_id === a.id || r.author_id === a.id)
        .sort((x, y) => String(y.created_at).localeCompare(String(x.created_at)));
      const toItem = (r) => {
        const t = asgById.get(r.assignment_id) || {};
        const [b, tone] = badgeFor(r.status);
        return { title: t.title || r.summary.slice(0, 80), by: agentName(r.author_id), at: r.created_at, text: `${r.summary}\n\n${r.markdown_body || ""}`.trim(), badge: b, tone, saved: `${localDir}/reports/` };
      };
      current = reps[0] ? toItem(reps[0]) : null;
      previous = reps.slice(1, 6).map(toItem);
      empty = "No report yet.";
    } else {
      const toItem = (t) => {
        const [b, tone] = badgeFor(t.status);
        const started = !["queued", "pending_approval"].includes(t.status);
        return { title: t.title, by: agentName(t.created_by_id), at: t.created_at, text: t.prompt_markdown, badge: b, tone, saved: started ? `${localDir}/instructions/` : "" };
      };
      const cur = all.find((t) => !DONE.has(t.status));
      current = cur ? toItem(cur) : null;
      previous = all.filter((t) => t !== cur).slice(0, 5).map(toItem);
      empty = a.disabled ? `${a.label} is not allowed to work. Allow it to let it start.` : `No current instruction. ${a.label} starts automatically when one arrives.`;
    }
    const cur = all.find((t) => !DONE.has(t.status));
    const proj = cur ? projectById(cur.project_id) : null;
    const lead = proj ? agentById((proj.settings || {}).lead_agent_id) : null;
    const flow = cur ? `<div class="flow"><span>From <b>${esc(agentName(cur.created_by_id))}</b></span>${icon.arrow}<span><b>${esc(a.label)}</b></span>${icon.arrow}<span>Report goes to <b>${esc(lead ? lead.label : "you")}</b></span></div>` : "";
    return `<button class="btn btn-ghost" type="button" data-go="#/agents">${icon.back}All agents</button>
      <section class="glass hero tinted" data-c="${a.colour}">
        <div class="row top">
          <div class="avatar lg" data-c="${a.colour}">${esc(a.initials)}</div>
          <div class="grow"><h1>${esc(a.label)}</h1><div class="meta">${esc(a.app)}${a.account ? " \u00b7 " + esc(a.account) : ""}</div>
            <div class="status mt wrap"><span class="dot" data-c="${dot}"></span>${esc(label)}<span class="meta plain">\u00b7 ${esc(line)}</span></div></div>
          <button class="glass icon-btn" type="button" id="btn-agent-settings" aria-label="${esc(a.label)} settings">${icon.sliders}</button>
        </div>
        <div class="chips fill">
          <button class="btn ${a.disabled ? "allow-off" : "allow-on"}" type="button" data-allow="${esc(a.id)}" aria-pressed="${!a.disabled}">${a.disabled ? "Not allowed" : "\u2713 Allowed"}</button>
          <button class="btn ${stopped ? "btn-primary" : "btn-danger"}" type="button" data-stop="${esc(a.id)}" ${a.disabled || a.planner ? "disabled" : ""}>${stopped ? "Resume" : "Stop"}</button>
          <button class="btn btn-secondary" type="button" id="btn-new-instruction">New instruction</button>
        </div>
        ${flow}
      </section>
      <div class="glass segmented" role="tablist" aria-label="Instructions and reports">
        <button role="tab" type="button" data-tab="instructions" aria-selected="${state.tab !== "reports"}">Instructions</button>
        <button role="tab" type="button" data-tab="reports" aria-selected="${state.tab === "reports"}">Reports</button></div>
      <div class="section-label">${state.tab === "reports" ? "Latest report" : "Current instruction"}</div>
      <div class="glass current ${current ? "has" : ""}" data-c="${a.colour}">${current ? itemHtml("cur", current) : `<div class="empty">${esc(empty)}</div>`}
        ${state.tab !== "reports" && cur ? instructionActions(cur) : ""}</div>
      <div class="section-label">${state.tab === "reports" ? "Previous reports" : "Previous instructions"}</div>
      <div class="glass list">${previous.length ? previous.map((p, i) => itemHtml(`p${i}`, p)).join("") : '<div class="empty">Nothing yet.</div>'}</div>`;
  }

  // ---------------- Project page ----------------
  function blankDraft() {
    const planner = agents().find((a) => a.planner);
    const lead = planner ? planner.id : (agents()[0] || {}).id || "";
    return {
      id: "new", name: "", status: "active", repo_path: "", members: lead ? [lead] : [],
      settings: { lead_agent_id: lead, owner_instruction: "", lead_instruction: "", work_order: [{ label: "Build", agent_id: lead }], approvals: Object.fromEntries(APPROVALS.map(([k]) => [k, true])) },
    };
  }
  function draftFrom(p) {
    return {
      id: p.id, name: p.name, status: p.status, repo_path: p.repo_path || "",
      members: (p.members || []).map((m) => m.agent_id),
      settings: JSON.parse(JSON.stringify(p.settings || blankDraft().settings)),
    };
  }
  function ensureDraft(id) {
    if (state.draftFor === id && state.draft) return state.draft;
    const p = id === "new" ? null : projectById(id);
    state.draft = p ? draftFrom(p) : blankDraft();
    state.draftFor = id;
    state.draftDirty = false;
    return state.draft;
  }
  function renderProjectPage(id) {
    if (id !== "new" && !projectById(id)) return `<button class="btn btn-ghost" type="button" data-go="#/projects">${icon.back}All projects</button><div class="glass card"><p class="help">This project no longer exists.</p></div>`;
    const d = ensureDraft(id);
    const s = d.settings;
    const isNew = d.id === "new";
    const pickable = agents().filter((a) => !a.revoked_at);
    const chip = (a, inner = "") => `<span class="av" data-c="${a.colour}">${esc(a.initials)}</span>${esc(a.label)}${inner}`;
    const statusHelp = { active: "Allowed team members start automatically when an instruction arrives.", paused: "No agent starts new work in this project. Work already running finishes.", finished: "No new work. You can delete it to free Hub storage." }[d.status];
    const leadOpts = pickable.map((a) => `<button class="chip ${s.lead_agent_id === a.id ? "on" : ""}" role="radio" aria-checked="${s.lead_agent_id === a.id}" type="button" data-lead="${esc(a.id)}">${chip(a)}</button>`).join("");
    const members = d.members.map(agentById).filter(Boolean).map((a) => `<span class="chip static">${chip(a)}${a.id === s.lead_agent_id ? '<span class="meta tag">Responsible</span>' : `<button class="x" type="button" data-remove="${esc(a.id)}" aria-label="Remove ${esc(a.label)}">${icon.x}</button>`}</span>`).join("");
    const addable = pickable.filter((a) => !d.members.includes(a.id)).map((a) => `<button class="chip dashed" type="button" data-add="${esc(a.id)}">${chip(a)}<span class="meta">Add</span></button>`).join("");
    const steps = (s.work_order || []).map((st, i) => {
      const a = agentById(st.agent_id) || { label: "Choose", initials: "?", colour: "#8E8E93" };
      return `<div class="step"><span class="n">${i + 1}</span><span class="grow bold">${esc(st.label)}</span>
        <button class="chip" type="button" data-cycle="${i}" aria-label="${esc(st.label)}: ${esc(a.label)}. Change agent">${chip(a)}</button>
        <button class="chip sq" type="button" data-unstep="${i}" aria-label="Remove step ${esc(st.label)}">${icon.x}</button></div>`;
    }).join("") || '<p class="help">No steps yet.</p>';
    const stepAdds = STEP_LABELS.map((l) => `<button class="chip dashed plain" type="button" data-step="${esc(l)}">+ ${esc(l)}</button>`).join("");
    const approvals = APPROVALS.map(([k, label]) => `<div class="toggle-row"><span class="grow">${esc(label)}</span><button class="switch" role="switch" type="button" aria-label="${esc(label)}" aria-checked="${s.approvals[k] !== false}" data-approval="${k}"></button></div>`).join("");
    const lead = agentById(s.lead_agent_id);
    return `<button class="btn btn-ghost" type="button" data-go="#/projects">${icon.back}All projects</button>
      <section class="glass hero">
        <label class="lbl" for="p-name">${isNew ? "New project" : "Project name"}</label>
        <input id="p-name" class="field big" data-field="name" value="${esc(d.name)}" placeholder="Project name" maxlength="120" />
        <div class="row wrap"><span class="meta">Status</span>
          <div class="segmented small" role="radiogroup" aria-label="Project status">
            ${["active", "paused", "finished"].map((k) => `<button type="button" role="radio" data-status="${k}" aria-checked="${d.status === k}">${k[0].toUpperCase() + k.slice(1)}</button>`).join("")}
          </div></div>
        <p class="help">${esc(statusHelp)}</p>
      </section>
      <div class="two">
        <section class="glass card"><h2>Responsible agent</h2><p class="help">Plans the work, reads every report in this project and writes the next instruction.</p><div class="chips" role="radiogroup" aria-label="Responsible agent">${leadOpts}</div></section>
        <section class="glass card"><h2>Team</h2><p class="help">Only team members can receive instructions in this project.</p><div class="chips">${members || '<span class="meta">Nobody yet</span>'}</div>
          ${addable ? `<div class="meta subhead">Add to team</div><div class="chips">${addable}</div>` : ""}</section>
      </div>
      <section class="glass card"><h2><label for="p-owner">Owner instruction</label></h2><p class="help">Written by you: the main goal and rules. Every agent receives it at the top of each instruction in this project.</p>
        <textarea id="p-owner" class="field" data-field="owner_instruction" maxlength="20000" placeholder="What should this project achieve? What must never happen?">${esc(s.owner_instruction)}</textarea></section>
      <section class="glass card"><h2><label for="p-lead">Instruction for the responsible agent${lead ? ` (${esc(lead.label)})` : ""}</label></h2><p class="help">Written by you: how the responsible agent should plan, split the work and decide who goes next. Only the responsible agent receives it.</p>
        <textarea id="p-lead" class="field" data-field="lead_instruction" maxlength="20000" placeholder="How should the responsible agent plan, check reports and hand over work?">${esc(s.lead_instruction)}</textarea></section>
      <div class="two">
        <section class="glass card"><h2>Work order</h2><p class="help">The usual hand-over. Tap an agent to change who does that step.</p>${steps}<div class="chips">${stepAdds}</div></section>
        <section class="glass card"><h2>Ask me before</h2><p class="help">Agents work on their own, but are told to stop and ask you before these.</p>${approvals}</section>
      </div>
      <section class="glass card"><h2>Where the work lives</h2>
        <label class="lbl">Folder on your Mac<input class="field" data-field="repo_path" value="${esc(d.repo_path)}" placeholder="/Users/you/Documents/Project" /></label>
        <p class="help">Agents work only inside this folder. Each agent also keeps a copy of its instructions and reports in ~/FERAVYX on the Mac.</p></section>
      <div class="actions-end">
        <button class="btn btn-secondary btn-lg" type="button" data-go="#/projects">Cancel</button>
        <button class="btn btn-primary btn-lg" type="button" id="btn-save-project" ${d.name.trim() ? "" : "disabled"}>${isNew ? "Create project" : "Save changes"}</button>
      </div>
      ${isNew ? "" : `<section class="glass card danger"><h2>Delete project</h2>
        <p class="help">Stops all work in this project and deletes its instructions and reports from the Hub. Copies already saved on your Mac are kept.</p>
        ${state.confirmDelete
          ? `<div class="chips"><b>Delete \u201c${esc(d.name)}\u201d for good?</b><button class="btn btn-secondary" type="button" id="btn-keep">Keep it</button><button class="btn btn-danger" type="button" id="btn-delete-confirm">Delete</button></div>`
          : `<button class="btn btn-danger-outline self-start" type="button" id="btn-delete">Delete project\u2026</button>`}</section>`}`;
  }

  // ---------------- Wiring ----------------
  function wireView() {
    const view = $("view");
    view.querySelectorAll("[data-go]").forEach((el) => { el.onclick = () => go(el.dataset.go); });
    view.querySelectorAll("[data-allow]").forEach((el) => {
      el.onclick = () => {
        const a = agentById(el.dataset.allow);
        act(el, a.disabled ? "Allowing…" : "Blocking…", async () => {
          await api("POST", `/api/v1/agents/${encodeURIComponent(a.id)}/disable`, { disabled: !a.disabled });
          await refresh();
        }, a.disabled ? `${a.label} is allowed` : `${a.label} is not allowed`);
      };
    });
    view.querySelectorAll("[data-stop]").forEach((el) => {
      el.onclick = () => {
        const a = agentById(el.dataset.stop);
        const stopped = isStopped(a);
        act(el, stopped ? "Resuming…" : "Stopping…", async () => {
          await api("POST", `/api/v1/agents/${encodeURIComponent(a.id)}/control`, { action: stopped ? "resume" : "stop", note: "From the Hub home page" });
          await refresh();
        }, stopped ? `${a.label} resumed` : `${a.label} stopped`);
      };
    });
    view.querySelectorAll("[data-approve], [data-reject]").forEach((el) => {
      const ok = el.hasAttribute("data-approve");
      el.onclick = () => act(el, ok ? "Approving…" : "Rejecting…", async () => {
        await api("POST", `/api/v1/assignments/${encodeURIComponent(el.dataset.approve || el.dataset.reject)}/approve`, { approved: ok });
        await refresh();
      }, ok ? "Approved. The agent starts at its next check." : "Rejected");
    });
    view.querySelectorAll("[data-cancel]").forEach((el) => { el.onclick = () => { state.confirmCancel = el.dataset.cancel; render(); }; });
    view.querySelectorAll("[data-cancel-keep]").forEach((el) => { el.onclick = () => { state.confirmCancel = null; render(); }; });
    view.querySelectorAll("[data-cancel-confirm]").forEach((el) => {
      el.onclick = () => act(el, "Cancelling…", async () => {
        await api("POST", `/api/v1/assignments/${encodeURIComponent(el.dataset.cancelConfirm)}/cancel`, { reason: "Cancelled by the owner" });
        state.confirmCancel = null;
        await refresh();
      }, "Instruction cancelled");
    });
    view.querySelectorAll("[data-tab]").forEach((el) => { el.onclick = () => { state.tab = el.dataset.tab; state.open = null; render(); }; });
    view.querySelectorAll("[data-toggle]").forEach((el) => { el.onclick = () => { state.open = state.open === el.dataset.toggle ? null : el.dataset.toggle; render(); }; });
    const [page, id] = routeParts();
    if (page === "agent") {
      const a = agentById(id);
      if ($("btn-agent-settings")) $("btn-agent-settings").onclick = () => openAgentSettings(a);
      if ($("btn-new-instruction")) $("btn-new-instruction").onclick = () => openNewInstruction(a);
    }
    if (page === "project") wireProject(id);
  }

  function wireProject(id) {
    const d = state.draft;
    const view = $("view");
    const rerender = () => { state.draftDirty = true; render(); };
    view.querySelectorAll("[data-field]").forEach((el) => {
      el.oninput = () => {
        const f = el.dataset.field;
        if (f in d.settings) d.settings[f] = el.value; else d[f] = el.value;
        state.draftDirty = true;
        if (f === "name") $("btn-save-project").disabled = !el.value.trim();
      };
    });
    view.querySelectorAll("[data-status]").forEach((el) => { el.onclick = () => { d.status = el.dataset.status; rerender(); }; });
    view.querySelectorAll("[data-lead]").forEach((el) => {
      el.onclick = () => { d.settings.lead_agent_id = el.dataset.lead; if (!d.members.includes(el.dataset.lead)) d.members.unshift(el.dataset.lead); rerender(); };
    });
    view.querySelectorAll("[data-remove]").forEach((el) => {
      el.onclick = () => {
        const rid = el.dataset.remove;
        d.members = d.members.filter((m) => m !== rid);
        d.settings.work_order = d.settings.work_order.map((st) => (st.agent_id === rid ? { ...st, agent_id: d.settings.lead_agent_id } : st));
        rerender();
      };
    });
    view.querySelectorAll("[data-add]").forEach((el) => { el.onclick = () => { d.members.push(el.dataset.add); rerender(); }; });
    view.querySelectorAll("[data-cycle]").forEach((el) => {
      el.onclick = () => {
        const st = d.settings.work_order[Number(el.dataset.cycle)];
        const m = d.members.length ? d.members : [d.settings.lead_agent_id];
        st.agent_id = m[(m.indexOf(st.agent_id) + 1) % m.length];
        rerender();
      };
    });
    view.querySelectorAll("[data-unstep]").forEach((el) => { el.onclick = () => { d.settings.work_order.splice(Number(el.dataset.unstep), 1); rerender(); }; });
    view.querySelectorAll("[data-step]").forEach((el) => { el.onclick = () => { d.settings.work_order.push({ label: el.dataset.step, agent_id: d.settings.lead_agent_id }); rerender(); }; });
    view.querySelectorAll("[data-approval]").forEach((el) => {
      el.onclick = () => { const k = el.dataset.approval; d.settings.approvals[k] = d.settings.approvals[k] === false; rerender(); };
    });
    const save = $("btn-save-project");
    if (save) save.onclick = () => act(save, "Saving…", async () => {
      const body = { name: d.name.trim(), status: d.status, repo_path: d.repo_path.trim(), settings: d.settings, member_ids: d.members };
      if (d.id === "new") await api("POST", "/api/v1/projects", body);
      else await api("PUT", `/api/v1/projects/${encodeURIComponent(d.id)}`, body);
      state.draft = null; state.draftFor = null; state.draftDirty = false;
      await refresh();
      go("#/projects");
    }, d.id === "new" ? "Project created" : "Changes saved");
    if ($("btn-delete")) $("btn-delete").onclick = () => { state.confirmDelete = true; render(); };
    if ($("btn-keep")) $("btn-keep").onclick = () => { state.confirmDelete = false; render(); };
    const del = $("btn-delete-confirm");
    if (del) del.onclick = () => act(del, "Deleting…", async () => {
      await api("DELETE", `/api/v1/projects/${encodeURIComponent(id)}`);
      state.draft = null; state.draftFor = null; state.confirmDelete = false;
      await refresh();
      go("#/projects");
    }, "Project deleted");
  }

  // ---------------- Sheets ----------------
  // A locked sheet (recovery codes) can only be closed with its own button, never by X, Escape or the backdrop.
  function openSheet(title, html, wire, { locked = false } = {}) {
    state.sheetLocked = locked;
    $("btn-sheet-close").classList.toggle("hidden", locked);
    $("sheet-title").textContent = title;
    $("sheet-body").innerHTML = html;
    $("sheet-backdrop").classList.remove("hidden");
    if (wire) wire($("sheet-body"));
    const first = $("sheet-body").querySelector("input, textarea, select, button");
    (first || $("btn-sheet-close")).focus();
  }
  function closeSheet() {
    state.sheetLocked = false;
    $("sheet-backdrop").classList.add("hidden");
    $("sheet-body").innerHTML = ""; // nothing (such as recovery codes) stays behind in the page
  }
  const closeUnlockedSheet = () => { if (!state.sheetLocked) closeSheet(); };
  const kv = (k, v) => `<div class="kv"><span>${esc(k)}</span><span>${esc(v)}</span></div>`;

  async function openHubSettings() {
    let passkeys = [];
    try { passkeys = (await api("GET", "/api/v1/auth/passkeys")).passkeys || []; } catch { /* shown as none */ }
    const theme = localStorage.getItem("feravyx_theme") || "system";
    const paused = globalPaused();
    const allowed = agents().filter((a) => !a.disabled).length;
    openSheet("Hub settings", `
      ${kv("Signed in as", (state.me && state.me.display_name) || "Owner")}
      ${kv("Sign-in", state.me && state.me.passkey_verified ? "Passkey \u00b7 7-day session" : "Password (this Mac only)")}
      ${kv("Agents allowed", `${allowed} of ${agents().length}`)}
      ${kv("Hub address", window.location.host + BASE)}
      <div class="section-label">Passkeys</div>
      <div class="glass list">${passkeys.filter((p) => !p.revoked_at).map((p, _i, all) => `<div class="toggle-row passkey-row">
        <span class="grow">${esc(p.label || "Passkey")}<span class="meta"> \u00b7 added ${esc(when(p.created_at))}${p.last_used_at ? ` \u00b7 used ${esc(when(p.last_used_at))}` : ""}</span></span>
        <button class="btn btn-danger-outline" type="button" data-revoke-passkey="${esc(p.id)}" ${all.length < 2 ? 'disabled title="Add another passkey before removing this one"' : ""}>Remove</button></div>`).join("") || '<div class="empty">None yet</div>'}</div>
      ${!(state.me && state.me.has_passkeys) ? `<label class="lbl">First-passkey code (only if the Hub asks for one)<input class="field" id="enroll-token" autocomplete="off" /></label>` : ""}
      <button class="btn btn-secondary" type="button" id="btn-add-passkey">Add a passkey on this device</button>
      <div class="lbl">Appearance<div class="segmented small" role="radiogroup" aria-label="Appearance">
        ${["light", "dark", "system"].map((t) => `<button type="button" role="radio" data-theme="${t}" aria-checked="${theme === t}">${t[0].toUpperCase() + t.slice(1)}</button>`).join("")}</div></div>
      <button class="btn ${paused ? "btn-primary" : "btn-danger-outline"}" type="button" id="btn-global">${paused ? "Resume all agents" : "Pause all agents"}</button>
      <button class="btn btn-danger" type="button" id="btn-signout">Sign out</button>
      <button class="btn btn-ghost" type="button" id="btn-signout-all">Sign out on every device</button>`, (body) => {
      body.querySelector("#btn-add-passkey").onclick = (e) => enrollPasskey(e.currentTarget, (body.querySelector("#enroll-token") || {}).value);
      body.querySelectorAll("[data-theme]").forEach((b) => { b.onclick = () => { applyTheme(b.dataset.theme); openHubSettings(); }; });
      body.querySelector("#btn-global").onclick = (e) => setGlobalPause(e.currentTarget, !paused).then(() => openHubSettings());
      body.querySelector("#btn-signout").onclick = (e) => signOut(e.currentTarget);
      body.querySelector("#btn-signout-all").onclick = (e) => signOut(e.currentTarget, true);
      body.querySelectorAll("[data-revoke-passkey]").forEach((b) => {
        b.onclick = (e) => act(e.currentTarget, "Removing…", async () => {
          await api("POST", `/api/v1/auth/passkeys/${encodeURIComponent(b.dataset.revokePasskey)}/revoke`, {});
          await openHubSettings();
        }, "Passkey removed. Other devices were signed out.");
      });
    });
  }
  function setGlobalPause(btn, pause) {
    return act(btn, pause ? "Pausing…" : "Resuming…", async () => {
      await api("POST", "/api/v1/controls", { scope_key: "global:paused", flag_name: "paused", active: pause, note: pause ? "Owner paused all agents" : "Owner resumed all agents" });
      await refresh();
    }, pause ? "All agents paused" : "All agents resumed");
  }
  function openAgentSettings(a) {
    const projects = state.projects.filter((p) => (p.members || []).some((m) => m.agent_id === a.id));
    const leadOf = projects.filter((p) => (p.settings || {}).lead_agent_id === a.id).map((p) => p.name);
    const m = a.m || {};
    openSheet(`${a.label} settings`, `
      ${kv("App", a.app)}
      ${a.account ? kv("Account", a.account) : ""}
      ${kv("Connection", m.connection === "offline" || !m.connection ? "Not connected" : `Connected${m.heartbeat_age_seconds != null ? ` \u00b7 seen ${m.heartbeat_age_seconds}s ago` : ""}`)}
      ${kv("Starts automatically", a.disabled ? "No (not allowed)" : isStopped(a) ? "No (stopped)" : "Yes")}
      ${kv("Projects", projects.map((p) => p.name).join(", ") || "None")}
      ${kv("Responsible for", leadOf.join(", ") || "\u2014")}
      ${kv("Local copies", `~/FERAVYX/${a.name}/`)}
      ${kv("Access key expires", a.token_expires_at ? new Date(a.token_expires_at).toLocaleDateString() : "\u2014")}
      <p class="help">${esc(m.next_action || "")}</p>
      ${a.adapter_type === "mcp_oauth_client" || a.planner ? "" : `<div id="agent-connect" class="stack mt">
        <button class="btn btn-secondary self-start" type="button" id="btn-agent-connect">Connect a desktop app\u2026</button></div>`}
      <div id="agent-remove" class="stack mt">
        <button class="btn btn-danger-outline self-start" type="button" id="btn-agent-remove">Remove ${esc(a.label)}…</button>
      </div>`, (b) => {
      const connectBtn = b.querySelector("#btn-agent-connect");
      if (connectBtn) connectBtn.onclick = () => {
        b.querySelector("#agent-connect").innerHTML = `<p class="help">This makes a new access key for ${esc(a.label)} and downloads it as a small file.
          The old key stops working at once. Tell Claude_02 the file is in Downloads; it moves it to a private folder and connects the app.
          Anyone with the file can act as ${esc(a.label)}, so do not share it.</p>
          <div class="chips"><button class="btn btn-secondary" type="button" id="btn-connect-keep">Not now</button>
          <button class="btn btn-primary" type="button" id="btn-connect-go">Create key and download</button></div>`;
        b.querySelector("#btn-connect-keep").onclick = () => openAgentSettings(a);
        const goBtn = b.querySelector("#btn-connect-go");
        goBtn.onclick = () => act(goBtn, "Creating\u2026", async () => {
          const res = await api("POST", `/api/v1/agents/${encodeURIComponent(a.id)}/rotate-token`, {});
          const identity = { hub_url: window.location.origin + BASE, agent_id: a.id, agent_name: a.name, token: res.agent_token };
          const url = URL.createObjectURL(new Blob([JSON.stringify(identity, null, 2)], { type: "application/json" }));
          const link = document.createElement("a");
          link.href = url;
          link.download = `feravyx-agent-${a.name}.json`;
          document.body.appendChild(link);
          link.click();
          link.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          b.querySelector("#agent-connect").innerHTML = `<p class="help">Downloaded <b>feravyx-agent-${esc(a.name)}.json</b> to your Downloads folder.</p>`;
        }, "Key created");
      };
      b.querySelector("#btn-agent-remove").onclick = () => {
        b.querySelector("#agent-remove").innerHTML = `<p class="help">${esc(a.label)} loses access at once and disappears from this list. Its past instructions and reports are kept. To use it again, connect it again.</p>
          <div class="chips"><button class="btn btn-secondary" type="button" id="btn-agent-keep">Keep it</button><button class="btn btn-danger" type="button" id="btn-agent-remove-confirm">Remove</button></div>`;
        b.querySelector("#btn-agent-keep").onclick = () => openAgentSettings(a);
        const confirm = b.querySelector("#btn-agent-remove-confirm");
        confirm.onclick = () => act(confirm, "Removing…", async () => {
          await api("POST", `/api/v1/agents/${encodeURIComponent(a.id)}/revoke`, { reason: "Removed by the owner" });
          closeSheet();
          await refresh();
          go("#/agents");
        }, `${a.label} removed`);
      };
    });
  }
  function openNewInstruction(a) {
    const projects = state.projects.filter((p) => (p.members || []).some((m) => m.agent_id === a.id));
    if (!projects.length) {
      openSheet(`New instruction for ${a.label}`, `<p class="help">${esc(a.label)} is not in any project yet. Add it to a project team first.</p><button class="btn btn-primary" type="button" id="btn-to-projects">Open projects</button>`,
        (b) => { b.querySelector("#btn-to-projects").onclick = () => { closeSheet(); go("#/projects"); }; });
      return;
    }
    openSheet(`New instruction for ${a.label}`, `
      <label class="lbl">Project<select class="field" id="ni-project">${projects.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("")}</select></label>
      <label class="lbl">Title<input class="field" id="ni-title" maxlength="200" placeholder="One clear result" /></label>
      <label class="lbl">Instruction<textarea class="field" id="ni-text" placeholder="What should ${esc(a.label)} do, and what should the report contain?"></textarea></label>
      <p class="help">${esc(a.label)} starts automatically if it is allowed and its worker is running. The report comes back to this page.</p>
      <button class="btn btn-primary" type="button" id="ni-send">Send instruction</button>`, (b) => {
      const send = b.querySelector("#ni-send");
      send.onclick = () => act(send, "Sending…", async () => {
        const title = b.querySelector("#ni-title").value.trim();
        const text = b.querySelector("#ni-text").value.trim();
        if (!title || !text) throw new Error("Add a title and the instruction text.");
        await api("POST", "/api/v1/assignments", { project_id: b.querySelector("#ni-project").value, target_agent_id: a.id, title, prompt_markdown: text });
        closeSheet();
        state.tab = "instructions";
        await refresh();
      }, "Instruction sent");
    });
  }

  function applyTheme(choice) {
    const saved = choice || localStorage.getItem("feravyx_theme") || "system";
    localStorage.setItem("feravyx_theme", saved);
    const dark = saved === "dark" || (saved === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }

  // ---------------- Boot ----------------
  function wireStatic() {
    $("btn-passkey-signin").onclick = (e) => signInWithPasskey(e.currentTarget);
    $("btn-hub-settings").onclick = () => openHubSettings();
    $("btn-sheet-close").onclick = closeUnlockedSheet;
    $("sheet-backdrop").onclick = (e) => { if (e.target === $("sheet-backdrop")) closeUnlockedSheet(); };
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeUnlockedSheet(); });
    $("btn-setup-passkey").onclick = (e) => enrollPasskey(e.currentTarget, $("setup-token").value.trim(), () => {
      $("setup-token").value = "";
      enterApp().catch((err) => showAuth(err.message));
    });
    $("btn-jump-signin").onclick = () => $("signin-title").scrollIntoView({ behavior: "smooth", block: "start" });
    $("login-form").onsubmit = (e) => {
      e.preventDefault();
      act($("btn-password-login"), "Signing in…", async () => {
        const res = await api("POST", "/api/v1/auth/login", { username: $("login-username").value.trim(), password: $("login-password").value });
        $("login-password").value = "";
        if (res.passkey_required) throw new Error("This Hub requires your passkey. Use Sign in with Passkey.");
        state.csrf = res.csrf_token || "";
        await enterApp();
      }, "Signed in");
    };
    $("recovery-form").onsubmit = (e) => {
      e.preventDefault();
      act($("btn-recovery"), "Creating passkey…", async () => {
        requirePasskeySupport();
        const begin = await api("POST", "/api/v1/auth/recovery/begin-enrollment", {
          username: $("rc-username").value.trim(), password: $("rc-password").value, recovery_code: $("rc-code").value.trim(),
        });
        const done = await api("POST", "/api/v1/auth/recovery/complete-enrollment", { ...(await createCredential(begin)), label: "Recovered passkey" });
        $("rc-password").value = ""; $("rc-code").value = "";
        showRecoveryCodes(done.recovery_codes, () => {});
      }, "New passkey added. Now sign in with it.");
    };
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => applyTheme());
  }

  async function boot() {
    applyTheme();
    wireStatic();
    try { await enterApp(); } catch { showAuth(); }
  }
  boot();
})();

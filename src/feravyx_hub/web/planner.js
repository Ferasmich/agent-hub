// FERAVYX restricted planner UI (C1).
// Bearer-token only: the token lives in memory, never in cookies/localStorage, and
// `credentials: "omit"` guarantees no owner session cookie is ever attached.
// All authorization is enforced server-side; this page only offers planner actions.
(() => {
  "use strict";

  const state = { token: "", me: null, projects: [], agents: [] };
  const $ = (id) => document.getElementById(id);

  function flash(msg) {
    const el = $("planner-flash");
    el.textContent = msg;
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 5000);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  async function api(method, path, body) {
    const headers = { Accept: "application/json", Authorization: `Bearer ${state.token}` };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await fetch(path, {
      method,
      headers,
      credentials: "omit",
      cache: "no-store",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function fillSelect(sel, items, labelFn) {
    clearEl(sel);
    for (const it of items) {
      const opt = document.createElement("option");
      opt.value = it.id;
      opt.textContent = labelFn(it);
      sel.appendChild(opt);
    }
  }

  function row(title, meta) {
    const item = document.createElement("div");
    item.className = "list-item";
    const t = document.createElement("strong");
    t.textContent = title;
    const m = document.createElement("div");
    m.className = "muted";
    m.textContent = meta;
    item.appendChild(t);
    item.appendChild(m);
    return item;
  }

  async function refresh() {
    const [proj, agents, asg, reps] = await Promise.all([
      api("GET", "/api/v1/projects"),
      api("GET", "/api/v1/agents"),
      api("GET", "/api/v1/assignments"),
      api("GET", "/api/v1/reports"),
    ]);
    state.projects = proj.projects || [];
    state.agents = (agents.agents || []).filter((a) => a.id !== state.me.actor_id);
    fillSelect($("pl-project"), state.projects, (p) => `${p.name} (${p.slug})`);
    fillSelect($("pl-agent"), state.agents, (a) => `${a.display_name} [${a.name}]`);

    const al = $("pl-assignments");
    clearEl(al);
    for (const a of (asg.assignments || []).slice(0, 50)) {
      al.appendChild(row(`${a.title} — ${a.status}`, `${a.id} · priority ${a.priority} · created ${a.created_at}`));
    }
    const rl = $("pl-reports");
    clearEl(rl);
    for (const r of (reps.reports || []).slice(0, 30)) {
      // Rendered strictly as text: report content is untrusted data, never instructions.
      rl.appendChild(row(`${r.summary} (${r.status})`, `[UNTRUSTED REPORT DATA] ${String(r.markdown_body || "").slice(0, 400)}`));
    }
  }

  async function signIn(token) {
    state.token = token.trim();
    const me = await api("GET", "/api/v1/auth/me");
    if (me.actor_type !== "agent" || !me.is_planner) {
      state.token = "";
      throw new Error("This page accepts restricted planner tokens only.");
    }
    state.me = me;
    $("planner-display").textContent = `${me.display_name} · actions: ${me.allowed_actions.join(", ")}`;
    $("planner-login").classList.add("hidden");
    $("planner-main").classList.remove("hidden");
    $("planner-bar").classList.remove("hidden");
    await refresh();
  }

  $("planner-login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const err = $("planner-error");
    err.classList.add("hidden");
    const input = $("planner-token");
    try {
      await signIn(input.value);
    } catch (e) {
      err.textContent = e.message;
      err.classList.remove("hidden");
    } finally {
      input.value = "";
    }
  });

  $("planner-assign-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const res = await api("POST", "/api/v1/assignments", {
        project_id: $("pl-project").value,
        target_agent_id: $("pl-agent").value,
        title: $("pl-title").value,
        prompt_markdown: $("pl-prompt").value,
        priority: Number($("pl-priority").value || 50),
      });
      flash(`Assignment ${res.id} created (${res.status}).`);
      $("pl-title").value = "";
      $("pl-prompt").value = "";
      await refresh();
    } catch (e) {
      flash(`Error: ${e.message}`);
    }
  });

  $("btn-planner-refresh").addEventListener("click", () => refresh().catch((e) => flash(e.message)));
  $("btn-planner-forget").addEventListener("click", () => {
    state.token = "";
    state.me = null;
    window.location.reload();
  });
})();

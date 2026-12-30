(() => {
  "use strict";

  const paramsEl = document.getElementById("oauth-params");
  if (!paramsEl) return;
  const bp = paramsEl.dataset.basePath || "";
  const errEl = document.getElementById("oauth-err");
  const projBox = document.getElementById("oauth-projects-box");
  let csrfToken = "";

  function b64urlToBuf(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function api(method, path, body) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
    const res = await fetch(`${bp}${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  async function init() {
    try {
      const me = await api("GET", "/api/v1/auth/me");
      if (!me || me.actor_type !== "owner" || !me.passkey_verified) {
        projBox.textContent = "Sign in to the Hub with your passkey in this browser first, then reload this page.";
        return;
      }
      csrfToken = me.csrf_token || "";
      const prjs = await api("GET", "/api/v1/projects");
      while (projBox.firstChild) projBox.removeChild(projBox.firstChild);
      for (const p of prjs.projects || []) {
        const lbl = document.createElement("label");
        lbl.className = "toggle-row";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.name = "project_id";
        cb.value = p.id;
        cb.checked = false; // nothing is shared until the owner ticks it
        lbl.append(cb, document.createTextNode(` ${p.name}`));
        projBox.appendChild(lbl);
      }
    } catch (err) {
      projBox.textContent = `Sign in to the Hub with your passkey first (${err.message}).`;
    }
  }

  document.getElementById("oauth-consent-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    errEl.classList.add("hidden");
    try {
      const selected = Array.from(document.querySelectorAll("input[name='project_id']:checked")).map((el) => el.value);
      if (!selected.length) throw new Error("Choose at least one project.");

      // Fresh Passkey step-up verification before issuing OAuth authorization code
      const stepBegin = await api("POST", "/api/v1/auth/passkey/step-up/begin", { purpose: "oauth_authorize" });
      const opts = stepBegin.options;
      opts.challenge = b64urlToBuf(opts.challenge);
      opts.allowCredentials = (opts.allowCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
      const assertion = await navigator.credentials.get({ publicKey: opts });
      await api("POST", "/api/v1/auth/passkey/step-up/complete", {
        challenge_id: stepBegin.challenge_id,
        credential_id: bufToB64url(assertion.rawId),
        client_data_json: bufToB64url(assertion.response.clientDataJSON),
        authenticator_data: bufToB64url(assertion.response.authenticatorData),
        signature: bufToB64url(assertion.response.signature),
      });

      const authz = await api("POST", "/oauth/authorize", {
        client_id: paramsEl.dataset.clientId,
        redirect_uri: paramsEl.dataset.redirectUri,
        code_challenge: paramsEl.dataset.codeChallenge,
        code_challenge_method: "S256",
        scope: paramsEl.dataset.scope,
        project_ids: selected,
        label: document.getElementById("oauth-label").value || "ChatGPT MCP",
      });
      const target = new URL(authz.redirect_uri);
      target.searchParams.set("code", authz.code);
      if (paramsEl.dataset.state) target.searchParams.set("state", paramsEl.dataset.state);
      window.location.href = target.toString();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  init();
})();

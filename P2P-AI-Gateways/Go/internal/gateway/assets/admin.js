/*
 * Gateway admin GUI behaviour (served as /admin/app.js by admin_ui.go).
 *
 * Talks only to the gateway's documented admin API (docs/features/gateway-admin-gui.md):
 * /v1/status, /v1/admin/{usage,keys,rebalance,jobs,nodes/*,config/schema,config/validate,audit,usage/history,discovery,projects,keys/{id}/data,
 * scheduler/explain,models/catalog}, /v1/toolkits/stats and the
 * federation routes /v1/admin/federation{,/leave,/hub,/members,/members/approve,/tokens}.
 *
 * Security controls:
 *  - The admin key lives in a closure variable only (no cookies, localStorage or
 *    sessionStorage), is sent only as an Authorization: Bearer header to this origin, and is
 *    cleared on Disconnect, on any 401 and after 15 minutes without user input
 *    (ASVS V3.3, NIST AC-12 session termination, AC-11 inactivity).
 *  - Bearer auth with no cookies means a cross-site page cannot ride the session (CSRF, CWE-352).
 *  - Every dynamic value is written with textContent or SVG text nodes; no HTML string is ever parsed (CWE-79).
 *  - Secrets for the config wizard come from crypto.getRandomValues (CSPRNG, never Math.random)
 *    and are replaced by same-length placeholders before the settings are sent for checking,
 *    so the secrets never leave the browser (CWE-319, CWE-532).
 * No third-party libraries.
 */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const IDLE_MS = 15 * 60 * 1000;
  let adminKey = ""; // SECURITY: memory only; never persisted
  let lastInput = Date.now();
  let tab = "overview";
  let schema = null;
  const wizard = {}; // setting key (without GATEWAY_) -> current value

  // ---- session ---------------------------------------------------------------------------

  function setMsg(text, cls) { $("msg").textContent = text; $("msg").className = cls || ""; }
  // The confirmation of an action (approved, revoked, ...) stays on the status line for 5 s; the refresh that follows
  // the action must not replace it with the plain "connected" at once. Errors are never held back.
  let flashUntil = 0;
  function flash(text, cls) { setMsg(text, cls); flashUntil = Date.now() + 5000; }

  /** Forget the key and stop talking to the API. */
  function disconnect(reason) {
    adminKey = "";
    $("disconnect").disabled = true;
    $("connect").disabled = false;
    setMsg(reason || "disconnected", reason ? "bad" : "muted");
  }

  ["keydown", "pointerdown", "wheel"].forEach((ev) => document.addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true }));
  setInterval(() => { if (adminKey && Date.now() - lastInput > IDLE_MS) disconnect("signed out after 15 minutes idle"); }, 30000);

  /**
   * Calls the admin API. Throws Error(message) on failure; a 401 also forgets the key.
   * @param {string} method HTTP method
   * @param {string} path same-origin path starting with /v1/
   * @param {object=} body JSON body
   */
  async function api(method, path, body) {
    const { r, j } = await call(method, path, body);
    if (!r.ok) throw new Error((j.error && (j.error.message || j.error)) || ("HTTP " + r.status));
    return j;
  }
  /** Like api, but a 404 (a feature that is off) returns null instead of throwing. */
  async function apiOptional(path) {
    const { r, j } = await call("GET", path);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error((j.error && (j.error.message || j.error)) || ("HTTP " + r.status));
    return j;
  }
  async function call(method, path, body) {
    if (!adminKey) throw new Error("not connected");
    const r = await fetch(path, {
      method, credentials: "omit", cache: "no-store", redirect: "error",
      headers: { Authorization: "Bearer " + adminKey, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { disconnect("admin key refused"); throw new Error("admin key refused"); }
    return { r, j };
  }

  // ---- DOM helpers (textContent only) ----------------------------------------------------

  function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = String(text); if (cls) e.className = cls; return e; }
  function button(text, onclick, cls) { const b = el("button", text, cls); b.onclick = onclick; return b; }
  function fill(id, head, rows) {
    const t = $(id); t.textContent = "";
    const tr = t.insertRow();
    head.forEach((h) => tr.appendChild(el("th", h)));
    if (!rows.length) { const c = t.insertRow().insertCell(); c.colSpan = head.length; c.textContent = "none"; c.className = "muted"; }
    rows.forEach((r) => { const row = t.insertRow(); r.forEach((c) => {
      const cell = row.insertCell();
      if (c instanceof Node) cell.appendChild(c); else cell.textContent = c === null || c === undefined ? "" : String(c);
    }); });
  }
  function bar(p) { const d = el("div", undefined, "bar"); const i = el("i"); i.style.width = Math.max(0, Math.min(100, p)) + "%"; d.appendChild(i); return d; }
  const cap = (v) => (v === null || v === undefined ? "unlimited" : v);

  // ---- pick instead of typing ------------------------------------------------------------

  /** The value, or the value and its words when it has some: "1000000 (1 million)". */
  const choiceText = (c) => (c.label ? c.value + " (" + c.label + ")" : c.value);
  const MAX_CHOICES = 300; // SECURITY: a long answer cannot flood the page (CWE-400)
  /**
   * Puts a list of usual values beside a field. The field stays an ordinary input: typing anything else always works, and
   * the gateway checks the value as before (CWE-20, CWE-602). Calling it again replaces the list, and only when it changed,
   * so a refresh does not close a list that is open. An empty list shows nothing.
   * The list follows the field: it shows the matching entry, so arrow keys walk through the values.
   * @param {HTMLInputElement} input the field, already in the page
   * @param {{value: string, label?: string}[]} items what to offer; written with textContent only (CWE-79)
   */
  function picker(input, items) {
    items = items.slice(0, MAX_CHOICES);
    let sel = input.nextElementSibling;
    if (!sel || sel.dataset.picker === undefined) {
      sel = el("select"); sel.dataset.picker = "";
      sel.setAttribute("aria-label", "Choose: " + (input.getAttribute("aria-label") || input.id));
      sel.onchange = () => { if (sel.value !== "") { input.value = sel.value; input.dispatchEvent(new Event("input", { bubbles: true })); } };
      input.addEventListener("input", () => { sel.value = input.value; if (sel.selectedIndex < 0) sel.value = ""; });
      input.after(sel);
    }
    const now = JSON.stringify(items);
    if (sel.dataset.picker !== now) {
      sel.dataset.picker = now; sel.textContent = "";
      const first = el("option", "Choose\u2026"); first.value = ""; sel.appendChild(first);
      items.forEach((c) => { const op = el("option", choiceText(c)); op.value = c.value; sel.appendChild(op); });
    }
    sel.hidden = items.length === 0;
    sel.value = input.value; if (sel.selectedIndex < 0) sel.value = "";
  }
  const plain = (list) => list.filter((v, i) => v && list.indexOf(v) === i).map((value) => ({ value }));
  const TOKEN_CAPS = [["100000", "100 thousand: trying it out"], ["1000000", "1 million: light use"], ["10000000", "10 million: daily use"],
    ["100000000", "100 million: a team"]].map(([value, label]) => ({ value, label }));
  const KEY_NAMES = plain(["laptop", "phone", "code-editor", "home-server", "website", "team", "family"]);

  const KEY_LABELS = plain(["second-office", "partner", "friend", "test-gateway"]);
  const CONTEXTS = [["4096", "4K"], ["8192", "8K"], ["16384", "16K"], ["32768", "32K"], ["65536", "64K"], ["131072", "128K"]].map(([value, label]) => ({ value, label }));
  /**
   * What this gateway has right now, for the lists: models, attached node keys, projects. Read-only admin routes; one that
   * is off or fails gives an empty list and the field is typed as before.
   */
  async function liveNames(kinds) {
    const read = async (path, pick) => { try { return pick(await apiOptional(path) || {}); } catch (e) { return []; } };
    const out = { models: [], peers: [], projects: [] };
    await Promise.all([
      kinds.includes("models") && read("/v1/models", (r) => (r.data || []).map((m) => m.id)).then((l) => { out.models = plain(l); }),
      kinds.includes("peers") && read("/v1/admin/nodes/attached", (r) => (r.nodes || []).map((n) => ({ value: n.peer_id, label: n.node_name }))).then((l) => { out.peers = l; }),
      kinds.includes("projects") && read("/v1/admin/projects?limit=200", (r) => (r.data || []).map((x) => ({ value: x.id, label: x.name }))).then((l) => { out.projects = l; }),
    ]);
    return out;
  }

  // ---- tabs ------------------------------------------------------------------------------

  document.querySelectorAll("nav [data-tab]").forEach((b) => { b.onclick = () => { tab = b.dataset.tab; showTab(); refresh(); }; });
  function showTab() {
    document.querySelectorAll("nav [data-tab]").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === tab)));
    document.querySelectorAll("[data-panel]").forEach((s) => { s.hidden = s.dataset.panel !== tab; });
  }

  // ---- overview --------------------------------------------------------------------------

  async function loadOverview() {
    const s = await api("GET", "/v1/status");
    fill("clusters", ["Tier", "Name", "Min VRAM GB", "Online/Total", "Total VRAM GB"],
      s.clusters.map((c) => [c.tier, c.name + (c.apex ? " (apex)" : ""), c.min_vram_gb, c.nodes_online + "/" + c.nodes_total, c.total_vram_gb])
        .concat([["-", "distributed", "-", s.distributed.nodes_online + "/" + s.distributed.nodes_total, s.distributed.total_vram_gb]]));
    fill("nodes", ["Name", "Kind", "Cluster", "Trust", "State", "VRAM", "RAM", "Cores", "Online", "In-flight", "Last seen (s)"],
      s.nodes.map((n) => [n.name, n.kind, n.cluster, n.trust, n.state, n.vram_gb, n.ram_gb, n.cpu_cores, n.online ? "yes" : "no", n.inflight, n.last_seen_s]));
    const b = s.gateway.build || {};
    const rel = b.vcs_revision ? " (" + String(b.vcs_revision).slice(0, 12) + (b.vcs_modified ? ", modified" : "") + (b.go_version ? ", " + b.go_version : "") + ")" : (b.go_version ? " (" + b.go_version + ")" : "");
    $("limits").textContent = "Mode " + s.gateway.routing_mode + " · node trust " + s.gateway.node_trust + " · default min trust " + s.gateway.default_min_trust +
      " · version " + s.gateway.version + rel + " · up " + s.gateway.uptime_s + " s · key rps " +
      s.limits.key_rate_rps + " · ip rps " + s.limits.ip_rate_rps + " · default monthly tokens " + s.limits.default_monthly_tokens;
    const u = await api("GET", "/v1/admin/usage");
    fill("usage", ["Key", "Role", "Tokens", "Requests", "Cap", "Used"],
      u.usage.map((k) => [k.name, k.role, k.total_tokens, k.requests, cap(k.monthly_cap), k.monthly_cap ? bar(100 * k.total_tokens / k.monthly_cap) : ""]));
  }
  $("rebalance").onclick = async () => { try { const r = await api("POST", "/v1/admin/rebalance"); flash("rebalanced, moved " + r.moved, "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); } };

  // ---- cluster map (SVG built with createElementNS) --------------------------------------

  const SVG = "http://www.w3.org/2000/svg";
  function svg(tag, attrs, text) {
    const e = document.createElementNS(SVG, tag);
    Object.keys(attrs).forEach((k) => e.setAttribute(k, String(attrs[k])));
    if (text !== undefined) e.appendChild(document.createTextNode(String(text)));
    return e;
  }
  function nodeDot(n, x, y) {
    const cls = !n.online ? "node-off" : n.inflight > 0 ? "node-busy" : "node-on";
    const c = svg("circle", { cx: x, cy: y, r: 7, class: cls });
    c.appendChild(svg("title", {}, n.name + " · " + n.kind + " · " + n.vram_gb + " GB VRAM · in-flight " + n.inflight + (n.online ? "" : " · offline")));
    return c;
  }
  async function loadMap() {
    const s = await api("GET", "/v1/status");
    const W = 900, rowH = 70, tiers = s.clusters.slice().sort((a, b) => b.tier - a.tier); // apex first (top)
    const H = Math.max(tiers.length * rowH + 20, 180);
    const root = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Cluster map" });
    const byCluster = {};
    s.nodes.forEach((n) => { (byCluster[n.cluster] = byCluster[n.cluster] || []).push(n); });
    tiers.forEach((c, i) => {
      const y = 10 + i * rowH;
      root.appendChild(svg("rect", { x: 10, y, width: 640, height: rowH - 12, rx: 8, class: "tier" + (c.apex ? " apex" : "") }));
      root.appendChild(svg("text", { x: 22, y: y + 20 }, "T" + c.tier + " " + c.name + (c.apex ? " (apex)" : "") + " · ≥" + c.min_vram_gb + " GB"));
      root.appendChild(svg("text", { x: 22, y: y + 40 }, c.nodes_online + "/" + c.nodes_total + " online · " + c.total_vram_gb + " GB"));
      (byCluster[c.name] || []).slice(0, 40).forEach((n, k) => root.appendChild(nodeDot(n, 250 + (k % 20) * 19, y + 18 + Math.floor(k / 20) * 20)));
      if (i < tiers.length - 1) root.appendChild(svg("line", { x1: 330, y1: y + rowH - 12, x2: 330, y2: y + rowH, class: "link" }));
    });
    const d = s.distributed, dh = H - 20;
    root.appendChild(svg("rect", { x: 670, y: 10, width: 220, height: dh, rx: 8, class: "tier" }));
    root.appendChild(svg("text", { x: 682, y: 30 }, "distributed"));
    root.appendChild(svg("text", { x: 682, y: 50 }, d.nodes_online + "/" + d.nodes_total + " online · " + d.total_vram_gb + " GB"));
    (byCluster.distributed || []).slice(0, 60).forEach((n, k) => root.appendChild(nodeDot(n, 690 + (k % 10) * 19, 72 + Math.floor(k / 10) * 20)));
    const box = $("mapbox"); box.textContent = ""; box.appendChild(root);
  }

  // ---- live jobs -------------------------------------------------------------------------

  async function loadJobs() {
    const j = await api("GET", "/v1/admin/jobs");
    $("jobsummary").textContent = j.running + " running · showing " + j.jobs.length + " most recent (" + (j.replica_only ? "this replica" : "all replicas") + ")";
    fill("jobs", ["Job", "State", "Stage", "Tier", "Model", "Progress", "ETA s", j.replica_only ? "Age s" : "Last update s ago", "Key"],
      j.jobs.map((x) => [x.id, el("span", x.state, x.state === "failed" ? "bad" : x.state === "done" ? "ok" : "warn"),
        x.stage, x.tier, x.model, bar(100 * x.progress), x.eta_s, x.age_s === undefined ? x.updated_s : x.age_s, x.owner_key_id]));
  }

  // ---- node approvals --------------------------------------------------------------------

  function numInput(value, label) { const i = el("input"); i.type = "number"; i.min = "0"; i.step = "any"; i.value = String(value); i.setAttribute("aria-label", label); return i; }
  async function loadApprovals() {
    let a;
    try { a = await api("GET", "/v1/admin/nodes/attached"); } catch (e) {
      $("approvalstate").textContent = e.message + " (set GATEWAY_NODE_LISTEN to attach nodes)";
      fill("attached", ["Peer"], []); fill("approvals", ["Peer"], []); return;
    }
    $("approvalstate").textContent = a.approval_required ? "Approval is required: new nodes are not routed until approved." :
      "Approval is off (GATEWAY_NODE_REQUIRE_APPROVAL=false): attached nodes are routed on their own claims.";
    fill("attached", ["Peer id", "Name", "Claimed VRAM / RAM / cores", "Models", "Routed", "Approved", "Approve with limits"],
      a.nodes.map((n) => {
        const box = el("div", undefined, "row");
        const v = numInput(n.claimed.vram_gb, "max VRAM GB"), r = numInput(n.claimed.ram_gb, "max RAM GB"), c = numInput(n.claimed.cpu_cores, "max CPU cores");
        c.step = "1";
        const tr = el("select"); tr.setAttribute("aria-label", "node trust level");
        [["", "default trust"], ["private", "private"], ["trusted", "trusted"], ["public", "public"]].forEach(([v, t]) => { const op = el("option", t); op.value = v; tr.appendChild(op); });
        const go = button(n.approved ? "Update" : "Approve", async () => {
          try {
            const body = { peer_id: n.peer_id, max_vram_gb: Number(v.value), max_ram_gb: Number(r.value), max_cpu_cores: Number(c.value) };
            if (tr.value !== "") body.trust = tr.value;
            await api("POST", "/v1/admin/nodes/approve", body);
            flash("approved " + n.node_name, "ok"); refresh();
          } catch (e) { setMsg(e.message, "bad"); }
        });
        go.disabled = !a.approval_required;
        [v, r, c, tr, go].forEach((x) => box.appendChild(x));
        return [n.peer_id, n.node_name, n.claimed.vram_gb + " / " + n.claimed.ram_gb + " / " + n.claimed.cpu_cores,
          (n.models || []).join(", "), n.routed ? "yes" : "no", a.approval_required ? (n.approved ? "yes" : "no") : "-", box];
      }));
    fill("approvals", ["Peer id", "Name", "Max VRAM / RAM / cores", "Approved by", "Approved at", ""],
      (a.approvals || []).map((x) => [x.peer_id, x.node_name, x.max_vram_gb + " / " + x.max_ram_gb + " / " + x.max_cpu_cores, x.approved_by,
        new Date(x.approved_at * 1000).toISOString(),
        button("Revoke", async () => {
          if (!window.confirm("Revoke approval for " + x.peer_id + "? The node stops receiving work.")) return;
          try { await api("DELETE", "/v1/admin/nodes/approved/" + encodeURIComponent(x.peer_id)); flash("revoked", "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
        }, "danger")]));
  }

  // ---- keys ------------------------------------------------------------------------------

  async function loadKeys() {
    const k = await api("GET", "/v1/admin/keys");
    fill("keys", ["ID", "Name", "Role", "Cap", ""], k.keys.map((x) => {
      const b = button("Delete", async () => {
        if (!window.confirm("Delete key " + x.name + "?")) return;
        try { await api("DELETE", "/v1/admin/keys/" + encodeURIComponent(x.id)); refresh(); } catch (e) { setMsg(e.message, "bad"); }
      }, "danger");
      b.disabled = x.id === "admin-root";
      return [x.id, x.name, x.role, cap(x.monthly_cap), b];
    }));
  }
  picker($("kname"), KEY_NAMES);
  picker($("kcap"), TOKEN_CAPS);
  $("kcreate").onclick = async () => {
    const c = $("kcap").value;
    try {
      const r = await api("POST", "/v1/admin/keys", { name: $("kname").value, role: $("krole").value, monthly_token_cap: c === "" ? undefined : Number(c) });
      $("newkey").textContent = "New key (shown once, copy it now): " + r.key;
      refresh();
    } catch (e) { $("newkey").textContent = e.message; }
  };

  // ---- scheduler (node state and trust, explain, model catalog) ---------------------------

  const stateCls = (st) => (st === "ready" ? "ok" : st === "busy" || st === "provisioning" ? "warn" : "bad");
  async function loadScheduler() {
    const s = await api("GET", "/v1/status");
    fill("schednodes", ["Node", "Cluster", "State", "Trust", "Models resident", "Free GB", "Tokens/s", "Failure rate", "Served", "Set state", "Set trust"],
      s.nodes.map((n) => {
        const st = el("div", undefined, "row"), tc = el("div", undefined, "row");
        [["draining", "Drain"], ["quarantined", "Quarantine"], ["ready", "Ready"]].forEach(([v, t]) => st.appendChild(button(t, async () => {
          try { await api("POST", "/v1/admin/nodes/state", { node: n.name, state: v }); flash(n.name + " set to " + v, "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
        }, v === "ready" ? "secondary" : "danger")));
        const sel = el("select"); sel.setAttribute("aria-label", "trust of " + n.name);
        ["private", "trusted", "public"].forEach((o) => { const op = el("option", o); op.value = o; sel.appendChild(op); });
        sel.value = n.trust;
        tc.appendChild(sel);
        tc.appendChild(button("Set", async () => {
          try { await api("POST", "/v1/admin/nodes/" + encodeURIComponent(n.id) + "/trust", { trust: sel.value }); flash(n.name + " trust " + sel.value, "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
        }, "secondary"));
        const free = (n.devices || []).reduce((a, d) => a + d.free_gb, 0);
        return [n.name, n.cluster, el("span", n.state || "", stateCls(n.state)) , n.trust,
          (n.resident_models || []).map((m) => m.model).join(", "), n.devices ? Math.round(free * 100) / 100 : "", n.tokens_per_s, n.failure_rate, n.served, st, tc];
      }));
    const c = await apiOptional("/v1/admin/models/catalog");
    // Models a node offers now, and the catalog's, which a node may still have to fetch.
    picker($("exmodel"), plain((await liveNames(["models"])).models.map((m) => m.value).concat(((c && c.models) || []).map((m) => m.name))));
    if (!c || !c.enabled) {
      $("catstate").textContent = "No model catalog (GATEWAY_MODEL_CATALOG_FILE is empty): any model name a node offers is routable.";
      fill("catalog", ["Model"], []); fill("catprov", ["Peer", "Model"], []);
    } else {
      $("catstate").textContent = "Catalog on · auto-provision " + (c.auto_provision ? "on" : "off") + " · allowed sources: " + ((c.allowed_sources || []).join(", ") || "none");
      fill("catalog", ["Model", "Digest", "Source", "Auto-provision", "VRAM GB"], (c.models || []).map((m) => [m.name, m.digest, m.source, m.auto_provision ? "yes" : "no", m.vram_gb === undefined ? "" : m.vram_gb]));
      fill("catprov", ["Provisioning on peer", "Model"], (c.provisioning || []).map((p) => [p.peer_id, p.model]));
    }
  }
  picker($("exctx"), CONTEXTS);
  $("explain").onclick = async () => {
    const body = { model: $("exmodel").value.trim(), trust: $("extrust").value };
    if ($("exctx").value !== "") body.context_tokens = Number($("exctx").value);
    try {
      const r = await api("POST", "/v1/admin/scheduler/explain", body);
      $("exsummary").textContent = "Needs " + r.need_gb + " GB (+" + r.context_gb + " GB context) · trust " + r.trust + " · order: " + r.order;
      fill("excands", ["Node", "Cluster", "State", "Score", "Affinity", "Headroom", "Queue", "Speed", "Health", "Resident", "Free after GB", "Evicts"],
        r.candidates.map((x) => { const k = x.components || {};
          return [x.node, x.cluster, x.state, x.score, k.affinity, k.headroom, k.queue, k.speed, k.health, x.resident ? "yes" : "no", x.free_after_gb, (x.evicts || []).join(", ")]; }));
      fill("exexcluded", ["Node", "Cluster", "Trust", "Reason"], r.excluded.map((x) => [x.node, x.cluster, x.trust, x.reason]));
    } catch (e) { $("exsummary").textContent = e.message; }
  };

  // ---- activity (usage chart and audit trail) ----------------------------------------------

  async function loadActivity() {
    const h = await api("GET", "/v1/admin/usage/history");
    const rows = h.buckets, max = Math.max(1, ...rows.map((b) => b.tokens)), total = rows.reduce((a, b) => a + b.tokens, 0);
    $("usagesummary").textContent = total + " tokens and " + rows.reduce((a, b) => a + b.requests, 0) + " requests in " + rows.length + " h (peak hour " + max + " tokens)" + (h.replica_only ? " · this replica" : "");
    const W = 900, H = 160, bw = W / rows.length, root = svg("svg", { viewBox: "0 0 " + W + " " + (H + 20), role: "img", "aria-label": "Tokens per hour" });
    rows.forEach((b, i) => {
      const bh = Math.round((H - 4) * b.tokens / max);
      const r = svg("rect", { x: i * bw + 0.5, y: H - bh, width: Math.max(1, bw - 1), height: Math.max(b.tokens > 0 ? 1 : 0, bh), class: "chartbar" });
      r.appendChild(svg("title", {}, when(b.start) + " · " + b.tokens + " tokens · " + b.requests + " requests"));
      root.appendChild(r);
    });
    root.appendChild(svg("line", { x1: 0, y1: H, x2: W, y2: H, class: "link" }));
    root.appendChild(svg("text", { x: 2, y: H + 15 }, when(rows[0].start).slice(0, 13) + "Z"));
    root.appendChild(svg("text", { x: W - 2, y: H + 15, "text-anchor": "end" }, "now"));
    const box = $("usagechart"); box.textContent = ""; box.appendChild(root);
    fill("topkeys", ["Key", "Tokens"], h.top_keys.map((k) => [k.key_id, k.tokens]));
    const a = await api("GET", "/v1/admin/audit");
    const multi = a.events.some((e) => e.replica); // events carry the gateway id only with Redis shared state
    fill("audit", ["When", "Kind", "Method", "Path", "Key", "Address", "Status"].concat(multi ? ["Replica"] : []),
      a.events.map((e) => [when(e.at), el("span", e.kind, e.kind === "denied" ? "bad" : e.kind === "federation" ? "muted" : "warn"), e.method, e.path, e.key_id || (e.subject ? "member " + shortId(e.subject) : ""), e.ip, e.status || ""].concat(multi ? [e.replica || ""] : [])));
  }

  // ---- data (projects, key data, owner transfer) ------------------------------------------

  const KEY_ID = /^(k[0-9a-f]{10}|admin-root)$/;
  async function loadData() {
    const q = $("orphaned").checked ? "?orphaned=1&limit=200" : "?limit=200";
    const r = await api("GET", "/v1/admin/projects" + q);
    const keys = (await api("GET", "/v1/admin/keys")).keys.map((k) => ({ value: k.id, label: k.name, role: k.role }));
    // A deleted key can still own data, so owners without a key are offered here too.
    const gone = plain(r.data.filter((x) => !x.owner_exists).map((x) => x.owner_key_id)).map((c) => ({ value: c.value, label: "deleted key" }));
    picker($("dkey"), keys.concat(gone).map((k) => ({ value: k.value, label: k.label })));
    $("projsummary").textContent = "Showing " + r.data.length + " of " + r.total + " projects (this replica).";
    fill("projects", ["Project", "Name", "Owner key", "Owner exists", "Members", "Files", "Bytes", "Updated", "Give to key"],
      r.data.map((x) => {
        const to = textInput("user key id", "new owner key id of " + x.name, 32), box = el("div", undefined, "row");
        box.appendChild(to);
        picker(to, keys.filter((k) => k.role === "user" && k.value !== x.owner_key_id).map((k) => ({ value: k.value, label: k.label })));
        box.appendChild(button("Transfer", async () => {
          if (!KEY_ID.test(to.value.trim())) { setMsg("enter an existing user key id", "bad"); return; }
          if (!window.confirm("Give project " + x.name + " to key " + to.value.trim() + "?")) return;
          try { await api("POST", "/v1/admin/projects/" + encodeURIComponent(x.id) + "/owner", { owner_key_id: to.value.trim() }); flash("project transferred", "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
        }, "secondary"));
        return [shortId(x.id), x.name, x.owner_key_id, el("span", x.owner_exists ? "yes" : "no", x.owner_exists ? "ok" : "bad"), x.member_count, x.file_count, x.bytes, when(x.updated_at), box];
      }));
  }
  $("projreload").onclick = () => refresh();
  $("orphaned").onchange = () => refresh();
  function keyId() { const k = $("dkey").value.trim(); if (!KEY_ID.test(k)) { $("dresult").textContent = "enter a key id like k0123456789"; return ""; } return k; }
  $("dsummary").onclick = async () => {
    const k = keyId(); if (!k) return;
    try {
      const d = await api("GET", "/v1/admin/keys/" + encodeURIComponent(k) + "/data");
      $("dresult").textContent = "Key " + (d.key_exists ? "exists" : "no longer exists") + " · scope: " + d.scope;
      kv("dsummarytable", [["Files", d.files.count + " (" + d.files.bytes + " bytes)"], ["Upload sessions", d.upload_sessions.count + " (" + d.upload_sessions.reserved_bytes + " bytes reserved)"],
        ["Projects owned", d.projects_owned.map((p) => p.name + " (" + p.file_count + " files)").join(", ") || "none"], ["Project memberships", d.project_memberships], ["Quota used (bytes)", d.quota_used_bytes]]);
    } catch (e) { $("dresult").textContent = e.message; }
  };
  $("dpurge").onclick = async () => {
    const k = keyId(); if (!k) return;
    if (!window.confirm("Permanently delete ALL data of key " + k + " (files, upload sessions, the projects it owns and their records)? This cannot be undone.")) return;
    try {
      const r = await api("DELETE", "/v1/admin/keys/" + encodeURIComponent(k) + "/data");
      $("dresult").textContent = (r.complete ? "Purged. " : "Incomplete (retry): ") + r.files_deleted + " files, " + r.bytes_freed + " bytes, " + r.projects_deleted + " projects, " + r.upload_sessions_aborted + " upload sessions; not removed " + r.records_not_removed + ", busy " + r.upload_sessions_busy + ".";
      refresh();
    } catch (e) { $("dresult").textContent = e.message; }
  };

  // ---- discovery ---------------------------------------------------------------------------

  async function loadDiscovery() {
    const d = await apiOptional("/v1/admin/discovery");
    if (!d) {
      $("discstate").textContent = "Discovery is off (GATEWAY_DISCOVERY_ADVERTISE=off): this gateway publishes no advertisement and answers no probe.";
      fill("discinfo", ["Field", "Value"], []); fill("discdirs", ["Directory"], []); return;
    }
    $("discstate").textContent = "Publishing a signed advertisement. Nodes join by: " + d.enrollment + ".";
    kv("discinfo", [["Gateway id", d.gateway_id], ["Public key (base64)", d.public_key], ["Enrollment", d.enrollment], ["Last sequence", d.last_seq]]);
    fill("discdirs", ["Directory", "Last attempt", "Last status", "Last success"],
      (d.directories || []).map((x) => [x.url, when(x.last_attempt_unix), el("span", x.last_status === 0 ? "no answer" : x.last_status, x.last_status >= 200 && x.last_status < 300 ? "ok" : "bad"), when(x.last_ok_unix)]));
  }

  // ---- tool calls ---------------------------------------------------------------------------

  async function loadTools() {
    const t = await api("GET", "/v1/toolkits/stats");
    const tot = t.totals || {};
    $("toolsummary").textContent = "Since " + when(t.since) + " · calls " + tot.calls + " · tool errors " + tot.tool_errors + " · refused " + tot.refused;
    fill("toolstats", ["Tool", "Toolkit", "Kind", "Calls", "OK", "Errors", "Refused", "Approved / rejected / expired", "Avg ms", "Max ms", "Last call"],
      (t.tools || []).map((x) => { const a = x.approvals || {};
        return [x.tool, x.toolkit, x.kind, x.calls, x.ok, x.tool_errors, x.refused, a.approved + " / " + a.rejected + " / " + a.expired, x.avg_ms, x.max_ms, when(x.last_at)]; }));
    fill("toolrecent", ["When", "Tool", "Outcome", "ms", "Source"], (t.recent || []).slice().reverse().map((x) => [when(x.at), x.tool, x.outcome, x.ms, x.source]));
  }

  // ---- federation (hub: members and tokens; member: the link) ------------------------------

  const when = (unix) => (unix ? new Date(unix * 1000).toISOString() : "");
  const shortId = (id) => (id ? String(id).slice(0, 12) : "");
  function kv(id, pairs) { fill(id, ["Field", "Value"], pairs.map(([k, v]) => [k, v])); }
  function textInput(placeholder, label, max) { const i = el("input"); i.placeholder = placeholder; i.maxLength = max || 64; i.setAttribute("aria-label", label); i.autocomplete = "off"; i.spellcheck = false; return i; }
  function trustSelect(value) { const sel = el("select"); sel.setAttribute("aria-label", "member level"); ["trusted", "public"].forEach((o) => { const op = el("option", o); op.value = o; sel.appendChild(op); }); sel.value = value === "public" ? "public" : "trusted"; return sel; }

  async function loadFederation() {
    const hub = await apiOptional("/v1/admin/federation/hub");
    $("fedhub").hidden = !hub;
    if (hub) { await loadHub(hub); $("fedmember").hidden = true; return; }
    const link = await apiOptional("/v1/admin/federation");
    $("fedmember").hidden = !link;
    if (link) { loadMemberLink(link); return; }
    $("fedstate").textContent = "Federation is off: this gateway is neither a hub (GATEWAY_FEDERATION_HUB) nor a member (GATEWAY_FEDERATION).";
  }

  async function loadHub(hub) {
    const m = hub.members || {};
    $("fedstate").textContent = "This gateway is a federation hub. Members connected: " + hub.connected + " · pending " + m.pending + " · approved " + m.approved + " · revoked " + m.revoked + " · tokens " + hub.tokens + ".";
    kv("fedhubinfo", [["Hub id (members pin it)", hub.hub_id], ["Hub public key (members pin it)", hub.hub_public_key_hex], ["Member listener", hub.listen]]);
    const list = await api("GET", "/v1/admin/federation/members");
    fill("fedmembers", ["Member", "Label", "Status", "Level", "Entries", "Connected", "In-flight", "Slots free / max", "Quota left", "Requests ok / errors / refused", "Software", "Last seen", "Actions"],
      (list.members || []).map((x) => {
        const row = el("div", undefined, "row");
        if (x.status !== "revoked") {
          const lvl = trustSelect(x.trust), lab = textInput("label", "member label");
          lab.value = x.label || "";
          row.appendChild(lvl); row.appendChild(lab);
          row.appendChild(button(x.status === "pending" ? "Approve" : "Update", async () => {
            try {
              const body = { member_id: x.member_id, trust: lvl.value };
              if (lab.value.trim() !== "") body.label = lab.value.trim();
              const r = await api("POST", "/v1/admin/federation/members/approve", body);
              flash("member " + shortId(r.member_id) + " " + r.status + " as " + r.trust, "ok"); refresh();
            } catch (e) { setMsg(e.message, "bad"); }
          }));
          row.appendChild(button("Revoke", async () => {
            if (!window.confirm("Revoke member " + shortId(x.member_id) + "? It stops receiving work at once and must join again with a new key and token.")) return;
            try { await api("DELETE", "/v1/admin/federation/members/" + encodeURIComponent(x.member_id)); flash("member revoked", "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
          }, "danger"));
        }
        const c = x.capacity || {}, st = x.stats || {};
        const idCell = el("span", shortId(x.member_id)); idCell.title = x.member_id;
        return [idCell, x.label, el("span", x.status, x.status === "approved" ? "ok" : x.status === "revoked" ? "bad" : "warn"), x.trust,
          (x.entries || []).join(", "), x.connected ? "yes" : "no", x.in_flight,
          c.free_slots === undefined ? "" : c.free_slots + " / " + c.max_concurrent,
          c.quota_remaining_tokens === undefined ? "" : (c.usage_unavailable ? "unknown" : c.quota_remaining_tokens),
          st.requests === undefined ? "" : st.ok + " / " + st.errors + " / " + st.refused,
          x.software, x.last_seen || "", row];
      }));
    const t = await api("GET", "/v1/admin/federation/tokens");
    fill("fedtokens", ["Token id", "Label", "Created", "By", "Used by member", "Revoked", ""],
      (t.tokens || []).map((x) => {
        const b = button("Revoke", async () => {
          const used = x.member_id ? " It was used by member " + shortId(x.member_id) + ", which is revoked with it." : "";
          if (!window.confirm("Revoke token " + x.token_id + "?" + used)) return;
          try { await api("DELETE", "/v1/admin/federation/tokens/" + encodeURIComponent(x.token_id)); flash("token revoked", "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
        }, "danger");
        b.disabled = !!x.revoked;
        return [x.token_id, x.label, when(x.created_at), x.created_by, shortId(x.member_id), x.revoked ? "yes" : "no", b];
      }));
  }
  picker($("ftlabel"), KEY_LABELS);
  $("ftcreate").onclick = async () => {
    try {
      const label = $("ftlabel").value.trim();
      const r = await api("POST", "/v1/admin/federation/tokens", label === "" ? {} : { label });
      // SECURITY: the token is shown once, in this page only; the hub keeps a digest.
      $("fednewtoken").textContent = "Token " + r.token_id + " (shown once, give it to the member operator over a private channel): " + r.token;
      $("ftlabel").value = "";
      refresh();
    } catch (e) { $("fednewtoken").textContent = e.message; }
  };

  function loadMemberLink(l) {
    $("fedstate").textContent = "This gateway is a federation member. Link state: " + l.state + ".";
    const c = l.counts || {}, lim = l.limits || {}, u = l.usage || {};
    kv("fedlink", [
      ["State", el("span", l.state, l.state === "connected" ? "ok" : l.state === "left" ? "muted" : "warn")],
      ["Hub", l.hub_id + " at " + l.hub_url], ["Member id", l.member_id],
      ["Member public key (give it to the hub operator)", l.member_public_key_hex],
      ["Last error", l.last_error || "none"], ["Last heartbeat", l.last_heartbeat_at || ""], ["In-flight", l.in_flight],
      ["Counts", "accepted " + (c.accepted || 0) + " · completed " + (c.completed || 0) + " · failed " + (c.failed || 0) + " · cancelled " + (c.cancelled || 0) + " · refused " + (c.refused || 0) + " · rejected " + (c.rejected || 0)],
      ["Limits", "max concurrent " + lim.max_concurrent + " · monthly tokens " + lim.monthly_tokens + " · min node level " + lim.min_node_trust],
      ["Usage this month", (u.total_tokens === undefined ? "" : u.total_tokens + " tokens")],
    ]);
    $("fedleave").disabled = l.state === "left";
  }
  $("fedleave").onclick = async () => {
    if (!window.confirm("Leave the hub? Running federated requests are cancelled and the hub stops sending work. Joining again needs a restart after deleting the .left marker.")) return;
    try { await api("POST", "/v1/admin/federation/leave"); flash("left the hub", "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
  };

  // ---- config wizard ---------------------------------------------------------------------

  /** 32 random bytes as hex from the browser CSPRNG. */
  function randomSecret() { const b = new Uint8Array(32); crypto.getRandomValues(b); return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""); }

  let names = { models: [], peers: [], projects: [] };
  const changed = (s) => (wizard[s.key] || "") !== s.default;
  /** Whether the wizard shows a setting now. A search looks through all of them, whatever the view. */
  function shown(s) {
    const words = $("cfgfind").value.toLowerCase().split(/[\s_-]+/).filter((w) => w);
    if (words.length) { const text = ("gateway " + s.key + " " + s.group + " " + s.help).toLowerCase(); return words.every((w) => text.includes(w)); }
    return $("cfgshow").value === "all" || ($("cfgshow").value === "changed" ? changed(s) : schema.common.includes(s.key));
  }
  $("cfgfind").oninput = $("cfgshow").onchange = () => { if (schema) renderSettings(); };
  const UPPER = ["tls", "id", "ip", "vram", "gb", "url", "api", "cidrs", "pq", "ttl", "kv", "ca", "sha256", "stun", "turn", "lan", "a2a", "tcp", "os"];
  /** A readable name made from the setting's key: MAX_OUTPUT_TOKENS becomes "Max output tokens". */
  const settingName = (key) => key.toLowerCase().split("_").map((w, i) => (w === "sec" ? "(seconds)" : w === "rps" ? "per second" : UPPER.includes(w) ? w.toUpperCase() : i ? w : w[0].toUpperCase() + w.slice(1))).join(" ");
  /** The words of a comma-separated setting, in the order they were added (some lists are in order of preference). */
  const wordsOf = (v) => v.split(",").map((w) => w.trim()).filter((w) => w);
  /**
   * Tick boxes for a setting that knows a fixed set of words. They write into the text field, which stays editable.
   * @param {HTMLInputElement} input the setting's field
   * @param {{value: string, label?: string}[]} words every word the gateway knows
   */
  function tickBoxes(input, words) {
    const set = el("fieldset", undefined, "words"); set.setAttribute("aria-label", input.getAttribute("aria-label"));
    const boxes = words.map((w) => {
      const l = el("label"), b = el("input"); b.type = "checkbox"; b.value = w.value;
      b.onchange = () => {
        const rest = wordsOf(input.value).filter((x) => x !== w.value);
        input.value = (b.checked ? rest.concat(w.value) : rest).join(",");
        input.dispatchEvent(new Event("input", { bubbles: true }));
      };
      l.appendChild(b); l.appendChild(el("span", choiceText(w))); set.appendChild(l);
      return b;
    });
    const sync = () => { const on = wordsOf(input.value); boxes.forEach((b) => { b.checked = on.includes(b.value); }); };
    input.addEventListener("input", sync); sync();
    return set;
  }
  /** A list and an Add button for a field that takes several names (models, node keys), separated by commas. */
  function adder(input, items) {
    const sel = el("select"); sel.dataset.picker = ""; sel.setAttribute("aria-label", "Choose one to add: " + input.getAttribute("aria-label"));
    items.slice(0, MAX_CHOICES).forEach((c) => { const op = el("option", choiceText(c)); op.value = c.value; sel.appendChild(op); });
    return [sel, button("Add", () => {
      const have = wordsOf(input.value);
      if (!have.includes(sel.value)) { input.value = have.concat(sel.value).join(","); input.dispatchEvent(new Event("input", { bubbles: true })); }
    }, "secondary")];
  }

  async function loadWizard() {
    if (schema) return;
    schema = await api("GET", "/v1/admin/config/schema");
    // An older gateway sends no lists: the wizard then works as plain fields.
    ["choices", "words", "live"].forEach((k) => { schema[k] = schema[k] || {}; });
    schema.common = schema.common || [];
    if (!schema.common.length) $("cfgshow").value = "all";
    names = await liveNames(Object.values(schema.live));
    schema.settings.forEach((s) => { wizard[s.key] = s.default; });
    const pbox = $("presets"); pbox.textContent = "";
    schema.presets.forEach((p) => {
      const d = el("div", undefined, "preset");
      d.appendChild(el("b", p.name)); d.appendChild(el("p", p.help));
      d.appendChild(button("Use " + p.name, () => { schema.settings.forEach((s) => { if (s.type !== "secret") wizard[s.key] = s.default; }); Object.assign(wizard, p.values); renderSettings(); }));
      pbox.appendChild(d);
    });
    renderSettings();
  }
  // GROUP_ORDER: the order the wizard shows the setting groups in; unknown groups follow, in schema order.
  const GROUP_ORDER = ["network", "secrets", "limits", "routing", "scheduler", "trust", "accounts", "nodes", "discovery", "federation", "agents", "experimental", "storage", "uploads", "logging"];
  function renderSettings() {
    const box = $("settings"); box.textContent = "";
    let group = "";
    let grid = null;
    const rank = (g) => { const i = GROUP_ORDER.indexOf(g); return i < 0 ? GROUP_ORDER.length : i; };
    const visible = schema.settings.filter(shown);
    $("cfgcount").textContent = visible.length + " of " + schema.settings.length + " settings";
    visible.map((s, i) => [s, i]).sort((a, b) => rank(a[0].group) - rank(b[0].group) || a[1] - b[1]).map((x) => x[0]).forEach((s) => {
      if (s.group !== group) { group = s.group; box.appendChild(el("h3", group)); grid = el("div", undefined, "grid"); box.appendChild(grid); }
      const id = "cfg-" + s.key;
      const label = el("label"); label.htmlFor = id;
      label.appendChild(el("b", settingName(s.key))); label.appendChild(el("span", "GATEWAY_" + s.key, "muted"));
      let input;
      if (s.type === "bool" || s.type === "enum") {
        input = el("select");
        const opts = s.type === "bool" ? ["true", "false"] : s.options;
        opts.forEach((o) => { const op = el("option", o === s.default ? o + " (default)" : o); op.value = o; input.appendChild(op); });
      } else {
        input = el("input");
        input.type = s.type === "secret" ? "password" : (s.type === "number" || s.type === "integer") ? "number" : "text";
        if (s.min !== undefined && input.type === "number") input.min = String(s.min);
        if (s.max !== undefined && input.type === "number") input.max = String(s.max);
        if (s.type === "integer") input.step = "1";
        input.autocomplete = "off"; input.spellcheck = false; input.maxLength = 4096;
        input.placeholder = s.default === "" ? "(empty)" : s.default;
      }
      input.id = id; input.setAttribute("aria-label", "GATEWAY_" + s.key);
      input.value = wizard[s.key] || "";
      input.oninput = input.onchange = () => { wizard[s.key] = input.value; renderEnv(); };
      let help = s.help;
      if (s.type !== "secret" && (s.min !== undefined || s.max !== undefined)) help += " Range " + (s.min !== undefined ? s.min : "") + ".." + (s.max !== undefined ? s.max : "") + ".";
      const cell = el("div", undefined, "pick"); cell.appendChild(input);
      // SECURITY: a secret gets no list, whatever the answer says (CWE-522).
      if (input.tagName === "INPUT" && s.type !== "secret") {
        const live = names[schema.live[s.key]] || [];
        const many = s.type === "list" || s.key === "AUTOPILOT_ASSIST_MODELS"; // that one is a comma list too
        if (schema.words[s.key]) cell.appendChild(tickBoxes(input, schema.words[s.key]));
        else if (live.length && many) adder(input, live).forEach((x) => cell.appendChild(x));
        else picker(input, live.concat(schema.choices[s.key] || []));
      }
      grid.appendChild(label); grid.appendChild(cell); grid.appendChild(el("span", help, "muted"));
    });
    if (!visible.length) box.appendChild(el("p", "No setting matches.", "muted"));
    renderEnv();
  }
  function renderEnv() {
    const lines = ["# Generated by the gateway admin config wizard. Keep this file owner-only (chmod 600) and out of git."];
    schema.settings.forEach((s) => {
      const v = (wizard[s.key] || "").trim();
      if (v !== "" && (v !== s.default || s.type === "secret")) lines.push("GATEWAY_" + s.key + "=" + v.replace(/[\r\n]/g, ""));
    });
    $("envout").value = lines.join("\n") + "\n";
  }
  $("genSecrets").onclick = () => {
    schema && schema.settings.forEach((s) => {
      // Only these are this gateway's own random values. Every other secret is an address, has a form of its own or must
      // match another service, so a random one would be refused or would switch a feature on.
      if (!["ADMIN_KEY", "ENROLL_TOKEN", "SIGNING_KEY", "METRICS_TOKEN"].includes(s.key) || (wizard[s.key] || "") !== "") return;
      if (s.key === "ENROLL_TOKEN" && !wizard.NODE_LISTEN) return; // only needed for node attachment
      if (s.key === "METRICS_TOKEN" && wizard.ALLOW_PRIVATE_NODES !== "false") return; // public preset turns metrics on
      wizard[s.key] = randomSecret();
    });
    renderSettings();
  };
  /**
   * Builds the body for /v1/admin/config/validate. SECURITY: each secret is replaced by a
   * placeholder of the same length (equal secrets map to equal placeholders, so the
   * "must differ" rules still work), and the Redis URL loses its user:password part.
   */
  function proposedEnv() {
    const env = {}, seen = new Map();
    schema.settings.forEach((s) => {
      let v = (wizard[s.key] || "").trim();
      // Defaults are left out: the gateway fills them in itself, and it takes a limited number of settings per check.
      if (v === "" || (v === s.default && s.type !== "secret")) return;
      if (s.key === "REDIS_URL") {
        try { const u = new URL(v); u.username = ""; u.password = ""; v = u.toString(); } catch (e) { /* invalid URL: the server reports it */ }
      } else if (s.type === "secret") {
        if (!seen.has(v)) seen.set(v, "placeholder" + seen.size + "-");
        const tag = seen.get(v);
        v = (tag + "x".repeat(Math.max(0, v.length - tag.length))).slice(0, Math.max(v.length, 1));
        if (v.length < tag.length) v = "p".repeat(v.length); // short (invalid) secrets keep their length
      }
      env["GATEWAY_" + s.key] = v;
    });
    return env;
  }
  let wrong = ""; // the setting the last check complained about
  $("vshow").onclick = () => { $("cfgfind").value = wrong; renderSettings(); const f = $("cfg-" + wrong); if (f) f.focus(); };
  $("validate").onclick = async () => {
    const out = $("vresult");
    try {
      const r = await api("POST", "/v1/admin/config/validate", { env: proposedEnv() });
      out.textContent = r.valid ? "Settings pass the gateway's rules." + (r.note ? " " + r.note + "." : "") : r.error;
      out.className = r.valid ? "ok" : "bad";
      // The first setting the message names, so one press leads to it. SECURITY: never the one that turns TLS off (CWE-319).
      const named = r.valid ? [] : ((r.key || "") + " " + r.error).match(/[A-Z0-9]+(_[A-Z0-9]+)+/g) || [];
      wrong = named.map((w) => w.replace(/^GATEWAY_/, "")).find((k) => k !== "ALLOW_INSECURE_HTTP" && schema.settings.some((s) => s.key === k)) || "";
      $("vshow").hidden = !wrong;
    } catch (e) { $("vshow").hidden = true; out.textContent = e.message; out.className = "bad"; }
  };
  $("copyEnv").onclick = async () => { try { await navigator.clipboard.writeText($("envout").value); setMsg("copied", "ok"); } catch (e) { $("envout").select(); } };
  $("downloadEnv").onclick = () => {
    const url = URL.createObjectURL(new Blob([$("envout").value], { type: "text/plain" }));
    const a = el("a"); a.href = url; a.download = "gateway.env"; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  // ---- refresh loop ----------------------------------------------------------------------

  const loaders = { overview: loadOverview, map: loadMap, jobs: loadJobs, scheduler: loadScheduler, activity: loadActivity, data: loadData, discovery: loadDiscovery, tools: loadTools, approvals: loadApprovals, keys: loadKeys, federation: loadFederation, wizard: loadWizard };
  let busy = false, again = false;
  async function refresh() {
    if (!adminKey) return;
    if (busy) { again = true; return; } // run once more when the load in flight is done
    busy = true;
    try { await loaders[tab](); if (adminKey && Date.now() >= flashUntil) setMsg("connected", "ok"); } catch (e) { if (adminKey) setMsg(e.message, "bad"); } finally {
      busy = false;
      if (again) { again = false; refresh(); }
    }
  }
  $("connect").onclick = () => {
    adminKey = $("key").value.trim();
    $("key").value = ""; // SECURITY: do not leave the key in the field
    if (!adminKey) { setMsg("enter the admin key", "bad"); return; }
    $("disconnect").disabled = false; $("connect").disabled = true; lastInput = Date.now();
    refresh();
  };
  $("key").addEventListener("keydown", (e) => { if (e.key === "Enter") $("connect").click(); });
  $("disconnect").onclick = () => disconnect();
  // Live job view refreshes every 2 s, other tabs every 5 s (wizard and keys do not poll).
  setInterval(() => { if (tab === "jobs") refresh(); }, 2000);
  setInterval(() => { if (tab === "overview" || tab === "map" || tab === "approvals" || tab === "federation" || tab === "discovery" || tab === "tools" || tab === "activity") refresh(); }, 5000);
  showTab();
})();

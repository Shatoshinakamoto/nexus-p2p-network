/*
 * Admin GUI of the Python, Rust and TypeScript reference gateways (served as /admin/app.js). Byte-identical in the
 * three; the Go gateway has its own, larger page.
 *
 * Talks only to routes all four gateways serve: /v1/status, /v1/admin/{usage,usage/history,audit,keys,rebalance,
 * nodes/{id}/trust,models/catalog}.
 *
 * Security controls:
 *  - The admin key lives in a closure variable only (no cookies, localStorage or sessionStorage), is sent only as an
 *    Authorization: Bearer header to this origin, and is cleared on Disconnect, on any 401 and after 15 minutes
 *    without user input (ASVS V3.3, NIST AC-11, AC-12). Bearer auth with no cookies leaves no CSRF surface (CWE-352).
 *  - Every dynamic value is written with textContent or SVG text nodes; no HTML string is ever parsed (CWE-79).
 * No third-party libraries.
 */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const IDLE_MS = 15 * 60 * 1000;
  let adminKey = ""; // SECURITY: memory only; never persisted
  let lastInput = Date.now();
  let tab = "overview";

  function setMsg(text, cls) { $("msg").textContent = text; $("msg").className = cls || ""; }
  let flashUntil = 0;
  function flash(text, cls) { setMsg(text, cls); flashUntil = Date.now() + 5000; }
  function disconnect(reason) {
    adminKey = ""; $("disconnect").disabled = true; $("connect").disabled = false;
    setMsg(reason || "disconnected", reason ? "bad" : "muted");
  }
  ["keydown", "pointerdown", "wheel"].forEach((ev) => document.addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true }));
  setInterval(() => { if (adminKey && Date.now() - lastInput > IDLE_MS) disconnect("signed out after 15 minutes idle"); }, 30000);

  /** Calls the admin API; throws Error(message) on failure and forgets the key on a 401. */
  async function api(method, path, body) {
    if (!adminKey) throw new Error("not connected");
    const r = await fetch(path, {
      method, credentials: "omit", cache: "no-store", redirect: "error",
      headers: { Authorization: "Bearer " + adminKey, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) { disconnect("admin key refused"); throw new Error("admin key refused"); }
    if (!r.ok) throw new Error((j.error && (j.error.message || j.error)) || ("HTTP " + r.status));
    return j;
  }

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

  document.querySelectorAll("nav [data-tab]").forEach((b) => { b.onclick = () => { tab = b.dataset.tab; showTab(); refresh(); }; });
  function showTab() {
    document.querySelectorAll("nav [data-tab]").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === tab)));
    document.querySelectorAll("[data-panel]").forEach((s) => { s.hidden = s.dataset.panel !== tab; });
  }

  // ---- overview ---------------------------------------------------------------------------
  async function loadOverview() {
    const s = await api("GET", "/v1/status");
    fill("clusters", ["Tier", "Name", "Min VRAM GB", "Online/Total", "Total VRAM GB"],
      s.clusters.map((c) => [c.tier, c.name + (c.apex ? " (apex)" : ""), c.min_vram_gb, c.nodes_online + "/" + c.nodes_total, c.total_vram_gb])
        .concat([["-", "distributed", "-", s.distributed.nodes_online + "/" + s.distributed.nodes_total, s.distributed.total_vram_gb]]));
    fill("nodes", ["Name", "Kind", "Cluster", "Trust", "VRAM", "Online", "In-flight", "Last seen (s)"],
      s.nodes.map((n) => [n.name, n.kind, n.cluster, n.trust, n.vram_gb, n.online ? "yes" : "no", n.inflight, n.last_seen_s]));
    $("limits").textContent = "Mode " + s.gateway.routing_mode + " · node trust " + s.gateway.node_trust + " · default min trust " + s.gateway.default_min_trust +
      " · version " + s.gateway.version + " · up " + s.gateway.uptime_s + " s · key rps " + s.limits.key_rate_rps + " · ip rps " + s.limits.ip_rate_rps +
      " · default monthly tokens " + s.limits.default_monthly_tokens;
    const u = await api("GET", "/v1/admin/usage");
    fill("usage", ["Key", "Role", "Tokens", "Requests", "Cap", "Used"],
      u.usage.map((k) => [k.name, k.role, k.total_tokens, k.requests, cap(k.monthly_cap), k.monthly_cap ? bar(100 * k.total_tokens / k.monthly_cap) : ""]));
  }
  $("rebalance").onclick = async () => { try { const r = await api("POST", "/v1/admin/rebalance"); flash("rebalanced, moved " + r.moved, "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); } };

  // ---- cluster map (SVG built with createElementNS) -----------------------------------------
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
    const W = 900, rowH = 70, tiers = s.clusters.slice().sort((a, b) => b.tier - a.tier);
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
    });
    const d = s.distributed, dh = H - 20;
    root.appendChild(svg("rect", { x: 670, y: 10, width: 220, height: dh, rx: 8, class: "tier" }));
    root.appendChild(svg("text", { x: 682, y: 30 }, "distributed"));
    root.appendChild(svg("text", { x: 682, y: 50 }, d.nodes_online + "/" + d.nodes_total + " online · " + d.total_vram_gb + " GB"));
    (byCluster.distributed || []).slice(0, 60).forEach((n, k) => root.appendChild(nodeDot(n, 690 + (k % 10) * 19, 72 + Math.floor(k / 10) * 20)));
    const box = $("mapbox"); box.textContent = ""; box.appendChild(root);
  }

  // ---- nodes and trust ----------------------------------------------------------------------
  async function loadTrust() {
    const s = await api("GET", "/v1/status");
    $("trustsummary").textContent = "Enrolled nodes get " + s.gateway.node_trust + "; keys without a minimum need " + s.gateway.default_min_trust + ".";
    fill("trustnodes", ["Node", "Cluster", "Online", "Trust", "Set trust"], s.nodes.map((n) => {
      const box = el("div", undefined, "row"), sel = el("select"); sel.setAttribute("aria-label", "trust of " + n.name);
      ["private", "trusted", "public"].forEach((o) => { const op = el("option", o); op.value = o; sel.appendChild(op); });
      sel.value = n.trust;
      box.appendChild(sel);
      box.appendChild(button("Set", async () => {
        try { await api("POST", "/v1/admin/nodes/" + encodeURIComponent(n.id) + "/trust", { trust: sel.value }); flash(n.name + " trust " + sel.value, "ok"); refresh(); } catch (e) { setMsg(e.message, "bad"); }
      }, "secondary"));
      return [n.name, n.cluster, n.online ? "yes" : "no", n.trust, box];
    }));
  }

  // ---- keys ---------------------------------------------------------------------------------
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

  // ---- activity (usage chart and audit trail) -----------------------------------------------
  const when = (unix) => (unix ? new Date(unix * 1000).toISOString() : "");
  async function loadActivity() {
    const h = await api("GET", "/v1/admin/usage/history");
    const rows = h.buckets, max = Math.max(1, ...rows.map((b) => b.tokens)), total = rows.reduce((a, b) => a + b.tokens, 0);
    $("usagesummary").textContent = total + " tokens and " + rows.reduce((a, b) => a + b.requests, 0) + " requests in " + rows.length + " h (peak hour " + max + " tokens)";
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
    fill("audit", ["When", "Kind", "Method", "Path", "Key", "Address", "Status"],
      a.events.map((e) => [when(e.at), el("span", e.kind, e.kind === "denied" ? "bad" : "warn"), e.method, e.path, e.key_id, e.ip, e.status]));
  }

  // ---- model catalog ------------------------------------------------------------------------
  async function loadCatalog() {
    const c = await api("GET", "/v1/admin/models/catalog");
    $("catstate").textContent = c.enabled ? "Catalog on · allowed sources: " + ((c.allowed_sources || []).join(", ") || "none") : "No model catalog: any model name a node offers is routable.";
    fill("catalog", ["Model", "Digest", "Source", "VRAM GB"], (c.models || []).map((m) => [m.name, m.digest, m.source, m.vram_gb === undefined ? "" : m.vram_gb]));
  }

  // ---- refresh loop -------------------------------------------------------------------------
  const loaders = { overview: loadOverview, map: loadMap, trust: loadTrust, keys: loadKeys, activity: loadActivity, catalog: loadCatalog };
  let busy = false, again = false;
  async function refresh() {
    if (!adminKey) return;
    if (busy) { again = true; return; }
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
  setInterval(() => { if (tab === "overview" || tab === "map" || tab === "activity") refresh(); }, 5000);
  showTab();
})();

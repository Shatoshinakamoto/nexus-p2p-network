/**
 * ui-smoke.mjs -- drives the built React view (dist/) in headless Chromium against a mocked Tauri IPC layer, under
 * the app's real Content-Security-Policy, and saves light and dark screenshots.
 *
 * Purpose: the cloud container cannot build the Tauri window (no webkit2gtk), so this checks the view itself: every
 * page renders, the R1 and R2 flows call the right Rust commands with the right arguments, confirmations default to Cancel,
 * the live log streams, and nothing breaks the CSP (no inline style or script elements, no remote requests).
 * Run: npm run build && node tests/ui-smoke.mjs [screenshot folder]   (needs Playwright with Chromium installed)
 * Trust boundary: test only; the mock answers with fixed sample data. Nothing here ships in the app.
 * Security exercised: CSP `style-src 'self'` and `script-src 'self'` (ASVS V14.4); text rendering of hostile node
 * names (CWE-79); Cancel as the default answer for approve and delete (NIST AC-3); the token never reaching the page.
 * Dependencies: playwright (preinstalled in the build image; not an app dependency), node:http, node:fs.
 */
import { createServer } from "node:http";
import { readFileSync, existsSync, mkdirSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { walkScreen } from "./keyboard-walk.mjs";

// Playwright is found the way require() finds it (NODE_PATH or a local install), so it never becomes an app dependency.
const { chromium } = createRequire(import.meta.url)("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "..", "dist");
const shots = process.argv[2] ?? join(here, "..", "ui-smoke-shots");
mkdirSync(shots, { recursive: true });
const conf = JSON.parse(readFileSync(join(here, "..", "src-tauri", "tauri.conf.json"), "utf8"));
const csp = conf.app.security.csp;
const options = readFileSync(join(here, "..", "..", "..", "deploy", "volunteer", "options.json"), "utf8");

const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png" };
const server = createServer((req, res) => {
  const path = new URL(req.url, "http://x").pathname;
  const file = join(dist, path === "/" ? "index.html" : path);
  // SECURITY (test server): only files under dist/ are served.
  if (!file.startsWith(dist) || !existsSync(file)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream", "content-security-policy": csp });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}/`;

/** The mocked Rust core: records every call and answers with sample data. Runs in the page before the app. */
function mock(optionsText) {
  const calls = [];
  const callbacks = new Map();
  let next = 1;
  const state = {
    nodes: [
      { peer_id: "p-9f21c0", node_name: "blue-falcon", routed: true, approved: true, claimed: { vram_gb: 24, ram_gb: 64, cpu_cores: 16 }, models: ["qwen2.5:7b"], last_seen_s: 2 },
      { peer_id: "p-c3d812", node_name: "<img src=x onerror=alert(1)>", routed: false, approved: false, claimed: { vram_gb: 16, ram_gb: 32, cpu_cores: 12 }, models: [], last_seen_s: 9 },
    ],
    keys: [
      { id: "k-admin", name: "admin", role: "admin", monthly_cap: null, min_trust: "private", total_tokens: 0, requests: 0 },
      { id: "k-team-01", name: "alice", role: "user", monthly_cap: 5000000, min_trust: "trusted", total_tokens: 1240, requests: 3 },
    ],
    // Missions (admin port step 4): one running mission waiting for approval, one done with a dossier; both switches.
    missions: [
      { id: "msn_0123456789abcdef", kind: "autopilot", project_id: "p1", key_id: "k0123456789", state: "running", reason: "", goal: "Fix the <s>failing</s> tests", model: "qwen2.5:7b", cycle: 3, max_cycles: 10, tokens: 32000, checks_passed: 2, checks_total: 3, tasks_done: 4, tasks_total: 6, waiting_approval: true, has_dossier: false, updated_at: 1794850000 },
      { id: "msn_00000000000000aa", kind: "autopilot", project_id: "p1", key_id: "k0123456789", state: "completed", reason: "checks_passed", goal: "Add a health check", model: "qwen2.5:7b", cycle: 2, max_cycles: 10, tokens: 9000, checks_passed: 1, checks_total: 1, tasks_done: 2, tasks_total: 2, waiting_approval: false, has_dossier: true, updated_at: 1794840000 },
    ],
    missionsOff: false,
    stPaused: true,
    // Federation: one approved member, one waiting member with a hostile label, one token, and a member link.
    fed: [
      { member_id: "m-0a1b2c3d4e5f", label: "lab <em>west</em>", status: "approved", trust: "trusted", connected: true, last_seen: "2026-11-17T01:00:00Z", cluster: "eu", entries: 3, in_flight: 1 },
      { member_id: "m-9f8e7d6c5b4a", label: "new-gw", status: "pending", trust: "public", connected: true, last_seen: "", cluster: "", entries: 0, in_flight: 0 },
    ],
    fedTokens: [{ token_id: "t00000000000a", label: "lab", created_at: 1794800000, created_by: "admin-root", member_id: "m-0a1b2c3d4e5f", revoked: false }],
    fedMember: { state: "connected", hub_url: "https://hub.example.org:8444", hub_id: "hub-9", member_id: "ab".repeat(20), in_flight: 0, last_error: "",
      last_heartbeat_at: "2026-11-17T01:00:00Z", monthly_tokens: 1000000, max_concurrent: 4, prompt_tokens: 10, completion_tokens: 20, requests: 2 },
    // Saved gateway settings (gateway-settings.env); the value is hostile text that must stay text.
    saved: [["GATEWAY_ROUTING_MODE", "<b>fast</b>"]],
    // Benchmark provider: the programs are there, no key yet, and this setup has a gateway of its own.
    bench: { kit: { questions: { gsm8k: 1319, "mmlu-pro": 12032 }, test_build: false }, kit_error: "", key_saved: false, state: "stopped", signer: "",
      settings: { gateway_url: "", floor_gb: 20, work_dir: "" }, local_gateway: "https://127.0.0.1:8080", log: [] },
    // Coding agents (B4): no key yet; Claude Code on PATH and not set up; Codex CLI set up earlier, with a hostile file
    // name that must stay text.
    agentKey: false,
    agentRows: [
      { id: "claude-code", label: "Claude Code", dialect: "Anthropic Messages", installed: true, configured: false, gateway_url: "", model: "", effort: "", launch: "", files: [] },
      { id: "codex", label: "Codex CLI", dialect: "OpenAI Responses", installed: false, configured: true, gateway_url: "https://127.0.0.1:8090", model: "qwen2.5:7b", effort: "off",
        launch: "D:\\P2P-AI-data\\agents\\bin\\p2p-codex.cmd", files: ["C:\\Users\\me\\.codex\\p2p-network.config.toml", "<img src=x onerror=alert(9)>"] },
    ],
  };
  window.__calls = calls;
  window.__mock = state;
  window.__TAURI_INTERNALS__ = {
    transformCallback(fn) { const id = next++; callbacks.set(id, fn); return id; },
    unregisterCallback(id) { callbacks.delete(id); },
    convertFileSrc: (p) => p,
    async invoke(cmd, args) {
      calls.push({ cmd, args: JSON.parse(JSON.stringify(args ?? {}, (k, v) => (k === "onLine" ? "channel" : v))) });
      switch (cmd) {
        case "check_host": return { docker: "29.9.2", ollama: "0.40.16" };
        // Bundled setup files (docs/features/bundled-setup.md): the app writes the files it carries to its data folder
        // when the window opens. The mock answers like a first run in the default folder; pick_folder is cancelled.
        case "setup_folder_info": return { default_root: "D:\\P2P-AI-data", root: "D:\\P2P-AI-data", chosen: false, files: 42, bundle_id: "0123456789abcdef0123" };
        case "prepare_setup": return { root: "D:\\P2P-AI-data", setup_dir: "D:\\P2P-AI-data\\setup", bundle_id: "0123456789abcdef0123",
          first_run: true, written: 42, unchanged: 0, removed: 0, kept_local: [] };
        case "pick_folder": return window.__pick ?? (/lend|of the site|for the file/i.test(args.title) ? "/home/me/My Site" : null);
        // UIX-30: the system's file windows. An open answers a path; a save answers the suggested name in a folder.
        case "pick_file": return "C:\\Users\\me\\Downloads\\from-gateway.p2pjoin";
        case "pick_save_file": return `C:\\Users\\me\\Documents\\${args.name}`;
        // Storage and sites (hosting_cmds.rs): nothing saved and no publishing key yet; the first publish is stopped by the scan.
        case "hosting_status": { const h = (state.host ??= { limits: { folders: [], keep_free_bytes: 21474836480, upload_per_day_bytes: 10737418240, upload_bytes_per_second: 1048576, hours: [], owners: [], relays: [], hole_punching: true, show_sites: false }, saved: false, lending: null, ready: false, sites: [], peers: [], preview: null });
          return { program_found: true, lending: h.lending, messages: h.lending ? "<b>listening</b>" : "", ended: false, limits: h.limits, saved: h.saved, problem: "", home: "/home/me/.config/nexus-p2phost", owner_ready: h.ready, preview: h.preview,
            usage: h.saved ? { provider_key: "cd".repeat(32), folders: h.limits.folders.map((f) => ({ ...f, used_bytes: 3e9, free_bytes: 5e10 })), sent_today_bytes: 1e6, open_now: true } : null }; }
        // The limits file of the whole computer (lending.rs): none yet; the program's answer follows the saved one.
        case "lending_status": { const l = state.lend; const no = (k) => (l?.paused ? "paused" : l?.off.includes(k) ? "service_off" : "");
          return { limits: l ?? { format: "nexus-lend-limits-v1", paused: false, off: [], hours: [], keep_free_bytes: 0, storage_max_bytes: 0, upload_per_day_bytes: 0, upload_bytes_per_second: 0, max_jobs: 0, max_cpu_percent: 0, max_ram_percent: 0, max_gpu_percent: 0, own_gateways: [] },
            saved: !!l, problem: "", now: l ? { refused: Object.fromEntries(["storage", "sites", "compute", "sandbox", "web"].map((k) => [k, no(k)])), sent_today_bytes: 0 } : null }; }
        case "lending_save": state.lend = args.limits; return null;
        case "hosting_save": state.host.limits = args.limits; state.host.saved = true; return null;
        case "hosting_start": state.host.lending = { provider_key: "cd".repeat(32), listen: "127.0.0.1:7743" }; return null;
        case "hosting_stop": state.host.lending = null; return null;
        case "hosting_preview": state.host.preview = [args.site, "http://k2abc.localhost:40123/"]; return state.host.preview[1];
        case "hosting_preview_stop": state.host.preview = null; return null;
        case "hosting_action": { const h = state.host; const a = args.action; const yes = (data) => ({ ok: true, data, message: "" });
          if (a.do === "init") { h.ready = true; return yes({ owner_key: "ab".repeat(32) }); }
          if (a.do === "sites") return yes(h.sites);
          if (a.do === "providers") return yes({ copies: 2, peers: h.peers, relays: [] });
          if (a.do === "add_provider") { h.peers.push(a.peer); return yes({}); }
          if (a.do === "publish" && a.reviewed.length === 0) return { ok: false, data: { stopped: [{ file: "<i>keys</i>.js", line: 3, kind: "private key" }] }, message: "nothing was published" };
          if (a.do === "publish") { h.sites = [{ site: a.site, id: "k2abc", release: 1, at: 1794850000, files: 4, size: 12000, note: "" }]; return yes({}); }
          if (a.do === "push") return { ok: false, data: [{ provider: "cd".repeat(32), ok: false, error: "no answer" }], message: "not every provider is in order, see above" };
          return yes([]); }
        // Shared pages (pages.rs): one page that another member changes at the same time as this person.
        case "pages_action": { const h = state.pg ??= { n: 0, page: null, sync: 0 }; const a = args.action; const yes = (data) => ({ ok: true, data, message: "" });
          const rev = () => `v${++h.n}`; const p = h.page; const copy = () => {
            const c = structuredClone(h.page);
            // A view as the program would answer it: only the test "is" and one sort, enough for the checks below.
            if (c.kind === "table") c.shown = Object.fromEntries(c.parts.filter((x) => x.is === "view").map((v) => {
              const [col, test, ...text] = (v.fields.filter ?? "").split(" "); const sort = (v.fields.sort ?? "").replace("-", "");
              const rows = c.parts.filter((x) => x.is === "row" && (test !== "is" || (x.fields[col] ?? "") === text.join(" ")));
              if (sort) rows.sort((a, b) => (a.fields[sort] ?? "").localeCompare(b.fields[sort] ?? "") * (v.fields.sort[0] === "-" ? -1 : 1));
              return [v.id, rows.map((x) => x.id)]; }));
            return c; };
          if (a.do === "list") return yes(p ? [{ ...copy(), blocks: undefined, parts: undefined, shown: undefined }] : []);
          if (a.do === "join") return { ok: false, data: null, message: "error: <b>this is not a valid invite code</b>" };
          if (a.do === "fill") { h.fill = a; return a.code === "nexus-form1.F" ? yes(a.cells ? {} : { title: "Sign <b>up</b>", note: "Bring <i>food</i>", columns: [{ id: "c1", name: "Name", type: "text", need: true }, { id: "c2", name: "Seats", type: "number" }] })
            : { ok: false, data: null, message: "error: this is not a form code" }; }
          if (a.do === "form") return yes({ code: `nexus-form1.${a.form}` });
          if (a.do === "save") { h.saved = a; return yes({ written: `/home/me/${a.format}` }); }
          if (a.do === "new" && a.kind !== "page") { h.page = { id: "spage", kind: a.kind, title: a.title, role: "owner", me: "m1", members: [{ id: "m1", name: a.name, role: "owner" }], providers: 1, synced: 0, waiting: true, forms: {},
            parts: a.kind === "canvas" ? [] : [{ id: "col1", is: "col", fields: { name: "Name", type: "text" } }, { id: "view1", is: "view", fields: { name: "All", kind: "table" } }] };
            if (a.kind === "table" && a.text) { const [head, ...rows] = a.text.trim().split("\n").map((l) => l.split(","));
              h.page.parts = [...head.map((n, i) => ({ id: `col${i + 1}`, is: "col", fields: { name: n, type: "text" } })), h.page.parts[1], ...rows.map((x, i) => ({ id: `row${i + 1}`, is: "row", fields: Object.fromEntries(x.map((v, j) => [`col${j + 1}`, v])) }))]; }
            return yes(copy()); }
          if (a.do === "edit" && p.parts) { const ids = []; const at = (x) => { const y = x.startsWith("#") ? ids[Number(x.slice(1))] : x; const i = p.parts.findIndex((b) => b.id === y); if (y && i < 0) throw new Error(`no part ${x}`); return i + 1; };
            for (const e of a.edits) { p.waiting = true; const i = p.parts.findIndex((b) => b.id === e.id);
              if (e.do === "title") p.title = e.title;
              if (e.do === "add") { const id = `p${++h.n}`; p.parts.splice(at(e.after), 0, { id, is: e.is, fields: structuredClone(e.fields) }); ids.push(id); continue; }
              if (e.do === "set") Object.assign(p.parts[i].fields, e.fields);
              if (e.do === "remove") p.parts.splice(i, 1);
              if (e.do === "move") { const [b] = p.parts.splice(i, 1); p.parts.splice(at(e.after), 0, b); }
              ids.push(e.id ?? ""); }
            return yes({ ids, page: copy() }); }
          if (a.do === "new") { h.page = { id: "spage", kind: "page", title: a.title, role: "owner", me: "m1", members: [{ id: "m1", name: a.name, role: "owner" }], providers: 1, synced: 0, waiting: true,
            blocks: a.text.split("\n\n").filter(Boolean).map((text) => ({ id: `b${++h.n}`, rev: rev(), kind: "p", text })) }; return yes(copy()); }
          if (a.do === "show") return yes(copy());
          if (a.do === "sync") { h.sync++; p.synced = Math.floor(Date.now() / 1000); p.waiting = false;
            if (h.other && p.blocks) { const b = p.blocks[0]; b.others = [{ kind: "p", text: h.other }]; b.rev = rev(); h.other = ""; }
            return yes({ members: p.members.length, joined: 0, published: true, providers: [{ provider: "cd".repeat(32), ok: true }] }); }
          if (a.do === "invite") { p.members.push({ id: "m2", name: a.name, role: a.editor ? "editor" : "reader" }); return yes({ code: "nexus-page1.SECRET", problem: "" }); }
          if (a.do === "remove_member") { p.members = p.members.filter((m) => m.id !== a.member); return yes({ problem: "" }); }
          if (a.do === "edit") { const ids = a.edits.map((e) => { p.waiting = true; const i = p.blocks.findIndex((b) => b.id === e.id); const at = (x) => (x ? p.blocks.findIndex((b) => b.id === x) + 1 : 0);
              if (e.do === "title") p.title = e.title;
              if (e.do === "set") p.blocks[i] = { id: e.id, rev: rev(), ...e.block };
              if (e.do === "add") { const id = `b${++h.n}`; p.blocks.splice(at(e.after), 0, { id, rev: rev(), ...e.block }); return id; }
              if (e.do === "remove") p.blocks.splice(i, 1);
              if (e.do === "move") { const [b] = p.blocks.splice(i, 1); p.blocks.splice(at(e.after), 0, b); }
              return e.id ?? ""; }); return yes({ ids, page: copy() }); }
          if (a.do === "publish") return yes({});
          if (a.do === "leave") { h.page = null; return yes({}); }
          return yes({}); }
        case "load_options": return optionsText;
        case "current_setup": return null;
        // "Sign-ins and keys" (2026-11-17): plain items, a showable secret, a missing one and a never-shown key.
        case "setup_details": return { set_up: true, secrets_dir: "D:\\P2P-AI\\deploy\\volunteer\\secrets", items: [
          { label: "Website", value: "http://localhost:3000", note: "This computer only.", secret: "", present: false, showable: false },
          { label: "Website admin e-mail", value: "<i>admin</i>@example.org", note: "", secret: "", present: false, showable: false },
          { label: "Website admin password", value: "", note: "Sign in with it.", secret: "website_admin_password", present: true, showable: true },
          { label: "Windows VM password", value: "", note: "", secret: "windows_password", present: false, showable: true },
          { label: "Gateway signing key", value: "", note: "", secret: "signing_key", present: true, showable: false }] };
        case "reveal_secret": return args.name === "website_admin_password" ? "Pw_<b>x</b>-1" : (() => { throw "not shown"; })();
        case "preview_command": return ["--role", args.request.role, "--web", "docs"];
        case "import_join": return { "gateway-url": "https://gw.example.org:8090", pin: "ab".repeat(32) };
        case "run_setup": {
          const cb = callbacks.get(args.onLine.id);
          ["Checking Docker", "Writing .env", "Setup finished."].forEach((message, index) => cb({ index, message }));
          return { code: 0, output: "Setup finished. Press Start." };
        }
        case "status": return { code: 0, output: "" };
        case "follow_logs": {
          // Live stream: two lines now (one hostile), one more a moment later, like a container writing.
          const cb = callbacks.get(args.onLine.id);
          cb({ index: 0, message: `2026-11-17T02:40:00Z ${args.service} live line one` });
          cb({ index: 1, message: "2026-11-17T02:40:01Z <i>live</i> two" });
          setTimeout(() => cb({ index: 2, message: "2026-11-17T02:40:02Z live line three" }), 300);
          return 7;
        }
        case "stop_logs": return null;
        case "compose": {
          const cb = callbacks.get(args.onLine.id);
          ["Pulling gateway", "Container p2p-volunteer-gateway-1 Healthy"].forEach((message, index) => cb({ index, message }));
          return { code: 0, output: `${args.action} done` };
        }
        // This computer's node and its Ollama (redesign R3, Models page): one served model on disk and in memory, one
        // model on disk that is not served, one served model not downloaded yet, and a hostile name.
        // Split model (split sessions): configured, stopped until Start; a hostile log line.
        // ADR-037 P2: Windows jobs on this computer (shown only with windows-jobs = codex-elevated).
        case "winjobs_status": return { running: false, wanted: true, windows: false, programs_found: false, port: 7400, check: null, log: [] };
        case "split_status": return { running: !!globalThis.__splitRunning, configured: true, helper_found: true,
          model_name: "qwen2.5-32b-q4_k_m:split", arch: "qwen2", layers: 64, split: 46, backend: "vulkan", head_gpu: 0,
          engine: "auto", last_engine: "cpp", last_engine_reason: "auto: the NEXUS stage runs on the CPU only, this split uses vulkan",
          tail_gpu: 1, model_bytes: 19851335232, helper_log: ["p2psplit: ready; the gateway serves the split model"],
          tail_log: ["stage layers 46:64 on Vulkan1 <b>x</b>", "event=listening"], head_log: [] };
        case "split_start": globalThis.__splitRunning = true; return null;
        case "split_stop": globalThis.__splitRunning = false; return null;
        case "local_node": return {
          node: { peer_id: "p-9f21c0", mode: "inference", registered: true, version: "0.9.0", cpu_cores: 16, ram_gb: 8,
            gpus: [{ vendor: "nvidia", model: "RTX <b>4090</b>", vram_gb: 24, vram_free_gb: 18.5, util_pct: 37, temp_c: 61 }],
            loaded: ["qwen2.5:7b"], counters: [{ name: "jobs_done", n: 12 }, { name: "jobs_rejected", n: 1 }], active_jobs: 1,
            // ADR-039 M4: the node's upstreams, main first; a hostile name must stay text.
            upstream_mode: "main-first", upstreams: [
              { name: "main", kind: "gateway", gateway_id: "gw-main", online: true, running: 1, queued: 0, available: 3, standby: false },
              { name: "dev-<b>orch</b>", kind: "dev-orchestrator", gateway_id: "gw-dev", online: false, running: 0, queued: 0, available: 0, standby: true }] },
          node_error: "", served: ["qwen2.5:7b", "llama3.2:3b"],
          models: [
            { name: "qwen2.5:7b", size_bytes: 4683087332, digest: "a".repeat(64), modified_at: "2026-11-15T10:00:00Z", family: "qwen2", parameter_size: "7.6B", quantization: "Q4_K_M" },
            { name: "<script>x</script>:1b", size_bytes: 1300000000, digest: "", modified_at: "", family: "", parameter_size: "", quantization: "" }],
          running: [{ name: "qwen2.5:7b", size_bytes: 5200000000, vram_bytes: 5200000000, expires_at: "" }], models_error: "" };
        // The node's activity list (R3 Activity page): one of each outcome, a hostile path and a hostile code.
        case "node_activity": return { total: 812, error: "", rows: [
          { time: 1794800300, command: "workspace_tool", tool: "write_file", path: "src/<img src=x onerror=alert(2)>.go", workspace: "ws-1", model: "", outcome: "ok", code: "", ms: 14 },
          { time: 1794800200, command: "load_model", tool: "", path: "", workspace: "", model: "qwen2.5:7b", outcome: "refused", code: "<b>quota</b>", ms: 3 },
          { time: 1794800100, command: "run_inference", tool: "", path: "", workspace: "", model: "", outcome: "failed", code: "internal", ms: 920 },
          { time: 1794800000, command: "run_job", tool: "", path: "", workspace: "", model: "", outcome: "forwarded", code: "", ms: 0 }] };
        // ADR-026 5b: the gateway's own counters for the relay and rendezvous it runs for others.
        case "reach_op_stats": return { since: "2026-12-07T20:00:00Z",
          relay_offer: { url: "https://relay.example.org:9443/pin/" + "cd".repeat(32), registered: 0, max_gateways: 0, events: { "dial:ok": 5, "dial:refused:rate": 2 },
            quota_hits: 2, bytes_up: 4096, bytes_down: 8192, gateways_seen: 1,
            gateways: [{ gateway: "1234567890abcdef1234567890abcdef12345678", ok: 5, refused: 2, failed: 0, bytes_up: 4096, bytes_down: 8192, last: "<b>t</b>" }] },
          rendezvous: { url: "", registered: 3, max_gateways: 1024, events: { "connect:ok": 4 }, quota_hits: 0, bytes_up: 0, bytes_down: 0, gateways_seen: 0, gateways: [] },
          // PRC-B-38: the gateway's reach mode and the setting names it turned off.
          mode: "public", mode_off: ["GATEWAY_REACH_SERVE", "GATEWAY_DISCOVERY_REACH_RELAYS"] };
        case "reach_status": return { setup: { gateway_relay: "https://relay.example.org:8443/", gateway_rendezvous: ["https://rv.example.org/"], reach_name: "ab12.reach.p2p-ai.invalid", node_relays: [], node_rendezvous: [], image: "p2p-ai/reach:dev", stun: ["stun.cloudflare.com:3478"], stun_mode: "custom",
            relay_offer_port: 9443, relay_offer_name: "relay.example.org" },
          stun: ["relay.example.org:8443"],
          // 2026-12-07: the volunteer relay this setup offers; a problem detail carries markup, which must stay text.
          relay_offer: { lines: 9, url: "https://relay.example.org:9443/pin/" + "ab".repeat(32), gateways: 2, registered: 3, register_refused: 1,
            dials_ok: 7, dials_refused: 1, dials_failed: 2, bytes_up: 2048, bytes_down: 1048576, punches_ok: 4, punches_failed: 0,
            quota_hits: 1, top: [{ gateway: "fedcba9876543210fedcba9876543210fedcba98", dials_ok: 7, bytes_up: 2048, bytes_down: 1048576 }],
            last_problem: { at: "2026-12-07T08:00:06Z", ok: false, detail: "dial: <b>failed:timeout</b>" } },
          // Phase 5b: the node side with two gateway links; one upgrade detail carries markup, which must stay text.
          node: { lines: 5, relay: null, rendezvous: [], punch_ok: 1, punch_failed: 0, last_punch: { at: "2026-11-23T09:00:01Z", ok: true, detail: "direct path up" },
            direct: 1, relayed: 2, portmap: null, path: "quic", links: [
              { gateway: "0123456789abcdef0123456789abcdef01234567", path: "quic", direct: 1, relayed: 1, failed: 0, bytes_up: 110, bytes_down: 4020, rtt_ms: 12, lan: true,
                since: "2026-11-23T09:00:00Z", last_upgrade: { at: "2026-11-23T09:00:01Z", ok: true, detail: "direct path up" } },
              { gateway: "fedcba9876543210fedcba9876543210fedcba98", path: "relay", direct: 0, relayed: 1, failed: 1, bytes_up: 1, bytes_down: 2, rtt_ms: null, lan: false,
                since: "2026-11-23T09:00:03Z", last_upgrade: { at: "2026-11-23T09:00:04Z", ok: false, detail: "<img src=x onerror=alert(5)>" } }] },
          gateway: { lines: 6, relay: { at: "2026-11-17T08:29:58Z", ok: true, detail: "connected to the relay" },
            rendezvous: [{ n: 1, last: { at: "2026-11-17T08:29:58Z", ok: true, detail: "registered" } }], punch_ok: 2, punch_failed: 1,
            last_punch: { at: "2026-11-17T08:30:00Z", ok: true, detail: "answered" }, direct: 3, relayed: 1, portmap: null, path: "" } };
        // ADR-032 phase 5: the master's list, already verified in Rust; one hostile-looking host must stay text.
        case "master_stuns": return { state: "ok", registry: "registry.example.org", expires_at: 1794803600, error: "", preset: "stun1.example.org:3478,203.0.113.9:3479",
          servers: [{ host: "stun1.example.org", port: 3478, operator: "project" }, { host: "203.0.113.9", port: 3479, operator: "volunteer" }, { host: "<img src=x>", port: 1, operator: "volunteer" }] };
        case "nat_check": return { ipv4: { nat: "cone", mapped: "203.0.113.7:41000", meaning: "Hole punching works: connections can go direct without a forwarded port.",
            servers: [{ server: "relay.example.org:8443", answered: true, rtt_ms: 21, error: "" }, { server: "<img src=x>", answered: false, rtt_ms: 0, error: "no answer" }] },
          ipv6: { nat: "no_udp", mapped: "", meaning: "No STUN server answered over UDP.", servers: [] } };
        // The Security page (R3 V10, V7): one isolated probe, one that failed with hostile detail; egress rows with a
        // refused request and a hostile host.
        case "isolation_check": return [
          { probe: "probe-backend", network: "backend", verdict: "isolated", failed: 0, error: "", checks: [
            { check: "tcp", target: "192.168.1.1:80", expect: "unreachable", ok: true, detail: "timed out" },
            { check: "tcp", target: "ollama:11434", expect: "reachable", ok: true, detail: "" }] },
          { probe: "probe-web", network: "web_internal", verdict: "not_isolated", failed: 1, error: "", checks: [
            { check: "tcp", target: "169.254.169.254:80", expect: "unreachable", ok: false, detail: "<b>connected</b>" }] }];
        case "egress_log": return { enabled: true, error: "", rows: [
          { time: "2026-11-17T08:00:03.000000000Z", kind: "get", host: "<img src=x onerror=alert(3)>", outcome: "refused:bad_host", refused: true, bytes_up: 0, bytes_down: 0, ms: 0 },
          { time: "2026-11-17T08:00:02.000000000Z", kind: "get", host: "10.0.0.1", outcome: "refused:private_address", refused: true, bytes_up: 0, bytes_down: 0, ms: 1 },
          { time: "2026-11-17T08:00:00.100000000Z", kind: "connect", host: "example.org", outcome: "ok", refused: false, bytes_up: 517, bytes_down: 4096, ms: 120 }] };
        // The Network page (R6): a remote gateway with a pinned certificate, a hostile node name and one dropped value.
        case "node_link": return { node_error: "",
          link: { has_node: true, gateway_id: "volunteer-gw", address: "https://gw.example.org:8090", path: "remote", tls: "pin",
            pin_short: "abcdef0123456789", node_name: "<i>alice</i>", node_scale: 2, notes: ["P2P_NODE_TLS_PIN_SHA256 in .env is not 64 hex characters, so it is not shown"] },
          node: { peer_id: "p-9f21c0", mode: "inference", registered: false, version: "0.9.0", cpu_cores: 16, ram_gb: 8, gpus: [], loaded: [], counters: [], active_jobs: 0 } };
        // The benchmark provider's card: every answer is a new object, as over the real IPC; the log has a hostile name.
        case "bench_status": return structuredClone(state.bench);
        case "bench_save": state.bench.settings = args.settings; state.bench.key_saved ||= args.key !== null; return null;
        case "bench_forget_key": state.bench.key_saved = false; return null;
        case "bench_start":
          if (!state.bench.key_saved) throw "save an API key of the gateway first";
          Object.assign(state.bench, { state: "running", signer: "a1".repeat(32), log: ["bench: connected", "bench: running job <b>j1</b>"] });
          return null;
        case "bench_stop": state.bench.state = "stopped"; return null;
        // The file tool for AI apps: the mock keeps what was saved; a hostile path in the calls.
        case "file_tool": return { settings: window.__fileRules ?? { enabled: false, rules: [] }, error: null,
          command: "/opt/p2p/p2p-desktop", args: ["files-mcp", "--settings", "/home/a/.config/p2p/file-tool.json"],
          calls: [{ time: 1794900300, tool: "read_file", result: "The rules don't allow this here.", path: "/x/<img src=x onerror=alert(5)>" }] };
        case "file_tool_save": return (window.__fileRules = args.settings);
        // Files and history (R4 V5): two copies; one copy's changes with every kind and a hostile path.
        case "file_history": {
          const A = "prj-0123456789abcdef0123456789abcdef", B = "prj-fedcba9876543210fedcba9876543210";
          if (!args.workspace) return { workspace: "", changes: [], error: "", copies: [{ workspace: A, last_time: 1794900300, bytes: 900 }, { workspace: B, last_time: 1794800000, bytes: 120 }] };
          const base = { from: "", dir: false, bytes_before: 0, bytes_after: 0, added: 0, removed: 0, lines: false, files: 0, version: 0, source: "tool", tool: "write_file" };
          if (args.workspace === B) return { workspace: B, copies: [], error: "", changes: [{ ...base, time: 1794800000, kind: "created", path: "only-in-b.txt", bytes_after: 3, added: 1, lines: true }] };
          return { workspace: A, copies: [], error: "", changes: [
            { ...base, time: 1794900300, kind: "deleted", path: "old.txt", bytes_before: 10, removed: 2, lines: true, tool: "delete_path" },
            { ...base, time: 1794900200, kind: "moved", from: "src/a.go", path: "src/b.go", tool: "move_path" },
            { ...base, time: 1794900100, kind: "changed", path: "src/<img src=x onerror=alert(4)>.go", bytes_before: 30, bytes_after: 58, added: 3, removed: 1, lines: true },
            { ...base, time: 1794900050, kind: "created", path: "src/a.go", bytes_after: 30, added: 3, lines: true },
            { ...base, time: 1794900040, kind: "mkdir", path: "src", dir: true, tool: "make_directory" },
            { ...base, time: 1794800000, kind: "synced", path: "", files: 12, version: 3, source: "sync", tool: "" }] };
        }
        case "containers": return [
          { service: "gateway", state: "running", status: "Up 5 minutes (healthy)", health: "healthy", image: "p2p/gateway:1" },
          { service: "node-go", state: "exited", status: "Exited (1) 2 minutes ago", health: "", image: "p2p/node-go:1" },
        ];
        case "container_logs": return `2026-11-16T22:00:01Z ${args.service} listening on :8080\n2026-11-16T22:00:05Z error: upstream answered 429\n2026-11-16T22:00:09Z <script>alert(1)</script> ok`;
        case "gateway_overview": return {
          version: "1.9.0", routing_mode: "auto", uptime_s: 7260, replica_only: true,
          nodes: [{ name: "blue-falcon", kind: "gpu", trust: "trusted", online: true, inflight: 1, models: ["qwen2.5:7b"], last_seen_s: 2, state: "ready", cluster: "large" },
                  { name: "<b>bold</b>", kind: "cpu", trust: "public", online: false, inflight: 0, models: [], last_seen_s: 900, state: "draining", cluster: "small" }],
          hours: Array.from({ length: 24 }, (_, i) => ({ start: 1794800000 + i * 3600, tokens: i % 5 === 0 ? 0 : (i * 731) % 9000, requests: i % 7 })),
          top_keys: [{ key_id: "k0123456789", tokens: 52000 }],
          top_models: [{ model: "qwen2.5:7b", tokens: 48000 }, { model: "<i>m</i>", tokens: 4000 }],
        };
        // Usage page (B4): a year of days ending 2026-12-12 UTC, a hostile key id that must stay text, NEXUS and
        // reducer savings, and cached tokens not measured (null).
        case "gateway_payments": {
          const row = (id, extra) => ({ receipt_id: id, mode: "internal_credits", provider: "ab".repeat(8), consumer: "cd".repeat(8), prompt_tokens: 1000,
            completion_tokens: 500, credits_delta: 3, crypto_micro_usd: 0, chain: "", tx_hash: "", ...extra });
          return { receipts: [row("rc-2", { crypto_micro_usd: 1250000, chain: "base" }), row("<img src=x onerror=alert(8)>")], refused: 1, held: 3,
            prompt_tokens: 2000, completion_tokens: 1000, credits: 6, crypto_micro_usd: 1250000, chains: 13 };
        }
        case "gateway_usage": {
          const end = Date.UTC(2026, 11, 12) / 1000;
          return {
            month: { period: "2026-12", prompt_tokens: 812000, completion_tokens: 204000, requests: 1290, keys_used: 3 },
            cached_prompt_tokens: null, days_replica_only: false,
            days: Array.from({ length: 365 }, (_, i) => ({ start: end - (364 - i) * 86400, tokens: i % 6 === 0 ? 0 : (i * 977) % 40000, requests: i % 9 })),
            saved: { period: "2026-12", nexus_tokens_saved: 51000, nexus_tokens_original: 204000, tool_output_bytes_saved: 160000,
              tool_output_tokens_saved_est: 40000, tokens_saved: 91000, replica_only: true,
              top_keys: [{ key_id: "<img src=x onerror=alert(7)>", nexus_tokens_saved: 51000, tool_output_tokens_saved_est: 30000, tokens_saved: 81000 },
                         { key_id: "k0123456789", nexus_tokens_saved: 0, tool_output_tokens_saved_est: 10000, tokens_saved: 10000 }] },
            week_models: [{ model: "qwen2.5:7b", tokens: 480000 }, { model: "<i>m</i>", tokens: 40000 }],
            week_keys: [{ key_id: "k0123456789", tokens: 520000 }],
          };
        }
        // Coding agents (B4, core agents.rs): the key is write-only, so no command ever returns it.
        case "agents_view": return { local_url: "https://127.0.0.1:8090", view: { key_saved: state.agentKey, bin_dir: "D:\\P2P-AI-data\\agents\\bin",
          efforts: ["off", "low", "medium", "high"], rows: state.agentRows } };
        case "agents_save_key": case "agents_make_key": state.agentKey = true; return null;
        case "agents_forget_key": state.agentKey = false; return null;
        case "agents_apply": {
          const r = state.agentRows.find((x) => x.id === args.agent);
          const name = args.agent === "codex" ? "p2p-codex" : "p2p-claude";
          Object.assign(r, { configured: true, gateway_url: args.url, model: args.model, effort: args.effort,
            launch: `D:\\P2P-AI-data\\agents\\bin\\${name}.cmd`, files: [`D:\\P2P-AI-data\\agents\\${args.agent}.settings.json`, `D:\\P2P-AI-data\\agents\\bin\\${name}.cmd`] });
          return r;
        }
        case "agents_remove": {
          const r = state.agentRows.find((x) => x.id === args.agent);
          Object.assign(r, { configured: false, gateway_url: "", model: "", effort: "", launch: "", files: [] });
          return null;
        }
        case "gateway_rebalance": return [{ node: "blue-falcon", from: "small", to: "large" }];
        case "set_node_state": return null;
        // A partial pull: the node loaded it, the gateway's Ollama failed with a hostile error code (must stay text).
        case "pull_model": return { status: "partial", model: args.model, digest: "sha256:" + "d".repeat(64), results: [
          ...args.peerIds.map((id) => ({ target: `peer:${id}`, ok: true, error: "" })),
          ...(args.local ? [{ target: "local", ok: false, error: "<u>pull_failed</u>" }] : [])] };
        case "gateway_jobs": return { running: 1, replica_only: true, jobs: [
          { id: "job-01", state: "running", stage: "generating", progress: 0.42, eta_s: 12, tier: "gpu", model: "qwen2.5:7b", trust: "trusted", owner_key_id: "k0123456789", age_s: 8 },
          { id: "job-00", state: "done", stage: "done", progress: 1, eta_s: 0, tier: "cpu", model: "qwen2.5:3b", trust: "public", owner_key_id: "k0123456789", age_s: 300 },
        ] };
        case "gateway_tools": return { since: 1794800000, calls: 7, tool_errors: 1, refused: 2, tools: [
          { tool: "fs_write", toolkit: "workspace", kind: "write", calls: 4, ok: 2, tool_errors: 1, refused: 1, approved: 1, rejected: 1, expired: 0, avg_ms: 14, max_ms: 40, last_at: 1794850000 },
          { tool: "run_<i>cmd</i>", toolkit: "exec", kind: "exec", calls: 3, ok: 2, tool_errors: 0, refused: 1, approved: 0, rejected: 0, expired: 1, avg_ms: 900, max_ms: 2000, last_at: 1794850100 },
        ], recent: [{ at: 1794850100, tool: "run_<i>cmd</i>", outcome: "refused", ms: 1, source: "agent" }, { at: 1794850000, tool: "fs_write", outcome: "ok", ms: 12, source: "editor" }] };
        case "gateway_models": return { enabled: true, auto_provision: false, allowed_sources: ["ollama"],
          models: [{ name: "qwen2.5:7b", digest: "sha256:" + "ab".repeat(32), source: "ollama", auto_provision: true, vram_gb: 6 }],
          provisioning: [{ peer_id: "p-9f21c0", model: "qwen2.5:7b" }] };
        case "gateway_audit": return { replica_only: true, events: [
          { at: 1794850000, kind: "change", method: "POST", path: "/v1/admin/nodes/approve", key_id: "admin-root", ip: "127.0.0.1", status: 200, subject: "", replica: "" },
          { at: 1794850100, kind: "denied", method: "GET", path: "/v1/admin/keys<img src=x>", key_id: "", ip: "203.0.113.9", status: 401, subject: "", replica: "" },
        ] };
        // R2 slice 3 (insight.rs): hostile text in a node name, a mission goal and a member label must stay text.
        case "gateway_explain": return { model: args.model, need_gb: 4.7, trust: args.trust || "public", order: "tier (smallest capable first), then score (highest first)",
          candidates: [{ node: "gpu-<u>a</u>", cluster: "mid", state: "ready", score: 4.12, affinity: 1, headroom: 0.8, queue: 1, speed: 0.6, health: 0.5, latency: 0.22, resident: true, free_after_gb: 3.1, inflight: 0, tokens_per_s: 41, evicts: [] }],
          excluded: [{ node: "cpu-1", cluster: "edge", trust: "public", reason: "not enough memory for the model" }] };
        case "gateway_agent_runs": return { enabled: true, states: [{ name: "completed", n: 1 }, { name: "running", n: 1 }], waiting_approval: 1, runs: [
          { id: "run_<b>x</b>", key_id: "k0123456789", project_id: "p1", model: "qwen2.5:7b", state: "running", error: "", steps: 2, max_steps: 8, tool_calls: 3, tokens: 1500, tools: ["write_file"], waiting_tool: "write_file", created_at: 1794850000, finished_at: 0 },
          { id: "run_0002", key_id: "k9876543210", project_id: "p2", model: "qwen2.5:3b", state: "completed", error: "", steps: 4, max_steps: 8, tool_calls: 5, tokens: 900, tools: [], waiting_tool: "", created_at: 1794840000, finished_at: 1794840100 }] };
        case "gateway_missions": return { enabled: true, disabled: state.missionsOff, states: [{ name: "done", n: 1 }, { name: "running", n: 1 }], cycles: 9, tokens: 48000, tokens_today: 1200, tokens_per_day_cap: 200000,
          missions: state.missions };
        // Mission and switch writes (admin port step 4): recorded; they change the mock so the pages reload them.
        case "mission_action": {
          const to = { pause: "paused", resume: "running", stop: "stopped" }[args.action];
          state.missions = state.missions.map((m) => m.id === args.id ? { ...m, state: to } : m);
          return null;
        }
        case "mission_dossier": return { mission_id: args.id, goal: "Add a health check", completed_at: 1794840000, project_version: 7, source_manifest_sha256: "ab".repeat(32), cycles: 2, tokens: 9000, tool_calls: 14, escalations: 0, events_head_sha256: "cd".repeat(32), verified_on: "debian12", not_verified_on: ["win11"], note: "All acceptance checks passed.",
          checks: [{ id: "tests", passed: true, exit_code: 0, timed_out: false, error: "", stdout: "<script>alert(1)</script>\n5 passed", stderr: "", evidence_sha256: "ef".repeat(32) }], tasks: [{ title: "Write it", state: "done" }, { title: "Test it", state: "done" }] };
        case "experimental_switch": {
          let stopped = 0;
          if (args.what === "missions") {
            state.missionsOff = !args.on;
            if (!args.on) state.missions = state.missions.map((m) => ["running", "paused"].includes(m.state) ? (stopped++, { ...m, state: "stopped", reason: "admin_kill" }) : m);
          } else state.stPaused = !args.on;
          return stopped;
        }
        case "gateway_federation": return { member: state.fedMember, discovery: { gateway_id: "volunteer-gw", enrollment: "approval", directories: 2 },
          hub: { hub_id: "hub-1", listen: "0.0.0.0:8444", pending: state.fed.filter((m) => m.status === "pending").length, approved: 2, revoked: 0, connected: 1, tokens: state.fedTokens.filter((t) => !t.revoked).length,
            members: state.fed } };
        // Federation writes (admin port step 3): recorded; approve and move change the mock so the page reloads them.
        case "federation_lists": return { tokens: state.fedTokens, clusters: [
          { name: "eu", label: "Europe <b>x</b>", members: state.fed.filter((m) => m.cluster === "eu").map((m) => m.member_id), open: true },
          { name: "us", label: "", members: state.fed.filter((m) => m.cluster === "us").map((m) => m.member_id), open: false }] };
        case "federation_change": {
          if (args.action === "approve") state.fed = state.fed.map((m) => m.member_id === args.id ? { ...m, status: "approved", trust: args.value } : m);
          if (args.action === "move") state.fed = state.fed.map((m) => m.member_id === args.id ? { ...m, cluster: args.value } : m);
          if (args.action === "leave") state.fedMember = { ...state.fedMember, state: "left" };
          return null;
        }
        case "create_federation_token": { const tk = { token_id: "t00000000000b", label: args.label, created_at: 0, created_by: "", member_id: "", revoked: false }; state.fedTokens = [...state.fedTokens, tk]; return tk; }
        case "gateway_experimental": return { missions_available: true, autopilot_available: false, disabled: state.missionsOff, max_active: 4, max_cycles: 20, max_hours: 8, tokens_per_day: 200000,
          self_training: { paused: state.stPaused, eval_hours: 6, in_flight: 0, sent: 12, completed: 10, refused: 1, timeouts: 1, scores: [{ model: "qwen2.5:3b", environment: "linux", trust: "trusted", tasks: 10, passed: 8, pass_rate: 0.8, last_at: 1794850000 }] } };
        case "gateway_settings": return { settings: [
          { key: "IP_RATE_RPS", group: "limits", kind: "number", default: "10", min: 0, max: 10000, options: [], help: "Requests per second per client address." },
          { key: "ADMIN_KEY", group: "secrets", kind: "secret", default: "", min: 16, max: null, options: [], help: "Root admin key, at least 16 characters. Required." },
          { key: "ROUTING_MODE", group: "routing", kind: "choice", default: "climb", min: null, max: null, options: ["climb", "fast"], help: "How the scheduler picks a tier." },
        ], presets: [{ id: "home-lab", name: "Home lab", help: "One machine or a trusted LAN.", values: [["IP_RATE_RPS", "20"]] }] };
        case "check_settings": return args.pairs.some(([, v]) => v === "-1")
          ? { valid: false, key: "GATEWAY_IP_RATE_RPS", error: "GATEWAY_IP_RATE_RPS must be at least 0", note: "" }
          : { valid: true, key: "", error: "", note: "" };
        case "gateway_saved_settings": return { values: state.saved, managed: ["GATEWAY_P2P_ONLY", "GATEWAY_TLS_CERT"] };
        case "save_gateway_settings": {
          if (args.pairs.some(([, v]) => v === "-1")) return { saved: false, check: { valid: false, key: "GATEWAY_IP_RATE_RPS", error: "GATEWAY_IP_RATE_RPS must be at least 0", note: "" }, values: state.saved };
          for (const [k0, v] of args.pairs) {
            const k = k0.startsWith("GATEWAY_") ? k0 : `GATEWAY_${k0}`;
            state.saved = state.saved.filter(([x]) => x !== k);
            if (v) state.saved.push([k, v]);
          }
          state.saved.sort();
          return { saved: true, check: { valid: true, key: "", error: "", note: "" }, values: state.saved };
        }
        case "issue_join": return { gateway_id: "volunteer-gw", gateway_url: "https://gw.example.org:8090", expires: "2026-11-17T16:00:00Z", path: args.path };
        case "nodes": return { approval_required: true, nodes: state.nodes };
        // NR-11 task boards (read-only panel): one shared board whose task text is hostile and must stay text.
        case "fabric_boards": return {
          list: { boards: [{ name: "roadmap", shared: true, tasks: 1, updated: 1794800000, last_sync: 1794800100, remote: false }],
            status: { mode: "shared", writer: "gw-1", syncs: 3, refusals: 0 } },
          board: args.name === "roadmap" ? { name: "roadmap", shared: true, updated: 1794800000, last_sync: 1794800100, remote: false,
            digest: "d".repeat(64), tasks: [{ id: "readme", title: "<b>ship</b> the README", status: "doing",
              assignee: "fg_0123@gw-1", notes: "<img src=x onerror=alert(3)>" }] } : null };
        case "set_approval": state.nodes = state.nodes.map((n) => n.peer_id === args.peerId ? { ...n, approved: args.approve } : n); return null;
        case "keys": return state.keys;
        case "create_key": { const k = { id: "k-team-02", name: args.name, role: "user", monthly_cap: args.cap, min_trust: args.trust || "public", total_tokens: 0, requests: 0 }; state.keys = [...state.keys, k]; return k; }
        case "update_key": state.keys = state.keys.map((k) => k.id === args.id ? { ...k, monthly_cap: args.cap, min_trust: args.trust || "trusted" } : k); return null;
        case "delete_key": state.keys = state.keys.filter((k) => k.id !== args.id); return null;
        // Account page (ADR-030 A3): a fake account service; the name carries markup that must stay text.
        case "account_status": case "account_wait": {
          const a = (window.__acct ??= { signed: false, mustChange: true, sessions: [
            { id: "s_this", client: "p2p-desktop", device: "", created: 1763800000, last_used: 1763800500, current: true },
            { id: "s_ide", client: "p2p-ai-ide", device: "laptop", created: 1763700000, last_used: 1763790000, current: false }] });
          if (cmd === "account_wait") a.signed = true;
          return a.signed
            ? { signed_in: true, home: "https://accounts.example.org", host: "accounts.example.org", must_change: a.mustChange, suggested_home: "", warning: "",
                profile: { id: "acct_ABC@accounts.example.org", email: "ada@example.org", name: "<b>Ada</b>", totp: false, must_change: a.mustChange, passkeys: 1 } }
            : { signed_in: false, home: "", host: "", profile: null, must_change: false, suggested_home: "https://accounts.example.org", warning: "" };
        }
        case "account_begin": return { url: `${args.home}/authorize?response_type=code&client_id=p2p-desktop`, opened: true };
        case "account_cancel": return null;
        case "account_sign_out": window.__acct.signed = false; return null;
        case "account_sessions": return window.__acct.sessions;
        case "account_end_session": window.__acct.sessions = window.__acct.sessions.filter((x) => x.id !== args.id); return null;
        case "account_change_password": window.__acct.mustChange = false; return null;
        case "account_gateway_value": return `https://accounts.example.org|${"A".repeat(43)}`;
        case "account_check_gateway": return { gateway_id: "gw-home-1", accepted: true, status: 200, message: "Your gateway accepts this account." };
        // Contributor screen (core/src/contributor.rs): a built-in node at gw-home-1; the node name carries markup.
        case "account_contributor_info": return { gateway_id: "gw-home-1", program_ready: true };
        case "account_contributor_begin": window.__contribAction = args.action; return { url: `${args.home}/authorize?response_type=code&client_id=p2p-desktop&scope=contribute`, opened: true };
        case "account_contributor_wait": return window.__contribAction === "unbind"
          ? { ok: false, action: "unbind", peer_id: "a".repeat(40), gateway_id: "gw-home-1", message: "a quarantined node cannot be unbound by its owner", status: 409, nodes: [], max_nodes: 0, combined: null, quarantined_nodes: 0 }
          : { ok: true, action: window.__contribAction, peer_id: "a".repeat(40), gateway_id: "gw-home-1", message: "1 node(s) bound to your account at this gateway.", status: 0,
              nodes: [{ peer_id: "a".repeat(40), node: "<i>pc</i>", approved: true, quarantined: false, this_node: true }], max_nodes: 8, combined: 0.42, quarantined_nodes: 0 };
        default: throw new Error(`unknown command ${cmd}`);
      }
    },
  };
}

const browser = await chromium.launch();
const results = [];
/** Set per page: what to do after a failed check (close a dialog it left open). */
let afterFail = null;
const check = async (name, fn) => {
  // Each result is also printed as it happens, so a slow or killed run still shows how far it got.
  const t0 = Date.now();
  try { await fn(); results.push(["pass", name]); } catch (e) {
    // The first line says what failed; Playwright's "waiting for" line says which locator, so a drifted page is quick to find.
    const lines = e.message.split("\n");
    const which = lines.find((l) => l.includes("waiting for"))?.trim() ?? "";
    results.push(["FAIL", `${name}: ${lines[0]}${which ? ` (${which})` : ""}`]);
    // A failed check can leave a confirmation open, which would block every later click: Cancel it.
    if (afterFail) await afterFail().catch(() => {});
  }
  const [verdict, text] = results[results.length - 1];
  console.error(`[${((Date.now() - t0) / 1000).toFixed(1)} s] ${verdict} ${text}`);
};

// SMOKE_SCHEME=light or dark runs one theme, so the two can run side by side.
for (const scheme of ["light", "dark"].filter((s) => !process.env.SMOKE_SCHEME || s === process.env.SMOKE_SCHEME)) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: scheme, deviceScaleFactor: 1 });
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"]).catch(() => {});
  const page = await ctx.newPage();
  // SMOKE_TIMEOUT_MS shortens Playwright's 30 s wait while a check is being fixed, so a drifted run ends in minutes.
  if (process.env.SMOKE_TIMEOUT_MS) page.setDefaultTimeout(Number(process.env.SMOKE_TIMEOUT_MS));
  const violations = [];
  const errors = [];
  const remote = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("request", (r) => { if (!r.url().startsWith(base)) remote.push(r.url()); });
  await page.addInitScript(mock, options);
  await page.addInitScript(() => document.addEventListener("securitypolicyviolation", (e) => (window.__csp ??= []).push(`${e.violatedDirective} ${e.blockedURI}`)));
  // The page checks below walk the full sidebar; the simple view has its own checks at the end.
  await page.addInitScript(() => { if (!sessionStorage.getItem("keep-level")) localStorage.setItem("p2p-ai.level", "all"); });
  await page.goto(base);
  const calls = () => page.evaluate(() => window.__calls);
  const notice = () => page.locator('[role="status"], [role="alert"]').first().innerText();
  afterFail = async () => {
    const dialog = page.getByRole("dialog");
    if (await dialog.count()) await dialog.getByRole("button", { name: "Cancel" }).click({ timeout: 2000 });
  };
  /**
   * Answers every "This choice opens something" pair with Continue and "Yes, open it" (the recommended all-in-one
   * choices open several things), and returns how many pairs were asked.
   */
  const answerOpens = async () => {
    let n = 0;
    const first = page.getByRole("heading", { name: "This choice opens something" });
    while (await first.waitFor({ timeout: 1500 }).then(() => true, () => false)) {
      await page.getByRole("button", { name: "Continue" }).click();
      await page.getByRole("button", { name: "Yes, open it" }).click();
      await first.waitFor({ state: "hidden" }).catch(() => {});
      n += 1;
    }
    return n;
  };

  await check(`${scheme}: opens on Setup with the host line`, async () => {
    await page.getByRole("heading", { level: 1, name: "Setup" }).waitFor();
    await page.getByText("Docker 29.9.2 is running.").waitFor();
  });
  await check(`${scheme}: the header shows the P2P-AI logo, loaded same-origin under the CSP`, async () => {
    const logo = page.locator('aside img[src="/logo.png"]');
    await logo.waitFor();
    // naturalWidth is 0 when the image was blocked or failed to load.
    assert.equal(await logo.evaluate((img) => img.complete && img.naturalWidth), 64);
  });
  await check(`${scheme}: the window writes the carried setup files and opens them`, async () => {
    await page.getByText("Setup files written to D:\\P2P-AI-data.").waitFor();
    await page.getByText("Models and Ollama").waitFor();
    const c = await calls();
    // SECURITY: the first open writes only to the app's own folder (root null); nothing chosen by a page.
    assert.ok(c.some((x) => x.cmd === "prepare_setup" && x.args.root === null && x.args.useDefault === false));
    assert.ok(c.some((x) => x.cmd === "load_options" && x.args.dir === "D:\\P2P-AI-data\\setup"));
  });
  await check(`${scheme}: Open loads the options list and draws the groups`, async () => {
    // The source-checkout field is behind a link since the app carries its own setup files.
    await page.getByRole("button", { name: "Use a deploy/volunteer folder from a source checkout instead" }).click();
    await page.getByPlaceholder("the deploy/volunteer folder of a checkout").fill("D:\\P2P-AI\\deploy\\volunteer");
    await page.getByRole("button", { name: "Open" }).click();
    await page.getByText("Options loaded with the recommended all-in-one choices.").waitFor();
    await page.getByText("Models and Ollama").waitFor();
    assert.ok((await calls()).some((c) => c.cmd === "load_options" && c.args.dir === "D:\\P2P-AI\\deploy\\volunteer"));
  });
  if (scheme === "light") await page.screenshot({ path: join(shots, "setup-light.png"), fullPage: true });

  await check(`${scheme}: an option that opens something asks twice; Cancel stops Show command`, async () => {
    await page.getByLabel("Internet tools").selectOption("docs");
    await page.getByText("Opens:").first().waitFor();
    const before = (await calls()).length;
    await page.getByRole("button", { name: "Show command" }).click();
    await page.getByRole("heading", { name: "This choice opens something" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    assert.equal((await calls()).length, before, "no command after Cancel");
    await page.getByRole("button", { name: "Show command" }).click();
    assert.ok((await answerOpens()) >= 1, "at least the Internet tools choice is confirmed");
    await page.getByText("setup.sh --role both --web docs").waitFor();
    const req = (await calls()).find((c) => c.cmd === "preview_command").args.request;
    // SECURITY: only choices the person confirmed twice are sent as confirmed (NIST CM-7).
    assert.ok(req.confirmed.includes("web"), "Internet tools confirmed");
    assert.equal(req.values.web, "docs");
  });

  await check(`${scheme}: STUN servers: public by default; Your own takes the TandemForge template, Clear empties it (ADR-037 P1)`, async () => {
    const mode = page.getByLabel(/^STUN servers/);
    const field = page.getByLabel(/^Your STUN servers/);
    // ADR-037 P1: public STUN servers are the default and the choice says so; the own-list field stays off until picked.
    assert.equal(await mode.inputValue(), "public");
    assert.equal(await field.isDisabled(), true);
    await mode.selectOption("custom");
    assert.equal(await field.inputValue(), "", "no own STUN server unless the person picks one (CWE-359)");
    await page.getByRole("button", { name: "Use TandemForge template" }).click();
    await page.waitForFunction(() => document.querySelector("input[value^='stun.l.google.com']") !== null);
    assert.equal(await field.inputValue(), "stun.l.google.com:19302,stun.cloudflare.com:3478,stun1.l.google.com:19302,stun.nextcloud.com:3478");
    await page.getByText("Opens: Outbound UDP requests from this computer").waitFor();
    if (scheme === "light") await page.screenshot({ path: join(shots, "setup-stun-template-light.png"), fullPage: true });
    await page.getByRole("button", { name: "Clear" }).click();
    await page.waitForFunction(() => document.querySelector("input[value^='stun.l.google.com']") === null);
    assert.equal(await field.inputValue(), "");
  });

  await check(`${scheme}: STUN servers: Use P2P-AI-Stuns fills the field from the master's verified list (ADR-032 phase 5)`, async () => {
    const field = page.getByLabel(/^Your STUN servers/);
    await page.getByRole("button", { name: "Use P2P-AI-Stuns" }).click();
    await page.waitForFunction(() => document.querySelector("input[value^='stun1.example.org']") !== null);
    assert.equal(await field.inputValue(), "stun1.example.org:3478,203.0.113.9:3479");
    const mc = (await calls()).filter((x) => x.cmd === "master_stuns").at(-1);
    assert.deepEqual(mc.args, { dir: "D:\\P2P-AI\\deploy\\volunteer" });
    await page.getByRole("button", { name: "Clear" }).click();
    await page.waitForFunction(() => document.querySelector("input[value^='stun1.example.org']") === null);
    await page.getByLabel(/^STUN servers/).selectOption("public");
  });

  await check(`${scheme}: master gateway sharing is off by default and the note shows what that costs (ADR-037 P1)`, async () => {
    const master = page.getByLabel(/^Share with the P2P-AI master gateway/);
    // ADR-037 P1: sharing with the master is opt in; the default is shown, not hidden.
    assert.equal(await master.inputValue(), "off");
    const warning = page.getByRole("note").filter({ hasText: "Master sharing is off: this computer is not auto-discoverable" });
    // SECURITY/usability: the person sees what staying out costs before they set up (ASVS V1 informed choice).
    await warning.waitFor();
    assert.match(await warning.innerText(), /port forwarding or a relay/);
    if (scheme === "light") await page.screenshot({ path: join(shots, "setup-master-opt-out-light.png"), fullPage: true });
    await master.selectOption("on");
    await warning.waitFor({ state: "hidden" });
    await master.selectOption("off");
    await warning.waitFor();
  });

  await check(`${scheme}: Select all ticks the Windows VM and its toolkits; unticking the VM switches them off again`, async () => {
    const vm = page.getByRole("checkbox", { name: "Windows 11 VM when this computer can run it" });
    // The recommended all-in-one choices tick the VM already: untick it first so Select all has work to do.
    await vm.uncheck();
    assert.equal(await page.getByRole("checkbox", { name: "Git in the VM" }).isDisabled(), true);
    await page.getByRole("button", { name: "Select all: Windows VM" }).click();
    for (const name of ["Windows 11 VM when this computer can run it", "Git in the VM", "Python in the VM", "Node.js in the VM", "PowerShell 7 in the VM"]) {
      assert.equal(await page.getByRole("checkbox", { name }).isChecked(), true, name);
    }
    // Groups without the mark have no such button (no risky options ticked at once).
    assert.equal(await page.getByRole("button", { name: "Select all: Advanced" }).count(), 0);
    await vm.uncheck();
    assert.equal(await page.getByRole("checkbox", { name: "Git in the VM" }).isDisabled(), true);
  });
  await check(`${scheme}: Set up streams the live log and shows the result`, async () => {
    await page.getByRole("button", { name: "Set up" }).click();
    await answerOpens();
    await page.getByText("Setup finished. Press Start.").waitFor();
  });
  await check(`${scheme}: Start streams Docker's lines into the live log (R2)`, async () => {
    await page.getByRole("main").getByRole("button", { name: "Start" }).last().click();
    await page.getByText("start done").waitFor();
    const c = (await calls()).filter((x) => x.cmd === "compose").at(-1);
    assert.equal(c.args.action, "start");
    assert.equal(c.args.onLine, "channel", "Start uses the streaming channel");
  });
  await check(`${scheme}: Sign-ins and keys: values listed, secrets masked until Show, Copy, never-shown keys (2026-11-17)`, async () => {
    const list = page.getByRole("list", { name: "Sign-ins and keys" });
    await list.getByText("<i>admin</i>@example.org").waitFor(); // text, not markup (CWE-79)
    assert.ok(!(await calls()).some((c) => c.cmd === "reveal_secret"), "no secret is read before Show");
    assert.equal(await page.getByText("Pw_<b>x</b>-1").count(), 0);
    await page.getByRole("button", { name: "Show Website admin password" }).click();
    await page.getByText("Pw_<b>x</b>-1").waitFor();
    assert.equal(await page.locator("main b, main i").count(), 0);
    await page.getByRole("button", { name: "Hide Website admin password" }).click();
    assert.equal(await page.getByText("Pw_<b>x</b>-1").count(), 0, "Hide drops the value");
    await page.getByRole("button", { name: "Copy Website admin password" }).click();
    await page.getByText("Website admin password copied.", { exact: false }).waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "Pw_<b>x</b>-1");
    await list.getByText("not made yet: run Set up").waitFor();
    await list.getByText("never shown").waitFor();
    assert.equal(await page.getByRole("button", { name: "Show Gateway signing key" }).count(), 0);
    assert.ok((await calls()).filter((c) => c.cmd === "reveal_secret").every((c) => c.args.name === "website_admin_password"));
    if (scheme === "light") await page.screenshot({ path: join(shots, "signins-light.png"), fullPage: true });
  });
  await check(`${scheme}: Status with nothing running says so`, async () => {
    await page.getByRole("button", { name: "Status", exact: true }).click();
    await page.getByText("Nothing of this setup is running yet.").waitFor();
  });
  await check(`${scheme}: role Node shows Join and hides the gateway pages`, async () => {
    await page.getByRole("radio", { name: "Node" }).click();
    await page.getByRole("heading", { name: "Join a gateway" }).waitFor();
    assert.equal(await page.getByRole("button", { name: "Nodes and join files" }).count(), 0);
    await page.getByPlaceholder("full path of the join file from your gateway").fill("C:\\Users\\v\\gw.p2pjoin");
    await page.getByRole("button", { name: "Import" }).click();
    assert.match(await notice(), /Join file imported/);
    assert.ok(!JSON.stringify(await calls()).includes("token-secret"), "no token in the page");
  });
  await check(`${scheme}: Node: Models shows served, loaded and in-memory models; hostile names stay text (R3)`, async () => {
    await page.getByRole("button", { name: "Models" }).click();
    const t = page.getByRole("table", { name: "Models in Ollama" });
    await t.getByRole("row", { name: /qwen2\.5:7b/ }).getByText("in memory, 5.2 GB VRAM").waitFor();
    await t.getByRole("row", { name: /qwen2\.5:7b/ }).getByText("loaded").waitFor();
    await t.getByRole("row", { name: /script/ }).getByText("not served").waitFor();
    await page.getByText("Served but not in Ollama yet:").waitFor();
    await page.getByText("RTX <b>4090</b>").waitFor();
    await page.getByText("Joined", { exact: true }).waitFor();
    // ADR-039 M4 Upstreams panel: main first, the extra on standby, its name as text.
    const up = page.getByRole("list", { name: "Upstreams" });
    await up.getByText("dev-<b>orch</b>").waitFor();
    await up.getByText("standby", { exact: true }).waitFor();
    // SECURITY: names from model publishers are text, never markup (CWE-79).
    assert.equal(await page.locator("main script, main b").count(), 0);
    assert.equal((await calls()).filter((c) => c.cmd === "local_node").at(-1).args.dir, "D:\\P2P-AI\\deploy\\volunteer");
    if (scheme === "light") await page.screenshot({ path: join(shots, "models-light.png"), fullPage: true });
  });
  await check(`${scheme}: Node: Models shows the split model; Start asks first, then Stop (split sessions)`, async () => {
    await page.getByRole("button", { name: "Models" }).click();
    await page.getByText("qwen2.5-32b-q4_k_m:split").waitFor();
    await page.getByText("layers 46-63").waitFor();
    await page.getByText("C++ runtime", { exact: true }).waitFor(); // ADR-038 E5: the engine of the last start
    await page.getByText("stage layers 46:64 on Vulkan1 <b>x</b>", { exact: false }).waitFor();
    await page.getByRole("button", { name: "Start split model" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Start", exact: true }).click();
    await page.getByText("running", { exact: true }).waitFor();
    assert.ok((await calls()).some((c) => c.cmd === "split_start"));
    await page.getByRole("button", { name: "Stop split model" }).click();
    await page.getByText("stopped", { exact: true }).waitFor();
    assert.equal(await page.locator("main b").count(), 0);
  });
  await check(`${scheme}: Node: Activity lists commands with outcomes, filters, keeps hostile text as text (R3)`, async () => {
    await page.getByRole("button", { name: "Activity" }).click();
    const t = page.getByRole("table", { name: "Node activity" });
    await t.getByRole("row", { name: /write file|write_file/ }).getByText("src/<img src=x onerror=alert(2)>.go", { exact: false }).waitFor();
    await t.getByText("handed to a runner").waitFor();
    await t.getByText("refused: <b>quota</b>").waitFor();
    await page.getByText("since the node started, the newest 4 shown").waitFor();
    // SECURITY: paths and codes are text, never markup (CWE-79).
    assert.equal(await page.locator("main img, main b").count(), 0);
    await page.getByRole("button", { name: "Show only refused and failed" }).click();
    assert.equal(await t.getByRole("row").count(), 3, "header plus the refused and the failed command");
    await page.getByRole("button", { name: "Show every command" }).click();
    assert.equal(await t.getByRole("row").count(), 5);
    if (scheme === "light") await page.screenshot({ path: join(shots, "activity-light.png"), fullPage: true });
  });
  await check(`${scheme}: Node: Security runs the isolation check, lists outgoing requests and refused commands (R3)`, async () => {
    await page.getByRole("button", { name: "Security" }).click();
    const out = page.getByRole("table", { name: "Outgoing requests" });
    await out.getByText("example.org").waitFor();
    await out.getByText("refused: private address").waitFor();
    await page.getByText("<b>quota</b>: 1").waitFor(); // the node's refused command, its code as text
    assert.equal((await calls()).filter((c) => c.cmd === "isolation_check").length, 0, "probes run only on request");
    await page.getByRole("button", { name: "Run the isolation check" }).click();
    await page.getByText("1 of 2 networks not proven isolated").waitFor();
    await page.getByText("NOT isolated: 1 failed").waitFor();
    await page.getByText("the web tools' network").waitFor();
    await page.getByText("<b>connected</b>").waitFor();
    // SECURITY: hosts and probe details are text, never markup (CWE-79).
    assert.equal(await page.locator("main img, main b").count(), 0);
    await page.getByRole("button", { name: "Show only refused" }).click();
    assert.equal(await out.getByRole("row").count(), 3, "header plus the two refused requests");
    await page.getByRole("button", { name: "Show every request" }).click();
    assert.equal((await calls()).filter((c) => c.cmd === "isolation_check").at(-1).args.dir, "D:\\P2P-AI\\deploy\\volunteer");
    if (scheme === "light") await page.screenshot({ path: join(shots, "security-light.png"), fullPage: true });
  });
  await check(`${scheme}: Storage and sites: limits, lending, a stopped publish, preview, send (DSV-70, DSV-15)`, async () => {
    const last = async (cmd) => (await calls()).filter((c) => c.cmd === cmd).at(-1)?.args;
    await page.getByRole("button", { name: "Storage and sites", exact: true }).click();
    await page.getByText("Nobody yet.", { exact: false }).waitFor();
    await page.getByRole("button", { name: "Start lending" }).click();
    await page.getByText("Choose at least one folder to lend.").waitFor();
    assert.equal(await last("hosting_save"), undefined, "wrong limits are never sent");
    await page.getByRole("button", { name: "Add a folder" }).click();
    await page.getByLabel("GiB of /home/me/My Site").fill("2,5");
    await page.getByRole("button", { name: "Add a person" }).click();
    await page.getByLabel("Key of person 1").fill("ab".repeat(32));
    await page.getByLabel("Hours (empty = always)").fill("mon-fri 18:00-08:00");
    await page.getByRole("button", { name: "Start lending" }).click();
    await page.getByText("Lending", { exact: true }).waitFor();
    const { limits } = await last("hosting_save");
    assert.deepEqual([limits.folders[0].max_bytes, limits.owners[0].max_bytes, limits.hours[0], limits.show_sites], [2684354560, 10737418240, "mon-fri 18:00-08:00", false]);

    await page.getByRole("button", { name: "Set up publishing" }).click();
    await page.getByRole("button", { name: "Choose", exact: true }).click();
    assert.equal(await page.getByLabel("Name", { exact: true }).inputValue(), "my-site");
    assert.ok(await page.getByRole("button", { name: "Send to providers" }).isDisabled());
    await page.getByRole("button", { name: "Make release and preview" }).click();
    // SECURITY: a finding stops the publish; the file's name is text; Cancel publishes nothing (CWE-79, CWE-200).
    await page.getByText("<i>keys</i>.js, line 3: private key").waitFor();
    await page.getByRole("button", { name: "I looked at these files" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
    assert.deepEqual((await last("hosting_action")).action.reviewed, []);
    if (scheme === "light") await page.screenshot({ path: join(shots, "hosting-light.png"), fullPage: true });
    await page.getByRole("button", { name: "I looked at these files" }).click();
    await page.getByRole("button", { name: "I looked at them, make the release" }).click();
    await page.getByText("http://k2abc.localhost:40123/").waitFor();
    await page.getByLabel("Address to add").fill("cd".repeat(32) + "@relay");
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await page.getByRole("button", { name: "Send to providers" }).click();
    await page.getByRole("button", { name: "Send", exact: true }).click();
    await page.getByText("no answer", { exact: true }).waitFor();
    if (scheme === "dark") await page.screenshot({ path: join(shots, "hosting-dark.png"), fullPage: true });
    await page.getByRole("button", { name: "Stop lending" }).click();
    await page.getByText("Not lending").waitFor();
  });
  await check(`${scheme}: Limits for everything: wrong input, kinds, pause without the half-typed form (DSV-70, DSV-72)`, async () => {
    const saves = async () => (await calls()).filter((c) => c.cmd === "lending_save").map((c) => c.args.limits);
    await page.getByText("No limits yet").waitFor();
    await page.getByLabel("Graphics card, at most (%)").fill("150");
    await page.getByRole("button", { name: "Save limits for everything" }).click();
    await page.getByText("Enter a whole number from 0 to 100 for the graphics card.").waitFor();
    assert.equal((await saves()).length, 0, "wrong limits are never sent");
    await page.getByLabel("Graphics card, at most (%)").fill("50");
    await page.getByLabel("Read websites for others").uncheck();
    await page.getByRole("button", { name: "Save limits for everything" }).click();
    await page.getByText("1 of 5 kinds of lending are off now.").waitFor();
    // SECURITY: the pause takes the saved limits, not what is half typed (CWE-636).
    await page.getByLabel("Jobs at once").fill("x");
    await page.getByRole("button", { name: "Pause all lending" }).click();
    await page.getByText("Everything is paused.").waitFor();
    const l = (await saves()).at(-1);
    assert.deepEqual([l.paused, l.max_gpu_percent, l.max_jobs, l.off], [true, 50, 0, ["web"]]);
    await page.screenshot({ path: join(shots, `lending-${scheme}.png`), fullPage: true });
    await page.getByRole("button", { name: "Go on lending" }).click();
    await page.getByRole("button", { name: "Pause all lending" }).waitFor();
  });
  await check(`${scheme}: Shared pages: start, write, a list, two versions, an invite code, delete (DSV-30)`, async () => {
    const sent = async () => (await calls()).filter((c) => c.cmd === "pages_action").map((c) => c.args.action);
    await page.getByRole("button", { name: "Shared pages", exact: true }).click();
    await page.getByText("None yet. Start one below").waitFor();
    await page.getByLabel("Invite code").fill("wrong");
    assert.equal(await page.getByLabel("Invite code").getAttribute("type"), "password", "a code is not shown on the screen");
    await page.getByRole("button", { name: "Join page" }).click();
    await page.getByText("<b>this is not a valid invite code</b>", { exact: false }).waitFor();
    await page.getByLabel("Title").fill("Trip <i>plan</i>");
    await page.getByLabel("Your name").fill("Ann");
    await page.getByText("Start from text or Markdown").click();
    await page.getByLabel("Text or Markdown").fill("Where we go\n\n<img src=x onerror=alert(1)>");
    await page.getByRole("button", { name: "Start page" }).click();
    await page.getByLabel("Title of the page").waitFor();
    assert.equal(await page.getByLabel("Title of the page").inputValue(), "Trip <i>plan</i>");
    // Writing: Enter splits, a typed mark makes a list, Enter goes on in it, Backspace removes an empty item.
    const block = (n) => page.getByRole("listitem").getByRole("textbox").nth(n);
    await block(0).click();
    await page.keyboard.press("End");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.querySelectorAll("[role=listitem] textarea").length === 3);
    await page.waitForFunction(() => document.activeElement === document.querySelectorAll("[role=listitem] textarea")[1]);
    await page.keyboard.type("- tickets");
    await page.getByRole("textbox", { name: "List, block 2" }).waitFor();
    await page.waitForFunction(() => document.querySelectorAll("[role=listitem] textarea")[1].value === "tickets");
    await page.keyboard.press("End");
    await page.keyboard.press("Enter");
    await page.getByRole("textbox", { name: "List, block 3" }).waitFor();
    await page.waitForFunction(() => document.activeElement === document.querySelectorAll("[role=listitem] textarea")[2]);
    await page.keyboard.type("hotel");
    await page.getByRole("button", { name: "Move block 3 up" }).click();
    await page.waitForFunction(() => [...document.querySelectorAll("[role=listitem] textarea")].map((x) => x.value).join("|") === "Where we go|hotel|tickets|<img src=x onerror=alert(1)>");
    // Another member wrote in the first block at the same time: both are shown, and nothing is chosen without a click.
    await page.evaluate(() => { window.__mock.pg.other = "Where <b>we</b> stay"; });
    await page.getByRole("button", { name: "Sync now" }).click();
    await page.getByText("Where <b>we</b> stay").waitFor();
    await page.screenshot({ path: join(shots, `shared-page-${scheme}.png`), fullPage: true });
    await page.getByRole("button", { name: "Use this one" }).click();
    await page.getByText("Written at the same time:").waitFor({ state: "detached" });
    assert.equal(await block(0).inputValue(), "Where <b>we</b> stay");
    // SECURITY: the code is shown once, and goes when the person is done.
    await page.getByLabel("Name of the new member").fill("Bob");
    await page.getByLabel("May write").uncheck();
    await page.getByRole("button", { name: "Make an invite code" }).click();
    await page.getByText("nexus-page1.SECRET").waitFor();
    assert.deepEqual((await sent()).find((a) => a.do === "invite"), { do: "invite", page: "spage", name: "Bob", editor: false });
    await page.getByRole("button", { name: "Done", exact: true }).click();
    assert.equal(await page.getByText("nexus-page1.SECRET").count(), 0);
    await page.getByRole("button", { name: "Remove Bob" }).click();
    await page.getByRole("button", { name: "Remove", exact: true }).click();
    await page.getByRole("button", { name: "Remove Bob" }).waitFor({ state: "detached" });
    // What was typed last is saved when the person leaves the page.
    await block(0).fill("Where we stay");
    await page.getByRole("button", { name: "Back to all pages" }).click();
    await page.getByRole("button", { name: "Open Trip <i>plan</i>" }).click();
    await block(0).waitFor();
    assert.equal(await block(0).inputValue(), "Where we stay");
    await page.getByRole("button", { name: "Delete page" }).click();
    await page.getByRole("button", { name: "Delete", exact: true }).last().click();
    await page.getByText("None yet. Start one below").waitFor();
  });
  const pagesSent = async () => (await calls()).filter((c) => c.cmd === "pages_action").map((c) => c.args.action);
  /** Waits until the mock's document passes `test`; asked from here, because the app's CSP forbids eval in the page. */
  const saved = async (test) => {
    let p;
    for (let i = 0; i < 50; i++) {
      p = await page.evaluate(() => window.__mock.pg.page);
      if (test(p)) return;
      await page.waitForTimeout(100);
    }
    assert.fail(`not saved: ${test}; ${JSON.stringify(p.parts)}`);
  };
  const drawn = (p) => p.parts.filter((s) => s.is === "shape");
  const deletePage = async () => {
    await page.getByRole("button", { name: "Delete page" }).click();
    await page.getByRole("button", { name: "Delete", exact: true }).last().click();
    await page.getByText("None yet. Start one below").waitFor();
  };
  await check(`${scheme}: Shared table: CSV, cells, board, calendar, filter, form code, fill in a form (DSV-31)`, async () => {
    await page.getByRole("button", { name: "Shared pages", exact: true }).click();
    await page.getByLabel("What it is").selectOption("table");
    await page.getByLabel("Title", { exact: true }).fill("Guests");
    await page.getByLabel("Your name").fill("Ann");
    await page.getByText("Start from a CSV file").click();
    await page.getByLabel("CSV text").fill("Name,State,Day\n<img src=x onerror=alert(1)>,new,2026-12-24\nBob,done,2026-12-31\nCleo,,");
    await page.getByRole("button", { name: "Start table" }).click();
    const cell = (c, n) => page.getByLabel(`${c}, row ${n}`, { exact: true });
    await cell("Name", 3).waitFor();
    // SECURITY: what a member wrote stays text (CWE-79).
    assert.equal(await cell("Name", 1).inputValue(), "<img src=x onerror=alert(1)>");
    await cell("Name", 3).fill("Cleo Z");
    await page.keyboard.press("Enter");
    await saved((p) => p.parts.find((x) => x.id === "row3").fields.col1 === "Cleo Z");
    await cell("Name", 2).fill("nobody");
    await page.keyboard.press("Escape");
    assert.equal(await cell("Name", 2).inputValue(), "Bob");
    // Types of columns; the choices.
    await page.getByRole("button", { name: "Columns", exact: true }).click();
    await page.getByLabel("Type of column 2").selectOption("choice");
    await page.getByLabel("Choices, one on each line").fill("new\ndone");
    await page.keyboard.press("Tab");
    await page.getByLabel("Type of column 3").selectOption("date");
    await saved((p) => p.parts[1].fields.options === "new\ndone" && p.parts[2].fields.type === "date");
    await page.getByRole("button", { name: "Move column 2 left" }).click();
    await saved((p) => p.parts[0].id === "col2");
    await page.getByRole("button", { name: "Columns", exact: true }).click();
    await page.screenshot({ path: join(shots, `shared-table-${scheme}.png`), fullPage: true });
    // A second view as a board: a card moves with its list, no mouse needed.
    await page.getByRole("button", { name: "Add a view" }).click();
    await page.getByLabel("Show as").selectOption("board");
    const lane = (n) => page.getByRole("region", { name: n, exact: true });
    await lane("No State").getByText("Cleo Z", { exact: true }).waitFor();
    await page.getByLabel("Move Cleo Z to").selectOption("done");
    await lane("done").getByText("Cleo Z", { exact: true }).waitFor();
    await page.getByRole("button", { name: "This view", exact: true }).click();
    await page.screenshot({ path: join(shots, `shared-board-${scheme}.png`), fullPage: true });
    await page.getByRole("button", { name: "This view", exact: true }).click();
    await page.getByLabel("Show as").selectOption("calendar");
    await page.getByRole("table", { name: /2026/ }).getByRole("button", { name: "Bob" }).waitFor();
    await page.getByText("1 row has no day.").waitFor();
    await page.getByRole("button", { name: "Add a row on 2026-12-25" }).click();
    await page.getByRole("region", { name: "One row" }).getByLabel("Name", { exact: true }).fill("Dora");
    await page.keyboard.press("Enter");
    await page.getByRole("table", { name: /2026/ }).getByRole("button", { name: "Dora" }).waitFor();
    await page.screenshot({ path: join(shots, `shared-calendar-${scheme}.png`), fullPage: true });
    await page.getByRole("button", { name: "Close row" }).click();
    await page.getByLabel("Show as").selectOption("gallery");
    // One condition: the program answers with fewer rows.
    await page.getByRole("button", { name: "Add a condition" }).click();
    await page.getByLabel("Condition 1: column").selectOption({ label: "State" });
    await page.getByLabel("Condition 1: test").selectOption("is");
    await page.getByLabel("Condition 1: text").fill("done");
    await page.keyboard.press("Tab");
    await page.getByText("2 of 4 rows").waitFor();
    await page.getByRole("button", { name: "This view", exact: true }).click();
    // A form: made, opened, its code copied; the code itself is not shown.
    await page.getByRole("button", { name: "Forms", exact: true }).click();
    await page.getByRole("button", { name: "Add a form" }).click();
    await page.getByLabel("Name must be answered").check();
    await page.getByLabel("Ask for Day").uncheck();
    await page.getByRole("button", { name: "Open form", exact: true }).click();
    await page.getByRole("button", { name: "Copy form code" }).click();
    await page.getByText("Form code copied").waitFor();
    const form = await page.evaluate(() => window.__mock.pg.page.parts.find((x) => x.is === "form"));
    assert.deepEqual([form.fields.cols, form.fields.need, form.fields.open], ["col2,col1", "col1", "yes"]);
    await page.screenshot({ path: join(shots, `shared-form-${scheme}.png`), fullPage: true });
    await page.getByRole("button", { name: "Save as CSV" }).click();
    await page.waitForFunction(() => window.__mock.pg.saved);
    assert.deepEqual((await pagesSent()).find((a) => a.do === "save"), { do: "save", page: "spage", folder: "/home/me/My Site", title: "Guests", format: "csv", part: "" });
    await deletePage();
    // The other side: somebody with the code. A needed answer and a wrong number are named before anything is sent.
    await page.getByLabel("Form code").fill("nexus-form1.F");
    await page.getByRole("button", { name: "Show form" }).click();
    await page.getByText("Bring <i>food</i>").waitFor();
    await page.getByLabel("Seats").fill("two");
    await page.getByRole("button", { name: "Send answer" }).click();
    assert.equal(await page.getByRole("main").getByRole("alert").count(), 2);
    assert.equal(await page.evaluate(() => window.__mock.pg.fill.cells), undefined);
    await page.screenshot({ path: join(shots, `shared-fill-${scheme}.png`), fullPage: true });
    await page.getByLabel("Seats").fill("2");
    await page.getByLabel("Name (needed)").or(page.getByLabel("Name", { exact: true })).first().fill("Eve");
    await page.getByRole("button", { name: "Send answer" }).click();
    await page.getByText("Your answer is sent").waitFor();
    assert.deepEqual(await page.evaluate(() => window.__mock.pg.fill.cells), { c1: "Eve", c2: "2" });
  });
  await check(`${scheme}: Shared canvas: draw, move, keyboard, undo, colours, comments, picture (DSV-32, DSV-35)`, async () => {
    await page.getByLabel("What it is").selectOption("canvas");
    await page.getByLabel("Title", { exact: true }).fill("Plan");
    await page.getByLabel("Your name").fill("Ann");
    await page.getByRole("button", { name: "Start canvas" }).click();
    const canvas = page.getByRole("group", { name: "Canvas", exact: true });
    // The page scrolls when a control below is used, so the place of the canvas is asked for each time.
    const place = async () => { await canvas.scrollIntoViewIfNeeded(); return canvas.boundingBox(); };
    const pull = async (x0, y0, x1, y1) => { const b = await place(); await page.mouse.move(b.x + x0, b.y + y0); await page.mouse.down(); await page.mouse.move(b.x + (x0 + x1) / 2, b.y + (y0 + y1) / 2); await page.mouse.move(b.x + x1, b.y + y1); await page.mouse.up(); };
    const tool = (n) => page.getByRole("group", { name: "Tools" }).getByRole("button", { name: n, exact: true });
    await tool("Box").click();
    await pull(60, 60, 220, 150);
    await saved((p) => drawn(p).length === 1);
    const first = await page.evaluate(() => window.__mock.pg.page.parts[0].fields);
    assert.deepEqual([first.kind, first.w, first.h], ["rect", "160", "90"]);
    // SECURITY: text of a shape is a text node of the picture, never markup (CWE-79).
    await page.getByLabel("Text", { exact: true }).fill("<img src=x onerror=alert(1)>");
    await page.getByRole("button", { name: "Fill blue" }).click();
    await saved((p) => p.parts[0].fields.text.startsWith("<img") && p.parts[0].fields.fill === "blue");
    await canvas.locator("tspan", { hasText: "<img" }).waitFor();
    assert.equal(await canvas.locator("img, foreignObject, script").count(), 0);
    await tool("Note").click();
    await pull(300, 60, 460, 180);
    await saved((p) => drawn(p).length === 2);
    // A new note is ready for typing.
    await page.waitForFunction(() => document.activeElement?.tagName === "TEXTAREA");
    await page.keyboard.type("Ask Bob");
    await page.keyboard.press("Escape");
    await saved((p) => p.parts[1].fields.text === "Ask Bob");
    await tool("Arrow").click();
    await pull(225, 105, 295, 115);
    await saved((p) => drawn(p).length === 3);
    await tool("Pen").click();
    await pull(80, 220, 260, 260);
    await saved((p) => drawn(p).length === 4);
    await tool("Select").click();
    // Moving with the mouse, then with the keys; undo takes both back.
    const x = await page.evaluate(() => Number(window.__mock.pg.page.parts[1].fields.x));
    await pull(320, 160, 360, 180);
    await saved((p) => Number(p.parts[1].fields.x) === x + 40);
    await canvas.getByRole("button", { name: /Ask Bob/ }).focus();
    await page.keyboard.press("Shift+ArrowRight");
    await page.keyboard.press("ArrowRight");
    await saved((p) => Number(p.parts[1].fields.x) === x + 51);
    await page.keyboard.press("Control+z");
    await saved((p) => Number(p.parts[1].fields.x) === x + 40);
    // Two shapes at once: Shift adds, Delete removes, undo brings both back in their places.
    await canvas.getByRole("button", { name: /Ask Bob/ }).focus();
    await page.keyboard.press("Enter");
    await canvas.getByRole("button", { name: /<img/ }).focus();
    await page.keyboard.press("Shift+Enter");
    await page.getByText("2 shapes").waitFor();
    await page.keyboard.press("Delete");
    await saved((p) => drawn(p).length === 2);
    await page.keyboard.press("Control+z");
    await saved((p) => drawn(p).map((s) => s.fields.kind).join() === "rect,note,arrow,draw");
    // A pull over empty ground selects what lies in it.
    await pull(40, 40, 500, 200);
    await page.getByText("3 shapes").waitFor();
    await page.keyboard.press("Escape");
    await tool("Comment").click();
    const b = await place();
    await page.mouse.click(b.x + 520, b.y + 90);
    await page.getByLabel("Your comment").fill("Is <b>this</b> right?");
    await page.getByRole("button", { name: "Send comment" }).click();
    await page.getByText("Is <b>this</b> right?").waitFor();
    await canvas.getByRole("button", { name: /Ask Bob/ }).click();
    await page.screenshot({ path: join(shots, `shared-canvas-${scheme}.png`), fullPage: true });
    await page.getByRole("button", { name: "Solved", exact: true }).click();
    await page.getByRole("button", { name: "Show 1 solved" }).waitFor();
    await page.getByRole("button", { name: "Save as SVG picture" }).click();
    await page.waitForFunction(() => window.__mock.pg.saved?.format === "svg");
    await deletePage();
  });
  await check(`${scheme}: Node: Network shows the gateway link, joined state and certificate check; no gateway map (R6)`, async () => {
    await page.getByRole("button", { name: "Network", exact: true }).click();
    await page.getByRole("heading", { name: "The gateway your node works for" }).waitFor();
    await page.getByText("https://gw.example.org:8090").waitFor();
    await page.getByText("not joined yet", { exact: false }).waitFor();
    await page.getByText("pinned fingerprint abcdef0123456789", { exact: false }).waitFor();
    await page.getByText("<i>alice</i> (2 node containers)").waitFor();
    await page.getByText("is not 64 hex characters", { exact: false }).waitFor();
    // SECURITY: names from .env are text, never markup (CWE-79).
    assert.equal(await page.locator("main i").count(), 0);
    assert.equal(await page.getByRole("heading", { name: "Network map" }).count(), 0, "a node-only computer has no gateway map");
    if (scheme === "light") await page.screenshot({ path: join(shots, "network-node-light.png"), fullPage: true });
    await page.getByRole("main").getByRole("button", { name: "Connectivity" }).click();
    await page.getByRole("heading", { name: "Connectivity" }).first().waitFor();
  });
  await check(`${scheme}: Node: Network: the benchmark provider starts, shows its log as text and stops`, async () => {
    await page.getByRole("button", { name: "Network", exact: true }).click();
    const card = page.locator("section", { has: page.getByRole("heading", { name: "Benchmark provider" }) });
    await card.getByText("gsm8k (1,319), mmlu-pro (12,032)", { exact: false }).waitFor();
    await card.getByText("Stopped", { exact: true }).waitFor();
    assert.equal(await card.getByLabel("Gateway address").inputValue(), "https://127.0.0.1:8080", "this setup's own gateway is filled in");
    if (scheme === "light") await card.screenshot({ path: join(shots, "bench-stopped-light.png") });
    await card.getByRole("button", { name: "Start" }).click();
    await page.getByRole("alert").getByText("save an API key of the gateway first").waitFor();
    await card.getByLabel("Gateway address").fill("https://gw.example.org:8080");
    assert.equal(await card.getByRole("button", { name: "Make a key on my gateway" }).count(), 0, "another gateway makes its own keys");
    await card.getByLabel("Free space to keep (GB)").fill("50");
    await card.getByLabel("API key").fill("p2p-smoke-key");
    await card.getByRole("button", { name: "Start" }).click();
    await card.getByText("Running", { exact: true }).waitFor();
    await card.getByText("bench: running job <b>j1</b>", { exact: false }).waitFor();
    assert.equal(await page.locator("main b").count(), 0); // SECURITY: names in the log are text, never markup (CWE-79)
    await card.getByText("a1".repeat(32), { exact: false }).waitFor();
    assert.equal(await card.getByLabel("API key").inputValue(), "", "the typed key is cleared");
    assert.ok(await card.getByLabel("Gateway address").isDisabled(), "changes count from the next start");
    if (scheme === "light") await card.screenshot({ path: join(shots, "bench-running-light.png") });
    await card.getByRole("button", { name: "Stop", exact: true }).click();
    await card.getByText("Stopped", { exact: true }).waitFor();
    assert.match(await card.getByLabel("API key").getAttribute("placeholder"), /^Saved/);
    await card.getByLabel("Gateway address").fill("https://other.example.org");
    assert.equal(await card.getByLabel("API key").getAttribute("placeholder"), "p2p-…", "a saved key belongs to its gateway");
    await card.getByRole("button", { name: "Forget the key" }).click();
    await card.getByRole("button", { name: "Forget the key" }).waitFor({ state: "hidden" });
    const sent = (await calls()).filter((c) => c.cmd.startsWith("bench_") && c.cmd !== "bench_status");
    assert.deepEqual(sent.map((c) => c.cmd), ["bench_save", "bench_start", "bench_save", "bench_start", "bench_stop", "bench_forget_key"]);
    assert.deepEqual(sent[2].args.settings, { gateway_url: "https://gw.example.org:8080", floor_gb: 50, work_dir: "" });
    assert.deepEqual([sent[0].args.key, sent[2].args.key], [null, "p2p-smoke-key"]);
  });
  await check(`${scheme}: Node: Files and history lists copies and a day-grouped timeline; filter; hostile paths stay text (R4)`, async () => {
    await page.getByRole("button", { name: "Files and history" }).click();
    // Folders for AI apps: off and empty at first; a new folder starts with reading only; each change is saved.
    const saved = async () => (await calls()).filter((c) => c.cmd === "file_tool_save").at(-1).args.settings;
    await page.getByText("No folder is allowed yet.").waitFor();
    await page.evaluate(() => { window.__pick = "/home/a/notes"; });
    await page.getByRole("button", { name: "Add folder…" }).click();
    const access = page.getByLabel("Access to /home/a/notes");
    await access.waitFor();
    await page.evaluate(() => { window.__pick = null; });
    assert.deepEqual(await saved(), { enabled: false, rules: [{ path: "/home/a/notes", recursive: true, mode: "read_only", allow_hidden: false, max_file_bytes: 4194304 }] });
    await access.selectOption("read_write");
    await page.getByLabel("Let AI apps use these folders").check();
    assert.equal((await saved()).enabled, true);
    assert.equal((await saved()).rules[0].mode, "read_write");
    await page.getByText("Connect an AI app").click();
    assert.match(await page.getByLabel("MCP settings").innerText(), /"command": "\/opt\/p2p\/p2p-desktop"/);
    await page.getByText("Last calls (1)").click();
    await page.getByText("/x/<img src=x onerror=alert(5)>").waitFor();
    if (scheme === "light") await page.screenshot({ path: join(shots, "files-ai-apps-light.png"), fullPage: true });
    await page.getByRole("button", { name: "Remove /home/a/notes" }).click();
    await page.getByText("No folder is allowed yet.").waitFor();
    const tl = page.getByRole("list", { name: "File history" });
    await tl.getByText("src/<img src=x onerror=alert(4)>.go").waitFor();
    await tl.getByText("copied from the gateway").waitFor();
    await tl.getByText("version 3, 12 file(s)").waitFor();
    await tl.getByText("+3").first().waitFor();
    await page.getByText("+6 −3").waitFor(); // lines over the whole list
    assert.equal(await page.locator("main img").count(), 0, "paths are text, never markup (CWE-79)");
    await page.getByLabel("Filter").fill("src/");
    assert.equal(await tl.getByRole("listitem").filter({ hasText: "old.txt" }).count(), 0);
    await page.getByLabel("Filter").fill("");
    // The second copy: its id goes back to Rust exactly as the node listed it.
    await page.getByRole("listitem").filter({ hasText: "prj-fedcba98" }).click();
    await tl.getByText("only-in-b.txt").waitFor();
    assert.equal((await calls()).filter((c) => c.cmd === "file_history").at(-1).args.workspace, "prj-fedcba9876543210fedcba9876543210");
    await page.getByRole("listitem").filter({ hasText: "prj-01234567" }).click();
    await tl.getByText("old.txt").waitFor();
    if (scheme === "light") await page.screenshot({ path: join(shots, "files-light.png"), fullPage: true });
  });
  await check(`${scheme}: Gateway: join file, nodes with confirm, hostile name as text`, async () => {
    await page.getByRole("radio", { name: "Gateway" }).click();
    await page.getByRole("button", { name: "Nodes and join files" }).click();
    await page.getByPlaceholder("full path of the new join file").fill("C:\\Users\\op\\alice.p2pjoin");
    await page.getByRole("button", { name: "Write join file" }).click();
    assert.match(await notice(), /valid until 2026-11-17T16:00:00Z/);
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await page.getByText("<img src=x onerror=alert(1)>").waitFor(); // rendered as text (CWE-79)
    // SECURITY: no injected <img> element (CWE-79); the header logo is the only image the app draws.
    assert.equal(await page.locator(`img:not([src="/logo.png"])`).count(), 0);
    await page.getByRole("button", { name: "Approve" }).click();
    await page.getByRole("button", { name: "Cancel" }).click();
    assert.ok(!(await calls()).some((c) => c.cmd === "set_approval"), "Cancel approves nothing");
    await page.getByRole("button", { name: "Approve" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Approve" }).click();
    await page.getByText("approved.").waitFor();
  });
  await check(`${scheme}: Gateway: Task boards list and one board, read-only; board text stays text (NR-11)`, async () => {
    await page.getByRole("button", { name: "Refresh boards" }).click();
    await page.getByText("mode shared · 3 sync(s) · 0 refused").waitFor();
    await page.getByRole("list", { name: "Boards" }).getByRole("button", { name: /roadmap/ }).click();
    const t = page.getByRole("table", { name: "Tasks on roadmap" });
    await t.getByText("<b>ship</b> the README").waitFor();
    await t.getByText("<img src=x onerror=alert(3)>", { exact: false }).waitFor();
    // SECURITY: board text from other gateways and models is text, never markup (CWE-79, OWASP LLM01).
    assert.equal(await page.locator("main b").count(), 0);
    assert.equal(await page.locator(`img:not([src="/logo.png"])`).count(), 0);
    assert.equal((await calls()).filter((c) => c.cmd === "fabric_boards").at(-1).args.name, "roadmap");
  });
  await check(`${scheme}: Load a model on nodes asks first, then shows each target (admin port step 2)`, async () => {
    await page.getByRole("button", { name: "Load model" }).click();
    assert.match(await notice(), /Type the model's name first/);
    await page.getByPlaceholder("llama3.2:1b").fill("llama3.2:1b");
    await page.getByRole("button", { name: "Load model" }).click();
    assert.match(await notice(), /Choose at least one node/);
    await page.getByLabel("blue-falcon").check();
    await page.getByLabel("This gateway's own Ollama").check();
    await page.getByRole("button", { name: "Load model" }).click();
    await page.getByRole("heading", { name: "Load llama3.2:1b on 2 target(s)?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    assert.ok(!(await calls()).some((c) => c.cmd === "pull_model"), "Cancel loads nothing");
    await page.getByRole("button", { name: "Load model" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Load model" }).click();
    await page.getByText("llama3.2:1b: loaded on 1 of 2 target(s).").waitFor();
    const c = (await calls()).find((x) => x.cmd === "pull_model").args;
    assert.deepEqual([c.model, c.digest, c.peerIds, c.local], ["llama3.2:1b", "", ["p-9f21c0"], true]);
    const res = page.getByRole("list", { name: "Load results" });
    await res.getByText("<u>pull_failed</u>").waitFor(); // node text stays text (CWE-79)
    assert.equal(await res.locator("u").count(), 0);
    await res.getByText("this gateway's own Ollama").waitFor();
    await res.getByText("blue-falcon").waitFor();
  });
  if (scheme === "light") await page.screenshot({ path: join(shots, "nodes-light.png"), fullPage: true });
  else await page.screenshot({ path: join(shots, "nodes-dark.png"), fullPage: true });
  await check(`${scheme}: API keys: bad cap refused, make, delete with confirm`, async () => {
    await page.getByRole("button", { name: "API keys for people" }).click();
    await page.getByLabel("Name").fill("carol");
    await page.getByLabel("Monthly tokens").fill("1e5");
    await page.getByRole("button", { name: "Make key" }).click();
    assert.match(await notice(), /whole number/);
    await page.getByLabel("Monthly tokens").fill("100000");
    await page.getByPlaceholder("full path of the new key file").fill("C:\\Users\\op\\carol.key");
    await page.getByRole("button", { name: "Make key" }).click();
    await page.getByRole("cell", { name: "carol" }).waitFor();
    assert.equal(await page.getByRole("button", { name: "Delete" }).count(), 2, "no Delete on the admin key");
    await page.getByRole("button", { name: "Delete" }).last().click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
    await page.getByText("The key for carol is deleted.").waitFor();
  });
  await check(`${scheme}: API keys: Edit limits asks before public, then saves cap and trust (R2)`, async () => {
    await page.getByRole("row", { name: /alice/ }).getByRole("button", { name: "Edit limits" }).click();
    await page.getByRole("button", { name: "Save limits" }).waitFor();
    const form = page.locator("tr.bg-well");
    await form.getByLabel("Monthly tokens").fill("2000");
    await form.getByLabel("Nodes allowed").selectOption("public");
    await page.getByRole("button", { name: "Save limits" }).click();
    await page.getByRole("heading", { name: "Let alice's prompts go to public nodes?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).last().click();
    assert.ok(!(await calls()).some((c) => c.cmd === "update_key"), "Cancel changes nothing");
    await page.getByRole("button", { name: "Save limits" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Allow public" }).click();
    await page.getByText("The limits of alice's key are changed.").waitFor();
    const u = (await calls()).find((c) => c.cmd === "update_key").args;
    assert.deepEqual({ id: u.id, cap: u.cap, trust: u.trust }, { id: "k-team-01", cap: 2000, trust: "public" });
    assert.equal(await page.getByRole("button", { name: "Edit limits" }).count(), 1, "no Edit on the admin key");
  });
  if (scheme === "dark") await page.screenshot({ path: join(shots, "keys-dark.png"), fullPage: true });
  await check(`${scheme}: Gateway overview, live jobs and audit log render; hostile text stays text (R2)`, async () => {
    await page.getByRole("button", { name: "Gateway overview" }).click();
    await page.getByText("1 of 2").waitFor();
    await page.screenshot({ path: join(shots, `overview-${scheme}.png`), fullPage: true });
    // The chart's screen-reader table sits in an sr-only wrapper and must take no space (a bare <table> ignores the
    // 1 px height). Measured directly since 2026-11-17: the page itself may now scroll (node actions, top models).
    assert.equal(await page.evaluate(() => { const els = [...document.querySelectorAll("main .sr-only")]; return els.length > 0 && els.every((e) => e.getBoundingClientRect().height <= 1); }), true, "the hidden table adds no height");
    await page.getByText("<b>bold</b>").waitFor();
    assert.equal(await page.locator("main b").count(), 0);
    assert.equal(await page.locator("svg[aria-label='Tokens per hour, last 24 hours'] rect.fill-accent").count() > 10, true);
    await page.getByRole("button", { name: "Live jobs" }).click();
    await page.getByText("job-01").waitFor();
    await page.getByText("42%, 12 s left").waitFor();
    await page.getByRole("button", { name: "Audit log" }).click();
    await page.getByText("GET /v1/admin/keys<img src=x>").waitFor();
    // SECURITY: no injected <img> element (CWE-79); the header logo is the only image the app draws.
    assert.equal(await page.locator(`img:not([src="/logo.png"])`).count(), 0);
    await page.getByRole("radio", { name: "Refused" }).click();
    assert.equal(await page.getByText("/v1/admin/nodes/approve").count(), 0, "filter hides changes");
  });
  if (scheme === "dark") await page.screenshot({ path: join(shots, "audit-dark.png"), fullPage: true });
  await check(`${scheme}: Usage: month tiles, cached not measured, year heatmap, top models, tokens saved; hostile key stays text (B4)`, async () => {
    await page.getByRole("button", { name: "Usage", exact: true }).click();
    await page.getByText("Counted in tokens, not money").waitFor();
    await page.getByText("812k").waitFor(); // input tokens this month
    await page.getByText("not measured").waitFor(); // cached tokens: never a made-up zero
    await page.getByText("20% of all tokens").waitFor(); // output share
    const heat = page.locator("svg[aria-label^='Tokens per day, last 365 days'] rect");
    assert.equal(await heat.count(), 365, "one square per day");
    assert.equal(await page.locator("svg[aria-label^='Tokens per day'] rect.fill-well").count() > 40, true, "empty days drawn as the empty level");
    await page.getByText("25% of 204k prompt tokens").waitFor(); // NEXUS share
    await page.getByText("160k bytes kept out of agent runs").waitFor();
    await page.getByText("<img src=x onerror=alert(7)>").waitFor();
    await page.getByText("<i>m</i>").waitFor();
    // SECURITY: no injected element from key ids or model names (CWE-79).
    assert.equal(await page.locator(`main img, main i`).count(), 0);
    assert.equal(await page.evaluate(() => { const els = [...document.querySelectorAll("main .sr-only")]; return els.length > 0 && els.every((e) => e.getBoundingClientRect().height <= 1); }), true, "the hidden month table adds no height");
    await page.screenshot({ path: join(shots, `usage-${scheme}.png`), fullPage: true });
    assert.ok((await calls()).some((c) => c.cmd === "gateway_usage" && typeof c.args.dir === "string"), "read through the Rust command");
  });
  await check(`${scheme}: Payment receipts: amounts are shown as recorded, not paid; find narrows the list; hostile id stays text`, async () => {
    await page.getByRole("button", { name: "Payment receipts" }).click();
    await page.getByText("recorded, not paid").waitFor();
    await page.getByText("1 left out: a signature or field did not hold").waitFor();
    await page.getByText("<img src=x onerror=alert(8)>").waitFor();
    assert.equal(await page.locator("main img").count(), 0); // SECURITY: no injected element (CWE-79)
    await page.getByLabel("Find by receipt id, key, chain or transaction").fill("base");
    await page.getByText("1 of 3 held shown").waitFor();
    await page.screenshot({ path: join(shots, `payments-${scheme}.png`), fullPage: true });
  });
  await check(`${scheme}: Coding agents: key is write-only, bad context refused, Save writes one agent, Remove asks first; hostile file name stays text (B4)`, async () => {
    await page.getByRole("button", { name: "Coding agents" }).click();
    await page.getByText("No key yet").waitFor();
    const claude = page.locator('tr[data-agent="claude-code"]');
    const codex = page.locator('tr[data-agent="codex"]');
    assert.equal(await claude.getByRole("button", { name: "Save" }).isDisabled(), true, "no Save before a key");
    // SECURITY: the key goes to Rust once and the field is cleared; nothing on the page shows it (CWE-522).
    await page.getByLabel("Gateway key for the agents").fill("p2p-smoke-secret-0123");
    await page.getByRole("button", { name: "Save key" }).click();
    await page.getByText("Key saved").waitFor();
    assert.equal(await page.getByLabel("Gateway key for the agents").inputValue(), "", "key field cleared");
    assert.equal((await calls()).find((c) => c.cmd === "agents_save_key").args.key, "p2p-smoke-secret-0123");
    assert.equal(await page.locator("main").getByText("p2p-smoke-secret-0123").count(), 0, "the key is never shown");
    // The address starts at this setup's own gateway; Codex shows what its file holds.
    assert.equal(await page.getByLabel("Gateway address").inputValue(), "https://127.0.0.1:8090");
    assert.equal(await page.getByLabel("Model for Codex CLI").inputValue(), "qwen2.5:7b");
    assert.equal(await codex.getByText("Not found on PATH").count(), 1);
    assert.equal(await page.locator("main img").count(), 0, "hostile file name stays text");
    // A context window outside 8192..2000000 is refused before Rust is asked.
    await page.getByLabel("Context window (tokens)").fill("12");
    await claude.getByLabel("Model for Claude Code").fill("qwen2.5:7b");
    await claude.getByRole("button", { name: "Save" }).click();
    await page.getByText("from 8192 to 2000000").waitFor();
    assert.ok(!(await calls()).some((c) => c.cmd === "agents_apply"), "nothing written");
    await page.getByLabel("Context window (tokens)").fill("131072");
    await claude.getByLabel("Effort for Claude Code").selectOption("medium");
    await claude.getByRole("button", { name: "Save" }).click();
    await claude.getByText("p2p-claude.cmd").first().waitFor();
    const a = (await calls()).find((c) => c.cmd === "agents_apply").args;
    assert.deepEqual({ agent: a.agent, url: a.url, model: a.model, effort: a.effort, context: a.context },
      { agent: "claude-code", url: "https://127.0.0.1:8090", model: "qwen2.5:7b", effort: "medium", context: 131072 });
    if (scheme === "light") await page.screenshot({ path: join(shots, "coding-agents-light.png"), fullPage: true });
    // Remove asks first; Cancel changes nothing; the dialog lists the hostile file name as text.
    await codex.getByRole("button", { name: "Remove" }).click();
    await page.getByRole("heading", { name: "Remove the app's files for Codex CLI?" }).waitFor();
    assert.equal(await page.getByRole("dialog").locator("img").count(), 0);
    await page.getByRole("button", { name: "Cancel" }).last().click();
    assert.ok(!(await calls()).some((c) => c.cmd === "agents_remove"), "Cancel changes nothing");
    await codex.getByRole("button", { name: "Remove" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click();
    await page.getByText("The app's files for Codex CLI are removed.").waitFor();
    assert.equal((await calls()).find((c) => c.cmd === "agents_remove").args.agent, "codex");
    // Forget key asks first too.
    await page.getByRole("button", { name: "Forget key" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Forget key" }).click();
    await page.getByText("No key yet").waitFor();
  });
  await check(`${scheme}: Rebalance and node Drain ask first, then call the gateway (R2b)`, async () => {
    await page.getByRole("button", { name: "Gateway overview" }).click();
    await page.getByText("1 of 2").waitFor();
    await page.getByRole("button", { name: "Rebalance" }).click();
    await page.getByRole("heading", { name: "Rebalance the nodes?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).last().click();
    assert.ok(!(await calls()).some((c) => c.cmd === "gateway_rebalance"), "Cancel changes nothing");
    await page.getByRole("button", { name: "Rebalance" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Rebalance" }).click();
    await page.getByText("Rebalanced: blue-falcon from small to large.").waitFor();
    await page.getByText("Top models, 24 h").waitFor();
    await page.getByText("<i>m</i>").waitFor(); // hostile model name stays text
    assert.equal(await page.locator("main i").count(), 0);
    // A draining node offers Quarantine and Ready, not Drain again; a ready node offers Drain and Quarantine.
    assert.equal(await page.getByRole("button", { name: "Ready blue-falcon" }).count(), 0);
    assert.equal(await page.getByRole("button", { name: "Drain <b>bold</b>" }).count(), 0);
    await page.getByRole("button", { name: "Drain blue-falcon" }).click();
    await page.getByRole("heading", { name: "Drain blue-falcon?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).last().click();
    assert.ok(!(await calls()).some((c) => c.cmd === "set_node_state"), "Cancel changes nothing");
    await page.getByRole("button", { name: "Drain blue-falcon" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Drain" }).click();
    await page.getByText("blue-falcon: draining.").waitFor();
    const c = (await calls()).find((x) => x.cmd === "set_node_state").args;
    assert.deepEqual({ node: c.node, state: c.state }, { node: "blue-falcon", state: "draining" });
  });
  await check(`${scheme}: Toolkit calls and Model catalog render; hostile tool name stays text (R2)`, async () => {
    await page.getByRole("button", { name: "Toolkit calls" }).click();
    await page.getByRole("cell", { name: "fs_write" }).waitFor();
    await page.getByText("1 yes, 1 no, 0 expired").waitFor();
    assert.ok((await page.getByText("run_<i>cmd</i>").count()) >= 1);
    assert.equal(await page.locator("main i").count(), 0);
    if (scheme === "light") await page.screenshot({ path: join(shots, "tools-light.png"), fullPage: true });
    await page.getByRole("button", { name: "Model catalog" }).click();
    await page.getByText("Automatic pulls are off").waitFor();
    await page.getByText("onto node p-9f21c0").waitFor();
  });
  await check(`${scheme}: Why this node?, Agent runs, Missions, Federation, Experimental and Gateway settings render; hostile text stays text (R2)`, async () => {
    await page.getByRole("button", { name: "Why this node?" }).click();
    await page.getByLabel("Model").fill("qwen2.5:7b");
    await page.getByRole("button", { name: "Explain" }).click();
    await page.getByText("gpu-<u>a</u>").waitFor();
    await page.getByText("not enough memory for the model").waitFor();
    assert.equal(await page.locator("main u").count(), 0);
    const ex = (await calls()).filter((x) => x.cmd === "gateway_explain").at(-1);
    assert.deepEqual(ex.args, { dir: "D:\\P2P-AI\\deploy\\volunteer", model: "qwen2.5:7b", trust: "" });
    if (scheme === "light") await page.screenshot({ path: join(shots, "explain-light.png"), fullPage: true });
    await page.getByRole("button", { name: "Agent runs" }).click();
    await page.getByText("run_<b>x</b>").waitFor();
    await page.getByText("approve write_file?").waitFor();
    assert.equal(await page.locator("main b").count(), 0);
    await page.getByRole("button", { name: "Missions" }).click();
    await page.getByText("Fix the <s>failing</s> tests").waitFor();
    await page.getByText("waiting for approval").waitFor();
    assert.equal(await page.locator("main s").count(), 0);
    if (scheme === "dark") await page.screenshot({ path: join(shots, "missions-dark.png"), fullPage: true });
    await page.getByRole("button", { name: "Federation" }).click();
    await page.getByText("lab <em>west</em>", { exact: true }).first().waitFor();
    await page.getByText("1 waiting, 0 revoked").waitFor();
    assert.equal(await page.locator("main em").count(), 0);
    await page.getByRole("button", { name: "Experimental" }).click();
    await page.getByText("8 of 10 (80%)").waitFor();
    await page.getByText("paused", { exact: true }).waitFor();
    await page.getByRole("button", { name: "Gateway settings" }).click();
    await page.getByText("3 shown").waitFor();
    await page.getByLabel("Search").fill("tier");
    await page.getByText("1 shown").waitFor();
    await page.getByLabel("Settings to check").fill("IP_RATE_RPS=-1");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await page.getByText("GATEWAY_IP_RATE_RPS must be at least 0").waitFor();
    await page.getByLabel("Settings to check").fill("# a comment\nIP_RATE_RPS=30");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await page.getByText("These settings pass the gateway's rules").waitFor();
    const ck = (await calls()).filter((x) => x.cmd === "check_settings").at(-1);
    assert.deepEqual(ck.args.pairs, [["IP_RATE_RPS", "30"]], "comments skipped, NAME=value split");
    // Saved settings: the list, hostile text as text, a refused save, a good save, then a removal.
    await page.getByRole("cell", { name: "<b>fast</b>", exact: true }).waitFor();
    assert.equal(await page.locator("main b").count(), 0, "a saved value is text, not markup");
    await page.getByText("2 settings compose.yml sets itself").waitFor();
    await page.getByLabel("Settings to check").fill("IP_RATE_RPS=-1");
    await page.getByRole("button", { name: "Save to this setup" }).click();
    await page.getByText("GATEWAY_IP_RATE_RPS must be at least 0").waitFor();
    assert.equal(await page.getByRole("cell", { name: "GATEWAY_IP_RATE_RPS" }).count(), 0, "a refused save keeps the list");
    await page.getByLabel("Settings to check").fill("IP_RATE_RPS=30");
    await page.getByRole("button", { name: "Save to this setup" }).click();
    await page.getByText("Saved to this setup. Press Start on Home to apply it.").waitFor();
    await page.getByRole("cell", { name: "GATEWAY_IP_RATE_RPS", exact: true }).waitFor();
    await page.getByRole("button", { name: "Remove GATEWAY_ROUTING_MODE" }).click();
    await page.getByRole("cell", { name: "<b>fast</b>", exact: true }).waitFor({ state: "detached" });
    const sv = (await calls()).filter((x) => x.cmd === "save_gateway_settings").at(-1);
    assert.deepEqual(sv.args.pairs, [["GATEWAY_ROUTING_MODE", ""]], "Remove saves an empty value");
    if (scheme === "light") await page.screenshot({ path: join(shots, "gwsettings-light.png"), fullPage: true });
  });
  await check(`${scheme}: Federation changes ask first: approve, move, cluster, token file, leave (admin port step 3)`, async () => {
    await page.getByRole("button", { name: "Federation" }).click();
    await page.getByText("Europe <b>x</b>").waitFor(); // a cluster label stays text (CWE-79)
    assert.equal(await page.locator("main b").count(), 0);
    const fed = async () => (await calls()).filter((c) => c.cmd === "federation_change");
    const before = (await fed()).length;
    // A waiting member the hub already reports as "public" still gets Approve at level public (PC window check bug).
    await page.getByRole("button", { name: "Approve new-gw" }).click();
    await page.getByRole("heading", { name: "Approve new-gw?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    assert.equal((await fed()).length, before, "Cancel changes nothing");
    await page.getByLabel("Level for approvals").selectOption("trusted");
    await page.getByRole("button", { name: "Approve new-gw" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Approve" }).click();
    await page.getByText("new-gw is trusted.").waitFor();
    let c = (await fed()).at(-1).args;
    assert.deepEqual([c.action, c.id, c.value], ["approve", "m-9f8e7d6c5b4a", "trusted"]);
    await page.getByLabel("Cluster of new-gw").selectOption("us");
    await page.getByRole("dialog").getByRole("button", { name: "Move" }).click();
    await page.getByText("new-gw moved.").waitFor();
    c = (await fed()).at(-1).args;
    assert.deepEqual([c.action, c.id, c.value], ["move", "m-9f8e7d6c5b4a", "us"]);
    // The eu cluster has a member, so it cannot be deleted; us now has one too.
    assert.ok(await page.getByRole("button", { name: "Delete cluster eu" }).isDisabled());
    await page.getByLabel("Name").fill("asia");
    await page.getByRole("button", { name: "Make cluster" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Make cluster" }).click();
    await page.getByText("Cluster asia made.").waitFor();
    c = (await fed()).at(-1).args;
    assert.deepEqual([c.action, c.id], ["create_cluster", "asia"]);
    await page.getByRole("button", { name: "Revoke lab <em>west</em>" }).click();
    await page.getByRole("heading", { name: "Revoke lab <em>west</em>?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByPlaceholder("lab gateway").fill("east");
    await page.getByPlaceholder("full path of the new token file").fill("C:\\Users\\op\\east.p2pfedtoken");
    await page.getByRole("button", { name: "Write token file" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Make token" }).click();
    assert.match(await notice(), /Join token t00000000000b written to/);
    await page.getByRole("cell", { name: "t00000000000b", exact: true }).waitFor();
    // The hub view's token count is read again too (PC window check bug).
    await page.locator("span", { hasText: /^Join tokens$/ }).locator("..").getByText("2", { exact: true }).waitFor();
    const tk = (await calls()).find((x) => x.cmd === "create_federation_token").args;
    assert.deepEqual([tk.label, tk.path], ["east", "C:\\Users\\op\\east.p2pfedtoken"]);
    await page.getByRole("button", { name: "Leave hub" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Leave hub" }).click();
    await page.getByText("Left the hub.").waitFor();
    assert.equal((await fed()).at(-1).args.action, "leave");
    await page.getByRole("button", { name: "Leave hub" }).waitFor({ state: "detached" });
  });
  if (scheme === "light") await page.screenshot({ path: join(shots, "federation-light.png"), fullPage: true });
  await check(`${scheme}: Missions and Experimental controls ask first: pause, resume, stop, dossier, both switches (admin port step 4)`, async () => {
    await page.getByRole("button", { name: "Missions" }).click();
    const sent = async (cmd) => (await calls()).filter((c) => c.cmd === cmd);
    const before = (await sent("mission_action")).length;
    // Only what the state allows: a running mission has Pause and Stop, a finished one only its dossier.
    assert.equal(await page.getByRole("button", { name: "Resume msn_0123456789abcdef" }).count(), 0);
    assert.equal(await page.getByRole("button", { name: "Stop msn_00000000000000aa" }).count(), 0);
    await page.getByRole("button", { name: "Stop msn_0123456789abcdef" }).click();
    await page.getByRole("heading", { name: "Stop mission msn_0123456789abcdef?" }).waitFor();
    await page.getByRole("button", { name: "Cancel" }).click();
    assert.equal((await sent("mission_action")).length, before, "Cancel changes nothing");
    await page.getByRole("button", { name: "Pause msn_0123456789abcdef" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Pause" }).click();
    await page.getByText("Mission msn_0123456789abcdef: paused.").waitFor();
    let c = (await sent("mission_action")).at(-1).args;
    assert.deepEqual([c.id, c.action], ["msn_0123456789abcdef", "pause"]);
    await page.getByRole("button", { name: "Resume msn_0123456789abcdef" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Resume" }).click();
    await page.getByText("Mission msn_0123456789abcdef: resumed.").waitFor();
    assert.equal((await sent("mission_action")).at(-1).args.action, "resume");
    // The dossier: read-only, check output stays text (CWE-79).
    await page.getByRole("button", { name: "Dossier of msn_00000000000000aa" }).click();
    await page.getByRole("heading", { name: "Completion dossier of msn_00000000000000aa" }).waitFor();
    await page.getByText("not checked on win11", { exact: false }).waitFor();
    await page.getByText("<script>alert(1)</script>", { exact: false }).waitFor();
    assert.equal(await page.locator("main pre script").count(), 0);
    if (scheme === "dark") await page.screenshot({ path: join(shots, "missions-controls-dark.png"), fullPage: true });
    // The missions kill switch and idle evaluations (auto-train), admin-only on the gateway.
    await page.getByRole("button", { name: "Experimental" }).click();
    await page.getByRole("button", { name: "Switch every mission off" }).click();
    await page.getByRole("heading", { name: "Switch every mission off?" }).waitFor();
    await page.getByRole("dialog").getByRole("button", { name: "Switch off" }).click();
    await page.getByText("Missions are switched off; 1 stopped.").waitFor();
    c = (await sent("experimental_switch")).at(-1).args;
    assert.deepEqual([c.what, c.on], ["missions", false]);
    await page.getByRole("button", { name: "Switch missions on" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Switch on" }).click();
    await page.getByText("Missions are switched on.").waitFor();
    await page.getByRole("button", { name: "Resume idle evaluations" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Resume" }).click();
    await page.getByText("Idle evaluations resumed.").waitFor();
    c = (await sent("experimental_switch")).at(-1).args;
    assert.deepEqual([c.what, c.on], ["self_training", true]);
    await page.getByRole("button", { name: "Pause idle evaluations" }).waitFor();
    if (scheme === "light") await page.screenshot({ path: join(shots, "experimental-controls-light.png"), fullPage: true });
  });

  await check(`${scheme}: Gateway: Activity points to Live jobs and the Audit log and asks no node`, async () => {
    const before = (await calls()).filter((c) => c.cmd === "node_activity").length;
    await page.getByRole("button", { name: "Activity" }).click();
    await page.getByRole("heading", { name: "This computer runs a gateway only" }).waitFor();
    assert.equal((await calls()).filter((c) => c.cmd === "node_activity").length, before, "no node is asked");
    await page.getByRole("button", { name: "Open the Audit log" }).click();
    await page.getByRole("heading", { name: "Audit log" }).first().waitFor();
  });
  await check(`${scheme}: Gateway: Security points to the Audit log and asks no node`, async () => {
    const before = (await calls()).filter((c) => c.cmd === "node_activity").length;
    await page.getByRole("button", { name: "Security" }).click();
    await page.getByRole("heading", { name: "Refused admin requests" }).waitFor();
    assert.equal(await page.getByRole("heading", { name: "Commands your node refused" }).count(), 0);
    assert.equal((await calls()).filter((c) => c.cmd === "node_activity").length, before, "no node is asked");
  });
  await check(`${scheme}: Gateway: Network map shows hub, this gateway, member gateways and nodes; hostile names stay text (R6)`, async () => {
    await page.getByRole("button", { name: "Network", exact: true }).click();
    const map = page.getByRole("group", { name: "Network map" });
    await map.getByText("This gateway").waitFor();
    await map.getByText("Hub hub-9").waitFor();
    await map.getByText("Nodes: 1 of 2 online").waitFor();
    await map.getByText("<b>bold</b>").waitFor();
    await map.getByText("lab <em>west</em>").waitFor();
    assert.equal(await page.locator("main b, main em").count(), 0, "names are text, never markup (CWE-79)");
    assert.equal(await page.getByRole("heading", { name: "The gateway your node works for" }).count(), 0, "a gateway-only computer has no node link");
    if (scheme === "dark") await page.screenshot({ path: join(shots, "network-map-dark.png"), fullPage: true });
    await page.getByRole("button", { name: "Open Federation" }).click();
    await page.getByRole("heading", { name: /hub/i }).first().waitFor();
  });
  await check(`${scheme}: Gateway: Files and history asks no node and points to Toolkit calls`, async () => {
    const before = (await calls()).filter((c) => c.cmd === "file_history").length;
    await page.getByRole("button", { name: "Files and history" }).click();
    await page.getByRole("heading", { name: "This computer runs a gateway only" }).waitFor();
    assert.equal((await calls()).filter((c) => c.cmd === "file_history").length, before, "no node is asked");
  });
  await check(`${scheme}: Containers and logs: table, log filter, script text stays text (R2)`, async () => {
    await page.getByRole("button", { name: "Containers and logs" }).click();
    await page.getByRole("cell", { name: "node-go", exact: true }).waitFor();
    await page.getByText("listening on :8080").waitFor();
    await page.getByLabel("Filter").fill("429");
    await page.getByText("1 line(s) match").waitFor();
    await page.getByLabel("Filter").fill("");
    await page.getByText("<script>alert(1)</script> ok").waitFor();
    await page.getByRole("row", { name: /node-go/ }).getByRole("button", { name: "Logs" }).click();
    await page.getByText("node-go listening on :8080").waitFor();
    const lc = (await calls()).filter((x) => x.cmd === "container_logs").at(-1);
    assert.deepEqual(lc.args, { dir: "D:\\P2P-AI\\deploy\\volunteer", service: "node-go", lines: 200 });
    // Follow: the stream's lines appear live, hostile text stays text, turning it off stops the stream.
    await page.getByRole("checkbox", { name: "Follow" }).check();
    await page.getByText("live line three").waitFor();
    await page.getByText("Following live.", { exact: false }).waitFor();
    assert.equal(await page.locator("main i").count(), 0, "a streamed line is text, not markup");
    const fl = (await calls()).filter((x) => x.cmd === "follow_logs").at(-1);
    assert.deepEqual(fl.args, { dir: "D:\\P2P-AI\\deploy\\volunteer", service: "node-go", onLine: "channel" });
    const before = (await calls()).filter((x) => x.cmd === "stop_logs").length;
    await page.getByRole("checkbox", { name: "Follow" }).uncheck();
    await page.waitForFunction((n) => window.__calls.filter((x) => x.cmd === "stop_logs").length > n, before);
  });
  if (scheme === "light") await page.screenshot({ path: join(shots, "containers-light.png"), fullPage: true });
  await check(`${scheme}: Connectivity: agent state, NAT check opt-in public STUN, address hidden until Show (phase 5)`, async () => {
    await page.getByRole("button", { name: "Connectivity" }).click();
    await page.getByText("connected to the relay").waitFor();
    await page.getByText("2 worked, 1 did not").waitFor();
    await page.getByText("3 direct, 1 through the relay").waitFor();
    // Phase 5b per-link stats: one row per gateway, id shortened (whole on hover), round trip, bytes, connections.
    await page.getByTitle("0123456789abcdef0123456789abcdef01234567").waitFor();
    await page.getByText("12 ms", { exact: true }).waitFor();
    await page.getByText("110 B / 3.9 KiB").waitFor();
    await page.getByText("0 direct, 1 relayed, 1 failed").waitFor();
    // SECURITY: an upgrade detail is text, not markup (CWE-79).
    await page.getByText("<img src=x onerror=alert(5)>").waitFor();
    await page.getByRole("button", { name: "Check now" }).click();
    await page.getByText("Cone NAT: punching works").waitFor();
    let nc = (await calls()).filter((x) => x.cmd === "nat_check").at(-1);
    // SECURITY: the public STUN servers are asked only when ticked (decision Q2).
    assert.deepEqual(nc.args, { dir: "D:\\P2P-AI\\deploy\\volunteer", public: false });
    assert.equal(await page.getByText("203.0.113.7:41000").count(), 0, "the public address stays hidden until Show");
    await page.getByRole("button", { name: "Show" }).click();
    await page.getByText("203.0.113.7:41000").waitFor();
    assert.equal(await page.locator("main img").count(), 0, "a server name is text, not markup");
    await page.getByRole("checkbox", { name: "Also ask public STUN servers" }).check();
    await page.getByRole("button", { name: "Check now" }).click();
    await page.waitForFunction(() => window.__calls.filter((x) => x.cmd === "nat_check").length >= 2);
    nc = (await calls()).filter((x) => x.cmd === "nat_check").at(-1);
    assert.equal(nc.args.public, true);
    // ADR-032 phase 1: the setup's own STUN servers are listed; P2P-AI-Stuns says honestly that none are published.
    await page.getByRole("heading", { name: "STUN servers for this setup" }).waitFor();
    await page.getByText("stun.cloudflare.com:3478", { exact: true }).waitFor();
    // ADR-032 phase 5: the master's verified P2P-AI-Stuns servers, project-run ones marked; hostile text stays text.
    await page.getByText("stun1.example.org:3478", { exact: true }).waitFor();
    await page.getByText("Signed by the master (registry.example.org)", { exact: false }).waitFor();
    await page.getByText("<img src=x>:1", { exact: true }).waitFor();
    assert.equal(await page.locator("main img").count(), 0, "a listed host is text, not markup");
    // 2026-12-07: the relay this setup offers: the pinned URL for gateways and the operator counts.
    await page.getByRole("heading", { name: "Relay you offer" }).waitFor();
    await page.getByText("https://relay.example.org:9443/pin/" + "ab".repeat(32), { exact: true }).waitFor();
    await page.getByText("2 registered (3 registrations, 1 refused)").waitFor();
    await page.getByText("7 carried, 1 refused, 2 failed").waitFor();
    await page.getByText("2.0 KiB to gateways / 1.0 MiB back").waitFor();
    // SECURITY: a problem detail is text, not markup (CWE-79).
    await page.getByText("dial: <b>failed:timeout</b>", { exact: false }).waitFor();
    // ADR-026 5b: quota hits and the per-gateway table from the relay log.
    await page.getByText("1 request refused at a rate or size limit").waitFor();
    await page.getByText("fedcba987654...", { exact: true }).waitFor();
    // ADR-026 5b: the gateway's own counters, read on a click only.
    await page.getByRole("heading", { name: "Services this gateway runs for others" }).waitFor();
    await page.getByRole("button", { name: "Read statistics" }).click();
    await page.getByText("3 of at most 1024").waitFor();
    await page.getByText("1234567890ab...", { exact: true }).waitFor();
    await page.getByText("4.0 KiB / 8.0 KiB").waitFor();
    // PRC-B-38: the reach mode row and the settings it turned off.
    await page.getByText("Public address only", { exact: false }).waitFor();
    await page.getByText("GATEWAY_REACH_SERVE, GATEWAY_DISCOVERY_REACH_RELAYS", { exact: true }).waitFor();
    // PRC-B-38: a direct path to a LAN address shows as LAN, not as an internet punch.
    await page.getByText("LAN (direct, QUIC)", { exact: true }).first().waitFor();
  });
  if (scheme === "light") await page.screenshot({ path: join(shots, "connectivity-light.png"), fullPage: true });
  await check(`${scheme}: Account: sign in, profile as text, own password, sessions, gateway value and check, sign out (ADR-030 A3)`, async () => {
    await page.getByRole("radio", { name: "Both" }).click();
    await page.getByRole("button", { name: "Account", exact: true }).click();
    const box = page.getByRole("textbox", { name: /Account service/ });
    await box.waitFor();
    assert.equal(await box.inputValue(), "https://accounts.example.org", "prefilled from the setup");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByRole("heading", { name: "Your account" }).waitFor();
    await page.getByText("<b>Ada</b>", { exact: true }).waitFor(); // SECURITY: markup stays text (CWE-79)
    assert.equal(await page.locator("main b").count(), 0);
    await page.getByRole("heading", { name: "Pick your own password" }).waitFor();
    if (scheme === "light") await page.screenshot({ path: join(shots, "account-light.png"), fullPage: true });
    await page.getByLabel("One-time password").fill("one-time-1");
    await page.getByLabel("New password", { exact: true }).fill("a long new passphrase");
    await page.getByLabel("New password again").fill("a long new passphrase");
    await page.getByRole("button", { name: "Change password" }).click();
    await page.getByRole("heading", { name: "Password", exact: true }).waitFor();
    assert.equal(await page.getByLabel("Current password").inputValue(), "", "password fields cleared");
    await page.getByRole("button", { name: "Show", exact: true }).click();
    await page.getByText("P2P-AI IDE", { exact: true }).waitFor();
    await page.getByRole("row", { name: /P2P-AI IDE/ }).getByRole("button", { name: "End" }).click();
    await page.getByRole("button", { name: "End session" }).click();
    await page.getByText("That session is ended.").waitFor();
    assert.equal(await page.getByText("P2P-AI IDE", { exact: true }).count(), 0);
    await page.getByRole("button", { name: "Use for my gateway" }).click();
    await page.getByText(/Setup's "Account sign-in" option now names accounts\.example\.org/).waitFor();
    await page.getByRole("button", { name: "Check my gateway" }).click();
    await page.getByText("Your gateway accepts this account.", { exact: false }).waitFor();
    // Contributor screen: opt-in buttons, results as text, unbind asks first and shows the gateway's refusal.
    await page.getByRole("heading", { name: "Contribute this computer" }).waitFor();
    await page.getByRole("button", { name: "Show my nodes and score" }).click();
    await page.getByText("0.42", { exact: false }).waitFor();
    await page.getByText("<i>pc</i>", { exact: false }).waitFor(); // SECURITY: markup stays text (CWE-79)
    assert.equal(await page.locator("main i").count(), 0);
    await page.getByRole("button", { name: "Unbind this node" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Unbind" }).click();
    await page.getByText("a quarantined node cannot be unbound by its owner", { exact: false }).first().waitFor();
    await page.getByRole("button", { name: "Sign out" }).first().click();
    await page.getByRole("dialog").getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in with a P2P-AI account" }).waitFor();
    const sent = (await calls()).filter((c) => c.cmd.startsWith("account_"));
    assert.ok(sent.some((c) => c.cmd === "account_change_password" && c.args.new === "a long new passphrase"));
    assert.ok(!JSON.stringify(sent).includes("refresh"), "no token crosses the IPC");
    assert.ok(sent.some((c) => c.cmd === "account_contributor_begin" && c.args.action === "status" && c.args.home === "https://accounts.example.org"));
  });
  await check(`${scheme}: Home and Settings render (no planned pages are left)`, async () => {
    await page.getByRole("button", { name: "Home" }).click();
    await page.getByRole("heading", { name: "Running now" }).waitFor();
    await page.getByText("1 of 2 container(s) running").waitFor(); // its own list, not the Setup log (R2 fix)
    await page.getByRole("button", { name: "Settings", exact: true }).click();
    await page.getByRole("radio", { name: "Follow the system" }).waitFor();
  });
  if (scheme === "light") await page.screenshot({ path: join(shots, "home-light.png"), fullPage: true });
  await check(`${scheme}: pickers offer known answers, still take typing, and work by keyboard (UIX-30)`, async () => {
    const nav = page.getByRole("navigation", { name: "Pages" });
    const list = page.getByRole("listbox", { name: "Choices" });
    await page.getByRole("radio", { name: "Gateway" }).click();
    await nav.getByRole("button", { name: "Nodes and join files" }).click();
    const model = page.getByRole("combobox", { name: "Model", exact: true });
    await model.focus();
    await page.keyboard.press("ArrowDown");
    await list.getByRole("option", { name: /qwen2.5:7b/ }).waitFor();
    if (scheme === "light") await page.screenshot({ path: join(shots, "picker-light.png") });
    assert.equal(await page.locator("main b, main i").count(), 0, "a name in the list is text, not markup (CWE-79)");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    assert.notEqual(await model.inputValue(), "");
    assert.equal(await list.count(), 0, "a pick closes the list");
    await model.fill("my-own/model:1b");
    assert.equal(await model.inputValue(), "my-own/model:1b", "typing is never replaced");
    const hours = page.getByRole("combobox", { name: "Valid for (hours)" });
    await hours.fill("719");
    const box = hours.locator("..");
    await box.getByRole("button", { name: "More" }).click();
    await box.getByRole("button", { name: "More" }).click();
    assert.equal(await hours.inputValue(), "720", "a step stops at the limit");
    await box.getByRole("button", { name: "Show choices" }).click();
    await list.getByRole("option", { name: "1 week" }).click();
    assert.equal(await hours.inputValue(), "168");
    await page.getByRole("button", { name: "Browse" }).click();
    assert.equal(await page.getByLabel("Save as").inputValue(), "C:\\Users\\me\\Documents\\volunteer.p2pjoin");
    await nav.getByRole("button", { name: "API keys for people" }).click();
    await page.getByLabel("Name").fill("../Dana W.");
    await page.getByRole("button", { name: "Browse" }).click();
    const save = (await calls()).filter((c) => c.cmd === "pick_save_file").at(-1);
    // SECURITY: the person's name can never put a folder into the suggested file name (CWE-22).
    assert.deepEqual(save.args, { kind: "key", title: "Save the new key as", name: "Dana-W.key" });
  });
  await check(`${scheme}: a gateway setting is picked, not typed; a preset fills the draft; nothing is saved yet (UIX-30)`, async () => {
    await page.getByRole("navigation", { name: "Pages" }).getByRole("button", { name: "Gateway settings" }).click();
    const saves = async () => (await calls()).filter((c) => c.cmd === "save_gateway_settings").length;
    const before = await saves();
    const list = page.getByRole("listbox", { name: "Choices" });
    await page.getByRole("combobox", { name: "Change" }).click();
    await page.keyboard.press("ArrowDown");
    assert.equal(await list.getByRole("option", { name: /ADMIN_KEY/ }).count(), 0, "secrets are not offered");
    await list.getByRole("option", { name: /ROUTING_MODE/ }).click();
    await page.getByRole("combobox", { name: "To", exact: true }).click();
    await page.keyboard.press("ArrowDown");
    await list.getByRole("option", { name: "fast" }).click();
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await page.getByText("Home lab").click();
    await page.getByRole("button", { name: "Use the Home lab preset" }).click();
    assert.equal(await page.getByLabel("Settings to check").inputValue(), "ROUTING_MODE=fast\nIP_RATE_RPS=20");
    if (scheme === "light") await page.screenshot({ path: join(shots, "gwsettings-picker-light.png") });
    assert.equal(await saves(), before);
  });
  await check(`${scheme}: the simple view is short, Search reaches every page, Home starts from tasks (UIX-30)`, async () => {
    // A first start: no stored level, so the window opens with the everyday pages.
    await page.evaluate(() => { sessionStorage.setItem("keep-level", "1"); localStorage.removeItem("p2p-ai.level"); });
    await page.reload();
    const nav = page.getByRole("navigation", { name: "Pages" });
    await nav.getByRole("button", { name: "Home" }).click();
    assert.equal(await nav.getByRole("button", { name: "Audit log" }).count(), 0);
    if (scheme === "light") await page.screenshot({ path: join(shots, "simple-light.png") });
    else await page.screenshot({ path: join(shots, "simple-dark.png") });
    await page.keyboard.press("Control+k");
    await page.getByRole("combobox", { name: "Search pages and tasks" }).fill("audit");
    if (scheme === "light") await page.screenshot({ path: join(shots, "search-light.png") });
    await page.keyboard.press("Enter");
    await page.getByRole("heading", { level: 1, name: "Audit log" }).waitFor();
    assert.equal(await nav.getByRole("button", { name: "Audit log" }).getAttribute("aria-current"), "page", "the open page stays listed");
    await nav.getByRole("button", { name: "Home" }).click();
    await page.getByRole("main").getByRole("button", { name: /^Give someone access/ }).click();
    await page.getByRole("heading", { level: 1, name: "API keys for people" }).waitFor();
    await nav.getByRole("button", { name: /^\d+ more pages$/ }).click();
    await nav.getByRole("button", { name: "Audit log" }).waitFor();
    assert.equal(await page.evaluate(() => localStorage.getItem("p2p-ai.level")), "all", "the choice is kept");
    // Setup: a file is chosen in the system's window.
    await page.getByRole("radio", { name: "Node" }).click();
    await page.getByRole("button", { name: "Setup", exact: true }).click();
    await page.getByRole("button", { name: "Browse" }).first().click();
    assert.equal(await page.getByLabel("Join file").first().inputValue(), "C:\\Users\\me\\Downloads\\from-gateway.p2pjoin");
  });
  await check(`${scheme}: every page of both roles works with the Tab key alone (UIX-27)`, async () => {
    await page.reload();
    const nav = page.getByRole("navigation", { name: "Pages" });
    const found = new Map();
    let screens = 0;
    for (const role of ["Node", "Gateway"]) {
      await page.getByRole("radio", { name: role }).click();
      const names = await nav.getByRole("button").allTextContents();
      // The sidebar's own "Fewer pages" button changes the list; the pages at the bottom are walked with the rest.
      const pages = [...names.filter((n) => !/(Fewer|more) pages?/.test(n)), "Settings"];
      for (const name of new Set(pages)) {
        const button = page.getByRole("button", { name: name.trim(), exact: true }).first();
        if (!(await button.count())) continue;
        await button.click();
        await page.waitForTimeout(250);
        screens++;
        for (const f of (await walkScreen(page, `${role} > ${name.trim()}`)).findings) found.set(`${f.rule}|${f.what}`, f);
      }
    }
    assert.ok(screens > 20, `only ${screens} pages were walked`);
    assert.deepEqual([...found.values()].map((f) => `${f.where}: ${f.rule}: ${f.what}`), []);
  });
  await check(`${scheme}: no CSP violations, page errors or remote requests`, async () => {
    const csp = await page.evaluate(() => window.__csp ?? []);
    assert.deepEqual(csp, []);
    assert.deepEqual(errors, []);
    assert.deepEqual(remote, []);
  });
  await ctx.close();
}
await browser.close();
server.close();
for (const [r, n] of results) console.log(`${r}  ${n}`);
const failed = results.filter((r) => r[0] !== "pass").length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

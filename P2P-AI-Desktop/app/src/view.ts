/**
 * view.ts -- the React shell's pure logic (no DOM, no React), so it runs under `node --test` like model.ts.
 *
 * Purpose: which pages the sidebar offers for each role, which page is shown after a role change, how the theme
 * preference is read and resolved, and how a setup or Docker result is turned into one line of text.
 * Trust boundary: the stored theme preference comes from the webview's localStorage, which another page cannot write
 * (the app loads no remote content), but it is still read through an allow-list so a damaged value cannot reach the
 * DOM as anything but "light", "dark" or "system" (CWE-20).
 * Security: nothing here builds HTML; the views render every value as React text (CWE-79, ASVS V5.3.3).
 */

/** What this computer does: the sidebar switch, the same values as setup.sh --role. */
export type Role = "node" | "both" | "gateway";
export const ROLES: readonly Role[] = ["node", "both", "gateway"];

/** Every page in the sidebar. `built` is false for pages the plan adds in later phases (R3 onwards). */
export type PageId =
  | "home" | "overview" | "usage" | "payments" | "jobs" | "tools" | "catalog" | "explain" | "agents" | "waits" | "missions" | "federation" | "experimental" | "gwsettings" | "activity" | "files" | "models" | "coding" | "nodes" | "keys" | "audit"
  | "network" | "pages" | "hosting" | "connectivity" | "security" | "containers" | "account" | "setup" | "settings";

export interface PageDef {
  id: PageId;
  label: string;
  /** Shown only where a gateway runs (roles both and gateway). */
  gatewayOnly: boolean;
  /** In the sidebar's bottom group (Setup, Settings). */
  bottom: boolean;
  /** False: a planned page, shown with what it will hold (docs/restructure/desktop-visibility-and-redesign.md). */
  built: boolean;
  /** One sentence under the page title. */
  sub: string;
}

export const PAGES: readonly PageDef[] = [
  { id: "home", label: "Home", gatewayOnly: false, bottom: false, built: true, sub: "This computer, Docker and Ollama, and what is running now." },
  { id: "overview", label: "Gateway overview", gatewayOnly: true, bottom: false, built: true, sub: "Version, nodes online, and the tokens and requests of the last 24 hours." },
  { id: "usage", label: "Usage", gatewayOnly: true, bottom: false, built: true, sub: "Tokens this month over every key, a year of daily use, the top models, and the tokens the network saved." },
  { id: "payments", label: "Payment receipts", gatewayOnly: true, bottom: false, built: true, sub: "The signed usage receipts this gateway holds: who served whom, how much, and what was recorded. Nothing is paid from here." },
  { id: "jobs", label: "Live jobs", gatewayOnly: true, bottom: false, built: true, sub: "The newest jobs: state, stage, model, progress and which key sent them." },
  { id: "tools", label: "Toolkit calls", gatewayOnly: true, bottom: false, built: true, sub: "Every tool the models called through this gateway: calls, errors, refusals, approvals and time, and the newest calls." },
  { id: "catalog", label: "Model catalog", gatewayOnly: true, bottom: false, built: true, sub: "The models this gateway allows, with pinned digests, and the pulls onto nodes in progress." },
  { id: "explain", label: "Why this node?", gatewayOnly: true, bottom: false, built: true, sub: "Ask the scheduler where a request for a model would go now: every candidate's score and every node left out, with the reason." },
  { id: "agents", label: "Agent runs", gatewayOnly: true, bottom: false, built: true, sub: "Every agent run on this gateway, from every key: state, steps, tool calls, tokens and approvals waiting. Never prompts or results." },
  { id: "waits", label: "Agent waits & safety", gatewayOnly: false, bottom: false, built: true, sub: "Bounded parallel WaitDAG timers, M/G/1 physics telemetry, OpenLife guardrails, canary demotion, and residency pinning (preview)." },
  { id: "missions", label: "Missions", gatewayOnly: true, bottom: false, built: true, sub: "Autopilot and auto-improve missions: state, checks passed, tasks done and tokens used." },
  { id: "federation", label: "Federation", gatewayOnly: true, bottom: false, built: true, sub: "How this gateway links to others: its hub, its member gateways and its discovery adverts." },
  { id: "experimental", label: "Experimental", gatewayOnly: true, bottom: false, built: true, sub: "Which experimental features run on this gateway, their limits, and idle evaluation scores." },
  { id: "gwsettings", label: "Gateway settings", gatewayOnly: true, bottom: false, built: true, sub: "Every gateway setting with its default, range and help, the presets, and a check for a planned change." },
  { id: "activity", label: "Activity", gatewayOnly: false, bottom: false, built: true, sub: "Every command the gateway sent this computer's node, newest first: what it was, which file or model, how it ended. Never contents." },
  { id: "files", label: "Files and history", gatewayOnly: false, bottom: false, built: true, sub: "A git-style timeline of every file created, changed, moved or deleted in each project copy on this computer, with lines added and removed." },
  { id: "models", label: "Models", gatewayOnly: false, bottom: false, built: true, sub: "The models this computer's node serves, what Ollama holds on disk with sizes and digests, and what is in memory now." },
  { id: "coding", label: "Coding agents", gatewayOnly: false, bottom: false, built: true, sub: "Point Claude Code and Codex CLI on this computer at a P2P-AI gateway: one row per agent with its model and effort. Their own settings stay untouched." },
  { id: "nodes", label: "Nodes and join files", gatewayOnly: true, bottom: false, built: true, sub: "Invite volunteers, then approve or revoke the nodes that attach." },
  { id: "keys", label: "API keys for people", gatewayOnly: true, bottom: false, built: true, sub: "Keys for the people who send prompts to your gateway." },
  { id: "audit", label: "Audit log", gatewayOnly: true, bottom: false, built: true, sub: "Every admin change and every refused admin request: when, what, which key, from where." },
  { id: "network", label: "Network", gatewayOnly: false, bottom: false, built: true, sub: "The gateway this computer's node is joined to and how it reaches it, and a map of this gateway's hub, member gateways and nodes." },
  { id: "pages", label: "Shared pages", gatewayOnly: false, bottom: false, built: true, sub: "Write pages with other people, also offline. Providers carry them between you and can only see sealed blocks." },
  { id: "hosting", label: "Storage and sites", gatewayOnly: false, bottom: false, built: true, sub: "Lend disk space and upload within your own limits, and publish your sites on other people's computers." },
  { id: "connectivity", label: "Connectivity", gatewayOnly: false, bottom: false, built: true, sub: "Can others reach this computer without a forwarded port? The NAT check, this setup's relays and rendezvous services, and the direct or relayed paths its agents use." },
  { id: "security", label: "Security", gatewayOnly: false, bottom: false, built: true, sub: "Run the isolation check again, see every request web tools sent out and what was refused." },
  { id: "containers", label: "Containers and logs", gatewayOnly: false, bottom: false, built: true, sub: "Every container of this setup with its state, health and image, and each one's newest log lines." },
  { id: "account", label: "Account", gatewayOnly: false, bottom: true, built: true, sub: "Sign in with your P2P-AI account: your profile, where you are signed in, your password, and whether your own gateway accepts the account." },
  { id: "setup", label: "Setup", gatewayOnly: false, bottom: true, built: true, sub: "Folder, join file, choices, Set up, Start, Stop, Status and the live log." },
  { id: "settings", label: "Settings", gatewayOnly: false, bottom: true, built: true, sub: "How the app looks." },
];

/** The pages the sidebar shows for a role, in order. */
export function pagesFor(role: Role): PageDef[] {
  return PAGES.filter((p) => role !== "node" || !p.gatewayOnly);
}

/** The page to show after a role change: the same page when the role still has it, otherwise Home. */
export function resolvePage(role: Role, page: PageId): PageId {
  return pagesFor(role).some((p) => p.id === page) ? page : "home";
}

/** The page's definition (every PageId has one). */
export function pageDef(id: PageId): PageDef {
  return PAGES.find((p) => p.id === id) ?? PAGES[0];
}

/** Theme preference: follow the system, or fixed light or dark. */
export type ThemePref = "system" | "light" | "dark";
export const THEME_KEY = "p2p-ai.theme";

/**
 * Reads the stored theme preference.
 * @param raw the stored text, or null when nothing is stored or storage is unavailable
 * @returns the preference; anything outside the allow-list is "system"
 * Security: allow-list only (CWE-20); the value only ever picks one of three CSS attribute values.
 */
export function readThemePref(raw: string | null): ThemePref {
  return raw === "light" || raw === "dark" || raw === "system" ? raw : "system";
}

/** The theme in effect for a preference and the system's current setting. */
export function resolveTheme(pref: ThemePref, systemDark: boolean): "light" | "dark" {
  return pref === "system" ? (systemDark ? "dark" : "light") : pref;
}

/** What the Rust commands run_setup, compose and status return. */
export interface RunResult { code: number | null; output: string }

/**
 * The text shown for a setup or Docker result, as the first view showed it.
 * An empty `docker compose ps` with exit 0 means nothing of this setup exists yet; say so instead of a bare exit code.
 */
export function runText(r: RunResult): string {
  const text = r.output.trim() === "" && r.code === 0 ? "Nothing of this setup is running yet." : r.output;
  return `${text}\n(exit code ${r.code ?? "none"})`;
}

/** The state text of one attached node, as the first view showed it. */
export function nodeState(approved: boolean | null, routed: boolean): string {
  if (approved === null) return "approval off";
  if (!approved) return "waiting for you";
  return routed ? "approved, working" : "approved";
}

/** Badge tone for a container's state and health: running and healthy is ok, unhealthy or exited is a warning. */
export function containerTone(state: string, health: string): "ok" | "warn" | "err" | "muted" {
  if (health === "unhealthy") return "err";
  if (state === "running") return health === "starting" ? "warn" : "ok";
  if (state === "exited" || state === "dead" || state === "restarting") return "warn";
  return "muted";
}

/** A short "3 h 4 min" for seconds (uptime, ages); negative or unknown is "-". */
export function duration(s: number): string {
  if (!Number.isFinite(s) || s < 0) return "-";
  if (s < 60) return `${Math.round(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ${m % 60} min`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

/** Compact counts for tokens: 950, 12.3k, 4.5M. */
export function compact(n: number): string {
  if (!Number.isFinite(n)) return "-";
  const a = Math.abs(n);
  if (a < 1000) return String(Math.round(n));
  if (a < 1e6) return `${(n / 1e3).toFixed(a < 1e4 ? 1 : 0)}k`;
  return `${(n / 1e6).toFixed(1)}M`;
}

/** Bytes as a short size: 512 B, 4.7 GB (decimal units, as Ollama shows them), or "-" when unknown. */
export function bytesText(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "-";
  const units = ["B", "kB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

/** Unix seconds as local "YYYY-MM-DD HH:MM:SS", or "-" for 0. */
export function localTime(unix: number): string {
  if (!unix) return "-";
  const d = new Date(unix * 1000);
  const p = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/**
 * Keeps the log lines that contain `q` (case-insensitive), at most `max` of them, newest last.
 * Security: a plain substring test, never a regex built from what the person typed (CWE-1333).
 */
export function filterLines(text: string, q: string, max: number): string[] {
  const all = text.split("\n");
  const needle = q.trim().toLowerCase();
  const hit = needle ? all.filter((l) => l.toLowerCase().includes(needle)) : all;
  return hit.slice(-max);
}

/** The Coding agents page's context-window bounds (the same as core agents.rs CONTEXT_MIN / CONTEXT_MAX). */
export const AGENT_CONTEXT_MIN = 8192;
export const AGENT_CONTEXT_MAX = 2_000_000;
export const AGENT_CONTEXT_DEFAULT = 131_072;

/**
 * The context window typed on the Coding agents page, as a number, or null when it is not a whole number in range.
 * Security: digits only before Rust checks the range again, so no sign, exponent or fraction gets through (CWE-20).
 */
export function agentContext(text: string): number | null {
  const t = text.trim();
  if (!/^[0-9]{1,7}$/.test(t)) return null;
  const n = Number(t);
  return n >= AGENT_CONTEXT_MIN && n <= AGENT_CONTEXT_MAX ? n : null;
}

/** What each effort choice does, in words (the gateway turns thinking on or off; the level is a hint to the model). */
export function effortLabel(effort: string): string {
  switch (effort) {
    case "off": return "Off (no thinking)";
    case "low": return "Low";
    case "medium": return "Medium";
    case "high": return "High";
    default: return effort;
  }
}

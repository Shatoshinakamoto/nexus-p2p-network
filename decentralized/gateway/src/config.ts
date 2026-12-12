// File: decentralized/gateway/src/config.ts
// Purpose: settings of the decentralized layer (DGW_*), kept apart from the base gateway's GATEWAY_* settings so the
//   base gateway's config and the conformance suite are not touched. Everything here is off by default.
// Inputs: environment (operator). Output: a validated DecentralizedConfig. Fails closed: any bad value is a ConfigError.
// Security controls: allow-listed values (CWE-20), https-only public URLs checked with the protocol library's endpoint
//   rules (CWE-918), directory count cap, secrets only in files (CWE-526).
import path from "node:path";
import { validateEndpoint } from "p2p-decentralized-protocol";
import { AllowList } from "./allow.js";
import type { FederationConfig } from "./federation.js";
import type { NodeAttachConfig } from "./node_attach.js";
import { defaultMissionConfig, type MissionConfig } from "./missions.js";
import { defaultAccountsConfig, type AccountsConfig } from "./accounts.js";
import type { HubConfig } from "./hub_view.js";
import type { HubPoolConfig, PoolMode } from "./hub_pool.js";
import { parseConnectProxy, type ConnectProxy } from "./connect_proxy.js";

export class DConfigError extends Error {}

export interface DecentralizedConfig {
  /** DGW_DISCOVERY_ADVERTISE: off (default) or on. */
  advertise: boolean;
  directories: string[];
  keyFile: string;
  publicUrl: string;
  attachUrl: string;
  region: string;
  termsUrl: string;
  contact: string;
  intervalSec: number;
  /**
   * DGW_DISCOVERY_PRIVATE_ALLOW (INSECURE — DEV ONLY): private IPs/CIDRs the advertisement POST may connect to, for a
   * test stack whose directory has a private Compose address. Empty (the default) = every private address is refused.
   */
  discoveryPrivateAllow: string[];
  /** DGW_PROJECTS_DIR: data folder for projects, files and memory. Empty = projects off (404). Independent of discovery. */
  projectsDir: string;
  /** DGW_PEER_DIRECTORIES: directories read for the admin overview of other gateways. Empty = no peer view. */
  peerDirectories: string[];
  /** DGW_PEER_STATE_FILE: where first-seen times and probe counts of other gateways survive a restart. "" = memory only. */
  peerStateFile: string;
  /** DGW_WEB_DIR: folder with the built web app (decentralized/web/dist). Empty = the gateway serves no web pages. */
  webDir: string;
  /** DGW_ADMIN_ALLOW: extra IPs/CIDRs (besides loopback) that may reach the operator routes of this layer. */
  adminAllow: string[];
  /** DGW_FEDERATION=on: join a federation hub as a member (docs/features/federation-member.md). null = off. */
  federation: FederationConfig | null;
  /** DGW_ADMIN_TOTP_FILE: TOTP secret file; when set every /v1/admin/ route also needs an admin session from POST /v1/admin/totp/login. */
  adminTotpFile: string;
  /** DGW_AUTO_IMPROVE=on: experimental Auto Improve missions (needs DGW_PROJECTS_DIR). null = off. Caps: DGW_MISSION_*. */
  missions: MissionConfig | null;
  /** DGW_ADVICE_MODEL: model that writes plain-language advice about recommendations (advice only). "" = off. */
  adviceModel: string;
  /** DGW_NODE_ATTACH=on: the signed node attachment protocol (NODE-SPEC 3) for p2pnode nodes. null = off. */
  nodeAttach: NodeAttachConfig | null;
  /** DGW_ACCOUNTS=on: email and password accounts for the web app (docs/features/decentralized-accounts.md). null = off. */
  accounts: AccountsConfig | null;
  /** DGW_HUB_ADMIN_URL + DGW_HUB_MONITOR_KEY_FILE: read a federation hub's members for the Federation Hub page. null = off. */
  hub: HubConfig | null;
}

export const defaultDConfig = (): DecentralizedConfig => ({ advertise: false, directories: [], keyFile: "", publicUrl: "", attachUrl: "",
  region: "", termsUrl: "", contact: "", intervalSec: 600, discoveryPrivateAllow: [], projectsDir: "", peerDirectories: [], peerStateFile: "", webDir: "", adminAllow: [], federation: null, adminTotpFile: "", missions: null, adviceModel: "", nodeAttach: null, accounts: null, hub: null });

/** Reads DGW_* from env. @throws DConfigError. `allowPrivate` is for tests only and never comes from the environment. */
export function dConfigFromEnv(env: Record<string, string | undefined> = process.env, allowPrivate = false): DecentralizedConfig {
  const g = (k: string): string => (env["DGW_" + k] ?? "").trim();
  const c = defaultDConfig();
  const mode = (g("DISCOVERY_ADVERTISE") || "off").toLowerCase();
  if (mode !== "off" && mode !== "on") throw new DConfigError("DGW_DISCOVERY_ADVERTISE must be off or on");
  c.advertise = mode === "on";
  c.projectsDir = g("PROJECTS_DIR"); c.webDir = g("WEB_DIR");
  c.adminAllow = g("ADMIN_ALLOW").split(",").map((x) => x.trim()).filter(Boolean);
  try { new AllowList(c.adminAllow); } catch (e) { throw new DConfigError((e as Error).message); }
  c.peerStateFile = g("PEER_STATE_FILE");
  if (c.peerStateFile && (!path.isAbsolute(c.peerStateFile) || c.peerStateFile.includes("\0"))) throw new DConfigError("DGW_PEER_STATE_FILE must be an absolute path");
  c.peerDirectories = g("PEER_DIRECTORIES").split(",").map((x) => x.trim()).filter(Boolean);
  if (c.peerDirectories.length > 8) throw new DConfigError("DGW_PEER_DIRECTORIES must list at most 8 https URLs");
  for (const d of c.peerDirectories) if (validateEndpoint(d, allowPrivate) === null) throw new DConfigError("DGW_PEER_DIRECTORIES entries must be public https URLs");
  c.adminTotpFile = g("ADMIN_TOTP_FILE");
  c.federation = federationFromEnv(g, allowPrivate);
  c.missions = missionsFromEnv(g, c.projectsDir);
  c.nodeAttach = nodeAttachFromEnv(g);
  c.accounts = accountsFromEnv(g);
  c.hub = hubFromEnv(g);
  c.adviceModel = g("ADVICE_MODEL");
  if (c.adviceModel && !/^[A-Za-z0-9._:\/-]{1,100}$/.test(c.adviceModel)) throw new DConfigError("DGW_ADVICE_MODEL must be a model name (letters, digits, . _ : / -)");
  if (!c.advertise) return c;
  c.directories = g("DISCOVERY_DIRECTORIES").split(",").map((s) => s.trim()).filter(Boolean);
  if (c.directories.length < 1 || c.directories.length > 8) throw new DConfigError("DGW_DISCOVERY_DIRECTORIES must list 1-8 https URLs");
  for (const d of c.directories) if (validateEndpoint(d, allowPrivate) === null) throw new DConfigError("DGW_DISCOVERY_DIRECTORIES entries must be public https URLs");
  c.keyFile = g("DISCOVERY_KEY_FILE");
  if (!c.keyFile) throw new DConfigError("DGW_DISCOVERY_KEY_FILE is required (created owner-only on first start)");
  c.publicUrl = g("DISCOVERY_PUBLIC_URL"); c.attachUrl = g("DISCOVERY_ATTACH_URL") || c.publicUrl;
  for (const [n, u] of [["DGW_DISCOVERY_PUBLIC_URL", c.publicUrl], ["DGW_DISCOVERY_ATTACH_URL", c.attachUrl]] as const)
    if (validateEndpoint(u, allowPrivate) === null) throw new DConfigError(n + " must be a public https URL");
  c.region = g("DISCOVERY_REGION"); c.termsUrl = g("DISCOVERY_TERMS_URL"); c.contact = g("DISCOVERY_CONTACT");
  if (g("DISCOVERY_ENROLLMENT") && g("DISCOVERY_ENROLLMENT") !== "closed") throw new DConfigError("this gateway enrolls nodes with a token only: DGW_DISCOVERY_ENROLLMENT must be closed");
  const n = Number(g("DISCOVERY_INTERVAL_SEC") || 600);
  if (!Number.isInteger(n) || n < 60 || n > 1800) throw new DConfigError("DGW_DISCOVERY_INTERVAL_SEC must be 60-1800");
  c.intervalSec = n;
  // SECURITY-WARNING: an explicit, narrow exception for test stacks only (docker-hub-site). It applies to the advert
  // POST alone (not peer reads, probes or advert verification), only to the listed ranges, never to loopback, and
  // ranges wider than /16 (IPv4) or /48 (IPv6) are refused (CWE-918, CWE-183).
  c.discoveryPrivateAllow = g("DISCOVERY_PRIVATE_ALLOW").split(",").map((x) => x.trim()).filter(Boolean);
  if (c.discoveryPrivateAllow.length > 8) throw new DConfigError("DGW_DISCOVERY_PRIVATE_ALLOW lists at most 8 ranges");
  try { new AllowList(c.discoveryPrivateAllow, "DGW_DISCOVERY_PRIVATE_ALLOW", false, [16, 48]); } catch (e) { throw new DConfigError((e as Error).message); }
  return c;
}

/**
 * DGW_ACCOUNTS_* (off by default). Fails closed on anything outside the allowed values (CWE-20).
 * DGW_ACCOUNTS=off|on, DGW_ACCOUNTS_FILE (absolute path, required when on), DGW_ACCOUNTS_SIGNUP=closed|open,
 * DGW_ACCOUNTS_MAX 1-100000 (1000), DGW_ACCOUNTS_MONTHLY_CAP 0-10^12 or "none" (200000), DGW_ACCOUNTS_SESSION_HOURS 1-168 (12),
 * DGW_ACCOUNTS_HASH=scrypt|pbkdf2 (scrypt; pbkdf2 for FIPS 140-3 deployments, NIST SP 800-132).
 */
function accountsFromEnv(g: (k: string) => string): AccountsConfig | null {
  const on = (g("ACCOUNTS") || "off").toLowerCase();
  if (on !== "off" && on !== "on") throw new DConfigError("DGW_ACCOUNTS must be off or on");
  if (on === "off") return null;
  const file = g("ACCOUNTS_FILE");
  if (!file || !path.isAbsolute(file) || file.includes("\0")) throw new DConfigError("DGW_ACCOUNTS_FILE must be an absolute path when DGW_ACCOUNTS=on");
  const c = defaultAccountsConfig(file);
  const su = (g("ACCOUNTS_SIGNUP") || "closed").toLowerCase();
  if (su !== "closed" && su !== "open") throw new DConfigError("DGW_ACCOUNTS_SIGNUP must be closed or open");
  c.signup = su;
  const hash = (g("ACCOUNTS_HASH") || "scrypt").toLowerCase();
  // SECURITY: allow-list of the two password hashes; anything else stops start-up (CWE-20, CWE-916).
  if (hash !== "scrypt" && hash !== "pbkdf2") throw new DConfigError("DGW_ACCOUNTS_HASH must be scrypt or pbkdf2");
  c.hash = hash;
  const int = (k: string, def: number, lo: number, hi: number): number => {
    const v = g(k); if (!v) return def; const n = Number(v);
    if (!/^\d+$/.test(v) || n < lo || n > hi) throw new DConfigError(`DGW_${k} must be a whole number from ${lo} to ${hi}`);
    return n;
  };
  c.max = int("ACCOUNTS_MAX", 1000, 1, 100_000);
  c.sessionHours = int("ACCOUNTS_SESSION_HOURS", 12, 1, 168);
  c.monthlyCap = g("ACCOUNTS_MONTHLY_CAP").toLowerCase() === "none" ? null : int("ACCOUNTS_MONTHLY_CAP", 200_000, 0, 1e12);
  return c;
}

/**
 * DGW_HUB_ADMIN_URL and DGW_HUB_MONITOR_KEY_FILE: both or neither; DGW_HUB_ADMIN_KEY_FILE (cluster changes) and DGW_HUB_CA_FILE optional (PEM for a hub with a private certificate). The URL must be https, or http to a loopback address (a hub on the
 * same machine), without user info; the key file must be an absolute path (CWE-20, CWE-319: no key over plain HTTP between machines).
 */
function hubFromEnv(g: (k: string) => string): HubConfig | null {
  const url = g("HUB_ADMIN_URL"), keyFile = g("HUB_MONITOR_KEY_FILE");
  if (!url && !keyFile) return null;
  if (!url || !keyFile) throw new DConfigError("DGW_HUB_ADMIN_URL and DGW_HUB_MONITOR_KEY_FILE must be set together");
  let u: URL; try { u = new URL(url); } catch { throw new DConfigError("DGW_HUB_ADMIN_URL must be a URL"); }
  const loop = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (!(u.protocol === "https:" || (u.protocol === "http:" && loop)) || u.username || u.password || u.search || u.hash)
    throw new DConfigError("DGW_HUB_ADMIN_URL must be https (or http to 127.0.0.1/localhost/[::1]) without user info, query or fragment");
  if (!path.isAbsolute(keyFile) || keyFile.includes("\0")) throw new DConfigError("DGW_HUB_MONITOR_KEY_FILE must be an absolute path");
  const caFile = g("HUB_CA_FILE");
  if (caFile && (!path.isAbsolute(caFile) || caFile.includes("\0"))) throw new DConfigError("DGW_HUB_CA_FILE must be an absolute path");
  // SECURITY: the admin key is optional and used only for the four cluster calls (NIST AC-6); leave it empty to manage
  // clusters in the hub's own admin page instead.
  const adminKeyFile = g("HUB_ADMIN_KEY_FILE");
  if (adminKeyFile && (!path.isAbsolute(adminKeyFile) || adminKeyFile.includes("\0"))) throw new DConfigError("DGW_HUB_ADMIN_KEY_FILE must be an absolute path");
  if (adminKeyFile && adminKeyFile === keyFile) throw new DConfigError("DGW_HUB_ADMIN_KEY_FILE must not be the monitor key file");
  // Pool requests (slice 7i): off by default; a hub user key and the pseudonym secret file are then required.
  const mode = (g("HUB_POOL") || "off").toLowerCase();
  if (!["off", "fallback", "always"].includes(mode)) throw new DConfigError("DGW_HUB_POOL must be off, fallback or always");
  let pool: HubPoolConfig | undefined;
  if (mode !== "off") {
    const userKeyFile = g("HUB_USER_KEY_FILE"), secretFile = g("HUB_PROJECT_SECRET_FILE");
    for (const [n, v] of [["DGW_HUB_USER_KEY_FILE", userKeyFile], ["DGW_HUB_PROJECT_SECRET_FILE", secretFile]] as const)
      if (!v || !path.isAbsolute(v) || v.includes("\0")) throw new DConfigError(n + " must be an absolute path when DGW_HUB_POOL is on");
    // SECURITY: one key per purpose (NIST AC-6): the pool key must not be the monitor or admin key file.
    if (userKeyFile === keyFile || userKeyFile === adminKeyFile) throw new DConfigError("DGW_HUB_USER_KEY_FILE must be its own file (a hub key with role user)");
    pool = { mode: mode as PoolMode, userKeyFile, secretFile };
  }
  // ADR-026 phase 3: a hub behind NAT is reached through the reach sidecar (a CONNECT proxy); https only, so the key never crosses it in clear.
  const proxy = proxyFromEnv(g("HUB_PROXY"), "DGW_HUB_PROXY");
  if (proxy && u.protocol !== "https:") throw new DConfigError("DGW_HUB_PROXY needs an https DGW_HUB_ADMIN_URL");
  return { url: u.origin + u.pathname.replace(/\/+$/, ""), keyFile, ...(adminKeyFile ? { adminKeyFile } : {}), ...(caFile ? { caFile } : {}), ...(pool ? { pool } : {}), ...(proxy ? { proxy } : {}) };
}

/** DGW_NODE_* (off by default). Fails closed on a missing key file, a bad listen address or a bad peer id. */
function nodeAttachFromEnv(g: (k: string) => string): NodeAttachConfig | null {
  const mode = (g("NODE_ATTACH") || "off").toLowerCase();
  if (mode !== "off" && mode !== "on") throw new DConfigError("DGW_NODE_ATTACH must be off or on");
  if (mode === "off") return null;
  const keyFile = g("NODE_KEY_FILE");
  if (!keyFile) throw new DConfigError("DGW_NODE_KEY_FILE is required (created owner-only on first start)");
  if (keyFile === g("DISCOVERY_KEY_FILE") || keyFile === g("FEDERATION_KEY_FILE")) throw new DConfigError("DGW_NODE_KEY_FILE must differ from the discovery and federation key files (one key, one purpose)");
  const listen = g("NODE_LISTEN") || "127.0.0.1:8091";
  if (!/^(\[[^\]]+\]|[^:]+):\d{1,5}$/.test(listen)) throw new DConfigError("DGW_NODE_LISTEN must be host:port");
  const allowedPeers = g("NODE_ALLOWED_PEERS").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (allowedPeers.length > 1024 || allowedPeers.some((x) => !/^[0-9a-f]{40}$/.test(x))) throw new DConfigError("DGW_NODE_ALLOWED_PEERS must list 40-hex peer ids");
  const tlsCert = g("NODE_TLS_CERT"), tlsKey = g("NODE_TLS_KEY");
  if (!!tlsCert !== !!tlsKey) throw new DConfigError("DGW_NODE_TLS_CERT and DGW_NODE_TLS_KEY must be set together");
  return { listen, keyFile, allowedPeers, tlsCert, tlsKey, allowInsecureHttp: g("NODE_ALLOW_INSECURE_HTTP").toLowerCase() === "true" };
}

/** A CONNECT proxy setting as a config error on failure (fail closed, CWE-20). */
function proxyFromEnv(raw: string, name: string): ConnectProxy | null {
  try { return parseConnectProxy(raw, name); } catch (e) { throw new DConfigError((e as Error).message); }
}

const TRUSTS = ["private", "trusted", "public"] as const;

/** DGW_FEDERATION_* (off by default). Fails closed: http hubs, missing secrets files, bad keys and out-of-range limits stop start-up. */
function federationFromEnv(g: (k: string) => string, allowPrivate: boolean): FederationConfig | null {
  const mode = (g("FEDERATION") || "off").toLowerCase();
  if (mode !== "off" && mode !== "on") throw new DConfigError("DGW_FEDERATION must be off or on");
  if (mode === "off") return null;
  const hubUrl = g("FEDERATION_URL");
  if (!/^https:\/\//.test(hubUrl) || (!allowPrivate && validateEndpoint(hubUrl, false) === null)) throw new DConfigError("DGW_FEDERATION_URL must be a public https URL");
  const tokenFile = g("FEDERATION_TOKEN_FILE"), keyFile = g("FEDERATION_KEY_FILE");
  if (!tokenFile || !keyFile) throw new DConfigError("DGW_FEDERATION_TOKEN_FILE and DGW_FEDERATION_KEY_FILE are required");
  if (keyFile === g("DISCOVERY_KEY_FILE")) throw new DConfigError("DGW_FEDERATION_KEY_FILE must differ from the discovery key file (one key, one purpose)");
  const hubKeys = g("FEDERATION_HUB_KEYS").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (hubKeys.length < 1 || hubKeys.length > 2 || hubKeys.some((k) => !/^[0-9a-f]{64}$/.test(k))) throw new DConfigError("DGW_FEDERATION_HUB_KEYS must list one or two 64-hex hub keys");
  const minNodeTrust = (g("FEDERATION_MIN_NODE_TRUST") || "trusted").toLowerCase();
  if (!(TRUSTS as readonly string[]).includes(minNodeTrust)) throw new DConfigError("DGW_FEDERATION_MIN_NODE_TRUST must be private, trusted or public");
  const maxConcurrent = Number(g("FEDERATION_MAX_CONCURRENT") || 2);
  if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 64) throw new DConfigError("DGW_FEDERATION_MAX_CONCURRENT must be 1-64");
  const monthlyTokens = Number(g("FEDERATION_MONTHLY_TOKENS") || 1000000);
  if (!Number.isInteger(monthlyTokens) || monthlyTokens < 1 || monthlyTokens > 1e12) throw new DConfigError("DGW_FEDERATION_MONTHLY_TOKENS must be a positive whole number");
  const models = g("FEDERATION_MODELS").split(",").map((x) => x.trim()).filter(Boolean);
  if (models.length > 64) throw new DConfigError("DGW_FEDERATION_MODELS lists at most 64 models");
  const proxy = proxyFromEnv(g("FEDERATION_PROXY"), "DGW_FEDERATION_PROXY");
  return { hubUrl, tokenFile, keyFile, hubKeys, caFile: g("FEDERATION_CA_FILE"), proxy, minNodeTrust: minNodeTrust as FederationConfig["minNodeTrust"], maxConcurrent, monthlyTokens, models };
}

/** DGW_AUTO_IMPROVE (off by default) and the DGW_MISSION_* caps. Out-of-range values are errors, never "unlimited" (CWE-770, CWE-20). */
function missionsFromEnv(g: (k: string) => string, projectsDir: string): MissionConfig | null {
  const mode = (g("AUTO_IMPROVE") || "off").toLowerCase();
  if (mode !== "off" && mode !== "on") throw new DConfigError("DGW_AUTO_IMPROVE must be off or on");
  if (mode === "off") return null;
  if (!projectsDir) throw new DConfigError("DGW_AUTO_IMPROVE needs DGW_PROJECTS_DIR");
  const d = defaultMissionConfig();
  const n = (k: string, def: number, lo: number, hi: number): number => {
    const v = g(k) === "" ? def : Number(g(k));
    if (!Number.isInteger(v) || v < lo || v > hi) throw new DConfigError(`DGW_${k} must be a whole number from ${lo} to ${hi}`);
    return v;
  };
  return { maxActive: n("MISSION_MAX_ACTIVE", d.maxActive, 1, 32), maxPerKey: n("MISSION_MAX_PER_KEY", d.maxPerKey, 1, 8), maxCycles: n("MISSION_MAX_CYCLES", d.maxCycles, 1, 1000),
    maxHours: n("MISSION_MAX_HOURS", d.maxHours, 1, 720), minCycleS: n("MISSION_MIN_CYCLE_S", d.minCycleS, 60, 86400), tokensPerDay: n("MISSION_TOKENS_PER_DAY", d.tokensPerDay, 1000, 1e9) };
}

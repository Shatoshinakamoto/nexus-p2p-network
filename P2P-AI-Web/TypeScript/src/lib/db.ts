// SQLite persistence (Node's built-in node:sqlite - zero native deps, WAL, FK enforcement).
// Production Postgres DDL lives in p2p-ai-model-network/database/schema.sql (from the repository root); this store is the single-node default.
// SECURITY: all SQL uses bound parameters (CWE-89); the 2-model-per-peer policy is also enforced by a
// DB trigger so no code path can bypass it (defense in depth).
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { config } from "./config";
import { makeDatabasePrivate } from "./private-file";
import { MAX_MODELS_PER_PEER } from "./types";
import { seedIfEmpty } from "./seed";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  password_hash TEXT NOT NULL,
  monthly_token_cap INTEGER, daily_request_cap INTEGER, max_concurrent INTEGER,
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL, last_used_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS clusters (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, tier TEXT NOT NULL UNIQUE, description TEXT NOT NULL,
  min_vram_gb INTEGER NOT NULL DEFAULT 0, min_ram_gb INTEGER NOT NULL DEFAULT 0, max_peers INTEGER NOT NULL,
  routing TEXT NOT NULL DEFAULT 'least_loaded', rank INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS models (
  id TEXT PRIMARY KEY, tag TEXT NOT NULL UNIQUE, name TEXT NOT NULL, family TEXT NOT NULL,
  params_b REAL NOT NULL, quantization TEXT NOT NULL, vram_gb REAL NOT NULL, ram_gb REAL NOT NULL,
  context_k INTEGER NOT NULL, tier TEXT NOT NULL, description TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS peers (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  region TEXT NOT NULL DEFAULT 'unknown', kind TEXT NOT NULL CHECK (kind IN ('gpu','cpu')),
  gpu_name TEXT NOT NULL DEFAULT '', vram_gb INTEGER NOT NULL DEFAULT 0, cpu_name TEXT NOT NULL DEFAULT '',
  cpu_cores INTEGER NOT NULL DEFAULT 0, ram_gb INTEGER NOT NULL DEFAULT 0, os TEXT NOT NULL DEFAULT '',
  bandwidth_mbps INTEGER NOT NULL DEFAULT 100,
  admin_status TEXT NOT NULL DEFAULT 'active' CHECK (admin_status IN ('active','pending','maintenance','disabled')),
  cluster_id TEXT REFERENCES clusters(id) ON DELETE SET NULL, cluster_locked INTEGER NOT NULL DEFAULT 0,
  load_pct INTEGER NOT NULL DEFAULT 0, temperature_c INTEGER NOT NULL DEFAULT 35, active_jobs INTEGER NOT NULL DEFAULT 0,
  last_heartbeat_at INTEGER, simulated INTEGER NOT NULL DEFAULT 0, token_hash TEXT UNIQUE, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS peer_models (
  peer_id TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
  model_id TEXT NOT NULL REFERENCES models(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'loading', created_at INTEGER NOT NULL, PRIMARY KEY (peer_id, model_id));
CREATE TRIGGER IF NOT EXISTS peer_models_max2 BEFORE INSERT ON peer_models
  WHEN (SELECT COUNT(*) FROM peer_models WHERE peer_id = NEW.peer_id) >= ${MAX_MODELS_PER_PEER}
  BEGIN SELECT RAISE(ABORT, 'peer already has the maximum number of models'); END;
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', instructions TEXT NOT NULL DEFAULT '',
  default_model TEXT, temperature REAL NOT NULL DEFAULT 0.7, max_output_tokens INTEGER NOT NULL DEFAULT 1024,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES projects(id) ON DELETE CASCADE, title TEXT NOT NULL DEFAULT 'New chat',
  model TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  role TEXT NOT NULL, content TEXT NOT NULL, stats TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, created_at);
CREATE TABLE IF NOT EXISTS usage_events (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, project_id TEXT,
  api_key_id TEXT, model TEXT NOT NULL, prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL,
  weighted_tokens INTEGER NOT NULL, duration_ms INTEGER NOT NULL, source TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_usage_user ON usage_events(user_id, created_at);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY, at INTEGER NOT NULL, actor TEXT, action TEXT NOT NULL, detail TEXT);
-- Per-user gateway keys (gateway-credentials.ts). secret_enc is AES-256-GCM sealed (secretbox.ts), never plaintext.
-- cap_at_issue: the monthly cap the key was issued with (NULL = gateway default); a change triggers rotation.
CREATE TABLE IF NOT EXISTS gateway_credentials (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, key_id TEXT NOT NULL UNIQUE,
  secret_enc TEXT NOT NULL, cap_at_issue INTEGER, created_at INTEGER NOT NULL);
-- MFA (mfa.ts). secret_enc: the TOTP seed, AES-256-GCM sealed; enabled_at NULL = enrollment not confirmed yet.
-- last_step: newest accepted TOTP time step (replay guard). Recovery codes and challenges are stored as SHA-256.
CREATE TABLE IF NOT EXISTS user_mfa (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, secret_enc TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'SHA1' CHECK (algorithm IN ('SHA1','SHA256')),
  enabled_at INTEGER, last_step INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL, used_at INTEGER, PRIMARY KEY (user_id, code_hash));
CREATE TABLE IF NOT EXISTS mfa_challenges (
  id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
-- Passkeys as a second factor (passkeys.ts, webauthn.ts). public_key: SubjectPublicKeyInfo DER, base64 (public, not a
-- secret); cred_id: the authenticator's credential id, base64url, unique across users; sign_count: clone detection.
CREATE TABLE IF NOT EXISTS user_passkeys (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, cred_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL, alg INTEGER NOT NULL CHECK (alg IN (-7,-8,-257)), sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL, synced INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, last_used_at INTEGER);
CREATE INDEX IF NOT EXISTS user_passkeys_user ON user_passkeys(user_id);
-- One live WebAuthn ceremony per user and kind ('register' | 'login'); the challenge is random and single use.
-- mfa_ref: for 'login', SHA-256 of the sign-in challenge it belongs to, so it only completes that sign-in.
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('register','login')),
  challenge TEXT NOT NULL, mfa_ref TEXT, expires_at INTEGER NOT NULL, PRIMARY KEY (user_id, kind));
-- Keys still to delete on the gateway. Filled by the trigger below, emptied by processRevocations().
CREATE TABLE IF NOT EXISTS gateway_key_revocations (
  key_id TEXT PRIMARY KEY, user_id TEXT, queued_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, last_attempt_at INTEGER);
-- SECURITY: every way a credential row disappears (rotation, disable, user delete via cascade) queues the
-- gateway-side revocation, so no code path can drop a live key and forget it (CWE-459, NIST AC-2(3)).
CREATE TRIGGER IF NOT EXISTS gateway_credentials_revoke AFTER DELETE ON gateway_credentials
  BEGIN INSERT OR IGNORE INTO gateway_key_revocations(key_id,user_id,queued_at) VALUES (OLD.key_id, OLD.user_id, CAST(unixepoch('subsec')*1000 AS INTEGER)); END;
`;

export const DEFAULT_SETTINGS: Record<string, string> = {
  default_monthly_token_cap: "200000", // regular users; admins are unlimited
  default_daily_request_cap: "200",
  default_max_concurrent: "2",
  completion_weight: "1", // weighted = prompt + completion * weight (providers price output higher)
  rate_limit_window_sec: "60",
  rate_limit_max_requests: "30",
  max_clusters_per_request: "4",
  heavy_cluster_min_vram_gb: "64",
  heartbeat_timeout_sec: "90",
  registration_open: config.registrationOpen ? "true" : "false",
};

type G = typeof globalThis & { __p2pdb?: DatabaseSync };

function open(): DatabaseSync {
  // SECURITY: owner-only files whatever the umask is (CWE-732); must run before SQLite opens the database.
  if (config.dbPath !== ":memory:") makeDatabasePrivate(config.dbPath);
  const db = new DatabaseSync(config.dbPath);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
  db.exec(SCHEMA);
  migrate(db);
  return db;
}

/**
 * Additive column migrations for databases created by older builds (CREATE TABLE IF NOT EXISTS
 * never adds a column to an existing table).
 *
 * - projects.licence (LIC-9, docs/features/licence-routing.md): the project's licence block as
 *   JSON text, validated by projects.ts licenceBlockSchema before it is written; NULL = none.
 *
 * Security: fixed identifiers only (no input reaches this SQL, CWE-89); additive, never drops data.
 */
function migrate(d: DatabaseSync): void {
  const cols = d.prepare("PRAGMA table_info(projects)").all() as unknown as { name: string }[];
  if (!cols.some((c) => c.name === "licence")) d.exec("ALTER TABLE projects ADD COLUMN licence TEXT");
}

export function db(): DatabaseSync {
  const g = globalThis as G;
  if (!g.__p2pdb) {
    const d = open();
    g.__p2pdb = d;
    seedIfEmpty(); // synchronous so the first request never sees an empty catalog
  }
  return g.__p2pdb;
}

export const uid = () => randomUUID();
export const now = () => Date.now();

// node:sqlite returns plain objects; these thin helpers give us typed access.
export function all<T>(sql: string, ...args: (string | number | null)[]): T[] {
  return db().prepare(sql).all(...args) as unknown as T[];
}
export function get<T>(sql: string, ...args: (string | number | null)[]): T | undefined {
  return db().prepare(sql).get(...args) as unknown as T | undefined;
}
export function run(sql: string, ...args: (string | number | null)[]) {
  return db().prepare(sql).run(...args);
}

export function getSettings(): Record<string, string> {
  const rows = all<{ key: string; value: string }>("SELECT key, value FROM settings");
  const out = { ...DEFAULT_SETTINGS };
  for (const r of rows) out[r.key] = r.value;
  return out;
}
export function setSetting(key: string, value: string) {
  if (!(key in DEFAULT_SETTINGS)) throw new Error(`unknown setting ${key}`);
  run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value);
}
export const numSetting = (s: Record<string, string>, k: string) => Number(s[k] ?? DEFAULT_SETTINGS[k]);

export function audit(actor: string | null, action: string, detail = "") {
  run("INSERT INTO audit_log(id,at,actor,action,detail) VALUES(?,?,?,?,?)", uid(), now(), actor, action, detail.slice(0, 500));
}

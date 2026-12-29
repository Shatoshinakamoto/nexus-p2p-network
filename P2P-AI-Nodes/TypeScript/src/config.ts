// Config (NODE-SPEC section 10): same keys/defaults/validation as every other implementation.
import { closeSync, openSync, readFileSync, readSync } from "node:fs";
import path from "node:path";
import { checkUrl, PolicyError } from "./netpolicy.js";
import { validateDiscoveryConfig } from "./discovery.js";
import { PinError, parsePins } from "./pins.js";
import { MAX_MODEL_DISK_GB } from "./pull_quota.js";
import { SelfTrainingError, mergeSelfTraining, selfTrainingDefaults, validateSelfTraining, type SelfTraining } from "./selftrain.js";

export const VERSION = "0.1.0";
export const MODES = ["PUBLIC", "PRIVATE", "TRUSTED", "ADMIN_ONLY", "DISABLED"];
export const HARD_MAX_MODELS = 2;
/** Upper bound for `max_output_tokens` (NODE-SPEC section 7): far above any model's context, low enough to stop typos. */
export const MAX_OUTPUT_TOKENS_CAP = 1048576;

export interface Config {
  node_name: string; gateway_url: string; gateway_id: string; gateway_public_key_hex: string;
  identity_key_file: string; enroll_token_file: string; platform_file: string;
  /** Unix socket of a p2psandbox runner (docs/features/sandbox-runner.md); empty refuses every run_job. */
  sandbox_socket: string; ollama_url: string; ollama_allow_remote: boolean; mode: string; max_loaded_models: number;
  allowed_models: string[]; allow_pull: boolean;
  /** Disk the installed models may use when allow_pull downloads one, in GB (NODE-SPEC 4.1). 0 = no quota: every pull is refused. */
  max_model_disk_gb: number;
  auto_load: boolean; serve_public_network: boolean;
  /** ADR-032 M5: run work from the P2P-AI master gateway (origin "master"); default true (opt-out). */
  serve_master: boolean;
  discovery: string; discovery_directories: string[]; discovery_denylist: string[]; discovery_allow_regions: string[]; discovery_require_terms: boolean; discovery_probes: number; max_context_tokens: number; max_gpu_util_pct: number;
  max_cpu_util_pct: number; max_temp_c: number; max_ram_util_pct: number; heartbeat_interval_s: number; rate_limit_per_min: number;
  max_concurrent_jobs: number; compress_min_bytes: number; compress_results: boolean;
  max_decompressed_bytes: number; max_prompt_bytes: number; max_output_tokens: number;
  tls: { ca_file: string; client_cert_file: string; client_key_file: string; pin_sha256: string };
  status_listen: string;
  hardware: { cpu_cores: number; ram_gb: number; gpus: { vendor?: string; model?: string; vram_gb: number }[] };
  /** Idle-time self-training (ADR-023, NODE-SPEC section 10; selftrain.ts). Off unless `enabled` is true. */
  self_training: SelfTraining;
}

export class ConfigError extends Error {}

export function defaults(): Config {
  return {
    node_name: "", gateway_url: "", gateway_id: "", gateway_public_key_hex: "", identity_key_file: "node.key", enroll_token_file: "", platform_file: "", sandbox_socket: "",
    ollama_url: "http://127.0.0.1:11434", ollama_allow_remote: false, mode: "PUBLIC", max_loaded_models: 2, allowed_models: [], allow_pull: false, max_model_disk_gb: 0, auto_load: false, serve_public_network: false, serve_master: false,
    discovery: "off", discovery_directories: [], discovery_denylist: [], discovery_allow_regions: [], discovery_require_terms: false, discovery_probes: 5,
    max_context_tokens: 8192, max_gpu_util_pct: 95, max_cpu_util_pct: 95, max_temp_c: 85, max_ram_util_pct: 95, heartbeat_interval_s: 5,
    rate_limit_per_min: 60, max_concurrent_jobs: 2, compress_min_bytes: 1024, compress_results: true,
    max_decompressed_bytes: 16 * 1024 * 1024, max_prompt_bytes: 1024 * 1024, max_output_tokens: 4096,
    tls: { ca_file: "", client_cert_file: "", client_key_file: "", pin_sha256: "" },
    status_listen: "127.0.0.1:8081", hardware: { cpu_cores: 0, ram_gb: 0, gpus: [] },
    self_training: selfTrainingDefaults(),
  };
}

export function parse(text: string): Config {
  let raw: any;
  try { raw = JSON.parse(text); } catch (e) { throw new ConfigError("invalid json"); }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new ConfigError("config must be an object");
  const cfg: any = defaults();
  for (const [k, v] of Object.entries(raw)) {
    if (!(k in cfg)) continue;
    if ((k === "tls" || k === "hardware") && v && typeof v === "object") Object.assign(cfg[k], v);
    else if (k === "self_training") {
      // Laid over the defaults key by key; a value that is not an object is a config error (selftrain.ts).
      try { cfg[k] = mergeSelfTraining(v); } catch (e) { throw new ConfigError(e instanceof SelfTrainingError ? e.message : "self_training invalid"); }
    } else cfg[k] = v;
  }
  // SECURITY: the self_training block is checked whether or not it is enabled; a value outside its range is refused
  // at start-up, never clamped, so a typo cannot lift a cap (CWE-1287, CWE-770).
  try { validateSelfTraining(cfg.self_training); } catch (e) { throw new ConfigError(e instanceof SelfTrainingError ? e.message : "self_training invalid"); }
  cfg.gateway_public_key_hex = String(cfg.gateway_public_key_hex).toLowerCase();
  const auto = cfg.discovery === "auto";
  if (auto) {
    // SECURITY: auto mode joins discovered open gateways tokenless; a fixed gateway or token must not be set, so no
    // credential can reach a gateway the operator did not name (CWE-522).
    if (typeof cfg.node_name !== "string" || !cfg.node_name) throw new ConfigError("node_name is required");
    for (const k of ["gateway_url", "gateway_id", "gateway_public_key_hex", "enroll_token_file"])
      if (cfg[k] !== "") throw new ConfigError(`${k} must be empty when discovery is auto`);
  } else {
    for (const k of ["node_name", "gateway_url", "gateway_id"])
      if (typeof cfg[k] !== "string" || !cfg[k]) throw new ConfigError(`${k} is required`);
    if (!/^https?:\/\//.test(cfg.gateway_url)) throw new ConfigError("gateway_url must be http(s)");
  }
  if (typeof cfg.ollama_allow_remote !== "boolean") throw new ConfigError("ollama_allow_remote must be true or false");
  // SECURITY: NODE-SPEC 10.1 ollama_url policy; refuse metadata/remote endpoints at startup (CWE-918).
  try { checkUrl(cfg.ollama_url, cfg.ollama_allow_remote); } catch (e) { throw new ConfigError(e instanceof PolicyError ? e.message : "ollama_url invalid"); }
  if (!auto && !/^[0-9a-f]{64}$/.test(cfg.gateway_public_key_hex)) throw new ConfigError("gateway_public_key_hex must be 64 hex chars");
  if (!MODES.includes(cfg.mode)) throw new ConfigError("mode invalid");
  if (!(Number(cfg.max_loaded_models) >= 0)) throw new ConfigError("max_loaded_models must be >= 0");
  for (const k of ["max_context_tokens", "rate_limit_per_min", "max_concurrent_jobs", "compress_min_bytes", "max_decompressed_bytes", "max_prompt_bytes", "heartbeat_interval_s"])
    if (!(Number(cfg[k]) > 0)) throw new ConfigError(`${k} must be > 0`);
  // SECURITY: strict whole number so a typo ("4096", true, 0) cannot lift or disable the output cap (CWE-770).
  // SECURITY: a number from 1 to 100 only; a string, boolean or 0 would silently disable or break the RAM check that
  // refuses gateway overcommit (NODE-SPEC section 4; CWE-1287, CWE-770). 100 turns the check off on purpose.
  if (typeof cfg.max_ram_util_pct !== "number" || !Number.isFinite(cfg.max_ram_util_pct) || cfg.max_ram_util_pct < 1 || cfg.max_ram_util_pct > 100)
    throw new ConfigError("max_ram_util_pct must be a number from 1 to 100");
  // SECURITY: numbers only and never negative. A value no reading reaches (above 100 %, above 110 degrees C) used to
  // switch the check off without a word (CWE-1284, CWE-770); it becomes the bound and is reported, so a node with such a
  // file still starts after an update. 100 % stays the way to switch a check off.
  for (const [k, top] of [["max_cpu_util_pct", 100], ["max_gpu_util_pct", 100], ["max_temp_c", 110]] as const) {
    const val: unknown = cfg[k];
    if (typeof val !== "number" || !Number.isFinite(val) || val < 0) throw new ConfigError(`${k} must be a number from 0 to ${top}`);
    if (val > top) {
      console.error(`config: ${k} is above ${top}, which no reading reaches; using ${top}. Please correct the config file.`);
      cfg[k] = top;
    }
  }
  // SECURITY: the model disk quota bounds what a gateway can make the node download (NODE-SPEC section 4.1; CWE-400,
  // CWE-770). A number only: a string, boolean or null must not silently change it. 0 = no quota, so pulls are refused
  // (deny by default).
  if (typeof cfg.max_model_disk_gb !== "number" || !Number.isFinite(cfg.max_model_disk_gb) || cfg.max_model_disk_gb < 0 || cfg.max_model_disk_gb > MAX_MODEL_DISK_GB)
    throw new ConfigError(`max_model_disk_gb must be a number from 0 to ${MAX_MODEL_DISK_GB}`);
  if (!Number.isInteger(cfg.max_output_tokens) || cfg.max_output_tokens < 1 || cfg.max_output_tokens > MAX_OUTPUT_TOKENS_CAP)
    throw new ConfigError(`max_output_tokens must be a whole number from 1 to ${MAX_OUTPUT_TOKENS_CAP}`);
  if (!Array.isArray(cfg.allowed_models)) throw new ConfigError("allowed_models must be a list");
  // SECURITY: strict type check so a string such as "false" cannot turn the feature on (CWE-20).
  if (typeof cfg.auto_load !== "boolean") throw new ConfigError("auto_load must be true or false");
  // SECURITY: strict type check so a string such as "true" cannot turn public-network serving on (CWE-20).
  if (typeof cfg.serve_public_network !== "boolean") throw new ConfigError("serve_public_network must be true or false");
  // SECURITY: the same strict check for the master opt-out (ADR-032, CWE-20).
  if (typeof cfg.serve_master !== "boolean") throw new ConfigError("serve_master must be true or false");
  const dErr = validateDiscoveryConfig(cfg); // SECURITY: strict discovery keys, 
  if (dErr) throw new ConfigError(dErr);
  // SECURITY: a malformed pin or backup pin is a config error, never silently "no pin" (CWE-295).
  try { parsePins(cfg.tls.pin_sha256); } catch (e) { throw new ConfigError(e instanceof PinError ? e.message : "tls.pin_sha256 invalid"); }
  if (typeof cfg.enroll_token_file !== "string") throw new ConfigError("enroll_token_file must be a string");
  if (typeof cfg.platform_file !== "string") throw new ConfigError("platform_file must be a string");
  // SECURITY: the runner's Unix socket. Empty (default) refuses every run_job (NIST CM-7). An absolute path of at most
  // 100 bytes (the sun_path limit), normalised, so a relative path cannot resolve against an unexpected working
  // directory (CWE-73).
  const sock = cfg.sandbox_socket;
  if (typeof sock !== "string" || (sock && (!sock.startsWith("/") || Buffer.byteLength(sock) > 100 || sock.includes("\0"))))
    throw new ConfigError("sandbox_socket must be an absolute path of at most 100 bytes");
  if (sock) cfg.sandbox_socket = path.posix.normalize(sock);
  return cfg as Config;
}

export function load(file: string | undefined): Config {
  const p = file || process.env.P2P_NODE_CONFIG;
  if (!p) throw new ConfigError("--config or P2P_NODE_CONFIG required");
  let text: string;
  try { text = readFileSync(p, "utf8"); } catch { throw new ConfigError("cannot read config"); }
  const cfg = parse(text);
  if (!path.isAbsolute(cfg.identity_key_file)) cfg.identity_key_file = path.join(path.dirname(path.resolve(p)), cfg.identity_key_file);
  if (cfg.enroll_token_file && !path.isAbsolute(cfg.enroll_token_file)) cfg.enroll_token_file = path.join(path.dirname(path.resolve(p)), cfg.enroll_token_file);
  if (cfg.platform_file && !path.isAbsolute(cfg.platform_file)) cfg.platform_file = path.join(path.dirname(path.resolve(p)), cfg.platform_file);
  return cfg;
}

/**
 * Reads the gateway enrollment token from `file` (config `enroll_token_file`); "" when empty.
 * Security: the token is a secret, so it lives in its own file (e.g. a Docker secret), never in
 * the JSON config (CWE-798). It must be 16-512 visible ASCII characters, which also keeps it out
 * of header injection (CWE-113). Fails closed.
 */
export function readEnrollToken(file: string): string {
  if (!file) return "";
  let tok: string;
  try { tok = readFileSync(file, "utf8").trim(); } catch { throw new ConfigError("cannot read enroll_token_file"); }
  if (!/^[\x21-\x7e]{16,512}$/.test(tok)) throw new ConfigError("enroll_token_file must contain a 16-512 character token");
  return tok;
}

export const MAX_PLATFORM_BYTES = 16384;

/**
 * Reads the capability record v1 from `file` (config `platform_file`, NODE-SPEC section 10);
 * undefined when `file` is empty. The record is sent as `platform` in capabilities.
 * Only its shape is checked here (a JSON object whose `capabilities_version` is 1): it is a
 * routing hint the gateway validates field by field.
 * Security: at most 16384 bytes are read (CWE-770); any problem is a config error, so the node
 * fails closed at start-up (CWE-20).
 */
export function readPlatform(file: string): Record<string, unknown> | undefined {
  if (!file) return undefined;
  let data: Buffer;
  try {
    // SECURITY: read one byte past the limit so an oversized file is detected without reading
    // all of it into memory (CWE-770).
    const fd = openSync(file, "r");
    try {
      const buf = Buffer.alloc(MAX_PLATFORM_BYTES + 1);
      const n = readSync(fd, buf, 0, buf.length, 0);
      data = buf.subarray(0, n);
    } finally { closeSync(fd); }
  } catch { throw new ConfigError("cannot read platform_file"); }
  if (data.length > MAX_PLATFORM_BYTES) throw new ConfigError("platform_file is larger than 16384 bytes");
  let rec: unknown;
  try { rec = JSON.parse(data.toString("utf8")); } catch { throw new ConfigError("platform_file must hold a JSON object"); }
  if (rec === null || typeof rec !== "object" || Array.isArray(rec)) throw new ConfigError("platform_file must hold a JSON object");
  if ((rec as Record<string, unknown>).capabilities_version !== 1) throw new ConfigError("platform_file capabilities_version must be 1");
  return rec as Record<string, unknown>;
}

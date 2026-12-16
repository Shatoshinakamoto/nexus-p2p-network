// Node orchestrator: registration, heartbeat/command loop, model manager, policy enforcement, status server.
// Lifecycle (NODE-SPEC section 11): jittered reconnect backoff, bounded retries for terminal events and command
// results, and a bounded graceful shutdown that ends every running job with `unavailable` so the gateway can fail over.
// Idle-time self-training (ADR-023, NODE-SPEC sections 3.2 and 10): when the operator enabled the `self_training`
// block, the heartbeat reports whether the node is idle by its own readings, and `eval_job` commands run through
// `EvalWorker` (selftrain_eval.ts). `eval_job` and `train_job` are refused before any handler otherwise.
import { randomBytes } from "node:crypto";
import { logJobAccepted, logJobEnded, setJobPeerId } from "./joblog.js";
import { Activity, parseLimit } from "./activity.js";
import http from "node:http";
import { HARD_MAX_MODELS, VERSION, readEnrollToken, readPlatform, type Config } from "./config.js";
import { Identity, EnvelopeVerifier, EnvelopeError, authBytes } from "./crypto.js";
import { EMBED_FEATURE, EMBED_JOB_PREFIX, EmbedError, packEmbed, parseEmbed, type EmbedRequest } from "./embed.js";
import { MODEL_INFO_FEATURE, MODEL_INFO_MAX_RUNNING, reduceModelInfo, validInfoId } from "./model_info.js";
import { Executor } from "./executor.js";
import { SHUTDOWN_GRACE_S, TERMINAL_EVENTS, jittered, nextBackoff, sendWithRetry } from "./lifecycle.js";
import { Http, HttpError } from "./http.js";
import { DEFAULT_CATALOG, cpuUtilPct, defaultBackend, detect, memFreeBytes, queryGpus, ramStatus, selectModels, type Gpu, type Hardware } from "./models.js";
import { OllamaClient, type OllamaLike, type Running, type Tag } from "./ollama.js";
import { EXCEEDED, FAILED, PullQuota, quotaBytes, resultOf, usedBytes } from "./pull_quota.js";
import { authorize, type Policy } from "./policy.js";
import { RUN_INPUTS_FEATURE, SandboxClient, SandboxError, fetchRunInputs, parseRunInputs, runJobRefusal, wallTimeoutMs, type RunInput } from "./sandbox.js";
import { IdleTracker, clock, emptyProbe, hostIdleReadings, idleWorkAllowed, selfTrainingCaps, type IdleProbe } from "./selftrain.js";
import { EvalWorker, type EvalHost } from "./selftrain_eval.js";

const GB = 2 ** 30;
/** Model commands waiting behind the running one (NODE-SPEC 3.2 "Model commands"): room for an unload-then-load pair
 * per model slot. SECURITY: bounds the queue (CWE-770). */
export const MAX_MODEL_QUEUE = 8;
/** Longest hold a node asks for (instant pickup, NODE-SPEC 4); the Go gateway caps it at the same value and at a
 *  third of its heartbeat timeout, so a held node never looks offline. */
export const MAX_WAIT_MS = 10000;
/** The hold run() asks the gateway for: the heartbeat interval in whole milliseconds, at most MAX_WAIT_MS. */
export function waitMs(intervalS: number): number { return Math.trunc(Math.min(Math.round(intervalS * 1000), MAX_WAIT_MS)); }
/** pull's verdict when shutdown began during the download (not a quota verdict). */
const PULL_STOPPED = "shutting_down";
const OPS: Record<string, string> = { load_model: "LOAD_MODEL", unload_model: "UNLOAD_MODEL", run_inference: "RUN_INFERENCE", embed: "RUN_INFERENCE", model_info: "RUN_INFERENCE", cancel_job: "CANCEL_JOB", health_check: "HEALTH_CHECK" };

export class Node implements EvalHost {
  ident: Identity; ollama: OllamaLike; gw: Http; verifier: EnvelopeVerifier; hw: Hardware; executor: Executor;
  token = ""; registered = false; stopped = false; backoff = 1; private modelLock: Promise<void> = Promise.resolve();
  /** model_info commands running now (NODE-SPEC 3.2 "Model metadata"; at most MODEL_INFO_MAX_RUNNING, CWE-770). */
  private modelInfoRunning = 0;
  /** False after a shutdown that had to abandon jobs still waiting for Ollama. */
  drained = true;
  /** Activity list for the desktop app (activity.ts, NODE-SPEC 9.1): metadata of the last commands, loopback only. */
  act = new Activity();
  private httpd?: http.Server; private sleepTimer?: NodeJS.Timeout; private wake?: () => void;
  /** The heartbeat the gateway is holding (instant pickup); shutdown destroys it. */
  private heldReq?: http.ClientRequest;
  /** When housekeeping (reconcile, auto-load, sandbox refresh) last ran, in ms; held heartbeats come back to back. */
  private lastHousekeeping = 0;
  /** Gateway enrollment token, sent only on hello (never logged). */
  private enroll: string;
  /** Capability record v1 from platform_file (routing hint; the gateway validates it). */
  private platform?: Record<string, unknown>;
  /** The running background auto-load, if any (at most one at a time). Tests await it. */
  autoLoading?: Promise<void>;
  /** Verified load_model/unload_model commands waiting for the model worker; modelBusy is true while it runs and
   * modelWork is its promise (tests and drain await it). A long pull never holds up the heartbeat loop. */
  private modelQ: any[] = []; modelBusy = false; modelWork?: Promise<void>;
  /** The p2psandbox runner (sandbox_socket), or undefined: every run_job is refused then (sandbox.ts). */
  private sandbox?: SandboxClient;
  /** True while a run_job is forwarded (one at a time). sandboxUp: the last capabilities had a sandbox record;
   * sandboxCheck: when the runner was last asked (ms). See refreshSandbox. */
  private sandboxBusy = false; private sandboxUp = false; private sandboxCheck = 0;
  /** The forwarded job or cancel, if any. Tests await it. */
  sandboxWork?: Promise<void>;
  /** Judges the node's own readings for idle-time self-training (selftrain.ts); it never starts work. */
  idle = new IdleTracker();
  /** Runs at most one idle eval_job at a time (selftrain_eval.ts). */
  evals = new EvalWorker(this);
  /** Test seam: when set it may overwrite host readings of an idle probe (the load average and the power source of a
   * CI runner are not under a test's control). Never set in production code. */
  probeHook?: (p: IdleProbe) => void;
  constructor(public cfg: Config, ollama?: OllamaLike) {
    this.ident = Identity.loadOrCreate(cfg.identity_key_file);
    this.enroll = readEnrollToken(cfg.enroll_token_file);
    this.platform = readPlatform(cfg.platform_file ?? "");
    this.ollama = ollama ?? new OllamaClient(cfg.ollama_url, cfg.ollama_allow_remote);
    this.gw = new Http(cfg.gateway_url, cfg.tls);
    this.verifier = new EnvelopeVerifier(cfg.gateway_id, Buffer.from(cfg.gateway_public_key_hex, "hex"));
    this.hw = detect(cfg.hardware);
    if (cfg.sandbox_socket) this.sandbox = new SandboxClient(cfg.sandbox_socket);
    this.executor = new Executor(cfg, this.ollama, (j, e) => this.postEvent(j, e));
    if (cfg.allow_pull && quotaBytes(cfg.max_model_disk_gb) === 0)
      // NODE-SPEC section 4.1: without a quota every pull is refused; say so once instead of failing silently.
      console.error("warning: allow_pull is on but max_model_disk_gb is 0: every model pull is refused until a quota is set");
  }

  private auth() { return { Authorization: "Bearer " + this.token }; }

  async register() {
    const cn = randomBytes(32);
    const hello = await this.gw.json("POST", "/v1/node/hello", { protocol_version: 1, protocol_min: 1, protocol_max: 1, client_nonce_hex: cn.toString("hex"),
      identity: { peer_id: this.ident.peerId, public_key_hex: this.ident.publicKey.toString("hex"), key_algorithm: "ed25519" } },
      this.enroll ? { Authorization: "Bearer " + this.enroll } : {});
    if (hello.gateway_id !== this.cfg.gateway_id) throw new Error("gateway identity mismatch"); // SECURITY: CWE-345
    const sn = Buffer.from(hello.server_nonce_hex, "hex");
    const sig = this.ident.sign(authBytes(cn, sn, this.cfg.gateway_id));
    const auth = await this.gw.json("POST", "/v1/node/auth", { peer_id: this.ident.peerId, signature_hex: sig.toString("hex") });
    this.token = auth.session_token;
    await this.gw.json("POST", "/v1/node/capabilities", await this.capabilities(), this.auth());
    this.registered = true;
    setJobPeerId(this.ident.peerId); // PRC-H-02: peer_id field of the structured job logs
  }

  async authed(path: string, body: any) {
    try { return await this.gw.json("POST", path, body, this.auth()); }
    catch (e) { if (e instanceof HttpError && e.status === 401) this.registered = false; throw e; }
  }

  /** POST an authenticated request; with retry, follow the NODE-SPEC 11 retry rule (bounded, never during shutdown). */
  private send(path: string, body: any, retry: boolean) {
    if (!retry) return this.authed(path, body);
    return sendWithRetry(() => this.authed(path, body), (e) => (e instanceof HttpError ? e.status : 0), () => this.stopped);
  }

  // Terminal events are retried: a lost "completed" would leave the user waiting for the job timeout.
  async postEvent(jobId: string, event: any) {
    const terminal = TERMINAL_EVENTS.has(event?.type);
    if (terminal) logJobEnded(jobId, event); // NODE-SPEC 12: ids and the outcome only (joblog.ts)
    try { await this.send("/v1/node/events", { job_id: jobId, event }, terminal); } catch { /* best effort */ }
  }

  /**
   * The loaded models of the local Ollama that this node serves (see `reported`), for every caller.
   * SECURITY: on a shared Ollama (the host Ollama behind ollama-guard) the owner's own models are neither advertised
   * to the gateway (CWE-200) nor counted, unloaded or treated as "something is loaded" by auto_load and the limits
   * (NIST AC-3), as in the Go node (NODE-SPEC section 10).
   */
  private async loaded() { try { return this.reported(await this.ollama.ps()); } catch { return []; } }
  private loadedWire(l: { digest: string; name: string; vram_bytes: number }[]) { return l.map((m) => ({ digest: m.digest, name: m.name, vram_bytes: m.vram_bytes })); }
  /** The model names this node serves: `allowed_models`, or the default catalog when that list is empty (as `policy`). */
  private allowedNames(): Set<string> { return new Set(this.cfg.allowed_models.length ? this.cfg.allowed_models : DEFAULT_CATALOG.map((m) => m.name)); }
  /**
   * Only the entries of `models` that this node serves.
   * SECURITY: an Ollama shared with other programs or users may hold models this node must not serve; their names
   * and digests are not sent to the gateway (CWE-200, NIST AC-4).
   */
  private reported<T extends { name: string }>(models: T[]): T[] { const n = this.allowedNames(); return models.filter((m) => n.has(m.name)); }
  recommended() { return selectModels(this.hw, DEFAULT_CATALOG, this.cfg.max_loaded_models); }

  async capabilities() {
    let modelNames: string[] = [];
    // SECURITY: only installed models this node serves are listed (CWE-200; see `reported`).
    try { modelNames = this.reported(await this.ollama.tags()).map((t: { name: string }) => t.name); } catch { /* ignore */ }
    const devices = this.hw.gpus.map((g, i) => ({ index: g.index ?? i, vendor: g.vendor ?? "", model: g.model ?? "",
      vram_total_bytes: Math.trunc(g.vram_gb * GB), vram_free_bytes: Math.trunc((g.vram_free_gb ?? g.vram_gb) * GB), backend: g.backend || defaultBackend(g.vendor ?? ""), driver: g.driver ?? "" }));
    if (!devices.length) devices.push({ index: 0, vendor: "", model: "cpu", vram_total_bytes: 0, vram_free_bytes: 0, backend: "cpu", driver: "" });
    const caps: Record<string, unknown> = { peer_id: this.ident.peerId, node_name: this.cfg.node_name, cpu_cores: this.hw.cpu_cores, system_ram_bytes: Math.trunc(this.hw.ram_gb * GB),
      devices, max_loaded_models: Math.min(this.cfg.max_loaded_models, HARD_MAX_MODELS), serve_public_network: this.cfg.serve_public_network, serve_master: this.cfg.serve_master, loaded: this.loadedWire(await this.loaded()),
      mode: this.cfg.mode, recommended_models: this.recommended(), models: modelNames, compression: ["gzip"], version: VERSION,
      // NODE-SPEC 7: the node's own job limits, so a gateway sends no more work than it would accept.
      limits: { max_concurrent_jobs: Math.trunc(this.cfg.max_concurrent_jobs), rate_limit_per_min: Math.trunc(this.cfg.rate_limit_per_min) },
      // NODE-SPEC 3.2: this node answers `embed` and `model_info`; a gateway sends them only to nodes listing the feature.
      features: [EMBED_FEATURE, MODEL_INFO_FEATURE],
      // SECURITY: engine lanes (NR-9, NODE-SPEC 3.2 `engines`): this node serves inference only through Ollama, so it
      // advertises exactly that lane and never a NEXUS lane it cannot serve (honest adverts, CWE-345). The gateway
      // uses the list only to order or narrow nodes that passed its own filters (NIST AC-6).
      engines: [{ kind: "ollama" }],
      // The node's own opt-in to idle work; the gateway sends eval_job only to a node saying enabled with the kind.
      self_training: selfTrainingCaps(this.cfg) };
    if (this.platform) caps.platform = this.platform;
    const sb = this.sandbox ? await this.sandbox.info() : undefined;
    if (sb) {
      // The runner's own limits and platform record: the gateway routes run_job by these. This node supports inputs
      // by reference (sandbox.ts fetchRunInputs) but not workspace snapshots, so the gateway sends no workspace.
      // The gateway also needs the runner's own `features` to list inputs_v1 before it sends inputs.
      sb.node_features = [RUN_INPUTS_FEATURE];
      caps.sandbox = sb;
    }
    this.sandboxUp = sb !== undefined;
    return caps;
  }

  /** Re-send capabilities when the runner has appeared or gone since they were last sent (at most one check per
   * 30 s), so the gateway stops routing runs to a runner that stopped, or starts once it is up. */
  async refreshSandbox() {
    if (!this.sandbox) return;
    const now = Date.now();
    if (this.sandboxCheck && now - this.sandboxCheck < 30_000) return;
    this.sandboxCheck = now;
    if (((await this.sandbox.info()) !== undefined) !== this.sandboxUp) {
      try { await this.authed("/v1/node/capabilities", await this.capabilities()); } catch { /* best effort; retried next check */ }
    }
  }

  /**
   * Applies the node's own policy to a verified run_job, then forwards the unchanged envelope in the background.
   * Security: deny by default without a runner, mode and origin rule (runJobRefusal; NIST CM-7, AC-3); one job at a
   * time (CWE-770); no job starts once shutdown has begun (NODE-SPEC 11). Inputs by reference are checked before
   * anything is downloaded and checked again by size and SHA-256 after (parseRunInputs / fetchRunInputs; CWE-20,
   * CWE-345).
   */
  private async handleRunJob(env: any, cid: string, body: Record<string, any>) {
    const refusal = runJobRefusal(this.cfg, body);
    if (refusal) return this.result(cid, false, refusal[0], refusal[1]);
    let inputs: RunInput[], grant: string;
    try { [inputs, grant] = parseRunInputs(body); }
    catch (e) { return this.result(cid, false, (e as SandboxError).code, (e as SandboxError).message); }
    if (this.stopped) return this.result(cid, false, "unavailable", "shutting down");
    if (this.sandboxBusy) return this.result(cid, false, "resource_exhausted", "sandbox busy");
    this.sandboxBusy = true;
    const sb = this.sandbox!;
    this.sandboxWork = (async () => {
      try {
        // SECURITY: the inputs come only from this node's own gateway, with the session token and the job's grant.
        const data = inputs.length
          ? await fetchRunInputs(this.gw, () => this.auth(), inputs, grant, () => this.stopped, () => { this.registered = false; })
          : undefined;
        await this.result(cid, true, undefined, "", { result: await sb.run(env, wallTimeoutMs(body), data) });
      }
      catch (e) {
        if (e instanceof SandboxError) await this.result(cid, false, e.code, e.message);
        else await this.result(cid, false, "internal", "sandbox call failed");
      } finally { this.sandboxBusy = false; }
    })();
  }

  /** Forwards a verified cancel_run in the background; reports {cancelled}. Accepted in every mode (it starts no work).
   * Security: the runner decides which job stops from the signed envelope (CWE-345); deny by default without a runner. */
  private async handleCancelRun(env: any, cid: string) {
    if (!this.sandbox) return this.result(cid, false, "permission_denied", "sandbox_disabled");
    const sb = this.sandbox;
    this.sandboxWork = (async () => {
      try { await this.result(cid, true, undefined, "", { result: { cancelled: await sb.cancel(env) } }); }
      catch (e) {
        if (e instanceof SandboxError) await this.result(cid, false, e.code, e.message);
        else await this.result(cid, false, "internal", "sandbox call failed");
      }
    })();
  }

  private liveGpu() { const g = this.hw.gpus.length ? queryGpus() : []; return { gpus: g, util: Math.max(0, ...g.map((x) => x.util_pct ?? 0)), temp: Math.max(0, ...g.map((x) => x.temp_c ?? 0)), free: g.reduce((a, x) => a + (x.vram_free_gb ?? 0), 0) }; }

  async workerStatus() {
    const g = this.liveGpu();
    const loaded = await this.loaded();
    const st: Record<string, unknown> = { cpu_util_pct: cpuUtilPct(), gpu_util_pct: g.util, temperature_c: g.temp, vram_free_bytes: Math.trunc(g.free * GB),
      loaded: this.loadedWire(loaded), active_jobs: this.executor.activeJobs() };
    if (this.cfg.self_training.enabled) {
      // Idle-time self-training (ADR-023): the node, not the gateway, decides when it is idle; the gateway may send
      // idle work only after idle_ready and only of a kind the capabilities listed. A node that did not opt in sends
      // neither field.
      const [ready, blocked] = this.idle.observe(this.cfg, await this.idleProbe(g.gpus, loaded));
      st.idle_ready = ready; st.idle_blocked_by = blocked;
    }
    return st;
  }

  /**
   * Gather the node's own readings for the idle detector (selftrain.ts).
   * @param live the GPU probe of this moment when the caller already took one (so the vendor tools are not started
   *   twice per heartbeat). @param loaded likewise the loaded-model list.
   * SECURITY: every value is measured here, by the node; nothing comes from the gateway (ADR-006, NODE-SPEC 4).
   */
  async idleProbe(live?: Gpu[], loaded?: Running[]): Promise<IdleProbe> {
    const g = live ?? (this.hw.gpus.length ? queryGpus() : []);
    const l = loaded ?? await this.loaded();
    const [ramPct] = ramStatus(this.hw.ram_gb * GB);
    const [onBattery, age, ageKnown] = hostIdleReadings();
    const p: IdleProbe = { ...emptyProbe(), active_jobs: this.executor.activeJobs(), sandbox_busy: this.sandboxBusy,
      auto_load_busy: this.autoLoading !== undefined || this.modelBusy, idle_work_busy: this.evals.busy(), cpu_util_pct: cpuUtilPct(), ram_util_pct: ramPct,
      gpu_util_pct: Math.max(0, ...g.map((x) => x.util_pct ?? 0)), gpu_known: g.length > 0, loaded_models: l.length,
      temp_c: Math.max(0, ...g.map((x) => x.temp_c ?? 0)), on_battery: onBattery, user_input_age_s: age, user_input_known: ageKnown, ...clock() };
    this.probeHook?.(p);
    return p;
  }

  /** True while an inference job, a sandbox job or a background model load is in flight: real work an idle job must
   * give way to at once (selftrain_eval.ts). */
  realWorkBusy(): boolean { return this.executor.activeJobs() > 0 || this.sandboxBusy || this.autoLoading !== undefined || this.modelBusy; }

  /** The models loaded right now by the node's own /api/ps reading (empty when it cannot be read). */
  loadedModels(): Promise<Running[]> { return this.loaded(); }

  private async policy(extra: string[] = []): Promise<[Policy, { name: string; digest: string; size: number }[]]> {
    const names = this.allowedNames();
    let tags: { name: string; digest: string; size: number }[] = [];
    try { tags = await this.ollama.tags(); } catch { /* none */ }
    const digests = new Set(tags.filter((t) => names.has(t.name)).map((t) => t.digest)); extra.forEach((d) => digests.add(d));
    const c = this.cfg;
    return [{ enabled: true, mode: c.mode, trusted_gateways: [c.gateway_id], allowed_digests: [...digests], max_loaded_models: c.max_loaded_models,
      max_context_tokens: c.max_context_tokens, max_gpu_util_pct: c.max_gpu_util_pct, max_cpu_util_pct: c.max_cpu_util_pct, max_temp_c: c.max_temp_c,
      max_ram_util_pct: c.max_ram_util_pct }, tags];
  }

  async result(commandId: string, ok: boolean, code?: string, msg = "", extra: any = {}) {
    // SECURITY: the activity list keeps only ok and the code, never msg or the result body (CWE-200).
    this.act.end(commandId, ok, code);
    const body: any = { command_id: commandId, ok, ...extra };
    if (!ok) body.error = { code, message: msg };
    try { await this.send("/v1/node/command_result", body, true); } catch { /* best effort */ }
  }

  async handleEnvelope(env: any) {
    let cmd: any;
    try { cmd = this.verifier.verify(env); }
    catch (e) {
      const code = e instanceof EnvelopeError ? e.code : "invalid_argument";
      const wire = ({ untrusted_gateway: "permission_denied", expired: "expired", replay: "replay" } as any)[code] ?? "unauthenticated";
      // SECURITY: an unverified envelope's payload is not trusted, so only "unverified" and the code are kept.
      this.act.refused("unverified", wire);
      return this.result(String(env?.command_id ?? ""), false, wire, code);
    }
    // SECURITY: a node that did not opt in never runs public-network work (serve_public_network, default false).
    // One gate for every command type, before any handler; the gateway filters too, this is the node's own
    // enforcement (CWE-636, NIST AC-6). Health checks and cancels carry no user data.
    const ctype = String(cmd?.type ?? "");
    const cbody = cmd?.[ctype] && typeof cmd[ctype] === "object" ? cmd[ctype] : {};
    // Every verified command is recorded once; result() ends it with its outcome (metadata only, CWE-200).
    this.act.begin(String(cmd?.command_id ?? ""), ctype, cbody);
    // ADR-032: the same gate for the master gateway's origin "master" and serve_master (opt-out).
    const refused = (cbody.origin === "public_network" && !this.cfg.serve_public_network) || (cbody.origin === "master" && !this.cfg.serve_master);
    if (refused && ctype !== "health_check" && ctype !== "cancel_job" && ctype !== "cancel_run") {
      if (ctype === "run_inference") { this.executor.counters.jobs_rejected++; await this.postEvent(String(cbody.job_id ?? ""), { type: "error", error: { code: "permission_denied", message: "origin_denied" } }); }
      return this.result(String(cmd.command_id ?? ""), false, "permission_denied", "origin_denied");
    }
    // SECURITY: idle-work commands (eval_job, train_job; ADR-023) run only on a node whose operator enabled
    // self_training and listed the kind; refused here before any handler, so the opt-in cannot be bypassed by a
    // gateway that ignores the capabilities report (CWE-636, NIST AC-6).
    // The gate judges the same string the dispatch below compares, so a type that only becomes "eval_job" when
    // turned into text (a one-element list) cannot slip past it.
    const [isIdleWork, idleAllowed] = idleWorkAllowed(this.cfg, ctype);
    if (isIdleWork && !idleAllowed) return this.result(String(cmd.command_id ?? ""), false, "permission_denied", "self_training_disabled");
    // Passed the idle-work gate above (self_training enabled, kind eval listed); see selftrain_eval.ts. The body is
    // handed over as decoded, so a value that is not an object is refused there as invalid.
    if (ctype === "eval_job") return this.evals.handle(String(cmd.command_id ?? ""), cmd.eval_job);
    // Forwarded with the original signed envelope, so the runner verifies the gateway's signature itself.
    if (ctype === "run_job") return this.handleRunJob(env, String(cmd.command_id ?? ""), cbody);
    if (ctype === "cancel_run") return this.handleCancelRun(env, String(cmd.command_id ?? ""));
    // A pull or a large load can take minutes: run it on the model worker so heartbeats go on.
    if (ctype === "load_model" || ctype === "unload_model") return this.enqueueModel(cmd);
    await this.handleCommand(cmd);
  }

  /**
   * Queue a verified load_model/unload_model for the model worker, starting the worker when none runs.
   * Security: refuses with resource_exhausted / "model queue full" past MAX_MODEL_QUEUE waiting commands (CWE-770,
   * CWE-400) and with unavailable once shutdown began (NODE-SPEC 11). The command's own policy check runs in
   * handleCommand when its turn comes, so it sees what the commands ahead of it loaded or unloaded.
   */
  async enqueueModel(cmd: any) {
    const cid = String(cmd.command_id ?? "");
    if (this.stopped) return this.result(cid, false, "unavailable", "shutting down");
    if (this.modelQ.length >= MAX_MODEL_QUEUE) return this.result(cid, false, "resource_exhausted", "model queue full");
    this.modelQ.push(cmd);
    if (!this.modelBusy) { this.modelBusy = true; this.modelWork = this.modelWorker(); }
  }

  /** Run queued model commands one at a time, in order. modelBusy is cleared in the same tick that finds the queue
   * empty, so a command queued afterwards always starts a new worker. */
  private async modelWorker() {
    for (;;) {
      const cmd = this.modelQ.shift();
      if (cmd === undefined) { this.modelBusy = false; return; }
      try {
        // NODE-SPEC 11: once shutdown has begun no model change starts.
        if (this.stopped) await this.result(String(cmd.command_id ?? ""), false, "unavailable", "shutting down");
        else await this.handleCommand(cmd);
      } catch { console.error("model command failed"); } // never stop the worker with work queued
    }
  }

  async handleCommand(cmd: any) {
    const cid = String(cmd.command_id ?? ""); const type = String(cmd.type ?? "");
    const body = cmd[type] && typeof cmd[type] === "object" ? cmd[type] : {};
    const op = OPS[type] ?? "";
    const digest: any = type === "load_model" ? body.model?.digest : type === "unload_model" ? body.digest : body.model_digest;
    const extra: string[] = [];
    if (type === "load_model" && this.cfg.allow_pull && typeof digest === "string") {
      const n = body.model?.name;
      const allowed = this.cfg.allowed_models.length ? this.cfg.allowed_models : DEFAULT_CATALOG.map((m) => m.name);
      if (allowed.includes(n)) extra.push(digest);
    }
    const [pol, tags] = await this.policy(extra);
    const loaded = await this.loaded();
    const g = this.liveGpu();
    const ctx = Number(body.options?.context_tokens ?? 0);
    // SECURITY: resource readings and the model size are the node's own, never the gateway's (NODE-SPEC section 4).
    const [ramPct, ramAvail] = ramStatus(this.hw.ram_gb * GB);
    const size = type === "load_model" ? Number(tags.find((t) => t.digest === digest)?.size ?? 0) : 0;
    let verdict = authorize(pol, { gateway_id: this.cfg.gateway_id, op, model_digest: typeof digest === "string" ? digest : "",
      context_tokens: Number.isFinite(ctx) ? ctx : 0, origin: body.origin ?? "public",
      model_size_bytes: Number.isSafeInteger(size) && size > 0 ? size : 0 },
      { loaded: loaded.map((m) => m.digest), gpu_util_pct: g.util, cpu_util_pct: cpuUtilPct(), temp_c: g.temp,
        ram_util_pct: ramPct, mem_free_bytes: memFreeBytes(ramAvail, this.hw.ram_gb * GB, g.gpus) });
    // The backend is unreachable (breaker.ts), so no model looks loaded: say why at once, with a code the gateway
    // fails over on, instead of a misleading not_loaded.
    if (verdict !== "ok" && type === "run_inference" && this.ollama.down?.()) verdict = "backend unreachable";
    if (verdict !== "ok") {
      const code = ["too_many_models", "overloaded", "insufficient_memory"].includes(verdict) ? "resource_exhausted"
        : ["bad_digest", "unknown_op", "context_too_large"].includes(verdict) ? "invalid_argument"
        : verdict === "backend unreachable" ? "unavailable" : "permission_denied";
      if (type === "run_inference") { this.executor.counters.jobs_rejected++; await this.postEvent(String(body.job_id ?? ""), { type: "error", error: { code, message: verdict } }); }
      return this.result(cid, false, code, verdict);
    }
    try {
      if (type === "health_check") await this.result(cid, true, undefined, "", { capabilities: await this.capabilities() });
      else if (type === "cancel_job") { this.executor.cancel(String(body.job_id ?? "")); await this.result(cid, true); }
      else if (type === "load_model") await this.load(cid, body.model, tags);
      else if (type === "unload_model") { const m = loaded.find((x) => x.digest === digest)!; await this.withLock(() => this.ollama.unload(m.name)); await this.result(cid, true); }
      else if (type === "run_inference") {
        const jobId = String(body.job_id ?? ""); const m = loaded.find((x) => x.digest === digest);
        if (!jobId || !m) return this.result(cid, false, "invalid_argument", "bad job");
        // NODE-SPEC 11: once shutdown has begun no job starts, even from the last heartbeat's commands.
        const err = this.stopped ? "unavailable" : this.executor.admit(jobId);
        if (err) { await this.postEvent(jobId, { type: "error", error: { code: err, message: "busy" } }); return this.result(cid, false, err, "busy"); }
        logJobAccepted(jobId, body); // NODE-SPEC 12: ties this job to the gateway's request id
        await this.postEvent(jobId, { type: "queued" });
        void this.executor.run(jobId, m.name, body);
        await this.result(cid, true);
      } else if (type === "embed") await this.handleEmbed(cid, body, loaded.find((x) => x.digest === digest)?.name);
      else if (type === "model_info") await this.handleModelInfo(cid, body, loaded.find((x) => x.digest === digest)?.name);
    } catch { await this.result(cid, false, "internal", "command failed"); }
  }

  /**
   * The `embed` command (NODE-SPEC 3.2): the policy has already passed it as RUN_INFERENCE. Checks the body, takes an
   * executor slot (so embeds count against max_concurrent_jobs and the rate limit) and answers in the background.
   * @param name the loaded model with the command's digest, or undefined.
   * SECURITY: bounded input (parseEmbed), a job slot (CWE-400), fixed error messages (CWE-209).
   */
  private async handleEmbed(cid: string, body: any, name: string | undefined) {
    if (!name) return this.result(cid, false, "invalid_argument", "model not loaded");
    let rid: string; let req: EmbedRequest;
    try { [rid, req] = parseEmbed(body); } catch (e) {
      if (e instanceof EmbedError) return this.result(cid, false, e.code, e.message);
      throw e;
    }
    const jobId = EMBED_JOB_PREFIX + rid;
    // NODE-SPEC 11: no new work once shutdown has begun.
    const err = this.stopped ? "unavailable" : this.executor.admit(jobId);
    if (err) return this.result(cid, false, err, "busy");
    void this.embedRun(cid, jobId, name, req);
  }

  /**
   * The `model_info` command (NODE-SPEC 3.2 "Model metadata"): the policy has already passed it as RUN_INFERENCE.
   * Checks the request id, takes one of MODEL_INFO_MAX_RUNNING slots and answers in the background.
   * @param name the loaded model with the command's digest, or undefined.
   * SECURITY: bounded concurrency (CWE-770), allow-listed output (reduceModelInfo), fixed error messages (CWE-209).
   */
  private async handleModelInfo(cid: string, body: any, name: string | undefined) {
    if (!name) return this.result(cid, false, "invalid_argument", "model not loaded");
    if (!validInfoId(body)) return this.result(cid, false, "invalid_argument", "bad request_id");
    if (this.stopped) return this.result(cid, false, "unavailable", "shutting down");
    if (this.modelInfoRunning >= MODEL_INFO_MAX_RUNNING) return this.result(cid, false, "resource_exhausted", "busy");
    this.modelInfoRunning++;
    void (async () => {
      try {
        let answer: any;
        // SECURITY: the backend's error text is never passed on (CWE-209).
        try { answer = await this.ollama.show(name); } catch { return await this.result(cid, false, "unavailable", "backend unavailable"); }
        await this.result(cid, true, undefined, "", { model_info: reduceModelInfo(answer) });
      } catch { /* the result post failed; the gateway times the command out */ } finally { this.modelInfoRunning--; }
    })();
  }

  /** Run one admitted embed and post its command_result; the job slot is always freed. */
  private async embedRun(cid: string, jobId: string, name: string, req: EmbedRequest) {
    try {
      let answer: any;
      // SECURITY: the backend's error text is never passed on (CWE-209).
      try { answer = await this.ollama.embed(name, req); } catch { return await this.result(cid, false, "unavailable", "backend unavailable"); }
      let out;
      try { out = packEmbed(answer, req.input.length); } catch (e) {
        if (e instanceof EmbedError) return await this.result(cid, false, e.code, e.message);
        return await this.result(cid, false, "internal", "command failed");
      }
      await this.result(cid, true, undefined, "", { embed: out });
    } catch { /* the result post failed; the gateway times the command out */ } finally { this.executor.release(jobId); }
  }

  private withLock<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.modelLock.then(fn); this.modelLock = p.then(() => {}, () => {}); return p;
  }

  private async load(cid: string, model: any, tags: Tag[]) {
    const digest = model.digest as string; const name = String(model.name ?? "");
    await this.withLock(async () => {
      let local = tags.find((t) => t.digest === digest);
      if (!local) {
        if (!(this.cfg.allow_pull && name)) return this.result(cid, false, "invalid_argument", "model not installed");
        const [verdict, after] = await this.pull(name, tags);
        if (verdict === PULL_STOPPED) return this.result(cid, false, "unavailable", "shutting down");
        if (verdict) { const [code, msg] = resultOf(verdict); return this.result(cid, false, code, msg); }
        local = after.find((t) => t.name === name);
        if (!local || local.digest !== digest) return this.result(cid, false, "invalid_argument", "digest mismatch"); // SECURITY: CWE-494
      }
      await this.ollama.load(local.name);
      await this.result(cid, true, undefined, "", { capabilities: await this.capabilities() });
    });
  }

  /**
   * Pull `name` within the model disk quota (NODE-SPEC section 4.1). The caller holds the model lock.
   * @param tags `/api/tags` before the pull. Returns [verdict, tags after the pull]; verdict "" means the pull finished
   *   inside the quota. Security: refuses without a quota, stops the download (leaving the stream closes it) as soon as
   *   the announced layer sizes would cross the quota, and deletes a finished model that still leaves the installed
   *   models above it (CWE-400, CWE-770).
   */
  private async pull(name: string, tags: Tag[]): Promise<[string, Tag[]]> {
    const q = new PullQuota(quotaBytes(this.cfg.max_model_disk_gb), usedBytes(tags.map((t) => t.size)));
    let verdict = q.start();
    if (verdict) return [verdict, tags];
    try {
      for await (const ev of this.ollama.pullStream(name)) {
        // NODE-SPEC 11: shutdown stops the download at its next progress line.
        if (this.stopped) { verdict = PULL_STOPPED; break; }
        verdict = q.feed(ev);
        if (verdict) break; // leaving the loop closes the stream, which cancels the download
      }
    } catch { console.error("model pull failed"); return [FAILED, tags]; }
    if (verdict) return [verdict, tags];
    let after: Tag[];
    try { after = await this.ollama.tags(); } catch { return [FAILED, tags]; }
    verdict = q.finish(usedBytes(after.map((t) => t.size)));
    if (verdict === EXCEEDED) { try { await this.ollama.delete(name); } catch { console.error("could not delete a pulled model that exceeds the disk quota"); } }
    return [verdict, after];
  }

  async reconcile() {
    const cap = Math.min(this.cfg.max_loaded_models, HARD_MAX_MODELS); const l = await this.loaded();
    // reconcile runs on the heartbeat loop: while a model command runs (a pull can take minutes) skip this round
    // instead of waiting for the model lock; a later cycle enforces the cap (NODE-SPEC 3.2, model commands).
    if (l.length > cap && !this.modelBusy) await this.withLock(async () => { for (const m of [...l].sort((a, b) => b.size - a.size).slice(0, l.length - cap)) await this.ollama.unload(m.name); });
  }

  /**
   * Loads one installed, allowed model when Ollama reports none loaded (config `auto_load`).
   *
   * The bridge only routes to models a node reports as loaded (`/api/ps`). After the provider's
   * Ollama restarts nothing is loaded, so without this the node stays online but unusable.
   * Candidates are `allowed_models` in order, or the recommended models when that list is empty;
   * the first one in `/api/tags` is loaded in the background (a CPU load can take minutes), at
   * most one at a time.
   *
   * Security: never pulls and only loads a model the operator both allowed and installed, so a
   * gateway cannot use it to make the node fetch or run anything new (NIST SP 800-53 CM-7).
   * Skipped when `max_loaded_models` is 0 so it never fights `reconcile`.
   * @returns the running load, or undefined when nothing was started.
   */
  autoLoad(): Promise<void> | undefined {
    if (!this.cfg.auto_load || Math.min(this.cfg.max_loaded_models, HARD_MAX_MODELS) < 1) return undefined;
    if (this.autoLoading) return this.autoLoading; // SECURITY: single flight (CWE-400)
    const run = async () => {
      if ((await this.loaded()).length) return;
      let installed: Set<string>;
      try { installed = new Set((await this.ollama.tags()).map((t: { name: string }) => t.name)); } catch { return; }
      const candidates = this.cfg.allowed_models.length ? this.cfg.allowed_models : this.recommended();
      const name = candidates.find((c) => installed.has(c));
      if (!name) return;
      // The name comes from the operator's config, not the network, so logging it is safe (CWE-117).
      try { await this.withLock(() => this.ollama.load(name)); console.error(`auto-loaded ${name}`); }
      catch { console.error(`auto-load failed: ${name}`); }
    };
    this.autoLoading = run().finally(() => { this.autoLoading = undefined; });
    return this.autoLoading;
  }

  /**
   * One round: housekeeping, a heartbeat, and the commands it brought.
   * @param wait with wait > 0 the heartbeat carries wait_ms (instant pickup, NODE-SPEC 4, added to this node
   *   2026-11-15): a gateway that supports it answers as soon as a command is queued, or after wait ms, and says
   *   held: true. Housekeeping then runs at most once per heartbeat interval. 0 (tests, --once) is the plain heartbeat.
   * @returns whether the gateway held the request and how many commands came back.
   * Security: shutdown destroys a held request at once, so a gateway cannot keep the node from stopping; the client's
   * own timeout still bounds it (CWE-400). Every command is verified by handleEnvelope as before (at most 32).
   */
  async cycle(wait = 0): Promise<{ held: boolean; got: number }> {
    if (!this.registered) await this.register();
    if (wait <= 0 || Date.now() - this.lastHousekeeping >= this.cfg.heartbeat_interval_s * 1000) {
      await this.reconcile();
      void this.autoLoad(); // background: never delays the heartbeat
      await this.refreshSandbox();
      this.lastHousekeeping = Date.now();
    }
    const body: any = { status: await this.workerStatus() };
    let resp: any;
    if (wait > 0) {
      body.wait_ms = Math.trunc(wait);
      resp = await this.heldHeartbeat(body);
      if (resp === undefined) return { held: false, got: 0 }; // shutdown cut the held request short
    } else {
      resp = await this.authed("/v1/node/heartbeat", body);
    }
    const cmds = (resp?.commands ?? []).slice(0, 32);
    for (const env of cmds) await this.handleEnvelope(env);
    return { held: resp?.held === true, got: cmds.length };
  }

  /** POST a heartbeat the gateway may hold; undefined when shutdown began while it was held. A 401 drops the session
   *  as authed() does (CWE-613). */
  private async heldHeartbeat(body: any): Promise<any | undefined> {
    try {
      return await this.gw.json("POST", "/v1/node/heartbeat", body, this.auth(), undefined, (req) => {
        this.heldReq = req;
        if (this.stopped) req.destroy();
      });
    } catch (e) {
      if (this.stopped) return undefined;
      if (e instanceof HttpError && e.status === 401) this.registered = false;
      throw e;
    } finally {
      this.heldReq = undefined;
    }
  }

  private sleep(s: number) { return new Promise<void>((r) => { this.wake = r; this.sleepTimer = setTimeout(r, s * 1000); }); }

  async run(once = false): Promise<number> {
    if (this.cfg.status_listen) this.startStatus();
    const interval = this.cfg.heartbeat_interval_s;
    const wait = once ? 0 : waitMs(interval); // --once is one quick round: no hold
    while (!this.stopped) {
      const start = Date.now();
      let r: { held: boolean; got: number };
      // --once still returns after the model commands it received have ended, as before the model worker existed.
      try { r = await this.cycle(wait); this.backoff = 1; if (once) { await this.modelWork; return 0; } }
      catch {
        if (this.stopped) break; // shutdown cut a held heartbeat short: not a failure to back off from
        if (once) return 1;
        // NODE-SPEC 11: jittered exponential backoff, 1 s doubling to 60 s.
        await this.sleep(jittered(this.backoff)); this.backoff = nextBackoff(this.backoff); continue;
      }
      if (this.stopped) break;
      // The gateway held the heartbeat (it did the waiting), so the next one goes out at once. A gateway that claims a
      // hold but answers early with no command is treated as not holding: the node sleeps the rest of the interval, so
      // a faulty or hostile gateway cannot make it spin (CWE-400, CWE-835).
      const elapsed = (Date.now() - start) / 1000;
      if (r.held && (r.got > 0 || elapsed >= interval / 2)) continue;
      await this.sleep(Math.max(0, interval - elapsed));
    }
    this.drained = await this.drain();
    return 0;
  }

  /** Ask the node to stop: no further heartbeat, the status server closes; run() then drains the jobs. */
  shutdown() { this.stopped = true; clearTimeout(this.sleepTimer); this.wake?.(); this.heldReq?.destroy(); this.httpd?.close(); }

  /** NODE-SPEC 11 shutdown steps 2-3: stop every job with unavailable, wait at most SHUTDOWN_GRACE_S. True when idle. */
  async drain(): Promise<boolean> {
    this.executor.shutdown();
    const idle = await this.executor.waitIdle(SHUTDOWN_GRACE_S);
    // A running idle eval sees the stop flag within its 100 ms poll, destroys its request and reports
    // aborted / shutdown; wait for that for a bounded time so shutdown is never held by idle work.
    const ev = this.evals.work;
    if (ev) await Promise.race([ev.catch(() => {}), new Promise((r) => setTimeout(r, SHUTDOWN_GRACE_S * 1000).unref())]);
    // A running pull stops at its next progress line and answers unavailable; same bound for the model worker.
    const mw = this.modelWork;
    if (this.modelBusy && mw) await Promise.race([mw, new Promise((r) => setTimeout(r, SHUTDOWN_GRACE_S * 1000).unref())]);
    if (this.modelBusy) console.error("shutdown: a model load is still running, abandoning it");
    if (!idle) console.error(`shutdown: ${this.executor.activeJobs()} job(s) still waiting for Ollama, abandoning them`);
    return idle;
  }

  async status() {
    const idle = this.idle.snapshot();
    return { peer_id: this.ident.peerId, mode: this.cfg.mode, registered: this.registered, version: VERSION, hardware: this.hw,
      loaded: (await this.loaded()).map((m) => m.name), counters: this.executor.counters, active_jobs: this.executor.activeJobs(),
      // Operator view of the idle detector (loopback only): why the node is or is not idle right now.
      self_training: { enabled: this.cfg.self_training.enabled, idle_ready: idle.ready, idle_blocked_by: idle.blockers, minutes_used_today: idle.minutes } };
  }

  startStatus() {
    const i = this.cfg.status_listen.lastIndexOf(":");
    const host = this.cfg.status_listen.slice(0, i), port = Number(this.cfg.status_listen.slice(i + 1));
    if (!["127.0.0.1", "localhost", "::1"].includes(host)) throw new Error("status_listen must be loopback"); // SECURITY: CWE-668
    this.httpd = http.createServer(async (req, res) => {
      const send = (code: number, b: any) => { const s = JSON.stringify(b); res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(s) }); res.end(s); };
      const [route, query = ""] = (req.url ?? "").split("?", 2);
      const known = route === "/healthz" || route === "/status" || route === "/activity";
      // NODE-SPEC 9: no mutation endpoints; a known route with another method answers 405.
      if (known && req.method !== "GET") { res.writeHead(405, { "Content-Length": 0 }); res.end(); }
      else if (route === "/healthz") send(200, { ok: true });
      else if (route === "/status") send(200, await this.status());
      else if (route === "/activity") {
        // GET /activity?limit=N (NODE-SPEC 9.1). SECURITY: loopback only, read-only, metadata only; the limit is a
        // bounded integer (CWE-20, CWE-400).
        const [data, total] = this.act.list(parseLimit(query));
        send(200, { object: "list", data, total });
      }
      else send(404, {});
    }).listen(port, host);
    this.httpd.unref();
  }
}

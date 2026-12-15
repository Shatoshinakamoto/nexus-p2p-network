//! Node orchestrator: registration, heartbeat/command loop, model manager, policy enforcement, status server.
//! Lifecycle (NODE-SPEC section 11, `crate::lifecycle`): jittered reconnect backoff, bounded retries for terminal
//! events and command results, and a bounded graceful shutdown that ends every running job with `unavailable` so the
//! gateway can fail over at once.
//!
//! Model commands (NODE-SPEC 3.2): with `start_model_worker` (the CLI always starts it) `load_model` and
//! `unload_model` run on one background model worker, in the order received, so a long download never stops the
//! heartbeat loop. At most `MAX_MODEL_QUEUE` wait (CWE-770); the policy check runs when a command's turn comes. A
//! `Node` used without the worker (library callers, older tests) handles them inline as before.
use crate::activity::{self, Activity};
use crate::config::{read_enroll_token, read_platform, Config, HARD_MAX_MODELS, VERSION};
use crate::crypto::{auth_bytes, EnvelopeVerifier, Identity};
use crate::executor::Executor;
use crate::http::{Client, HttpErr};
use crate::joblog;
use crate::lifecycle;
use crate::models::{
    cpu_util_pct, default_backend, detect, query_gpus, select_models, Hardware, DEFAULT_CATALOG,
};
use crate::ollama::{Ollama, Running, Tag};
use crate::policy::{authorize, PRequest, PState, Policy};
use crate::pull_quota::{self, PullQuota};
use crate::sandbox::{self, SandboxClient};
use crate::selftrain::{self, IdleConfig, IdleTracker};
use crate::selftrain_eval::{self, EvalCtx, IdleSources, ProbeHook, ResultSink};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const GB: f64 = (1u64 << 30) as f64;
/// Model commands waiting behind the running one (NODE-SPEC 3.2 "Model commands"): room for an unload-then-load pair
/// per model slot. SECURITY: bounds the queue (CWE-770).
pub const MAX_MODEL_QUEUE: usize = 8;
/// `pull`'s verdict when shutdown began during the download (not a quota verdict).
const PULL_STOPPED: &str = "shutting_down";
/// Longest hold a node asks for (instant pickup, NODE-SPEC 4); the Go gateway caps it at the same value and at a
/// third of its heartbeat timeout, so a held node never looks offline.
pub const MAX_WAIT_MS: u64 = 10_000;

/// The hold `run` asks the gateway for: the heartbeat interval in whole milliseconds, at most [`MAX_WAIT_MS`].
pub fn wait_ms(interval_s: f64) -> u64 {
    (interval_s * 1000.0).round().clamp(0.0, MAX_WAIT_MS as f64) as u64
}

/// Gateway connection state shared with the executor's event sink.
pub struct Gateway {
    client: Client,
    token: Mutex<String>,
    registered: AtomicBool,
}

impl Gateway {
    pub fn authed(&self, path: &str, body: &Value) -> Result<Value, HttpErr> {
        let t = self.token.lock().unwrap().clone();
        let r = self.client.json("POST", path, Some(body), Some(&t));
        if let Err(HttpErr::Status(401)) = r {
            self.registered.store(false, Ordering::SeqCst);
        }
        r
    }

    /// GETs one run input (`path` = /v1/node/files/{id}) with the session token and the job's grant; see
    /// `http::Client::download` for `limit` and `timeout`. A 401 marks the node unregistered so it registers again.
    /// Security: the token and grant go only to the configured gateway, in headers, never into a URL or a log.
    pub fn download(
        &self,
        path: &str,
        grant: &str,
        limit: u64,
        timeout: Duration,
    ) -> sandbox::Download {
        let auth = format!("Bearer {}", self.token.lock().unwrap());
        let r = self
            .client
            .download(
                path,
                &[("Authorization", &auth), ("X-P2P-Grant", grant)],
                limit,
                timeout,
            )
            .map_err(|e| format!("{e:?}"));
        if let Ok((401, ..)) = r {
            self.registered.store(false, Ordering::SeqCst);
        }
        r
    }
}

pub struct Node {
    pub cfg: Config,
    pub ident: Identity,
    pub ollama: Arc<Ollama>,
    pub gw: Arc<Gateway>,
    verifier: EnvelopeVerifier,
    pub hw: Hardware,
    pub exec: Arc<Executor>,
    // Shared with the background auto-load thread.
    // Gateway enrollment token, sent only on hello (never logged).
    enroll: String,
    // Capability record v1 from platform_file (routing hint; the gateway validates it).
    platform: Option<Value>,
    model_lock: Arc<Mutex<()>>,
    // Set while a background auto-load runs, so each cycle starts at most one.
    autoload_busy: Arc<AtomicBool>,
    // model_info commands running now (NODE-SPEC 3.2 "Model metadata"; at most model_info::MAX_RUNNING).
    model_info_running: Arc<std::sync::atomic::AtomicUsize>,
    // Model worker (NODE-SPEC 3.2): verified load_model/unload_model commands waiting for it, the signal that wakes
    // it, whether a command is queued or running, and whether a worker serves the queue. `model_busy` and
    // `model_worker_on` change only under the `model_q` lock, so no command can be queued with no worker to run it.
    model_q: Mutex<VecDeque<Value>>,
    model_cv: Condvar,
    model_busy: Arc<AtomicBool>,
    model_worker_on: AtomicBool,
    stop: Arc<AtomicBool>,
    jobs: Mutex<Vec<JoinHandle<()>>>,
    // Last status() snapshot, refreshed every cycle and served by the loopback status server. A snapshot (rather
    // than a live call) means a local client cannot make the node query Ollama on every request.
    status_snap: Arc<Mutex<Value>>,
    // Activity list for the desktop app (activity.rs, NODE-SPEC 9.1): metadata of the last commands, served on
    // loopback by the status server.
    pub act: Arc<Activity>,
    // False after a shutdown that had to abandon jobs still waiting for Ollama (NODE-SPEC 11).
    drained: AtomicBool,
    // How long shutdown waits for jobs (lifecycle::SHUTDOWN_GRACE_S; tests shorten it).
    grace: Mutex<Duration>,
    // Instant pickup: when housekeeping (reconcile, auto_load, sandbox refresh) last ran. Held heartbeats come back to
    // back, so it runs at most once per heartbeat interval, as it did when cycles were one interval apart.
    last_housekeeping: Mutex<Option<std::time::Instant>>,
    // The p2psandbox runner (config sandbox_socket), or None: every run_job is refused then (crate::sandbox).
    sandbox: Option<Arc<SandboxClient>>,
    // Set while a run_job is forwarded (one at a time, CWE-770).
    sandbox_busy: Arc<AtomicBool>,
    // Whether the last capabilities carried a sandbox record, and when the runner was last asked (refresh_sandbox).
    sandbox_up: AtomicBool,
    sandbox_check: Mutex<Option<std::time::Instant>>,
    // Forwarding threads. Kept apart from `jobs`: a sandbox job can run for an hour, so shutdown does not join
    // them (the process exit ends the wait; the runner keeps or stops the job by its own wall_s limit).
    sandbox_jobs: Mutex<Vec<JoinHandle<()>>>,
    /// Longest wait between retries of a run-input download (`sandbox::MAX_RETRY_WAIT`; tests lower it).
    pub input_retry_wait: Duration,
    // Idle-time self-training (ADR-023, crate::selftrain): the idle detector's state and the one-eval-at-a-time flag.
    idle: Arc<IdleTracker>,
    eval_busy: Arc<AtomicBool>,
    /// Test seam: when set it may overwrite host readings of an idle probe (load average, power source), which a
    /// test runner does not control. Never set by the node itself.
    pub probe_hook: Option<ProbeHook>,
    /// Per-prompt deadline of an idle eval (selftrain_eval::EVAL_TASK_TIMEOUT_S; tests shorten it).
    pub eval_task_timeout: Duration,
}

/// Posts a command result, retried per NODE-SPEC 11 (best effort; nothing is retried once `stop` is set).
/// `extra` adds one key (e.g. "capabilities" or "result"); `code`/`msg` are used only when `ok` is false. Every result
/// also ends the command's entry in `act` (NODE-SPEC 9.1). Called from worker threads that hold clones of the three
/// shared handles, which is why they are separate parameters rather than `&self`.
#[allow(clippy::too_many_arguments)]
fn post_result(
    gw: &Gateway,
    stop: &AtomicBool,
    act: &Activity,
    id: &str,
    ok: bool,
    code: &str,
    msg: &str,
    extra: Option<(&str, Value)>,
) {
    // SECURITY: the activity list keeps only ok and the code, never msg or the result body (CWE-200).
    act.end(id, ok, code);
    let mut b = json!({"command_id": id, "ok": ok});
    if let Some((k, v)) = extra {
        b[k] = v;
    }
    if !ok {
        b["error"] = json!({"code": code, "message": msg});
    }
    let _ = lifecycle::send_with_retry(
        || gw.authed("/v1/node/command_result", &b),
        || stop.load(Ordering::SeqCst),
    );
}

/// Clears the one-job-at-a-time flag when a forwarding thread ends, even if it panics.
struct BusyGuard(Arc<AtomicBool>);
impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Sends a job event, best effort. Terminal events are retried (NODE-SPEC 11): a lost "completed" would leave the
/// user waiting for the job timeout. Nothing is retried once `stop` is set.
fn send_event(gw: &Gateway, stop: &AtomicBool, job: &str, ev: Value) {
    let body = json!({"job_id": job, "event": ev});
    if lifecycle::is_terminal(&ev) {
        joblog::log_ended(job, &ev); // NODE-SPEC 12: ids and the outcome only
        let _ = lifecycle::send_with_retry(
            || gw.authed("/v1/node/events", &body),
            || stop.load(Ordering::SeqCst),
        );
    } else {
        let _ = gw.authed("/v1/node/events", &body);
    }
}

fn op_name(t: &str) -> &'static str {
    match t {
        "load_model" => "LOAD_MODEL",
        "unload_model" => "UNLOAD_MODEL",
        "run_inference" => "RUN_INFERENCE",
        // NODE-SPEC 3.2: embed and model_info are authorized exactly like a chat (mode, origin, allow-list, limits).
        "embed" | "model_info" => "RUN_INFERENCE",
        "cancel_job" => "CANCEL_JOB",
        "health_check" => "HEALTH_CHECK",
        _ => "",
    }
}
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn st<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

impl Node {
    pub fn new(cfg: Config) -> Result<Node, String> {
        let ident = Identity::load_or_create(&cfg.identity_key_file)?;
        let enroll = read_enroll_token(&cfg.enroll_token_file)?;
        let platform = read_platform(&cfg.platform_file)?;
        let pubkey = hex::decode(&cfg.gateway_public_key_hex).map_err(|e| e.to_string())?;
        let ollama = Arc::new(Ollama::with_policy(
            &cfg.ollama_url,
            cfg.ollama_allow_remote,
        ));
        let gw = Arc::new(Gateway {
            client: Client::new_gateway(&cfg.gateway_url, Duration::from_secs(30), &cfg.tls)?,
            token: Mutex::new(String::new()),
            registered: AtomicBool::new(false),
        });
        let gw2 = gw.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let emit = Box::new(move |job: &str, ev: Value| send_event(&gw2, &stop2, job, ev));
        let hw = detect(&cfg);
        if cfg.allow_pull && pull_quota::quota_bytes(cfg.max_model_disk_gb) == 0 {
            // NODE-SPEC section 4.1: without a quota every pull is refused; say so once instead of failing silently.
            crate::elog!("warning: allow_pull is on but max_model_disk_gb is 0: every model pull is refused until a quota is set");
        }
        let exec = Arc::new(Executor::new(cfg.clone(), ollama.clone(), emit));
        let cfg_sock = cfg.sandbox_socket.clone();
        Ok(Node {
            verifier: EnvelopeVerifier::new(&cfg.gateway_id, &pubkey),
            cfg,
            ident,
            ollama,
            gw,
            hw,
            exec,
            enroll,
            platform,
            model_lock: Arc::new(Mutex::new(())),
            autoload_busy: Arc::new(AtomicBool::new(false)),
            model_info_running: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            model_q: Mutex::new(VecDeque::new()),
            model_cv: Condvar::new(),
            model_busy: Arc::new(AtomicBool::new(false)),
            model_worker_on: AtomicBool::new(false),
            stop,
            jobs: Mutex::new(vec![]),
            status_snap: Arc::new(Mutex::new(json!({}))),
            act: Arc::new(Activity::new()),
            drained: AtomicBool::new(true),
            grace: Mutex::new(Duration::from_secs_f64(lifecycle::SHUTDOWN_GRACE_S)),
            last_housekeeping: Mutex::new(None),
            sandbox: Some(cfg_sock)
                .filter(|s| !s.is_empty())
                .map(|s| Arc::new(SandboxClient::new(&s))),
            sandbox_busy: Arc::new(AtomicBool::new(false)),
            sandbox_up: AtomicBool::new(false),
            sandbox_check: Mutex::new(None),
            sandbox_jobs: Mutex::new(vec![]),
            input_retry_wait: sandbox::MAX_RETRY_WAIT,
            idle: Arc::new(IdleTracker::new()),
            eval_busy: Arc::new(AtomicBool::new(false)),
            probe_hook: None,
            eval_task_timeout: Duration::from_secs(selftrain_eval::EVAL_TASK_TIMEOUT_S),
        })
    }

    pub fn registered(&self) -> bool {
        self.gw.registered.load(Ordering::SeqCst)
    }
    fn post_event(&self, job: &str, ev: Value) {
        send_event(&self.gw, &self.stop, job, ev);
    }
    /// The loaded models of the local Ollama that this node serves (`allowed_names`), for every caller.
    ///
    /// SECURITY: on a shared Ollama (the host Ollama behind ollama-guard) the owner's own models are neither
    /// advertised to the gateway (CWE-200) nor counted, unloaded or treated as "something is loaded" by auto_load and
    /// the limits (NIST AC-3), as in the Go node (NODE-SPEC section 10).
    fn loaded(&self) -> Vec<Running> {
        let names = self.allowed_names();
        let mut l = self.ollama.ps().unwrap_or_default();
        l.retain(|m| names.contains(&m.name));
        l
    }
    fn loaded_wire(&self, l: &[Running]) -> Value {
        Value::Array(
            l.iter()
                .map(|m| json!({"digest": m.digest, "name": m.name, "vram_bytes": m.vram_bytes}))
                .collect(),
        )
    }
    pub fn recommended(&self) -> Vec<String> {
        select_models(&self.hw, &DEFAULT_CATALOG, self.cfg.max_loaded_models)
    }

    pub fn register(&self) -> Result<(), String> {
        let e = |x: HttpErr| format!("{x:?}");
        let mut cn = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut cn);
        let hello = self.gw.client.json("POST", "/v1/node/hello", Some(&json!({"protocol_version": 1, "protocol_min": 1, "protocol_max": 1, "client_nonce_hex": hex::encode(cn),
            "identity": {"peer_id": self.ident.peer_id, "public_key_hex": hex::encode(self.ident.public), "key_algorithm": "ed25519"}})),
            Some(self.enroll.as_str()).filter(|t| !t.is_empty())).map_err(e)?;
        if st(&hello, "gateway_id") != self.cfg.gateway_id {
            return Err("gateway identity mismatch".into()); // SECURITY: CWE-345
        }
        let sn = hex::decode(st(&hello, "server_nonce_hex")).map_err(|x| x.to_string())?;
        let sig = self.ident.sign(&auth_bytes(&cn, &sn, &self.cfg.gateway_id));
        let auth = self
            .gw
            .client
            .json(
                "POST",
                "/v1/node/auth",
                Some(&json!({"peer_id": self.ident.peer_id, "signature_hex": hex::encode(sig)})),
                None,
            )
            .map_err(e)?;
        *self.gw.token.lock().unwrap() = st(&auth, "session_token").to_string();
        self.gw
            .authed("/v1/node/capabilities", &self.capabilities())
            .map_err(e)?;
        self.gw.registered.store(true, Ordering::SeqCst);
        // PRC-H-02: the `peer_id` field of the structured job log records is this node's own id (never a peer's claim).
        crate::joblog::set_job_peer_id(&self.ident.peer_id);
        Ok(())
    }

    pub fn capabilities(&self) -> Value {
        // SECURITY: only installed models this node serves are listed (CWE-200; see loaded).
        let allowed = self.allowed_names();
        let model_names: Vec<String> = self
            .ollama
            .tags()
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.name)
            .filter(|n| allowed.contains(n))
            .collect();
        let mut devices: Vec<Value> = self.hw.gpus.iter().enumerate().map(|(i, g)| {
            let free = if g.free_gb > 0.0 { g.free_gb } else { g.vram_gb };
            json!({"index": i, "vendor": g.vendor, "model": g.model, "vram_total_bytes": (g.vram_gb * GB) as i64,             "vram_free_bytes": (free * GB) as i64, "backend": if g.backend.is_empty() { default_backend(&g.vendor) } else { g.backend.as_str() }, "driver": g.driver})
        }).collect();
        if devices.is_empty() {
            devices.push(json!({"index": 0, "vendor": "", "model": "cpu", "vram_total_bytes": 0, "vram_free_bytes": 0, "backend": "cpu", "driver": ""}));
        }
        let mut caps = json!({"peer_id": self.ident.peer_id, "node_name": self.cfg.node_name, "cpu_cores": self.hw.cpu_cores, "system_ram_bytes": (self.hw.ram_gb * GB) as i64,
            "devices": devices, "max_loaded_models": self.cfg.max_loaded_models.min(HARD_MAX_MODELS), "serve_public_network": self.cfg.serve_public_network, "serve_master": self.cfg.serve_master, "loaded": self.loaded_wire(&self.loaded()), "mode": self.cfg.mode,
            "recommended_models": self.recommended(), "models": model_names, "compression": ["gzip"], "version": VERSION,
            // NODE-SPEC 7: the node's own job limits, so a gateway sends no more work than it would accept.
            "limits": {"max_concurrent_jobs": self.cfg.max_concurrent_jobs, "rate_limit_per_min": self.cfg.rate_limit_per_min}});
        if let Some(p) = &self.platform {
            caps["platform"] = p.clone();
        }
        // NODE-SPEC 3.2: this node answers `embed` and `model_info`; a gateway sends them only to nodes listing the feature.
        caps["features"] = json!([crate::embed::FEATURE, crate::model_info::FEATURE]);
        // SECURITY: engine lanes (NR-9, NODE-SPEC 3.2 `engines`): this node serves inference only through Ollama, so
        // it advertises exactly that lane and never a NEXUS lane it cannot serve (honest adverts, CWE-345). The gateway
        // uses the list only to order or narrow nodes that passed its own filters (NIST AC-6).
        caps["engines"] = json!([{"kind": "ollama"}]);
        // Idle-time self-training: `{"enabled": false}` unless the operator opted in (ADR-023).
        caps["self_training"] = selftrain::caps(&self.cfg.self_training);
        let sb = self.sandbox.as_ref().and_then(|s| s.info());
        self.sandbox_up.store(sb.is_some(), Ordering::SeqCst);
        if let Some(mut sb) = sb {
            // The runner's own limits and platform record: the gateway routes run_job by these. This node supports
            // inputs by reference (sandbox::fetch_run_inputs) but not workspace snapshots, so the gateway sends no
            // workspace. The gateway also needs the runner's own `features` to list inputs_v1 before it sends inputs.
            if sb.is_object() {
                sb["node_features"] = json!([sandbox::RUN_INPUTS_FEATURE]);
                caps["sandbox"] = sb;
            }
        }
        caps
    }

    /// Re-sends capabilities when the runner has appeared or gone since they were last sent (at most one check per
    /// 30 s), so the gateway stops routing runs to a runner that stopped, or starts once it is up.
    fn refresh_sandbox(&self) {
        let Some(sb) = &self.sandbox else {
            return;
        };
        {
            let mut last = self.sandbox_check.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        if sb.info().is_some() != self.sandbox_up.load(Ordering::SeqCst) {
            // Best effort; retried at the next check.
            if self
                .gw
                .authed("/v1/node/capabilities", &self.capabilities())
                .is_err()
            {
                crate::elog!("capabilities refresh failed");
            }
        }
    }

    /// Applies the node's own policy to a verified run_job, then forwards the original envelope to the runner on a
    /// background thread; the runner's evidence becomes the command result.
    ///
    /// Security: deny by default without a runner, mode and origin rules as for run_inference
    /// (`sandbox::run_job_refusal`; NIST CM-7, AC-3); one job at a time (CWE-770); no job starts once shutdown has
    /// begun (NODE-SPEC 11). The envelope is passed unchanged so the runner verifies the signature itself (CWE-345).
    /// Inputs by reference are checked before anything is downloaded and by size and SHA-256 after
    /// (`sandbox::parse_run_inputs` / `fetch_run_inputs`; CWE-20, CWE-345).
    fn handle_run_job(&self, env: &Value, cid: &str, body: &Value) {
        if let Some((code, msg)) =
            sandbox::run_job_refusal(&self.cfg.sandbox_socket, &self.cfg.mode, body)
        {
            return self.result(cid, false, code, msg, None);
        }
        let (inputs, grant) = match sandbox::parse_run_inputs(body) {
            Ok(v) => v,
            Err(e) => return self.result(cid, false, e.code, &e.message, None),
        };
        let Some(sb) = self.sandbox.clone() else {
            return self.result(cid, false, "permission_denied", "sandbox_disabled", None);
        };
        if self.stop.load(Ordering::SeqCst) {
            return self.result(cid, false, "unavailable", "shutting down", None);
        }
        // SECURITY: single-flight flag; a second job while one runs is refused, not queued (CWE-770).
        if self
            .sandbox_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return self.result(cid, false, "resource_exhausted", "sandbox busy", None);
        }
        let guard = BusyGuard(self.sandbox_busy.clone());
        let (gw, stop, env, cid) = (
            self.gw.clone(),
            self.stop.clone(),
            env.clone(),
            cid.to_string(),
        );
        let timeout = sandbox::wall_timeout(body);
        let max_wait = self.input_retry_wait;
        let act = self.act.clone();
        let h = std::thread::spawn(move || {
            let _guard = guard;
            // SECURITY: the inputs come only from this node's own gateway, with the session token and the grant.
            let data = if inputs.is_empty() {
                Ok(vec![])
            } else {
                sandbox::fetch_run_inputs(&inputs, &stop, max_wait, |p, limit, t| {
                    gw.download(p, &grant, limit, t)
                })
            };
            match data.and_then(|d| sb.run(&env, timeout, &d)) {
                Ok(out) => post_result(&gw, &stop, &act, &cid, true, "", "", Some(("result", out))),
                Err(e) => post_result(&gw, &stop, &act, &cid, false, e.code, &e.message, None),
            }
        });
        self.sandbox_jobs.lock().unwrap().push(h);
    }

    /// Forwards a verified cancel_run to the runner on a background thread; reports {"cancelled": bool}.
    ///
    /// Accepted in every mode: stopping a job never starts work. Security: the runner decides which job stops from
    /// the signed envelope (CWE-345); deny by default without a runner (NIST CM-7).
    fn handle_cancel_run(&self, env: &Value, cid: &str) {
        let Some(sb) = self.sandbox.clone() else {
            return self.result(cid, false, "permission_denied", "sandbox_disabled", None);
        };
        let (gw, stop, env, cid) = (
            self.gw.clone(),
            self.stop.clone(),
            env.clone(),
            cid.to_string(),
        );
        let act = self.act.clone();
        let h = std::thread::spawn(move || match sb.cancel(&env) {
            Ok(c) => post_result(
                &gw,
                &stop,
                &act,
                &cid,
                true,
                "",
                "",
                Some(("result", json!({"cancelled": c}))),
            ),
            Err(e) => post_result(&gw, &stop, &act, &cid, false, e.code, &e.message, None),
        });
        self.sandbox_jobs.lock().unwrap().push(h);
    }

    /// Waits for every run_job / cancel_run forwarding thread to finish (tests and `--once`).
    pub fn wait_sandbox(&self) {
        let hs: Vec<_> = self.sandbox_jobs.lock().unwrap().drain(..).collect();
        hs.into_iter().for_each(|h| {
            let _ = h.join();
        });
    }

    fn live_gpu(&self) -> (f64, f64, f64) {
        let (u, t, f, _) = self.live_gpus();
        (u, t, f)
    }

    /// `live_gpu` plus the probed devices (for the free-memory total of the LOAD_MODEL fit check).
    fn live_gpus(&self) -> (f64, f64, f64, Vec<crate::models::Gpu>) {
        if self.hw.gpus.is_empty() {
            return (0.0, 0.0, 0.0, vec![]);
        }
        let g = query_gpus();
        let (u, t, f) = g.iter().fold((0.0, 0.0, 0.0), |a, g| {
            (
                f64::max(a.0, g.util_pct),
                f64::max(a.1, g.temp_c),
                a.2 + g.free_gb,
            )
        });
        (u, t, f, g)
    }

    fn worker_status(&self) -> Value {
        let (u, t, f) = self.live_gpu();
        let mut st = json!({"cpu_util_pct": cpu_util_pct(), "gpu_util_pct": u, "temperature_c": t, "vram_free_bytes": (f * GB) as i64,
            "loaded": self.loaded_wire(&self.loaded()), "active_jobs": self.exec.active_jobs()});
        if self.cfg.self_training.enabled {
            // Idle-time self-training (ADR-023): the node, not the gateway, decides when it is idle; the gateway may
            // send idle work only after idle_ready and only of a kind the capabilities listed.
            let mut p = self.idle_sources().probe();
            let (ready, blocked) = self.idle.observe(&IdleConfig::of(&self.cfg), &mut p);
            st["idle_ready"] = json!(ready);
            st["idle_blocked_by"] = json!(blocked);
        }
        st
    }

    /// Where the idle detector's readings come from (shared handles, so the eval thread can keep a copy).
    fn idle_sources(&self) -> IdleSources {
        IdleSources {
            exec: self.exec.clone(),
            ollama: self.ollama.clone(),
            sandbox_busy: self.sandbox_busy.clone(),
            autoload_busy: self.autoload_busy.clone(),
            model_busy: self.model_busy.clone(),
            eval_busy: self.eval_busy.clone(),
            has_gpus: !self.hw.gpus.is_empty(),
            ram_gb: self.hw.ram_gb,
            hook: self.probe_hook.clone(),
        }
    }

    /// The idle detector of this node (its last judgement and the minutes of idle work booked today).
    pub fn idle(&self) -> &IdleTracker {
        &self.idle
    }

    /// True while an idle eval runs.
    pub fn eval_busy(&self) -> bool {
        self.eval_busy.load(Ordering::SeqCst)
    }

    /// Validates an eval_job that passed the idle-work gate and starts it on a background thread
    /// (`selftrain_eval::start_eval`); its result reaches the gateway as a command result with an `eval` object.
    fn handle_eval(&self, cid: &str, body: &Value) {
        let (gw, stop, act) = (self.gw.clone(), self.stop.clone(), self.act.clone());
        let sink: ResultSink = Arc::new(move |cid: &str, r| match r {
            Ok(v) => post_result(&gw, &stop, &act, cid, true, "", "", Some(("eval", v))),
            Err((code, msg)) => post_result(&gw, &stop, &act, cid, false, code, msg, None),
        });
        let ctx = EvalCtx {
            cfg: self.cfg.clone(),
            src: self.idle_sources(),
            tracker: self.idle.clone(),
            stop: self.stop.clone(),
            sink,
            task_timeout: self.eval_task_timeout,
        };
        if let Some(h) = selftrain_eval::start_eval(ctx, cid, body) {
            self.jobs.lock().unwrap().push(h);
        }
    }

    /// The model names this node serves: `allowed_models`, or the default catalog when that list is empty.
    fn allowed_names(&self) -> Vec<String> {
        if self.cfg.allowed_models.is_empty() {
            DEFAULT_CATALOG.iter().map(|m| m.name.to_string()).collect()
        } else {
            self.cfg.allowed_models.clone()
        }
    }

    fn policy(&self, extra: Vec<String>) -> (Policy, Vec<Tag>) {
        let names = self.allowed_names();
        let tags = self.ollama.tags().unwrap_or_default();
        let mut digests = extra;
        digests.extend(
            tags.iter()
                .filter(|t| names.contains(&t.name))
                .map(|t| t.digest.clone()),
        );
        let c = &self.cfg;
        (
            Policy {
                enabled: true,
                mode: c.mode.clone(),
                trusted_gateways: vec![c.gateway_id.clone()],
                allowed_digests: digests,
                max_loaded_models: c.max_loaded_models,
                max_context_tokens: c.max_context_tokens,
                max_gpu_util_pct: c.max_gpu_util_pct,
                max_cpu_util_pct: c.max_cpu_util_pct,
                max_temp_c: c.max_temp_c,
                max_ram_util_pct: c.max_ram_util_pct,
            },
            tags,
        )
    }

    fn result(&self, id: &str, ok: bool, code: &str, msg: &str, extra: Option<(&str, Value)>) {
        post_result(&self.gw, &self.stop, &self.act, id, ok, code, msg, extra);
    }

    pub fn handle_envelope(&self, env: &Value) {
        let id = st(env, "command_id").to_string();
        match self.verifier.verify(env, now_unix()) {
            Ok(cmd) => {
                // SECURITY: a node that did not opt in never runs public-network work (serve_public_network,
                // default false). One gate for every command type, before any handler; the gateway filters
                // too, this is the node's own enforcement (CWE-636, NIST AC-6). Health checks and cancels
                // carry no user data; cancel_run only stops a job.
                let typ = st(&cmd, "type");
                let body = cmd.get(typ).cloned().unwrap_or(Value::Null);
                // Every verified command is recorded once; post_result ends it (metadata only, CWE-200).
                self.act.begin(st(&cmd, "command_id"), typ, &body);
                // ADR-032: the same gate for the master gateway's origin "master" and serve_master (opt-out).
                let origin = st(&body, "origin");
                let refused = (origin == "public_network" && !self.cfg.serve_public_network)
                    || (origin == "master" && !self.cfg.serve_master);
                if refused && typ != "health_check" && typ != "cancel_job" && typ != "cancel_run" {
                    if typ == "run_inference" {
                        self.exec.count("jobs_rejected");
                        self.post_event(
                            st(&body, "job_id"),
                            json!({"type": "error", "error": {"code": "permission_denied", "message": "origin_denied"}}),
                        );
                    }
                    self.result(
                        st(&cmd, "command_id"),
                        false,
                        "permission_denied",
                        "origin_denied",
                        None,
                    );
                    return;
                }
                let cid = st(&cmd, "command_id");
                // SECURITY: idle work (eval_job, train_job) runs only when the operator enabled self_training and
                // listed the kind; refused here before any handler, so the opt-in cannot be bypassed by a gateway that
                // ignores the capabilities report (CWE-636, NIST AC-6). `typ` is the same string the dispatch below
                // matches on, so a type that is not a plain string can neither pass the gate nor reach a handler.
                let (idle_work, allowed) =
                    selftrain::idle_work_allowed(&self.cfg.self_training, typ);
                if idle_work && !allowed {
                    self.result(
                        cid,
                        false,
                        "permission_denied",
                        "self_training_disabled",
                        None,
                    );
                    return;
                }
                match typ {
                    // Forwarded with the original signed envelope, so the runner can verify it itself.
                    "run_job" => self.handle_run_job(env, cid, &body),
                    "cancel_run" => self.handle_cancel_run(env, cid),
                    // Passed the idle-work gate above (self_training enabled, kind eval listed); see selftrain_eval.rs.
                    "eval_job" => self.handle_eval(cid, &body),
                    // A pull or a large load can take minutes: run it on the model worker so heartbeats go on.
                    "load_model" | "unload_model"
                        if self.model_worker_on.load(Ordering::SeqCst) =>
                    {
                        self.enqueue_model(&cmd)
                    }
                    _ => self.handle_command(&cmd),
                }
            }
            Err(code) => {
                let wire = match code {
                    "untrusted_gateway" => "permission_denied",
                    "expired" => "expired",
                    "replay" => "replay",
                    _ => "unauthenticated",
                };
                // SECURITY: an unverified envelope's payload is not trusted: only "unverified" and the code are kept.
                self.act.refused("unverified", wire);
                self.result(&id, false, wire, code, None);
            }
        }
    }

    /// Starts the model worker thread (once): from then on `load_model`/`unload_model` run on it instead of on the
    /// heartbeat loop. It holds the node and ends after shutdown once the queue is empty.
    pub fn start_model_worker(self: &Arc<Self>) {
        let _q = self.model_q.lock().unwrap(); // model_worker_on changes only under this lock
        if self.model_worker_on.swap(true, Ordering::SeqCst) {
            return;
        }
        let n = self.clone();
        std::thread::spawn(move || n.serve_model_commands());
    }

    /// Queues a verified load_model/unload_model for the model worker.
    ///
    /// Security: refuses with resource_exhausted / "model queue full" past `MAX_MODEL_QUEUE` waiting commands (CWE-770,
    /// CWE-400) and with unavailable once shutdown began (NODE-SPEC 11). The command's own policy check runs in
    /// `handle_command` when its turn comes, so it sees what the commands ahead of it loaded or unloaded.
    pub fn enqueue_model(&self, cmd: &Value) {
        let cid = st(cmd, "command_id");
        let mut q = self.model_q.lock().unwrap();
        if self.stop.load(Ordering::SeqCst) || !self.model_worker_on.load(Ordering::SeqCst) {
            drop(q);
            return self.result(cid, false, "unavailable", "shutting down", None);
        }
        if q.len() >= MAX_MODEL_QUEUE {
            drop(q);
            return self.result(cid, false, "resource_exhausted", "model queue full", None);
        }
        q.push_back(cmd.clone());
        self.model_busy.store(true, Ordering::SeqCst);
        drop(q);
        self.model_cv.notify_one();
    }

    /// The model worker: runs queued model commands one at a time, in order, until shutdown with an empty queue.
    fn serve_model_commands(&self) {
        loop {
            let cmd = {
                let mut q = self.model_q.lock().unwrap();
                loop {
                    if let Some(c) = q.pop_front() {
                        break c;
                    }
                    self.model_busy.store(false, Ordering::SeqCst);
                    if self.stop.load(Ordering::SeqCst) {
                        self.model_worker_on.store(false, Ordering::SeqCst);
                        return;
                    }
                    // A timed wait, so the stop flag (set without the lock) is seen within 100 ms.
                    q = self
                        .model_cv
                        .wait_timeout(q, Duration::from_millis(100))
                        .unwrap()
                        .0;
                }
            };
            if self.stop.load(Ordering::SeqCst) {
                // NODE-SPEC 11: once shutdown has begun no model change starts.
                self.result(
                    st(&cmd, "command_id"),
                    false,
                    "unavailable",
                    "shutting down",
                    None,
                );
            } else {
                self.handle_command(&cmd);
            }
        }
    }

    /// True while a model command is queued or running on the model worker.
    pub fn model_busy(&self) -> bool {
        self.model_busy.load(Ordering::SeqCst)
    }

    /// Waits up to `d` for the model worker to finish its queue; true when it did.
    pub fn wait_model_idle(&self, d: Duration) -> bool {
        let end = std::time::Instant::now() + d;
        while self.model_busy() {
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    pub fn handle_command(&self, cmd: &Value) {
        let cid = st(cmd, "command_id");
        let typ = st(cmd, "type");
        let body = cmd
            .get(typ)
            .filter(|b| b.is_object())
            .cloned()
            .unwrap_or(json!({}));
        let op = op_name(typ);
        let digest = match typ {
            "load_model" => st(&body["model"], "digest"),
            "unload_model" => st(&body, "digest"),
            _ => st(&body, "model_digest"),
        }
        .to_string();
        let mut extra = vec![];
        if typ == "load_model"
            && self.cfg.allow_pull
            && !digest.is_empty()
            && self
                .allowed_names()
                .iter()
                .any(|n| n == st(&body["model"], "name"))
        {
            extra.push(digest.clone());
        }
        let (pol, tags) = self.policy(extra);
        let loaded = self.loaded();
        let (u, t, _, live) = self.live_gpus();
        // SECURITY: resource readings and the model size are the node's own, never the gateway's (NODE-SPEC 4).
        let (ram_pct, ram_avail) = crate::mem::ram_status((self.hw.ram_gb * GB) as i64);
        let size = if typ == "load_model" {
            tags.iter()
                .find(|t| t.digest == digest)
                .map(|t| t.size)
                .unwrap_or(0)
        } else {
            0
        };
        let verdict = authorize(
            &pol,
            &PRequest {
                gateway_id: self.cfg.gateway_id.clone(),
                op: op.into(),
                model_digest: digest.clone(),
                context_tokens: body["options"]["context_tokens"].as_f64().unwrap_or(0.0),
                origin: st(&body, "origin").into(),
                model_size_bytes: size,
            },
            &PState {
                loaded: loaded.iter().map(|m| m.digest.clone()).collect(),
                gpu_util_pct: u,
                cpu_util_pct: cpu_util_pct(),
                temp_c: t,
                ram_util_pct: ram_pct,
                mem_free_bytes: crate::mem::mem_free_bytes(
                    ram_avail,
                    (self.hw.ram_gb * GB) as i64,
                    &live,
                ),
            },
        );
        // The backend is unreachable (`crate::breaker`), so no model looks loaded: say why at once, with a code the
        // gateway fails over on, instead of a misleading not_loaded.
        let verdict = if verdict != "ok" && typ == "run_inference" && self.ollama.down() {
            crate::breaker::DOWN
        } else {
            verdict
        };
        if verdict != "ok" {
            let code = match verdict {
                "too_many_models" | "overloaded" | "insufficient_memory" => "resource_exhausted",
                "bad_digest" | "unknown_op" | "context_too_large" => "invalid_argument",
                crate::breaker::DOWN => "unavailable",
                _ => "permission_denied",
            };
            if typ == "run_inference" {
                self.exec.count("jobs_rejected");
                self.post_event(
                    st(&body, "job_id"),
                    json!({"type": "error", "error": {"code": code, "message": verdict}}),
                );
            }
            return self.result(cid, false, code, verdict, None);
        }
        match typ {
            "health_check" => self.result(
                cid,
                true,
                "",
                "",
                Some(("capabilities", self.capabilities())),
            ),
            "cancel_job" => {
                self.exec.cancel(st(&body, "job_id"));
                self.result(cid, true, "", "", None)
            }
            "load_model" => self.load(cid, &body["model"], &tags),
            "unload_model" => {
                if let Some(m) = loaded.iter().find(|m| m.digest == digest) {
                    let _g = self.model_lock.lock().unwrap();
                    if self.ollama.unload(&m.name).is_err() {
                        return self.result(cid, false, "internal", "command failed", None);
                    }
                }
                self.result(cid, true, "", "", None)
            }
            "run_inference" => {
                let job = st(&body, "job_id").to_string();
                let Some(m) = loaded.iter().find(|m| m.digest == digest) else {
                    return;
                };
                if job.is_empty() {
                    return self.result(cid, false, "invalid_argument", "bad job", None);
                }
                // NODE-SPEC 11: once shutdown has begun no job starts, even from the last heartbeat's commands.
                let refused = if self.stop.load(Ordering::SeqCst) {
                    Some("unavailable")
                } else {
                    self.exec.admit(&job)
                };
                if let Some(code) = refused {
                    self.post_event(
                        &job,
                        json!({"type": "error", "error": {"code": code, "message": "busy"}}),
                    );
                    return self.result(cid, false, code, "busy", None);
                }
                joblog::log_accepted(&job, &body); // NODE-SPEC 12: ties this job to the gateway's request id
                self.post_event(&job, json!({"type": "queued"}));
                let (exec, name) = (self.exec.clone(), m.name.clone());
                let h = std::thread::spawn(move || exec.run(&job, &name, body));
                self.jobs.lock().unwrap().push(h);
                self.result(cid, true, "", "", None)
            }
            "embed" => {
                let name = loaded
                    .iter()
                    .find(|m| m.digest == digest)
                    .map(|m| m.name.clone());
                self.handle_embed(cid, &body, name)
            }
            "model_info" => {
                let name = loaded
                    .iter()
                    .find(|m| m.digest == digest)
                    .map(|m| m.name.clone());
                self.handle_model_info(cid, &body, name)
            }
            _ => {}
        }
    }

    /// The `embed` command (NODE-SPEC 3.2); the policy has already passed it as RUN_INFERENCE. Checks the body,
    /// takes an executor slot (so embeds count against max_concurrent_jobs and the rate limit) and answers on a job
    /// thread, which always frees the slot.
    /// SECURITY: bounded input (embed::parse), a job slot (CWE-400), fixed error messages (CWE-209).
    fn handle_embed(&self, cid: &str, body: &Value, name: Option<String>) {
        let Some(name) = name else {
            return self.result(cid, false, "invalid_argument", "model not loaded", None);
        };
        let (rid, req) = match crate::embed::parse(body) {
            Ok(v) => v,
            Err(e) => return self.result(cid, false, e.code, e.msg, None),
        };
        let job = format!("{}{rid}", crate::embed::JOB_PREFIX);
        // NODE-SPEC 11: no new work once shutdown has begun.
        let refused = if self.stop.load(Ordering::SeqCst) {
            Some("unavailable")
        } else {
            self.exec.admit(&job)
        };
        if let Some(code) = refused {
            return self.result(cid, false, code, "busy", None);
        }
        let (exec, ollama, gw, stop, cid) = (
            self.exec.clone(),
            self.ollama.clone(),
            self.gw.clone(),
            self.stop.clone(),
            cid.to_string(),
        );
        let act = self.act.clone();
        let h = std::thread::spawn(move || {
            let want = req["input"].as_array().map_or(0, |a| a.len());
            // SECURITY: the backend's error text is never passed on (CWE-209).
            let out = match ollama.embed(&name, &req) {
                Err(_) => Err(("unavailable", "backend unavailable")),
                Ok(answer) => crate::embed::pack(&answer, want).map_err(|e| (e.code, e.msg)),
            };
            exec.release(&job);
            match out {
                Ok(v) => post_result(&gw, &stop, &act, &cid, true, "", "", Some(("embed", v))),
                Err((code, msg)) => post_result(&gw, &stop, &act, &cid, false, code, msg, None),
            }
        });
        self.jobs.lock().unwrap().push(h);
    }

    /// The `model_info` command (NODE-SPEC 3.2 "Model metadata"); the policy has already passed it as
    /// RUN_INFERENCE. Checks the request id, takes one of `model_info::MAX_RUNNING` slots and answers on its own
    /// thread, which always frees the slot.
    /// SECURITY: bounded concurrency (CWE-770), allow-listed output (`model_info::reduce`), fixed errors (CWE-209).
    fn handle_model_info(&self, cid: &str, body: &Value, name: Option<String>) {
        let Some(name) = name else {
            return self.result(cid, false, "invalid_argument", "model not loaded", None);
        };
        if !crate::model_info::valid_id(body) {
            return self.result(cid, false, "invalid_argument", "bad request_id", None);
        }
        if self.stop.load(Ordering::SeqCst) {
            return self.result(cid, false, "unavailable", "shutting down", None);
        }
        // SECURITY: take a slot only while fewer than MAX_RUNNING run (CWE-770).
        let running = self.model_info_running.clone();
        if running
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < crate::model_info::MAX_RUNNING).then_some(n + 1)
            })
            .is_err()
        {
            return self.result(cid, false, "resource_exhausted", "busy", None);
        }
        let (ollama, gw, stop, cid) = (
            self.ollama.clone(),
            self.gw.clone(),
            self.stop.clone(),
            cid.to_string(),
        );
        let act = self.act.clone();
        let h = std::thread::spawn(move || {
            // SECURITY: the backend's error text is never passed on (CWE-209).
            let out = ollama.show(&name).map(|a| crate::model_info::reduce(&a));
            running.fetch_sub(1, Ordering::SeqCst);
            match out {
                Ok(v) => post_result(
                    &gw,
                    &stop,
                    &act,
                    &cid,
                    true,
                    "",
                    "",
                    Some(("model_info", v)),
                ),
                Err(_) => post_result(
                    &gw,
                    &stop,
                    &act,
                    &cid,
                    false,
                    "unavailable",
                    "backend unavailable",
                    None,
                ),
            }
        });
        self.jobs.lock().unwrap().push(h);
    }

    fn load(&self, cid: &str, model: &Value, tags: &[Tag]) {
        let (digest, name) = (st(model, "digest"), st(model, "name"));
        let _g = self.model_lock.lock().unwrap();
        let mut local = tags
            .iter()
            .find(|t| t.digest == digest)
            .map(|t| t.name.clone());
        if local.is_none() {
            if !self.cfg.allow_pull || name.is_empty() {
                return self.result(cid, false, "invalid_argument", "model not installed", None);
            }
            let (verdict, after) = self.pull(name, tags);
            if verdict == PULL_STOPPED {
                return self.result(cid, false, "unavailable", "shutting down", None);
            }
            if !verdict.is_empty() {
                let (code, msg) = pull_quota::result_of(verdict);
                return self.result(cid, false, code, msg, None);
            }
            local = after
                .into_iter()
                .find(|t| t.name == name && t.digest == digest)
                .map(|t| t.name);
            if local.is_none() {
                return self.result(cid, false, "invalid_argument", "digest mismatch", None);
                // SECURITY: CWE-494
            }
        }
        if self.ollama.load(&local.unwrap()).is_err() {
            return self.result(cid, false, "internal", "command failed", None);
        }
        self.result(
            cid,
            true,
            "",
            "",
            Some(("capabilities", self.capabilities())),
        )
    }

    /// Pulls `name` within the model disk quota (NODE-SPEC section 4.1). The caller holds `model_lock`.
    ///
    /// `tags` is `/api/tags` before the pull. Returns the verdict (`""` = the pull finished inside the quota) and
    /// `/api/tags` after it. Security: refuses without a quota, stops reading (which cancels the download) as soon as
    /// the announced layer sizes would cross the quota, and deletes a finished model that still leaves the installed
    /// models above it (CWE-400, CWE-770).
    fn pull(&self, name: &str, tags: &[Tag]) -> (&'static str, Vec<Tag>) {
        let mut q = PullQuota::new(
            pull_quota::quota_bytes(self.cfg.max_model_disk_gb),
            pull_quota::used_bytes(tags.iter().map(|t| t.size)),
        );
        let v = q.start();
        if !v.is_empty() {
            return (v, tags.to_vec());
        }
        let mut verdict = "";
        let res = self.ollama.pull_stream(name, |ev| {
            if self.stop.load(Ordering::SeqCst) {
                // NODE-SPEC 11: shutdown stops the download at its next progress line.
                verdict = PULL_STOPPED;
                return false;
            }
            verdict = q.feed(&ev);
            verdict.is_empty() // false drops the stream, which cancels the download
        });
        if !verdict.is_empty() {
            return (verdict, tags.to_vec());
        }
        if res.is_err() {
            crate::elog!("model pull failed");
            return (pull_quota::FAILED, tags.to_vec());
        }
        let Ok(after) = self.ollama.tags() else {
            return (pull_quota::FAILED, tags.to_vec());
        };
        let verdict = q.finish(pull_quota::used_bytes(after.iter().map(|t| t.size)));
        if verdict == pull_quota::EXCEEDED && self.ollama.delete(name).is_err() {
            crate::elog!("could not delete a pulled model that exceeds the disk quota");
        }
        (verdict, after)
    }

    pub fn reconcile(&self) {
        let cap = self.cfg.max_loaded_models.min(HARD_MAX_MODELS);
        let mut l = self.loaded();
        if l.len() > cap {
            l.sort_by_key(|m| std::cmp::Reverse(m.size)); // largest first
                                                          // reconcile runs on the heartbeat loop: while a model command holds the lock (a pull can take minutes)
                                                          // skip this round instead of waiting; a later cycle enforces the cap (NODE-SPEC 3.2, model commands).
            let Ok(_g) = self.model_lock.try_lock() else {
                return;
            };
            for m in &l[..l.len() - cap] {
                let _ = self.ollama.unload(&m.name);
            }
        }
    }

    /// Loads one installed, allowed model when Ollama reports none loaded (config `auto_load`).
    ///
    /// The bridge only routes to models a node reports as loaded (`/api/ps`). After the
    /// provider's Ollama restarts nothing is loaded, so without this the node stays online but
    /// unusable. Candidates are `allowed_models` in order, or the recommended models when that
    /// list is empty; the first one in `/api/tags` is loaded on a background thread (a CPU load
    /// can take minutes), at most one at a time.
    ///
    /// Security: never pulls and only loads a model the operator both allowed and installed,
    /// so a gateway cannot use it to make the node fetch or run anything new (NIST SP 800-53
    /// CM-7). Skipped when `max_loaded_models` is 0 so it never fights `reconcile`.
    pub fn auto_load(&self) {
        if !self.cfg.auto_load || self.cfg.max_loaded_models.min(HARD_MAX_MODELS) < 1 {
            return;
        }
        // SECURITY: single-flight guard bounds the work a slow Ollama can cause (CWE-400).
        if self
            .autoload_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let pick = || -> Option<String> {
            if !self.loaded().is_empty() {
                return None;
            }
            let installed: Vec<String> = self
                .ollama
                .tags()
                .ok()?
                .into_iter()
                .map(|t| t.name)
                .collect();
            let candidates = if self.cfg.allowed_models.is_empty() {
                self.recommended()
            } else {
                self.cfg.allowed_models.clone()
            };
            candidates.into_iter().find(|c| installed.contains(c))
        };
        let Some(name) = pick() else {
            self.autoload_busy.store(false, Ordering::SeqCst);
            return;
        };
        let (ollama, lock, busy) = (
            self.ollama.clone(),
            self.model_lock.clone(),
            self.autoload_busy.clone(),
        );
        let h = std::thread::spawn(move || {
            {
                let _g = lock.lock().unwrap();
                // The name comes from the operator's config, not from the network (CWE-117).
                match ollama.load(&name) {
                    Ok(_) => crate::elog!("auto-loaded {name}"),
                    Err(_) => crate::elog!("auto-load failed: {name}"),
                }
            }
            busy.store(false, Ordering::SeqCst);
        });
        self.jobs.lock().unwrap().push(h);
    }

    /// One registration-if-needed + reconcile + heartbeat + command round (no hold; tests and `--once`).
    pub fn cycle(&self) -> Result<(), String> {
        self.cycle_wait(0).map(|_| ())
    }

    /// One round. With `wait` > 0 the heartbeat carries `wait_ms` (instant pickup, NODE-SPEC 4, added to this node
    /// 2026-11-15): a gateway that supports it answers as soon as a command is queued, or after `wait` ms, and says
    /// `held: true`. Housekeeping then runs at most once per heartbeat interval. Returns whether the gateway held the
    /// request and how many commands came back.
    ///
    /// Security: a held request does not delay shutdown (see `held_heartbeat`; CWE-400). Every command is verified by
    /// `handle_envelope` as before, at most 32 per heartbeat.
    pub fn cycle_wait(&self, wait: u64) -> Result<(bool, usize), String> {
        if !self.registered() {
            self.register()?;
        }
        let interval = Duration::from_secs_f64(self.cfg.heartbeat_interval_s.max(0.0));
        let due = {
            let mut last = self.last_housekeeping.lock().unwrap();
            let due = wait == 0 || last.is_none_or(|t| t.elapsed() >= interval);
            if due {
                *last = Some(std::time::Instant::now());
            }
            due
        };
        if due {
            self.reconcile();
            self.auto_load();
            self.refresh_sandbox();
        }
        let mut body = json!({"status": self.worker_status()});
        let resp = if wait > 0 {
            body["wait_ms"] = json!(wait);
            match self.held_heartbeat(body) {
                Some(r) => r.map_err(|e| format!("{e:?}"))?,
                None => return Ok((false, 0)), // shutdown began while the gateway held the request
            }
        } else {
            self.gw
                .authed("/v1/node/heartbeat", &body)
                .map_err(|e| format!("{e:?}"))?
        };
        let held = resp["held"].as_bool() == Some(true);
        let cmds: Vec<Value> = resp["commands"]
            .as_array()
            .into_iter()
            .flatten()
            .take(32)
            .cloned()
            .collect();
        for env in &cmds {
            self.handle_envelope(env);
        }
        Ok((held, cmds.len()))
    }

    /// POSTs a heartbeat the gateway may hold, on its own thread, and waits for the answer while watching `stop`.
    /// Returns `None` when shutdown began first: the request is then abandoned (it ends by itself within the hold,
    /// at most [`MAX_WAIT_MS`], or the gateway client's timeout) and its answer, if any, is dropped unread, so no
    /// command arrives after shutdown began.
    ///
    /// Security: the blocking gateway client (ureq, with the operator's TLS settings) cannot be interrupted from
    /// another thread; running it apart is what keeps a gateway from holding the node's shutdown (CWE-400). A 401
    /// still drops the session (`Gateway::authed`).
    fn held_heartbeat(&self, body: Value) -> Option<Result<Value, HttpErr>> {
        let gw = self.gw.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("held-heartbeat".into())
            .spawn(move || {
                let _ = tx.send(gw.authed("/v1/node/heartbeat", &body));
            });
        if spawned.is_err() {
            // No thread to spare: report a failed cycle; run backs off and tries again (NODE-SPEC 11).
            return Some(Err(HttpErr::Other(
                "cannot start the heartbeat thread".into(),
            )));
        }
        loop {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(r) => return Some(r),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if self.stop.load(Ordering::SeqCst) {
                        return None;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Some(Err(HttpErr::Other("heartbeat thread ended".into())));
                }
            }
        }
    }

    fn sleep(&self, secs: f64) -> bool {
        let end = std::time::Instant::now() + Duration::from_secs_f64(secs);
        while std::time::Instant::now() < end {
            if self.stop.load(Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        !self.stop.load(Ordering::SeqCst)
    }

    /// Loops until shutdown. With once: 0 after a successful cycle, 1 otherwise.
    pub fn run(&self, once: bool) -> i32 {
        // First CPU sample now, so the first heartbeat already reports Windows utilisation (NODE-SPEC 8.1).
        crate::models::prime_cpu_util();
        self.refresh_status();
        if !self.cfg.status_listen.is_empty() && self.start_status().is_err() {
            return 1;
        }
        let mut backoff = 1.0f64;
        let interval = self.cfg.heartbeat_interval_s.max(0.0);
        let wait = if once { 0 } else { wait_ms(interval) }; // --once is one quick round: no hold
        while !self.stop.load(Ordering::SeqCst) {
            let start = std::time::Instant::now();
            let r = self.cycle_wait(wait);
            self.refresh_status();
            if self.stop.load(Ordering::SeqCst) {
                break; // shutdown began during the cycle (a held heartbeat was abandoned)
            }
            let ok = r.is_ok();
            if !ok {
                if once {
                    return 1;
                }
                // NODE-SPEC 11: jittered exponential backoff, 1 s doubling to 60 s.
                if !self.sleep(lifecycle::jittered(backoff)) {
                    break;
                }
                backoff = lifecycle::next_backoff(backoff);
                continue;
            }
            backoff = 1.0;
            if once {
                let hs: Vec<_> = self.jobs.lock().unwrap().drain(..).collect();
                hs.into_iter().for_each(|h| {
                    let _ = h.join();
                });
                // --once also waits for a forwarded run_job, so its result reaches the gateway before exit, and for
                // the model commands it received (as before the model worker existed).
                self.wait_sandbox();
                while self.model_busy() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                return 0;
            }
            // The gateway held the heartbeat (it did the waiting), so the next one goes out at once. A gateway that
            // claims a hold but answers early with no command is treated as not holding: the node sleeps the rest of
            // the interval, so a faulty or hostile gateway cannot make it spin (CWE-400, CWE-835).
            let (held, got) = r.unwrap_or((false, 0));
            let elapsed = start.elapsed().as_secs_f64();
            if held && (got > 0 || elapsed >= interval / 2.0) {
                continue;
            }
            if !self.sleep((interval - elapsed).max(0.0)) {
                break;
            }
        }
        self.drained.store(self.drain(), Ordering::SeqCst);
        0
    }

    /// NODE-SPEC 11 shutdown steps 2-3: stop every job with "unavailable" and wait at most the grace period for them
    /// (and for a background auto-load or an idle eval) to end. The status server thread stops on its own once `stop` is set. True
    /// when nothing is left running, so the threads can be joined.
    /// SECURITY: an auto-load still waiting for Ollama counts like a stuck job, so shutdown never waits for it past
    /// the grace period (CWE-400).
    pub fn drain(&self) -> bool {
        self.exec.shutdown();
        let grace = *self.grace.lock().unwrap();
        let end = std::time::Instant::now() + grace;
        let mut idle = self.exec.wait_idle(grace);
        // An idle eval sees the stop flag within 100 ms and ends its request itself (selftrain_eval.rs).
        // A running pull stops at its next progress line and answers unavailable (the model worker, same bound).
        let background = || {
            self.autoload_busy.load(Ordering::SeqCst)
                || self.eval_busy.load(Ordering::SeqCst)
                || self.model_busy()
        };
        while background() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        idle = idle && !background();
        if !idle {
            crate::elog!(
                "shutdown: {} job(s), a model load or an idle eval still waiting for Ollama, abandoning them",
                self.exec.active_jobs()
            );
        } else {
            self.wait_jobs();
        }
        idle
    }

    /// Asks the node to stop: no further heartbeat; `run` then drains the jobs. Safe from any thread.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Whether the last shutdown ended every job within the grace period.
    pub fn drained(&self) -> bool {
        self.drained.load(Ordering::SeqCst)
    }

    /// Changes the shutdown grace period (tests use a short one).
    pub fn set_shutdown_grace(&self, d: Duration) {
        *self.grace.lock().unwrap() = d;
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }
    pub fn wait_jobs(&self) {
        let hs: Vec<_> = self.jobs.lock().unwrap().drain(..).collect();
        hs.into_iter().for_each(|h| {
            let _ = h.join();
        });
    }

    /// Node status for the loopback status server and `--once` callers (same keys as the other four nodes).
    /// `hardware.gpus` lists each GPU's vendor, model, VRAM and backend; nothing secret is included.
    pub fn status(&self) -> Value {
        let gpus: Vec<Value> = self
            .hw
            .gpus
            .iter()
            .map(|g| json!({"vendor": g.vendor, "model": g.model, "vram_gb": g.vram_gb, "backend": g.backend}))
            .collect();
        json!({"peer_id": self.ident.peer_id, "mode": self.cfg.mode, "registered": self.registered(), "version": VERSION,
            "hardware": {"cpu_cores": self.hw.cpu_cores, "ram_gb": self.hw.ram_gb, "gpus": gpus},
            "loaded": self.loaded().iter().map(|m| m.name.clone()).collect::<Vec<_>>(),
            "counters": *self.exec.counters.lock().unwrap(), "active_jobs": self.exec.active_jobs(),
            // Operator view of the idle detector (loopback only): why the node is or is not idle right now.
            "self_training": self.self_training_status()})
    }

    /// The `self_training` part of `status()`: the switch and the idle detector's last judgement.
    fn self_training_status(&self) -> Value {
        let (ready, blocked, minutes) = self.idle.snapshot();
        json!({"enabled": self.cfg.self_training.enabled, "idle_ready": ready, "idle_blocked_by": blocked,
            "minutes_used_today": minutes})
    }

    /// Stores a fresh `status()` for the status server.
    fn refresh_status(&self) {
        let v = self.status();
        *self.status_snap.lock().unwrap() = v;
    }

    /// Loopback-only status endpoint (GET /healthz, GET /status, GET /activity). /status serves the snapshot from the
    /// last cycle; /activity the activity list (NODE-SPEC 9.1). Other methods on these paths answer 405.
    fn start_status(&self) -> Result<(), String> {
        let (host, _) = self
            .cfg
            .status_listen
            .rsplit_once(':')
            .ok_or("bad status_listen")?;
        if !["127.0.0.1", "localhost", "[::1]", "::1"].contains(&host) {
            return Err("status_listen must be loopback".into()); // SECURITY: CWE-668
        }
        let ln = TcpListener::bind(&self.cfg.status_listen).map_err(|e| e.to_string())?;
        let stop = self.stop.clone();
        let snap = self.status_snap.clone();
        let act = self.act.clone();
        ln.set_nonblocking(true).ok();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match ln.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        // Read until the end of the request headers (a request can arrive in several TCP
                        // segments), at most 1 KiB, within the 2 s read timeout (bounds slow or huge requests).
                        let mut buf = [0u8; 1024];
                        let mut n = 0;
                        while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                            match s.read(&mut buf[n..]) {
                                Ok(0) | Err(_) => break,
                                Ok(k) => n += k,
                            }
                        }
                        let line = String::from_utf8_lossy(&buf[..n])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        // Request line: METHOD SP target SP version; the target splits into path and query.
                        let mut parts = line.split(' ');
                        let method = parts.next().unwrap_or("");
                        let target = parts.next().unwrap_or("");
                        let (path, query) = target.split_once('?').unwrap_or((target, ""));
                        let (code, body) = match (method, path) {
                            ("GET", "/healthz") => ("200 OK", json!({"ok": true})),
                            ("GET", "/status") => ("200 OK", snap.lock().unwrap().clone()),
                            // GET /activity?limit=N (NODE-SPEC 9.1). SECURITY: loopback only, read-only, metadata
                            // only; the limit is a bounded integer (CWE-20, CWE-400).
                            ("GET", "/activity") => {
                                let (data, total) = act.list(activity::parse_limit(query));
                                (
                                    "200 OK",
                                    json!({"object": "list", "data": data, "total": total}),
                                )
                            }
                            // NODE-SPEC 9: no mutation endpoints.
                            (_, "/healthz" | "/status" | "/activity") => {
                                ("405 Method Not Allowed", json!({}))
                            }
                            _ => ("404 Not Found", json!({})),
                        };
                        let b = body.to_string();
                        let _ = write!(s, "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        Ok(())
    }
}

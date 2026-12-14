//! The `eval_job` worker of idle-time self-training (ADR-023 slice S2b, NODE-SPEC section 3.2).
//!
//! Purpose: while the node is idle, run a few short fixed prompts the gateway sends against one model the node holds,
//! at temperature 0, and return the answers. The gateway scores them; the node never judges itself. This is the Rust
//! port of the Go node's `selftrain_eval.go`, the Python node's `selftrain_eval.py` and the TypeScript node's
//! `selftrain_eval.ts`; all four run the shared cases in `spec/vectors.json` (`self_training`).
//!
//! Inputs: a signed `eval_job{job_id, model_digest, tasks[{id, prompt}], max_tokens}` (gateway-signed, still validated
//! here). Outputs: `command_result{ok: true, eval: {model_digest, outputs[{id, text}], duration_ms}}` or an error.
//! Trust boundaries: the prompts are gateway data; the answers are model output (untrusted text: capped, returned as
//! data, never executed or logged).
//!
//! Security controls:
//! - refused before any handler unless the operator enabled `self_training` with kind `eval` (the gate in
//!   `Node::handle_envelope`);
//! - the node must itself be `idle_ready` when the job arrives: every idle condition of `selftrain.rs` has held for
//!   `idle_after_s` and the daily minute budget is not spent. The gateway's belief is never enough (NIST AC-3);
//! - one eval at a time; it honours `allowed_models` and `mode: DISABLED` and evaluates only a model that is already
//!   loaded: an eval never loads or unloads anything, and stops if the model is unloaded meanwhile (NIST AC-6, CM-7;
//!   CWE-636);
//! - bounded work: at most 16 tasks, 1000-byte prompts, 256 tokens per answer, 400 bytes of each answer returned, the
//!   node stops reading after 3200 bytes, and the daily minute budget is charged whatever the outcome (CWE-400,
//!   CWE-770);
//! - preempted at once by real work: an inference job, a sandbox job, a background model load or shutdown ends the
//!   running request within about 100 ms (`aborted` / `preempted` or `shutdown`), well inside `preempt_s`;
//! - stopped when the machine stops being idle: a fresh probe at most every 2 s ends the job with `aborted` /
//!   `idle_lost` when the laptop is unplugged, the time window closes, the temperature cap or the daily budget is
//!   reached. CPU and GPU utilisation are not judged while the job runs, because the job is that load;
//! - each prompt has a 120 s deadline, so a stalled backend cannot hold the worker (NODE-SPEC 11);
//! - no files, no tools, no network beyond the provider Ollama, no sandbox: a plain generation (ADR-004);
//! - the log names the model (escaped as a JSON string, CWE-117) and a fixed outcome token, never a prompt or an
//!   answer (CWE-532; NIST AU-2, AU-3).
//!
//! Dependencies: std and serde_json; the backend request is `abortable.rs`.
use crate::abortable::AbortHandle;
use crate::config::Config;
use crate::executor::Executor;
use crate::ollama::Ollama;
use crate::selftrain::{
    idle_blockers, local_clock, local_day, mono_seconds, IdleConfig, IdleProbe, IdleTracker,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub const EVAL_MAX_TASKS: usize = 16;
pub const EVAL_MAX_PROMPT_BYTES: usize = 1000;
pub const EVAL_MAX_TOKENS: u64 = 256;
pub const EVAL_MAX_ANSWER_BYTES: usize = 400;
/// Longest one generation may take before the eval ends as `unavailable`, in seconds.
pub const EVAL_TASK_TIMEOUT_S: u64 = 120;
/// How often a running eval looks for real work or shutdown; far inside `preempt_s` (minimum 1 s).
pub const EVAL_PREEMPT_POLL_MS: u64 = 100;
/// Idle blockers a running eval causes itself; they do not end it.
pub const EVAL_OWN_LOAD: [&str; 4] = [
    "idle_work",
    "cpu_util",
    "gpu_util",
    "gpu_unknown_model_loaded",
];
/// Idle blockers that mean real work arrived.
const REAL_WORK: [&str; 3] = ["active_jobs", "sandbox_busy", "auto_load"];

/// A validated `eval_job`.
#[derive(Clone, Debug, PartialEq)]
pub struct EvalJob {
    pub digest: String,
    /// `(id, prompt)` in the order the gateway sent them.
    pub tasks: Vec<(String, String)>,
    pub max_tokens: u64,
}

fn id_ok(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Validates the `eval_job` object of a command; None when the body is invalid (the caller answers
/// `invalid_argument`).
///
/// SECURITY: allow-list validation of every field at the trust boundary (CWE-20). Sizes are counted in UTF-8 bytes,
/// like every other node; `max_tokens` must be a whole number (an integral float counts) and strings or booleans are
/// refused (CWE-1287). Unknown keys are ignored.
pub fn parse_eval_job(body: &Value) -> Option<EvalJob> {
    let o = body.as_object()?;
    let digest = o.get("model_digest")?.as_str()?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let tasks = o.get("tasks")?.as_array()?;
    if tasks.is_empty() || tasks.len() > EVAL_MAX_TASKS {
        return None;
    }
    let mt = o.get("max_tokens")?.as_f64()?;
    if !mt.is_finite() || mt.fract() != 0.0 || mt < 1.0 || mt > EVAL_MAX_TOKENS as f64 {
        return None;
    }
    let mut work: Vec<(String, String)> = Vec::with_capacity(tasks.len());
    for t in tasks {
        let t = t.as_object()?;
        let id = t.get("id")?.as_str()?;
        let prompt = t.get("prompt")?.as_str()?;
        if !id_ok(id) || work.iter().any(|(i, _)| i == id) {
            return None;
        }
        if prompt.is_empty() || prompt.len() > EVAL_MAX_PROMPT_BYTES {
            return None;
        }
        work.push((id.to_string(), prompt.to_string()));
    }
    Some(EvalJob {
        digest: digest.to_string(),
        tasks: work,
        max_tokens: mt as u64,
    })
}

/// Turns what the backend generated into the `text` the node returns: trimmed, at most 400 bytes; a character the
/// cut would split is dropped whole, and the result is not trimmed again.
/// SECURITY: the answer is model output, so it is bounded before it leaves the node (CWE-770).
pub fn cap_answer(text: &str) -> String {
    let t = text.trim();
    if t.len() <= EVAL_MAX_ANSWER_BYTES {
        return t.to_string();
    }
    let mut cut = EVAL_MAX_ANSWER_BYTES;
    while !t.is_char_boundary(cut) {
        cut -= 1;
    }
    t[..cut].to_string()
}

/// Why a running eval must stop, given the tokens of a fresh idle probe; "" means keep going. Its own load (its slot,
/// CPU, GPU, its loaded model on a host without a GPU figure) never stops it. Real work gives `preempted`; any other
/// condition that turned false gives `idle_lost`.
pub fn stop_reason(blockers: &[&str]) -> &'static str {
    for b in blockers {
        if EVAL_OWN_LOAD.contains(b) {
            continue;
        }
        return if REAL_WORK.contains(b) {
            "preempted"
        } else {
            "idle_lost"
        };
    }
    ""
}

/// How often a running eval takes a full idle probe, in seconds: half of `preempt_s`, between 0.5 s and 2 s (the
/// probe may start a GPU vendor tool, so it is not taken on every 100 ms poll).
pub fn probe_every_s(preempt_s: f64) -> f64 {
    (preempt_s / 2.0).clamp(0.5, 2.0)
}

/// A test seam that may overwrite host readings of an idle probe (load average, power source).
pub type ProbeHook = Arc<dyn Fn(&mut IdleProbe) + Send + Sync>;

/// Where the node's own idle readings come from. Cheap to clone (shared handles), so the eval thread holds one.
#[derive(Clone)]
pub struct IdleSources {
    pub exec: Arc<Executor>,
    pub ollama: Arc<Ollama>,
    pub sandbox_busy: Arc<AtomicBool>,
    pub autoload_busy: Arc<AtomicBool>,
    /// Set while a model command is queued or running on the model worker (NODE-SPEC 3.2).
    pub model_busy: Arc<AtomicBool>,
    /// Set while an eval runs (one at a time).
    pub eval_busy: Arc<AtomicBool>,
    /// Whether the node has GPUs to ask the vendor tools about.
    pub has_gpus: bool,
    /// The RAM the node reports, in GB (the total for the RAM reading on macOS).
    pub ram_gb: f64,
    pub hook: Option<ProbeHook>,
}

impl IdleSources {
    /// A fresh set of the node's own readings. GPU figures come from the vendor tools already used for admission.
    pub fn probe(&self) -> IdleProbe {
        let gpus = if self.has_gpus {
            crate::models::query_gpus()
        } else {
            vec![]
        };
        let (u, t) = gpus.iter().fold((0.0f64, 0.0f64), |a, g| {
            (a.0.max(g.util_pct), a.1.max(g.temp_c))
        });
        let (ram_pct, _) = crate::mem::ram_status((self.ram_gb * (1u64 << 30) as f64) as i64);
        let (on_battery, age, known) = crate::selftrain::host_idle_readings();
        let (minute, day) = local_clock();
        let mut p = IdleProbe {
            active_jobs: self.exec.active_jobs(),
            sandbox_busy: self.sandbox_busy.load(Ordering::SeqCst),
            auto_load_busy: self.autoload_busy.load(Ordering::SeqCst)
                || self.model_busy.load(Ordering::SeqCst),
            idle_work_busy: self.eval_busy.load(Ordering::SeqCst),
            cpu_util_pct: crate::models::cpu_util_pct(),
            ram_util_pct: ram_pct,
            gpu_util_pct: u,
            gpu_known: !gpus.is_empty(),
            loaded_models: self.ollama.ps().map(|l| l.len()).unwrap_or(0),
            temp_c: t,
            on_battery,
            user_input_age_s: age,
            user_input_known: known,
            minute,
            day,
            mono: mono_seconds(),
            ..IdleProbe::default()
        };
        if let Some(h) = &self.hook {
            h(&mut p); // tests only: replaces host readings with fixed values
        }
        p
    }

    /// True while an inference job, a sandbox job or a background model load is in flight.
    pub fn real_work_busy(&self) -> bool {
        self.exec.active_jobs() > 0
            || self.sandbox_busy.load(Ordering::SeqCst)
            || self.autoload_busy.load(Ordering::SeqCst)
            || self.model_busy.load(Ordering::SeqCst)
    }

    /// Whether the model with `digest` is loaded right now (the node's own /api/ps reading; false when it cannot be
    /// read).
    pub fn loaded(&self, digest: &str) -> bool {
        self.ollama
            .ps()
            .map(|l| l.iter().any(|m| m.digest == digest))
            .unwrap_or(false)
    }
}

/// Posts a command result: `Ok(eval object)` or `Err((code, message))`.
pub type ResultSink = Arc<dyn Fn(&str, Result<Value, (&'static str, &'static str)>) + Send + Sync>;

/// Everything one eval needs, owned, so its thread can outlive the call that started it.
pub struct EvalCtx {
    /// The config as it was when the job arrived.
    pub cfg: Config,
    pub src: IdleSources,
    pub tracker: Arc<IdleTracker>,
    /// The node's shutdown flag.
    pub stop: Arc<AtomicBool>,
    pub sink: ResultSink,
    /// Per-prompt deadline ([`EVAL_TASK_TIMEOUT_S`]; tests shorten it).
    pub task_timeout: Duration,
}

/// Clears the one-eval-at-a-time flag and books the time spent, whatever way the worker thread ends (even a panic).
struct Finish<'a> {
    ctx: &'a EvalCtx,
    start: f64,
}
impl Drop for Finish<'_> {
    fn drop(&mut self) {
        // Whatever the outcome, the time spent counts against the operator's daily budget.
        self.ctx
            .tracker
            .spend(&local_day(), (mono_seconds() - self.start) / 60.0);
        self.ctx.src.eval_busy.store(false, Ordering::SeqCst);
    }
}

impl EvalCtx {
    /// Why running idle work must stop now ("" = keep going). The cheap part runs on every poll: shutdown, or real
    /// work. With `full` it also takes a fresh idle probe. `started` is the job's start in monotonic seconds, so the
    /// minutes it has used so far count against the daily budget before they are booked.
    fn stop_now(&self, full: bool, started: f64) -> &'static str {
        if self.stop.load(Ordering::SeqCst) {
            return "shutdown";
        }
        if self.src.real_work_busy() {
            return "preempted";
        }
        if !full {
            return "";
        }
        let mut p = self.src.probe();
        // The probe took time: other work may have started or the node may be stopping; look again before judging.
        if self.stop.load(Ordering::SeqCst) {
            return "shutdown";
        }
        if self.src.real_work_busy() {
            return "preempted";
        }
        p.minutes_used = self.tracker.minutes() + (mono_seconds() - started) / 60.0;
        stop_reason(&idle_blockers(&IdleConfig::of(&self.cfg), &p))
    }

    fn refuse(&self, cid: &str, code: &'static str, msg: &'static str) -> Option<JoinHandle<()>> {
        (self.sink)(cid, Err((code, msg)));
        None
    }
}

/// Validates an `eval_job` and starts the worker thread, or answers with a refusal. The checks run in the order
/// NODE-SPEC section 3.2 fixes; every refusal is a fixed code and message. Returns the worker's handle when it
/// started (the node joins it at shutdown).
///
/// `cid` is the command id; `body` is the `eval_job` value of the verified command, as decoded.
pub fn start_eval(ctx: EvalCtx, cid: &str, body: &Value) -> Option<JoinHandle<()>> {
    let Some(job) = parse_eval_job(body) else {
        return ctx.refuse(cid, "invalid_argument", "invalid eval_job");
    };
    if ctx.cfg.mode == "DISABLED" {
        return ctx.refuse(cid, "permission_denied", "disabled");
    }
    // The model is resolved from the node's own tag list by digest; the gateway's name is never trusted.
    let tags = match ctx.src.ollama.tags() {
        Ok(t) => t,
        Err(_) => return ctx.refuse(cid, "unavailable", "backend unavailable"),
    };
    let Some(name) = tags
        .into_iter()
        .find(|t| t.digest == job.digest && !t.name.is_empty())
        .map(|t| t.name)
    else {
        return ctx.refuse(cid, "not_found", "model not found");
    };
    if !ctx.cfg.allowed_models.is_empty() && !ctx.cfg.allowed_models.contains(&name) {
        return ctx.refuse(cid, "permission_denied", "model_not_allowed");
    }
    // SECURITY: only a model that is loaded right now is evaluated. An eval never loads a model: loading goes through
    // load_model and its resource admission (NODE-SPEC section 4), and idle work must not change what the node serves.
    if !ctx.src.loaded(&job.digest) {
        return ctx.refuse(cid, "failed_precondition", "model_not_loaded");
    }
    if ctx.src.eval_busy.load(Ordering::SeqCst) {
        return ctx.refuse(cid, "resource_exhausted", "busy");
    }
    // SECURITY: the node must itself be idle_ready right now: its own readings, held for idle_after_s, with the daily
    // minute budget not spent. A gateway that sends early, or too often, is refused here (NIST AC-3, CWE-400).
    let mut p = ctx.src.probe();
    let (ready, _) = ctx.tracker.observe(&IdleConfig::of(&ctx.cfg), &mut p);
    if !ready {
        return ctx.refuse(cid, "resource_exhausted", "not_idle");
    }
    // SECURITY: single-flight flag (CWE-770); a second eval while one runs is refused, not queued.
    if ctx
        .src
        .eval_busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return ctx.refuse(cid, "resource_exhausted", "busy");
    }
    let cid = cid.to_string();
    Some(std::thread::spawn(move || run(ctx, cid, job, name)))
}

/// The worker thread: one prompt after another, checking before each that the node may go on.
fn run(ctx: EvalCtx, cid: String, job: EvalJob, name: String) {
    let start = mono_seconds();
    // The model name is the node's own tag, written as a JSON string so control characters cannot forge a log line
    // (CWE-117); outcomes are fixed tokens; no prompt or answer text is logged (CWE-532).
    let tag = Value::String(name.clone()).to_string();
    crate::elog!(
        "self-training: eval of {tag} started ({} tasks)",
        job.tasks.len()
    );
    let outcome = {
        let _finish = Finish { ctx: &ctx, start };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            work(&ctx, &job, &name, start)
        }))
        .unwrap_or(Err(("internal", "command failed")))
    };
    // The slot is free and the time booked before the gateway hears the outcome, so its next eval is not refused as busy.
    let summary = match &outcome {
        Ok(_) => "completed".to_string(),
        Err((c, m)) => format!("{c} / {m}"),
    };
    crate::elog!(
        "self-training: eval of {tag} ended after {:.3} s: {summary}",
        mono_seconds() - start
    );
    (ctx.sink)(&cid, outcome);
}

fn work(
    ctx: &EvalCtx,
    job: &EvalJob,
    name: &str,
    start: f64,
) -> Result<Value, (&'static str, &'static str)> {
    let mut outs = vec![];
    for (id, prompt) in &job.tasks {
        let why = ctx.stop_now(true, start);
        if !why.is_empty() {
            return Err(("aborted", why));
        }
        // SECURITY: a generate call on an unloaded model would make Ollama load it. If the model was unloaded since
        // the job started (unload_model, an operator, memory pressure) the eval stops instead. The check and the call
        // are not atomic; the window is one request, and the load would still be of an allowed model.
        if !ctx.src.loaded(&job.digest) {
            return Err(("aborted", "model_unloaded"));
        }
        match one(ctx, name, prompt, job.max_tokens, start) {
            One::Text(t) => outs.push(json!({"id": id, "text": t})),
            One::Stopped(why) => return Err(("aborted", why)),
            One::Failed => return Err(("unavailable", "backend unavailable")),
        }
    }
    Ok(json!({"model_digest": job.digest, "outputs": outs,
        "duration_ms": ((mono_seconds() - start) * 1000.0) as u64}))
}

enum One {
    Text(String),
    Stopped(&'static str),
    Failed,
}

/// State one prompt's watcher threads share with the reader.
#[derive(Default)]
struct Watch {
    over: AtomicBool,
    timed_out: AtomicBool,
    probing: AtomicBool,
    why: Mutex<&'static str>,
}

/// Runs one prompt. A watcher thread looks every 100 ms for shutdown, real work and the deadline, and every
/// `probe_every_s(preempt_s)` starts a full idle probe on its own thread (a GPU vendor tool that is slow must not
/// delay the cheap checks). Any reason to stop aborts the request itself, so stopping never waits for the model's
/// next token.
fn one(ctx: &EvalCtx, model: &str, prompt: &str, max_tokens: u64, started: f64) -> One {
    let abort = AbortHandle::new();
    let w = Arc::new(Watch::default());
    let deadline = mono_seconds() + ctx.task_timeout.as_secs_f64();
    let every = probe_every_s(ctx.cfg.self_training.preempt_s as f64);
    // The watcher needs owned handles: the reader below runs on this thread while it runs.
    let shared = Arc::new(EvalCtx {
        cfg: ctx.cfg.clone(),
        src: ctx.src.clone(),
        tracker: ctx.tracker.clone(),
        stop: ctx.stop.clone(),
        sink: ctx.sink.clone(),
        task_timeout: ctx.task_timeout,
    });
    let watcher = {
        let (w, abort, shared) = (w.clone(), abort.clone(), shared.clone());
        std::thread::spawn(move || {
            let mut last_full = mono_seconds();
            let set = |why: &'static str| {
                let mut g = w.why.lock().unwrap_or_else(|e| e.into_inner());
                if g.is_empty() && !w.over.load(Ordering::SeqCst) {
                    *g = why;
                }
                drop(g);
                abort.abort();
            };
            while !w.over.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(EVAL_PREEMPT_POLL_MS));
                if w.over.load(Ordering::SeqCst) {
                    break;
                }
                let now = mono_seconds();
                if now >= deadline {
                    w.timed_out.store(true, Ordering::SeqCst);
                    abort.abort();
                    break;
                }
                let why = shared.stop_now(false, started);
                if !why.is_empty() {
                    set(why);
                    break;
                }
                if now - last_full >= every && !w.probing.swap(true, Ordering::SeqCst) {
                    last_full = now;
                    let (w2, abort2, shared2) = (w.clone(), abort.clone(), shared.clone());
                    // Not joined: a vendor tool that hangs must not hold the eval. It only reads shared handles and,
                    // once the prompt is over, changes nothing.
                    std::thread::spawn(move || {
                        let why = shared2.stop_now(true, started);
                        if !why.is_empty() {
                            let mut g = w2.why.lock().unwrap_or_else(|e| e.into_inner());
                            if g.is_empty() && !w2.over.load(Ordering::SeqCst) {
                                *g = why;
                                drop(g);
                                abort2.abort();
                            }
                        }
                        w2.probing.store(false, Ordering::SeqCst);
                    });
                }
            }
        })
    };
    let mut text = String::new();
    let mut failed = false;
    match ctx
        .src
        .ollama
        .generate_stream(model, prompt, max_tokens, &abort)
    {
        Err(_) => failed = true,
        Ok(mut s) => loop {
            match s.next_value() {
                Ok(Some(v)) => {
                    let Some(o) = v.as_object() else {
                        failed = true; // a line that is not an object is a backend fault, never an answer
                        break;
                    };
                    if let Some(r) = o.get("response").and_then(Value::as_str) {
                        text.push_str(r);
                    }
                    // SECURITY: stop reading once far more than the returned 400 bytes arrived (a backend ignoring
                    // num_predict); dropping the stream closes the connection, which ends the generation.
                    if o.get("done") == Some(&Value::Bool(true))
                        || text.len() >= 8 * EVAL_MAX_ANSWER_BYTES
                    {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    failed = true; // which error is not interesting to the gateway; `why` holds the cause we made
                    break;
                }
            }
        },
    }
    w.over.store(true, Ordering::SeqCst);
    let _ = watcher.join();
    let why = *w.why.lock().unwrap_or_else(|e| e.into_inner());
    if !why.is_empty() {
        return One::Stopped(why);
    }
    if failed || w.timed_out.load(Ordering::SeqCst) {
        return One::Failed;
    }
    One::Text(cap_answer(&text))
}

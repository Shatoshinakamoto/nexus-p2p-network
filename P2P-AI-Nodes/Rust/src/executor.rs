//! Job executor: validation, decompression, rate limiting, streaming from Ollama (NODE-SPEC 3.2, 3.3, 6, 7).
//!
//! Security controls: job admission limits (token bucket, concurrency), prompt size caps, and the output-token cap
//! (`output_token_limit`; NODE-SPEC 7, vectors `max_tokens`), which bounds how long one job can hold the GPU no
//! matter what the gateway asks for (CWE-770, NIST SP 800-53 SC-6).
use crate::compression::{compress_b64, decompress_b64};
use crate::config::Config;
use crate::crypto::sha256_hex;
use crate::ollama::Ollama;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    per_min: f64,
    state: Mutex<(f64, f64)>,
    clock: Box<dyn Fn() -> f64 + Send + Sync>,
}

impl RateLimiter {
    pub fn new(per_min: u32, clock: Option<Box<dyn Fn() -> f64 + Send + Sync>>) -> Self {
        let clock = clock.unwrap_or_else(|| {
            let start = Instant::now();
            Box::new(move || start.elapsed().as_secs_f64())
        });
        let now = clock();
        RateLimiter {
            per_min: per_min as f64,
            state: Mutex::new((per_min as f64, now)),
            clock,
        }
    }
    pub fn allow(&self) -> bool {
        let mut s = self.state.lock().unwrap();
        let now = (self.clock)();
        s.0 = self.per_min.min(s.0 + (now - s.1) * (self.per_min / 60.0));
        s.1 = now;
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Decompresses prompt + files (hash-verified, size-capped) into one prompt string.
/// Number of tokens a job may generate (NODE-SPEC 7, vectors `max_tokens`).
///
/// `options` is the run_inference `options` value (`Value::Null` when absent); `limit` is config
/// `max_output_tokens`. Returns `limit` when `options.max_tokens` is absent or null, else `min(max_tokens, limit)`.
/// Errors (reported as `invalid_argument`) when `options` is not an object or `max_tokens` is not a whole number >= 1.
///
/// SECURITY: the gateway (and the client behind it) chooses max_tokens; the node caps it with its own limit so a
/// huge or negative value (Ollama treats -1 as "no limit") cannot keep the GPU busy forever (CWE-770). Strict types:
/// `true`, `"100"` and `5.5` are refused rather than coerced (CWE-1287). Compared as f64 so 1e30 cannot overflow.
pub fn output_token_limit(options: &Value, limit: u64) -> Result<u64, String> {
    let m = match options {
        Value::Null => return Ok(limit),
        Value::Object(m) => m,
        _ => return Err("options must be an object".into()),
    };
    let v = match m.get("max_tokens") {
        None | Some(Value::Null) => return Ok(limit),
        Some(v) => v,
    };
    let n = match v.as_f64() {
        Some(n) if n.is_finite() && n.fract() == 0.0 => n,
        _ => return Err("options.max_tokens must be a whole number".into()),
    };
    if n < 1.0 {
        return Err("options.max_tokens must be at least 1".into());
    }
    Ok(if n >= limit as f64 { limit } else { n as u64 })
}

/// Backend timings a completed event may carry (NODE-SPEC 3.3): Ollama's model load, prompt evaluation and
/// generation times, in nanoseconds.
pub const BACKEND_TIMING_FIELDS: [&str; 3] =
    ["load_duration", "prompt_eval_duration", "eval_duration"];

/// 2^53-1: the largest whole number every node and gateway language holds exactly.
pub const MAX_TIMING_NS: u64 = (1 << 53) - 1;

/// Largest prompt token count passed on (NODE-SPEC 3.3; CWE-20).
pub const MAX_PROMPT_EVAL_COUNT: u64 = 1_000_000_000;

/// Returns the backend timings of Ollama's final (done) chunk, as integers (NODE-SPEC 3.3). The map holds only the
/// fields that passed the check below; it may be empty (for example when `final_chunk` is not an object).
///
/// SECURITY: the backend's answer is input, so a field is kept only when it is a whole JSON number in
/// [0, 2^53-1]; anything else (negative, fractional, too large, a string, a boolean) is left out rather than
/// clamped or guessed (CWE-20). The gateway range-checks the values again.
pub fn backend_timings(final_chunk: &Value) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    for f in BACKEND_TIMING_FIELDS {
        let n = match &final_chunk[f] {
            // Integers read exactly; a float is accepted only when it is finite, whole and in range.
            Value::Number(num) => num.as_u64().or_else(|| {
                num.as_f64()
                    .filter(|x| {
                        x.is_finite() && x.fract() == 0.0 && *x >= 0.0 && *x <= MAX_TIMING_NS as f64
                    })
                    .map(|x| x as u64)
            }),
            _ => None,
        };
        if let Some(n) = n.filter(|n| *n <= MAX_TIMING_NS) {
            out.insert(f.to_string(), json!(n));
        }
    }
    // The prompt token count, checked like the timings but with its own bound (the Go gateway bills with it).
    let count = &final_chunk["prompt_eval_count"];
    let count = count.as_u64().or_else(|| {
        count
            .as_f64()
            .filter(|x| x.fract() == 0.0 && (0.0..=MAX_PROMPT_EVAL_COUNT as f64).contains(x))
            .map(|x| x as u64)
    });
    if let Some(n) = count.filter(|n| *n <= MAX_PROMPT_EVAL_COUNT) {
        out.insert("prompt_eval_count".to_string(), json!(n));
    }
    // SECURITY: of the backend's stop reasons only the allow-listed word "length" is passed on (CWE-20).
    if final_chunk["done_reason"] == "length" {
        out.insert("done_reason".to_string(), json!("length"));
    }
    out
}

pub fn prepare_prompt(body: &Value, max_dec: usize, max_prompt: usize) -> Result<String, String> {
    let mut out = body["prompt"].as_str().unwrap_or("").to_string();
    if let Some(z) = body["prompt_gzip_b64"].as_str().filter(|z| !z.is_empty()) {
        out =
            String::from_utf8(decompress_b64(z, max_dec)?).map_err(|_| "bad utf-8".to_string())?;
    }
    for f in body["files"].as_array().into_iter().flatten() {
        let data = decompress_b64(f["gzip_b64"].as_str().unwrap_or(""), max_dec)?;
        if let Some(h) = f["sha256"].as_str().filter(|h| !h.is_empty()) {
            if sha256_hex(&data) != h {
                return Err("file hash mismatch".into());
            }
        }
        let name: String = f["name"].as_str().unwrap_or("").chars().take(128).collect();
        out.push_str(&format!(
            "\n\n[file: {}]\n{}",
            name,
            String::from_utf8_lossy(&data)
        ));
    }
    if out.len() > max_prompt {
        return Err("prompt too large".into());
    }
    if body["messages"].as_array().is_none_or(|m| m.is_empty()) && out.trim().is_empty() {
        return Err("empty prompt".into());
    }
    Ok(out)
}

pub type Emit = Box<dyn Fn(&str, Value) + Send + Sync>;

/// Fixed message for each way a running job is stopped (NODE-SPEC 11; no internals, ASVS V7.4).
fn stop_message(code: &str) -> &'static str {
    if code == "unavailable" {
        "node shutting down"
    } else {
        "job cancelled"
    }
}

pub struct Executor {
    cfg: Config,
    ollama: std::sync::Arc<Ollama>,
    emit: Emit,
    pub limiter: RateLimiter,
    /// Admitted jobs: None while running, Some(code) once stopped ("cancelled" or "unavailable").
    active: Mutex<HashMap<String, Option<&'static str>>>,
    /// Set by `shutdown`: every new job is refused.
    closing: std::sync::atomic::AtomicBool,
    pub counters: Mutex<HashMap<&'static str, u64>>,
}

impl Executor {
    pub fn new(cfg: Config, ollama: std::sync::Arc<Ollama>, emit: Emit) -> Self {
        let limiter = RateLimiter::new(cfg.rate_limit_per_min, None);
        let counters = HashMap::from([("jobs_ok", 0), ("jobs_failed", 0), ("jobs_rejected", 0)]);
        Executor {
            cfg,
            ollama,
            emit,
            limiter,
            active: Mutex::new(HashMap::new()),
            closing: std::sync::atomic::AtomicBool::new(false),
            counters: Mutex::new(counters),
        }
    }
    pub fn count(&self, k: &'static str) {
        *self.counters.lock().unwrap().entry(k).or_insert(0) += 1;
    }
    pub fn set_max_concurrent(&mut self, n: usize) {
        self.cfg.max_concurrent_jobs = n;
    }
    /// Returns None when admitted, else the error code ("unavailable" after `shutdown`).
    pub fn admit(&self, id: &str) -> Option<&'static str> {
        if self.closing.load(std::sync::atomic::Ordering::SeqCst) {
            self.count("jobs_rejected");
            return Some("unavailable");
        }
        let mut a = self.active.lock().unwrap();
        if a.len() >= self.cfg.max_concurrent_jobs || a.contains_key(id) || !self.limiter.allow() {
            drop(a);
            self.count("jobs_rejected");
            return Some("resource_exhausted");
        }
        a.insert(id.to_string(), None);
        None
    }
    pub fn cancel(&self, id: &str) {
        if let Some(c) = self.active.lock().unwrap().get_mut(id) {
            *c = Some("cancelled");
        }
    }
    /// NODE-SPEC 11 shutdown step 2: refuse new jobs and stop every admitted one with "unavailable".
    pub fn shutdown(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for c in self.active.lock().unwrap().values_mut() {
            *c = Some("unavailable");
        }
    }
    /// Waits until no job is active, at most `d`; true when idle.
    pub fn wait_idle(&self, d: Duration) -> bool {
        let end = Instant::now() + d;
        while self.active_jobs() > 0 {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }
    /// Why the job was stopped ("cancelled" or "unavailable"), or None while it may run.
    pub fn stop_code(&self, id: &str) -> Option<&'static str> {
        self.active.lock().unwrap().get(id).copied().flatten()
    }
    pub fn is_cancelled(&self, id: &str) -> bool {
        self.stop_code(id).is_some()
    }
    pub fn active_jobs(&self) -> usize {
        self.active.lock().unwrap().len()
    }
    /// Free the slot of a job that did not go through `run` (an `embed` request, crate::embed).
    pub fn release(&self, id: &str) {
        self.active.lock().unwrap().remove(id);
    }
    fn fail(&self, id: &str, code: &str, msg: &str) {
        self.count("jobs_failed");
        (self.emit)(
            id,
            json!({"type": "error", "error": {"code": code, "message": msg}}),
        );
    }

    /// Runs an admitted job to completion and always releases its slot.
    pub fn run(&self, id: &str, model: &str, mut body: Value) {
        self.run_inner(id, model, &mut body);
        self.active.lock().unwrap().remove(id);
    }

    fn run_inner(&self, id: &str, model: &str, body: &mut Value) {
        // Cancelled or shutting down before it started: never call Ollama (NODE-SPEC 11).
        if let Some(c) = self.stop_code(id) {
            return self.fail(id, c, stop_message(c));
        }
        (self.emit)(id, json!({"type": "scheduled"}));
        match prepare_prompt(
            body,
            self.cfg.max_decompressed_bytes,
            self.cfg.max_prompt_bytes,
        ) {
            Ok(p) => body["prompt"] = Value::String(p),
            Err(e) => return self.fail(id, "invalid_argument", &e),
        }
        // SECURITY: checked before Ollama is called; the result is always sent as num_predict (CWE-770).
        let limit = match output_token_limit(&body["options"], self.cfg.max_output_tokens) {
            Ok(n) => n,
            Err(e) => return self.fail(id, "invalid_argument", &e),
        };
        let mut text = String::new();
        let mut pending: Vec<String> = vec![];
        let mut tokens = 0u64;
        let mut last = Instant::now();
        let mut stopped: Option<&'static str> = None;
        // Read from Ollama's done chunk (NODE-SPEC 3.3); empty when the stream ends without one.
        let mut timings = serde_json::Map::new();
        let r = self.ollama.stream(model, body, limit, |ch| {
            if let Some(c) = self.stop_code(id) {
                stopped = Some(c);
                return false;
            }
            let msg = &ch["message"];
            let tok = ch["response"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| msg["content"].as_str())
                .unwrap_or("")
                .to_string();
            if let Some(tc) = msg["tool_calls"].as_array().filter(|a| !a.is_empty()) {
                (self.emit)(id, json!({"type": "token", "token": "", "tool_calls": tc}));
            }
            if !tok.is_empty() {
                text.push_str(&tok);
                pending.push(tok);
                tokens += 1;
            }
            let done = ch["done"].as_bool().unwrap_or(false);
            if pending.len() >= 8
                || (!pending.is_empty() && (last.elapsed() > Duration::from_millis(200) || done))
            {
                (self.emit)(id, json!({"type": "token", "token": pending.join("")}));
                pending.clear();
                last = Instant::now();
            }
            if done {
                if let Some(n) = ch["eval_count"].as_u64() {
                    tokens = n;
                }
                timings = backend_timings(&ch);
                return false;
            }
            // SECURITY: the backend ignored num_predict; stop reading (the response is dropped) so the cap holds.
            if tokens >= limit {
                timings.insert("done_reason".to_string(), json!("length")); // the node itself ends the answer here
            }
            tokens < limit
        });
        if let Some(c) = stopped {
            return self.fail(id, c, stop_message(c));
        }
        if r.is_err() {
            return self.fail(id, "internal", "inference backend error"); // SECURITY: no internals leaked
        }
        if !pending.is_empty() {
            (self.emit)(id, json!({"type": "token", "token": pending.join("")}));
        }
        let raw = text.as_bytes();
        let mut ev =
            json!({"type": "completed", "tokens": tokens, "result_sha256": sha256_hex(raw)});
        if let Value::Object(m) = &mut ev {
            m.extend(timings);
        }
        if self.cfg.compress_results && raw.len() >= self.cfg.compress_min_bytes {
            ev["result_gzip_b64"] = Value::String(compress_b64(raw));
        }
        (self.emit)(id, ev);
        self.count("jobs_ok");
    }
}

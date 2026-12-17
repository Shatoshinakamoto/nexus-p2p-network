//! Job log lines (NODE-SPEC section 12, request attribution), the Rust counterpart of the Go node's `joblog.go`: one
//! line when a run_inference job is accepted, with the job id and the gateway's request id (`gateway_request_id`, the
//! `X-Request-Id` the client got back), and one line when any job's terminal event is posted, with the outcome. With
//! them an operator can follow one request from the client through the gateway's access log to this node.
//!
//! PRC-H-02: with JSON logs on (`--log-json`, via `logjson::set_json`) every line is a JSON object carrying the
//! structured fields `event_id`, `peer_id`, `job_id`, `stage_id`, `model_digest` and the timing fields of the ended
//! line (`duration_ms`, `load_duration_ns`, `prompt_eval_duration_ns`, `eval_duration_ns`, `tokens`), matching the
//! Go and Python nodes. Off by default, so plain text is unchanged.
//!
//! Inputs / trust boundaries: values come from a verified (signed) gateway command but are treated as untrusted text.
//!
//! SECURITY controls:
//!   - CWE-117 / CWE-113: the request id and stage id are kept only when they match `^[A-Za-z0-9._:-]{1,64}$` (checked
//!     by hand, no regex engine); the model digest is kept only when it is 64 lower-case hex; the job id and error
//!     code are cleaned of control and format characters and cut (`activity::clean_text`). Only allow-listed values
//!     are written to the JSON, so a peer-influenced id cannot add a key or break the line.
//!   - CWE-532: only ids, outcome codes and non-negative integer timings, never a prompt, answer, file, tool argument,
//!     key or token (NIST AU-3). The event id is a fresh random id so one record can be named in a report; the timing
//!     numbers come from the terminal event and are only kept when they are safe integers.
//!   - CWE-400: per-job context is bounded to `MAX_CTX` entries; an excess job just logs fewer fields.
//!   - Shared vectors `spec/vectors.json` `job_log` keep all five nodes on the same rule.
//!
//! Dependencies: `serde_json`, `rand` and `hex` (all already used by the node; no new crate is added).
use crate::activity::clean_text;
use crate::logjson;
use rand::Rng;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

static JSON_ON: AtomicBool = AtomicBool::new(false);
static PEER_ID: Mutex<String> = Mutex::new(String::new());

/// The allow-listed ids and digest of a command body, recorded so the ended line can report timing (PRC-H-02, CWE-400).
#[derive(Clone)]
struct Ctx {
    start_ms: u64,
    digest: String,
    stage: String,
    rid: String,
}

const MAX_CTX: usize = 4096;
/// Lazy so the map is built only on first use (a plain `Mutex::new(HashMap::new())` static is not const-stable here).
static CTX: LazyLock<Mutex<HashMap<String, Ctx>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The allow-listed id characters the shared vectors allow for request/stage ids (CWE-117 allow-list).
fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Records the allow-listed ids of an accepted command so the ended line can report timing; drops it afterwards
/// (PRC-H-02, CWE-400: bounded to `MAX_CTX`).
fn note(job: &str, body: &Value) -> Ctx {
    let rid = gateway_request_id(body.get("gateway_request_id")).to_string();
    let mut ctx = Ctx {
        start_ms: now_ms(),
        digest: String::new(),
        stage: String::new(),
        rid: rid.clone(),
    };
    if let Some(d) = body.get("model_digest").and_then(Value::as_str) {
        if d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            ctx.digest = d.to_string();
        }
    }
    if let Some(s) = body.get("stage_id").and_then(Value::as_str) {
        if id_ok(s) {
            ctx.stage = s.to_string();
        }
    }
    {
        let mut m = CTX.lock().unwrap();
        if m.len() < MAX_CTX {
            m.insert(job.to_string(), ctx.clone());
        }
    }
    ctx
}

/// The fresh random event id so one log record can be named in a report (PRC-H-02, CWE-532: not a secret, a label).
fn event_id() -> String {
    let mut b = [0u8; 8];
    rand::thread_rng().fill(&mut b);
    "evt-".to_string() + &hex::encode(b)
}

/// The structured fields (event_id, peer_id, job_id, stage_id, model_digest and the timing fields) for a job log line
/// (PRC-H-02, CWE-532: ids, codes and non-negative integers only — never a prompt, answer, key or token).
fn fields(
    job: &str,
    accepted: Option<&Ctx>,
    ended: Option<&Value>,
    timing: bool,
) -> Vec<(String, Value)> {
    let mut out = vec![
        ("event_id".to_string(), Value::String(event_id())),
        ("peer_id".to_string(), Value::String(peer_id())),
        ("job_id".to_string(), Value::String(clean_text(job, 64))),
    ];
    if let Some(c) = accepted {
        if !c.stage.is_empty() {
            out.push(("stage_id".to_string(), Value::String(c.stage.clone())));
        }
        if !c.digest.is_empty() {
            out.push(("model_digest".to_string(), Value::String(c.digest.clone())));
        }
        if !c.rid.is_empty() {
            out.push((
                "gateway_request_id".to_string(),
                Value::String(c.rid.clone()),
            ));
        }
    }
    if timing {
        if let Some(c) = accepted {
            out.push((
                "duration_ms".to_string(),
                Value::from(now_ms().saturating_sub(c.start_ms)),
            ));
        }
        if let Some(ev) = ended {
            // CWE-532: keep the timing numbers only when they are safe non-negative integers.
            for k in ["load_duration", "prompt_eval_duration", "eval_duration"] {
                if let Some(v) = ev.get(k).and_then(Value::as_u64) {
                    out.push((format!("{k}_ns"), Value::from(v)));
                }
            }
            if let Some(v) = ev.get("tokens").and_then(Value::as_u64) {
                out.push(("tokens".to_string(), Value::from(v)));
            }
        }
    }
    out
}

/// Enables the structured JSON job lines (call once before work starts, with the CLI's `--log-json` decision).
pub fn set_job_json(on: bool) {
    JSON_ON.store(on, Ordering::Relaxed);
}

/// Records this node's peer id for the `peer_id` field of the job records (call once at registration, like Go/Python).
pub fn set_job_peer_id(id: &str) {
    *PEER_ID.lock().unwrap() = if id_ok(id) {
        id.to_string()
    } else {
        String::new()
    };
}

fn peer_id() -> String {
    PEER_ID.lock().unwrap().clone()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The `gateway_request_id` when it is a string the allow-list accepts, else `""` (left out of the line).
pub fn gateway_request_id(v: Option<&Value>) -> &str {
    match v.and_then(Value::as_str) {
        Some(s) if id_ok(s) => s,
        _ => "",
    }
}

/// The plain-text line for an accepted run_inference job (unchanged from before).
pub fn accepted_line(job: &str, body: &Value) -> String {
    let rid = gateway_request_id(body.get("gateway_request_id"));
    format!(
        "job {} accepted (gateway request {})",
        clean_text(job, 64),
        if rid.is_empty() { "-" } else { rid }
    )
}

/// The plain-text line for a job's terminal event (unchanged from before).
pub fn ended_line(job: &str, ev: &Value) -> String {
    let outcome = if ev.get("type").and_then(Value::as_str) == Some("error") {
        let code = ev
            .pointer("/error/code")
            .and_then(Value::as_str)
            .map(|c| clean_text(c, 40))
            .unwrap_or_default();
        format!("error {}", if code.is_empty() { "unknown" } else { &code })
    } else {
        "completed".to_string()
    };
    format!("job {} ended: {}", clean_text(job, 64), outcome)
}

/// Writes the accepted line to stderr, like the node's other log lines. With JSON on it is a structured JSON object
/// (PRC-H-02) instead of the plain text line.
pub fn log_accepted(job: &str, body: &Value) {
    let ctx = note(job, body);
    if JSON_ON.load(Ordering::Relaxed) {
        crate::elog!("{}", accepted_json(job, body, Some(&ctx)));
        return;
    }
    crate::elog!("{}", accepted_line(job, body));
}

/// The structured JSON object for an accepted job (PRC-H-02). `ctx` carries the recorded ids; its `msg` field is the
/// plain-text accepted line so the text and JSON agree.
fn accepted_json(job: &str, body: &Value, ctx: Option<&Ctx>) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    logjson::json_line_ext(
        "info",
        &accepted_line(job, body),
        now.as_secs(),
        now.subsec_millis(),
        &fields(job, ctx, None, false),
    )
}

/// The structured JSON object for an ended job, reading (and dropping) the recorded context (PRC-H-02).
fn ended_json(job: &str, ev: &Value) -> String {
    let ctx_opt = CTX.lock().unwrap().remove(job);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    logjson::json_line_ext(
        "info",
        &ended_line(job, ev),
        now.as_secs(),
        now.subsec_millis(),
        &fields(job, ctx_opt.as_ref(), Some(ev), true),
    )
}

/// Builds both structured JSON records for one job without writing them (PRC-H-02), so a test can assert on the
/// fields directly: `(accepted_json, ended_json)`. `ev` is the terminal event for the ended record.
pub fn job_records(job: &str, body: &Value, ev: &Value) -> (String, String) {
    let ctx = note(job, body);
    let acc = accepted_json(job, body, Some(&ctx));
    let end = ended_json(job, ev);
    (acc, end)
}

/// Writes the ended line to stderr. With JSON on it is a structured JSON object (PRC-H-02).
pub fn log_ended(job: &str, ev: &Value) {
    if JSON_ON.load(Ordering::Relaxed) {
        crate::elog!("{}", ended_json(job, ev));
        return;
    }
    crate::elog!("{}", ended_line(job, ev));
}

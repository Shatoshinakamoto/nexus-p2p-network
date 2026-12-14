//! Job log lines (NODE-SPEC section 12, request attribution), the Rust counterpart of the Go node's `joblog.go`: one
//! line when a run_inference job is accepted, with the job id and the gateway's request id (`gateway_request_id`, the
//! `X-Request-Id` the client got back), and one line when any job's terminal event is posted, with the outcome. With
//! them an operator can follow one request from the client through the gateway's access log to this node.
//!
//! Inputs / trust boundaries: values come from a verified (signed) gateway command but are treated as untrusted text.
//!
//! SECURITY controls:
//!   - CWE-117 / CWE-113: the request id is kept only when it matches `^[A-Za-z0-9._:-]{1,64}$` (checked by hand, no
//!     regex engine); the job id and error code are cleaned of control and format characters and cut
//!     (`activity::clean_text`).
//!   - CWE-532: only ids and outcome codes, never a prompt, answer, file, tool argument, key or token (NIST AU-3).
//!   - Shared vectors `spec/vectors.json` `job_log` keep all five nodes on the same rule.
//!
//! Dependencies: serde_json (already used by the node).
use crate::activity::clean_text;
use serde_json::Value;

/// The `gateway_request_id` when it is a string the allow-list accepts, else `""` (left out).
pub fn gateway_request_id(v: Option<&Value>) -> &str {
    match v.and_then(Value::as_str) {
        Some(s)
            if !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')
                }) =>
        {
            s
        }
        _ => "",
    }
}

/// The line for an accepted run_inference job.
pub fn accepted_line(job: &str, body: &Value) -> String {
    let rid = gateway_request_id(body.get("gateway_request_id"));
    format!(
        "job {} accepted (gateway request {})",
        clean_text(job, 64),
        if rid.is_empty() { "-" } else { rid }
    )
}

/// The line for a job's terminal event: `completed` or the error code.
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

/// Writes the accepted line to stderr, like the node's other log lines.
pub fn log_accepted(job: &str, body: &Value) {
    crate::elog!("{}", accepted_line(job, body));
}

/// Writes the ended line to stderr.
pub fn log_ended(job: &str, ev: &Value) {
    crate::elog!("{}", ended_line(job, ev));
}

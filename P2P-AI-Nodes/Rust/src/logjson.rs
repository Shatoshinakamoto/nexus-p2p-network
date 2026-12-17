//! Opt-in JSON structured logs for the Rust node (PRC-B-17).
//!
//! Purpose: with `--log-json` (or `P2P_NODE_LOG_JSON=1`) every `elog!` call writes one JSON object per line to
//! stderr: `{"ts":RFC 3339 UTC,"level":"info|warn|error","msg":"..."}`. Same flag/env and fields as the Go node.
//! Off by default (plain text, unchanged). Replaces the former `eprintln!` calls in the library.
//! Trust boundary: messages may embed peer-influenced strings.
//! SECURITY: serde_json escapes quotes, backslash and every control character < 0x20; DEL, U+2028 and U+2029 are
//! escaped here too, so one call is always one line (CWE-117, NIST AU-3). Messages are unchanged from the text
//! mode; no new fields, no secrets (CWE-532). Dependencies: serde_json (already used).
use std::sync::atomic::{AtomicBool, Ordering};

static JSON_ON: AtomicBool = AtomicBool::new(false);

/// Switches JSON mode on or off (call once at startup, before work starts).
pub fn set_json(on: bool) {
    JSON_ON.store(on, Ordering::Relaxed);
}

/// True for `--log-json` or an env value of exactly "1" (allow-list; nothing else enables it).
pub fn wanted(flag_on: bool, env: Option<&str>) -> bool {
    flag_on || env == Some("1")
}

/// Level heuristic for the existing messages: "warning:" prefix -> warn, "failed"/"error"/"could not" -> error.
fn level_of(msg: &str) -> &'static str {
    if msg.starts_with("warning") {
        "warn"
    } else if msg.contains("failed") || msg.contains("error") || msg.contains("could not") {
        "error"
    } else {
        "info"
    }
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm), so no time crate is needed.
fn rfc3339(secs: u64, millis: u32) -> String {
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Builds one JSON log line (no trailing newline) for the given time.
pub fn json_line(level: &str, msg: &str, secs: u64, millis: u32) -> String {
    let v = serde_json::json!({"ts": rfc3339(secs, millis), "level": level, "msg": msg});
    // SECURITY: serde_json already escapes < 0x20; also escape DEL and the Unicode line separators (CWE-117).
    v.to_string()
        .replace('\u{7f}', "\\u007f")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Builds one JSON log line with extra allow-listed fields alongside ts/level/msg (PRC-H-02, CWE-532).
/// The caller passes only the fields it computed; this function owns the time stamp and the escaping, so the
/// result is always one line that a structured log collector can parse.
pub fn json_line_ext(
    level: &str,
    msg: &str,
    secs: u64,
    millis: u32,
    fields: &[(String, serde_json::Value)],
) -> String {
    let mut v = serde_json::Map::new();
    v.insert(
        "ts".to_string(),
        serde_json::Value::String(rfc3339(secs, millis)),
    );
    v.insert(
        "level".to_string(),
        serde_json::Value::String(level.to_string()),
    );
    v.insert(
        "msg".to_string(),
        serde_json::Value::String(msg.to_string()),
    );
    for (k, fv) in fields {
        v.insert(k.clone(), fv.clone());
    }
    // SECURITY: serde_json escapes < 0x20; also escape DEL and the Unicode line separators (CWE-117).
    serde_json::Value::Object(v)
        .to_string()
        .replace('\u{7f}', "\\u007f")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Writes one log line to stderr: JSON when enabled, otherwise the message as before.
pub fn emit(msg: &str) {
    if !JSON_ON.load(Ordering::Relaxed) {
        eprintln!("{msg}");
        return;
    }
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    eprintln!(
        "{}",
        json_line(level_of(msg), msg, d.as_secs(), d.subsec_millis())
    );
}

/// Drop-in for `eprintln!` that honours JSON mode.
#[macro_export]
macro_rules! elog {
    ($($arg:tt)*) => { $crate::logjson::emit(&format!($($arg)*)) };
}

//! wait_dag -- bounded loopback client for the Wave N4/N7 WaitDAG & governance gateway routes
//! (NXH-W7-02, `P2P-AI-Gateways/Go/internal/gateway/wave4_api.go`).
//!
//! | Call | Gateway route |
//! |---|---|
//! | [`Admin::wait_dag_import`] | `POST /v1/agent/waits/dag/import` |
//! | [`Admin::wait_dag_export`] | `GET /v1/agent/waits/dag/export?session_id=<id>` |
//! | [`Admin::openlife_eval`] | `POST /v1/governance/openlife-eval` |
//! | [`Admin::canary_probe`] | `POST /v1/governance/canary-probe` |
//! | [`Admin::residency_hhi`] | `POST /v1/governance/residency-hhi` |
//!
//! Inputs and trust boundaries:
//! - The webview passes only the setup folder path (checked by `setup_dir` in `src-tauri`) and either a JSON
//!   request object or a `session_id`. No gateway URL, header, or API key ever crosses IPC (`CWE-918`, `CWE-522`).
//! - Production calls always go through [`Admin`], which pins TLS to the stack's own CA on `127.0.0.1`, disables
//!   proxies and redirects, keeps `admin_key` private in Rust, and rejects plain HTTP (`NIST SC-8`, `CWE-295`).
//!
//! Security controls:
//! - Origin guard (`validate_gateway_origin`): loopback IP literal (`127.0.0.1` or `[::1]`) with explicit port
//!   `1..=65535`, HTTPS only in production, no userinfo/path/query/fragment/backslash (`CWE-918`).
//! - Strict `session_id` allow-list: `1..=128` ASCII `[a-zA-Z0-9._-]`, rejecting `.` and `..` segments, traversal,
//!   CRLF, spaces, and query delimiters, followed by RFC 3986 percent-encoding (`CWE-22`, `CWE-93`, `CWE-20`).
//! - Bounded request and response bodies (`<= 64 KiB`), enforced incrementally while serializing and reading so an
//!   oversized payload never allocates past the ceiling (`CWE-400`).
//! - Uniform `404` status and body (`{"error":{"code":"not_found","message":"Session not found"}}`) on missing or
//!   cross-tenant sessions, discarding the upstream body without reading it (`CWE-639`, `CWE-203`).
//! - Sanitized error payloads: control characters stripped, lengths bounded, raw upstream bodies discarded on
//!   `401`/`403`/`405`/`413`/`5xx` and transport failures (`CWE-117`, `CWE-209`, `CWE-532`).
//! - Dependencies: `ureq`, `serde`, `serde_json` (already in `Cargo.toml`; zero new crates).

use crate::admin::{Admin, AdminError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Hard ceiling for both serialized request bodies and raw response bodies (`64 KiB`, `CWE-400`).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum length of a WaitDAG `session_id` (matches Go `validDAGID` and TS `isValidDagId`).
pub const MAX_SESSION_ID_LEN: usize = 128;
/// Maximum clamped `Retry-After` duration in seconds (matches TS `MAX_RETRY_AFTER_SECS`).
pub const MAX_RETRY_AFTER_SECS: u64 = 60;
/// Maximum length of a sanitized error code forwarded to the webview.
const MAX_ERROR_CODE_LEN: usize = 64;
/// Maximum length of a sanitized error message forwarded to the webview.
const MAX_ERROR_MESSAGE_LEN: usize = 240;
/// Maximum length of a gateway origin URL passed to the origin guard.
const MAX_ORIGIN_LEN: usize = 256;

/// Canonical route paths exposed by `P2P-AI-Gateways/Go/internal/gateway/wave4_api.go`.
pub const WAIT_DAG_IMPORT_PATH: &str = "/v1/agent/waits/dag/import";
pub const WAIT_DAG_EXPORT_PATH: &str = "/v1/agent/waits/dag/export";
pub const OPENLIFE_EVAL_PATH: &str = "/v1/governance/openlife-eval";
pub const CANARY_PROBE_PATH: &str = "/v1/governance/canary-probe";
pub const RESIDENCY_HHI_PATH: &str = "/v1/governance/residency-hhi";

/// Uniform user-visible message returned on every HTTP `404` (`CWE-639`, `CWE-203`).
pub const UNIFORM_NOT_FOUND_MESSAGE: &str = "Session not found";

/// Structured HTTP reply envelope matching `GatewayHttpReply` in `app/src/waitDagGateway.ts`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GatewayHttpReply {
    pub status: u16,
    pub body: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

/// Errors returned locally before or while calling the gateway. Never carries keys or raw bodies (`CWE-209`, `CWE-532`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitDagError {
    /// Setup folder lacks `.env`, `secrets/admin_key`, or `tls/ca/ca.pem`.
    Setup(&'static str),
    /// A caller argument failed local validation before any network request.
    Invalid(&'static str),
    /// Configured gateway origin failed the loopback/HTTPS guard (`CWE-918`).
    InvalidOrigin,
    /// Serialized request body exceeded `64 KiB` (`CWE-400`).
    TooLarge,
    /// Gateway response body exceeded `64 KiB` (`CWE-400`).
    ResponseTooLarge,
    /// Gateway did not answer on loopback or failed TLS verification.
    Unreachable,
    /// Gateway returned malformed or empty JSON on a `2xx` status.
    InvalidResponse,
}

impl fmt::Display for WaitDagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WaitDagError::Setup(msg) | WaitDagError::Invalid(msg) => f.write_str(msg),
            WaitDagError::InvalidOrigin => {
                f.write_str("gateway origin must be an HTTPS loopback IP literal with an explicit port")
            }
            WaitDagError::TooLarge => {
                f.write_str("request too large (413): payload exceeds 64 KiB limit")
            }
            WaitDagError::ResponseTooLarge => {
                f.write_str("gateway response exceeded 64 KiB limit")
            }
            WaitDagError::Unreachable => f.write_str(
                "the gateway does not answer on this computer; press Start, wait a moment and try again",
            ),
            WaitDagError::InvalidResponse => {
                f.write_str("the gateway's answer could not be read")
            }
        }
    }
}

impl std::error::Error for WaitDagError {}

impl From<AdminError> for WaitDagError {
    fn from(err: AdminError) -> Self {
        match err {
            AdminError::Setup(msg) => WaitDagError::Setup(msg),
            AdminError::Invalid(msg) => WaitDagError::Invalid(msg),
            AdminError::Unreachable => WaitDagError::Unreachable,
            AdminError::Status(_) | AdminError::Answer => WaitDagError::InvalidResponse,
        }
    }
}

/// Validates a WaitDAG `session_id`: `1..=128` ASCII `[a-zA-Z0-9._-]`, rejecting `.` and `..` segments
/// (matches Go `validDAGID` and TS `isValidDagId`; `CWE-20`, `CWE-22`, `CWE-93`).
pub fn is_valid_session_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SESSION_ID_LEN {
        return false;
    }
    if id == "." || id.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates `session_id` and returns a fixed error message without echoing untrusted input (`CWE-117`, `CWE-209`).
pub fn validate_session_id(id: &str) -> Result<&str, WaitDagError> {
    if is_valid_session_id(id) {
        Ok(id)
    } else {
        Err(WaitDagError::Invalid(
            "invalid session_id: expected 1..128 ASCII [a-zA-Z0-9._-] without '..' segments",
        ))
    }
}

/// RFC 3986 percent-encoder for query parameter values (keeps only unreserved bytes literal).
pub fn encode_query_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Builds the validated, percent-encoded export route path for `session_id`.
pub fn export_path(session_id: &str) -> Result<String, WaitDagError> {
    let clean = validate_session_id(session_id)?;
    Ok(format!(
        "{WAIT_DAG_EXPORT_PATH}?session_id={}",
        encode_query_component(clean)
    ))
}

/// Validates a production gateway origin (`https://127.0.0.1:<port>` or `https://[::1]:<port>`).
/// Rejects plain HTTP, hostnames (including `localhost`), userinfo, paths, queries, fragments, and non-loopback IPs (`CWE-918`).
pub fn validate_gateway_origin(origin: &str) -> Result<String, WaitDagError> {
    validate_gateway_origin_inner(origin, false)
}

/// Shared origin validator; `allow_http_loopback` is only enabled inside unit tests for local `TcpListener` round-trips.
pub(crate) fn validate_gateway_origin_inner(
    origin: &str,
    allow_http_loopback: bool,
) -> Result<String, WaitDagError> {
    let trimmed = origin.trim();
    let s = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if s.is_empty() || s.len() > MAX_ORIGIN_LEN || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(WaitDagError::InvalidOrigin);
    }
    let (scheme, authority) = s.split_once("://").ok_or(WaitDagError::InvalidOrigin)?;
    if scheme != "https" && !(allow_http_loopback && scheme == "http") {
        return Err(WaitDagError::InvalidOrigin);
    }
    // Reject userinfo, paths, query strings, fragments, and backslashes in the authority.
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return Err(WaitDagError::InvalidOrigin);
    }
    let (formatted_host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (addr_str, after) = rest.split_once(']').ok_or(WaitDagError::InvalidOrigin)?;
        let port = after.strip_prefix(':').ok_or(WaitDagError::InvalidOrigin)?;
        let ip: Ipv6Addr = addr_str.parse().map_err(|_| WaitDagError::InvalidOrigin)?;
        if ip != Ipv6Addr::LOCALHOST {
            return Err(WaitDagError::InvalidOrigin);
        }
        ("[::1]", port)
    } else {
        let (addr_str, port) = authority
            .rsplit_once(':')
            .ok_or(WaitDagError::InvalidOrigin)?;
        // Rust's Ipv4Addr parser rejects hostnames, decimal/octal/hex/shortened IPv4 forms.
        let ip: IpAddr = addr_str.parse().map_err(|_| WaitDagError::InvalidOrigin)?;
        if ip != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Err(WaitDagError::InvalidOrigin);
        }
        ("127.0.0.1", port)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WaitDagError::InvalidOrigin);
    }
    let port: u16 = port_str.parse().map_err(|_| WaitDagError::InvalidOrigin)?;
    if port == 0 {
        return Err(WaitDagError::InvalidOrigin);
    }
    Ok(format!("{scheme}://{formatted_host}:{port}"))
}

/// Checks that `(method, route_path)` matches one of the 5 allowed WaitDAG/governance routes exactly.
pub fn is_allowed_route(method: &str, route_path: &str) -> bool {
    match (method, route_path) {
        ("POST", WAIT_DAG_IMPORT_PATH)
        | ("POST", OPENLIFE_EVAL_PATH)
        | ("POST", CANARY_PROBE_PATH)
        | ("POST", RESIDENCY_HHI_PATH) => true,
        ("GET", p) => {
            const PREFIX: &str = "/v1/agent/waits/dag/export?session_id=";
            match p.strip_prefix(PREFIX) {
                Some(encoded) => {
                    is_valid_session_id(encoded) && encode_query_component(encoded) == encoded
                }
                None => false,
            }
        }
        _ => false,
    }
}

/// Writer that aborts serialization the instant output would exceed `limit` bytes (`CWE-400`).
struct BoundedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl BoundedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.buf.len()) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "bounded buffer exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Ensures `value` is a JSON object and serializes it without ever allocating past `MAX_BODY_BYTES`.
pub fn serialize_bounded_json(value: &Value) -> Result<String, WaitDagError> {
    if !value.is_object() {
        return Err(WaitDagError::Invalid(
            "request payload must be a JSON object",
        ));
    }
    let mut writer = BoundedWriter::new(MAX_BODY_BYTES);
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(WaitDagError::TooLarge);
    }
    String::from_utf8(writer.buf)
        .map_err(|_| WaitDagError::Invalid("request payload must be UTF-8"))
}

/// Reads at most `limit` bytes from `reader`, returning [`WaitDagError::ResponseTooLarge`] if more exist.
pub fn read_bounded_body<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>, WaitDagError> {
    let cap = (limit as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| WaitDagError::InvalidResponse)?;
    if buf.len() > limit {
        return Err(WaitDagError::ResponseTooLarge);
    }
    Ok(buf)
}

/// Parses an integer `Retry-After` header and clamps it to `1..=60` seconds.
pub fn parse_retry_after(raw: Option<&str>) -> Option<u64> {
    let s = raw?.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = s.parse::<u64>().ok()?;
    if secs == 0 {
        return None;
    }
    Some(secs.min(MAX_RETRY_AFTER_SECS))
}

/// Strips control characters and caps length (`CWE-117`, `CWE-400`).
pub fn sanitize_text(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_len)
        .collect()
}

/// Canonical uniform `404` reply emitted for both missing and cross-tenant sessions (`CWE-639`, `CWE-203`).
pub fn uniform_not_found_reply() -> GatewayHttpReply {
    error_reply(404, "not_found", UNIFORM_NOT_FOUND_MESSAGE, None)
}

fn error_reply(
    status: u16,
    code: &str,
    message: &str,
    retry_after_secs: Option<u64>,
) -> GatewayHttpReply {
    GatewayHttpReply {
        status,
        body: json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
        retry_after_secs,
    }
}

fn extract_sanitized_error(
    raw_body: &[u8],
    default_code: &str,
    default_msg: &str,
) -> (String, String) {
    let parsed: Value = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(_) => return (default_code.to_string(), default_msg.to_string()),
    };
    let (raw_code, raw_msg) = match parsed.get("error") {
        Some(Value::Object(inner)) => (
            inner.get("code").and_then(Value::as_str),
            inner.get("message").and_then(Value::as_str),
        ),
        Some(Value::String(msg)) => (
            parsed.get("code").and_then(Value::as_str),
            Some(msg.as_str()),
        ),
        _ => (
            parsed.get("code").and_then(Value::as_str),
            parsed.get("message").and_then(Value::as_str),
        ),
    };
    let code = raw_code
        .map(|c| sanitize_text(c, MAX_ERROR_CODE_LEN))
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| default_code.to_string());
    let msg = raw_msg
        .map(|m| sanitize_text(m, MAX_ERROR_MESSAGE_LEN))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| default_msg.to_string());
    (code, msg)
}

/// Maps an HTTP status, bounded body, and optional `Retry-After` header into [`GatewayHttpReply`].
/// SECURITY: HTTP `404` always returns [`uniform_not_found_reply`], ignoring `raw_body` (`CWE-639`, `CWE-203`).
/// Raw bodies on `401`/`403`/`405`/`413`/`5xx` and unexpected statuses are discarded (`CWE-209`).
pub fn map_gateway_response(
    status: u16,
    raw_body: &[u8],
    retry_after: Option<&str>,
) -> Result<GatewayHttpReply, WaitDagError> {
    if raw_body.len() > MAX_BODY_BYTES {
        return Err(WaitDagError::ResponseTooLarge);
    }
    match status {
        404 => Ok(uniform_not_found_reply()),
        401 => Ok(error_reply(
            401,
            "unauthorized",
            "Authentication required",
            None,
        )),
        403 => Ok(error_reply(403, "forbidden", "Forbidden", None)),
        405 => Ok(error_reply(
            405,
            "method_not_allowed",
            "Method not allowed",
            None,
        )),
        413 => Ok(error_reply(
            413,
            "too_large",
            "Request payload exceeds 64 KiB limit",
            None,
        )),
        429 => {
            let (code, msg) = extract_sanitized_error(
                raw_body,
                "wait_dag_limit_exceeded",
                "Rate or limit exceeded",
            );
            Ok(error_reply(
                429,
                &code,
                &msg,
                parse_retry_after(retry_after),
            ))
        }
        400 => {
            let (code, msg) = extract_sanitized_error(raw_body, "bad_request", "Invalid request");
            Ok(error_reply(400, &code, &msg, None))
        }
        200..=299 => {
            if raw_body.is_empty() {
                return Err(WaitDagError::InvalidResponse);
            }
            let body: Value =
                serde_json::from_slice(raw_body).map_err(|_| WaitDagError::InvalidResponse)?;
            Ok(GatewayHttpReply {
                status,
                body,
                retry_after_secs: None,
            })
        }
        _ => Ok(error_reply(
            status,
            &format!("http_{status}"),
            &format!("Gateway returned HTTP {status}"),
            None,
        )),
    }
}

/// Sends one validated request through a configured `ureq::Agent`.
/// Production calls go exclusively through `Admin::call_wait_dag`, which hardcodes `allow_http_loopback = false`.
pub(crate) fn send_with_agent(
    agent: &ureq::Agent,
    base: &str,
    api_key: &str,
    method: &str,
    route_path: &str,
    body: Option<String>,
    allow_http_loopback: bool,
) -> Result<GatewayHttpReply, WaitDagError> {
    let origin = validate_gateway_origin_inner(base, allow_http_loopback)?;
    if !is_allowed_route(method, route_path) {
        return Err(WaitDagError::Invalid("disallowed gateway route"));
    }
    if let Some(ref b) = body {
        if b.len() > MAX_BODY_BYTES {
            return Err(WaitDagError::TooLarge);
        }
    }
    let url = format!("{origin}{route_path}");
    let auth = format!("Bearer {api_key}");
    let res = match (method, body) {
        ("GET", None) => agent.get(&url).header("Authorization", &auth).call(),
        ("POST", Some(payload)) => agent
            .post(&url)
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .send(payload),
        _ => return Err(WaitDagError::Invalid("disallowed gateway route")),
    };
    // SECURITY: transport errors are reduced to a fixed message so neither URL nor key leaks (CWE-209, CWE-532).
    let mut res = res.map_err(|_| WaitDagError::Unreachable)?;
    let status = res.status().as_u16();
    // SECURITY: on 404 (and fixed-message error statuses), return without reading or branching on the server body
    // so missing and cross-tenant sessions remain indistinguishable (CWE-203, CWE-639, CWE-209).
    if matches!(status, 404 | 401 | 403 | 405 | 413)
        || !(200..=299).contains(&status) && status != 400 && status != 429
    {
        return map_gateway_response(status, &[], None);
    }
    let retry_after = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let raw = read_bounded_body(res.body_mut().as_reader(), MAX_BODY_BYTES)?;
    map_gateway_response(status, &raw, retry_after.as_deref())
}

impl Admin {
    /// Forwards a validated `nexus.wait_state.v1` snapshot to `POST /v1/agent/waits/dag/import`.
    pub fn wait_dag_import(&self, snapshot: &Value) -> Result<GatewayHttpReply, WaitDagError> {
        let body = serialize_bounded_json(snapshot)?;
        self.call_wait_dag("POST", WAIT_DAG_IMPORT_PATH, Some(body))
    }

    /// Exports a tenant-owned snapshot from `GET /v1/agent/waits/dag/export?session_id=<id>`.
    pub fn wait_dag_export(&self, session_id: &str) -> Result<GatewayHttpReply, WaitDagError> {
        let path = export_path(session_id)?;
        self.call_wait_dag("GET", &path, None)
    }

    /// Evaluates OpenLife autonomous guardrails via `POST /v1/governance/openlife-eval`.
    pub fn openlife_eval(&self, request: &Value) -> Result<GatewayHttpReply, WaitDagError> {
        let body = serialize_bounded_json(request)?;
        self.call_wait_dag("POST", OPENLIFE_EVAL_PATH, Some(body))
    }

    /// Records one canary probe via `POST /v1/governance/canary-probe`.
    pub fn canary_probe(&self, request: &Value) -> Result<GatewayHttpReply, WaitDagError> {
        let body = serialize_bounded_json(request)?;
        self.call_wait_dag("POST", CANARY_PROBE_PATH, Some(body))
    }

    /// Evaluates residency pinning and HHI concentration via `POST /v1/governance/residency-hhi`.
    pub fn residency_hhi(&self, request: &Value) -> Result<GatewayHttpReply, WaitDagError> {
        let body = serialize_bounded_json(request)?;
        self.call_wait_dag("POST", RESIDENCY_HHI_PATH, Some(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    const DUMMY_KEY: &str = "dummy-admin-key-not-a-secret-0123456789";

    fn test_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into()
    }

    fn spawn_mock_server(
        expected_key: &'static str,
        status_line: &'static str,
        extra_headers: &'static str,
        response_body: Vec<u8>,
    ) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
        let port = listener.local_addr().expect("local addr").port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut request_line = String::new();
            reader.read_line(&mut request_line).expect("request line");
            let mut auth_seen = false;
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("header line");
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("authorization:") {
                    let val = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                    auth_seen = val == format!("Bearer {expected_key}");
                }
                if let Some(rest) = lower.strip_prefix("content-length:") {
                    content_len = rest.trim().parse::<usize>().unwrap_or(0);
                }
            }
            if content_len > 0 {
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).expect("request body");
            }
            assert!(auth_seen, "missing or wrong Bearer authorization header");
            let header = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
                response_body.len()
            );
            stream.write_all(header.as_bytes()).expect("write header");
            stream.write_all(&response_body).expect("write body");
            stream.flush().expect("flush");
            request_line.trim().to_string()
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    #[test]
    fn origin_guard_enforces_https_loopback_ip_literals() {
        assert_eq!(
            validate_gateway_origin("https://127.0.0.1:8080").unwrap(),
            "https://127.0.0.1:8080"
        );
        assert_eq!(
            validate_gateway_origin("https://127.0.0.1:8443/").unwrap(),
            "https://127.0.0.1:8443"
        );
        assert_eq!(
            validate_gateway_origin("https://[::1]:8080").unwrap(),
            "https://[::1]:8080"
        );

        for bad in [
            "",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "https://localhost:8080",
            "https://example.com:443",
            "https://127.0.0.1.evil.com:8080",
            "https://169.254.169.254:80",
            "https://192.168.1.1:8080",
            "https://0.0.0.0:8080",
            "https://127.0.0.1",
            "https://127.0.0.1:0",
            "https://127.0.0.1:70000",
            "https://user@127.0.0.1:8080",
            "https://127.0.0.1:8080/v1/admin",
            "https://127.0.0.1:8080?x=1",
            "https://127.0.0.1:8080#frag",
            "https://127.0.0.1:8080\\path",
            "https://2130706433:8080",
            "https://0177.0.0.1:8080",
            "file:///etc/passwd",
        ] {
            assert_eq!(
                validate_gateway_origin(bad),
                Err(WaitDagError::InvalidOrigin),
                "expected origin rejected: {bad:?}"
            );
        }

        // Test-mode flag allows plain HTTP strictly on 127.0.0.1 / [::1] literals, still rejects everything else.
        assert_eq!(
            validate_gateway_origin_inner("http://127.0.0.1:18080", true).unwrap(),
            "http://127.0.0.1:18080"
        );
        assert_eq!(
            validate_gateway_origin_inner("http://localhost:18080", true),
            Err(WaitDagError::InvalidOrigin)
        );
        assert_eq!(
            validate_gateway_origin_inner("http://10.0.0.5:18080", true),
            Err(WaitDagError::InvalidOrigin)
        );
    }

    #[test]
    fn session_id_validation_and_encoding_reject_traversal_and_injection() {
        assert!(is_valid_session_id("session-wave7_01.ok"));
        assert!(is_valid_session_id(&"A".repeat(MAX_SESSION_ID_LEN)));
        assert_eq!(
            export_path("session-wave7_01.ok").unwrap(),
            "/v1/agent/waits/dag/export?session_id=session-wave7_01.ok"
        );
        assert_eq!(encode_query_component("a b/c&d"), "a%20b%2Fc%26d");

        for bad in [
            "",
            &"A".repeat(MAX_SESSION_ID_LEN + 1),
            ".",
            "..",
            "a..b",
            "../secret",
            "sess/1",
            "sess\\1",
            "sess\r\nX-Injected: 1",
            "sess\nid",
            "sess\0id",
            "sess&admin=1",
            "sess?x=1",
            "sess#frag",
            "sess%2e%2e",
            "sess id",
        ] {
            assert!(
                !is_valid_session_id(bad),
                "expected invalid session_id: {bad:?}"
            );
            assert!(matches!(export_path(bad), Err(WaitDagError::Invalid(_))));
        }

        assert!(is_allowed_route("POST", WAIT_DAG_IMPORT_PATH));
        assert!(is_allowed_route("POST", OPENLIFE_EVAL_PATH));
        assert!(is_allowed_route("POST", CANARY_PROBE_PATH));
        assert!(is_allowed_route("POST", RESIDENCY_HHI_PATH));
        assert!(is_allowed_route(
            "GET",
            "/v1/agent/waits/dag/export?session_id=session-ci-fanout"
        ));
        assert!(!is_allowed_route("GET", WAIT_DAG_IMPORT_PATH));
        assert!(!is_allowed_route("POST", "/v1/admin/keys"));
        assert!(!is_allowed_route(
            "GET",
            "/v1/agent/waits/dag/export?session_id=ok&extra=1"
        ));
        assert!(!is_allowed_route(
            "GET",
            "/v1/agent/waits/dag/export?session_id=../bad"
        ));
    }

    #[test]
    fn body_cap_enforces_64kib_on_request_and_response() {
        let exact = json!({ "pad": "x".repeat(MAX_BODY_BYTES - 10) });
        let exact_json = serialize_bounded_json(&exact).expect("exact 64 KiB fits");
        assert_eq!(exact_json.len(), MAX_BODY_BYTES);

        let over = json!({ "pad": "x".repeat(MAX_BODY_BYTES) });
        assert_eq!(serialize_bounded_json(&over), Err(WaitDagError::TooLarge));
        assert!(matches!(
            serialize_bounded_json(&json!(["not-an-object"])),
            Err(WaitDagError::Invalid(_))
        ));

        let ok_bytes = vec![b'a'; MAX_BODY_BYTES];
        assert_eq!(
            read_bounded_body(&ok_bytes[..], MAX_BODY_BYTES)
                .unwrap()
                .len(),
            MAX_BODY_BYTES
        );
        let too_big = vec![b'a'; MAX_BODY_BYTES + 1];
        assert_eq!(
            read_bounded_body(&too_big[..], MAX_BODY_BYTES),
            Err(WaitDagError::ResponseTooLarge)
        );
        assert_eq!(
            map_gateway_response(200, &too_big, None),
            Err(WaitDagError::ResponseTooLarge)
        );
    }

    #[test]
    fn uniform_404_and_sanitized_error_mapping() {
        let missing = map_gateway_response(
            404,
            br#"{"error":{"code":"missing_key","message":"no such session in db"}}"#,
            None,
        )
        .unwrap();
        let cross_tenant = map_gateway_response(
            404,
            br#"{"error":{"code":"tenant_mismatch","message":"owned by tenant-b"}}"#,
            None,
        )
        .unwrap();
        let html = map_gateway_response(404, b"<html>404 tenant-secret</html>", None).unwrap();
        assert_eq!(missing, uniform_not_found_reply());
        assert_eq!(missing, cross_tenant);
        assert_eq!(missing, html);
        assert_eq!(missing.status, 404);
        assert_eq!(missing.body["error"]["message"], UNIFORM_NOT_FOUND_MESSAGE);

        let limited = map_gateway_response(
            429,
            br#"{"error":{"code":"wait_dag_limit_exceeded","message":"cap\nhit"}}"#,
            Some("120"),
        )
        .unwrap();
        assert_eq!(limited.status, 429);
        assert_eq!(limited.retry_after_secs, Some(60));
        assert_eq!(limited.body["error"]["message"], "caphit");
        assert_eq!(parse_retry_after(Some("0")), None);
        assert_eq!(parse_retry_after(Some("abc")), None);
        assert_eq!(parse_retry_after(Some("7")), Some(7));

        let unauth = map_gateway_response(401, b"leaked bearer hint", None).unwrap();
        assert_eq!(unauth.body["error"]["code"], "unauthorized");
        assert!(!unauth.body.to_string().contains("leaked"));

        let err500 = map_gateway_response(500, b"stack trace secret", None).unwrap();
        assert_eq!(err500.body["error"]["code"], "http_500");
        assert!(!err500.body.to_string().contains("stack trace"));
    }

    #[test]
    fn loopback_roundtrip_import_export_404_429_and_oversized_response() {
        let agent = test_agent();

        // 1. Export 200 OK round-trip with bearer auth kept out of return value.
        let export_json = br#"{"schema":"nexus.wait_state.v1","session_id":"session-wave7-demo","timers":[],"subtasks":[]}"#.to_vec();
        let (base, srv) = spawn_mock_server(DUMMY_KEY, "200 OK", "", export_json);
        let reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "GET",
            &export_path("session-wave7-demo").unwrap(),
            None,
            true,
        )
        .unwrap();
        let req_line = srv.join().unwrap();
        assert_eq!(
            req_line,
            "GET /v1/agent/waits/dag/export?session_id=session-wave7-demo HTTP/1.1"
        );
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["schema"], "nexus.wait_state.v1");
        assert!(!reply.body.to_string().contains(DUMMY_KEY));

        // 2. Import POST 200 OK round-trip.
        let import_resp = br#"{"ok":true,"session_id":"session-wave7-demo","schema":"nexus.wait_state.v1","snapshot":{"schema":"nexus.wait_state.v1","session_id":"session-wave7-demo","timers":[],"subtasks":[]},"schedule":{"selected_subtask_id":null,"active_timer_count":0,"skipped_interrupting":0,"ready_subtask_ids":[]},"interrupts_foreground":false}"#.to_vec();
        let (base, srv) = spawn_mock_server(DUMMY_KEY, "200 OK", "", import_resp);
        let payload = serialize_bounded_json(&json!({
            "schema": "nexus.wait_state.v1",
            "session_id": "session-wave7-demo",
            "timers": [],
            "subtasks": []
        }))
        .unwrap();
        let reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "POST",
            WAIT_DAG_IMPORT_PATH,
            Some(payload),
            true,
        )
        .unwrap();
        let req_line = srv.join().unwrap();
        assert_eq!(req_line, "POST /v1/agent/waits/dag/import HTTP/1.1");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["ok"], true);

        // 3. Uniform 404 ignores distinct upstream message.
        let (base, srv) = spawn_mock_server(
            DUMMY_KEY,
            "404 Not Found",
            "",
            br#"{"error":{"code":"cross_tenant","message":"owned by other key"}}"#.to_vec(),
        );
        let reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "GET",
            &export_path("session-missing").unwrap(),
            None,
            true,
        )
        .unwrap();
        let _ = srv.join().unwrap();
        assert_eq!(reply, uniform_not_found_reply());

        // 4. 429 forwards clamped Retry-After.
        let (base, srv) = spawn_mock_server(
            DUMMY_KEY,
            "429 Too Many Requests",
            "Retry-After: 90\r\n",
            br#"{"error":{"code":"wait_dag_limit_exceeded","message":"too many timers"}}"#.to_vec(),
        );
        let reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "POST",
            OPENLIFE_EVAL_PATH,
            Some("{}".to_string()),
            true,
        )
        .unwrap();
        let _ = srv.join().unwrap();
        assert_eq!(reply.status, 429);
        assert_eq!(reply.retry_after_secs, Some(60));

        // 5. Response > 64 KiB rejected.
        let oversized = format!("{{\"pad\":\"{}\"}}", "z".repeat(MAX_BODY_BYTES)).into_bytes();
        let (base, srv) = spawn_mock_server(DUMMY_KEY, "200 OK", "", oversized);
        let err = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "POST",
            RESIDENCY_HHI_PATH,
            Some("{}".to_string()),
            true,
        )
        .unwrap_err();
        let _ = srv.join().unwrap();
        assert_eq!(err, WaitDagError::ResponseTooLarge);

        // 6. Canary probe path returns 200 JSON.
        let (base, srv) = spawn_mock_server(
            DUMMY_KEY,
            "200 OK",
            "",
            br#"{"ok":true,"decision":{"service_id":"svc","active_version":"v1","candidate_version":"v2","last_known_good":"v1","failed_probes":0,"max_failed_probes":2,"probe_seq":1,"demoted":false,"state":"healthy","receipt_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#.to_vec(),
        );
        let reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "POST",
            CANARY_PROBE_PATH,
            Some("{}".to_string()),
            true,
        )
        .unwrap();
        let req_line = srv.join().unwrap();
        assert_eq!(req_line, "POST /v1/governance/canary-probe HTTP/1.1");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["decision"]["state"], "healthy");
    }
}

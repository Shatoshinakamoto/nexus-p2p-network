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
//! - Strict `nexus.wait_state.v1` checkpoint validation (`validate_wait_state_checkpoint`, `parse_wait_state_bytes`,
//!   `validate_checkpoint_for_session`) with `deny_unknown_fields`, `1..=900 s` timer bounds, `<= 32` active timers,
//!   `<= 128` stored timers/subtasks, unique IDs, reference integrity, 3-color cycle checks, and uniform cross-tenant
//!   denial (`CWE-20`, `CWE-209`, `CWE-400`, `CWE-639`).
//! - Safe atomic checkpoint file IO (`write_checkpoint_atomic`, `read_checkpoint_file`): rejects relative paths,
//!   `..` traversal, control characters, symlink/junction targets and parents, and payloads over `64 KiB`; writes via
//!   CSPRNG temp file + `create_new` + `sync_all` + `rename` (`0600` on Unix) and reads with handle-based
//!   reparse/`O_NOFOLLOW` verification (`CWE-22`, `CWE-59`, `CWE-367`, `CWE-377`, `CWE-400`, `CWE-522`).
//! - Uniform `404` status and body (`{"error":{"code":"not_found","message":"Session not found"}}`) on missing or
//!   cross-tenant sessions, discarding the upstream body without reading it (`CWE-639`, `CWE-203`).
//! - Sanitized error payloads: control characters stripped, lengths bounded, raw upstream bodies discarded on
//!   `401`/`403`/`405`/`413`/`5xx` and transport failures (`CWE-117`, `CWE-209`, `CWE-532`).
//! - Dependencies: `ureq`, `serde`, `serde_json`, `getrandom` (already in `Cargo.toml`; zero new crates).

use crate::admin::{Admin, AdminError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path};

/// Hard ceiling for both serialized request bodies and raw response bodies (`64 KiB`, `CWE-400`).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Canonical portable WaitDAG checkpoint schema identifier (`NXH-W8-08`).
pub const WAIT_STATE_SCHEMA_V1: &str = "nexus.wait_state.v1";
/// Maximum duration or remaining time for a single WaitDAG timer in seconds (`15 min`).
pub const MAX_DAG_TIMER_SECS: u64 = 900;
/// Maximum concurrent active parallel timers per WaitDAG session (`CWE-400`).
pub const MAX_DAG_ACTIVE_TIMERS: usize = 32;
/// Maximum stored timer records (active + resolved) per WaitDAG checkpoint (`CWE-400`).
pub const MAX_DAG_STORED_TIMERS: usize = 128;
/// Maximum subtasks per WaitDAG checkpoint (`CWE-400`).
pub const MAX_DAG_SUBTASKS: usize = 128;
/// Maximum `depends_on` or `blocked_by_timers` entries per subtask (`CWE-400`).
pub const MAX_DAG_DEPS_PER_SUBTASK: usize = 16;
/// Maximum `wake_on` event IDs per timer (`CWE-400`).
pub const MAX_DAG_WAKE_ON_IDS: usize = 8;
/// Maximum byte length allowed for a checkpoint filesystem path (`CWE-400`).
const MAX_CHECKPOINT_PATH_BYTES: usize = 4096;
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

/// Canonical route paths exposed by `P2P-AI-Gateways/Go/internal/gateway/wave4_api.go` and `dual_ledger.go`.
pub const WAIT_DAG_IMPORT_PATH: &str = "/v1/agent/waits/dag/import";
pub const WAIT_DAG_EXPORT_PATH: &str = "/v1/agent/waits/dag/export";
pub const OPENLIFE_EVAL_PATH: &str = "/v1/governance/openlife-eval";
pub const CANARY_PROBE_PATH: &str = "/v1/governance/canary-probe";
pub const RESIDENCY_HHI_PATH: &str = "/v1/governance/residency-hhi";
pub const DUAL_LEDGER_PATH: &str = "/v1/p2p/ledger/dual";
/// Hard ceiling for `GET /v1/p2p/ledger/dual` response bodies (`2 MiB`, matches `waitDagGateway.ts`).
pub const MAX_DUAL_LEDGER_BODY_BYTES: usize = 2 * 1024 * 1024;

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

/// Reply envelope for picker-first native checkpoint file IPC commands (no filesystem path crosses IPC).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WaitDagCheckpointFileReply {
    pub cancelled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<GatewayHttpReply>,
}

/// Allowed non-interrupting background subtask classes (`Go waitboard.SubtaskKind` parity).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DagSubtaskKind {
    DagRoute,
    P2pMapMerge,
}

/// One bounded WaitTimer entry inside a `nexus.wait_state.v1` checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WaitTimerSpec {
    pub timer_id: String,
    pub duration_secs: u64,
    pub remaining_secs: u64,
    #[serde(default)]
    pub wake_on: Vec<String>,
    pub active: bool,
}

/// One subtask node inside a `nexus.wait_state.v1` checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DagSubtask {
    pub subtask_id: String,
    pub kind: DagSubtaskKind,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub blocked_by_timers: Vec<String>,
    pub priority: u32,
    pub interrupts_foreground: bool,
    pub completed: bool,
}

/// Portable `nexus.wait_state.v1` WaitDAG checkpoint matching Go `WaitDAGSnapshot` and TS `WaitDagSnapshotWire`.
/// SECURITY: `deny_unknown_fields` rejects unexpected fields such as forged `tenant_id` keys (`CWE-20`, `CWE-639`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WaitDagCheckpoint {
    pub schema: String,
    pub session_id: String,
    #[serde(default)]
    pub timers: Vec<WaitTimerSpec>,
    #[serde(default)]
    pub subtasks: Vec<DagSubtask>,
}

/// Result of one non-interrupting scheduling pass (`CCR-1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WaitDagSchedule {
    pub selected_subtask_id: Option<String>,
    pub active_timer_count: usize,
    pub skipped_interrupting: usize,
    pub ready_subtask_ids: Vec<String>,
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

/// Checks that `(method, route_path)` matches one of the allowlisted WaitDAG/governance/dual-ledger routes exactly.
pub fn is_allowed_route(method: &str, route_path: &str) -> bool {
    match (method, route_path) {
        ("POST", WAIT_DAG_IMPORT_PATH)
        | ("POST", OPENLIFE_EVAL_PATH)
        | ("POST", CANARY_PROBE_PATH)
        | ("POST", RESIDENCY_HHI_PATH)
        | ("GET", DUAL_LEDGER_PATH) => true,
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

fn validate_unique_id_list(
    ids: &mut [String],
    max_len: usize,
    too_many_err: &'static str,
    invalid_err: &'static str,
    dup_err: &'static str,
) -> Result<(), WaitDagError> {
    if ids.len() > max_len {
        return Err(WaitDagError::Invalid(too_many_err));
    }
    let mut seen = BTreeSet::new();
    for id in ids.iter() {
        if !is_valid_session_id(id) {
            return Err(WaitDagError::Invalid(invalid_err));
        }
        if !seen.insert(id.as_str()) {
            return Err(WaitDagError::Invalid(dup_err));
        }
    }
    ids.sort();
    Ok(())
}

/// Validates and canonicalizes a `nexus.wait_state.v1` checkpoint in place (sorted timers/subtasks/lists).
/// SECURITY: enforces exact schema, `1..=900 s` timer bounds, `<= 32` active timers, `<= 128` stored timers/subtasks,
/// unique ASCII IDs, reference integrity, and bounded 3-color cycle detection with fixed errors (`CWE-20`, `CWE-209`,
/// `CWE-400`).
pub fn validate_wait_state_checkpoint(
    checkpoint: &mut WaitDagCheckpoint,
) -> Result<(), WaitDagError> {
    if checkpoint.schema != WAIT_STATE_SCHEMA_V1 {
        return Err(WaitDagError::Invalid("schema must be nexus.wait_state.v1"));
    }
    if !is_valid_session_id(&checkpoint.session_id) {
        return Err(WaitDagError::Invalid("invalid_session_id"));
    }
    if checkpoint.timers.len() > MAX_DAG_STORED_TIMERS {
        return Err(WaitDagError::Invalid("wait_dag_limit_exceeded"));
    }
    if checkpoint.subtasks.len() > MAX_DAG_SUBTASKS {
        return Err(WaitDagError::Invalid("subtask_limit_exceeded_128"));
    }

    let mut timer_ids = BTreeSet::new();
    let mut active_count = 0usize;
    for t in &mut checkpoint.timers {
        if !is_valid_session_id(&t.timer_id) {
            return Err(WaitDagError::Invalid("invalid_timer_id"));
        }
        if t.duration_secs == 0 {
            return Err(WaitDagError::Invalid("duration_must_be_positive"));
        }
        if t.duration_secs > MAX_DAG_TIMER_SECS || t.remaining_secs > MAX_DAG_TIMER_SECS {
            return Err(WaitDagError::Invalid("duration_exceeds_max_900s"));
        }
        if t.remaining_secs > t.duration_secs {
            return Err(WaitDagError::Invalid(
                "remaining_secs exceeds duration_secs",
            ));
        }
        validate_unique_id_list(
            &mut t.wake_on,
            MAX_DAG_WAKE_ON_IDS,
            "wake_on exceeds max 8",
            "invalid_wake_on_id",
            "duplicate_wake_on_id",
        )?;
        if !timer_ids.insert(t.timer_id.clone()) {
            return Err(WaitDagError::Invalid("duplicate_timer_id"));
        }
        if t.active {
            active_count += 1;
        }
    }
    // SECURITY: hard cap of 32 concurrent active timers prevents fan-out exhaustion (CWE-400).
    if active_count > MAX_DAG_ACTIVE_TIMERS {
        return Err(WaitDagError::Invalid("parallel_timer_limit_exceeded_32"));
    }

    let mut subtask_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in &mut checkpoint.subtasks {
        if !is_valid_session_id(&s.subtask_id) {
            return Err(WaitDagError::Invalid("invalid_subtask_id"));
        }
        validate_unique_id_list(
            &mut s.depends_on,
            MAX_DAG_DEPS_PER_SUBTASK,
            "depends_on exceeds max 16",
            "invalid_depends_on_id",
            "duplicate_depends_on_id",
        )?;
        validate_unique_id_list(
            &mut s.blocked_by_timers,
            MAX_DAG_DEPS_PER_SUBTASK,
            "blocked_by_timers exceeds max 16",
            "invalid_blocked_by_timer_id",
            "duplicate_blocked_by_timer_id",
        )?;
        if s.depends_on.iter().any(|d| d == &s.subtask_id) {
            return Err(WaitDagError::Invalid("wait_dag_cycle_detected"));
        }
        if subtask_deps
            .insert(s.subtask_id.clone(), s.depends_on.clone())
            .is_some()
        {
            return Err(WaitDagError::Invalid("duplicate_subtask_id"));
        }
    }

    // Verify all depends_on and blocked_by_timers references resolve (fail-closed).
    for s in &checkpoint.subtasks {
        for dep in &s.depends_on {
            if !subtask_deps.contains_key(dep) {
                return Err(WaitDagError::Invalid("wait_dag_unknown_reference"));
            }
        }
        for tid in &s.blocked_by_timers {
            if !timer_ids.contains(tid) {
                return Err(WaitDagError::Invalid("wait_dag_unknown_reference"));
            }
        }
    }

    // Bounded 3-color cycle detection across <= 128 subtasks.
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    fn dfs<'a>(
        id: &'a str,
        deps: &'a BTreeMap<String, Vec<String>>,
        color: &mut BTreeMap<&'a str, u8>,
    ) -> Result<(), WaitDagError> {
        color.insert(id, 1);
        if let Some(list) = deps.get(id) {
            for dep in list {
                match color.get(dep.as_str()).copied().unwrap_or(0) {
                    1 => return Err(WaitDagError::Invalid("wait_dag_cycle_detected")),
                    0 => dfs(dep.as_str(), deps, color)?,
                    _ => {}
                }
            }
        }
        color.insert(id, 2);
        Ok(())
    }
    for id in subtask_deps.keys() {
        if color.get(id.as_str()).copied().unwrap_or(0) == 0 {
            dfs(id.as_str(), &subtask_deps, &mut color)?;
        }
    }

    checkpoint
        .timers
        .sort_by(|a, b| a.timer_id.cmp(&b.timer_id));
    checkpoint
        .subtasks
        .sort_by(|a, b| a.subtask_id.cmp(&b.subtask_id));
    Ok(())
}

/// Parses, strictly validates (`deny_unknown_fields`, trailing tokens rejected), and canonicalizes checkpoint JSON bytes.
/// SECURITY: enforces `<= 64 KiB` ceiling before parsing and never echoes raw input or field names (`CWE-209`, `CWE-400`).
pub fn parse_wait_state_bytes(raw: &[u8]) -> Result<WaitDagCheckpoint, WaitDagError> {
    if raw.is_empty() {
        return Err(WaitDagError::Invalid("empty checkpoint payload"));
    }
    if raw.len() > MAX_BODY_BYTES {
        return Err(WaitDagError::ResponseTooLarge);
    }
    let mut checkpoint: WaitDagCheckpoint = serde_json::from_slice(raw)
        .map_err(|_| WaitDagError::Invalid("invalid wait_state checkpoint format"))?;
    validate_wait_state_checkpoint(&mut checkpoint)?;
    Ok(checkpoint)
}

/// Validates and canonicalizes a `serde_json::Value` as a `nexus.wait_state.v1` checkpoint.
pub fn parse_wait_state_value(value: &Value) -> Result<WaitDagCheckpoint, WaitDagError> {
    let encoded = serialize_bounded_json(value)?;
    parse_wait_state_bytes(encoded.as_bytes())
}

/// Verifies a checkpoint belongs to `expected_session_id`, returning uniform `"Session not found"` on mismatch
/// so cross-tenant or cross-session details never leak (`CWE-203`, `CWE-209`, `CWE-639`).
pub fn validate_checkpoint_for_session(
    checkpoint: &WaitDagCheckpoint,
    expected_session_id: &str,
) -> Result<(), WaitDagError> {
    if !is_valid_session_id(expected_session_id) || checkpoint.session_id != expected_session_id {
        return Err(WaitDagError::Invalid(UNIFORM_NOT_FOUND_MESSAGE));
    }
    Ok(())
}

/// Serializes a validated, canonicalized checkpoint strictly within `MAX_BODY_BYTES` (`64 KiB`).
pub fn serialize_wait_state_checkpoint(
    checkpoint: &WaitDagCheckpoint,
) -> Result<String, WaitDagError> {
    let mut canonical = checkpoint.clone();
    validate_wait_state_checkpoint(&mut canonical)?;
    let mut writer = BoundedWriter::new(MAX_BODY_BYTES);
    if serde_json::to_writer(&mut writer, &canonical).is_err() {
        return Err(WaitDagError::TooLarge);
    }
    String::from_utf8(writer.buf)
        .map_err(|_| WaitDagError::Invalid("checkpoint payload must be UTF-8"))
}

/// Wakes active timers matching `event_id` early, setting `active = false` and `remaining_secs = 0`.
pub fn wake_wait_dag_timers(
    checkpoint: &mut WaitDagCheckpoint,
    event_id: &str,
) -> Result<Vec<String>, WaitDagError> {
    if !is_valid_session_id(event_id) {
        return Err(WaitDagError::Invalid("invalid_wake_on_id"));
    }
    let mut woken = Vec::new();
    for t in &mut checkpoint.timers {
        if t.active && t.wake_on.iter().any(|ev| ev == event_id) {
            t.active = false;
            t.remaining_secs = 0;
            woken.push(t.timer_id.clone());
        }
    }
    woken.sort();
    Ok(woken)
}

/// Selects the highest-priority ready sibling subtask that does not interrupt the foreground (`CCR-1`).
pub fn schedule_non_interrupting_subtask(checkpoint: &WaitDagCheckpoint) -> WaitDagSchedule {
    let mut timers = BTreeMap::new();
    let mut active_timer_count = 0usize;
    for t in &checkpoint.timers {
        timers.insert(t.timer_id.as_str(), t);
        if t.active {
            active_timer_count += 1;
        }
    }
    let mut subtasks = BTreeMap::new();
    for s in &checkpoint.subtasks {
        subtasks.insert(s.subtask_id.as_str(), s);
    }

    let mut skipped_interrupting = 0usize;
    let mut ready: Vec<&DagSubtask> = Vec::new();
    for s in &checkpoint.subtasks {
        if s.completed {
            continue;
        }
        let deps_done = s
            .depends_on
            .iter()
            .all(|dep| subtasks.get(dep.as_str()).is_some_and(|d| d.completed));
        let timers_clear = s
            .blocked_by_timers
            .iter()
            .all(|tid| timers.get(tid.as_str()).is_some_and(|t| !t.active));
        if !deps_done || !timers_clear {
            continue;
        }
        if s.interrupts_foreground {
            skipped_interrupting += 1;
            continue;
        }
        ready.push(s);
    }

    ready.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.subtask_id.cmp(&b.subtask_id))
    });
    let selected_subtask_id = ready.first().map(|s| s.subtask_id.clone());
    let mut ready_subtask_ids: Vec<String> = ready.iter().map(|s| s.subtask_id.clone()).collect();
    ready_subtask_ids.sort();
    WaitDagSchedule {
        selected_subtask_id,
        active_timer_count,
        skipped_interrupting,
        ready_subtask_ids,
    }
}

/// Validates a checkpoint filesystem path: absolute, bounded, no control characters, no `.` or `..` segments,
/// and has both parent directory and file name (`CWE-22`, `CWE-158`, `CWE-400`).
pub fn validate_checkpoint_path(path: &Path) -> Result<&Path, WaitDagError> {
    let raw = path.as_os_str();
    if raw.is_empty() || raw.len() > MAX_CHECKPOINT_PATH_BYTES {
        return Err(WaitDagError::Invalid("invalid checkpoint path"));
    }
    if path.to_string_lossy().chars().any(|c| c.is_control()) {
        return Err(WaitDagError::Invalid("invalid checkpoint path"));
    }
    if !path.is_absolute() {
        return Err(WaitDagError::Invalid("checkpoint path must be absolute"));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(WaitDagError::Invalid(
            "checkpoint path must not contain traversal segments",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(WaitDagError::Invalid("invalid checkpoint path"))?;
    if path.file_name().is_none() || parent == path {
        return Err(WaitDagError::Invalid("invalid checkpoint path"));
    }
    Ok(parent)
}

fn ensure_parent_not_symlink(parent: &Path) -> Result<(), WaitDagError> {
    let meta = fs::symlink_metadata(parent)
        .map_err(|_| WaitDagError::Invalid("checkpoint folder cannot be accessed"))?;
    // SECURITY: reject symlinked/junction parent directories (CWE-59).
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WaitDagError::Invalid(
            "checkpoint folder must not be a symlink",
        ));
    }
    Ok(())
}

fn ensure_target_not_symlink(path: &Path) -> Result<(), WaitDagError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            // SECURITY: reject symlink targets (including dangling symlinks) and non-regular files (CWE-59).
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WaitDagError::Invalid(
                    "checkpoint target must be a regular file",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(WaitDagError::Invalid(
            "checkpoint target cannot be inspected",
        )),
    }
}

/// Atomically writes a validated `nexus.wait_state.v1` checkpoint via CSPRNG temp file + `sync_all` + `rename`.
///
/// Security: refuses relative paths, `..` traversal, symlink/junction parents, and symlink/non-regular targets
/// (`CWE-22`, `CWE-59`, `CWE-367`, `CWE-377`). Temp files are created with `create_new` (`0600` on Unix, `CWE-522`)
/// and cleaned up on error. Error strings never include paths or tenant data (`CWE-209`).
pub fn write_checkpoint_atomic(
    path: &Path,
    checkpoint: &WaitDagCheckpoint,
) -> Result<(), WaitDagError> {
    let parent = validate_checkpoint_path(path)?;
    let encoded = serialize_wait_state_checkpoint(checkpoint)?;
    ensure_parent_not_symlink(parent)?;
    ensure_target_not_symlink(path)?;

    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|_| WaitDagError::Invalid("checkpoint temp file creation failed"))?;
    let mut suffix = String::with_capacity(16);
    for byte in rnd {
        suffix.push_str(&format!("{byte:02x}"));
    }
    let tmp = parent.join(format!(".wait-state-{suffix}.tmp"));

    let mut opts = OpenOptions::new();
    // SECURITY: create_new refuses to follow or reuse any pre-existing file at the temp path (CWE-59, CWE-377).
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only permissions on Unix (CWE-522).
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|_| WaitDagError::Invalid("checkpoint write failed"))?;
    let write_res = file
        .write_all(encoded.as_bytes())
        .and_then(|_| file.sync_all());
    drop(file);
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(WaitDagError::Invalid("checkpoint write failed"));
    }

    // Re-check parent and target immediately before rename to narrow TOCTOU window (CWE-367, CWE-59).
    if let Err(err) =
        ensure_parent_not_symlink(parent).and_then(|_| ensure_target_not_symlink(path))
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(WaitDagError::Invalid("checkpoint write failed"));
    }
    #[cfg(unix)]
    {
        if let Ok(dir_handle) = fs::File::open(parent) {
            let _ = dir_handle.sync_all();
        }
    }
    Ok(())
}

/// Opens a checkpoint file refusing symlinks/reparse points atomically where OS flags are available, then verifies
/// metadata on the opened handle before returning it (`CWE-59`, `CWE-367`, `CWE-400`).
fn open_checkpoint_no_symlink(path: &Path) -> Result<fs::File, WaitDagError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (WinBase.h): open a symlink/junction itself so handle metadata catches it.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW from asm-generic/fcntl.h (00400000 octal).
        opts.custom_flags(0x0002_0000);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW from arm64 asm/fcntl.h (00100000 octal).
        opts.custom_flags(0x0000_8000);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW from Darwin sys/fcntl.h.
        opts.custom_flags(0x0000_0100);
    }
    let file = opts
        .open(path)
        .map_err(|_| WaitDagError::Invalid("checkpoint file cannot be opened"))?;
    let meta = file
        .metadata()
        .map_err(|_| WaitDagError::Invalid("checkpoint file cannot be inspected"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(WaitDagError::Invalid(
            "checkpoint target must be a regular file",
        ));
    }
    if meta.len() > MAX_BODY_BYTES as u64 {
        return Err(WaitDagError::ResponseTooLarge);
    }
    Ok(file)
}

/// Reads and strictly validates a `nexus.wait_state.v1` checkpoint file (`<= 64 KiB`, symlink-refusing).
///
/// Security: validates path (`CWE-22`), checks parent and target with `symlink_metadata`, opens with
/// `FILE_FLAG_OPEN_REPARSE_POINT` (Windows) or `O_NOFOLLOW` (Linux/macOS), re-verifies the opened handle's metadata
/// (`CWE-59`, `CWE-367`), bounds reads to `64 KiB` (`CWE-400`), and never leaks paths or tenant data (`CWE-209`).
pub fn read_checkpoint_file(path: &Path) -> Result<WaitDagCheckpoint, WaitDagError> {
    let parent = validate_checkpoint_path(path)?;
    ensure_parent_not_symlink(parent)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|_| WaitDagError::Invalid("checkpoint file cannot be opened"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(WaitDagError::Invalid(
            "checkpoint target must be a regular file",
        ));
    }
    if meta.len() > MAX_BODY_BYTES as u64 {
        return Err(WaitDagError::ResponseTooLarge);
    }
    let file = open_checkpoint_no_symlink(path)?;
    let raw = read_bounded_body(file, MAX_BODY_BYTES)?;
    parse_wait_state_bytes(&raw)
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
    map_gateway_response_with_limit(status, raw_body, retry_after, MAX_BODY_BYTES)
}

/// Variant of [`map_gateway_response`] enforcing a caller-specified response byte ceiling (`CWE-400`).
pub fn map_gateway_response_with_limit(
    status: u16,
    raw_body: &[u8],
    retry_after: Option<&str>,
    max_bytes: usize,
) -> Result<GatewayHttpReply, WaitDagError> {
    if raw_body.len() > max_bytes {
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
#[allow(dead_code)]
pub(crate) fn send_with_agent(
    agent: &ureq::Agent,
    base: &str,
    api_key: &str,
    method: &str,
    route_path: &str,
    body: Option<String>,
    allow_http_loopback: bool,
) -> Result<GatewayHttpReply, WaitDagError> {
    send_with_agent_with_limit(
        agent,
        base,
        api_key,
        method,
        route_path,
        body,
        allow_http_loopback,
        MAX_BODY_BYTES,
    )
}

/// Variant of [`send_with_agent`] accepting an explicit bounded response ceiling (`CWE-400`).
/// Production calls go exclusively through `Admin::call_wait_dag_with_limit`, which hardcodes `allow_http_loopback = false`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_with_agent_with_limit(
    agent: &ureq::Agent,
    base: &str,
    api_key: &str,
    method: &str,
    route_path: &str,
    body: Option<String>,
    allow_http_loopback: bool,
    max_resp_bytes: usize,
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
        return map_gateway_response_with_limit(status, &[], None, max_resp_bytes);
    }
    let retry_after = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let raw = read_bounded_body(res.body_mut().as_reader(), max_resp_bytes)?;
    map_gateway_response_with_limit(status, &raw, retry_after.as_deref(), max_resp_bytes)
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

    /// Fetches live dual-ledger status and receipt counts via `GET /v1/p2p/ledger/dual` (`2 MiB` cap, `NXH-W8-02`).
    pub fn dual_ledger(&self) -> Result<GatewayHttpReply, WaitDagError> {
        self.call_wait_dag_with_limit("GET", DUAL_LEDGER_PATH, None, MAX_DUAL_LEDGER_BODY_BYTES)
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

    // Canonical wait_state_v1 vectors mirrored inline from docs/standards/fixtures/cross-language-contracts-v1.json
    // so standalone nexus-p2p-network CI executes them without monorepo paths.
    fn canonical_valid_parallel_checkpoint() -> WaitDagCheckpoint {
        WaitDagCheckpoint {
            schema: WAIT_STATE_SCHEMA_V1.to_string(),
            session_id: "sess-alpha-01".to_string(),
            timers: vec![
                WaitTimerSpec {
                    timer_id: "t-ci-build".to_string(),
                    duration_secs: 300,
                    remaining_secs: 180,
                    wake_on: vec!["ci_build_done".to_string()],
                    active: true,
                },
                WaitTimerSpec {
                    timer_id: "t-mcp-scrape".to_string(),
                    duration_secs: 900,
                    remaining_secs: 840,
                    wake_on: vec!["scrape_ready".to_string(), "user_abort".to_string()],
                    active: true,
                },
            ],
            subtasks: vec![
                DagSubtask {
                    subtask_id: "sub-blocked-merge".to_string(),
                    kind: DagSubtaskKind::P2pMapMerge,
                    depends_on: vec![],
                    blocked_by_timers: vec!["t-ci-build".to_string()],
                    priority: 100,
                    interrupts_foreground: false,
                    completed: false,
                },
                DagSubtask {
                    subtask_id: "sub-fg-noisy".to_string(),
                    kind: DagSubtaskKind::DagRoute,
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 99,
                    interrupts_foreground: true,
                    completed: false,
                },
                DagSubtask {
                    subtask_id: "sub-ready-docs".to_string(),
                    kind: DagSubtaskKind::DagRoute,
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 50,
                    interrupts_foreground: false,
                    completed: false,
                },
            ],
        }
    }

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).expect("csprng");
        let mut hex = String::with_capacity(16);
        for b in rnd {
            hex.push_str(&format!("{b:02x}"));
        }
        let dir = std::env::temp_dir().join(format!("p2p-wait-dag-{tag}-{hex}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[cfg(unix)]
    fn create_file_symlink(original: &Path, link: &Path) -> io::Result<()> {
        std::os::unix::fs::symlink(original, link)
    }

    #[cfg(unix)]
    fn create_dir_symlink(original: &Path, link: &Path) -> io::Result<()> {
        std::os::unix::fs::symlink(original, link)
    }

    #[cfg(windows)]
    fn create_file_symlink(original: &Path, link: &Path) -> io::Result<()> {
        std::os::windows::fs::symlink_file(original, link)
    }

    #[cfg(windows)]
    fn create_dir_symlink(original: &Path, link: &Path) -> io::Result<()> {
        std::os::windows::fs::symlink_dir(original, link)
    }

    #[test]
    fn canonical_cross_language_wait_state_vectors_and_negative_cases() {
        let mut cp = canonical_valid_parallel_checkpoint();
        validate_wait_state_checkpoint(&mut cp).expect("canonical valid case");

        // Before wake: sub-fg-noisy skipped (CCR-1), sub-ready-docs selected.
        let before = schedule_non_interrupting_subtask(&cp);
        assert_eq!(
            before.selected_subtask_id.as_deref(),
            Some("sub-ready-docs")
        );
        assert_eq!(before.active_timer_count, 2);
        assert_eq!(before.skipped_interrupting, 1);

        // Early wake_on cancels t-ci-build and unblocks sub-blocked-merge.
        let woken = wake_wait_dag_timers(&mut cp, "ci_build_done").expect("wake event");
        assert_eq!(woken, vec!["t-ci-build".to_string()]);
        let after = schedule_non_interrupting_subtask(&cp);
        assert_eq!(
            after.selected_subtask_id.as_deref(),
            Some("sub-blocked-merge")
        );
        assert_eq!(after.active_timer_count, 1);
        assert_eq!(after.skipped_interrupting, 1);

        // Negative vector: timer_over_15m_cap (901 s).
        let over_900 = json!({
            "schema": "nexus.wait_state.v1",
            "session_id": "sess-alpha-01",
            "timers": [{
                "timer_id": "t-too-long",
                "duration_secs": 901,
                "remaining_secs": 901,
                "wake_on": [],
                "active": true
            }],
            "subtasks": []
        });
        assert_eq!(
            parse_wait_state_value(&over_900),
            Err(WaitDagError::Invalid("duration_exceeds_max_900s"))
        );

        // Negative vector: timer_zero_duration (0 s).
        let zero_dur = json!({
            "schema": "nexus.wait_state.v1",
            "session_id": "sess-alpha-01",
            "timers": [{
                "timer_id": "t-zero",
                "duration_secs": 0,
                "remaining_secs": 0,
                "wake_on": [],
                "active": true
            }],
            "subtasks": []
        });
        assert_eq!(
            parse_wait_state_value(&zero_dur),
            Err(WaitDagError::Invalid("duration_must_be_positive"))
        );

        // Negative vector: too_many_parallel_timers (33rd active timer).
        let timers_33: Vec<Value> = (0..33)
            .map(|i| {
                json!({
                    "timer_id": format!("t-{i}"),
                    "duration_secs": 60,
                    "remaining_secs": 60,
                    "wake_on": [],
                    "active": true
                })
            })
            .collect();
        let too_many_timers = json!({
            "schema": "nexus.wait_state.v1",
            "session_id": "sess-alpha-01",
            "timers": timers_33,
            "subtasks": []
        });
        assert_eq!(
            parse_wait_state_value(&too_many_timers),
            Err(WaitDagError::Invalid("parallel_timer_limit_exceeded_32"))
        );

        // Negative vector: interrupting_only_skipped.
        let fg_only = parse_wait_state_value(&json!({
            "schema": "nexus.wait_state.v1",
            "session_id": "sess-alpha-01",
            "timers": [],
            "subtasks": [{
                "subtask_id": "fg-only",
                "kind": "dag_route",
                "depends_on": [],
                "blocked_by_timers": [],
                "priority": 100,
                "interrupts_foreground": true,
                "completed": false
            }]
        }))
        .expect("valid fg-only checkpoint");
        let fg_decision = schedule_non_interrupting_subtask(&fg_only);
        assert_eq!(fg_decision.selected_subtask_id, None);
        assert_eq!(fg_decision.skipped_interrupting, 1);

        // Negative vector: subtask cap > 128.
        let subtasks_129: Vec<Value> = (0..129)
            .map(|i| {
                json!({
                    "subtask_id": format!("s-{i}"),
                    "kind": "dag_route",
                    "depends_on": [],
                    "blocked_by_timers": [],
                    "priority": 1,
                    "interrupts_foreground": false,
                    "completed": false
                })
            })
            .collect();
        assert_eq!(
            parse_wait_state_value(&json!({
                "schema": "nexus.wait_state.v1",
                "session_id": "sess-alpha-01",
                "timers": [],
                "subtasks": subtasks_129
            })),
            Err(WaitDagError::Invalid("subtask_limit_exceeded_128"))
        );

        // Duplicate timer ID and duplicate subtask ID rejected.
        assert_eq!(
            parse_wait_state_value(&json!({
                "schema": "nexus.wait_state.v1",
                "session_id": "sess-alpha-01",
                "timers": [
                    { "timer_id": "t-dup", "duration_secs": 30, "remaining_secs": 30, "wake_on": [], "active": true },
                    { "timer_id": "t-dup", "duration_secs": 60, "remaining_secs": 60, "wake_on": [], "active": false }
                ],
                "subtasks": []
            })),
            Err(WaitDagError::Invalid("duplicate_timer_id"))
        );
        assert_eq!(
            parse_wait_state_value(&json!({
                "schema": "nexus.wait_state.v1",
                "session_id": "sess-alpha-01",
                "timers": [],
                "subtasks": [
                    { "subtask_id": "s-dup", "kind": "dag_route", "depends_on": [], "blocked_by_timers": [], "priority": 1, "interrupts_foreground": false, "completed": false },
                    { "subtask_id": "s-dup", "kind": "dag_route", "depends_on": [], "blocked_by_timers": [], "priority": 2, "interrupts_foreground": false, "completed": false }
                ]
            })),
            Err(WaitDagError::Invalid("duplicate_subtask_id"))
        );

        // Cross-tenant deny: forged tenant_id field rejected without echoing tenant name (CWE-209).
        let forged_err = parse_wait_state_bytes(
            br#"{"schema":"nexus.wait_state.v1","session_id":"sess-alpha-01","tenant_id":"tenant-secret-beta","timers":[],"subtasks":[]}"#,
        )
        .unwrap_err();
        assert!(!forged_err.to_string().contains("tenant-secret-beta"));

        // Cross-tenant / cross-session deny returns uniform message without echoing session id.
        let mismatch_err =
            validate_checkpoint_for_session(&fg_only, "sess-other-tenant").unwrap_err();
        assert_eq!(
            mismatch_err,
            WaitDagError::Invalid(UNIFORM_NOT_FOUND_MESSAGE)
        );
        assert!(!mismatch_err.to_string().contains("sess-alpha-01"));
        assert!(!mismatch_err.to_string().contains("sess-other-tenant"));

        // Bad schema, cycle, and unknown ref rejected.
        assert!(parse_wait_state_value(&json!({
            "schema": "nexus.wait_state.v99",
            "session_id": "sess-alpha-01",
            "timers": [],
            "subtasks": []
        }))
        .is_err());
        assert_eq!(
            parse_wait_state_value(&json!({
                "schema": "nexus.wait_state.v1",
                "session_id": "sess-alpha-01",
                "timers": [],
                "subtasks": [{
                    "subtask_id": "s-bad-ref",
                    "kind": "dag_route",
                    "depends_on": [],
                    "blocked_by_timers": ["missing-timer"],
                    "priority": 1,
                    "interrupts_foreground": false,
                    "completed": false
                }]
            })),
            Err(WaitDagError::Invalid("wait_dag_unknown_reference"))
        );
        assert_eq!(
            parse_wait_state_value(&json!({
                "schema": "nexus.wait_state.v1",
                "session_id": "sess-alpha-01",
                "timers": [],
                "subtasks": [
                    { "subtask_id": "a", "kind": "dag_route", "depends_on": ["b"], "blocked_by_timers": [], "priority": 1, "interrupts_foreground": false, "completed": false },
                    { "subtask_id": "b", "kind": "dag_route", "depends_on": ["a"], "blocked_by_timers": [], "priority": 1, "interrupts_foreground": false, "completed": false }
                ]
            })),
            Err(WaitDagError::Invalid("wait_dag_cycle_detected"))
        );
    }

    #[test]
    fn checkpoint_export_file_read_import_roundtrip_preserves_timers_and_wake_routes() {
        let dir = make_temp_dir("roundtrip");
        let ckpt_path = dir.join("sess-alpha-01.wait-state.json");
        let agent = test_agent();

        // 1. Export from mock gateway.
        let mut expected = canonical_valid_parallel_checkpoint();
        validate_wait_state_checkpoint(&mut expected).unwrap();
        let export_bytes = serialize_wait_state_checkpoint(&expected)
            .unwrap()
            .into_bytes();
        let (base, srv) = spawn_mock_server(DUMMY_KEY, "200 OK", "", export_bytes);
        let export_reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "GET",
            &export_path("sess-alpha-01").unwrap(),
            None,
            true,
        )
        .unwrap();
        let _ = srv.join().unwrap();
        assert_eq!(export_reply.status, 200);

        // 2. Validate + atomic write to disk.
        let exported_cp = parse_wait_state_value(&export_reply.body).unwrap();
        validate_checkpoint_for_session(&exported_cp, "sess-alpha-01").unwrap();
        write_checkpoint_atomic(&ckpt_path, &exported_cp).unwrap();

        // Overwriting an existing regular checkpoint file works atomically.
        write_checkpoint_atomic(&ckpt_path, &exported_cp).unwrap();

        // 3. Read back from disk and verify timers, wake_on, and non-interrupting schedule.
        let mut restored = read_checkpoint_file(&ckpt_path).unwrap();
        assert_eq!(restored, expected);
        let pre_wake = schedule_non_interrupting_subtask(&restored);
        assert_eq!(
            pre_wake.selected_subtask_id.as_deref(),
            Some("sub-ready-docs")
        );
        assert_eq!(pre_wake.active_timer_count, 2);
        assert_eq!(pre_wake.skipped_interrupting, 1);

        // 4. Import back to mock gateway.
        let import_body = serialize_wait_state_checkpoint(&restored).unwrap();
        let mock_import_resp = json!({
            "ok": true,
            "session_id": restored.session_id,
            "schema": WAIT_STATE_SCHEMA_V1,
            "snapshot": restored,
            "schedule": pre_wake,
            "interrupts_foreground": false
        })
        .to_string()
        .into_bytes();
        let (base, srv) = spawn_mock_server(DUMMY_KEY, "200 OK", "", mock_import_resp);
        let import_reply = send_with_agent(
            &agent,
            &base,
            DUMMY_KEY,
            "POST",
            WAIT_DAG_IMPORT_PATH,
            Some(import_body),
            true,
        )
        .unwrap();
        let _ = srv.join().unwrap();
        assert_eq!(import_reply.status, 200);
        assert_eq!(import_reply.body["interrupts_foreground"], false);

        // 5. Early wake_on cancels t-ci-build and releases sub-blocked-merge.
        let woken = wake_wait_dag_timers(&mut restored, "ci_build_done").unwrap();
        assert_eq!(woken, vec!["t-ci-build".to_string()]);
        let post_wake = schedule_non_interrupting_subtask(&restored);
        assert_eq!(
            post_wake.selected_subtask_id.as_deref(),
            Some("sub-blocked-merge")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_io_refuses_traversal_relative_oversize_and_symlinks() {
        let dir = make_temp_dir("io-sec");
        let cp = canonical_valid_parallel_checkpoint();

        // Relative path and '..' traversal refused without echoing path (CWE-22, CWE-209).
        let rel = Path::new("relative-secret.json");
        let rel_err = write_checkpoint_atomic(rel, &cp).unwrap_err();
        assert!(!rel_err.to_string().contains("relative-secret"));
        assert!(read_checkpoint_file(rel).is_err());

        let traversal = dir.join("sub").join("..").join("secret-escape.json");
        let trav_err = write_checkpoint_atomic(&traversal, &cp).unwrap_err();
        assert!(!trav_err.to_string().contains("secret-escape"));
        assert!(read_checkpoint_file(&traversal).is_err());

        // Oversize > 64 KiB file refused on read (CWE-400).
        let huge_path = dir.join("oversize.json");
        fs::write(&huge_path, vec![b'a'; MAX_BODY_BYTES + 1]).expect("write huge file");
        assert_eq!(
            read_checkpoint_file(&huge_path),
            Err(WaitDagError::ResponseTooLarge)
        );

        // Directory target refused on write and read.
        let sub_dir = dir.join("real-dir");
        fs::create_dir_all(&sub_dir).expect("create subdir");
        assert!(write_checkpoint_atomic(&sub_dir, &cp).is_err());
        assert!(read_checkpoint_file(&sub_dir).is_err());

        // Symlink target, dangling symlink target, and symlink parent directory refused (CWE-59).
        let real_file = dir.join("real-target.json");
        write_checkpoint_atomic(&real_file, &cp).expect("write real target");
        let link_file = dir.join("link-target.json");
        match create_file_symlink(&real_file, &link_file) {
            Ok(()) => {
                assert!(write_checkpoint_atomic(&link_file, &cp).is_err());
                assert!(read_checkpoint_file(&link_file).is_err());

                let dangling = dir.join("dangling.json");
                let missing = dir.join("does-not-exist.json");
                create_file_symlink(&missing, &dangling).expect("create dangling symlink");
                assert!(write_checkpoint_atomic(&dangling, &cp).is_err());
                assert!(read_checkpoint_file(&dangling).is_err());

                let link_dir = dir.join("link-parent");
                create_dir_symlink(&sub_dir, &link_dir).expect("create dir symlink");
                let inside_link_dir = link_dir.join("ckpt.json");
                assert!(write_checkpoint_atomic(&inside_link_dir, &cp).is_err());
                assert!(read_checkpoint_file(&inside_link_dir).is_err());
            }
            Err(err) if cfg!(windows) && err.raw_os_error() == Some(1314) => {
                // Unprivileged Windows without Developer Mode / SeCreateSymbolicLinkPrivilege.
                eprintln!("SKIP symlink refusal subtest: Windows OS error 1314");
            }
            Err(err) => panic!("unexpected symlink creation error: {err}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dual_ledger_queries_live_gateway_handles_429_and_unreachable() {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();

        // 1. Live 200 response with receipt_count: 5 + 13 chains / 12 exchanges.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("req line");
            assert!(req_line.starts_with("GET /v1/p2p/ledger/dual "));
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).expect("hdr") == 0 || h == "\r\n" {
                    break;
                }
            }
            let body = r#"{"supported_chains":["ethereum","polygon","arbitrum","optimism","base","avalanche","kite_l1","bnb_smart_chain","sui","solana","zksync_era","linea","scroll"],"supported_exchanges":["coinbase","binance","kraken","okx","bybit","kucoin","gate_io","bitfinex","htx","bitget","mexc","crypto_com"],"receipt_count":5}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).expect("write");
        });
        let reply = send_with_agent_with_limit(
            &agent,
            &format!("http://{addr}"),
            DUMMY_KEY,
            "GET",
            DUAL_LEDGER_PATH,
            None,
            true,
            MAX_DUAL_LEDGER_BODY_BYTES,
        )
        .expect("200 reply");
        srv.join().expect("srv join");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["receipt_count"], 5);

        // 2. HTTP 429 with Retry-After: 7.
        let listener429 = TcpListener::bind("127.0.0.1:0").expect("bind 429");
        let addr429 = listener429.local_addr().expect("addr 429");
        let srv429 = thread::spawn(move || {
            let (mut sock, _) = listener429.accept().expect("accept 429");
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).expect("hdr") == 0 || h == "\r\n" {
                    break;
                }
            }
            let body = r#"{"error":{"code":"rate_limited","message":"busy"}}"#;
            let resp = format!(
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).expect("write 429");
        });
        let reply429 = send_with_agent_with_limit(
            &agent,
            &format!("http://{addr429}"),
            DUMMY_KEY,
            "GET",
            DUAL_LEDGER_PATH,
            None,
            true,
            MAX_DUAL_LEDGER_BODY_BYTES,
        )
        .expect("429 reply");
        srv429.join().expect("srv429 join");
        assert_eq!(reply429.status, 429);
        assert_eq!(reply429.retry_after_secs, Some(7));

        // 3. Unreachable port returns Err(Unreachable).
        let dead = TcpListener::bind("127.0.0.1:0").expect("bind dead");
        let dead_addr = dead.local_addr().expect("dead addr");
        drop(dead);
        let err = send_with_agent_with_limit(
            &agent,
            &format!("http://{dead_addr}"),
            DUMMY_KEY,
            "GET",
            DUAL_LEDGER_PATH,
            None,
            true,
            MAX_DUAL_LEDGER_BODY_BYTES,
        )
        .expect_err("unreachable must error");
        assert_eq!(err, WaitDagError::Unreachable);
    }
}

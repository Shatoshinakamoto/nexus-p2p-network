//! contract.rs -- the JSON contract between P2P-AI's runners and `p2p-winbox-codex`, and its checks.
//!
//! Purpose: one request comes in on stdin, one result goes out on stdout. This file parses and
//! validates the request and builds the result. It has no Windows code, so its tests run on
//! every platform (the Linux cloud included), and every check runs before any sandbox code.
//!
//! Inputs and trust boundaries: the request comes from a P2P-AI runner (the Go node, the IDE,
//! TandemForge's host runner) on the same machine. The runner is trusted to describe *what* to
//! run, but the program, arguments, environment and paths usually come from a model or from a
//! gateway job, so every field is checked here as untrusted input (ASVS V5.1, CWE-20).
//!
//! Security controls:
//!   - Size and count limits on the request and every list (CWE-400, CWE-770).
//!   - Unknown fields are refused (`deny_unknown_fields`), so a typo cannot silently turn a limit
//!     off (fail closed, NIST SI-10).
//!   - Paths must be absolute, plain local drive paths: no `..`, no `\\?\`/`\\.\` device or UNC
//!     forms, no NUL, no drive-relative `C:foo` (CWE-22, CWE-41, CWE-73).
//!   - The program must be an absolute `.exe` path; `.bat`/`.cmd` are refused because `cmd.exe`
//!     re-parses their arguments ("BatBadBut", CWE-78, CWE-88).
//!   - The working folder must lie inside a writable root (least privilege, NIST AC-6).
//!   - Network is offline only: `network: true` is refused (NIST SC-7).
//!   - `codex-restricted` does not limit reads or network at the OS level, so it is refused for
//!     model-initiated work (`origin: "model"`), as agreed in ADR-036.
//!   - Environment names are allow-listed characters only; values have no NUL; names that would
//!     change how Windows loads code or how the sandbox finds itself are refused (CWE-426,
//!     CWE-427, CWE-454).
//!   - Names that the sandbox library could read as its own settings are left out of the command's
//!     environment ([`is_library_setting`], CWE-15, CWE-454): a request describes a command and
//!     never configures the sandbox. run_windows.rs then asks the library itself whether it still
//!     sees a setting, so a name that a later version adds stops the run instead of taking effect.
//!   - Error messages name the field, never echo its value (CWE-209).
//!
//! Dependencies: serde/serde_json (parsing), base64 (output bytes).

// Result building is only called from the Windows half (run_windows.rs); on other systems it is
// still compiled and tested, so it is not dead code there either.
#![cfg_attr(not(windows), allow(dead_code))]

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;

/// The only contract version this build speaks.
pub const CONTRACT_VERSION: u32 = 1;
/// Largest request accepted on stdin, in bytes.
pub const MAX_REQUEST_BYTES: usize = 1 << 20;
/// Most arguments after the program.
pub const MAX_ARGS: usize = 256;
/// Longest single argument, environment value or path, in bytes.
pub const MAX_ITEM_BYTES: usize = 32 * 1024;
/// Most environment entries.
pub const MAX_ENV: usize = 128;
/// Most writable roots, read roots and deny-read paths (each list).
pub const MAX_ROOTS: usize = 16;
/// Longest wall time a request may ask for (one day).
pub const MAX_WALL_S: u64 = 86_400;
/// Largest per-stream output cap a request may ask for (64 MiB).
pub const MAX_OUTPUT_CAP: usize = 64 << 20;
/// Default per-stream output cap (1 MiB), as the Linux sandbox runner.
pub const DEFAULT_OUTPUT_CAP: usize = 1 << 20;

/// Windows sandbox backends this helper serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Backend {
    /// Separate sandbox user, firewall + WFP network block, read and write ACLs. Needs a one-time
    /// administrator setup.
    #[serde(rename = "codex-elevated")]
    CodexElevated,
    /// Restricted token of the calling user: writes limited, reads and network NOT limited by
    /// the OS. Only for commands a person starts.
    #[serde(rename = "codex-restricted")]
    CodexRestricted,
}

impl Backend {
    /// The wire name, as the gateway and the flow file spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::CodexElevated => "codex-elevated",
            Backend::CodexRestricted => "codex-restricted",
        }
    }
}

/// Who asked for the command. The caller sets it; it only ever narrows what is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// A person started it (for example a Run button in the IDE).
    User,
    /// A model, an agent run, MCP exec or a gateway job asked for it.
    Model,
}

/// One request, exactly as it arrives on stdin.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Must be [`CONTRACT_VERSION`].
    pub version: u32,
    pub backend: Backend,
    pub origin: Origin,
    /// Absolute path of an `.exe`.
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Absolute working folder, inside one of `writable_roots`.
    pub cwd: String,
    /// The complete environment of the command (nothing is inherited from the helper apart from
    /// what the Codex library itself adds, see docs/commands/p2p-winbox-codex.md).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Folders the command may write (1 to 16).
    pub writable_roots: Vec<String>,
    /// Extra folders the command may read in elevated mode (toolchains); Windows' own folders
    /// are added by the library. Ignored by codex-restricted, which cannot limit reads.
    #[serde(default)]
    pub read_roots: Vec<String>,
    /// Paths the command must not read even if a root above would allow it.
    #[serde(default)]
    pub deny_read: Vec<String>,
    /// Must be false: this helper only runs commands offline.
    #[serde(default)]
    pub network: bool,
    /// Wall-clock limit in seconds, 1 to 86400.
    pub wall_s: u64,
    /// Per-stream output cap in bytes, 1 to 64 MiB (default 1 MiB).
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

/// A request that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub backend: Backend,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub writable_roots: Vec<String>,
    pub read_roots: Vec<String>,
    pub deny_read: Vec<String>,
    pub wall_s: u64,
    pub max_output_bytes: usize,
    /// How many variables were left out because the library could read them as settings
    /// ([`is_library_setting`]). A count for the log, never the names (they come from the job).
    pub env_left_out: usize,
}

/// Why a request was refused. `code` is stable and machine-readable; `message` names the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
}

fn refuse(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal {
        code,
        message: message.into(),
    }
}

/// Environment names that change how Windows or the sandbox finds code or itself. A runner has
/// no business setting them for a sandboxed command.
const DENIED_ENV: &[&str] = &[
    "CODEX_HOME",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "__COMPAT_LAYER",
    "_NT_SYMBOL_PATH",
    "_NT_ALT_SYMBOL_PATH",
];

/// True when the Codex sandbox library could read `name` as a setting of its own: its own names
/// (`CODEX_...`, `SBX_...`) and proxy names (`..._PROXY`). The command has no network, so a proxy
/// is of no use to it either way.
///
/// Such names are left out of a request instead of refused, so that a job which happens to carry
/// one still runs; the names in [`DENIED_ENV`] stay refused.
///
/// Security: matched by family instead of by a list of today's names, so that a name a later
/// version of the library adds is covered too, and without case, as Windows compares names
/// (CWE-15, CWE-178, CWE-454). The runner applies the same rule before it sends a request
/// (P2P-AI-Nodes/Go/internal/sandbox/jobenv.go `sandboxSetting`); both are tested with
/// testdata/env-names.json.
pub fn is_library_setting(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.starts_with("CODEX_") || n.starts_with("SBX_") || n.ends_with("_PROXY")
}

/// The names in this program's own environment that the library, or a program it starts, could
/// read as a setting. main.rs removes them before anything else runs.
///
/// Why: the helper's behaviour must depend on its arguments and its request only, whoever started
/// it. Names that are not Unicode cannot be one of the library's.
///
/// Security: [`is_library_setting`] plus `OPENAI_...` (names of the library's cloud sign-in, read
/// from the process only) (CWE-15, CWE-454, NIST CM-7).
pub fn own_settings(names: impl Iterator<Item = OsString>) -> Vec<OsString> {
    names
        .filter(|n| {
            n.to_str().is_some_and(|n| {
                is_library_setting(n) || n.to_ascii_uppercase().starts_with("OPENAI_")
            })
        })
        .collect()
}

/// Windows' own folder variables that the helper copies into every command's environment from
/// its own environment (see [`system_env`]).
const SYSTEM_PATH_ENV: &[&str] = &[
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
];

/// The fixed Windows system variables every sandboxed command gets, built from the helper's own
/// environment through `get` (on Windows `std::env::var`).
///
/// Why: Windows programs expect them; without `SystemRoot`, for example, Windows PowerShell stops
/// with "Loading managed Windows PowerShell failed with error 8009001d" and Winsock cannot load.
/// The request may not set these names ([`DENIED_ENV`]); the helper sets them itself.
///
/// Returns name/value pairs; a variable whose value fails the checks is left out.
///
/// Security: the values come from the helper's environment (set by the local runner, not by the
/// job) and still pass the request path rules (plain `X:\` paths, no UNC/device forms, CWE-73);
/// `ComSpec` is derived from `SystemRoot`, never read; `PATHEXT` and `OS` are fixed strings, and
/// the processor values are allow-listed (CWE-20, CWE-427). Nothing names the user's profile.
pub fn system_env(get: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let path = |name: &str| get(name).and_then(|v| check_path(name, &v).ok());
    if let Some(root) = path("SystemRoot") {
        out.push(("ComSpec".to_string(), format!("{root}\\System32\\cmd.exe")));
        out.push(("windir".to_string(), root.clone()));
        out.push(("SystemRoot".to_string(), root));
    }
    for name in SYSTEM_PATH_ENV {
        if let Some(v) = path(name) {
            out.push(((*name).to_string(), v));
        }
    }
    out.push((
        "PATHEXT".to_string(),
        ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC".to_string(),
    ));
    out.push(("OS".to_string(), "Windows_NT".to_string()));
    if let Some(a) =
        get("PROCESSOR_ARCHITECTURE").filter(|a| ["AMD64", "ARM64", "x86"].contains(&a.as_str()))
    {
        out.push(("PROCESSOR_ARCHITECTURE".to_string(), a));
    }
    if let Some(n) = get("NUMBER_OF_PROCESSORS")
        .filter(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
    {
        out.push(("NUMBER_OF_PROCESSORS".to_string(), n));
    }
    out
}

/// Parses the raw stdin bytes into a [`Request`].
///
/// # Errors
/// `request_too_large` above [`MAX_REQUEST_BYTES`]; `bad_request` for invalid JSON, a wrong
/// type or an unknown field (the serde message names the field, not its value).
pub fn parse(raw: &[u8]) -> Result<Request, Refusal> {
    // SECURITY: bound the input before parsing it (CWE-400).
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(refuse("request_too_large", "request is larger than 1 MiB"));
    }
    serde_json::from_slice::<Request>(raw).map_err(|e| {
        // SECURITY: serde's message gives the line/column and the field or type, not the value
        // that failed, so nothing from the request is echoed back (CWE-209).
        refuse(
            "bad_request",
            format!("invalid request: {}", classify_serde(&e)),
        )
    })
}

fn classify_serde(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    match e.classify() {
        Category::Io | Category::Eof => "truncated JSON".to_string(),
        Category::Syntax => format!(
            "JSON syntax error at line {} column {}",
            e.line(),
            e.column()
        ),
        // Data errors ("unknown field `x`", "missing field `y`", "invalid type") name the field.
        Category::Data => {
            let s = e.to_string();
            // Keep only the part before " at line", and cap it.
            let head = s.split(" at line").next().unwrap_or("invalid field");
            head.chars().take(160).collect()
        }
    }
}

/// Checks one Windows path string: absolute, `X:\...`, no `..`, no device/UNC prefix, no NUL.
///
/// Returns the path with `/` turned into `\` so later prefix checks compare like with like.
pub fn check_path(field: &str, p: &str) -> Result<String, Refusal> {
    if p.is_empty() || p.len() > MAX_ITEM_BYTES {
        return Err(refuse("bad_path", format!("{field}: empty or too long")));
    }
    if p.contains('\0') {
        return Err(refuse("bad_path", format!("{field}: contains NUL")));
    }
    let norm = p.replace('/', "\\");
    // SECURITY: refuse \\server\share, \\?\ and \\.\ forms: they skip Win32 path normalisation
    // or reach devices and other machines (CWE-22, CWE-73).
    if norm.starts_with("\\\\") {
        return Err(refuse(
            "bad_path",
            format!("{field}: UNC and device paths are not allowed"),
        ));
    }
    let b = norm.as_bytes();
    // SECURITY: only `X:\` drive-absolute paths; `C:foo` is relative to that drive's current
    // folder and `\foo` to the current drive (CWE-73).
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err(refuse(
            "bad_path",
            format!("{field}: must be an absolute X:\\ path"),
        ));
    }
    // SECURITY: no `..`, `.` or empty components, and no alternate data streams (`:` after the
    // drive) or trailing dots/spaces, which Windows silently strips (CWE-22, CWE-41).
    for comp in norm[3..].split('\\') {
        if comp.is_empty() {
            // A single trailing backslash is fine ("C:\work\"); doubled ones are not.
            continue;
        }
        if comp == "." || comp == ".." {
            return Err(refuse(
                "bad_path",
                format!("{field}: `.` and `..` are not allowed"),
            ));
        }
        if comp.contains(':') || comp.ends_with('.') || comp.ends_with(' ') {
            return Err(refuse(
                "bad_path",
                format!("{field}: invalid path component"),
            ));
        }
        if comp
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || (c as u32) < 0x20)
        {
            return Err(refuse(
                "bad_path",
                format!("{field}: invalid character in path"),
            ));
        }
    }
    if norm[3..].contains("\\\\") {
        return Err(refuse("bad_path", format!("{field}: empty path component")));
    }
    // Trailing backslashes are dropped so prefix checks compare like with like; a drive root
    // keeps its one backslash (`C:\`).
    let trimmed = norm.trim_end_matches('\\');
    Ok(if trimmed.len() == 2 {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    })
}

/// True when `child` is `root` or lies inside it (case-insensitive, as NTFS is by default).
pub fn is_within(child: &str, root: &str) -> bool {
    let c = child.to_ascii_lowercase();
    let r = root.to_ascii_lowercase();
    if c == r {
        return true;
    }
    let r = if r.ends_with('\\') {
        r
    } else {
        format!("{r}\\")
    };
    c.starts_with(&r)
}

fn check_roots(field: &str, list: &[String], min: usize) -> Result<Vec<String>, Refusal> {
    if list.len() < min || list.len() > MAX_ROOTS {
        return Err(refuse(
            "bad_request",
            format!("{field}: needs {min} to {MAX_ROOTS} entries"),
        ));
    }
    list.iter().map(|p| check_path(field, p)).collect()
}

/// Validates a parsed request (every rule in the module header). Pure; no file system access.
///
/// # Errors
/// A [`Refusal`] whose `code` is one of `bad_version`, `bad_request`, `bad_path`, `bad_program`,
/// `bad_env`, `network_refused`, `backend_refused`.
pub fn check(req: Request) -> Result<Checked, Refusal> {
    if req.version != CONTRACT_VERSION {
        return Err(refuse(
            "bad_version",
            format!("version must be {CONTRACT_VERSION}"),
        ));
    }
    // SECURITY: codex-restricted cannot stop reads of the user's files or network use at the OS
    // level, so model-initiated commands never run under it (ADR-036, NIST AC-6, SC-7).
    if req.backend == Backend::CodexRestricted && req.origin == Origin::Model {
        return Err(refuse(
            "backend_refused",
            "codex-restricted is only for commands a person starts; use codex-elevated",
        ));
    }
    // SECURITY: offline only (NIST SC-7). A networked mode would need the Codex online account
    // and a proxy allow-list, which this helper does not offer.
    if req.network {
        return Err(refuse("network_refused", "network must be false"));
    }

    let program = check_path("program", &req.program)?;
    let lower = program.to_ascii_lowercase();
    // SECURITY: `.bat`/`.cmd` go through cmd.exe's own argument parser (CWE-78, CWE-88); only
    // real executables are started, as in the IDE's AppContainer runner.
    if !lower.ends_with(".exe") {
        return Err(refuse(
            "bad_program",
            "program must be an absolute path to an .exe",
        ));
    }
    if req.args.len() > MAX_ARGS {
        return Err(refuse("bad_request", format!("args: at most {MAX_ARGS}")));
    }
    for a in &req.args {
        if a.len() > MAX_ITEM_BYTES || a.contains('\0') {
            return Err(refuse(
                "bad_request",
                "args: an argument is too long or contains NUL",
            ));
        }
    }

    let writable_roots = check_roots("writable_roots", &req.writable_roots, 1)?;
    let read_roots = check_roots("read_roots", &req.read_roots, 0)?;
    let deny_read = check_roots("deny_read", &req.deny_read, 0)?;
    // SECURITY: a drive root as a writable root would hand the whole drive to the command.
    if writable_roots.iter().any(|r| r.len() <= 3) {
        return Err(refuse(
            "bad_path",
            "writable_roots: a drive root is not allowed",
        ));
    }
    let cwd = check_path("cwd", &req.cwd)?;
    if !writable_roots.iter().any(|r| is_within(&cwd, r)) {
        return Err(refuse(
            "bad_path",
            "cwd must be inside one of writable_roots",
        ));
    }

    if req.env.len() > MAX_ENV {
        return Err(refuse("bad_env", format!("env: at most {MAX_ENV} entries")));
    }
    for (k, v) in &req.env {
        // SECURITY: allow-list for names (CWE-20); `=` or NUL in a name would corrupt the
        // environment block Windows builds from it.
        let ok_name = !k.is_empty()
            && k.len() <= 256
            && k.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == ')');
        if !ok_name {
            return Err(refuse("bad_env", "env: invalid variable name"));
        }
        if DENIED_ENV.iter().any(|d| d.eq_ignore_ascii_case(k)) {
            return Err(refuse("bad_env", format!("env: {k} may not be set")));
        }
        if v.len() > MAX_ITEM_BYTES || v.contains('\0') {
            return Err(refuse(
                "bad_env",
                "env: a value is too long or contains NUL",
            ));
        }
    }

    // SECURITY: a request never configures the sandbox (see is_library_setting; CWE-15, CWE-454).
    let sent = req.env.len();
    let mut env = req.env;
    env.retain(|k, _| !is_library_setting(k));
    let env_left_out = sent - env.len();

    if req.wall_s == 0 || req.wall_s > MAX_WALL_S {
        return Err(refuse("bad_request", format!("wall_s: 1 to {MAX_WALL_S}")));
    }
    let max_output_bytes = req.max_output_bytes.unwrap_or(DEFAULT_OUTPUT_CAP);
    if max_output_bytes == 0 || max_output_bytes > MAX_OUTPUT_CAP {
        return Err(refuse("bad_request", "max_output_bytes: 1 to 64 MiB"));
    }

    Ok(Checked {
        backend: req.backend,
        program,
        args: req.args,
        cwd,
        env,
        writable_roots,
        read_roots,
        deny_read,
        wall_s: req.wall_s,
        max_output_bytes,
        env_left_out,
    })
}

/// The one JSON object written to stdout.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Response {
    pub version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timed_out: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_truncated: Option<bool>,
    /// True when memguard.rs ended the command because its output passed the memory bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_limited: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl Response {
    /// A refusal or failure result.
    pub fn failure(code: &'static str, message: impl Into<String>) -> Self {
        Response {
            version: CONTRACT_VERSION,
            ok: false,
            backend: None,
            exit_code: None,
            timed_out: None,
            stdout_b64: None,
            stderr_b64: None,
            stdout_truncated: None,
            stderr_truncated: None,
            output_limited: None,
            error: Some(code),
            message: Some(message.into()),
        }
    }

    /// A finished command (whatever its exit code), with each stream cut to `cap` bytes.
    pub fn finished(
        backend: Backend,
        exit_code: i32,
        timed_out: bool,
        stdout: &[u8],
        stderr: &[u8],
        cap: usize,
    ) -> Self {
        let b64 = base64::engine::general_purpose::STANDARD;
        let (out, out_cut) = cut(stdout, cap);
        let (err, err_cut) = cut(stderr, cap);
        Response {
            version: CONTRACT_VERSION,
            ok: true,
            backend: Some(backend.as_str()),
            exit_code: Some(exit_code),
            timed_out: Some(timed_out),
            stdout_b64: Some(b64.encode(out)),
            stderr_b64: Some(b64.encode(err)),
            stdout_truncated: Some(out_cut),
            stderr_truncated: Some(err_cut),
            output_limited: None,
            error: None,
            message: None,
        }
    }

    /// A command that the memory guard ended (memguard.rs): what was captured, cut to `cap`,
    /// both streams marked truncated, exit code `memguard::EXIT_OUTPUT_LIMIT` and
    /// `output_limited: true`. `ok` stays true (the sandbox worked; the command was stopped),
    /// so callers pass the exit code on like a timeout's 124.
    pub fn output_limited(backend: Backend, stdout: &[u8], stderr: &[u8], cap: usize) -> Self {
        let mut r = Response::finished(
            backend,
            crate::memguard::EXIT_OUTPUT_LIMIT,
            false,
            stdout,
            stderr,
            cap,
        );
        // SECURITY: the output is incomplete whatever its length; say so (no silent truncation).
        r.stdout_truncated = Some(true);
        r.stderr_truncated = Some(true);
        r.output_limited = Some(true);
        r
    }
}

fn cut(b: &[u8], cap: usize) -> (&[u8], bool) {
    if b.len() > cap {
        (&b[..cap], true)
    } else {
        (b, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "backend": "codex-elevated",
            "origin": "model",
            "program": "C:\\Tools\\go\\bin\\go.exe",
            "args": ["test", "./..."],
            "cwd": "C:\\p2p\\work\\proj",
            "env": {"GOFLAGS": "-mod=vendor"},
            "writable_roots": ["C:\\p2p\\work\\proj"],
            "read_roots": ["C:\\Tools\\go"],
            "deny_read": ["C:\\Users\\someone\\.ssh"],
            "wall_s": 600
        })
    }

    fn run(v: serde_json::Value) -> Result<Checked, Refusal> {
        check(parse(v.to_string().as_bytes())?)
    }

    fn code(v: serde_json::Value) -> &'static str {
        run(v).expect_err("should be refused").code
    }

    #[test]
    fn accepts_a_normal_request() {
        let c = run(base()).expect("valid");
        assert_eq!(c.backend, Backend::CodexElevated);
        assert_eq!(c.max_output_bytes, DEFAULT_OUTPUT_CAP);
        assert_eq!(c.cwd, "C:\\p2p\\work\\proj");
    }

    #[test]
    fn refuses_restricted_for_model_but_allows_for_user() {
        let mut v = base();
        v["backend"] = "codex-restricted".into();
        assert_eq!(code(v.clone()), "backend_refused");
        v["origin"] = "user".into();
        assert!(run(v).is_ok());
    }

    #[test]
    fn refuses_network() {
        let mut v = base();
        v["network"] = true.into();
        assert_eq!(code(v), "network_refused");
    }

    #[test]
    fn refuses_unknown_fields_and_versions() {
        let mut v = base();
        v["allow_everything"] = true.into();
        assert_eq!(code(v), "bad_request");
        let mut v = base();
        v["version"] = 2.into();
        assert_eq!(code(v), "bad_version");
        let mut v = base();
        v["backend"] = "appcontainer".into();
        assert_eq!(code(v), "bad_request");
    }

    #[test]
    fn refuses_bad_programs() {
        for p in [
            "C:\\x\\build.bat",
            "C:\\x\\build.CMD",
            "go.exe",
            "C:go.exe",
            "\\\\server\\share\\x.exe",
            "\\\\?\\C:\\x.exe",
            "C:\\x\\..\\y.exe",
            "C:\\x\\y.exe:stream",
        ] {
            let mut v = base();
            v["program"] = p.into();
            let c = code(v);
            assert!(c == "bad_program" || c == "bad_path", "{p} gave {c}");
        }
    }

    #[test]
    fn cwd_must_be_inside_a_writable_root() {
        let mut v = base();
        v["cwd"] = "C:\\p2p\\work\\projX".into();
        assert_eq!(code(v), "bad_path");
        let mut v = base();
        v["cwd"] = "c:/P2P/work/proj/sub".into();
        assert!(run(v).is_ok());
    }

    #[test]
    fn refuses_drive_root_and_traversal_in_roots() {
        let mut v = base();
        v["writable_roots"] = serde_json::json!(["C:\\"]);
        v["cwd"] = "C:\\".into();
        assert_eq!(code(v), "bad_path");
        let mut v = base();
        v["deny_read"] = serde_json::json!(["C:\\a\\..\\b"]);
        assert_eq!(code(v), "bad_path");
        let mut v = base();
        v["writable_roots"] = serde_json::json!([]);
        assert_eq!(code(v), "bad_request");
    }

    #[test]
    fn refuses_bad_env() {
        for (k, val) in [
            ("A=B", "x"),
            ("", "x"),
            ("CODEX_HOME", "C:\\x"),
            ("comspec", "x"),
            ("OK", "a\0b"),
        ] {
            let mut v = base();
            v["env"] = serde_json::json!({ k: val });
            assert_eq!(code(v), "bad_env", "{k}");
        }
    }

    /// The names both languages are tested with (testdata/env-names.json).
    fn shared_names(key: &str) -> Vec<String> {
        let list: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/env-names.json")).expect("valid JSON");
        let names: Vec<String> = list[key]
            .as_array()
            .expect("a list")
            .iter()
            .map(|n| n.as_str().expect("a name").to_string())
            .collect();
        assert!(names.len() >= 10, "{key} is too short");
        names
    }

    #[test]
    fn leaves_out_what_the_library_could_read_as_a_setting() {
        let (left_out, passed_on) = (shared_names("left_out"), shared_names("passed_on"));
        let env: serde_json::Map<String, serde_json::Value> = left_out
            .iter()
            .chain(&passed_on)
            .map(|k| (k.clone(), "v".into()))
            .collect();
        let mut v = base();
        v["env"] = env.into();
        // The request is not refused: the command runs without those names.
        let c = run(v).expect("valid");
        assert_eq!(c.env_left_out, left_out.len());
        for k in &left_out {
            assert!(is_library_setting(k), "{k}");
            assert!(!c.env.contains_key(k), "{k} reached the command");
        }
        for k in &passed_on {
            assert!(!is_library_setting(k), "{k}");
            assert_eq!(c.env.get(k).map(String::as_str), Some("v"), "{k}");
        }
        // What was refused before is still refused, not left out quietly.
        let mut v = base();
        v["env"] = serde_json::json!({"codex_home": "C:\\x"});
        assert_eq!(code(v), "bad_env");
    }

    #[test]
    fn a_normal_request_leaves_nothing_out() {
        let c = run(base()).expect("valid");
        assert_eq!(c.env_left_out, 0);
        assert_eq!(c.env.len(), 1);
    }

    #[test]
    fn own_settings_names_what_main_removes() {
        let mut names = shared_names("left_out");
        names.push("OPENAI_ANYTHING".into());
        names.push("openai_anything".into());
        let expected: Vec<OsString> = names.iter().map(OsString::from).collect();
        let all = names
            .iter()
            .chain(&shared_names("passed_on"))
            .map(OsString::from)
            .collect::<Vec<_>>();
        assert_eq!(own_settings(all.into_iter()), expected);
    }

    #[test]
    fn refuses_out_of_range_limits() {
        let mut v = base();
        v["wall_s"] = 0.into();
        assert_eq!(code(v), "bad_request");
        let mut v = base();
        v["max_output_bytes"] = (MAX_OUTPUT_CAP + 1).into();
        assert_eq!(code(v), "bad_request");
    }

    #[test]
    fn refuses_oversized_request_before_parsing() {
        let big = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert_eq!(parse(&big).expect_err("too big").code, "request_too_large");
    }

    #[test]
    fn error_messages_do_not_echo_values() {
        let mut v = base();
        v["program"] = "C:\\secret-token-123\\x.bat".into();
        let r = run(v).expect_err("refused");
        assert!(!r.message.contains("secret-token-123"));
    }

    #[test]
    fn finished_cuts_streams_and_marks_them() {
        let r = Response::finished(Backend::CodexElevated, 3, false, b"abcdef", b"xy", 4);
        assert_eq!(r.stdout_truncated, Some(true));
        assert_eq!(r.stderr_truncated, Some(false));
        assert_eq!(r.output_limited, None);
        assert_eq!(r.stdout_b64.as_deref(), Some("YWJjZA=="));
        assert_eq!(r.exit_code, Some(3));
    }

    #[test]
    fn output_limited_marks_both_streams_and_its_own_exit_code() {
        let r = Response::output_limited(Backend::CodexRestricted, b"abcdef", b"", 4);
        assert!(r.ok);
        assert_eq!(r.output_limited, Some(true));
        assert_eq!(r.exit_code, Some(crate::memguard::EXIT_OUTPUT_LIMIT));
        assert_eq!(r.timed_out, Some(false));
        assert_eq!(r.stdout_truncated, Some(true));
        assert_eq!(r.stderr_truncated, Some(true));
        assert_eq!(r.stdout_b64.as_deref(), Some("YWJjZA=="));
        let v = serde_json::to_value(&r).expect("json");
        assert_eq!(v["output_limited"], serde_json::json!(true));
        // A normal result does not carry the field at all (older callers see no change).
        let n = serde_json::to_value(Response::finished(
            Backend::CodexRestricted,
            0,
            false,
            b"",
            b"",
            4,
        ))
        .expect("json");
        assert!(n.get("output_limited").is_none());
    }

    #[test]
    fn is_within_is_case_insensitive_and_component_aware() {
        assert!(is_within("C:\\Work\\A", "c:\\work"));
        assert!(!is_within("C:\\workshop", "C:\\work"));
        assert!(is_within("C:\\work", "C:\\work"));
    }

    #[test]
    fn system_env_copies_checked_values_and_derives_comspec() {
        let env = |k: &str| match k {
            "SystemRoot" => Some("C:\\Windows".to_string()),
            "ProgramFiles" => Some("C:\\Program Files".to_string()),
            "ProgramData" => Some("\\\\server\\share".to_string()), // UNC: left out
            "PROCESSOR_ARCHITECTURE" => Some("AMD64".to_string()),
            "NUMBER_OF_PROCESSORS" => Some("16;x".to_string()), // not digits: left out
            _ => None,
        };
        let got: std::collections::HashMap<_, _> = system_env(env).into_iter().collect();
        assert_eq!(got["SystemRoot"], "C:\\Windows");
        assert_eq!(got["windir"], "C:\\Windows");
        assert_eq!(got["ComSpec"], "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(got["ProgramFiles"], "C:\\Program Files");
        assert_eq!(got["OS"], "Windows_NT");
        assert_eq!(got["PROCESSOR_ARCHITECTURE"], "AMD64");
        assert!(!got.contains_key("ProgramData"));
        assert!(!got.contains_key("NUMBER_OF_PROCESSORS"));
        assert!(!got.contains_key("USERPROFILE"));
    }
}

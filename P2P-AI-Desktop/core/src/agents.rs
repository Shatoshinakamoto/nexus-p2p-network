//! agents -- the Coding agents page (B4 of the tool-triage plan, 2026-12-12; docs/features/coding-agents.md).
//!
//! Purpose: point the coding agents installed on this computer at a P2P-AI gateway, one row per agent with a model
//! and an effort, the way Magpie's agents matrix does it. Each agent keeps its own config untouched: the app writes a
//! separate file the agent loads on request, plus a small launcher, and removes only what it wrote.
//!
//! | Agent | What the app writes | How it is started | Dialect |
//! |---|---|---|---|
//! | Claude Code | `<data>/agents/claude-code.settings.json` (env block, `apiKeyHelper`) | `p2p-claude` = `claude --settings <file>` | Anthropic Messages |
//! | Codex CLI | `<CODEX_HOME>/p2p-network.config.toml` (profile: model, provider, effort, auth command) | `p2p-codex` = `codex --profile p2p-network` | OpenAI Responses |
//!
//! Both formats were checked against the vendors' documentation and against the real programs (Claude Code 2.1.346,
//! Codex CLI 0.177.3, 2026-12-12; see docs/features/coding-agents.md): Claude Code reads `--settings` files with an
//! `env` block and `apiKeyHelper`; Codex reads `~/.codex/<profile>.config.toml` including a provider table with an
//! `auth` command.
//!
//! Inputs and trust boundaries: the webview sends the agent id, gateway address, model, effort and context size
//! (untrusted, allow-listed here), and once, the API key the person pastes (checked for shape, written to the key
//! file, never returned). The agents' programs are only looked for on PATH, never run by this module.
//!
//! Security controls:
//! * No secret in any agent config or launcher. The key lives in one owner-only file (`<data>/agents/network.key`,
//!   mode 0600 on Unix); the agents read it through a fixed command (`cat` / PowerShell `ReadAllText`), so a shared
//!   or synced dotfile never carries it (CWE-312, CWE-522).
//! * Every value that reaches a file is allow-listed: agent ids and efforts from fixed lists, models and addresses by
//!   character class and shape, paths that appear inside a command line without any quote, `$`, `%`, backtick or
//!   other shell-special character (CWE-20, CWE-78, CWE-88). JSON is written with serde_json and TOML strings are
//!   escaped, so no value can break out of its field (CWE-116).
//! * Plain `http://` only for this computer's loopback; any other gateway must be `https://` (CWE-319, NIST SC-8). A
//!   private CA (this setup's own gateway) is trusted only by the agent's own variable, `NODE_EXTRA_CA_CERTS` or
//!   `CODEX_CA_CERTIFICATE`, never by turning verification off (CWE-295).
//! * Files are replaced atomically (new file with `create_new`, then rename), so a link someone placed at the name is
//!   replaced rather than followed (CWE-59, CWE-367). A Codex profile with our name that the app did not write (no
//!   marker line) is never overwritten or deleted (NIST CM-3: change only what we own).
//! * Errors name the problem in plain words and never echo a key (CWE-209, CWE-532).
//!
//! Dependencies: serde, serde_json and getrandom (temporary file names), all already in the crate.

use crate::admin::{Admin, AdminError};
use crate::keys::{create_body, create_secret, delete, secret_ok};
use serde::Serialize;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

/// The agents the page offers, in display order.
pub const AGENTS: [&str; 2] = ["claude-code", "codex"];
/// Efforts: `off` turns the model's thinking off; the others ask for it (the gateway maps any of them to "think on",
/// api_dialects.go; a model without a thinking mode ignores it).
pub const EFFORTS: [&str; 4] = ["off", "low", "medium", "high"];
/// The Codex profile name the app owns.
pub const CODEX_PROFILE: &str = "p2p-network";
/// The first line of every file the app writes outside its own folder; removal checks it (ownership marker).
pub const MARKER: &str = "# Written by the NEXUS P2P desktop app (Coding agents page). Remove it there, or delete this file.";
/// Context window bounds for Claude Code's `CLAUDE_CODE_MAX_CONTEXT_TOKENS`.
pub const CONTEXT_MIN: u32 = 8_192;
pub const CONTEXT_MAX: u32 = 2_000_000;
/// Largest file this module reads back (our own configs are a few hundred bytes). SECURITY: CWE-400.
const MAX_READ: u64 = 64 * 1024;

/// What went wrong, in words the page can show. Carries no key and no file content (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// A value from the webview has the wrong shape; the text says which.
    Invalid(&'static str),
    /// A file the app would replace or delete was not written by the app.
    NotOurs(&'static str),
    /// Reading or writing a file failed.
    Io(&'static str),
    /// The gateway call to make a key failed.
    Admin(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Invalid(w) | AgentError::NotOurs(w) | AgentError::Io(w) => write!(f, "{w}"),
            AgentError::Admin(w) => write!(f, "{w}"),
        }
    }
}

/// Where this module reads and writes.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `<data folder>/agents` (created on first use, owner-only).
    pub root: PathBuf,
    /// Codex's home: `CODEX_HOME`, or `~/.codex`.
    pub codex_home: PathBuf,
    /// The PATH to look for the agents' programs in (not run, only looked for).
    pub path_var: Option<OsString>,
    /// Build for Windows (launchers `.cmd`, PowerShell key command) instead of Unix. Tests set both.
    pub windows: bool,
}

impl Paths {
    /// The paths for this computer: the data folder's `agents` folder, `CODEX_HOME` or `~/.codex`, and PATH.
    ///
    /// Security: a relative `CODEX_HOME` is ignored (it would depend on the working directory, CWE-73).
    pub fn for_this_computer(data_root: &Path) -> Result<Paths, AgentError> {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        let codex_home = std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home.map(|h| h.join(".codex")))
            .ok_or(AgentError::Io(
                "the home folder is not set, so Codex's folder is unknown",
            ))?;
        Ok(Paths {
            root: data_root.join("agents"),
            codex_home,
            path_var: std::env::var_os("PATH"),
            windows: cfg!(windows),
        })
    }

    fn key_file(&self) -> PathBuf {
        self.root.join("network.key")
    }
    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }
    fn claude_settings(&self) -> PathBuf {
        self.root.join("claude-code.settings.json")
    }
    fn codex_profile(&self) -> PathBuf {
        self.codex_home.join(format!("{CODEX_PROFILE}.config.toml"))
    }
    fn launcher(&self, agent: &str) -> PathBuf {
        let name = if agent == "codex" {
            "p2p-codex"
        } else {
            "p2p-claude"
        };
        self.bin().join(if self.windows {
            format!("{name}.cmd")
        } else {
            name.to_string()
        })
    }
}

/// One row of the page.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AgentRow {
    pub id: String,
    pub label: String,
    /// The gateway dialect the agent speaks.
    pub dialect: String,
    /// The agent's program was found on PATH (it was not run).
    pub installed: bool,
    /// The app's files for this agent exist.
    pub configured: bool,
    pub gateway_url: String,
    pub model: String,
    pub effort: String,
    /// The launcher to run (empty when not configured).
    pub launch: String,
    /// The files the app wrote for this agent (shown so the person knows what "Remove" deletes).
    pub files: Vec<String>,
}

/// The whole page.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AgentsView {
    pub rows: Vec<AgentRow>,
    /// A key for the agents is saved (its value is never returned).
    pub key_saved: bool,
    /// The folder with the launchers, to add to PATH.
    pub bin_dir: String,
    pub efforts: Vec<String>,
}

/// What the person chose for one agent.
#[derive(Debug, Clone)]
pub struct Choice {
    pub agent: String,
    /// `https://host[:port]`, or `http://` on loopback only. No path.
    pub gateway_url: String,
    pub model: String,
    pub effort: String,
    /// Claude Code's context window for the model (it cannot know a network model's size).
    pub context_tokens: u32,
    /// The CA certificate to trust for this gateway (this setup's own gateway), or None for a public certificate.
    pub ca_file: Option<PathBuf>,
}

/// True for a model name the gateway could know: 1 to 128 of `A-Z a-z 0-9 . _ : / @ + -`, starting with a letter or
/// digit, without `..` or `//`. SECURITY: no quote, space or shell character reaches a config (CWE-20, CWE-116).
pub fn model_ok(m: &str) -> bool {
    let b = m.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._:/@+-".contains(c))
        && !m.contains("..")
        && !m.contains("//")
}

/// True for a gateway address: `https://host[:port]` (any DNS name or IP), or `http://` only for `127.0.0.1`,
/// `localhost` or `[::1]`; no user info, path, query or fragment; at most 200 characters.
/// SECURITY: keys never travel in clear text off this computer (CWE-319, NIST SC-8); no user info that could hide
/// the real host (CWE-601-like confusion).
pub fn url_ok(u: &str) -> bool {
    if u.len() > 200 {
        return false;
    }
    let (secure, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\']) {
        return false;
    }
    // Split host and port; an IPv6 literal is in brackets.
    let (host, port) = if let Some(r) = rest.strip_prefix('[') {
        match r.split_once(']') {
            Some((h, p))
                if !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit() || c == b':') =>
            {
                (format!("[{h}]"), p)
            }
            _ => return false,
        }
    } else {
        match rest.split_once(':') {
            Some((h, p)) => (h.to_string(), &rest[h.len()..][..1 + p.len()]),
            None => (rest.to_string(), ""),
        }
    };
    if !port.is_empty() {
        match port.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()) {
            Some(p) if p > 0 => {}
            _ => return false,
        }
    }
    let host_ok = host.starts_with('[')
        || (!host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
            && !host.starts_with(['-', '.']));
    let loopback = matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    );
    host_ok && (secure || loopback)
}

/// True for a path that may appear inside a command line or launcher: absolute, at most 400 characters, and only
/// letters, digits, space and `_ . - / \ : ~ ( ) +`. SECURITY: no quote, `$`, `%`, `!`, backtick, `;`, `&`, `|`,
/// `<`, `>`, `^` or newline, so the path stays one quoted word in sh, cmd and PowerShell (CWE-78, CWE-88).
pub fn cmd_path_ok(p: &Path) -> bool {
    let s = match p.to_str() {
        Some(s) => s,
        None => return false,
    };
    // An absolute path for the platform the file is for: /... on Unix, C:\... on Windows (checked by shape so the
    // tests can build both on one machine).
    let absolute = s.starts_with('/')
        || (s.len() > 3 && s.as_bytes()[0].is_ascii_alphabetic() && &s[1..3] == ":\\");
    absolute
        && s.len() <= 400
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " _.-/\\:~()+".contains(c))
}

fn label(agent: &str) -> (&'static str, &'static str) {
    match agent {
        "codex" => ("Codex CLI", "OpenAI Responses"),
        _ => ("Claude Code", "Anthropic Messages"),
    }
}

/// Program names to look for on PATH.
fn programs(agent: &str, windows: bool) -> Vec<String> {
    let base = if agent == "codex" { "codex" } else { "claude" };
    if windows {
        ["exe", "cmd"]
            .iter()
            .map(|e| format!("{base}.{e}"))
            .collect()
    } else {
        vec![base.to_string()]
    }
}

/// True when one of the agent's program names is a file in one of PATH's folders. Nothing is run.
fn on_path(agent: &str, p: &Paths) -> bool {
    let Some(pv) = &p.path_var else { return false };
    let names = programs(agent, p.windows);
    std::env::split_paths(pv)
        .take(256) // SECURITY: a huge PATH cannot make the page slow (CWE-400)
        .filter(|d| d.is_absolute())
        .any(|d| names.iter().any(|n| d.join(n).is_file()))
}

/// Reads a small regular file (not a link). None when it is missing, too big, a link or unreadable.
fn read_small(path: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.is_file() || m.len() > MAX_READ {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// Escapes a TOML basic string's content (we only ever write allow-listed values, so this is the second line).
fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The command that prints the key file, as Claude Code's `apiKeyHelper` (one string, run by the system shell).
fn key_helper(key_file: &Path, windows: bool) -> String {
    let k = key_file.to_string_lossy();
    if windows {
        // SECURITY-WARNING: PowerShell runs an inline expression; the path is allow-listed (no quote) and in single
        // quotes, so it stays a literal string. -NoProfile so no profile script runs first.
        format!("powershell -NoProfile -NonInteractive -Command \"[Console]::Out.Write([IO.File]::ReadAllText('{k}').Trim())\"")
    } else {
        // SECURITY: single quotes, and the path has none (cmd_path_ok), so the shell sees one literal word.
        format!("cat '{k}'")
    }
}

/// The program and arguments that print the key file, for Codex's `[model_providers.<id>.auth]` (run without a
/// shell). Unix uses the first `cat` that exists at a fixed path, so PATH cannot swap it.
fn key_command(key_file: &Path, windows: bool) -> Result<(String, Vec<String>), AgentError> {
    let k = key_file.to_string_lossy().to_string();
    if windows {
        return Ok((
            "powershell.exe".into(),
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                format!("[Console]::Out.Write([IO.File]::ReadAllText('{k}').Trim())"),
            ],
        ));
    }
    let cat = ["/bin/cat", "/usr/bin/cat"]
        .into_iter()
        .find(|c| Path::new(c).is_file())
        .ok_or(AgentError::Io("no cat program at /bin/cat or /usr/bin/cat"))?;
    Ok((cat.into(), vec![k]))
}

/// Claude Code's settings file for `claude --settings`. Deterministic (serde_json sorts keys).
pub fn render_claude(c: &Choice, key_file: &Path, windows: bool) -> String {
    let mut env = json!({
        "ANTHROPIC_BASE_URL": c.gateway_url.trim_end_matches('/'),
        "ANTHROPIC_MODEL": c.model,
        // Every alias points at the chosen model, so no request asks the gateway for a Claude model it lacks.
        "ANTHROPIC_DEFAULT_OPUS_MODEL": c.model,
        "ANTHROPIC_DEFAULT_SONNET_MODEL": c.model,
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": c.model,
        // Claude Code cannot know a network model's window; without this it assumes 1M tokens and never compacts in
        // time.
        "CLAUDE_CODE_MAX_CONTEXT_TOKENS": c.context_tokens.to_string(),
        // The key comes from the key file; ask for it again every hour so a replaced key is picked up.
        "CLAUDE_CODE_API_KEY_HELPER_TTL_MS": "3600000",
    });
    if let Some(ca) = &c.ca_file {
        // SECURITY: trust this setup's own CA for this agent only; TLS verification stays on (CWE-295).
        env["NODE_EXTRA_CA_CERTS"] = json!(ca.to_string_lossy());
    }
    let mut s = json!({ "env": env, "apiKeyHelper": key_helper(key_file, windows) });
    if c.effort == "off" {
        s["alwaysThinkingEnabled"] = json!(false);
    } else {
        s["effortLevel"] = json!(c.effort);
    }
    let mut out = serde_json::to_string_pretty(&s).unwrap_or_default();
    out.push('\n');
    out
}

/// Codex's profile file `<CODEX_HOME>/p2p-network.config.toml`.
pub fn render_codex(c: &Choice, key_file: &Path, windows: bool) -> Result<String, AgentError> {
    let (cmd, args) = key_command(key_file, windows)?;
    let effort = if c.effort == "off" {
        "none"
    } else {
        c.effort.as_str()
    };
    let args = args
        .iter()
        .map(|a| toml_str(a))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "{MARKER}\n\
         # Used only when Codex is started with --profile {CODEX_PROFILE} (the p2p-codex launcher does that).\n\
         model = {model}\n\
         model_provider = \"{CODEX_PROFILE}\"\n\
         # none turns the model's thinking off; low, medium and high turn it on.\n\
         model_reasoning_effort = {effort}\n\
         \n\
         [model_providers.{CODEX_PROFILE}]\n\
         name = \"NEXUS P2P network\"\n\
         base_url = {base}\n\
         wire_api = \"responses\"\n\
         \n\
         # The key is read from the app's owner-only key file; it is never written here.\n\
         [model_providers.{CODEX_PROFILE}.auth]\n\
         command = {cmd}\n\
         args = [{args}]\n\
         timeout_ms = 5000\n\
         refresh_interval_ms = 3600000\n",
        model = toml_str(&c.model),
        effort = toml_str(effort),
        base = toml_str(&format!("{}/v1", c.gateway_url.trim_end_matches('/'))),
        cmd = toml_str(&cmd),
    ))
}

/// The launcher script for an agent: sets the CA variable when needed and starts the agent with the app's file.
pub fn render_launcher(agent: &str, settings: &Path, ca: Option<&Path>, windows: bool) -> String {
    let marker = MARKER.trim_start_matches("# ");
    if windows {
        let mut s = format!("@echo off\r\nrem {marker}\r\n");
        if agent == "codex" {
            if let Some(ca) = ca {
                s.push_str(&format!(
                    "set \"CODEX_CA_CERTIFICATE={}\"\r\n",
                    ca.to_string_lossy()
                ));
            }
            s.push_str(&format!("codex --profile {CODEX_PROFILE} %*\r\n"));
        } else {
            s.push_str(&format!(
                "claude --settings \"{}\" %*\r\n",
                settings.to_string_lossy()
            ));
        }
        s
    } else {
        let mut s = format!("#!/bin/sh\n# {marker}\n");
        if agent == "codex" {
            if let Some(ca) = ca {
                s.push_str(&format!(
                    "CODEX_CA_CERTIFICATE='{}'; export CODEX_CA_CERTIFICATE\n",
                    ca.to_string_lossy()
                ));
            }
            s.push_str(&format!("exec codex --profile {CODEX_PROFILE} \"$@\"\n"));
        } else {
            s.push_str(&format!(
                "exec claude --settings '{}' \"$@\"\n",
                settings.to_string_lossy()
            ));
        }
        s
    }
}

/// Creates `dir` (and parents) with mode 0700 on Unix when missing.
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), AgentError> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
        .map_err(|_| AgentError::Io("the folder for the agents' files cannot be created"))
}

/// Replaces `path` with `text` atomically: a new temporary file next to it (`create_new`, `mode`), flushed, then
/// renamed over the target. SECURITY: rename replaces a link at `path` instead of following it (CWE-59, CWE-367).
pub(crate) fn replace_file(path: &Path, text: &str, mode: u32) -> Result<(), AgentError> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or(AgentError::Io("a file has no folder"))?;
    ensure_dir(dir)?;
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|_| AgentError::Io("no random source for a temporary file"))?;
    let tmp = dir.join(format!(
        ".p2p-tmp-{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode; // Windows: the file inherits the per-user folder's access list.
    let res = o
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, path));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(AgentError::Io("an agent file could not be written"));
    }
    Ok(())
}

/// True when the Codex profile at `path` is missing, or a regular file the app wrote (first line is [`MARKER`]).
fn codex_profile_ours(path: &Path) -> Result<bool, AgentError> {
    match std::fs::symlink_metadata(path) {
        Err(_) => Ok(false),
        Ok(m) if !m.is_file() => Err(AgentError::NotOurs(
            "Codex's p2p-network profile is not a plain file, so the app leaves it alone",
        )),
        Ok(_) => match read_small(path) {
            Some(t) if t.lines().next() == Some(MARKER) => Ok(true),
            _ => Err(AgentError::NotOurs(
                "Codex already has a p2p-network profile that the app did not write, so the app leaves it alone",
            )),
        },
    }
}

/// Checks a choice and the paths that will appear in commands. Returns the first problem.
fn check(c: &Choice, p: &Paths) -> Result<(), AgentError> {
    if !AGENTS.contains(&c.agent.as_str()) {
        return Err(AgentError::Invalid(
            "that agent is not one the app can set up",
        ));
    }
    if !url_ok(&c.gateway_url) {
        return Err(AgentError::Invalid(
            "the gateway address must be https://host[:port] (http:// only for this computer), with no path",
        ));
    }
    if !model_ok(&c.model) {
        return Err(AgentError::Invalid(
            "the model name has characters a gateway model name cannot have",
        ));
    }
    if !EFFORTS.contains(&c.effort.as_str()) {
        return Err(AgentError::Invalid(
            "the effort must be off, low, medium or high",
        ));
    }
    if !(CONTEXT_MIN..=CONTEXT_MAX).contains(&c.context_tokens) {
        return Err(AgentError::Invalid(
            "the context window must be 8192 to 2000000 tokens",
        ));
    }
    let mut paths = vec![p.key_file(), p.claude_settings(), p.codex_profile()];
    if let Some(ca) = &c.ca_file {
        if !ca.is_file() {
            return Err(AgentError::Invalid(
                "this setup's CA certificate (tls/ca/ca.pem) is missing",
            ));
        }
        paths.push(ca.clone());
    }
    if paths.iter().any(|x| !cmd_path_ok(x)) {
        return Err(AgentError::Invalid(
            "a folder name has a quote or another special character, so the agents' commands cannot name it safely",
        ));
    }
    Ok(())
}

/// Writes the files for one agent (config and launcher), replacing the app's earlier ones. Needs a saved key.
pub fn apply(p: &Paths, c: &Choice) -> Result<AgentRow, AgentError> {
    check(c, p)?;
    if read_small(&p.key_file()).is_none() {
        return Err(AgentError::Invalid("save a key for the agents first"));
    }
    let ca = c.ca_file.as_deref();
    if c.agent == "codex" {
        codex_profile_ours(&p.codex_profile())?;
        replace_file(
            &p.codex_profile(),
            &render_codex(c, &p.key_file(), p.windows)?,
            0o600,
        )?;
    } else {
        replace_file(
            &p.claude_settings(),
            &render_claude(c, &p.key_file(), p.windows),
            0o600,
        )?;
    }
    replace_file(
        &p.launcher(&c.agent),
        &render_launcher(&c.agent, &p.claude_settings(), ca, p.windows),
        0o700,
    )?;
    Ok(row(&c.agent, p))
}

/// Deletes the app's files for one agent. A Codex profile without the marker is left alone (and reported).
pub fn remove(p: &Paths, agent: &str) -> Result<(), AgentError> {
    if !AGENTS.contains(&agent) {
        return Err(AgentError::Invalid(
            "that agent is not one the app can set up",
        ));
    }
    if agent == "codex" {
        if codex_profile_ours(&p.codex_profile())? {
            std::fs::remove_file(p.codex_profile())
                .map_err(|_| AgentError::Io("the Codex profile could not be deleted"))?;
        }
    } else {
        remove_if_file(&p.claude_settings())?;
    }
    remove_if_file(&p.launcher(agent))
}

fn remove_if_file(path: &Path) -> Result<(), AgentError> {
    match std::fs::symlink_metadata(path) {
        Err(_) => Ok(()),
        // Our own folder: a link there is removed (the link, never its target).
        Ok(_) => std::fs::remove_file(path)
            .map_err(|_| AgentError::Io("an agent file could not be deleted")),
    }
}

/// Saves the key the agents use (pasted by the person). Replaces an earlier key. The value is never returned.
pub fn save_key(p: &Paths, key: &str) -> Result<(), AgentError> {
    let key = key.trim();
    if !secret_ok(key) {
        return Err(AgentError::Invalid(
            "that is not a P2P-AI API key (they start with p2p-)",
        ));
    }
    if !cmd_path_ok(&p.key_file()) {
        return Err(AgentError::Invalid(
            "the data folder's name has a quote or another special character, so the agents' commands cannot name it safely",
        ));
    }
    // SECURITY: owner-only (0600) and only the key, so `cat` prints exactly the credential (CWE-522).
    replace_file(&p.key_file(), key, 0o600)
}

/// Deletes the saved key. Configured agents then fail to sign in until a key is saved again.
pub fn forget_key(p: &Paths) -> Result<(), AgentError> {
    remove_if_file(&p.key_file())
}

/// Makes a key for this computer's agents on this setup's own gateway and saves it, without it ever reaching the
/// webview. If saving fails, the new key is deleted again so no key exists that nobody holds.
pub fn make_key(a: &Admin, p: &Paths) -> Result<(), AgentError> {
    let body =
        create_body("coding agents", None, None).map_err(|e| AgentError::Admin(e.to_string()))?;
    let (id, secret, _) =
        create_secret(a, body).map_err(|e: AdminError| AgentError::Admin(e.to_string()))?;
    if let Err(e) = save_key(p, &secret) {
        let _ = delete(a, &id);
        return Err(e);
    }
    Ok(())
}

/// This setup's own gateway, when `setup_dir` holds a gateway setup (`.env`, `secrets/admin_key`, `tls/ca/ca.pem`):
/// its loopback address and the CA certificate the agents must trust for it.
pub fn local_gateway(setup_dir: &Path) -> Option<(String, PathBuf)> {
    let env = crate::admin::read_env(setup_dir).ok()?;
    let ca = setup_dir.join("tls").join("ca").join("ca.pem");
    if !ca.is_file() || !setup_dir.join("secrets").join("admin_key").is_file() {
        return None;
    }
    Some((
        format!("https://127.0.0.1:{}", crate::admin::api_port(&env)),
        ca,
    ))
}

/// Reads back what the app wrote for one agent.
fn row(agent: &str, p: &Paths) -> AgentRow {
    let (label, dialect) = label(agent);
    let (mut url, mut model, mut effort, mut files) =
        (String::new(), String::new(), String::new(), Vec::new());
    let configured = if agent == "codex" {
        match read_small(&p.codex_profile()) {
            Some(t) if t.lines().next() == Some(MARKER) => {
                for l in t.lines() {
                    let val = |k: &str| {
                        l.strip_prefix(k)
                            .map(|v| v.trim().trim_matches('"').to_string())
                    };
                    if let Some(v) = val("model = ") {
                        model = v;
                    } else if let Some(v) = val("model_reasoning_effort = ") {
                        effort = if v == "none" { "off".into() } else { v };
                    } else if let Some(v) = val("base_url = ") {
                        url = v.trim_end_matches("/v1").to_string();
                    }
                }
                files.push(p.codex_profile().to_string_lossy().to_string());
                true
            }
            _ => false,
        }
    } else {
        match read_small(&p.claude_settings()).and_then(|t| serde_json::from_str::<Value>(&t).ok())
        {
            Some(v) => {
                let env = &v["env"];
                url = env["ANTHROPIC_BASE_URL"].as_str().unwrap_or("").to_string();
                model = env["ANTHROPIC_MODEL"].as_str().unwrap_or("").to_string();
                effort = if v["alwaysThinkingEnabled"] == json!(false) {
                    "off".into()
                } else {
                    v["effortLevel"].as_str().unwrap_or("").to_string()
                };
                files.push(p.claude_settings().to_string_lossy().to_string());
                true
            }
            None => false,
        }
    };
    let launcher = p.launcher(agent);
    let has_launcher = launcher.is_file();
    if has_launcher {
        files.push(launcher.to_string_lossy().to_string());
    }
    // SECURITY: what comes back from files is shown as text; still keep only allow-listed shapes (CWE-20, CWE-79).
    let keep = |s: String, ok: bool| if ok { s } else { String::new() };
    AgentRow {
        id: agent.into(),
        label: label.into(),
        dialect: dialect.into(),
        installed: on_path(agent, p),
        configured,
        gateway_url: keep(url.clone(), url_ok(&url)),
        model: keep(model.clone(), model_ok(&model)),
        effort: keep(effort.clone(), EFFORTS.contains(&effort.as_str())),
        launch: if configured && has_launcher {
            launcher.to_string_lossy().to_string()
        } else {
            String::new()
        },
        files,
    }
}

/// The page: one row per agent, whether a key is saved, and the launchers' folder.
pub fn view(p: &Paths) -> AgentsView {
    AgentsView {
        rows: AGENTS.iter().map(|a| row(a, p)).collect(),
        key_saved: read_small(&p.key_file())
            .map(|k| secret_ok(k.trim()))
            .unwrap_or(false),
        bin_dir: p.bin().to_string_lossy().to_string(),
        efforts: EFFORTS.iter().map(|e| e.to_string()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!(
            "p2p-agents-test-{}",
            r.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Test paths under `dir`. `windows` follows the build target, as the app does (`cfg!(windows)`): the
    /// file-writing tests then exercise the real command form of the system they run on (the Unix form needs a real
    /// `/bin/cat`, which Windows lacks; the Windows form is PowerShell).
    fn paths(dir: &Path, bin: Option<&Path>) -> Paths {
        Paths {
            root: dir.join("data").join("agents"),
            codex_home: dir.join("home").join(".codex"),
            path_var: bin.map(|b| b.as_os_str().to_owned()),
            windows: cfg!(windows),
        }
    }

    fn choice(agent: &str) -> Choice {
        Choice {
            agent: agent.into(),
            gateway_url: "https://gw.example.org:8443".into(),
            model: "qwen2.5-coder:7b".into(),
            effort: "medium".into(),
            context_tokens: 131_072,
            ca_file: None,
        }
    }

    const KEY: &str = "p2p-abcDEF0123456789_-xyz";

    #[test]
    fn models_are_allow_listed() {
        for ok in [
            "qwen2.5-coder:7b",
            "hf.co/user/repo:Q4_K_M",
            "llama3.1@sha256",
            "nexus/tiny+1",
        ] {
            assert!(model_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "a b",
            "a\"b",
            "a'b",
            "a$b",
            "a..b",
            "a//b",
            "a\nb",
            &"m".repeat(129),
            "é",
        ] {
            assert!(!model_ok(bad), "{bad}");
        }
    }

    #[test]
    fn urls_are_https_or_loopback_http() {
        for ok in [
            "https://gw.example.org",
            "https://gw.example.org:8443",
            "https://gw.example.org/",
            "https://127.0.0.1:8080",
            "https://[2001:db8::1]:443",
            "http://127.0.0.1:8080",
            "http://localhost:9",
            "http://[::1]:8080",
        ] {
            assert!(url_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "gw.example.org",
            "ftp://gw.example.org",
            "http://gw.example.org",
            "http://10.0.0.5:8080",
            "https://user:pw@gw.example.org",
            "https://gw.example.org/v1",
            "https://gw.example.org?x=1",
            "https://gw.example.org#f",
            "https://gw.example.org:0",
            "https://gw.example.org:99999",
            "https://gw.example.org:x",
            "https://-gw.example.org",
            "https://gw example.org",
            "https://gw.example.org\\x",
            "https://[zz::1]",
            "http://127.0.0.1.evil.org",
        ] {
            assert!(!url_ok(bad), "{bad}");
        }
    }

    #[test]
    fn command_paths_have_no_shell_characters() {
        for ok in [
            "/home/a/.p2p-ai/agents/network.key",
            "C:\\Users\\a b\\AppData\\Roaming\\P2P-AI\\agents\\network.key",
            "/opt/x (1)/k",
        ] {
            assert!(cmd_path_ok(Path::new(ok)), "{ok}");
        }
        for bad in [
            "relative/k",
            "/home/o'brien/k",
            "/a\"b",
            "/a$HOME",
            "/a`id`",
            "/a;b",
            "/a&b",
            "/a|b",
            "/a%PATH%",
            "/a!b",
            "/a\nb",
            "/a<b",
            "/a^b",
        ] {
            assert!(!cmd_path_ok(Path::new(bad)), "{bad}");
        }
    }

    #[test]
    fn claude_settings_hold_no_key_and_point_every_alias_at_the_model() {
        let c = Choice {
            ca_file: Some(PathBuf::from("/s/tls/ca/ca.pem")),
            ..choice("claude-code")
        };
        let t = render_claude(&c, Path::new("/d/agents/network.key"), false);
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["apiKeyHelper"], "cat '/d/agents/network.key'");
        assert_eq!(
            v["env"]["ANTHROPIC_BASE_URL"],
            "https://gw.example.org:8443"
        );
        for k in [
            "ANTHROPIC_MODEL",
            "ANTHROPIC_DEFAULT_OPUS_MODEL",
            "ANTHROPIC_DEFAULT_SONNET_MODEL",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL",
        ] {
            assert_eq!(v["env"][k], "qwen2.5-coder:7b", "{k}");
        }
        assert_eq!(v["env"]["NODE_EXTRA_CA_CERTS"], "/s/tls/ca/ca.pem");
        assert_eq!(v["env"]["CLAUDE_CODE_MAX_CONTEXT_TOKENS"], "131072");
        assert_eq!(v["effortLevel"], "medium");
        assert!(v.get("alwaysThinkingEnabled").is_none());
        assert!(
            v["env"].get("ANTHROPIC_AUTH_TOKEN").is_none()
                && v["env"].get("ANTHROPIC_API_KEY").is_none()
        );
        let off = render_claude(
            &Choice {
                effort: "off".into(),
                ..choice("claude-code")
            },
            Path::new("/k"),
            false,
        );
        let v: Value = serde_json::from_str(&off).unwrap();
        assert_eq!(v["alwaysThinkingEnabled"], false);
        assert!(v.get("effortLevel").is_none());
        assert!(
            v["env"].get("NODE_EXTRA_CA_CERTS").is_none(),
            "no CA for a public gateway"
        );
        let win = render_claude(
            &choice("claude-code"),
            Path::new("C:\\D\\agents\\network.key"),
            true,
        );
        assert!(
            win.contains("ReadAllText('C:\\\\D\\\\agents\\\\network.key')"),
            "{win}"
        );
    }

    #[test]
    fn codex_profile_has_marker_provider_and_auth_command() {
        // The Unix form names a real `cat` at a fixed path, so it can only be rendered where one exists (Unix).
        #[cfg(unix)]
        {
            let t = render_codex(
                &Choice {
                    effort: "off".into(),
                    ..choice("codex")
                },
                Path::new("/d/agents/network.key"),
                false,
            )
            .unwrap();
            assert_eq!(t.lines().next(), Some(MARKER));
            assert!(t.contains("model = \"qwen2.5-coder:7b\"\n"));
            assert!(t.contains("model_provider = \"p2p-network\"\n"));
            assert!(t.contains("model_reasoning_effort = \"none\"\n"));
            assert!(t.contains("[model_providers.p2p-network]\n"));
            assert!(t.contains("base_url = \"https://gw.example.org:8443/v1\"\n"));
            assert!(t.contains("wire_api = \"responses\"\n"));
            assert!(t.contains("[model_providers.p2p-network.auth]\n"));
            assert!(t.contains("args = [\"/d/agents/network.key\"]\n"));
            assert!(
                !t.contains("env_key") && !t.contains("bearer"),
                "no other credential source"
            );
        }
        let w = render_codex(&choice("codex"), Path::new("C:\\D\\network.key"), true).unwrap();
        // The Windows form carries the same profile shape and no other credential source.
        assert_eq!(w.lines().next(), Some(MARKER));
        assert!(w.contains("model_provider = \"p2p-network\"\n"));
        assert!(w.contains("[model_providers.p2p-network.auth]\n"));
        assert!(
            !w.contains("env_key") && !w.contains("bearer"),
            "no other credential source"
        );
        assert!(w.contains("command = \"powershell.exe\""));
        assert!(w.contains("ReadAllText('C:\\\\D\\\\network.key')"), "{w}");
        assert!(w.contains("model_reasoning_effort = \"medium\""));
        assert_eq!(toml_str("a\"b\\c\u{1}"), "\"a\\\"b\\\\c\\u0001\"");
    }

    #[test]
    fn launchers_start_the_agent_with_the_app_file() {
        let s = Path::new("/d/agents/claude-code.settings.json");
        assert_eq!(
            render_launcher("claude-code", s, None, false),
            format!("#!/bin/sh\n# {}\nexec claude --settings '/d/agents/claude-code.settings.json' \"$@\"\n", MARKER.trim_start_matches("# "))
        );
        let cx = render_launcher("codex", s, Some(Path::new("/s/ca.pem")), false);
        assert!(cx.contains("CODEX_CA_CERTIFICATE='/s/ca.pem'; export CODEX_CA_CERTIFICATE\n"));
        assert!(cx.ends_with("exec codex --profile p2p-network \"$@\"\n"));
        let w = render_launcher("codex", s, Some(Path::new("C:\\s\\ca.pem")), true);
        assert!(w.starts_with("@echo off\r\nrem "));
        assert!(w.contains("set \"CODEX_CA_CERTIFICATE=C:\\s\\ca.pem\"\r\n"));
        assert!(w.ends_with("codex --profile p2p-network %*\r\n"));
    }

    #[test]
    fn apply_needs_a_key_then_writes_owner_only_files_and_view_reads_them_back() {
        let d = tmp();
        let bin = d.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        // The program name the app looks for on this system (`claude` on Unix, `claude.exe`/`.cmd` on Windows).
        std::fs::write(
            bin.join(programs("claude-code", cfg!(windows))[0].as_str()),
            "",
        )
        .unwrap();
        let p = paths(&d, Some(&bin));
        assert_eq!(
            apply(&p, &choice("claude-code")),
            Err(AgentError::Invalid("save a key for the agents first"))
        );
        assert_eq!(
            save_key(&p, "sk-not-ours"),
            Err(AgentError::Invalid(
                "that is not a P2P-AI API key (they start with p2p-)"
            ))
        );
        save_key(&p, &format!("  {KEY}\n")).unwrap();
        assert_eq!(
            std::fs::read_to_string(p.key_file()).unwrap(),
            KEY,
            "only the key, trimmed"
        );
        let r = apply(&p, &choice("claude-code")).unwrap();
        assert!(r.configured && r.installed);
        assert_eq!(
            (r.model.as_str(), r.effort.as_str(), r.gateway_url.as_str()),
            ("qwen2.5-coder:7b", "medium", "https://gw.example.org:8443")
        );
        let cx = apply(
            &p,
            &Choice {
                effort: "off".into(),
                ..choice("codex")
            },
        )
        .unwrap();
        assert!(cx.configured && !cx.installed, "codex is not on PATH");
        assert_eq!(cx.effort, "off");
        assert_eq!(cx.gateway_url, "https://gw.example.org:8443");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |x: &Path| std::fs::metadata(x).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&p.key_file()), 0o600);
            assert_eq!(mode(&p.claude_settings()), 0o600);
            assert_eq!(mode(&p.codex_profile()), 0o600);
            assert_eq!(mode(&p.launcher("codex")), 0o700);
            assert_eq!(mode(&p.root), 0o700);
        }
        // No file the agents read holds the key.
        for f in [
            p.claude_settings(),
            p.codex_profile(),
            p.launcher("codex"),
            p.launcher("claude-code"),
        ] {
            assert!(!std::fs::read_to_string(&f).unwrap().contains(KEY), "{f:?}");
        }
        let v = view(&p);
        assert!(v.key_saved);
        assert_eq!(v.rows.len(), 2);
        assert!(
            !serde_json::to_string(&v).unwrap().contains(KEY),
            "the view never carries the key"
        );
        // A second apply replaces the file (new model) and leaves no temporary file behind.
        apply(
            &p,
            &Choice {
                model: "llama3.2:3b".into(),
                ..choice("claude-code")
            },
        )
        .unwrap();
        assert_eq!(view(&p).rows[0].model, "llama3.2:3b");
        assert!(std::fs::read_dir(&p.root).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".p2p-tmp")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn remove_deletes_only_what_the_app_wrote() {
        let d = tmp();
        let p = paths(&d, None);
        save_key(&p, KEY).unwrap();
        // The person's own Codex config and another profile stay untouched.
        ensure_dir(&p.codex_home).unwrap();
        std::fs::write(p.codex_home.join("config.toml"), "model = \"gpt-x\"\n").unwrap();
        std::fs::write(p.codex_home.join("work.config.toml"), "model = \"y\"\n").unwrap();
        apply(&p, &choice("codex")).unwrap();
        apply(&p, &choice("claude-code")).unwrap();
        remove(&p, "codex").unwrap();
        assert!(!p.codex_profile().exists() && !p.launcher("codex").exists());
        assert_eq!(
            std::fs::read_to_string(p.codex_home.join("config.toml")).unwrap(),
            "model = \"gpt-x\"\n"
        );
        assert!(p.codex_home.join("work.config.toml").exists());
        assert!(p.claude_settings().exists(), "the other agent stays");
        remove(&p, "claude-code").unwrap();
        assert!(!p.claude_settings().exists() && !p.launcher("claude-code").exists());
        assert!(p.key_file().exists(), "the key stays until Forget key");
        forget_key(&p).unwrap();
        assert!(!view(&p).key_saved);
        remove(&p, "codex").unwrap(); // nothing left: still fine
        assert_eq!(
            remove(&p, "aider"),
            Err(AgentError::Invalid(
                "that agent is not one the app can set up"
            ))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_codex_profile_the_app_did_not_write_is_never_touched() {
        let d = tmp();
        let p = paths(&d, None);
        save_key(&p, KEY).unwrap();
        ensure_dir(&p.codex_home).unwrap();
        std::fs::write(p.codex_profile(), "model = \"theirs\"\n").unwrap();
        assert!(matches!(
            apply(&p, &choice("codex")),
            Err(AgentError::NotOurs(_))
        ));
        assert!(matches!(remove(&p, "codex"), Err(AgentError::NotOurs(_))));
        assert_eq!(
            std::fs::read_to_string(p.codex_profile()).unwrap(),
            "model = \"theirs\"\n"
        );
        assert!(!view(&p).rows[1].configured);
        #[cfg(unix)]
        {
            // A link at the profile's name is refused too (its target is never written).
            std::fs::remove_file(p.codex_profile()).unwrap();
            let target = d.join("target.toml");
            std::fs::write(&target, MARKER).unwrap();
            std::os::unix::fs::symlink(&target, p.codex_profile()).unwrap();
            assert!(matches!(
                apply(&p, &choice("codex")),
                Err(AgentError::NotOurs(_))
            ));
            assert_eq!(std::fs::read_to_string(&target).unwrap(), MARKER);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn local_gateway_needs_a_gateway_setup() {
        let d = tmp();
        assert_eq!(local_gateway(&d), None);
        std::fs::write(d.join(".env"), "GATEWAY_API_PORT=8090\n").unwrap();
        std::fs::create_dir_all(d.join("tls").join("ca")).unwrap();
        std::fs::write(d.join("tls").join("ca").join("ca.pem"), "x").unwrap();
        assert_eq!(local_gateway(&d), None, "no admin key: not a gateway setup");
        std::fs::create_dir_all(d.join("secrets")).unwrap();
        std::fs::write(d.join("secrets").join("admin_key"), "x").unwrap();
        assert_eq!(
            local_gateway(&d),
            Some((
                "https://127.0.0.1:8090".to_string(),
                d.join("tls").join("ca").join("ca.pem")
            ))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_choices_are_refused_before_any_file_is_written() {
        let d = tmp();
        let p = paths(&d, None);
        save_key(&p, KEY).unwrap();
        let cases = [
            Choice {
                agent: "aider".into(),
                ..choice("codex")
            },
            Choice {
                gateway_url: "http://gw.example.org".into(),
                ..choice("codex")
            },
            Choice {
                model: "x\"; rm -rf /".into(),
                ..choice("codex")
            },
            Choice {
                effort: "max".into(),
                ..choice("codex")
            },
            Choice {
                context_tokens: 100,
                ..choice("claude-code")
            },
            Choice {
                ca_file: Some(d.join("missing.pem")),
                ..choice("claude-code")
            },
        ];
        for c in cases {
            assert!(
                matches!(apply(&p, &c), Err(AgentError::Invalid(_))),
                "{:?}",
                c
            );
        }
        assert!(!p.claude_settings().exists() && !p.codex_profile().exists());
        // A data folder whose name has a quote cannot be named in a command.
        let q = Paths {
            root: d.join("o'brien").join("agents"),
            ..paths(&d, None)
        };
        assert!(matches!(save_key(&q, KEY), Err(AgentError::Invalid(_))));
        let _ = std::fs::remove_dir_all(&d);
    }
}

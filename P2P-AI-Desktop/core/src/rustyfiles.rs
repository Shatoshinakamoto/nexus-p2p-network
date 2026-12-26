//! RustyFiles MCP policy & cross-platform exec configuration (`P2P-NEXT-FS-*`).
//!
//! Mirrors the `nexus-engine` `mcp_nx::rustyfiles` capability model so
//! `P2P-AI-Desktop` and `P2P-AI-Nodes` can optionally replace
//! `@modelcontextprotocol/server-filesystem` + `windows-exec` with our native
//! RustyFiles binary MCP toolkit.
//!
//! Inputs and trust boundaries:
//! - Target paths and execution requests arrive from the webview or MCP tool caller and are treated
//!   as untrusted (`CWE-20`).
//! - Outputs: validated `AccessMode` decisions and bounded `ValidatedExecCommand` specs (argument
//!   arrays only, no shell invocation).
//! - Security controls: lexical `..` traversal rejection (`CWE-22`), program basename allow-list
//!   (`CWE-78`), NUL/newline argument rejection (`CWE-88`), an env-var allow-list
//!   (`CWE-526`, `CWE-426`), and bounded timeouts/argument sizes (`CWE-400`).

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EXEC_ARGS: usize = 64;
pub const MAX_EXEC_ARG_BYTES: usize = 4096;
pub const MAX_EXEC_TIMEOUT_MS: u64 = 300_000;
pub const MAX_EXEC_ENV_VARS: usize = 16;
/// Variables a caller may set: output, language and log settings that no tool runs as code.
pub const EXEC_ENV_ALLOWED: &[&str] = &[
    "CI",
    "COLUMNS",
    "FORCE_COLOR",
    "LANG",
    "LC_ALL",
    "LINES",
    "NO_COLOR",
    "RUST_BACKTRACE",
    "RUST_LOG",
    "TERM",
    "TZ",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    Denied,
    ReadOnly,
    WriteOnly,
    ReadWrite,
    ExecAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRule {
    pub path: String,
    #[serde(default = "default_true")]
    pub recursive: bool,
    pub mode: AccessMode,
    #[serde(default)]
    pub allow_hidden: bool,
    #[serde(default = "default_max_bytes")]
    pub max_file_bytes: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_bytes() -> usize {
    DEFAULT_MAX_FILE_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustyFilesPolicy {
    pub enabled: bool,
    pub replace_default_filesystem_mcp: bool,
    pub native_exec_enabled: bool,
    pub rules: Vec<FolderRule>,
    pub denied_substrings: Vec<String>,
    pub allowed_programs: Vec<String>,
}

impl Default for RustyFilesPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            replace_default_filesystem_mcp: false,
            native_exec_enabled: true,
            rules: Vec::new(),
            denied_substrings: vec![
                ".git/hooks".into(),
                ".git\\hooks".into(),
                ".ssh".into(),
                "id_rsa".into(),
                "id_ed25519".into(),
            ],
            allowed_programs: vec![
                "cargo".into(),
                "npm".into(),
                "node".into(),
                "python".into(),
                "go".into(),
                "git".into(),
            ],
        }
    }
}

fn normalize_lexical(p: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::ParentDir => return Err("path traversal (`..`) forbidden (CWE-22)".into()),
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("empty path".into());
    }
    Ok(out)
}

impl RustyFilesPolicy {
    pub fn resolve_access(&self, target: &Path) -> Result<AccessMode, String> {
        let norm = normalize_lexical(target)?;
        let low = norm.to_string_lossy().to_lowercase();
        for d in &self.denied_substrings {
            if low.contains(&d.to_lowercase()) {
                return Ok(AccessMode::Denied);
            }
        }
        let mut best_depth: Option<usize> = None;
        let mut best_mode = AccessMode::Denied;
        for rule in &self.rules {
            let r_norm = normalize_lexical(Path::new(&rule.path))?;
            let matched = if norm == r_norm
                || (rule.recursive && norm.starts_with(&r_norm))
                || (!rule.recursive && norm.parent() == Some(r_norm.as_path()))
            {
                Some(r_norm.components().count())
            } else {
                None
            };
            if let Some(depth) = matched {
                if best_depth.is_none_or(|prev| {
                    depth > prev || (depth == prev && rule.mode == AccessMode::Denied)
                }) {
                    best_depth = Some(depth);
                    best_mode = rule.mode;
                }
            }
        }
        Ok(best_mode)
    }

    pub fn to_mcp_config_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    /// Validate a native cross-platform command execution request against this folder policy.
    ///
    /// Security: enforces `enabled && native_exec_enabled`, checks that `workdir` resolves to
    /// [`AccessMode::ExecAllowed`] (`CWE-22`, `CWE-284`), allow-lists the bare program name against
    /// `allowed_programs` with no path separators (`CWE-78`, `CWE-426`), rejects NUL/CR/LF bytes
    /// (`CWE-88`), caps counts/sizes/timeouts (`CWE-400`), and allow-lists env
    /// keys (`CWE-426`, `CWE-526`). It starts nothing itself.
    ///
    /// Limits: an allowed interpreter (`python`, `node`) or build tool still runs whatever code its
    /// arguments or the folder name, and `workdir` is checked by its text only, so links are not
    /// resolved. The process that runs the command has to be sandboxed.
    pub fn validate_exec(&self, req: &ExecRequest) -> Result<ValidatedExecCommand, String> {
        if !self.enabled || !self.native_exec_enabled {
            return Err("native exec is disabled by policy".into());
        }
        if req.timeout_ms == 0 || req.timeout_ms > MAX_EXEC_TIMEOUT_MS {
            return Err("exec timeout_ms out of bounds (1..=300000)".into());
        }
        if req.args.len() > MAX_EXEC_ARGS {
            return Err("too many exec arguments (CWE-400)".into());
        }
        if req.env_allow.len() > MAX_EXEC_ENV_VARS {
            return Err("too many env overrides (CWE-400)".into());
        }

        // SECURITY: program must be a bare allow-listed name without path separators or shell chars (CWE-78, CWE-426).
        let prog = req.program.trim();
        if prog.is_empty()
            || prog.len() > 64
            || !prog
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("program name contains disallowed characters (CWE-78)".into());
        }
        if !self
            .allowed_programs
            .iter()
            .any(|p| p.eq_ignore_ascii_case(prog))
        {
            return Err(format!("program `{prog}` is not in allowed_programs"));
        }

        // SECURITY: workdir must resolve strictly to ExecAllowed under lexical normalization (CWE-22, CWE-284).
        let workdir_norm = normalize_lexical(&req.workdir)?;
        if self.resolve_access(&workdir_norm)? != AccessMode::ExecAllowed {
            return Err("workdir does not have exec_allowed permission".into());
        }

        let mut clean_args = Vec::with_capacity(req.args.len());
        for arg in &req.args {
            if arg.len() > MAX_EXEC_ARG_BYTES {
                return Err("exec argument exceeds 4096-byte cap (CWE-400)".into());
            }
            if arg.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                return Err("exec argument contains NUL or newline control byte (CWE-88)".into());
            }
            clean_args.push(arg.clone());
        }

        let mut clean_env = Vec::with_capacity(req.env_allow.len());
        for (k, v) in &req.env_allow {
            let key = k.as_str();
            // SECURITY: allow-list. Many tools run code named in a variable (LD_PRELOAD, NODE_OPTIONS,
            // PYTHONPATH, RUSTC_WRAPPER, GIT_SSH_COMMAND), so no deny-list is complete (CWE-426, CWE-526).
            if !EXEC_ENV_ALLOWED.contains(&key) {
                return Err("env key is not in the allow-list".into());
            }
            if v.len() > MAX_EXEC_ARG_BYTES || v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
            {
                return Err("env value invalid or oversized".into());
            }
            clean_env.push((key.to_string(), v.clone()));
        }

        Ok(ValidatedExecCommand {
            program: prog.to_string(),
            args: clean_args,
            workdir: workdir_norm,
            timeout_ms: req.timeout_ms,
            env_allow: clean_env,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub timeout_ms: u64,
    #[serde(default)]
    pub env_allow: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedExecCommand {
    pub program: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub timeout_ms: u64,
    pub env_allow: Vec<(String, String)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_recursive_and_blocks_traversal() {
        let mut policy = RustyFilesPolicy {
            enabled: true,
            ..Default::default()
        };
        policy.rules.push(FolderRule {
            path: "/workspace".into(),
            recursive: true,
            mode: AccessMode::ReadOnly,
            allow_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        });
        policy.rules.push(FolderRule {
            path: "/workspace/src".into(),
            recursive: true,
            mode: AccessMode::ExecAllowed,
            allow_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        });
        assert_eq!(
            policy
                .resolve_access(Path::new("/workspace/README.md"))
                .unwrap(),
            AccessMode::ReadOnly
        );
        assert_eq!(
            policy
                .resolve_access(Path::new("/workspace/src/main.rs"))
                .unwrap(),
            AccessMode::ExecAllowed
        );
        assert_eq!(
            policy
                .resolve_access(Path::new("/workspace/.ssh/id_rsa"))
                .unwrap(),
            AccessMode::Denied
        );
        assert!(policy
            .resolve_access(Path::new("/workspace/../etc/passwd"))
            .is_err());
    }

    #[test]
    fn validate_exec_enforces_workdir_program_and_env_allowlists() {
        let mut policy = RustyFilesPolicy {
            enabled: true,
            ..Default::default()
        };
        policy.rules.push(FolderRule {
            path: "/workspace".into(),
            recursive: true,
            mode: AccessMode::ReadOnly,
            allow_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        });
        policy.rules.push(FolderRule {
            path: "/workspace/app".into(),
            recursive: true,
            mode: AccessMode::ExecAllowed,
            allow_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        });

        let ok_req = ExecRequest {
            program: "cargo".into(),
            args: vec!["test".into(), "--lib".into()],
            workdir: PathBuf::from("/workspace/app"),
            timeout_ms: 30_000,
            env_allow: vec![("RUST_BACKTRACE".into(), "1".into())],
        };
        let validated = policy.validate_exec(&ok_req).expect("valid exec request");
        assert_eq!(validated.program, "cargo");
        assert_eq!(validated.args, vec!["test", "--lib"]);

        // Read-only workdir must be denied.
        let ro_req = ExecRequest {
            workdir: PathBuf::from("/workspace"),
            ..ok_req.clone()
        };
        assert!(policy.validate_exec(&ro_req).is_err());

        // Path-smuggled or unlisted programs must be denied.
        let bad_prog = ExecRequest {
            program: "/bin/sh".into(),
            ..ok_req.clone()
        };
        assert!(policy.validate_exec(&bad_prog).is_err());
        let unlisted_prog = ExecRequest {
            program: "curl".into(),
            ..ok_req.clone()
        };
        assert!(policy.validate_exec(&unlisted_prog).is_err());

        // Newline injection in args and LD_PRELOAD/TOKEN in env must be denied.
        let bad_arg = ExecRequest {
            args: vec!["test\nrm -rf /".into()],
            ..ok_req.clone()
        };
        assert!(policy.validate_exec(&bad_arg).is_err());
        let bad_env = ExecRequest {
            env_allow: vec![("LD_PRELOAD".into(), "/tmp/evil.so".into())],
            ..ok_req.clone()
        };
        assert!(policy.validate_exec(&bad_env).is_err());
        for key in [
            "NEXUS_TOKEN",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "RUSTC_WRAPPER",
            "PATH",
            " CI",
        ] {
            let env = ExecRequest {
                env_allow: vec![(key.into(), "abc".into())],
                ..ok_req.clone()
            };
            assert!(policy.validate_exec(&env).is_err(), "{key} accepted");
        }
    }
}

//! RustyFiles MCP policy & cross-platform exec configuration (`P2P-NEXT-FS-*`).
//! Mirrors the `nexus-engine` `mcp_nx::rustyfiles` capability model so
//! `P2P-AI-Desktop` and `P2P-AI-Nodes` can optionally replace
//! `@modelcontextprotocol/server-filesystem` + `windows-exec` with our native
//! RustyFiles binary MCP toolkit.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_MAX_FILE_BYTES: usize = 4 * 1024 * 1024;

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
}

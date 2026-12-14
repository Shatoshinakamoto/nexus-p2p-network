//! cli.rs -- the owner's opt-in "installed Codex CLI" source (ADR-039 choice O10, option B).
//!
//! Purpose: by default the Codex sandbox stage is this helper itself, built from Codex's crates at
//! a pinned tag. An owner may instead pick a Codex CLI they installed themselves (for example
//! `npm install -g @openai/codex`) with `--codex-cli /absolute/path/to/codex`. The installed `codex`
//! program contains the same sandbox stage: started with argv[0] = `codex-linux-sandbox` it reads
//! `--sandbox-policy-cwd DIR --permission-profile JSON -- PROGRAM ARGS`, exactly what this helper's
//! own stage reads. The helper still does everything else (job checks, bubblewrap choice, limits,
//! the restricted profile), so only the stage program changes.
//!
//! How it is checked (every `exec` and every `probe`; any failure means "use the pinned helper"):
//!   1. the path is absolute and clean, names a regular file called `codex`, is owned by root or by
//!      the user running the helper, and is not writable by group or others (CWE-426, CWE-732);
//!   2. it is not inside the job's workspace (a job must never choose the sandbox program);
//!   3. `codex --version` (run with an empty environment, 10 s limit, 4 KiB of output) says
//!      `codex-cli X.Y.Z` with X.Y inside the tested range below. Codex changes every week, so a
//!      version outside the range is refused rather than trusted (NIST SI-7, CM-14);
//!   4. bubblewrap rules (bwrap.rs) are applied to the CLI's folder too: an npm install ships
//!      `codex-resources/bwrap` (Codex's own bubblewrap build) beside the program, and that copy
//!      must be removed before the CLI can be used (CVE-2026-87766, CWE-59).
//!
//! Inputs / trust: the path comes from the runner's own configuration (P2P_SANDBOX_CODEX_CLI),
//! never from a job. Output: [`CliInfo`] or a fixed-text reason (CWE-209: no paths echoed).
//! Dependencies: standard library only.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Oldest installed Codex CLI version tested with this helper (major, minor).
/// Tested 2026-12-12 with codex-cli 0.177.3 (HistoryTest run in docs/features/codex-linux-sandbox.md).
pub const TESTED_MIN: (u32, u32) = (0, 177);
/// Newest tested minor release; any patch release of it is accepted. Widen only after a new run.
pub const TESTED_MAX: (u32, u32) = (0, 177);

/// argv[0] that makes the installed `codex` program run its Linux sandbox stage.
pub const STAGE_ARG0: &str = "codex-linux-sandbox";

/// Shown to the owner: this source is not pinned by us.
pub const LABEL: &str = "your Codex install (not pinned)";

/// What the probe reports about an accepted installed CLI.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CliInfo {
    pub path: String,
    pub version: String,
    pub label: &'static str,
}

/// Parses `codex-cli 0.177.3` (the first line of `codex --version`).
pub fn parse_version(out: &str) -> Option<(u32, u32, u32)> {
    let word = out.lines().next()?.trim().strip_prefix("codex-cli ")?;
    let mut it = word.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    // SECURITY: digits only, so "0.177.0-alpha.1" is refused rather than read as 0.177.0.
    let c = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// True when (major, minor) is inside [TESTED_MIN, TESTED_MAX].
pub fn in_tested_range(v: (u32, u32, u32)) -> bool {
    let mm = (v.0, v.1);
    mm >= TESTED_MIN && mm <= TESTED_MAX
}

/// Checks the owner's installed Codex CLI (see the module comment). `workspace` is the job's
/// writable folder (None in the probe's own bubblewrap check).
///
/// Errors: fixed text naming the rule that failed; the caller then uses the pinned helper.
pub fn check(cli: &Path, workspace: Option<&Path>) -> Result<CliInfo, &'static str> {
    // SECURITY: absolute, clean, exact name (CWE-426: no PATH lookup, no relative path).
    if !cli.is_absolute()
        || cli.file_name().and_then(|n| n.to_str()) != Some("codex")
        || cli.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err("--codex-cli must be the absolute path of a program named codex");
    }
    let md = std::fs::metadata(cli).map_err(|_| "--codex-cli does not name a file")?;
    if !md.is_file() || md.mode() & 0o111 == 0 {
        return Err("--codex-cli does not name a program file");
    }
    // SECURITY: whoever can rewrite the program can replace the sandbox (CWE-732).
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    if (md.uid() != 0 && md.uid() != me) || md.mode() & 0o022 != 0 {
        return Err(
            "--codex-cli must be owned by root or this user and not writable by group or others",
        );
    }
    let real = std::fs::canonicalize(cli).map_err(|_| "--codex-cli cannot be resolved")?;
    if let Some(ws) = workspace
        && (real.starts_with(ws) || cli.starts_with(ws))
    {
        return Err("--codex-cli is inside the workspace");
    }
    let out = version_output(&real).ok_or("--codex-cli did not answer --version")?;
    let v = parse_version(&out).ok_or("--codex-cli gave an unknown version")?;
    if !in_tested_range(v) {
        return Err("--codex-cli version is outside the tested range");
    }
    Ok(CliInfo {
        path: real.display().to_string(),
        version: format!("{}.{}.{}", v.0, v.1, v.2),
        label: LABEL,
    })
}

/// Runs `cli --version` with an empty environment and a 10 s limit; returns at most 4 KiB.
fn version_output(cli: &PathBuf) -> Option<String> {
    let mut child = Command::new(cli)
        .arg("--version")
        // SECURITY: nothing from the runner's environment reaches the owner's program here.
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut buf = Vec::new();
    // SECURITY: bounded read (CWE-400).
    child.stdout.take()?.take(4096).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("codex-cli 0.177.3\n"), Some((0, 177, 3)));
        assert_eq!(parse_version("codex-cli 0.177.0-alpha.1"), None);
        assert_eq!(parse_version("codex 0.177.3"), None);
        assert_eq!(parse_version("codex-cli 0.177"), None);
        assert!(in_tested_range((0, 177, 0)));
        assert!(in_tested_range((0, 177, 99)));
        assert!(!in_tested_range((0, 176, 9)));
        assert!(!in_tested_range((0, 178, 0)));
    }

    #[test]
    fn path_rules() {
        assert!(check(Path::new("codex"), None).is_err());
        assert!(check(Path::new("/usr/bin/../bin/codex"), None).is_err());
        assert!(check(Path::new("/usr/bin/not-codex"), None).is_err());
        assert!(check(Path::new("/nonexistent/codex"), None).is_err());
    }

    #[test]
    fn group_writable_and_workspace_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cbxcli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("codex");
        std::fs::write(&f, "#!/bin/sh\necho 'codex-cli 0.177.3'\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check(&f, None).is_err(), "group-writable accepted");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ok = check(&f, None).expect("a tested version is accepted");
        assert_eq!(ok.version, "0.177.3");
        assert!(
            check(&f, Some(&dir)).is_err(),
            "a CLI inside the workspace was accepted"
        );
        std::fs::write(&f, "#!/bin/sh\necho 'codex-cli 0.178.0'\n").unwrap();
        assert!(check(&f, None).is_err(), "an untested version was accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

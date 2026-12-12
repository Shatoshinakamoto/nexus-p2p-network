//! bwrap.rs -- choose and check the bubblewrap program Codex's sandbox will use.
//!
//! Purpose: Codex's Linux sandbox uses the first `bwrap` on PATH (outside the current folder) and,
//! when there is none, falls back to a copy bundled beside the program. That bundled copy is
//! bubblewrap 0.11.2 in Codex's own releases, which has CVE-2026-87766 (CWE-59: during set-up,
//! bubblewrap can follow a parent symlink through /oldroot and write outside the sandbox as the
//! launching user; fixed in bubblewrap 0.12.0). A job step can plant such a symlink in its
//! workspace for the next step, so this matters here.
//!
//! This module makes sure that:
//!   1. no bundled copy can ever be found: none of the places Codex looks beside this program may
//!      hold a `bwrap` file (fail closed if one does);
//!   2. the first `bwrap` on PATH is the one Codex will use, and it is a system program: an
//!      absolute, root-owned regular file in a root-owned folder, neither writable by group or
//!      others, and not inside the workspace or the current folder;
//!   3. its version is 0.12.0 or later, unless the owner explicitly accepts an older distribution
//!      package (distributions often backport the fix without changing the version number).
//!
//! Inputs: PATH (from the runner), the workspace path (validated by spec.rs).
//! Output: [`BwrapInfo`] or a fixed-text error.
//!
//! Security controls: CWE-59 / CVE-2026-87766 (no bundled 0.11.2, version gate); CWE-426 /
//! CWE-427 (untrusted search path: root ownership and no writable folders); NIST SI-7 (only the
//! system's own program runs as the sandbox builder); fail closed (NIST SC-24).
//!
//! Dependencies: standard library (libc only in tests).

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// First bubblewrap release with the CVE-2026-87766 fix.
pub const FIXED_VERSION: (u32, u32, u32) = (0, 12, 0);

/// What the probe reports about the chosen bubblewrap.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BwrapInfo {
    pub path: String,
    pub version: String,
    /// True when the version is 0.12.0 or later.
    pub fixed: bool,
    /// True when the owner accepted an older (distribution-patched) package.
    pub accepted_unfixed: bool,
    pub setuid: bool,
}

/// The places Codex 0.172.0 looks for a bundled bubblewrap beside its own program
/// (linux-sandbox/src/bundled_bwrap.rs legacy_candidates_for_exe).
pub fn bundled_candidates(exe: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = exe.parent() {
        out.push(dir.join("codex-resources").join("bwrap"));
        if let Some(up) = dir.parent() {
            out.push(up.join("codex-resources").join("bwrap"));
        }
        out.push(dir.join("bwrap"));
    }
    out
}

/// Parses "bubblewrap 0.9.0" (the output of `bwrap --version`).
pub fn parse_version(out: &str) -> Option<(u32, u32, u32)> {
    let word = out.trim().strip_prefix("bubblewrap ")?;
    let mut it = word.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    // SECURITY: each part must be digits only, so "0.12.0rc1" is refused rather than read as 0.12.0.
    let c = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// True when `p` is `dir` or inside it (both absolute, already free of `.`/`..`).
fn inside(p: &Path, dir: &Path) -> bool {
    dir != Path::new("/") && p.starts_with(dir)
}

/// Root-owned and not writable by group or others.
fn root_safe(md: &std::fs::Metadata) -> bool {
    md.uid() == 0 && md.mode() & 0o022 == 0
}

/// Finds the first `bwrap` on PATH and checks it (see the module comment).
///
/// Parameters: `path_var` = the PATH value Codex will see; `workspace` = the job's writable folder;
/// `cwd` = the current folder; `exe` = this program; `accept_unfixed` = the owner's opt-in.
/// Errors: fixed text naming the rule that failed (CWE-209: no paths echoed).
pub fn choose(
    path_var: &str,
    workspace: Option<&Path>,
    cwd: &Path,
    exe: &Path,
    accept_unfixed: bool,
) -> Result<BwrapInfo, &'static str> {
    // SECURITY: never let Codex fall back to its bundled bubblewrap 0.11.2 (CVE-2026-87766).
    for c in bundled_candidates(exe) {
        if std::fs::symlink_metadata(&c).is_ok() {
            return Err(
                "a bundled bwrap sits beside this program; remove it (only the system bubblewrap may be used)",
            );
        }
    }
    let mut first: Option<PathBuf> = None;
    for dir in path_var.split(':') {
        // Codex skips relative PATH entries the same way (they depend on the current folder).
        if dir.is_empty() || !dir.starts_with('/') {
            continue;
        }
        let cand = Path::new(dir).join("bwrap");
        if let Ok(md) = std::fs::metadata(&cand)
            && md.is_file()
            && md.mode() & 0o111 != 0
        {
            first = Some(cand);
            break;
        }
    }
    let first = first.ok_or("no bwrap on PATH: install your distribution's bubblewrap package")?;
    // SECURITY: resolve links, then check the real file and its folder (CWE-426, CWE-59).
    let real = std::fs::canonicalize(&first).map_err(|_| "the bwrap on PATH cannot be resolved")?;
    if let Some(ws) = workspace
        && (inside(&real, ws) || inside(&first, ws))
    {
        return Err("the bwrap on PATH is inside the workspace");
    }
    if inside(&real, cwd) || inside(&first, cwd) {
        return Err("the bwrap on PATH is inside the current folder");
    }
    let md = std::fs::metadata(&real).map_err(|_| "the bwrap on PATH cannot be read")?;
    let parent = real.parent().ok_or("the bwrap on PATH has no folder")?;
    let pmd = std::fs::metadata(parent).map_err(|_| "the bwrap folder cannot be read")?;
    let first_parent_ok = first
        .parent()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| root_safe(&m))
        .unwrap_or(false);
    if !md.is_file() || !root_safe(&md) || !root_safe(&pmd) || !first_parent_ok {
        return Err(
            "the bwrap on PATH must be a root-owned system program in a root-owned folder, not writable by others",
        );
    }
    let out = version_output(&real).ok_or("bwrap --version gave no answer")?;
    let ver = parse_version(&out).ok_or("bwrap --version gave an unknown answer")?;
    let fixed = ver >= FIXED_VERSION;
    if !fixed && !accept_unfixed {
        return Err(
            "bubblewrap older than 0.12.0 (CVE-2026-87766); install 0.12.0+ or, if your distribution patched it, start with --accept-unfixed-bwrap",
        );
    }
    Ok(BwrapInfo {
        path: real.display().to_string(),
        version: format!("{}.{}.{}", ver.0, ver.1, ver.2),
        fixed,
        accepted_unfixed: !fixed,
        setuid: md.mode() & 0o4000 != 0,
    })
}

/// Runs `bwrap --version` with an empty environment and a 5 s limit; returns at most 256 bytes.
fn version_output(bwrap: &Path) -> Option<String> {
    let mut child = Command::new(bwrap)
        .arg("--version")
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
            Ok(None) if start.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    use std::io::Read;
    let mut buf = Vec::new();
    // SECURITY: bounded read (CWE-400).
    child.stdout.take()?.take(256).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("bubblewrap 0.9.0\n"), Some((0, 9, 0)));
        assert_eq!(parse_version("bubblewrap 0.12.0"), Some((0, 12, 0)));
        assert_eq!(parse_version("bubblewrap 0.12.0rc1"), None);
        assert_eq!(parse_version("bwrap 0.12.0"), None);
        assert_eq!(parse_version("bubblewrap 1.2"), None);
        assert!(
            (0, 11, 2) < FIXED_VERSION && (0, 12, 0) >= FIXED_VERSION && (1, 0, 0) >= FIXED_VERSION
        );
    }

    #[test]
    fn bundled_places() {
        let c = bundled_candidates(Path::new("/opt/p2p/bin/p2p-codexbox-linux"));
        assert_eq!(
            c,
            vec![
                PathBuf::from("/opt/p2p/bin/codex-resources/bwrap"),
                PathBuf::from("/opt/p2p/codex-resources/bwrap"),
                PathBuf::from("/opt/p2p/bin/bwrap"),
            ]
        );
    }

    #[test]
    fn refuses_a_bundled_copy_and_an_untrusted_path() {
        let d = std::env::temp_dir().join(format!("cbx-test-{}", std::process::id()));
        let bin = d.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("p2p-codexbox-linux");
        std::fs::write(bin.join("bwrap"), b"#!/bin/sh\n").unwrap();
        let e = choose("/usr/bin", None, Path::new("/"), &exe, false).unwrap_err();
        assert!(e.contains("bundled"));
        std::fs::remove_file(bin.join("bwrap")).unwrap();
        // A bwrap in a folder this test user owns is never accepted (not root-owned, or inside cwd).
        let fake = d.join("path");
        std::fs::create_dir_all(&fake).unwrap();
        let f = fake.join("bwrap");
        std::fs::write(&f, b"#!/bin/sh\necho bubblewrap 9.9.9\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pv = format!("{}:/usr/bin", fake.display());
        if unsafe { libc::geteuid() } != 0 {
            assert!(choose(&pv, None, Path::new("/"), &exe, true).is_err());
        }
        assert!(choose(&pv, Some(&d), Path::new("/"), &exe, true).is_err());
        assert!(choose(&pv, None, &d, &exe, true).is_err());
        assert!(choose("relative:", None, Path::new("/"), &exe, true).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}

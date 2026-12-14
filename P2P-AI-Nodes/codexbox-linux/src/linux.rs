//! linux.rs -- turn a validated [`ExecSpec`] into one Codex Linux sandbox run.
//!
//! Purpose: `p2p-codexbox-linux exec` (main.rs) checks bubblewrap (bwrap.rs), applies the job's
//! resource limits to itself, builds a Codex permission profile (only the workspace writable, the
//! read roots read-only, network off), checks that Codex accepts the profile, and then replaces
//! itself with Codex's sandbox stage: this same program, started again with Codex's own arguments
//! (`--sandbox-policy-cwd ... --permission-profile ... -- PROGRAM ARGS`), which main.rs hands to
//! `codex_linux_sandbox::run_main`. Codex then builds the bubblewrap sandbox, sets no_new_privs and
//! its seccomp filter, and execs the job program inside.
//!
//! Inputs: the spec (runner + signed job), PATH (runner). Output: never returns on success.
//!
//! Security controls:
//!   - NIST AC-6 / CWE-732: the profile is deny-by-default; only the workspace is writable.
//!   - NIST SC-7: network is `restricted` (Codex: new network namespace plus seccomp socket filter).
//!   - CWE-400: RLIMIT_AS / CPU / NPROC / NOFILE / FSIZE as the runner asked, soft = hard, no core
//!     dumps (CWE-528); limits are inherited by bubblewrap and the job.
//!   - CWE-88: the job's program and argv only ever follow "--".
//!   - Fail closed: any error before the exec ends with exit 126 and the job never runs.
//!
//! Dependencies: codex-protocol (profile type, to check the JSON Codex will parse), libc, serde_json.

use crate::spec::ExecSpec;
use std::ffi::CString;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Sets one resource limit (soft = hard, so the job cannot raise it again).
fn set_limit(res: libc::__rlimit_resource_t, v: u64) -> Result<(), &'static str> {
    let rl = libc::rlimit {
        rlim_cur: v,
        rlim_max: v,
    };
    // SAFETY: setrlimit reads a local struct.
    if unsafe { libc::setrlimit(res, &rl) } != 0 {
        return Err("cannot set a resource limit");
    }
    Ok(())
}

/// Counts the processes (threads too, as RLIMIT_NPROC does) of this user, from /proc.
fn user_process_count() -> u64 {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let mut n: u64 = 0;
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if !e
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if let Ok(md) = std::fs::metadata(e.path())
                && md.uid() == uid
            {
                let t = std::fs::read_dir(e.path().join("task"))
                    .map(|t| t.count() as u64)
                    .unwrap_or(1);
                n = n.saturating_add(t.max(1));
            }
        }
    }
    n
}

/// Applies the spec's resource limits; no core dumps ever (CWE-528). Same rules as p2p-nativebox.
pub fn apply_limits(spec: &ExecSpec) -> Result<(), &'static str> {
    set_limit(libc::RLIMIT_CORE, 0)?;
    let mib = 1024 * 1024;
    if spec.mem_mb > 0 {
        set_limit(libc::RLIMIT_AS, spec.mem_mb.saturating_mul(mib))?;
    }
    if spec.cpu_s > 0 {
        set_limit(libc::RLIMIT_CPU, spec.cpu_s)?;
    }
    if spec.nproc > 0 {
        // RLIMIT_NPROC counts every process of this user; the job gets its allowance on top of what
        // runs now, plus a few for Codex's own stages and bubblewrap (CWE-400).
        set_limit(
            libc::RLIMIT_NPROC,
            user_process_count()
                .saturating_add(spec.nproc)
                .saturating_add(4),
        )?;
    }
    if spec.nofile > 0 {
        set_limit(libc::RLIMIT_NOFILE, spec.nofile)?;
    }
    if spec.fsize_mb > 0 {
        set_limit(libc::RLIMIT_FSIZE, spec.fsize_mb.saturating_mul(mib))?;
    }
    Ok(())
}

/// Checks the workspace: an existing directory (not a symlink) owned by this user.
///
/// Security: a symlinked or foreign workspace could point the only writable rule somewhere else
/// (CWE-59, CWE-283).
pub fn check_workspace(ws: &Path) -> Result<(), &'static str> {
    let md = std::fs::symlink_metadata(ws).map_err(|_| "the workspace does not exist")?;
    // SAFETY: getuid cannot fail.
    if !md.is_dir() || md.uid() != unsafe { libc::getuid() } {
        return Err("the workspace must be a folder of this user, not a link");
    }
    Ok(())
}

/// Codex 0.172.0's Linux platform defaults (linux-sandbox/src/bwrap.rs
/// LINUX_PLATFORM_DEFAULT_READ_ROOTS), granted by the `minimal` special path.
pub const CODEX_MINIMAL_ROOTS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/current-system/sw",
];

/// Builds the Codex permission profile JSON for one step and checks that Codex parses it.
///
/// Read roots are read-only and skipped when missing; the workspace is writable; nothing else is
/// reachable; network is restricted. `me` (this program's own file) is added read-only, because
/// Codex starts it again inside bubblewrap to apply seccomp just before the job program runs.
///
/// Security: `me` is a root-installed program file, not a folder; a job that runs it inside the
/// sandbox only gets the Codex stage, which refuses anything but a restricted profile (main.rs).
pub fn profile_json(spec: &ExecSpec, progs: &[std::path::PathBuf]) -> Result<String, &'static str> {
    let mut entries = Vec::with_capacity(spec.read_roots.len() + 8 + progs.len());
    // This helper, plus the owner's installed Codex CLI when it is the stage (cli.rs).
    for me in progs {
        entries.push(serde_json::json!({
            "path": {"type": "path", "path": me.display().to_string()},
            "access": "read"
        }));
    }
    for r in &spec.read_roots {
        // Roots already inside Codex's platform defaults (below) add nothing, and symlinks among
        // them (such as /etc/localtime) make bubblewrap fail once Codex resolves them, so leave them
        // out.
        if CODEX_MINIMAL_ROOTS.iter().any(|m| r.starts_with(m)) {
            continue;
        }
        entries.push(serde_json::json!({
            "path": {"type": "path", "path": r.display().to_string()},
            "access": "read",
            "missing_path_behavior": "skip"
        }));
    }
    // Codex's platform defaults (/bin, /sbin, /usr, /etc, /lib, /lib64, /nix/store,
    // /run/current-system/sw), read-only. Needed because Codex resolves symlinked read roots to
    // their targets, and the ELF loader path /lib64/ld-linux-*.so.2 only exists through them.
    // SECURITY-WARNING: this makes all of /etc readable to the job (world-readable files only; the
    // job runs as the runner's user), wider than linux-native's file list. Accepted, documented.
    entries.push(serde_json::json!({
        "path": {"type": "special", "value": {"kind": "minimal"}},
        "access": "read"
    }));
    entries.push(serde_json::json!({
        "path": {"type": "path", "path": spec.workspace.display().to_string()},
        "access": "write"
    }));
    // Codex keeps .git, .agents, .codex and .aws at the top of a writable root read-only unless a
    // rule makes them writable. The workspace belongs to one job and is thrown away, so these stay
    // writable like the rest of it (a job may `git init` and commit).
    for name in [".git", ".agents", ".codex", ".aws"] {
        entries.push(serde_json::json!({
            "path": {"type": "path", "path": spec.workspace.join(name).display().to_string()},
            "access": "write"
        }));
    }
    let v = serde_json::json!({
        "type": "managed",
        "file_system": {"type": "restricted", "entries": entries},
        "network": "restricted"
    });
    let s = serde_json::to_string(&v).map_err(|_| "cannot build the permission profile")?;
    // SECURITY: the exact JSON Codex will read must parse as its own type, and must still say
    // "restricted" for both file system and network after Codex's parsing (fail closed).
    let p: codex_protocol::models::PermissionProfile =
        serde_json::from_str(&s).map_err(|_| "Codex refused the permission profile")?;
    let back = serde_json::to_value(&p).map_err(|_| "Codex refused the permission profile")?;
    if back["type"] != "managed"
        || back["file_system"]["type"] != "restricted"
        || back["network"] != "restricted"
    {
        return Err("the permission profile is not restricted");
    }
    Ok(s)
}

/// The argv of Codex's sandbox stage: `me` is argv[0] (this helper's path, or `codex-linux-sandbox`
/// for an installed Codex CLI, see cli.rs).
///
/// The job's own argv[0] is not kept: Codex runs PROGRAM with argv[0] = PROGRAM.
pub fn codex_argv(me: &str, spec: &ExecSpec, profile: &str) -> Vec<String> {
    let mut a = vec![
        me.to_string(),
        "--sandbox-policy-cwd".into(),
        spec.workspace.display().to_string(),
        "--permission-profile".into(),
        profile.to_string(),
        "--".into(),
        spec.program.display().to_string(),
    ];
    // SECURITY: job arguments only after "--" (CWE-88).
    a.extend(spec.argv.iter().skip(1).cloned());
    a
}

/// Replaces this process with program `prog` and `argv` (argv[0] may differ from `prog`). Returns
/// only on failure, with a fixed message.
pub fn exec(prog: &Path, argv: &[String]) -> &'static str {
    let Ok(prog) = CString::new(prog.as_os_str().as_encoded_bytes()) else {
        return "arguments must not contain NUL";
    };
    let Ok(cs) = argv
        .iter()
        .map(|s| CString::new(s.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
    else {
        return "arguments must not contain NUL";
    };
    let mut ptrs: Vec<*const libc::c_char> = cs.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    // SAFETY: cs outlives the call; ptrs is NULL-terminated. On success execv does not return.
    unsafe { libc::execv(prog.as_ptr(), ptrs.as_ptr()) };
    "cannot start the Codex sandbox stage"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn spec() -> ExecSpec {
        ExecSpec {
            workspace: PathBuf::from("/w/job"),
            read_roots: vec![
                PathBuf::from("/usr"),
                PathBuf::from("/opt/tools"),
                PathBuf::from("/etc/ssl"),
            ],
            mem_mb: 0,
            cpu_s: 0,
            nproc: 0,
            nofile: 0,
            fsize_mb: 0,
            program: PathBuf::from("/usr/bin/python3"),
            argv: vec![
                "python3".into(),
                "--".into(),
                "-c".into(),
                "print(1)".into(),
            ],
        }
    }

    #[test]
    fn profile_is_restricted_and_parsed_by_codex() {
        let s = profile_json(&spec(), &[PathBuf::from("/opt/p2p/p2p-codexbox-linux")]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["network"], "restricted");
        let e = v["file_system"]["entries"].as_array().unwrap();
        // /usr and /etc/ssl are inside Codex's platform defaults, so only /opt/tools stays.
        assert_eq!(e.len(), 8);
        assert_eq!(e[1]["path"]["path"], "/opt/tools");
        assert_eq!(e[2]["path"]["value"]["kind"], "minimal");
        assert_eq!(e[3]["access"], "write");
        assert_eq!(e[3]["path"]["path"], "/w/job");
        assert_eq!(e[4]["path"]["path"], "/w/job/.git");
        assert!(e[..3].iter().all(|x| x["access"] == "read"));
        assert!(e[3..].iter().all(|x| x["access"] == "write"));
        assert_eq!(e[0]["path"]["path"], "/opt/p2p/p2p-codexbox-linux");
    }

    #[test]
    fn job_args_stay_after_the_separator() {
        let a = codex_argv("/opt/p2p-codexbox-linux", &spec(), "{}");
        let sep = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(&a[sep + 1..], &["/usr/bin/python3", "--", "-c", "print(1)"]);
        assert_eq!(a[1], "--sandbox-policy-cwd");
    }
}

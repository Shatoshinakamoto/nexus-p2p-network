//! p2p-codexbox-linux -- P2P-AI's helper around OpenAI Codex's Linux sandbox (ADR-039 M11, choice
//! O10; docs/features/codex-linux-sandbox.md).
//!
//! Usage (same contract as p2p-nativebox, so the Go runner drives both the same way):
//!   p2p-codexbox-linux exec [--accept-unfixed-bwrap] [--codex-cli PATH] --workspace DIR [--read PATH]...
//!                     [--mem-mb N] [--cpu-s N] [--nproc N] [--nofile N] [--fsize-mb N] -- PROGRAM ARGV0 [ARGS...]
//!   p2p-codexbox-linux probe [--accept-unfixed-bwrap] [--codex-cli PATH] --work DIR [--read PATH]...
//!
//! `--codex-cli` (owner opt-in, choice O10 B) runs Codex's stage from an installed Codex CLI instead
//! of this helper; it is checked on every call and the pinned helper is used when it fails (cli.rs).
//!   p2p-codexbox-linux version
//!
//! Internal (never called by the runner): `--sandbox-policy-cwd ...` is Codex's own sandbox stage,
//! handed to `codex_linux_sandbox::run_main` (Codex re-starts this program with those arguments,
//! first from `exec` and then inside bubblewrap); `probe-child` is the probe's test program.
//!
//! Exit codes: 126 = the sandbox could not be set up (PROGRAM did not run), 127 = PROGRAM could not
//! start, 2 = bad command line; otherwise PROGRAM's own code. Messages are fixed text on stderr
//! (CWE-117, CWE-209).
//!
//! Trust boundary: called by the Go sandbox runner with a validated job (see spec.rs).
//! Security: fail closed; Codex's stage only runs with a restricted file-system AND network
//! profile, so this program can never be used as an unconfined launcher (NIST AC-6).
//! Dependencies: see Cargo.toml.

#[cfg(target_os = "linux")]
mod bwrap;
#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod probe;
mod spec;

use std::io::Write;

fn die(code: i32, msg: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "p2p-codexbox-linux: {msg}");
    std::process::exit(code)
}

/// The owner's options, set by the runner from its own configuration (never from a job).
#[derive(Debug, Default, PartialEq)]
pub struct Opts {
    /// `--accept-unfixed-bwrap`: accept a distribution bubblewrap older than 0.12.0.
    pub accept: bool,
    /// `--codex-cli PATH`: use an installed Codex CLI as the sandbox stage (checked in cli.rs).
    pub codex_cli: Option<std::path::PathBuf>,
}

/// Removes the leading owner options (`--accept-unfixed-bwrap`, `--codex-cli PATH`, each at most
/// once, in either order). Anything later is the job part and is parsed by spec.rs.
///
/// Security: only a leading position counts, so a value inside the job part can never turn an
/// option on (CWE-88).
fn take_opts(rest: &[String]) -> Result<(Opts, &[String]), &'static str> {
    let mut o = Opts::default();
    let mut i = 0;
    loop {
        match rest.get(i).map(String::as_str) {
            Some("--accept-unfixed-bwrap") if !o.accept => {
                o.accept = true;
                i += 1;
            }
            Some("--codex-cli") if o.codex_cli.is_none() => {
                let v = rest.get(i + 1).ok_or("--codex-cli needs a path")?;
                o.codex_cli = Some(std::path::PathBuf::from(v));
                i += 2;
            }
            _ => return Ok((o, &rest[i..])),
        }
    }
}

/// True when a Codex-stage argv carries a managed profile with restricted file system and
/// network. Only options before "--" are read.
pub fn codex_stage_restricted(args: &[String]) -> bool {
    let mut seen = false;
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        if args[i] == "--permission-profile" {
            let Some(v) = args.get(i + 1) else {
                return false;
            };
            let Ok(p) = serde_json::from_str::<serde_json::Value>(v) else {
                return false;
            };
            // SECURITY: no "disabled", no "external", no unrestricted file system, no network.
            if seen
                || p["type"] != "managed"
                || p["file_system"]["type"] != "restricted"
                || p["network"] != "restricted"
            {
                return false;
            }
            seen = true;
            i += 1;
        } else if args[i] == "--managed-network" || args[i] == "--transparent-tcp" {
            // We never ask Codex for its network proxy modes.
            return false;
        }
        i += 1;
    }
    seen
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("exec") => cmd_exec(&args[2..]),
        #[cfg(target_os = "linux")]
        Some("probe") => {
            let (opts, rest) = take_opts(&args[2..]).unwrap_or_else(|m| die(2, m));
            let (rep, code) = probe::cmd(rest, &opts);
            println!("{rep}");
            std::process::exit(code)
        }
        #[cfg(target_os = "linux")]
        Some("probe-child") => std::process::exit(probe::child(&args[2..])),
        Some("version") => println!(
            "p2p-codexbox-linux {} (codex rust-v0.172.0)",
            env!("CARGO_PKG_VERSION")
        ),
        #[cfg(target_os = "linux")]
        Some("--sandbox-policy-cwd") => {
            if !codex_stage_restricted(&args[1..]) {
                die(126, "the Codex stage only runs with a restricted profile");
            }
            codex_linux_sandbox::run_main()
        }
        _ => die(
            2,
            "usage: p2p-codexbox-linux exec|probe|version (see docs/commands/p2p-codexbox-linux.md)",
        ),
    }
}

/// `exec`: validate, check bubblewrap, limit, hand over to Codex. Never returns.
fn cmd_exec(rest: &[String]) -> ! {
    let (opts, rest) = take_opts(rest).unwrap_or_else(|m| die(2, m));
    let spec = match spec::parse_exec(rest) {
        Ok(s) => s,
        Err(e) => die(2, &e.to_string()),
    };
    #[cfg(target_os = "linux")]
    {
        let me = std::env::current_exe().unwrap_or_else(|_| die(126, "cannot find this program"));
        // Which program runs Codex's stage: the owner's installed Codex CLI when it passes every
        // check (cli.rs), else this pinned helper. A refused CLI never stops the job: the pinned
        // helper is the safer choice anyway, and the probe reports why the CLI was refused.
        let stage = opts
            .codex_cli
            .as_deref()
            .and_then(|c| cli::check(c, Some(&spec.workspace)).ok())
            .map(|i| std::path::PathBuf::from(i.path));
        let cwd =
            std::env::current_dir().unwrap_or_else(|_| die(126, "cannot read the current folder"));
        let path = std::env::var("PATH").unwrap_or_default();
        if let Err(m) = linux::check_workspace(&spec.workspace) {
            die(126, m)
        }
        // SECURITY: system bubblewrap only, never Codex's bundled 0.11.2 (CVE-2026-87766).
        if let Err(m) = bwrap::choose(&path, Some(&spec.workspace), &cwd, &me, opts.accept) {
            die(126, m)
        }
        // SECURITY: the same bundled-bubblewrap rule for the installed CLI's own folder
        // (npm ships codex-resources/bwrap beside it; CVE-2026-87766).
        let stage = stage
            .filter(|s| bwrap::choose(&path, Some(&spec.workspace), &cwd, s, opts.accept).is_ok());
        // Every stage program is readable inside the sandbox (Codex re-starts it there).
        let mut progs = vec![me.clone()];
        progs.extend(stage.iter().cloned());
        let profile = linux::profile_json(&spec, &progs).unwrap_or_else(|m| die(126, m));
        if let Err(m) = linux::apply_limits(&spec) {
            die(126, m)
        }
        let (prog, arg0) = match &stage {
            Some(s) => (s.clone(), cli::STAGE_ARG0.to_string()),
            None => (me.clone(), me.display().to_string()),
        };
        let argv = linux::codex_argv(&arg0, &spec, &profile);
        die(126, linux::exec(&prog, &argv))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (opts, spec);
        die(126, "the Codex Linux sandbox only runs on Linux")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn codex_stage_needs_a_restricted_profile() {
        let ok = r#"{"type":"managed","file_system":{"type":"restricted","entries":[]},"network":"restricted"}"#;
        assert!(codex_stage_restricted(&s(&[
            "--sandbox-policy-cwd",
            "/w",
            "--permission-profile",
            ok,
            "--",
            "/bin/true"
        ])));
        for bad in [
            r#"{"type":"disabled"}"#,
            r#"{"type":"external","network":"restricted"}"#,
            r#"{"type":"managed","file_system":{"type":"unrestricted"},"network":"restricted"}"#,
            r#"{"type":"managed","file_system":{"type":"restricted","entries":[]},"network":"enabled"}"#,
            "not json",
        ] {
            assert!(!codex_stage_restricted(&s(&[
                "--sandbox-policy-cwd",
                "/w",
                "--permission-profile",
                bad,
                "--",
                "/bin/true"
            ])));
        }
        // Missing, repeated, or only after "--": refused.
        assert!(!codex_stage_restricted(&s(&[
            "--sandbox-policy-cwd",
            "/w",
            "--",
            "/bin/true"
        ])));
        assert!(!codex_stage_restricted(&s(&[
            "--sandbox-policy-cwd",
            "/w",
            "--permission-profile",
            ok,
            "--permission-profile",
            ok
        ])));
        assert!(!codex_stage_restricted(&s(&[
            "--sandbox-policy-cwd",
            "/w",
            "--",
            "--permission-profile",
            ok
        ])));
        assert!(!codex_stage_restricted(&s(&[
            "--sandbox-policy-cwd",
            "/w",
            "--permission-profile",
            ok,
            "--transparent-tcp"
        ])));
    }

    #[test]
    fn owner_options_only_in_front() {
        let a = s(&["--accept-unfixed-bwrap", "--workspace", "/w"]);
        let (o, r) = take_opts(&a).unwrap();
        assert!(o.accept && o.codex_cli.is_none());
        assert_eq!(r, &a[1..]);
        let b = s(&["--workspace", "/w", "--accept-unfixed-bwrap"]);
        assert_eq!(take_opts(&b).unwrap().0, Opts::default());
        let c = s(&[
            "--codex-cli",
            "/opt/codex/codex",
            "--accept-unfixed-bwrap",
            "--work",
            "/x",
        ]);
        let (o, r) = take_opts(&c).unwrap();
        assert!(o.accept);
        assert_eq!(
            o.codex_cli.as_deref(),
            Some(std::path::Path::new("/opt/codex/codex"))
        );
        assert_eq!(r, &c[3..]);
        // A repeated option ends the owner part (spec.rs then refuses it as unknown).
        let d = s(&["--codex-cli", "/a/codex", "--codex-cli", "/b/codex"]);
        assert_eq!(take_opts(&d).unwrap().1.len(), 2);
        assert!(take_opts(&s(&["--codex-cli"])).is_err());
        // After "--" nothing is an owner option.
        let e = s(&[
            "--workspace",
            "/w",
            "--",
            "/bin/x",
            "x",
            "--codex-cli",
            "/a/codex",
        ]);
        assert!(take_opts(&e).unwrap().0.codex_cli.is_none());
    }
}

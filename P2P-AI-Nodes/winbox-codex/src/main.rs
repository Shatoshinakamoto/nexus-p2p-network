//! p2p-winbox-codex -- P2P-AI's helper program around OpenAI Codex's Windows sandbox.
//!
//! Purpose: give every P2P-AI runner on Windows (the Go node on a desktop, the IDE's local
//! runner, TandemForge's host runner, the universal sandbox's `windows` copies with backend
//! `codex-*`) one way to run a command inside the Codex sandbox, without each of them linking
//! Rust or tracking Codex's fast-moving internal API. ADR-036, docs/features/codex-windows-sandbox.md.
//!
//! Synopsis:
//!   p2p-winbox-codex            read one JSON request on stdin, run it, write one JSON result
//!   p2p-winbox-codex --check    print which backends work here (JSON), exit 0
//!   p2p-winbox-codex --setup    one-time elevated setup for codex-elevated (shows a UAC prompt)
//!   p2p-winbox-codex --uninstall --yes   remove the sandbox accounts and rules (administrator)
//!   p2p-winbox-codex --install-netblock  internal: started elevated by --setup; adds P2P-AI's
//!                               WFP block of all connects (loopback included) for the sandbox
//!                               account (netblock.rs). Refuses unless elevated.
//!   p2p-winbox-codex --version
//!
//! Exit codes: 0 the command ran (its own exit code is in the JSON), 1 the sandbox failed,
//! 2 the request was refused, 3 not on Windows.
//!
//! Inputs and trust boundaries: stdin carries a request from a local P2P-AI runner whose fields
//! are partly model- or job-controlled, so `contract::check` validates everything first. The
//! command itself is untrusted and runs inside the sandbox. State lives in
//! `%LOCALAPPDATA%\P2P-AI\winbox-codex` (the Codex library's "home"), never in a folder the request names.
//!
//! Security controls (details in contract.rs and run_windows.rs):
//!   - All validation before any sandbox call; refusal codes are stable (fail closed, NIST SI-10).
//!   - Jobs never trigger an elevation prompt: codex-elevated needs `--setup` done beforehand,
//!     otherwise the job answers `setup_required` (NIST AC-6, CWE-250).
//!   - The sandbox is configured by this program only: names that the library or its programs could
//!     read as settings are removed from this process at the very start and left out of a request's
//!     environment (CWE-15, CWE-454, NIST CM-7).
//!   - Library error text, which can name local paths, goes to stderr (the runner's local log)
//!     and never into the JSON result (CWE-209, CWE-532).
//!
//! Dependencies: contract.rs (serde, serde_json, base64); on Windows the Codex crates pinned in
//! Cargo.toml (Apache-2.0, see vendor/codex/LICENSE and NOTICE).

mod contract;
// memguard: bounds the library's in-memory output capture (used on Windows; tested everywhere).
mod memguard;
#[cfg(windows)]
mod netblock;
#[cfg(windows)]
mod run_windows;

use contract::Response;
use std::io::{Read, Write};
use std::process::ExitCode;

/// The Codex release this build wraps, reported by `--version` and `--check`.
pub const CODEX_TAG: &str = "rust-v0.172.0";

/// Removes the names from this process's environment that the library, or a program it starts,
/// could read as settings (contract.rs `own_settings`), in every mode, so that `--check` answers for
/// exactly what a request will meet.
///
/// Must be the first thing `main` does.
///
/// Security: a caller cannot configure the sandbox through the environment, neither on purpose nor
/// by accident (CWE-15, CWE-454, NIST CM-7).
fn drop_own_settings() {
    for name in contract::own_settings(std::env::vars_os().map(|(k, _)| k)) {
        // SAFETY: called first in `main`, before this program starts any thread, so nothing can
        // read the environment at the same time.
        unsafe { std::env::remove_var(name) };
    }
}

fn main() -> ExitCode {
    drop_own_settings();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => serve_one(),
        ["--version"] => {
            println!(
                "p2p-winbox-codex {} (codex {CODEX_TAG})",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        ["--check"] => check_here(),
        ["--setup"] => setup_here(),
        ["--uninstall", "--yes"] => uninstall_here(),
        ["--install-netblock"] => install_netblock_here(),
        _ => {
            eprintln!(
                "usage: p2p-winbox-codex [--check | --setup | --uninstall --yes | --version]"
            );
            ExitCode::from(2)
        }
    }
}

/// Writes one JSON object and a newline to stdout.
fn emit(r: &impl serde::Serialize) {
    let mut out = std::io::stdout().lock();
    // A failed write means the runner went away; there is nobody left to tell.
    let _ = serde_json::to_writer(&mut out, r);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

/// Reads, checks and runs one request.
fn serve_one() -> ExitCode {
    // SECURITY: read at most MAX_REQUEST_BYTES + 1 so a huge stdin cannot exhaust memory (CWE-400).
    let mut raw = Vec::new();
    let limit = (contract::MAX_REQUEST_BYTES + 1) as u64;
    if std::io::stdin()
        .lock()
        .take(limit)
        .read_to_end(&mut raw)
        .is_err()
    {
        emit(&Response::failure("bad_request", "could not read stdin"));
        return ExitCode::from(2);
    }
    let checked = match contract::parse(&raw).and_then(contract::check) {
        Ok(c) => c,
        Err(r) => {
            emit(&Response::failure(r.code, r.message));
            return ExitCode::from(2);
        }
    };
    if checked.env_left_out > 0 {
        // SECURITY: a count only; the names come from the job (CWE-117, CWE-532).
        eprintln!(
            "p2p-winbox-codex: {} variables of the request are names of sandbox settings and were left out",
            checked.env_left_out
        );
    }
    run_checked(checked)
}

#[cfg(windows)]
fn run_checked(c: contract::Checked) -> ExitCode {
    match run_windows::run(&c) {
        Ok(r) => {
            emit(&r);
            ExitCode::SUCCESS
        }
        Err(f) => {
            emit(&Response::failure(f.code, f.message));
            if f.code == "setup_required" {
                ExitCode::from(2)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(not(windows))]
fn run_checked(_c: contract::Checked) -> ExitCode {
    emit(&Response::failure(
        "unsupported_os",
        "the Codex sandbox only runs on Windows",
    ));
    ExitCode::from(3)
}

#[cfg(windows)]
fn check_here() -> ExitCode {
    emit(&run_windows::check());
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn check_here() -> ExitCode {
    emit(&serde_json::json!({
        "version": contract::CONTRACT_VERSION, "codex": CODEX_TAG, "os": std::env::consts::OS,
        "backends": [], "setup_complete": false
    }));
    ExitCode::from(3)
}

#[cfg(windows)]
fn setup_here() -> ExitCode {
    // SECURITY: Codex's setup first (accounts, firewall, ACLs), then our WFP block, which Codex's
    // firewall rules do not give on loopback (netblock.rs). Setup only reports ok when both are
    // in place; otherwise the runner's start-up network probe keeps codex-elevated off.
    let result = run_windows::setup().and_then(|()| {
        netblock::install_elevated().map_err(|e| {
            run_windows::fail(
                "setup_required",
                "the network block was not installed; run --setup again and accept the prompt",
                e,
            )
        })
    });
    match result {
        Ok(()) => {
            emit(&serde_json::json!({"version": contract::CONTRACT_VERSION, "ok": true}));
            ExitCode::SUCCESS
        }
        Err(f) => {
            emit(&Response::failure(f.code, f.message));
            ExitCode::from(1)
        }
    }
}

#[cfg(not(windows))]
fn setup_here() -> ExitCode {
    emit(&Response::failure(
        "unsupported_os",
        "the Codex sandbox only runs on Windows",
    ));
    ExitCode::from(3)
}

#[cfg(windows)]
fn uninstall_here() -> ExitCode {
    match run_windows::uninstall() {
        Ok(()) => {
            emit(&serde_json::json!({"version": contract::CONTRACT_VERSION, "ok": true}));
            ExitCode::SUCCESS
        }
        Err(f) => {
            emit(&Response::failure(f.code, f.message));
            ExitCode::from(1)
        }
    }
}

/// `--install-netblock`: the elevated half of `--setup` (netblock.rs). Exit 0 when the filters
/// are installed, 1 otherwise; the reason goes to stderr (nobody sees the elevated window).
#[cfg(windows)]
fn install_netblock_here() -> ExitCode {
    match netblock::install() {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("p2p-winbox-codex: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(windows))]
fn install_netblock_here() -> ExitCode {
    ExitCode::from(3)
}

#[cfg(not(windows))]
fn uninstall_here() -> ExitCode {
    emit(&Response::failure(
        "unsupported_os",
        "the Codex sandbox only runs on Windows",
    ));
    ExitCode::from(3)
}

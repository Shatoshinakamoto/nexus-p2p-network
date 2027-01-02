//! P2P-AI desktop app -- Tauri shell (restructure step 6, phase 1: the Node view; docs/features/desktop-app.md).
//!
//! Purpose: give volunteers a window instead of setup commands. The webview shows one control per entry of
//! `deploy/volunteer/options.json`; this file exposes a handful of typed commands that call `p2p-desktop-core` and
//! start `setup.sh` or `docker compose` with fixed argument lists. The Gateway view (phase 2) adds `issue_join`,
//! which writes a join file for a volunteer, `nodes` and `set_approval`, which list, approve and revoke the nodes
//! attached to this gateway, and `keys`, `create_key` and `delete_key`, which manage people's API keys, all through
//! the gateway's admin API on 127.0.0.1. Redesign R2 adds read-only views: `containers` and `container_logs` (this
//! setup's Compose project only) and `gateway_overview`, `gateway_usage` (Usage page, B4), `gateway_jobs`, `gateway_audit`, `gateway_tools` and `gateway_models` (admin API reads); Start
//! and Stop now stream their output to the live log like Set up.
//!
//! Trust boundaries: the webview (untrusted input to every command), the setup folder the person picks, join files
//! from other people, and the Docker engine (root-equivalent on Linux).
//! Security controls:
//!
//!   * Only the 109 commands listed in `main` exist (five set up the bundled files and the Windows VM help; fourteen are the Account page's, four of them the gateway operator sign-in (NR-18), src/account_cmds.rs; three are the split model's; two are the file tool's; six are the benchmark provider's, src/bench_cmds.rs); no Tauri plugin (shell, fs, http) is enabled (capabilities/default.json), so the
//!     webview cannot run programs or read files on its own (CWE-78, NIST AC-6).
//!   * Every choice goes through `build_args`: allow-lists, `requires`, second confirmation for `opens` (CWE-20).
//!   * Programs are started with `std::process::Command` and an argument list, never a shell string (CWE-78, CWE-88).
//!   * Docker is only asked about our own Compose project, `p2p-volunteer` (NIST AC-6; plan section 3).
//!   * Output shown to the person is cut to a size and has secrets' known shapes masked (CWE-532, CWE-400).
//!   * The setup folder must be absolute and contain both setup.sh and options.json (CWE-73).
//!
//! The setup files are carried inside the app (`p2p_desktop_core::bundle`): `prepare_setup` writes them to
//! `%APPDATA%\P2P-AI` or `~/.p2p-ai` (or a folder chosen with `pick_folder`, the system's own folder dialog), so a
//! volunteer needs no copy of the repository (docs/features/bundled-setup.md).
//!
//! Dependencies: tauri (window, IPC), serde/serde_json (command arguments), p2p-desktop-core (all checks), rfd (the
//! system folder dialog only, called from Rust; no dialog plugin reaches the webview).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// A plain `cargo build --release` leaves Tauri in dev mode (tauri-build sets `cfg(dev)` unless the
// `tauri/custom-protocol` feature is on), so the window loads the dev server at 127.0.0.1:5173 instead of the built
// view and shows "can't reach this page". Found on the PC on 2026-11-15. Release builds go through `npm run release`
// (`tauri build --no-bundle`), which turns the feature on and embeds the view.
// SECURITY: a shipped window must only show the view embedded in the binary, never whatever listens on a local port
// (CWE-829, NIST CM-14), so a release build in dev mode is refused at compile time.
#[cfg(all(dev, not(debug_assertions)))]
compile_error!("release builds must use `npm run release` (tauri build); plain cargo build --release loads the dev server");

mod account_cmds;
mod bench_cmds;
mod hosting_cmds;

use p2p_desktop_core::{
    build_args, builtin, bundle, connectivity, control, current, engine, experimental_control,
    federation, files_mcp, gwsettings, hardware, host, insight, issue, keys, master_list, network,
    node_local, observe, ollama, security, setup_info, split, virt, wait_dag, winjobs, Admin,
    Attached, Catalog, Current, JoinFile, KeyRow, Request,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::ipc::Channel;

/// The Compose project of deploy/volunteer (its `name:`); the app never touches other containers.
const PROJECT: &str = "p2p-volunteer";
/// Most output bytes returned to the webview per run. SECURITY: bounds memory and the UI (CWE-400).
const MAX_OUTPUT: usize = 64 << 10;

/// The choices as the webview sends them.
#[derive(Deserialize)]
struct RequestDto {
    role: String,
    values: BTreeMap<String, Value>,
    confirmed: BTreeSet<String>,
    force: bool,
    /// "Show anyway" on the Setup page (docs/features/hardware-gating.md): the person confirmed they want choices this
    /// computer looks too small for. Skips only the minimum-hardware check; every other check stays (build_args).
    #[serde(default)]
    hardware_override: bool,
}

impl From<RequestDto> for Request {
    fn from(d: RequestDto) -> Request {
        Request {
            role: d.role,
            values: d.values,
            confirmed: d.confirmed,
            force: d.force,
        }
    }
}

#[derive(Serialize)]
struct RunResult {
    code: Option<i32>,
    output: String,
}

/// Checks the setup folder the person picked: absolute, a folder, with setup.sh and options.json in it.
pub(crate) fn setup_dir(dir: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(dir);
    // SECURITY: an absolute, existing folder with our two files, so a relative or odd path cannot change what runs
    // (CWE-73). canonicalize resolves links once, before use.
    if !p.is_absolute() || !p.join("setup.sh").is_file() || !p.join("options.json").is_file() {
        return Err("choose the deploy/volunteer folder of a P2P-AI release (it has setup.sh and options.json)".into());
    }
    p.canonicalize()
        .map(|c| PathBuf::from(plain_path(&c.to_string_lossy())))
        .map_err(|_| "the setup folder cannot be opened".to_string())
}

/// Turns a Windows "verbatim" path from `canonicalize` (`\\?\D:\x`, `\\?\UNC\host\share\x`) back into the plain form
/// (`D:\x`, `\\host\share\x`); other paths come back unchanged.
///
/// Why: PowerShell runs `setup.ps1 -File \\?\D:\...` with an empty `$PSScriptRoot` drive, so setup failed at once
/// ("the value of argument drive is null"); found on the PC on 2026-11-16 with the live setup log. The path still
/// comes from one canonicalize call, so links are resolved once before use (CWE-73); only the prefix is removed.
fn plain_path(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match p.strip_prefix(r"\\?\") {
        // Only a drive path (`X:\...`) loses the prefix; anything else (a volume GUID path) keeps it.
        Some(rest)
            if rest.len() >= 3
                && rest.as_bytes()[1] == b':'
                && rest.as_bytes()[0].is_ascii_alphabetic() =>
        {
            rest.to_string()
        }
        _ => p.to_string(),
    }
}

fn catalog(dir: &Path) -> Result<Catalog, String> {
    let text = std::fs::read_to_string(dir.join("options.json"))
        .map_err(|_| "options.json cannot be read".to_string())?;
    Catalog::from_json(&text).map_err(|e| e.to_string())
}

/// Masks long hex and base64-like runs (keys, tokens) and cuts the text to MAX_OUTPUT.
/// SECURITY: setup never prints the token, but a key or token shape is masked anyway before display (CWE-532).
fn safe_output(raw: &[u8]) -> String {
    let start = raw.len().saturating_sub(MAX_OUTPUT);
    let text = String::from_utf8_lossy(&raw[start..]);
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(|c: char| c.is_whitespace() || c == '=' || c == '"') {
        let core = word.trim_end_matches(|c: char| c.is_whitespace() || c == '=' || c == '"');
        let secretish = core.len() >= 32
            && core
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if secretish {
            out.push_str("[hidden]");
            out.push_str(&word[core.len()..]);
        } else {
            out.push_str(word);
        }
    }
    out
}

/// Longest piece of one output line sent to the view at a time; a longer line arrives in pieces.
/// SECURITY: bounds memory per line, so a program that never prints a newline cannot grow it (CWE-400).
const MAX_LINE: usize = 4096;

/// Reads a program's output line by line while it runs, masks each line like all shown output, and hands it to
/// `send` (the live setup log). Returns the bytes read, cut to the last `MAX_OUTPUT`, for the final result.
///
/// Security: every line goes through `safe_output` before it leaves Rust (CWE-532); lines and the kept tail are
/// bounded (CWE-400). A secret split across two pieces of an over-long line could show a short fragment; setup never
/// prints secrets, and the masking is a second line of defence.
fn pump<R: std::io::Read>(r: R, mut send: impl FnMut(String)) -> Vec<u8> {
    use std::io::{BufRead, Read};
    let mut br = std::io::BufReader::new(r);
    let mut kept = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match (&mut br).take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let line = safe_output(&buf);
                send(line.trim_end_matches(['\r', '\n']).to_string());
                kept.extend_from_slice(&buf);
                if kept.len() > 2 * MAX_OUTPUT {
                    kept.drain(..kept.len() - MAX_OUTPUT);
                }
            }
        }
    }
    kept
}

/// Returns the options list of the chosen setup folder, after it passed every check.
#[tauri::command]
fn load_options(dir: String) -> Result<String, String> {
    let d = setup_dir(&dir)?;
    catalog(&d)?;
    std::fs::read_to_string(d.join("options.json"))
        .map_err(|_| "options.json cannot be read".into())
}

/// The choices of the setup already in this folder, read back from its `.env`, or None when there is none yet.
///
/// Security: `.env` holds no secrets (setup.sh keeps them in secrets/); it is read only when it is a regular file of
/// at most 64 KB (CWE-59, CWE-400), and every value must pass the options list's allow-list or is dropped (CWE-20).
#[tauri::command]
fn current_setup(dir: String) -> Result<Option<Current>, String> {
    let d = setup_dir(&dir)?;
    let env = d.join(".env");
    match std::fs::symlink_metadata(&env) {
        Ok(m) if m.is_file() && m.len() <= 64 << 10 => {}
        _ => return Ok(None),
    }
    let text = std::fs::read_to_string(&env).map_err(|_| ".env cannot be read".to_string())?;
    Ok(current::from_env(&catalog(&d)?, &text))
}

/// What setup made for this folder: addresses, the website admin e-mail, names, and which secret files exist (Setup
/// page, "Sign-ins and keys"). No secret value is in the answer (core setup_info.rs, CWE-200).
///
/// Security: `.env` is read like in `current_setup` (regular file, at most 64 KB; CWE-59, CWE-400); secret files are
/// only checked for existence, by fixed names.
#[tauri::command]
fn setup_details(dir: String) -> Result<setup_info::SetupInfo, String> {
    let d = setup_dir(&dir)?;
    let env = d.join(".env");
    let text = match std::fs::symlink_metadata(&env) {
        Ok(m) if m.is_file() && m.len() <= 64 << 10 => {
            std::fs::read_to_string(&env).unwrap_or_default()
        }
        _ => String::new(),
    };
    let secrets = d.join("secrets");
    Ok(setup_info::summary(
        &text,
        &secrets.display().to_string(),
        |id| std::fs::symlink_metadata(secrets.join(id)).is_ok_and(|m| m.is_file()),
    ))
}

/// One secret of this setup, for Show or Copy on the Setup page, when the person pressed one of them.
///
/// Security: `name` must be one of the fixed showable ids in core setup_info.rs (never a path, CWE-22); the file must
/// be a plain, small, printable file (CWE-59, CWE-400); the error never holds the value (CWE-209). The page keeps the
/// value only while shown and hides it again after 30 seconds.
#[tauri::command]
fn reveal_secret(dir: String, name: String) -> Result<String, String> {
    let d = setup_dir(&dir)?;
    setup_info::read_secret(&d, &name).map_err(|e| e.to_string())
}

/// What this computer has: Docker's engine version and a local Ollama's version (None when missing or stopped).
#[derive(Serialize)]
struct HostReport {
    /// The engine's version (the field keeps its old name for the webview: Docker's or Podman's version).
    docker: Option<String>,
    /// "Docker" or "Podman", the engine that answered (container engines W3, 2026-11-21).
    engine: Option<String>,
    ollama: Option<String>,
}

/// Longest wait for `docker version` / `podman version`. A starting Docker Desktop or podman machine can hang; the
/// check must not.
const DOCKER_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// The engine `auto` found last time, so later calls do not wait for an engine that is not there again.
static AUTO_ENGINE: std::sync::OnceLock<engine::Engine> = std::sync::OnceLock::new();

/// The engine to run for this setup (docs/features/container-engines.md): the `P2P_CONTAINER_ENGINE` line setup.sh
/// wrote to the setup's `.env`, then the same setting in the app's environment, else `auto`: the first of Docker,
/// then Podman, whose `version` answers (owner's choice E1). With neither running it returns Docker, so the person
/// sees Docker's own "not found" or "not running" message, as before.
///
/// Security: the result is one of two fixed program names whatever the file or environment holds (CWE-78, CWE-88).
fn engine_for(d: Option<&Path>) -> engine::Engine {
    let env = d.map(read_env).unwrap_or_default();
    let process = std::env::var(engine::ENV_NAME).ok();
    if let Some(e) = engine::configured(&env, process.as_deref()) {
        return e;
    }
    if let Some(e) = AUTO_ENGINE.get() {
        return *e;
    }
    match engine::Engine::AUTO_ORDER
        .into_iter()
        .find(|e| engine_version(*e).is_some())
    {
        Some(e) => *AUTO_ENGINE.get_or_init(|| e),
        None => engine::Engine::Docker,
    }
}

/// Asks the engine for its version with a fixed argument list, and stops it after `DOCKER_WAIT`.
///
/// Security: a fixed program and arguments, no shell, nothing from the webview (CWE-78); only a short plain version
/// string is kept from the output (CWE-20); no console window on Windows. Podman takes the same `--format` template.
fn engine_version(e: engine::Engine) -> Option<String> {
    let mut cmd = Command::new(e.command());
    cmd.args(["version", "--format", "{{.Server.Version}}"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().ok()?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < DOCKER_WAIT => {
                std::thread::sleep(std::time::Duration::from_millis(100))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    use std::io::Read;
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_string(&mut out)
        .ok()?;
    host::docker_version(&out)
}

/// Checks this computer for Docker and a local Ollama (on 127.0.0.1:11434 only) before Set up.
#[tauri::command]
async fn check_host() -> Result<HostReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        // The engine the app's setting names, else the first of Docker, Podman that answers (no setup folder yet).
        let process = std::env::var(engine::ENV_NAME).ok();
        let order: Vec<engine::Engine> = match engine::configured("", process.as_deref()) {
            Some(e) => vec![e],
            None => engine::Engine::AUTO_ORDER.to_vec(),
        };
        let found = order
            .into_iter()
            .find_map(|e| engine_version(e).map(|v| (e, v)));
        HostReport {
            docker: found.as_ref().map(|(_, v)| v.clone()),
            engine: found.map(|(e, _)| e.label().to_string()),
            ollama: host::ollama_version(host::OLLAMA_ADDR),
        }
    })
    .await
    .map_err(|_| "the check stopped unexpectedly".to_string())
}

/// Shows the exact setup command the choices make, without running it.
#[tauri::command]
fn preview_command(dir: String, request: RequestDto) -> Result<Vec<String>, String> {
    let d = setup_dir(&dir)?;
    build_args(&catalog(&d)?, &request.into()).map_err(|e| e.to_string())
}

/// Imports a join file: checks it, writes the token and CA into the app's private folder, returns the choices.
#[tauri::command]
fn import_join(app: tauri::AppHandle, path: String) -> Result<BTreeMap<String, Value>, String> {
    use tauri::Manager;
    let p = PathBuf::from(&path);
    if !p.is_absolute() || !p.is_file() {
        return Err("choose a join file".into());
    }
    // SECURITY: size checked before reading the whole file (CWE-400).
    let len = std::fs::metadata(&p)
        .map_err(|_| "the join file cannot be read".to_string())?
        .len();
    if len > p2p_desktop_core::join::MAX_BYTES as u64 {
        return Err("the file is too large to be a join file".into());
    }
    let text =
        std::fs::read_to_string(&p).map_err(|_| "the join file cannot be read".to_string())?;
    let join = JoinFile::parse(&text, now_unix()?).map_err(|e| e.to_string())?;
    // The app's own data folder (per user): ~/.local/share, ~/Library/Application Support or %APPDATA%.
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|_| "no folder for the app's data".to_string())?
        .join("join");
    std::fs::create_dir_all(&dir)
        .map_err(|_| "the app's data folder cannot be made".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: owner-only folder for the token (CWE-522).
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    join.write_and_choices(&dir).map_err(|e| e.to_string())
}

/// What the Gateway view shows after writing a join file. No token: the file holds it, this does not (CWE-532).
#[derive(Serialize)]
struct IssuedDto {
    gateway_id: String,
    gateway_url: String,
    expires: String,
    path: String,
}

/// Seconds since 1970 by the system clock.
fn now_unix() -> Result<i64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is wrong".to_string())?
        .as_secs() as i64)
}

/// Writes a join file for one volunteer from this gateway's setup folder (Gateway view).
///
/// * `dir` -- the gateway's setup folder (checked by [`setup_dir`]).
/// * `hours` -- validity, 1 to 720 (checked in the core).
/// * `path` -- where to write it: absolute, and no file may exist there yet.
/// * `slot` -- ADR-039 M4: true for a Dev-Orchestrator's slot invitation (no token); the core refuses it for a plain
///   gateway.
///
/// Security: the core builds the file only from this folder and checks it with the importer's own rules; the file
/// is created new and owner-only, and the token never comes back to the webview (CWE-59, CWE-522, CWE-532).
#[tauri::command]
fn issue_join(dir: String, hours: u32, path: String, slot: bool) -> Result<IssuedDto, String> {
    let d = setup_dir(&dir)?;
    let out = PathBuf::from(path.trim());
    // SECURITY: an absolute path the person typed, checked like every other path: no leading '-', no control
    // characters, bounded length (CWE-73, CWE-158). write_new never replaces an existing file (CWE-59).
    if !p2p_desktop_core::options::path_ok(path.trim()) {
        return Err("type the full path for the new join file".into());
    }
    let issued = issue::issue_with(&d, now_unix()?, hours, slot).map_err(|e| e.to_string())?;
    issue::write_new(&out, &issued).map_err(|e| e.to_string())?;
    Ok(IssuedDto {
        gateway_id: issued.gateway_id.clone(),
        gateway_url: issued.gateway_url.clone(),
        expires: issued.expires.clone(),
        path: out.display().to_string(),
    })
}

/// Lists the nodes attached to this gateway (Gateway view, node approval).
///
/// Security: the admin key and the CA are read in Rust from the setup folder; the call goes to 127.0.0.1 over TLS to
/// the stack's own CA only. The webview gets the typed list, never the key (CWE-522, NIST SC-8).
#[tauri::command]
async fn nodes(dir: String) -> Result<Attached, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| a.attached())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the node list stopped unexpectedly".to_string())?
}

/// Reads a Dev-Orchestrator's slot board (ADR-039 M4; Gateway view).
///
/// Security: as [`nodes`]: the admin key and CA are read in Rust, the call goes to 127.0.0.1 over TLS to the stack's
/// own CA only, and the webview gets the bounded, typed board, never the key (CWE-522, NIST SC-8, CWE-400).
#[tauri::command]
async fn slot_board(dir: String) -> Result<p2p_desktop_core::orch::SlotBoard, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| a.slot_board())
            .map_err(|e| match e {
                // A plain gateway has no slot board; say so instead of the node-approval text of a 404.
                p2p_desktop_core::admin::AdminError::Status(404) => {
                    "this gateway is not a Dev-Orchestrator, so it has no slot board".to_string()
                }
                e => e.to_string(),
            })
    })
    .await
    .map_err(|_| "the slot board stopped unexpectedly".to_string())?
}

/// Reads the operator statistics of the relay and rendezvous this setup's gateway runs for others (ADR-026 5b;
/// Connectivity page).
///
/// Security: as [`slot_board`]: the admin key and CA are read in Rust, the call goes to 127.0.0.1 over TLS to the
/// stack's own CA only, and the webview gets bounded, typed counts, never the key (CWE-522, NIST SC-8, CWE-400).
#[tauri::command]
async fn reach_op_stats(dir: String) -> Result<p2p_desktop_core::reach_ops::ReachOpStats, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| a.reach_stats())
            .map_err(|e| match e {
                p2p_desktop_core::admin::AdminError::Status(404) => {
                    "this gateway is older and has no operator statistics; update it".to_string()
                }
                e => e.to_string(),
            })
    })
    .await
    .map_err(|_| "the statistics read stopped unexpectedly".to_string())?
}

/// Lifts a key's block or frees a slot node's place on a Dev-Orchestrator (ADR-039 follow-up; Gateway view).
///
/// * `peer_id` -- 40 lowercase hex, checked in the core before any request (CWE-20).
/// * `action` -- `unblock` or `release`; anything else is refused (a fixed set, CWE-20).
///
/// Security: as [`slot_board`]: the admin key stays in Rust, the call goes to 127.0.0.1 over TLS to the stack's own
/// CA only; the webview picks only which of two fixed routes and which listed node (CWE-522, NIST SC-8, AC-3).
#[tauri::command]
async fn slot_action(dir: String, peer_id: String, action: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    let act = match action.as_str() {
        "unblock" => p2p_desktop_core::orch::SlotAction::Unblock,
        "release" => p2p_desktop_core::orch::SlotAction::Release,
        _ => return Err("the action must be unblock or release".to_string()),
    };
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| a.slot_action(act, &peer_id))
            .map_err(|e| match e {
                p2p_desktop_core::admin::AdminError::Status(404) => match act {
                    p2p_desktop_core::orch::SlotAction::Unblock => {
                        "this key is no longer blocked".to_string()
                    }
                    p2p_desktop_core::orch::SlotAction::Release => {
                        "this node is no longer on the slot board".to_string()
                    }
                },
                e => e.to_string(),
            })
    })
    .await
    .map_err(|_| "the slot action stopped unexpectedly".to_string())?
}

/// Reads the gateway's task boards (NR-11 sync fabric; Gateway view, read-only): the list, and one board when `name`
/// is given.
///
/// * `name` -- "" for the list only, else a board name; the core checks it against the gateway's allow-list before
///   it goes into a request path (CWE-22).
///
/// Security: as [`nodes`]: the admin key and CA are read in Rust, the call goes to 127.0.0.1 over TLS to the stack's
/// own CA only, and the webview gets bounded, typed, cleaned data, never the key (CWE-522, NIST SC-8, CWE-400).
#[tauri::command]
async fn fabric_boards(dir: String, name: String) -> Result<BoardsDto, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let admin = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        let off = |e: p2p_desktop_core::admin::AdminError| match e {
            // Boards are off unless GATEWAY_FABRIC_BOARDS is local or shared; say so instead of a bare 404.
            p2p_desktop_core::admin::AdminError::Status(404) => {
                "task boards are off on this gateway (GATEWAY_FABRIC_BOARDS)".to_string()
            }
            e => e.to_string(),
        };
        let list = admin.fabric_boards().map_err(off)?;
        let board = if name.is_empty() {
            None
        } else {
            Some(admin.fabric_board(&name).map_err(off)?)
        };
        Ok(BoardsDto { list, board })
    })
    .await
    .map_err(|_| "the boards view stopped unexpectedly".to_string())?
}

/// The board list plus, when asked for, one board (see [`fabric_boards`]).
#[derive(serde::Serialize)]
struct BoardsDto {
    list: p2p_desktop_core::boards::BoardList,
    board: Option<p2p_desktop_core::boards::Board>,
}

/// Approves (`approve` true) or revokes one node by peer id; `trust` is private, trusted, public or empty.
///
/// Security: the peer id and trust level are allow-listed in the core before any request (CWE-20); the view asks
/// before approving, because an approved node receives users' prompts (NIST AC-3).
#[tauri::command]
async fn set_approval(
    dir: String,
    peer_id: String,
    approve: bool,
    trust: String,
) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        let r = if approve {
            let t = (!trust.is_empty()).then_some(trust.as_str());
            a.approve(&peer_id, t)
        } else {
            a.revoke(&peer_id)
        };
        r.map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the approval stopped unexpectedly".to_string())?
}

/// Lists this gateway's API keys with this month's use (Gateway view, API keys). Never a key's secret.
#[tauri::command]
async fn keys(dir: String) -> Result<Vec<KeyRow>, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| keys::list(&a))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the key list stopped unexpectedly".to_string())?
}

/// Makes a user key named `name` and writes it to the new file `path`; `cap` None is the gateway's default monthly
/// token cap, `trust` empty its default level.
///
/// Security: the path is checked like every typed path (CWE-73, CWE-158); the core allow-lists the rest and makes user
/// keys only (NIST AC-6). The secret goes from the gateway's answer straight into the owner-only file; the webview gets
/// the row without it (CWE-522, CWE-532).
#[tauri::command]
async fn create_key(
    dir: String,
    name: String,
    cap: Option<i64>,
    trust: String,
    path: String,
) -> Result<KeyRow, String> {
    let d = setup_dir(&dir)?;
    if !p2p_desktop_core::options::path_ok(path.trim()) {
        return Err("type the full path for the new key file".into());
    }
    let out = PathBuf::from(path.trim());
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        let t = (!trust.is_empty()).then_some(trust.as_str());
        keys::create(&a, name.trim(), cap, t, &out).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "making the key stopped unexpectedly".to_string())?
}

/// Changes one user key's monthly token cap (None: the gateway's default) and lowest node trust level ("" for the
/// default) in place (redesign R2). The view asks first when the level becomes public.
///
/// Security: the core allow-lists the id, cap and level and sends only those two fields (CWE-20, CWE-915); the gateway
/// refuses admin keys (NIST AC-6); the admin key stays in Rust (CWE-522).
#[tauri::command]
async fn update_key(
    dir: String,
    id: String,
    cap: Option<i64>,
    trust: String,
) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        keys::update(&a, &id, cap, &trust).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "changing the key stopped unexpectedly".to_string())?
}

/// Deletes one user key by id; the view asks first, because its owner is cut off at once.
#[tauri::command]
async fn delete_key(dir: String, id: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        keys::delete(&a, &id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "deleting the key stopped unexpectedly".to_string())?
}

/// Runs a prepared program with no stdin, streams each masked output line to `on_line` (the live log) and returns
/// the exit code and the masked tail. `what` names the program in errors ("setup", "Docker").
///
/// Security: both pipes are read at once so neither fills and blocks the program; every line passes `safe_output`
/// before it leaves Rust (CWE-532) and lines and the kept tail are bounded (CWE-400). A send fails only when the
/// window closed, and then the program still runs to its end. On Windows no console window opens.
fn streamed(mut cmd: Command, on_line: Channel<String>, what: &str) -> Result<RunResult, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// CREATE_NO_WINDOW from the Windows process creation flags.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| format!("{what} could not be started"))?;
    let (out, err) = match (child.stdout.take(), child.stderr.take()) {
        (Some(o), Some(e)) => (o, e),
        _ => return Err(format!("{what} could not be started")),
    };
    let err_line = on_line.clone();
    let err_reader = std::thread::spawn(move || {
        pump(err, |l| {
            let _ = err_line.send(l);
        })
    });
    let mut all = pump(out, |l| {
        let _ = on_line.send(l);
    });
    all.extend(err_reader.join().unwrap_or_default());
    let status = child
        .wait()
        .map_err(|_| format!("{what} stopped unexpectedly"))?;
    Ok(RunResult {
        code: status.code(),
        output: safe_output(&all),
    })
}

/// Runs setup with the choices. On Windows through setup.ps1 (which runs setup.sh in Git Bash), elsewhere bash.
#[tauri::command]
async fn run_setup(
    dir: String,
    request: RequestDto,
    on_line: Channel<String>,
) -> Result<RunResult, String> {
    let d = setup_dir(&dir)?;
    let cat = catalog(&d)?;
    let skip_hardware = request.hardware_override;
    let req: Request = request.into();
    let args = build_args(&cat, &req).map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        // SECURITY: the minimum-hardware rules the page shows are checked again here, so a changed webview cannot
        // set up what this computer cannot run (docs/features/hardware-gating.md; NIST SI-10, defence in depth).
        // SECURITY-WARNING: "Show anyway" skips this usability gate at the person's confirmed request (asked once in
        // the page); it grants nothing else: values are still allow-listed and `opens` still needs confirming.
        if !skip_hardware {
            hardware::check_request(&cat, &req, &facts_for(&d, false))?;
        }
        // SECURITY: a fixed program and an argument list; no shell, no value joined into a string (CWE-78, CWE-88).
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(d.join("setup.ps1"));
            c
        } else {
            let mut c = Command::new("bash");
            c.arg(d.join("setup.sh"));
            c
        };
        // Setup asks nothing (every choice is an argument), so stdin is closed; a prompt would end, not hang.
        // On Windows, no console window: setup's output already reaches the app's own log, and a console popping up
        // over the window looked like a second program (seen on the PC, 2026-11-16); `streamed` sets that.
        cmd.args(&args).current_dir(&d);
        streamed(cmd, on_line, "setup")
    })
    .await
    .map_err(|_| "setup stopped unexpectedly".to_string())?
}

/// The facts of this computer, read once per setup folder and kept for the app's lifetime (the Windows probe starts
/// PowerShell, about a second); `refresh` reads them again (the page's Check again button).
static HARDWARE: std::sync::Mutex<Option<(PathBuf, hardware::Facts)>> = std::sync::Mutex::new(None);

/// This computer's hardware facts for `d` (free disk is read where the setup folder is). Blocking; call it off the
/// UI thread. A poisoned lock is treated as empty (the facts are re-read, nothing is trusted from it).
fn facts_for(d: &Path, refresh: bool) -> hardware::Facts {
    if !refresh {
        if let Ok(g) = HARDWARE.lock() {
            if let Some((p, f)) = g.as_ref() {
                if p == d {
                    return f.clone();
                }
            }
        }
    }
    let f = hardware::probe(d);
    if let Ok(mut g) = HARDWARE.lock() {
        *g = Some((d.to_path_buf(), f.clone()));
    }
    f
}

/// What this computer has (memory, cores, free disk, virtualization, GPUs), for greying out setup choices it cannot
/// run (docs/features/hardware-gating.md). `dir` may be empty before the setup folder is written; free disk is then
/// read for the app's working folder. SECURITY: the folder is checked by setup_dir when given; the probe runs only
/// fixed programs (hardware.rs; CWE-78).
#[tauri::command]
async fn hardware_facts(dir: String, refresh: bool) -> Result<hardware::Facts, String> {
    let d = if dir.trim().is_empty() {
        PathBuf::from(".")
    } else {
        setup_dir(&dir)?
    };
    tauri::async_runtime::spawn_blocking(move || facts_for(&d, refresh))
        .await
        .map_err(|_| "the hardware check stopped unexpectedly".to_string())
}

/// Lists this setup's containers and their state (`docker compose ps` or `podman compose ps`), only our project.
#[tauri::command]
async fn status(dir: String) -> Result<RunResult, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        // SECURITY: one of two fixed program names (engine_for; CWE-78).
        let out = Command::new(engine_for(Some(&d)).command())
            .env("PODMAN_COMPOSE_WARNING_LOGS", "false")
            .args([
                "compose",
                "-p",
                PROJECT,
                "ps",
                "--all",
                "--format",
                "{{.Service}}\t{{.State}}\t{{.Status}}",
            ])
            .current_dir(&d)
            .output()
            .map_err(|_| "Docker was not found; install Docker Desktop and start it".to_string())?;
        let mut all = out.stdout;
        all.extend_from_slice(&out.stderr);
        Ok(RunResult {
            code: out.status.code(),
            output: safe_output(&all),
        })
    })
    .await
    .map_err(|_| "the status check stopped unexpectedly".to_string())?
}

/// `docker compose -p p2p-volunteer` (or `podman compose`, per [`engine_for`]) in the setup folder, with no console
/// window on Windows.
/// SECURITY: a fixed program and project; callers add only fixed or allow-listed arguments (CWE-78, CWE-88, NIST AC-6).
fn compose_cmd(d: &Path) -> Command {
    let mut cmd = Command::new(engine_for(Some(d)).command());
    // Podman prints a banner about its compose provider on every call; this turns it off (Docker ignores it).
    cmd.args(["compose", "-p", PROJECT])
        .current_dir(d)
        .env("PODMAN_COMPOSE_WARNING_LOGS", "false");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Starts or stops this setup's containers (`docker compose up -d --wait` / `stop`), only our project. The output
/// streams to the live log line by line (redesign R2), so a long first start shows its pulls as they happen.
#[tauri::command]
async fn compose(
    dir: String,
    action: String,
    on_line: Channel<String>,
) -> Result<RunResult, String> {
    let d = setup_dir(&dir)?;
    // SECURITY: an allow-list of two actions mapped to fixed arguments (CWE-20, CWE-78); never down -v.
    let verb: &[&str] = match action.as_str() {
        "start" => &["up", "-d", "--wait"],
        "stop" => &["stop"],
        _ => return Err("unknown action".into()),
    };
    let verb: Vec<String> = verb.iter().map(|s| s.to_string()).collect();
    tauri::async_runtime::spawn_blocking(move || {
        let e = engine_for(Some(&d));
        let mut cmd = Command::new(e.command());
        cmd.args(["compose", "-p", PROJECT])
            .args(&verb)
            .current_dir(&d)
            .env("PODMAN_COMPOSE_WARNING_LOGS", "false");
        streamed(cmd, on_line, e.label())
    })
    .await
    .map_err(|_| "the container engine stopped unexpectedly".to_string())?
}

/// Where the setup files live and which ones the app carries (docs/features/bundled-setup.md).
#[derive(Serialize)]
struct SetupFolderInfo {
    /// The default data folder: `%APPDATA%\P2P-AI` or `~/.p2p-ai`.
    default_root: String,
    /// The folder in use: the person's choice, else the default.
    root: String,
    /// True when the person chose a folder other than the default.
    chosen: bool,
    /// How many files the app carries, and their id (the "setup files version").
    files: usize,
    bundle_id: String,
}

/// The app's config folder (per user), where the folder choice is remembered.
fn config_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    use tauri::Manager;
    app.path()
        .app_config_dir()
        .map_err(|_| "no folder for the app's settings".to_string())
}

/// What the page "Files and history" shows of the file tool (core files_mcp.rs).
#[derive(Serialize)]
struct FileTool {
    settings: files_mcp::Settings,
    /// Set when the saved settings can't be used; the tool refuses everything until new ones are saved.
    error: Option<String>,
    /// How an AI app starts the tool: this program and its arguments.
    command: String,
    args: Vec<String>,
    /// The newest calls first.
    calls: Vec<files_mcp::Call>,
}

/// Reads the folder rules, the last 50 calls and the start command of the file tool. Changes nothing.
#[tauri::command]
fn file_tool(app: tauri::AppHandle) -> Result<FileTool, String> {
    let dir = config_dir(&app)?;
    let (settings, error) = match files_mcp::load(&dir) {
        Ok(s) => (s, None),
        Err(e) => (files_mcp::Settings::default(), Some(e)),
    };
    // An AppImage runs from a folder that is gone after it closes; the file itself is named in APPIMAGE.
    let exe = std::env::var_os("APPIMAGE").map(PathBuf::from);
    let exe = exe.filter(|p| p.is_absolute() && p.is_file());
    let exe = match exe {
        Some(p) => p,
        None => std::env::current_exe().map_err(|_| "this program's own path is not known")?,
    };
    let file = dir.join(files_mcp::SETTINGS_FILE);
    Ok(FileTool {
        settings,
        error,
        command: exe.to_string_lossy().into_owned(),
        args: vec![
            "files-mcp".into(),
            "--settings".into(),
            file.to_string_lossy().into_owned(),
        ],
        calls: files_mcp::calls(&dir, 50),
    })
}

/// Checks and saves the folder rules. SECURITY: core files_mcp::save checks every value; the window is not trusted.
#[tauri::command]
fn file_tool_save(
    app: tauri::AppHandle,
    settings: files_mcp::Settings,
) -> Result<files_mcp::Settings, String> {
    files_mcp::save(&config_dir(&app)?, &settings)
}

/// The data folder in use: the remembered choice, else the default.
fn current_root(app: &tauri::AppHandle) -> Result<(PathBuf, bool), String> {
    if let Some(r) = bundle::load_choice(&config_dir(app)?) {
        return Ok((r, true));
    }
    Ok((bundle::default_root().map_err(|e| e.to_string())?, false))
}

/// Tells the window where the setup files go, without writing anything.
#[tauri::command]
fn setup_folder_info(app: tauri::AppHandle) -> Result<SetupFolderInfo, String> {
    let (root, chosen) = current_root(&app)?;
    Ok(SetupFolderInfo {
        default_root: bundle::default_root()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        root: root.to_string_lossy().to_string(),
        chosen,
        files: bundle::file_count(),
        bundle_id: bundle::bundle_id(),
    })
}

/// Writes (or updates) the setup files the app carries into the data folder and returns the setup folder to use.
///
/// * `root` -- None: the folder in use (remembered choice, else the default). Some: a folder the person chose with
///   "Choose folder" (absolute); it must be empty or one the app set up before, and is remembered on success.
/// * `use_default` -- forget a chosen folder and go back to the default.
///
/// Security: the folder rules are in `bundle::install` (absolute path, no links, never over someone else's files:
/// CWE-22, CWE-59, CWE-73); keys and certificates setup.sh writes there are never rewritten by an update.
#[tauri::command]
async fn prepare_setup(
    app: tauri::AppHandle,
    root: Option<String>,
    use_default: bool,
) -> Result<bundle::InstallReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = config_dir(&app)?;
        let (target, remember) = match (root, use_default) {
            (_, true) => (
                bundle::default_root().map_err(|e| e.to_string())?,
                Some(None),
            ),
            (Some(r), false) => {
                let p = PathBuf::from(plain_path(&r));
                // SECURITY: only a full path the person picked (CWE-73); install checks the rest.
                if !p.is_absolute() {
                    return Err("choose a full folder path".to_string());
                }
                (p, Some(Some(())))
            }
            (None, false) => (current_root(&app)?.0, None),
        };
        let report = bundle::install(&target).map_err(|e| e.to_string())?;
        match remember {
            Some(None) => bundle::save_choice(&cfg, None).map_err(|e| e.to_string())?,
            Some(Some(())) => {
                let is_default = bundle::default_root().map(|d| d == target).unwrap_or(false);
                bundle::save_choice(&cfg, if is_default { None } else { Some(&target) })
                    .map_err(|e| e.to_string())?
            }
            None => {}
        }
        Ok(report)
    })
    .await
    .map_err(|_| "writing the setup files stopped unexpectedly".to_string())?
}

/// Opens the system's folder picker and returns the folder the person chose (None when they cancelled).
///
/// SECURITY: the picker is the operating system's own dialog, run by this command; the webview gets no file system or
/// dialog plugin (capabilities/default.json, NIST AC-6). The answer is only a path, checked again by prepare_setup.
#[tauri::command]
async fn pick_folder(app: tauri::AppHandle, title: String) -> Result<Option<String>, String> {
    // SECURITY: the title is shown in the dialog only; cut and stripped of control characters (CWE-20, CWE-117).
    let title: String = title.chars().filter(|c| !c.is_control()).take(80).collect();
    let (tx, rx) = std::sync::mpsc::channel();
    // GTK on Linux needs its dialogs on the main thread; Windows and macOS accept that too.
    app.run_on_main_thread(move || {
        let picked = rfd::FileDialog::new().set_title(&title).pick_folder();
        let _ = tx.send(picked);
    })
    .map_err(|_| "the folder picker could not open".to_string())?;
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|_| "the folder picker stopped unexpectedly".to_string())?;
    Ok(picked.map(|p| plain_path(&p.to_string_lossy())))
}

/// The file kinds a page may ask the system's file window for: the name shown and the endings it lists. None: any file.
///
/// SECURITY: an allow-list, so a page can neither name an ending itself nor open a window for anything else (CWE-20).
fn file_filter(kind: &str) -> Result<Option<(&'static str, &'static [&'static str])>, String> {
    Ok(match kind {
        "join" => Some(("Join file", &["p2pjoin"])),
        "key" => Some(("Key file", &["key"])),
        "fedtoken" => Some(("Federation token", &["p2pfedtoken"])),
        "gguf" => Some(("GGUF model", &["gguf"])),
        "cert" => Some(("Certificate", &["pem", "crt", "cer"])),
        "any" => None,
        _ => return Err("unknown kind of file".to_string()),
    })
}

/// A file name to suggest in the Save window, or an empty one when the page's text is not a plain name.
///
/// SECURITY: letters, digits, dot, dash and underscore only and no leading dot, so it holds no folder (CWE-22).
fn plain_file_name(name: &str) -> &str {
    let ok = name.len() <= 100
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if ok {
        name
    } else {
        ""
    }
}

/// Opens the system's file window: for an existing file, or for a new file's name when `save_as` is given. Returns
/// only the path (None when the person cancelled); no file is read or written here.
///
/// SECURITY: as pick_folder: the system's own dialog, run by this command, so the page gets no file access (NIST AC-6).
async fn file_window(
    app: tauri::AppHandle,
    kind: String,
    title: String,
    save_as: Option<String>,
) -> Result<Option<String>, String> {
    let filter = file_filter(&kind)?;
    // SECURITY: shown in the dialog only; cut and stripped of control characters (CWE-20, CWE-117).
    let title: String = title.chars().filter(|c| !c.is_control()).take(80).collect();
    let (tx, rx) = std::sync::mpsc::channel();
    // GTK on Linux needs its dialogs on the main thread; Windows and macOS accept that too.
    app.run_on_main_thread(move || {
        let mut dialog = rfd::FileDialog::new().set_title(&title);
        if let Some((label, endings)) = filter {
            dialog = dialog.add_filter(label, endings);
            // An existing file may have been renamed on its way here, so every file can still be shown.
            if save_as.is_none() {
                dialog = dialog.add_filter("All files", &["*"]);
            }
        }
        let picked = match save_as {
            Some(name) => dialog.set_file_name(plain_file_name(&name)).save_file(),
            None => dialog.pick_file(),
        };
        let _ = tx.send(picked);
    })
    .map_err(|_| "the file window could not open".to_string())?;
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|_| "the file window stopped unexpectedly".to_string())?;
    Ok(picked.map(|p| plain_path(&p.to_string_lossy())))
}

/// The system's window for an existing file of an allow-listed kind (UIX-30). See file_window.
#[tauri::command]
async fn pick_file(
    app: tauri::AppHandle,
    kind: String,
    title: String,
) -> Result<Option<String>, String> {
    file_window(app, kind, title, None).await
}

/// The system's window for a new file's name (UIX-30). Nothing is written; the command that writes still refuses a
/// file that exists (CWE-59, CWE-367). See file_window.
#[tauri::command]
async fn pick_save_file(
    app: tauri::AppHandle,
    kind: String,
    title: String,
    name: String,
) -> Result<Option<String>, String> {
    file_window(app, kind, title, Some(name)).await
}

/// "Turn on virtualization": the steps for this computer's OS, each with what is done and an optional action.
#[tauri::command]
async fn virt_check() -> Result<virt::VirtReport, String> {
    tauri::async_runtime::spawn_blocking(virt::check)
        .await
        .map_err(|_| "the virtualization check stopped unexpectedly".to_string())
}

/// Runs one allow-listed virtualization fix (virt::ACTIONS); elevation only through UAC or polkit, which ask the
/// person (NIST AC-6). SECURITY: the name is checked against the allow-list in virt::fix (CWE-20, CWE-78).
#[tauri::command]
async fn virt_fix(action: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || virt::fix(&action))
        .await
        .map_err(|_| "the fix stopped unexpectedly".to_string())?
}

/// Ollama's state on this computer: is it answering on 127.0.0.1:11434, and can this app install it here.
#[tauri::command]
async fn ollama_status() -> Result<ollama::Status, String> {
    tauri::async_runtime::spawn_blocking(ollama::Status::check)
        .await
        .map_err(|_| "the check stopped unexpectedly".to_string())
}

/// Downloads the pinned Ollama installer for this computer, checks its SHA-256, and runs it.
///
/// The command takes no input: the OS, version and installer come from the lock. The installer runs with a
/// fixed program and argument list; on Linux pkexec asks the person before it gets root (NIST AC-6). An Err is
/// a sentence saying why nothing was installed; an Ok is the installer's result, with or without a live API.
#[tauri::command]
async fn ollama_install() -> Result<String, String> {
    // The outer Result is the join of the blocking task (a panic or cancel); the inner one is the installer's own
    // result, which `?` hands back unchanged. SECURITY: a join error is reported as a fixed sentence, so no panic
    // text or internals reach the UI (CWE-209).
    tauri::async_runtime::spawn_blocking(ollama::install)
        .await
        .map_err(|_| "the install stopped unexpectedly".to_string())?
}

/// Runs `cmd` and returns its stdout (at most `MAX_OUTPUT` bytes kept) when it exits 0; otherwise its masked stderr.
fn output_ok(mut cmd: Command) -> Result<String, String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "Docker was not found; install Docker Desktop and start it".to_string())?;
    if !out.status.success() {
        let e = safe_output(&out.stderr);
        return Err(if e.trim().is_empty() {
            "Docker could not answer; is Docker Desktop running?".into()
        } else {
            e.trim().chars().take(400).collect()
        });
    }
    let start = out.stdout.len().saturating_sub(4 * MAX_OUTPUT);
    Ok(String::from_utf8_lossy(&out.stdout[start..]).into_owned())
}

/// Runs `cmd` and returns whether it exited 0 together with its stdout (at most `4 * MAX_OUTPUT` bytes kept), so a
/// check that exits non-zero on a finding (the isolation probes exit 1) still shows what it found.
/// SECURITY: stdout is cut before it is decoded (CWE-400); the caller parses and cleans it (CWE-117).
fn output_any(mut cmd: Command) -> Result<(bool, String), String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "Docker was not found; install Docker Desktop and start it".to_string())?;
    let start = out.stdout.len().saturating_sub(4 * MAX_OUTPUT);
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout[start..]).into_owned(),
    ))
}

/// This setup's `.env` as text, or empty when it is missing, not a regular file or over 64 KB (CWE-59, CWE-400).
fn read_env(d: &Path) -> String {
    let env = d.join(".env");
    match std::fs::symlink_metadata(&env) {
        Ok(m) if m.is_file() && m.len() <= 64 << 10 => {
            std::fs::read_to_string(&env).unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// Runs this setup's isolation probes again (Security page, redesign R3 V10), one after the other, and returns each
/// probe's checks and verdict. Each probe is a short-lived container on one internal network that tries what must
/// stay unreachable (LAN, router, host, cloud metadata, internet) and what must work.
///
/// Security: the probe names come only from the fixed list in core security.rs, chosen from `.env` the way setup.sh
/// chooses them, with fixed arguments (`--profile probe run --rm -T --no-deps`; CWE-78, CWE-88, NIST AC-6). A probe
/// without its summary line, or one that exited non-zero, is never shown as isolated (fail closed, NIST SC-7).
#[tauri::command]
async fn isolation_check(dir: String) -> Result<Vec<security::ProbeResult>, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let env = read_env(&d);
        security::probes_for(&env)
            .into_iter()
            .map(|p| {
                let Some(args) = security::probe_args(p) else {
                    return security::parse_probe(p, "", false);
                };
                let mut cmd = compose_cmd(&d);
                cmd.args(args);
                match output_any(cmd) {
                    Ok((ok, out)) => security::parse_probe(p, &out, ok),
                    Err(e) => security::ProbeResult {
                        probe: p.into(),
                        verdict: "error".into(),
                        error: e,
                        ..Default::default()
                    },
                }
            })
            .collect()
    })
    .await
    .map_err(|_| "the isolation check stopped unexpectedly".to_string())
}

/// The egress proxy's request lines (Security page, redesign R3 V7): every request a web tool sent out, and the ones
/// the proxy refused. Read-only: `docker compose logs --no-color --timestamps --tail 2000 egress`.
///
/// Security: fixed arguments and our project's fixed service only (CWE-78, CWE-88, NIST AC-6); the proxy logs no
/// request body or header (only kind, host, outcome, sizes, time), and core security.rs cleans and caps every field
/// (CWE-117, CWE-400).
#[tauri::command]
async fn egress_log(dir: String) -> Result<security::EgressLog, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        if !security::egress_enabled(&read_env(&d)) {
            return security::EgressLog::default();
        }
        let mut cmd = compose_cmd(&d);
        cmd.args([
            "logs",
            "--no-color",
            "--timestamps",
            "--tail",
            "2000",
            "egress",
        ]);
        match output_ok(cmd) {
            Ok(out) => security::EgressLog {
                enabled: true,
                rows: security::parse_egress(&out),
                error: String::new(),
            },
            Err(_) => security::EgressLog {
                enabled: true,
                error: "the egress proxy's log could not be read; is the setup running?".into(),
                ..Default::default()
            },
        }
    })
    .await
    .map_err(|_| "reading the egress log stopped unexpectedly".to_string())
}

/// The node's gateway link and whether the node is joined now (Network page, redesign R6).
#[derive(Serialize)]
struct NodeLinkView {
    link: network::NodeLink,
    node: Option<node_local::NodeStatus>,
    /// Why the node could not be asked, in plain words; empty otherwise.
    node_error: String,
}

/// Which gateway this computer's node works for, how it reaches it, and whether it is joined (Network page).
/// Read-only: `.env` (read like in `current_setup`) and the node's loopback `/status` through the node container.
///
/// Security: every `.env` value passes a shape allow-list in core network.rs and the address is cut to scheme, host
/// and port (CWE-20, CWE-200); the status probe is the fixed one from core node_local.rs on our project only
/// (CWE-78, CWE-88, NIST AC-6); its answer is cleaned and capped there (CWE-117, CWE-400).
#[tauri::command]
async fn node_link(dir: String) -> Result<NodeLinkView, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let link = network::link_from_env(&read_env(&d));
        if !link.has_node {
            return NodeLinkView {
                link,
                node: None,
                node_error: String::new(),
            };
        }
        let mut cmd = compose_cmd(&d);
        // The Ollama address is not used by the status probe; the default only fills the argument.
        cmd.args(node_local::exec_args(
            node_local::Probe::Status,
            "http://ollama:11434",
        ));
        let (node, node_error) = match output_ok(cmd).map(|b| node_local::parse_status(&b)) {
            Ok(Some(st)) => (Some(st), String::new()),
            Ok(None) => (
                None,
                "the node answered, but not with its status".to_string(),
            ),
            Err(_) => (
                None,
                "the node container is not running or not answering; press Start".to_string(),
            ),
        };
        NodeLinkView {
            link,
            node,
            node_error,
        }
    })
    .await
    .map_err(|_| "the node check stopped unexpectedly".to_string())
}

/// What changed in the project copies this computer's node holds (Files and history page, redesign R4 V5): with no
/// `workspace`, the copies that have a history; with one, that copy's changes, newest first (NODE-SPEC 9.2).
///
/// Security: the workspace id must match the copy pattern before it reaches the URL (core file_history.rs; CWE-20,
/// CWE-88); a fixed wget on the node container's loopback, our project only (CWE-78, NIST AC-6); read-only; the
/// node keeps metadata only, never contents (CWE-200); answers are cleaned and capped in core (CWE-117, CWE-400).
#[tauri::command]
async fn file_history(
    dir: String,
    workspace: Option<String>,
) -> Result<p2p_desktop_core::file_history::FileHistory, String> {
    use p2p_desktop_core::file_history::{self as fh, FileHistory};
    let d = setup_dir(&dir)?;
    let ws = workspace.filter(|w| !w.is_empty());
    let args = fh::changes_args(ws.as_deref()).ok_or("not a project copy id")?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut out = FileHistory::default();
        let mut cmd = compose_cmd(&d);
        cmd.args(args);
        match output_ok(cmd) {
            Ok(body) => {
                let parsed = match &ws {
                    None => fh::parse_copies(&body).map(|c| out.copies = c),
                    Some(id) => fh::parse_changes(&body).map(|c| {
                        out.workspace = id.clone();
                        out.changes = c;
                    }),
                };
                if parsed.is_none() {
                    out.error = "the node answered, but not with its file history".into();
                }
            }
            // An older node answers 404 (wget fails); tell that apart from a stopped node by asking its status.
            Err(_) => {
                let mut st = compose_cmd(&d);
                st.args(node_local::exec_args(
                    node_local::Probe::Status,
                    "http://ollama:11434",
                ));
                out.error = if output_ok(st).is_ok() {
                    "this node version keeps no file history yet; update the node image and press Start".into()
                } else {
                    "the node container is not running or not answering; press Start".into()
                };
            }
        }
        out
    })
    .await
    .map_err(|_| "reading the file history stopped unexpectedly".to_string())
}

/// What this computer's own node and its Ollama report (Models page and Home, redesign R3): the node's loopback
/// status, the models Ollama holds and the ones in memory, each asked through the node container with a fixed URL.
/// Each part fails on its own and says why. Read-only.
///
/// Security: three fixed probes built in the core (`node_local::exec_args`), our Compose project and its node service
/// only (NIST AC-6, CWE-78, CWE-88); the Ollama address must be one of the two setup writes (CWE-918); every answer is
/// cut and cleaned before the webview sees it (CWE-117, CWE-400).
#[tauri::command]
async fn local_node(dir: String) -> Result<node_local::NodeLocal, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        use node_local::{exec_args, Probe};
        // .env is the operator's own file; read at most 256 KiB of it (CWE-400).
        let env: String = std::fs::read_to_string(d.join(".env"))
            .unwrap_or_default()
            .chars()
            .take(256 * 1024)
            .collect();
        let mut out = node_local::NodeLocal {
            served: node_local::served_models(&env),
            ..Default::default()
        };
        let ask = |p: Probe, base: &'static str| {
            let mut cmd = compose_cmd(&d);
            cmd.args(exec_args(p, base));
            output_ok(cmd)
        };
        let Some(base) = node_local::ollama_url(&env) else {
            out.node_error =
                "P2P_NODE_OLLAMA_URL in .env is not one setup writes; run Setup again".into();
            out.models_error = out.node_error.clone();
            return out;
        };
        match ask(Probe::Status, base).map(|b| node_local::parse_status(&b)) {
            Ok(Some(st)) => out.node = Some(st),
            Ok(None) => out.node_error = "the node answered, but not with its status".into(),
            Err(_) => {
                out.node_error =
                    "the node container is not running or not answering; press Start".into()
            }
        }
        match ask(Probe::Tags, base).map(|b| node_local::parse_tags(&b)) {
            Ok(Some(m)) => {
                out.models = m;
                // In memory now: optional, older guards may not pass /api/ps.
                if let Ok(Some(r)) =
                    ask(Probe::Running, base).map(|b| node_local::parse_running(&b))
                {
                    out.running = r;
                }
            }
            Ok(None) => out.models_error = "Ollama answered, but not with its model list".into(),
            Err(_) => {
                out.models_error =
                    "Ollama could not be asked through the node; is the node running?".into()
            }
        }
        out
    })
    .await
    .map_err(|_| "the node check stopped unexpectedly".to_string())
}

/// The last commands the gateway sent this computer's node and how each ended (Activity page, redesign R3 V2).
/// Read-only: one fixed URL on the node container's own loopback (core node_local.rs). SECURITY: metadata only, the
/// node keeps no prompt, answer, file contents or key (NODE-SPEC 9.1, CWE-200); cleaned and capped in core (CWE-117).
#[tauri::command]
async fn node_activity(dir: String) -> Result<node_local::NodeActivity, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        use node_local::{exec_args, Probe};
        let ask = |p: Probe| {
            let mut cmd = compose_cmd(&d);
            // The Ollama address is not used by these two probes; the default only fills the argument.
            cmd.args(exec_args(p, "http://ollama:11434"));
            output_ok(cmd)
        };
        match ask(Probe::Activity).map(|b| node_local::parse_activity(&b)) {
            Ok(Some(a)) => a,
            Ok(None) => node_local::NodeActivity {
                error: "the node answered, but not with its activity list".into(),
                ..Default::default()
            },
            // An older node answers 404 (wget fails); tell that apart from a stopped node by asking its status.
            Err(_) => node_local::NodeActivity {
                error: if ask(Probe::Status).is_ok() {
                    "this node version keeps no activity list yet; update the node image and press Start".into()
                } else {
                    "the node container is not running or not answering; press Start".into()
                },
                ..Default::default()
            },
        }
    })
    .await
    .map_err(|_| "the activity check stopped unexpectedly".to_string())
}

/// The Connectivity page's state (ADR-026 phase 5): this setup's relays and rendezvous services from `.env`, and what
/// the gateway's connectivity agent (`reach-agent`) and the node's gateway relay (`gateway-relay`) report in their
/// newest log lines. A container this setup does not run gives `None`. Read-only.
///
/// Security: fixed service names and our Compose project only (NIST AC-6, CWE-88); `.env` is read with a size cap
/// and through the core's allow-lists (CWE-20, CWE-400); log text is parsed in the core, which masks addresses
/// (CWE-359, CWE-532).
#[derive(Serialize)]
struct ReachStatus {
    setup: connectivity::ReachSetup,
    stun: Vec<String>,
    gateway: Option<connectivity::AgentStatus>,
    node: Option<connectivity::AgentStatus>,
    /// The volunteer relay this setup offers (setup.sh --offer-relay, 2026-12-07): counts from `reach-relay`'s log.
    relay_offer: Option<connectivity::RelayOfferStatus>,
}

#[tauri::command]
async fn reach_status(dir: String) -> Result<ReachStatus, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let setup = connectivity::reach_setup(&read_env(&d));
        let tail = connectivity::LOG_LINES.to_string();
        // SECURITY: fixed service names and a numeric tail; nothing from the page reaches the command (CWE-88).
        let logs = |service: &str| {
            let mut cmd = compose_cmd(&d);
            cmd.args([
                "logs",
                "--no-color",
                "--timestamps",
                "--tail",
                tail.as_str(),
                service,
            ]);
            output_ok(cmd).ok()
        };
        let agent = |service: &str| logs(service).map(|o| connectivity::agent_status(&o));
        ReachStatus {
            stun: connectivity::stun_servers(&setup),
            gateway: if setup.gateway_relay.is_empty() && setup.gateway_rendezvous.is_empty() {
                None
            } else {
                agent("reach-agent")
            },
            node: if setup.node_relays.is_empty() {
                None
            } else {
                agent("gateway-relay")
            },
            relay_offer: if setup.relay_offer_port == 0 {
                None
            } else {
                logs("reach-relay").map(|o| connectivity::relay_offer_status(&o))
            },
            setup,
        }
    })
    .await
    .map_err(|_| "the connectivity check stopped unexpectedly".to_string())
}

/// The P2P-AI-Stuns list signed by the master gateway (ADR-032 phase 5): fetched from the master registry and verified
/// under the pinned root key in the core (`master_list`), for the Connectivity page and the Setup page's STUN field.
///
/// Security: nothing is fetched when the setup opted out (`P2P_MASTER=off`) or no registry and root key are set (the
/// release default until the master is live); the request is https only (loopback http for a local test, INSECURE —
/// DEV ONLY), with no redirects and a size cap; the view gets only checked servers and fixed error texts (CWE-20,
/// CWE-345, CWE-209).
#[tauri::command]
async fn master_stuns(dir: String) -> Result<master_list::MasterStuns, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|t| t.as_secs() as i64)
            .unwrap_or(0);
        master_list::fetch_master_stuns(&read_env(&d), now)
    })
    .await
    .map_err(|_| "the P2P-AI-Stuns check stopped unexpectedly".to_string())
}

/// "Can others reach me?": runs the reach image's NAT check (`p2preach natcheck --json`) against this setup's relays,
/// and also against Google's and Cloudflare's STUN servers when `public` is true (the person ticked the box: those
/// operators then see this computer's public address, decision Q2). It sees the same network path as the
/// connectivity agent, which also runs in Docker.
///
/// Security: the arguments come from `connectivity::natcheck_args` (fixed options, our image, never pulled, non-root,
/// read-only, no capabilities; CWE-78, CWE-88, CIS Docker 5.x); the answer is parsed and bounded in the core.
#[tauri::command]
async fn nat_check(dir: String, public: bool) -> Result<connectivity::NatReport, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let setup = connectivity::reach_setup(&read_env(&d));
        let args = connectivity::natcheck_args(&connectivity::stun_servers(&setup), public, &setup.image)?;
        let e = engine_for(Some(&d));
        let mut cmd = Command::new(e.command());
        cmd.args(&args);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|_| format!("{} was not found; install it (Docker Desktop or Podman Desktop) and start it", e.label()))?;
        // natcheck exits 1 when nothing answered but still prints its JSON; read stdout either way.
        let text = String::from_utf8_lossy(&out.stdout[..out.stdout.len().min(MAX_OUTPUT)]).into_owned();
        connectivity::parse_natcheck(&text).map_err(|e| {
            let err = safe_output(&out.stderr);
            if err.contains("No such image") || err.contains("pull access denied") {
                "the reach image is not on this computer yet; Start the setup once with a relay, then try again".to_string()
            } else {
                e
            }
        })
    })
    .await
    .map_err(|_| "the NAT check stopped unexpectedly".to_string())?
}

/// This setup's containers with state, health and image (Containers and logs page). Read-only.
#[tauri::command]
async fn containers(dir: String) -> Result<Vec<observe::ContainerRow>, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut cmd = compose_cmd(&d);
        cmd.args(["ps", "--all", "--format", "json"]);
        output_ok(cmd).map(|o| observe::parse_ps(&o))
    })
    .await
    .map_err(|_| "the container list stopped unexpectedly".to_string())?
}

/// The newest `lines` (10 to 2000) log lines of one service of this setup, with timestamps. Read-only.
///
/// Security: the service name must pass `observe::service_ok` (no leading '-', fixed alphabet) so it cannot become an
/// option (CWE-88); only our Compose project is asked (NIST AC-6); output is masked and bounded (CWE-532, CWE-400).
#[tauri::command]
async fn container_logs(dir: String, service: String, lines: u32) -> Result<String, String> {
    let d = setup_dir(&dir)?;
    if !observe::service_ok(&service) {
        return Err("that is not one of this setup's containers".into());
    }
    let tail = lines.clamp(10, 2000).to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let mut cmd = compose_cmd(&d);
        cmd.args([
            "logs",
            "--no-color",
            "--timestamps",
            "--tail",
            tail.as_str(),
            service.as_str(),
        ]);
        // Compose writes container logs to stdout and its own errors to stderr; both are shown, masked.
        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "Docker was not found; install Docker Desktop and start it".to_string())?;
        let mut all = out.stdout;
        all.extend_from_slice(&out.stderr);
        Ok(safe_output(&all))
    })
    .await
    .map_err(|_| "reading the log stopped unexpectedly".to_string())?
}

/// The split helper (`p2psplit run`) this app started, with the setup folder it serves. One at a time.
/// SECURITY: owned by the app and stopped on exit, so the stages never keep the GPUs busy after the window closes
/// (CWE-404). On Windows the helper's job object then ends both stages; on Linux they get SIGTERM from the kernel.
static SPLIT: std::sync::Mutex<Option<(PathBuf, std::process::Child)>> =
    std::sync::Mutex::new(None);

/// Stops the split helper, if this app started one.
fn stop_split() {
    let mut slot = SPLIT.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, mut child)) = slot.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// What the Models page shows about the split model: whether this app runs its helper now, and the state and logs.
#[derive(Serialize)]
struct SplitStatus {
    running: bool,
    #[serde(flatten)]
    info: split::SplitInfo,
}

/// The split model of this setup (setup.sh --split-model) and whether its helper runs. Read-only.
#[tauri::command]
async fn split_status(dir: String) -> Result<SplitStatus, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let running = {
            let mut slot = SPLIT.lock().unwrap_or_else(|p| p.into_inner());
            // A helper that ended by itself (a stage failed) is cleared, so the page shows Start again.
            if let Some((_, child)) = slot.as_mut() {
                if !matches!(child.try_wait(), Ok(None)) {
                    *slot = None;
                }
            }
            slot.as_ref().is_some_and(|(p, _)| *p == d)
        };
        Ok(SplitStatus {
            running,
            info: split::info(&d),
        })
    })
    .await
    .map_err(|_| "the split status check stopped unexpectedly".to_string())?
}

/// Starts `p2psplit run` for this setup: the tail stage and the head node on this computer's GPUs. It keeps running
/// until Stop, the app closing, or a stage failing; its output goes to split/logs/helper.log (owner-only folder).
///
/// Security: the program is only `<setup>/split-bin/p2psplit[.exe]` (CWE-426) with fixed arguments (CWE-78,
/// CWE-88); no console window and below-normal CPU priority on Windows, so games and other work keep the CPU first.
#[tauri::command]
async fn split_start(dir: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let info = split::info(&d);
        if !info.configured {
            return Err("this setup has no split model: tick Split a big model across my GPUs and Set up again".into());
        }
        if !info.helper_found {
            return Err("the split helper is missing: build it into split-bin (docs/commands/p2psplit.md)".into());
        }
        let mut slot = SPLIT.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, child)) = slot.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return Err("the split model is already running".into());
            }
        }
        let log = std::fs::File::create(split::helper_log(&d))
            .map_err(|_| "cannot write the split helper's log (split/logs)".to_string())?;
        let err = log.try_clone().map_err(|_| "cannot write the split helper's log".to_string())?;
        let mut cmd = Command::new(split::helper(&d));
        cmd.args(split::run_args(&d))
            .current_dir(&d)
            .stdin(std::process::Stdio::null())
            .stdout(log)
            .stderr(err);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
            cmd.creation_flags(0x0800_0000 | 0x0000_4000);
        }
        let child = cmd.spawn().map_err(|_| "the split helper could not start".to_string())?;
        *slot = Some((d, child));
        Ok(())
    })
    .await
    .map_err(|_| "starting the split model stopped unexpectedly".to_string())?
}

/// Stops the split helper and, with it, both stages.
#[tauri::command]
async fn split_stop() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(stop_split)
        .await
        .map_err(|_| "stopping the split model stopped unexpectedly".to_string())
}

/// The Windows jobs runner (`p2psandbox.exe`, codex-elevated) this app started, with the setup folder it serves.
/// One at a time (ADR-037 P2). SECURITY: owned by the app and stopped on exit, so no runner keeps listening after the
/// window closes (CWE-404); it listens on 127.0.0.1 only (winjobs::runner_env, NIST SC-7).
static WINJOBS: std::sync::Mutex<Option<(PathBuf, std::process::Child)>> =
    std::sync::Mutex::new(None);

/// Stops the Windows jobs runner, if this app started one.
fn stop_winjobs() {
    let mut slot = WINJOBS.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, mut child)) = slot.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// What the Setup page shows under "Windows jobs on this computer": whether this app runs the runner now, the
/// programs, the helper's check (when `check` is true and the helper is there) and the runner's log.
#[derive(Serialize)]
struct WinJobsStatus {
    running: bool,
    #[serde(flatten)]
    info: winjobs::WinJobsInfo,
}

/// Runs the Codex helper of this setup with one allow-listed action and returns its stdout (capped).
///
/// Security: the program is only `<setup>/winbox-bin/p2p-winbox-codex.exe` (CWE-426) with fixed arguments from
/// winjobs::action_args (CWE-78, CWE-88); no console window. `--setup` and `--uninstall` raise Windows' own UAC
/// prompt from inside the helper, so the person approves the elevation there (NIST AC-6).
fn run_helper(d: &Path, action: &str) -> Result<String, String> {
    let args = winjobs::action_args(action).ok_or_else(|| "unknown action".to_string())?;
    if !cfg!(windows) {
        return Err("the Codex sandbox runs only on Windows".into());
    }
    let helper = winjobs::helper(d);
    if !helper.is_file() {
        return Err("p2p-winbox-codex.exe is not in winbox-bin yet (docs/features/codex-windows-sandbox.md, section 4)".into());
    }
    let mut cmd = Command::new(helper);
    cmd.args(args)
        .current_dir(d.join(winjobs::BIN_DIR))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd
        .output()
        .map_err(|_| "the Codex helper could not start".to_string())?;
    let start = out.stdout.len().saturating_sub(winjobs::MAX_ANSWER);
    Ok(String::from_utf8_lossy(&out.stdout[start..]).into_owned())
}

/// Windows jobs on this computer (setup.sh --windows-jobs codex-elevated): settings, programs, runner and, with
/// `check`, the helper's `--check` answer. Read-only apart from asking the helper.
#[tauri::command]
async fn winjobs_status(dir: String, check: bool) -> Result<WinJobsStatus, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let env = read_env(&d);
        let mut info = winjobs::info(&d, &env);
        if check && info.windows && info.programs_found {
            info.check = run_helper(&d, "check")
                .ok()
                .and_then(|out| winjobs::parse_check(&out));
        }
        let running = {
            let mut slot = WINJOBS.lock().unwrap_or_else(|p| p.into_inner());
            // A runner that ended by itself (a start-up check refused) is cleared, so the page shows Start again.
            if let Some((_, child)) = slot.as_mut() {
                if !matches!(child.try_wait(), Ok(None)) {
                    *slot = None;
                }
            }
            slot.as_ref().is_some_and(|(p, _)| *p == d)
        };
        Ok(WinJobsStatus { running, info })
    })
    .await
    .map_err(|_| "the Windows jobs check stopped unexpectedly".to_string())?
}

/// Runs "setup" (one-time, administrator prompt) or "uninstall" (administrator prompt; removes Codex's accounts and
/// rules, also an installed Codex CLI's) with the Codex helper. The view confirms both first.
/// SECURITY: the name is checked against winjobs::ACTIONS (CWE-20); the runner is stopped before uninstall so no job
/// runs while its account is removed.
#[tauri::command]
async fn winjobs_action(dir: String, action: String) -> Result<String, String> {
    let d = setup_dir(&dir)?;
    if action != "setup" && action != "uninstall" {
        return Err("unknown action".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        if action == "uninstall" {
            stop_winjobs();
        }
        let out = run_helper(&d, &action)?;
        winjobs::parse_result(&out)?;
        Ok(if action == "setup" {
            "The Codex sandbox is set up. Start the runner to take Windows jobs.".to_string()
        } else {
            "The Codex sandbox was removed from this computer.".to_string()
        })
    })
    .await
    .map_err(|_| "the Codex helper stopped unexpectedly".to_string())?
}

/// Starts this setup's Windows jobs runner (`p2psandbox.exe`, codex-elevated, 127.0.0.1 only). It runs until Stop,
/// the app closing, or a start-up check refusing (its reason is in winbox-bin/runner.log).
///
/// Security: the program is only `<setup>/winbox-bin/p2psandbox.exe` (CWE-426); its settings are the fixed list from
/// winjobs::runner_env and every inherited `P2P_SANDBOX_*` variable is removed first, so nothing from the app's own
/// environment loosens it (CWE-526, NIST CM-6); the work folder is the person's own `%LOCALAPPDATA%\P2P-AI\codex-work`
/// (the runner refuses a folder Everyone may write); no console window, below-normal priority.
#[tauri::command]
async fn winjobs_start(dir: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        if !cfg!(windows) {
            return Err("Windows jobs on this computer run only on Windows".to_string());
        }
        let env = read_env(&d);
        if !winjobs::runner(&d).is_file() || !winjobs::helper(&d).is_file() {
            return Err("p2psandbox.exe and p2p-winbox-codex.exe must be in winbox-bin (docs/features/codex-windows-sandbox.md, section 4)".into());
        }
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| "LOCALAPPDATA is not set".to_string())?;
        let work = base.join("P2P-AI").join("codex-work");
        std::fs::create_dir_all(&work).map_err(|_| "cannot create the runner's work folder".to_string())?;
        // With the own gateway (role both) the key is only in the gateway's volume: copy it from the running
        // gateway the first time (found in the PC click-through on 2026-11-30; setup also copies it at start).
        // SECURITY: fixed arguments to our own project's compose (CWE-88); winjobs::key_ok then checks the format.
        if winjobs::own_gateway(&env) && !winjobs::key_ok(&d) {
            let _ = compose_cmd(&d)
                .args(["cp", "gateway:/pub/gateway_public_key_hex", "gateway/gateway_public_key_hex"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let settings = winjobs::runner_env(&d, &env, &work)?;
        let mut slot = WINJOBS.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, child)) = slot.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return Err("the Windows jobs runner is already running".into());
            }
        }
        let mut cmd = Command::new(winjobs::runner(&d));
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().to_ascii_uppercase().starts_with("P2P_SANDBOX_") {
                cmd.env_remove(&k);
            }
        }
        cmd.envs(settings)
            .current_dir(d.join(winjobs::BIN_DIR))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
            cmd.creation_flags(0x0800_0000 | 0x0000_4000);
        }
        let child = cmd
            .spawn()
            .map_err(|_| "the Windows jobs runner could not start".to_string())?;
        *slot = Some((d, child));
        Ok(())
    })
    .await
    .map_err(|_| "starting the Windows jobs runner stopped unexpectedly".to_string())?
}

/// Stops the Windows jobs runner; the node then reports no Windows capacity until it is started again.
#[tauri::command]
async fn winjobs_stop() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(stop_winjobs)
        .await
        .map_err(|_| "stopping the Windows jobs runner stopped unexpectedly".to_string())
}

/// The built-in engine's programs this app started (ADR-057 NB4): the setup folder, the runner and the node.
/// SECURITY: owned by the app and stopped on exit and before a new join, so nothing keeps serving jobs after the
/// window closes (CWE-404); the runner is reachable only through an owner-only socket or 127.0.0.1 (builtin.rs).
static BUILTIN: std::sync::Mutex<Option<(PathBuf, std::process::Child, std::process::Child)>> =
    std::sync::Mutex::new(None);

/// Stops the built-in node and runner, if this app started them (the node first, so it stops taking jobs).
/// The built-in web runner host (`p2pweb --native-host`, ADR-057 NB7), when web tools are on.
static BUILTIN_WEB: std::sync::Mutex<Option<std::process::Child>> = std::sync::Mutex::new(None);

fn stop_builtin() {
    if let Some(mut w) = BUILTIN_WEB.lock().unwrap_or_else(|p| p.into_inner()).take() {
        let _ = w.kill();
        let _ = w.wait();
    }
    let mut slot = BUILTIN.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, mut runner, mut node)) = slot.take() {
        let _ = node.kill();
        let _ = node.wait();
        let _ = runner.kill();
        let _ = runner.wait();
    }
}

/// What the Setup page shows under "Built-in sandbox": the backend on this system, the programs, whether a gateway
/// was joined, and whether this app runs the engine now.
#[derive(Serialize)]
struct BuiltinStatus {
    running: bool,
    /// What copying the installer's programs into native-bin did (None: engine running, nothing tried).
    bundled: Option<builtin::InstallReport>,
    /// Why that copy failed, if it did (plain text, no paths).
    bundled_error: Option<String>,
    #[serde(flatten)]
    info: builtin::Info,
}

/// The built-in engine's state for this setup. Read-only.
#[tauri::command]
async fn builtin_status(app: tauri::AppHandle, dir: String) -> Result<BuiltinStatus, String> {
    let d = setup_dir(&dir)?;
    let res = bundled_native_bin(&app);
    tauri::async_runtime::spawn_blocking(move || {
        let running = {
            let mut slot = BUILTIN.lock().unwrap_or_else(|p| p.into_inner());
            // An engine whose runner or node ended by itself (a start-up check refused) is cleared and stopped.
            let ended = slot.as_mut().is_some_and(|(_, r, n)| {
                !matches!(r.try_wait(), Ok(None)) || !matches!(n.try_wait(), Ok(None))
            });
            if ended {
                if let Some((_, mut r, mut n)) = slot.take() {
                    let _ = n.kill();
                    let _ = n.wait();
                    let _ = r.kill();
                    let _ = r.wait();
                }
            }
            slot.as_ref().is_some_and(|(p, _, _)| *p == d)
        };
        // The installer's programs go into native-bin while the engine is stopped (a running program cannot be
        // replaced on Windows). SECURITY: install_bundled checks every file against the shipped SHA-256 list.
        let (bundled, bundled_error) = match (running, res) {
            (false, Some(res)) => match install_programs(&res, &d) {
                Ok(r) => (Some(r), None),
                Err(e) => (None, Some(e)),
            },
            _ => (None, None),
        };
        Ok(BuiltinStatus {
            running,
            bundled,
            bundled_error,
            info: builtin::info(&d),
        })
    })
    .await
    .map_err(|_| "the built-in sandbox check stopped unexpectedly".to_string())?
}

/// `<resources>/native-bin`, where an installer that ships the built-in engine's programs puts them with their
/// SHA256SUMS (scripts/native_bin.py, release_app.py --native-bin). None when the resource folder is unknown.
///
/// Security: the folder comes from Tauri's resolver for the app's own install location, never from the webview.
fn bundled_native_bin(app: &tauri::AppHandle) -> Option<PathBuf> {
    use tauri::Manager;
    app.path()
        .resource_dir()
        .ok()
        .map(|r| r.join(builtin::BIN_DIR))
}

/// Copies the installer's programs into native-bin (builtin::install_bundled, every file checked) unless one of them runs
/// now: a running program cannot be replaced on Windows, and the next look or start tries again.
fn install_programs(res: &Path, d: &Path) -> Result<builtin::InstallReport, String> {
    if hosting_cmds::busy() || BUILTIN.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
        return Ok(builtin::InstallReport::default());
    }
    builtin::install_bundled(res, d)
}

/// The person's node settings for the built-in engine, as the Setup page sends them.
#[derive(Deserialize)]
struct BuiltinJoinDto {
    /// Absolute path of the join file the person picked.
    path: String,
    name: String,
    models: Vec<String>,
    role: String,
    ollama_url: String,
    runner_port: Option<u16>,
    /// Web tools: brokered (default), off or unsandboxed (builtin::WEB_CHOICES). Missing = brokered on Linux, off
    /// elsewhere.
    web: Option<String>,
}

/// Joins a gateway with the built-in engine: reads and checks the join file (join.rs, same rules as Node setup),
/// writes its token into `<setup>/builtin/` owner-only, and writes node.json and the gateway key (builtin::prepare).
///
/// Security: the join file is read here, never taken as values from the webview, so the token path the node uses
/// is always the app's own file (CWE-73, CWE-522); size checked before reading (CWE-400); a running engine is stopped
/// first so it never runs with half-written files.
#[tauri::command]
async fn builtin_join(dir: String, request: BuiltinJoinDto) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let p = PathBuf::from(&request.path);
        if !p.is_absolute() || !p.is_file() {
            return Err("choose a join file".to_string());
        }
        let len = std::fs::metadata(&p)
            .map_err(|_| "the join file cannot be read".to_string())?
            .len();
        if len > p2p_desktop_core::join::MAX_BYTES as u64 {
            return Err("the file is too large to be a join file".into());
        }
        let text =
            std::fs::read_to_string(&p).map_err(|_| "the join file cannot be read".to_string())?;
        let join = JoinFile::parse(&text, now_unix()?).map_err(|e| e.to_string())?;
        stop_builtin();
        let bdir = builtin::dir(&d);
        std::fs::create_dir_all(&bdir)
            .map_err(|_| "cannot create the built-in engine's folder".to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SECURITY: owner-only folder for the token (CWE-522).
            let _ = std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o700));
        }
        let choices = join.write_and_choices(&bdir).map_err(|e| e.to_string())?;
        let settings = builtin::NodeSettings {
            name: request.name,
            models: request.models,
            role: request.role,
            ollama_url: request.ollama_url,
            runner_port: request.runner_port.unwrap_or(builtin::DEFAULT_PORT),
            web: request.web.unwrap_or_else(|| {
                if cfg!(target_os = "linux") {
                    "brokered"
                } else {
                    "off"
                }
                .to_string()
            }),
        };
        builtin::prepare(&d, &choices, &settings).map(|_| ())
    })
    .await
    .map_err(|_| "joining with the built-in sandbox stopped unexpectedly".to_string())?
}

/// Starts a program of the built-in engine with a fixed argument list and settings, hidden, below-normal priority.
/// SECURITY: inherited `P2P_SANDBOX_*` and `P2P_NODE_*` variables are removed first (CWE-526, NIST CM-6).
fn spawn_builtin(
    prog: &Path,
    args: &[String],
    env: &[(String, String)],
    cwd: &Path,
) -> Result<std::process::Child, ()> {
    let mut cmd = Command::new(prog);
    for (k, _) in std::env::vars_os() {
        let up = k.to_string_lossy().to_ascii_uppercase();
        if up.starts_with("P2P_SANDBOX_") || up.starts_with("P2P_NODE_") {
            cmd.env_remove(&k);
        }
    }
    cmd.args(args)
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
        cmd.creation_flags(0x0800_0000 | 0x0000_4000);
    }
    cmd.spawn().map_err(|_| ())
}

/// Starts the built-in engine: the runner first (it proves its sandbox at start-up and refuses to run otherwise),
/// then the node once the runner is up. Both run until Stop, the app closing, or one of them ending.
///
/// Security: programs only from `<setup>/native-bin/` with fixed names (CWE-426); settings from builtin::runner_env
/// (fixed list); on Windows the runner's work folder is the person's own `%LOCALAPPDATA%\P2P-AI\native-work`, on
/// Linux the owner-only `builtin/runner-work`. A runner that does not come up in 60 s is stopped and the node is not
/// started (fail closed).
#[tauri::command]
async fn builtin_start(app: tauri::AppHandle, dir: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    let res = bundled_native_bin(&app);
    tauri::async_runtime::spawn_blocking(move || {
        if builtin::backend().is_none() {
            return Err("the built-in sandbox is not available on this system yet; use Docker".to_string());
        }
        // Programs from the installer first (checked against their SHA-256 list; a mismatch stops the start), and
        // only while no engine runs, so a program in use is never replaced.
        if BUILTIN.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
            return Err("the built-in sandbox is already running".into());
        }
        if let Some(res) = res {
            install_programs(&res, &d)?;
        }
        let info = builtin::info(&d);
        if !info.programs_found {
            return Err("p2pnode, p2psandbox and p2p-nativebox must be in native-bin (docs/features/native-sandbox.md, section 4)".into());
        }
        if !info.prepared {
            return Err("join a gateway first".into());
        }
        let work = if cfg!(windows) {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or_else(|| "LOCALAPPDATA is not set".to_string())?
                .join("P2P-AI")
                .join("native-work")
        } else {
            builtin::dir(&d).join("runner-work")
        };
        std::fs::create_dir_all(&work).map_err(|_| "cannot create the runner's work folder".to_string())?;
        let env = builtin::runner_env(&d, &work)?;
        // Web tools (NB7): checked before anything starts, so a missing p2pweb stops the start cleanly.
        let web = builtin::web_env(&d)?;
        // Node arguments are read before anything starts, so a bad config cannot leave a runner behind.
        let node_args = builtin::node_args(&d)?;
        if web.is_some() && !builtin::program(&d, builtin::WEB_PROGRAM).is_file() {
            return Err("web tools are on: put p2pweb in native-bin, or join again with web tools off".into());
        }
        let mut slot = BUILTIN.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return Err("the built-in sandbox is already running".into());
        }
        let bin = d.join(builtin::BIN_DIR);
        let mut runner = spawn_builtin(&builtin::program(&d, "p2psandbox"), &[], &env, &bin)
            .map_err(|_| "the sandbox runner could not start".to_string())?;
        // Wait until the runner listens (its socket exists, or its port answers), or it ends (a refused check).
        let ready = || -> bool {
            if cfg!(windows) {
                env.iter()
                    .find(|(k, _)| k == "P2P_SANDBOX_LISTEN")
                    .and_then(|(_, v)| v.parse::<std::net::SocketAddr>().ok())
                    .is_some_and(|a| std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_millis(300)).is_ok())
            } else {
                env.iter()
                    .find(|(k, _)| k == "P2P_SANDBOX_SOCKET")
                    .is_some_and(|(_, v)| Path::new(v).exists())
            }
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if ready() {
                break;
            }
            if !matches!(runner.try_wait(), Ok(None)) || std::time::Instant::now() > deadline {
                let _ = runner.kill();
                let _ = runner.wait();
                return Err("the sandbox runner refused to start (its sandbox check failed); see builtin/runner.log or run p2psandbox --check".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        if let Some(wenv) = &web {
            // The web runner host runs the egress proxy in-process and its runner inside p2p-nativebox (brokered),
            // or unsandboxed only when the person chose that. A failure to start leaves the node without web tools.
            match spawn_builtin(&builtin::program(&d, builtin::WEB_PROGRAM), &["--native-host".to_string()], wenv, &builtin::dir(&d)) {
                Ok(w) => *BUILTIN_WEB.lock().unwrap_or_else(|p| p.into_inner()) = Some(w),
                Err(()) => {
                    let _ = runner.kill();
                    let _ = runner.wait();
                    return Err("the web runner could not start".into());
                }
            }
        }
        let node = match spawn_builtin(&builtin::program(&d, "p2pnode"), &node_args, &[], &builtin::dir(&d)) {
            Ok(n) => n,
            Err(()) => {
                // SECURITY: fail closed and leave no helper behind (the web runner holds a proxy, CWE-772).
                if let Some(mut w) = BUILTIN_WEB.lock().unwrap_or_else(|p| p.into_inner()).take() {
                    let _ = w.kill();
                    let _ = w.wait();
                }
                let _ = runner.kill();
                let _ = runner.wait();
                return Err("the node could not start".into());
            }
        };
        *slot = Some((d, runner, node));
        Ok(())
    })
    .await
    .map_err(|_| "starting the built-in sandbox stopped unexpectedly".to_string())?
}

/// Downloads the pinned toolchain packs (Node.js, and Python on Windows) into `<setup>/builtin/packs` by running
/// `p2psandbox --install-packs` (ADR-057 NB5, docs/features/toolchain-packs.md). Returns the runner's one-line
/// summary per pack. The engine must be stopped (its PATH is set at start).
///
/// Security: the program is the setup's own p2psandbox (fixed name, CWE-426) with fixed arguments (CWE-88); the
/// download goes to allow-listed HTTPS hosts and is checked against SHA-256 digests compiled into p2psandbox before
/// anything is unpacked (NIST SI-7, CWE-494). Inherited `P2P_*` settings are removed; proxy settings are kept so the
/// download works behind a proxy. Output is capped and errors are plain text (CWE-209); a 30-minute limit stops a
/// stuck download (CWE-400).
#[tauri::command]
async fn builtin_install_packs(dir: String) -> Result<Vec<String>, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        if BUILTIN.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
            return Err("stop the built-in sandbox before installing toolchains".to_string());
        }
        let prog = builtin::program(&d, "p2psandbox");
        if !prog.is_file() {
            return Err("p2psandbox must be in native-bin first".into());
        }
        let (args, env) = builtin::install_packs_command(&d)?;
        let mut cmd = Command::new(&prog);
        for (k, _) in std::env::vars_os() {
            let up = k.to_string_lossy().to_ascii_uppercase();
            if up.starts_with("P2P_SANDBOX_") || up.starts_with("P2P_NODE_") {
                cmd.env_remove(&k);
            }
        }
        cmd.args(&args)
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .current_dir(builtin::dir(&d))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
            cmd.creation_flags(0x0800_0000 | 0x0000_4000);
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| "p2psandbox could not start".to_string())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30 * 60);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(500))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("installing the toolchains took too long and was stopped".into());
                }
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|_| "p2psandbox stopped unexpectedly".to_string())?;
        // SECURITY: show at most a few short lines, as text (the webview renders React text, CWE-79).
        let lines = |b: &[u8]| -> Vec<String> {
            String::from_utf8_lossy(&b[..b.len().min(4096)])
                .lines()
                .take(8)
                .map(|l| l.chars().take(200).collect())
                .collect()
        };
        if out.status.success() {
            Ok(lines(&out.stdout))
        } else {
            Err(lines(&out.stderr).join(" ").replace("p2psandbox: ", ""))
        }
    })
    .await
    .map_err(|_| "installing the toolchains stopped unexpectedly".to_string())?
}

/// Stops the built-in node and runner.
#[tauri::command]
async fn builtin_stop() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(stop_builtin)
        .await
        .map_err(|_| "stopping the built-in sandbox stopped unexpectedly".to_string())
}

/// The one log stream that may run at a time: its id and the `docker compose logs --follow` process.
/// SECURITY: one at a time, replaced or stopped by the view, and stopped after [`FOLLOW_MAX`] in any case, so a page
/// left open cannot pile up Docker processes (CWE-400, CWE-404).
static FOLLOW: std::sync::Mutex<Option<(u64, std::process::Child)>> = std::sync::Mutex::new(None);
static FOLLOW_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Longest a log stream runs before it stops by itself.
const FOLLOW_MAX: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Stops the log stream `id` (or any stream when `id` is None). Killing the Docker CLI ends `logs --follow`;
/// the containers are not touched.
fn stop_stream(id: Option<u64>) {
    let mut slot = FOLLOW.lock().unwrap_or_else(|p| p.into_inner());
    if slot
        .as_ref()
        .is_some_and(|(cur, _)| id.is_none_or(|i| i == *cur))
    {
        if let Some((_, mut child)) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Streams one service's log as it grows (Containers and logs page, Follow): the newest 200 lines first, then every
/// new line, each masked, to `on_line`. Returns at once with the stream's id; the stream runs until `stop_logs`, a new
/// `follow_logs`, the container's end, or 30 minutes.
///
/// Security: the same checks as `container_logs`: an allow-listed service name that cannot become an option (CWE-88),
/// only our Compose project (NIST AC-6), every line masked and bounded in Rust (CWE-532, CWE-400); one stream at a
/// time with a time limit (CWE-400); no console window on Windows.
#[tauri::command]
async fn follow_logs(
    dir: String,
    service: String,
    on_line: Channel<String>,
) -> Result<u64, String> {
    let d = setup_dir(&dir)?;
    if !observe::service_ok(&service) {
        return Err("that is not one of this setup's containers".into());
    }
    stop_stream(None);
    let mut cmd = compose_cmd(&d);
    cmd.args([
        "logs",
        "--no-color",
        "--timestamps",
        "--follow",
        "--tail",
        "200",
        service.as_str(),
    ]);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Docker was not found; install Docker Desktop and start it".to_string())?;
    let (out, err) = match (child.stdout.take(), child.stderr.take()) {
        (Some(o), Some(e)) => (o, e),
        _ => {
            let _ = child.kill();
            return Err("the log stream could not be started".into());
        }
    };
    let id = FOLLOW_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    *FOLLOW.lock().unwrap_or_else(|p| p.into_inner()) = Some((id, child));
    let err_line = on_line.clone();
    std::thread::spawn(move || {
        pump(err, |l| {
            let _ = err_line.send(l);
        });
    });
    std::thread::spawn(move || {
        pump(out, |l| {
            let _ = on_line.send(l);
        });
        // The container stopped or the stream was stopped: free the slot if it is still ours.
        stop_stream(Some(id));
    });
    std::thread::spawn(move || {
        std::thread::sleep(FOLLOW_MAX);
        stop_stream(Some(id));
    });
    Ok(id)
}

/// Stops the running log stream, if any. Changes nothing else.
#[tauri::command]
fn stop_logs() {
    stop_stream(None);
}

/// Runs one read-only admin call on a blocking thread.
async fn admin_read<T: Send + 'static>(
    dir: String,
    f: fn(&Admin) -> Result<T, p2p_desktop_core::AdminError>,
) -> Result<T, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| f(&a))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway read stopped unexpectedly".to_string())?
}

/// The gateway at a glance: version, nodes, last 24 hours of tokens (Overview page). Read-only, admin key in Rust.
#[tauri::command]
async fn gateway_overview(dir: String) -> Result<observe::Overview, String> {
    admin_read(dir, observe::overview).await
}

/// The Usage page (B4): this month's tokens over every key, a year of daily totals, the week's top models and the
/// tokens-saved ledger. Read-only, admin key in Rust, tokens only (no prices).
#[tauri::command]
async fn gateway_usage(dir: String) -> Result<p2p_desktop_core::usage::Usage, String> {
    admin_read(dir, p2p_desktop_core::usage::usage).await
}

/// The Payment receipts page (P2P-NEXT-PAY-04): the signed receipts this setup's gateway holds, each checked again in
/// Rust. Read-only, admin key in Rust; nothing is paid.
#[tauri::command]
async fn gateway_payments(dir: String) -> Result<p2p_desktop_core::payments::Payments, String> {
    admin_read(dir, p2p_desktop_core::payments::payments).await
}

/// The Coding agents page (B4, core agents.rs): the agents found on PATH, what the app wrote for each, whether a key
/// is saved (never the key), and this setup's own gateway address when the open folder is a gateway setup.
#[derive(Serialize)]
struct AgentsPage {
    view: p2p_desktop_core::agents::AgentsView,
    local_url: Option<String>,
}

/// The paths of the Coding agents page: the data folder in use, CODEX_HOME or ~/.codex, PATH.
fn agent_paths(app: &tauri::AppHandle) -> Result<p2p_desktop_core::agents::Paths, String> {
    let (root, _) = current_root(app)?;
    p2p_desktop_core::agents::Paths::for_this_computer(&root).map_err(|e| e.to_string())
}

/// This setup's own gateway (address, CA), when `dir` is a gateway setup folder.
fn agent_local(dir: &str) -> Option<(String, PathBuf)> {
    if dir.trim().is_empty() {
        return None;
    }
    setup_dir(dir)
        .ok()
        .and_then(|d| p2p_desktop_core::agents::local_gateway(&d))
}

/// Reads the Coding agents page. Nothing is run: programs are only looked for on PATH.
#[tauri::command]
async fn agents_view(app: tauri::AppHandle, dir: String) -> Result<AgentsPage, String> {
    let p = agent_paths(&app)?;
    tauri::async_runtime::spawn_blocking(move || AgentsPage {
        view: p2p_desktop_core::agents::view(&p),
        local_url: agent_local(&dir).map(|(u, _)| u),
    })
    .await
    .map_err(|_| "reading the agents stopped unexpectedly".to_string())
}

/// Writes one agent's files (its own settings or profile file and a launcher). The core allow-lists every value; the
/// CA of this setup's gateway is trusted only when the address is that gateway's (CWE-295).
#[tauri::command]
async fn agents_apply(
    app: tauri::AppHandle,
    dir: String,
    agent: String,
    url: String,
    model: String,
    effort: String,
    context: u32,
) -> Result<p2p_desktop_core::agents::AgentRow, String> {
    let p = agent_paths(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let url = url.trim().trim_end_matches('/').to_string();
        let ca = agent_local(&dir).and_then(|(u, ca)| (u == url).then_some(ca));
        let c = p2p_desktop_core::agents::Choice {
            agent,
            gateway_url: url,
            model: model.trim().to_string(),
            effort,
            context_tokens: context,
            ca_file: ca,
        };
        p2p_desktop_core::agents::apply(&p, &c).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "writing the agent's files stopped unexpectedly".to_string())?
}

/// Deletes the app's files for one agent (a Codex profile the app did not write is left alone).
#[tauri::command]
async fn agents_remove(app: tauri::AppHandle, agent: String) -> Result<(), String> {
    let p = agent_paths(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        p2p_desktop_core::agents::remove(&p, &agent).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "removing the agent's files stopped unexpectedly".to_string())?
}

/// Saves the key the agents use. SECURITY: the key goes to the owner-only key file only; it is never returned,
/// logged or put in an error (CWE-522, CWE-532).
#[tauri::command]
async fn agents_save_key(app: tauri::AppHandle, key: String) -> Result<(), String> {
    let p = agent_paths(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        p2p_desktop_core::agents::save_key(&p, &key).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "saving the key stopped unexpectedly".to_string())?
}

/// Deletes the saved key.
#[tauri::command]
async fn agents_forget_key(app: tauri::AppHandle) -> Result<(), String> {
    let p = agent_paths(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        p2p_desktop_core::agents::forget_key(&p).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "deleting the key stopped unexpectedly".to_string())?
}

/// Makes a key named "coding agents" on this setup's own gateway and saves it, without it reaching the webview.
#[tauri::command]
async fn agents_make_key(app: tauri::AppHandle, dir: String) -> Result<(), String> {
    let p = agent_paths(&app)?;
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        p2p_desktop_core::agents::make_key(&a, &p).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "making the key stopped unexpectedly".to_string())?
}

/// The gateway's newest jobs (Live jobs page). Read-only.
#[tauri::command]
async fn gateway_jobs(dir: String) -> Result<observe::Jobs, String> {
    admin_read(dir, observe::jobs).await
}

/// The gateway's admin audit log (Audit log page). Read-only.
#[tauri::command]
async fn gateway_audit(dir: String) -> Result<observe::Audit, String> {
    admin_read(dir, observe::audit).await
}

/// The gateway's toolkit call counters and newest calls (Toolkit calls page). Read-only; no call arguments.
#[tauri::command]
async fn gateway_tools(dir: String) -> Result<observe::ToolStats, String> {
    admin_read(dir, observe::tool_stats).await
}

/// The gateway's model catalog and pulls in progress (Model catalog page). Read-only.
#[tauri::command]
async fn gateway_models(dir: String) -> Result<observe::ModelCatalog, String> {
    admin_read(dir, observe::model_catalog).await
}

/// Re-evaluates the nodes' clusters and prunes long-dead nodes (Gateway overview's Rebalance button, ported from the
/// website). The view asks first; the gateway audits it (NIST AC-3, AU-2).
#[tauri::command]
async fn gateway_rebalance(dir: String) -> Result<Vec<control::Moved>, String> {
    admin_read(dir, control::rebalance).await
}

/// Drains, quarantines or readies one node (Gateway overview's node table, ported from the website).
///
/// Security: the name and state are allow-listed in Rust before sending (CWE-20); the view asks first (NIST AC-3).
#[tauri::command]
async fn set_node_state(dir: String, node: String, state: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| control::set_node_state(&a, &node, &state))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway call stopped unexpectedly".to_string())?
}

/// Loads a model on chosen attached nodes, and optionally the gateway's own Ollama (Nodes page, "Load a model",
/// admin port step 2). Waits until every target answered, up to about an hour.
///
/// Security: the model name, digest and peer ids are allow-listed in Rust before sending (CWE-20); each node checks
/// the signed digest and its own operator's allow-list before it pulls (ADR-005, CWE-494); the view asks first
/// (NIST AC-3).
#[tauri::command]
async fn pull_model(
    dir: String,
    model: String,
    digest: String,
    peer_ids: Vec<String>,
    local: bool,
) -> Result<control::Pulled, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| control::pull_model(&a, &model, &digest, &peer_ids, local))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway call stopped unexpectedly".to_string())?
}

/// Every key's agent runs, summaries only (Agent runs page). Read-only; needs the Go gateway from 2026-11-17.
#[tauri::command]
async fn gateway_agent_runs(dir: String) -> Result<insight::AgentRuns, String> {
    admin_read(dir, insight::agent_runs).await
}

/// Every Autopilot and auto-improve mission with its checks and tasks (Missions page). Read-only.
#[tauri::command]
async fn gateway_missions(dir: String) -> Result<insight::Missions, String> {
    admin_read(dir, insight::missions).await
}

/// The experimental features, their switches and idle-evaluation scores (Experimental page). Read-only.
#[tauri::command]
async fn gateway_experimental(dir: String) -> Result<insight::Experimental, String> {
    admin_read(dir, insight::experimental).await
}

/// How this gateway links to others: member link, hub members, discovery (Network page). Read-only.
#[tauri::command]
async fn gateway_federation(dir: String) -> Result<insight::Federation, String> {
    admin_read(dir, insight::federation).await
}

/// The hub's join tokens (never the tokens themselves) and clusters (Federation page, admin port step 3). Read-only.
#[tauri::command]
async fn federation_lists(dir: String) -> Result<federation::HubLists, String> {
    admin_read(dir, federation::hub_lists).await
}

/// One federation change from the Federation page (admin port step 3). `action` is one of a fixed list; `id` and
/// `value` are its arguments:
///
/// | action | id | value |
/// |---|---|---|
/// | `approve` | member id | `trusted` or `public` |
/// | `revoke` | member id | - |
/// | `move` | member id | cluster name, or empty for none |
/// | `create_cluster` | cluster name | label |
/// | `delete_cluster` | cluster name | - |
/// | `revoke_token` | token id | - |
/// | `leave` | - | - |
///
/// Security: unknown actions are refused here (CWE-20); every argument is allow-listed in the core with the
/// gateway's own patterns; the view asks first (NIST AC-3); the admin key stays in Rust (CWE-522).
#[tauri::command]
async fn federation_change(
    dir: String,
    action: String,
    id: String,
    value: String,
) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        match action.as_str() {
            "approve" => federation::approve_member(&a, &id, &value),
            "revoke" => federation::revoke_member(&a, &id),
            "move" => federation::move_member(&a, &id, &value),
            "create_cluster" => federation::create_cluster(&a, &id, value.trim()),
            "delete_cluster" => federation::delete_cluster(&a, &id),
            "revoke_token" => federation::revoke_token(&a, &id),
            "leave" => federation::leave(&a),
            _ => return Err("that federation change is not known".to_string()),
        }
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway call stopped unexpectedly".to_string())?
}

/// Makes a join token for a member gateway and writes it to a new owner-only file at `path` (Federation page).
///
/// Security: the token never reaches the webview; only its id and label come back (CWE-522); the path must be
/// absolute and new (CWE-59); a token whose file cannot be written is revoked again.
#[tauri::command]
async fn create_federation_token(
    dir: String,
    label: String,
    path: String,
) -> Result<federation::FedToken, String> {
    let d = setup_dir(&dir)?;
    if !p2p_desktop_core::options::path_ok(path.trim()) {
        return Err("type the full path for the new token file".into());
    }
    let out = PathBuf::from(path.trim());
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        federation::create_token(&a, label.trim(), &out).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "making the token stopped unexpectedly".to_string())?
}

/// Pauses, resumes or stops one mission (Missions page, admin port step 4). `action` is `pause`, `resume` or `stop`.
///
/// Security: the core allows only those three actions and the gateway's mission id pattern (CWE-20, CWE-22); the
/// view asks first (NIST AC-3); the admin key stays in Rust (CWE-522).
#[tauri::command]
async fn mission_action(dir: String, id: String, action: String) -> Result<(), String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        experimental_control::mission_action(&a, &id, &action).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway call stopped unexpectedly".to_string())?
}

/// An Autopilot mission's completion dossier (Missions page). Read-only; check output is cut and cleaned in the core.
#[tauri::command]
async fn mission_dossier(dir: String, id: String) -> Result<experimental_control::Dossier, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        experimental_control::dossier(&a, &id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway call stopped unexpectedly".to_string())?
}

/// One gateway-wide switch from the Experimental page (admin port step 4). `what` is `missions` (every Autopilot and
/// Auto Improve mission; off stops the running ones) or `self_training` (idle evaluations, "auto-train"; `on` false
/// pauses them). Returns how many missions the switch stopped (always 0 for self-training).
///
/// Security: two fixed switches only (CWE-20), both admin-only routes on the gateway (NIST AC-6; auto-train is
/// controlled only from the gateway's admin side, as Pheonix set); the view asks first (NIST AC-3).
#[tauri::command]
async fn experimental_switch(dir: String, what: String, on: bool) -> Result<f64, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        let a = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        match what.as_str() {
            "missions" => experimental_control::set_missions_on(&a, on).map(|s| s.stopped),
            "self_training" => experimental_control::set_self_training_paused(&a, !on).map(|_| 0.0),
            _ => return Err("that switch is not known".to_string()),
        }
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway call stopped unexpectedly".to_string())?
}

/// Every gateway setting with its type, range and help, plus presets (Settings page). Read-only; no current values.
#[tauri::command]
async fn gateway_settings(dir: String) -> Result<insight::Settings, String> {
    admin_read(dir, insight::settings).await
}

/// Which node the scheduler would pick for `model` and why (Why this node? page). A dry run: reserves nothing.
/// SECURITY: `model` and `trust` are allow-listed in the core before anything is sent (CWE-20).
#[tauri::command]
async fn gateway_explain(
    dir: String,
    model: String,
    trust: String,
) -> Result<insight::Explain, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| insight::explain(&a, &model, &trust))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the gateway read stopped unexpectedly".to_string())?
}

/// Runs the gateway's own config rules on proposed settings (Settings page). Saves nothing.
/// SECURITY: names allow-listed, values bounded, secret names refused in the core (CWE-20, CWE-522).
#[tauri::command]
async fn check_settings(
    dir: String,
    pairs: Vec<(String, String)>,
) -> Result<insight::Check, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| insight::check_settings(&a, &pairs))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the settings check stopped unexpectedly".to_string())?
}

/// This setup's saved gateway settings (`gateway-settings.env`) and the names `compose.yml` sets itself
/// (Gateway settings page). Reads two files in the setup folder; asks the gateway nothing.
#[tauri::command]
async fn gateway_saved_settings(dir: String) -> Result<gwsettings::Saved, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || gwsettings::read(&d).map_err(|e| e.to_string()))
        .await
        .map_err(|_| "reading the saved settings stopped unexpectedly".to_string())?
}

/// Saves checked settings to this setup's `gateway-settings.env` (an empty value removes one). The gateway checks the
/// whole merged set first; nothing is written unless it passes. Applies on the next Start.
/// SECURITY: names allow-listed, unsafe values refused, Compose-managed and secret names refused, atomic write, all in
/// the core (CWE-20, CWE-74, CWE-522, CWE-693, CWE-367).
#[tauri::command]
async fn save_gateway_settings(
    dir: String,
    pairs: Vec<(String, String)>,
) -> Result<gwsettings::SaveResult, String> {
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .and_then(|a| gwsettings::save(&a, &d, &pairs))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "saving the settings stopped unexpectedly".to_string())?
}

/// Shared helper forwarding a Wave N4/N7 WaitDAG or governance request through [`Admin`].
///
/// Security: `dir` must pass [`setup_dir`]; the API/admin key and stack CA stay inside Rust (`CWE-522`, `NIST SC-8`);
/// `p2p_desktop_core::wait_dag` enforces the HTTPS loopback origin guard (`CWE-918`), `64 KiB` body cap (`CWE-400`),
/// strict `session_id` validation (`CWE-22`), and uniform `404` responses (`CWE-639`, `CWE-203`).
async fn wait_dag_call<F>(
    dir: String,
    err_label: &'static str,
    op: F,
) -> Result<wait_dag::GatewayHttpReply, String>
where
    F: FnOnce(&Admin) -> Result<wait_dag::GatewayHttpReply, wait_dag::WaitDagError>
        + Send
        + 'static,
{
    let d = setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        Admin::from_setup(&d)
            .map_err(wait_dag::WaitDagError::from)
            .and_then(|a| op(&a))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| err_label.to_string())?
}

/// Imports a `nexus.wait_state.v1` snapshot via `POST /v1/agent/waits/dag/import` on this setup's local gateway.
#[tauri::command]
async fn wait_dag_import(
    dir: String,
    snapshot: Value,
) -> Result<wait_dag::GatewayHttpReply, String> {
    wait_dag_call(dir, "the wait dag import stopped unexpectedly", move |a| {
        a.wait_dag_import(&snapshot)
    })
    .await
}

/// Exports a tenant-owned snapshot via `GET /v1/agent/waits/dag/export?session_id=<id>`.
#[tauri::command]
async fn wait_dag_export(
    dir: String,
    session_id: String,
) -> Result<wait_dag::GatewayHttpReply, String> {
    wait_dag::validate_session_id(&session_id).map_err(|e| e.to_string())?;
    wait_dag_call(dir, "the wait dag export stopped unexpectedly", move |a| {
        a.wait_dag_export(&session_id)
    })
    .await
}

/// Opens the operating system's native Save/Open file dialog for a `nexus.wait_state.v1` checkpoint.
///
/// Security: run on the main thread via `rfd` with no webview dialog/fs plugin (`capabilities/default.json`,
/// `NIST AC-6`). Zero raw filesystem path strings are accepted from or returned to the webview (`CCR-3`, `CWE-22`,
/// `CWE-73`, `CWE-209`).
async fn pick_checkpoint_path(
    app: tauri::AppHandle,
    save: bool,
    suggested_name: Option<String>,
) -> Result<Option<PathBuf>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    // GTK on Linux needs its dialogs on the main thread; Windows and macOS accept that too.
    app.run_on_main_thread(move || {
        let mut dialog = rfd::FileDialog::new().add_filter("WaitDAG checkpoint", &["json"]);
        let picked = if save {
            dialog = dialog.set_title("Export WaitDAG checkpoint");
            if let Some(name) = suggested_name {
                dialog = dialog.set_file_name(&name);
            }
            dialog.save_file()
        } else {
            dialog.set_title("Restore WaitDAG checkpoint").pick_file()
        };
        let _ = tx.send(picked);
    })
    .map_err(|_| "the checkpoint file picker could not open".to_string())?;
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .map_err(|_| "the checkpoint file picker stopped unexpectedly".to_string())?;
    Ok(picked.map(|p| PathBuf::from(plain_path(&p.to_string_lossy()))))
}

/// Exports a validated `nexus.wait_state.v1` session snapshot through the existing `wait_dag_export` path and writes
/// it atomically to a file chosen via the native OS Save dialog (`CCR-3`, `CWE-22`, `CWE-59`, `CWE-73`).
#[tauri::command]
async fn wait_dag_export_checkpoint_file(
    app: tauri::AppHandle,
    dir: String,
    session_id: String,
) -> Result<wait_dag::WaitDagCheckpointFileReply, String> {
    wait_dag::validate_session_id(&session_id).map_err(|e| e.to_string())?;
    let session_for_call = session_id.clone();
    let reply = wait_dag_call(dir, "the wait dag export stopped unexpectedly", move |a| {
        a.wait_dag_export(&session_for_call)
    })
    .await?;
    if reply.status != 200 {
        return Ok(wait_dag::WaitDagCheckpointFileReply {
            cancelled: false,
            reply: Some(reply),
        });
    }
    let checkpoint = wait_dag::parse_wait_state_value(&reply.body).map_err(|e| e.to_string())?;
    wait_dag::validate_checkpoint_for_session(&checkpoint, &session_id)
        .map_err(|e| e.to_string())?;
    let suggested_name = format!("{session_id}.wait-state.json");
    let Some(path) = pick_checkpoint_path(app, true, Some(suggested_name)).await? else {
        return Ok(wait_dag::WaitDagCheckpointFileReply {
            cancelled: true,
            reply: None,
        });
    };
    tauri::async_runtime::spawn_blocking(move || {
        wait_dag::write_checkpoint_atomic(&path, &checkpoint).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "writing the checkpoint file stopped unexpectedly".to_string())??;
    Ok(wait_dag::WaitDagCheckpointFileReply {
        cancelled: false,
        reply: Some(reply),
    })
}

/// Restores a `nexus.wait_state.v1` checkpoint chosen via the native OS Open dialog, validating symlink refusal,
/// `<= 64 KiB` size cap, and schema bounds before forwarding through the existing `wait_dag_import` path
/// (`CCR-3`, `CWE-22`, `CWE-59`, `CWE-73`, `CWE-400`).
#[tauri::command]
async fn wait_dag_restore_checkpoint_file(
    app: tauri::AppHandle,
    dir: String,
) -> Result<wait_dag::WaitDagCheckpointFileReply, String> {
    let _ = setup_dir(&dir)?;
    let Some(path) = pick_checkpoint_path(app, false, None).await? else {
        return Ok(wait_dag::WaitDagCheckpointFileReply {
            cancelled: true,
            reply: None,
        });
    };
    let checkpoint = tauri::async_runtime::spawn_blocking(move || {
        wait_dag::read_checkpoint_file(&path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "reading the checkpoint file stopped unexpectedly".to_string())??;
    let snapshot = serde_json::to_value(&checkpoint)
        .map_err(|_| "checkpoint serialization failed".to_string())?;
    let reply = wait_dag_call(dir, "the wait dag import stopped unexpectedly", move |a| {
        a.wait_dag_import(&snapshot)
    })
    .await?;
    Ok(wait_dag::WaitDagCheckpointFileReply {
        cancelled: false,
        reply: Some(reply),
    })
}

/// Evaluates OpenLife autonomous guardrails via `POST /v1/governance/openlife-eval`.
#[tauri::command]
async fn openlife_eval(dir: String, request: Value) -> Result<wait_dag::GatewayHttpReply, String> {
    wait_dag_call(
        dir,
        "the openlife evaluation stopped unexpectedly",
        move |a| a.openlife_eval(&request),
    )
    .await
}

/// Records one canary probe via `POST /v1/governance/canary-probe`.
#[tauri::command]
async fn canary_probe(dir: String, request: Value) -> Result<wait_dag::GatewayHttpReply, String> {
    wait_dag_call(dir, "the canary probe stopped unexpectedly", move |a| {
        a.canary_probe(&request)
    })
    .await
}

/// Evaluates residency pinning and HHI concentration via `POST /v1/governance/residency-hhi`.
#[tauri::command]
async fn residency_hhi(dir: String, request: Value) -> Result<wait_dag::GatewayHttpReply, String> {
    wait_dag_call(dir, "the residency check stopped unexpectedly", move |a| {
        a.residency_hhi(&request)
    })
    .await
}

/// BigInt-safe string representation of one deterministic payout split entry.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct DualLedgerSplitPreviewItem {
    recipient_id: String,
    weight: u64,
    amount_micro_usd: String,
}

/// Local free-by-default dual-ledger status reply (`NXH-W8-02`).
///
/// `status` and `body` match `GatewayHttpReply` + `parseDualLedgerResponse` in `waitDagGateway.ts`
/// strictly (exact 13-chain / 12-exchange parity, zero unknown keys in `body`), while sibling fields
/// report `0`-wallet free-by-default status and deterministic BigInt-safe string split previews.
/// Opens zero network sockets and never requires wallets or signing keys.
#[derive(Debug, Clone, Serialize, PartialEq)]
struct DualLedgerReply {
    status: u16,
    body: Value,
    free_by_default: bool,
    default_wallets: u8,
    auto_pay_default: bool,
    network_sockets_opened: bool,
    split_preview_total_micro_usd: String,
    split_preview: Vec<DualLedgerSplitPreviewItem>,
}

const DUAL_LEDGER_PREVIEW_TOTAL_MICRO_USD: u64 = 1_000_000;

fn build_dual_ledger_reply() -> DualLedgerReply {
    use p2p_desktop_core::crypto_ledger::{
        distribute_payment, supported_chains, supported_exchanges, PayoutShare,
    };

    let chains: Vec<Value> = supported_chains()
        .iter()
        .map(|c| serde_json::to_value(c).unwrap_or(Value::Null))
        .collect();
    let exchanges: Vec<Value> = supported_exchanges()
        .iter()
        .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
        .collect();
    let shares = [
        PayoutShare {
            recipient_id: "primary-model-node".to_string(),
            weight: 63,
        },
        PayoutShare {
            recipient_id: "small-router-node".to_string(),
            weight: 21,
        },
        PayoutShare {
            recipient_id: "tool-sandbox-node".to_string(),
            weight: 16,
        },
    ];
    let split_preview = distribute_payment(DUAL_LEDGER_PREVIEW_TOTAL_MICRO_USD, &shares)
        .into_iter()
        .zip(shares.iter())
        .map(|(alloc, share)| DualLedgerSplitPreviewItem {
            recipient_id: alloc.recipient_id,
            weight: share.weight,
            amount_micro_usd: alloc.amount_micro_usd.to_string(),
        })
        .collect();

    DualLedgerReply {
        status: 200,
        body: serde_json::json!({
            "supported_chains": chains,
            "supported_exchanges": exchanges,
            "receipt_count": 0,
            "receipts": []
        }),
        free_by_default: true,
        default_wallets: 0,
        auto_pay_default: false,
        network_sockets_opened: false,
        split_preview_total_micro_usd: DUAL_LEDGER_PREVIEW_TOTAL_MICRO_USD.to_string(),
        split_preview,
    }
}

/// Returns free-by-default `0`-wallet dual-ledger status and deterministic BigInt-safe split preview
/// without requiring wallets or opening network sockets (`NXH-W8-02`).
#[tauri::command]
fn dual_ledger(dir: String) -> Result<DualLedgerReply, String> {
    let _ = setup_dir(&dir)?;
    Ok(build_dual_ledger_reply())
}

/// `p2p-desktop files-mcp --settings FILE`: the file tool for AI apps, on stdin and stdout and without a window.
/// Returns false when the program was not started that way.
fn files_mcp_mode() -> bool {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_none_or(|a| a != "files-mcp") {
        return false;
    }
    let done = match &args[1..] {
        [flag, file] if flag == "--settings" => files_mcp::serve(
            std::path::Path::new(file),
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        ),
        _ => Err("usage: p2p-desktop files-mcp --settings FILE".into()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(2);
    }
    true
}

/// Managed handle tracking window focus so background work yields (HWOPT-02, CCR-1).
struct YieldState(std::sync::Arc<p2p_desktop_core::foreground_yield::ForegroundYieldGate>);

fn main() {
    if files_mcp_mode() {
        return;
    }
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            load_options,
            setup_folder_info,
            prepare_setup,
            pick_folder,
            pick_file,
            pick_save_file,
            virt_check,
            virt_fix,
            ollama_status,
            ollama_install,
            current_setup,
            check_host,
            hardware_facts,
            preview_command,
            import_join,
            issue_join,
            nodes,
            slot_board,
            reach_op_stats,
            slot_action,
            fabric_boards,
            set_approval,
            keys,
            create_key,
            delete_key,
            update_key,
            run_setup,
            status,
            compose,
            containers,
            container_logs,
            reach_status,
            nat_check,
            master_stuns,
            follow_logs,
            stop_logs,
            gateway_overview,
            gateway_usage,
            gateway_payments,
            agents_view,
            agents_apply,
            agents_remove,
            agents_save_key,
            agents_forget_key,
            agents_make_key,
            gateway_jobs,
            gateway_audit,
            gateway_tools,
            gateway_models,
            gateway_agent_runs,
            gateway_rebalance,
            set_node_state,
            pull_model,
            gateway_saved_settings,
            save_gateway_settings,
            gateway_missions,
            gateway_experimental,
            gateway_federation,
            federation_lists,
            federation_change,
            create_federation_token,
            mission_action,
            mission_dossier,
            experimental_switch,
            local_node,
            node_activity,
            isolation_check,
            egress_log,
            node_link,
            file_history,
            file_tool,
            file_tool_save,
            setup_details,
            reveal_secret,
            gateway_settings,
            gateway_explain,
            check_settings,
            account_cmds::account_status,
            account_cmds::account_begin,
            account_cmds::account_wait,
            account_cmds::account_cancel,
            account_cmds::account_sign_out,
            account_cmds::account_sessions,
            account_cmds::account_end_session,
            account_cmds::account_change_password,
            account_cmds::account_gateway_value,
            account_cmds::account_check_gateway,
            account_cmds::account_operator_status,
            account_cmds::account_operator_begin,
            account_cmds::account_operator_wait,
            account_cmds::account_operator_sign_out,
            account_cmds::account_contributor_info,
            account_cmds::account_contributor_begin,
            account_cmds::account_contributor_wait,
            split_status,
            split_start,
            split_stop,
            winjobs_status,
            winjobs_action,
            winjobs_start,
            winjobs_stop,
            builtin_status,
            builtin_join,
            builtin_start,
            builtin_stop,
            builtin_install_packs,
            hosting_cmds::hosting_status,
            hosting_cmds::hosting_save,
            hosting_cmds::hosting_start,
            hosting_cmds::hosting_stop,
            hosting_cmds::hosting_action,
            hosting_cmds::hosting_preview,
            hosting_cmds::hosting_preview_stop,
            hosting_cmds::lending_status,
            hosting_cmds::lending_save,
            hosting_cmds::pages_action,
            bench_cmds::bench_status,
            bench_cmds::bench_save,
            bench_cmds::bench_forget_key,
            bench_cmds::bench_make_key,
            bench_cmds::bench_start,
            bench_cmds::bench_stop,
            wait_dag_import,
            wait_dag_export,
            wait_dag_export_checkpoint_file,
            wait_dag_restore_checkpoint_file,
            openlife_eval,
            canary_probe,
            residency_hhi,
            dual_ledger
        ])
        .manage(account_cmds::AccountState::default())
        .manage(YieldState(std::sync::Arc::new(
            p2p_desktop_core::foreground_yield::ForegroundYieldGate::default(),
        )))
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Focused(focused) = event {
                use tauri::Manager;
                if let Some(state) = window.try_state::<YieldState>() {
                    state.0.set_window_focused(*focused);
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("the P2P-AI window could not start")
        // SECURITY: a log stream must not outlive the app as an orphan Docker process (CWE-404). The benchmark provider
        // needs no line here: it stops by itself when the app's end closes its standard input.
        .run(|_, event| {
            if let tauri::RunEvent::Exit = event {
                stop_stream(None);
                stop_split();
                stop_winjobs();
                stop_builtin();
                hosting_cmds::stop_all();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_window_takes_only_listed_kinds_and_plain_names() {
        assert!(matches!(file_filter("join"), Ok(Some((_, ["p2pjoin"])))));
        assert!(matches!(file_filter("any"), Ok(None)));
        for bad in ["", "exe", "../join", "JOIN"] {
            assert!(file_filter(bad).is_err(), "{bad:?}");
        }
        assert_eq!(plain_file_name("alice-01.key"), "alice-01.key");
        // SECURITY: nothing that names a folder, a drive or a hidden file is suggested (CWE-22).
        for bad in [
            "../a.key",
            "a/b.key",
            "C:\\a.key",
            "a:b",
            ".bashrc",
            "a\nb.key",
            &"x".repeat(101),
        ] {
            assert_eq!(plain_file_name(bad), "", "{bad:?}");
        }
    }

    #[test]
    fn output_masks_secret_shapes_and_is_bounded() {
        let s = safe_output(b"token=0123456789abcdef0123456789abcdef0123 done\nkey \"AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH\"");
        assert!(!s.contains("0123456789abcdef0123456789abcdef0123"));
        assert!(!s.contains("AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH"));
        assert!(s.contains("token=[hidden] done"));
        assert!(safe_output(&vec![b'a'; MAX_OUTPUT * 2]).len() <= MAX_OUTPUT + 16);
    }

    #[test]
    fn pump_sends_masked_bounded_lines() {
        let input =
            b"setup: step one\r\ntoken=0123456789abcdef0123456789abcdef0123\nno newline at end";
        let mut lines = Vec::new();
        let kept = pump(&input[..], |l| lines.push(l));
        assert_eq!(
            lines,
            vec!["setup: step one", "token=[hidden]", "no newline at end"]
        );
        assert_eq!(kept, input.to_vec());
        let long = vec![b'x'; MAX_LINE * 2 + 5];
        let mut n = 0;
        pump(&long[..], |l| {
            assert!(l.len() <= MAX_LINE);
            n += 1;
        });
        assert_eq!(n, 3, "an endless line arrives in bounded pieces");
    }

    #[test]
    fn verbatim_windows_paths_become_plain() {
        assert_eq!(
            plain_path(r"\\?\D:\p2p\deploy\volunteer"),
            r"D:\p2p\deploy\volunteer"
        );
        assert_eq!(plain_path(r"\\?\UNC\host\share\v"), r"\\host\share\v");
        assert_eq!(plain_path(r"\\?\Volume{0000}\v"), r"\\?\Volume{0000}\v");
        assert_eq!(
            plain_path("/home/me/deploy/volunteer"),
            "/home/me/deploy/volunteer"
        );
    }

    #[test]
    fn setup_dir_must_hold_our_files() {
        assert!(setup_dir("relative/deploy/volunteer").is_err());
        assert!(setup_dir("/").is_err());
        let real = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../deploy/volunteer");
        assert!(setup_dir(real).is_ok());
    }

    #[test]
    fn dual_ledger_reply_is_free_by_default_and_bigint_safe() {
        let reply = build_dual_ledger_reply();
        assert_eq!(reply.status, 200);
        assert!(reply.free_by_default);
        assert_eq!(reply.default_wallets, 0);
        assert!(!reply.auto_pay_default);
        assert!(!reply.network_sockets_opened);
        let chains = reply.body["supported_chains"]
            .as_array()
            .expect("supported_chains array");
        let exchanges = reply.body["supported_exchanges"]
            .as_array()
            .expect("supported_exchanges array");
        assert_eq!(chains.len(), 13);
        assert_eq!(exchanges.len(), 12);
        let sum: u128 = reply
            .split_preview
            .iter()
            .map(|item| {
                item.amount_micro_usd
                    .parse::<u128>()
                    .expect("decimal string")
            })
            .sum();
        assert_eq!(sum, DUAL_LEDGER_PREVIEW_TOTAL_MICRO_USD as u128);
        assert_eq!(reply.split_preview.len(), 3);
        assert_eq!(reply.split_preview[0].amount_micro_usd, "630000");
        assert_eq!(reply.split_preview[1].amount_micro_usd, "210000");
        assert_eq!(reply.split_preview[2].amount_micro_usd, "160000");
    }
}

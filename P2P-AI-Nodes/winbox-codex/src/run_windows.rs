//! run_windows.rs -- the Windows half of p2p-winbox-codex: turns a checked request into a call
//! of OpenAI Codex's Windows sandbox library (tag rust-v0.172.0).
//!
//! How it works:
//!   1. **Home.** The library keeps its state (sandbox account records, DPAPI-protected
//!      passwords, logs, the copied command runner) in a "home" folder. Ours is
//!      `%LOCALAPPDATA%\P2P-AI\winbox-codex`, fixed here and never taken from the request
//!      (CWE-73), so a job cannot point the library at another folder.
//!   2. **Policy.** Every request becomes a Codex `PermissionProfile::Managed` with
//!      workspace-write file rules for `writable_roots` and `NetworkSandboxPolicy::Restricted`
//!      (offline). The Codex rule that keeps `.git` and `.codex` read-only inside a writable
//!      root stays in effect.
//!   3. **codex-elevated.** The command runs as the library's offline sandbox account
//!      (`CodexSandboxOffline`), started through `codex-command-runner.exe` (shipped beside this
//!      program). Reads are limited to `read_roots` + the writable roots + the program's folder
//!      + Windows' own folders (`read_roots_include_platform_defaults`), writes to
//!      `writable_roots`, and `deny_read` gets deny ACEs. The account's network is blocked by
//!      Windows Firewall and WFP filters that setup installed (NIST SC-7, AC-6, AC-3).
//!   4. **codex-restricted.** The command runs with a restricted, write-restricted token of the
//!      calling user. Writes are limited; reads and network are not limited by the OS (the
//!      library only points proxy variables nowhere). contract.rs refuses it for model work.
//!   5. **No surprise elevation.** The library sets itself up when it finds that something is
//!      missing or different, and that needs an administrator. Before an elevated run we check
//!      everything that decides this ([`elevated_ready`]) and answer `setup_required` if anything
//!      is not as `--setup` leaves it, so a job never shows a UAC prompt; only `--setup` does
//!      (CWE-250). One case is left that no request can bring about: another program changed the
//!      sandbox accounts' passwords (docs, section 6).
//!   6. **Fixed settings.** The library takes some of its settings from the command's variables.
//!      contract.rs leaves those names out, and [`environment`] then asks the library what it would
//!      derive: anything but the fixed offline settings stops the run (CWE-15, CWE-454).
//!
//! Security notes: library errors can contain local paths and account names, so they are
//! written to stderr (the runner's own log) and the JSON result carries only a fixed message
//! (CWE-209, CWE-532). The library captures the whole output in memory before we cut it to
//! `max_output_bytes`; memguard.rs bounds that: a cancellation predicate the library polls
//! every 50 ms ends the command once this helper's private bytes grew past 4 x the output cap
//! plus 128 MiB, and the result says `output_limited: true` (CWE-400, CWE-770). The callers'
//! job objects stay as the outer bound (docs, section 6).
//!
//! Dependencies: codex-windows-sandbox, codex-protocol, codex-utils-absolute-path (Apache-2.0,
//! pinned in Cargo.toml).

use crate::contract::{Backend, Checked, Response};
use crate::memguard;
use codex_protocol::models::PermissionProfile;
use codex_protocol::permissions::NetworkSandboxPolicy;
use codex_utils_absolute_path::AbsolutePathBuf;
use codex_windows_sandbox::WindowsSandboxProvisioningSettings;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    UF_ACCOUNTDISABLE, UF_PASSWORD_EXPIRED,
};

/// The library's settings for our offline account. They never change: no loopback port and no
/// local connection is open to a command (NIST SC-7).
fn fixed_settings() -> WindowsSandboxProvisioningSettings {
    WindowsSandboxProvisioningSettings {
        proxy_ports: Vec::new(),
        allow_local_binding: false,
    }
}

/// A failure with a stable code and a message that names no local path.
pub struct Failure {
    pub code: &'static str,
    pub message: String,
}

pub fn fail(code: &'static str, message: &str, detail: impl std::fmt::Display) -> Failure {
    // SECURITY: the detail (library error text) goes to stderr only (CWE-209).
    eprintln!("p2p-winbox-codex: {code}: {detail}");
    Failure {
        code,
        message: message.to_string(),
    }
}

/// Our fixed home folder for the Codex library, created if missing.
///
/// # Errors
/// `sandbox_failed` when LOCALAPPDATA is missing or not a plain absolute path.
fn home() -> Result<PathBuf, Failure> {
    let base = std::env::var("LOCALAPPDATA")
        .map_err(|e| fail("sandbox_failed", "LOCALAPPDATA is not set", e))?;
    // SECURITY: the same path rules as request paths (no UNC/device forms, no `..`) (CWE-73).
    let base = crate::contract::check_path("LOCALAPPDATA", &base).map_err(|r| {
        fail(
            "sandbox_failed",
            "LOCALAPPDATA is not a plain local path",
            r.message,
        )
    })?;
    let dir = Path::new(&base).join("P2P-AI").join("winbox-codex");
    std::fs::create_dir_all(&dir)
        .map_err(|e| fail("sandbox_failed", "cannot create the home folder", e))?;
    Ok(dir)
}

fn abs(p: &str) -> Result<AbsolutePathBuf, Failure> {
    AbsolutePathBuf::from_absolute_path(p)
        .map_err(|e| fail("bad_path", "a path is not absolute", e))
}

/// Builds the Codex permission profile for a request: workspace-write on `roots`, offline.
fn profile(roots: &[AbsolutePathBuf]) -> PermissionProfile {
    PermissionProfile::workspace_write_with(
        roots,
        // SECURITY: offline (NIST SC-7); contract.rs already refused `network: true`.
        NetworkSandboxPolicy::Restricted,
        // SECURITY: the writable folders are the request's `writable_roots` and nothing else. The
        // library would otherwise add the folder that the command's own TEMP names (CWE-15).
        /* exclude_tmpdir_env_var */
        true,
        // There is no /tmp on Windows; keep the rule set minimal.
        /* exclude_slash_tmp */
        true,
    )
}

/// True when a sandbox account can be used as it is: it exists, is not disabled and its password
/// has not expired. `flags` is the account's flags, or `None` for an account that is missing.
fn account_usable(flags: Option<u32>) -> bool {
    flags.is_some_and(|f| f & (UF_ACCOUNTDISABLE | UF_PASSWORD_EXPIRED) == 0)
}

/// True when an elevated run can start without any set-up, judged by everything the library itself
/// looks at before it sets anything up: its records, the settings stored with them and both
/// accounts. `--check` answers with this, and [`run`] requires it.
///
/// Security: read-only; no elevation and no change (CWE-250, NIST AC-6). An account that cannot be
/// read counts as usable, as it does for the library, whose own check follows.
fn elevated_ready(home: &Path) -> bool {
    codex_windows_sandbox::sandbox_setup_is_complete(home)
        && codex_windows_sandbox::sandbox_setup_is_complete_with_settings(home, &fixed_settings())
        && [
            codex_windows_sandbox::OFFLINE_USERNAME,
            codex_windows_sandbox::ONLINE_USERNAME,
        ]
        .iter()
        .all(|name| match codex_windows_sandbox::local_user_flags(name) {
            Ok(flags) => account_usable(flags),
            Err(_) => true,
        })
}

/// The environment of a command: the variables that contract.rs let through, with Windows' own
/// system variables put over them.
///
/// # Errors
/// `sandbox_failed` when the library would read any setting from it.
///
/// Security: fails closed (CWE-15, CWE-454). The library's own reader must find [`fixed_settings`]
/// in the result; anything else would mean that contract.rs missed a name, for example one that a
/// newer library version reads.
fn environment(
    c: &Checked,
    profile: &PermissionProfile,
) -> Result<HashMap<String, String>, Failure> {
    let mut env: HashMap<String, String> = c.env.clone().into_iter().collect();
    // SECURITY: Windows' own system variables (SystemRoot, windir, ComSpec, ...) come from the
    // helper's environment after the path checks, never from the request (contract::system_env);
    // without them PowerShell and Winsock fail inside the sandbox. They replace any request value.
    for (k, v) in crate::contract::system_env(|k| std::env::var(k).ok()) {
        env.retain(|name, _| !name.eq_ignore_ascii_case(&k));
        env.insert(k, v);
    }
    if WindowsSandboxProvisioningSettings::from_environment(profile, &env) != fixed_settings() {
        return Err(fail(
            "sandbox_failed",
            "the sandbox could not run the command",
            "the library reads a setting from the command's environment",
        ));
    }
    Ok(env)
}

/// Runs one checked request.
///
/// # Errors
/// `setup_required` (elevated without setup), `bad_path`, `sandbox_failed`.
pub fn run(c: &Checked) -> Result<Response, Failure> {
    let home = home()?;
    let writable: Vec<AbsolutePathBuf> = c
        .writable_roots
        .iter()
        .map(|p| abs(p))
        .collect::<Result<_, _>>()?;
    let deny_read: Vec<AbsolutePathBuf> = c
        .deny_read
        .iter()
        .map(|p| abs(p))
        .collect::<Result<_, _>>()?;
    let profile = profile(&writable);
    let mut command = Vec::with_capacity(c.args.len() + 1);
    command.push(c.program.clone());
    command.extend(c.args.iter().cloned());
    let env = environment(c, &profile)?;
    let cwd = PathBuf::from(&c.cwd);
    let timeout_ms = Some(c.wall_s.saturating_mul(1000));
    // SECURITY: memory bound for the library's in-memory output capture (memguard.rs, CWE-400,
    // CWE-770). The library polls the predicate every 50 ms while the command runs and ends the
    // command's whole job when it answers true.
    let guard = Arc::new(memguard::Guard::new(
        c.max_output_bytes,
        memguard::private_bytes,
    ));
    let cancel = {
        let g = Arc::clone(&guard);
        codex_windows_sandbox::WindowsSandboxCancellationToken::new(move || g.should_cancel())
    };

    let capture = match c.backend {
        Backend::CodexElevated => {
            // SECURITY: never let a job start the elevated setup (UAC prompt); --setup does that.
            if !elevated_ready(&home) {
                return Err(Failure {
                    code: "setup_required",
                    message:
                        "codex-elevated is not set up on this machine, or its setup changed; run p2p-winbox-codex --setup"
                            .into(),
                });
            }
            // Reads: the caller's read roots, the writable roots and the program's own folder;
            // Windows' own folders are added by the library.
            let mut read_roots: Vec<PathBuf> = c.read_roots.iter().map(PathBuf::from).collect();
            read_roots.extend(c.writable_roots.iter().map(PathBuf::from));
            if let Some(dir) = Path::new(&c.program).parent() {
                read_roots.push(dir.to_path_buf());
            }
            let write_roots: Vec<PathBuf> = c.writable_roots.iter().map(PathBuf::from).collect();
            codex_windows_sandbox::run_windows_sandbox_capture_for_permission_profile_elevated(
                codex_windows_sandbox::ElevatedSandboxProfileCaptureRequest {
                    permission_profile: &profile,
                    workspace_roots: &writable,
                    codex_home: &home,
                    command,
                    cwd: &cwd,
                    env_map: env,
                    timeout_ms,
                    cancellation: Some(cancel),
                    // No proxy: the account is fully offline.
                    proxy_enforced: false,
                    network_proxy_restricting_sid: None,
                    read_roots_override: Some(&read_roots),
                    read_roots_include_platform_defaults: true,
                    write_roots_override: Some(&write_roots),
                    deny_read_paths_override: &deny_read,
                    deny_write_paths_override: &[],
                },
            )
        }
        Backend::CodexRestricted => {
            codex_windows_sandbox::run_windows_sandbox_capture_with_filesystem_overrides(
                &profile,
                &writable,
                &home,
                command,
                &cwd,
                env,
                timeout_ms,
                Some(cancel),
                &deny_read,
                &[],
            )
        }
    }
    .map_err(|e| {
        fail(
            "sandbox_failed",
            "the sandbox could not run the command",
            format!("{e:#}"),
        )
    })?;

    if guard.tripped() {
        // The guard ended the command: report it as its own outcome, never as a normal exit.
        eprintln!("p2p-winbox-codex: output_limit: the command's output passed the memory bound");
        return Ok(Response::output_limited(
            c.backend,
            &capture.stdout,
            &capture.stderr,
            c.max_output_bytes,
        ));
    }
    Ok(Response::finished(
        c.backend,
        capture.exit_code,
        capture.timed_out,
        &capture.stdout,
        &capture.stderr,
        c.max_output_bytes,
    ))
}

/// `--check`: which backends this machine can serve right now, by the same test as a request meets.
pub fn check() -> serde_json::Value {
    let setup = home().map(|h| elevated_ready(&h)).unwrap_or(false);
    let mut backends = vec!["codex-restricted"];
    if setup {
        backends.insert(0, "codex-elevated");
    }
    serde_json::json!({
        "version": crate::contract::CONTRACT_VERSION,
        "codex": crate::CODEX_TAG,
        "os": "windows",
        "backends": backends,
        "setup_complete": setup,
    })
}

/// `--setup`: runs one harmless command (`whoami.exe`) in elevated mode in a probe folder under
/// our home, which makes the library run its one-time setup (a UAC prompt for the person at the
/// keyboard). Afterwards `--check` lists codex-elevated. The command's environment is empty, so a
/// setup that was changed since is brought back to [`fixed_settings`].
///
/// # Errors
/// `sandbox_failed` when setup was declined or failed (details on stderr).
pub fn setup() -> Result<(), Failure> {
    let home = home()?;
    let probe = home.join("setup-probe");
    std::fs::create_dir_all(&probe)
        .map_err(|e| fail("sandbox_failed", "cannot create the probe folder", e))?;
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let whoami = Path::new(&sysroot).join("System32").join("whoami.exe");
    let probe_abs = AbsolutePathBuf::from_absolute_path(&probe)
        .map_err(|e| fail("sandbox_failed", "probe folder is not absolute", e))?;
    let roots = [probe_abs];
    let profile = profile(&roots);
    let write_roots = [probe.clone()];
    let read_roots = [probe.clone()];
    let r = codex_windows_sandbox::run_windows_sandbox_capture_for_permission_profile_elevated(
        codex_windows_sandbox::ElevatedSandboxProfileCaptureRequest {
            permission_profile: &profile,
            workspace_roots: &roots,
            codex_home: &home,
            command: vec![whoami.to_string_lossy().into_owned()],
            cwd: &probe,
            env_map: HashMap::new(),
            timeout_ms: Some(120_000),
            cancellation: None,
            proxy_enforced: false,
            network_proxy_restricting_sid: None,
            read_roots_override: Some(&read_roots),
            read_roots_include_platform_defaults: true,
            write_roots_override: Some(&write_roots),
            deny_read_paths_override: &[],
            deny_write_paths_override: &[],
        },
    )
    .map_err(|e| fail("sandbox_failed", "setup did not complete", format!("{e:#}")))?;
    if r.exit_code != 0 {
        return Err(fail(
            "sandbox_failed",
            "setup probe command failed",
            r.exit_code,
        ));
    }
    Ok(())
}

/// `--uninstall --yes`: removes the machine-wide sandbox accounts, firewall/WFP rules and the
/// library's installation record. Needs an administrator prompt.
///
/// SECURITY-WARNING: these resources are shared with any OpenAI Codex install on the same
/// machine (same account names); removing them also turns off Codex's own elevated sandbox
/// until Codex sets it up again. Hence the explicit `--yes`.
pub fn uninstall() -> Result<(), Failure> {
    // Our WFP block first (netblock.rs; needs the same administrator process), then Codex's.
    crate::netblock::remove().map_err(|e| {
        fail(
            "sandbox_failed",
            "uninstall failed (run it as administrator)",
            e,
        )
    })?;
    codex_windows_sandbox::clean_up_legacy_windows_sandbox().map_err(|e| {
        fail(
            "sandbox_failed",
            "uninstall failed (run it as administrator)",
            format!("{e:#}"),
        )
    })
}

#[cfg(test)]
mod tests {
    //! Windows only (they link the library). They read, but never set anything up: no account, no
    //! firewall rule and no UAC prompt.
    use super::*;

    /// A checked request with the given variables, and the profile it would run under.
    fn checked(env: serde_json::Map<String, serde_json::Value>) -> (Checked, PermissionProfile) {
        let request = serde_json::json!({
            "version": 1, "backend": "codex-elevated", "origin": "model",
            "program": "C:\\Windows\\System32\\whoami.exe", "cwd": "C:\\p2p\\work",
            "env": env, "writable_roots": ["C:\\p2p\\work"], "wall_s": 1
        });
        let c = crate::contract::parse(request.to_string().as_bytes())
            .and_then(crate::contract::check)
            .expect("valid");
        let root = abs("C:\\p2p\\work").ok().expect("absolute");
        (c, profile(&[root]))
    }

    /// Whatever a request carries, the library finds the fixed settings in what is left of it.
    #[test]
    fn no_name_in_a_request_becomes_a_setting() {
        let list: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/env-names.json")).expect("valid JSON");
        let env = ["left_out", "passed_on"]
            .iter()
            .flat_map(|key| list[key].as_array().expect("a list"))
            .map(|n| {
                let name = n.as_str().expect("a name").to_string();
                (name, "http://127.0.0.1:9".into())
            })
            .collect();
        let (c, profile) = checked(env);
        let env = environment(&c, &profile).ok().expect("no setting in it");
        assert!(env.contains_key("MY_SETTING"), "a job keeps its variables");
        // Ours and the library's idea of "nothing set" are the same.
        assert_eq!(
            fixed_settings(),
            WindowsSandboxProvisioningSettings::default()
        );
    }

    /// The second line of defence: a setting that contract.rs did not leave out stops the run.
    #[test]
    fn a_setting_that_got_through_stops_the_run() {
        let (mut c, profile) = checked(serde_json::Map::new());
        assert!(environment(&c, &profile).is_ok());
        c.env
            .insert("HTTP_PROXY".into(), "http://127.0.0.1:9".into());
        let refused = environment(&c, &profile).err().map(|f| f.code);
        assert_eq!(refused, Some("sandbox_failed"));
    }

    #[test]
    fn an_account_that_needs_repair_is_not_usable() {
        assert!(account_usable(Some(0)));
        assert!(!account_usable(None));
        assert!(!account_usable(Some(UF_ACCOUNTDISABLE)));
        assert!(!account_usable(Some(UF_PASSWORD_EXPIRED)));
        assert!(!account_usable(Some(UF_ACCOUNTDISABLE | 1)));
    }

    /// An empty home has no records, so nothing is ready and nothing is started.
    #[test]
    fn a_home_without_records_is_not_ready() {
        let dir = std::env::temp_dir().join(format!("p2p-winbox-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp folder");
        let ready = elevated_ready(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!ready);
    }
}

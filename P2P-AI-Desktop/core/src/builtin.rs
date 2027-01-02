//! builtin -- the desktop app's "Built-in sandbox" engine: run a volunteer node with no Docker, Podman or VM
//! (ADR-057, docs/features/native-sandbox.md, phase NB4).
//!
//! Purpose: on a computer without a container engine (or one below the Docker minimum), the app runs the Go node
//! (`p2pnode`) and the sandbox runner (`p2psandbox`) as ordinary programs of the signed-in user. The runner sends every
//! job step through `p2p-nativebox`, which confines it with what the operating system offers without a VM: Linux
//! Landlock + seccomp + namespaces (`linux-native`), Windows 11 MXC ProcessContainer (`windows-mxc`). This module holds
//! the pure parts: which engine "Auto" picks ([`choose`]), where the programs are ([`program`]), the files a setup
//! writes ([`prepare`]: node.json, the gateway key, owner-only), and the fixed settings the runner and the node are
//! started with ([`runner_env`], [`node_args`]). The Tauri shell owns the processes (start, stop, stop on exit).
//!
//! Scope (NB4, 2026-12-06): Node mode only, joining a gateway with a join file; the node's role is `both` or `tools`.
//! Gateway mode and macOS still need Docker (docs/features/native-sandbox.md, section 6). Since 2026-12-07 (ADR-026
//! phase 6) a gateway behind NAT is joined too: the Go node dials its relays itself (node.json `reach`), so no relay
//! helper container is needed.
//!
//! Inputs and trust boundaries: the join file's checked choices (join.rs; the file comes from another person), the
//! node name and models the person typed in the webview, and files in the app's own setup folder. Every value is
//! checked again here before it reaches a file or a process (CWE-20).
//!
//! Security controls:
//!   * Programs only from `<setup>/native-bin/` with fixed names, never a PATH lookup or a webview value (CWE-426,
//!     CWE-73); arguments and settings are fixed lists (CWE-78, CWE-88); inherited `P2P_SANDBOX_*` variables are
//!     removed by the shell before start (CWE-526).
//!   * The runner is reachable only by the node: a Unix socket in an owner-only folder (Linux) or 127.0.0.1 (Windows),
//!     and it checks the gateway's signature on every job (NIST SC-7, CWE-345).
//!   * node.json is built with serde_json from checked values (no string-built JSON, CWE-74) and written owner-only;
//!     it holds no secret: the enrollment token stays in join.rs's owner-only file and is referenced by path (CWE-522).
//!   * The node never downloads models (`allow_pull: false`) and serves only the models the person listed; its status
//!     server stays on loopback (CWE-668).
//!   * Fail closed: a missing program, an unsupported system or a bad value is an error, never a silent fallback to an
//!     unconfined run (NIST SI-6). The runner itself refuses to start when its sandbox probe fails.
//!
//! Dependencies: serde, serde_json and sha2 (already in the crate; sha2 checks the programs an installer ships).

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Folder of the setup that holds the native programs (filled from the installer by [`install_bundled`], or by the
/// person with their own builds).
pub const BIN_DIR: &str = "native-bin";
/// Folder of the setup that holds the built-in engine's own files (node.json, key, runner socket, logs).
pub const DIR: &str = "builtin";
/// The Windows runner's loopback port when the person picks none.
pub const DEFAULT_PORT: u16 = 7410;
/// Most models one node serves.
const MAX_MODELS: usize = 32;

/// Which engine runs this setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    /// Docker or Podman runs the all-in-one compose stack (the existing setup).
    Container,
    /// The app runs the node and the native sandbox runner as programs (this module).
    Builtin,
}

/// The engine setting the person picked: `auto`, `docker`, `podman` or `builtin`.
///
/// Returns None for anything else. SECURITY: allow-list (CWE-20).
pub fn parse_setting(v: &str) -> Option<&'static str> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" | "" => Some("auto"),
        "docker" => Some("docker"),
        "podman" => Some("podman"),
        "builtin" | "built-in" => Some("builtin"),
        _ => None,
    }
}

/// The engine for a setting (owner's decision N5, 2026-12-06): `auto` takes the container stack when a container
/// engine answers AND the computer meets the Docker setup's hardware minimum, otherwise the built-in sandbox.
/// `docker`/`podman` always mean the container stack, `builtin` always the built-in one.
///
/// * `setting` -- a value from [`parse_setting`].
/// * `container_ready` -- Docker or Podman answered its version call.
/// * `meets_minimum` -- the hardware probe says the container stack fits (hardware gating, options.json).
pub fn choose(setting: &str, container_ready: bool, meets_minimum: bool) -> Choice {
    match setting {
        "builtin" => Choice::Builtin,
        "docker" | "podman" => Choice::Container,
        _ if container_ready && meets_minimum => Choice::Container,
        _ => Choice::Builtin,
    }
}

/// The sandbox backend the built-in engine uses on this system, or None where there is none yet (macOS, others).
pub fn backend() -> Option<&'static str> {
    if cfg!(target_os = "linux") {
        Some("linux-native")
    } else if cfg!(windows) {
        Some("windows-mxc")
    } else {
        None
    }
}

/// The three programs of the built-in engine.
pub const PROGRAMS: [&str; 3] = ["p2pnode", "p2psandbox", "p2p-nativebox"];

/// The built-in web runner (ADR-057 NB7, Linux): optional; needed only when web tools are on. An installer may
/// ship it in its SHA256SUMS list; it is never required there.
pub const WEB_PROGRAM: &str = "p2pweb";

/// Programs an installer may ship besides the engine's three: the web runner, and the hosting program (hosting.rs).
const OPTIONAL_PROGRAMS: [&str; 2] = [WEB_PROGRAM, crate::hosting::PROGRAM];

/// Environment variables for a child program, as (name, value) pairs. Children get only these (built from scratch,
/// never the app's own environment), so no secret or proxy setting reaches them by accident (CWE-526).
pub type EnvList = Vec<(String, String)>;

/// The web tools choices (maintainer decision 2026-12-07: all three, brokered recommended):
/// `brokered` = the web runner runs inside p2p-nativebox and reaches only its egress proxy; `off` = no web tools
/// from this node; `unsandboxed` = the runner runs as a plain process (INSECURE opt-in, reported "unconfined",
/// and a gateway must accept it explicitly).
pub const WEB_CHOICES: [&str; 3] = ["brokered", "off", "unsandboxed"];

/// `<setup>/native-bin/<name>[.exe]` for a name from [`PROGRAMS`] or [`OPTIONAL_PROGRAMS`]. SECURITY: fixed names only (CWE-426, CWE-73).
pub fn program(setup: &Path, name: &'static str) -> PathBuf {
    let file = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    setup.join(BIN_DIR).join(file)
}

/// `<setup>/builtin`, the engine's own folder.
pub fn dir(setup: &Path) -> PathBuf {
    setup.join(DIR)
}

/// `<setup>/builtin/packs`, where `p2psandbox --install-packs` puts the pinned toolchain packs (ADR-057 NB5,
/// docs/features/toolchain-packs.md). The runner checks every pack against the pins compiled into it.
pub fn packs_dir(setup: &Path) -> PathBuf {
    dir(setup).join("packs")
}

/// True when toolchain packs were installed (the packs folder has its lock file).
pub fn packs_installed(setup: &Path) -> bool {
    packs_dir(setup).join("packs.lock.json").is_file()
}

/// The argument list and settings for `p2psandbox --install-packs` (all packs pinned for this computer).
///
/// SECURITY: fixed arguments (CWE-88); the folder is the app's own, never one from the webview (CWE-73). The download
/// and its SHA-256 check happen in p2psandbox against digests compiled into it (NIST SI-7).
pub fn install_packs_command(setup: &Path) -> Result<(Vec<String>, EnvList), String> {
    let d = packs_dir(setup);
    std::fs::create_dir_all(&d).map_err(|_| "cannot create the packs folder".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: owner-only; the runner refuses a packs folder others can write (CWE-732).
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot protect the packs folder".to_string())?;
    }
    Ok((
        vec!["--install-packs".to_string()],
        vec![("P2P_SANDBOX_PACKS_DIR".to_string(), path_of(&d)?)],
    ))
}

/// What the Setup page shows about the built-in engine.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Info {
    /// The backend on this system, or None (not available here).
    pub backend: Option<&'static str>,
    /// All three programs are in `native-bin`.
    pub programs_found: bool,
    /// `builtin/node.json` exists (a gateway was joined).
    pub prepared: bool,
    /// Toolchain packs (Node.js, Python) are installed in `builtin/packs`.
    pub packs: bool,
}

/// The engine's state for the Setup page. Reads only file existence.
pub fn info(setup: &Path) -> Info {
    Info {
        backend: backend(),
        programs_found: PROGRAMS.iter().all(|p| program(setup, p).is_file()),
        prepared: dir(setup).join("node.json").is_file(),
        packs: packs_installed(setup),
    }
}

/// The node's settings the person chose in the app.
#[derive(Debug, Clone)]
pub struct NodeSettings {
    /// Node name, setup's rule: 1-64 of `A-Z a-z 0-9 . _ -`.
    pub name: String,
    /// Model tags the node serves (empty only with role `tools`).
    pub models: Vec<String>,
    /// `both` (models and tools) or `tools` (sandbox work only, no Ollama).
    pub role: String,
    /// The host's Ollama, `http://127.0.0.1:<port>` or `http://localhost:<port>`.
    pub ollama_url: String,
    /// Windows only: the runner's loopback port, 1024-65535.
    pub runner_port: u16,
    /// Web tools: one of [`WEB_CHOICES`]. Only `off` on Windows (the native web runner is Linux only for now).
    pub web: String,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A model tag as Ollama writes it: `name[:tag]`, letters, digits and `._-/:`, 1-128 bytes.
fn model_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        && !s.starts_with(['-', '/', ':'])
}

/// The host's Ollama on loopback only: `http://127.0.0.1:<port>` or `http://localhost:<port>`.
/// SECURITY: the node may not be pointed at another host from the app (CWE-918).
fn ollama_ok(s: &str) -> bool {
    let Some(rest) = s
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| s.strip_prefix("http://localhost:"))
    else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    !rest.is_empty()
        && rest.len() <= 5
        && rest.bytes().all(|b| b.is_ascii_digit())
        && rest.parse::<u16>().is_ok_and(|p| p > 0)
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn path_of(p: &Path) -> Result<String, String> {
    p.to_str()
        .map(str::to_string)
        .ok_or_else(|| "the setup folder's path is not UTF-8".to_string())
}

/// The node's sandbox endpoint: `sandbox_socket` on Linux (a socket in `builtin/run/`), `sandbox_addr` on Windows.
fn sandbox_key(setup: &Path, port: u16) -> Result<(&'static str, String), String> {
    if cfg!(windows) {
        Ok(("sandbox_addr", format!("127.0.0.1:{port}")))
    } else {
        let sock = path_of(&dir(setup).join("run").join("sandbox.sock"))?;
        // The node and the kernel limit a socket path (NODE config: at most 100 bytes).
        if sock.len() > 100 {
            return Err("the setup folder's path is too long for the sandbox socket (at most about 80 characters)".into());
        }
        Ok(("sandbox_socket", sock))
    }
}

/// Builds node.json for the built-in engine from the join file's choices (join.rs `write_and_choices`) and the
/// person's settings.
///
/// Errors: a value that fails its check (the message names the field, never its value, CWE-209), or a role other than
/// `both`/`tools`. A join file for a gateway behind NAT (`gateway-relays`, optional `gateway-rendezvous`) becomes
/// node.json's `reach` block (ADR-026 phase 6): the Go node's own relay and hole-punch dialer. A rendezvous-only
/// gateway (`gateway-rendezvous` without relays, 2026-12-07) gets a punch-only block with the public STUN set
/// (`connectivity::TANDEMFORGE_STUN`, the ADR-037 default of setup.sh `--stun public`).
pub fn node_config(
    setup: &Path,
    join: &BTreeMap<String, Value>,
    s: &NodeSettings,
) -> Result<Value, String> {
    let get = |k: &str| join.get(k).and_then(Value::as_str).unwrap_or("");
    let url = get("gateway-url");
    // ADR-026 phase 6: relays (1-4) and rendezvous (0-4) of a gateway behind NAT, comma lists from join.rs.
    // SECURITY: checked again here (https, no relay names, no quote or control characters, at most 4, CWE-20); the
    // node checks them a third time and dials them only for this relay-name gateway URL (CWE-441).
    let list = |k: &str| -> Result<Vec<String>, String> {
        let raw = get(k);
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let v: Vec<String> = raw.split(',').map(str::to_string).collect();
        if v.len() > 4
            || !v.iter().all(|u| {
                u.starts_with("https://")
                    && u.len() <= 300
                    && !u.to_ascii_lowercase().contains(".reach.p2p-ai.invalid")
                    && !u
                        .bytes()
                        .any(|b| b.is_ascii_control() || b == b'"' || b == b' ')
            })
        {
            return Err(format!(
                "the join file's {} are not valid",
                k.trim_start_matches("gateway-")
            ));
        }
        Ok(v)
    };
    let relays = list("gateway-relays")?;
    let rendezvous = list("gateway-rendezvous")?;
    let relayed = url.to_ascii_lowercase().contains(".reach.p2p-ai.invalid");
    // SECURITY: relays and rendezvous services only for a relay-name URL, and a relay-name URL needs at least one of
    // them (CWE-20, CWE-918).
    if (!relayed && !(relays.is_empty() && rendezvous.is_empty()))
        || (relayed && relays.is_empty() && rendezvous.is_empty())
    {
        return Err("the join file's gateway relays do not fit its gateway URL".into());
    }
    if !url.starts_with("https://")
        || url.len() > 300
        || url.bytes().any(|b| b.is_ascii_control() || b == b'"')
    {
        return Err("the join file's gateway URL is not valid".into());
    }
    let gid = get("gateway-id");
    if !name_ok(gid) {
        return Err("the join file's gateway id is not valid".into());
    }
    let pubkey = get("pubkey");
    if !hex64(pubkey) {
        return Err("the join file's gateway key is not valid".into());
    }
    let pins = get("pin");
    if pins.is_empty() || pins.len() > 4 * 65 || !pins.split(',').all(hex64) {
        return Err("the join file's TLS pins are not valid".into());
    }
    let token = get("token");
    if token.is_empty() || !Path::new(token).is_absolute() {
        return Err("the enrollment token file is missing".into());
    }
    if !name_ok(&s.name) {
        return Err("the node name may use 1-64 letters, digits, '.', '_' and '-'".into());
    }
    if s.role != "both" && s.role != "tools" {
        return Err("the node role must be both or tools".into());
    }
    if s.models.len() > MAX_MODELS || !s.models.iter().all(|m| model_ok(m)) {
        return Err("a model name is not valid".into());
    }
    if s.role == "both" && s.models.is_empty() {
        return Err("list at least one model, or choose the role tools".into());
    }
    if !ollama_ok(&s.ollama_url) {
        return Err("Ollama must be on this computer: http://127.0.0.1:<port>".into());
    }
    if cfg!(windows) && s.runner_port < 1024 {
        return Err("the runner port must be 1024-65535".into());
    }
    if !WEB_CHOICES.contains(&s.web.as_str()) {
        return Err("web tools must be brokered, off or unsandboxed".into());
    }
    if cfg!(not(target_os = "linux")) && s.web != "off" {
        return Err("web tools on the built-in sandbox are Linux only for now; choose off".into());
    }
    let mut tls = json!({ "pin_sha256": pins });
    if let Some(ca) = join.get("ca-file").and_then(Value::as_str) {
        if !Path::new(ca).is_absolute() {
            return Err("the gateway CA file is not valid".into());
        }
        tls["ca_file"] = json!(ca);
    }
    let (skey, sval) = sandbox_key(setup, s.runner_port)?;
    let mut cfg = json!({
        "node_name": s.name,
        "gateway_url": url,
        "gateway_id": gid,
        "gateway_public_key_hex": pubkey,
        "identity_key_file": path_of(&dir(setup).join("node-go.key"))?,
        "enroll_token_file": token,
        "ollama_url": s.ollama_url,
        "allowed_models": s.models,
        // SECURITY: never download models; only re-load an allowed model that is installed.
        "allow_pull": false,
        "auto_load": true,
        "heartbeat_interval_s": 5,
        "tls": tls,
        "role": s.role,
        "serve_master": false,
        "serve_public_network": false,
        "workspace_root": path_of(&dir(setup).join("work"))?,
        // SECURITY: the status server stays on this computer's loopback (CWE-668).
        "status_listen": "127.0.0.1:8081",
    });
    cfg[skey] = json!(sval);
    if s.web != "off" {
        let sock = path_of(&dir(setup).join("run").join("web.sock"))?;
        if sock.len() > 100 {
            return Err("the setup folder's path is too long for the web runner socket".into());
        }
        cfg["web_socket"] = json!(sock);
        if s.web == "unsandboxed" {
            // SECURITY-WARNING: the person chose a web runner without its sandbox; the node and the gateway must
            // both opt in before it gets any fetch (ADR-057 NB7).
            cfg["web_allow_unconfined"] = json!(true);
        }
    }
    if !relays.is_empty() {
        // The node's own reach dialer (P2P-AI-Nodes/Go/internal/node/reach_client.go): relayed first, then a direct
        // path through both NATs when one opens; TLS to the gateway (pin above) runs end to end inside.
        cfg["reach"] = json!({ "relays": relays, "rendezvous": rendezvous });
    } else if relayed {
        // Rendezvous-only: no relay, so the node punches and every connection waits for the direct path. The node
        // needs STUN servers for its own public address; their operators see that address (ADR-037 accepted it as
        // the default). SECURITY-WARNING: no relay fallback; a symmetric NAT on either side means no connection.
        cfg["reach"] = json!({
            "relays": [],
            "rendezvous": rendezvous,
            "punch": true,
            "stun": crate::connectivity::TANDEMFORGE_STUN,
        });
    }
    Ok(cfg)
}

/// Writes `path` owner-only (0600 on Unix; on Windows the app's folder is in the person's profile).
/// SECURITY: a new temporary file (`create_new`, no following a planted link, CWE-59), then a rename (CWE-367).
pub(crate) fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = path.with_extension("tmp-builtin");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(&tmp)
        .map_err(|_| "cannot write the built-in engine's files".to_string())?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|_| "cannot write the built-in engine's files".to_string())?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|_| "cannot write the built-in engine's files".to_string())
}

/// Creates `builtin/` (and `run/`, `work/`) owner-only and writes node.json and the gateway's public key there.
///
/// Returns the node.json path. Security: folders 0700 on Unix so the runner's socket and the node's key are the
/// person's alone (NIST AC-6, CWE-732).
pub fn prepare(
    setup: &Path,
    join: &BTreeMap<String, Value>,
    s: &NodeSettings,
) -> Result<PathBuf, String> {
    let cfg = node_config(setup, join, s)?;
    let d = dir(setup);
    for sub in [
        d.clone(),
        d.join("run"),
        d.join("work"),
        d.join("runner-work"),
    ] {
        std::fs::create_dir_all(&sub)
            .map_err(|_| "cannot create the built-in engine's folder".to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "cannot protect the built-in engine's folder".to_string())?;
        }
    }
    let key = cfg["gateway_public_key_hex"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    write_private(&d.join("gateway_public_key_hex"), key.as_bytes())?;
    let path = d.join("node.json");
    let text = serde_json::to_vec_pretty(&cfg).map_err(|_| "cannot build node.json".to_string())?;
    write_private(&path, &text)?;
    Ok(path)
}

/// The node's arguments: `--config <setup>/builtin/node.json`. SECURITY: a fixed list (CWE-88).
pub fn node_args(setup: &Path) -> Result<Vec<String>, String> {
    Ok(vec![
        "--config".into(),
        path_of(&dir(setup).join("node.json"))?,
    ])
}

/// The settings the runner is started with, in a fixed order, read back from node.json (the one source of the
/// gateway id) and the key file `prepare` wrote.
///
/// * `work` -- the runner's work root. On Windows it must be a folder only the person can write (the runner's own
///   sibling-write probe refuses anything else); the shell passes `%LOCALAPPDATA%\P2P-AI\native-work`.
pub fn runner_env(setup: &Path, work: &Path) -> Result<EnvList, String> {
    let backend = backend()
        .ok_or_else(|| "the built-in sandbox is not available on this system yet".to_string())?;
    let d = dir(setup);
    let raw = std::fs::read(d.join("node.json"))
        .map_err(|_| "join a gateway first (node.json is missing)".to_string())?;
    if raw.len() > 64 << 10 {
        return Err("node.json is too large".into());
    }
    let cfg: Value =
        serde_json::from_slice(&raw).map_err(|_| "node.json is not valid".to_string())?;
    let gid = cfg.get("gateway_id").and_then(Value::as_str).unwrap_or("");
    if !name_ok(gid) {
        return Err("node.json's gateway id is not valid".into());
    }
    if !work.is_absolute() {
        return Err("the runner's work folder must be absolute".into());
    }
    let mut env = vec![
        ("P2P_SANDBOX_GATEWAY_ID".to_string(), gid.to_string()),
        (
            "P2P_SANDBOX_GATEWAY_PUBKEY_FILE".to_string(),
            path_of(&d.join("gateway_public_key_hex"))?,
        ),
        ("P2P_SANDBOX_BACKEND".to_string(), backend.to_string()),
        (
            "P2P_SANDBOX_NATIVEBOX".to_string(),
            path_of(&program(setup, "p2p-nativebox"))?,
        ),
        ("P2P_SANDBOX_WORK_DIR".to_string(), path_of(work)?),
    ];
    // Toolchain packs, when installed, go on the jobs' PATH (read-only for jobs; checked by the runner).
    if packs_installed(setup) {
        env.push((
            "P2P_SANDBOX_PACKS_DIR".to_string(),
            path_of(&packs_dir(setup))?,
        ));
    }
    if cfg!(windows) {
        let addr = cfg
            .get("sandbox_addr")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !addr.starts_with("127.0.0.1:") {
            return Err("node.json's sandbox address is not valid".into());
        }
        env.push(("P2P_SANDBOX_LISTEN".to_string(), addr.to_string()));
        env.push((
            "P2P_SANDBOX_LOG_FILE".to_string(),
            path_of(&d.join("runner.log"))?,
        ));
    } else {
        let sock = cfg
            .get("sandbox_socket")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !sock.starts_with('/') {
            return Err("node.json's sandbox socket is not valid".into());
        }
        env.push(("P2P_SANDBOX_SOCKET".to_string(), sock.to_string()));
        // SECURITY: Landlock is required; there is no unconfined fallback (fail closed).
        env.push(("P2P_SANDBOX_CONFINE".to_string(), "require".to_string()));
    }
    Ok(env)
}

/// The web runner's settings (`p2pweb --native-host`), read back from node.json, or None when web tools are off.
///
/// SECURITY: fixed list (CWE-88); the choice comes from node.json, which only `prepare` writes; the helper is the
/// setup's own p2p-nativebox (CWE-426). The egress proxy stays in its `docs` mode (documentation sites only).
pub fn web_env(setup: &Path) -> Result<Option<EnvList>, String> {
    let d = dir(setup);
    let raw = std::fs::read(d.join("node.json"))
        .map_err(|_| "join a gateway first (node.json is missing)".to_string())?;
    if raw.len() > 64 << 10 {
        return Err("node.json is too large".into());
    }
    let cfg: Value =
        serde_json::from_slice(&raw).map_err(|_| "node.json is not valid".to_string())?;
    let Some(sock) = cfg.get("web_socket").and_then(Value::as_str) else {
        return Ok(None);
    };
    if !sock.starts_with('/') {
        return Err("node.json's web socket is not valid".into());
    }
    let gid = cfg.get("gateway_id").and_then(Value::as_str).unwrap_or("");
    if !name_ok(gid) {
        return Err("node.json's gateway id is not valid".into());
    }
    let unconfined = cfg.get("web_allow_unconfined").and_then(Value::as_bool) == Some(true);
    Ok(Some(vec![
        ("P2P_WEB_SOCKET".to_string(), sock.to_string()),
        ("P2P_WEB_GATEWAY_ID".to_string(), gid.to_string()),
        (
            "P2P_WEB_GATEWAY_PUBKEY_FILE".to_string(),
            path_of(&d.join("gateway_public_key_hex"))?,
        ),
        (
            "P2P_WEB_NATIVE".to_string(),
            if unconfined {
                "unsandboxed"
            } else {
                "brokered"
            }
            .to_string(),
        ),
        (
            "P2P_WEB_NATIVEBOX".to_string(),
            path_of(&program(setup, "p2p-nativebox"))?,
        ),
        (
            "P2P_WEB_WORK_DIR".to_string(),
            path_of(&d.join("web-work"))?,
        ),
    ]))
}

/// Name of the checksum list next to the programs an installer ships (`<resources>/native-bin/SHA256SUMS`), and of
/// the copy kept in the setup's `native-bin/` that records which files came from the installer.
pub const SUMS: &str = "SHA256SUMS";
/// Largest program the installer may copy (a release build of p2pnode is about 20 MB).
const MAX_PROGRAM_BYTES: u64 = 256 << 20;

/// The SHA-256 list in `text`: one `<64 lowercase hex>  <file>` line for each program of [`PROGRAMS`] (with `.exe`
/// on Windows), nothing else. Returns file name -> hash.
///
/// SECURITY: strict format and an exact set of fixed names (CWE-20, CWE-22): a list that names another file, a path
/// or a program twice is refused, so the copy below can only ever write the known names.
pub fn parse_sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let want: Vec<String> = PROGRAMS
        .iter()
        .chain(&OPTIONAL_PROGRAMS)
        .map(|n| program(Path::new(""), n))
        .map(|p| {
            p.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim_end).filter(|l| !l.is_empty()) {
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| "the installer's program list is not valid".to_string())?;
        let hash_ok = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hash_ok
            || !want.iter().any(|w| w == name)
            || out.insert(name.to_string(), hash.to_string()).is_some()
        {
            return Err("the installer's program list is not valid".into());
        }
    }
    // The three engine programs are required; the optional ones are the last entries of `want`.
    if !want[..PROGRAMS.len()].iter().all(|w| out.contains_key(w)) {
        return Err("the installer's program list is not complete".into());
    }
    Ok(out)
}

/// SHA-256 of a file as lowercase hex, reading at most [`MAX_PROGRAM_BYTES`].
pub(crate) fn file_sha256(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| "cannot read a program".to_string())?;
    let mut r = f.take(MAX_PROGRAM_BYTES + 1);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut total: u64 = 0;
    loop {
        let n = r
            .read(&mut buf)
            .map_err(|_| "cannot read a program".to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_PROGRAM_BYTES {
            return Err("a program is too large".into());
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// What [`install_bundled`] did.
#[derive(Serialize, Debug, Default, PartialEq, Eq)]
pub struct InstallReport {
    /// Programs copied from the installer into `native-bin`.
    pub copied: Vec<String>,
    /// Programs left as they were because the person put their own build there.
    pub kept_own: Vec<String>,
}

/// Copies the programs an installer ships (`res/SHA256SUMS` and the three files beside it) into
/// `<setup>/native-bin/`, so the built-in engine works right after installing the app (ADR-057 packaging).
///
/// A program is copied when it is missing, or when it is the installer's earlier copy (its hash is in the
/// `native-bin/SHA256SUMS` an earlier install wrote) and differs from the new one: an app update updates it. A file
/// the person put there themselves (a hash no install wrote) is kept. Without `res/SHA256SUMS` (a development build,
/// or an installer without the programs) nothing happens.
///
/// SECURITY:
///   * Every source file is hashed and must match the list before anything is written (NIST SI-7, CWE-494); the list
///     names only the three fixed programs (parse_sums, CWE-22).
///   * Each copy is written to a temporary file in `native-bin`, hashed again, then renamed over the target, so a
///     half-written or swapped file is never started (CWE-367); on Unix the folder is owner-only and programs 0700.
///   * Fail closed: any mismatch is an error and leaves the old files as they were.
pub fn install_bundled(res: &Path, setup: &Path) -> Result<InstallReport, String> {
    let sums_path = res.join(SUMS);
    let Ok(text) = std::fs::read_to_string(&sums_path) else {
        return Ok(InstallReport::default());
    };
    let want = parse_sums(&text)?;
    for (name, hash) in &want {
        if &file_sha256(&res.join(name))? != hash {
            return Err("a program in the installer does not match its checksum".into());
        }
    }
    let bin = setup.join(BIN_DIR);
    std::fs::create_dir_all(&bin).map_err(|_| "cannot create native-bin".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot protect native-bin".to_string())?;
    }
    // Hashes an earlier install wrote; a file with one of these is the installer's, not the person's.
    let earlier = std::fs::read_to_string(bin.join(SUMS))
        .ok()
        .and_then(|t| parse_sums(&t).ok())
        .unwrap_or_default();
    let mut report = InstallReport::default();
    for (name, hash) in &want {
        let dst = bin.join(name);
        if dst.exists() {
            let have = file_sha256(&dst)?;
            if &have == hash {
                continue;
            }
            if earlier.get(name) != Some(&have) {
                report.kept_own.push(name.clone());
                continue;
            }
        }
        let tmp = bin.join(format!(".{name}.part"));
        let _ = std::fs::remove_file(&tmp);
        std::fs::copy(res.join(name), &tmp)
            .map_err(|_| "cannot copy a program into native-bin".to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "cannot protect a program".to_string())?;
        }
        // SECURITY: hash the copy itself, not only the source (CWE-367).
        if &file_sha256(&tmp)? != hash {
            let _ = std::fs::remove_file(&tmp);
            return Err("a copied program does not match its checksum".into());
        }
        std::fs::rename(&tmp, &dst).map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            "cannot replace a program in native-bin (is the built-in engine running?)".to_string()
        })?;
        report.copied.push(name.clone());
    }
    write_private(&bin.join(SUMS), text.as_bytes())?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join_choices(token: &Path) -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("gateway-url".into(), json!("https://gw.example.org:8443"));
        m.insert("gateway-id".into(), json!("gw-1"));
        m.insert("pubkey".into(), json!("ab".repeat(32)));
        m.insert("pin".into(), json!("cd".repeat(32)));
        m.insert("token".into(), json!(token.to_str().unwrap()));
        m
    }

    fn settings() -> NodeSettings {
        NodeSettings {
            name: "laptop-1".into(),
            models: vec!["qwen2.5:0.5b".into()],
            role: "both".into(),
            ollama_url: "http://127.0.0.1:11434".into(),
            runner_port: DEFAULT_PORT,
            web: "off".into(),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn web_choices_set_the_node_and_the_web_runner() {
        let tmp = std::env::temp_dir().join(format!("nb7-web-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let token = tmp.join("enroll_token");
        std::fs::write(&token, "t").unwrap();
        let join = join_choices(&token);
        // off: no web socket, no web runner.
        prepare(&tmp, &join, &settings()).unwrap();
        assert!(web_env(&tmp).unwrap().is_none());
        // brokered: the node gets the socket, the runner runs confined.
        let mut s = settings();
        s.web = "brokered".into();
        let cfg = node_config(&tmp, &join, &s).unwrap();
        assert!(cfg["web_socket"].as_str().unwrap().ends_with("web.sock"));
        assert!(cfg.get("web_allow_unconfined").is_none());
        prepare(&tmp, &join, &s).unwrap();
        let env = web_env(&tmp).unwrap().unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("P2P_WEB_NATIVE").as_deref(), Some("brokered"));
        assert!(get("P2P_WEB_NATIVEBOX").unwrap().ends_with("p2p-nativebox"));
        // unsandboxed: both sides must opt in; the node's opt-in is written here.
        s.web = "unsandboxed".into();
        assert_eq!(
            node_config(&tmp, &join, &s).unwrap()["web_allow_unconfined"],
            json!(true)
        );
        prepare(&tmp, &join, &s).unwrap();
        let env = web_env(&tmp).unwrap().unwrap();
        assert!(env
            .iter()
            .any(|(k, v)| k == "P2P_WEB_NATIVE" && v == "unsandboxed"));
        // anything else is refused.
        s.web = "direct".into();
        assert!(node_config(&tmp, &join, &s).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn auto_picks_builtin_without_a_fitting_container_engine() {
        assert_eq!(choose("auto", true, true), Choice::Container);
        assert_eq!(choose("auto", true, false), Choice::Builtin);
        assert_eq!(choose("auto", false, true), Choice::Builtin);
        assert_eq!(choose("docker", false, false), Choice::Container);
        assert_eq!(choose("builtin", true, true), Choice::Builtin);
        assert_eq!(parse_setting(" Built-In "), Some("builtin"));
        assert_eq!(parse_setting("docker; rm -rf /"), None);
    }

    #[test]
    fn node_config_is_built_from_checked_values() {
        let tmp = std::env::temp_dir().join(format!("nb4-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let token = tmp.join("enroll_token");
        let cfg = node_config(&tmp, &join_choices(&token), &settings()).unwrap();
        assert_eq!(cfg["allow_pull"], json!(false));
        assert_eq!(cfg["serve_master"], json!(false));
        assert_eq!(cfg["status_listen"], json!("127.0.0.1:8081"));
        assert_eq!(cfg["tls"]["pin_sha256"], json!("cd".repeat(32)));
        assert_eq!(cfg["enroll_token_file"], json!(token.to_str().unwrap()));
        // The token itself is never in node.json.
        assert!(!cfg.to_string().contains("secret-token"));
        if cfg!(windows) {
            assert_eq!(
                cfg["sandbox_addr"],
                json!(format!("127.0.0.1:{DEFAULT_PORT}"))
            );
        } else {
            assert!(cfg["sandbox_socket"]
                .as_str()
                .unwrap()
                .ends_with("/builtin/run/sandbox.sock"));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn node_config_refuses_bad_values() {
        let tmp = std::env::temp_dir();
        let token = tmp.join("enroll_token");
        let j = join_choices(&token);
        let bad = |f: &dyn Fn(&mut NodeSettings)| {
            let mut s = settings();
            f(&mut s);
            node_config(&tmp, &j, &s).is_err()
        };
        assert!(bad(&|s| s.name = "a b".into()));
        assert!(bad(&|s| s.name = String::new()));
        assert!(bad(&|s| s.role = "models".into()));
        assert!(bad(&|s| s.models = vec!["--evil".into()]));
        assert!(bad(&|s| s.models = vec!["m\"x".into()]));
        assert!(bad(&|s| s.models.clear()));
        // SECURITY: Ollama only on this computer (CWE-918).
        assert!(bad(&|s| s.ollama_url = "http://10.0.0.5:11434".into()));
        assert!(bad(&|s| s.ollama_url = "http://127.0.0.1:11434@evil".into()));
        let mut tools = settings();
        tools.role = "tools".into();
        tools.models.clear();
        assert!(node_config(&tmp, &j, &tools).is_ok());
        for (k, v) in [
            ("gateway-url", json!("http://gw.example.org")),
            ("gateway-id", json!("x y")),
            ("pubkey", json!("zz")),
            ("pin", json!("")),
            ("token", json!("relative/token")),
        ] {
            let mut jj = j.clone();
            jj.insert(k.into(), v);
            assert!(node_config(&tmp, &jj, &settings()).is_err(), "{k}");
        }
        // A relay list for a normal gateway URL is refused (relays only for a relay name).
        let mut relay = j.clone();
        relay.insert("gateway-relays".into(), json!("https://r.example.org"));
        assert!(node_config(&tmp, &relay, &settings()).is_err());
        // ADR-026 phase 6: a gateway behind NAT becomes node.json's reach block.
        let name = format!("https://{}.reach.p2p-ai.invalid:8090", "a".repeat(40));
        relay.insert("gateway-url".into(), json!(name));
        relay.insert(
            "gateway-rendezvous".into(),
            json!("https://rv.example.org,https://rv2.example.org"),
        );
        let cfg = node_config(&tmp, &relay, &settings()).unwrap();
        assert_eq!(cfg["reach"]["relays"], json!(["https://r.example.org"]));
        assert_eq!(cfg["reach"]["rendezvous"].as_array().unwrap().len(), 2);
        // A relay URL that is itself a relay name is refused.
        let mut bad = relay.clone();
        bad.insert("gateway-relays".into(), json!(name));
        assert!(node_config(&tmp, &bad, &settings()).is_err());
        // Rendezvous-only (2026-12-07): no relays, the node punches with the public STUN set.
        let mut rv_only = relay.clone();
        rv_only.remove("gateway-relays");
        let cfg = node_config(&tmp, &rv_only, &settings()).unwrap();
        assert_eq!(cfg["reach"]["relays"], json!([]));
        assert_eq!(cfg["reach"]["punch"], json!(true));
        assert_eq!(cfg["reach"]["stun"].as_array().unwrap().len(), 4);
        // A relay name with neither relays nor rendezvous, or rendezvous for an ordinary URL, is refused.
        let mut bad = rv_only.clone();
        bad.remove("gateway-rendezvous");
        assert!(node_config(&tmp, &bad, &settings()).is_err());
        let mut bad = j.clone();
        bad.insert("gateway-rendezvous".into(), json!("https://rv.example.org"));
        assert!(node_config(&tmp, &bad, &settings()).is_err());
    }

    #[test]
    fn prepare_then_runner_env_round_trip() {
        let tmp = std::env::temp_dir().join(format!("nb4-prep-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let token = tmp.join("enroll_token");
        std::fs::write(&token, "secret-token").unwrap();
        let p = prepare(&tmp, &join_choices(&token), &settings()).unwrap();
        assert!(p.is_file());
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            !text.contains("secret-token"),
            "the token must never be copied into node.json"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(dir(&tmp)).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let env = runner_env(&tmp, &tmp.join("builtin").join("runner-work")).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("P2P_SANDBOX_GATEWAY_ID").as_deref(), Some("gw-1"));
        assert_eq!(get("P2P_SANDBOX_BACKEND").as_deref(), backend());
        assert!(get("P2P_SANDBOX_NATIVEBOX").unwrap().contains(BIN_DIR));
        assert_eq!(node_args(&tmp).unwrap()[0], "--config");
        // No packs yet: no packs setting. After an install (its lock file), the runner gets the folder.
        assert!(get("P2P_SANDBOX_PACKS_DIR").is_none() && !info(&tmp).packs);
        let (args, penv) = install_packs_command(&tmp).unwrap();
        assert_eq!(args, vec!["--install-packs".to_string()]);
        assert_eq!(penv[0].1, path_of(&packs_dir(&tmp)).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(packs_dir(&tmp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        std::fs::write(packs_dir(&tmp).join("packs.lock.json"), "{}").unwrap();
        let env = runner_env(&tmp, &tmp.join("builtin").join("runner-work")).unwrap();
        assert!(env
            .iter()
            .any(|(k, v)| k == "P2P_SANDBOX_PACKS_DIR" && *v == penv[0].1));
        assert!(info(&tmp).packs);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn info_reports_missing_programs() {
        let tmp = std::env::temp_dir().join(format!("nb4-info-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let i = info(&tmp);
        assert!(!i.programs_found && !i.prepared);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn sha_hex(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn exe(n: &str) -> String {
        if cfg!(windows) {
            format!("{n}.exe")
        } else {
            n.to_string()
        }
    }

    /// Writes an installer resources folder with the three programs (content = name + tag) and its SHA256SUMS.
    fn fake_res(root: &Path, tag: &str) -> PathBuf {
        let res = root.join(format!("res-{tag}"));
        std::fs::create_dir_all(&res).unwrap();
        let mut sums = String::new();
        for n in PROGRAMS {
            let body = format!("{n}-{tag}");
            std::fs::write(res.join(exe(n)), &body).unwrap();
            sums.push_str(&format!("{}  {}\n", sha_hex(body.as_bytes()), exe(n)));
        }
        std::fs::write(res.join(SUMS), sums).unwrap();
        res
    }

    #[test]
    fn sums_are_strict() {
        let h = "a".repeat(64);
        let good: String = PROGRAMS
            .iter()
            .map(|n| format!("{h}  {}\n", exe(n)))
            .collect();
        assert_eq!(parse_sums(&good).unwrap().len(), 3);
        // SECURITY: other names, paths, duplicates, short lists and bad hashes are refused (CWE-20, CWE-22).
        for bad in [
            good.replace(&exe("p2pnode"), "../p2pnode"),
            good.replace(&exe("p2pnode"), "evil"),
            good.replace(&format!("{h}  {}\n", exe("p2pnode")), ""),
            format!("{good}{h}  {}\n", exe("p2pnode")),
            good.replacen(&h, &"A".repeat(64), 1),
            good.replacen(&h, &"a".repeat(63), 1),
            good.replace("  ", " "),
        ] {
            assert!(parse_sums(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn installs_bundled_programs() {
        let root = std::env::temp_dir().join(format!("nb-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let setup = root.join("setup");
        std::fs::create_dir_all(&setup).unwrap();
        // No list: a development build, nothing happens.
        assert_eq!(
            install_bundled(&root.join("none"), &setup).unwrap(),
            InstallReport::default()
        );
        let v1 = fake_res(&root, "v1");
        let r = install_bundled(&v1, &setup).unwrap();
        assert_eq!(r.copied.len(), 3);
        assert!(info(&setup).programs_found);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(program(&setup, "p2pnode"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o700);
        }
        // Same again: nothing to copy.
        assert_eq!(
            install_bundled(&v1, &setup).unwrap(),
            InstallReport::default()
        );
        // The person's own p2psandbox is kept; the installer's p2pnode and p2p-nativebox are updated.
        std::fs::write(program(&setup, "p2psandbox"), b"my own build").unwrap();
        let v2 = fake_res(&root, "v2");
        let r = install_bundled(&v2, &setup).unwrap();
        assert_eq!(r.kept_own, vec![exe("p2psandbox")]);
        assert_eq!(r.copied.len(), 2);
        assert_eq!(
            std::fs::read(program(&setup, "p2pnode")).unwrap(),
            b"p2pnode-v2"
        );
        assert_eq!(
            std::fs::read(program(&setup, "p2psandbox")).unwrap(),
            b"my own build"
        );
        // SECURITY: a program that does not match the list stops the install and changes nothing (NIST SI-7).
        let v3 = fake_res(&root, "v3");
        std::fs::write(v3.join(exe("p2pnode")), b"tampered").unwrap();
        assert!(install_bundled(&v3, &setup).is_err());
        assert_eq!(
            std::fs::read(program(&setup, "p2pnode")).unwrap(),
            b"p2pnode-v2"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

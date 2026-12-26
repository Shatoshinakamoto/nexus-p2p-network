//! Config (NODE-SPEC section 10): same keys/defaults/validation as every other implementation.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const VERSION: &str = "0.1.0";
pub const HARD_MAX_MODELS: usize = 2;
const MODES: [&str; 5] = ["PUBLIC", "PRIVATE", "TRUSTED", "ADMIN_ONLY", "DISABLED"];

#[derive(Clone, Debug)]
pub struct Config {
    pub node_name: String,
    pub gateway_url: String,
    pub gateway_id: String,
    pub gateway_public_key_hex: String,
    pub identity_key_file: PathBuf,
    /// File holding the gateway enrollment token (sent on hello); empty = none.
    pub enroll_token_file: PathBuf,
    /// JSON file holding the capability record v1 (NODE-SPEC section 10); empty = none.
    pub platform_file: PathBuf,
    /// Unix socket of the p2psandbox runner (docs/features/sandbox-runner.md); empty (default) refuses every
    /// run_job. An absolute path of at most 100 bytes, normalised; Unix hosts only.
    pub sandbox_socket: String,
    pub ollama_url: String,
    /// Permit a public (non-local) Ollama, https only (NODE-SPEC 10.1). Default false.
    pub ollama_allow_remote: bool,
    pub mode: String,
    pub max_loaded_models: usize,
    pub allowed_models: Vec<String>,
    pub allow_pull: bool,
    /// Disk the installed models may use when `allow_pull` downloads one, in GB (NODE-SPEC 4.1). 0 (default) = no
    /// quota, so every pull is refused.
    pub max_model_disk_gb: f64,
    /// Re-load one allowed, already-installed model when Ollama has none loaded (never pulls).
    pub auto_load: bool,
    /// Serve requests that came from the public network (command origin `public_network`). Default false:
    /// such commands are refused with `origin_denied` (docs/features/decentralized-network-design.md 4.1).
    pub serve_public_network: bool,
    /// Serve work sent by the P2P-AI master gateway (command origin `master`, ADR-032 M5). Default true (opt-out);
    /// with false such commands are refused with `origin_denied`.
    pub serve_master: bool,
    pub discovery: crate::discovery::DiscoveryConfig,
    pub max_context_tokens: f64,
    pub max_gpu_util_pct: f64,
    pub max_cpu_util_pct: f64,
    pub max_temp_c: f64,
    /// NODE-SPEC 4 resource admission: RAM use above this refuses loads and jobs (1..=100, default 95).
    pub max_ram_util_pct: f64,
    pub heartbeat_interval_s: f64,
    pub rate_limit_per_min: u32,
    pub max_concurrent_jobs: usize,
    pub compress_min_bytes: usize,
    pub compress_results: bool,
    pub max_decompressed_bytes: usize,
    pub max_prompt_bytes: usize,
    /// Output-token cap per job (NODE-SPEC 7): 1..=MAX_OUTPUT_TOKENS_CAP, default 4096.
    pub max_output_tokens: u64,
    pub status_listen: String,
    pub hw_cpu_cores: usize,
    pub hw_ram_gb: f64,
    pub hw_gpu_vram_gb: Vec<f64>,
    pub hw_gpu_vendors: Vec<String>,
    /// `hardware.gpus[].model` overrides, same order as `hw_gpu_vram_gb` ("" when not given).
    pub hw_gpu_models: Vec<String>,
    /// Gateway TLS settings (`tls{ca_file, client_cert_file, client_key_file, pin_sha256}`); see `crate::tls`.
    pub tls: crate::tls::TlsSettings,
    /// Idle-time self-training (`self_training{...}`, ADR-023): off by default; see `crate::selftrain`.
    pub self_training: crate::selftrain::SelfTraining,
}

/// Highest accepted `max_output_tokens`: far above any model's context, low enough to stop typos.
pub const MAX_OUTPUT_TOKENS_CAP: u64 = 1_048_576;

/// Reads `max_output_tokens` (NODE-SPEC 7). SECURITY: a whole number in range only, so a typo ("4096", true, 0,
/// 1.5) cannot lift or disable the output cap (CWE-770, CWE-1287).
fn output_cap(v: &Value) -> Result<u64, String> {
    let n = f(v, "max_output_tokens", 4096.0)?;
    if n.fract() != 0.0 || !(1.0..=MAX_OUTPUT_TOKENS_CAP as f64).contains(&n) {
        return Err(format!(
            "max_output_tokens must be a whole number from 1 to {MAX_OUTPUT_TOKENS_CAP}"
        ));
    }
    Ok(n as u64)
}

/// Reads and checks `sandbox_socket` (the p2psandbox runner's Unix socket).
///
/// SECURITY: empty (default) refuses every run_job (NIST CM-7). Otherwise an absolute path of at most 100 bytes (the
/// sun_path limit) without NUL, lexically normalised like Python's os.path.normpath, so a relative path cannot
/// resolve against an unexpected working directory (CWE-73). Refused on non-Unix hosts, where no runner can be
/// reached, instead of being silently ignored (fail closed).
fn sandbox_socket(v: &Value) -> Result<String, String> {
    let p = s(v, "sandbox_socket", "")?;
    if p.is_empty() {
        return Ok(p);
    }
    if !p.starts_with('/') || p.len() > 100 || p.contains('\0') {
        return Err("sandbox_socket must be an absolute path of at most 100 bytes".into());
    }
    if !cfg!(unix) {
        return Err("sandbox_socket needs a Unix host".into());
    }
    let mut parts: Vec<&str> = vec![];
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

fn get<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}
fn s(v: &Value, k: &str, d: &str) -> Result<String, String> {
    match get(v, k) {
        None => Ok(d.to_string()),
        Some(x) => x
            .as_str()
            .map(|x| x.to_string())
            .ok_or(format!("{k} must be a string")),
    }
}
fn f(v: &Value, k: &str, d: f64) -> Result<f64, String> {
    match get(v, k) {
        None => Ok(d),
        Some(x) => x.as_f64().ok_or(format!("{k} must be a number")),
    }
}
fn b(v: &Value, k: &str, d: bool) -> Result<bool, String> {
    match get(v, k) {
        None => Ok(d),
        Some(x) => x.as_bool().ok_or(format!("{k} must be a boolean")),
    }
}

/// Reads the `discovery*` keys and validates them. SECURITY: strict types (CWE-20).
fn discovery_cfg(v: &Value) -> Result<crate::discovery::DiscoveryConfig, String> {
    let list = |k: &str| -> Result<Vec<String>, String> {
        match get(v, k) {
            None => Ok(vec![]),
            Some(Value::Array(a)) => a
                .iter()
                .map(|x| {
                    x.as_str()
                        .map(String::from)
                        .ok_or(format!("{k} must list strings"))
                })
                .collect(),
            _ => Err(format!("{k} must be a list")),
        }
    };
    let probes = f(v, "discovery_probes", 5.0)?;
    let c = crate::discovery::DiscoveryConfig {
        mode: s(v, "discovery", "off")?,
        directories: list("discovery_directories")?,
        denylist: list("discovery_denylist")?,
        allow_regions: list("discovery_allow_regions")?,
        require_terms: b(v, "discovery_require_terms", false)?,
        probes: if probes.fract() == 0.0 && (0.0..=1000.0).contains(&probes) {
            probes as usize
        } else {
            0
        },
    };
    crate::discovery::validate_config(&c)?;
    Ok(c)
}

/// Reads the `tls` block. SECURITY: every value must be a string; the pin is normalised and checked here, so a
/// typo fails at start instead of silently disabling pinning (fail closed, CWE-1287).
fn tls_settings(v: &Value) -> Result<crate::tls::TlsSettings, String> {
    let t = match get(v, "tls") {
        None => return Ok(Default::default()),
        Some(t) if t.is_object() => t,
        Some(_) => return Err("tls must be an object".into()),
    };
    Ok(crate::tls::TlsSettings {
        ca_file: PathBuf::from(s(t, "ca_file", "").map_err(|e| format!("tls.{e}"))?),
        client_cert_file: PathBuf::from(
            s(t, "client_cert_file", "").map_err(|e| format!("tls.{e}"))?,
        ),
        client_key_file: PathBuf::from(
            s(t, "client_key_file", "").map_err(|e| format!("tls.{e}"))?,
        ),
        pin_sha256: crate::tls::normalize_pin(
            &s(t, "pin_sha256", "").map_err(|e| format!("tls.{e}"))?,
        )?,
    })
}

/// Parses and validates a config. TLS settings are validated here; their files are read when the node starts.
pub fn parse(text: &str) -> Result<Config, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "invalid json".to_string())?;
    if !v.is_object() {
        return Err("config must be an object".into());
    }
    let tls = tls_settings(&v)?;
    // SECURITY: the block is checked whether or not it is enabled; any problem stops the node at start-up (CWE-1287).
    let self_training = crate::selftrain::parse_block(get(&v, "self_training"))?;
    let hw = get(&v, "hardware").cloned().unwrap_or(json!({}));
    let mut c = Config {
        node_name: s(&v, "node_name", "")?,
        gateway_url: s(&v, "gateway_url", "")?,
        gateway_id: s(&v, "gateway_id", "")?,
        gateway_public_key_hex: s(&v, "gateway_public_key_hex", "")?.to_lowercase(),
        identity_key_file: PathBuf::from(s(&v, "identity_key_file", "node.key")?),
        enroll_token_file: PathBuf::from(s(&v, "enroll_token_file", "")?),
        platform_file: PathBuf::from(s(&v, "platform_file", "")?),
        sandbox_socket: sandbox_socket(&v)?,
        ollama_url: s(&v, "ollama_url", "http://127.0.0.1:11434")?,
        ollama_allow_remote: b(&v, "ollama_allow_remote", false)?,
        mode: s(&v, "mode", "PUBLIC")?,
        max_loaded_models: f(&v, "max_loaded_models", 2.0)?.max(-1.0) as i64 as usize,
        allowed_models: match get(&v, "allowed_models") {
            None => vec![],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect(),
            _ => return Err("allowed_models must be a list".into()),
        },
        allow_pull: b(&v, "allow_pull", false)?,
        max_model_disk_gb: f(&v, "max_model_disk_gb", 0.0)?,
        auto_load: b(&v, "auto_load", false)?,
        // SECURITY: strict boolean (`b` refuses strings), so "true" cannot turn the opt-in on (CWE-20).
        serve_public_network: b(&v, "serve_public_network", false)?,
        // SECURITY: strict boolean for the master opt-out too (ADR-032, CWE-20).
        serve_master: b(&v, "serve_master", false)?,
        discovery: discovery_cfg(&v)?,
        max_context_tokens: f(&v, "max_context_tokens", 8192.0)?,
        max_gpu_util_pct: f(&v, "max_gpu_util_pct", 95.0)?,
        max_cpu_util_pct: f(&v, "max_cpu_util_pct", 95.0)?,
        max_temp_c: f(&v, "max_temp_c", 85.0)?,
        max_ram_util_pct: f(&v, "max_ram_util_pct", 95.0)?,
        heartbeat_interval_s: f(&v, "heartbeat_interval_s", 5.0)?,
        rate_limit_per_min: f(&v, "rate_limit_per_min", 60.0)? as u32,
        max_concurrent_jobs: f(&v, "max_concurrent_jobs", 2.0)? as usize,
        compress_min_bytes: f(&v, "compress_min_bytes", 1024.0)? as usize,
        compress_results: b(&v, "compress_results", true)?,
        max_decompressed_bytes: f(&v, "max_decompressed_bytes", 16.0 * 1024.0 * 1024.0)? as usize,
        max_prompt_bytes: f(&v, "max_prompt_bytes", 1024.0 * 1024.0)? as usize,
        max_output_tokens: output_cap(&v)?,
        status_listen: s(&v, "status_listen", "127.0.0.1:8081")?,
        hw_cpu_cores: f(&hw, "cpu_cores", 0.0)? as usize,
        hw_ram_gb: f(&hw, "ram_gb", 0.0)?,
        hw_gpu_vendors: hw
            .get("gpus")
            .and_then(|g| g.as_array())
            .map(|a| {
                a.iter()
                    .map(|g| {
                        g.get("vendor")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default(),
        tls,
        self_training,
        hw_gpu_models: hw
            .get("gpus")
            .and_then(|g| g.as_array())
            .map(|a| {
                a.iter()
                    .map(|g| {
                        g.get("model")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default(),
        hw_gpu_vram_gb: hw
            .get("gpus")
            .and_then(|g| g.as_array())
            .map(|a| {
                a.iter()
                    .map(|g| g.get("vram_gb").and_then(|x| x.as_f64()).unwrap_or(0.0))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let auto = c.discovery.mode == "auto";
    if auto {
        // SECURITY: auto mode joins discovered open gateways tokenless; a fixed gateway or token must not be set, so no
        // credential can reach a gateway the operator did not name (CWE-522).
        if c.node_name.is_empty() {
            return Err("node_name is required".into());
        }
        if !c.gateway_url.is_empty()
            || !c.gateway_id.is_empty()
            || !c.gateway_public_key_hex.is_empty()
            || !c.enroll_token_file.as_os_str().is_empty()
        {
            return Err("gateway_url, gateway_id, gateway_public_key_hex and enroll_token_file must be empty when discovery is auto".into());
        }
    } else {
        if c.node_name.is_empty() || c.gateway_url.is_empty() || c.gateway_id.is_empty() {
            return Err("node_name, gateway_url and gateway_id are required".into());
        }
        if !(c.gateway_url.starts_with("http://") || c.gateway_url.starts_with("https://")) {
            return Err("gateway_url must be http(s)".into());
        }
    }
    // SECURITY: 1..=100 only; 0 would refuse every load and job, and above 100 would silently disable the RAM check
    // that refuses gateway overcommit (NODE-SPEC section 4; CWE-1287, CWE-770). 100 turns it off on purpose.
    if !(1.0..=100.0).contains(&c.max_ram_util_pct) {
        return Err("max_ram_util_pct must be a number from 1 to 100".into());
    }
    // SECURITY: never negative. A value no reading reaches (above 100 %, above 110 degrees C) used to switch the check
    // off without a word (CWE-1284, CWE-770); it becomes the bound and is reported, so a node with such a file still
    // starts after an update. 100 % stays the way to switch a check off.
    for (k, val, top) in [
        ("max_cpu_util_pct", &mut c.max_cpu_util_pct, 100.0),
        ("max_gpu_util_pct", &mut c.max_gpu_util_pct, 100.0),
        ("max_temp_c", &mut c.max_temp_c, 110.0),
    ] {
        if val.is_nan() || *val < 0.0 {
            return Err(format!("{k} must be a number from 0 to {top}"));
        }
        if *val > top {
            eprintln!("config: {k} is above {top}, which no reading reaches; using {top}. Please correct the config file.");
            *val = top;
        }
    }
    // SECURITY: the model disk quota bounds what a gateway can make the node download (NODE-SPEC section 4.1;
    // CWE-400, CWE-770). `f` already refuses strings and booleans; the range refuses negatives and typos far above
    // any disk. 0 = no quota, so pulls are refused (deny by default).
    if !(0.0..=crate::pull_quota::MAX_MODEL_DISK_GB).contains(&c.max_model_disk_gb) {
        return Err(format!(
            "max_model_disk_gb must be a number from 0 to {}",
            crate::pull_quota::MAX_MODEL_DISK_GB
        ));
    }
    // SECURITY: TLS settings on a plain-HTTP gateway would be silently ignored; refuse instead (fail closed).
    if !auto && c.tls.any() && !c.gateway_url.starts_with("https://") {
        return Err("tls.* is set but gateway_url is not https://".into());
    }
    if !c.tls.client_key_file.as_os_str().is_empty()
        && c.tls.client_cert_file.as_os_str().is_empty()
    {
        return Err("tls.client_key_file needs tls.client_cert_file".into());
    }
    // SECURITY: NODE-SPEC 10.1 ollama_url policy; refuse metadata/remote endpoints at startup (CWE-918).
    crate::netpolicy::check_url(&c.ollama_url, c.ollama_allow_remote)?;
    if !auto
        && (c.gateway_public_key_hex.len() != 64
            || !c
                .gateway_public_key_hex
                .chars()
                .all(|x| matches!(x, '0'..='9' | 'a'..='f')))
    {
        return Err("gateway_public_key_hex must be 64 hex chars".into());
    }
    if !MODES.contains(&c.mode.as_str()) {
        return Err("mode invalid".into());
    }
    if get(&v, "max_loaded_models")
        .and_then(|x| x.as_f64())
        .is_some_and(|x| x < 0.0)
    {
        return Err("max_loaded_models must be >= 0".into());
    }
    for (k, val) in [
        ("max_context_tokens", c.max_context_tokens),
        ("rate_limit_per_min", c.rate_limit_per_min as f64),
        ("max_concurrent_jobs", c.max_concurrent_jobs as f64),
        ("compress_min_bytes", c.compress_min_bytes as f64),
        ("max_decompressed_bytes", c.max_decompressed_bytes as f64),
        ("max_prompt_bytes", c.max_prompt_bytes as f64),
        ("heartbeat_interval_s", c.heartbeat_interval_s),
    ] {
        if val <= 0.0 {
            return Err(format!("{k} must be > 0"));
        }
    }
    Ok(c)
}

/// Reads the gateway enrollment token from `path` (config `enroll_token_file`); "" when empty.
///
/// Security: the token is a secret, so it lives in its own file (e.g. a Docker secret), never in
/// the JSON config (CWE-798). It must be 16-512 visible ASCII characters, which also keeps it out
/// of header injection (CWE-113). Fails closed.
pub fn read_enroll_token(path: &Path) -> Result<String, String> {
    if path.as_os_str().is_empty() {
        return Ok(String::new());
    }
    let text =
        std::fs::read_to_string(path).map_err(|_| "cannot read enroll_token_file".to_string())?;
    let tok = text.trim();
    if !(16..=512).contains(&tok.len()) || !tok.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("enroll_token_file must contain a 16-512 character token".into());
    }
    Ok(tok.to_string())
}

/// Upper bound on the size of `platform_file` (NODE-SPEC section 10).
pub const MAX_PLATFORM_BYTES: u64 = 16384;

/// Reads the capability record v1 from `path` (config `platform_file`); `None` when empty.
///
/// The record is sent as `platform` in capabilities. Only its shape is checked here (a JSON
/// object whose `capabilities_version` is 1): it is a routing hint the gateway validates field
/// by field.
///
/// Security: at most 16384 bytes are read (CWE-770); any problem is a config error, so the node
/// fails closed at start-up (CWE-20).
pub fn read_platform(path: &Path) -> Result<Option<Value>, String> {
    use std::io::Read;
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot read platform_file".to_string())?;
    let mut data = Vec::new();
    // SECURITY: read one byte past the limit so an oversized file is detected without reading
    // all of it into memory (CWE-770).
    file.take(MAX_PLATFORM_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read platform_file".to_string())?;
    if data.len() as u64 > MAX_PLATFORM_BYTES {
        return Err("platform_file is larger than 16384 bytes".into());
    }
    let rec: Value = serde_json::from_slice(&data)
        .map_err(|_| "platform_file must hold a JSON object".to_string())?;
    if !rec.is_object() {
        return Err("platform_file must hold a JSON object".into());
    }
    if rec.get("capabilities_version").and_then(Value::as_f64) != Some(1.0) {
        return Err("platform_file capabilities_version must be 1".into());
    }
    Ok(Some(rec))
}

pub fn load(file: Option<&str>) -> Result<Config, String> {
    let p = match file {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => std::env::var("P2P_NODE_CONFIG")
            .map_err(|_| "--config or P2P_NODE_CONFIG required".to_string())?,
    };
    let text = std::fs::read_to_string(&p).map_err(|_| "cannot read config".to_string())?;
    let mut c = parse(&text)?;
    if !c.identity_key_file.is_absolute() {
        let base = Path::new(&p)
            .canonicalize()
            .ok()
            .and_then(|x| x.parent().map(|y| y.to_path_buf()))
            .unwrap_or_default();
        c.identity_key_file = base.join(&c.identity_key_file);
    }
    if !c.enroll_token_file.as_os_str().is_empty() && !c.enroll_token_file.is_absolute() {
        let base = Path::new(&p)
            .canonicalize()
            .ok()
            .and_then(|x| x.parent().map(|y| y.to_path_buf()))
            .unwrap_or_default();
        c.enroll_token_file = base.join(&c.enroll_token_file);
    }
    // TLS files and the platform file resolve next to node.json, like the identity key.
    let base = Path::new(&p)
        .canonicalize()
        .ok()
        .and_then(|x| x.parent().map(|y| y.to_path_buf()))
        .unwrap_or_default();
    c.tls.resolve_relative(&base);
    if !c.platform_file.as_os_str().is_empty() && !c.platform_file.is_absolute() {
        c.platform_file = base.join(&c.platform_file);
    }
    Ok(c)
}

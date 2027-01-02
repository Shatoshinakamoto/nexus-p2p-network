//! admin -- the gateway's node approval API, for the desktop app's Gateway view (phase 2;
//! docs/features/node-approval.md, docs/restructure/desktop-app.md section 4).
//!
//! Purpose: a gateway that serves other people's nodes gives a new node no work until its operator approves it. This
//! module lists the attached nodes and approves or revokes one, through the gateway's documented admin API on this
//! machine (`https://127.0.0.1:<GATEWAY_API_PORT>`, default 8080):
//!
//! | Call | Endpoint |
//! |---|---|
//! | [`Admin::attached`] | `GET /v1/admin/nodes/attached` |
//! | [`Admin::approve`] | `POST /v1/admin/nodes/approve` `{peer_id, trust?}` (limits default to the node's current claim) |
//! | [`Admin::revoke`] | `DELETE /v1/admin/nodes/approved/{peer_id}` |
//!
//! Inputs and trust boundaries: the setup folder (admin key `secrets/admin_key`, CA `tls/ca/ca.pem`, `.env`), the
//! peer id and trust level from the webview (untrusted, allow-listed here), and the gateway's answers (parsed into
//! fixed types, size-capped; node names and models are claims made by other people's nodes and are shown as text).
//! Security: TLS to the stack's own CA only, with no system roots, no proxy and a timeout (NIST SC-8, CWE-295);
//! the admin key goes only in the Authorization header, never into an error, a log or the webview (CWE-522,
//! CWE-532); the peer id must be 40 lowercase hex and the trust level one of three words (CWE-20); answers are read
//! up to 1 MiB (CWE-400); errors name the problem, never a key or a body (CWE-209).
//! Dependencies: ureq (small blocking HTTP client) with rustls and its ring provider; see Cargo.toml.

use serde::Deserialize;
use serde_json::json;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Largest answer read from the gateway. SECURITY: bounds memory (CWE-400).
const MAX_BODY: u64 = 1 << 20;
/// Largest admin key or CA file read. SECURITY: bounds memory (CWE-400).
const MAX_FILE: u64 = 64 << 10;
/// The trust levels the gateway accepts (docs/features/gateway-trust-levels.md).
pub const TRUST_LEVELS: [&str; 3] = ["private", "trusted", "public"];

/// Why an admin call failed. Never carries the admin key or the answer's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// The setup folder lacks what the call needs; the text says what.
    Setup(&'static str),
    /// A value from the webview has the wrong shape.
    Invalid(&'static str),
    /// The gateway did not answer (not started, wrong port, TLS refused).
    Unreachable,
    /// The gateway answered with an error status; the text explains the common ones.
    Status(u16),
    /// The answer was not the expected JSON.
    Answer,
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminError::Setup(what) => write!(f, "{what}"),
            AdminError::Invalid(what) => write!(f, "{what}"),
            AdminError::Unreachable => write!(
                f,
                "the gateway does not answer on this computer; press Start, wait a moment and try again"
            ),
            AdminError::Status(401) | AdminError::Status(403) => {
                write!(f, "the gateway refused this setup's admin key")
            }
            AdminError::Status(404) => write!(
                f,
                "the gateway does not know that node approval (is this a Gateway setup that serves nodes?)"
            ),
            AdminError::Status(409) => write!(
                f,
                "node approval is off on this gateway; set up again with the Gateway role"
            ),
            AdminError::Status(503) => write!(
                f,
                "the gateway could not save the approval; nothing changed, try again"
            ),
            AdminError::Status(s) => write!(f, "the gateway answered with HTTP {s}"),
            AdminError::Answer => write!(f, "the gateway's answer could not be read"),
        }
    }
}

impl std::error::Error for AdminError {}

/// What a node says about its hardware (claims, not facts; the approval pins them as limits).
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize, PartialEq)]
pub struct Claimed {
    #[serde(default)]
    pub vram_gb: f64,
    #[serde(default)]
    pub ram_gb: f64,
    #[serde(default)]
    pub cpu_cores: f64,
}

/// One attached node as the Gateway view shows it.
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct AttachedNode {
    pub peer_id: String,
    #[serde(default)]
    pub node_name: String,
    #[serde(default)]
    pub routed: bool,
    /// None when the gateway does not require approval.
    #[serde(default)]
    pub approved: Option<bool>,
    #[serde(default)]
    pub claimed: Claimed,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub last_seen_s: f64,
}

/// The answer of `GET /v1/admin/nodes/attached`, reduced to what the view needs.
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct Attached {
    #[serde(default)]
    pub approval_required: bool,
    #[serde(default)]
    pub nodes: Vec<AttachedNode>,
}

/// True for a gateway peer id: 40 lowercase hex (the gateway's `peerIDRe`).
pub fn peer_id_ok(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses the attached-nodes answer and keeps only well-formed entries.
///
/// SECURITY: node names and models are other people's claims; they are cut to a bounded length here and the view
/// shows them with textContent only (CWE-79, CWE-400). An entry with a malformed peer id is dropped, so no action can
/// be offered for it (CWE-20).
pub fn parse_attached(body: &str) -> Result<Attached, AdminError> {
    let mut a: Attached = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    a.nodes.retain(|n| peer_id_ok(&n.peer_id));
    a.nodes.truncate(1024);
    for n in &mut a.nodes {
        n.node_name = n
            .node_name
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        n.models.truncate(32);
        for m in &mut n.models {
            *m = m.chars().filter(|c| !c.is_control()).take(120).collect();
        }
    }
    Ok(a)
}

/// The JSON body of an approval. `trust` must be one of [`TRUST_LEVELS`] or absent (the gateway's default).
pub fn approve_body(peer_id: &str, trust: Option<&str>) -> Result<String, AdminError> {
    if !peer_id_ok(peer_id) {
        return Err(AdminError::Invalid("that is not a node's peer id"));
    }
    let mut b = json!({ "peer_id": peer_id });
    if let Some(t) = trust {
        if !TRUST_LEVELS.contains(&t) {
            return Err(AdminError::Invalid(
                "the trust level must be private, trusted or public",
            ));
        }
        b["trust"] = json!(t);
    }
    Ok(b.to_string())
}

fn read_small(path: &Path, missing: &'static str) -> Result<String, AdminError> {
    // SECURITY: a regular file of bounded size, not a link (CWE-59, CWE-400).
    let meta = std::fs::symlink_metadata(path).map_err(|_| AdminError::Setup(missing))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(AdminError::Setup(missing));
    }
    std::fs::read_to_string(path).map_err(|_| AdminError::Setup(missing))
}

/// The HTTPS client for this stack's gateway on 127.0.0.1, and its base URL, from a setup folder and its `.env`.
///
/// Shared by [`Admin::from_setup`] and the account check ([`crate::account`]), so both trust only the stack's CA.
/// Security: the TLS roots are only `tls/ca/ca.pem`, no proxy, HTTPS only, no redirects, 10 s (NIST SC-8, CWE-295).
pub(crate) fn stack_client(dir: &Path, env: &str) -> Result<(String, ureq::Agent), AdminError> {
    let ca = read_small(
        &dir.join("tls").join("ca").join("ca.pem"),
        "the stack's CA certificate (tls/ca/ca.pem) is missing",
    )?;
    let cert = ureq::tls::Certificate::from_pem(ca.as_bytes())
        .map_err(|_| AdminError::Setup("the stack's CA certificate (tls/ca/ca.pem) is not valid"))?
        .to_owned();
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(vec![cert])))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .https_only(true)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .build()
        .into();
    Ok((format!("https://127.0.0.1:{}", api_port(env)), agent))
}

/// Reads the setup's `.env` (bounded, not a link), for callers outside this module.
pub(crate) fn read_env(dir: &Path) -> Result<String, AdminError> {
    read_small(
        &dir.join(".env"),
        "this folder has no gateway setup yet; run Set up with the Gateway role first",
    )
}

/// The API port from `.env` (`GATEWAY_API_PORT`), or 8080 when it is not set.
pub fn api_port(env: &str) -> u16 {
    // The last line wins, as in Compose's .env reading.
    env.lines()
        .rev()
        .filter_map(|l| l.strip_prefix("GATEWAY_API_PORT="))
        .filter_map(|v| v.trim().parse::<u16>().ok())
        .find(|p| *p > 0)
        .unwrap_or(8080)
}

/// A client for one gateway's admin API on this machine. Holds the admin key; its `Debug` never shows it.
pub struct Admin {
    base: String,
    key: String,
    agent: ureq::Agent,
}

impl fmt::Debug for Admin {
    // SECURITY: the admin key is never printed (CWE-532).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admin")
            .field("base", &self.base)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Admin {
    /// Builds a client from a gateway's setup folder (`dir`, absolute, checked by the caller).
    ///
    /// Reads `secrets/admin_key`, `tls/ca/ca.pem` and the API port from `.env`.
    /// Security: the TLS roots are only this stack's CA, so no other certificate is accepted, and no proxy from the
    /// environment is used, so the admin key goes to 127.0.0.1 only (NIST SC-8, CWE-295, CWE-522).
    pub fn from_setup(dir: &Path) -> Result<Admin, AdminError> {
        let env = read_small(
            &dir.join(".env"),
            "this folder has no gateway setup yet; run Set up with the Gateway role first",
        )?;
        let key = read_small(
            &dir.join("secrets").join("admin_key"),
            "the admin key (secrets/admin_key) is missing",
        )?
        .trim()
        .to_string();
        if key.len() < 16 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(AdminError::Setup(
                "the admin key (secrets/admin_key) is not valid",
            ));
        }
        let (base, agent) = stack_client(dir, &env)?;
        Ok(Admin { base, key, agent })
    }

    /// Sends one request and returns the answer's body when the status is 2xx.
    pub(crate) fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
    ) -> Result<String, AdminError> {
        let url = format!("{}{}", self.base, path);
        let auth = format!("Bearer {}", self.key);
        let res = match (method, body) {
            ("GET", _) => self.agent.get(&url).header("Authorization", &auth).call(),
            ("DELETE", _) => self
                .agent
                .delete(&url)
                .header("Authorization", &auth)
                .call(),
            // PUT: the operator sign-in hand-off (operator::store, NR-18).
            ("PUT", Some(b)) => self
                .agent
                .put(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(b),
            // PATCH: a user key's limits (keys::update, redesign R2).
            ("PATCH", Some(b)) => self
                .agent
                .patch(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(b),
            (_, Some(b)) => self
                .agent
                .post(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(b),
            _ => return Err(AdminError::Answer),
        };
        // SECURITY: transport errors are reduced to one message; they could quote the URL but never the key, and
        // the details stay out of the webview anyway (CWE-209).
        let mut res = res.map_err(|_| AdminError::Unreachable)?;
        let status = res.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(AdminError::Status(status));
        }
        res.body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|_| AdminError::Answer)
    }

    /// Sends one long-running POST (a model pull, [`crate::control::pull_model`]) and returns the status and body
    /// when the status is 2xx or one of `accept` (for a pull, 502 still carries every target's result).
    ///
    /// `timeout` replaces the agent's 10 s limit for this one request only.
    /// Security: the same agent, so the same TLS roots, no proxy and no redirects (NIST SC-8, CWE-295); the body is
    /// still capped at `MAX_BODY` (CWE-400); any other status becomes [`AdminError::Status`] without its body
    /// (CWE-209).
    pub(crate) fn post_long(
        &self,
        path: &str,
        body: String,
        timeout: Duration,
        accept: &[u16],
    ) -> Result<(u16, String), AdminError> {
        let url = format!("{}{}", self.base, path);
        let auth = format!("Bearer {}", self.key);
        let res = self
            .agent
            .post(&url)
            .config()
            .timeout_global(Some(timeout))
            .build()
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .send(body);
        // SECURITY: one message for every transport error (CWE-209).
        let mut res = res.map_err(|_| AdminError::Unreachable)?;
        let status = res.status().as_u16();
        if !(200..300).contains(&status) && !accept.contains(&status) {
            return Err(AdminError::Status(status));
        }
        let text = res
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|_| AdminError::Answer)?;
        Ok((status, text))
    }

    /// Lists the nodes attached to this gateway, with their claims and approval state.
    pub fn attached(&self) -> Result<Attached, AdminError> {
        parse_attached(&self.send("GET", "/v1/admin/nodes/attached", None)?)
    }

    /// Approves a node by peer id, with its current claims as limits and an optional trust level.
    pub fn approve(&self, peer_id: &str, trust: Option<&str>) -> Result<(), AdminError> {
        let body = approve_body(peer_id, trust)?;
        self.send("POST", "/v1/admin/nodes/approve", Some(body))
            .map(|_| ())
    }

    /// Revokes a node's approval; it stops getting work at once.
    pub fn revoke(&self, peer_id: &str) -> Result<(), AdminError> {
        if !peer_id_ok(peer_id) {
            return Err(AdminError::Invalid("that is not a node's peer id"));
        }
        self.send(
            "DELETE",
            &format!("/v1/admin/nodes/approved/{peer_id}"),
            None,
        )
        .map(|_| ())
    }

    /// Dispatches a Wave N4/N7 WaitDAG or governance request while keeping `self.key` private to `admin`.
    /// Security: hardcodes `allow_http_loopback = false` so production calls strictly require HTTPS loopback (`CWE-918`).
    pub(crate) fn call_wait_dag(
        &self,
        method: &str,
        route_path: &str,
        body: Option<String>,
    ) -> Result<crate::wait_dag::GatewayHttpReply, crate::wait_dag::WaitDagError> {
        self.call_wait_dag_with_limit(
            method,
            route_path,
            body,
            crate::wait_dag::MAX_BODY_BYTES,
        )
    }

    /// Dispatches an allowlisted gateway request with an explicit response byte ceiling while keeping `self.key` private.
    /// Security: hardcodes `allow_http_loopback = false` so production calls strictly require HTTPS loopback (`CWE-918`).
    pub(crate) fn call_wait_dag_with_limit(
        &self,
        method: &str,
        route_path: &str,
        body: Option<String>,
        max_resp_bytes: usize,
    ) -> Result<crate::wait_dag::GatewayHttpReply, crate::wait_dag::WaitDagError> {
        crate::wait_dag::send_with_agent_with_limit(
            &self.agent,
            &self.base,
            &self.key,
            method,
            route_path,
            body,
            false,
            max_resp_bytes,
        )
    }
}

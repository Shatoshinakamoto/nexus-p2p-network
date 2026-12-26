//! master_list -- the P2P-AI-Stuns list signed by the master gateway (ADR-032 phase 5,
//! docs/features/p2p-ai-stuns.md): fetch `GET /v1/stuns` from the master registry, verify it under the pinned root key,
//! and hand the Connectivity and Setup pages the servers it lists.
//!
//! The document format is the master registry's (the private master repository, `master/registry/src/signed.ts`, `verifyMasterList`):
//!
//! ```text
//! { "list": {"v":1,"kind":"stuns_list","issued_at":N,"expires_at":N,"items":[{"host":..,"port":..,"operator":..}]},
//!   "sig":  base64 Ed25519 by the ONLINE key over "P2PMASTER-LIST-V1\n" + canonical(list),
//!   "cert": {"v":1,"kind":"online_key_cert","online_public_key":b64,"not_before":N,"not_after":N},
//!   "cert_sig": base64 Ed25519 by the ROOT key over "P2PMASTER-CERT-V1\n" + canonical(cert) }
//! ```
//!
//! Canonical JSON (decentralized/protocol canonical.ts): object keys sorted by their UTF-8 bytes, no spaces, integers
//! only, strings escaped as JSON.stringify does (serde_json escapes the same characters the same way).
//!
//! Inputs and trust boundaries: the `.env` of the setup folder (the operator's file: `P2P_MASTER`,
//! `P2P_MASTER_REGISTRY_URL`, `P2P_MASTER_ROOT_KEYS`, all allow-list checked) and the registry's answer, which is
//! untrusted until [`verify_master_list`] accepts it.
//! Security:
//!   - Two-level keys: only the pinned ROOT keys are trusted; they vouch for a short-lived online key (at most 120
//!     days), which signs lists that live at most one hour (NIST SP 800-57, CWE-294, CWE-347). Every signature has a
//!     domain prefix, so one kind cannot pass as another (CWE-345).
//!   - Strict parse: duplicate keys, floats and unsafe integers are refused before anything is checked (CWE-694,
//!     CWE-20); the body is capped at 1 MiB (CWE-400); each listed server is shape-checked again and bad entries are
//!     dropped (fail closed per entry, CWE-636).
//!   - Opt-out honoured: with `P2P_MASTER=off` nothing is fetched (ADR-032 M1). With no registry address or root key
//!     (the default until a release ships them, M7) nothing is fetched either.
//!   - Transport: https with verified certificates (webpki roots), no redirects, 10 s timeout. Plain http only for a
//!     loopback registry (127.0.0.1, localhost) in a local test: INSECURE — DEV ONLY.
//!   - Errors shown to the person are fixed texts, never the registry's own words (CWE-117, CWE-209).
//!
//! Dependencies: serde, serde_json, regex, base64 and ureq (already in the crate) and ring 0.17 for Ed25519
//! verification (already locked: it is ureq's rustls provider, so the app gains no new crate).

use base64::Engine as _;
use regex::Regex;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::{Map, Number, Value};
use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

/// Domain prefixes of the master's signatures (signed.ts CERT_PREFIX, LIST_PREFIX).
pub const CERT_PREFIX: &str = "P2PMASTER-CERT-V1\n";
pub const LIST_PREFIX: &str = "P2PMASTER-LIST-V1\n";
/// Longest online-key certificate (days) and list life (seconds), as the registry enforces.
pub const MAX_CERT_DAYS: i64 = 120;
pub const LIST_LIFETIME_S: i64 = 3600;
/// Largest answer read from the registry. SECURITY: bounded memory (CWE-400).
pub const MAX_BODY: u64 = 1 << 20;
/// Most servers shown (the registry lists at most 16).
pub const MAX_SERVERS: usize = 16;

/// The master registry a release builds in (ADR-032 M7). Empty until phase 6 (the live domain): dormant.
pub const DEFAULT_REGISTRY_URL: &str = "";
/// The master's ROOT public keys (base64, 32 bytes each) a release builds in. Empty until phase 6: dormant.
pub const DEFAULT_ROOT_KEYS: &[&str] = &[];

/// Largest safe integer of JavaScript (2^53 - 1): the protocol's integer range.
const MAX_SAFE: u64 = (1 << 53) - 1;

/// Why a list was refused (the registry's VerifyError names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    Malformed,
    BadCert,
    CertExpired,
    BadSig,
    ListExpired,
    WrongKind,
}

impl VerifyError {
    /// The machine name, as the registry's verifier reports it.
    pub fn code(self) -> &'static str {
        match self {
            VerifyError::Malformed => "malformed",
            VerifyError::BadCert => "bad_cert",
            VerifyError::CertExpired => "cert_expired",
            VerifyError::BadSig => "bad_sig",
            VerifyError::ListExpired => "list_expired",
            VerifyError::WrongKind => "wrong_kind",
        }
    }
}

// ---------------------------------------------------------------- strict JSON

/// A JSON value parsed strictly: duplicate object keys, floats and integers outside the safe range are errors.
struct Strict(Value);

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("strict JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
        if v.unsigned_abs() > MAX_SAFE {
            return Err(E::custom("unsafe integer"));
        }
        Ok(Strict(Value::Number(Number::from(v))))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
        if v > MAX_SAFE {
            return Err(E::custom("unsafe integer"));
        }
        Ok(Strict(Value::Number(Number::from(v))))
    }
    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Strict, E> {
        // SECURITY: floats have no single canonical form; the protocol allows integers only (CWE-20).
        Err(E::custom("floats are not allowed"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(v.to_owned())))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(v)))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Strict(Value::Array(out)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let Strict(v) = map.next_value()?;
            // SECURITY: a duplicate key could make the signed bytes and the read value differ (CWE-694).
            if out.insert(k, v).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Strict(Value::Object(out)))
    }
}

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Strict, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

/// Parses `text` strictly (see [`Strict`]); serde_json's own nesting limit (128) bounds the depth.
pub fn parse_strict(text: &str) -> Option<Value> {
    if text.len() as u64 > MAX_BODY {
        return None;
    }
    serde_json::from_str::<Strict>(text).ok().map(|s| s.0)
}

/// The protocol's canonical JSON of `v` (keys sorted by UTF-8 bytes, no spaces, integers only).
/// Returns None for a value the protocol cannot sign (a float).
pub fn canonical(v: &Value) -> Option<String> {
    let mut out = String::new();
    canon_into(v, &mut out)?;
    Some(out)
}

fn canon_into(v: &Value, out: &mut String) -> Option<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                // A float has no as_u64: None stops canonicalization (the protocol signs integers only).
                out.push_str(&n.as_u64()?.to_string());
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).ok()?),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canon_into(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).ok()?);
                out.push(':');
                canon_into(&o[k.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

// ---------------------------------------------------------------- verification

fn b64(v: &Value, len: usize) -> Option<Vec<u8>> {
    let s = v.as_str()?;
    let b = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    (b.len() == len).then_some(b)
}

fn int(v: &Value) -> Option<i64> {
    v.as_i64()
}

/// Ed25519 verification with ring. Returns false on any malformed input (fail closed).
fn verify_sig(public_key: &[u8], data: &[u8], sig: &[u8]) -> bool {
    public_key.len() == 32
        && sig.len() == 64
        && ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
            .verify(data, sig)
            .is_ok()
}

/// Verifies a master list document exactly as the registry's `verifyMasterList` does.
///
/// * `text`: the response body (untrusted).
/// * `root_keys`: the pinned root public keys (32 bytes each; two during a root rotation).
/// * `kind`: the expected list kind (`stuns_list`).
/// * `now`: unix seconds.
///
/// Returns the list's items and its end time, or why it was refused.
/// Security: strict parse, root-signed certificate in its window, list signed by that online key, kind checked,
/// list not expired and at most one lifetime long (see the module header).
pub fn verify_master_list(
    text: &str,
    root_keys: &[[u8; 32]],
    kind: &str,
    now: i64,
) -> Result<(Vec<Value>, i64), VerifyError> {
    let d = parse_strict(text).ok_or(VerifyError::Malformed)?;
    let (c, l) = match (d.get("cert"), d.get("list")) {
        (Some(c @ Value::Object(_)), Some(l @ Value::Object(_))) => (c, l),
        _ => return Err(VerifyError::Malformed),
    };
    let (Some(sig), Some(cert_sig), Some(online)) = (
        d.get("sig").and_then(|v| b64(v, 64)),
        d.get("cert_sig").and_then(|v| b64(v, 64)),
        c.get("online_public_key").and_then(|v| b64(v, 32)),
    ) else {
        return Err(VerifyError::Malformed);
    };
    let (Some(nb), Some(na), Some(issued), Some(expires)) = (
        c.get("not_before").and_then(int),
        c.get("not_after").and_then(int),
        l.get("issued_at").and_then(int),
        l.get("expires_at").and_then(int),
    ) else {
        return Err(VerifyError::Malformed);
    };
    if c.get("v") != Some(&Value::from(1))
        || c.get("kind").and_then(Value::as_str) != Some("online_key_cert")
        || l.get("v") != Some(&Value::from(1))
        || !l.get("items").is_some_and(Value::is_array)
    {
        return Err(VerifyError::Malformed);
    }
    // The certificate's signed bytes cover exactly its five fields, as the registry rebuilds them.
    let mut cert = Map::new();
    for k in ["v", "kind", "online_public_key", "not_before", "not_after"] {
        cert.insert(k.into(), c[k].clone());
    }
    let cert_bytes = format!(
        "{CERT_PREFIX}{}",
        canonical(&Value::Object(cert)).ok_or(VerifyError::Malformed)?
    );
    if !root_keys
        .iter()
        .any(|k| verify_sig(k, cert_bytes.as_bytes(), &cert_sig))
    {
        return Err(VerifyError::BadCert);
    }
    if now < nb || now >= na || na - nb > MAX_CERT_DAYS * 86400 {
        return Err(VerifyError::CertExpired);
    }
    let list_bytes = format!(
        "{LIST_PREFIX}{}",
        canonical(l).ok_or(VerifyError::Malformed)?
    );
    if !verify_sig(&online, list_bytes.as_bytes(), &sig) {
        return Err(VerifyError::BadSig);
    }
    if l.get("kind").and_then(Value::as_str) != Some(kind) {
        return Err(VerifyError::WrongKind);
    }
    // SECURITY: a list from the future or past its end is refused (CWE-294).
    if now >= expires || issued > now + 300 || expires - issued > LIST_LIFETIME_S {
        return Err(VerifyError::ListExpired);
    }
    Ok((l["items"].as_array().cloned().unwrap_or_default(), expires))
}

// ---------------------------------------------------------------- the Stuns list

/// One P2P-AI-Stuns server from the verified list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StunsServer {
    pub host: String,
    pub port: u16,
    /// `project` (run by the project) or `volunteer` (opted in).
    pub operator: String,
}

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // The registry's host rule: lower-case RFC 1123 labels or an IPv4 literal, at most 253 characters.
    RE.get_or_init(|| {
        Regex::new(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
            .unwrap()
    })
}

/// The listed servers that pass the shape checks, at most [`MAX_SERVERS`], in the registry's order (project first).
/// SECURITY: each entry is checked again here; a bad one is dropped, never shown (CWE-20, CWE-636).
pub fn stuns_servers(items: &[Value]) -> Vec<StunsServer> {
    items
        .iter()
        .filter_map(|it| {
            let o = it.as_object()?;
            if o.len() != 3 {
                return None;
            }
            let host = o.get("host")?.as_str()?;
            let port = o.get("port")?.as_u64()?;
            let operator = o.get("operator")?.as_str()?;
            let ok = host.len() <= 253
                && host_re().is_match(host)
                && (1..=65535).contains(&port)
                && matches!(operator, "project" | "volunteer");
            ok.then(|| StunsServer {
                host: host.to_string(),
                port: port as u16,
                operator: operator.to_string(),
            })
        })
        .take(MAX_SERVERS)
        .collect()
}

/// Where the desktop app gets the list, from `.env` (else the release defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterSource {
    /// The registry base URL ("" = none).
    pub registry: String,
    /// Pinned root keys.
    pub root_keys: Vec<[u8; 32]>,
    /// `P2P_MASTER=off`: the person opted out of the master (ADR-032 M1).
    pub opted_out: bool,
}

/// The last value of `key=` in `env` (later lines win, as in Compose), without quotes.
fn env_value<'a>(env: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    env.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .map(|v| v.trim().trim_matches('"'))
}

fn registry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // https://host[:port][/path] with a lower-case host and a plain path; or http to loopback only (dev).
    RE.get_or_init(|| {
        Regex::new(r"^(https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?|http://(127\.0\.0\.1|localhost))(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,128})?$")
            .unwrap()
    })
}

/// Reads the list source from the setup's `.env`: `P2P_MASTER`, `P2P_MASTER_REGISTRY_URL` (else
/// [`DEFAULT_REGISTRY_URL`]) and `P2P_MASTER_ROOT_KEYS` (comma-separated base64, else [`DEFAULT_ROOT_KEYS`]).
/// A value that fails its allow-list counts as unset (fail closed: no fetch), never as a partial value.
pub fn master_source(env: &str) -> MasterSource {
    // SECURITY: ADR-037 (2026-11-30) makes sharing opt in: only an explicit P2P_MASTER=on lets the app contact the
    // master; unset, "off" or a damaged value fetch nothing (fail closed, CWE-359, NIST CM-7).
    let opted_out = env_value(env, "P2P_MASTER") != Some("on");
    let registry = env_value(env, "P2P_MASTER_REGISTRY_URL")
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_REGISTRY_URL);
    let registry = if registry_re().is_match(registry) {
        registry.trim_end_matches('/').to_string()
    } else {
        String::new()
    };
    let raw: Vec<String> = match env_value(env, "P2P_MASTER_ROOT_KEYS").filter(|v| !v.is_empty()) {
        Some(v) => v.split(',').map(|s| s.trim().to_string()).collect(),
        None => DEFAULT_ROOT_KEYS.iter().map(|s| s.to_string()).collect(),
    };
    let mut root_keys = Vec::new();
    for k in raw.iter().take(2) {
        match base64::engine::general_purpose::STANDARD.decode(k) {
            Ok(b) if b.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                root_keys.push(a);
            }
            // SECURITY: one bad key voids the setting, so a typo never leaves a half-pinned trust list (CWE-636).
            _ => {
                root_keys.clear();
                break;
            }
        }
    }
    MasterSource {
        registry,
        root_keys,
        opted_out,
    }
}

/// What the pages show about the P2P-AI-Stuns list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MasterStuns {
    /// `dormant` (no registry or root key set), `opted_out` (P2P_MASTER is not `on`), `ok`, or `error`.
    pub state: String,
    /// The registry host the list came from (no path), for the page.
    pub registry: String,
    pub servers: Vec<StunsServer>,
    /// The list's end (unix seconds); 0 unless `ok`.
    pub expires_at: i64,
    /// A fixed explanation when `state` is `error`.
    pub error: String,
    /// The Setup page's STUN value from the list: up to 4 `host:port`, project servers first ("" when none).
    pub preset: String,
}

impl MasterStuns {
    fn state(state: &str, registry: &str, error: &str) -> MasterStuns {
        MasterStuns {
            state: state.into(),
            registry: registry.into(),
            servers: Vec::new(),
            expires_at: 0,
            error: error.into(),
            preset: String::new(),
        }
    }
}

/// The registry host (and port) of a base URL, for display.
fn host_of(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Turns a verified answer into what the pages show. Pure, so it is tested without the network.
pub fn master_stuns_from(src: &MasterSource, body: &str, now: i64) -> MasterStuns {
    let reg = host_of(&src.registry);
    match verify_master_list(body, &src.root_keys, "stuns_list", now) {
        Ok((items, expires_at)) => {
            let servers = stuns_servers(&items);
            let preset = servers
                .iter()
                .take(4)
                .map(|s| format!("{}:{}", s.host, s.port))
                .collect::<Vec<_>>()
                .join(",");
            MasterStuns {
                state: "ok".into(),
                registry: reg,
                servers,
                expires_at,
                error: String::new(),
                preset,
            }
        }
        Err(e) => MasterStuns::state(
            "error",
            &reg,
            match e {
                VerifyError::BadCert | VerifyError::BadSig => {
                    "the list's signature does not match the pinned master key, so it is not shown"
                }
                VerifyError::CertExpired | VerifyError::ListExpired => {
                    "the list is out of date (check this computer's clock), so it is not shown"
                }
                VerifyError::Malformed | VerifyError::WrongKind => {
                    "the master's answer is not a P2P-AI-Stuns list, so it is not shown"
                }
            },
        ),
    }
}

/// Fetches and verifies the list for a setup `.env` (blocking; the Tauri shell runs it off the UI thread).
/// Nothing is sent when the person opted out or no registry and root key are set.
pub fn fetch_master_stuns(env: &str, now: i64) -> MasterStuns {
    let src = master_source(env);
    if src.opted_out {
        return MasterStuns::state("opted_out", "", "");
    }
    if src.registry.is_empty() || src.root_keys.is_empty() {
        return MasterStuns::state("dormant", "", "");
    }
    let reg = host_of(&src.registry);
    // SECURITY-WARNING: plain http is accepted only for a loopback registry (local test run): INSECURE — DEV ONLY.
    let https = src.registry.starts_with("https://");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(https)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .build()
        .into();
    let url = format!("{}/v1/stuns", src.registry);
    let mut res = match agent.get(&url).call() {
        Ok(r) => r,
        Err(_) => {
            return MasterStuns::state("error", &reg, "the master registry could not be reached")
        }
    };
    if res.status().as_u16() != 200 {
        return MasterStuns::state("error", &reg, "the master registry did not send a list");
    }
    let body = match res
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
    {
        Ok(b) => b,
        Err(_) => {
            return MasterStuns::state(
                "error",
                &reg,
                "the master's answer was too large or unreadable",
            )
        }
    };
    master_stuns_from(&src, &body, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_parse_refuses_duplicates_floats_and_big_integers() {
        assert!(parse_strict(r#"{"a":1,"a":2}"#).is_none());
        assert!(parse_strict(r#"{"a":1.5}"#).is_none());
        assert!(parse_strict(r#"{"a":9007199254740992}"#).is_none());
        assert!(parse_strict(r#"{"a":-9007199254740992}"#).is_none());
        assert!(parse_strict(r#"{"a":[1,{"b":"x"}],"c":null,"d":true}"#).is_some());
    }

    #[test]
    fn canonical_sorts_keys_and_escapes_like_json_stringify() {
        let v = parse_strict(r#"{"b":1,"a":"x\u0001\"\\\n/é","A":[true,null,-3]}"#).unwrap();
        assert_eq!(
            canonical(&v).unwrap(),
            r#"{"A":[true,null,-3],"a":"x\u0001\"\\\n/é","b":1}"#
        );
    }

    #[test]
    fn source_from_env() {
        let s = master_source("P2P_MASTER=on\nP2P_MASTER_REGISTRY_URL=https://registry.example.org/\nP2P_MASTER_ROOT_KEYS=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n");
        assert_eq!(s.registry, "https://registry.example.org");
        assert_eq!(s.root_keys.len(), 1);
        assert!(!s.opted_out);
        assert!(master_source("P2P_MASTER=off\n").opted_out);
        // Plain http only to loopback; anything else is no registry at all.
        assert_eq!(
            master_source("P2P_MASTER_REGISTRY_URL=http://127.0.0.1:18787\n").registry,
            "http://127.0.0.1:18787"
        );
        assert_eq!(
            master_source("P2P_MASTER_REGISTRY_URL=http://registry.example.org\n").registry,
            ""
        );
        assert_eq!(
            master_source("P2P_MASTER_REGISTRY_URL=https://u:p@x.org\n").registry,
            ""
        );
        // One bad key voids the setting.
        assert!(master_source(
            "P2P_MASTER_ROOT_KEYS=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=,nope\n"
        )
        .root_keys
        .is_empty());
        // Opted in but release defaults are empty: dormant, nothing fetched.
        assert_eq!(fetch_master_stuns("P2P_MASTER=on\n", 0).state, "dormant");
        // ADR-037: no P2P_MASTER at all is not an opt-in.
        assert_eq!(fetch_master_stuns("", 0).state, "opted_out");
        assert!(master_source("P2P_MASTER=maybe\n").opted_out);
        assert_eq!(
            fetch_master_stuns(
                "P2P_MASTER=off\nP2P_MASTER_REGISTRY_URL=https://r.example.org\n",
                0
            )
            .state,
            "opted_out"
        );
    }

    #[test]
    fn servers_are_shape_checked() {
        let items = parse_strict(
            r#"[{"host":"stun1.example.org","port":3478,"operator":"project"},
            {"host":"BAD host","port":3478,"operator":"project"},
            {"host":"203.0.113.9","port":70000,"operator":"volunteer"},
            {"host":"stun2.example.org","port":3479,"operator":"someone"},
            {"host":"stun3.example.org","port":3480,"operator":"volunteer","extra":1},
            {"host":"stun4.example.org","port":3481,"operator":"volunteer"}]"#,
        )
        .unwrap();
        let s = stuns_servers(items.as_array().unwrap());
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].host, "stun1.example.org");
        assert_eq!(s[1].operator, "volunteer");
    }
}

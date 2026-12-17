//! Gateway discovery, suggest mode (NODE-SPEC 3.5, docs/features/node-discovery.md, ADR-021).
//!
//! Purpose: fetch signed gateway advertisements from the operator's directories, verify them, filter, probe each
//! gateway's latency (timed by this node) and return a ranked list. It never connects to a gateway for work and
//! never changes the config: discovery gives no trust.
//! Format source of truth: decentralized/protocol (TypeScript), checked by the shared vectors test.
//! Trust boundaries: directory and gateway answers are untrusted input.
//! Security controls: signature before time (CWE-347), strict JSON: no duplicate keys, no floats, depth cap
//! (CWE-694), https-only public hosts and the address checked in the resolver ureq connects through (DNS
//! rebinding, CWE-918), no redirects, size and time caps (CWE-770), TLS verification on (CWE-295).
//! Dependencies: ed25519-dalek, sha2, base64, hex, rand, ureq (all already used by the node).
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const MAX_DIRS: usize = 8;
const MAX_ADVERTS: usize = 500;
const MAX_LIST_BYTES: u64 = 2 << 20;
const PROBE_MAX_BYTES: u64 = 2048;
const AD_MAX_BYTES: usize = 4096;
const AD_MAX_LIFETIME: i64 = 86400;
const AD_MAX_SKEW: i64 = 120;
const SIG_PREFIX: &str = "P2PAD-V1\n";
const PROBE_PREFIX: &str = "P2PPROBE-V1\n";
pub const SWITCH_MIN_GAIN_MS: f64 = 20.0;
pub const SWITCH_MIN_GAIN_PCT: f64 = 0.25;

#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    pub mode: String,
    pub directories: Vec<String>,
    pub denylist: Vec<String>,
    pub allow_regions: Vec<String>,
    pub require_terms: bool,
    pub probes: usize,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        DiscoveryConfig {
            mode: "off".into(),
            directories: vec![],
            denylist: vec![],
            allow_regions: vec![],
            require_terms: false,
            probes: 5,
        }
    }
}

/// Checks the discovery keys.
pub fn validate_config(c: &DiscoveryConfig) -> Result<(), String> {
    match c.mode.as_str() {
        "off" => return Ok(()),
        "suggest" | "auto" => {}
        _ => return Err("discovery must be off, suggest or auto".into()),
    }
    if c.directories.is_empty() || c.directories.len() > MAX_DIRS {
        return Err(format!(
            "discovery_directories must list 1-{MAX_DIRS} https URLs"
        ));
    }
    if c.directories
        .iter()
        .any(|d| valid_ad_url(d, false).is_none())
    {
        return Err("discovery_directories entries must be public https URLs".into());
    }
    if !(1..=10).contains(&c.probes) {
        return Err("discovery_probes must be 1-10".into());
    }
    for l in c.denylist.iter().chain(c.allow_regions.iter()) {
        if l.is_empty() || l.len() > 64 || l.contains(['\0', '\r', '\n', '\t']) {
            return Err("discovery_denylist and discovery_allow_regions entries must be short single-line text".into());
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ canonical JSON (matches protocol/src/canonical.ts)

fn canon_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Canonical JSON: keys sorted by UTF-8 bytes, integers only, JavaScript-style string escapes.
pub fn canon_json(v: &Value, depth: usize) -> Result<String, String> {
    if depth > 6 {
        return Err("too deep".into());
    }
    Ok(match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_i64() {
            Some(i) if i.abs() <= 1 << 53 => i.to_string(),
            _ => return Err("only safe integers are allowed".into()),
        },
        Value::String(s) => {
            let mut o = String::new();
            canon_string(s, &mut o);
            o
        }
        Value::Array(a) => {
            let parts: Result<Vec<String>, String> =
                a.iter().map(|x| canon_json(x, depth + 1)).collect();
            format!("[{}]", parts?.join(","))
        }
        Value::Object(m) => {
            // serde_json's map is ordered by key bytes (BTreeMap), which is the canonical order.
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            let mut parts = vec![];
            for k in keys {
                let mut o = String::new();
                canon_string(k, &mut o);
                parts.push(format!("{o}:{}", canon_json(&m[k], depth + 1)?));
            }
            format!("{{{}}}", parts.join(","))
        }
    })
}

/// Scans JSON text for a repeated key inside one object. SECURITY: serde_json keeps the last duplicate, which is a
/// signature-confusion vector (CWE-694), so the text is checked first.
fn has_duplicate_keys(t: &str) -> bool {
    let b = t.as_bytes();
    let mut stack: Vec<Option<Vec<String>>> = vec![];
    let (mut i, mut expect_key) = (0, false);
    while i < b.len() {
        match b[i] {
            b'{' => {
                stack.push(Some(vec![]));
                expect_key = true;
                i += 1;
            }
            b'[' => {
                stack.push(None);
                expect_key = false;
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                expect_key = false;
                i += 1;
            }
            b',' => {
                expect_key = matches!(stack.last(), Some(Some(_)));
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                if expect_key {
                    let key: String =
                        serde_json::from_str(&t[start..i.min(b.len())]).unwrap_or_default();
                    if let Some(Some(set)) = stack.last_mut() {
                        if set.contains(&key) {
                            return true;
                        }
                        set.push(key);
                    }
                    expect_key = false;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Parses JSON text, refusing duplicate keys, floats and deep nesting.
pub fn parse_strict(t: &str) -> Result<Value, String> {
    if has_duplicate_keys(t) {
        return Err("duplicate key".into());
    }
    let v: Value = serde_json::from_str(t).map_err(|e| e.to_string())?;
    canon_json(&v, 0)?; // rejects floats, big integers and excess depth
    Ok(v)
}

// ------------------------------------------------------------------ endpoint rules (matches protocol/src/endpoint.ts)

/// True for an address a discovery connection must never reach (IPv6 is refused altogether, CWE-918).
pub fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(_) => true,
        IpAddr::V4(a) => {
            let o = a.octets();
            (o[0] == 100 && o[1] & 0xc0 == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && o[1] & 0xfe == 18)
                || o[0] >= 224
                || a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
        }
    }
}

/// Returns true for an https URL without user info or fragment whose host is not localhost, a private IP or an
/// IPv6 literal. `allow_private` is for tests only (INSECURE, never reachable from config).
pub fn valid_ad_url(raw: &str, allow_private: bool) -> Option<String> {
    if raw.is_empty() || raw.len() > 256 || raw.contains([' ', '\t', '\r', '\n']) {
        return None;
    }
    let rest = raw.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(end);
    if auth.is_empty() || auth.contains('@') || tail.contains('#') || raw.contains('[') {
        return None;
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    if host.is_empty() || port.is_some_and(|p| p.is_empty() || p.parse::<u16>().is_err()) {
        return None;
    }
    if allow_private {
        return Some(raw.to_string());
    }
    let h = host.to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return None;
    }
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        return if private_ip(IpAddr::V4(ip)) {
            None
        } else {
            Some(raw.to_string())
        };
    }
    if h.trim_matches(|c: char| c.is_ascii_digit() || c == '.')
        .is_empty()
    {
        return None; // decimal, octal or short IPv4 forms
    }
    Some(raw.to_string())
}

// ------------------------------------------------------------------ advertisement

#[derive(Clone, Debug)]
pub struct Advert {
    pub gateway_id: String,
    pub public_key: String,
    pub enrollment: String,
    pub region: String,
    pub terms_url: String,
    pub api: String,
    pub attach: String,
    pub probe: String,
    pub node_gateway_id: String,
    pub node_public_key: String,
    pub hub_url: String,
    pub hub_public_key: String,
    pub models: Vec<String>,
    pub seq: i64,
    /// ADR-026 (2026-11-16): relays and rendezvous services; empty unless the advert carries `reach`.
    pub relays: Vec<String>,
    pub rendezvous: Vec<String>,
    /// ADR-028 client side (2026-11-17): true when the advert lists the gateway for users (a valid `client_access`).
    pub client_access: bool,
    /// ADR-037 P3c (2026-12-01): the signed `offers.sandbox` hint (the gateway runs its own sandbox); false when absent.
    pub offers_sandbox: bool,
    key: [u8; 32],
}

/// The relay name suffix (ADR-026): an endpoint host `<gateway_id>.reach.p2p-ai.invalid` means "through a relay".
const REACH_SUFFIX: &str = ".reach.p2p-ai.invalid";

/// Lower-case host of a `scheme://host[:port]/...` URL; empty when there is none (IPv6 literals give "").
fn url_host(raw: &str) -> String {
    let Some((_, rest)) = raw.split_once("://") else {
        return String::new();
    };
    if raw.contains('[') {
        return String::new();
    }
    let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if auth.contains('@') {
        return String::new();
    }
    let host = auth.rsplit_once(':').map_or(auth, |(h, _)| h);
    host.to_ascii_lowercase()
}

/// True when the URL's host is a relay name of any gateway id.
fn is_reach_host(raw: &str) -> bool {
    url_host(raw).ends_with(REACH_SUFFIX)
}

/// A normal public https URL, or (only with relays listed) an https URL whose host is this advert's relay name.
/// SECURITY: a relay name of another gateway id, or any relay name without relays, is refused (CWE-345, CWE-601).
fn ad_endpoint(
    raw: &str,
    allow_private: bool,
    gateway_id: &str,
    has_reach: bool,
) -> Option<String> {
    if !is_reach_host(raw) {
        return valid_ad_url(raw, allow_private);
    }
    if has_reach && url_host(raw) == format!("{gateway_id}{REACH_SUFFIX}") {
        return valid_ad_url(raw, true);
    }
    None
}

/// The optional reach object: exactly `relays` (1-4) and `rendezvous` (0-4), public https URLs, no duplicates, no
/// relay names.
fn ad_reach(v: &Value, allow_private: bool) -> Option<(Vec<String>, Vec<String>)> {
    let Value::Object(r) = v else {
        return None;
    };
    if r.len() != 2 {
        return None;
    }
    let list = |k: &str, min: usize| -> Option<Vec<String>> {
        let Value::Array(arr) = r.get(k)? else {
            return None;
        };
        if arr.len() < min || arr.len() > 4 {
            return None;
        }
        let mut out: Vec<String> = Vec::new();
        for e in arr {
            let u = e.as_str()?;
            if out.iter().any(|x| x == u)
                || is_reach_host(u)
                || valid_ad_url(u, allow_private).is_none()
            {
                return None;
            }
            out.push(u.to_string());
        }
        Some(out)
    };
    Some((list("relays", 1)?, list("rendezvous", 0)?))
}

/// The optional client_access object (ADR-028 client side; decentralized/protocol/src/advert.ts is the reference):
/// exactly its seven keys, mode key|signup, public https URLs that are never relay names (signup_url "" exactly for
/// key, terms_url "" or set), 1-3 distinct known features, a boolean logs_prompts and retention_days 0-3650 (0 when
/// prompts are not logged). SECURITY: no private targets or relay names (CWE-918); closed value sets (CWE-20).
fn ad_client(v: &Value, allow_private: bool) -> bool {
    const KEYS: [&str; 7] = [
        "mode",
        "api_url",
        "signup_url",
        "features",
        "terms_url",
        "logs_prompts",
        "retention_days",
    ];
    const FEATURES: [&str; 3] = ["chat", "openai_api", "agent_runs"];
    let Value::Object(c) = v else {
        return false;
    };
    if c.len() != KEYS.len() || !KEYS.iter().all(|k| c.contains_key(*k)) {
        return false;
    }
    let url = |u: &str| {
        !u.is_empty()
            && u.len() <= 256
            && !is_reach_host(u)
            && valid_ad_url(u, allow_private).is_some()
    };
    let (Some(mode), Some(api), Some(signup), Some(terms)) = (
        c["mode"].as_str(),
        c["api_url"].as_str(),
        c["signup_url"].as_str(),
        c["terms_url"].as_str(),
    ) else {
        return false;
    };
    let mode_ok = match mode {
        "key" => signup.is_empty(),
        "signup" => url(signup),
        _ => false,
    };
    if !mode_ok || !url(api) || (!terms.is_empty() && !url(terms)) {
        return false;
    }
    let Value::Array(f) = &c["features"] else {
        return false;
    };
    let mut seen: Vec<&str> = Vec::new();
    for e in f {
        match e.as_str() {
            Some(x) if FEATURES.contains(&x) && !seen.contains(&x) => seen.push(x),
            _ => return false,
        }
    }
    if seen.is_empty() {
        return false;
    }
    let (Some(logs), Some(days)) = (c["logs_prompts"].as_bool(), c["retention_days"].as_i64())
    else {
        return false;
    };
    (0..=3650).contains(&days) && (logs || days == 0)
}

const FIELDS: [&str; 23] = [
    "v",
    "gateway_id",
    "public_key",
    "endpoints",
    "seq",
    "issued_at",
    "expires_at",
    "node_gateway_id",
    "node_public_key",
    "enrollment",
    "offers_public",
    "hub_url",
    "hub_public_key",
    "summary",
    "terms_url",
    "reach",
    "contact",
    "client_access",
    "offers",
    "role",
    "open_slots",
    "tls_pin_sha256",
    "sig",
];

fn b64n(s: &str, n: usize) -> Option<Vec<u8>> {
    let b = B64.decode(s).ok()?;
    (b.len() == n && B64.encode(&b) == s).then_some(b)
}

fn int(m: &serde_json::Map<String, Value>, k: &str) -> Option<i64> {
    m.get(k)?.as_i64().filter(|v| *v >= 0)
}

fn text(m: &serde_json::Map<String, Value>, k: &str, max: usize) -> Option<String> {
    let s = m.get(k)?.as_str()?;
    (s.len() <= max && !s.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f))
        .then(|| s.to_string())
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn node_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// Verifies one advertisement text in the protocol's fixed order. SECURITY: fails closed on every irregularity;
/// the signature is checked before the time.
pub fn verify_advert(t: &str, now: i64, allow_private: bool) -> Result<Advert, &'static str> {
    if t.len() > AD_MAX_BYTES {
        return Err("too_large");
    }
    let v = parse_strict(t).map_err(|_| "bad_json")?;
    let Value::Object(mut m) = v else {
        return Err("bad_json");
    };
    if m.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return Err("bad_shape");
    }
    if m.get("v").and_then(|x| x.as_i64()) != Some(1) {
        return Err("bad_shape");
    }
    let (Some(Value::Object(ep)), Some(Value::Object(sm))) =
        (m.get("endpoints").cloned(), m.get("summary").cloned())
    else {
        return Err("bad_shape");
    };
    if ep.len() != 3 {
        return Err("bad_shape");
    }
    let has_reach = m.contains_key("reach");
    let (relays, rendezvous) = match m.get("reach") {
        Some(r) => ad_reach(r, allow_private).ok_or("bad_shape")?,
        None => (Vec::new(), Vec::new()),
    };
    let client_access = match m.get("client_access") {
        Some(c) if ad_client(c, allow_private) => true,
        Some(_) => return Err("bad_shape"),
        None => false,
    };
    // SECURITY: offers is {"sandbox": bool} plus optional sandbox_os (decentralized/protocol/src/advert.ts
    // checkOffers, ADR-039 M0, CWE-20).
    let offers_sandbox = match m.get("offers") {
        Some(Value::Object(o)) if !o.is_empty() && o.len() <= 2 => {
            let sb = match o.get("sandbox") {
                Some(Value::Bool(b)) => *b,
                _ => return Err("bad_shape"),
            };
            match o.get("sandbox_os") {
                None if o.len() == 1 => {}
                Some(Value::Array(list)) if sb && !list.is_empty() && list.len() <= 4 => {
                    let mut seen = std::collections::HashSet::new();
                    for e in list {
                        match e.as_str() {
                            Some(x)
                                if ["linux", "windows", "mac", "universal"].contains(&x)
                                    && seen.insert(x) => {}
                            _ => return Err("bad_shape"),
                        }
                    }
                }
                _ => return Err("bad_shape"),
            }
            sb
        }
        Some(_) => return Err("bad_shape"),
        None => false,
    };
    // ADR-039 M0 (minimal compat, ADR-034 deprecated node): role "gateway" is accepted; a dev-orchestrator record and
    // any open_slots are refused, so this node never joins one.
    if m.contains_key("open_slots") {
        return Err("bad_shape");
    }
    match m.get("role") {
        None => {}
        Some(Value::String(r)) if r == "gateway" => {}
        Some(_) => return Err("bad_shape"),
    }
    // SECURITY: tls_pin_sha256 is exactly 64 lowercase hex (ADR-037 P4, advert.ts, CWE-20). Accepted so pinned
    // adverts still parse; this deprecated node does not pin with it (ADR-034).
    match m.get("tls_pin_sha256") {
        None => {}
        Some(Value::String(p))
            if p.len() == 64
                && p.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) => {}
        Some(_) => return Err("bad_shape"),
    }
    // Checked against the key below; a mismatch fails closed there.
    let claimed_id = m
        .get("gateway_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let url = |k: &str| {
        ep.get(k)
            .and_then(|x| x.as_str())
            .and_then(|s| ad_endpoint(s, allow_private, &claimed_id, has_reach))
    };
    let (Some(api), Some(attach), Some(probe)) = (url("api"), url("attach"), url("probe")) else {
        return Err("bad_endpoint");
    };
    let (Some(seq), Some(issued), Some(expires)) =
        (int(&m, "seq"), int(&m, "issued_at"), int(&m, "expires_at"))
    else {
        return Err("bad_shape");
    };
    if expires <= issued || expires - issued > AD_MAX_LIFETIME {
        return Err("bad_time");
    }
    let enrollment = text(&m, "enrollment", 16).unwrap_or_default();
    if !["closed", "approval", "open"].contains(&enrollment.as_str()) {
        return Err("bad_enrollment");
    }
    let (Some(ngid), Some(npk)) = (
        text(&m, "node_gateway_id", 64),
        text(&m, "node_public_key", 64),
    ) else {
        return Err("bad_shape");
    };
    if !node_id_ok(&ngid) || !hex64(&npk) || !m.get("offers_public").is_some_and(|x| x.is_boolean())
    {
        return Err("bad_shape");
    }
    let (Some(hub_url), Some(hub_key)) = (text(&m, "hub_url", 256), text(&m, "hub_public_key", 64))
    else {
        return Err("bad_shape");
    };
    if hub_url.is_empty() != hub_key.is_empty()
        || (!hub_url.is_empty()
            && (valid_ad_url(&hub_url, allow_private).is_none()
                || is_reach_host(&hub_url)
                || !hex64(&hub_key)))
    {
        return Err("bad_shape");
    }
    let models: Vec<String> = match sm.get("models") {
        Some(Value::Array(a)) if a.len() <= 64 => a
            .iter()
            .filter_map(|x| x.as_str().filter(|s| s.len() <= 128).map(String::from))
            .collect(),
        _ => return Err("bad_shape"),
    };
    if sm.get("models").and_then(|x| x.as_array()).map(|a| a.len()) != Some(models.len()) {
        return Err("bad_shape");
    }
    let Some(Value::Object(nodes)) = sm.get("nodes") else {
        return Err("bad_shape");
    };
    if ["private", "trusted", "public"]
        .iter()
        .any(|k| int(nodes, k).is_none())
    {
        return Err("bad_shape");
    }
    let (Some(region), Some(terms), Some(_)) = (
        text(&sm, "region", 32),
        text(&m, "terms_url", 256),
        text(&m, "contact", 128),
    ) else {
        return Err("bad_shape");
    };
    if !terms.is_empty() && (valid_ad_url(&terms, allow_private).is_none() || is_reach_host(&terms))
    {
        return Err("bad_shape");
    }
    let pk_text = m
        .get("public_key")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let pk = b64n(&pk_text, 32).ok_or("bad_key")?;
    let gid = m
        .get("gateway_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if gid != hex::encode(Sha256::digest(&pk))[..40] {
        return Err("bad_id");
    }
    let sig_text = m
        .get("sig")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    m.remove("sig");
    let body = canon_json(&Value::Object(m), 0).map_err(|_| "bad_signature")?;
    let key: [u8; 32] = pk.try_into().map_err(|_| "bad_key")?;
    let ok = b64n(&sig_text, 64)
        .and_then(|s| Signature::from_slice(&s).ok())
        .zip(VerifyingKey::from_bytes(&key).ok())
        .is_some_and(|(sig, vk)| {
            vk.verify(format!("{SIG_PREFIX}{body}").as_bytes(), &sig)
                .is_ok()
        });
    if !ok {
        return Err("bad_signature");
    }
    if now + AD_MAX_SKEW < issued {
        return Err("bad_time");
    }
    if now >= expires {
        return Err("expired");
    }
    Ok(Advert {
        gateway_id: gid,
        public_key: pk_text,
        enrollment,
        region,
        terms_url: terms,
        api,
        attach,
        probe,
        node_gateway_id: ngid,
        node_public_key: npk,
        hub_url,
        hub_public_key: hub_key,
        models,
        seq,
        relays,
        rendezvous,
        client_access,
        offers_sandbox,
        key,
    })
}

/// True only for a reply that echoes the nonce, names the gateway and verifies under the advertised key.
pub fn verify_probe_reply(body: &str, nonce: &str, a: &Advert, now: i64) -> bool {
    let Ok(Value::Object(m)) = parse_strict(body) else {
        return false;
    };
    let Some(ts) = m.get("ts").and_then(|x| x.as_i64()) else {
        return false;
    };
    if m.get("nonce").and_then(|x| x.as_str()) != Some(nonce)
        || m.get("gateway_id").and_then(|x| x.as_str()) != Some(a.gateway_id.as_str())
        || (ts - now).abs() > AD_MAX_SKEW
    {
        return false;
    }
    let sig = m
        .get("sig")
        .and_then(|x| x.as_str())
        .and_then(|s| b64n(s, 64))
        .and_then(|s| Signature::from_slice(&s).ok());
    match (sig, VerifyingKey::from_bytes(&a.key)) {
        (Some(sig), Ok(vk)) => vk
            .verify(
                format!("{PROBE_PREFIX}{nonce}\n{ts}\n{}", a.gateway_id).as_bytes(),
                &sig,
            )
            .is_ok(),
        _ => false,
    }
}

// ------------------------------------------------------------------ network

/// ureq resolver that returns only public IPv4 addresses. SECURITY: ureq connects only to what this returns, so a
/// name that resolves to a private or metadata address is refused at connect time (DNS rebinding, CWE-918).
struct PublicOnly(bool);

impl ureq::Resolver for PublicOnly {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let ok: Vec<SocketAddr> = netloc
            .to_socket_addrs()?
            .filter(|a| self.0 || !private_ip(a.ip()))
            .collect();
        if ok.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "address not allowed",
            ));
        }
        Ok(ok)
    }
}

fn agent(allow_private: bool) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .resolver(PublicOnly(allow_private))
        .build()
}

/// Fetcher seam: the real one uses `agent`; tests replace it. It returns the body or an error text.
pub type Fetch<'a> = &'a dyn Fn(&str, u64) -> Result<String, String>;

pub fn real_fetch(allow_private: bool) -> impl Fn(&str, u64) -> Result<String, String> {
    let ag = agent(allow_private);
    move |url: &str, max: u64| {
        let r = ag
            .get(url)
            .set("User-Agent", "p2pnode-discovery/1")
            .call()
            .map_err(|_| "request failed".to_string())?;
        let mut buf = vec![];
        r.into_reader()
            .take(max + 1)
            .read_to_end(&mut buf)
            .map_err(|_| "unreadable".to_string())?;
        if buf.len() as u64 > max {
            return Err("answer too large".into());
        }
        String::from_utf8(buf).map_err(|_| "not utf-8".to_string())
    }
}

#[derive(Clone, Debug, Default)]
pub struct DiscoveryEntry {
    pub gateway_id: String,
    pub api: String,
    pub attach: String,
    pub enrollment: String,
    pub region: String,
    pub terms_url: String,
    pub models: Vec<String>,
    pub median_ms: f64,
    pub public_key: String,
    pub node_gateway_id: String,
    pub node_public_key: String,
}

fn probe_median(a: &Advert, n: usize, now: i64, fetch: Fetch) -> Option<f64> {
    let mut rtts = vec![];
    for _ in 0..n {
        let nonce: String = (0..16)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();
        let t0 = Instant::now();
        let body = fetch(&format!("{}?nonce={nonce}", a.probe), PROBE_MAX_BYTES).ok()?;
        let rtt = t0.elapsed().as_secs_f64() * 1000.0;
        if !verify_probe_reply(body.trim(), &nonce, a, now) {
            return None;
        }
        rtts.push(rtt);
    }
    rtts.sort_by(|a, b| a.total_cmp(b));
    Some(rtts[rtts.len() / 2])
}

/// Fetches, verifies, filters and probes; returns the ranked list (best first) and a reason per rejected id or
/// directory (never record text). It never connects to a gateway for work.
pub fn discover(
    cfg: &DiscoveryConfig,
    now: i64,
    fetch: Fetch,
) -> (Vec<DiscoveryEntry>, BTreeMap<String, String>) {
    let mut rejected = BTreeMap::new();
    if cfg.mode != "suggest" && cfg.mode != "auto" {
        rejected.insert("discovery".to_string(), "off".to_string());
        return (vec![], rejected);
    }
    let mut best: HashMap<String, Advert> = HashMap::new();
    for d in &cfg.directories {
        let list = fetch(
            &format!("{}/v1/adverts", d.trim_end_matches('/')),
            MAX_LIST_BYTES,
        )
        .ok()
        .and_then(|b| serde_json::from_str::<Value>(&b).ok())
        .and_then(|v| v.get("adverts").cloned());
        let Some(Value::Array(list)) = list else {
            rejected.insert(d.clone(), "directory unreachable or bad answer".into());
            continue;
        };
        if list.len() > MAX_ADVERTS {
            rejected.insert(d.clone(), "bad directory answer".into());
            continue;
        }
        for item in list {
            match item
                .as_str()
                .ok_or("bad_shape")
                .and_then(|t| verify_advert(t, now, false))
            {
                Err(code) => {
                    rejected.insert(format!("advert from {d}"), code.into());
                }
                Ok(a) => {
                    if best.get(&a.gateway_id).is_none_or(|c| a.seq > c.seq) {
                        best.insert(a.gateway_id.clone(), a);
                    }
                }
            }
        }
    }
    let mut out = vec![];
    for (id, a) in best {
        let why = if cfg.denylist.contains(&id) {
            Some("denylisted")
        } else if a.enrollment == "closed" {
            Some("enrollment closed (no token)")
        } else if !cfg.allow_regions.is_empty() && !cfg.allow_regions.contains(&a.region) {
            Some("region not allowed")
        } else if cfg.require_terms && a.terms_url.is_empty() {
            Some("no terms published")
        } else {
            None
        };
        if let Some(w) = why {
            rejected.insert(id, w.into());
            continue;
        }
        match probe_median(&a, cfg.probes, now, fetch) {
            None => {
                rejected.insert(id, "probe failed".into());
            }
            Some(ms) => out.push(DiscoveryEntry {
                gateway_id: id,
                api: a.api,
                attach: a.attach,
                enrollment: a.enrollment,
                region: a.region,
                terms_url: a.terms_url,
                models: a.models,
                median_ms: ms,
                public_key: a.public_key,
                node_gateway_id: a.node_gateway_id,
                node_public_key: a.node_public_key,
            }),
        }
    }
    out.sort_by(|x, y| {
        x.median_ms
            .total_cmp(&y.median_ms)
            .then_with(|| x.gateway_id.cmp(&y.gateway_id))
    });
    (out, rejected)
}

/// The gateway to use from a ranked list (best first): keep the current one unless it is gone or the best one is
/// at least 20 ms and 25 % faster (hysteresis, no flapping). Pure and deterministic.
pub fn select_gateway<'a>(
    current: &str,
    ranked: &'a [DiscoveryEntry],
) -> Option<&'a DiscoveryEntry> {
    let best = ranked.first()?;
    match ranked.iter().find(|e| e.gateway_id == current) {
        None => Some(best),
        Some(cur) => {
            let gain = cur.median_ms - best.median_ms;
            if best.gateway_id != current
                && gain >= SWITCH_MIN_GAIN_MS
                && gain >= cur.median_ms * SWITCH_MIN_GAIN_PCT
            {
                Some(best)
            } else {
                Some(cur)
            }
        }
    }
}

/// JSON form of the result for `--discover`.
pub fn to_json(list: &[DiscoveryEntry], rejected: &BTreeMap<String, String>) -> Value {
    json!({"gateways": list.iter().map(|e| json!({
        "gateway_id": e.gateway_id, "api": e.api, "attach": e.attach, "enrollment": e.enrollment, "region": e.region,
        "terms_url": e.terms_url, "models": e.models, "median_ms": e.median_ms, "public_key": e.public_key,
        "node_gateway_id": e.node_gateway_id, "node_public_key": e.node_public_key})).collect::<Vec<_>>(),
        "rejected": rejected})
}

/// For discovery="auto": keeps only verified gateways whose enrollment is "open" (the only mode that takes a node without a
/// token), picks the lowest measured latency and returns that entry. The caller copies attach, node_gateway_id and
/// node_public_key into the node config; the node never gets a token for a discovered gateway, so it joins at public trust.
/// SECURITY: only entries that passed every advert and probe check qualify (CWE-345); fail closed when none does or the
/// advertised identity is malformed.
pub fn resolve_auto(
    cfg: &DiscoveryConfig,
    now: i64,
    fetch: Fetch,
) -> Result<DiscoveryEntry, String> {
    reselect_auto(cfg, "", now, fetch).map(|(p, _)| p)
}

/// Reputation for re-selection (docs/features/node-discovery.md, "Reputation"): probe outcomes of the last `HISTORY_ROUNDS` discovery rounds per gateway.
pub const HISTORY_ROUNDS: usize = 4;
/// At most this many gateways are remembered; the oldest-touched goes first (CWE-770).
pub const HISTORY_MAX_GATEWAYS: usize = 256;

/// Per-gateway outcomes ("1" answered, "0" probe failed), oldest first, in insertion order. Kept in this process only.
/// SECURITY: measured by this node, never read from an advert (CWE-345).
#[derive(Default, Debug, Clone)]
pub struct GatewayHistory {
    entries: Vec<(String, String)>,
}

impl GatewayHistory {
    /// Appends this round's outcome: "1" for each verified, probed open gateway, "0" for each probe failure. Gateways not
    /// seen this round are left as they are.
    pub fn record(&mut self, open: &[DiscoveryEntry], rejected: &BTreeMap<String, String>) {
        let mut add = |id: &str, v: char| {
            let mut x = match self.entries.iter().position(|(g, _)| g == id) {
                Some(i) => self.entries.remove(i).1,
                None => String::new(),
            };
            x.push(v);
            if x.len() > HISTORY_ROUNDS {
                x = x[x.len() - HISTORY_ROUNDS..].to_string();
            }
            self.entries.push((id.to_string(), x));
        };
        for e in open {
            add(&e.gateway_id, '1');
        }
        for (id, why) in rejected {
            if why == "probe failed" {
                add(id, '0');
            }
        }
        while self.entries.len() > HISTORY_MAX_GATEWAYS {
            self.entries.remove(0);
        }
    }
    /// The recorded outcomes of one gateway ("" when unknown).
    pub fn get(&self, id: &str) -> &str {
        self.entries
            .iter()
            .find(|(g, _)| g == id)
            .map(|(_, x)| x.as_str())
            .unwrap_or("")
    }
    /// Number of gateways remembered.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// True when the gateway answered in at least the last 2 recorded rounds and failed none of them.
    pub fn proven(&self, id: &str) -> bool {
        let x = self.get(id);
        x.len() >= 2 && !x.contains('0')
    }
}

/// The open gateways re-selection may choose from, best first: with the current gateway still listed, it plus the proven
/// others; without it, the proven ones, or every open one when none is proven yet (a node must join somewhere). Pure.
pub fn switch_candidates(
    current: &str,
    open: &[DiscoveryEntry],
    h: &GatewayHistory,
) -> Vec<DiscoveryEntry> {
    let listed = open.iter().any(|e| e.gateway_id == current);
    let out: Vec<DiscoveryEntry> = open
        .iter()
        .filter(|e| (listed && e.gateway_id == current) || h.proven(&e.gateway_id))
        .cloned()
        .collect();
    if !listed && out.is_empty() {
        open.to_vec()
    } else {
        out
    }
}

static HISTORY: std::sync::Mutex<GatewayHistory> = std::sync::Mutex::new(GatewayHistory {
    entries: Vec::new(),
});

/// `resolve_auto` for a node already joined to the gateway with advert id `current` ("" = none yet). The flag is true only when
/// the best open gateway beats the current one by the hysteresis rule (at least 20 ms and 25 % faster) or the current one left
/// the verified open list; otherwise the entry is the current gateway. An error (nothing found, a directory down) means the
/// caller keeps its gateway. Uses this process's history store; see `reselect_auto_with`.
pub fn reselect_auto(
    cfg: &DiscoveryConfig,
    current: &str,
    now: i64,
    fetch: Fetch,
) -> Result<(DiscoveryEntry, bool), String> {
    // A poisoned lock only means another thread panicked mid-update; the history is advisory, so start it over.
    let mut h = HISTORY.lock().unwrap_or_else(|p| {
        let mut g = p.into_inner();
        *g = GatewayHistory::default();
        g
    });
    reselect_auto_with(cfg, current, now, fetch, &mut h)
}

/// `reselect_auto` with an explicit history store. Only a gateway that answered in at least the last 2 rounds and failed none
/// of the last 4 can be switched to.
pub fn reselect_auto_with(
    cfg: &DiscoveryConfig,
    current: &str,
    now: i64,
    fetch: Fetch,
    h: &mut GatewayHistory,
) -> Result<(DiscoveryEntry, bool), String> {
    if cfg.mode != "auto" {
        return Err("discovery is not auto".into());
    }
    let (list, rejected) = discover(cfg, now, fetch);
    let open: Vec<DiscoveryEntry> = list
        .into_iter()
        .filter(|e| e.enrollment == "open")
        .collect();
    h.record(&open, &rejected);
    let cands = switch_candidates(current, &open, h);
    let pick = select_gateway(current, &cands)
        .ok_or("no open gateway found")?
        .clone();
    if !current.is_empty() && pick.gateway_id == current {
        return Ok((pick, false));
    }
    let id_ok = !pick.node_gateway_id.is_empty()
        && pick.node_gateway_id.len() <= 64
        && pick
            .node_gateway_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let key_ok = pick.node_public_key.len() == 64
        && pick
            .node_public_key
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if !id_ok || !key_ok {
        return Err("advertised gateway identity is malformed".into());
    }
    Ok((pick, true))
}

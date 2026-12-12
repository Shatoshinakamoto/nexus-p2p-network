//! reach_ops -- operator statistics of the connectivity services a gateway runs for others (ADR-026 design section 4.9
//! "For relay and rendezvous operators: tunnels held, connections and bytes per gateway, quota hits"; 2026-12-07).
//!
//! Purpose: the Go gateway can offer a volunteer relay in-process (`GATEWAY_REACH_RELAY_OFFER`) and serve the HTTPS
//! rendezvous (`GATEWAY_REACH_RENDEZVOUS`). It counts both services' own log lines and answers
//! `GET /v1/admin/reach/stats`. This module reads that answer through the gateway's admin API on this machine and turns
//! it into fixed types for the Connectivity page.
//!
//! Inputs and trust boundaries: the gateway's answer (our own stack, parsed as untrusted text into fixed types,
//! size-capped by [`crate::admin`]). Gateway ids in it come from other people's gateways: an id that is not 40
//! lowercase hex is dropped; event keys must be short plain words; every string is cut and cleaned (CWE-20, CWE-79,
//! CWE-117, CWE-400).
//! Security: the call goes through [`crate::admin::Admin`] (TLS to the stack's own CA, no proxy, admin key only in the
//! Authorization header; NIST SC-8, CWE-295, CWE-522). Read-only. Counts only: the gateway never reports addresses.
//! Dependencies: serde / serde_json (already used by the crate).

use crate::admin::{peer_id_ok, Admin, AdminError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most gateway rows kept per service (the gateway sends at most 50).
const MAX_ROWS: usize = 100;
/// Most event keys kept per service (the gateway keeps at most 64).
const MAX_EVENTS: usize = 64;

/// One gateway the service carried or introduced.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct ServiceGateway {
    /// The gateway's id (40 lowercase hex, a hash of its public key).
    pub gateway: String,
    /// Connections or introductions that worked, were refused (limits, unknown gateway) or failed (timeouts).
    pub ok: u64,
    pub refused: u64,
    pub failed: u64,
    /// Bytes carried toward the gateway and back (relay only; 0 for the rendezvous).
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// When it was last seen (RFC 3339).
    pub last: String,
}

/// One service's counters since the gateway started.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct ServiceStats {
    /// The relay's pinned URL (relay only).
    pub url: String,
    /// Live rendezvous registrations and their limit (rendezvous only; 0 otherwise).
    pub registered: u64,
    pub max_gateways: u64,
    /// Counts by `kind:outcome`, for example `dial:ok` or `connect:refused:rate`.
    pub events: BTreeMap<String, u64>,
    /// Requests refused because a limit was reached (rate, full, busy).
    pub quota_hits: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Distinct gateways seen, and the busiest of them.
    pub gateways_seen: u64,
    pub gateways: Vec<ServiceGateway>,
}

/// The answer of `GET /v1/admin/reach/stats`: each service is `None` when the gateway does not run it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct ReachOpStats {
    /// Since when the counters run (RFC 3339; empty when neither service is on).
    pub since: String,
    pub relay_offer: Option<ServiceStats>,
    pub rendezvous: Option<ServiceStats>,
    /// PRC-B-38 (2026-12-12): the gateway's reach mode (`GATEWAY_REACH_MODE`): `auto`, `public` or `off`; empty from
    /// an older gateway. Any other word is dropped.
    pub mode: String,
    /// The `GATEWAY_*` setting names the mode turned off (names only; at most 16, each a checked setting key).
    pub mode_off: Vec<String>,
}

/// Keeps at most `max` characters of `s`, without control characters. SECURITY: CWE-117, CWE-400.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// An event key is `word:word` or `word:word:word` of lowercase letters and `_`, at most 64 bytes (CWE-20).
fn event_key_ok(k: &str) -> bool {
    k.len() <= 64
        && k.split(':').count() <= 3
        && k.split(':')
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
}

/// Keeps only well-formed parts of one service's counters.
fn clean_service(s: &mut ServiceStats) {
    // SECURITY: the URL is shown as text; only the pinned form the gateway builds is kept (CWE-20).
    let pinned = s.url.starts_with("https://")
        && s.url.len() <= 340
        && s.url.rsplit_once("/pin/").is_some_and(|(_, h)| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !pinned {
        s.url.clear();
    }
    s.events.retain(|k, _| event_key_ok(k));
    while s.events.len() > MAX_EVENTS {
        let last = s.events.keys().next_back().cloned().unwrap_or_default();
        s.events.remove(&last);
    }
    s.gateways.retain(|g| peer_id_ok(&g.gateway));
    s.gateways.truncate(MAX_ROWS);
    for g in &mut s.gateways {
        g.last = clean(&g.last, 40);
    }
}

/// Parses the statistics answer.
///
/// * `body` -- the answer of `GET /v1/admin/reach/stats`.
///
/// Errors: [`AdminError::Answer`] when the body is not that JSON shape.
/// Security: see the module notes (CWE-20, CWE-79, CWE-117, CWE-400).
pub fn parse_reach_stats(body: &str) -> Result<ReachOpStats, AdminError> {
    let mut st: ReachOpStats = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    st.since = clean(&st.since, 40);
    // SECURITY: fixed words and allow-listed setting names only, so the page never shows other text (CWE-20, CWE-79).
    if !matches!(st.mode.as_str(), "auto" | "public" | "off") {
        st.mode.clear();
    }
    st.mode_off.retain(|k| crate::insight::setting_key_ok(k));
    st.mode_off.truncate(16);
    for s in [st.relay_offer.as_mut(), st.rendezvous.as_mut()]
        .into_iter()
        .flatten()
    {
        clean_service(s);
    }
    Ok(st)
}

impl Admin {
    /// Reads the operator statistics of the relay and rendezvous this gateway runs. An older gateway answers 404
    /// ([`AdminError::Status`]).
    pub fn reach_stats(&self) -> Result<ReachOpStats, AdminError> {
        parse_reach_stats(&self.send("GET", "/v1/admin/reach/stats", None)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reach_mode_is_checked() {
        // PRC-B-38: the mode is one of three words and mode_off holds only setting names.
        let st = parse_reach_stats(
            r#"{"mode":"public","mode_off":["GATEWAY_REACH_SERVE","<b>x</b>","gateway_lower"]}"#,
        )
        .unwrap();
        assert_eq!(
            (st.mode.as_str(), st.mode_off.clone()),
            ("public", vec!["GATEWAY_REACH_SERVE".to_string()])
        );
        assert_eq!(
            parse_reach_stats(r#"{"mode":"sometimes"}"#).unwrap().mode,
            ""
        );
        // An older gateway sends neither key.
        let old = parse_reach_stats(r#"{"relay_offer":null,"rendezvous":null}"#).unwrap();
        assert!(old.mode.is_empty() && old.mode_off.is_empty());
    }

    #[test]
    fn parses_and_cleans() {
        let a = "a".repeat(40);
        let body = format!(
            r#"{{"since":"2026-12-07T20:00:00Z","relay_offer":{{"url":"https://relay.example.org:7443/pin/{pin}",
            "events":{{"dial:ok":3,"dial:refused:rate":1,"Bad Key":9,"x:y:z:w":1}},"quota_hits":1,"bytes_up":10,
            "bytes_down":20,"gateways_seen":2,"gateways":[{{"gateway":"{a}","ok":3,"bytes_up":10,"last":"t\u001b[31m"}},
            {{"gateway":"<script>","ok":1}}]}},"rendezvous":null}}"#,
            pin = "0".repeat(64)
        );
        let st = parse_reach_stats(&body).unwrap();
        let r = st.relay_offer.unwrap();
        assert!(r.url.ends_with(&"0".repeat(64)));
        assert_eq!(r.events.len(), 2, "bad keys dropped: {:?}", r.events);
        assert_eq!(r.gateways.len(), 1, "malformed id dropped");
        assert_eq!(r.gateways[0].last, "t[31m", "control characters removed");
        assert!(st.rendezvous.is_none());
    }

    #[test]
    fn drops_unpinned_url_and_rejects_junk() {
        let st = parse_reach_stats(r#"{"relay_offer":{"url":"http://evil/"},"rendezvous":{"registered":2,"max_gateways":1024}}"#).unwrap();
        assert_eq!(st.relay_offer.unwrap().url, "");
        assert_eq!(st.rendezvous.unwrap().registered, 2);
        assert!(parse_reach_stats("not json").is_err());
    }
}

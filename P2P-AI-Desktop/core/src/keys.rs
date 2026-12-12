//! keys -- the gateway's API keys and their usage, for the desktop app's Gateway view (phase 2;
//! docs/features/desktop-app.md, docs/restructure/desktop-app.md section 4).
//!
//! Purpose: people send prompts to a gateway with an API key. The operator hands one key to each person, watches how
//! many tokens each key used this month, and deletes a key to cut its owner off. This module does that through the
//! gateway's documented admin API on this machine, using the same client as node approval ([`crate::admin::Admin`]):
//!
//! | Call | Endpoints |
//! |---|---|
//! | [`list`] | `GET /v1/admin/keys` and `GET /v1/admin/usage`, joined by key id |
//! | [`create`] | `POST /v1/admin/keys` `{name, role: "user", monthly_token_cap?, min_trust?}` |
//! | [`delete`] | `DELETE /v1/admin/keys/{id}` |
//! | [`update`] | `PATCH /v1/admin/keys/{id}` `{monthly_token_cap, min_trust}` (Go gateway, since 2026-11-17) |
//!
//! Inputs and trust boundaries: the key name, monthly cap, trust level and key id come from the webview (untrusted,
//! allow-listed here before any request); the gateway's answers are parsed into fixed types and bounded.
//!
//! Security controls:
//!
//! * Only `user` keys are made here. Admin and monitor keys stay a deliberate admin-API action, so a mistaken click
//!   cannot hand out admin rights (least privilege, NIST AC-6).
//! * The new key's secret never reaches the webview: [`create`] writes it to a new owner-only file the operator
//!   names, and the view gets the key's id and name only (CWE-522, CWE-532, CWE-200).
//! * The root admin key (`admin-root`) cannot be deleted from the app (the gateway refuses too).
//! * Names, ids, caps and trust levels are allow-listed with the gateway's own rules (CWE-20); answers are cut to
//!   bounded sizes (CWE-400); names are shown with textContent only (CWE-79).
//!
//! Dependencies: serde/serde_json (answers), the admin client in [`crate::admin`].

use crate::admin::{Admin, AdminError, TRUST_LEVELS};
use crate::issue::{write_owner_only, WriteError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Most keys shown. SECURITY: bounds memory and the view (CWE-400).
const MAX_KEYS: usize = 4096;
/// Largest monthly token cap accepted (one trillion); the gateway itself only needs a non-negative whole number.
pub const MAX_CAP: i64 = 1_000_000_000_000;

/// One API key as the Gateway view shows it: who it is for, its limits and this month's use. Never the secret.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct KeyRow {
    pub id: String,
    pub name: String,
    pub role: String,
    /// None: no cap (admin keys).
    pub monthly_cap: Option<i64>,
    /// The lowest node trust level this key's prompts may go to.
    pub min_trust: String,
    pub total_tokens: i64,
    pub requests: i64,
}

/// True for a key name the gateway accepts: 1 to 64 of letters, digits, `_`, space, `.`, `@`, `-` (its `nameRe`).
pub fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_ .@-".contains(&b))
}

/// True for an id of a key the app may delete: `k` and 10 lowercase hex (keys the gateway made).
///
/// SECURITY: `admin-root` and anything else is refused, so the app can neither delete the root key nor build another
/// admin path from this value (CWE-20, CWE-22).
pub fn key_id_ok(s: &str) -> bool {
    s.len() == 11
        && s.starts_with('k')
        && s[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The JSON body for a new user key. `cap` None means the gateway's default cap; `trust` None its default level.
pub fn create_body(
    name: &str,
    cap: Option<i64>,
    trust: Option<&str>,
) -> Result<String, AdminError> {
    if !name_ok(name) {
        return Err(AdminError::Invalid(
            "the name may have 1 to 64 letters, digits, spaces and . _ @ -",
        ));
    }
    // SECURITY: only user keys are made from the app (NIST AC-6).
    let mut b = json!({ "name": name, "role": "user" });
    if let Some(c) = cap {
        if !(0..=MAX_CAP).contains(&c) {
            return Err(AdminError::Invalid(
                "the monthly token cap must be a whole number from 0 up",
            ));
        }
        b["monthly_token_cap"] = json!(c);
    }
    if let Some(t) = trust {
        if !TRUST_LEVELS.contains(&t) {
            return Err(AdminError::Invalid(
                "the trust level must be private, trusted or public",
            ));
        }
        b["min_trust"] = json!(t);
    }
    Ok(b.to_string())
}

/// The JSON body that changes a user key's limits. `cap` None means the gateway's default cap; `trust` "" its default
/// level. Both fields are always sent, so the key ends up exactly as the form shows it.
///
/// SECURITY: the same allow-lists as [`create_body`]; nothing else (role, models) can be sent (CWE-20, CWE-915).
pub fn update_body(cap: Option<i64>, trust: &str) -> Result<String, AdminError> {
    if let Some(c) = cap {
        if !(0..=MAX_CAP).contains(&c) {
            return Err(AdminError::Invalid(
                "the monthly token cap must be a whole number from 0 up",
            ));
        }
    }
    if !trust.is_empty() && !TRUST_LEVELS.contains(&trust) {
        return Err(AdminError::Invalid(
            "the trust level must be private, trusted or public",
        ));
    }
    Ok(json!({ "monthly_token_cap": cap, "min_trust": trust }).to_string())
}

fn clean(s: &str, n: usize) -> String {
    // SECURITY: control characters dropped and length bounded before the view sees it (CWE-117, CWE-400).
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

fn int(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))
}

/// Joins the answers of `GET /v1/admin/keys` and `GET /v1/admin/usage` into one row per key.
pub fn parse_keys(keys_body: &str, usage_body: &str) -> Result<Vec<KeyRow>, AdminError> {
    #[derive(Deserialize)]
    struct Keys {
        keys: Vec<Value>,
    }
    #[derive(Deserialize)]
    struct Usage {
        #[serde(default)]
        usage: Vec<Value>,
    }
    let k: Keys = serde_json::from_str(keys_body).map_err(|_| AdminError::Answer)?;
    let u: Usage = serde_json::from_str(usage_body).map_err(|_| AdminError::Answer)?;
    let mut used: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for r in u.usage.iter().take(MAX_KEYS) {
        if let Some(id) = r["key_id"].as_str() {
            let t = int(&r["total_tokens"]).unwrap_or(0);
            let q = int(&r["requests"]).unwrap_or(0);
            used.insert(id.to_string(), (t, q));
        }
    }
    let mut out = Vec::new();
    for v in k.keys.iter().take(MAX_KEYS) {
        let id = match v["id"].as_str() {
            Some(i) if !i.is_empty() && i.len() <= 64 => i.to_string(),
            _ => continue,
        };
        let (total_tokens, requests) = used.get(&id).copied().unwrap_or((0, 0));
        out.push(KeyRow {
            name: clean(v["name"].as_str().unwrap_or(""), 64),
            role: clean(v["role"].as_str().unwrap_or(""), 16),
            monthly_cap: int(&v["monthly_cap"]),
            min_trust: clean(v["min_trust"].as_str().unwrap_or(""), 16),
            total_tokens,
            requests,
            id,
        });
    }
    Ok(out)
}

/// Lists every key with this month's use.
pub fn list(a: &Admin) -> Result<Vec<KeyRow>, AdminError> {
    let keys = a.send("GET", "/v1/admin/keys", None)?;
    let usage = a.send("GET", "/v1/admin/usage", None)?;
    parse_keys(&keys, &usage)
}

/// The text of a key file: what it is, how to use it, and the key.
pub fn key_file_text(name: &str, id: &str, secret: &str) -> String {
    format!(
        "# P2P-AI API key for {name} (key id {id}).\n\
         # Keep it private. Send it over a private channel. It works until the gateway's operator deletes it.\n\
         # Use it as the HTTP header: Authorization: Bearer <the key below>\n\
         P2P_API_KEY={secret}\n"
    )
}

/// True for a secret shaped like a gateway key: `p2p-` then at most 124 of `A-Z a-z 0-9 - _`.
/// SECURITY: a value of any other shape is never written to a file or a config (CWE-20).
pub fn secret_ok(secret: &str) -> bool {
    secret.starts_with("p2p-")
        && secret.len() > 4
        && secret.len() <= 128
        && secret[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Asks the gateway for a new user key (`body` from [`create_body`]) and returns its id, its secret and the answer.
///
/// Shared by [`create`] (key file for a person) and the agents matrix (`agents.rs`, a key file for this computer's
/// coding agents). Security: the id and the secret are checked before anything is written (CWE-20); the caller owns
/// the secret and must not log it (CWE-532).
pub(crate) fn create_secret(
    a: &Admin,
    body: String,
) -> Result<(String, String, Value), AdminError> {
    let ans = a
        .send("POST", "/v1/admin/keys", Some(body))
        .map_err(|e| match e {
            AdminError::Status(400) => {
                AdminError::Invalid("the gateway refused that name or limit")
            }
            other => other,
        })?;
    let v: Value = serde_json::from_str(&ans).map_err(|_| AdminError::Answer)?;
    let id = v["id"].as_str().unwrap_or("").to_string();
    let secret = v["key"].as_str().unwrap_or("").to_string();
    // SECURITY: the secret must look like a gateway key before it is written anywhere (CWE-20).
    if !key_id_ok(&id) || !secret_ok(&secret) {
        return Err(AdminError::Answer);
    }
    Ok((id, secret, v))
}

/// Makes a user key and writes its secret to a new owner-only file at `path`. Returns the new key's row.
///
/// The file is checked before the key is made, so a bad path makes no key. If writing fails after the key exists, the
/// key is deleted again, so no key exists that nobody holds.
/// Security: the secret is read from the answer, written once to the file and dropped; it is not in the returned row
/// or in any error (CWE-522, CWE-532).
pub fn create(
    a: &Admin,
    name: &str,
    cap: Option<i64>,
    trust: Option<&str>,
    path: &Path,
) -> Result<KeyRow, AdminError> {
    let body = create_body(name, cap, trust)?;
    if !path.is_absolute() {
        return Err(AdminError::Invalid(
            "type the full path for the new key file",
        ));
    }
    // SECURITY: refuse an existing name (or a link someone placed there) before the key exists (CWE-59).
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(AdminError::Invalid(
            "a file with that name exists already; choose a new name",
        ));
    }
    let (id, secret, v) = create_secret(a, body)?;
    if let Err(e) = write_owner_only(path, &key_file_text(name, &id, &secret)) {
        // Roll back: a key nobody holds is only a risk.
        let _ = delete(a, &id);
        return Err(AdminError::Invalid(match e {
            WriteError::Exists => "a file with that name exists already; choose a new name",
            WriteError::Relative => "type the full path for the new key file",
            WriteError::Create | WriteError::Io => {
                "the key file could not be written there, so the key was deleted again"
            }
        }));
    }
    Ok(KeyRow {
        id,
        name: name.to_string(),
        role: "user".into(),
        monthly_cap: int(&v["monthly_cap"]),
        min_trust: clean(v["min_trust"].as_str().unwrap_or(""), 16),
        total_tokens: 0,
        requests: 0,
    })
}

/// Changes a user key's monthly token cap and lowest node trust level in place; its secret and usage stay.
///
/// Security: only ids of keys the gateway made (`k` and 10 hex, never `admin-root`) are sent (CWE-20); the gateway
/// refuses admin keys too (NIST AC-6). A 404 or 405 from a gateway without the route is reported plainly.
pub fn update(a: &Admin, id: &str, cap: Option<i64>, trust: &str) -> Result<(), AdminError> {
    if !key_id_ok(id) {
        return Err(AdminError::Invalid(
            "that key cannot be changed from the app",
        ));
    }
    let body = update_body(cap, trust)?;
    a.send("PATCH", &format!("/v1/admin/keys/{id}"), Some(body))
        .map(|_| ())
        .map_err(|e| match e {
            AdminError::Status(404) | AdminError::Status(405) => AdminError::Invalid(
                "this gateway cannot change a key's limits yet (needs the Go gateway from 2026-11-17 or later), or the key is gone",
            ),
            AdminError::Status(400) => AdminError::Invalid("the gateway refused those limits"),
            other => other,
        })
}

/// Deletes a key; its owner's requests fail at once. The gateway keeps the key's data (projects, files) for the
/// operator to move or purge with the admin API.
pub fn delete(a: &Admin, id: &str) -> Result<(), AdminError> {
    if !key_id_ok(id) {
        return Err(AdminError::Invalid(
            "that key cannot be deleted from the app",
        ));
    }
    a.send("DELETE", &format!("/v1/admin/keys/{id}"), None)
        .map(|_| ())
        .map_err(|e| match e {
            AdminError::Status(404) => AdminError::Invalid("that key does not exist any more"),
            other => other,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_body_is_allow_listed() {
        assert_eq!(
            update_body(Some(500), "private").unwrap(),
            r#"{"min_trust":"private","monthly_token_cap":500}"#
        );
        assert_eq!(
            update_body(None, "").unwrap(),
            r#"{"min_trust":"","monthly_token_cap":null}"#
        );
        assert!(update_body(Some(-1), "").is_err());
        assert!(update_body(Some(MAX_CAP + 1), "").is_err());
        assert!(update_body(None, "everyone").is_err());
        assert!(update_body(None, "admin").is_err());
    }
}

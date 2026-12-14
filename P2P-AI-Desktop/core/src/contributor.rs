//! contributor -- the desktop "Contribute this computer" screen (opt-in; follow-up of P2P-AI PRC-B-31, contributor
//! accounts; docs/features/contributor-accounts.md section "Desktop app").
//!
//! Purpose: a person who runs this computer's node with the built-in engine binds the node's key to their P2P-AI
//! account at the node's gateway, so the node's credits and reputation count for the account, and sees the account's
//! bound nodes and combined score, or unbinds the node. Nothing happens until the person presses a button.
//!
//! Flow: [`target`] reads the gateway id from `<setup>/builtin/node.json` (written by [`crate::builtin::prepare`]);
//! [`begin`] starts a browser sign-in with scope `contribute` only (the account service grants it only to a passkey or
//! password + authenticator code sign-in); after [`crate::account::Pending::finish`], [`run`] asks that account service
//! for a 5-minute token with audience = the gateway id and hands it on STANDARD INPUT to
//! `<setup>/native-bin/p2pnode --config <setup>/builtin/node.json --contributor bind|status|unbind`. The node talks to
//! its own gateway with its own TLS settings and signs with its own key, so this app never reads the node key. Then
//! [`run`] signs the contribute session out at the account service (it is only needed for this one action).
//!
//! Inputs and trust boundaries: node.json and the program in the app's own setup folder; the account service's answers
//! (through [`crate::account`]); the node program's one JSON line (parsed into fixed fields, size-capped).
//! Security:
//! - Least privilege: the sign-in asks for `contribute` only, and the session is ended right after use (NIST AC-6,
//!   AC-12). The token is never stored (memory store only), never logged, never put on a command line or in the
//!   environment (stdin only), never returned to the webview (CWE-214, CWE-522, CWE-532).
//! - The program comes only from `<setup>/native-bin/` with a fixed name and fixed arguments (CWE-78, CWE-88,
//!   CWE-426); its output is capped at 64 KiB and the run is killed after 90 s (CWE-400).
//! - The gateway id from node.json is allow-listed before it is used as a token audience (CWE-20); answers from the
//!   gateway reach the page only as fixed fields with control characters removed (CWE-79, CWE-117).
//!
//! Dependencies: serde/serde_json (already used by the core) and the core's own account and builtin modules.

use crate::account::{self, AccountError, Pending, Signed, TokenStore};
use serde::Serialize;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Largest output read from the node program. SECURITY: bounds memory (CWE-400).
const MAX_OUTPUT: u64 = 64 * 1024;
/// How long one node run may take.
const RUN_LIMIT: Duration = Duration::from_secs(90);

/// The node this screen acts for.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Target {
    /// The gateway the node joined (token audience).
    pub gateway_id: String,
    /// True when `<setup>/native-bin/p2pnode` exists.
    pub program_ready: bool,
}

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Bind this node's key to the account.
    Bind,
    /// List the account's bound nodes and its combined score.
    Status,
    /// Unbind this node.
    Unbind,
}

impl Action {
    /// Parses the webview's word (fixed set, CWE-20).
    pub fn parse(s: &str) -> Option<Action> {
        match s {
            "bind" => Some(Action::Bind),
            "status" => Some(Action::Status),
            "unbind" => Some(Action::Unbind),
            _ => None,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Action::Bind => "bind",
            Action::Status => "status",
            Action::Unbind => "unbind",
        }
    }
}

/// One bound node as the page shows it.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct NodeRow {
    pub peer_id: String,
    pub node: String,
    pub approved: Option<bool>,
    pub quarantined: bool,
    pub this_node: bool,
}

/// The result shown on the page. Never a token.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Outcome {
    pub ok: bool,
    pub action: String,
    /// This node's peer id (public).
    pub peer_id: String,
    pub gateway_id: String,
    /// One plain sentence.
    pub message: String,
    /// The gateway's status code on a refusal (0 otherwise).
    pub status: u16,
    pub nodes: Vec<NodeRow>,
    pub max_nodes: u32,
    /// Combined score 0..1 (pooled reputation x credit quality), when the gateway sent one.
    pub combined: Option<f64>,
    pub quarantined_nodes: u32,
}

/// Memory-only token store: the contribute session never reaches the keychain or a file (CWE-522).
#[derive(Default)]
struct MemStore(Mutex<Option<String>>);

impl TokenStore for MemStore {
    fn load(&self) -> Result<Option<String>, AccountError> {
        Ok(self.0.lock().map_err(|_| AccountError::Keychain)?.clone())
    }
    fn save(&self, value: &str) -> Result<(), AccountError> {
        *self.0.lock().map_err(|_| AccountError::Keychain)? = Some(value.to_string());
        Ok(())
    }
    fn delete(&self) -> Result<(), AccountError> {
        *self.0.lock().map_err(|_| AccountError::Keychain)? = None;
        Ok(())
    }
}

fn node_json(setup: &Path) -> PathBuf {
    crate::builtin::dir(setup).join("node.json")
}

/// True for a gateway id the gateway and the account service accept (3-128 of `a-z 0-9 . _ : -`, starting with a
/// letter or digit). SECURITY: CWE-20.
fn gateway_id_ok(id: &str) -> bool {
    (3..=128).contains(&id.len())
        && id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:-".contains(&b))
}

/// The node this setup runs with the built-in engine, or None (no node.json yet, or no valid gateway id).
pub fn target(setup: &Path) -> Option<Target> {
    let raw = std::fs::read(node_json(setup)).ok()?;
    if raw.len() > 256 * 1024 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let gid = v.get("gateway_id")?.as_str()?.to_string();
    if !gateway_id_ok(&gid) {
        return None;
    }
    Some(Target {
        gateway_id: gid,
        program_ready: crate::builtin::program(setup, "p2pnode").is_file(),
    })
}

/// Starts the browser sign-in with scope `contribute` only at the account service `home`.
pub fn begin(home: &str) -> Result<Pending, AccountError> {
    account::start_with_scopes(home, "contribute")
}

/// Removes control characters and caps the length (for text shown on the page). SECURITY: CWE-79, CWE-117.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Parses the node program's one JSON object into an [`Outcome`] (only known fields).
pub fn parse_output(out: &str, action: Action) -> Outcome {
    let mut o = Outcome {
        action: action.word().to_string(),
        ..Default::default()
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(out.trim()) else {
        o.message = "the node program gave no readable answer".into();
        return o;
    };
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("");
    o.ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
    o.peer_id = clean(s("peer_id"), 40);
    o.gateway_id = clean(s("gateway_id"), 128);
    o.status = v
        .get("status")
        .and_then(|x| x.as_u64())
        .filter(|n| *n < 1000)
        .unwrap_or(0) as u16;
    if !o.ok {
        o.message = match (o.status, s("code")) {
            (401, _) => "The gateway did not accept your account. Does it accept sign-ins from this account service?".into(),
            (403, _) => "The gateway refused: contributor accounts may be off there, or the sign-in lacked the contribute permission.".into(),
            (404, _) => "The gateway has contributor accounts turned off.".into(),
            (409, _) | (429, _) | (400, _) => clean(s("message"), 300),
            _ => clean(s("message"), 300),
        };
        if o.message.is_empty() {
            o.message = "The request did not go through.".into();
        }
        return o;
    }
    let sum = v.get("summary");
    if let Some(sum) = sum {
        if let Some(list) = sum.get("nodes").and_then(|n| n.as_array()) {
            for n in list.iter().take(1000) {
                let peer = clean(n.get("peer_id").and_then(|x| x.as_str()).unwrap_or(""), 40);
                o.nodes.push(NodeRow {
                    this_node: !peer.is_empty() && peer == o.peer_id,
                    peer_id: peer,
                    node: clean(n.get("node").and_then(|x| x.as_str()).unwrap_or(""), 128),
                    approved: n.get("approved").and_then(|x| x.as_bool()),
                    quarantined: n
                        .get("reputation")
                        .and_then(|r| r.get("quarantined"))
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                });
            }
        }
        o.max_nodes = sum
            .get("max_nodes")
            .and_then(|x| x.as_u64())
            .unwrap_or(0)
            .min(100_000) as u32;
        if let Some(sc) = sum.get("score") {
            o.combined = sc
                .get("combined")
                .and_then(|x| x.as_f64())
                .filter(|f| (0.0..=1.0).contains(f));
            o.quarantined_nodes = sc
                .get("quarantined_nodes")
                .and_then(|x| x.as_u64())
                .unwrap_or(0)
                .min(100_000) as u32;
        }
    }
    o.message = match action {
        Action::Bind => "This computer's node now counts for your account at this gateway.".into(),
        Action::Unbind => {
            "This computer's node no longer counts for your account at this gateway.".into()
        }
        Action::Status => format!(
            "{} node(s) bound to your account at this gateway.",
            o.nodes.len()
        ),
    };
    o
}

/// Runs the node program with the token on stdin and returns its output (at most [`MAX_OUTPUT`]).
fn run_node(
    program: &Path,
    config: &Path,
    action: Action,
    token: &str,
) -> Result<String, AccountError> {
    // SECURITY: fixed program path and arguments; no shell; the token only on stdin (CWE-78, CWE-214).
    let mut child = Command::new(program)
        .arg("--config")
        .arg(config)
        .arg("--contributor")
        .arg(action.word())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| AccountError::Input("the node program could not be started"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(token.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let mut stdout = child.stdout.take().ok_or(AccountError::Answer)?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = (&mut stdout).take(MAX_OUTPUT).read_to_string(&mut buf);
        buf
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > RUN_LIMIT => {
                let _ = child.kill(); // SECURITY: bounded run (CWE-400)
                let _ = child.wait();
                return Err(AccountError::Input(
                    "the node program did not finish in 90 seconds",
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return Err(AccountError::Answer),
        }
    }
    reader.join().map_err(|_| AccountError::Answer)
}

/// Runs `action` for the node of `setup` with the finished contribute sign-in, then ends that sign-in.
///
/// Errors: `MustChange` (one-time password), `Input` with a fixed reason (no built-in node, no program, no token for
/// this gateway). A refusal by the gateway is an [`Outcome`] with `ok: false`, not an error.
pub fn run(setup: &Path, signed: Signed, action: Action) -> Result<Outcome, AccountError> {
    let store = MemStore::default();
    let result = (|| {
        let mut signed = signed;
        if signed.must_change() {
            return (Err(AccountError::MustChange), signed);
        }
        let Some(t) = target(setup) else {
            return (
                Err(AccountError::Input(
                    "this computer runs no node with the built-in engine yet; set it up and start it first",
                )),
                signed,
            );
        };
        let program = crate::builtin::program(setup, "p2pnode");
        if !program.is_file() {
            return (
                Err(AccountError::Input(
                    "the node program is missing from native-bin",
                )),
                signed,
            );
        }
        let token = match signed.token(&store, &t.gateway_id, Some("contribute")) {
            Ok(tok) => tok,
            Err(AccountError::Ended) => {
                return (
                    Err(AccountError::Input(
                        "the account service gave no contribute token for this gateway; it may need a confirmed email or the gateway is not listed",
                    )),
                    signed,
                )
            }
            Err(e) => return (Err(e), signed),
        };
        let out = run_node(&program, &node_json(setup), action, &token);
        (out.map(|o| parse_output(&o, action)), signed)
    })();
    let (res, signed) = result;
    // SECURITY: the contribute session is for this one action; end it at the account service (NIST AC-12).
    let _ = signed.sign_out(&store);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_are_allow_listed() {
        assert_eq!(Action::parse("bind"), Some(Action::Bind));
        assert_eq!(Action::parse("status"), Some(Action::Status));
        assert_eq!(Action::parse("unbind"), Some(Action::Unbind));
        for bad in [
            "",
            "Bind",
            "delete",
            "bind; rm -rf /",
            "unbind --contributor-peer x",
        ] {
            assert_eq!(Action::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn contribute_scope_is_allowed_alone() {
        assert!(begin("https://accounts.example.org").is_ok());
        assert!(
            account::start_with_scopes("https://accounts.example.org", "contribute x").is_err()
        );
        assert!(begin("http://accounts.example.org").is_err());
    }

    #[test]
    fn target_reads_node_json() {
        let tmp = std::env::temp_dir().join(format!("contrib-target-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(crate::builtin::dir(&tmp)).unwrap();
        assert_eq!(target(&tmp), None);
        std::fs::write(node_json(&tmp), r#"{"gateway_id":"gw-home.1"}"#).unwrap();
        assert_eq!(
            target(&tmp),
            Some(Target {
                gateway_id: "gw-home.1".into(),
                program_ready: false
            })
        );
        for bad in ["GW", "a b c", "-lead", "x"] {
            std::fs::write(node_json(&tmp), format!(r#"{{"gateway_id":"{bad}"}}"#)).unwrap();
            assert_eq!(target(&tmp), None, "{bad}");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_status_output() {
        let me = "a".repeat(40);
        let other = "b".repeat(40);
        let out = format!(
            r#"{{"ok":true,"action":"status","peer_id":"{me}","gateway_id":"gw-1","summary":{{"nodes":[{{"peer_id":"{me}","node":"pc\u0007","approved":true}},{{"peer_id":"{other}","reputation":{{"quarantined":true}}}}],"max_nodes":8,"score":{{"combined":0.42,"quarantined_nodes":1}}}}}}"#
        );
        let o = parse_output(&out, Action::Status);
        assert!(o.ok);
        assert_eq!(o.nodes.len(), 2);
        assert!(o.nodes[0].this_node && !o.nodes[1].this_node);
        assert_eq!(o.nodes[0].node, "pc");
        assert!(o.nodes[1].quarantined);
        assert_eq!(o.max_nodes, 8);
        assert_eq!(o.combined, Some(0.42));
        assert_eq!(o.quarantined_nodes, 1);
    }

    #[test]
    fn parse_refusals_and_junk() {
        let o = parse_output(
            r#"{"ok":false,"status":409,"code":"conflict","message":"this node is bound to another account\u001b[31m"}"#,
            Action::Bind,
        );
        assert!(!o.ok);
        assert_eq!(o.status, 409);
        assert_eq!(o.message, "this node is bound to another account[31m");
        let o = parse_output(r#"{"ok":false,"status":404}"#, Action::Bind);
        assert!(o.message.contains("turned off"));
        let o = parse_output("not json", Action::Status);
        assert!(!o.ok && !o.message.is_empty());
        let o = parse_output(
            r#"{"ok":true,"summary":{"score":{"combined":7.5}}}"#,
            Action::Status,
        );
        assert_eq!(o.combined, None, "out-of-range score dropped");
    }
}

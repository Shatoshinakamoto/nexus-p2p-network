//! account -- "Sign in with a P2P-AI account" for the desktop app (ADR-030 phase A3, desktop;
//! docs/features/desktop-account-sign-in.md).
//!
//! Purpose: the person signs in at their account service (the "home", `cmd/p2p-accounts`) in the system browser, the
//! way RFC 8252 asks native apps to: authorization code + PKCE S256, redirect to a one-shot listener on 127.0.0.1.
//! The app then shows the account, its sessions (with End), lets the person pick their own password when the operator
//! gave them a one-time one, builds the `--accounts-homes` value for this computer's gateway, and checks that the own
//! gateway accepts the account's token.
//!
//! Inputs and trust boundaries:
//! - the home URL typed by the person (allow-listed: `https://`, or `http://` on a loopback IP literal for tests);
//! - the browser's request to the loopback listener (untrusted: any local program can send one; only the exact path,
//!   a matching state and a bounded code are accepted);
//! - the home's answers (parsed into fixed types, size-capped, never echoed);
//! - the refresh token, kept by the caller's [`TokenStore`] (the OS keychain in the app, memory in tests).
//!
//! Security controls:
//! - PKCE S256 with a 256-bit verifier and a 256-bit state from the OS CSPRNG (RFC 7636, CWE-330), state compared in
//!   constant time (login CSRF, RFC 6749 10.12);
//! - the listener binds 127.0.0.1 on a random port, takes one matching answer, closes, and gives up after 5 minutes
//!   or on Cancel (RFC 8252 7.3, 8.3; CWE-400); its page sends `default-src 'none'` and `no-store`;
//! - HTTPS with the Mozilla roots (webpki-roots via ureq), TLS 1.2+, no redirects, no proxy, 15 s timeout, 64 KiB
//!   answers (NIST SC-8, CWE-295, CWE-601, CWE-918, CWE-400); plain HTTP only to 127.0.0.1 / ::1 (INSECURE — DEV ONLY);
//! - the refresh token goes only to the store and to the home; it is never returned to the webview, logged or put in
//!   an error (CWE-522, CWE-532); every refresh stores the rotated token before the new access token is used, and the
//!   caller holds one lock per account so two refreshes never race (CWE-362);
//! - a refused refresh forgets the sign-in (CWE-613); a 429 is "busy", not "signed out"; sign-out revokes at the home.
//!
//! Dependencies: ureq 3 (already the app's HTTPS client), serde/serde_json, sha2 + base64 (already locked), getrandom
//! 0.2 (already in the lock through ring) for the CSPRNG.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The account service's built-in client id for this app (`NativeClients` in internal/accounts/config.go).
pub const CLIENT_ID: &str = "p2p-desktop";
/// Scopes asked for: the account itself (profile, sessions, password) and chat (the gateway check).
pub const SCOPES: &str = "account chat";
/// How long the browser sign-in may take before the listener gives up.
pub const SIGN_IN_WAIT: Duration = Duration::from_secs(300);
/// Largest answer read from the home. SECURITY: bounds memory (CWE-400).
const MAX_ANSWER: u64 = 64 * 1024;
/// Largest request the loopback listener reads. SECURITY: CWE-400.
const MAX_CALLBACK: usize = 8 * 1024;
/// A cached access token is used until this long before it expires.
const EARLY: Duration = Duration::from_secs(60);

/// What can go wrong. The text never carries a token, a code or an answer body (CWE-209, CWE-532).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountError {
    /// A setting typed by the person is not acceptable; the text says why.
    Input(&'static str),
    /// The home could not be reached.
    Unreachable,
    /// The home is rate-limiting this computer (429); the sign-in is kept.
    Busy,
    /// The account session ended at the home (signed out elsewhere, ended on the sessions list, disabled).
    Ended,
    /// The home wants the person to pick their own password first.
    MustChange,
    /// The home refused the request; the text is a fixed description.
    Refused(&'static str),
    /// The home answered something this app does not understand.
    Answer,
    /// The OS keychain could not be used.
    Keychain,
    /// The person pressed Cancel, or another sign-in started.
    Cancelled,
    /// Nobody finished the browser sign-in in time.
    TimedOut,
    /// Not signed in.
    NotSignedIn,
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            AccountError::Input(s) => s,
            AccountError::Unreachable => "the account service could not be reached",
            AccountError::Busy => "the account service is busy; try again in a minute",
            AccountError::Ended => "your account sign-in has ended; sign in again",
            AccountError::MustChange => {
                "pick your own password first (the operator gave you a one-time password)"
            }
            AccountError::Refused(s) => s,
            AccountError::Answer => "the account service sent an unexpected answer",
            AccountError::Keychain => "the system keychain could not be used to keep the sign-in",
            AccountError::Cancelled => "the sign-in was cancelled",
            AccountError::TimedOut => {
                "the sign-in was not finished in the browser within 5 minutes"
            }
            AccountError::NotSignedIn => "not signed in with a P2P-AI account",
        };
        f.write_str(s)
    }
}

impl std::error::Error for AccountError {}

/// Where the refresh token is kept. The app uses the OS keychain; tests use memory.
///
/// Security: implementations must keep the value out of files the app writes, logs and the environment (CWE-522).
pub trait TokenStore {
    /// The stored sign-in (opaque JSON written by [`Signed`]), or None.
    fn load(&self) -> Result<Option<String>, AccountError>;
    /// Replaces the stored sign-in.
    fn save(&self, value: &str) -> Result<(), AccountError>;
    /// Forgets the stored sign-in (no error when there is none).
    fn delete(&self) -> Result<(), AccountError>;
}

/// Checks and normalises a home URL: `https://host[:port][/path]` without user info, query or fragment, or
/// `http://127.0.0.1:<port>` / `http://[::1]:<port>` for local tests (INSECURE — DEV ONLY). Returns it without a
/// trailing slash.
///
/// Security: an allow-list (CWE-20); plain HTTP would carry codes and tokens in clear text (CWE-319), and a host name
/// such as `localhost` can be re-pointed (RFC 8252 8.3), so only IP literals get the exception.
pub fn home_url(raw: &str) -> Result<String, AccountError> {
    const BAD: AccountError = AccountError::Input(
        "the account service address must be https://host[:port][/path] (http only for 127.0.0.1 or [::1] with a port)",
    );
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() || s.len() > 300 || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BAD);
    }
    let (scheme, rest) = s.split_once("://").ok_or(BAD)?;
    if rest.contains(['@', '?', '#', '\\']) {
        return Err(BAD);
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b))
        || path.contains("//")
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(BAD);
    }
    let (host, port) = split_host_port(authority).ok_or(BAD)?;
    match scheme {
        "https" => {
            let ok_host = host.len() <= 253
                && !host.is_empty()
                && (host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                    || host.parse::<IpAddr>().is_ok());
            if !ok_host {
                return Err(BAD);
            }
        }
        "http" => {
            // SECURITY-WARNING: plain HTTP for a home on this computer only (INSECURE — DEV ONLY).
            let loop_ip = matches!(host.parse::<IpAddr>(), Ok(ip) if ip.is_loopback() && (host == "127.0.0.1" || host == "::1"));
            if !loop_ip || port.is_none() {
                return Err(BAD);
            }
        }
        _ => return Err(BAD),
    }
    Ok(s.to_string())
}

/// Splits `host[:port]` or `[v6][:port]`; the port must be 1-65535.
fn split_host_port(a: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        (h, after.strip_prefix(':'))
    } else if let Some((h, p)) = a.rsplit_once(':') {
        (h, Some(p))
    } else {
        (a, None)
    };
    let port = match port {
        None => None,
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => Some(n),
            _ => return None,
        },
    };
    Some((host, port))
}

/// The host (and port) part of a checked home URL, for the UI.
pub fn home_host(home: &str) -> String {
    home.split_once("://")
        .map(|(_, r)| r.split('/').next().unwrap_or(r).to_string())
        .unwrap_or_default()
}

/// 32 bytes from the OS CSPRNG as base64url (43 characters). SECURITY: CWE-330, CWE-338.
pub fn random_token() -> Result<String, AccountError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b)
        .map_err(|_| AccountError::Input("the system random source failed"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

/// The S256 challenge of a verifier (RFC 7636 4.2).
pub fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Percent-encodes one value for a query or form body (RFC 3986 unreserved characters stay).
pub fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Decodes one query value (`+` is a space); None when the escapes are broken or the bytes are not UTF-8.
fn dec(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Constant-time comparison of two short strings. SECURITY: no timing hint about the state (CWE-208).
fn same(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// One browser sign-in in progress: the listener, the PKCE pair and the URL to open.
pub struct Pending {
    listener: TcpListener,
    state: String,
    verifier: String,
    redirect: String,
    home: String,
    /// The home's sign-in page for this attempt (safe to show and to open: built from the checked home URL).
    pub url: String,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("redirect", &self.redirect)
            .field("state", &"<redacted>")
            .finish()
    }
}

/// Starts a sign-in: binds the loopback listener and builds the authorize URL.
///
/// Security: 127.0.0.1 only, random port (RFC 8252 7.3); fresh state and verifier from the CSPRNG.
pub fn start(home: &str) -> Result<Pending, AccountError> {
    start_with_scopes(home, SCOPES)
}

/// Like [`start`], with an explicit scope list. NR-18 "Sign this gateway in" asks for `operate` only
/// ([`crate::operator`]); the account service grants it only to a passkey or password-plus-TOTP sign-in.
///
/// `scopes`: space-separated scope names from a fixed set (checked here, CWE-20).
pub fn start_with_scopes(home: &str, scopes: &str) -> Result<Pending, AccountError> {
    // SECURITY: only known scope words reach the authorize URL (no injection into the query, CWE-74).
    if scopes.is_empty()
        || !scopes.split(' ').all(|w| {
            matches!(
                w,
                "account"
                    | "chat"
                    | "projects:read"
                    | "projects:write"
                    | "missions"
                    | "operate"
                    | "contribute"
            )
        })
    {
        return Err(AccountError::Input("unknown sign-in scope"));
    }
    let home = home_url(home)?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|_| AccountError::Input("could not open a local port for the sign-in"))?;
    let port = listener
        .local_addr()
        .map_err(|_| AccountError::Input("could not open a local port for the sign-in"))?
        .port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let state = random_token()?;
    let verifier = random_token()?;
    let url = format!(
        "{home}/authorize?response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256&scope={}",
        enc(CLIENT_ID),
        enc(&redirect),
        enc(&state),
        enc(&challenge(&verifier)),
        enc(scopes)
    );
    Ok(Pending {
        listener,
        state,
        verifier,
        redirect,
        home,
        url,
    })
}

/// The page the browser shows after the redirect. Fixed text only.
fn reply(stream: &mut TcpStream, status: &str, body: &str) {
    let page = format!(
        "<!doctype html><meta charset=utf-8><title>P2P-AI</title><body style=\"font-family:sans-serif;margin:3em\"><p>{body}</p>"
    );
    // SECURITY: no script, no framing, nothing cached (CWE-1021, CWE-524).
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\
Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
}

/// What one request to the listener carried.
#[derive(Debug, PartialEq, Eq)]
enum Callback {
    Code(String),
    Denied,
    /// Wrong path, wrong state or a broken request: answered with 400/404 and ignored.
    Other,
}

/// Parses `GET /callback?code=..&state=.. HTTP/1.1` against the expected state.
fn parse_callback(head: &str, want_state: &str) -> Callback {
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (Some("GET"), Some(target), Some(v)) = (parts.next(), parts.next(), parts.next()) else {
        return Callback::Other;
    };
    if !v.starts_with("HTTP/1.") {
        return Callback::Other;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        return Callback::Other;
    }
    let (mut code, mut state, mut error) = (None, None, false);
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "code" => code = dec(v),
            "state" => state = dec(v),
            "error" => error = true,
            _ => {}
        }
    }
    // SECURITY: the state must be this attempt's (a local program or a web page could send any request, CWE-352).
    match state {
        Some(s) if same(&s, want_state) => {}
        _ => return Callback::Other,
    }
    if error {
        return Callback::Denied;
    }
    match code {
        // SECURITY: bounded, printable code (CWE-20).
        Some(c) if (8..=512).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_graphic()) => {
            Callback::Code(c)
        }
        _ => Callback::Other,
    }
}

impl Pending {
    /// Waits for the browser's redirect, then exchanges the code. Returns the signed-in account.
    ///
    /// `cancel` is checked every 200 ms; `wait` is normally [`SIGN_IN_WAIT`].
    /// Security: one connection at a time, 5 s read timeout, 8 KiB request cap (CWE-400); requests with another path
    /// or state are answered and ignored, so a stray local request cannot end or hijack the attempt.
    pub fn finish(self, cancel: &AtomicBool, wait: Duration) -> Result<Signed, AccountError> {
        self.listener
            .set_nonblocking(true)
            .map_err(|_| AccountError::Input("could not use the local port"))?;
        let deadline = Instant::now() + wait;
        let code = loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(AccountError::Cancelled);
            }
            if Instant::now() > deadline {
                return Err(AccountError::TimedOut);
            }
            let (mut s, peer) = match self.listener.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                Err(_) => continue,
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while buf.len() < MAX_CALLBACK && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            match parse_callback(&String::from_utf8_lossy(&buf), &self.state) {
                Callback::Code(c) => {
                    reply(
                        &mut s,
                        "200 OK",
                        "You are signed in. You can close this tab and go back to the P2P-AI app.",
                    );
                    break c;
                }
                Callback::Denied => {
                    reply(
                        &mut s,
                        "200 OK",
                        "The sign-in was cancelled. You can close this tab.",
                    );
                    return Err(AccountError::Cancelled);
                }
                Callback::Other => reply(&mut s, "404 Not Found", "Nothing here."),
            }
        };
        drop(self.listener);
        let home = Home::new(&self.home)?;
        let t = home.form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", &self.verifier),
                ("client_id", CLIENT_ID),
                ("redirect_uri", &self.redirect),
                ("resource", &self.home),
            ],
        )?;
        let tok: TokenAnswer = match t {
            (200, body) => serde_json::from_str(&body).map_err(|_| AccountError::Answer)?,
            (429, _) => return Err(AccountError::Busy),
            _ => {
                return Err(AccountError::Refused(
                    "the account service refused the sign-in",
                ))
            }
        };
        let (Some(refresh), Some(access), Some(account_id)) =
            (tok.refresh_token, tok.access_token, tok.account_id)
        else {
            return Err(AccountError::Answer);
        };
        let mut signed = Signed {
            home: self.home.clone(),
            refresh,
            account_id,
            cache: Vec::new(),
            must_change: tok.password_change_required.unwrap_or(false),
        };
        signed.remember(&self.home, access, tok.expires_in);
        Ok(signed)
    }
}

/// The token endpoint's answer (only the fields this app reads).
#[derive(Deserialize)]
struct TokenAnswer {
    refresh_token: Option<String>,
    access_token: Option<String>,
    account_id: Option<String>,
    expires_in: Option<u64>,
    password_change_required: Option<bool>,
}

/// An OAuth-shaped error body.
#[derive(Deserialize, Default)]
struct ErrAnswer {
    #[serde(default)]
    error: String,
}

/// A small HTTPS client for one home.
struct Home {
    base: String,
    agent: ureq::Agent,
}

impl Home {
    /// Security: Mozilla roots (ureq's rustls default), HTTPS only unless the home is a checked loopback http URL, no
    /// proxy, no redirects, 15 s (NIST SC-8, CWE-295, CWE-601, CWE-918).
    fn new(base: &str) -> Result<Home, AccountError> {
        let base = home_url(base)?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(base.starts_with("https://"))
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .into();
        Ok(Home { base, agent })
    }

    /// Reads a 2xx..5xx answer's status and body (capped). Transport errors become [`AccountError::Unreachable`].
    fn read(
        res: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<(u16, String), AccountError> {
        let mut res = res.map_err(|_| AccountError::Unreachable)?;
        let status = res.status().as_u16();
        let body = res
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_to_string()
            .map_err(|_| AccountError::Answer)?;
        Ok((status, body))
    }

    fn form(&self, path: &str, fields: &[(&str, &str)]) -> Result<(u16, String), AccountError> {
        let body = fields
            .iter()
            .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
            .collect::<Vec<_>>()
            .join("&");
        Self::read(
            self.agent
                .post(&format!("{}{}", self.base, path))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .send(body),
        )
    }

    fn get(&self, path: &str, bearer: Option<&str>) -> Result<(u16, String), AccountError> {
        let mut r = self.agent.get(&format!("{}{}", self.base, path));
        if let Some(t) = bearer {
            r = r.header("Authorization", &format!("Bearer {t}"));
        }
        Self::read(r.call())
    }

    fn send_json(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: Option<String>,
    ) -> Result<(u16, String), AccountError> {
        let url = format!("{}{}", self.base, path);
        let auth = format!("Bearer {bearer}");
        let res = match (method, body) {
            ("DELETE", _) => self
                .agent
                .delete(&url)
                .header("Authorization", &auth)
                .call(),
            (_, Some(b)) => self
                .agent
                .post(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(b),
            _ => return Err(AccountError::Answer),
        };
        Self::read(res)
    }
}

/// The account as the app shows it (from `/v1/me`). Names and e-mails are shown as text only (CWE-79).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub totp: bool,
    #[serde(default)]
    pub must_change: bool,
    #[serde(default)]
    pub passkeys: u32,
}

/// One signed-in app install of this account (`/v1/me/sessions`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRow {
    pub id: String,
    pub client: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub last_used: i64,
    #[serde(default)]
    pub current: bool,
}

#[derive(Deserialize)]
struct Sessions {
    #[serde(default)]
    sessions: Vec<SessionRow>,
}

/// What is kept in the store: the home, the refresh token and the account id. Never sent to the webview.
#[derive(Serialize, Deserialize)]
struct Stored {
    home: String,
    refresh: String,
    account_id: String,
}

/// A signed-in account. The caller keeps it behind one lock (single flight for refreshes, CWE-362).
pub struct Signed {
    home: String,
    refresh: String,
    account_id: String,
    /// (resource, access token, valid until)
    cache: Vec<(String, String, Instant)>,
    must_change: bool,
}

impl fmt::Debug for Signed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signed")
            .field("home", &self.home)
            .field("refresh", &"<redacted>")
            .finish()
    }
}

impl Signed {
    /// The home URL this account signs in at.
    pub fn home(&self) -> &str {
        &self.home
    }

    /// True until the person picked their own password.
    pub fn must_change(&self) -> bool {
        self.must_change
    }

    /// Gives up this sign-in's refresh token, consuming the sign-in (NR-18: the gateway, not this app, keeps an
    /// operator sign-in). The caller sends it to one place only and never stores or logs it (CWE-522, CWE-532).
    pub fn into_refresh(self) -> String {
        self.refresh
    }

    /// Writes this sign-in to the store (after sign-in and after each rotation).
    pub fn persist(&self, store: &dyn TokenStore) -> Result<(), AccountError> {
        let s = Stored {
            home: self.home.clone(),
            refresh: self.refresh.clone(),
            account_id: self.account_id.clone(),
        };
        store.save(&serde_json::to_string(&s).map_err(|_| AccountError::Answer)?)
    }

    /// Reads a sign-in back from the store (None when there is none or it is damaged; a damaged one is deleted).
    pub fn restore(store: &dyn TokenStore) -> Result<Option<Signed>, AccountError> {
        let Some(raw) = store.load()? else {
            return Ok(None);
        };
        match serde_json::from_str::<Stored>(&raw) {
            Ok(s) if home_url(&s.home).is_ok() && !s.refresh.is_empty() => Ok(Some(Signed {
                home: home_url(&s.home)?,
                refresh: s.refresh,
                account_id: s.account_id,
                cache: Vec::new(),
                must_change: false,
            })),
            _ => {
                store.delete()?;
                Ok(None)
            }
        }
    }

    fn remember(&mut self, resource: &str, token: String, expires_in: Option<u64>) {
        let ttl = Duration::from_secs(expires_in.filter(|s| (1..=3600).contains(s)).unwrap_or(300));
        self.cache.retain(|(r, _, _)| r != resource);
        self.cache
            .push((resource.to_string(), token, Instant::now() + ttl));
    }

    /// An access token for `resource` (the home URL for the account API, a gateway id for a gateway), refreshing
    /// when the cached one is about to expire. Stores the rotated refresh token before returning.
    ///
    /// Errors: [`AccountError::Ended`] means the sign-in is over (the caller forgets it); Busy and MustChange keep it.
    pub fn token(
        &mut self,
        store: &dyn TokenStore,
        resource: &str,
        scope: Option<&str>,
    ) -> Result<String, AccountError> {
        let now = Instant::now();
        if let Some((_, t, until)) = self.cache.iter().find(|(r, _, _)| r == resource) {
            if *until > now + EARLY {
                return Ok(t.clone());
            }
        }
        let home = Home::new(&self.home)?;
        let mut fields = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", self.refresh.as_str()),
            ("client_id", CLIENT_ID),
            ("resource", resource),
        ];
        if let Some(s) = scope {
            fields.push(("scope", s));
        }
        let (status, body) = home.form("/token", &fields)?;
        match status {
            200 => {}
            429 => return Err(AccountError::Busy),
            403 if serde_json::from_str::<ErrAnswer>(&body)
                .unwrap_or_default()
                .error
                == "password_change_required" =>
            {
                self.must_change = true;
                return Err(AccountError::MustChange);
            }
            // SECURITY: any other refusal means the session is over at the home (revoked, reused, expired; CWE-613).
            400..=499 => return Err(AccountError::Ended),
            _ => return Err(AccountError::Unreachable),
        }
        let t: TokenAnswer = serde_json::from_str(&body).map_err(|_| AccountError::Answer)?;
        let (Some(access), Some(next)) = (t.access_token, t.refresh_token) else {
            return Err(AccountError::Answer);
        };
        // SECURITY: keep the rotated token first; losing it would end the session at the next refresh (CWE-362).
        self.refresh = next;
        self.persist(store)?;
        self.remember(resource, access.clone(), t.expires_in);
        Ok(access)
    }

    /// The account's profile (`GET /v1/me`).
    pub fn profile(&mut self, store: &dyn TokenStore) -> Result<Profile, AccountError> {
        let home = self.home.clone();
        let t = self.token(store, &home, None)?;
        match Home::new(&home)?.get("/v1/me", Some(&t))? {
            (200, b) => {
                let p: Profile = serde_json::from_str(&b).map_err(|_| AccountError::Answer)?;
                // SECURITY: the profile must be the account this sign-in is for (CWE-345).
                if p.id != self.account_id {
                    return Err(AccountError::Answer);
                }
                self.must_change = p.must_change;
                Ok(p)
            }
            (401, _) => Err(AccountError::Ended),
            (429, _) => Err(AccountError::Busy),
            _ => Err(AccountError::Answer),
        }
    }

    /// The account's signed-in app installs.
    pub fn sessions(&mut self, store: &dyn TokenStore) -> Result<Vec<SessionRow>, AccountError> {
        let home = self.home.clone();
        let t = self.token(store, &home, None)?;
        match Home::new(&home)?.get("/v1/me/sessions", Some(&t))? {
            (200, b) => Ok(serde_json::from_str::<Sessions>(&b)
                .map_err(|_| AccountError::Answer)?
                .sessions),
            (429, _) => Err(AccountError::Busy),
            _ => Err(AccountError::Answer),
        }
    }

    /// Ends one session of this account (another device, or this one).
    ///
    /// Security: the id is allow-listed before it goes into the path (CWE-20, CWE-22).
    pub fn end_session(&mut self, store: &dyn TokenStore, id: &str) -> Result<(), AccountError> {
        if id.is_empty()
            || id.len() > 80
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(AccountError::Input("that session id is not valid"));
        }
        let home = self.home.clone();
        let t = self.token(store, &home, None)?;
        match Home::new(&home)?.send_json("DELETE", &format!("/v1/me/sessions/{id}"), &t, None)? {
            (200, _) => Ok(()),
            (404, _) => Err(AccountError::Refused("that session is already gone")),
            (429, _) => Err(AccountError::Busy),
            _ => Err(AccountError::Answer),
        }
    }

    /// Changes the password (other sessions of the account end; this one stays).
    ///
    /// Security: the passwords go only in the request body to the home over TLS; the home applies the SP 800-63B rules.
    pub fn change_password(
        &mut self,
        store: &dyn TokenStore,
        current: &str,
        new: &str,
    ) -> Result<(), AccountError> {
        if current.is_empty() || new.is_empty() || current.len() > 256 || new.len() > 256 {
            return Err(AccountError::Input(
                "type the current password and a new one (up to 256 characters)",
            ));
        }
        let home = self.home.clone();
        let t = self.token(store, &home, None)?;
        let body = serde_json::json!({ "current": current, "new": new }).to_string();
        match Home::new(&home)?.send_json("POST", "/v1/me/password", &t, Some(body))? {
            (200, _) => {
                self.must_change = false;
                // Tokens for other audiences were refused while the password had to change; ask again.
                self.cache.retain(|(r, _, _)| r == &home);
                Ok(())
            }
            (429, _) => Err(AccountError::Busy),
            (400, _) | (401, _) | (403, _) => Err(AccountError::Refused(
                "the account service refused the change: check the current password; the new one needs 8 or more characters and must not be a common password",
            )),
            _ => Err(AccountError::Answer),
        }
    }

    /// Signs out: revokes the refresh token at the home (best effort) and forgets it here.
    pub fn sign_out(self, store: &dyn TokenStore) -> Result<(), AccountError> {
        if let Ok(h) = Home::new(&self.home) {
            let _ = h.form(
                "/revoke",
                &[("token", &self.refresh), ("client_id", CLIENT_ID)],
            );
        }
        store.delete()
    }
}

/// The `--accounts-homes` value for this computer's gateway: `<home>|<Ed25519 key>` from the home's `/v1/keys`.
///
/// Security: the key is the home's public signing key, not a secret; it is checked to be 43 base64url characters
/// before it reaches setup (whose pattern checks it again).
pub fn gateway_homes_value(home: &str) -> Result<String, AccountError> {
    #[derive(Deserialize)]
    struct Key {
        #[serde(default)]
        x: String,
    }
    #[derive(Deserialize)]
    struct Keys {
        #[serde(default)]
        keys: Vec<Key>,
    }
    let h = Home::new(home)?;
    let (status, body) = h.get("/v1/keys", None)?;
    if status != 200 {
        return Err(AccountError::Answer);
    }
    let k: Keys = serde_json::from_str(&body).map_err(|_| AccountError::Answer)?;
    let x = k.keys.into_iter().next().map(|k| k.x).unwrap_or_default();
    if x.len() != 43
        || !x
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AccountError::Answer);
    }
    Ok(format!("{}|{x}", h.base))
}

/// What the own-gateway check found.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GatewayCheck {
    /// The gateway id the token was asked for (`P2P_GATEWAY_ID` in `.env`).
    pub gateway_id: String,
    /// True when the gateway answered `GET /v1/models` with the account's token.
    pub accepted: bool,
    /// The gateway's status code (0 when it was not asked, e.g. the home refused the token).
    pub status: u16,
    /// One plain sentence for the page.
    pub message: String,
}

/// Asks this computer's gateway (setup folder `dir`) whether it accepts the signed-in account: gets a token with
/// audience = the setup's `P2P_GATEWAY_ID` and scope `chat`, then calls `GET /v1/models` on 127.0.0.1.
///
/// Security: the token goes only to the stack's gateway over TLS to its own CA (NIST SC-8, CWE-295); the gateway id
/// comes from the operator's own `.env` and is allow-listed (CWE-20); the answer body is not read into the result.
pub fn check_gateway(
    signed: &mut Signed,
    store: &dyn TokenStore,
    dir: &std::path::Path,
) -> Result<GatewayCheck, AccountError> {
    let env = crate::admin::read_env(dir)
        .map_err(|_| AccountError::Input("this folder has no gateway setup yet"))?;
    let id = env
        .lines()
        .filter_map(|l| l.strip_prefix("P2P_GATEWAY_ID="))
        .next_back()
        .map(|v| v.trim().trim_matches('"').to_string())
        .unwrap_or_default();
    if id.len() < 3
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:-".contains(&b))
    {
        return Err(AccountError::Input(
            "P2P_GATEWAY_ID in .env is missing or not a plain name",
        ));
    }
    let mk = |accepted: bool, status: u16, message: &str| GatewayCheck {
        gateway_id: id.clone(),
        accepted,
        status,
        message: message.to_string(),
    };
    if id == "volunteer-gw" {
        return Ok(mk(false, 0, "This gateway uses the shared id volunteer-gw. Set a unique gateway id in Setup before it accepts accounts."));
    }
    let token = match signed.token(store, &id, Some("chat")) {
        Ok(t) => t,
        Err(AccountError::MustChange) => return Ok(mk(
            false,
            0,
            "Pick your own password first; until then the account service gives no gateway tokens.",
        )),
        Err(AccountError::Refused(_)) => {
            return Ok(mk(
                false,
                0,
                "The account service would not give a token for this gateway.",
            ))
        }
        Err(e) => return Err(e),
    };
    let (base, agent) = crate::admin::stack_client(dir, &env).map_err(|_| {
        AccountError::Input("this setup's CA certificate (tls/ca/ca.pem) is missing or not valid")
    })?;
    let res = agent
        .get(&format!("{base}/v1/models"))
        .header("Authorization", &format!("Bearer {token}"))
        .call();
    let status = match res {
        Ok(r) => r.status().as_u16(),
        Err(_) => {
            return Ok(mk(
                false,
                0,
                "The gateway on this computer did not answer. Is the stack started?",
            ))
        }
    };
    Ok(match status {
        200 => mk(true, status, "Your gateway accepts this account."),
        401 => mk(false, status, "Your gateway refused the account token. Turn on \"Account sign-in (universal P2P-AI accounts)\" in Setup with this account service (Use for my gateway does it), then Set up and Start again."),
        403 => mk(false, status, "Your gateway knows the account but refused this request (scope or limits)."),
        _ => mk(false, status, "Your gateway answered with an unexpected status."),
    })
}

/// The first home in a setup's `P2P_ACCOUNTS_HOMES` (`.env`), to prefill the sign-in box.
pub fn home_from_env(env: &str) -> Option<String> {
    let v = env
        .lines()
        .find_map(|l| l.trim().strip_prefix("P2P_ACCOUNTS_HOMES="))?;
    let first = v.trim().trim_matches('"').split(',').next()?;
    home_url(first.split('|').next()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_url_allow_list() {
        assert_eq!(
            home_url("https://accounts.example.org/").unwrap(),
            "https://accounts.example.org"
        );
        assert!(home_url("https://accounts.example.org:8443/p2p").is_ok());
        assert!(home_url("http://127.0.0.1:8095").is_ok());
        assert!(home_url("http://[::1]:8095").is_ok());
        for bad in [
            "",
            "accounts.example.org",
            "http://accounts.example.org",
            "http://localhost:8095",
            "http://127.0.0.1",
            "http://10.0.0.5:80",
            "https://u:p@a.example.org",
            "https://a.example.org/?x=1",
            "https://a.example.org/#f",
            "https://a.example.org/../x",
            "https://a b.example.org",
            "ftp://a.example.org",
            "https://a.example.org:0",
            "https://a.example.org:99999",
            "https://a.example.org/a%2f",
            "javascript:alert(1)",
        ] {
            assert!(home_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pkce_and_tokens() {
        let a = random_token().unwrap();
        assert_eq!(a.len(), 43);
        assert_ne!(a, random_token().unwrap());
        // RFC 7636 appendix B
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(enc("a b/c|d"), "a%20b%2Fc%7Cd");
        assert_eq!(dec("a%20b+c").unwrap(), "a b c");
        assert!(dec("%zz").is_none());
    }

    #[test]
    fn callback_parsing() {
        let st = "S".repeat(43);
        let ok = format!("GET /callback?code=abcdefgh123&state={st} HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(
            parse_callback(&ok, &st),
            Callback::Code("abcdefgh123".into())
        );
        assert_eq!(
            parse_callback(
                &format!("GET /callback?error=access_denied&state={st} HTTP/1.1\r\n"),
                &st
            ),
            Callback::Denied
        );
        // SECURITY: another state, path or method is ignored (CWE-352).
        assert_eq!(
            parse_callback(&ok.replace(&st, &"T".repeat(43)), &st),
            Callback::Other
        );
        assert_eq!(
            parse_callback("GET /callback?error=x&state=nope HTTP/1.1\r\n", &st),
            Callback::Other
        );
        assert_eq!(
            parse_callback(&ok.replace("/callback", "/favicon.ico"), &st),
            Callback::Other
        );
        assert_eq!(
            parse_callback(&ok.replace("GET", "POST"), &st),
            Callback::Other
        );
        assert_eq!(
            parse_callback(
                &format!("GET /callback?code=short&state={st} HTTP/1.1\r\n"),
                &st
            ),
            Callback::Other
        );
        assert_eq!(parse_callback("garbage", &st), Callback::Other);
    }

    #[test]
    fn env_prefill() {
        let key = "A".repeat(43);
        assert_eq!(
            home_from_env(&format!(
                "X=1\nP2P_ACCOUNTS_HOMES=https://a.example.org|{key},https://b.example.org|{key}\n"
            )),
            Some("https://a.example.org".into())
        );
        assert_eq!(home_from_env("P2P_ACCOUNTS_HOMES=\n"), None);
        assert_eq!(
            home_from_env("P2P_ACCOUNTS_HOMES=http://evil.example|k\n"),
            None
        );
    }

    #[test]
    fn errors_name_no_secrets() {
        for e in [
            AccountError::Ended,
            AccountError::Busy,
            AccountError::MustChange,
            AccountError::Answer,
        ] {
            let t = e.to_string();
            assert!(!t.contains("token=") && !t.is_empty());
        }
    }
}

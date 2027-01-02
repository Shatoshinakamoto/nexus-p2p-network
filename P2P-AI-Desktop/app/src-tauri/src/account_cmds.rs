//! account_cmds -- the Account page's commands: "Sign in with a P2P-AI account" (ADR-030 phase A3, desktop;
//! docs/features/desktop-account-sign-in.md). The logic lives in `p2p_desktop_core::account`; this file adds the OS
//! keychain, the in-memory sign-in behind one lock, and the system browser.
//!
//! Trust boundaries: the webview (untrusted arguments: a home URL, a session id, passwords), the OS keychain, the
//! system browser, and the account service.
//! Security controls:
//!   * The refresh token lives only in the OS keychain (Windows Credential Manager, macOS Keychain, Secret Service)
//!     and in memory; no command returns it, and errors never contain it (CWE-522, CWE-532, NIST IA-5).
//!   * One `Mutex` holds the sign-in, so two commands never refresh at once (rotation would end the session, CWE-362).
//!   * The browser is started with a fixed program and the URL as one argument, never a shell string (CWE-78, CWE-88);
//!     the URL is built in the core from the checked home address.
//!   * An ended session (refused refresh) is forgotten here and in the keychain at once (CWE-613).
//!
//! Dependencies: keyring 4.2.0 (the same OS stores and version as the IDE), tauri, p2p-desktop-core.

use p2p_desktop_core::account::{
    self, AccountError, GatewayCheck, Pending, Profile, SessionRow, Signed, TokenStore,
};
use p2p_desktop_core::contributor;
use p2p_desktop_core::operator;
use serde::Serialize;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::Manager;

/// Keychain service name and entry: one account per OS user for this app.
const SERVICE: &str = "p2p-ai-desktop.account";
const ENTRY: &str = "signed-in";

/// The OS keychain as the core's [`TokenStore`].
pub struct Keychain;

impl Keychain {
    fn entry() -> Result<keyring::Entry, AccountError> {
        keyring::Entry::new(SERVICE, ENTRY).map_err(|_| AccountError::Keychain)
    }
}

impl TokenStore for Keychain {
    fn load(&self) -> Result<Option<String>, AccountError> {
        match Self::entry()?.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(AccountError::Keychain),
        }
    }
    fn save(&self, value: &str) -> Result<(), AccountError> {
        Self::entry()?
            .set_password(value)
            .map_err(|_| AccountError::Keychain)
    }
    fn delete(&self) -> Result<(), AccountError> {
        match Self::entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(AccountError::Keychain),
        }
    }
}

/// The app's account state (managed by Tauri).
#[derive(Default)]
pub struct AccountState {
    /// None until restored from the keychain or signed in. `loaded` says whether the keychain was read yet.
    signed: Mutex<(bool, Option<Signed>)>,
    /// The sign-in waiting for the browser, and its Cancel flag.
    pending: Mutex<Option<Pending>>,
    cancel: Mutex<Arc<AtomicBool>>,
    /// NR-18: the gateway operator's sign-in waiting for the browser (its own slot, so it never replaces or is
    /// taken as the app's own account sign-in). Its refresh token goes to the gateway, never to the keychain.
    op_pending: Mutex<Option<Pending>>,
    /// Contributor screen: the contribute sign-in waiting for the browser and the action it is for (its own slot).
    /// Its session is ended right after the one action (p2p_desktop_core::contributor::run).
    contrib_pending: Mutex<Option<(Pending, contributor::Action)>>,
}

/// What the Account page shows. Never a token.
#[derive(Serialize)]
pub struct AccountView {
    pub signed_in: bool,
    pub home: String,
    pub host: String,
    pub profile: Option<Profile>,
    pub must_change: bool,
    /// A home from this setup's `P2P_ACCOUNTS_HOMES`, to prefill the sign-in box ("" when none).
    pub suggested_home: String,
    /// A problem reaching the home (the sign-in is kept); "" when none.
    pub warning: String,
}

/// Runs `f` with the signed-in account, reading the keychain on first use. An ended session is forgotten.
fn with_signed<T>(
    st: &AccountState,
    f: impl FnOnce(&mut Signed) -> Result<T, AccountError>,
) -> Result<T, String> {
    let mut g = st
        .signed
        .lock()
        .map_err(|_| "the account state is unusable; restart the app".to_string())?;
    if !g.0 {
        g.1 = Signed::restore(&Keychain).map_err(|e| e.to_string())?;
        g.0 = true;
    }
    let Some(s) = g.1.as_mut() else {
        return Err(AccountError::NotSignedIn.to_string());
    };
    match f(s) {
        Err(AccountError::Ended) => {
            // SECURITY: the home ended this session; forget it everywhere (CWE-613).
            g.1 = None;
            let _ = Keychain.delete();
            Err(AccountError::Ended.to_string())
        }
        r => r.map_err(|e| e.to_string()),
    }
}

/// The suggested home from the setup folder's `.env` ("" when none or the folder is not a setup).
fn suggested(dir: &str) -> String {
    let d = std::path::Path::new(dir.trim());
    if dir.trim().is_empty() || !d.is_absolute() {
        return String::new();
    }
    let p = d.join(".env");
    match std::fs::symlink_metadata(&p) {
        // SECURITY: a regular, small file only (CWE-59, CWE-400).
        Ok(m) if m.is_file() && m.len() < 256 * 1024 => std::fs::read_to_string(&p)
            .ok()
            .and_then(|e| account::home_from_env(&e))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn view(st: &AccountState, dir: &str) -> Result<AccountView, String> {
    let suggested_home = suggested(dir);
    let mut warning = String::new();
    let got = with_signed(st, |s| {
        let home = s.home().to_string();
        let profile = match s.profile(&Keychain) {
            Ok(p) => Some(p),
            Err(e @ (AccountError::Busy | AccountError::Unreachable | AccountError::Answer)) => {
                warning = e.to_string();
                None
            }
            Err(e) => return Err(e),
        };
        Ok((home, profile, s.must_change()))
    });
    match got {
        Ok((home, profile, must_change)) => Ok(AccountView {
            signed_in: true,
            host: account::home_host(&home),
            home,
            profile,
            must_change,
            suggested_home,
            warning,
        }),
        Err(e)
            if e == AccountError::NotSignedIn.to_string()
                || e == AccountError::Ended.to_string() =>
        {
            Ok(AccountView {
                signed_in: false,
                home: String::new(),
                host: String::new(),
                profile: None,
                must_change: false,
                suggested_home,
                warning: if e == AccountError::Ended.to_string() {
                    e
                } else {
                    String::new()
                },
            })
        }
        Err(e) => Err(e),
    }
}

/// Runs blocking account work (keychain, the home) off the main thread, with the app's [`AccountState`].
async fn blocking<T: Send + 'static>(
    app: tauri::AppHandle,
    f: impl FnOnce(&AccountState) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || f(&app.state::<AccountState>()))
        .await
        .map_err(|_| "the account call stopped unexpectedly".to_string())?
}

/// Opens `url` in the system browser.
///
/// Security: a fixed program with the URL as one argument, no shell (CWE-78, CWE-88). On Windows `rundll32
/// url.dll,FileProtocolHandler` is used instead of `cmd /c start`, which would parse `&` in the URL as a command
/// separator. The URL starts with the checked home address (core `account::start`).
fn open_browser(url: &str) -> bool {
    if !(url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://[::1]:"))
    {
        return false;
    }
    launch(url)
}

/// Hands `url` to the system's browser. Precondition: the caller checked its whole shape (`open_browser`, or
/// `hosting::preview_url` in the core).
pub(crate) fn launch(url: &str) -> bool {
    #[cfg(target_os = "windows")]
    let r = Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let r = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = Command::new("xdg-open").arg(url).spawn();
    r.is_ok()
}

/// The Account page: signed in or not, the profile, and a suggested home from the setup.
#[tauri::command]
pub async fn account_status(app: tauri::AppHandle, dir: String) -> Result<AccountView, String> {
    blocking(app, move |st| view(st, &dir)).await
}

/// What `account_begin` returns: the sign-in page to show as a link, and whether the browser opened.
#[derive(Serialize)]
pub struct Begun {
    pub url: String,
    pub opened: bool,
}

/// Step 1 of a sign-in: opens the local port, builds the sign-in page's URL and opens the system browser.
#[tauri::command]
pub fn account_begin(state: tauri::State<'_, AccountState>, home: String) -> Result<Begun, String> {
    let p = account::start(&home).map_err(|e| e.to_string())?;
    let url = p.url.clone();
    // A new attempt replaces an older one (its listener closes).
    if let Ok(c) = state.cancel.lock() {
        c.store(true, Ordering::SeqCst);
    }
    *state
        .cancel
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")? =
        Arc::new(AtomicBool::new(false));
    *state
        .pending
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")? = Some(p);
    let opened = open_browser(&url);
    Ok(Begun { url, opened })
}

/// Step 2: waits (up to 5 minutes) for the browser to come back, finishes the sign-in and keeps it in the keychain.
#[tauri::command]
pub async fn account_wait(app: tauri::AppHandle, dir: String) -> Result<AccountView, String> {
    let state = app.state::<AccountState>();
    let p = state
        .pending
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?
        .take()
        .ok_or("no sign-in is waiting; press Sign in again")?;
    let cancel = state
        .cancel
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?
        .clone();
    let signed =
        tauri::async_runtime::spawn_blocking(move || p.finish(&cancel, account::SIGN_IN_WAIT))
            .await
            .map_err(|_| "the sign-in stopped unexpectedly".to_string())?
            .map_err(|e| e.to_string())?;
    let app2 = app.clone();
    blocking(app2, move |st| {
        signed.persist(&Keychain).map_err(|e| e.to_string())?;
        let old = {
            let mut g = st
                .signed
                .lock()
                .map_err(|_| "the account state is unusable; restart the app")?;
            let old = g.1.take();
            *g = (true, Some(signed));
            old
        };
        // Signing in again replaces the old sign-in; end the old session at its home too (best effort).
        if let Some(old) = old {
            let _ = old.sign_out(&NoStore);
        }
        view(st, &dir)
    })
    .await
}

/// A store that keeps nothing (used to revoke a replaced sign-in without touching the keychain's new value).
struct NoStore;
impl TokenStore for NoStore {
    fn load(&self) -> Result<Option<String>, AccountError> {
        Ok(None)
    }
    fn save(&self, _: &str) -> Result<(), AccountError> {
        Ok(())
    }
    fn delete(&self) -> Result<(), AccountError> {
        Ok(())
    }
}

/// Cancels a sign-in that waits for the browser.
#[tauri::command]
pub fn account_cancel(state: tauri::State<'_, AccountState>) {
    if let Ok(c) = state.cancel.lock() {
        c.store(true, Ordering::SeqCst);
    }
}

/// Signs out: revokes at the home and removes the keychain entry.
#[tauri::command]
pub async fn account_sign_out(app: tauri::AppHandle) -> Result<(), String> {
    blocking(app, sign_out).await
}

fn sign_out(state: &AccountState) -> Result<(), String> {
    let mut g = state
        .signed
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?;
    if !g.0 {
        g.1 = Signed::restore(&Keychain).map_err(|e| e.to_string())?;
    }
    let old = g.1.take();
    g.0 = true;
    match old {
        Some(s) => s.sign_out(&Keychain).map_err(|e| e.to_string()),
        None => Keychain.delete().map_err(|e| e.to_string()),
    }
}

/// The account's signed-in app installs.
#[tauri::command]
pub async fn account_sessions(app: tauri::AppHandle) -> Result<Vec<SessionRow>, String> {
    blocking(app, |st| with_signed(st, |s| s.sessions(&Keychain))).await
}

/// Ends one session (another device, or this one: then this app is signed out too).
#[tauri::command]
pub async fn account_end_session(app: tauri::AppHandle, id: String) -> Result<(), String> {
    blocking(app, move |st| {
        with_signed(st, |s| s.end_session(&Keychain, &id))
    })
    .await
}

/// Picks a new password (the operator's one-time password, or a normal change).
///
/// Security: the passwords are moved into this call and dropped after the request; they are never stored or logged.
#[tauri::command]
pub async fn account_change_password(
    app: tauri::AppHandle,
    current: String,
    new: String,
) -> Result<(), String> {
    blocking(app, move |st| {
        with_signed(st, |s| s.change_password(&Keychain, &current, &new))
    })
    .await
}

/// The value for Setup's "Account sign-in (universal P2P-AI accounts)" option: `<home>|<key>`.
#[tauri::command]
pub async fn account_gateway_value(app: tauri::AppHandle) -> Result<String, String> {
    blocking(app, |st| {
        with_signed(st, |s| account::gateway_homes_value(s.home()))
    })
    .await
}

/// Checks that this computer's gateway accepts the signed-in account.
#[tauri::command]
pub async fn account_check_gateway(
    app: tauri::AppHandle,
    dir: String,
) -> Result<GatewayCheck, String> {
    let d = crate::setup_dir(&dir)?;
    blocking(app, move |st| {
        with_signed(st, |s| account::check_gateway(s, &Keychain, &d))
    })
    .await
}

// ---- NR-18 "Sign this gateway in" (p2p_desktop_core::operator) ----------------------------------------------------
// SECURITY: the operator refresh token never touches the keychain, the webview or a log: Pending::finish returns it
// inside a Signed, which operator::store consumes into one admin request to this computer's own gateway (CWE-522).

/// The gateway operator's sign-in state for the setup folder `dir`.
#[tauri::command]
pub async fn account_operator_status(dir: String) -> Result<operator::OperatorStatus, String> {
    let d = crate::setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || operator::status(&d))
        .await
        .map_err(|_| "the check stopped unexpectedly".to_string())
}

/// Step 1 of "Sign this gateway in": opens the browser at the gateway's account service with scope `operate`.
#[tauri::command]
pub fn account_operator_begin(
    state: tauri::State<'_, AccountState>,
    dir: String,
) -> Result<Begun, String> {
    let d = crate::setup_dir(&dir)?;
    let p = operator::begin(&d).map_err(|e| e.to_string())?;
    let url = p.url.clone();
    if let Ok(c) = state.cancel.lock() {
        c.store(true, Ordering::SeqCst);
    }
    *state
        .cancel
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")? =
        Arc::new(AtomicBool::new(false));
    *state
        .op_pending
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")? = Some(p);
    let opened = open_browser(&url);
    Ok(Begun { url, opened })
}

/// Step 2: waits for the browser, then hands the sign-in to this computer's gateway and forgets it here.
#[tauri::command]
pub async fn account_operator_wait(
    app: tauri::AppHandle,
    dir: String,
) -> Result<operator::OperatorStatus, String> {
    let d = crate::setup_dir(&dir)?;
    let state = app.state::<AccountState>();
    let p = state
        .op_pending
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?
        .take()
        .ok_or("no gateway sign-in is waiting; press Sign this gateway in again")?;
    let cancel = state
        .cancel
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?
        .clone();
    tauri::async_runtime::spawn_blocking(move || {
        let signed = p
            .finish(&cancel, account::SIGN_IN_WAIT)
            .map_err(|e| e.to_string())?;
        operator::store(&d, signed).map_err(|e| e.to_string())?;
        Ok::<_, String>(operator::status(&d))
    })
    .await
    .map_err(|_| "the sign-in stopped unexpectedly".to_string())?
}

/// Signs the gateway's operator out on the gateway (its adverts stop naming you, so strict directories drop it).
#[tauri::command]
pub async fn account_operator_sign_out(dir: String) -> Result<operator::OperatorStatus, String> {
    let d = crate::setup_dir(&dir)?;
    tauri::async_runtime::spawn_blocking(move || {
        operator::sign_out(&d).map_err(|e| e.to_string())?;
        Ok::<_, String>(operator::status(&d))
    })
    .await
    .map_err(|_| "the sign-out stopped unexpectedly".to_string())?
}

// ---- Contributor screen (p2p_desktop_core::contributor; P2P-AI docs/features/contributor-accounts.md) -------------
// SECURITY: the contribute token never reaches the webview, the keychain or a log: contributor::run asks for it in
// memory, gives it to the node program on stdin, and ends the contribute session at the account service (CWE-522).

/// The built-in node this setup folder runs (gateway id, program present), or None.
#[tauri::command]
pub fn account_contributor_info(dir: String) -> Result<Option<contributor::Target>, String> {
    let d = crate::setup_dir(&dir)?;
    Ok(contributor::target(&d))
}

/// Step 1: opens the browser at `home` with scope `contribute` only, for one `action` (bind, status or unbind).
#[tauri::command]
pub fn account_contributor_begin(
    state: tauri::State<'_, AccountState>,
    dir: String,
    home: String,
    action: String,
) -> Result<Begun, String> {
    let d = crate::setup_dir(&dir)?;
    let act = contributor::Action::parse(&action).ok_or("unknown contributor action")?;
    if contributor::target(&d).is_none() {
        return Err(
            "this computer runs no node with the built-in engine yet; set it up and start it first"
                .into(),
        );
    }
    let p = contributor::begin(&home).map_err(|e| e.to_string())?;
    let url = p.url.clone();
    if let Ok(c) = state.cancel.lock() {
        c.store(true, Ordering::SeqCst);
    }
    *state
        .cancel
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")? =
        Arc::new(AtomicBool::new(false));
    *state
        .contrib_pending
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")? = Some((p, act));
    let opened = open_browser(&url);
    Ok(Begun { url, opened })
}

/// Step 2: waits for the browser, runs the action through the node program and ends the contribute session.
#[tauri::command]
pub async fn account_contributor_wait(
    app: tauri::AppHandle,
    dir: String,
) -> Result<contributor::Outcome, String> {
    let d = crate::setup_dir(&dir)?;
    let state = app.state::<AccountState>();
    let (p, act) = state
        .contrib_pending
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?
        .take()
        .ok_or("no contributor sign-in is waiting; press the button again")?;
    let cancel = state
        .cancel
        .lock()
        .map_err(|_| "the account state is unusable; restart the app")?
        .clone();
    tauri::async_runtime::spawn_blocking(move || {
        let signed = p
            .finish(&cancel, account::SIGN_IN_WAIT)
            .map_err(|e| e.to_string())?;
        contributor::run(&d, signed, act).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "the contributor action stopped unexpectedly".to_string())?
}

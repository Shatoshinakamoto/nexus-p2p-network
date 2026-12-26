//! bench_cmds -- the commands of the Network page's "Benchmark provider" card (docs/features/benchmark-desktop-kit.md).
//! All rules live in `p2p_desktop_core::bench_kit`; this file holds the one running provider and its last log lines.
//!
//! Trust boundaries: the webview (untrusted arguments) and what p2pbench prints.
//! Security controls:
//!   * No command takes a program, a folder with programs or an argument for one (CWE-78, CWE-88): the kit comes from the
//!     app's own resource folder or the setup folder, and the core checks every file of it before each start.
//!   * No command returns the API key (CWE-522). Log lines are masked and bounded like all shown output (CWE-532, CWE-400).
//!   * One provider at a time. It stops when the app ends, also after a crash: its standard input closes (CWE-404).
//!
//! Dependencies: tauri, serde, p2p-desktop-core.

use p2p_desktop_core::bench_kit::{self, Info, Provider, Settings};
use p2p_desktop_core::Admin;
use serde::Serialize;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::Duration;
use tauri::Manager;

/// Log lines that are kept. They stay after the provider has ended, so that the reason can be read.
const LINES: usize = 200;
/// p2pbench needs up to about 16 s to end a job, delete the model and tell the gateway.
const STOP: Duration = Duration::from_secs(30);

/// The provider and the public key that it signs with. Held for the whole of a start or a stop, so two never overlap.
static RUN: Mutex<Option<(Provider, String)>> = Mutex::new(None);
/// Apart from RUN: while a stop holds that one, p2pbench must still get rid of its last lines.
static LOG: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// What the card shows.
#[derive(Serialize)]
pub struct Status {
    #[serde(flatten)]
    info: Info,
    /// `stopped`, `running`, or `busy` while it starts or stops.
    state: &'static str,
    /// Public key that the provider of the last start signs with, or "".
    signer: String,
    log: VecDeque<String>,
}

/// The app's resource folder, where an installer can have put a kit.
fn resources(app: &tauri::AppHandle) -> Option<PathBuf> {
    let dir = app.path().resource_dir().ok()?;
    // Python and Go don't take every path with Windows' `\\?\` in front.
    Some(crate::plain_path(&dir.to_string_lossy()).into())
}

/// Runs `f` where it may block, so the window stays usable.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| "the benchmark provider's command stopped unexpectedly".to_string())?
}

/// The kit, the settings, whether a key is saved, and the running provider with its log.
#[tauri::command]
pub async fn bench_status(app: tauri::AppHandle, dir: String) -> Result<Status, String> {
    let (d, res) = (crate::setup_dir(&dir)?, resources(&app));
    blocking(move || {
        let mut run = match RUN.try_lock() {
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Ok(run) => Some(run),
        };
        let (state, signer) = match run.as_deref_mut() {
            None => ("busy", String::new()),
            Some(None) => ("stopped", String::new()),
            Some(Some((p, signer))) => {
                let state = if p.running() { "running" } else { "stopped" };
                (state, signer.clone())
            }
        };
        Ok(Status {
            info: bench_kit::info(&d, res.as_deref()),
            state,
            signer,
            log: lock(&LOG).clone(),
        })
    })
    .await
}

/// Saves the settings, and the key when one is given. They count from the next start.
#[tauri::command]
pub async fn bench_save(
    dir: String,
    settings: Settings,
    key: Option<String>,
) -> Result<(), String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || bench_kit::save(&d, settings, key.as_deref())).await
}

/// Deletes the saved key.
#[tauri::command]
pub async fn bench_forget_key(dir: String) -> Result<(), String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || bench_kit::forget_key(&d)).await
}

/// Makes a key on this setup's own gateway and saves it, without it passing through the webview.
#[tauri::command]
pub async fn bench_make_key(dir: String) -> Result<(), String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || {
        let admin = Admin::from_setup(&d).map_err(|e| e.to_string())?;
        bench_kit::make_key(&admin, &d)
    })
    .await
}

/// Checks the kit and starts the provider with the saved settings.
#[tauri::command]
pub async fn bench_start(app: tauri::AppHandle, dir: String) -> Result<(), String> {
    let (d, res) = (crate::setup_dir(&dir)?, resources(&app));
    blocking(move || {
        let mut run = lock(&RUN);
        if run.as_mut().is_some_and(|(p, _)| p.running()) {
            return Err("the benchmark provider is already running".into());
        }
        let kit = bench_kit::find(&d, res.as_deref())
            .ok_or("this version of the app has no benchmark programs")?;
        let l = bench_kit::launch(&d, &kit)?;
        let (provider, said) = Provider::start(&l)?;
        lock(&LOG).clear();
        std::thread::spawn(move || {
            crate::pump(said, |line| {
                let mut log = lock(&LOG);
                if log.len() == LINES {
                    log.pop_front();
                }
                log.push_back(line);
            })
        });
        *run = Some((provider, l.signer));
        Ok(())
    })
    .await
}

/// Stops the provider and waits until it has cleaned up.
#[tauri::command]
pub async fn bench_stop() -> Result<(), String> {
    blocking(|| {
        let mut run = lock(&RUN);
        if let Some((provider, _)) = run.take() {
            provider.stop(STOP);
        }
        Ok(())
    })
    .await
}

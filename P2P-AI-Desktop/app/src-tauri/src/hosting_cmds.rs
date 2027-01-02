//! hosting_cmds.rs -- the Tauri commands of the "Storage and sites" page: run `p2phost` for the person
//! (docs/features/peer-hosting.md; plan rows DSV-70 and DSV-15).
//!
//! Purpose: own the two programs that keep running (lending, and a preview of a site) and run the short ones. What may be
//! started, with which arguments, and what a settings file looks like is in the core (`p2p_desktop_core::hosting`).
//!
//! Inputs and trust boundaries: limits and actions from the webview (closed types, checked in the core), and the output of
//! our own program, read up to a fixed size and handed on as JSON; the view renders it as text only.
//!
//! Security controls: the program comes from `<setup>/native-bin/` only (CWE-426) and was checked against the installer's
//! SHA-256 list; no shell (CWE-78); time and output limits (CWE-400); both long-running programs end when the app closes or
//! dies, because they watch their standard input, and short runs are stopped when it closes (CWE-404); messages are masked and cut (CWE-532); only a checked address on
//! this computer is given to the browser (CWE-601).
//!
//! Dependencies: tauri (commands), serde, serde_json, the core crate.

use p2p_desktop_core::{builtin, hosting, lending, pages};
use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Most output kept of one short run: a full shared table (12 MiB as a document) fits.
const MAX_ANSWER: usize = 32 << 20;
/// Newest messages kept of the lending program.
const MAX_MESSAGES: usize = 8 << 10;

/// A running `p2phost serve` or `p2phost preview`.
struct Running {
    /// The setup folder that lends, or the site that is previewed.
    what: String,
    child: Child,
    /// The first (and only) answer of the program: its key and addresses, or the preview's address.
    answer: Value,
    messages: Arc<Mutex<Vec<u8>>>,
}

static LENDING: Mutex<Option<Running>> = Mutex::new(None);
static PREVIEW: Mutex<Option<Running>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Ends a program: closing its input asks it to stop, so it can save today's count; after 8 s it is stopped by force.
fn end(slot: &Mutex<Option<Running>>) {
    if let Some(mut r) = lock(slot).take() {
        drop(r.child.stdin.take());
        let until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < until {
            if !matches!(r.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = r.child.kill();
        let _ = r.child.wait();
    }
}

/// Set once, when the app closes: short runs end and no new one starts.
static CLOSING: AtomicBool = AtomicBool::new(false);
/// Short runs that are under way.
static SHORT: AtomicUsize = AtomicUsize::new(0);

/// Counts a short run while it lives.
struct Short;

impl Short {
    /// `None` when the app closes. The count comes first, so that `stop_all` sees every run that passed the check (CWE-362).
    fn begin() -> Option<Short> {
        SHORT.fetch_add(1, SeqCst);
        let s = Short;
        (!CLOSING.load(SeqCst)).then_some(s)
    }
}

impl Drop for Short {
    fn drop(&mut self) {
        SHORT.fetch_sub(1, SeqCst);
    }
}

/// Ends lending, the preview and all short runs (a push can take long); called when the app closes.
/// SECURITY: nothing goes on sending the person's files after they closed the window (CWE-404).
pub fn stop_all() {
    CLOSING.store(true, SeqCst);
    let until = Instant::now() + Duration::from_secs(3);
    while SHORT.load(SeqCst) > 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    end(&PREVIEW);
    end(&LENDING);
}

/// True while a copy of p2phost runs, so its file is not replaced (Windows refuses that).
pub fn busy() -> bool {
    lock(&LENDING).is_some() || lock(&PREVIEW).is_some()
}

/// `p2phost` of this setup with the arguments `args`, ready to start: no window, no inherited input.
fn command(setup: &Path, args: &[String]) -> Result<Command, String> {
    let prog = builtin::program(setup, hosting::PROGRAM);
    if !prog.is_file() {
        return Err("the program p2phost is missing in the setup folder's native-bin".into());
    }
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .current_dir(setup)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS: lending never slows the person's own work.
        cmd.creation_flags(0x0800_0000 | 0x0000_4000);
    }
    Ok(cmd)
}

/// Reads `r` to its end and returns at most `max` bytes. The rest is read and dropped, so the program never blocks.
fn read_all(mut r: impl Read + Send + 'static, max: usize) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut r).take(max as u64).read_to_end(&mut out);
        let _ = std::io::copy(&mut r, &mut std::io::sink());
        out
    })
}

/// The program's own words for the person, without its "error: " and masked like all shown output.
fn message(raw: &[u8]) -> String {
    let t = crate::safe_output(raw);
    let t = t.trim();
    t.strip_prefix("error: ").unwrap_or(t).to_string()
}

/// What a short run ended with. `data` is there for a failed push or check too: it names the provider that failed.
#[derive(Serialize)]
pub struct Done {
    ok: bool,
    data: Value,
    message: String,
}

/// Runs `p2phost` to its end, at most `limit`.
fn run(setup: &Path, args: &[String], limit: Duration) -> Result<Done, String> {
    run_with(setup, args, None, limit)
}

/// Runs `p2phost` with `input` on its standard input.
fn run_with(
    setup: &Path,
    args: &[String],
    input: Option<Vec<u8>>,
    limit: Duration,
) -> Result<Done, String> {
    const CLOSED: &str = "the app is closing";
    let _short = Short::begin().ok_or(CLOSED)?;
    let mut cmd = command(setup, args)?;
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| "p2phost could not start".to_string())?;
    if let (Some(mut to), Some(text)) = (child.stdin.take(), input) {
        // Its own thread: a program that does not read must not block the time limit. The input closes when `to` goes.
        std::thread::spawn(move || {
            let _ = to.write_all(&text);
        });
    }
    let out = child.stdout.take().map(|r| read_all(r, MAX_ANSWER));
    let err = child.stderr.take().map(|r| read_all(r, MAX_MESSAGES));
    let until = Instant::now() + limit;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.success(),
            Ok(None) if Instant::now() < until && !CLOSING.load(SeqCst) => {
                std::thread::sleep(Duration::from_millis(30))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let closed = CLOSING.load(SeqCst);
                return Err(if closed {
                    CLOSED
                } else {
                    "p2phost took too long and was stopped"
                }
                .into());
            }
        }
    };
    let text = |h: Option<std::thread::JoinHandle<Vec<u8>>>| {
        h.and_then(|h| h.join().ok()).unwrap_or_default()
    };
    let data = serde_json::from_slice(&text(out)).unwrap_or(Value::Null);
    let message = message(&text(err));
    Ok(Done { ok, data, message })
}

/// Starts a program that keeps running and waits at most 60 s for its first answer.
fn start(setup: &Path, what: String, args: &[String]) -> Result<Running, String> {
    let mut child = command(setup, args)?
        .stdin(Stdio::piped()) // it ends when this closes
        .spawn()
        .map_err(|_| "p2phost could not start".to_string())?;
    let messages = Arc::new(Mutex::new(Vec::new()));
    let reader = child.stderr.take().map(|mut r| {
        let keep = messages.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut k = lock(&keep);
                let _ = k.write_all(&buf[..n]);
                // SECURITY: only the newest part is kept, however long the program runs (CWE-400).
                let cut = k.len().saturating_sub(MAX_MESSAGES);
                k.drain(..cut);
            }
        })
    });
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(r) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut values = serde_json::Deserializer::from_reader(r.take(MAX_ANSWER as u64))
                .into_iter::<Value>();
            let _ = tx.send(values.next().and_then(Result::ok));
        });
    }
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(Some(answer)) => Ok(Running {
            what,
            child,
            answer,
            messages,
        }),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.map(|r| r.join());
            let text = message(&lock(&messages));
            Err(if text.is_empty() {
                "p2phost did not start".into()
            } else {
                text
            })
        }
    }
}

/// Runs `f` off the main thread.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| "the hosting call stopped unexpectedly".to_string())?
}

/// What the page shows.
#[derive(Serialize)]
pub struct HostingStatus {
    program_found: bool,
    /// The answer of the lending program (its key and addresses) while it runs for this setup.
    lending: Option<Value>,
    /// The newest messages of the lending program, or why it ended.
    messages: String,
    /// True when it ended by itself since the last look.
    ended: bool,
    limits: hosting::Limits,
    /// False before the first save: `limits` are suggestions then.
    saved: bool,
    /// Stored and sent bytes from `p2phost status`, once settings are saved.
    usage: Option<Value>,
    /// Why there are no counts or limits, in plain text.
    problem: String,
    /// The owner's folder, so that the person can back it up.
    home: Option<PathBuf>,
    /// The owner's secret is there: publishing was set up.
    owner_ready: bool,
    /// Name and address of the site that is previewed now.
    preview: Option<(String, String)>,
}

/// Reads the state of lending and publishing. It may copy the installer's programs into native-bin first.
#[tauri::command]
pub async fn hosting_status(app: tauri::AppHandle, dir: String) -> Result<HostingStatus, String> {
    let d = crate::setup_dir(&dir)?;
    let res = crate::bundled_native_bin(&app);
    blocking(move || {
        let mut problem = String::new();
        if let Some(res) = res {
            // SECURITY: install_bundled checks every file against the shipped SHA-256 list (CWE-494).
            if let Err(e) = crate::install_programs(&res, &d) {
                problem = e;
            }
        }
        let (mut lending, mut messages, mut ended) = (None, String::new(), false);
        {
            let mut slot = lock(&LENDING);
            if let Some(r) = slot.as_mut().filter(|r| Path::new(&r.what) == d) {
                messages = message(&lock(&r.messages));
                ended = !matches!(r.child.try_wait(), Ok(None));
                if !ended {
                    lending = Some(r.answer.clone());
                }
            }
            if ended {
                *slot = None;
            }
        }
        let preview = {
            let mut slot = lock(&PREVIEW);
            if slot
                .as_mut()
                .is_some_and(|r| !matches!(r.child.try_wait(), Ok(None)))
            {
                *slot = None;
            }
            slot.as_ref()
                .and_then(|r| Some((r.what.clone(), hosting::preview_url(&r.answer)?)))
        };
        let program_found = builtin::program(&d, hosting::PROGRAM).is_file();
        let limits = hosting::load(&d).unwrap_or_else(|e| {
            problem = e;
            None
        });
        let mut usage = None;
        if program_found && limits.is_some() {
            let args = hosting::status_args(&hosting::settings_file(&d))?;
            match run(&d, &args, Duration::from_secs(60)) {
                Ok(r) if r.ok => usage = Some(r.data),
                Ok(r) => problem = r.message,
                Err(e) => problem = e,
            }
        }
        let home = hosting::home();
        Ok(HostingStatus {
            program_found,
            lending,
            messages,
            ended,
            saved: limits.is_some(),
            limits: limits.unwrap_or_default(),
            usage,
            problem,
            owner_ready: home
                .as_ref()
                .is_some_and(|h| h.join("owner.secret").is_file()),
            home,
            preview,
        })
    })
    .await
}

/// Saves the limits after `p2phost` itself accepted them. A running lender is started again, so new limits hold at once.
#[tauri::command]
pub async fn hosting_save(dir: String, limits: hosting::Limits) -> Result<(), String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || {
        let staged = hosting::stage(&d, &limits)?;
        let checked =
            hosting::status_args(&staged).and_then(|a| run(&d, &a, Duration::from_secs(60)));
        match checked {
            Ok(r) if r.ok => {}
            other => {
                hosting::discard(&d);
                return Err(other.map_or_else(|e| e, |r| r.message));
            }
        }
        // SECURITY: the old limits never stay in force behind a page that shows the new ones (CWE-613).
        let was = lock(&LENDING)
            .as_ref()
            .is_some_and(|r| Path::new(&r.what) == d);
        if was {
            end(&LENDING);
        }
        hosting::commit(&d)?;
        if was {
            lend(&d)?;
        }
        Ok(())
    })
    .await
}

/// The card "Limits for everything" (`lending`): the limits of the whole computer and what they allow now.
#[derive(Serialize)]
pub struct LendingStatus {
    limits: lending::Lend,
    /// False when there is no limits file yet.
    saved: bool,
    /// The answer of `p2phost limits`: why each kind of lending is refused now, and the bytes sent today.
    now: Option<Value>,
    /// Why there are no limits or no answer, in plain text.
    problem: String,
}

fn lending_file() -> Result<PathBuf, String> {
    lending::file().ok_or_else(|| "this system names no settings folder".to_string())
}

/// Reads the limits file of the whole computer.
#[tauri::command]
pub async fn lending_status(dir: String) -> Result<LendingStatus, String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || read_lending(&d, &lending_file()?)).await
}

fn read_lending(d: &Path, f: &Path) -> Result<LendingStatus, String> {
    let mut problem = String::new();
    let limits = lending::load(f).unwrap_or_else(|e| {
        problem = e;
        None
    });
    let mut now = None;
    if limits.is_some() && builtin::program(d, hosting::PROGRAM).is_file() {
        match run(d, &lending::check_args(f)?, Duration::from_secs(60)) {
            Ok(r) if r.ok => now = Some(r.data),
            Ok(r) => problem = r.message,
            Err(e) => problem = e,
        }
    }
    Ok(LendingStatus {
        saved: limits.is_some(),
        limits: limits.unwrap_or_default(),
        now,
        problem,
    })
}

/// Saves the limits of the whole computer after `p2phost` accepted them. Every program follows within 2 seconds.
#[tauri::command]
pub async fn lending_save(dir: String, limits: lending::Lend) -> Result<(), String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || save_lending(&d, &lending_file()?, &limits)).await
}

fn save_lending(d: &Path, f: &Path, limits: &lending::Lend) -> Result<(), String> {
    let staged = lending::stage(f, limits)?;
    // SECURITY: the programs' own reader decides, so a file that would stop all lending is never put in place (CWE-20).
    let checked = lending::check_args(&staged).and_then(|a| run(d, &a, Duration::from_secs(60)));
    match checked {
        Ok(r) if r.ok => lending::commit(f),
        other => {
            lending::discard(f);
            Err(other.map_or_else(|e| e, |r| r.message))
        }
    }
}

fn lend(d: &Path) -> Result<(), String> {
    let mut slot = lock(&LENDING);
    if slot
        .as_mut()
        .is_some_and(|r| matches!(r.child.try_wait(), Ok(None)))
    {
        return Err("this computer already lends".into());
    }
    if !hosting::settings_file(d).is_file() {
        return Err("save the limits first".into());
    }
    let what = d
        .to_str()
        .ok_or("the setup folder's name is not plain text")?;
    *slot = Some(start(d, what.into(), &hosting::serve_args(d)?)?);
    Ok(())
}

/// Starts lending within the saved limits, until Stop or until the app closes.
#[tauri::command]
pub async fn hosting_start(dir: String) -> Result<(), String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || lend(&d)).await
}

/// Stops lending. What is stored stays, for the next start.
#[tauri::command]
pub async fn hosting_stop() -> Result<(), String> {
    blocking(|| {
        end(&LENDING);
        Ok(())
    })
    .await
}

/// Runs one action of the owner of sites (the closed list in `hosting::Action`).
#[tauri::command]
pub async fn hosting_action(dir: String, action: hosting::Action) -> Result<Done, String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || {
        let home = hosting::home().ok_or("this system names no settings folder")?;
        // Sending a large site over a slow line takes long; everything else is work on this computer.
        let limit = match action {
            hosting::Action::Push {} | hosting::Action::Check {} => Duration::from_secs(6 * 3600),
            _ => Duration::from_secs(15 * 60),
        };
        run(&d, &hosting::args(&action, &home)?, limit)
    })
    .await
}

/// Runs one action of the page "Shared pages" (the closed list in `pages::Action`).
#[tauri::command]
pub async fn pages_action(dir: String, action: pages::Action) -> Result<Done, String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || {
        let home = hosting::home().ok_or("this system names no settings folder")?;
        let (args, input) = pages::call(&action, &home)?;
        run_with(&d, &args, Some(input), Duration::from_secs(15 * 60))
    })
    .await
}

/// Saves the PNG picture of a canvas that the webview drew; returns the path of the new file (`pages::write_png`).
#[tauri::command]
pub async fn canvas_png(folder: String, title: String, data: String) -> Result<String, String> {
    blocking(move || pages::write_png(&folder, &title, &data)).await
}

/// Shows the newest release of a site in the person's browser, from this computer; returns the address.
#[tauri::command]
pub async fn hosting_preview(dir: String, site: String) -> Result<String, String> {
    let d = crate::setup_dir(&dir)?;
    blocking(move || {
        let home = hosting::home().ok_or("this system names no settings folder")?;
        let args = hosting::preview_args(&site, &home)?;
        end(&PREVIEW);
        let mut slot = lock(&PREVIEW);
        let r = start(&d, site, &args)?;
        let url = hosting::preview_url(&r.answer);
        *slot = Some(r);
        drop(slot);
        let Some(url) = url else {
            end(&PREVIEW);
            return Err("the preview gave no address on this computer".into());
        };
        crate::account_cmds::launch(&url);
        Ok(url)
    })
    .await
}

/// Ends the preview.
#[tauri::command]
pub async fn hosting_preview_stop() -> Result<(), String> {
    blocking(|| {
        end(&PREVIEW);
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `CLOSING` belongs to the whole process, so tests that close the app run one after the other.
    static ONE: Mutex<()> = Mutex::new(());

    /// SECURITY: a long push ends with the app, and nothing new starts after that (CWE-404).
    #[cfg(unix)]
    #[test]
    fn short_runs_end_when_the_app_closes() {
        use std::os::unix::fs::PermissionsExt;
        let _one = lock(&ONE);
        let d = std::env::temp_dir().join(format!("hosting-close-{}", std::process::id()));
        std::fs::create_dir_all(d.join("native-bin")).unwrap();
        let prog = builtin::program(&d, hosting::PROGRAM);
        std::fs::write(&prog, "#!/bin/sh\necho x > started\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = d.clone();
        let push = std::thread::spawn(move || run(&dir, &[], Duration::from_secs(50)));
        let begun = Instant::now();
        while !d.join("started").exists() && begun.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(SHORT.load(SeqCst) == 1 && !push.is_finished());
        stop_all();
        assert_eq!(SHORT.load(SeqCst), 0);
        assert!(push.join().unwrap().err().unwrap().contains("closing"));
        assert!(run(&d, &[], Duration::from_secs(50)).is_err());
        CLOSING.store(false, SeqCst); // for the other tests of this process
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The real program through the same functions the commands use: save, lend, publish, send, preview, stop.
    /// Run: build p2phost, then `P2PHOST_TEST_PROGRAM=/path/to/p2phost cargo test -- --ignored`.
    #[test]
    #[ignore = "needs a built p2phost, see the comment"]
    fn lend_publish_send_and_preview_with_the_real_program() {
        let _one = lock(&ONE);
        let src = std::env::var_os("P2PHOST_TEST_PROGRAM").expect("P2PHOST_TEST_PROGRAM");
        let d = std::env::temp_dir().join(format!("hosting-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["native-bin", "lend", "www"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        std::fs::copy(src, builtin::program(&d, hosting::PROGRAM)).unwrap();
        std::fs::write(d.join("www/index.html"), "hello from a peer").unwrap();
        // The limits of the whole computer: a wrong file is refused by the program and the old one stays.
        let f = d.join("nexus-lend").join("limits.json");
        let mut all = lending::Lend {
            off: vec!["web".into()],
            ..Default::default()
        };
        save_lending(&d, &f, &all).unwrap();
        all.off = vec!["everything".into()];
        assert!(save_lending(&d, &f, &all).unwrap_err().contains("off"));
        let s = read_lending(&d, &f).unwrap();
        assert!(s.saved && s.problem.is_empty(), "{}", s.problem);
        assert_eq!(s.now.unwrap()["refused"]["web"], "service_off");

        let home = d.join("home");
        let act = |a: Value| {
            let a: hosting::Action = serde_json::from_value(a).unwrap();
            run(
                &d,
                &hosting::args(&a, &home).unwrap(),
                Duration::from_secs(60),
            )
            .unwrap()
        };
        let owner = act(json!({"do": "init"})).data["owner_key"]
            .as_str()
            .unwrap()
            .to_string();

        let mut l = hosting::Limits {
            folders: vec![hosting::LentFolder {
                path: d.join("lend").to_str().unwrap().into(),
                max_bytes: 64 << 20,
            }],
            keep_free_bytes: 1 << 20,
            owners: vec![hosting::Owner {
                key: owner,
                max_bytes: 32 << 20,
            }],
            ..Default::default()
        };
        // What the program refuses, the page shows, and nothing is saved.
        l.hours = vec!["never".into()];
        let f = hosting::stage(&d, &l).unwrap();
        let r = run(
            &d,
            &hosting::status_args(&f).unwrap(),
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(!r.ok && r.message.contains("hours"), "{}", r.message);
        l.hours.clear();
        hosting::stage(&d, &l).unwrap();
        hosting::commit(&d).unwrap();
        lend(&d).unwrap();
        assert!(lend(&d).is_err(), "two lenders at once");
        let peer = {
            let s = lock(&LENDING);
            let a = &s.as_ref().unwrap().answer;
            format!(
                "{}@{}",
                a["provider_key"].as_str().unwrap(),
                a["listen"].as_str().unwrap()
            )
        };
        assert!(act(json!({"do": "add_provider", "peer": peer})).ok);
        let r = act(
            json!({"do": "publish", "site": "s", "dir": d.join("www"), "one_page": false, "days": 30}),
        );
        assert!(r.ok, "{}", r.message);
        let r = act(json!({"do": "push"}));
        assert!(r.ok && r.data[0]["ok"] == true, "{} {}", r.message, r.data);
        assert!(act(json!({"do": "check"})).ok);

        // A shared page through the same provider: write, send, and a text that is long enough to fill a pipe.
        let page = |a: Value| {
            let a: pages::Action = serde_json::from_value(a).unwrap();
            let (args, input) = pages::call(&a, &home).unwrap();
            run_with(&d, &args, Some(input), Duration::from_secs(60)).unwrap()
        };
        let long = format!("# Notes\n\n{}", "a line of text\n\n".repeat(5000));
        let r = page(
            json!({"do": "new", "kind": "page", "title": "Notes", "name": "Ann", "text": long}),
        );
        assert!(r.ok, "{}", r.message);
        let id = r.data["id"].as_str().unwrap().to_string();
        assert_eq!(r.data["blocks"].as_array().unwrap().len(), 5000);
        let r = page(json!({"do": "edit", "page": id, "edits": [
            {"do": "add", "after": "", "block": {"kind": "todo", "text": "first"}}]}));
        assert!(
            r.ok && r.data["page"]["blocks"][0]["text"] == "first",
            "{}",
            r.message
        );
        let r = page(json!({"do": "sync", "page": id}));
        assert!(r.ok && r.data["published"] == true, "{}", r.message);
        let r = page(json!({"do": "invite", "page": id, "name": "Bob", "editor": true}));
        assert!(r.data["code"].as_str().unwrap().starts_with("nexus-page1."));
        assert!(!page(json!({"do": "join", "code": "nexus-page1.x"})).ok);
        // A table from CSV with a form: a stranger's answer becomes a row at the next sync, and the table goes out as a file.
        let r = page(
            json!({"do": "new", "kind": "table", "title": "Guests", "name": "Ann", "text": "Name,Seats\nJo,2\n"}),
        );
        assert!(r.ok, "{}", r.message);
        let table = r.data["id"].as_str().unwrap().to_string();
        let col = r.data["parts"][0]["id"].as_str().unwrap().to_string();
        let r = page(json!({"do": "edit", "page": table, "edits": [
            {"do": "add", "after": "", "is": "form", "fields": {"title": "Party", "open": "yes"}}]}));
        let form = r.data["ids"][0].as_str().unwrap().to_string();
        let r = page(json!({"do": "form", "page": table, "form": form}));
        assert!(r.ok, "{}", r.message);
        let code = r.data["code"].as_str().unwrap().to_string();
        let r = page(json!({"do": "fill", "code": code}));
        assert_eq!(r.data["title"], "Party", "{}", r.message);
        let r = page(json!({"do": "fill", "code": code, "cells": {col: "Eve"}}));
        assert!(r.ok, "{}", r.message);
        assert!(page(json!({"do": "sync", "page": table})).ok);
        let save = json!({"do": "save", "page": table, "folder": d, "title": "Guests", "format": "csv", "part": ""});
        assert!(page(save.clone()).ok);
        assert_eq!(
            std::fs::read_to_string(d.join("nexus-guests.csv")).unwrap(),
            "Name,Seats\r\nJo,2\r\nEve,\r\n"
        );
        assert!(!page(save).ok, "a file was written over");
        assert!(page(json!({"do": "leave", "page": id, "force": false})).ok);

        let p = start(&d, "s".into(), &hosting::preview_args("s", &home).unwrap()).unwrap();
        let url = hosting::preview_url(&p.answer).unwrap();
        let (host, port) = url["http://".len()..url.len() - 1].split_once(':').unwrap();
        let mut c = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        write!(
            c,
            "GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut page = String::new();
        c.read_to_string(&mut page).unwrap();
        assert!(page.contains("hello from a peer"), "{page}");
        *lock(&PREVIEW) = Some(p);

        let t = Instant::now();
        stop_all();
        // Both ended because their input closed, not by force after 8 s.
        assert!(!busy() && t.elapsed() < Duration::from_secs(7));
        assert!(std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_err());
        CLOSING.store(false, SeqCst); // the app is open again
        let r = act(json!({"do": "push"}));
        assert!(
            !r.ok && r.data[0]["ok"] == false,
            "a push to a stopped provider must name it"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

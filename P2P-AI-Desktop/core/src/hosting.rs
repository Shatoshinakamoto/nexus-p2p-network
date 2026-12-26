//! hosting -- the desktop app's "Storage and sites" page: lend disk space and upload within limits, and publish sites on
//! other people's computers (docs/features/peer-hosting.md; plan rows DSV-70 and DSV-15).
//!
//! Purpose: the pure parts of running the shipped program `p2phost`: the provider's settings file (read, merge with what the
//! person typed, write), the fixed argument list of every action the page has, and the check of a preview address. The
//! Tauri shell owns the processes.
//!
//! Inputs and trust boundaries: limits and actions from the webview; the settings file, which the person may have edited by
//! hand; one line printed by `p2phost preview`. `p2phost` checks every setting again and is the one that enforces them.
//!
//! Security controls:
//!   * Every value is one `--name=value` argument, so a value can never become an option (CWE-88); no shell (CWE-78); the
//!     program is `<setup>/native-bin/p2phost` only (builtin::program, CWE-426).
//!   * Actions are a closed enum and settings a closed struct: unknown names are refused (CWE-20, CWE-915). Settings the page
//!     does not show (followed and refused sites, the web side's certificate) are kept as they are in the file.
//!   * Closed by default: nobody may store anything until an owner's key is entered, sites are shown to this computer only,
//!     and the page cannot open a port to other computers (NIST CM-7, CWE-668).
//!   * A new settings file replaces the old one only after `p2phost status` accepted it (fail closed); it is owner-only.
//!   * No secret passes here: the owner's secret and the provider's key stay in files of `p2phost` (CWE-522).
//!
//! Dependencies: serde, serde_json (already in the crate).

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

use crate::builtin::write_private;

/// The program's name in `native-bin/`.
pub const PROGRAM: &str = "p2phost";
/// Folder of the setup with the provider's settings and state.
pub const DIR: &str = "hosting";
/// Where the sites this computer keeps are shown, when the person turns that on: this computer only.
const WEB_LISTEN: &str = "127.0.0.1:7744";
/// Largest settings file read (p2phost has the same limit).
const MAX_FILE: u64 = 1 << 20;
/// Largest number a webview can hold exactly (2^53 - 1); larger limits would be rounded silently.
const MAX_NUMBER: u64 = (1 << 53) - 1;

/// One lent folder and the most bytes of it that may be used.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LentFolder {
    pub path: String,
    pub max_bytes: u64,
}

/// A person who may store here: the public key they sent, and how much.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub key: String,
    pub max_bytes: u64,
}

/// The limits the page shows and saves.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub folders: Vec<LentFolder>,
    /// Free space every drive always keeps.
    pub keep_free_bytes: u64,
    /// 0 = no limit.
    pub upload_per_day_bytes: u64,
    /// 0 = no limit.
    pub upload_bytes_per_second: u64,
    /// Such as "mon-fri 18:00-08:00"; none = always.
    pub hours: Vec<String>,
    pub owners: Vec<Owner>,
    /// Relays that reach this computer without an open port.
    pub relays: Vec<String>,
    /// Try a direct path beside the relay; shows this computer's address to the owner it talks to.
    pub hole_punching: bool,
    /// Show the sites this computer keeps, in a browser on this computer.
    pub show_sites: bool,
}

impl Default for Limits {
    /// What a new page shows: nothing lent to anybody, 20 GiB always free, 10 GiB a day at 1 MiB a second.
    fn default() -> Self {
        Limits {
            folders: vec![],
            keep_free_bytes: 20 << 30,
            upload_per_day_bytes: 10 << 30,
            upload_bytes_per_second: 1 << 20,
            hours: vec![],
            owners: vec![],
            relays: vec![],
            hole_punching: true,
            show_sites: false,
        }
    }
}

/// `<setup>/hosting`.
pub fn dir(setup: &Path) -> PathBuf {
    setup.join(DIR)
}

/// The settings file `p2phost serve` reads.
pub fn settings_file(setup: &Path) -> PathBuf {
    dir(setup).join("provider.json")
}

/// The new settings while `p2phost status` checks them.
pub fn staged_file(setup: &Path) -> PathBuf {
    dir(setup).join("provider.new.json")
}

fn read_file(setup: &Path) -> Result<Option<Map<String, Value>>, String> {
    let p = settings_file(setup);
    let Ok(m) = std::fs::metadata(&p) else {
        return Ok(None);
    };
    let bad =
        || "the settings file hosting/provider.json is not valid; correct or remove it".to_string();
    if m.len() > MAX_FILE {
        return Err(bad());
    }
    let raw = std::fs::read(&p).map_err(|_| bad())?;
    serde_json::from_slice(&raw).map(Some).map_err(|_| bad())
}

/// The limits in the settings file, or None before the first save. A setting that is missing has p2phost's own default.
pub fn load(setup: &Path) -> Result<Option<Limits>, String> {
    let Some(m) = read_file(setup)? else {
        return Ok(None);
    };
    let get = |k: &str, default: Value| match m.get(k) {
        None | Some(Value::Null) => default,
        Some(v) => v.clone(),
    };
    let web = m
        .get("web")
        .and_then(|w| w.get("listen"))
        .and_then(Value::as_str)
        .unwrap_or("");
    serde_json::from_value(json!({
        "folders": get("folders", json!([])),
        "keep_free_bytes": get("keep_free_bytes", json!(5u64 << 30)),
        "upload_per_day_bytes": get("upload_per_day_bytes", json!(0)),
        "upload_bytes_per_second": get("upload_bytes_per_second", json!(0)),
        "hours": get("hours", json!([])),
        "owners": get("owners", json!([])),
        "relays": get("relays", json!([])),
        "hole_punching": get("hole_punching", json!(true)),
        "show_sites": !web.is_empty(),
    }))
    .map(Some)
    .map_err(|_| "the settings file hosting/provider.json has a value of a wrong type".to_string())
}

/// Writes `l`, merged into the present file, to [`staged_file`] and returns its path. [`commit`] makes it the settings.
///
/// Errors are plain text for the person. The rules here are the ones the page can explain well; p2phost has all of them.
pub fn stage(setup: &Path, l: &Limits) -> Result<PathBuf, String> {
    if l.folders.is_empty() {
        return Err("choose at least one folder to lend".into());
    }
    for f in &l.folders {
        let p = Path::new(&f.path);
        // SECURITY: only a folder that is there now, so a typing mistake never makes one somewhere else (CWE-73).
        if !p.is_absolute() || !p.is_dir() {
            return Err("a folder to lend was not found; choose it again".into());
        }
    }
    let sizes = l
        .folders
        .iter()
        .map(|f| f.max_bytes)
        .chain(l.owners.iter().map(|o| o.max_bytes));
    if sizes.clone().any(|n| n < 1 << 20)
        || sizes
            .chain([
                l.keep_free_bytes,
                l.upload_per_day_bytes,
                l.upload_bytes_per_second,
            ])
            .any(|n| n > MAX_NUMBER)
    {
        return Err(
            "every size must be at least 1 MiB, and not beyond what this page can count".into(),
        );
    }
    let d = dir(setup);
    std::fs::create_dir_all(&d).map_err(|_| "cannot create the hosting folder".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: the folder will hold the provider's private key (CWE-732).
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot protect the hosting folder".to_string())?;
    }
    let mut m = read_file(setup)?.unwrap_or_default();
    if let Value::Object(new) = json!({
        "folders": l.folders, "keep_free_bytes": l.keep_free_bytes, "upload_per_day_bytes": l.upload_per_day_bytes,
        "upload_bytes_per_second": l.upload_bytes_per_second, "hours": l.hours, "owners": l.owners, "relays": l.relays,
        "hole_punching": l.hole_punching,
    }) {
        m.extend(new);
    }
    if !m.contains_key("state") {
        let state = d.join("provider");
        let state = state
            .to_str()
            .ok_or("the setup folder's name is not plain text")?;
        m.insert("state".into(), json!(state));
    }
    let web = m.entry("web").or_insert_with(|| json!({}));
    if let Some(w) = web.as_object_mut() {
        let on = w
            .get("listen")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        match (l.show_sites, on) {
            // SECURITY: this page only ever opens the loopback address. An address the person wrote by hand stays.
            (true, false) => drop(w.insert("listen".into(), json!(WEB_LISTEN))),
            (false, true) => drop(w.remove("listen")),
            _ => {}
        }
    }
    let raw = serde_json::to_vec_pretty(&m).map_err(|_| "cannot write the settings".to_string())?;
    let p = staged_file(setup);
    write_private(&p, &raw)?;
    Ok(p)
}

/// Makes the staged settings the settings.
pub fn commit(setup: &Path) -> Result<(), String> {
    std::fs::rename(staged_file(setup), settings_file(setup))
        .map_err(|_| "cannot save the settings".to_string())
}

/// Removes staged settings that were refused.
pub fn discard(setup: &Path) {
    let _ = std::fs::remove_file(staged_file(setup));
}

/// The person's settings folder, the same one the programs use, or None when the system names none.
pub(crate) fn settings_base() -> Option<PathBuf> {
    let var = |n: &str| {
        std::env::var_os(n)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if cfg!(windows) {
        var("AppData")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library/Application Support"))
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
    }
}

/// The owner's folder, the same one `p2phost` uses on the command line, so both show the same sites. None when the system
/// names no settings folder for this person.
pub fn home() -> Option<PathBuf> {
    settings_base().map(|b| b.join("nexus-p2phost"))
}

/// Everything the page can ask as the owner of sites.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Make the folder and its secret (kept when they are there); prints the owner's public key.
    Init {},
    Sites {},
    Providers {},
    AddProvider {
        peer: String,
    },
    RemoveProvider {
        key: String,
    },
    AddRelay {
        url: String,
    },
    RemoveRelays {},
    /// Scan the folder and make a signed release on this computer. Nothing is sent.
    Publish {
        site: String,
        dir: String,
        /// Unknown addresses show index.html, for one-page apps.
        one_page: bool,
        days: u16,
        /// Files that the scan stopped and the person looked at.
        #[serde(default)]
        reviewed: Vec<String>,
    },
    Releases {
        site: String,
    },
    Rollback {
        site: String,
        to: u64,
    },
    /// Bring all providers up to date.
    Push {},
    /// Ask every provider for random blocks.
    Check {},
}

/// Whether `s` can be one word on the command line: not empty, no control character, not an option, of a sane length.
pub(crate) fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.starts_with('-') && !s.chars().any(char::is_control)
}

/// The argument list of `a`. SECURITY: values only as `--name=value`, or as a checked word (CWE-88).
pub fn args(a: &Action, home: &Path) -> Result<Vec<String>, String> {
    let home = home
        .to_str()
        .ok_or("the settings folder's name is not plain text")?;
    let bad = "a value is empty or has characters that are not allowed".to_string();
    let words = |w: &[&str]| -> Result<Vec<String>, String> {
        if !w.iter().all(|s| word_ok(s)) {
            return Err(bad.clone());
        }
        Ok(w.iter().map(|s| s.to_string()).collect())
    };
    let mut v = match a {
        Action::Init {} => words(&["init"])?,
        Action::Sites {} => words(&["sites"])?,
        Action::Providers {} => words(&["provider", "list"])?,
        Action::AddProvider { peer } => words(&["provider", "add", peer])?,
        Action::RemoveProvider { key } => words(&["provider", "remove", key])?,
        Action::AddRelay { url } => words(&["provider", "relay", url])?,
        Action::RemoveRelays {} => words(&["provider", "no-relays"])?,
        Action::Publish {
            site,
            dir,
            one_page,
            days,
            reviewed,
        } => {
            let p = Path::new(dir);
            if !p.is_absolute() || !p.is_dir() {
                return Err("choose the folder of the site".into());
            }
            if reviewed.len() > 100 || !word_ok(site) || !reviewed.iter().all(|r| word_ok(r)) {
                return Err(bad);
            }
            let mut v = vec![
                "publish".to_string(),
                format!("--site={site}"),
                format!("--dir={dir}"),
                format!("--days={days}"),
            ];
            if *one_page {
                v.push("--fallback=index.html".into());
            }
            v.extend(reviewed.iter().map(|r| format!("--reviewed={r}")));
            v
        }
        Action::Releases { site } if word_ok(site) => {
            vec!["releases".into(), format!("--site={site}")]
        }
        Action::Rollback { site, to } if word_ok(site) => {
            vec![
                "rollback".into(),
                format!("--site={site}"),
                format!("--to={to}"),
            ]
        }
        Action::Releases { .. } | Action::Rollback { .. } => return Err(bad),
        Action::Push {} => words(&["push"])?,
        Action::Check {} => words(&["check"])?,
    };
    v.push(format!("--home={home}"));
    Ok(v)
}

/// The arguments that lend this computer. `--with-parent`: it ends when the app does, however the app ended (CWE-404).
pub fn serve_args(setup: &Path) -> Result<Vec<String>, String> {
    let f = settings_file(setup);
    let f = f
        .to_str()
        .ok_or("the setup folder's name is not plain text")?;
    Ok(vec![
        "serve".into(),
        format!("--config={f}"),
        "--with-parent".into(),
    ])
}

/// The arguments that check a settings file and read the counts.
pub fn status_args(config: &Path) -> Result<Vec<String>, String> {
    let f = config
        .to_str()
        .ok_or("the setup folder's name is not plain text")?;
    Ok(vec!["status".into(), format!("--config={f}")])
}

/// The arguments of a preview on a free port of this computer.
pub fn preview_args(site: &str, home: &Path) -> Result<Vec<String>, String> {
    if !word_ok(site) {
        return Err("choose a site first".into());
    }
    let home = home
        .to_str()
        .ok_or("the settings folder's name is not plain text")?;
    Ok(vec![
        "preview".into(),
        format!("--site={site}"),
        "--listen=127.0.0.1:0".into(),
        "--with-parent".into(),
        format!("--home={home}"),
    ])
}

/// The address in the first answer of `p2phost preview`, when it is one on this computer:
/// `http://<site id>.localhost:<port>/`. SECURITY: only this shape is ever given to the system's browser (CWE-601, CWE-88).
pub fn preview_url(answer: &Value) -> Option<String> {
    let u = answer.get("open")?.as_str()?;
    let (host, port) = u
        .strip_prefix("http://")?
        .strip_suffix('/')?
        .split_once(".localhost:")?;
    let host_ok = (1..=63).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let port_ok =
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p > 0);
    (host_ok && port_ok).then(|| u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty folder of its own per test, removed at the end.
    struct Tmp(PathBuf);
    impl Tmp {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("p2p-hosting-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join("lend")).unwrap();
            Tmp(p)
        }
        fn limits(&self) -> Limits {
            Limits {
                folders: vec![LentFolder {
                    path: self.0.join("lend").to_str().unwrap().into(),
                    max_bytes: 1 << 30,
                }],
                ..Limits::default()
            }
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn saved_limits_come_back_and_other_settings_stay() {
        let t = Tmp::new("save");
        assert_eq!(load(&t.0).unwrap(), None);
        let mut l = t.limits();
        l.show_sites = true;
        stage(&t.0, &l).unwrap();
        assert_eq!(
            load(&t.0).unwrap(),
            None,
            "staged settings are not in use yet"
        );
        commit(&t.0).unwrap();
        assert_eq!(load(&t.0).unwrap(), Some(l.clone()));
        // The person adds a setting that the page does not show.
        let f = settings_file(&t.0);
        let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(v["web"]["listen"], WEB_LISTEN);
        v["refused_sites"] = json!(["abc"]);
        v["web"]["domain"] = json!("sites.example.org");
        std::fs::write(&f, v.to_string()).unwrap();
        l.show_sites = false;
        l.keep_free_bytes = 7;
        stage(&t.0, &l).unwrap();
        commit(&t.0).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(v["refused_sites"], json!(["abc"]));
        assert_eq!(v["web"], json!({"domain": "sites.example.org"}));
        assert_eq!(v["keep_free_bytes"], 7);
        assert_eq!(load(&t.0).unwrap(), Some(l));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn wrong_limits_and_files_are_refused() {
        let t = Tmp::new("bad");
        let l = t.limits();
        let with = |f: &dyn Fn(&mut Limits)| {
            let mut x = l.clone();
            f(&mut x);
            stage(&t.0, &x).is_err()
        };
        assert!(with(&|x| x.folders.clear()));
        assert!(with(&|x| x.folders[0].path = "relative".into()));
        assert!(with(&|x| x.folders[0].path.push_str("-missing")));
        assert!(with(&|x| x.folders[0].max_bytes = 1));
        assert!(with(&|x| x.upload_per_day_bytes = u64::MAX));
        assert!(with(&|x| x.owners = vec![Owner {
            key: "a".into(),
            max_bytes: 0
        }]));
        std::fs::create_dir_all(dir(&t.0)).unwrap();
        for text in ["[]", "{", r#"{"folders": 3}"#] {
            std::fs::write(settings_file(&t.0), text).unwrap();
            assert!(load(&t.0).is_err(), "{text}");
        }
        assert!(serde_json::from_value::<Limits>(json!({"folders": [], "extra": 1})).is_err());
    }

    #[test]
    fn a_value_never_becomes_an_option() {
        let t = Tmp::new("args");
        let home = Path::new("/h");
        let site = |s: &str, dir: &Path, reviewed: Vec<String>| Action::Publish {
            site: s.into(),
            dir: dir.to_str().unwrap().into(),
            one_page: true,
            days: 30,
            reviewed,
        };
        let v = args(&site("blog", &t.0, vec!["a b.html".into()]), home).unwrap();
        assert_eq!(v[0], "publish");
        assert!(v[1..].iter().all(|a| a.starts_with("--")));
        assert!(
            v.contains(&"--fallback=index.html".into())
                && v.contains(&"--reviewed=a b.html".into())
        );
        for a in [
            Action::AddProvider {
                peer: "--home=/x".into(),
            },
            Action::AddProvider { peer: "".into() },
            Action::AddRelay { url: "a\nb".into() },
            Action::RemoveProvider { key: "-x".into() },
            Action::Releases { site: "-x".into() },
            Action::Rollback {
                site: "".into(),
                to: 1,
            },
            site("-x", &t.0, vec![]),
            site("blog", Path::new("relative"), vec![]),
            site("blog", &t.0.join("missing"), vec![]),
            site("blog", &t.0, vec!["--dir=/".into()]),
        ] {
            assert!(args(&a, home).is_err(), "{a:?}");
        }
        assert!(preview_args("--listen=0.0.0.0:1", home).is_err());
        assert!(serde_json::from_value::<Action>(json!({"do": "serve"})).is_err());
        assert!(serde_json::from_value::<Action>(json!({"do": "push", "home": "/x"})).is_err());
        assert_eq!(
            serde_json::from_value::<Action>(json!({"do": "push"})).unwrap(),
            Action::Push {}
        );
    }

    #[test]
    fn only_a_preview_on_this_computer_is_opened() {
        let ok = "http://k2abc.localhost:40123/";
        assert_eq!(preview_url(&json!({ "open": ok })).as_deref(), Some(ok));
        for u in [
            "https://k2abc.localhost:1/",
            "http://evil.example/.localhost:1/",
            "http://a.localhost:1/x",
            "http://a.localhost:0/",
            "http://a.localhost:+1/",
            "http://a.localhost:99999/",
            "http://.localhost:1/",
            "http://a@b.localhost:1/",
        ] {
            assert_eq!(preview_url(&json!({ "open": u })), None, "{u}");
        }
        assert_eq!(preview_url(&json!({})), None);
    }
}

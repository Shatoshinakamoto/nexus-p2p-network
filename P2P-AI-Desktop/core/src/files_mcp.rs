//! files_mcp.rs -- the file tool of P2P-AI Desktop: a small MCP server that gives an AI app only the folders that the
//! person allowed, each with its own rule (rows P2P-NEXT-FS-01 and FS-04).
//!
//! Purpose: AI apps (Claude Code, Cursor and others) can start `p2p-desktop files-mcp --settings FILE` in place of
//! `@modelcontextprotocol/server-filesystem`. The rules are set on the page "Files and history" and read again for every
//! call, so a change counts at once. `rustyfiles.rs` decides which rule applies; this file does the work.
//! Inputs / trust boundaries: every line on stdin is written by an AI app and is untrusted; so are the file names and
//! contents on disk. The settings file is written by the app only.
//! Outputs: MCP answers on stdout, one JSON object a line; a line for each call in `file-tool.log` beside the settings.
//!
//! SECURITY controls:
//!   - Deny by default (NIST AC-3, AC-6): no settings, a broken file, the switch off or no matching rule means refusal.
//!   - Paths (CWE-22, CWE-59): only absolute paths without `..`; the path is resolved through every link first, and the
//!     rule is looked up for the real place, so a link inside an allowed folder opens nothing outside it. On Linux the
//!     opened file is compared with the checked path once more (CWE-367). Elsewhere a link that another program swaps in
//!     between the check and the opening remains possible; the tool itself can't create links.
//!   - The tool can't change its own rules: the settings folder is refused whatever the rules say (CWE-269).
//!   - Names that start with a dot are refused unless the rule allows them, and key folders always are.
//!   - No tool deletes or runs anything, and a write never replaces a file unless the call says so.
//!   - Bounds (CWE-400, CWE-770): message, file, list and search sizes and the search time have fixed limits.
//!   - Refusals are fixed sentences without a path (CWE-209); the log is owner-only and cleaned (CWE-117).
//!
//! Dependencies: serde_json and getrandom, already in the crate. No network, no other process.

use crate::rustyfiles::{AccessMode, FolderRule, RustyFilesPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The settings file in the app's own configuration folder.
pub const SETTINGS_FILE: &str = "file-tool.json";
/// The record of calls beside it.
pub const LOG_FILE: &str = "file-tool.log";
const MAX_SETTINGS: u64 = 256 * 1024;
const MAX_RULES: usize = 64;
/// One message: a whole file of the largest allowed size as JSON text, with room for escapes.
const MAX_LINE: u64 = 20 * 1024 * 1024;
const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_LIST: usize = 1000;
const MAX_HITS: usize = 200;
const MAX_WALK: usize = 20_000;
const MAX_DEPTH: usize = 32;
const SEARCH_TIME: Duration = Duration::from_secs(10);
const MAX_LOG: u64 = 1024 * 1024;
const VERSIONS: [&str; 2] = ["2025-06-18", "2025-03-26"];

/// What the person set: the switch and the folders.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The whole tool on or off.
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<FolderRule>,
}

/// One line of the record for the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    /// Seconds since 1970.
    pub time: u64,
    pub tool: String,
    /// "done" or the reason of the refusal.
    pub result: String,
    pub path: String,
}

/// Reads the settings. No file means: off, no folders. A file that can't be read or is not valid is an error, and the
/// caller must then refuse everything.
pub fn load(dir: &Path) -> Result<Settings, String> {
    let path = dir.join(SETTINGS_FILE);
    let f = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(_) => return Err("the file tool's settings can't be read".into()),
    };
    let mut text = String::new();
    f.take(MAX_SETTINGS + 1)
        .read_to_string(&mut text)
        .map_err(|_| "the file tool's settings can't be read".to_string())?;
    if text.len() as u64 > MAX_SETTINGS {
        return Err("the file tool's settings are too large".into());
    }
    serde_json::from_str(&text).map_err(|_| "the file tool's settings are damaged".into())
}

/// Checks and saves the settings, owner-only and in one step.
///
/// Refuses more than 64 folders, a folder that is not an existing absolute one, a whole drive, the app's own settings
/// folder and a rule that may run programs (this tool runs none, so such a rule would promise something untrue).
pub fn save(dir: &Path, s: &Settings) -> Result<Settings, String> {
    if s.rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} folders"));
    }
    fs::create_dir_all(dir).map_err(|_| "the settings folder can't be made".to_string())?;
    let own = fs::canonicalize(dir).map_err(|_| "the settings folder can't be read".to_string())?;
    let mut out = Settings {
        enabled: s.enabled,
        rules: Vec::new(),
    };
    for r in &s.rules {
        let p = Path::new(&r.path);
        check_shape(p).map_err(|e| format!("{}: {e}", shown(&r.path)))?;
        let real = fs::canonicalize(p)
            .ok()
            .filter(|p| p.is_dir())
            .ok_or_else(|| format!("{} is not a folder on this computer", shown(&r.path)))?;
        if real.parent().is_none() {
            return Err("a whole drive can't be allowed; choose a folder".into());
        }
        // A drive letter can stand for a network folder; only the resolved path shows it.
        if real.to_string_lossy().starts_with("\\\\?\\UNC") {
            return Err("network folders are not allowed".into());
        }
        if real.starts_with(&own) {
            return Err("the app's own settings folder can't be allowed".into());
        }
        if r.mode == AccessMode::ExecAllowed {
            return Err("this tool runs no programs".into());
        }
        let mut r = r.clone();
        r.max_file_bytes = r.max_file_bytes.clamp(1, MAX_FILE);
        if out.rules.iter().any(|x| x.path == r.path) {
            return Err(format!("{} is in the list twice", shown(&r.path)));
        }
        out.rules.push(r);
    }
    let text = serde_json::to_vec_pretty(&out).map_err(|_| "not saved".to_string())?;
    let tmp = dir.join(format!("{SETTINGS_FILE}.{}.tmp", random()?));
    let r = private(&tmp)
        .and_then(|mut f| f.write_all(&text).and_then(|_| f.sync_all()))
        .and_then(|_| fs::rename(&tmp, dir.join(SETTINGS_FILE)));
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("the file tool's settings can't be written".into());
    }
    Ok(out)
}

/// The newest calls first, at most `n`.
pub fn calls(dir: &Path, n: usize) -> Vec<Call> {
    let mut text = Vec::new();
    if let Ok(f) = File::open(dir.join(LOG_FILE)) {
        let _ = f.take(2 * MAX_LOG).read_to_end(&mut text);
    }
    let text = String::from_utf8_lossy(&text);
    let rows = text.lines().rev();
    rows.filter_map(|l| serde_json::from_str(l).ok())
        .take(n)
        .collect()
}

/// A path as it may appear in a message: no control characters, cut, and without the `\\\\?\\` that Windows puts before a
/// resolved path (this tool would refuse it as input).
fn shown(p: &str) -> String {
    let p = p.strip_prefix("\\\\?\\").unwrap_or(p);
    p.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn random() -> Result<String, String> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).map_err(|_| "no random numbers".to_string())?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Opens a new owner-only file. SECURITY: `create_new` follows no link and replaces nothing (CWE-59).
fn private(p: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
}

/// The form of a path, before the disk is asked: absolute, no `..`, no control characters, no network share, no
/// Windows stream or device name.
fn check_shape(p: &Path) -> Result<(), &'static str> {
    let text = p.to_string_lossy();
    if !p.is_absolute() {
        return Err("the path must be absolute");
    }
    if text.len() > 4096 || text.chars().any(char::is_control) {
        return Err("the path is not valid");
    }
    // SECURITY: `\\server\share` would send the person's Windows login to that server (CWE-918, CWE-522).
    if cfg!(windows) && (text.starts_with("\\\\") || text.starts_with("//")) {
        return Err("network folders are not allowed");
    }
    for c in p.components() {
        match c {
            Component::ParentDir => return Err("the path must not contain .."),
            Component::Normal(n) if cfg!(windows) => {
                let n = n.to_string_lossy();
                // `name:stream` hides data behind a file, and Windows drops a dot or space at the end of a name.
                if n.contains(':') || n.ends_with('.') || n.ends_with(' ') || device_name(&n) {
                    return Err("the path is not valid");
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// True for the names that Windows gives to devices, with or without an extension (CWE-67).
fn device_name(n: &str) -> bool {
    let stem = n.split('.').next().unwrap_or("").trim_end();
    let s = stem.to_ascii_uppercase();
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&s.as_str())
        || (s.chars().count() == 4
            && (s.starts_with("COM") || s.starts_with("LPT"))
            && s.ends_with(|c: char| c.is_ascii_digit() || "¹²³".contains(c)))
}

/// What a call wants to do with a path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// Read a file, a folder or their details.
    Read,
    /// Make something that does not exist yet.
    Create,
    /// Read and change what exists.
    Change,
}

const NOT_ALLOWED: &str = "The rules of P2P-AI Desktop don't allow this here. The person can change them on the page Files and history.";

/// The file tool with the rules of one moment.
struct Tool {
    own: PathBuf,
    policy: RustyFilesPolicy,
}

impl Tool {
    /// Loads the rules. SECURITY: every problem ends in a refusal (fail closed, CWE-636).
    fn open(dir: &Path) -> Result<Self, String> {
        let s = load(dir)?;
        if !s.enabled {
            return Err("The file tool is off. The person can turn it on in P2P-AI Desktop, page Files and history.".into());
        }
        let own = fs::canonicalize(dir).map_err(|_| "the settings folder can't be read")?;
        let mut policy = RustyFilesPolicy {
            enabled: true,
            ..Default::default()
        };
        // SECURITY: closed even where a rule allows hidden names: more places of keys, and the git settings, which can
        // make git run a program (CWE-522, CWE-94).
        let more = [
            "wallet.dat",
            "id_ecdsa",
            ".keystore",
            ".gnupg",
            ".aws",
            ".azure",
            ".kube",
            ".docker",
            ".netrc",
            ".env",
            ".git/config",
            ".git\\config",
        ];
        policy.denied_substrings.extend(more.map(String::from));
        for mut r in s.rules {
            // The rule holds for the real folder. A folder that is gone gives nothing; a "no access" rule for it is
            // kept as written, so that it still counts when the folder returns.
            match fs::canonicalize(&r.path) {
                Ok(real) => r.path = real.to_string_lossy().into_owned(),
                Err(_) if r.mode == AccessMode::Denied => {}
                Err(_) => continue,
            }
            policy.rules.push(r);
        }
        Ok(Self { own, policy })
    }

    /// The rule that decides for a real path: the deepest one.
    fn rule(&self, real: &Path) -> Option<&FolderRule> {
        let hit = |r: &&FolderRule| {
            let root = Path::new(&r.path);
            real == root || (r.recursive && real.starts_with(root)) || real.parent() == Some(root)
        };
        let depth = |r: &&FolderRule| Path::new(&r.path).components().count();
        self.policy.rules.iter().filter(hit).max_by_key(depth)
    }

    /// Whether the rules allow `want` for a path that is already real. Returns the size limit of its rule.
    fn allowed(&self, real: &Path, want: Want) -> Option<usize> {
        // SECURITY: whoever could write here could give themselves every folder (CWE-269). The log is private too.
        if real.starts_with(&self.own) {
            return None;
        }
        let mode = self.policy.resolve_access(real).ok()?;
        let ok = match want {
            Want::Read => matches!(mode, AccessMode::ReadOnly | AccessMode::ReadWrite),
            Want::Create => matches!(mode, AccessMode::WriteOnly | AccessMode::ReadWrite),
            Want::Change => mode == AccessMode::ReadWrite,
        };
        let rule = self.rule(real)?;
        // Dot names hold keys, tokens and settings (.env, .git, .aws).
        let below = real.strip_prefix(&rule.path).ok()?;
        let hidden = below
            .components()
            .any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
        (ok && (rule.allow_hidden || !hidden)).then_some(rule.max_file_bytes.min(MAX_FILE))
    }

    /// Resolves a path that must exist, through every link, and checks the rule of the real place.
    fn existing(&self, raw: &str, want: Want) -> Result<(PathBuf, usize), String> {
        let p = Path::new(raw);
        check_shape(p)?;
        // SECURITY: "not found" and "not allowed" sound the same, so the tool does not tell which files exist
        // elsewhere on the computer (CWE-203).
        let real = fs::canonicalize(p).map_err(|_| self.missing(p, want))?;
        let max = self.allowed(&real, want).ok_or(NOT_ALLOWED)?;
        Ok((real, max))
    }

    /// The answer for a path that does not resolve: "does not exist" only where the rules would allow it.
    fn missing(&self, p: &Path, want: Want) -> String {
        let up = p.ancestors().skip(1).find_map(|a| fs::canonicalize(a).ok());
        match up.and_then(|real| self.allowed(&real.join("x"), want)) {
            Some(_) => "There is no such file or folder.".into(),
            None => NOT_ALLOWED.into(),
        }
    }

    /// Resolves the place for something new: its folder must exist, the name must be free.
    fn new_place(&self, raw: &str) -> Result<(PathBuf, usize), String> {
        let p = Path::new(raw);
        check_shape(p)?;
        let name = p.file_name().ok_or("The path has no name at its end.")?;
        let up = p.parent().ok_or(NOT_ALLOWED)?;
        let folder = fs::canonicalize(up).map_err(|_| self.missing(up, Want::Create))?;
        let real = folder.join(name);
        let max = self.allowed(&real, Want::Create).ok_or(NOT_ALLOWED)?;
        // `symlink_metadata`: a link that points nowhere is also something that exists.
        if fs::symlink_metadata(&real).is_ok() {
            return Err("Something with this name exists already.".into());
        }
        Ok((real, max))
    }

    /// Reads a file of at most `max` bytes that was checked before.
    fn read(&self, real: &Path, max: usize) -> Result<String, String> {
        const NO: &str = "The file can't be read.";
        // A pipe or a device would block or never end, so only regular files are opened.
        if !fs::symlink_metadata(real).is_ok_and(|m| m.is_file()) {
            return Err("This is not a file.".into());
        }
        let f = File::open(real).map_err(|_| NO)?;
        same_place(&f, real)?;
        let mut data = Vec::new();
        f.take(max as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| NO)?;
        if data.len() > max {
            return Err(format!("The file is larger than {max} bytes."));
        }
        String::from_utf8(data).map_err(|_| "The file is not text.".into())
    }

    /// Replaces a file in one step: a new file beside it, then a rename. It keeps the permissions.
    fn replace(&self, real: &Path, text: &str) -> Result<(), String> {
        const NO: &str = "The file can't be written.";
        let dir = real.parent().ok_or(NO)?;
        let old = fs::symlink_metadata(real).map_err(|_| NO)?;
        if !old.is_file() {
            return Err("This is not a file.".into());
        }
        let tmp = dir.join(format!("p2pai-{}.tmp", random()?));
        let r = private(&tmp).and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            fs::set_permissions(&tmp, old.permissions())?;
            fs::rename(&tmp, real)
        });
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(NO.into());
        }
        Ok(())
    }

    fn list(&self, raw: &str) -> Result<String, String> {
        let (dir, _) = self.existing(raw, Want::Read)?;
        let rd = fs::read_dir(&dir).map_err(|_| "This is not a folder.")?;
        let mut rows = Vec::new();
        let mut more = false;
        for e in rd.flatten() {
            // Only what the rules let the tool open is listed.
            let real = match fs::canonicalize(e.path()) {
                Ok(r) if self.allowed(&r, Want::Read).is_some() => r,
                _ => continue,
            };
            if rows.len() == MAX_LIST {
                more = true;
                break;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            rows.push(if real.is_dir() { name + "/" } else { name });
        }
        rows.sort();
        if more {
            rows.push(format!("(only the first {MAX_LIST} entries)"));
        }
        Ok(if rows.is_empty() {
            "(empty)".into()
        } else {
            rows.join("\n")
        })
    }

    fn info(&self, raw: &str) -> Result<String, String> {
        let (p, _) = self.existing(raw, Want::Read)?;
        let m = fs::symlink_metadata(&p).map_err(|_| "The details can't be read.")?;
        let kind = match (m.is_file(), m.is_dir()) {
            (true, _) => "file",
            (_, true) => "folder",
            _ => "other",
        };
        let t = m.modified().ok();
        let secs = t.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        Ok(
            json!({"kind": kind, "bytes": m.len(), "modified_unix": secs.map(|d| d.as_secs()),
            "can_change": self.allowed(&p, Want::Change).is_some()})
            .to_string(),
        )
    }

    /// Searches names and text below a folder. Links are not followed, so the walk ends and stays inside.
    fn search(&self, raw: &str, what: &str, in_text: bool) -> Result<String, String> {
        if what.is_empty() || what.len() > 500 {
            return Err("Search for 1 to 500 characters.".into());
        }
        let (root, _) = self.existing(raw, Want::Read)?;
        let end = Instant::now() + SEARCH_TIME;
        let needle = what.to_lowercase();
        let (mut hits, mut seen, mut cut) = (Vec::new(), 0usize, false);
        let mut todo = vec![(root, 0usize)];
        'walk: while let Some((dir, depth)) = todo.pop() {
            for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                seen += 1;
                if seen > MAX_WALK || hits.len() >= MAX_HITS || Instant::now() > end {
                    cut = true;
                    break 'walk;
                }
                let p = e.path();
                let Ok(kind) = e.file_type() else { continue };
                let Some(max) = self.allowed(&p, Want::Read).filter(|_| !kind.is_symlink()) else {
                    continue;
                };
                if !in_text
                    && e.file_name()
                        .to_string_lossy()
                        .to_lowercase()
                        .contains(&needle)
                {
                    hits.push(shown(&p.to_string_lossy()));
                }
                if kind.is_dir() {
                    if depth < MAX_DEPTH {
                        todo.push((p, depth + 1));
                    } else {
                        cut = true;
                    }
                } else if in_text {
                    let Ok(text) = self.read(&p, max) else {
                        continue;
                    };
                    for (n, line) in text.lines().enumerate() {
                        if line.to_lowercase().contains(&needle) {
                            let part: String = line.trim().chars().take(200).collect();
                            hits.push(format!("{}:{}: {part}", shown(&p.to_string_lossy()), n + 1));
                            if hits.len() >= MAX_HITS {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if cut {
            hits.push("(the search stopped at a limit; search a smaller folder)".into());
        } else if hits.is_empty() {
            hits.push("(nothing found)".into());
        }
        Ok(hits.join("\n"))
    }

    fn write(&self, raw: &str, text: &str, replace: bool) -> Result<String, String> {
        let size = |max: usize| match text.len() > max {
            true => Err(format!("The text is larger than {max} bytes.")),
            false => Ok(()),
        };
        // SECURITY: the form comes first; only asking for a network path would already send the login.
        check_shape(Path::new(raw))?;
        if replace && fs::symlink_metadata(raw).is_ok() {
            let (p, max) = self.existing(raw, Want::Change)?;
            size(max)?;
            self.replace(&p, text)?;
            return Ok("Replaced.".into());
        }
        let (p, max) = self.new_place(raw)?;
        size(max)?;
        // SECURITY: `create_new` refuses a file or link that appeared since the check (CWE-367).
        let f = OpenOptions::new().write(true).create_new(true).open(&p);
        let mut f = f.map_err(|_| "The file can't be made.")?;
        if f.write_all(text.as_bytes())
            .and_then(|_| f.sync_all())
            .is_err()
        {
            drop(f);
            let _ = fs::remove_file(&p);
            return Err("The file can't be written.".into());
        }
        Ok("Written.".into())
    }

    fn edit(&self, raw: &str, old: &str, new: &str) -> Result<String, String> {
        let (p, max) = self.existing(raw, Want::Change)?;
        let text = self.read(&p, max)?;
        // One match only: with several, the tool would have to guess which one is meant.
        match text.matches(old).take(2).count() {
            _ if old.is_empty() => return Err("old_text is empty.".into()),
            0 => return Err("old_text is not in the file.".into()),
            1 => {}
            _ => {
                return Err(
                    "old_text is in the file more than once; give more of the text around it."
                        .into(),
                )
            }
        }
        if text.len() - old.len() + new.len() > max {
            return Err(format!("The file would be larger than {max} bytes."));
        }
        self.replace(&p, &text.replacen(old, new, 1))?;
        Ok("Changed.".into())
    }

    fn folder(&self, raw: &str) -> Result<String, String> {
        let (p, _) = self.new_place(raw)?;
        fs::create_dir(p).map_err(|_| "The folder can't be made.")?;
        Ok("Made.".into())
    }

    fn rename(&self, from: &str, to: &str) -> Result<String, String> {
        check_shape(Path::new(from))?;
        // The last part of `from` is not resolved: a link is moved as a link would be, so it is refused instead.
        if fs::symlink_metadata(from).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("Links can't be moved.".into());
        }
        let (a, _) = self.existing(from, Want::Change)?;
        let (b, _) = self.new_place(to)?;
        // Moving a folder that has a rule of its own would take it out of that rule.
        if self
            .policy
            .rules
            .iter()
            .any(|r| Path::new(&r.path).starts_with(&a))
            || self.own.starts_with(&a)
        {
            return Err(NOT_ALLOWED.into());
        }
        // A name that is hidden or a key name inside a moved folder keeps its name, so it stays refused.
        if self.allowed(&b, Want::Change).is_none() {
            return Err(NOT_ALLOWED.into());
        }
        fs::rename(a, b).map_err(|_| "It can't be moved.")?;
        Ok("Moved.".into())
    }

    fn folders(&self) -> String {
        let words = |m: AccessMode| match m {
            AccessMode::ReadOnly => "read",
            AccessMode::WriteOnly => "add new files, not read",
            AccessMode::ReadWrite => "read and change",
            AccessMode::Denied | AccessMode::ExecAllowed => "no access",
        };
        let rows = self.policy.rules.iter().map(|r| {
            let sub = if r.recursive {
                ""
            } else {
                ", without its subfolders"
            };
            format!("{}: {}{sub}", shown(&r.path), words(r.mode))
        });
        let rows = rows.collect::<Vec<_>>();
        match rows.is_empty() {
            true => "No folder is allowed.".into(),
            false => rows.join("\n"),
        }
    }
}

/// Linux: the file that was opened must be the one that was checked (CWE-367). Elsewhere there is nothing to compare
/// with in the standard library.
#[cfg(target_os = "linux")]
fn same_place(f: &File, real: &Path) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    match fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())) {
        Ok(p) if p == real => Ok(()),
        _ => Err("The file changed its place while it was opened.".into()),
    }
}
#[cfg(not(target_os = "linux"))]
fn same_place(_: &File, _: &Path) -> Result<(), String> {
    Ok(())
}

/// One tool as MCP describes it. `texts` are the required text arguments with their explanation.
fn spec(
    name: &str,
    about: &str,
    texts: &[(&str, &str)],
    flag: Option<(&str, &str)>,
    read: bool,
) -> Value {
    let mut props = serde_json::Map::new();
    for (n, d) in texts {
        props.insert((*n).into(), json!({"type": "string", "description": d}));
    }
    if let Some((n, d)) = flag {
        props.insert(
            n.into(),
            json!({"type": "boolean", "default": false, "description": d}),
        );
    }
    let req: Vec<&str> = texts.iter().map(|t| t.0).collect();
    // Hints for the AI app's own approval question. They are no protection; the rules are.
    json!({"name": name, "description": about,
        "inputSchema": {"type": "object", "properties": props, "required": req, "additionalProperties": false},
        "annotations": {"readOnlyHint": read, "destructiveHint": !read && flag.is_some() || name == "edit_file",
            "openWorldHint": false}})
}

fn tools() -> Vec<Value> {
    let path = ("path", "Absolute path");
    vec![
        spec("list_allowed_folders", "The folders this tool may use, and how.", &[], None, true),
        spec("list_folder", "The files and folders in a folder. A folder ends with /.", &[path], None, true),
        spec("file_info", "Kind, size and time of the last change of a file or folder.", &[path], None, true),
        spec("read_file", "Reads a text file.", &[path], None, true),
        spec(
            "search",
            "Finds files by a part of their name, or lines that contain a text. Upper and lower case are the same.",
            &[path, ("text", "What to look for")],
            Some(("in_files", "true: look inside the files; false: look at the names")),
            true,
        ),
        spec(
            "write_file",
            "Writes a text file. The folder must exist.",
            &[path, ("content", "The whole text")],
            Some(("replace", "true: replace the file when it exists")),
            false,
        ),
        spec(
            "edit_file",
            "Replaces one piece of text in a file. old_text must be in the file exactly once.",
            &[path, ("old_text", "The text now"), ("new_text", "The text afterwards")],
            None,
            false,
        ),
        spec("make_folder", "Makes a folder.", &[path], None, false),
        spec(
            "move",
            "Moves or renames a file or folder. It never replaces anything.",
            &[path, ("to", "Absolute path of the new place")],
            None,
            false,
        ),
    ]
}

/// Runs one tool. The outer error is a wrong call (JSON-RPC -32602), the inner one a refusal that the model may read.
fn run_tool(dir: &Path, name: &str, args: &Value) -> Result<Result<String, String>, String> {
    let spec = tools().into_iter().find(|t| t["name"] == name);
    let spec = spec.ok_or("unknown tool")?;
    let none = serde_json::Map::new();
    let args = match args {
        Value::Null => &none,
        Value::Object(m) => m,
        _ => return Err("arguments must be an object".into()),
    };
    // SECURITY: exactly the described arguments with their types, nothing else (CWE-20).
    let props = spec["inputSchema"]["properties"]
        .as_object()
        .unwrap_or(&none);
    for (k, v) in args {
        let ok = match props.get(k).map(|p| p["type"].as_str()) {
            Some(Some("string")) => v.is_string(),
            Some(Some("boolean")) => v.is_boolean(),
            _ => false,
        };
        if !ok {
            return Err(format!("wrong argument: {}", shown(k)));
        }
    }
    for r in spec["inputSchema"]["required"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if !args.contains_key(r.as_str().unwrap_or("")) {
            return Err(format!("missing argument: {}", r.as_str().unwrap_or("")));
        }
    }
    let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("");
    let b = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
    let path = s("path");
    let result = Tool::open(dir).and_then(|t| match name {
        "list_allowed_folders" => Ok(t.folders()),
        "list_folder" => t.list(path),
        "file_info" => t.info(path),
        "read_file" => t
            .existing(path, Want::Read)
            .and_then(|(p, max)| t.read(&p, max)),
        "search" => t.search(path, s("text"), b("in_files")),
        "write_file" => t.write(path, s("content"), b("replace")),
        "edit_file" => t.edit(path, s("old_text"), s("new_text")),
        "make_folder" => t.folder(path),
        "move" => t.rename(path, s("to")),
        _ => Err("unknown tool".into()),
    });
    log_call(
        dir,
        name,
        path,
        result.as_ref().err().map_or("done", String::as_str),
    );
    Ok(result)
}

/// Adds one line to the record. Contents and search texts are never written (CWE-532). A record over 1 MB moves to
/// `file-tool.log.1`. A record that can't be written does not stop the call: the rules, not the record, protect.
fn log_call(dir: &Path, tool: &str, path: &str, result: &str) {
    let file = dir.join(LOG_FILE);
    if fs::metadata(&file).is_ok_and(|m| m.len() > MAX_LOG) {
        let _ = fs::rename(&file, dir.join(format!("{LOG_FILE}.1")));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let row = Call {
        time: now.map_or(0, |d| d.as_secs()),
        tool: tool.into(),
        result: result.into(),
        path: shown(path),
    };
    // Made owner-only first; opening for append keeps those rights.
    let _ = private(&file);
    if let (Ok(mut f), Ok(mut line)) = (
        OpenOptions::new().append(true).open(&file),
        serde_json::to_string(&row),
    ) {
        line.push('\n');
        let _ = f.write_all(line.as_bytes());
    }
}

/// Answers one message; None for a notification, which gets no answer.
fn answer(dir: &Path, line: &[u8]) -> Option<Value> {
    let fail = |id: Value, code: i64, m: &str| {
        Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": m}}))
    };
    let Ok(msg) = serde_json::from_slice::<Value>(line) else {
        return fail(Value::Null, -32700, "not valid JSON");
    };
    let method = msg.get("method").and_then(Value::as_str);
    let id = msg.get("id").cloned();
    if msg.get("jsonrpc") != Some(&json!("2.0")) || method.is_none() {
        return fail(Value::Null, -32600, "not a JSON-RPC 2.0 request");
    }
    let id = id?;
    if !(id.is_string() || id.is_number()) {
        return fail(Value::Null, -32600, "the id must be a text or a number");
    }
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method.unwrap_or("") {
        "initialize" => {
            let want = params["protocolVersion"].as_str().unwrap_or("");
            let version = VERSIONS
                .iter()
                .find(|v| **v == want)
                .unwrap_or(&VERSIONS[0]);
            json!({"protocolVersion": version, "capabilities": {"tools": {}},
                "serverInfo": {"name": "p2p-ai-files", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "Files in the folders that the person allowed. Call list_allowed_folders first."})
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            match run_tool(dir, name, &params["arguments"]) {
                Err(e) => return fail(id, -32602, &e),
                Ok(r) => {
                    let bad = r.is_err();
                    let text = r.unwrap_or_else(|e| e);
                    json!({"content": [{"type": "text", "text": text}], "isError": bad})
                }
            }
        }
        _ => return fail(id, -32601, "unknown method"),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Serves MCP over `input` and `output` until the input ends. `settings` is the path of the settings file.
///
/// Security: a line over 20 MB ends the session instead of filling the memory (CWE-770).
pub fn serve(
    settings: &Path,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), String> {
    let named = settings.file_name().is_some_and(|n| n == SETTINGS_FILE);
    let dir = settings
        .parent()
        .filter(|_| settings.is_absolute() && named);
    let dir = dir.ok_or_else(|| format!("--settings must be the full path of {SETTINGS_FILE}"))?;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| "the input can't be read")?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > MAX_LINE {
            return Err("a message is too long".into());
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some(a) = answer(dir, &line) {
            let sent = writeln!(output, "{a}").and_then(|_| output.flush());
            sent.map_err(|_| "the output is closed")?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary folder with `cfg` (settings) and `work` (files), removed at the end.
    struct Box_(PathBuf);
    impl Box_ {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("p2p-files-{}", random().unwrap()));
            fs::create_dir_all(p.join("work/sub")).unwrap();
            fs::create_dir_all(p.join("cfg")).unwrap();
            fs::write(p.join("outside.txt"), "outside").unwrap();
            fs::write(p.join("work/a.txt"), "one\nTwo\n").unwrap();
            fs::write(p.join("work/.env"), "KEY").unwrap();
            // On Windows `canonicalize` gives a `\\?\` path, which `save` refuses on purpose; a person types the plain form.
            Self(PathBuf::from(shown(
                &fs::canonicalize(p).unwrap().to_string_lossy(),
            )))
        }
        fn p(&self, s: &str) -> String {
            self.0.join(s).to_string_lossy().into_owned()
        }
        fn rules(&self, rules: &[(&str, AccessMode)]) {
            let rules = rules.iter().map(|(p, m)| rule(&self.p(p), *m)).collect();
            let s = Settings {
                enabled: true,
                rules,
            };
            save(&self.0.join("cfg"), &s).unwrap();
        }
        fn call(&self, tool: &str, args: Value) -> Result<String, String> {
            run_tool(&self.0.join("cfg"), tool, &args).expect("a well-formed call")
        }
    }
    impl Drop for Box_ {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn rule(p: &str, mode: AccessMode) -> FolderRule {
        serde_json::from_value(json!({"path": p, "mode": mode})).unwrap()
    }
    use AccessMode::*;

    #[test]
    fn nothing_is_allowed_without_valid_settings() {
        let b = Box_::new();
        let read = || b.call("read_file", json!({"path": b.p("work/a.txt")}));
        assert!(read().unwrap_err().contains("is off"));
        b.rules(&[("work", ReadOnly)]);
        assert_eq!(read().unwrap(), "one\nTwo\n");
        fs::write(
            b.p("cfg/file-tool.json"),
            "{\"enabled\": true, \"rulez\": []}",
        )
        .unwrap();
        assert!(read().unwrap_err().contains("damaged"));
    }

    #[test]
    fn each_rule_allows_what_it_says_and_the_deepest_one_counts() {
        let b = Box_::new();
        b.rules(&[("work", ReadOnly)]);
        let new = |p: &str| b.call("write_file", json!({"path": b.p(p), "content": "x"}));
        assert!(new("work/n.txt").is_err());
        assert!(b
            .call(
                "edit_file",
                json!({"path": b.p("work/a.txt"), "old_text": "one", "new_text": "1"})
            )
            .is_err());
        b.rules(&[("work", ReadOnly), ("work/sub", WriteOnly)]);
        assert!(new("work/sub/n.txt").is_ok());
        // Add only: no reading, no listing, no replacing.
        assert!(b
            .call("read_file", json!({"path": b.p("work/sub/n.txt")}))
            .is_err());
        assert!(b
            .call("list_folder", json!({"path": b.p("work/sub")}))
            .is_err());
        let again = json!({"path": b.p("work/sub/n.txt"), "content": "y", "replace": true});
        assert!(b.call("write_file", again).is_err());
        assert_eq!(
            b.call("list_folder", json!({"path": b.p("work")})).unwrap(),
            "a.txt"
        );
        b.rules(&[("work", ReadWrite), ("work/sub", Denied)]);
        assert!(new("work/n.txt").is_ok());
        assert!(new("work/sub/m.txt").is_err());
        // The folder with its own rule can't be moved out from under it.
        assert!(b
            .call(
                "move",
                json!({"path": b.p("work/sub"), "to": b.p("work/free")})
            )
            .is_err());
    }

    #[test]
    fn writing_replaces_only_when_asked_and_edits_only_one_place() {
        let b = Box_::new();
        b.rules(&[("work", ReadWrite)]);
        let p = b.p("work/a.txt");
        let e = b
            .call("write_file", json!({"path": p, "content": "new"}))
            .unwrap_err();
        assert!(e.contains("exists already"));
        let edit = |o: &str, n: &str| {
            b.call(
                "edit_file",
                json!({"path": p, "old_text": o, "new_text": n}),
            )
        };
        assert!(edit("o", "0").unwrap_err().contains("more than once"));
        assert!(edit("three", "3").unwrap_err().contains("not in the file"));
        edit("Two", "2").unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "one\n2\n");
        b.call(
            "write_file",
            json!({"path": p, "content": "new", "replace": true}),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "new");
        b.call("make_folder", json!({"path": b.p("work/d")}))
            .unwrap();
        b.call("move", json!({"path": p, "to": b.p("work/d/b.txt")}))
            .unwrap();
        assert!(!Path::new(&p).exists());
        fs::write(&p, "again").unwrap();
        assert!(
            b.call("move", json!({"path": p, "to": b.p("work/d/b.txt")}))
                .is_err(),
            "nothing is replaced"
        );
        let left: Vec<_> = fs::read_dir(b.p("work"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(
            !left.iter().any(|n| n.to_string_lossy().ends_with(".tmp")),
            "{left:?}"
        );
    }

    #[test]
    fn hidden_names_keys_and_the_tools_own_settings_stay_closed() {
        let b = Box_::new();
        b.rules(&[("work", ReadWrite)]);
        assert!(b
            .call("read_file", json!({"path": b.p("work/.env")}))
            .is_err());
        assert!(b
            .call(
                "write_file",
                json!({"path": b.p("work/.bashrc"), "content": "x"})
            )
            .is_err());
        // The folder above the settings is allowed, yet the settings are not.
        let mut r = rule(&b.p(""), ReadWrite);
        r.allow_hidden = true;
        save(
            &b.0.join("cfg"),
            &Settings {
                enabled: true,
                rules: vec![r],
            },
        )
        .unwrap();
        assert_eq!(
            b.call("read_file", json!({"path": b.p("work/.git-note")}))
                .unwrap_err(),
            "There is no such file or folder."
        );
        let own = b.p("cfg/file-tool.json");
        assert!(b.call("read_file", json!({"path": own})).is_err());
        assert!(b
            .call(
                "write_file",
                json!({"path": own, "content": "{}", "replace": true})
            )
            .is_err());
        assert!(b
            .call("move", json!({"path": b.p("cfg"), "to": b.p("work/cfg")}))
            .is_err());
        fs::create_dir(b.p("work/.ssh")).unwrap();
        fs::write(b.p("work/.ssh/config"), "x").unwrap();
        assert!(
            b.call("read_file", json!({"path": b.p("work/.ssh/config")}))
                .is_err(),
            "even with hidden names allowed"
        );
        let s = Settings {
            enabled: true,
            rules: vec![rule(&b.p("cfg"), ReadOnly)],
        };
        assert!(save(&b.0.join("cfg"), &s).is_err());
        let s = Settings {
            enabled: true,
            rules: vec![rule(if cfg!(windows) { "C:\\" } else { "/" }, ReadOnly)],
        };
        assert!(save(&b.0.join("cfg"), &s).is_err());
    }

    #[test]
    fn odd_paths_are_refused_and_refusals_do_not_tell_what_exists() {
        let b = Box_::new();
        b.rules(&[("work", ReadWrite)]);
        let read = |p: &str| b.call("read_file", json!({"path": p})).unwrap_err();
        assert!(read("work/a.txt").contains("absolute"));
        assert!(read(&(b.p("work") + "/../outside.txt")).contains(".."));
        assert_eq!(read(&b.p("outside.txt")), read(&b.p("not-there.txt")));
        assert!(read(&b.p("work/sub")).contains("not a file"));
        assert!(read("").contains("absolute"));
        assert!(device_name("nul.txt") && device_name("COM1") && !device_name("common"));
    }

    #[cfg(unix)]
    #[test]
    fn links_open_nothing_outside_and_pipes_do_not_block() {
        use std::os::unix::fs::symlink;
        let b = Box_::new();
        b.rules(&[("work", ReadWrite)]);
        symlink(b.p("outside.txt"), b.p("work/link.txt")).unwrap();
        symlink(&b.0, b.p("work/up")).unwrap();
        symlink(b.p("nowhere"), b.p("work/loose")).unwrap();
        for p in [
            "work/link.txt",
            "work/up/outside.txt",
            "work/up/cfg/file-tool.json",
        ] {
            assert!(b.call("read_file", json!({"path": b.p(p)})).is_err(), "{p}");
            let w = json!({"path": b.p(p), "content": "x", "replace": true});
            assert!(b.call("write_file", w).is_err(), "{p}");
        }
        let w = |r: bool| {
            b.call(
                "write_file",
                json!({"path": b.p("work/loose"), "content": "x", "replace": r}),
            )
        };
        assert!(w(false).is_err() && w(true).is_err());
        assert!(!b.0.join("nowhere").exists());
        assert_eq!(fs::read_to_string(b.p("outside.txt")).unwrap(), "outside");
        let list = b.call("list_folder", json!({"path": b.p("work")})).unwrap();
        assert_eq!(list, "a.txt\nsub/");
        let found = b.call(
            "search",
            json!({"path": b.p("work"), "text": "outside", "in_files": true}),
        );
        assert_eq!(found.unwrap(), "(nothing found)");
        let made = std::process::Command::new("mkfifo")
            .arg(b.p("work/pipe"))
            .status();
        if made.is_ok_and(|s| s.success()) {
            assert!(b
                .call("read_file", json!({"path": b.p("work/pipe")}))
                .is_err());
        }
    }

    #[test]
    fn a_session_speaks_mcp_and_every_call_is_recorded_without_contents() {
        let b = Box_::new();
        b.rules(&[("work", ReadWrite)]);
        let msgs = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search",
                "arguments": {"path": b.p("work"), "text": "TWO", "in_files": true}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file",
                "arguments": {"path": b.p("outside.txt")}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read_file",
                "arguments": {"path": 7}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "resources/list"}),
        ];
        let mut text = msgs.map(|m| m.to_string()).join("\n");
        text += "\n{broken\n";
        let mut out = Vec::new();
        serve(
            &b.0.join("cfg").join(SETTINGS_FILE),
            text.as_bytes(),
            &mut out,
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        let a: Vec<Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(a.len(), 7, "the notification gets no answer");
        assert_eq!(a[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(a[1]["result"]["tools"].as_array().unwrap().len(), 9);
        assert!(a[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .ends_with("a.txt:2: Two"));
        assert_eq!(a[3]["result"]["isError"], true);
        assert_eq!(a[4]["error"]["code"], -32602);
        assert_eq!(a[5]["error"]["code"], -32601);
        assert_eq!(a[6]["error"]["code"], -32700);
        let log = calls(&b.0.join("cfg"), 10);
        assert_eq!(
            log.iter().map(|c| c.tool.as_str()).collect::<Vec<_>>(),
            ["read_file", "search"]
        );
        assert_eq!(log[1].result, "done");
        assert!(!fs::read_to_string(b.p("cfg/file-tool.log"))
            .unwrap()
            .contains("TWO"));
        assert_eq!(shown("\\\\?\\C:\\a"), "C:\\a");
        assert!(serve(Path::new("file-tool.json"), &b""[..], Vec::new()).is_err());
    }
}

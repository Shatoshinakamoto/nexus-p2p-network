//! lending -- the card "Limits for everything" on the desktop app's "Storage and sites" page: the one file that limits every
//! program on this computer that lends (docs/configuration/lend-limits.md; plan rows DSV-70 and DSV-72).
//!
//! Purpose: find, read and write `nexus-lend/limits.json`. The programs read it again within 2 seconds, so a saved change or
//! a pause holds without a restart.
//!
//! Inputs and trust boundaries: limits from the webview; the file, which the person may have edited by hand. The programs
//! enforce the limits; `p2phost limits --file=...` checks a new file with their own reader before it takes effect.
//!
//! Security controls:
//!   * Closed structs: an unknown name is refused, never dropped, so no limit is lost by saving (CWE-20, CWE-915).
//!   * The file is owner-only (CWE-732) and replaced in one step; the old limits stay until the new ones are accepted
//!     (CWE-636, CWE-367).
//!   * The webview never names the file (CWE-73). No secret is in it.
//!
//! Dependencies: serde, serde_json (already in the crate).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::builtin::write_private;

const FORMAT: &str = "nexus-lend-limits-v1";
/// The variable that names another file; the programs that this app starts inherit it.
const ENV: &str = "P2P_LEND_LIMITS";
/// Largest file the programs read.
const MAX_FILE: u64 = 64 << 10;
/// Largest number a webview can hold exactly (2^53 - 1).
const MAX_NUMBER: u64 = (1 << 53) - 1;

/// The whole file. 0 and an empty list mean: no limit there.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Lend {
    #[serde(default)]
    pub format: String,
    /// Lend nothing now.
    #[serde(default)]
    pub paused: bool,
    /// Kinds that stay off: storage, sites, compute, sandbox, web.
    #[serde(default)]
    pub off: Vec<String>,
    #[serde(default)]
    pub hours: Vec<String>,
    #[serde(default)]
    pub keep_free_bytes: u64,
    #[serde(default)]
    pub storage_max_bytes: u64,
    #[serde(default)]
    pub upload_per_day_bytes: u64,
    #[serde(default)]
    pub upload_bytes_per_second: u64,
    #[serde(default)]
    pub max_jobs: u32,
    #[serde(default)]
    pub max_cpu_percent: f64,
    #[serde(default)]
    pub max_ram_percent: f64,
    #[serde(default)]
    pub max_gpu_percent: f64,
    /// Gateways the person runs; their work is not lending.
    #[serde(default)]
    pub own_gateways: Vec<String>,
}

impl Default for Lend {
    fn default() -> Self {
        Lend {
            format: FORMAT.into(),
            paused: false,
            off: vec![],
            hours: vec![],
            keep_free_bytes: 0,
            storage_max_bytes: 0,
            upload_per_day_bytes: 0,
            upload_bytes_per_second: 0,
            max_jobs: 0,
            max_cpu_percent: 0.0,
            max_ram_percent: 0.0,
            max_gpu_percent: 0.0,
            own_gateways: vec![],
        }
    }
}

/// The file all lending programs of this person read, or None when the system names no settings folder.
pub fn file() -> Option<PathBuf> {
    match std::env::var_os(ENV) {
        Some(p) if !p.is_empty() => Some(PathBuf::from(p)).filter(|p| p.is_absolute()),
        _ => crate::hosting::settings_base().map(|b| b.join("nexus-lend").join("limits.json")),
    }
}

fn staged(file: &Path) -> PathBuf {
    file.with_extension("new.json")
}

/// The limits in `file`, or None when there is no file.
pub fn load(file: &Path) -> Result<Option<Lend>, String> {
    let bad = |_| {
        "the limits file is not valid, so this computer lends nothing; saving here replaces it"
            .to_string()
    };
    let m = match std::fs::metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|_| bad(()))?,
    };
    if !m.is_file() || m.len() > MAX_FILE {
        return Err(bad(()));
    }
    let raw = std::fs::read(file).map_err(|_| bad(()))?;
    serde_json::from_slice::<Lend>(&raw)
        .ok()
        .filter(|l| l.format == FORMAT)
        .map(Some)
        .ok_or_else(|| bad(()))
}

/// Writes `l` beside `file` and returns the new file's path, for the check by `p2phost`. [`commit`] puts it in use.
pub fn stage(file: &Path, l: &Lend) -> Result<PathBuf, String> {
    let numbers = [
        l.keep_free_bytes,
        l.storage_max_bytes,
        l.upload_per_day_bytes,
        l.upload_bytes_per_second,
    ];
    if l.format != FORMAT || numbers.iter().any(|n| *n > MAX_NUMBER) {
        return Err("a limit is beyond what this page can count".into());
    }
    let cannot = |_| "cannot write the limits file".to_string();
    let dir = file.parent().ok_or_else(|| cannot(()))?;
    if !dir.is_dir() {
        std::fs::create_dir_all(dir).map_err(|_| cannot(()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SECURITY: who can write here decides what this computer gives away (CWE-732).
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| cannot(()))?;
        }
    }
    let raw = serde_json::to_vec_pretty(l).map_err(|_| cannot(()))?;
    let p = staged(file);
    write_private(&p, &raw).map_err(|_| cannot(()))?;
    Ok(p)
}

/// Puts the staged limits in use.
pub fn commit(file: &Path) -> Result<(), String> {
    std::fs::rename(staged(file), file).map_err(|_| "cannot save the limits file".to_string())
}

/// Removes staged limits that were refused.
pub fn discard(file: &Path) {
    let _ = std::fs::remove_file(staged(file));
}

/// The arguments that check a limits file and show what it allows now.
pub fn check_args(file: &Path) -> Result<Vec<String>, String> {
    let f = file
        .to_str()
        .ok_or("the settings folder's name is not plain text")?;
    Ok(vec!["limits".into(), format!("--file={f}")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_staged_then_used_and_nothing_is_lost() {
        let d = std::env::temp_dir().join(format!("p2p-lending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let f = d.join("nexus-lend").join("limits.json");
        assert_eq!(load(&f).unwrap(), None);
        let l = Lend {
            paused: true,
            off: vec!["web".into()],
            max_gpu_percent: 50.0,
            own_gateways: vec!["gw-home".into()],
            ..Lend::default()
        };
        let new = stage(&f, &l).unwrap();
        assert!(new.is_file() && load(&f).unwrap().is_none());
        commit(&f).unwrap();
        assert_eq!(load(&f).unwrap(), Some(l.clone()));
        stage(&f, &Lend::default()).unwrap();
        discard(&f);
        assert!(!new.exists());
        assert_eq!(load(&f).unwrap(), Some(l.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&f), mode(f.parent().unwrap())), (0o600, 0o700));
        }
        // Hand-written: what is left out has no limit; an unknown name, another format and no JSON are errors.
        std::fs::write(&f, r#"{"format":"nexus-lend-limits-v1","max_jobs":2}"#).unwrap();
        assert_eq!(load(&f).unwrap().unwrap().max_jobs, 2);
        for t in [
            r#"{"format":"nexus-lend-limits-v1","max_job":2}"#,
            r#"{"format":"v2"}"#,
            r#"{"max_jobs":2}"#,
            r#"{"format":"nexus-lend-limits-v1","max_jobs":-1}"#,
            "[]",
            "{",
        ] {
            std::fs::write(&f, t).unwrap();
            assert!(load(&f).is_err(), "{t}");
        }
        for wrong in [
            Lend {
                format: "v2".into(),
                ..l.clone()
            },
            Lend {
                keep_free_bytes: u64::MAX,
                ..l
            },
        ] {
            assert!(stage(&f, &wrong).is_err());
        }
        assert_eq!(check_args(Path::new("/a b")).unwrap()[1], "--file=/a b");
        let _ = std::fs::remove_dir_all(&d);
    }
}

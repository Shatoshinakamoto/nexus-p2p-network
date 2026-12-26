//! bench_kit -- the "Benchmark provider" of the Network page: this computer scores public Hugging Face models for a
//! gateway (plan rows NBS-40 and NBS-42, docs/features/benchmark-desktop-kit.md).
//!
//! Purpose: an installer can carry a benchmark kit (scripts/bench_kit.py): the provider `p2pbench`, nexus-engine's
//! programs, their adapters and the signed test packs. This module finds the kit ([`find`]), checks it ([`check`]), keeps
//! the person's settings and key ([`save`], [`make_key`]), builds the one command line the kit is started with
//! ([`launch`]) and starts and stops it ([`Provider`]). Nothing runs before the person presses Start.
//!
//! Inputs and trust boundaries: the settings typed in the webview, and the kit folder, which comes with the installer or
//! was built by the person. The gateway and Hugging Face are p2pbench's boundary (docs/commands/p2pbench.md).
//!
//! Security controls:
//!   * Before each start every file of the kit is compared with the kit's SHA256SUMS; a missing, changed, extra or oddly
//!     named file and a link stop the start (NIST SI-7, CWE-494, CWE-59).
//!   * Programs run by absolute path from the kit; Python on Linux only from the system's own folders (CWE-426). The
//!     arguments are a fixed list without a shell (CWE-78, CWE-88), and the environment has only the names in
//!     [`KEEP_ENV`], so nothing else that the app was started with reaches the programs (CWE-526).
//!   * The API key is in an owner-only file and is given as a path; it is never returned, shown or logged (CWE-214,
//!     CWE-522, CWE-532). It goes to https addresses, or to this computer, only (CWE-319). A gateway's own CA is trusted
//!     for that gateway alone (CWE-295).
//!   * No option for a graphics card exists here, so the display is never at risk (owner rule 2026-12-01).
//!   * The provider stops when the app ends, however it ends (CWE-404).
//!
//! Dependencies: serde, serde_json and regex (already in the crate).

use crate::admin::Admin;
use crate::{agents, builtin, keys, network};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

/// The kit's folder in the installer's resources, and in the setup folder for a kit that the person built.
pub const KIT_DIR: &str = "bench-kit";
/// Folder of the setup with the settings, the key, the signing keys and the default work folder.
pub const DIR: &str = "bench";
/// Free space in GB that a job may never use up, and what a person can set.
pub const FLOOR_GB: std::ops::RangeInclusive<u32> = 5..=100_000;
const FLOOR_DEFAULT: u32 = 20;

const FORMAT: &str = "p2p-bench-kit-v1";
const KIT: &str = "KIT.json";
const SUMS: &str = "SHA256SUMS";
/// Every file name that a kit may have. scripts/bench_kit.py has the same rule, and its tests compare the two.
const NAME: &str = r"KIT\.json|bin/(p2pbench|nexus-runtime|nexus-bench)(\.exe)?|packs/[a-z0-9-]{1,64}/(pack\.json|items\.jsonl)|(adapters|licences|python)/[A-Za-z0-9_][A-Za-z0-9._-]{0,79}";
const RUNNER: &str = "adapters/p2pbench_nexus_hf_runner.py";
/// SECURITY: a kit has about 100 files; the caps bound reading a broken folder (CWE-400).
const MAX_FILES: usize = 2000;
const MAX_TEXT: u64 = 256 << 10;
/// What the programs get from the app's environment: Windows needs SystemRoot for its network and random numbers; the rest
/// is how this computer reaches the internet.
const KEEP_ENV: [&str; 10] = [
    "PATH",
    "SystemRoot",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// What the page shows of `KIT.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kit {
    format: String,
    os: String,
    arch: String,
    /// Number of questions of each benchmark.
    pub questions: BTreeMap<String, u32>,
    /// Built from changed files or from programs of an earlier build.
    pub test_build: bool,
}

/// The person's choices, in `<setup>/bench/settings.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `https://host[:port]`, or http on this computer.
    pub gateway_url: String,
    pub floor_gb: u32,
    /// Folder for the models while a job runs; empty = in the setup folder.
    pub work_dir: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            gateway_url: String::new(),
            floor_gb: FLOOR_DEFAULT,
            work_dir: String::new(),
        }
    }
}

/// Everything the page needs to know besides the running program.
#[derive(Debug, Serialize)]
pub struct Info {
    /// None when this app has no kit.
    pub kit: Option<Kit>,
    /// Why the kit cannot be used ("" when it can, or when there is none).
    pub kit_error: String,
    pub settings: Settings,
    /// A key is saved. Its value never leaves this module.
    pub key_saved: bool,
    /// This setup's own gateway ("" when it has none).
    pub local_gateway: String,
}

/// A finished command line for p2pbench.
#[derive(Debug)]
pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The whole environment of the program.
    pub env: Vec<(String, OsString)>,
    /// Public half of the key that signs this computer's results (64 hex digits).
    pub signer: String,
}

fn exe(program: &str) -> String {
    format!("bin/{program}{}", std::env::consts::EXE_SUFFIX)
}

fn dir(setup: &Path) -> PathBuf {
    setup.join(DIR)
}

fn key_file(setup: &Path) -> PathBuf {
    dir(setup).join("gateway.key")
}

/// The kit to use: the one in the setup folder, which only the person can have put there, before the installer's.
pub fn find(setup: &Path, resources: Option<&Path>) -> Option<PathBuf> {
    [Some(setup), resources]
        .into_iter()
        .flatten()
        .map(|d| d.join(KIT_DIR))
        .find(|d| d.join(SUMS).is_file())
}

/// Reads a small text file. SECURITY: size-capped (CWE-400).
fn read_text(path: &Path) -> Option<String> {
    let small = std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_TEXT);
    small.then(|| std::fs::read_to_string(path).ok()).flatten()
}

/// `KIT.json` of a kit for this computer.
fn read_kit(kit: &Path) -> Result<Kit, String> {
    let k: Kit = read_text(&kit.join(KIT))
        .and_then(|t| serde_json::from_str(&t).ok())
        .ok_or("the benchmark programs' description (KIT.json) cannot be read")?;
    if k.format != FORMAT || k.questions.is_empty() {
        return Err("these benchmark programs are for another version of the app".into());
    }
    if k.os != std::env::consts::OS || k.arch != std::env::consts::ARCH {
        return Err("these benchmark programs are for another kind of computer".into());
    }
    Ok(k)
}

/// Adds every file below `folder` to `out`, as a name with `/` and its path. A link or a device is an error (CWE-59).
fn walk(folder: &Path, below: &str, out: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    let broken = |_| "the benchmark programs' folder cannot be read".to_string();
    for entry in std::fs::read_dir(folder).map_err(broken)? {
        let entry = entry.map_err(broken)?;
        let name = format!("{below}{}", entry.file_name().to_string_lossy());
        let kind = entry.file_type().map_err(broken)?;
        // Four levels are more than a kit has: packs/<suite>/<file>.
        if kind.is_dir() && below.matches('/').count() < 4 {
            walk(&entry.path(), &format!("{name}/"), out)?;
        } else if !kind.is_file() || out.len() >= MAX_FILES {
            return Err(format!(
                "{name:?} does not belong to the benchmark programs"
            ));
        } else {
            out.insert(name, entry.path());
        }
    }
    Ok(())
}

/// Checks the whole kit like `bench_kit.py verify`: exactly the listed files, each unchanged, and none missing that is
/// needed. Reads about 150 MB, so it takes about a second.
pub fn check(kit: &Path) -> Result<Kit, String> {
    let info = read_kit(kit)?;
    let list =
        read_text(&kit.join(SUMS)).ok_or("the benchmark programs' SHA256SUMS cannot be read")?;
    let names = Regex::new(&format!("^(?:{NAME})$")).map_err(|_| "the name rule is broken")?;
    let mut want = BTreeMap::new();
    for line in list.lines() {
        let entry = line.split_once("  ").filter(|(hash, name)| {
            hash.len() == 64 && names.is_match(name) // the digest itself is compared below
        });
        let (hash, name) = entry.ok_or("the benchmark programs' SHA256SUMS is not valid")?;
        if want.insert(name.to_string(), hash).is_some() {
            return Err("the benchmark programs' SHA256SUMS names a file twice".into());
        }
    }
    let mut found = BTreeMap::new();
    walk(kit, "", &mut found)?;
    found.remove(SUMS);
    let programs = ["p2pbench", "nexus-runtime", "nexus-bench"].map(exe);
    let mut need: Vec<String> = programs.to_vec();
    need.extend(
        [
            KIT,
            RUNNER,
            "adapters/nbs_adapters.py",
            "adapters/ifeval_checks.py",
        ]
        .map(String::from),
    );
    if cfg!(windows) {
        need.push("python/python.exe".into());
    }
    for suite in info.questions.keys() {
        need.extend(["pack.json", "items.jsonl"].map(|f| format!("packs/{suite}/{f}")));
    }
    if let Some(name) = need
        .iter()
        .chain(want.keys())
        .find(|n| !found.contains_key(*n) || !want.contains_key(*n))
    {
        return Err(format!("{name} is missing from the benchmark programs"));
    }
    for (name, path) in &found {
        let same = want
            .get(name)
            .is_some_and(|hash| builtin::file_sha256(path).is_ok_and(|h| h == *hash));
        if !same {
            return Err(format!(
                "{name:?} is not the file that belongs to the benchmark programs"
            ));
        }
    }
    #[cfg(unix)]
    for name in &programs {
        use std::os::unix::fs::PermissionsExt;
        // An unpacked archive can lose this mark; starting the program would only say "permission denied".
        let mode = std::fs::metadata(&found[name]).map_or(0, |m| m.permissions().mode());
        if mode & 0o111 == 0 {
            return Err(format!("{name} is not marked as a program (chmod +x)"));
        }
    }
    Ok(info)
}

/// The saved settings; the defaults when there are none or they cannot be read. Start then refuses an empty address.
fn settings(setup: &Path) -> Settings {
    read_text(&dir(setup).join("settings.json"))
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// What the page shows. Starts nothing and checks no digests; [`launch`] does.
pub fn info(setup: &Path, resources: Option<&Path>) -> Info {
    let kit = find(setup, resources).map(|k| read_kit(&k));
    Info {
        kit_error: kit
            .as_ref()
            .and_then(|k| k.as_ref().err().cloned())
            .unwrap_or_default(),
        kit: kit.and_then(Result::ok),
        settings: settings(setup),
        key_saved: key_file(setup).is_file(),
        local_gateway: agents::local_gateway(setup)
            .map(|(url, _)| url)
            .unwrap_or_default(),
    }
}

/// Writes `text` owner-only, in place of an earlier file.
fn write(path: &Path, text: &str) -> Result<(), String> {
    agents::replace_file(path, text, 0o600).map_err(|_| {
        "the benchmark provider's settings cannot be written into the setup folder".into()
    })
}

fn check_settings(s: &Settings) -> Result<(), String> {
    if !agents::url_ok(&s.gateway_url) {
        return Err("the gateway's address must look like https://gateway.example:8443".into());
    }
    if s.gateway_url
        .to_ascii_lowercase()
        .contains(".reach.p2p-ai.invalid")
    {
        return Err("this gateway can only be reached through relays, and the benchmark provider can't use them yet".into());
    }
    if !FLOOR_GB.contains(&s.floor_gb) {
        return Err(format!(
            "the free space to keep must be {} to {} GB",
            FLOOR_GB.start(),
            FLOOR_GB.end()
        ));
    }
    if !s.work_dir.is_empty()
        && !(Path::new(&s.work_dir).is_absolute() && Path::new(&s.work_dir).is_dir())
    {
        return Err("the folder for models must be an existing folder with its full path".into());
    }
    Ok(())
}

/// Saves the settings, and the key when one is given. They count from the next start. Another gateway needs its own key.
pub fn save(setup: &Path, mut s: Settings, key: Option<&str>) -> Result<(), String> {
    s.gateway_url = s.gateway_url.trim().trim_end_matches('/').to_string();
    s.work_dir = s.work_dir.trim().to_string();
    check_settings(&s)?;
    let key = key.map(str::trim);
    // SECURITY: the same shape check as for the coding agents; the message never repeats the text (CWE-532).
    if key.is_some_and(|k| !keys::secret_ok(k)) {
        return Err("that is not a P2P-AI API key (they start with p2p-)".into());
    }
    if key_file(setup).is_file() && settings(setup).gateway_url != s.gateway_url {
        // SECURITY: a saved key goes only to the gateway that it was saved for. Without this, a mistyped address, or a
        // page that was taken over, would send it to somebody else's server (CWE-522).
        if key.is_none() {
            return Err("the saved key belongs to another gateway; enter a key of this one".into());
        }
        // Deleted first, so that the old key is never beside the new address, also when a write below fails.
        forget_key(setup)?;
    }
    let text = serde_json::to_string_pretty(&s).map_err(|_| "the settings cannot be written")?;
    write(&dir(setup).join("settings.json"), &text)?;
    key.map_or(Ok(()), |k| write(&key_file(setup), k))
}

/// Deletes the saved key. A running provider goes on with it until it is stopped.
pub fn forget_key(setup: &Path) -> Result<(), String> {
    match std::fs::remove_file(key_file(setup)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err("the key file cannot be deleted".into())
        }
        _ => Ok(()),
    }
}

/// Makes a key on this setup's own gateway and saves it with that gateway's address. The key never reaches the webview.
pub fn make_key(a: &Admin, setup: &Path) -> Result<(), String> {
    let (url, _) = agents::local_gateway(setup).ok_or("this setup has no gateway of its own")?;
    let body = keys::create_body("benchmark provider", None, None).map_err(|e| e.to_string())?;
    let (id, secret, _) = keys::create_secret(a, body).map_err(|e| e.to_string())?;
    let s = Settings {
        gateway_url: url,
        ..settings(setup)
    };
    save(setup, s, Some(&secret)).inspect_err(|_| {
        // SECURITY: no key may stay valid that nobody has.
        let _ = keys::delete(a, &id);
    })
}

/// The CA file to trust for `url`, when this setup knows that gateway and it has a CA of its own: this setup's gateway, or
/// the one that its node has joined. A gateway serves its API and its nodes with one certificate, so the host decides.
fn own_ca(setup: &Path, url: &str) -> Option<PathBuf> {
    if let Some((own, ca)) = agents::local_gateway(setup) {
        if own == url {
            return Some(ca);
        }
    }
    let host =
        |u: &str| network::address(u).and_then(|a| a.rsplit_once(':').map(|(h, _)| h.to_string()));
    let mine = host(url)?;
    // The gateway of the node in a container, and that of the built-in node.
    let env = crate::admin::read_env(setup).unwrap_or_default();
    let mut known = vec![(
        network::link_from_env(&env).address,
        setup.join("gateway").join("ca.pem"),
    )];
    let node: Option<Value> = read_text(&builtin::dir(setup).join("node.json"))
        .and_then(|t| serde_json::from_str(&t).ok());
    if let Some(n) = node {
        if let (Some(u), Some(ca)) = (n["gateway_url"].as_str(), n["tls"]["ca_file"].as_str()) {
            known.push((u.to_string(), ca.into()));
        }
    }
    let ours = |(u, ca): &(String, PathBuf)| {
        host(u).as_ref() == Some(&mine) && ca.is_absolute() && ca.is_file()
    };
    known.into_iter().find(ours).map(|(_, ca)| ca)
}

/// `program` without a window on Windows, after the computer's other programs, and with `env` as its whole environment.
fn command(program: &Path, env: &[(String, OsString)]) -> Command {
    let mut c = Command::new(program);
    c.env_clear().envs(env.iter().map(|(k, v)| (k, v)));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000 | 0x0000_4000); // CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS
    }
    c
}

/// Python for the runner and the adapters: the kit's own on Windows, on other systems the system's.
/// SECURITY: fixed folders that only an administrator can write, never a search through PATH (CWE-426).
fn python(kit: &Path, env: &[(String, OsString)]) -> Result<PathBuf, String> {
    if cfg!(windows) {
        return Ok(kit.join("python").join("python.exe"));
    }
    let test = "import sys; sys.exit(sys.version_info < (3, 11))";
    for folder in ["/usr/bin", "/usr/local/bin"] {
        for name in [
            "python3",
            "python3.15",
            "python3.14",
            "python3.13",
            "python3.12",
            "python3.11",
        ] {
            let p = Path::new(folder).join(name);
            let mut c = command(&p, env);
            c.args(["-I", "-c", test])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if p.is_file() && c.status().is_ok_and(|s| s.success()) {
                return Ok(p);
            }
        }
    }
    Err("the benchmark programs need Python 3.11 or newer in /usr/bin or /usr/local/bin".into())
}

/// Checks the kit, makes this computer's signing keys at the first start, and returns the command line for p2pbench.
pub fn launch(setup: &Path, kit: &Path) -> Result<Launch, String> {
    let s = settings(setup);
    check_settings(&s)?;
    if !key_file(setup).is_file() {
        return Err("save an API key of the gateway first".into());
    }
    check(kit)?;
    let keys = dir(setup).join("keys");
    // SECURITY: nothing of p2pbench lies directly in a folder that the person uses for other things.
    let work = if s.work_dir.is_empty() {
        dir(setup).join("work")
    } else {
        Path::new(&s.work_dir).join("p2p-bench")
    };
    for folder in [&keys, &work] {
        agents::ensure_dir(folder)
            .map_err(|_| "the benchmark provider's folders cannot be made")?;
    }
    let mut env: Vec<(String, OsString)> = KEEP_ENV
        .iter()
        .filter_map(|k| Some((k.to_string(), std::env::var_os(k)?)))
        .collect();
    let runner = python(kit, &env)?;

    let answer = command(&kit.join(exe("nexus-bench")), &env)
        .args(["key", "--pq", "--key-dir"])
        .arg(&keys)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "nexus-bench does not start on this computer")?;
    let signer = serde_json::from_slice::<Value>(&answer.stdout)
        .ok()
        .and_then(|v| Some(v["key"].as_str()?.to_string()));
    let signer = signer
        .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            // The usual cause on Linux is a kit from a newer system: "version `GLIBC_2.39' not found".
            let why: String = String::from_utf8_lossy(&answer.stderr)
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            format!("nexus-bench could not make the signing keys: {why}")
        })?;

    let mut args: Vec<OsString> = Vec::new();
    let mut add = |flag: &str, value: OsString| args.extend([flag.into(), value]);
    add("--gateway", s.gateway_url.clone().into());
    add("--key-file", key_file(setup).into());
    add("--scratch", work.into());
    add(
        "--floor-mb",
        (u64::from(s.floor_gb) * 1024).to_string().into(),
    );
    add("--advert-key", keys.join("bench-ed25519.pk8").into());
    if let Some(ca) = own_ca(setup, &s.gateway_url) {
        add("--ca-file", ca.into());
    }
    add("--runner", runner.into());
    add("--runner-arg", "-I".into());
    add("--runner-arg", kit.join(RUNNER).into());
    add("--pass-env", "NBS_KIT".into());
    add("--pass-env", "NBS_KEY_DIR".into());
    args.insert(0, "run".into());
    args.extend(["--stop-with-stdin".into(), "--low-priority".into()]);
    env.push(("NBS_KIT".into(), kit.into()));
    env.push(("NBS_KEY_DIR".into(), keys.into()));
    Ok(Launch {
        program: kit.join(exe("p2pbench")),
        args,
        env,
        signer,
    })
}

/// The running p2pbench. It stops by itself when this is dropped or the app ends in any way: both close its standard input.
pub struct Provider {
    child: Child,
    stdin: Option<ChildStdin>,
}

impl Provider {
    /// Starts it. What it has to say comes from the returned pipe, line by line; the caller must keep reading it.
    pub fn start(l: &Launch) -> Result<(Provider, ChildStderr), String> {
        let mut child = command(&l.program, &l.env)
            .args(&l.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "p2pbench does not start on this computer")?;
        let stdin = child.stdin.take();
        let log = child.stderr.take().ok_or("p2pbench has no output")?;
        Ok((Provider { child, stdin }, log))
    }

    /// True until the program has ended.
    pub fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Asks it to stop and waits. It ends the job, deletes the model and gives the job back to the gateway, which takes
    /// some seconds. After `limit` it is ended by force; what is left in the work folder is deleted at the next start.
    pub fn stop(mut self, limit: Duration) {
        drop(self.stdin.take());
        let begin = Instant::now();
        while self.running() {
            if begin.elapsed() > limit {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new folder in the system's temporary folder.
    fn tmp() -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!("p2p-bench-{:016x}", u64::from_ne_bytes(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(root: &Path, name: &str, text: &str) {
        let p = root.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if name.starts_with("bin/") {
                0o755
            } else {
                0o644
            };
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    /// Writes the SHA256SUMS that belongs to the files that are there.
    fn seal(kit: &Path) {
        let mut files = BTreeMap::new();
        walk(kit, "", &mut files).unwrap();
        files.remove(SUMS);
        let line =
            |(n, p): (String, PathBuf)| format!("{}  {n}\n", builtin::file_sha256(&p).unwrap());
        put(kit, SUMS, &files.into_iter().map(line).collect::<String>());
    }

    /// A kit of stand-ins in `dir`: `nexus-bench` prints a key, `p2pbench` tells what it was given and then waits for
    /// the end of its standard input.
    fn kit(dir: &Path) -> PathBuf {
        let k = dir.join(KIT_DIR);
        let about = serde_json::json!({
            "format": FORMAT, "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "questions": {"gsm8k": 2}, "test_build": true, "a_later_field": 1,
        });
        put(&k, KIT, &about.to_string());
        put(&k, &exe("nexus-runtime"), "x");
        put(
            &k,
            &exe("nexus-bench"),
            &format!("#!/bin/sh\necho '{{\"key\":\"{}\"}}'\n", "a1".repeat(32)),
        );
        let provider = "#!/bin/sh\nfor a; do echo \"arg $a\"; done >&2\nenv >&2\ncat >/dev/null\necho stopped >&2\n";
        put(&k, &exe("p2pbench"), provider);
        for name in [
            RUNNER,
            "adapters/nbs_adapters.py",
            "adapters/ifeval_checks.py",
            "python/python.exe",
        ] {
            put(&k, name, "x");
        }
        put(&k, "packs/gsm8k/pack.json", "{}");
        put(&k, "packs/gsm8k/items.jsonl", "{}\n{}\n");
        seal(&k);
        k
    }

    #[test]
    fn a_kit_is_used_only_when_every_file_is_right() {
        let d = tmp();
        assert_eq!(find(&d, Some(&d)), None);
        let k = kit(&d);
        assert_eq!(find(&d, None), Some(k.clone()));
        assert_eq!(find(&d.join("other"), Some(&d)), Some(k.clone()));
        assert_eq!(check(&k).unwrap().questions["gsm8k"], 2);

        // Each change alone, and whether SHA256SUMS is written again after it.
        type Change = fn(&Path);
        let changes: [(&str, bool, Change); 11] = [
            ("not the file that belongs", false, |k| {
                put(k, "packs/gsm8k/items.jsonl", "{}\n{ }\n")
            }),
            ("not the file that belongs", false, |k| {
                put(k, "adapters/json.py", "x")
            }),
            ("is missing", false, |k| {
                std::fs::remove_file(k.join("adapters/ifeval_checks.py")).unwrap()
            }),
            ("is missing", true, |k| {
                std::fs::remove_file(k.join("packs/gsm8k/pack.json")).unwrap()
            }),
            ("is missing", true, |k| {
                std::fs::remove_file(k.join(exe("nexus-runtime"))).unwrap()
            }),
            ("SHA256SUMS is not valid", true, |k| {
                put(k, "bin/other", "x")
            }),
            ("SHA256SUMS is not valid", false, |k| {
                put(k, SUMS, "00  KIT.json\n")
            }),
            ("names a file twice", false, |k| {
                let once = std::fs::read_to_string(k.join(SUMS)).unwrap();
                put(k, SUMS, &once.repeat(2));
            }),
            ("another version", true, |k| {
                let about = std::fs::read_to_string(k.join(KIT)).unwrap();
                put(k, KIT, &about.replace(FORMAT, "p2p-bench-kit-v2"));
            }),
            ("another kind of computer", true, |k| {
                let about = std::fs::read_to_string(k.join(KIT)).unwrap();
                put(k, KIT, &about.replace(std::env::consts::ARCH, "z80"));
            }),
            ("cannot be read", true, |k| {
                put(k, KIT, &" ".repeat(300 << 10))
            }),
        ];
        for (want, sealed, change) in changes {
            std::fs::remove_dir_all(&k).unwrap();
            kit(&d);
            change(&k);
            if sealed {
                seal(&k);
            }
            let e = check(&k).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_and_programs_that_cannot_start_are_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = tmp();
        let k = kit(&d);
        let items = k.join("packs/gsm8k/items.jsonl");
        std::fs::rename(&items, d.join("items")).unwrap();
        symlink(d.join("items"), &items).unwrap();
        assert!(
            check(&k).unwrap_err().contains("does not belong"),
            "a link to the right file"
        );
        std::fs::remove_dir_all(&k).unwrap();
        kit(&d);
        let mode = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(k.join("bin/p2pbench"), mode).unwrap();
        assert!(check(&k).unwrap_err().contains("chmod +x"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn settings_are_checked_and_the_key_stays_here() {
        let d = tmp();
        let models = d.join("models");
        std::fs::create_dir(&models).unwrap();
        let good = Settings {
            gateway_url: " https://gw.example:8443/ ".into(),
            floor_gb: 30,
            work_dir: models.to_str().unwrap().into(),
        };
        assert_eq!(info(&d, None).settings, Settings::default());
        save(&d, good.clone(), Some(" p2p-abc_123 \n")).unwrap();
        let shown = info(&d, None);
        assert_eq!(shown.settings.gateway_url, "https://gw.example:8443");
        assert_eq!((shown.settings.floor_gb, shown.key_saved), (30, true));
        assert!(
            !serde_json::to_string(&shown).unwrap().contains("abc_123"),
            "the page never gets the key"
        );
        assert_eq!(
            std::fs::read_to_string(key_file(&d)).unwrap(),
            "p2p-abc_123"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [key_file(&d), dir(&d).join("settings.json"), dir(&d)] {
                assert_eq!(
                    std::fs::metadata(p).unwrap().permissions().mode() & 0o077,
                    0
                );
            }
        }

        let bad = |change: fn(&mut Settings), want: &str| {
            let mut s = good.clone();
            change(&mut s);
            let e = save(&d, s, Some("p2p-other")).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        };
        bad(
            |s| s.gateway_url = "http://gw.example:8080".into(),
            "address",
        );
        bad(
            |s| s.gateway_url = "https://user@gw.example".into(),
            "address",
        );
        bad(
            |s| s.gateway_url = "https://abc.reach.P2P-ai.invalid".into(),
            "relays",
        );
        bad(|s| s.floor_gb = 4, "5 to 100000 GB");
        bad(|s| s.work_dir = "models".into(), "full path");
        bad(|s| s.work_dir.push_str("-gone"), "existing folder");
        let e = save(&d, good.clone(), Some("hunter2")).unwrap_err();
        assert!(e.contains("p2p-") && !e.contains("hunter2"), "{e}");
        assert_eq!(
            std::fs::read_to_string(key_file(&d)).unwrap(),
            "p2p-abc_123",
            "nothing was changed"
        );

        // The key goes to the gateway that it was saved for, and to no other.
        let mut other = good.clone();
        other.gateway_url = "https://other.example:8443".into();
        let e = save(&d, other.clone(), None).unwrap_err();
        assert!(e.contains("another gateway"), "{e}");
        assert_eq!(settings(&d).gateway_url, "https://gw.example:8443");
        save(&d, other, Some("p2p-other")).unwrap();
        assert_eq!(std::fs::read_to_string(key_file(&d)).unwrap(), "p2p-other");
        save(&d, good.clone(), Some("p2p-abc_123")).unwrap();

        save(&d, good, None).unwrap();
        assert!(info(&d, None).key_saved);
        forget_key(&d).unwrap();
        forget_key(&d).unwrap();
        assert!(!info(&d, None).key_saved);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_gateways_own_ca_is_trusted_for_that_gateway_only() {
        let d = tmp();
        assert_eq!(own_ca(&d, "https://gw.example:8443"), None);
        let node = serde_json::json!({"gateway_url": "https://gw.example:8090", "tls": {"ca_file": d.join("node.pem")}});
        put(&d, "builtin/node.json", &node.to_string());
        assert_eq!(
            own_ca(&d, "https://gw.example:8443"),
            None,
            "the file is not there"
        );
        put(&d, "node.pem", "x");
        assert_eq!(
            own_ca(&d, "https://gw.example:8443"),
            Some(d.join("node.pem"))
        );
        assert_eq!(own_ca(&d, "https://other.example:8443"), None);

        put(
            &d,
            ".env",
            "GATEWAY_API_PORT=8443\nP2P_GATEWAY_NODE_URL=https://other.example:8090\n",
        );
        assert_eq!(own_ca(&d, "https://other.example:8443"), None);
        put(&d, "gateway/ca.pem", "x");
        assert_eq!(
            own_ca(&d, "https://other.example:8443"),
            Some(d.join("gateway").join("ca.pem"))
        );
        put(&d, "tls/ca/ca.pem", "x");
        put(&d, "secrets/admin_key", "x");
        assert_eq!(
            own_ca(&d, "https://127.0.0.1:8443"),
            Some(d.join("tls").join("ca").join("ca.pem"))
        );
        assert_eq!(own_ca(&d, "https://127.0.0.1:9443"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The command line and the environment of the real program, taken from a stand-in that prints both.
    #[cfg(target_os = "linux")]
    #[test]
    fn it_starts_with_only_what_it_needs_and_stops_when_its_input_closes() {
        use std::io::Read;
        let d = tmp();
        let k = kit(&d);
        assert!(launch(&d, &k).unwrap_err().contains("address"));
        let s = Settings {
            gateway_url: "https://gw.example".into(),
            ..Settings::default()
        };
        save(&d, s.clone(), None).unwrap();
        assert!(launch(&d, &k).unwrap_err().contains("API key"));
        save(&d, s, Some("p2p-abc_123")).unwrap();
        let l = match launch(&d, &k) {
            Ok(l) => l,
            Err(e) => return assert!(e.contains("need Python 3.11"), "{e}"), // nothing more to test on this computer
        };
        assert_eq!(l.signer, "a1".repeat(32));

        let (mut p, mut log) = Provider::start(&l).unwrap();
        assert!(p.running());
        let begin = Instant::now();
        p.stop(Duration::from_secs(20));
        assert!(
            begin.elapsed() < Duration::from_secs(10),
            "it was ended by force"
        );
        let mut said = String::new();
        log.read_to_string(&mut said).unwrap();
        let args: Vec<&str> = said
            .lines()
            .filter_map(|l| l.strip_prefix("arg "))
            .collect();
        let bench = dir(&d);
        let path = |p: PathBuf| p.to_str().unwrap().to_string();
        let runner = args.iter().position(|a| *a == "--runner").unwrap();
        assert!(args[runner + 1].starts_with("/usr/"));
        assert_eq!(
            [&args[..runner], &args[runner + 2..]].concat(),
            [
                "run",
                "--gateway",
                "https://gw.example",
                "--key-file",
                &path(bench.join("gateway.key")),
                "--scratch",
                &path(bench.join("work")),
                "--floor-mb",
                "20480",
                "--advert-key",
                &path(bench.join("keys").join("bench-ed25519.pk8")),
                "--runner-arg",
                "-I",
                "--runner-arg",
                &path(k.join(RUNNER)),
                "--pass-env",
                "NBS_KIT",
                "--pass-env",
                "NBS_KEY_DIR",
                "--stop-with-stdin",
                "--low-priority",
            ]
        );
        assert!(
            !said.contains("p2p-abc_123"),
            "the key is not in the arguments or the environment"
        );
        // The shell itself adds these three.
        let shell = ["PWD", "SHLVL", "_"];
        for name in said.lines().filter_map(|l| Some(l.split_once('=')?.0)) {
            let ours = KEEP_ENV.contains(&name)
                || ["NBS_KIT", "NBS_KEY_DIR"].contains(&name)
                || shell.contains(&name);
            assert!(ours, "{name} was passed on");
        }
        assert!(said.ends_with("stopped\n"));

        // A program that ignores the end of its input is ended after the limit.
        let deaf = Launch {
            program: "/bin/sleep".into(),
            args: vec!["60".into()],
            ..l
        };
        let (p, mut log) = Provider::start(&deaf).unwrap();
        p.stop(Duration::from_millis(200));
        assert_eq!(log.read_to_string(&mut said).unwrap(), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }
}

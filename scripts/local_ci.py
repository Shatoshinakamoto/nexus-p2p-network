#!/usr/bin/env python3
"""local_ci.py: run the project's checks on a machine we own and post the results to GitHub PRs.

Purpose
    GitHub Actions cannot start jobs on this account (billing lock: "recent account payments have
    failed or your spending limit needs to be increased"), so no pull request in P2P-AI, TandemForge
    or P2P-AI-IDE gets automatic checks. This script replaces them without Actions: on each pass it
    lists the open pull requests and the main branch of every configured repository, checks out each
    new commit in a local worktree, runs the configured checks, and posts one GitHub commit status per
    check (context "local-ci/<check>") plus a summary status ("local-ci"). Commit statuses are part of
    the REST API, not of Actions, so they need no Actions minutes and show on the PR like CI checks.

      once          one pass over every repository (meant for Windows Task Scheduler every N minutes)
      check-config  validate the configuration and show which checks would run on this machine
      status        print the last results this machine recorded
      print-task    print the schtasks command that would schedule `once` (prints only, installs nothing)

    Docs: docs/commands/local-ci.md (every option), docs/configuration/local-ci.md (every key),
    docs/features/local-ci.md (design and threat model).

How it works
    <workdir>/mirrors/<owner>__<repo>.git   bare mirror, fetched with `git fetch` (refs/pull/N/head, main)
    <workdir>/wt/<owner>__<repo>/           one reusable worktree per repository, reset and cleaned per commit
    <workdir>/cache/<owner>__<repo>/        cargo target dir and Python venvs kept between commits (speed)
    <workdir>/runs/<UTC>_<repo>_<sha12>/    one log file per check (local only, never uploaded)
    <workdir>/state.json                    which commit/check results were already posted
    <workdir>/lock                          stops two passes running at once

Inputs and trust boundaries
    * The configuration file (TRUSTED: read from the runner's own checkout, never from the commit
      under test, so a pull request cannot change which commands run or which repositories are
      touched). Every name, path and command is validated with allow-lists (CWE-20).
    * GitHub API answers via the `gh` CLI (semi-trusted): SHAs, PR numbers and logins are checked with
      strict patterns before use (CWE-20, CWE-88). Pull requests from forks and from authors outside
      `allowed_authors` are ignored, so only code the owner's own sessions pushed is ever executed
      (deny by default, NIST AC-3).
    * The code under test (UNTRUSTED for the runner's purposes): it runs as the current non-admin
      user, with CREATE_NO_WINDOW and below-normal priority on Windows, a hard timeout that kills the
      whole process tree (CWE-400), and a scrubbed environment built from an allow-list, so GH_TOKEN,
      GITHUB_TOKEN and other secrets in the runner's environment never reach it (CWE-214, CWE-526).

Outputs
    Commit statuses carry only the check name, the step number, the exit code and the duration,
    never command output, so log text (which may contain paths or secrets printed by a test) is not
    published (CWE-532, CWE-200). Full logs stay in <workdir>/runs on this machine.

Security controls (references)
    * No shell: every command is an argv list run with shell=False (CWE-78).
    * Paths: worktree-relative paths are resolved and must stay inside the worktree (CWE-22).
    * Single-instance lock with stale-lock recovery (CWE-362, CWE-667).
    * Fail closed: a check that cannot start, times out or crashes is posted as "error", never "success".
    * Least privilege (NIST AC-6): no admin rights, no service account, no stored password.
    * Audit (NIST AU-2/AU-3): every pass appends UTC-timestamped lines to <workdir>/local-ci.log.

Dependencies
    Python 3.10+ standard library only (no supply-chain surface). External tools: git, gh (already
    signed in by the owner), and whatever toolchains the configured checks call (cargo, npm, go, ...).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# --------------------------------------------------------------------------------------------------
# Allow-list patterns (SECURITY: CWE-20 input validation at every trust boundary)
# --------------------------------------------------------------------------------------------------
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CHECK_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,200}$")
ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$")
OS_NAMES = {"windows", "linux", "darwin"}
STATUS_STATES = {"pending", "success", "failure", "error"}

# SECURITY: only these variables are copied from the runner's environment into the child processes.
# Anything else (GH_TOKEN, GITHUB_TOKEN, cloud keys, ...) is dropped (CWE-214, CWE-526).
ENV_ALLOW = {
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
    "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
    "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "LANG", "LC_ALL", "LC_CTYPE", "USER",
    "USERNAME", "LOGNAME", "SHELL", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "GOPATH", "GOROOT",
    "GOCACHE", "GOMODCACHE", "GOTOOLCHAIN", "GOPROXY", "NVM_HOME", "NVM_SYMLINK", "PYTHONUTF8",
    "SSL_CERT_FILE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    # Trust-store and proxy settings (file paths and URLs, not secrets): without them npm, pip and
    # cargo cannot reach their registries behind a TLS-inspecting proxy, and would hang or fail.
    "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT", "PIP_CONFIG_FILE",
    "PIP_INDEX_URL", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_CAFILE", "NPM_CONFIG_HTTPS_PROXY", "NPM_CONFIG_PROXY",
    "NPM_CONFIG_NOPROXY", "CARGO_HTTP_CAINFO", "GIT_SSL_CAINFO",
}
# SECURITY: names a check's own "env" block may never set, so config cannot hand a token to tests.
ENV_DENY_PATTERNS = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)", re.I)

IS_WINDOWS = os.name == "nt"
# Windows process flags: no console window (keeps the owner's desktops clean) and below-normal priority
# so a running check does not take CPU from a game or other foreground work.
CREATE_NO_WINDOW = 0x08000000
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
CREATE_NEW_PROCESS_GROUP = 0x00000200


class ConfigError(ValueError):
    """Raised when the configuration fails validation. The message names the key, never a secret."""


def utc_now() -> str:
    """Return the current UTC time as an ISO 8601 string with a trailing Z (audit timestamps, NIST AU-8)."""
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def current_os() -> str:
    """Return "windows", "linux" or "darwin" for the machine this pass runs on."""
    if IS_WINDOWS:
        return "windows"
    return "darwin" if sys.platform == "darwin" else "linux"


def safe_log_text(value: Any, limit: int = 300) -> str:
    """Make a value safe for one audit log line.

    Security: replaces CR, LF and other control characters so a branch name or API message cannot
    forge extra log lines (log injection, CWE-117), and caps the length.
    """
    text = str(value)
    text = re.sub(r"[\x00-\x1f\x7f]", "?", text)
    return text[:limit]


# --------------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------------
@dataclass
class Step:
    """One step of a check: run an argv, or create a placeholder file, or create/refresh a venv."""

    kind: str                      # "run" | "ensure_file" | "venv"
    argv: list[str] = field(default_factory=list)
    cwd: str = "."                 # relative to the check's cwd
    path: str = ""                 # ensure_file: relative path
    content: str = ""              # ensure_file: text written when the file is missing
    requirements: list[str] = field(default_factory=list)  # venv: requirement files (worktree-relative)
    packages: list[str] = field(default_factory=list)      # venv: extra pinned packages
    editable: list[str] = field(default_factory=list)      # venv: projects installed with -e
    if_tool: str = ""              # skip this step (not fail) when this tool is not on PATH
    if_file: str = ""              # skip this step (not fail) when this worktree file is missing (older branches)

    def describe(self) -> str:
        """Return a short, output-free description used in statuses and logs."""
        if self.kind == "run":
            return " ".join(self.argv[:3])[:60]
        if self.kind == "venv":
            return "python venv"
        return f"ensure {self.path}"[:60]


@dataclass
class Check:
    """A named group of steps posted as one commit status, local-ci/<name>."""

    name: str
    steps: list[Step]
    cwd: str = "."
    timeout_min: int = 30
    os: list[str] = field(default_factory=lambda: sorted(OS_NAMES))
    env: dict[str, str] = field(default_factory=dict)
    venv_on_path: bool = False     # put the check's venv first on PATH, so plain `python` is the venv
    shared_cargo_target: bool = False  # CARGO_TARGET_DIR in workdir/cache (faster; breaks scripts that look in ./target)


@dataclass
class Repo:
    """One repository to watch and the checks that run on its commits."""

    full_name: str
    main_branch: str
    checks: list[Check]
    watch_main: bool = True
    watch_prs: bool = True

    @property
    def key(self) -> str:
        """Filesystem-safe name for this repository's folders."""
        return self.full_name.replace("/", "__")


@dataclass
class Config:
    """The whole validated configuration file."""

    workdir: Path
    repos: list[Repo]
    allowed_authors: set[str]
    include_drafts: bool = True
    max_commits_per_pass: int = 4
    keep_runs: int = 60
    stale_lock_hours: float = 6.0
    git_url_template: str = "https://github.com/{repo}.git"
    use_gh_credentials: bool = True
    post_statuses: bool = True
    source_text: str = ""          # the text this configuration was read from; only compared, see config_notice()


def _require(obj: dict, key: str, typ: type | tuple, where: str) -> Any:
    """Return obj[key] when it exists and has the expected type, else raise ConfigError."""
    if key not in obj:
        raise ConfigError(f"{where}: missing key '{key}'")
    value = obj[key]
    if not isinstance(value, typ) or (typ is int and isinstance(value, bool)):
        raise ConfigError(f"{where}: key '{key}' has the wrong type")
    return value


def _rel_path(value: Any, where: str) -> str:
    """Validate a worktree-relative path: no absolute paths, drive letters or '..' parts (CWE-22)."""
    if not isinstance(value, str) or not value or len(value) > 200:
        raise ConfigError(f"{where}: path must be a non-empty string up to 200 characters")
    norm = value.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or any(p == ".." for p in norm.split("/")):
        raise ConfigError(f"{where}: path must stay inside the worktree")
    if re.search(r"[\x00-\x1f]", norm):
        raise ConfigError(f"{where}: path has control characters")
    return norm


def _argv(value: Any, where: str) -> list[str]:
    """Validate an argv list: 1-64 non-empty strings without NUL or newlines (CWE-78, CWE-88)."""
    if not isinstance(value, list) or not 1 <= len(value) <= 64:
        raise ConfigError(f"{where}: run must be a list of 1 to 64 strings")
    out = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 400 or re.search(r"[\x00\r\n]", item):
            raise ConfigError(f"{where}: every argv item must be a single-line string up to 400 characters")
        out.append(item)
    if not TOOL_RE.match(out[0]) and out[0] not in ("{python}", "{venv_python}"):
        # SECURITY: the program must be a bare tool name resolved on PATH or a placeholder, so config
        # cannot point at a file inside the untrusted worktree as the executable.
        raise ConfigError(f"{where}: the program must be a tool name such as 'cargo' or '{{python}}'")
    return out


def _parse_step(raw: Any, where: str) -> Step:
    """Turn one raw step object into a validated Step."""
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: step must be an object")
    allowed = {"run", "cwd", "ensure_file", "content", "venv", "requirements", "packages", "editable", "if_tool", "if_file"}
    unknown = set(raw) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    if_tool = raw.get("if_tool", "")
    if if_tool and (not isinstance(if_tool, str) or not TOOL_RE.match(if_tool)):
        raise ConfigError(f"{where}: if_tool must be a tool name")
    if_file = _rel_path(raw["if_file"], where) if "if_file" in raw else ""
    cwd = _rel_path(raw.get("cwd", "."), where) if "cwd" in raw else "."
    kinds = [k for k in ("run", "ensure_file", "venv") if k in raw]
    if len(kinds) != 1:
        raise ConfigError(f"{where}: a step needs exactly one of run, ensure_file, venv")
    if kinds[0] == "run":
        return Step("run", argv=_argv(raw["run"], where), cwd=cwd, if_tool=if_tool, if_file=if_file)
    if kinds[0] == "ensure_file":
        content = raw.get("content", "")
        if not isinstance(content, str) or len(content) > 4096:
            raise ConfigError(f"{where}: content must be a string up to 4096 characters")
        return Step("ensure_file", path=_rel_path(raw["ensure_file"], where), content=content, if_tool=if_tool, if_file=if_file)
    if raw["venv"] is not True:
        raise ConfigError(f"{where}: venv must be true")
    reqs = [_rel_path(r, where) for r in raw.get("requirements", [])]
    edit = [_rel_path(r, where) for r in raw.get("editable", [])]
    pkgs = raw.get("packages", [])
    if not isinstance(pkgs, list) or any(
        not isinstance(p, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*(\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.+!-]+$", p)
        for p in pkgs
    ):
        # SECURITY: extra packages must be pinned exactly (name==version), CLAUDE.md section 2.
        raise ConfigError(f"{where}: packages must be exact pins like pytest==8.4.2")
    return Step("venv", requirements=reqs, packages=list(pkgs), editable=edit, cwd=cwd, if_tool=if_tool, if_file=if_file)


def _parse_check(raw: Any, where: str) -> Check:
    """Turn one raw check object into a validated Check."""
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: check must be an object")
    allowed = {"name", "steps", "cwd", "timeout_min", "os", "env", "venv_on_path", "shared_cargo_target", "comment"}
    unknown = set(raw) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    name = _require(raw, "name", str, where)
    if not CHECK_RE.match(name):
        raise ConfigError(f"{where}: check name must match {CHECK_RE.pattern}")
    where = f"{where} ({name})"
    steps_raw = _require(raw, "steps", list, where)
    if not 1 <= len(steps_raw) <= 40:
        raise ConfigError(f"{where}: 1 to 40 steps")
    steps = [_parse_step(s, f"{where} step {i + 1}") for i, s in enumerate(steps_raw)]
    timeout = raw.get("timeout_min", 30)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 240:
        raise ConfigError(f"{where}: timeout_min must be 1-240")
    oses = raw.get("os", sorted(OS_NAMES))
    if not isinstance(oses, list) or not oses or any(o not in OS_NAMES for o in oses):
        raise ConfigError(f"{where}: os must list some of {sorted(OS_NAMES)}")
    env = raw.get("env", {})
    if not isinstance(env, dict):
        raise ConfigError(f"{where}: env must be an object")
    for k, v in env.items():
        if not ENV_NAME_RE.match(k) or not isinstance(v, str) or len(v) > 400 or re.search(r"[\x00\r\n]", v):
            raise ConfigError(f"{where}: env entries must be NAME: single-line value")
        if ENV_DENY_PATTERNS.search(k):
            raise ConfigError(f"{where}: env must not carry secrets ({k})")
    venv_on_path = raw.get("venv_on_path", False)
    if not isinstance(venv_on_path, bool):
        raise ConfigError(f"{where}: venv_on_path must be true or false")
    if venv_on_path and not any(s.kind == "venv" for s in steps):
        raise ConfigError(f"{where}: venv_on_path needs a venv step")
    shared_target = raw.get("shared_cargo_target", False)
    if not isinstance(shared_target, bool):
        raise ConfigError(f"{where}: shared_cargo_target must be true or false")
    cwd = _rel_path(raw["cwd"], where) if "cwd" in raw else "."
    return Check(name, steps, cwd, timeout, list(oses), dict(env), venv_on_path, shared_target)


def load_config(path: Path) -> Config:
    """Read and validate the JSON configuration file.

    Args:
        path: the configuration file (trusted: from the runner's own checkout).
    Returns:
        a Config whose every field has passed the allow-lists above.
    Raises:
        ConfigError: on any invalid key; the message names the key and location only.
    Security: unknown keys are refused (deny by default), so a typo never silently disables a control.
    """
    try:
        source_text = path.read_text(encoding="utf-8")
        raw = json.loads(source_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read {path.name}: {exc.__class__.__name__}") from None
    if not isinstance(raw, dict):
        raise ConfigError("top level must be an object")
    allowed = {"workdir", "workdir_windows", "repos", "allowed_authors", "include_drafts", "max_commits_per_pass",
               "keep_runs", "stale_lock_hours", "git_url_template", "use_gh_credentials", "post_statuses", "comment"}
    unknown = set(raw) - allowed
    if unknown:
        raise ConfigError(f"unknown top-level keys {sorted(unknown)}")
    wd_key = "workdir_windows" if IS_WINDOWS and "workdir_windows" in raw else "workdir"
    workdir = Path(os.path.expandvars(os.path.expanduser(_require(raw, wd_key, str, "config"))))
    if not workdir.is_absolute():
        raise ConfigError(f"{wd_key} must be an absolute path")
    authors = _require(raw, "allowed_authors", list, "config")
    if not authors or any(not isinstance(a, str) or not LOGIN_RE.match(a) for a in authors):
        raise ConfigError("allowed_authors must list GitHub logins")
    repos = []
    for i, r in enumerate(_require(raw, "repos", list, "config")):
        where = f"repos[{i}]"
        if not isinstance(r, dict):
            raise ConfigError(f"{where}: must be an object")
        unknown = set(r) - {"name", "main_branch", "checks", "watch_main", "watch_prs", "comment"}
        if unknown:
            raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
        name = _require(r, "name", str, where)
        if not REPO_RE.match(name):
            raise ConfigError(f"{where}: name must be owner/repo")
        branch = r.get("main_branch", "main")
        if not isinstance(branch, str) or not BRANCH_RE.match(branch) or ".." in branch:
            raise ConfigError(f"{where}: main_branch is not a safe branch name")
        checks = [_parse_check(c, f"{where} {name} checks[{j}]") for j, c in enumerate(_require(r, "checks", list, where))]
        if len({c.name for c in checks}) != len(checks):
            raise ConfigError(f"{where}: check names must be unique")
        repos.append(Repo(name, branch, checks, bool(r.get("watch_main", True)), bool(r.get("watch_prs", True))))
    if len({r.full_name.lower() for r in repos}) != len(repos):
        raise ConfigError("repos must be unique")
    tmpl = raw.get("git_url_template", "https://github.com/{repo}.git")
    # SECURITY: https only (or a local path used by the tests), never http or ssh with options (CWE-319, CWE-88).
    if not isinstance(tmpl, str) or "{repo}" not in tmpl or not (tmpl.startswith("https://") or tmpl.startswith("file://")):
        raise ConfigError("git_url_template must be an https:// (or file:// for tests) URL with {repo}")

    def _int(key: str, default: int, lo: int, hi: int) -> int:
        v = raw.get(key, default)
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise ConfigError(f"{key} must be {lo}-{hi}")
        return v

    stale = raw.get("stale_lock_hours", 6.0)
    if not isinstance(stale, (int, float)) or isinstance(stale, bool) or not 0.5 <= stale <= 48:
        raise ConfigError("stale_lock_hours must be 0.5-48")
    return Config(
        workdir=workdir,
        repos=repos,
        allowed_authors=set(authors),
        include_drafts=bool(raw.get("include_drafts", True)),
        max_commits_per_pass=_int("max_commits_per_pass", 4, 1, 50),
        keep_runs=_int("keep_runs", 60, 1, 1000),
        stale_lock_hours=float(stale),
        git_url_template=tmpl,
        use_gh_credentials=bool(raw.get("use_gh_credentials", True)),
        post_statuses=bool(raw.get("post_statuses", True)),
        source_text=source_text,
    )


# --------------------------------------------------------------------------------------------------
# Process helpers
# --------------------------------------------------------------------------------------------------
def child_env(extra: dict[str, str], path_prefix: list[Path]) -> dict[str, str]:
    """Build the environment for a check from the allow-list plus the check's own env.

    Security: starts empty and copies only ENV_ALLOW names, so tokens in the runner's environment are
    never inherited (CWE-526). CI=true matches what the old Actions jobs saw.
    """
    env = {k: v for k, v in os.environ.items() if k in ENV_ALLOW or k.upper() in ENV_ALLOW}
    env["CI"] = "true"
    env["LOCAL_CI"] = "1"
    env.setdefault("CARGO_TERM_COLOR", "never")
    env.setdefault("PYTHONUTF8", "1")
    env.update(extra)
    if path_prefix:
        env["PATH"] = os.pathsep.join([str(p) for p in path_prefix] + [env.get("PATH", "")])
    return env


def kill_tree(proc: subprocess.Popen) -> None:
    """Stop a process and every child it started (CWE-400: a hung test must not keep running)."""
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True,
                           timeout=60, creationflags=CREATE_NO_WINDOW, check=False)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_logged(argv: list[str], cwd: Path, env: dict[str, str], log, timeout_s: float) -> int:
    """Run one argv with output appended to an open log file.

    Args:
        argv: program and arguments; argv[0] is already resolved to a full path.
        cwd: working directory inside the worktree.
        env: environment from child_env().
        log: binary file object receiving stdout and stderr.
        timeout_s: seconds before the whole process tree is killed.
    Returns:
        the exit code, or -9 when the timeout killed it.
    Security: shell=False always (CWE-78); no window and low priority on Windows.
    """
    kwargs: dict[str, Any] = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS | CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True  # own process group, so kill_tree reaches grandchildren
    proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=log,
                            stderr=subprocess.STDOUT, shell=False, **kwargs)
    try:
        return proc.wait(timeout=max(1.0, timeout_s))
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        proc.wait()
        return -9


def inside(base: Path, rel: str) -> Path:
    """Resolve rel under base and refuse anything that escapes it, links included (CWE-22, CWE-59)."""
    target = (base / rel).resolve()
    if target != base.resolve() and base.resolve() not in target.parents:
        raise ConfigError(f"path {rel!r} leaves the worktree")
    return target


# --------------------------------------------------------------------------------------------------
# GitHub access through the gh CLI
# --------------------------------------------------------------------------------------------------
class GitHub:
    """Thin wrapper over `gh api` for the few REST calls this script needs.

    Security: gh keeps the owner's token in the OS credential store; this class never reads or prints
    it. Arguments are argv items, never a shell string (CWE-78). Only GET of pulls/branches and POST of
    commit statuses are used: no Actions endpoints and no write access to code.
    """

    def __init__(self, gh: str, dry_run: bool, audit: Callable[[str], None]):
        self.gh = gh
        self.dry_run = dry_run
        self.audit = audit

    def _api(self, args: list[str]) -> Any:
        kwargs: dict[str, Any] = {"creationflags": CREATE_NO_WINDOW} if IS_WINDOWS else {}
        # SECURITY / reliability: gh prints UTF-8; decode it as UTF-8, not the Windows code page (cp1252), which
        # cannot decode bytes such as the en dash in a PR title and crashed every pass (2026-12-04). Undecodable bytes
        # become U+FFFD instead of an exception, so one odd title never stops the checks (CWE-703, fail safe).
        res = subprocess.run([self.gh, "api", *args], capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=120, shell=False, check=False, **kwargs)
        if res.returncode != 0:
            raise RuntimeError(f"gh api {args[0] if args else ''} failed: {safe_log_text(res.stderr, 200)}")
        return json.loads(res.stdout) if res.stdout.strip() else None

    def open_pulls(self, repo: str) -> list[dict]:
        data = self._api([f"repos/{repo}/pulls?state=open&per_page=50&sort=updated&direction=desc"])
        return data if isinstance(data, list) else []

    def branch_sha(self, repo: str, branch: str) -> str:
        data = self._api([f"repos/{repo}/branches/{branch}"])
        sha = (data or {}).get("commit", {}).get("sha", "")
        if not SHA_RE.match(sha or ""):
            raise RuntimeError(f"{repo}@{branch}: unexpected branch answer")
        return sha

    def post_status(self, repo: str, sha: str, state: str, context: str, description: str) -> None:
        """POST /repos/{repo}/statuses/{sha}. Description is capped at GitHub's 140 characters."""
        assert state in STATUS_STATES and SHA_RE.match(sha) and REPO_RE.match(repo)
        description = safe_log_text(description, 140)
        if self.dry_run:
            self.audit(f"dry-run status {repo}@{sha[:12]} {context}={state} ({description})")
            return
        self._api(["-X", "POST", f"repos/{repo}/statuses/{sha}", "-f", f"state={state}",
                   "-f", f"context={context}", "-f", f"description={description}"])


# --------------------------------------------------------------------------------------------------
# The runner
# --------------------------------------------------------------------------------------------------
@dataclass
class Target:
    """A commit to check: where it came from (main or PR N) and the ref to fetch it by."""

    repo: Repo
    sha: str
    label: str        # "main" or "PR #N" (for logs only)
    ref: str          # refs/heads/main or refs/pull/N/head


@dataclass
class CheckResult:
    name: str
    state: str        # success | failure | error
    description: str
    seconds: float


def pick_pr_targets(repo: Repo, pulls: list[dict], cfg: Config, audit: Callable[[str], None]) -> list[Target]:
    """Choose which open PRs get checked.

    Security: skips PRs from forks (head repo differs from the base repo) and from authors not in
    allowed_authors, so code from outside the owner's control is never executed (deny by default,
    NIST AC-3, OWASP A01). Every number and SHA is pattern-checked (CWE-20).
    """
    out = []
    for pr in pulls:
        try:
            number = int(pr["number"])
            sha = str(pr["head"]["sha"])
            author = str(pr["user"]["login"])
            head_repo = str((pr["head"].get("repo") or {}).get("full_name", ""))
        except (KeyError, TypeError, ValueError):
            audit(f"{repo.full_name}: skipped a PR with an unexpected shape")
            continue
        if not SHA_RE.match(sha) or not 0 < number < 10_000_000:
            audit(f"{repo.full_name}: skipped PR with invalid number/sha")
            continue
        if head_repo.lower() != repo.full_name.lower():
            audit(f"{repo.full_name} PR #{number}: skipped (head is a fork: {safe_log_text(head_repo, 80)})")
            continue
        if author not in cfg.allowed_authors:
            audit(f"{repo.full_name} PR #{number}: skipped (author {safe_log_text(author, 40)} not allowed)")
            continue
        if pr.get("draft") and not cfg.include_drafts:
            continue
        out.append(Target(repo, sha, f"PR #{number}", f"refs/pull/{number}/head"))
    return out


class Runner:
    """Runs one pass: discover targets, check each, post statuses, record state."""

    def __init__(self, cfg: Config, gh: GitHub | None, git: str, dry_run: bool = False,
                 only_repo: str = "", only_check: str = "", force: bool = False, out=sys.stdout):
        self.cfg = cfg
        self.gh = gh
        self.git = git
        self.dry_run = dry_run
        self.only_repo = only_repo
        self.only_check = only_check
        self.force = force
        self.out = out
        self.workdir = cfg.workdir
        self.state_path = self.workdir / "state.json"
        self.audit_path = self.workdir / "local-ci.log"

    # ---- bookkeeping ---------------------------------------------------------------------------
    def audit(self, msg: str) -> None:
        """Append one UTC-timestamped, sanitized line to the audit log and echo it (NIST AU-3, CWE-117)."""
        line = f"{utc_now()} {safe_log_text(msg, 500)}"
        print(line, file=self.out)
        try:
            with self.audit_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def load_state(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def save_state(self, state: dict) -> None:
        """Write state atomically (temp file + replace) and keep only the newest 1000 entries."""
        items = sorted(state.items(), key=lambda kv: kv[1].get("finished", ""), reverse=True)[:1000]
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(dict(items), indent=1, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def acquire_lock(self) -> bool:
        """Create <workdir>/lock exclusively; clear it if older than stale_lock_hours (CWE-362)."""
        lock = self.workdir / "lock"
        for _ in range(2):
            try:
                fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(f"{os.getpid()} {utc_now()}\n")
                return True
            except FileExistsError:
                try:
                    age_h = (time.time() - lock.stat().st_mtime) / 3600
                except OSError:
                    continue
                if age_h < self.cfg.stale_lock_hours:
                    return False
                self.audit(f"removing stale lock ({age_h:.1f} h old)")
                try:
                    lock.unlink()
                except OSError:
                    return False
        return False

    def release_lock(self) -> None:
        try:
            (self.workdir / "lock").unlink()
        except OSError:
            pass

    # ---- git -----------------------------------------------------------------------------------
    def _git(self, args: list[str], cwd: Path | None = None, timeout: int = 900) -> subprocess.CompletedProcess:
        """Run git with fixed, safe options.

        Security: protocol.allow limits transports to https/file (CWE-319); core.hooksPath points at
        an empty value so hooks in a fetched repo never run; the credential helper is gh's own when
        use_gh_credentials is set, so no token is written to disk by this script.
        """
        base = [self.git, "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.allow=never",
                "-c", "protocol.https.allow=always", "-c", "protocol.file.allow=always",
                "-c", "core.longpaths=true", "-c", "advice.detachedHead=false"]
        if self.cfg.use_gh_credentials and self.gh is not None:
            base += ["-c", "credential.helper=", "-c", f"credential.helper=!\"{self.gh.gh}\" auth git-credential"]
        kwargs: dict[str, Any] = {"creationflags": CREATE_NO_WINDOW} if IS_WINDOWS else {}
        env = child_env({"GIT_TERMINAL_PROMPT": "0"}, [])
        # git prints UTF-8 (file names, commit subjects): decode it as such on Windows too (see GitHub._api).
        return subprocess.run(base + args, cwd=str(cwd) if cwd else None, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, shell=False, check=False,
                              env=env, **kwargs)

    def prepare_worktree(self, target: Target) -> Path:
        """Fetch target.ref into the repo's bare mirror and reset the repo's worktree to target.sha.

        Returns the worktree path. Raises RuntimeError if git fails or the fetched SHA differs from
        the SHA GitHub reported (the commit we post a status for is exactly the commit we tested).
        """
        repo = target.repo
        mirror = self.workdir / "mirrors" / f"{repo.key}.git"
        wt = self.workdir / "wt" / repo.key
        url = self.cfg.git_url_template.replace("{repo}", repo.full_name)
        if not (mirror / "HEAD").exists():
            mirror.parent.mkdir(parents=True, exist_ok=True)
            r = self._git(["init", "--bare", "-q", str(mirror)])
            if r.returncode != 0:
                raise RuntimeError("git init failed")
            self._git(["-C", str(mirror), "remote", "add", "origin", url])
        self._git(["-C", str(mirror), "remote", "set-url", "origin", url])
        local_ref = "refs/local-ci/target"
        r = self._git(["-C", str(mirror), "fetch", "-q", "--no-tags", "--force", "origin", f"+{target.ref}:{local_ref}"])
        if r.returncode != 0:
            raise RuntimeError(f"git fetch {target.label} failed: {safe_log_text(r.stderr, 200)}")
        r = self._git(["-C", str(mirror), "rev-parse", local_ref])
        fetched = r.stdout.strip()
        if fetched != target.sha:
            # The PR moved between the API call and the fetch: check the commit GitHub reported only.
            r2 = self._git(["-C", str(mirror), "cat-file", "-e", f"{target.sha}^{{commit}}"])
            if r2.returncode != 0:
                raise RuntimeError(f"{target.label} moved before fetch; will retry next pass")
        if not (wt / ".git").exists():
            wt.parent.mkdir(parents=True, exist_ok=True)
            self._git(["-C", str(mirror), "worktree", "prune"])
            r = self._git(["-C", str(mirror), "worktree", "add", "--detach", "--force", str(wt), target.sha])
            if r.returncode != 0:
                raise RuntimeError(f"git worktree add failed: {safe_log_text(r.stderr, 200)}")
        else:
            prev = self._git(["-C", str(wt), "rev-parse", "HEAD"]).stdout.strip()
            r = self._git(["-C", str(wt), "checkout", "-q", "--detach", "--force", target.sha])
            if r.returncode != 0:
                raise RuntimeError(f"git checkout failed: {safe_log_text(r.stderr, 200)}")
            # Git does not rewrite unchanged files when only .gitattributes changes, so a reused worktree kept
            # the old line endings (2026-11-18: CRLF toolkit files after `-text` was added, so the pinned digests
            # failed on the PC while a fresh clone passed). When any .gitattributes differs from the previous
            # commit, drop the index and check every file out again, which gives the same bytes as a fresh clone.
            # SECURITY: the tree under test matches the commit exactly (NIST SI-7); argument lists, no shell.
            if prev and prev != target.sha:
                d = self._git(["-C", str(wt), "diff", "--quiet", prev, target.sha, "--",
                               ".gitattributes", ":(glob)**/.gitattributes"])
                if d.returncode != 0:
                    r1 = self._git(["-C", str(wt), "rm", "-r", "-q", "--cached", "."])
                    r2 = self._git(["-C", str(wt), "reset", "-q", "--hard", target.sha])
                    if r1.returncode != 0 or r2.returncode != 0:
                        raise RuntimeError("could not re-check out the worktree after a .gitattributes change")
        # Remove every untracked/ignored file left by the previous commit (node_modules, build output)
        # so one commit's leftovers cannot make another commit's check pass.
        r = self._git(["-C", str(wt), "clean", "-ffdxq"])
        if r.returncode != 0:
            raise RuntimeError("git clean failed")
        r = self._git(["-C", str(wt), "rev-parse", "HEAD"])
        if r.stdout.strip() != target.sha:
            raise RuntimeError("worktree is not at the target commit")
        return wt

    def config_notice(self, wt: Path) -> str:
        """Say when the commit under test carries another list of checks than this runner uses.

        The runner's own list decides, on purpose. But a runner that nobody updates then prepares the machine the old
        way: on 2026-12-25 `test-all` got a step that installs Pillow, the PC kept the older list, and three
        required tests were skipped there until someone looked (they need Pillow).

        Args:
            wt: the checked-out commit.
        Returns:
            one line for the check's log, or "" when both are equal or the commit has no such file.
        Security: the commit's file is compared as text and never parsed, printed or obeyed (CWE-829). It is read only
        inside the worktree (CWE-22) and only up to 1 MB (CWE-400).
        """
        try:
            theirs = inside(wt, "scripts/local-ci.json")
            if not self.cfg.source_text or not theirs.is_file() or theirs.stat().st_size > 1_000_000:
                return ""
            if theirs.read_text(encoding="utf-8", errors="replace") == self.cfg.source_text:
                return ""
        except (OSError, ConfigError):
            return ""
        return ("note: scripts/local-ci.json of this commit differs from the one this runner uses. If the commit is on main, "
                "the runner's own checkout is out of date: review the change and run `git pull` there "
                "(docs/configuration/local-ci.md).")

    # ---- checks --------------------------------------------------------------------------------
    def run_check(self, target: Target, check: Check, wt: Path, run_dir: Path) -> CheckResult:
        """Run every step of one check in order; the first failing step fails the check.

        Security: tool names are resolved with shutil.which against the scrubbed PATH, never from the
        worktree (CWE-427); timeouts bound the whole check (CWE-400).
        """
        started = time.monotonic()
        deadline = started + check.timeout_min * 60
        cache = self.workdir / "cache" / target.repo.key
        cache.mkdir(parents=True, exist_ok=True)
        venv_dir = cache / f"venv-{check.name}"
        venv_bin = venv_dir / ("Scripts" if IS_WINDOWS else "bin")
        venv_py = venv_bin / ("python.exe" if IS_WINDOWS else "python")
        extra = dict(check.env)
        if check.shared_cargo_target:
            # Opt-in only: scripts that look for binaries in ./target (gateway conformance) break otherwise.
            extra.setdefault("CARGO_TARGET_DIR", str(cache / "cargo-target"))
        env = child_env(extra, [venv_bin] if check.venv_on_path else [])
        log_path = run_dir / f"{check.name}.log"
        notice = self.config_notice(wt)

        def done(state: str, desc: str) -> CheckResult:
            secs = time.monotonic() - started
            if notice and state != "success":
                # Last in the log as well, because that is where people look first when a check is red.
                try:
                    with log_path.open("ab") as tail:
                        tail.write(f"{notice}\n".encode())
                except OSError:
                    pass  # the result counts more than the hint
            return CheckResult(check.name, state, f"{desc} ({fmt_secs(secs)})", secs)

        try:
            base_cwd = inside(wt, check.cwd)
        except ConfigError:
            return done("error", "check cwd leaves the worktree")
        with log_path.open("ab") as log:
            if notice:
                log.write(f"{notice}\n".encode())
                log.flush()
            for i, step in enumerate(check.steps, start=1):
                head = f"\n==> [{utc_now()}] step {i}: {step.describe()}\n"
                log.write(head.encode())
                log.flush()
                if step.if_file:
                    try:
                        present = inside(wt, step.if_file).exists()
                    except ConfigError:
                        present = False
                    if not present:
                        log.write(f"skipped: {step.if_file} is not in this commit\n".encode())
                        continue
                if step.if_tool and shutil.which(step.if_tool, path=env.get("PATH")) is None:
                    log.write(f"skipped: {step.if_tool} is not installed\n".encode())
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return done("error", f"timed out before step {i}")
                try:
                    if step.kind == "ensure_file":
                        p = inside(wt, step.path)  # ensure_file paths are worktree-relative
                        if not p.exists():
                            p.parent.mkdir(parents=True, exist_ok=True)
                            p.write_text(step.content, encoding="utf-8")
                        continue
                    cwd = inside(base_cwd, step.cwd) if step.cwd != "." else base_cwd
                    if step.kind == "venv":
                        code = self._venv_step(step, wt, venv_dir, venv_py, env, log, remaining)
                    else:
                        argv = self._resolve_argv(step.argv, env, venv_py)
                        if argv is None:
                            return done("error", f"step {i}: {step.argv[0]} not installed")
                        code = run_logged(argv, cwd, env, log, remaining)
                except (OSError, ConfigError) as exc:
                    log.write(f"could not start: {exc.__class__.__name__}\n".encode())
                    log.flush()
                    return done("error", f"step {i} could not start")
                log.write(f"exit {code}\n".encode())
                log.flush()  # done() may add its line through a handle of its own
                if code == -9:
                    return done("error", f"timed out at step {i}: {step.describe()}")
                if code != 0:
                    return done("failure", f"failed at step {i}: {step.describe()} (exit {code})")
        return done("success", f"passed {len(check.steps)} steps")

    def _resolve_argv(self, argv: list[str], env: dict[str, str], venv_py: Path) -> list[str] | None:
        """Replace placeholders and resolve argv[0] to a full path on the scrubbed PATH."""
        out = [a.replace("{python}", sys.executable).replace("{venv_python}", str(venv_py)) for a in argv]
        if argv[0] == "{python}":
            out[0] = sys.executable
        elif argv[0] == "{venv_python}":
            out[0] = str(venv_py)
        else:
            found = shutil.which(argv[0], path=env.get("PATH"))
            if found is None:
                return None
            out[0] = found
        return out

    def _venv_step(self, step: Step, wt: Path, venv_dir: Path, venv_py: Path, env: dict, log, remaining: float) -> int:
        """Create the check's venv if missing and install its requirements (hash pins when the file has them)."""
        if not venv_py.exists():
            code = run_logged([sys.executable, "-m", "venv", str(venv_dir)], wt, env, log, remaining)
            if code != 0:
                return code
        args = [str(venv_py), "-m", "pip", "install", "-q", "--disable-pip-version-check"]
        for req in step.requirements:
            path = inside(wt, req)
            if not path.exists():
                # Older branches may predate a project folder; its own tests are then absent too.
                log.write(f"skipped requirements: {req} is not in this commit\n".encode())
                continue
            args += ["-r", str(path)]
        for ed in step.editable:
            args += ["-e", str(inside(wt, ed))]
        args += step.packages
        if len(args) == 6:
            return 0
        return run_logged(args, wt, env, log, remaining)

    # ---- pass ----------------------------------------------------------------------------------
    def discover(self) -> list[Target]:
        """List main and allowed open PRs per repository, newest first, capped per pass."""
        targets: list[Target] = []
        for repo in self.cfg.repos:
            if self.only_repo and repo.full_name.lower() != self.only_repo.lower():
                continue
            if not any(current_os() in c.os for c in repo.checks):
                continue
            try:
                if repo.watch_main:
                    sha = self.gh.branch_sha(repo.full_name, repo.main_branch)
                    targets.append(Target(repo, sha, repo.main_branch, f"refs/heads/{repo.main_branch}"))
                if repo.watch_prs:
                    targets += pick_pr_targets(repo, self.gh.open_pulls(repo.full_name), self.cfg, self.audit)
            except (RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
                self.audit(f"{repo.full_name}: GitHub query failed: {exc}")
        return targets

    def check_target(self, target: Target, state: dict) -> str:
        """Check one commit and post its statuses. Returns the summary state."""
        checks = [c for c in target.repo.checks if current_os() in c.os
                  and (not self.only_check or c.name == self.only_check)]
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d_%H%M%SZ")
        run_dir = self.workdir / "runs" / f"{stamp}_{target.repo.key}_{target.sha[:12]}"
        run_dir.mkdir(parents=True, exist_ok=True)
        self.audit(f"{target.repo.full_name} {target.label} {target.sha[:12]}: {len(checks)} checks -> {run_dir.name}")
        post = self.cfg.post_statuses and self.gh is not None

        def status(st: str, ctx: str, desc: str) -> None:
            if not post:
                return
            try:
                self.gh.post_status(target.repo.full_name, target.sha, st, ctx, desc)
            except (RuntimeError, subprocess.SubprocessError) as exc:
                self.audit(f"status post failed: {exc}")

        status("pending", "local-ci", f"running {len(checks)} checks on the owner's machine")
        for c in checks:
            status("pending", f"local-ci/{c.name}", "queued")
        results: list[CheckResult] = []
        try:
            wt = self.prepare_worktree(target)
        except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
            self.audit(f"{target.label}: checkout failed: {exc}")
            for c in checks:
                status("error", f"local-ci/{c.name}", "checkout failed on the runner")
            status("error", "local-ci", "checkout failed on the runner")
            return "error"
        for c in checks:
            try:
                res = self.run_check(target, c, wt, run_dir)
            except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
                res = CheckResult(c.name, "error", f"runner error: {exc.__class__.__name__}", 0.0)
            results.append(res)
            self.audit(f"  {c.name}: {res.state} - {res.description}")
            status(res.state, f"local-ci/{c.name}", res.description)
        summary = "success" if results and all(r.state == "success" for r in results) else (
            "failure" if any(r.state == "failure" for r in results) else "error")
        passed = sum(r.state == "success" for r in results)
        status(summary, "local-ci", f"{passed} of {len(results)} checks passed")
        (run_dir / "summary.json").write_text(json.dumps({
            "repo": target.repo.full_name, "sha": target.sha, "label": target.label, "finished": utc_now(),
            "os": current_os(), "summary": summary,
            "checks": [r.__dict__ for r in results]}, indent=1), encoding="utf-8")
        state[f"{target.repo.full_name}@{target.sha}"] = {"summary": summary, "finished": utc_now(),
                                                          "label": target.label, "run": run_dir.name}
        return summary

    def prune_runs(self) -> None:
        """Keep the newest keep_runs run folders; delete only folders this script named (pattern-checked)."""
        runs = self.workdir / "runs"
        if not runs.is_dir():
            return
        mine = sorted(p for p in runs.iterdir() if p.is_dir() and re.match(r"^\d{4}-\d{2}-\d{2}_\d{6}Z_", p.name))
        for old in mine[:-self.cfg.keep_runs]:
            shutil.rmtree(old, ignore_errors=True)

    def run_once(self, sha: str = "") -> int:
        """One full pass. Returns 0 on a completed pass, 3 when another pass holds the lock."""
        self.workdir.mkdir(parents=True, exist_ok=True)
        if not self.acquire_lock():
            print("another local-ci pass is running", file=self.out)
            return 3
        try:
            state = self.load_state()
            targets = self.discover()
            if sha:
                targets = [t for t in targets if t.sha == sha]
            todo = [t for t in targets if self.force or f"{t.repo.full_name}@{t.sha}" not in state]
            seen, unique = set(), []
            for t in todo:
                k = (t.repo.full_name, t.sha)
                if k not in seen:
                    seen.add(k)
                    unique.append(t)
            self.audit(f"pass: {len(targets)} commits seen, {len(unique)} new, checking up to {self.cfg.max_commits_per_pass}")
            for t in unique[: self.cfg.max_commits_per_pass]:
                self.check_target(t, state)
                if not self.dry_run:
                    # A dry run posts nothing, so it must not mark commits as done either.
                    self.save_state(state)
            self.prune_runs()
            return 0
        finally:
            self.release_lock()


def fmt_secs(secs: float) -> str:
    """Format a duration like 3m12s."""
    m, s = divmod(int(secs), 60)
    return f"{m}m{s:02d}s" if m else f"{s}s"


# --------------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------------
def default_config() -> Path:
    return Path(__file__).resolve().parent / "local-ci.json"


def cmd_check_config(cfg: Config, out) -> int:
    print(f"workdir: {cfg.workdir}", file=out)
    print(f"this machine: {current_os()}", file=out)
    for r in cfg.repos:
        here = [c.name for c in r.checks if current_os() in c.os]
        skipped = [c.name for c in r.checks if current_os() not in c.os]
        print(f"{r.full_name}: runs {', '.join(here) or '-'}" + (f"; not on this OS: {', '.join(skipped)}" if skipped else ""), file=out)
        for c in r.checks:
            if current_os() not in c.os:
                continue
            for s in c.steps:
                if s.kind == "run" and s.argv[0] not in ("{python}", "{venv_python}") and shutil.which(s.argv[0]) is None:
                    flag = " (optional)" if s.if_tool else ""
                    print(f"  warning: {c.name}: '{s.argv[0]}' not on PATH{flag}", file=out)
    return 0


def cmd_status(cfg: Config, out) -> int:
    try:
        state = json.loads((cfg.workdir / "state.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        print("no results recorded yet", file=out)
        return 0
    for key, v in sorted(state.items(), key=lambda kv: kv[1].get("finished", ""), reverse=True)[:30]:
        repo, _, sha = key.partition("@")
        print(f"{v.get('finished', '?')}  {v.get('summary', '?'):8} {repo} {v.get('label', '')} {sha[:12]}  {v.get('run', '')}", file=out)
    return 0


def cmd_print_task(args, cfg_path: Path, out) -> int:
    """Print (never run) the schtasks command for a per-user task with no stored password.

    Security: /RL LIMITED (no elevation, NIST AC-6) and /IT (only while the owner is logged on, so no
    password is stored). pythonw.exe has no console window.
    """
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe") if IS_WINDOWS else py
    script = Path(__file__).resolve()
    tr = f'"{pyw}" "{script}" once --config "{cfg_path.resolve()}"'
    print(f'schtasks /Create /TN "{args.task_name}" /SC MINUTE /MO {args.every_min} /RL LIMITED /IT /F /TR "{tr.replace(chr(34), chr(92) + chr(34))}"', file=out)
    print(f'schtasks /Delete /TN "{args.task_name}" /F    (to remove it)', file=out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="local_ci.py", description=__doc__.split("\n\n")[0])
    p.add_argument("--config", type=Path, default=None, help="configuration file (default: scripts/local-ci.json)")
    sub = p.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("once", help="one pass over every repository")
    o.add_argument("--dry-run", action="store_true", help="run checks but do not post statuses")
    o.add_argument("--repo", default="", help="only this owner/repo")
    o.add_argument("--check", default="", help="only this check name")
    o.add_argument("--sha", default="", help="only this 40-character commit (must be main or an open PR head)")
    o.add_argument("--force", action="store_true", help="re-check commits already recorded")
    o.add_argument("--max", type=int, default=0, help="override max_commits_per_pass for this pass (1-50)")
    sub.add_parser("check-config", help="validate the config and show what runs here")
    sub.add_parser("status", help="show recent results")
    t = sub.add_parser("print-task", help="print the Task Scheduler command (does not install it)")
    t.add_argument("--every-min", type=int, default=15, choices=range(5, 241), metavar="5-240")
    t.add_argument("--task-name", default="P2P-AI local checks")
    for sp in (o, t):
        sp.add_argument("--config", type=Path, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    return p


def main(argv: list[str] | None = None, out=sys.stdout) -> int:
    args = build_parser().parse_args(argv)
    cfg_path = args.config or default_config()
    try:
        cfg = load_config(cfg_path)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "check-config":
        return cmd_check_config(cfg, out)
    if args.cmd == "status":
        return cmd_status(cfg, out)
    if args.cmd == "print-task":
        return cmd_print_task(args, cfg_path, out)
    if args.sha and not SHA_RE.match(args.sha):
        print("--sha must be a 40-character lowercase hex commit", file=sys.stderr)
        return 2
    if args.repo and not REPO_RE.match(args.repo):
        print("--repo must be owner/repo", file=sys.stderr)
        return 2
    if args.max:
        if not 1 <= args.max <= 50:
            print("--max must be 1-50", file=sys.stderr)
            return 2
        cfg.max_commits_per_pass = args.max
    gh = shutil.which("gh")
    git = shutil.which("git")
    if not gh or not git:
        print("gh and git must be on PATH", file=sys.stderr)
        return 2
    runner = Runner(cfg, None, git, args.dry_run, args.repo, args.check, args.force, out)
    runner.gh = GitHub(gh, args.dry_run, runner.audit)
    return runner.run_once(args.sha)


if __name__ == "__main__":
    sys.exit(main())

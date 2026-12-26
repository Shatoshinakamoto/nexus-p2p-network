# `scripts/local-ci.json`

## Location, format, loading

- File: `scripts/local-ci.json` (JSON, so comments live here and in `comment` keys). Another file can be
  given with `--config`.
- Read once at the start of every `local_ci.py` command; edit it and the next pass uses it. No reload step.
- **Trust:** the checker uses the copy in its own checkout. A pull request that edits this file changes
  nothing until the owner pulls it into the runner's checkout on purpose.
- Unknown keys anywhere are refused, so a typo cannot silently drop a control.
- No secrets belong in this file. `env` refuses names containing TOKEN, SECRET, PASSWORD, PASSWD,
  API_KEY, PRIVATE_KEY or CREDENTIAL. `gh` keeps its own token in the OS credential store.

## Top-level keys

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `comment` | string | | any | no | note for readers | none |
| `workdir` | string | | absolute path; `~` and `%VAR%`/`$VAR` expanded | yes | mirrors, worktrees, caches, logs, state | keep it on a local disk owned by the user |
| `workdir_windows` | string | | absolute path | no | used instead of `workdir` on Windows (`D:\p2p-ai-ci\local-ci`) | as above |
| `allowed_authors` | list of logins | | GitHub logins | yes | PR authors whose code may run | **every login here can run code as you on the PC**; keep it to the owner (NIST AC-3) |
| `include_drafts` | bool | true | | no | check draft PRs too | none |
| `max_commits_per_pass` | int | 4 | 1-50 | no | commits checked per pass | bounds pass length (CWE-400) |
| `keep_runs` | int | 60 | 1-1000 | no | run log folders kept | disk use |
| `stale_lock_hours` | number | 6 | 0.5-48 | no | age after which a leftover lock is removed | too low lets two passes overlap |
| `git_url_template` | string | `https://github.com/{repo}.git` | `https://` or `file://` with `{repo}` | no | where to fetch from | http/ssh refused (CWE-319, CWE-88) |
| `use_gh_credentials` | bool | true | | no | git uses `gh auth git-credential` | no token written to disk by the checker |
| `post_statuses` | bool | true | | no | false = never post (like `--dry-run` always) | |
| `repos` | list | | see below | yes | repositories to watch | |

## `repos[]` keys

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `name` | string | | `owner/repo` | yes | repository |
| `main_branch` | string | `main` | safe branch name, no `..` | no | branch whose head is checked |
| `watch_main` | bool | true | | no | check the main head |
| `watch_prs` | bool | true | | no | check open PR heads |
| `checks` | list | | unique names | yes | checks (below) |
| `comment` | string | | | no | note |

## `checks[]` keys

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `name` | string | | `[a-z0-9][a-z0-9_.-]{0,40}` | yes | status context `local-ci/<name>` | |
| `steps` | list | | 1-40 steps | yes | run in order; first failure stops the check | |
| `cwd` | string | `.` | worktree-relative, no `..` or absolute | no | base folder for `run` steps | CWE-22 |
| `timeout_min` | int | 30 | 1-240 | no | whole-check limit; the process tree is killed | CWE-400 |
| `os` | list | all | `windows`, `linux`, `darwin` | no | where this check runs | |
| `env` | object | `{}` | `NAME: single-line value`, no secret-like names | no | extra environment | secrets refused |
| `venv_on_path` | bool | false | needs a `venv` step | no | the venv's scripts folder goes first on PATH, so `python` is the venv | |
| `shared_cargo_target` | bool | false | | no | sets `CARGO_TARGET_DIR` to `workdir/cache/<repo>/cargo-target`, kept between commits (faster rebuilds). Leave it off for checks whose scripts look for binaries in `./target` (P2P-AI gateway conformance) | none |
| `comment` | string | | | no | note | |

## Step keys (exactly one of `run`, `ensure_file`, `venv`)

| Key | Type | Description | Security impact |
|---|---|---|---|
| `run` | list of 1-64 strings | program and arguments. The program is a bare tool name found on PATH (`cargo`, `npm`) or `{python}` (the checker's interpreter) or `{venv_python}` (the check's venv). Arguments may use the same placeholders. | no shell (CWE-78); the program cannot be a file from the worktree (CWE-427) |
| `cwd` | string | folder for this step, relative to the check's `cwd` | CWE-22 |
| `if_tool` | string | skip (not fail) the step when this tool is not on PATH | |
| `if_file` | string | skip (not fail) the step when this worktree file is not in the commit, e.g. a test file that older PR branches predate | CWE-22 (path checked) |
| `ensure_file` | string | worktree-relative file created with `content` only if missing (e.g. the IDE shell's `app/dist/index.html`) | CWE-22 |
| `content` | string, up to 4096 | text for `ensure_file` | |
| `venv` | `true` | create (once) and refresh the check's venv in `workdir/cache` | |
| `requirements` | list | worktree-relative requirement files for `pip install -r`; a file the commit does not have is skipped and logged | the repo's own pins apply |
| `editable` | list | worktree-relative projects for `pip install -e` | runs the project's build backend |
| `packages` | list | extra packages, **exact pins only** (`pytest==9.2.0`) | supply-chain pinning (CLAUDE.md section 2) |

## Annotated example

```json
{
  "workdir": "~/.cache/p2p-ai-local-ci",
  "workdir_windows": "D:\\p2p-ai-ci\\local-ci",
  "allowed_authors": ["Shatoshinakamoto"],
  "repos": [
    {
      "name": "Shatoshinakamoto/nexus-p2p-ide",
      "checks": [
        {
          "name": "core",
          "cwd": "core",
          "timeout_min": 30,
          "steps": [
            {"run": ["cargo", "fmt", "--check"]},
            {"run": ["cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings"]},
            {"run": ["cargo", "test", "--locked"]}
          ]
        },
        {
          "name": "supply-chain",
          "steps": [
            {"run": ["{python}", "-I", "scripts/npm_audit_gate.py", "app"]},
            {"run": ["cargo", "audit", "--file", "core/Cargo.lock"], "if_tool": "cargo-audit"}
          ]
        }
      ]
    }
  ]
}
```

The shipped file defines the checks listed in [features/local-ci.md](../features/local-ci.md#how-it-works).
Who changes it: the owner (or a session the owner asked), through a reviewed pull request, then a
deliberate `git pull` in the runner's checkout.
Since 2026-12-26 each check log says when the list in the tested commit differs from the runner's own. The text is only
compared; the runner never follows the list of the commit.

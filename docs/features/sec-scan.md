# `sec-scan` gateway toolkit (0.1.0)

`sec_scan` runs an offline, read-only security sweep over a project's workspace copy inside the gateway process.
It requires no container-image changes, no shell execution, and no outbound network access.

## Tool

- `sec_scan {path?, include_deps?, max_findings?}` (`access: read`)
  - `path`: optional relative folder to scan (empty for workspace root).
  - `include_deps`: boolean (default `true`); checks `package.json`, `requirements*.txt`, `Cargo.toml`, and `go.mod` for unpinned versions, plain `http://` sources, and missing sibling lockfiles.
  - `max_findings`: integer `1..=100` (default `50`).

## Controls

- Runs only the node's `list_files` and `read_file` tools (bounded to 80 files, 64 KiB each, linear-time RE2 rules).
- Skips `.git/`, `node_modules/`, `target/`, `dist/`, `build/`, `__pycache__/`, `.venv/`, and `vendor/`.
- Matched secret values are never echoed in findings, messages, or logs (`CWE-532`, `CWE-798`).
- Full findings remain marked as untrusted tool output.

## Scope note

This gateway toolkit covers offline secret, SAST-pattern, and manifest checks without modifying sandbox images.
External sandbox binaries (`ruff`, `eslint`, `shellcheck`) remain tracked separately for dev-image updates.

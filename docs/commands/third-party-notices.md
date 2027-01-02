# `scripts/third_party_notices.py`

**Added 2026-11-17.** Policy and results: [files/licence-review.md](../files/licence-review.md).

## Purpose

Licence gate and notices file for a Tauri app. It lists the third-party Rust crates Cargo resolves for the
shipped targets and the npm packages that are not dev-only, fails on any licence outside the allow-list, and
writes `src-tauri/THIRD-PARTY-NOTICES.txt` with each distinct licence text once and the packages it covers.
The file is committed and bundled into the installers. `release_app.py build` runs it with `--check`.

[`bench_kit.py`](bench-kit.md) uses its functions for the benchmark kit: `cargo_packages` with a list of programs counts only
the crates compiled into those (or run to build them), and `go_packages` lists the Go modules of one Go program and Go itself.
A Go module names no licence, so it is recognised by the text of its licence file
([`licence_review.py`](licence-review.md)); a text that is not recognised fails the gate.

## Synopsis

```
python3 -I scripts/third_party_notices.py --app-dir DIR [--name NAME] [--target TRIPLE ...] [--out FILE] [--check]
```

Needs `npm ci` in the app folder and the locked crates in Cargo's cache (`cargo fetch --locked`). No network.

## Privileges

An ordinary user. It reads the app folder, `node_modules/` and Cargo's registry cache, and writes one file.

## Options

| Option | Argument | Default | Allowed values | Description |
|---|---|---|---|---|
| `--app-dir` | path | required | a Tauri app folder (`package.json`, `package-lock.json`, `src-tauri/`) | The app, e.g. `P2P-AI-Desktop/app` or the IDE's `app` |
| `--name` | text | `productName` from `tauri.conf.json` | | Product name in the file header |
| `--target` | Rust target triple, repeatable | Windows, Linux and macOS on x86_64 and aarch64 | any triple Cargo knows | Which platforms' crates count. The default makes one file valid for every installer |
| `--out` | path | `<app-dir>/src-tauri/THIRD-PARTY-NOTICES.txt` | | Output file |
| `--check` | none | off | | Write nothing; fail if the file is missing or differs from what would be written |

## Exit codes and output

`0` all licences allowed (and, with `--check`, the file is current); `1` a licence policy failure (each package is
listed on stderr) or a stale file; `2` a tool or input error (cargo failed, no `node_modules`, unsafe package
path in the lockfile).

## Security

Lockfile data and licence files are untrusted third-party text: package names are allow-list checked before
they reach a path (CWE-22), files are size-capped (CWE-400), control characters are removed (CWE-116), and
nothing is executed. `cargo metadata --locked --offline` keeps `Cargo.lock` authoritative.

The app's own `file:` folders (lockfile keys outside `node_modules/`, such as the IDE's `app/stubs/jschardet`
stand-in, added 2026-11-21) are project code under the project's licence and are not listed. Only plain relative
folders that resolve inside the app folder count; a key with `..`, an absolute path or a `node_modules` segment
still fails the name check (exit 2). Tests: `python3 -m pytest -q scripts/test_third_party_notices.py`.

## Examples

```bash
python3 -I scripts/third_party_notices.py --app-dir P2P-AI-Desktop/app            # regenerate after a dependency change
python3 -I scripts/third_party_notices.py --app-dir P2P-AI-Desktop/app --check    # the release gate
python3 -I scripts/third_party_notices.py --app-dir ../P2P-AI-IDE/app             # the IDE, from this checkout
python3 -I scripts/third_party_notices.py --app-dir P2P-AI-Desktop/app --target x86_64-pc-windows-msvc --out /tmp/win.txt
```

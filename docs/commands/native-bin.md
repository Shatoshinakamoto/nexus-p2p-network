# `scripts/native_bin.py` — built-in sandbox programs for the desktop installers

Builds the three programs of the desktop app's Built-in sandbox engine (ADR-057), the hosting program `p2phost`
([features/peer-hosting.md](../features/peer-hosting.md)), and on Linux also the web runner `p2pweb` (NB7,
[features/native-web-tools.md](../features/native-web-tools.md)), for the computer it runs on, and
checks such a folder. `release_app.py build --native-bin <folder>` then ships the folder in the installer
([release-app.md](release-app.md)), and the app copies the programs into `<setup>/native-bin/` after checking every
hash ([features/native-sandbox.md](../features/native-sandbox.md), section 4).

## Synopsis

```
python3 -I scripts/native_bin.py build  --out DIR
python3 -I scripts/native_bin.py verify --dir DIR [--os linux|windows]
```

## Privileges

An ordinary user. Nothing is installed; only `DIR` (and the Go and Cargo caches) are written.

## Subcommands and options

| Subcommand | Option | Argument | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `build` | `--out` | path | required | a new or empty folder | Builds `p2pnode` and `p2psandbox` (`go build -trimpath -ldflags="-s -w"`, `CGO_ENABLED=0`, `GOFLAGS=-mod=readonly`) and `p2p-nativebox` (`cargo build --release --locked`; on Windows the MSVC toolchain unless `RUSTUP_TOOLCHAIN` is set), copies them into `DIR` (`.exe` names on Windows) and writes `SHA256SUMS` (`<sha256>  <name>` lines). Refuses a folder that already holds files |
| `verify` | `--dir` | path | required | a folder from `build` | Checks that the folder holds exactly the programs for that OS (Windows: three plus `p2phost`; Linux: three plus `p2pweb` and `p2phost`) and `SHA256SUMS`, that every line is well formed and that every hash matches |
| `verify` | `--os` | name | this computer's OS | `linux`, `windows` | Which file names to expect (`.exe` on Windows), so a Linux machine can check a Windows folder |

Linux and Windows only (macOS comes with NB6).

## Security

- Argument lists only, never a shell (CWE-78); fixed program names (CWE-22, CWE-426).
- `-mod=readonly` and `--locked`: the build uses exactly `go.sum` and `Cargo.lock` (CWE-494, SLSA).
- `-trimpath`: no build folders or user names in the programs (CWE-200).
- The Windows helper picks up `P2P-AI-Nodes/nativebox/.cargo/config.toml`, which keeps Microsoft's MXC telemetry
  component out (docs/SECURITY-LOG.md, 2026-12-06).
- `SHA256SUMS` is what the app checks before copying a program (NIST SI-7); `verify` refuses extra files, so no
  unexpected file rides along in an installer.

## Environment, exit codes, output

Reads `PATH` (go, cargo) and `RUSTUP_TOOLCHAIN`. Exit 0 on success, 1 on a failed step (message on stderr), 2 on a
usage error. `verify` prints `native-bin OK`.

## Examples

```sh
# Linux: build, check, then build the .deb/.rpm with the programs inside
python3 -I scripts/native_bin.py build --out /tmp/native-bin-linux
python3 -I scripts/native_bin.py verify --dir /tmp/native-bin-linux
python3 -I scripts/release_app.py build --app desktop --version v0.2.0 --platform linux --native-bin /tmp/native-bin-linux
```

```powershell
# Windows (after vcvars64.bat): the NSIS/MSI installers with the programs inside
python -I scripts\native_bin.py build --out D:\rel\native-bin-win
python -I scripts\release_app.py build --app desktop --version v0.2.0 --platform windows --native-bin D:\rel\native-bin-win
```

Tests: `python3 -I scripts/test_native_bin.py`.

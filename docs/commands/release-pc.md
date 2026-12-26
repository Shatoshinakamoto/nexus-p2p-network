# `scripts/release-pc.ps1`

**Added 2026-11-17.** Windows front end for [`release_app.py`](release-app.md) and [`release.py`](release.md) on the
release PC ([features/desktop-installers.md](../features/desktop-installers.md)).

## Purpose

Runs one release stage for the desktop app and the IDE, and the multi-arch image publish, without the operator typing
a secret on a command line or pasting one anywhere. Secrets are read with `Read-Host -AsSecureString`, set in this
process's environment only while the child that needs them runs, and removed in a `finally` block.

## Synopsis

```
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage build|sign|publish|upload
    [-Root DIR] [-Apps desktop|ide|both] [-DesktopVersion V] [-IdeVersion V]
    [-ImageVersion V] [-Prefix P] [-Images LIST] [-RegistryUser NAME] [-AllowDirty]
```

`-ExecutionPolicy Bypass` applies to this one process only; it does not change the machine's policy.

## Privileges

An ordinary Windows user with Docker Desktop, Python, Node 22, Rust (MSVC) and `gh auth login`. No administrator.

## Stages

| Stage | Secrets asked | What it runs |
|---|---|---|
| `build` | none | `release_app.py build` for each app on `windows` and `linux` |
| `sign` | cosign passphrase | `release_app.py sign` then `verify` for each app |
| `publish` | GHCR token, cosign passphrase | `docker login ghcr.io --password-stdin`, `release.py publish --platforms linux/amd64,linux/arm64`, `sign`, `verify --images`, then `docker logout ghcr.io` |
| `rotate-key` | new cosign passphrase, twice (at least 16 characters) | Renames `%USERPROFILE%\.p2p-ai-release` to `.p2p-ai-release.retired-<UTC stamp>` (never deleted), limits the new folder to the owner and SYSTEM (`icacls`, `/reset` first), runs `release.py keygen` into it, copies the pair to `<BackupDir>\key-<stamp>\` (locked the same way before the copy), and writes the new `cosign.pub` to `docs\files\release-signing-key.pub` for a reviewed commit |
| `delete-test-images` | GHCR token (`delete:packages`) | Deletes the GHCR packages `<prefix name>-<image>` for `-Images`; refuses anything that is not a `p2p-ai-test*` package. **Added 2026-11-17** to remove a test image that was pushed unsigned |
| `upload` | none (gh's own login) | `release_app.py upload` for each app (draft releases; refuses `-AllowDirty`) |

## Parameters

| Parameter | Type | Default | Allowed values | Description |
|---|---|---|---|---|
| `-Stage` | string | required | `build`, `sign`, `publish`, `upload` | The stage to run |
| `-Root` | path | parent of this repository | | Folder with the `P2P-AI` and `P2P-AI-IDE` checkouts side by side |
| `-Apps` | string | `both` | `desktop`, `ide`, `both` | Which apps (build, sign, upload) |
| `-DesktopVersion`, `-IdeVersion` | version | `v0.1.0` | `vX.Y.Z` or `vX.Y.Z-rc.N` | Must match each app's `tauri.conf.json` |
| `-ImageVersion` | version | `v0.1.0-rc.1` | same | publish: the image release version (`dist\<version>`) |
| `-Prefix` | string | `ghcr.io/shatoshinakamoto/p2p-ai-test` | lowercase registry path | publish: image prefix. The `-test` default keeps test pushes off the real image names; use `ghcr.io/shatoshinakamoto/p2p-ai` for a real release |
| `-Images` | comma list | `gateway,node-go` | names from `release.py --images` | publish: which images |
| `-RegistryUser` | string | `Shatoshinakamoto` | GitHub user name | publish: GHCR login name |
| `-BackupDir` | path | `D:\P2P-AI-cosign-backup` | | rotate-key: where the dated backup copy of the new key pair goes |
| `-FromEnv` | switch | off | | Read `COSIGN_PASSWORD` and `GHCR_TOKEN` from the environment (this process, then the current user's) instead of prompting, so a stage runs unattended. For `rotate-key`, `COSIGN_PASSWORD` is the new passphrase (16+ characters) |
| `-AllowDirty` | switch | off | | **TEST RUNS ONLY**: passes `--allow-dirty` (no tag needed). `upload` refuses it |

## Environment variables

**Since 2026-11-17 (Pheonix's choice):** `GHCR_TOKEN` and `COSIGN_PASSWORD` are kept as user environment variables on the
release PC, so release stages can run while the owner is away (`-FromEnv`). **Accepted risk:** any program running as
that Windows user can read them. Mitigations: the token has only the package scopes it needs, the key file stays
encrypted and owner-only, and both should be rotated if the PC is suspected compromised. Remove them with
`[Environment]::SetEnvironmentVariable('GHCR_TOKEN', $null, 'User')` when unattended runs are no longer needed.


Set only inside the script, only while needed: `COSIGN_PASSWORD`, `REGISTRY_USERNAME`, `REGISTRY_PASSWORD`. Never set
them yourself in a shared shell profile.

## Security

Secrets never reach argv, logs or the console (CWE-214, CWE-532); the token goes to Docker on stdin and Docker logs out
afterwards; parameters are allow-list validated (CWE-20, CWE-88); children get argument arrays (CWE-78).

## Exit codes and output

The script stops at the first failing step (`$ErrorActionPreference = 'Stop'`) with a non-zero exit; output is the
children's own output.

## Examples

```powershell
# Unattended test build of all installers (no secrets):
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage build -AllowDirty
# Sign and verify what was built:
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage sign -AllowDirty
# Test multi-arch publish of three images to the -test prefix:
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage publish -AllowDirty -Images gateway,node-go,egress
# Real release, after tagging desktop-v0.1.0 (P2P-AI) and v0.1.0 (P2P-AI-IDE):
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage build
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage sign
powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage upload
```

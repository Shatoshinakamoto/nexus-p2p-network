# Desktop installers: the P2P-AI desktop app and the P2P-AI IDE

**Added 2026-11-17.** Thread "Ship signed installers and releases".

## 1. Overview

The two Tauri apps, the [P2P-AI desktop app](../commands/desktop-app.md) (Node and Gateway views) and the
P2P-AI IDE ([separate repository](https://github.com/Shatoshinakamoto/nexus-p2p-ide)), used to build only a bare
executable (`npm run release`). This adds real installers and a signed release for each:

| Platform | Installers | Built where |
|---|---|---|
| Windows x64 | NSIS setup `.exe` (per-user, no admin) and `.msi` (final versions only; WiX refuses `-rc.N`) | On a Windows PC (MSVC toolchain) |
| Linux x86_64 | `.deb` (Debian, Ubuntu) and `.rpm` (Fedora, RHEL) | In a pinned build container, on any machine with Docker |
| macOS | not yet | Needs a Mac and an Apple Developer ID for signing and notarisation |

Each release folder also has `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES.txt`, a CycloneDX SBOM, a
`BUILD-INFO-<platform>.json`, and a cosign-signed `SHA256SUMS`. The upload goes to a **draft** GitHub release, so
nothing is public until the owner publishes it.

**Code signing choice (Pheonix, 2026-11-17):** the first releases are not Authenticode-signed. Integrity comes
from the cosign signature on `SHA256SUMS`, made with the project key in
[files/release-signing-key.pub](../files/release-signing-key.pub). Windows SmartScreen shows an "unknown
publisher" warning until a certificate is added; `release_app.py build --sign-thumbprint` switches Authenticode
on later without other changes.

The work runs without GitHub Actions minutes: the operator's PC builds and uploads with its own `gh` login.

## 2. How it works

```mermaid
flowchart LR
  T[signed tag on a clean tree] --> N[npm ci + cargo fetch --locked]
  N --> L[third_party_notices.py --check: licence gate]
  L --> W[Windows: tauri build nsis,msi]
  L --> X[Linux: Dockerfile.build.tauri-linux, tauri build deb,rpm]
  W --> C[collect: fixed names, LICENSE, NOTICE, notices, SBOM, BUILD-INFO]
  X --> C
  C --> S[release_app.py sign: SHA256SUMS + cosign bundle]
  S --> V[release_app.py upload: verify, then draft gh release]
```

* [`scripts/release_app.py`](../commands/release-app.md) drives everything. Output goes to
  `dist/apps/<app>/<version>/` in the P2P-AI checkout (git-ignored), for both apps.
* Tags: `desktop-vX.Y.Z` on P2P-AI for the desktop app (the repository's own `vX.Y.Z` tags are the Docker
  release), `vX.Y.Z` on P2P-AI-IDE for the IDE.
* The version in `tauri.conf.json` must equal the tag's version; the script never edits it.
* The licence gate ([third-party-notices](../commands/third-party-notices.md)) runs before every build. The
  notices file is committed next to `tauri.conf.json` and bundled into the app as a resource, with `LICENSE`
  and `NOTICE` (`bundle.resources`, [configuration](../configuration/desktop-app.md)).
* An installer can carry the programs of the [built-in sandbox](native-sandbox.md) (`--native-bin`) and of the
  [benchmark provider](benchmark-desktop-kit.md) (`--bench-kit`, added 2026-12-26). Both are built and checked before, and
  BUILD-INFO records their digests. Without them the app says that the feature is not included.
* Linux builds never use the working tree: the script makes a `git archive` of the release commit, unpacks it
  into a fresh Docker volume, and builds there as UID 10001 in
  [`deploy/Dockerfile.build.tauri-linux`](../../deploy/Dockerfile.build.tauri-linux). The source, Cargo's
  `target/` and the crate cache (volume `p2p-ai-tauri-cargo`) all stay on the Docker host's Linux filesystem;
  only the source tarball goes in and the finished packages come out through a small host folder. On Windows,
  Docker Desktop runs containers in a WSL 2 VM, and cargo working on a bind-mounted Windows folder is very slow
  across that file boundary (WSL shows a "Performance Tip" about cargo on your Windows drives;
  [Microsoft's note](https://learn.microsoft.com/en-us/windows/wsl/filesystems#file-storage-and-performance-across-file-systems)).
  Until 2026-11-21 the build tree and cache were bind-mounted from the host, which caused that warning on the
  release PC.
* Installer names are fixed patterns without spaces (`p2p-ai-ide-v0.1.0-windows-x64-setup.exe`), so they pass
  `release.py`'s `SHA256SUMS` name check.
* `sign` and `verify` reuse [`release.py`](../commands/release.md) (`sign --dir`, `verify --dir`), so the app
  releases use the same key, the same pinned cosign image and the same checks as the Docker release.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A tampered installer on a mirror or in transit | `SHA256SUMS` over every file, cosign-signed with the project key; `upload` verifies before it uploads | SLSA build integrity, NIST SI-7, SSDF PS.2 |
| An installer built from unreviewed code | Clean tree and the release tag at `HEAD` required (`--allow-dirty` only for test builds, with a warning); Linux builds from `git archive` of that commit | NIST CM-2, CM-3, SSDF PS.3 |
| Licence violations shipped to users | Deny-by-default licence allow-list before each build; notices travel inside every installer | NIST SP 800-161 SR-3, SSDF PO.1.3 |
| Untracked or changed dependencies | `npm ci` (lockfile integrity hashes), `cargo --locked`, SBOM per release | SLSA, NIST SR-4, CWE-1357 |
| A compromised build container | Digest-pinned bases, APT snapshot, non-root UID 10001, `--cap-drop ALL`, `no-new-privileges`, only a copy of the source mounted | CIS Docker 4.1, 5.3, 5.25; CWE-494 |
| An accidental public release | Uploads go to a draft; no `--clobber`, so an uploaded asset is never replaced silently | NIST CM-3 |
| Argument or path injection | Version, app, platform, thumbprint and URL allow-lists; argument lists only, no shell | CWE-20, CWE-22, CWE-78, CWE-88 |
| Key or passphrase leaks | `COSIGN_PASSWORD` from the environment only, passed to cosign by name; the key directory must be outside the repository | NIST SP 800-57, CWE-214, CWE-540 |

Per-user NSIS install (`installMode: currentUser`) means the installer never asks for administrator rights
(least privilege, NIST AC-6). The WebView2 runtime is fetched by Microsoft's signed bootstrapper only if it is
missing (Windows 10/11 ship it).

## 4. How to use it

On the Windows PC, from a P2P-AI checkout, with `gh auth login` done, Node 22, Rust with the MSVC toolchain and
Docker Desktop:

```powershell
git tag -s desktop-v0.1.0 -m "P2P-AI desktop app v0.1.0"; git push origin desktop-v0.1.0
python -I scripts\release_app.py build  --app desktop --version v0.1.0 --platform windows
python -I scripts\release_app.py build  --app desktop --version v0.1.0 --platform linux
$env:COSIGN_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText   # PowerShell 7
python -I scripts\release_app.py sign   --app desktop --version v0.1.0
Remove-Item Env:COSIGN_PASSWORD
python -I scripts\release_app.py upload --app desktop --version v0.1.0
```

The IDE is the same with `--app ide --repo D:\path\to\P2P-AI-IDE` on `build`, and the tag `v0.1.0` in the IDE
repository. Then open the draft on GitHub, read the notes, and publish it.

Users check a download with cosign and the project's public key (also in the release notes):

```bash
cosign verify-blob --key release-signing-key.pub --bundle SHA256SUMS.sigstore.json \
  --insecure-ignore-tlog=true SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Tauri CLI / bundler | `@tauri-apps/cli` 2.12.4 (package-lock) | Builds the installers; downloads NSIS and WiX on first Windows use | Not re-checked in this change (no new version); `npm audit` is part of the release gates |
| rust image | `rust:1.93-bookworm@sha256:7c4ae6...` (Tauri 2.12 needs Rust 1.90+; the Rust gateway's 1.88 pin failed on the first PC build) | Linux build toolchain | New pin 2026-11-17; `trivy image` of the builder is pending the next PC run |
| node image | `node:22-bookworm-slim@sha256:5ec23b...` (already used by the sandbox images) | Node for the Linux build | Same pin as the sandbox images |
| syft, cosign | pins in `scripts/release.py` | SBOM, signing | See [release-process.md](release-process.md) section 5 |
| gh CLI | the operator's install | Draft release and upload | The operator's own; not pinned by this project |

No new library dependency. The licence results are in [files/licence-review.md](../files/licence-review.md).

## 6. Limitations and known risks

* **No Authenticode yet** (owner's choice): SmartScreen warns, and Windows cannot show a verified publisher.
  Users must check `SHA256SUMS`. Add a certificate later with `--sign-thumbprint` and `--timestamp-url`.
* **No macOS build** until a Mac and an Apple Developer ID are available.
* **x64 only.** Windows on Arm and Linux arm64 installers are not built yet.
* **The PC is the trusted builder.** A compromised PC can sign a bad release (the same risk as the Docker
  release); signed tags and reviewing the diff between tags are the mitigation.
* **NSIS and WiX downloads.** Tauri fetches them on first use; the bundler checks their hashes, but they come from
  the network on the build machine.
* **The installed desktop app still needs a setup folder** (`deploy/volunteer`) from a checkout or a release
  archive; it is not bundled yet.
* The Linux builder uses Rust 1.93; if a dependency raises its minimum Rust version, bump the pin.

## 7. Troubleshooting

| Error | Fix |
|---|---|
| `tauri.conf.json version is '0.1.0', expected '0.2.0'` | Bump `version` in `tauri.conf.json`, `Cargo.toml` and `package.json` in a reviewed commit, tag that commit |
| `HEAD of ... is not tagged` | `git tag -s desktop-vX.Y.Z` (desktop) or `vX.Y.Z` (IDE) on the release commit |
| `THIRD-PARTY-NOTICES.txt is stale` | A dependency changed: run `python3 -I scripts/third_party_notices.py --app-dir <app>` and commit the file |
| `licence policy failures` | A new dependency has a licence outside the allow-list: replace it, or review it and extend the policy with a SECURITY-LOG entry |
| `--platform windows must run on Windows` | Build the Linux packages with `--platform linux` instead, or run on the Windows PC |
| MSI build fails on a release candidate | Expected: WiX needs a numeric version, so `-rc.N` versions ship the NSIS installer only |
| WSL "Performance Tip: Using an I/O intensive operation like cargo on your Windows drives" during a Linux build | Fixed 2026-11-21: update to a `release_app.py` from that date or later. If it still shows, check that `--cache-dir` is not set to a Windows folder (leave it unset to use the Docker volume) |
| Linux build: `Permission denied` under `/home/builder/.cargo` | The `p2p-ai-tauri-cargo` volume was made by an older builder image. Remove it once (`docker volume rm p2p-ai-tauri-cargo`); the next build recreates it owned by UID 10001 |
| `gh release upload` says an asset exists | The draft already has that file; delete it in the draft on GitHub if you really mean to replace it |

## 8. Test evidence

* Cloud, 2026-11-17: unit tests for `release_app.py`, `third_party_notices.py` and the new `release.py`
  checks; licence gate on both apps; real `tauri build --bundles deb,rpm` of both apps with the new bundle
  settings ([HistoryTest runs](../../HistoryTest/README.md), listed in the CHANGELOG entry of this date).
* PC, 2026-11-17: all eight installers (both apps, Windows and Linux) built and signed, `verify` PASS ([run 2](../../HistoryTest/runs/2026-11-17_194142Z_installers_3017a96/RUN.md)); first run: desktop only
  ([run](../../HistoryTest/runs/2026-11-17_192805Z_installers_728f134/RUN.md)). The draft
  upload still to run (needs the release tags).

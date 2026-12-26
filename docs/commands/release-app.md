# `scripts/release_app.py`

**Added 2026-11-17.** Feature page: [features/desktop-installers.md](../features/desktop-installers.md).

## Purpose

Builds, signs, verifies and uploads the installers of the P2P-AI desktop app (`--app desktop`) and the P2P-AI IDE
(`--app ide`), on the release operator's own machine, without GitHub Actions.

| Subcommand | What it does |
|---|---|
| `build` | Checks the tree and tag, runs `npm ci`, `cargo fetch --locked` and the licence gate, then builds one platform's installers and writes them with `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES.txt`, a CycloneDX SBOM and `BUILD-INFO-<platform>.json` into `dist/apps/<app>/<version>/` |
| `sign` | Writes `SHA256SUMS` over that folder and signs it with cosign (`release.py sign --dir`) |
| `verify` | Checks the signature with a public key, then every file (`release.py verify --dir`) |
| `upload` | Runs `verify`, then creates a **draft** GitHub release for the tag (if there is none) and uploads every file with `gh` |

## Synopsis

```
python3 -I scripts/release_app.py build  --app desktop|ide --version V --platform windows|linux
                                         [--repo DIR] [--sign-thumbprint HEX --timestamp-url URL]
                                         [--cache-dir DIR] [--native-bin DIR] [--bench-kit DIR]
                                         [--allow-dirty]
python3 -I scripts/release_app.py sign   --app desktop|ide --version V [--key-dir DIR]
python3 -I scripts/release_app.py verify --app desktop|ide --version V [--public-key FILE]
python3 -I scripts/release_app.py upload --app desktop|ide --version V [--public-key FILE]
```

Run from the root of a P2P-AI checkout (`python` instead of `python3` on Windows).

## Privileges

An ordinary user. No administrator rights or `sudo`: the Windows installer is per-user, the Linux build runs in
Docker (Docker group or Docker Desktop) as UID 10001. `upload` uses the operator's `gh auth login`, which needs
write access to the repository's releases.

## Options

| Option | Subcommands | Argument | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `--app` | all | name | required | `desktop`, `ide` | Which app. `desktop` is `P2P-AI-Desktop/app` in this repository; `ide` is `app/` in the IDE repository |
| `--version` | all | version | required | `vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-rc.N` | Must equal `tauri.conf.json`'s `version` with a leading `v`. Tag: `desktop-<version>` (desktop) or `<version>` (IDE) |
| `--platform` | build | name | required | `windows`, `linux` | `windows` runs on Windows only and builds NSIS (and MSI for final versions). `linux` builds `.deb` and `.rpm` in the builder container on any Docker host |
| `--repo` | build | path | none | a P2P-AI-IDE checkout | Required for `--app ide`; ignored for `desktop` |
| `--sign-thumbprint` | build | 40 hex characters | none (unsigned) | a code-signing certificate in the Windows certificate store | Authenticode-signs the app and installers through Tauri's bundler (signtool, SHA-256). Windows only. The private key stays in the store or token |
| `--timestamp-url` | build | https URL | none | the CA's RFC 3161 server | Required with `--sign-thumbprint`, so signatures stay valid after the certificate expires |
| `--cache-dir` | build | path | none: the Docker volume `p2p-ai-tauri-cargo` | a writable folder | Host folder for the Linux builder's crate cache (public crate sources only). Leave it unset on Windows: a Windows folder is bind-mounted across the WSL 2 file boundary and makes cargo very slow. Before 2026-11-21 the default was the host folder `~/.cache/p2p-ai-tauri-cargo`, which can be deleted |
| `--native-bin` | build | path | none (the installer carries no native programs) | a folder from `scripts/native_bin.py build` on the target OS | Desktop only. Ships `p2pnode`, `p2psandbox`, `p2p-nativebox` and their `SHA256SUMS` as the resource `native-bin/` for the Built-in sandbox engine. The folder must hold exactly those files with matching hashes or the build stops. On Windows it is staged in `P2P-AI-Desktop/app/src-tauri/native-bin/` (git-ignored); on Linux it goes into the builder container through its I/O folder. The hashes are recorded under `native_bin` in BUILD-INFO |
| `--bench-kit` | build | path | none (the app says that the benchmark provider is not included) | a folder from [`scripts/bench_kit.py build`](bench-kit.md) on the target OS | Desktop only, added 2026-12-26. Ships the benchmark provider as the resource folder `bench-kit/`; it adds about 150 MB before compression. The folder is checked like `bench_kit.py verify` does. A kit that is a test build needs `--allow-dirty`. It is staged like `--native-bin`; both can be given. BUILD-INFO gets its `KIT.json` and the digest of its `SHA256SUMS` under `bench_kit` |
| `--allow-dirty` | build | none | off | | **TEST BUILDS ONLY.** Allows uncommitted changes and a missing tag, with a warning. Never upload such a build |
| `--key-dir` | sign | path | `~/.p2p-ai-release` | outside the repository | Holds `cosign.key` |
| `--public-key` | verify, upload | path | `docs/files/release-signing-key.pub` | a cosign public key | The key the signature is checked against |

Dangerous flags: `--allow-dirty` (an untraceable build). Never add `gh release upload --clobber` by hand to replace
files of a published release; make a new version instead.

## Environment variables

| Name | Used by | Description |
|---|---|---|
| `COSIGN_PASSWORD` | sign | Passphrase of the encrypted cosign key, at least 16 characters. Environment only; passed to cosign by name, never printed (CWE-214, CWE-532) |
| `P2P_CONTAINER_ENGINE` | build | `auto`, `docker` or `podman` (default `auto`, [features/container-engines.md](../features/container-engines.md)). The Linux installer build, its volumes and the builder image follow it. Other values are refused |
| `RUSTUP_TOOLCHAIN` | build (windows) | Defaults to `stable-x86_64-pc-windows-msvc` when unset |
| `GH_TOKEN` / gh's own login | upload | Read by `gh`, never by the script |

## Output

`dist/apps/<app>/<version>/`:

| File | What |
|---|---|
| `<slug>-<version>-windows-x64-setup.exe`, `<slug>-<version>-windows-x64.msi` | Windows installers |
| `<slug>-<version>-linux-amd64.deb`, `<slug>-<version>-linux-x86_64.rpm` | Linux packages |
| `<slug>-<version>.cdx.json` | CycloneDX SBOM of the locked dependencies (syft over the lockfiles) |
| `BUILD-INFO-<platform>.json` | Commit, tag, installers, toolchain, builder image id, whether Authenticode was used, whether it was a test build, the built-in sandbox programs (`native_bin`) and the benchmark kit (`bench_kit`) |
| `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES.txt` | Licence texts |
| `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `cosign.pub` | After `sign` |

`<slug>` is `p2p-ai-desktop` or `p2p-ai-ide`.

## Exit codes

`0` success, `1` a step failed (the message says which; no secrets are printed), `2` usage error.

## Examples

Basic, a test build of the Linux packages from a working tree:

```bash
python3 -I scripts/release_app.py build --app desktop --version v0.1.0 --platform linux --allow-dirty
```

Common, a full desktop release on the Windows PC (see the feature page for the passphrase prompt):

```powershell
python -I scripts\release_app.py build  --app desktop --version v0.1.0 --platform windows
python -I scripts\release_app.py build  --app desktop --version v0.1.0 --platform linux
python -I scripts\release_app.py sign   --app desktop --version v0.1.0
python -I scripts\release_app.py upload --app desktop --version v0.1.0
```

Advanced, an Authenticode-signed IDE build:

```powershell
python -I scripts\release_app.py build --app ide --repo D:\src\P2P-AI-IDE --version v0.2.0 --platform windows `
  --sign-thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 --timestamp-url https://timestamp.example-ca.com
```

## Troubleshooting

See [features/desktop-installers.md](../features/desktop-installers.md#7-troubleshooting).

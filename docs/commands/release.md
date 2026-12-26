# `scripts/release.py`

## Purpose

Builds, describes, signs and verifies a P2P-AI release, so that anyone with the project's public
key can check that the images and files they got are the ones the maintainer released.

| Subcommand | What it does |
|---|---|
| `keygen` | Creates the cosign key pair once: `cosign.key` (encrypted with `COSIGN_PASSWORD`) and `cosign.pub`. |
| `build` | Builds the release images from a clean checkout at the release tag, with OCI labels, tagged `<prefix>-<image>:<version>`. |
| `package` | Writes `dist/<version>/`: each image as a `docker save` tarball, an SPDX and a CycloneDX SBOM per image, the source archive, and `images.txt`. |
| `scan` | Scans each saved image tarball with trivy. Writes a JSON report of every finding per image to `scan/`, and fails when a fixable HIGH or CRITICAL finding is present (the CI gate). |
| `publish` | Optional. Pushes the images to a registry, signs each pushed digest with cosign and attaches its SPDX SBOM as a signed attestation. Writes `published.txt`. With `--platforms linux/amd64,linux/arm64` (since 2026-11-17) it builds and pushes multi-arch images with buildx instead, signs the index and every manifest (`cosign sign --recursive`), and attaches a cosign-signed SLSA provenance and SPDX SBOM to each platform manifest (BuildKit's own `--provenance mode=max` and `--sbom` documents, saved under `provenance/` and `sbom/`). Also writes `published-platforms.txt`. |
| `manifest` | After `publish`, before `sign`: runs `deploy/probe-platform.sh` inside each published sandbox image (no network, read-only, no capabilities), keeps the OS and toolchains it reports, adds the published digest, and writes `toolchain-manifest.json` plus its cosign bundle `toolchain-manifest.sigstore.json` into `dist/<version>/`. It checks its own result with the public key alone. A gateway that pins `cosign.pub` uses it to label runners of these images ([features/toolchain-manifests.md](../features/toolchain-manifests.md)). A strange value in the probe's output stops the step; nothing is dropped silently. |
| `products` | After `publish`: writes `products/p2p-ai-peer-node-<version>.tar.gz` and `products/p2p-ai-peer-gateway-<version>.tar.gz` and `products/p2p-ai-everything-<version>.tar.gz` (single-host stack with local HTTPS, [features/everything-bundle.md](../features/everything-bundle.md)), each with its product's files from the release commit, its images pinned to the published digests (`RELEASE-IMAGES.env`) and the start commands (`README-RELEASE.txt`). Reproducible. See [features/release-products.md](../features/release-products.md). |
| `binaries` | Cross-compiles the Go gateway, federation hub, node and sandbox runner (static, `CGO_ENABLED=0`, reproducible) in the digest-pinned golang container from the release commit. Writes `binaries/p2p-ai-<version>-<os>-<arch>.tar.gz` (`.zip` for Windows) for linux, windows and darwin on amd64 and arm64. The sandbox runner is Linux only. Run before `sign`. |
| `sign` | Writes `SHA256SUMS` over every file in `dist/<version>/` (or `--dir`, a folder inside `dist/`) and signs it (`SHA256SUMS.sigstore.json`). |
| `verify` | Checks the signature on `SHA256SUMS` with a public key, then every file it lists; with `--images` also the registry signatures and attestations (and, for a multi-arch release, the provenance and SBOM attestation of every platform). |

The whole procedure, with the tests to run first, is in
[features/release-process.md](../features/release-process.md).

## Synopsis

```
python3 -I scripts/release.py keygen  [--key-dir DIR]
python3 -I scripts/release.py build   --version V [--images LIST] [--prefix P] [--allow-dirty]
python3 -I scripts/release.py package --version V [--images LIST] [--prefix P] [--allow-dirty]
python3 -I scripts/release.py scan    --version V [--images LIST] [--cache-dir DIR]
python3 -I scripts/release.py publish --version V --prefix REGISTRY/OWNER/p2p-ai [--images LIST] [--key-dir DIR] [--tlog] [--platforms LIST] [--allow-dirty]
python3 -I scripts/release.py manifest --version V [--prefix P] [--key-dir DIR] [--tlog] [--allow-dirty]
python3 -I scripts/release.py products --version V [--products LIST] [--allow-dirty]
python3 -I scripts/release.py binaries --version V [--targets LIST] [--cache-dir DIR] [--allow-dirty]
python3 -I scripts/release.py sign    --version V [--key-dir DIR] [--dir DIR] [--tlog]
python3 -I scripts/release.py verify  --version V --public-key FILE [--dir DIR] [--images] [--tlog]
```

Run it from the repository root on Windows, macOS or Linux (`python` instead of `python3` on
Windows). Host tools: Python 3.9+, git and docker. cosign and syft run as containers pinned by
digest, so nothing else is installed.

## Privileges

An ordinary user with access to the Docker daemon (the `docker` group, Docker Desktop, or rootless
Docker/Podman). No `sudo`. `publish` needs a registry token with push rights.

## Options

| Option | Subcommands | Argument | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `--version` | all but keygen | version | required | `vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-rc.N` (numbers up to 4 digits, no leading zeros) | Release version. `build`, `package` and `publish` require `HEAD` to carry this git tag. |
| `--images` | build, package, scan, publish | comma list | all | `gateway`, `gateway-python`, `gateway-rust`, `gateway-typescript`, `node-python`, `node-go`, `node-rust`, `node-typescript`, `node-cpp`, `web`, `ingress`, `egress` (the peer node's gateway relay and the web egress proxy, since 2026-11-12), `sandbox`, `sandbox-dev-core-debian12`, `sandbox-dev-core-ubi9`, `sandbox-dev-core-ubuntu2604` | Subset of the release images. |
| `--prefix` | build, package, publish, manifest | image name prefix | `p2p-ai` | lowercase registry/repository path, for example `ghcr.io/shatoshinakamoto/p2p-ai` | Images are tagged `<prefix>-<image>:<version>`. `publish` needs one that names a registry. Use the same prefix for build, package and publish. |
| `--allow-dirty` | build, package, publish, manifest, products | none | off | | **TEST RUNS ONLY.** Allows uncommitted changes and a missing tag, and prints a warning. Never publish a release built with it: it cannot be traced to a reviewed commit. |
| `--targets` | binaries | comma list | all six | `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64` | Which OS/architecture archives to build. Anything else is refused before the build starts. |
| `--cache-dir` | binaries | path | `~/.cache/p2p-ai-gocache`; on Windows the Docker volume `p2p-ai-gocache` | | Go module and build cache, mounted read-write into the build container so repeat builds skip downloads. Holds only public module code. On Windows the default is a Docker volume (since 2026-11-21): Docker Desktop runs the container in a WSL 2 VM, and a cache on a Windows drive is slow there. Setting `--cache-dir` on Windows brings back that slow path |
| `--products` | products | comma list | all | `peer-node`, `peer-gateway`, `everything` | Which product archives to write. A product whose images were not published is an error; node languages that were not published are left out of the peer-node archive with a note. |
| `--cache-dir` | scan | directory | `~/.cache/p2p-ai-trivy` | any writable directory | trivy's vulnerability database cache, reused between runs. |
| `--key-dir` | keygen, publish, manifest, sign | directory | `~/.p2p-ai-release` | must be outside the repository | Holds `cosign.key` and `cosign.pub`. The script refuses a directory inside the repository, so the key cannot be committed by mistake (CWE-540). |
| `--platforms` | publish | comma list | none (push the local single-arch build) | `linux/amd64`, `linux/arm64` | **Added 2026-11-17.** Multi-arch publish: `docker buildx build --push` on a `docker-container` builder named `p2p-ai-release` (created once), with BuildKit SLSA provenance (`mode=max`) and SBOM attestations, then cosign signs and attests each platform. Other platforms are built through QEMU emulation, which is slow for the Rust and C++ images. Every base image pin must be a multi-arch index digest, and the Ubuntu-based images do not build for arm64 yet (`apt-install-pinned.sh` does not rewrite `ports.ubuntu.com`). Provenance `mode=max` records build arguments: never pass a secret as a build argument |
| `--dir` | sign | folder | `dist/<version>` | a folder inside this repository's `dist/` | **Added 2026-11-17.** Sign another release folder, e.g. `dist/apps/desktop/v0.1.0` for [`release_app.py`](release-app.md). A folder outside `dist/` is refused (CWE-22) |
| `--tlog` | publish, manifest, sign, verify | none | off | | Also record signatures in the public Rekor transparency log (and, in verify, require them). Off by default because a private project's artifact hashes and public key would become public. Turn it on for public releases: it gives users an independent, timestamped record of every signature. |
| `--public-key` | verify | file | required | | The project's `cosign.pub`, obtained from a trusted place (see "Distributing the public key"). |
| `--dir` | verify | directory | `dist/<version>` | | Where the downloaded release is. |
| `--images` (verify) | verify | none | off | | Also verify `cosign verify` and `cosign verify-attestation --type spdxjson` for every digest in `published.txt` (needs network access to the registry). For a multi-arch release (`published-platforms.txt`), the index is checked for its signature and each platform manifest for its provenance and SBOM attestations. |

### Environment variables

| Variable | Used by | Secret | Description |
|---|---|---|---|
| `COSIGN_PASSWORD` | keygen, publish, sign | **yes** | Passphrase of `cosign.key`, at least 16 characters. Passed to the cosign container by name only (`-e COSIGN_PASSWORD`), so its value is not in any command line or `docker inspect` output. Keep it in a password manager; set it in the shell only for the signing session. |
| `REGISTRY_USERNAME`, `REGISTRY_PASSWORD` | publish; verify `--images` (optional) | **yes** (password) | Registry account and token with push rights (for GHCR, a token with `write:packages`). `verify --images` uses them, when set, to pull private packages (new GHCR packages are private); public images verify without them. Written to a private temporary Docker config (0600, deleted afterwards) that only the cosign container reads. `docker push` uses your normal `docker login`. |
| `P2P_CONTAINER_ENGINE` | build, package, scan, sign, verify (not publish) | no | `auto` (default), `docker` or `podman` ([features/container-engines.md](../features/container-engines.md)). Image builds, saves and the tool containers use this engine; rootless Podman adds `--userns=keep-id` instead of `--user uid:gid`. `publish` needs Docker (buildx) and stops with a message on Podman. Other values are refused (CWE-88). |
| `SOURCE_DATE_EPOCH` | build (set by the script) | no | The commit time, so the images' creation time comes from the source, not the build clock. |

### Third-party tools used

| Tool | Pinned image | Used for | Flags the script uses | Docs |
|---|---|---|---|---|
| cosign v3.1.3 (built 2026-08-05) | `ghcr.io/sigstore/cosign/cosign@sha256:9e5c2f2e...` | key pair, `sign-blob`, `verify-blob`, `sign`, `attest`, `verify`, `verify-attestation` | `--key`, `--bundle`, `--yes`, `--use-signing-config=false` + `--tlog-upload=false` (offline signing), `--insecure-ignore-tlog=true` (offline verify), `--type spdxjson`, `--predicate`, `--output-key-prefix` | [docs.sigstore.dev](https://docs.sigstore.dev/cosign/) |
| trivy 0.76.1 (the release CI pins) | `ghcr.io/aquasecurity/trivy@sha256:790fd66d...` | vulnerability scan of each tarball | `image --input`, `--scanners vuln`, `--format json --output`, `--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`, `--cache-dir`, `--skip-db-update` | [trivy.dev](https://trivy.dev/) |
| syft v1.55.0 (built 2026-10-19) | `ghcr.io/anchore/syft@sha256:4cc92b64...` | SBOMs from the saved image tarballs | `scan docker-archive:...`, `-o spdx-json=...`, `-o cyclonedx-json=...`, `--quiet` | [github.com/anchore/syft](https://github.com/anchore/syft) |
| docker or podman | host | build, save, push (Docker only), run the tool containers | `build -f -t --label`, `image save -o`, `push`, `run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --network none --mount` | [docs.docker.com](https://docs.docker.com/reference/cli/docker/) |

Flags to be careful with: `--insecure-ignore-tlog=true` is only safe because the bundle was made
without a log entry and the verifier trusts the public key itself; the script adds it only when
`--tlog` is off. Never pass `--allow-insecure-registry`/`--allow-http-registry` to cosign for a
real release.

## How it is secure

* **Integrity of everything shipped** (SLSA, NIST SP 800-218 PS.2/PS.3): `SHA256SUMS` covers every
  image tarball, SBOM and the source archive, and is signed; one signature check plus hash checks
  prove nothing was changed.
* **Traceability** (NIST CM-2, CM-3): `build`, `package` and `publish` refuse a dirty tree or a
  `HEAD` without the release tag; the images carry the commit (`org.opencontainers.image.revision`)
  and version labels; `images.txt` records each image id.
* **Key protection** (NIST SP 800-57, CWE-321, CWE-798): the private key is encrypted with a
  passphrase of 16+ characters, lives outside the repository (refused inside it, owner-only on
  POSIX), is mounted read-only into cosign, and neither it nor the passphrase is ever printed.
* **Tool supply chain** (CWE-494): cosign, syft and trivy are pinned by digest; cosign and syft were
  built more than two weeks before they were pinned, and trivy is the release CI already pins.
* **Least privilege for tools** (CIS Docker 5.3, 5.12, 5.25): every tool container drops all
  capabilities, cannot gain privileges, has a read-only root, a 2 GiB memory and 256-process
  limit, `--network none` unless it must reach a registry, and sees only the directories it needs.
  syft and trivy read the saved tarball, never the Docker socket; trivy has network access only
  to download its vulnerability database.
* **Untrusted downloads** (CWE-22): `verify` checks the signature before trusting `SHA256SUMS`, and
  every file name in it must be a plain relative path (no `..`, no absolute or drive paths).
* **No shell** (CWE-78), allow-listed versions, prefixes and image names (CWE-88).

## Distributing the public key

`cosign.pub` is not secret, but users must get it from somewhere other than the release they are
checking (otherwise an attacker who replaces the release replaces the key too). Commit it to the
repository once (for example `docs/files/release-signing-key.pub`, see
[features/release-process.md](../features/release-process.md)), and publish its SHA-256 in the
README. `sign` copies it next to the release only as a convenience.

## Output

`dist/<version>/` (git-ignored):

```
images/<image>.tar          docker save of each image (load with: docker load -i images/gateway.tar)
sbom/<image>.spdx.json      SPDX 2.3 SBOM
sbom/<image>.cdx.json       CycloneDX SBOM
scan/<image>.trivy.json     trivy report, every severity (from `scan`)
p2p-ai-<version>-src.tar.gz git archive of the tagged commit
images.txt                  name, tag, image id per image
published.txt               (publish only) name and registry digest per image
products/p2p-ai-peer-node-<version>.tar.gz     (products) deploy/peer-node, LICENSE, NOTICE, RELEASE-IMAGES.env, README-RELEASE.txt
products/p2p-ai-peer-gateway-<version>.tar.gz  (products) deploy/gateway, deploy/generate_env.py, LICENSE, NOTICE, the same two files
binaries/p2p-ai-<version>-<os>-<arch>.tar.gz   (binaries) bin/gateway, federation-hub, p2pnode, p2preach (+ p2psandbox on linux), LICENSE, NOTICE, README-BINARIES.txt; .zip with .exe files for windows
SHA256SUMS                  sha256sum format, every file above
SHA256SUMS.sigstore.json    cosign bundle: signature over SHA256SUMS
cosign.pub                  copy of the public key (convenience only)
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success (verify: signature and every hash match) |
| 1 | a step failed (message on stderr: the failing command and its last stderr lines, never secrets) |
| 2 | usage error (argparse) |

## Examples

Test run without a tag (never publish this):

```bash
export COSIGN_PASSWORD='use-a-long-random-passphrase'   # PowerShell: $env:COSIGN_PASSWORD = '...'
python3 -I scripts/release.py keygen --key-dir ~/p2p-test-keys
python3 -I scripts/release.py build   --version v0.0.0-rc.1 --images gateway,ingress --allow-dirty
python3 -I scripts/release.py package --version v0.0.0-rc.1 --images gateway,ingress --allow-dirty
python3 -I scripts/release.py scan    --version v0.0.0-rc.1 --images gateway,ingress
python3 -I scripts/release.py sign    --version v0.0.0-rc.1 --key-dir ~/p2p-test-keys
python3 -I scripts/release.py verify  --version v0.0.0-rc.1 --public-key ~/p2p-test-keys/cosign.pub
```

A real release (after the gates in the release procedure):

```bash
git tag -s v1.0.0 -m "P2P-AI v1.0.0" && git push origin v1.0.0
python3 -I scripts/release.py build   --version v1.0.0 --prefix ghcr.io/shatoshinakamoto/p2p-ai
python3 -I scripts/release.py package --version v1.0.0 --prefix ghcr.io/shatoshinakamoto/p2p-ai
python3 -I scripts/release.py scan    --version v1.0.0
REGISTRY_USERNAME=... REGISTRY_PASSWORD=... \
python3 -I scripts/release.py publish --version v1.0.0 --prefix ghcr.io/shatoshinakamoto/p2p-ai
python3 -I scripts/release.py products --version v1.0.0
python3 -I scripts/release.py sign    --version v1.0.0
python3 -I scripts/release.py verify  --version v1.0.0 --public-key docs/files/release-signing-key.pub --images
```

What a user runs after downloading a release into a folder:

```bash
python3 -I scripts/release.py verify --version v1.0.0 --dir ./p2p-ai-v1.0.0 --public-key release-signing-key.pub
docker load -i ./p2p-ai-v1.0.0/images/gateway.tar
```

Or with cosign alone, without this repository:

```bash
cosign verify-blob --key release-signing-key.pub --bundle SHA256SUMS.sigstore.json --insecure-ignore-tlog=true SHA256SUMS
sha256sum -c SHA256SUMS
cosign verify --key release-signing-key.pub --insecure-ignore-tlog=true ghcr.io/shatoshinakamoto/p2p-ai-gateway@sha256:<digest>
```

## Updating the tool images

1. Pick a release that is at least two weeks old.
2. Find its multi-arch digest: `docker buildx imagetools inspect ghcr.io/anchore/syft:vX.Y.Z`
   (the `Digest:` line), and check its age: `docker image inspect --format '{{.Created}}'` (syft),
   or `docker run --rm <image> version` (cosign prints its `BuildDate`).
3. Update `TOOL_IMAGES` in `scripts/release.py` and the table above, run the test run from the
   examples, and add a `docs/SECURITY-LOG.md` entry.

## Limitations

* `binaries` executables are signed through `SHA256SUMS` only. They carry no Authenticode signature
  and no Apple notarization, so Windows SmartScreen and macOS Gatekeeper warn on first start; users
  verify them with `release.py verify` instead. Only the Go programs are built (the other
  gateways and nodes ship as images). The sandbox runner is Linux only. `binaries` needs network
  access in the build container for Go modules.
* `publish` and `verify --images` have not been run against a real registry yet (no registry
  account was used in testing; see the CHANGELOG entry). The offline path (build, package, sign,
  verify) was tested end to end on Docker Desktop for Windows.
* The images are single-architecture (the builder's). Multi-arch needs `docker buildx` with
  `--platform` and is a later step.
* Builds are not bit-for-bit reproducible yet (package installs at build time; see the OS package
  pinning work in [MASTER-TODO.md](../MASTER-TODO.md) section 9).
* No SLSA provenance attestation yet; the OCI labels and signed checksums are the provenance today.
* Windows: the key directory gets no ACL from the script; restrict it to your account.
  Do it on the empty folder, before the keys are put in.

  Command Prompt:

  ```bat
  icacls <dir> /reset /t
  icacls <dir> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"
  icacls <dir>
  ```

  PowerShell (it does not fill in `%USERNAME%`, and the braces are needed):

  ```powershell
  icacls <dir> /reset /t
  icacls <dir> /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F"
  icacls <dir>
  ```

  The last command may list only your account.

## Troubleshooting

* `error: HEAD is not tagged v1.0.0`: tag the reviewed commit (`git tag -s v1.0.0`), or use
  `--allow-dirty` for a test run only.
* `set COSIGN_PASSWORD (at least 16 characters)`: export it in the same shell.
* `Error: --tlog-upload=false is not supported with --signing-config`: an older copy of this
  script with cosign v3; update the script (it passes `--use-signing-config=false`).
* `invalid signature when validating ASN.1 encoded signature` in verify: wrong public key, or
  `SHA256SUMS` was changed after signing. Do not use the release.
* `FAIL images/<x>.tar`: that file was changed or truncated (re-download it).
* syft or cosign `permission denied` on Linux: the output directory must be writable by your
  user; the containers run as your UID.

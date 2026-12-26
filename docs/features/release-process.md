# Release process: manual test gates and signed releases

## 1. Overview

How to test and release P2P-AI by hand, on the maintainer's own machine. It was written while GitHub
Actions did not run (2026-11-02 to 2026-12-16); since 2026-12-17 a **pre-release** is built by GitHub from its
tag, see [section 4.5d](#45d-a-pre-release-that-github-builds-from-its-tag-since-2026-12-17). The way by hand replaces the CI pipeline step for step, so a release
made this way has the same gates as one made by CI, plus signatures: every image, SBOM and the
source archive are covered by a cosign-signed `SHA256SUMS`, and published images are signed in
the registry with their SBOM attached.

Tools: [scripts/release.py](../commands/release.md) (build, package, scan, publish, sign, verify),
[scripts/p2p.py](../commands/p2p-docker-smoke.md) (Docker integration),
[scripts/compose-hardening-check.py](../commands/compose-hardening-check.md) (container hardening).

## 2. How it works

```mermaid
flowchart LR
  A[merged main] --> B[G0 static and unit]
  B --> C[secret and dependency scans]
  C --> D[Docker gates: docker-p2p x5, deploy smoke on/off, hardening --running]
  D --> E[git tag -s vX.Y.Z]
  E --> F[release.py build + package]
  F --> G[release.py scan: trivy gate]
  G --> H[release.py publish: push, cosign sign + SBOM attest]
  H --> I[release.py sign: SHA256SUMS + signature]
  I --> J[release.py verify]
  J --> K[GitHub release: upload dist/vX.Y.Z]
```

Any failed step stops the release. Results are recorded in the evidence format of
[NEXT_TODO.md](../../NEXT_TODO.md) section 10 (one block per gate) in the release's CHANGELOG
entry, or in the PR body for a PR run.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A release built from unreviewed or local changes | `build`/`package`/`publish` refuse a dirty tree and a `HEAD` without the release tag; tags are signed (`git tag -s`) | NIST CM-2, CM-3; SSDF PS.3 |
| Tampered images or files after the build (mirror, download, registry) | Signed `SHA256SUMS` over every file; cosign signatures on registry digests; users verify with a key they got separately | SLSA build integrity; NIST SI-7; SSDF PS.2 |
| Unknown components in images | SPDX and CycloneDX SBOM per image, signed with the release and attached to the image | NIST SP 800-161, EO 14028 SBOM; SSDF PS.3.2 |
| Shipping known vulnerabilities | trivy gate on the exact tarballs released; full reports shipped in `scan/` | NIST RA-5, SI-2; SSDF RV.1 |
| Stolen signing key | Encrypted key (16+ character passphrase) outside the repo; passphrase only in the environment; key rotation procedure (section 6) | NIST SP 800-57; CWE-321, CWE-798 |
| Secrets in the release | gitleaks over the full history before tagging | CWE-540, CWE-798 |
| Weakened containers | `compose-hardening-check.py` static and `--running` gates | CIS Docker 5.x |

Writing and following this procedure does not by itself make a release compliant with any
framework; that needs an assessment.

## 4. How to use it

All commands run from a clean clone of `main` at the commit to release. On Windows use `python`
and PowerShell syntax for variables. Never run the Docker gates in the folder of your everyday
development stack: use a separate clone (the stacks use unique project names and ephemeral ports,
but a separate clone keeps your `.env` and volumes out of it).

### 4.1 Before testing

1. Every PR for the release is merged; `git pull`; `git status` is clean.
2. `git grep -nE '^(<<<<<<< |=======$|>>>>>>> )'` prints nothing (no merge markers).
3. Pick the version (`vMAJOR.MINOR.PATCH`, or `-rc.N` for a candidate) and write its
   `docs/CHANGELOG.md` section.
4. Move the OS package snapshot to a recent date, so the images get the distributions' security
   fixes, and commit it through a PR like any change
   ([files/os-package-pinning.md](../files/os-package-pinning.md)):
   `python3 -I scripts/check-dockerfile-pins.py --bump-snapshot <YYYYmmdd>T000000Z`.
   The scan in 4.5 shows whether the date was recent enough.
5. Move the base image digests (`FROM ...@sha256:`), by merging the open Dependabot digest PRs or
   looking up the current digest of each pinned tag. The snapshot only updates packages from the
   Debian and Ubuntu archives; packages inside the Alpine and language base images (for example
   Alpine's `zlib`) change only when the digest moves. A digest change needs a scan and a
   SECURITY-LOG note, like any base image change
   ([files/image-vulnerability-review.md](../files/image-vulnerability-review.md)).
   Dependabot's base-image PRs carry digest and patch updates only (`.github/dependabot.yml`
   ignores major and minor tag lines). Moving a tag line (a new Node, Rust, Python, Alpine or
   Ubuntu release) is the component owner's change, made with that component's tests, and is
   not part of this step. The current digest of a tag can be read without pulling:
   `docker buildx imagetools inspect <image>:<tag>` or the Docker Hub tags API.

### 4.2 G0: static and unit gates (what CI's `lint`, `component-*` and `security` jobs did)

```bash
python3 scripts/p2p.py test                      # every component's unit tests (or scripts/test-all.ps1)
python3 -I scripts/test_compose_hardening_check.py
python3 -I scripts/test_release.py
python3 -I scripts/test_p2p_network_check.py
python3 -I scripts/test_check_dockerfile_pins.py
python3 -I scripts/check-dockerfile-pins.py      # digests, snapshot-pinned OS packages, hashed locks
python3 -I scripts/compose-hardening-check.py --placeholders -f docker-compose.yml \
  --profile p2p-node --profile p2p-test --profile test --profile cache --profile direct-ollama --profile init \
  --profile postgres
python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/compose.yml --profile test
python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/peer-node/compose.yml --profile init
python3 -I scripts/compose-hardening-check.py --placeholders --allow-public-ports -f deploy/gateway/compose.yml
```

### 4.3 Secret and dependency scans

Secret scan of the whole history with the same gitleaks release CI pins, run as a container
(read-only mount, no network):

```bash
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only \
  --mount type=bind,source="$PWD",target=/repo,readonly \
  ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  git /repo --config /repo/.gitleaks.toml --redact --exit-code 1
```

(PowerShell: `--mount "type=bind,source=$PWD,target=/repo,readonly"`.) Tested on Docker Desktop
for Windows on 2026-11-08: it scans the 393 commits in about 5 seconds.

**Known state (2026-11-08): this gate fails with 5 findings**, all `generic-api-key` in `.env`
lines 1, 2, 3, 5 and 6 of commit `3a6d2fd`: the development secrets that commit added (SECURITY-LOG
2026-11-07). Nothing else is found. To pass the gate: rotate those values first (the SECURITY-LOG
entry says how), then add exactly those five fingerprints
(`3a6d2fd<full sha>:.env:generic-api-key:<line>`, printed by gitleaks with `--report-format json`)
to a `.gitleaksignore` file in a reviewed PR, with a SECURITY-LOG entry stating they were rotated.
Never ignore a finding that was not rotated.

Dependency audits (each must report no unfixed HIGH or CRITICAL issue in production
dependencies; record accepted moderate findings):

```bash
(cd P2P-AI-Web/TypeScript && npm audit --omit=dev)
(cd decentralized/gateway-core && npm audit --omit=dev)
(cd P2P-AI-Nodes/TypeScript && npm audit --omit=dev)
(cd P2P-AI-Gateways/Go && govulncheck ./...)
(cd P2P-AI-Nodes/Go && govulncheck ./...)
(cd P2P-AI-Nodes/Rust && cargo audit)
pip-audit -r deploy/requirements/node.txt
```

### 4.4 Docker gates (what CI's `component-stack`, `compose-smoke` and P2P jobs did)

```bash
for lang in python go rust typescript cpp; do
  python3 scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang "$lang"   # expect 0 FAIL
done
python3 deploy/generate_env.py
for lang in python go rust typescript cpp; do
  for approval in false true; do
    NODE_LANG=$lang GATEWAY_NODE_REQUIRE_APPROVAL=$approval \
      docker compose -p "p2p-rel-$lang-$approval" -f deploy/compose.yml --env-file deploy/.env up --build --wait
    python3 -I scripts/compose-hardening-check.py --running "p2p-rel-$lang-$approval"
    NODE_LANG=$lang GATEWAY_NODE_REQUIRE_APPROVAL=$approval \
      docker compose -p "p2p-rel-$lang-$approval" -f deploy/compose.yml --env-file deploy/.env --profile test run --rm smoke
    docker compose -p "p2p-rel-$lang-$approval" -f deploy/compose.yml --env-file deploy/.env --profile test down --volumes
  done
done
```

`deploy/compose.yml` publishes `127.0.0.1:8080`. If your own stack holds that port, add an
override file that resets the gateway's `ports` (`ports: !reset []`); the smoke does not need it.
While a `docker-p2p` run is up, also run `compose-hardening-check.py --running <its project>` (the
project name is printed at the start: `p2p-ai-p2p-<hex>`).

Expected results today: `docker-p2p` 193 PASS / 0 FAIL per node language; deploy smoke 11/11
with approval off and 16/16 with approval on; hardening check 0 failed.

### 4.5 Build, scan, publish, sign, verify

One-time setup (keep the key and passphrase in a password manager; back up `cosign.key` offline):

```bash
export COSIGN_PASSWORD='<long random passphrase>'
python3 -I scripts/release.py keygen             # ~/.p2p-ai-release/cosign.key + cosign.pub
cp ~/.p2p-ai-release/cosign.pub docs/files/release-signing-key.pub   # commit it via a PR once
```

Each release:

```bash
git tag -s v1.0.0 -m "P2P-AI v1.0.0"            # signed tag on the tested commit
git push origin v1.0.0
P=ghcr.io/shatoshinakamoto/p2p-ai
python3 -I scripts/release.py build   --version v1.0.0 --prefix $P
python3 -I scripts/release.py package --version v1.0.0 --prefix $P
python3 -I scripts/release.py scan    --version v1.0.0
# Windows node installer (on a Windows PC, same tag; see commands/build-node-windows.md), then copy
# dist\v1.0.0\windows\ and dist\v1.0.0\sbom\node-windows.cdx.json into this machine's dist/v1.0.0/:
#   powershell -ExecutionPolicy Bypass -File P2P-AI-Nodes\Python\packaging\windows\build.ps1 -Version v1.0.0 `
#     -SignThumbprint <code-signing certificate thumbprint> -TimestampUrl <CA's RFC 3161 URL>
# Linux node package (on Linux as a normal user, per CPU architecture; see commands/build-node-linux.md):
#   P2P-AI-Nodes/Python/packaging/linux/build.sh --version v1.0.0   # writes dist/v1.0.0/linux/ and sbom/node-linux-<arch>.cdx.json
docker login ghcr.io                             # token with write:packages
REGISTRY_USERNAME=<user> REGISTRY_PASSWORD=<token> python3 -I scripts/release.py publish --version v1.0.0 --prefix $P
python3 -I scripts/release.py manifest --version v1.0.0 --prefix $P   # signed toolchain manifest of the sandbox images
python3 -I scripts/release.py products --version v1.0.0   # peer-node and peer-gateway archives, digests pinned
python3 -I scripts/release.py sign    --version v1.0.0
python3 -I scripts/release.py verify  --version v1.0.0 --public-key docs/files/release-signing-key.pub --images
```

`publish` is optional: without a registry the release is the `dist/v1.0.0/` folder, and users
`docker load` the tarballs after verifying them.

`manifest` needs `publish` (it takes each sandbox image's registry digest from `published.txt`) and the built
images on the same machine (it runs their probe script), and must run before `sign` so `SHA256SUMS` covers
`toolchain-manifest.json` and its bundle ([toolchain-manifests.md](toolchain-manifests.md)).

`products` needs `publish` (it pins each image by its registry digest) and must run before `sign`, so
`SHA256SUMS` covers the two archives ([release-products.md](release-products.md)).

The Windows node installer is built on a Windows PC from the same signed tag with
[`build.ps1`](../commands/build-node-windows.md), which Authenticode-signs it when given a certificate thumbprint.
Copy its `windows/` folder and `sbom/node-windows.cdx.json` into `dist/v1.0.0/` **before** `sign`, so
`SHA256SUMS` and its cosign signature cover them ([node-windows-installer.md](node-windows-installer.md)).
The Linux node package is built the same way with [`build.sh`](../commands/build-node-linux.md), on one Linux machine per
CPU architecture (amd64, arm64); its `linux/` folder and `sbom/node-linux-<arch>.cdx.json` also go into `dist/v1.0.0/`
before `sign` ([node-linux-package.md](node-linux-package.md)). The macOS app is built on an Apple Silicon Mac with
[`packaging/macos/build.sh`](../commands/build-node-macos.md) (Developer ID signing and notarisation when configured);
its `macos/` folder and `sbom/node-macos-arm64.cdx.json` go in the same way ([node-macos-package.md](node-macos-package.md)).

Then create the GitHub release for the tag (web UI: Releases, Draft a new release) and upload every
file of `dist/v1.0.0/` (image tarballs above 2 GiB must be split or published to the registry
only). Paste the CHANGELOG section and the SHA-256 of `release-signing-key.pub` into the notes.

### 4.5b Multi-arch images with SLSA provenance (since 2026-11-17)

For amd64 and arm64 images, replace the `publish` line above with:

```bash
docker login ghcr.io                             # token with write:packages
REGISTRY_USERNAME=<user> REGISTRY_PASSWORD=<token> python3 -I scripts/release.py publish --version v1.0.0 --prefix $P \
  --platforms linux/amd64,linux/arm64 --images gateway,node-go,egress,web
```

It builds and pushes with buildx (the local `build` stays the amd64 copy that `package`, `scan` and `manifest`
use), signs every manifest, and attaches signed SLSA provenance and an SBOM per platform. `verify --images`
checks them. See [commands/release.md](../commands/release.md) for the limits (QEMU speed, Ubuntu arm64).

### 4.5c Desktop app and IDE installers (since 2026-11-17)

The Tauri apps have their own release folders and tags; see [desktop-installers.md](desktop-installers.md) and
[commands/release-app.md](../commands/release-app.md). Pheonix's choice of 2026-11-17: no Authenticode yet,
cosign-signed `SHA256SUMS` only.

### 4.5d A pre-release that GitHub builds from its tag (since 2026-12-17)

`.github/workflows/release.yml` starts when a version tag appears. It made the pre-releases `v0.1.0-alpha.1`, `.2`, `.3`
and `.5`, each in 8 to 16 minutes. It publishes:

| What | Where |
|---|---|
| Images `gateway`, `node-go`, `egress` and `web`, for amd64 and arm64, each with an SBOM and signed SLSA provenance | `ghcr.io/shatoshinakamoto/p2p-ai-<image>:<tag>` |
| The gateway as one program for Linux (amd64, arm64), macOS (amd64, arm64) and Windows (amd64), and `SHA256SUMS-binaries.txt` | files of the GitHub Release |

1. Choose a commit of `main` with a complete, passed CI run. The workflow does not look at that, so look yourself; the answer
   must be 1 or more:

   ```bash
   gh api "repos/Shatoshinakamoto/P2P-AI/actions/workflows/ci-cd.yml/runs?head_sha=<full commit>&status=success" --jq .total_count
   ```

   On that commit `python3 -I scripts/setup_bundle.py check` must say that the list is current. The release workflow asks the
   same first and publishes nothing otherwise, but the tag is used up by then.

2. Write the notes: what is new, which versions have a fault that this one fixes, and the advice to update.
3. Create the GitHub Release as a pre-release on that commit. This makes the tag, and the tag starts the workflow. In this order,
   because the program files are attached to the Release:

   ```bash
   gh api repos/Shatoshinakamoto/P2P-AI/releases -f tag_name=v0.1.0-alpha.N -f target_commitish=<full commit> \
     -f name=v0.1.0-alpha.N -F prerelease=true -F body=@notes.md
   ```

4. When the run has finished, check what was published: six files on the Release, `sha256sum --check SHA256SUMS-binaries.txt` in
   the folder with the downloads, `go version -m <file>` (it names the commit), and for each image
   `slsa-verifier verify-image <image>@<digest> --source-uri github.com/Shatoshinakamoto/P2P-AI --source-tag <tag>`.
5. Say in the notes which images can be pulled without signing in. The registry keeps a new image name private until its owner
   opens it once (package settings, "Change visibility"). On 2026-12-26 `p2p-ai-node-go` and `p2p-ai-egress` were public,
   `p2p-ai-gateway` and `p2p-ai-web` were not.

Limits: the program files are not code-signed, so Windows and macOS warn before the first start, and they have checksums but no
signature. The images are not scanned at the tag; CI scanned the ones it built from the same commit. For a release that is not a
pre-release use 4.5. Never move a tag that was published, and never replace its images: make the next number.

Test evidence: the two jobs for the program files, run outside GitHub with their stop cases on 2026-12-22
([run](../../HistoryTest/runs/2026-12-22_191030Z_release-workflow_8436541/RUN.md)).

If a job fails, repair the cause on `main` and make the next number. Only when nothing in the source is wrong (a time limit, a
registry that did not answer, a tag without a Release) run the failed jobs again. A program that does not build stops the job, and
then none of the program files is attached (since 2026-12-26; before that, the others were attached without a word).
`scripts/test_release_workflow.py` checks the rules of the workflow in CI, because a tag is the only thing that starts it.

### 4.6 After the release

* Record the evidence blocks in the CHANGELOG entry; update `docs/MASTER-TODO.md` and `STATUS.md`.
* Move the `## Unreleased` changes under the version heading.
* Delete local test keys and `dist/` folders of test runs.

## 5. Dependencies

| Name | Pinned version | Purpose | CVE check |
|---|---|---|---|
| cosign | v3.1.3, digest in `scripts/release.py` | signing and verification | Built 2026-08-05; not checked against OSV in this change (no live scan of the tool image); run `trivy image` on it when updating |
| syft | v1.55.0, digest in `scripts/release.py` | SBOMs | Built 2026-10-19; same note |
| trivy | 0.76.1 (same release as CI), digest in `scripts/release.py` | vulnerability gate | Same release CI pins by binary hash (2026-11-02) |
| gitleaks | v8.30.1 (same release as CI), image digest above | secret scan | Same release CI pins |

## 6. Limitations and known risks

* **Single maintainer machine.** The build machine is trusted; a compromised PC can sign a bad
  release. Mitigations: signed tags, reviewing the diff between tags, and later a hosted, isolated
  build (CI again, then SLSA provenance).
* **Key compromise or loss.** If `cosign.key` or its passphrase leaks: generate a new key pair,
  commit the new public key with a SECURITY-LOG entry, re-sign the supported releases with the new
  key, and announce that signatures made with the old key after the leak date are not trusted. If
  the key is lost (not leaked), do the same without the announcement.
* **No transparency log by default.** Offline signatures cannot be checked against Rekor. For
  public releases use `--tlog` on `publish`/`sign`/`verify`.
* `publish` / `verify --images` are not yet tested against a real registry.
* Images are single-architecture unless `publish --platforms` is used (2026-11-17), and not bit-for-bit reproducible yet.

## 7. Troubleshooting

* A Docker gate fails only on the maintainer's machine: check `docker system df` for space, and that
  no older run of the same project is still up (`docker compose ls`).
* `deploy/compose.yml` cannot bind 8080: your own stack holds it; use the override described in 4.4.
* `release.py scan` fails: read `dist/<version>/scan/<image>.trivy.json`; update the base image or
  package, rebuild, and start again from 4.2. A finding without a fix may be accepted only with a
  SECURITY-LOG entry naming it and a row in [files/image-vulnerability-review.md](../files/image-vulnerability-review.md),
  which is reviewed again at every release (a CISA KEV-listed finding is never accepted).
* For `release.py` errors see [commands/release.md](../commands/release.md#troubleshooting).

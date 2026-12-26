# CI security scanning and pinned build inputs

## 1. Overview
The CI workflow (`.github/workflows/ci-cd.yml`) checks every pull request and every push to `main` for four kinds of supply-chain problem:

| Check | Tool | Job | Fails the build on |
|---|---|---|---|
| Secrets committed to git, including in old commits | gitleaks 8.30.1 | `secret-scan` | any finding in the history of the commit under test that `.gitleaks.toml` or `.gitleaksignore` does not cover; a finding on another branch gives a warning |
| Known vulnerabilities inside container images | trivy 0.76.1 | `component-stack` (PRs and `main`), `build-images` (`main`, before publishing) | HIGH or CRITICAL with a fixed version available |
| Dockerfile and IaC misconfigurations | trivy 0.76.1 (`trivy config`) | `security-scans` | HIGH or CRITICAL |
| Known vulnerabilities in language dependencies | govulncheck v1.9.0, cargo-audit 0.22.2, pip-audit 2.10.1, npm audit | `security-scans` | npm: high and above in what ships, critical in every lock file, development tools included (since 2026-12-22); the others: any reported vulnerability |

Inputs to the build are pinned so that a re-tagged or replaced upstream artifact cannot change what is built:

| Input | Pinned by | Where |
|---|---|---|
| GitHub Actions | full commit SHA (version in a comment) | `.github/workflows/ci-cd.yml` |
| gitleaks, trivy binaries | exact version and SHA-256 of the release archive | `scripts/ci-install-scanners.sh` |
| govulncheck, cargo-audit, pip-audit | exact version | `security-scans` job |
| Base images (python, golang, alpine, ubuntu, node) | `tag@sha256:` digest of the multi-arch index | `deploy/Dockerfile.*`, `P2P-AI-Distributed/CPP/Dockerfile`, `P2P-AI-Web/TypeScript/Dockerfile` |
| Compose third-party images (ollama, redis) | `tag@sha256:` digest. Ollama moved from `latest` to `0.40.13`. The unused postgres service was removed on 2026-11-02 | root `docker-compose.yml` |
| Python packages in the node and bridge images | exact version and SHA-256 per file, installed with `--require-hashes --only-binary=:all:` | `deploy/requirements/*.txt` ([files/deploy-requirements.md](../files/deploy-requirements.md)) |
| npm packages in the web image | `package-lock.json` versions and integrity hashes (`npm ci`); the runtime stage ships only the traced Next.js standalone server, without npm, corepack or yarn | `P2P-AI-Web/TypeScript/Dockerfile`, `.dockerignore` ([files/web-dockerignore.md](../files/web-dockerignore.md)) |

Dependabot (`.github/dependabot.yml`) proposes monthly grouped updates for Actions, base-image digests and the image Python locks. For base images it is limited to digest and patch updates (`ignore` of major and minor tag lines, 2026-11-09): a new Node, Rust, Python, Alpine or Ubuntu line is a change the component owner makes on purpose, with that component's tests and an image scan ([release-process.md](release-process.md), 4.1 step 5). The compose images in the root `docker-compose.yml` are updated by hand (section 4).

## 2. How it works
```mermaid
flowchart LR
  PR[pull request / push] --> SS[secret-scan: gitleaks git, full history]
  PR --> SC[security-scans: trivy config + language audits + SBOM]
  PR --> LJ[language jobs] --> CS[component-stack: build images, smoke test, trivy image]
  LJ --> RC[compose-smoke: root compose stack, end-to-end smoke]
  PR --> SA[sast: Bandit, gosec, Semgrep, baseline gate]
  CS -->|main only| BI[build-images: build, trivy image, login, push]
  RC -->|main only| BI
  SS -->|main only| BI
  SA -->|main only| BI
```
* `scripts/ci-install-scanners.sh` downloads the gitleaks and trivy release archives and checks each one against a SHA-256 hash pinned in the script before unpacking it. If the hash does not match, the job stops and nothing is installed. See [commands/ci-install-scanners.md](../commands/ci-install-scanners.md).
* `secret-scan` checks out the whole history (`fetch-depth: 0`) and runs `gitleaks git --redact` twice. The first scan decides. It reads every commit in the history of the commit under test (`--log-opts="... HEAD"`; on a pull request that is the change and `main`), so a secret that was deleted in a later commit is still found. The second scan reads the rest, every other branch and tag (`--all --not HEAD`), and only gives a warning. The log never prints a secret itself. Until 2026-12-26 one scan read everything (`--all`, the default of gitleaks) and decided: on that day test values on three unfinished branches turned an unrelated pull request red, and they would have stopped `main` from publishing.
* `security-scans` runs `npm audit` twice. The first pass covers the production dependencies of four packages and fails on high and above. The second pass (added 2026-12-22) reads every `package-lock.json` in the repository except the archived copies in `HistoryTest/`, development tools included, and fails on critical. It installs nothing. Before it existed, a critical fault in a build or test tool could stay in a lock file without any red check: that is how Vite 8.3.5 stayed in the web app's lock after CISA listed its fault as exploited.
* `component-stack` builds the five images (gateway, bridge, node, web, runtime-tests). It writes a full JSON report for each image (all severities, including unfixed) to the `trivy-image-reports` artifact, then fails if any image has a fixable HIGH or CRITICAL finding. Every image is scanned before the job fails, so one run shows all findings.
* `build-images` runs only after `component-stack`, `compose-smoke` ([commands/compose-smoke.md](../commands/compose-smoke.md)), `secret-scan` and `sast` ([commands/sast-gate.md](../commands/sast-gate.md)) have all passed (the last two since 2026-12-22; since the same day `sast` is also red when a scanner could not read some of the code). If one of them is red, cancelled or skipped, GitHub skips the publish job. It rebuilds the images with commit-SHA tags and scans those exact images. It logs in to GHCR and pushes only after they pass, so a base image that changed between jobs cannot slip through unscanned.

**No timer.** From 2026-12-23 to 2026-12-26 the workflow also had a timer of five minutes, left over from one full run.
GitHub started it a few times a day. Its runs stood in the same line as the pushes to `main` and could replace the one that
was waiting, and they publish no images. It is removed, and `scripts/test_ci_concurrency.py` keeps it out. A full run by hand
is still possible (Actions, CI, Run workflow). The weekly fuzz job is a workflow of its own ([configuration/fuzz-workflow.md](../configuration/fuzz-workflow.md)).

**Which runs are cancelled** (`concurrency` at the top of the workflow, changed 2026-12-22). There is one run per
branch or pull request at a time.

| Ref | A newer push arrives while a run is going | Why |
|---|---|---|
| `main` | The running run finishes. The newest push waits; an older waiting push is dropped. | `main` must keep getting results. With the old plain `true`, 76 of the 98 newest runs on `main` were cancelled and none finished after 09:09 UTC on 2026-12-22, so nobody could confirm that a red secret scan, SAST gate or Windows test was fixed. A cancel could also stop `build-images` between two image pushes. |
| other branches and pull requests | The running run is cancelled. | Only the newest state of a branch matters, and runners stay free. |

The setting is `cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}`. `scripts/test_ci_concurrency.py` (run in
the `scripts` job) fails if it is changed back, if a job sets its own cancel rule, or if a job has no
`timeout-minutes`: the time limits are what ends a stuck run on `main` now. The same script fails if a job with
`packages: write` does not wait for the four jobs above, if its `if` holds a status function such as `always()` (that
would let it run after a red gate), or if a gate job ignores its own failure (`continue-on-error`).

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| A fault on `main` stays unseen because every run is cancelled by the next push | A run on `main` that has started always finishes; checked by `scripts/test_ci_concurrency.py` | NIST SA-11, SSDF PW.8 |
| Credential committed to the repo (now or in history) | gitleaks over the whole history of the commit under test, so nothing reaches `main` or an image unread; redacted output; `scripts/test_ci_concurrency.py` fails if the scan reads less | CWE-798, CWE-312, NIST IA-5(7), SSDF PW.7 |
| Credential on a branch that has no pull request | The same scanner reads every other branch in every run and warns | CWE-798, NIST SI-4 |
| Publishing an image with a known, fixable vulnerability | trivy gate before `docker compose push` | NIST RA-5, SI-2, SSDF RV.1.1 |
| Publishing images of a commit with a committed secret or an unreviewed high-severity code finding | `build-images` waits for `secret-scan` and `sast`; checked by `scripts/test_ci_concurrency.py` | CWE-798, NIST SA-11, SSDF PS.3 |
| A code scan that skipped a part of the code and looks like "nothing found" | The gate stops on any report that is missing, incomplete or says so ([commands/sast-gate.md](../commands/sast-gate.md#a-scan-must-be-complete)); `scripts/test_sast_gate.py` runs first in the same job | CWE-754, CWE-636, NIST SI-10, SSDF PW.7.2 |
| A critical fault in a build or test tool, which runs on developers' computers but is in no image | `npm audit --audit-level=critical` over every lock file, development tools included | CWE-1395, NIST RA-5, SI-2, SSDF RV.1.1 |
| Root containers, unpinned installs and other Dockerfile mistakes | `trivy config` gate | CIS Docker Benchmark 4.x, NIST CM-6 |
| A re-tagged or compromised Action or scanner release | Actions pinned by commit SHA; scanner archives pinned by SHA-256; exact scanner versions | CWE-494, CWE-829, SLSA, NIST SP 800-161, CISA Secure by Design |
| A re-pushed base-image tag, or a malicious or changed PyPI file | Base and compose images pinned by digest; image Python packages installed with `--require-hashes --only-binary=:all:` | CWE-494, CWE-1357, CIS Docker 4.2, NIST CM-2, ASVS V14.2 |
| Test tooling or an end-of-life OS in production images | Runtime-only locks (no pytest in images); gateway runtime moved from Alpine 3.21 (end of support) to 3.24 | CIS Docker 4.3, NIST SA-22 |
| Unused package managers and dev dependencies in the web image | Standalone server only; npm, npx, corepack and yarn deleted in the runtime stage (their bundled packages were the first trivy findings, 2026-11-02) | CIS Docker 4.3, NIST CM-7 |
| Local `.env` files or keys baked into an image | `.dockerignore` for the web build context | CWE-538, CWE-798 |
| CI token reused by a later step or uploaded by accident | `persist-credentials: false` on every checkout; registry login happens only right before the push | NIST AC-6, CWE-522 |
| Downgrade to plain HTTP while downloading scanners | `curl --proto '=https' --proto-redir '=https' --tlsv1.2` | CWE-319, CWE-757 |
| Stale pins missing security fixes | Dependabot monthly grouped Action updates | SSDF PO.3.2 |

Workflow-level `permissions: contents: read` stays the default. Only `build-images` adds `packages: write`.

## 4. How to use it
**Reading a failure**
* `secret-scan` red: the log shows the rule, file, line and commit, with the secret redacted. **Rotate the credential first.** Removing it from the tree does not remove it from history. Then either remove it, or, if it is a deliberate test fixture, add a narrow allowlist entry following [files/gitleaks-config.md](../files/gitleaks-config.md).
* `secret-scan` green with the warning "Secret scan of the other branches": the second scan found something on a branch that is not part of this change. The log names commit, file and line; `git branch -r --contains COMMIT` names the branch. This repository is public, so a real credential there is public already: **revoke it now**, do not wait for that branch's pull request. If it is a test value, its author adds the entry on that branch, where the scan will ask for it.
* `trivy image scan` red: the table names the package, the installed version and the fixed version. The usual fix is to bump the base image tag or the dependency. If the package belongs to a tool the service never runs (the first finding, on 2026-11-02, was npm's bundled packages in the web image), remove the tool from the runtime stage instead. The JSON reports are in the run's `trivy-image-reports` artifact.
* `trivy config` red: the finding ID (for example `DS002`) links to the rule description. Fix the Dockerfile. There is no ignore file yet; adding one requires a SECURITY-LOG accepted-risk entry.

**Running the same scans locally** (from the repo root, any OS with the tools installed):
```bash
gitleaks git --config .gitleaks.toml --redact --verbose --log-opts="--full-history --diff-filter=tuxdb HEAD" .
trivy config --severity HIGH,CRITICAL .
docker compose -f deploy/compose.yml build
trivy image --severity HIGH,CRITICAL --ignore-unfixed p2p-ai/gateway:dev
```
On Linux x86_64 you can use the pinned versions: `scripts/ci-install-scanners.sh "$HOME/.local/p2p-scanners" gitleaks trivy`.

**Updating a pinned base or compose image by hand:** resolve the multi-arch index digest, then replace the `@sha256:` part and keep the tag:
```bash
docker buildx imagetools inspect python:3.13-slim --format '{{json .Manifest.Digest}}'
# or: crane digest python:3.13-slim
```
Rebuild, let CI run trivy, and note the bump in `docs/CHANGELOG.md`.

**Pre-commit secret scanning (recommended):** `gitleaks git --pre-commit --staged --redact` in a git pre-commit hook catches a secret before it enters history.

## 5. Dependencies
| Name | Version | Purpose | CVE status |
|---|---|---|---|
| gitleaks | 8.30.1 (linux x64 archive, SHA-256 pinned) | secret scanning | Not checked live: OSV and NVD are unreachable from the authoring sandbox (2026-11-02). Runs only in CI on throw-away runners, against repo content. |
| trivy | 0.76.1 (Linux-64bit archive, SHA-256 pinned, Sigstore signature checked since 2026-11-23) | image, filesystem and IaC scanning | OSV query for `github.com/aquasecurity/trivy` 0.76.1 (Go): no advisories (2026-11-23). Its vulnerability database is downloaded at run time from the trivy default mirrors. |
| cosign | 3.1.3 (`cosign-linux-amd64`, SHA-256 pinned) | checks trivy's Sigstore bundle in `ci-install-scanners.sh` | OSV query for `github.com/sigstore/cosign/v3` 3.1.3 (Go): no advisories (2026-11-23). |
| govulncheck | v1.9.0 (`golang.org/x/vuln`) | Go vulnerability check | Module checksum verified by sum.golang.org at install. |
| cargo-audit | 0.22.2 (`--locked`) | RustSec advisory check | Not checked live. |
| pip-audit | 2.10.1 | PyPI advisory check | Not checked live. |
| Base images | **2026-12-19:** every digest re-pinned to the current upstream image, golang 1.27.5, APT snapshot 20261218T000000Z, `apk upgrade` in the alpine:3.24 runtime stages (component-stack trivy had 13+ fixed HIGH findings; see SECURITY-LOG 2026-12-19). Before: python 3.13-slim, golang 1.27.4-alpine (moved from the 1.27.3 digest on 2026-11-11, GO-2026-6859), alpine 3.24, ubuntu 26.04, node 22-trixie-slim (TypeScript gateway and node), node 22-alpine (Go node), node 26-alpine (web; Node 26 is an LTS line); digests moved to the current ones on 2026-11-09; compose: ollama 0.40.13, redis 7-alpine (postgres 17-alpine until its removal on 2026-11-02) | runtime and build bases | Digests from Dependabot #25 (merged 2026-11-02). Not yet scanned: trivy runs in the `component-stack` job, which has not run since #25 merged. Ubuntu 26.04 package names used by the runtime image (`libssl3t64`, `libssl-dev`, `cmake`, `ninja-build`, `g++`) were confirmed on packages.ubuntu.com on 2026-11-02. |
| Image Python packages | see [files/deploy-requirements.md](../files/deploy-requirements.md) | node and bridge runtime | `pip-audit --require-hashes` in CI. |
| GitHub Actions | checkout v7.0.1, setup-go v7.0.0, setup-node v7.1.0, setup-python v7.1.0, upload-artifact v7.0.2, docker/login-action v4.7.0, anchore/sbom-action v0.24.3, dtolnay/rust-toolchain (stable branch) | CI steps | Pinned by commit SHA. Versions from Dependabot #26 (merged 2026-11-02). |

## 6. Limitations and known risks
* **Not every commit on `main` gets its own run.** While one run is going, GitHub keeps one waiting run and a newer push takes its place. A red run can therefore cover several commits; find the one at fault with the job log, or push a branch at the commit in doubt (a branch has its own group, so it runs at once).
* **A run on `main` is not stopped when a newer commit arrives.** It uses its runners to the end (a full run takes about 20 minutes), and `build-images` publishes that commit's images although a newer commit exists. The images are tagged with the commit SHA, so nothing newer is overwritten. This repository is public and uses standard GitHub-hosted runners, which GitHub does not bill for public repositories (checked 2026-12-22 in [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)).
* **One unreviewed finding stops publishing.** Since 2026-12-22 no image is published while the secret scan or the SAST gate is red, also when the finding is a test value. That is intended: review it (section 4), and the next push to `main` publishes again. A finding in an old commit counts as well, because the secret scan reads the whole history of `main`. A finding on another branch does not count (since 2026-12-26).
* **`build-images` does not wait for `security-scans` or `test-all`.** The images are scanned by trivy before the push, but a red dependency audit (a tool or client that is in no image) or a failing test on the Windows runner does not hold them back.
* **Images published before that change.** Ten commits on `main` were published on 2026-12-21 and 2026-12-22 with a red secret scan, four of them with a red SAST gate too. All their findings were reviewed: no real credential, and no fault in code that the images run. The list is in the SECURITY-LOG entry of 2026-12-22. Nothing published was changed or removed.
* **CISA's list of exploited faults is not read automatically.** The `npm audit` steps go by the severity in the GitHub Advisory Database. An exploited fault that is rated lower than critical there, in a development tool, does not turn a check red. Compare by hand at every release: match the CVE numbers of an `osv-scanner` report with the [catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (last done 2026-12-22 for every lock file, see the SECURITY-LOG entry of that day).
* **Unfixed vulnerabilities do not fail the build** (`--ignore-unfixed`). They are listed in the JSON reports, which are reviewed by hand in [files/image-vulnerability-review.md](../files/image-vulnerability-review.md) (last review 2026-11-09, at every release after that). Accepted risk, recorded in SECURITY-LOG on 2026-11-02.
* The scanner hashes were copied from each release's own checksums file, so they prove the archive has not changed since 2026-11-02 (trust on first use). Since 2026-11-23 the trivy archive must also verify with cosign against trivy's release workflow for that exact tag, which proves who built it. gitleaks publishes no signature or Sigstore bundle for its releases (checked 2026-11-23: no `.sig`, `.pem` or `.sigstore.json` next to `gitleaks_8.30.1_checksums.txt`), so gitleaks stays hash-pinned only. That is an accepted risk (SECURITY-LOG 2026-11-23); re-check when gitleaks is bumped. cosign 3.1.3 itself is hash-pinned (trust on first use).
* The trivy vulnerability database is fetched at run time and is not pinned. A database outage or rate limit makes the scan step fail (closed), and a re-run usually fixes it.
* `scripts/ci-install-scanners.sh` supports Linux x86_64 only.
* Digest pins freeze the base images' own OS packages at pin time. Security fixes arrive only when the digest is bumped (Dependabot monthly, or by hand when trivy reports a fixable finding).
* Packages the Dockerfiles install (for example `libssl3t64` in the runtime image) come from the distribution's archive snapshot at the `APT_SNAPSHOT` date ([files/os-package-pinning.md](../files/os-package-pinning.md)), so their fixes arrive when that date is moved, at every release (`scripts/check-dockerfile-pins.py --bump-snapshot`). A fixable finding in one of them means the date is due.
* (Closed 2026-11-08: the unpinned legacy `p2p-ai-model-network/gateway/Dockerfile` was deleted with the legacy gateway.)
* `dtolnay/rust-toolchain` has no release tags. It is pinned to the commit the `stable` branch pointed at on 2026-11-02, and `toolchain: stable` is passed explicitly.
* Secret scanning covers git content only. It does not cover CI logs, artifacts or container layers.

## 7. Troubleshooting
| Error | Cause and fix |
|---|---|
| A run on `main` shows as cancelled and none of its jobs ran | It was waiting behind a run that was still going, and a newer push took its place in line. Its commit is covered by the next run that starts; look at the newest run on `main`. |
| `Publish container images` shows as skipped on `main` | One of the four jobs it waits for (`component-stack`, `compose-smoke`, `secret-scan`, `sast`) did not pass. Fix that job or review its finding (section 4); the next push to `main` publishes. Do not add `always()` to the publish job. |
| No run on `main` finishes any more | Check that `cancel-in-progress` is still the expression from section 2 (`python3 -I scripts/test_ci_concurrency.py`). If one run has been going for over an hour, read its jobs: one of them is stuck and will stop at its `timeout-minutes`. |
| `npm audit (every lock file ...)` is red | The log names the lock file, the package and the fixed version. In that folder run `npm audit fix --package-lock-only --ignore-scripts`, read the lock file's diff, run the package's own tests and commit. Do not use `--force`: it can change a major version. |
| `sha256sum: WARNING: 1 computed checksum did NOT match` | The downloaded archive differs from the pinned one. Do not bypass it. Check the upstream release page, and if the release was legitimately re-published, update the hash with review and a SECURITY-LOG entry. |
| `error: only Linux x86_64 is supported` | Run on a GitHub ubuntu runner, or install the scanners from your OS packages. |
| trivy `TOOMANYREQUESTS` or a DB download error | Registry rate limit. Re-run the job. |
| gitleaks finds a test placeholder | Prefer an obviously fake value (for example `example-not-a-secret`). Otherwise add a path or regex allowlist entry with a reason and date in `.gitleaks.toml` and [files/gitleaks-config.md](../files/gitleaks-config.md). |
| `toolchain` input missing for rust-toolchain | Keep `with: toolchain: stable`. A SHA pin removes the toolchain name the action would read from `@stable`. |

## 8. Test evidence
* 2026-12-22, complete code scan: gosec v2.31.0, Bandit and Semgrep with the stricter gate, 212 high findings, all reviewed ([run](../../HistoryTest/runs/2026-12-22_170847Z_sast_6726078/RUN.md)).
* 2026-12-22, publish gate: `scripts/test_ci_concurrency.py`, 16 passed ([run](../../HistoryTest/runs/2026-12-22_141150Z_ci_1d87e6a/RUN.md)); the secret scan of the whole history and the SAST gate, run as the two CI jobs run them, are green on `main` ([run](../../HistoryTest/runs/2026-12-22_141151Z_security_1d87e6a/RUN.md)).
* 2026-12-22, cancel rule and time limits: `scripts/test_ci_concurrency.py`, 9 passed ([run](../../HistoryTest/runs/2026-12-22_134957Z_ci_ff13c23/RUN.md)). Against the workflow file before the change, 2 of its 5 rule tests fail.
* 2026-11-23, trivy signature check: `ci-install-scanners.sh` in a throwaway `buildpack-deps:trixie-curl` container on the PC (no GitHub Actions run) installed gitleaks 8.30.1 and trivy 0.76.1 with "signature verified ... reusable-release.yaml@refs/tags/v0.76.1", and a copy whose allowed signer named another tag exited 1 ("no matching CertificateIdentity") and installed nothing: [run](../../HistoryTest/runs/2026-11-23_050728Z_security_2f057d8/RUN.md) (the run's overall verdict is fail for unrelated Go and tracing test faults; the scanner step passed).

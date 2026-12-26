# Lab toolbox pins (`deploy/requirements/sandbox-lab-toolbox.*`, `deploy/lab/gotools/`)

## What they are

The reviewed, hash-pinned sources of the third-party tools in the offline lab toolbox image
(`deploy/Dockerfile.sandbox.lab-toolbox-debian13`, ADR-063):

| File | Read by | Contents |
|---|---|---|
| `deploy/requirements/sandbox-lab-toolbox.in` | maintainers | `semgrep==1.189.0`, `bandit==1.9.4` |
| `deploy/requirements/sandbox-lab-toolbox.txt` | the image's `pytools` stage (`pip install --no-deps --require-hashes --only-binary=:all:`), `scripts/licence_review.py`, `pip-audit` | the full lock: 70 packages, every file's SHA-256, wheels for Linux x86_64 and aarch64 |
| `deploy/lab/gotools/go.mod`, `go.sum` | the image's `build` stage (`go build` with `-mod=readonly`, GOSUMDB on), `scripts/licence_review.py` | a tools-only Go module: `tool` directives for gosec v2.31.0 and gitleaks v8.30.1, with raised dependency versions |
| `deploy/lab/NOTICE.md` | people; copied to `/usr/share/doc/p2p-lab-toolbox/NOTICE.md` in the image | every third-party program in the image, its licence and where its source is |

The Debian tools of the image (flawfinder, shellcheck, checksec) are pinned by the Dockerfile's `APT_SNAPSHOT`
date instead ([os-package-pinning.md](os-package-pinning.md)).

## Entries

All added on 2026-12-12 by the tool-integrations thread for Pheonix's tool-catalogue request (ADR-063 lab). The Go rows
were moved to gosec v2.31.0 on 2026-12-26 by the embodied-network thread, because older versions read a very large package
only in part ([SECURITY-LOG](../SECURITY-LOG.md), 2026-12-26).

| Entry | Version | Why it is there | CVE / advisory check (2026-12-12; Go rows 2026-12-22) |
|---|---|---|---|
| semgrep | 1.189.0 (latest) | AST-aware SAST for Python, JavaScript/TypeScript and Go with the project's own rule pack | pip-audit: none for semgrep |
| bandit | 1.9.4 (latest) | Python security lint | pip-audit: none |
| mcp (semgrep dependency) | 1.29.0 | semgrep pins it exactly and imports it at start-up (removing it breaks the CLI, tested) | pip-audit: GHSA-84m7-p3x7-pcfv, GHSA-5h93-6whr-6q8j, GHSA-w4fh-qvv9-3v23, GHSA-rwrf-2pqf-9j8j, GHSA-qx49-fqc8-xw99, fixed in 1.30.0. Accepted risk: all are in MCP HTTP/SSE transports, bearer auth and OAuth, used only by `semgrep mcp`, which the lab never runs, and the lab has no network |
| wcmatch (semgrep dependency) | 8.5.2 | semgrep needs `wcmatch~=8.3` for file globs | pip-audit: GHSA-53pm-wgxf-c6qf (polynomial-time glob match on crafted file names), fixed in 11.2, which semgrep does not allow. Accepted risk: CPU only, bounded by the 10-minute tool timeout and the lab's wall clock; the file names are the person's own |
| 66 other Python packages | see the lock | semgrep's and bandit's dependencies | pip-audit: none |
| gosec | v2.31.0 (latest; not older) | Go security lint (type-checks with the Go toolchain in the image) | govulncheck -mode=binary, built with Go 1.27.5: no vulnerabilities. OSV.dev: no entry for any of the 105 modules in this `go.sum` build list |
| gitleaks | v8.30.1 (latest) | secrets in source | govulncheck, built with Go 1.27.5 and the raised dependencies below: no vulnerabilities |
| github.com/andybalholm/brotli | v1.2.7 | raised from the version gitleaks pins | GO-2026-6888 (reachable in gitleaks v8.30.1 as pinned) fixed here |
| github.com/klauspost/compress | v1.20.2 | raised | GO-2026-6865 fixed here |
| github.com/ulikunitz/xz | v0.5.15 | raised | GO-2025-3922 fixed here |
| github.com/nwaples/rardecode/v2 | v2.2.0 | raised | GO-2025-4020 (reachable in a stripped build of gitleaks, found by the recorded scan run) fixed here |
| github.com/mholt/archives | v0.1.5 | raised so it builds with rardecode v2.2.0 (v0.1.2 does not compile against it) | none |
| golang.org/x/net | v0.65.0 | the version gosec v2.31.0 asks for; no longer raised by hand | GO-2026-7051 is fixed since v0.64.0 |
| Go toolchain (image `golang:1.27.5-trixie`) | 1.27.5 | builds everything in the image and is gosec's type-checker | Go 1.27.4 builds of both tools had reachable standard-library advisories (GO-2026-7037, -7038, -7039, -7051, -7052), fixed in 1.27.5 |

Licences: [dependency-licences.md](dependency-licences.md) (components `sandbox-lab-toolbox` and
`sandbox-lab-gotools`); five packages whose metadata the script could not read were checked by hand and listed in
[licence-exceptions.txt](licence-exceptions.txt) (all permissive: BSD-3-Clause, MIT, CC0-1.0, ISC).

## Changing them safely

- **Python:** edit the `.in`, re-lock with the command in the `.txt` header, put the header back, run
  `pip-audit -r deploy/requirements/sandbox-lab-toolbox.txt --require-hashes --disable-pip`, and
  `python3 scripts/licence_review.py`.
- **Go:** in `deploy/lab/gotools`, `go get -tool <module>@<version>` or `go get <dependency>@<version>`, then
  `go mod tidy`, build both tools with the Dockerfile's flags and run `govulncheck -mode=binary` on each.
- Rebuild the image and run `python3 -I scripts/offline_lab_e2e.py --offline --require-tools
  semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck` inside it; archive the run in `HistoryTest/`.
- Record versions and audit results in this page, `docs/CHANGELOG.md` and `docs/SECURITY-LOG.md`. Pheonix approves.

## Risks of misconfiguring them

- Installing without `--require-hashes` or `--no-deps`, or building Go without `-mod=readonly`, would let an
  unreviewed package into the image (CWE-494). `scripts/check-dockerfile-pins.py` (rule D4) catches a pip install
  without hashes.
- Upgrading semgrep can change which `mcp` it pins; re-check the accepted advisories at every bump.
- A tool version that changes its output format breaks its parser; the lab then reports a tool error (never "no
  findings"), and `TestParsersOnRealToolOutput` should get a new real output sample.

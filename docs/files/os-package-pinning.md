# OS package pinning (`deploy/apt-install-pinned.sh`, `ARG APT_SNAPSHOT`)

## What it is

Every Debian or Ubuntu package that a Dockerfile in this repository installs comes from the
distribution's archive **as it was at one fixed date**, the `APT_SNAPSHOT` build argument. The same
Dockerfile and the same date always install the same package versions, so an image can be rebuilt
and checked, and a package update only reaches the images through a reviewed change of the date
(SLSA build reproducibility, NIST SP 800-53 CM-2 baseline configuration, NIST SP 800-218 PS.3,
CWE-494). Before 2026-11-08 the Dockerfiles ran `apt-get install` against the live archive, so
two builds of the same commit could differ; that was an accepted risk in
[SECURITY-LOG.md](../SECURITY-LOG.md) (2026-11-02).

| Part | Where | Read by |
|---|---|---|
| The installer | `deploy/apt-install-pinned.sh` | every Dockerfile that installs Debian/Ubuntu packages, at build time (bind-mounted from a one-file `scratch` stage `apt-installer`, never copied into an image) |
| The date | `ARG APT_SNAPSHOT=<YYYYmmddTHHMMSSZ>` before the first `FROM` of each such Dockerfile, plus `ARG APT_SNAPSHOT` in each stage that uses it | `docker build`, `docker compose build`, `scripts/release.py build` |
| The check | `scripts/check-dockerfile-pins.py` ([commands/check-dockerfile-pins.md](../commands/check-dockerfile-pins.md)) | CI (`security-scans` job), maintainers, the release procedure |
| The record | `/usr/share/p2p-ai/apt-packages.txt` inside each image (`<package> <version>` per line, every installed package) | people and scanners checking an image; trivy and syft also read the dpkg database |

Alpine-based images (Go gateway, Go node, ingress, web) install nothing from the package index:
their Alpine base, pinned by digest, already contains everything they need, including the CA
bundle. The check rejects any `apk add` without an exact version.

Two TEST ONLY Alpine images install packages, each at an exact `name=version` from the Alpine 3.24
index (added 2026-11-21 by the housekeeping thread, to make the check pass on main). Alpine keeps only
the newest build of each package in a release branch, so when one is replaced the build fails rather
than floating; look the new version up in `https://dl-cdn.alpinelinux.org/alpine/v3.24/<main|community>/x86_64/APKINDEX.tar.gz`
and update the Dockerfile and this table together.

| Dockerfile | Package | Why |
|---|---|---|
| `deploy/Dockerfile.punch-test` | `iptables=1.8.13-r0`, `nftables=1.1.6-r1`, `conntrack-tools=1.4.9-r0` | NAT routers of the hole-punching test and their NAT table in diagnostics |
| same | `openssl=3.5.9-r1` | the throw-away relay certificate |
| same | `busybox-extras=1.37.0-r31`, `tcpdump=4.99.6-r1` | httpd for the web target; UDP capture with `--capture` |
| same | `miniupnpd-nftables=2.3.10-r0` (community) | the PCP/NAT-PMP router of the port-mapping scenario |
| `deploy/Dockerfile.netem` | `iproute2-tc=7.0.0-r0` | `tc netem` for `scripts/load-soak.sh --chaos delay` (was an unpinned `apt-get` on Ubuntu until 2026-11-21) |

RPM-based images (Red Hat UBI, Fedora, Rocky) have no public dated archive like the two snapshot
services, so this script does not apply to them. There, each package is pinned on its own with its
full name-version-release (`microdnf install -y --nodocs curl-7.76.1-29.el9`), and OS security
fixes arrive by moving the base image digest (Red Hat rebuilds the UBI images with the fixes) and
then the pinned versions. Check D8 rejects a `dnf`, `microdnf` or `yum` install without a full
name-version-release, and any `update`, `upgrade` or `distro-sync`, which would float every
package. One Dockerfile uses an RPM base: `deploy/Dockerfile.sandbox.dev-core-ubi9` (2026-11-09, see Entries).

## How it works

```mermaid
flowchart LR
  A[Dockerfile: ARG APT_SNAPSHOT] --> B[RUN --mount script and CA bundle]
  B --> C[rewrite apt sources to snapshot.debian.org / snapshot.ubuntu.com at that date]
  C --> D[apt-get update: InRelease signature checked with the base image's keyring]
  D --> U[apt-get upgrade: the base image's own packages to the same date]
  U --> E[apt-get install --no-install-recommends: package hashes checked]
  E --> F[write /usr/share/p2p-ai/apt-packages.txt]
  F --> G[restore the base image's sources and apt settings, remove apt lists]
```

1. The Dockerfile bind-mounts the installer from its `apt-installer` stage for one `RUN` step
   (`RUN --mount=type=bind,from=apt-installer`), so the script is not left in an image layer.
2. The script checks `APT_SNAPSHOT` (`20YYmmddTHHMMSSZ` or `live`) and every package name against
   allow-lists, then reads `/etc/os-release`.
3. Debian (`python:3.13-slim` and `node:22-trixie-slim` = trixie, `python:3.13-slim-bookworm` = bookworm): the `URIs:` lines of
   `/etc/apt/sources.list.d/debian.sources` become
   `http://snapshot.debian.org/archive/debian/<date>/` and `.../debian-security/<date>/`.
   Ubuntu (`ubuntu:26.04`): they become `https://snapshot.ubuntu.com/ubuntu/<date>/`. The script
   refuses to continue if any `URIs:` line still points somewhere else.
4. `apt-get update`, then `apt-get upgrade` (the base image's own packages, such as apt and zlib, move
   to the versions of the same snapshot; nothing is removed or added, and the base image's
   configuration files are kept), then `apt-get install -y --no-install-recommends <packages>` run
   against the snapshot. With no package names, only the upgrade runs. apt verifies the `InRelease`
   signature with the distribution keyring of the digest-pinned base image, and every index and
   package against the hashes in it.
5. The package list is written, the apt lists are deleted, and the original sources file and apt
   settings are put back, so the image carries no snapshot or `Valid-Until` setting.

The Dockerfile form (Ubuntu, which also needs the CA mount):

```dockerfile
ARG APT_SNAPSHOT=20261107T000000Z
FROM scratch AS apt-installer
COPY deploy/apt-install-pinned.sh /apt-install-pinned.sh

FROM docker.io/library/ubuntu:26.04@sha256:<digest>
ARG APT_SNAPSHOT
RUN --mount=type=bind,from=apt-installer,source=/apt-install-pinned.sh,target=/tmp/apt-install-pinned.sh \
    --mount=type=bind,from=alpine:3.24@sha256:<digest>,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/apt-bootstrap-ca.crt \
    APT_SNAPSHOT="$APT_SNAPSHOT" sh /tmp/apt-install-pinned.sh ca-certificates
```

Debian images use the same `RUN` without the second `--mount`. The build context must be the
repository root (all Compose files and `scripts/release.py` already build that way).

Why the `apt-installer` stage (2026-11-23): the script used to be bind-mounted straight from the
build context (`--mount=type=bind,source=deploy/apt-install-pinned.sh,...`). Podman machines with
SELinux enforcing (the Windows Hyper-V machine runs Fedora CoreOS) refuse that mount with
`sh: 0: cannot open /tmp/apt-install-pinned.sh: Permission denied`. A mount from a build stage
works on Docker and on Podman, and keeps SELinux on. The stage holds only the script and is never
part of an image ([features/container-engines.md](../features/container-engines.md)).

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| A rebuild silently picks up different (or malicious, if a mirror is compromised) package versions | Fixed snapshot date in the reviewed Dockerfile; the check fails on any other apt path | SLSA, NIST CM-2, CM-14, CIS Docker 4.7, CWE-494 |
| Tampered packages or metadata in transit or on the snapshot server | apt's signature check (`InRelease`, distribution keyring from the digest-pinned base) and per-file hashes; nothing disables them | NIST SI-7, CWE-345, CWE-494 |
| Debian over plain HTTP | Same as the base images' own `deb.debian.org` sources: integrity comes from the signatures above, not from the transport. Contents of a public archive are not secret | NIST SC-8 (integrity via signatures) |
| Ubuntu: no CA certificates in the base, so HTTPS cannot be verified | The CA bundle of the digest-pinned `alpine:3.24` image is bind-mounted for that step and given to apt with `Acquire::https::CAInfo`. TLS verification stays on; without the bundle the script stops instead of falling back | NIST SC-8, SC-23; CWE-295 avoided |
| Replay of old metadata | **SECURITY-WARNING:** `Acquire::Check-Valid-Until "false"` during the install, because a snapshot's Release files are older than their `Valid-Until` by design. The date is chosen on purpose and fixed in the Dockerfile, the signature check stays on, and the setting is removed before the step ends. A stale date is caught by the trivy release gate | NIST SI-2, RA-5 |
| A stale date leaves known vulnerabilities in | The date is bumped at every release (`--bump-snapshot`), and `scripts/release.py scan` and the CI image scan fail on fixable HIGH/CRITICAL findings, which forces a bump | NIST SI-2, SSDF RV.1 |
| Injection through the date or package names | Allow-lists in the script (`20[0-9]{6}T[0-9]{6}Z`, Debian package-name syntax) and in `--bump-snapshot`; the script never `eval`s | CWE-78, CWE-88 |
| Extra software in the image | `--no-install-recommends`, apt lists removed; the Go node installs nothing | NIST CM-7, CIS Docker 4.3 |

## Entries

What each Dockerfile installs and why. Requested by the maintainer's production-readiness to-do
(MASTER-TODO section 9, "Pin or otherwise control OS packages"); all entries were moved to the
snapshot on 2026-11-08 with `APT_SNAPSHOT=20261107T000000Z` (`deploy/Dockerfile.stage`, added by PR
#52 the same day, was moved in this PR too). The exact versions of every installed
package are in each image's `/usr/share/p2p-ai/apt-packages.txt`.

| Dockerfile | Stage | Base | Packages | Why |
|---|---|---|---|---|
| `deploy/Dockerfile.gateway.python` | runtime | python:3.13-slim (Debian trixie) | `wget`, `ca-certificates` | `wget` is the Compose health check; CA bundle for outgoing TLS |
| `deploy/Dockerfile.gateway.rust` | runtime | ubuntu:26.04 | `wget`, `ca-certificates` | the health check; CA bundle for outgoing TLS |
| `deploy/Dockerfile.gateway.typescript` | runtime | node:22-trixie-slim (Debian trixie; bookworm until 2026-11-09) | `wget` | the health check |
| `deploy/Dockerfile.node.rust` | runtime | ubuntu:26.04 | `ca-certificates` | CA bundle for the node's TLS to the gateway |
| `deploy/Dockerfile.node.cpp` | build | ubuntu:26.04 | `cmake`, `ninja-build`, `g++`, `ca-certificates`, `libssl-dev` | compiler and OpenSSL headers; build stage only, not shipped |
| `deploy/Dockerfile.node.cpp` | runtime | ubuntu:26.04 | `libstdc++6`, `libgcc-s1`, `zlib1g`, `libssl3`, `ca-certificates` | shared libraries of the node binary; CA bundle |
| `P2P-AI-Distributed/CPP/Dockerfile` | builder | ubuntu:26.04 | `g++`, `cmake`, `ninja-build`, `python3`, `libssl-dev`, `ca-certificates` | build and CTest (python3 runs the interop test); CA bundle for CMake's hash-checked downloads; not shipped |
| `P2P-AI-Distributed/CPP/Dockerfile` | runtime | ubuntu:26.04 | `libssl3t64`, `ca-certificates` | OpenSSL runtime for mTLS; CA bundle |
| `deploy/Dockerfile.stage` | build | ubuntu:26.04 | `g++`, `cmake`, `ninja-build`, `python3`, `libssl-dev`, `ca-certificates` | builds the runtime with llama.cpp and runs CTest (sharded test images); CA bundle for CMake's hash-checked downloads; not shipped |
| `deploy/Dockerfile.stage` | stage | ubuntu:26.04 | `libssl3t64`, `ca-certificates` | OpenSSL runtime of the stage binaries; CA bundle |
| `deploy/Dockerfile.stage` | tools | the `stage` image | `openssl`, `python3` | test-only: `openssl` issues the throw-away test CA, `python3` runs `deploy/sharded/shard_e2e.py` |
| `deploy/Dockerfile.node.python` | runtime | python:3.13-slim (Debian trixie) | none (upgrade only) | the base image's own packages to the snapshot date (added 2026-11-09 for apt CVE-2026-109518 and zlib1g) |
| `deploy/Dockerfile.node.typescript` | runtime | node:22-trixie-slim (Debian trixie; bookworm until 2026-11-09) | none (upgrade only) | the same, for apt CVE-2026-109518 (added 2026-11-09) |
| `deploy/Dockerfile.sandbox` | runtime | python:3.13-slim (Debian trixie) | none (upgrade only) | the same as the Python node, for the sandbox runner image (added 2026-11-09, after PR #77 added the image) |
| `deploy/Dockerfile.sandbox.lab-toolbox-debian13` | runtime | python:3.13-slim (Debian trixie) | `flawfinder`, `shellcheck`, `checksec` (pulls in `binutils`, `file`) | static security scanners the offline lab toolbox runs on the person's own code (ADR-063; added 2026-12-12 by the tool-integrations thread for Pheonix's tool-catalogue request); [lab-toolbox-requirements.md](lab-toolbox-requirements.md) |
| `deploy/Dockerfile.sandbox.dev-core-debian12` | runtime | python:3.13-slim-bookworm (Debian bookworm) | `git`, `build-essential` | the dev-core toolkit for sandbox jobs (git, gcc, g++, make); added 2026-11-09 for platform roadmap phase 4 ([features/dev-images.md](../features/dev-images.md)) |

RPM pins (no snapshot archive; each named package at its exact name-version-release, rule D8). Requested by
the same to-do item and by platform roadmap phase 4 (dev-core images on UBI, which CLAUDE.md prefers for hardened
deployments); added 2026-11-09. The versions are the ones the UBI 9.8 repositories served for the pinned base
digest on that date, read with `rpm -q` after installing the packages in a throw-away container of that digest.

| Dockerfile | Base | Package | Why |
|---|---|---|---|
| `deploy/Dockerfile.sandbox.dev-core-ubi9` | `redhat/ubi9-minimal@sha256:4b79c931…` (UBI 9.8) | `git-core-2.52.0-1.el9` | git for jobs and the read-only git tools |
| same | same | `gcc-11.5.0-17.el9_9`, `gcc-c++-11.5.0-17.el9_9` (was `-14.el9` until 2026-11-17, when UBI no longer served it), `make-4.3-8.el9` | the C and C++ toolchain of the dev-core toolkit |
| same | same | `python3.12-3.12.15-1.el9_8`, `python3.12-pip-23.2.1-5.el9` | Python 3.12 and pip for pytest (UBI 9's default `python3` is 3.9) |

Removed on 2026-11-08: `apk add ca-certificates gcompat libgcc` in `deploy/Dockerfile.node.go`. The
Go node is built with `CGO_ENABLED=0` (a static binary needs no libc compatibility layer), and the
Alpine base already has `ca-certificates-bundle`. Since slice F3 the Go node's runtime stage is the official
`node:22-alpine` image (Node.js for the workspace tool host), pinned by digest; it installs nothing either, and its
package managers are removed ([features/node-workspace-tools.md](../features/node-workspace-tools.md#in-a-container)).

The bootstrap CA image is `alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a`,
the same digest the Go gateway and ingress images use. Only its
`/etc/ssl/certs/ca-certificates.crt` is mounted, read-only, for the install step.

Exceptions (`EXCEPTIONS` in `scripts/check-dockerfile-pins.py`): none. The last one, the legacy
`p2p-ai-model-network/gateway/Dockerfile`, was deleted with that gateway on 2026-11-08.

## How to change it

Who approves: a maintainer reviews every change to this page, the script, an `ARG APT_SNAPSHOT`
line or a package list, like any Dockerfile change. A new package needs a reason in the table above.

**Move the date (at every release, and whenever a scan reports a fixable OS finding):**

1. Pick a recent UTC time, normally the start of the current or previous day, for example
   `20261201T000000Z`. Both snapshot services keep past states of the archive, so the same date
   keeps working for later rebuilds.
2. `python3 -I scripts/check-dockerfile-pins.py --bump-snapshot 20261201T000000Z`
3. Rebuild and scan: `scripts/release.py build`, `package` and `scan` (or `docker compose build`
   and the trivy commands in [features/ci-security-scanning.md](../features/ci-security-scanning.md)),
   then run the Docker tests in [features/release-process.md](../features/release-process.md).
4. Commit the date change with the scan result in the CHANGELOG and SECURITY-LOG.

**Add a package:** add it to the script call in the Dockerfile (`sh /tmp/apt-install-pinned.sh
pkg1 pkg2`), add a row to the table above with the reason and date, and rebuild. Do not add a second
apt source; the script stops if a source is not the snapshot.

**Remove a package:** delete it from the call and its row here.

**New Dockerfile:** copy the `ARG` and `RUN --mount` lines from an existing Dockerfile on the same
base. The check (D2, D7) fails until both are there.

**New RPM-based Dockerfile (UBI):** pin the base by digest and install each package as
`name-version-release` (look it up with `microdnf repoquery <name>` or `dnf list --showduplicates
<name>` in the same base image). To take fixes, move the base digest, then the versions to the ones
the new base offers; check D8 fails on an unversioned package or an `upgrade`. Red Hat keeps older
builds in the UBI repositories only for a while, so a rebuild of an old commit can fail when a
pinned version is gone (fails closed); the release images are the record in that case.

**Emergency rebuild without the snapshot service:** `docker build --build-arg APT_SNAPSHOT=live ...`
uses today's live archive and prints a warning. **SECURITY-WARNING:** the versions are then not
pinned or reproducible; use it only to ship an urgent fix while the snapshot service is down, never
commit `live` (check D7 fails on it), and rebuild with a dated snapshot afterwards.

## Risks of misconfiguring it

* **An old date** keeps old packages with known vulnerabilities. The release scan fails on fixable
  HIGH/CRITICAL findings; do not skip the bump.
* **`live` or no `ARG`**: builds float with the archive again. Caught by check D7.
* **Mounting the installer from the build context** (`source=deploy/...` without `from=apt-installer`):
  works on Docker, fails on Podman with SELinux enforcing. Never fix that by turning SELinux off.
* **Copying the installer with `COPY` instead of the bind mount** leaves it in a layer (harmless
  but untidy); a `COPY` of the CA bundle would leave a second, unmanaged CA bundle in `/tmp`.
* **Dropping the CA mount** on an Ubuntu base: the script stops with
  `Ubuntu snapshots need HTTPS: COPY a CA bundle to /tmp/apt-bootstrap-ca.crt`. Never "fix" this
  by turning off TLS verification.
* **`microdnf upgrade` in a UBI Dockerfile** (the usual advice for "get the fixes") makes every
  build pick up whatever the repository has that day. Caught by check D8; move the base digest
  instead.
* **Pointing the CA mount at an unpinned image** would let a re-pushed tag change which CAs are
  trusted for that step. Check D1 rejects it.

## Limitations

* Needs BuildKit (`RUN --mount`): the default in Docker Engine 23+, Docker Desktop and
  `docker compose`. Podman/Buildah also support `RUN --mount` (check your version). The legacy
  builder (`DOCKER_BUILDKIT=0`) cannot build these Dockerfiles.
* Ubuntu on arm64 uses `ports.ubuntu.com`, which the script does not rewrite: it stops with
  `could not point ... at the snapshot` (fails closed). The released images are amd64 today
  (multi-arch is a MASTER-TODO item). Debian snapshots cover every architecture.
* Packages that come with a base image are upgraded to the snapshot date by the script (since
  2026-11-09, after the image scan found fixable HIGH findings in apt and zlib1g; see
  [image-vulnerability-review.md](image-vulnerability-review.md)). An image whose Dockerfile does
  not run the script keeps its base image's packages: today those are the Alpine images, which
  get fixes with a new base digest, and the test-only `Dockerfile.node` and `Dockerfile.gateway`.
* A build needs the snapshot service. If it is down, the build fails (closed); retry later or use
  the emergency `live` build above.
* Language package managers (pip, npm, cargo, Go modules) are pinned by their own locks, not by
  this page: [files/deploy-requirements.md](deploy-requirements.md), `package-lock.json`,
  `Cargo.lock`, `go.sum`.

## Troubleshooting

* `apt-install-pinned: APT_SNAPSHOT must be YYYYmmddTHHMMSSZ or live`: the `ARG` is missing from
  the stage (add `ARG APT_SNAPSHOT` after its `FROM`) or has a typo.
* `Ubuntu snapshots need HTTPS: COPY a CA bundle to /tmp/apt-bootstrap-ca.crt`: add the second
  `--mount` shown above.
* `Release file ... is not valid yet`: the date is in the future, or the build machine's clock is
  wrong.
* `404 Not Found` or `Unable to locate package`: the package did not exist in the archive at that
  date (new package, or the date is before it was published). Move the date forward.
* `SSL connection failed: certificate verify failed`: the CA mount points at the wrong file or the
  bundle is empty.
* `the --mount option requires BuildKit`: enable BuildKit (`DOCKER_BUILDKIT=1`) or use Docker 23+.

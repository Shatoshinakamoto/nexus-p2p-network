# Dockerfile -- C++ distributed runtime test image (P2P-AI-Distributed/CPP).
# Purpose: build the runtime with the same CMake recipe the CI "C++20 runtime" job
#   verifies, run its CTest suite at build time, and ship a minimal non-root image
#   that runs `test_runtime` (compose profile `test`, service `p2p-runtime-tests`).
# Build context: repository root (docker-compose.yml: context ".").
# Security controls:
#   - Hardened flags come from CMakeLists.txt p2pgpu_harden(): -Wall -Wextra -Wpedantic
#     -Werror, -fstack-protector-strong, _FORTIFY_SOURCE=3 (Release), full RELRO/now
#     (STIG APSC-DV-002590 class memory protections; CWE-121/122 mitigation).
#   - zstd/lz4/libsodium are fetched by CMake from pinned URLs with SHA-256 hashes
#     (SLSA / NIST SP 800-161 supply-chain integrity); OpenSSL comes from the distro.
#   - The build fails if any CTest fails, so a broken runtime never becomes an image.
#   - Runtime stage: no compiler, non-root UID, only shared libs actually needed (CWE-250).
#   - Base images pinned by digest; APT packages from a dated archive snapshot (APT_SNAPSHOT).

# ---- Stage 1: build and test ----------------------------------------------------
# SECURITY: base image pinned by digest (tag kept for readability), so a re-pushed tag cannot change
# what is built (SLSA, CIS Docker 4.2, NIST CM-2). Dependabot proposes digest updates; trivy scans in CI.
# SECURITY: APT packages come from the Ubuntu archive snapshot of this date, so every build of this
# Dockerfile installs the same versions (deploy/apt-install-pinned.sh, docs/files/os-package-pinning.md;
# NIST CM-2, SLSA). Bump it at every release (scripts/check-dockerfile-pins.py --bump-snapshot).
ARG APT_SNAPSHOT=20261218T000000Z
# The snapshot installer as a build stage. RUN steps bind-mount it from here, not from the build context:
# Podman machines with SELinux enforcing (the Windows Hyper-V machine, Fedora CoreOS) refuse bind mounts of
# build-context files ("Permission denied"), while mounts from a stage work on Docker and Podman alike
# (container engines W4, 2026-11-23). SECURITY: still never copied into an image; scratch holds only this file.
FROM scratch AS apt-installer
COPY deploy/apt-install-pinned.sh /apt-install-pinned.sh

FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS builder
ARG APT_SNAPSHOT

# Build toolchain only; --no-install-recommends keeps the attack surface small.
# SECURITY: packages from the APT_SNAPSHOT date, signature- and hash-checked by apt against the
# distribution keyring (CWE-494). The installer is bind-mounted, so it is not left in a layer.
# snapshot.ubuntu.com is HTTPS-only and this base has no CA certificates yet: the CA bundle of the
# digest-pinned Alpine image verifies TLS for this one step (TLS verification stays on).
RUN --mount=type=bind,from=apt-installer,source=/apt-install-pinned.sh,target=/tmp/apt-install-pinned.sh \
    --mount=type=bind,from=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/apt-bootstrap-ca.crt \
    APT_SNAPSHOT="$APT_SNAPSHOT" sh /tmp/apt-install-pinned.sh g++ cmake ninja-build python3 libssl-dev ca-certificates

WORKDIR /build
COPY P2P-AI-Distributed/CPP/ ./P2P-AI-Distributed/CPP/

# Release build so _FORTIFY_SOURCE=3 applies; CTest gates the image.
RUN cmake -S P2P-AI-Distributed/CPP -B out -G Ninja -DCMAKE_BUILD_TYPE=Release \
    && cmake --build out \
    && ctest --test-dir out --output-on-failure

# ---- Stage 2: minimal runtime ---------------------------------------------------
FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS runtime
ARG APT_SNAPSHOT

# Only the OpenSSL runtime is dynamic (zstd/lz4/sodium are linked statically).
# SECURITY: packages from the APT_SNAPSHOT date, signature- and hash-checked by apt against the
# distribution keyring (CWE-494). The installer is bind-mounted, so it is not left in a layer.
# snapshot.ubuntu.com is HTTPS-only and this base has no CA certificates yet: the CA bundle of the
# digest-pinned Alpine image verifies TLS for this one step (TLS verification stays on).
RUN --mount=type=bind,from=apt-installer,source=/apt-install-pinned.sh,target=/tmp/apt-install-pinned.sh \
    --mount=type=bind,from=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/apt-bootstrap-ca.crt \
    APT_SNAPSHOT="$APT_SNAPSHOT" sh /tmp/apt-install-pinned.sh libssl3t64 ca-certificates

WORKDIR /app
COPY --from=builder /build/out/test_runtime ./test_runtime
COPY --from=builder /build/out/smoke ./smoke
COPY --from=builder /build/P2P-AI-Distributed/CPP/protocol ./protocol

# SECURITY: run as an unprivileged user with no login shell (CWE-250, CIS Docker 4.1).
# SECURITY: the ubuntu:26.04 base ships Canonical's Pebble service manager (/usr/bin/pebble, not a dpkg
# package) built with Go 1.27.3; trivy flags six fixable HIGH stdlib CVEs in it (fixed in Go 1.27.5). This
# image never runs it, so remove it: smaller attack surface, no unpatched binary (NIST CM-7, SI-2; CIS Docker 4.3).
# Drop this line once the pinned base digest ships a rebuilt pebble.
RUN rm -f /usr/bin/pebble \
    && useradd --system --no-create-home --shell /usr/sbin/nologin p2p \
    && chown -R p2p:p2p /app
USER p2p

# Self-test on demand; this image runs tests and serves no network ports.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["./smoke"]

CMD ["./test_runtime"]

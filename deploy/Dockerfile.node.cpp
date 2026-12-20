# C++ node image selected by NODE_LANG=cpp (docker-compose.yml p2p-node, deploy/peer-node/compose.yml).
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

FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
ARG APT_SNAPSHOT
ENV DEBIAN_FRONTEND=noninteractive
# SECURITY: packages from the APT_SNAPSHOT date, signature- and hash-checked by apt against the
# distribution keyring (CWE-494). The installer is bind-mounted, so it is not left in a layer.
# snapshot.ubuntu.com is HTTPS-only and this base has no CA certificates yet: the CA bundle of the
# digest-pinned Alpine image verifies TLS for this one step (TLS verification stays on).
RUN --mount=type=bind,from=apt-installer,source=/apt-install-pinned.sh,target=/tmp/apt-install-pinned.sh \
    --mount=type=bind,from=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/apt-bootstrap-ca.crt \
    APT_SNAPSHOT="$APT_SNAPSHOT" sh /tmp/apt-install-pinned.sh cmake ninja-build g++ ca-certificates libssl-dev
WORKDIR /src
COPY P2P-AI-Nodes/CPP/ ./
RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build --target p2pnode

FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG APT_SNAPSHOT
# SECURITY: packages from the APT_SNAPSHOT date, signature- and hash-checked by apt against the
# distribution keyring (CWE-494). The installer is bind-mounted, so it is not left in a layer.
# snapshot.ubuntu.com is HTTPS-only and this base has no CA certificates yet: the CA bundle of the
# digest-pinned Alpine image verifies TLS for this one step (TLS verification stays on).
RUN --mount=type=bind,from=apt-installer,source=/apt-install-pinned.sh,target=/tmp/apt-install-pinned.sh \
    --mount=type=bind,from=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf,source=/etc/ssl/certs/ca-certificates.crt,target=/tmp/apt-bootstrap-ca.crt \
    APT_SNAPSHOT="$APT_SNAPSHOT" sh /tmp/apt-install-pinned.sh libstdc++6 libgcc-s1 zlib1g libssl3 ca-certificates
# SECURITY: the ubuntu:26.04 base ships Canonical's Pebble service manager (/usr/bin/pebble, not a dpkg
# package) built with Go 1.27.3; trivy flags six fixable HIGH stdlib CVEs in it (fixed in Go 1.27.5). This
# image never runs it, so remove it: smaller attack surface, no unpatched binary (NIST CM-7, SI-2; CIS Docker 4.3).
# Drop this line once the pinned base digest ships a rebuilt pebble.
RUN rm -f /usr/bin/pebble \
    && useradd --system --uid 10001 --no-create-home p2p && mkdir -p /data && chown 10001:10001 /data
WORKDIR /app
COPY --from=build /src/build/p2pnode /usr/local/bin/p2pnode
# One entrypoint for all five node images: it validates the P2P_NODE_* variables, writes the
# config and execs this image's node. `run` (the default) starts the node; any other arguments,
# for example --version, go straight to the node binary.
# SECURITY: the script is owned by root and read-only for the node user, so the node cannot
# change how it is started (CIS Docker 4.x, NIST CM-5).
COPY deploy/node-native-entrypoint.sh /app/node-native-entrypoint.sh
# Capability record v1 probe (docs/platform-roadmap.md phase 2): read-only, run by the entrypoint.
COPY deploy/probe-platform.sh /app/probe-platform.sh
ENV P2P_NODE_LANG=cpp
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/app/node-native-entrypoint.sh"]
CMD ["run"]

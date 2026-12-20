# Go node image selected by NODE_LANG=go (docker-compose.yml p2p-node, deploy/peer-node/compose.yml).
#
# Two stages: the node binary is built static (CGO_ENABLED=0) in the Go image, then copied onto the
# official Node.js 22 Alpine image. Node.js is there only for the node's workspace tool host
# (mcp_host, docs/features/node-workspace-tools.md), which stays off unless the operator sets
# P2P_NODE_MCP_NODE_PATH=/usr/local/bin/node. Both base images are pinned by digest (SLSA, NIST
# SP 800-161); update a digest only together with its tag and a CVE check (docs/SECURITY-LOG.md).
FROM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY P2P-AI-Nodes/Go/ ./
# A static binary: it needs no C library from the runtime image (no gcompat layer).
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/p2pnode ./cmd/p2pnode

# Node.js 22.23.4 on Alpine 3.24 (node:22-alpine). The toolkit needs Node.js 22.13 or later; the
# node checks the version again when its tool host starts. The image already has the CA bundle
# (ca-certificates-bundle) the node uses for an https gateway, and libgcc/libstdc++ for Node.js, so
# nothing is installed at build time.
# SECURITY: nothing is installed from the live package index, so the image is exactly the pinned
# base plus the binary (NIST CM-2, CM-7 least functionality; scripts/check-dockerfile-pins.py).
FROM docker.io/library/node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
# SECURITY: remove what the node never runs: the package managers (npm, npx, corepack, yarn) and
# their bundled modules, so no tool can install packages and their CVEs leave the image (CIS
# Docker 4.3, NIST CM-7 least functionality); the base image's entrypoint script; and its unused
# "node" account (uid 1000) (CIS Docker 4.1, NIST AC-2). The toolkit uses only Node.js built-ins.
RUN rm -rf /usr/local/lib/node_modules /opt/yarn-v* \
        /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
        /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/docker-entrypoint.sh \
 && deluser node \
 && adduser -D -H -u 10001 p2p && mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data
COPY --from=build /out/p2pnode /usr/local/bin/p2pnode
# One entrypoint for all five node images: it validates the P2P_NODE_* variables, writes the
# config and execs this image's node. `run` (the default) starts the node; any other arguments,
# for example --version, go straight to the node binary.
# SECURITY: the script is owned by root and read-only for the node user, so the node cannot
# change how it is started (CIS Docker 4.x, NIST CM-5).
COPY deploy/node-native-entrypoint.sh /app/node-native-entrypoint.sh
# Capability record v1 probe (docs/platform-roadmap.md phase 2): read-only, run by the entrypoint.
# It now also reports the Node.js runtime (language javascript, runtime node), without npm.
COPY deploy/probe-platform.sh /app/probe-platform.sh
ENV P2P_NODE_LANG=go
# SECURITY: a non-root user with no password and no home directory (CIS Docker 4.1).
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/app/node-native-entrypoint.sh"]
CMD ["run"]

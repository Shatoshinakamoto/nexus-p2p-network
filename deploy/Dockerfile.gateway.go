# Go gateway image selected by GATEWAY_LANG=go.
# SECURITY: build from the pinned Go toolchain, emit a static binary and run as non-root (CIS Docker 5.2, 5.5).
FROM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
# The gateway imports this repository's Go node (package builtin, GATEWAY_SANDBOX=local, ADR-037 P3b) through a
# replace directive (../../P2P-AI-Nodes/Go), so both source trees keep their places under /src.
WORKDIR /src/P2P-AI-Gateways/Go
COPY P2P-AI-Nodes/Go/ /src/P2P-AI-Nodes/Go/
COPY P2P-AI-Gateways/Go/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway

FROM docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# SECURITY: pull the Alpine security fixes published since the pinned base digest (busybox, OpenSSL;
# trivy found 13 fixed HIGH CVEs on 2026-12-18 while alpine:3.24 itself was not rebuilt). NIST SI-2, RA-5.
RUN apk upgrade --no-cache
# SECURITY: least privilege: dedicated UID; only the /data and /pub volumes are writable.
# /data (0700) holds secrets: the state file and the node command-signing seed.
# /pub (0755) holds only the public node key that nodes mount read-only. A new named volume copies
# this ownership and mode, so the container needs no CHOWN capability (CIS Docker 5.3).
RUN adduser -D -H -u 10001 p2p \
 && mkdir -p /data /pub && chown 10001:10001 /data /pub && chmod 0700 /data && chmod 0755 /pub
COPY --from=build /out/gateway /usr/local/bin/gateway
USER 10001:10001
# 8080: API (web, API clients). 8090: node attachment (GATEWAY_NODE_LISTEN), only when set.
EXPOSE 8080 8090
ENTRYPOINT ["/usr/local/bin/gateway"]

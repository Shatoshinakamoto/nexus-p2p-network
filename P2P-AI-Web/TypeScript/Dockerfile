# Web frontend/platform image (Next.js standalone server, SQLite in /data).
# Used by the root docker-compose.yml `web` service; CI builds it, smoke-tests it, scans it with trivy
# and publishes it to GHCR. Docs: docs/features/ci-security-scanning.md.
#
# SECURITY summary:
#   * Base image pinned by digest (tag kept for readability), so a re-pushed tag cannot change what is
#     built (SLSA, CIS Docker 4.2, NIST CM-2). Dependabot proposes digest updates.
#   * `npm ci` installs exactly what package-lock.json records, with its integrity hashes (CWE-494).
#   * The runtime stage holds only the traced standalone server: no dev dependencies, no build
#     toolchain and no package manager (CIS Docker 4.3, NIST CM-7 least functionality).
#   * Non-root user, no secrets baked in (configuration comes from the environment at run time).

# ---- build stage: full toolchain, never shipped
FROM docker.io/library/node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS builder
WORKDIR /build
# NEXT_OUTPUT_STANDALONE=1 makes next.config.ts emit .next/standalone (a self-contained server).
ENV NEXT_TELEMETRY_DISABLED=1 NEXT_OUTPUT_STANDALONE=1
COPY package.json package-lock.json ./
# SECURITY: lockfile-exact install with integrity verification; no audit/fund network calls.
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# ---- runtime stage
FROM docker.io/library/node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runtime
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0 DB_PATH=/data/p2p.db NODE_NO_WARNINGS=1
WORKDIR /app
# SECURITY: the runtime only runs `node server.js`, so the package managers bundled in the base image
# (npm, npx, corepack, yarn) are removed. npm's vendored dependencies carried fixable HIGH findings in
# the trivy image scan on 2026-11-02 (brace-expansion, ip-address, pacote, picomatch, sigstore), and a
# package manager in a production image is attack surface it never uses (CIS Docker 4.3, NIST CM-7).
# SECURITY: pull Alpine security fixes published since the pinned base digest (busybox heap overflow
# fixed in 1.38.0-r12 found by the 2026-12-19 trivy replay). NIST SI-2, RA-5.
RUN apk upgrade --no-cache
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-* \
 && adduser -D -s /bin/sh p2p && mkdir -p /data && chown p2p:p2p /data
# SECURITY: application files stay root-owned and read-only to the service user; only /data (SQLite)
# is writable by it, so a compromised process cannot modify the server code (CWE-732).
COPY --from=builder /build/.next/standalone ./
COPY --from=builder /build/.next/static ./.next/static
COPY --from=builder /build/public ./public
USER p2p
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1
CMD ["node", "server.js"]

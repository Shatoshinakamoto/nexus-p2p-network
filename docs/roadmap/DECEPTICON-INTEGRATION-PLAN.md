# Decepticon Offline Security Lab Integration (`nexus-p2p-network`)

Date: 2026-12-17. Incorporates **Decepticon** (`BitterSecurity/Decepticon`) as an opt-in offline security lab engine alongside `native` and `artex` under ADR-063 (`POST /v1/labs`).

## Security Controls
- **Off by default**: Requires `GATEWAY_OFFLINE_LAB=on` and explicit `GATEWAY_OFFLINE_LAB_ENGINES=native,decepticon` (default remains `native`).
- **No-network container isolation**: Lab runners must advertise `isoContainer` with zero network egress; `POST /v1/labs` rejects any `url`, `host`, or `ip` field (`CWE-918`). Targets are uploaded `file_id`s or readable project versions only.
- **Mandatory authorization & signed attestation**: Every request requires `authorization.statement` (`"own_code"` or `"authorized"`), and the gateway verifies the runner's Ed25519 `lab_attestation` before returning any report artifact (`NIST SI-7 / AU-10`).
- **Companion NEXUS Engine adapter**: Local developers using NEXUS Engine can drive a local Decepticon instance via `/v1/nexus/decepticon/*` (`NEXUS_DECEPTICON=1`).

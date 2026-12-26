# Settings-share relay (`/v1/settings-shares`)

Status: built 2026-12-07 (NEXUS thread "Add project settings export and share codes"). Off by default.
Code: `P2P-AI-Gateways/Go/internal/gateway/settings_shares.go`. Client side: nexus-engine
`claude-rust/core/src/settings_share.rs` and the `nexus-settings` CLI (nexus-engine
`docs/features/settings-export-and-share.md`).

## 1. Overview

NEXUS can share project settings with a 16-character code (64 random bits, or 32 characters for 128 bits). That
is far too short to hold the settings, so NEXUS encrypts them end to end and stores the ciphertext under a lookup
id derived one-way from the code. This relay lets a P2P-AI gateway be that store, so a code made on one computer
opens on any computer that uses the same gateway. The gateway never sees the code, the key or the settings.

`p2pnode --share-op` uses the same store for the sealed parts of a shared conversation ([session sharing](session-sharing.md)).

## 2. How it works

| Request | Headers | Answers |
|---|---|---|
| `PUT /v1/settings-shares/{id}` body = envelope (starts `NXE`, at most 256 KiB) | `X-Share-Expires` (unix seconds, at most 30 days ahead), `X-Share-Max-Uses` (0 = until expiry), `X-Share-Revoke-Hash` (64 hex) | 201, 400, 401 (keys mode), 409 id taken, 413, 429, 507 store full |
| `GET /v1/settings-shares/{id}` | | 200 envelope (counts one use), 404 unknown / expired / used up |
| `DELETE /v1/settings-shares/{id}` | `X-Share-Revoke-Token` (32 hex) | 204, 403 wrong token, 404 |

`{id}` is 32 lower-case hex digits. Shares live in memory; expired and used-up shares are deleted on access and by
a sweep. With `GATEWAY_SETTINGS_SHARES_DIR` (an absolute folder) each share is also kept as two owner-only files,
`<id>.nxe` (the ciphertext) and `<id>.json` (`{"v":1,"expiresAt","maxUses","uses","revokeHash"}`), written
atomically, so shares survive a restart. On start the gateway loads valid shares and deletes expired, used-up,
damaged and stray files; a folder it cannot use stops start-up. Modes: `off` (every share route answers 404), `open` (no key; home or LAN gateway), `keys` (an API key
of this gateway is needed, as for any other `/v1` route).

## 3. How it is secure

- End-to-end encryption: only a 128-bit id and AES-256-GCM ciphertext reach the gateway (NIST SC-8, SC-28).
- Off by default (CM-7). Input allow-lists for id, hash, token and numbers; body must start with `NXE` (CWE-20).
- Resource caps: 256 KiB per share, 64 MiB and `SETTINGS_SHARES_MAX` shares in total, 30 PUTs per address per
  hour in open mode, plus the gateway's per-IP limiter (CWE-400, CWE-770, SC-5).
- Revoke needs the token whose SHA-256 was stored, compared in constant time (CWE-640, CWE-208).
- Ids and bodies are never logged (CWE-532). Expiry capped at 30 days (SI-12).
- Disk copy (opt-in): 0700 folder, 0600 files, atomic writes, links refused, size-capped reads; only ciphertext and
  a revoke-token hash on disk (SC-28, CWE-732, CWE-59). If a use count cannot be saved the share is deleted, so a
  restart can never serve it beyond its limit (fail closed, CWE-636).

## 4. How to use it

```bash
GATEWAY_SETTINGS_SHARES=open ./gateway                 # home / LAN gateway
GATEWAY_SETTINGS_SHARES=keys GATEWAY_SETTINGS_SHARES_MAX=500 ./gateway
GATEWAY_SETTINGS_SHARES=open GATEWAY_SETTINGS_SHARES_DIR=/var/lib/p2p-gateway/shares ./gateway   # survives restarts
# on a NEXUS computer
NEXUS_SHARE_RELAYS=https://gw.example.net nexus-settings share --once
NEXUS_SHARE_RELAYS=https://gw.example.net nexus-settings import 30b6-f63d-9ad3-c973
```

NEXUS Desktop uses every saved P2P-AI connection as a relay when Connections are on, with that connection's key.

## 5. Dependencies

Go standard library only (`crypto/sha256`, `crypto/subtle`, `regexp`).

## 6. Limitations and known risks

- Without `GATEWAY_SETTINGS_SHARES_DIR` a restart drops every share. With it, anyone who can read the folder gets
  ciphertext only, but can copy or delete shares; keep it on the gateway's own disk.
- In `open` mode anyone who can reach the gateway can store up to the caps; keep `open` to home or LAN gateways.
- A 64-bit code can be guessed only by trying ids against this gateway; the per-IP limiter, use limits and short
  expiry bound that (accepted risk, SECURITY-LOG).

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 404 on every share route | `GATEWAY_SETTINGS_SHARES` is `off`. |
| 401 | `keys` mode: the client needs this gateway's API key (`NEXUS_SHARE_RELAY_KEY`). |
| 507 | Store full (raise `GATEWAY_SETTINGS_SHARES_MAX` or wait for shares to expire), or the share folder cannot be written. |
| `startup error: settings shares folder` | `GATEWAY_SETTINGS_SHARES_DIR` is not a usable folder (or is a link). |
| 429 | More than 30 shares per hour from one address in `open` mode. |

## 8. Test evidence

- Unit tests `TestSettingsShares*` and the full Go module: [`2026-12-07_053655Z_gateway_9aa43b0`](../../HistoryTest/runs/2026-12-07_053655Z_gateway_9aa43b0/RUN.md).
- End to end with NEXUS `nexus-settings` through this relay (open and keys mode, 20/20): nexus-engine
  `HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4`.

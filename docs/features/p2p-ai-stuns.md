# P2P-AI-Stuns: the project's own public STUN servers

Status: phase 4 of [ADR-032](../DECISIONS.md#adr-032--a-private-master-gateway-registers-public-gateways-and-p2p-ai-stuns-gateways-and-nodes-can-opt-out),
built 2026-11-21 (`p2preach` 0.4.0). Not released: releases are paused until everything is implemented and tested.
Design: [master-gateway-design.md](master-gateway-design.md).

## 1. Overview

A node or gateway behind NAT asks a STUN server what its public address is before it can punch a direct path
(ADR-026). Until now the choices were the setup's own list, the TandemForge preset or the big public servers, whose
operators see every address that asks. P2P-AI-Stuns is a STUN server the project runs (and that volunteers with a
public IP may opt in to run, decision M6). Each one signs a short registration and sends it to the master registry
every 5 minutes. The registry lists it only after its own STUN probe gets an answer, and the apps read the
master-signed list (phase 5).

## 2. How it works

```mermaid
flowchart LR
  S["p2preach stuns<br/>(UDP 3478, DNS-only name)"] -->|"POST /v1/stuns/register<br/>Ed25519-signed, every 300 s"| R[master registry]
  R -->|"one STUN Binding probe"| S
  A[desktop app / setup] -->|"GET /v1/stuns<br/>root -> online key signed"| R
  A -->|STUN Binding| S
```

* `p2preach stuns` runs the same responder as `stun-serve` and a register loop in one process. If the responder
  stops, the loop stops too, and the entry expires from the list within 900 s.
* The registration is `"P2PSTUNS-REG-V1\n"` plus the canonical JSON of
  `{expires_at, host, issued_at, kind:"stuns_register", port, public_key, seq, v:1}` (keys sorted, no spaces),
  signed with the server's Ed25519 key. It is valid for 900 s and `seq` is the unix time, so the number grows
  across restarts and the registry refuses replays.
* With no registry address (the default until the master is live and a release ships its address, M7), the server
  only answers STUN and says so in its log.
* Packaging: the image `deploy/Dockerfile.stuns` (a static binary on `scratch`, 14 MB), the Compose folder
  `deploy/stuns/`, and `p2preach` in the release binaries (`scripts/release.py binaries`) for Linux, Windows and
  macOS on amd64 and arm64.

### In the desktop app (phase 5)

The app's Rust core fetches `GET /v1/stuns` from the master registry and verifies the list under the root keys built
into the app. It then shows the servers on the Connectivity page and offers **Use P2P-AI-Stuns** on the Setup page.
The core is `master_list` ([desktop-app-core.md](desktop-app-core.md)). Nothing is fetched when the setup opted out
(`P2P_MASTER=off`), or when neither the release nor `.env` names a registry and a root key. For a test, add these to
the setup's `.env`:

```
P2P_MASTER_REGISTRY_URL=https://registry.example.org     # or http://127.0.0.1:<port> for a local test (DEV ONLY)
P2P_MASTER_ROOT_KEYS=<base64 root public key>[,<second key during a rotation>]
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Someone lists a server they do not run, or replays an old sign-up | Ed25519 signature with a domain prefix over every field, life of at most 900 s, increasing `seq`; the registry also probes the server itself | CWE-345, CWE-294, NIST SC-8 |
| The server key leaks | Seed in a 0600 file in its own volume (created on first start), never in the image, an environment value or a log; only the public key is printed | CWE-798, CWE-532, CWE-732 |
| Sign-up read or changed on the way | https only, TLS 1.2+, verified certificates (system roots or `--ca`); no credentials in the URL; redirects are not followed | CWE-319, CWE-601, NIST SC-8, SP 800-52r2 |
| The registry's answer injects log lines | Only the HTTP status and an `[a-z_]` error code are printed | CWE-117 |
| The server is used to flood someone (reflection) | The responder answers only exact 20-byte Binding requests, rate limited per /24 or /56 and in total; answers are at most 2.2 times the request | CWE-406, NIST SC-5 |
| Container escape or misuse | `scratch` image, UID 10008, read-only root, every capability dropped, no-new-privileges, 64 MB and 64 processes, only 3478/udp published | CIS Docker 4.1, 4.3, 5.3, 5.12, 5.25, NIST CM-7 |
| Bad settings | Every value is checked (host name or IPv4 the registry accepts, ports, interval 60-600 s) and the process stops on any error (exit 2) | CWE-20, NIST CM-6 |

`--allow-http` (`STUNS_ALLOW_HTTP=1`) sends the sign-up in plain text. It is **INSECURE, DEV ONLY**, and exists for a
registry on the same Compose network (the master's local test run). The log says so when it is on.

## 4. How to use it

Needs a host with its own public IP, UDP 3478 open and a DNS-only (grey cloud) name. Cloudflare's proxy does not
carry UDP.

```bash
cp deploy/stuns/.env.example deploy/stuns/.env
# set STUNS_PUBLIC_HOST=stun1.example.org (and STUNS_REGISTRY_URL once the master is live)
docker compose -f deploy/stuns/compose.yml up -d --build
docker compose -f deploy/stuns/compose.yml logs stuns     # "stuns-register: listed", or the refusal code
```

The first start creates the key and logs its public key. A project-run server's public key goes into the registry's
`REGISTRY_STUNS_KEYS` (the private master repository). A volunteer server is listed as `volunteer` only when the registry runs with
open sign-up.

Without Docker, with the release binary:

```bash
p2preach keygen --out ~/.p2p-stuns.seed            # or let --create-key make it
p2preach stuns --public-host stun1.example.org --key-file ~/.p2p-stuns.seed --registry https://registry.example.org
p2preach stuns-register --public-host stun1.example.org --key-file ~/.p2p-stuns.seed --registry https://registry.example.org
```

Every flag: [commands/p2preach.md](../commands/p2preach.md#stuns-and-stuns-register-p2p-ai-stuns-040). Every Compose
setting: [configuration/stuns-compose.md](../configuration/stuns-compose.md).

## 5. Dependencies

No new dependency. `p2preach` uses the Go standard library for signing, TLS and HTTP. The image builds with the
pinned `golang:1.27.4-alpine` image (the same digest as the other Go images) and copies only its CA bundle.
govulncheck was not run in this change. The module's dependencies are unchanged since the last check
([SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* The master is not live yet (phase 6), so there is no default registry and nothing is registered unless an
  operator sets `STUNS_REGISTRY_URL`.
* The registry probes the first address the host name resolves to. A name with several addresses must have a
  server on the first one.
* A server behind its own NAT or firewall without UDP 3478 open fails the probe (`422 probe_failed`) and is not
  listed.

## 7. Troubleshooting

| Log line | Meaning and fix |
|---|---|
| `no registry set: answering STUN only` | `STUNS_REGISTRY_URL` is empty: expected until the master is live |
| `refused, status 403 not_allowed` | The registry does not know this key: send the logged public key to the master operator, or ask for open sign-up |
| `refused, status 422 probe_failed` | The registry's probe got no answer: open UDP 3478 to this host, use a DNS-only record, check `STUNS_PUBLIC_HOST` |
| `refused, status 429 probe_busy` | The registry probes a target at most once a minute; the loop retries after 5-40 s |
| `refused, status 409 stale_seq` | The clock went backwards, or two servers share one key: fix the clock, give each server its own key |
| `registry not reachable` | DNS, firewall or TLS: check the URL, and `--ca` for a private CA |
| `key file: ... must not be readable by group or others` | `chmod 600` the key file |

## 8. Test evidence

* 2026-11-23, cloud, phase 5 (desktop app): [HistoryTest/runs/2026-11-23_031548Z_desktop-stuns_fb48f8e](../../HistoryTest/runs/2026-11-23_031548Z_desktop-stuns_fb48f8e/RUN.md): desktop core 111 passed (registry-signed vectors), live test against a running registry with a self-registered `p2preach stuns`, UI smoke 72/72.

* 2026-11-21, cloud: [HistoryTest/runs/2026-11-21_182017Z_stuns_e365c82](../../HistoryTest/runs/2026-11-21_182017Z_stuns_e365c82/RUN.md):
  Go node module tests (the new `stunscmds_test.go`: format, refusals, verified TLS, no redirect, safe answer
  codes, retry loop), cross builds for Windows, macOS and Linux arm64, `release.py` tests, Dockerfile pin and
  Compose hardening checks, a dormant container answering STUN, and the private master runs (native 18/18
  with `p2preach stuns`, Compose 17/17 with this image).

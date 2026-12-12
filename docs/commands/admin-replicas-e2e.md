# `scripts/admin_replicas_e2e.py` - admin GUI pass on real binaries (Redis replicas, allow-list, phone width)

## Purpose

The unit tests cover the admin page's shared audit trail, usage history and job list with miniredis, and the admin
allow-list with in-process servers. This script runs the parts they cannot, on Linux and on Windows alike: the real
gateway binaries built from the checkout, a real Redis server, real loopback sockets and (with `--browser`) a real
Chromium-family browser at 390 px. It automates sections B, C and D of the admin GUI PC checklist
(`batch5-admin-activity-steps.md` in the project files, written 2026-11-10 for PRs #203-#215). Section A of that
checklist is the four gateways' own test suites, run as usual.

```
python3 scripts/admin_replicas_e2e.py [--redis auto|server|docker] [--browser] [--keep] [--out DIR]
```

**Privileges.** An ordinary user. `--redis docker` needs a user that may use Docker; no root, no Administrator.

## How it works

```mermaid
flowchart LR
  S["admin_replicas_e2e.py"] --> A["Go gateway gw-a"] & B["Go gateway gw-b"]
  A & B -->|"redis:// loopback, prefix p2pci"| R["Redis (redis-server or digest-pinned container)"]
  NA["Go node A"] --> A
  NB["Go node B"] --> B
  NA & NB --> M["mock Ollama"]
  S -. "--browser" .-> P["admin_phone_check.mjs\n390 px headless"] --> A
```

| Section | Checks |
|---|---|
| B | each gateway has its own Go node online; a rebalance on A shows in B's audit trail with `replica: gw-a`; a wrong-key call on B shows as `denied` on A; a job started on B is in A's job list before A ran any; usage history agrees on both after one maintenance tick; Redis holds `audit`, `usagehist` and `jobs` keys, each with a TTL, and no key name contains a key, key id or address; with Redis stopped the audit view answers 200 with `replica_only: true`, `/health` stays fast and the log says "admin page shows this replica only"; Redis back gives the shared view again; A writes its history file on shutdown (owner-only mode bits on POSIX; skipped on Windows, where the run folder's NTFS ACLs protect it) and, restarted without Redis, still shows its earlier rebalance |
| C | with `GATEWAY_ADMIN_ALLOW_CIDRS=203.0.113.0/24` the admin key from 127.0.0.1 gets 403 `admin access is not allowed from this address` while `/health` and `/admin` answer 200; with 127.0.0.1 added the admin API answers 200; `10.0.0.0/33` stops start-up with a message naming the setting. |
| D | `scripts/admin_phone_check.mjs` against gateway A (two replicas, Replica column expected): connect, open every tab, no horizontal page scroll, Activity draws 168 hourly bars with the busiest-keys and audit tables, Data lists projects, Disconnect clears the key, no console error apart from the optional-feature 404s (`/v1/admin/federation`, `/v1/admin/federation/hub`, `/v1/admin/discovery` answer 404 when the feature is off and the page shows it as off). One screenshot per tab |

The gateways run with `GATEWAY_REBALANCE_INTERVAL_SEC=2` so a maintenance tick (which writes usage to Redis and the
history file) comes within seconds instead of 15 s.

## Options

| Option | Default | What it does |
|---|---|---|
| `--redis auto\|server\|docker` | `auto` | `server` starts `redis-server` from PATH (`--bind 127.0.0.1 --protected-mode yes`, no persistence); `docker` runs `redis:7-alpine` pinned by digest (the same pin as `docker-compose.yml`), published on `127.0.0.1` only, `--cap-drop ALL`, `no-new-privileges`, random container name, removed at the end; `auto` picks `server` when it is on PATH |
| `--browser` | off | run section D (needs Node.js and Playwright, see below) |
| `--keep` | off | keep the 0700 work folder and print its path |
| `--out DIR` | none | copy every log and screenshot there, after the run's secrets are scrubbed from them |

`admin_phone_check.mjs` can also run alone. It reads only its environment: `ADMIN_URL` (loopback `http://` or any
`https://`), `ADMIN_KEY` (secret), `ADMIN_SHOTS`, `ADMIN_LABEL`, `ADMIN_EXPECT_REPLICA` (`1`/`0`) and
`ADMIN_BROWSER_CHANNEL` (`msedge`, `chrome` or `chromium`: use an installed browser, for example with
`playwright-core`, which ships none). `admin_replicas_e2e.py` passes `NODE_PATH`, `PLAYWRIGHT_BROWSERS_PATH` and
`ADMIN_BROWSER_CHANNEL` on from its own environment.

**Exit codes.** 0 every check passed, 1 a check failed, 2 a setup error (build, Redis or a gateway did not start).
**Output.** `PASS:`, `FAIL:`, `SKIP:` lines and `summary: N passed, N failed, N skipped`.

## How it is secure

* Loopback only, ephemeral ports; Redis is bound to 127.0.0.1 (CIS Docker 5.13). Plain `redis://` without a password
  is a TEST ONLY setting for this throwaway server; production uses `rediss://` with a password.
* The admin key, enroll token and signing key are made per run from the OS CSPRNG (CWE-338) and live in a 0700 temp
  folder (CWE-377). The browser check gets the admin key through its environment, never argv (CWE-214), and never
  prints it; the page keeps the key in a password field. Every kept log is searched for the run's secrets and
  scrubbed; a hit is a failed check (CWE-532).
* Argument lists only, never a shell (CWE-78); children get an environment built from scratch (CWE-526).
* Only processes and the one container this run created are stopped or removed.
* The browser target is allow-listed to loopback http or https (CWE-918, CWE-319).

## Examples

```
# Linux, the quick way (redis-server installed):
python3 scripts/admin_replicas_e2e.py
# Everything, with Playwright's own Chromium:
NODE_PATH=$(npm root -g) python3 scripts/admin_replicas_e2e.py --browser --out /tmp/admin-run
# Windows PC: Redis in Docker, headless Edge through playwright-core:
set NODE_PATH=D:\p2p-ai-ci\tools\cdp\node_modules
set ADMIN_BROWSER_CHANNEL=msedge
python scripts\admin_replicas_e2e.py --redis docker --browser --out D:\p2p-ai-ci\adm\logs\bcd
```

## Limitations

* No long soak of the Redis history (see `scripts/load-soak.sh` for soak runs) and no reverse proxy in front of the
  allow-list (the gateway sees the proxy's address by design).
* The browser check reads layout at one width (390 px); it is not an accessibility audit.

## Troubleshooting

* `Executable doesn't exist ... ms-playwright`: set `PLAYWRIGHT_BROWSERS_PATH` to where the browsers are, or use
  `ADMIN_BROWSER_CHANNEL=msedge`.
* `--redis docker` fails at once: Docker Desktop is not running, or the image cannot be pulled.

## Test evidence

* Cloud (Linux, redis-server, Playwright Chromium), 41 of 41:
  [2026-11-17_084453Z_admin-gui_ddb634a](../../HistoryTest/runs/2026-11-17_084453Z_admin-gui_ddb634a/RUN.md).
* Windows PC, B and C (Redis container, Go and Rust allow-list), 28 passed, 1 skipped:
  [2026-11-17_090500Z_admin-gui_119d06e](../../HistoryTest/runs/2026-11-17_090500Z_admin-gui_119d06e/RUN.md).
* Windows PC, D in headless Edge, 15 of 17 (one browser-level 404 per page, most likely `/favicon.ico`):
  [2026-11-17_091600Z_admin-gui_ac649a2](../../HistoryTest/runs/2026-11-17_091600Z_admin-gui_ac649a2/RUN.md).
* Windows native tests of the four gateways (checklist section A):
  [2026-11-17_085054Z_admin-gui_259cd1a](../../HistoryTest/runs/2026-11-17_085054Z_admin-gui_259cd1a/RUN.md).

> **2026-11-17:** the `--rust` and `--python` options were removed when this branch was merged with main, because the Rust and Python gateways are retired (ADR-031). The earlier runs that used them stay in HistoryTest as they were.

## Node key (changed 2026-12-12)

Gateways started with Redis share one node signing key file (`deployment-node.key` in the run's private work folder),
because replicas of one deployment must hold the same key (`shared_nodes.go` refuses a replica with another key). A
gateway started without Redis keeps its own key file. Before this change the script exited 2 on a PC run.

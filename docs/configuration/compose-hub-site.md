# `deploy/compose.hub-site.yml` (hub mode test overlay)

## What it is
A test-only Compose overlay that adds the **Federation Hub site** (the decentralized gateway serving the decentralized web app, `deploy/Dockerfile.site`) and the **discovery directory** (`deploy/Dockerfile.directory`) to the federation test stack. It is used by [commands/p2p-docker-hub-site.md](../commands/p2p-docker-hub-site.md) (platform roadmap slice 7j). It is not a deployment file. A real site is configured as in [files/site-image.md](../files/site-image.md) and [features/decentralized-gateway.md](../features/decentralized-gateway.md), and a real hub as in [commands/federation-hub.md](../commands/federation-hub.md).

* **Location:** `deploy/compose.hub-site.yml`.
* **Format:** Compose Specification YAML.
* **Load order:** always last, after `deploy/compose.yml` and `deploy/compose.federation.yml` (`-f deploy/compose.yml -f deploy/compose.federation.yml -f deploy/compose.hub-site.yml`). Later files win.
* **Profiles:** `site-setup` and `smoke-site` are in profile `test-fed`; `directory` and `site` have no profile, so `up` starts them with the members.
* **Reload:** `docker compose ... up -d site` recreates the site. The runner builds a fresh project for every run.
* **Secrets:** none in this file. `FED_HUB_ADMIN_KEY` and `SITE_ADMIN_KEY` come from the runner's per-run env file; the hub keys the site holds are made by the hub at run time and written owner-only into the `site_keys` volume; the pseudonym secret is created owner-only by the site on `site_data`.

## Keys

| Service and key | Value | Required | What it does and its security effect |
|---|---|---|---|
| `x-site-hardening` | `cap_drop: [ALL]`, `no-new-privileges`, `read_only`, tmpfs `/tmp`, `restart: "no"`, network `p2p` | yes | The same controls as `compose.yml`'s anchor, repeated because YAML anchors do not cross files (CIS Docker 5.x). |
| `fed-init.environment.FED_INIT_SITE_OUT` | `/site` | yes | `fed_init.py` also writes the site's key (0600) and certificate (SAN `DNS:site`, serverAuth, two days) from the run's in-memory CA. The node image's `/site` belongs to UID 10001, so the new volume does too. |
| `fed-init.environment.FED_INIT_DIRECTORY_OUT` | `/dirtls` | yes | The directory's key (0600) and certificate (SAN `DNS:directory`), from the same CA. |
| `fed-init.volumes` | `site_tls:/site`, `directory_tls:/dirtls` (added) | yes | The site's and the directory's TLS material, each on its own volume, separate from the hub's (`hub_tls`) (NIST AC-6). |
| `site-setup.image`, `command` | `p2p-ai/node:dev`, `python smoke_hub_site.py` | yes | Phase `site-setup`: the hub admin creates the site's `monitor` key and pool `user` key (`min_trust` trusted) and writes four key files. |
| `site-setup.environment.SMOKE_HUB`, `SMOKE_CA_FILE` | `https://hub:8080`, `/fedca/ca.pem` | yes | HTTPS only, verified with the run's CA (CWE-295). |
| `site-setup.environment.FED_HUB_ADMIN_KEY`, `SITE_ADMIN_KEY` | `${...:?}` | yes | From the env file. A missing value stops `config`. |
| `site-setup.environment.SMOKE_SITE_KEYS_DIR` | `/data` | yes | Mount point of `site_keys`; the image's `/data` belongs to UID 10001. |
| `site-setup.volumes` | `fed_ca:/fedca:ro`, `site_keys:/data` | yes | The only writer of the site's key files. |
| `directory.image`, `build` | `p2p-ai/directory:dev`, `deploy/Dockerfile.directory` | yes | The discovery directory ([files/directory-image.md](../files/directory-image.md)): non-root UID 10001, nothing writable, records in memory only. |
| `directory.environment.DIRECTORY_LISTEN` | `0.0.0.0:8787` | yes | Inside the project network only; no host port. |
| `directory.environment.DIRECTORY_TLS_CERT`, `DIRECTORY_TLS_KEY` | `/tls/directory.crt`, `/tls/directory.key` | yes | HTTPS with its own leaf (CWE-319); gateways accept only https directories. |
| `directory.volumes` | `directory_tls:/tls:ro`, `fed_ca:/fedca:ro` | yes | Read-only key and CA; nothing else. |
| `directory.mem_limit`, `memswap_limit`, `cpus`, `pids_limit` | `256m`, `256m`, `1`, `64` | yes | Resource limits (CWE-400). |
| `directory.healthcheck` | `node -e` HTTPS GET of `/healthz` with the run's CA and `servername: 'directory'` | yes | Verifies the directory's own certificate. |
| `site.image`, `build` | `p2p-ai/site:dev`, `deploy/Dockerfile.site` | yes | The site image (non-root UID 10001, pinned Node base). |
| `site.environment.GATEWAY_LISTEN` | `0.0.0.0:8080` | yes | Inside the project network only; no host port is published. |
| `site.environment.GATEWAY_ADMIN_KEY_FILE` | `/keys/site-admin.key` | yes | The site's own admin key from an owner-only file, never inline (CWE-798). |
| `site.environment.GATEWAY_TLS_CERT`, `GATEWAY_TLS_KEY` | `/tls/site.crt`, `/tls/site.key` | yes | HTTPS off loopback (CWE-319). |
| `site.environment.DGW_ADMIN_ALLOW` | `172.29.71.0/24` | yes | Operator routes only from this project's network (the subnet set under `networks`). |
| `site.environment.DGW_HUB_ADMIN_URL`, `DGW_HUB_CA_FILE` | `https://hub:8080`, `/fedca/ca.pem` | yes | The hub's API, verified with the run's CA. |
| `site.environment.DGW_HUB_MONITOR_KEY_FILE` | `/keys/hub-monitor.key` | yes | Read-only hub access for the Federation Hub tab (members, clusters, placement). Least privilege (NIST AC-6). |
| `site.environment.DGW_HUB_ADMIN_KEY_FILE` | `/keys/hub-admin.key` | test only | Lets the site's web admin make clusters and move members. A real deployment may leave it out; then those actions are refused. |
| `site.environment.DGW_HUB_POOL` | `always` | yes | Every project chat goes to the hub's pool (the site has no nodes of its own here). |
| `site.environment.DGW_HUB_USER_KEY_FILE` | `/keys/hub-user.key` | yes | The hub user key for pool requests. |
| `site.environment.DGW_HUB_PROJECT_SECRET_FILE` | `/data/pool.secret` | yes | The HMAC secret of project pseudonyms, created owner-only at first start on `site_data`. |
| `site.environment.DGW_DISCOVERY_ADVERTISE`, `DGW_DISCOVERY_DIRECTORIES` | `on`, `https://directory:8787` | yes | The site signs an advertisement and publishes it to the stack's directory. |
| `site.environment.DGW_DISCOVERY_KEY_FILE` | `/data/discovery.key` | yes | The discovery signing key, created owner-only on first start on `site_data`, apart from every other key. |
| `site.environment.DGW_DISCOVERY_PUBLIC_URL`, `DGW_DISCOVERY_INTERVAL_SEC` | `https://site:8080`, `60` | yes | The endpoints the advertisement names, and how often it is published (the minimum). |
| `site.environment.DGW_DISCOVERY_PRIVATE_ALLOW` | `172.29.71.0/24` | test only | **INSECURE — DEV ONLY.** Lets the advert POST reach the stack's own directory, whose address is private; without it the gateway refuses the connection (CWE-918) and the directory never lists the site (PC run 2026-12-12). Must match the network's subnet. A real deployment leaves it unset. |
| `site.environment.NODE_EXTRA_CA_CERTS` | `/fedca/ca.pem` | test only | Node adds the run's CA to its trusted roots so TLS to the directory stays verified (CWE-295). A real directory has a public certificate; leave it out there. |
| `site.depends_on` | `directory: service_healthy` | yes | The first advertisement goes out once the directory answers. |
| `site.mem_limit`, `memswap_limit`, `cpus`, `pids_limit` | `512m`, `512m`, `2`, `256` | yes | Resource limits (CWE-400). |
| `site.volumes` | `site_data:/data`, `site_keys:/keys:ro`, `site_tls:/tls:ro`, `fed_ca:/fedca:ro` | yes | State on its own volume; keys, TLS and CA read-only. |
| `site.healthcheck` | `node -e` HTTPS GET of `/` with the run's CA and `servername: 'site'` | yes | The image has no curl or wget. The check verifies the site's own certificate. |
| `smoke-site.command`, `environment.SMOKE_PHASE` | `python smoke_hub_site.py`, `site` | yes | The site checks; see the command page. |
| `smoke-site.environment.SMOKE_SITE`, `SMOKE_DIRECTORY`, `SMOKE_MODEL`, `SMOKE_MOCK_A_URL` | `https://site:8080`, `https://directory:8787`, `${P2P_MODEL:-mock-model:1b}`, `http://mock-ollama:11434` | yes | The site, the directory, member A's model and member A's mock counters. |
| `networks.p2p.ipam.config` | `subnet: 172.29.71.0/24` | yes | A fixed private subnet so `DGW_ADMIN_ALLOW` can name it. Change both together if it collides on a host. |
| `volumes` | `site_tls`, `directory_tls`, `site_keys`, `site_data` | yes | Per-run volumes, removed by `down --volumes`. |

## Annotated example
The file itself is the example; every value in it is a test placeholder or a path. To read the full merged configuration with fake secrets:
```
python scripts/compose-hardening-check.py -f deploy/compose.yml -f deploy/compose.federation.yml \
  -f deploy/compose.hub-site.yml --profile test-fed --placeholders
```

## Security impact summary
* No host port, TLS on every hub and site link with verification, owner-only key files, a least-privilege `monitor` key for reads, operator routes limited to the project subnet.
* The hub admin key on the site is a test convenience (`DGW_HUB_ADMIN_KEY_FILE`). In production give the site only the monitor and user keys unless its web admins must manage clusters.

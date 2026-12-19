# `scripts/compose-smoke.py`

## Purpose

Gateway + web end-to-end HTTP smoke. It checks gateway authentication, API inference, web login/session,
CSRF, web-to-gateway chat, gateway restart persistence and key revocation.

The selected Compose topology determines the route:
- With the explicit `docker-compose.direct.yml` overlay, it tests legacy direct gateway-to-Ollama compatibility.
- With the base-only P2P project and an online P2P node, it tests web → gateway → node → provider Ollama (the node attaches to the gateway's node port; NodeBridge was removed from Compose on 2026-11-07).

This script does not prove network isolation by itself. P2P acceptance must also run
`scripts/p2p-network-check.py` with the live legacy Ollama canary. CI runs both the legacy compatibility
smoke and the P2P-only path.

## Synopsis
```
COMPOSE_FILE=docker-compose.yml:docker-compose.direct.yml COMPOSE_PROFILES=direct-ollama python3 -I scripts/compose-smoke.py [--gateway URL] [--web URL] [--model NAME] [--compose-file FILE] [--compose-env-file FILE] [--expect-unavailable] [--timeout SECONDS]
```
Run it from the repository root, against a legacy compatibility stack already started with the explicit overlay, with the model pulled.

## Start the legacy compatibility stack

```bash
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama up --build --wait
docker compose -f docker-compose.yml -f docker-compose.direct.yml --profile direct-ollama --profile init run --rm ollama-model-init
COMPOSE_FILE=docker-compose.yml:docker-compose.direct.yml COMPOSE_PROFILES=direct-ollama python3 -I scripts/compose-smoke.py --model llama3.2:1b
```

## Privileges
Runs as an ordinary user. It needs:
* HTTP access to the gateway and web ports (loopback by default);
* the `docker` CLI with Compose v2, allowed to manage the compose project (membership of the `docker` group, or rootless Docker or Podman with a Docker-compatible CLI).

It never uses `sudo`.

**Side effects:** it recreates the `web` container and restarts the `gateway` container of the compose project in the current directory. It creates one gateway user key, `compose-smoke`, with a 200,000-token cap, and revokes it at the end, even when a check failed. **Run it against a development stack only.**

## Options
| Option | Argument | Default | Allowed values | Description |
|---|---|---|---|---|
| `--gateway` | URL | `http://127.0.0.1:$P2P_GATEWAY_HOST_PORT` (8080 when unset or invalid) | `http://` or `https://` URL | Gateway base URL. Other schemes are refused, so the script cannot be pointed at `file:` or similar URLs. The default port follows the host port Compose publishes; only a 1-65535 number is taken from the environment and the host stays 127.0.0.1. |
| `--web` | URL | `http://127.0.0.1:$P2P_WEB_HOST_PORT` (3000 when unset or invalid) | `http://` or `https://` URL | Web app base URL. The default port follows the host port Compose publishes, validated like `--gateway`. |
| `--model` | name | `$OLLAMA_MODEL`, else `llama3.2:1b` | 1 to 120 characters | A model Ollama has already pulled. It must appear in the gateway's model list. |
| `--compose-file` | path | Compose's own lookup (`docker-compose.yml` in the current directory) | any compose file | Passed to `docker compose -f` for the recreate and restart steps. |
| `--compose-env-file` | path | none | private env file | Passed to `docker compose --env-file`; use this for isolated P2P projects with per-run credentials. |
| `--expect-unavailable` | flag | off | off/on | Negative P2P mode: require gateway API and authenticated web `/api/chat` inference to return HTTP 5xx; metadata/session/CSRF checks still run. |
| `--timeout` | seconds | `180` | 1 to 3600 | How long to wait for each readiness condition, and the limit for each HTTP request. The first chat loads the model, so allow at least a minute on a CPU-only host. |
| `-h`, `--help` | | | | Print usage and exit 0. |

## Environment variables
| Variable | Required | Description |
|---|---|---|
| `GATEWAY_ADMIN_KEY` | yes | Gateway admin key, used to create and revoke the smoke key. Secret. |
| `WEB_ADMIN_EMAIL`, `WEB_ADMIN_PASSWORD` | yes | The web bootstrap admin that the stack created at its first start. The password is a secret. |
| `OLLAMA_MODEL` | no | Default for `--model`. |
| `GATEWAY_METRICS_TOKEN` | no | When set (and the stack was started with it), the `/metrics` checks run. Secret. CI sets it. |
| `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY` and the other compose variables | for the Docker steps | `docker compose` reads them for interpolation when it recreates `web` and restarts `gateway`. |

The script sets `WEB_GATEWAY_API_KEY` only for the `docker compose up` call that recreates the web container. In the P2P runner it receives the private per-run env file and unique Compose project name, so gateway restarts and web recreation cannot target the normal development stack.

**No secret is ever printed.** Failure details are only status codes and the machine-readable error code from the response, never response bodies, which can contain keys.

## What it checks
| # | Check | Expected |
|---|---|---|
| 1 | `GET /health` on the gateway, `GET /api/health` on the web | 200, waits up to `--timeout` |
| 2 | Gateway chat without a key, and admin endpoint with a wrong key | 401, and 401 or 403 |
| 3 | `POST /v1/admin/keys` with the admin key | 201 with a `p2p-…` key |
| 4 | `GET /v1/models` with the new key lists `--model` | waits up to `--timeout`. The gateway refreshes Ollama's model list every 15 s |
| 5 | `POST /v1/chat/completions` through the gateway | 200 with non-empty text |
| 5a | Only with `GATEWAY_METRICS_TOKEN`: `/metrics` with the admin key, then with the metrics token | 401, then 200 showing the chat of check 5 counted under its status class (`p2p_gateway_http_requests_total{route="inference",code="2xx"}`, or `code="5xx"` with `--expect-unavailable`, when the gateway fails closed) and neither the user key nor its ID. The gateway's counters are in memory and a restart clears them, so only this run's own chat is relied on. Fixed 2026-11-09: the check required `2xx` in the outage phases too and failed once the previous phase's gateway restart had cleared the counters |
| 6 | `docker compose -f docker-compose.yml -f docker-compose.direct.yml up -d --wait --no-deps web` with the key | exit 0, then `/api/health` 200 |
| 7 | Web sign-in with the bootstrap admin | 200, session and CSRF cookies set |
| 8 | Web `/api/models` without a session | 401 |
| 9 | Web `/api/models` with the session | 200, `source: gateway`, lists the model |
| 10 | Web `/api/chat` without the `X-CSRF-Token` header | 403 |
| 11 | Web `/api/chat` with the token (web to gateway to Ollama) | 200 with non-empty text |
| 12 | `docker compose -f docker-compose.yml -f docker-compose.direct.yml restart gateway`, then health | exit 0, then 200 |
| 13 | The key still works after the restart (`GET /v1/usage`) | 200. This proves `GATEWAY_STATE_FILE` persistence |
| 14 | Model list and web chat after the restart | as in 4 and 11 |
| 15 | `DELETE /v1/admin/keys/{id}`, then the key again | 200, then 401 |

`scripts/test_compose_smoke.py` checks the status-class helper of check 5a against the gateway's classes without Docker (`python3 -m pytest -q scripts/test_compose_smoke.py`).

## How it is secure
* **Secrets stay out of logs (CWE-532, NIST AU-9):** keys and passwords come from the environment and are never printed. In CI they are random for every run and masked with `::add-mask::`.
* **No shell (CWE-78):** `docker compose` runs with a fixed argument list through `subprocess.run`, without a shell.
* **Bounded (CWE-400):** every response read is capped at 1 MiB, and every request and wait has a deadline.
* **Least privilege for the test key:** it is a `user` key with a token cap, and it is revoked at the end.
* **Standard library only:** there are no third-party packages to audit.

## Exit codes and output
| Code | Meaning |
|---|---|
| 0 | Every check passed. |
| 1 | At least one check failed. Every check prints `PASS name` or `FAIL name :: detail`. The last line is `N/M checks passed`. |
| 2 | Usage error (bad option) or a required environment variable is missing. |

## Examples
Basic, after `bash scripts/dev-stack.sh`. The wrapper keeps the gateway secrets in owner-only files under `${XDG_CONFIG_HOME:-$HOME/.config}/p2p-ai/`, so export the same values. Use the web admin you created at first start (DEPLOYMENT.md, step 2):
```bash
d="${XDG_CONFIG_HOME:-$HOME/.config}/p2p-ai"
export GATEWAY_ADMIN_KEY="$(<"$d/dev-gateway-admin-key")"
export GATEWAY_ENROLL_TOKEN="$(<"$d/dev-gateway-enroll-token")"
export GATEWAY_SIGNING_KEY="$(<"$d/dev-gateway-signing-key")"
export WEB_ADMIN_EMAIL=you@example.com
read -rs -p 'Web admin password: ' WEB_ADMIN_PASSWORD && export WEB_ADMIN_PASSWORD   # not in shell history
python3 -I scripts/compose-smoke.py
```

A different model, with a longer wait for slow hosts:
```bash
OLLAMA_MODEL=llama3.2:3b docker compose --profile init run --rm ollama-model-init
python3 -I scripts/compose-smoke.py --model llama3.2:3b --timeout 600
```

What CI does (job `compose-smoke` in `.github/workflows/ci-cd.yml`):
```bash
# random secrets (including GATEWAY_METRICS_TOKEN) in the job environment, then:
docker compose up --build --wait --wait-timeout 600
docker compose --profile init run --rm ollama-model-init
python3 -I scripts/compose-smoke.py --model "$OLLAMA_MODEL" --timeout 240
docker compose --profile init down --volumes --remove-orphans
```

## Limitations
* It recreates and restarts containers, so do not run it against a stack other people are using.
* The CI job downloads the model from the Ollama library (about 1.3 GB for `llama3.2:1b`). If that registry is unreachable, the job fails at "Pull the model" rather than in the smoke test. Re-run it once the registry is back.
* It checks one model on CPU. It says nothing about GPU inference, model quality or performance.
* Repeated authentication failures from one IP trigger the gateway's lockout (HTTP 429). If an early check fails with 401, later checks from the same host can fail with 429 as a consequence. Look at the first failure.

## Troubleshooting
| Symptom | Cause and fix |
|---|---|
| `GATEWAY_ADMIN_KEY, WEB_ADMIN_EMAIL and WEB_ADMIN_PASSWORD must be set` (exit 2) | Export the values the stack was started with. |
| `FAIL gateway lists <model>` | The model was not pulled. Run `docker compose --profile init run --rm ollama-model-init` with the same `OLLAMA_MODEL`. |
| `FAIL bootstrap admin signs in` | The web data volume holds an admin created with other credentials. Use those, or start from an empty `web_data` volume. |
| `FAIL user key still valid after the gateway restart :: 401` | API keys are not persisted. Check that the gateway service sets `GATEWAY_STATE_FILE` and mounts the `gateway_data` volume, and look for `saving GATEWAY_STATE_FILE failed` in `docker compose logs gateway`. |
| `FAIL web recreated with the gateway key :: exit 1` | `docker compose` could not recreate `web`. Run `docker compose up -d --wait web` yourself to see the error. A variable that compose requires may be missing. |

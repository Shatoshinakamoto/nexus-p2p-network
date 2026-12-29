# `scripts/peer-agent.mjs` - legacy peer heartbeat agent

## Purpose

A small Node.js program that reports a machine's hardware and load to the **web app's legacy peer registry**. The web
app's Join page (`POST /api/join`) gives each enrolled machine a one-time `p2p_peer_...` token and a command that runs
this agent. The agent then sends a heartbeat every few seconds, and an admin sees the machine under Peers.

This agent does **not** run inference. Real inference nodes are in [P2P-AI-Nodes](../../P2P-AI-Nodes/README.md) and
attach to a gateway ([node port API](../api/node-port.md)). The peer registry and this agent are kept for the web app's
older network view ([web API](../api/web.md#network-peers-and-joining)).

Moved here from `p2p-ai-model-network/cli/peer-agent.mjs` on 2026-11-12, when that legacy folder was removed.

```
node scripts/peer-agent.mjs --gateway <web app URL> --token <p2p_peer_...> [--interval SECONDS] [--region NAME]
```

**Privileges.** An ordinary user. It needs no admin rights, opens no port and runs no command it receives.
**Needs:** Node.js 18 or newer. No packages.

## Options

| Option | Type, default | What it does |
|---|---|---|
| `--gateway URL` | URL, `P2P_GATEWAY` | The **web app's** address, despite the name. The agent posts to `<URL>/api/gateway/heartbeat`. Must be `https://`, except `localhost`, `127.0.0.1` or `[::1]`. |
| `--token TOKEN` | text, `P2P_PEER_TOKEN` | The peer token from the Join page. Prefer the environment variable, so the token is not in the process list. |
| `--interval N` | seconds, 15 | Time between heartbeats. Values under 5 become 5. |
| `--region NAME` | text, none | Optional region label, cut to 60 characters. |

| Environment variable | What it does |
|---|---|
| `P2P_GATEWAY` | Used when `--gateway` is not given |
| `P2P_PEER_TOKEN` | Used when `--token` is not given (preferred) |
| `OLLAMA_URL` | Where to read loaded models from (`/api/ps`), default `http://127.0.0.1:11434` |

**Exit codes:** 2 when the address or token is missing or the address is not HTTPS. Otherwise it runs until stopped
(Ctrl+C). A failed heartbeat is printed and retried at the next interval.

**Output:** one line per heartbeat, `<time> heartbeat ok` or `heartbeat failed <status>`. The token is never printed.

## What it sends

CPU name and core count, RAM in GB, the OS name, a load figure (0 to 100), the optional region, and up to two model
names from the local Ollama. Nothing else is read from the machine. The web app checks the token by its SHA-256 hash
and range-checks every field.

## How it is secure

* Plain HTTP is refused except on the same machine, so the token is not sent in clear text (CWE-319).
* The token can come from the environment and is never logged (CWE-532, CWE-214).
* The agent only reports. It never runs a command from the server (CWE-78, ADR-004).
* Every request has a timeout: 3 s to Ollama, 10 s to the web app (CWE-400).

## Examples

```bash
# Basic: a web app on this machine during development.
node scripts/peer-agent.mjs --gateway http://127.0.0.1:3000 --token "$P2P_PEER_TOKEN"

# Common: a real web app over HTTPS, token from the environment, every 30 seconds.
export P2P_PEER_TOKEN=p2p_peer_...        # from the Join page, shown once
node scripts/peer-agent.mjs --gateway https://web.example.org --interval 30 --region eu-west
```

```powershell
# Windows
$env:P2P_PEER_TOKEN = "p2p_peer_..."
node scripts\peer-agent.mjs --gateway https://web.example.org
```

## Limitations

* A web app from before 2026-12-26 prints `node cli/peer-agent.mjs ...` on its Join page, the path from the old folder.
  Use `scripts/peer-agent.mjs` instead.
* The peer registry is a view for admins. It does not send work to these machines.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `Usage: node peer-agent.mjs --gateway <url> --token <p2p_peer_...>` | The address or token is missing. |
| `Refusing non-HTTPS gateway.` | Use `https://`, or run the agent on the same machine as the web app. |
| `heartbeat failed 401` | The token is wrong or was revoked. Enroll the machine again on the Join page. |
| `heartbeat failed 429` | Too many requests from this address. The web app rate-limits the heartbeat route per IP; raise `--interval`. |
| Heartbeats are ok but the machine shows as pending | That is expected. An admin must approve it under Peers. |

## Test evidence

* 2026-11-12: argument checks and one heartbeat to a local test receiver after the move, 14 of 14 checks passed:
  [2026-11-12_095316Z_docs_821469d](../../HistoryTest/runs/2026-11-12_095316Z_docs_821469d/RUN.md).

# `p2pshard`

## Purpose
The head node of a split model session started by the gateway ([features/split-sessions.md](../features/split-sessions.md)). It does four things:
- registers with the gateway as a `distributed` node for one model;
- accepts the gateway's HMAC-signed `/api/chat` requests;
- passes each request to [`p2p_stage_head`](p2p-stage-head.md) with the single-use plan the gateway signed for it (`X-P2P-Plan` header). By default one head stays running with its layers loaded (`head.mode` `resident`, `p2p_stage_head --mode serve`), so answers do not pay the model load. With `head.layers` set, it loads them before registering. `head.mode` `per_request` starts a head for each request instead;
- answers in Ollama format.

The tail stage, [`p2p_stage_worker`](p2p-stage-worker.md), runs separately. Source: `P2P-AI-Nodes/Go/cmd/p2pshard`, `internal/shard`.

## Synopsis
```
p2pshard serve --config FILE [--engine cpp|nexus]
p2pshard check --config FILE [--engine cpp|nexus]
p2pshard version
```

## Build
```
cd P2P-AI-Nodes/Go
go build -trimpath -o p2pshard ./cmd/p2pshard          # Linux, macOS
GOOS=windows go build -trimpath -o p2pshard.exe ./cmd/p2pshard
```

## Privileges
Run it as an **unprivileged** account; it refuses root (CWE-250). It needs read access to its config, its two secret files, the model and the head's TLS, seed and trust files. It needs execute permission on the head binary and a port above 1024.

## Commands and options
| Command / flag | Argument | Default | Description |
|---|---|---|---|
| `serve` | | | Validates the config, checks that every named file exists, reads the secrets, listens, registers and heartbeats. Serves until SIGINT/SIGTERM (Ctrl+C on Windows), then deregisters |
| `check` | | | The same checks without network: config, files, secret permissions and key length. Prints `config ok for model NAME` |
| `version`, `--version` | | | Prints the version |
| `--config` | path | none (required) | The JSON config ([configuration/p2pshard.md](../configuration/p2pshard.md)) |
| `--engine` | `cpp` or `nexus` | the config's `head.engine`, else `cpp` | Added 2026-12-07 (ADR-038 E5). Head stage engine: `cpp` = `p2p_stage_head`, `nexus` = `nexus-runtime stage head` (same flags, same signed-plan protocol, CPU only). Validated like the config value; any other word exits 2. `check` prints the engine it would use |

No flag turns off a security check. There is no insecure mode; plain HTTP comes only from the `http://` URLs the operator writes in the config.

## HTTP interface (what the gateway calls)
| Route | Answer |
|---|---|
| `GET /healthz` | `{"ok":true}` |
| `POST /api/chat` | Needs `X-P2P-Timestamp`, `X-P2P-Nonce` and `X-P2P-Signature` (HMAC-SHA256 with `GATEWAY_SIGNING_KEY` over `ts.nonce.sha256hex(body)`), plus `X-P2P-Plan`. Answers 200 with an Ollama chat answer (NDJSON when `stream` is true). Errors: 401 for a bad, stale or replayed signature; 400 for a bad body (unsupported roles, tools, images, files, formats, or a missing plan); 404 for another model; 413 when too large; 415 for a compressed body; 429 when busy (`Retry-After: 1`); 502 when the head failed |

Every other path answers 404.

## Environment
| Variable | Effect |
|---|---|
| `P2PSHARD_TEST_ALLOW_ROOT=1` | Test only: allows root (cloud test containers). Never set it in production |
| `HTTPS_PROXY` and similar | Used for the gateway connection (Go's standard proxy rules) |

The head process inherits p2pshard's environment, for example `GGML_VK_VISIBLE_DEVICES`.

**Limits file:** this program follows the computer's [limits file](../configuration/lend-limits.md) (`P2P_LEND_LIMITS`), row DSV-72. While lending is paused, `compute` is off or it is outside
your hours, a new request gets 429 `busy` and the gateway asks another node; an answer that runs is finished. With an invalid file it does not start (2).

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Clean stop, `check` passed, or `version` |
| 1 | Runtime failure: cannot listen, or the server stopped |
| 2 | Usage or config error, a missing file, a bad secret file (permissions, empty, several lines), a key shorter than 32 characters, or running as root |

## Logs
JSON lines on stderr. They contain:
- `p2pshard serving`, `registered with the gateway` (node id, model, heartbeat interval);
- `request refused` (reason, remote address);
- `loading the head's layers` (layers) and `resident head ready` (layers), once per head start in resident mode with `head.layers`; without it, `resident head started; its layers load with the first request`;
- `head run done` (job id, turns, seconds, tokens);
- `head run failed` (job id, exit code, the head's sanitized last status line).

Prompts, answers, plans, tokens and keys are never logged (CWE-532).

## Examples
```
# 1. Validate before starting
p2pshard check --config /etc/p2pshard/p2pshard.json
# 2. Run as a service user
sudo -u p2pshard p2pshard serve --config /etc/p2pshard/p2pshard.json
# 3. Windows, a head on the first Vulkan GPU (head.backend "vulkan", gpu_device 0 in the config)
p2pshard.exe serve --config D:\p2p\p2pshard.json
```
The whole path on one machine, with a disposable CA and keys: [split-session-e2e.md](split-session-e2e.md).

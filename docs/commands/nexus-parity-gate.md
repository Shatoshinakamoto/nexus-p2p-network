# `scripts/nexus_parity_gate.py`: NEXUS Engine parity gate and pass list

Purpose: run the per-model parity check of the NEXUS Engine native runtime against Ollama, and keep the pass list the
Go node and gateway read (ADR-038 E3). Feature page: [../features/nexus-parity-gate.md](../features/nexus-parity-gate.md).

```
python3 -I scripts/nexus_parity_gate.py run   --model TAG --out FILE [options]
python3 -I scripts/nexus_parity_gate.py check LIST
python3 -I scripts/nexus_parity_gate.py add   --list LIST --result FILE --evidence RUN --nexus-ref SHA [options]
```

Privileges: none. Run as an ordinary user; it only reads files you name, writes `--out` / `--list`, and talks to the
two engine URLs. Standard library only; run with `python3 -I` (isolated mode, no user site packages).

## `run`

| Option | Type | Default | What it does and security notes |
|---|---|---|---|
| `--model` | Ollama tag | required | The model under test. Never pulled; must already be in Ollama with a sha256 digest. |
| `--runtime-model` | name | `--model` | The same model's name on the native runtime (often the `.nexus` file name). |
| `--ollama-url` | URL | `http://127.0.0.1:11434` | Ollama base URL. Loopback only unless `--allow-remote`. |
| `--runtime-url` | URL | `http://127.0.0.1:11436` | The native runtime's base URL (Ollama-compatible `/api/chat`, `/api/version`). Loopback only unless `--allow-remote`. |
| `--runtime-token-file` | path | none | Bearer token for the runtime (32-4096 visible ASCII). Sent only to `--runtime-url`; never printed or written. |
| `--max-tokens` | 1-256 | 32 | `num_predict` for the six prompts (the tool prompt uses at least 64). Keep 32 so rounds stay comparable. |
| `--think` | `auto` \| `off` \| `on` | `auto` | Reasoning phase for **both** engines (ADR-038 3.1). `auto` = model default, key omitted (unchanged). `off` = disable `<think>` so a thinking model is graded on its answer, not its reasoning tokens — **required for thinking models** (Qwen3.x etc.), which otherwise emit only `<think>…` inside the 32-token window and score 0. `on` = force it. The flag is sent identically to Ollama and the runtime, so the greedy comparison stays apples-to-apples; it is recorded in the result as `think`. |
| `--timeout` | seconds | 300 | Per request. CPU models can be slow. |
| `--allow-remote` | flag | off | **Use with care:** allows non-loopback URLs, and then only https. Never needed when both engines run on this computer. |
| `--out` | path | required | Result JSON (atomic write). Holds the answers, the digest and engine version, the verdict; never the token. |

## `check LIST`

Validates a pass-list file with the same rules as the Go readers (format in
[../files/nexus-parity-pass-list.md](../files/nexus-parity-pass-list.md)).

## `add`

| Option | Type | Default | What it does |
|---|---|---|---|
| `--list` | path | required | The pass list to append to (created when missing). The whole new list is validated before anything is written. |
| `--result` | path | required | A `run` result. Refused unless the verdict and every one of the seven checks are `pass`. |
| `--evidence` | HistoryTest run folder name | required | The run that archived this result, e.g. `2026-12-02_101500Z_nexus-parity_abcdef1`. |
| `--nexus-ref` | 40 hex | required | The nexus-engine commit the runtime was built from (never a branch name). |
| `--policy` | `[a-z0-9_-]{1,32}` | `q8_0` | The `.nexus` conversion policy used. |
| `--days` | 1-180 | 90 | How long the pass counts. |

## Environment, exit codes, output

Reads no environment variables. Exit codes: `0` pass / list ok / entry added; `1` the check failed or the list is
invalid; `2` usage or input error (bad URL, token file, result or option). One summary line on stdout; errors on
stderr, without secrets or long values.

## Examples

```sh
# Basic: both engines on this computer, default ports
python3 -I scripts/nexus_parity_gate.py run --model qwen2.5:0.5b --out /tmp/p.json

# Common: runtime with a token and its own model name
python3 -I scripts/nexus_parity_gate.py run --model qwen2.5:0.5b --runtime-model qwen2.5-0.5b-q8_0 \
  --runtime-token-file ~/.p2p-ai/nexus_runtime_token --out /tmp/p.json

# Advanced: record a pass for 60 days and validate the list
python3 -I scripts/nexus_parity_gate.py add --list deploy/nexus/parity-pass-list.json --result /tmp/p.json \
  --evidence 2026-12-02_101500Z_nexus-parity_abcdef1 --nexus-ref 0123456789abcdef0123456789abcdef01234567 --days 60
python3 -I scripts/nexus_parity_gate.py check deploy/nexus/parity-pass-list.json
```

Tests: `python3 -I scripts/test_nexus_parity_gate.py`.

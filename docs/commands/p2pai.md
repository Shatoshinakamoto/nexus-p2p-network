# p2pai (command-line client)

`p2pai` calls a P2P AI gateway from a terminal or a script: chat, models, embeddings, usage, job progress, files,
projects and sandbox runs. It is built on the Go library ([../features/client-sdk-go.md](../features/client-sdk-go.md))
and lives in `P2P-AI-Clients/Go/cmd/p2pai`. Added 2026-11-12 (version 0.1.0).

```
p2pai [global flags] <command> [command flags] [args]
```

Privileges: none. Run it as an ordinary user; it opens no listener and writes only the file you name with
`files download -o`.

Build:

```
cd P2P-AI-Clients/Go && go build -o p2pai ./cmd/p2pai
```

## Global flags (before the command)
| Flag | Argument | Default | What it does | Security |
|---|---|---|---|---|
| `--url` | URL | `$P2P_AI_URL` | The gateway, for example `https://gw.example:8080`. A path prefix (behind a proxy) is kept. | https required except for 127.0.0.0/8, ::1 and localhost (CWE-319). No user info, query or fragment. |
| `--key-file` | path | `$P2P_AI_KEY_FILE` | File holding the API key (first line, at most 4 KiB). | A file other users can read is reported (`chmod 600`, CWE-276). |
| `--ca-file` | path | `$P2P_AI_CA_FILE` | PEM CA file of a gateway with a private CA; replaces the system roots. | Verification is always on (CWE-295). |
| `--trust` | `public`, `trusted`, `private` | `$P2P_AI_TRUST`, else the key's level | Sends `X-P2P-Trust`: only nodes of this level or higher may serve the request. It can only raise the key's own level. | Use `private` for sensitive prompts ([gateway-trust-levels.md](../features/gateway-trust-levels.md)). |
| `--timeout` | duration (`90s`, `5m`) | `5m` | Timeout of every call that is not a stream. | Bounds a stalled gateway. |
| `--json` | | off | Print the gateway's answers as JSON (a stream prints one chunk per line). | JSON escapes control characters. |
| `--raw` | | off | Print model text as it came, without removing control characters. | **Dangerous on a terminal**: an answer could send escape sequences (CWE-150). Use it only when piping to a file. |
| `--insecure-http` | | off | Allow plain http to a non-loopback gateway. | **INSECURE — DEV ONLY**: the key and prompts cross the network in clear text. A warning is printed. |
| `-h`, `--help` | | | The usage text. | none |

There is deliberately **no `--key` flag**: a key on the command line is visible to every user in the process list
and stays in shell history (CWE-214).

## Commands
| Command | Flags and arguments | What it does |
|---|---|---|
| `health` | | Gateway status and the number of nodes online. |
| `models` | | One model id per line (or the catalog entries with `--json`). |
| `chat` | `-m`/`--model MODEL` (default `$P2P_AI_MODEL`), `-s`/`--system TEXT`, `--stream`, `--max-tokens N` (0: the gateway's limit), `--temperature X`, then the prompt words; with no words the prompt is read from stdin (at most 16 MiB). Licence flags: `--licence ID` (repeatable), `--licence-any ID1,ID2` (OR semantics), `--licence-required ID` (repeatable), `--licence-deny-use USE` (repeatable), `--licence-unknown {stop\|ask\|allow-this-request}`, `--explain-licences`, `--licence-from-project DIR` (detect the project's licence and accept the model licences that fit it; explicit `--licence` wins; unknown or conflicting project licence stops with exit 2) | One chat turn. `--stream` prints the answer as it arrives. Licence flags are narrow-only overrides of the project's flow licence block (CWE-863); `--explain-licences` prints the plain-language meaning of each accepted/any id and exits without sending a request. |
| `embed` | `-m`/`--model MODEL` (required), `--dimensions N`, then one or more texts | One JSON vector per text, one per line. |
| `usage` | | This key's tokens, requests, cap and what is left this month. |
| `job` | `ID` | A job's progress (JSON). |
| `files list` | | `id`, bytes, state and name of the key's files, tab-separated. |
| `files upload` | `[--purpose P] PATH` | Upload one small file; prints its id. |
| `files get` | `ID` | The file record (JSON), including `sha256` and `state`. |
| `files download` | `ID -o PATH` or `-o -` | Write the content to a new file (mode 0600) or to stdout; checked against the gateway's SHA-256. |
| `files delete` | `ID` | Delete the file. |
| `projects list` | | `id`, role and name of each project the key can access. |
| `projects create` | `NAME [--description D]` | Create a project (the key becomes owner); prints its id. |
| `projects get` | `ID` | The project record (JSON). |
| `projects delete` | `ID` | Delete the project (owner only). |
| `run` | `-f request.json`, or `[--wall S] -- argv...` (`--wall` 1-3600, default 60) | A sandbox run on a peer (`POST /v1/runs`, the gateway needs `GATEWAY_EXEC`). Prints the evidence; exits 1 when the status is not `succeeded`. The request file is a [run request](../features/sandbox-runner.md) and unknown fields are refused. |
| `mission start` | `-p`/`--project ID`, `-m`/`--model MODEL`, `--goal TEXT` (all required), `--kind autopilot\|improve` (default `autopilot`), `--acceptance FILE.json` (autopilot only; a JSON array of checks or `{"acceptance":[...]}`, at most 64 KiB), `--max-cycles N`, `--max-hours N`, `--max-minutes N`, `--interval-s N` (0 or absent: the gateway default; negative refused), `--follow` | Start a mission (`POST /v1/missions`; needs the editor role, and for autopilot the gateway's `GATEWAY_EXEC` for the key and `AUTOPILOT` on). Prints the mission id; `--follow` then prints its events until it is stopped or completed. Added 2026-12-08 (G-19). |
| `mission list` | | `id`, kind, state and goal of the key's missions (admin: all), tab-separated. |
| `mission get` / `dossier` | `ID` | The mission record, or the Autopilot completion dossier (JSON; 404 until its checks pass). |
| `mission events` | `ID [--after N] [--follow] [--follow-max DUR]` (`--follow-max` default 24h) | One event per line (`seq`, UTC time, type, text). `--follow` polls every 2 s until the mission is stopped or completed, Ctrl-C, or `--follow-max`; warns when the gateway says the event chain does not verify. |
| `mission pause` / `resume` / `stop` | `ID` | Pause, resume or stop the mission; prints the new state. |
| `train` | `status`, `demand`, `list`, `post`, `get`, `withdraw`, `fetch`, `send`, `push`, `pull`, `provide` | The training board of a gateway: LoRA training on other machines and the shared distillation ledger. All flags: [p2pai-train.md](p2pai-train.md). Added 2026-12-26 (LTS-6). |
| `remote` | `pair`, `confirm`, `list`, `revoke` | Pair a phone or browser with this key to answer agent approvals. All flags: [p2pai-remote.md](p2pai-remote.md). |
| `version` | | The client version. |
| `help` | | The usage text. |

## Environment variables
| Variable | Used for |
|---|---|
| `P2P_AI_URL` | the gateway URL when `--url` is not given |
| `P2P_AI_KEY_FILE` | the key file when `--key-file` is not given |
| `P2P_AI_KEY` | the key itself, when no key file is set (for CI secrets; prefer a file on a shared machine) |
| `P2P_AI_CA_FILE` | the CA file when `--ca-file` is not given |
| `P2P_AI_TRUST` | the trust level when `--trust` is not given |
| `P2P_AI_MODEL` | the chat model when `-m` is not given |
| `HTTPS_PROXY`, `NO_PROXY` | a proxy, read by Go's standard `ProxyFromEnvironment` |

## Exit codes and output
| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | The call failed: network or TLS error, a gateway error (`p2pai: gateway answered 429 (quota_exceeded): ... [request req-...]`), a cut stream, a digest mismatch, or a run that did not succeed. |
| `2` | Bad usage or settings: unknown command or flag, no URL or key, plain http off loopback, an output file that exists. |

Answers go to stdout; errors and warnings to stderr, prefixed `p2pai:`.

## Examples
Basic:

```
umask 077; printf '%s\n' "$KEY" > ~/.p2pai.key
export P2P_AI_URL=https://gw.example:8080 P2P_AI_KEY_FILE=~/.p2pai.key
p2pai health
p2pai models
p2pai chat -m qwen2.5:7b "Write a haiku about GPUs"
```

Common:

```
git diff | p2pai chat -m qwen2.5-coder:7b -s "Review this diff for bugs" --stream
p2pai --trust private chat -m llama3.1:8b "summarize: $(cat notes.txt)"
p2pai files upload report.pdf
p2pai files download 0123456789abcdef0123456789abcdef -o report-copy.pdf
p2pai usage
```

Advanced:

```
p2pai --ca-file /etc/p2p/gateway-ca.pem --url https://gw.lan:8443 --json chat -m m "q" | jq -r '.choices[0].message.content'
p2pai run --wall 30 -- python3 -c "print(sum(range(10)))"
p2pai run -f run.json            # {"steps":[{"argv":["make","test"]}],"files":{"Makefile":"..."},"wall_s":300}
p2pai --json embed -m nomic-embed-text "first text" "second text"
p2pai mission start -p "$PROJECT" -m qwen2.5-coder:7b --goal "make the failing tests pass" \
      --acceptance checks.json --max-cycles 5 --follow   # checks.json: [{"id":"t","kind":"tests","framework":"go"}]
p2pai mission stop msn_0123456789abcdef
```

## Security
- No `--key` flag (CWE-214); the key file is checked for size, type and permissions (CWE-276).
- https except loopback; verification always on; TLS 1.2+; no redirects (CWE-319, CWE-295, CWE-601), from the library.
- Model text and gateway messages have control characters removed before they reach the terminal (newline and tab
  kept) unless `--raw` (CWE-150, CWE-117).
- `files download -o PATH` opens with `O_CREATE|O_EXCL` and mode 0600: it never writes through an existing file or a
  symbolic link (CWE-59), and a failed download removes the partial file (CWE-459).
- Errors print the gateway's status, code, message and request id only; never the key (CWE-209, CWE-532).

## Troubleshooting
| Message | Fix |
|---|---|
| `set the gateway URL with --url or P2P_AI_URL` | Give the URL. |
| `set the API key with --key-file, P2P_AI_KEY_FILE or P2P_AI_KEY` | Put the key in a 0600 file and point to it. |
| `WARNING: the key file can be read by other users` | `chmod 600` the file. |
| `plain http is allowed only to a loopback gateway` | Use the https URL (or `--insecure-http` in a lab, DEV ONLY). |
| `certificate signed by unknown authority` | Pass the gateway's CA with `--ca-file`. |
| `the output file exists; choose a new name` | `files download` never overwrites; pick a new path or delete the old file first. |
| `gateway answered 404 (not_found)` on `run` | The gateway has `GATEWAY_EXEC=off`. |

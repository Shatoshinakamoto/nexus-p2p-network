# `scripts/load_test.py` and `scripts/load-soak.sh` - load and soak tests

## Purpose

`docs/production-readiness.md` and NEXT_TODO gate G9 list "no load or soak test" as a release blocker. The latency
baseline ([latency-baseline.md](latency-baseline.md)) sends one request at a time. These two scripts are the
concurrent step after it:

* `scripts/load_test.py` runs many chat clients against a test gateway for a set time and reports throughput, the
  answer status mix and latency, per time window, so a long run shows drift.
* `scripts/load-soak.sh` starts the two-node test stack (`deploy/compose.yml` + `compose.multi.yml` +
  `compose.load.yml`) with fresh secrets, samples every container's CPU and memory while `load_test.py` runs, keeps
  the gateway's scheduler counters at the end, and stops the stack.

```
python3 scripts/load_test.py --model MODEL [--gateway URL] [--concurrency N] [--duration S] [--rate R]
                             [--keys N] [--stream off|on|mixed] [--max-tokens N] [--window S]
                             [--allow-status CODES] [--max-error-rate F] [--max-p95-ms MS] [--min-ok-rps R]
                             [--out FILE]
scripts/load-soak.sh [--mode capacity|shedding] [--lang LANG] [--real-model MODEL] [--duration S] [--concurrency N] [--rate R]
                     [--keys N] [--window S] [--sample S] [--out DIR] [--keep] [--chaos WHAT] [--dry-run]
                     [--allow-daemon-restart] [--allow-disk-fill] [--allow-memory-stress]
                     [--chaos-disk-mb N] [--chaos-mem-limit-mb N] [--chaos-stress-mb N] [-- LOAD_TEST_ARGS...]
```

**Privileges.** An ordinary user. `load-soak.sh` needs a user that may use Docker; no root, no Administrator.

## How it works

```mermaid
flowchart LR
  C["load_test.py\nN keep-alive clients"] -->|"https, or http on loopback"| G["Go gateway\n127.0.0.1:18080"]
  G -->|signed jobs| A["node"]
  G -->|signed jobs| B["node-b"]
  A --> MA["mock Ollama A"]
  B --> MB["mock Ollama B"]
  S["load-soak.sh\ndocker stats every --sample s"] -.-> G & A & B
```

1. `load_test.py` creates `--keys` throwaway API keys limited to `--model`, with a token cap.
2. `--concurrency` threads each keep one HTTP connection open and send chat completions in a closed loop: the next
   request goes when the last answer is read. `--rate` paces the total; `0` sends as fast as answers come. Streams and
   non-streamed requests alternate with `--stream mixed`.
3. After a non-2xx answer or a transport error a client waits 0.2 s before its next request, as a polite client does.
4. Every answer is timed from the client: total time, and for streams the time to the first byte. Answers are read
   and thrown away.
5. Samples are grouped per `--window` seconds. The report has the totals, the status mix, latency (mean, p50, p95,
   p99, max) of successful requests, and the same per window.
6. The keys are deleted in a `finally` block. The verdict is `fail` when a threshold is missed.
7. (2026-11-22) After every window the tool prints one line (`window N +Ss: R req, E err, p95 P ms`) and, with
   `--out FILE`, rewrites `FILE.partial`: the same report so far, with `"partial": true` and no verdict. It is written
   to a temp file and renamed into place, so it is never half-written. The final report replaces it at the end. A run
   cut short by a host crash or power loss keeps its figures up to the last window; before this, two 24 h soaks on
   the owner's PC lost everything because the report was only written at the end.
8. (2026-11-22) On Windows the tool asks the OS not to go to idle sleep while it runs (`SetThreadExecutionState`,
   `ES_CONTINUOUS | ES_SYSTEM_REQUIRED`). No privilege is needed, the screen can still turn off, and the request ends
   with the process. The default power plan sleeps after 10 idle minutes, and a load run sends no keyboard or mouse
   input.

`--allow-status 429,503` counts load shedding (the gateway or every node is full) as expected, not as an error. A
`502`, any other `5xx`, a timeout or a dropped connection is always an error.

## Options

### `load_test.py`

| Option | Type, default | Allowed | What it does |
|---|---|---|---|
| `--gateway` | URL, `http://127.0.0.1:8080` | `https://host[:port]`, or `http://` to `127.0.0.1`, `localhost` or `::1` only | Gateway to load. **Security:** the admin key is sent there, so any other target is refused (CWE-319, CWE-918). https verifies the certificate and host name. |
| `--model` | text, required | letters, digits, `._:-/`, up to 128 | Model every request asks for; the throwaway keys are limited to it. |
| `--concurrency` | integer, 8 | 1-512 | Client threads, each with one keep-alive connection. |
| `--duration` | seconds, 60 | 1-93600 | How long requests are started. In-flight requests finish after it. |
| `--rate` | requests a second, 0 | 0-10000 | Total pacing; 0 = closed loop at the speed of the answers. |
| `--keys` | integer, 1 | 1-64 | Throwaway keys; threads use them round robin. More keys spread the per-key limits. |
| `--stream` | `off`, `on`, `mixed` (default) | | Streamed requests, plain ones, or alternate. |
| `--max-tokens` | integer, 32 | 1-4096 | `max_tokens` of each request. |
| `--window` | seconds, 60 | 1-3600 | Report window. |
| `--allow-status` | comma-separated codes, none | | Codes counted as expected refusals, not errors. |
| `--max-error-rate` | share, 0.01 | 0-1 | Highest error share that passes. |
| `--max-p95-ms` | ms, 0 | 0 = no check | Highest p95 of successful requests that passes. |
| `--require-recovery` | flag | | Fail unless the last full window has successful requests and no errors. For chaos runs: the error budget alone passes a run that is never served again. |
| `--min-ok-rps` | requests a second, 0 | 0 = no check | Lowest rate of successful requests that passes. |
| `--out` | file | | JSON report. While the run goes, `FILE.partial` holds the report so far (rewritten every window, removed at the end). |

**Security of the options.** The hard caps (512 clients, 26 hours, 64 keys) keep it a test tool. Pointing it at a
gateway you do not run is a denial-of-service attempt; it only accepts https or your own loopback. `--keys` above the
gateway's key limits only spreads load; it never raises a key's rights (each key is limited to the one model).

### `load-soak.sh`

| Option | Type, default | Allowed | What it does |
|---|---|---|---|
| `--mode` | `capacity` (default), `shedding` | | `capacity` raises the gateway's per-key and per-IP rate limits and per-key concurrency for the throwaway stack, so the run measures the gateway-node-backend path. `shedding` keeps the gateway's defaults, to check that overload is refused cleanly. **SECURITY-WARNING:** `capacity` turns off flood protection; test only (NIST SC-5). |
| `--lang` | `python` (default) | `python`, `go`, `rust`, `typescript`, `cpp` | Node implementation of both nodes. |
| `--duration`, `--concurrency`, `--rate`, `--keys`, `--window` | as above; defaults 300, 4, 0, 2, 60 | whole numbers (rate: a number) | Passed to `load_test.py`. |
| `--sample` | seconds, 30 | whole number | Time between `docker stats` samples. |
| `--out` | folder, a new temp folder | | `report.json`, `load.log`, `stats.csv`, `metrics-end.txt`, `up.log`, `stack.log`; `report.json.partial` while running (kept if the run is cut short). |
| `--keep` | | | Leave the stack running; prints the env file path. |
| `--chaos` | `node`, `backend`, `gateway`, `partition`, `delay`, `daemon`, `disk`, `memory`, none (default); the last three are destructive, see [Destructive chaos modes](#destructive-chaos-modes) | | Fault injection during the load: `node` kills `node-b` with SIGKILL at a third of `--duration` and starts it at two thirds; `backend` does the same to its mock Ollama; `gateway` restarts the gateway at half time; `partition` (2026-11-15) disconnects `node-b` from the stack's network at a third and connects it again at two thirds (a pulled cable; plain `docker network disconnect/connect` on the project's own network only); `delay` (2026-11-15) gives `node-b`'s link 200 ms ±50 ms of delay and 5 % packet loss for the middle third with `tc netem`, from a short-lived TEST ONLY sidecar in node-b's network namespace with only NET_ADMIN, whose image (`deploy/Dockerfile.netem`, the pinned Ubuntu base plus `iproute2`) is built for the run and removed after it. Each step goes to `chaos.log` with its time. Only services of the throwaway `p2p-load` project are touched. Give an error budget with `--max-error-rate` after `--`. |
| `--dry-run` | flag | | (2026-12-12) Print the plan (times and commands) and exit 0. Starts nothing, runs no container command, writes no file. |
| `--allow-daemon-restart`, `--allow-disk-fill`, `--allow-memory-stress` | flags | | (2026-12-12) Explicit opt-in for `--chaos daemon`, `disk`, `memory`. Each is required by its mode and refused (exit 2) with any other mode. |
| `--chaos-disk-mb` | MiB, 64 | 8 to 1024 | Size of node-b's `/data` tmpfs for `--chaos disk`. |
| `--chaos-mem-limit-mb` | MiB, 96 | 32 to 2048 | node-b's lowered memory limit for `--chaos memory`. |
| `--chaos-stress-mb` | MiB, 128 | 16 to 2048 | Memory held inside node-b for `--chaos memory`. |
| `--real-model` | Ollama model name, none (default) | letters, digits, `._:-/`, an optional `:tag` | (2026-11-17) Both nodes serve this model from the **host's** Ollama through `ollama-guard` (`deploy/compose.host-ollama.yml` + `deploy/compose.load-real.yml`, [configuration](../configuration/compose-load.md#real-model-overlay)) instead of the mocks, and `load_test.py --model` asks for it. Since 2026-11-21 such a run also passes `--min-ok-rps 0.01` to `load_test.py` (a `--min-ok-rps` after `--` wins), so a run in which no request was answered fails instead of passing on allowed `503`s alone. The model must already be pulled on the host; nothing is downloaded. Not with `--chaos backend` (that kills a mock). **Security:** the name is allow-listed before it reaches a command line or the env file (CWE-20, CWE-78); the nodes reach the host only through the guard's allow-listed endpoints. |
| `-- ARGS` | | | Further `load_test.py` options (`--allow-status`, thresholds). |

### Environment

| Variable | Read by | Meaning |
|---|---|---|
| `GATEWAY_ADMIN_KEY` | `load_test.py` | Admin key, only to create and delete the throwaway keys. Secret: never printed, logged or written. `load-soak.sh` sets it from its own env file. |
| `LOAD_API_PORT` | `load-soak.sh`, `compose.load.yml` | Loopback port of the test gateway, default 18080. |

### Exit codes

| Code | `load_test.py` | `load-soak.sh` |
|---|---|---|
| 0 | every threshold met | the same |
| 1 | a threshold failed | the same |
| 2 | bad option, refused URL, no admin key, or a key could not be created | the same, or a bad option of its own |
| 3 | | Docker or Python missing, or the stack did not start (see `up.log`) |

## How it is secure

* Secrets only from the environment; the throwaway keys are never written (CWE-532, CWE-214). The soak runner writes
  fresh secrets from the OS CSPRNG to a 0700 temp folder and deletes it at the end (CWE-338, CWE-798).
* Target allow-list: https or loopback http only (CWE-319, CWE-918). TLS checks stay on (CWE-295).
* Bounded reads (1 MiB a body, CWE-400), bounded concurrency and duration (NIST SC-5), and no answer text in the
  report, only status codes, sizes and times (CWE-200).
* Keys limited to one model with a token cap, deleted in `finally` (NIST AC-2, AC-6).
* The partial report has the same content rules as the final one (no key, prompt or answer text) and is written through a private `mkstemp` file and `os.replace` (CWE-377, CWE-532). The Windows sleep request uses constant flags only and cannot outlive the process.
* The test stack keeps the hardening of `deploy/compose.yml`; the gateway API is on loopback only (CIS Docker 5.13).

## Examples

```
# Basic: 60 s against a test gateway you started yourself.
GATEWAY_ADMIN_KEY=... python3 scripts/load_test.py --gateway http://127.0.0.1:18080 --model mock-model:1b

# Common: two Python nodes, 8 clients, 2 minutes; 503 is load shedding; at least 1.8 good answers a second.
scripts/load-soak.sh --duration 120 --concurrency 8 -- --allow-status 429,503 --min-ok-rps 1.8

# Soak: one hour below capacity, p95 under 1.5 s, a resource sample a minute.
scripts/load-soak.sh --duration 3600 --concurrency 4 --rate 1.5 --window 300 --sample 60 \
    -- --allow-status 429,503 --max-p95-ms 1500

# Chaos: node-b crashes at 60 s and comes back at 120 s; at most 2 % errors, the rest served or shed.
scripts/load-soak.sh --lang go --chaos node --duration 180 --concurrency 4 --rate 1.5 --window 30 \
    -- --allow-status 429,503 --max-error-rate 0.02 --require-recovery

# Shedding: the gateway's own limits; overload must be 429/503, never 502 or a dropped connection.
scripts/load-soak.sh --mode shedding --concurrency 32 --keys 1 -- --allow-status 429,503
```

## Results

| Date | Run | What | Result |
|---|---|---|---|
| 2026-11-12 | [2026-11-12_064910Z_load_1e01729](../../HistoryTest/runs/2026-11-12_064910Z_load_1e01729/RUN.md) | main 1e01729e, two Python nodes, 8 clients, 120 s | **fail**: 3,349 requests, 323 good, 3,005 `503`, 21 `502`. Both nodes quarantined again and again (below). |
| 2026-11-12 | [2026-11-12_065233Z_load_ef510fd](../../HistoryTest/runs/2026-11-12_065233Z_load_ef510fd/RUN.md) | the busy-node fix, same load | **pass**: 744 requests, 359 good (3.0 a second), 385 `503` with `Retry-After`, 0 errors, 0 quarantines; p95 1,036 ms |
| 2026-11-12 | [2026-11-12_065700Z_load_2a44779](../../HistoryTest/runs/2026-11-12_065700Z_load_2a44779/RUN.md) | one-hour soak, 4 clients at 1.5 requests a second | **pass**: 5,400 of 5,400 answered, 0 errors; p95 957-975 ms in every 5-minute window (no drift); gateway memory 13 MiB at start, 23 MiB peak, 19 MiB at the end; nodes flat at 25 MiB |
| 2026-11-14 | [2026-11-14_185951Z_load_22386c2](../../HistoryTest/runs/2026-11-14_185951Z_load_22386c2/RUN.md) | two Go nodes, 8 clients, 120 s | **pass**: 4,866 requests, 359 good (3.0 a second), 4,507 shed with 503, 0 errors; p95 18.5 ms (Go nodes answer in about 10 ms; Python nodes wait for their 1 s poll) |
| 2026-11-14 | [2026-11-14_190157Z_load_22386c2](../../HistoryTest/runs/2026-11-14_190157Z_load_22386c2/RUN.md) | two Go nodes, 32 clients on one key, gateway default limits | **pass**: 9,730 requests, 226 good, 9,427 `429` and 77 `503`, 0 errors |
| 2026-11-14 | [2026-11-14_191728Z_load_fdf2ab9](../../HistoryTest/runs/2026-11-14_191728Z_load_fdf2ab9/RUN.md) | `--chaos node`: node-b killed at 60 s, back at 120 s | **pass**: 272 of 272 good, 0 errors, p95 under 22 ms in every window |
| 2026-11-14 | [2026-11-14_192101Z_load_fdf2ab9](../../HistoryTest/runs/2026-11-14_192101Z_load_fdf2ab9/RUN.md) | `--chaos backend`: node-b's backend killed at 60 s, back at 120 s | **pass** (259 of 259 good, 0 errors), with an open finding: the two requests sent to node-b right after the crash took 10 s and 30 s before failover |
| 2026-11-14 | [2026-11-14_192427Z_load_fdf2ab9](../../HistoryTest/runs/2026-11-14_192427Z_load_fdf2ab9/RUN.md) | `--chaos gateway`: gateway restarted at 90 s | **pass**: 272 good, 20 `503` while the nodes re-attached, 4 dropped connections during the restart, served again in the next window |
| 2026-11-15 | [2026-11-15_075322Z_load_55cbe5b](../../HistoryTest/runs/2026-11-15_075322Z_load_55cbe5b/RUN.md) | two Python nodes after instant pickup, 4 clients at 3 req/s, 60 s | **pass**: 180 of 180, p50 12.3 ms |
| 2026-11-15 | [2026-11-15_075503Z_load_55cbe5b](../../HistoryTest/runs/2026-11-15_075503Z_load_55cbe5b/RUN.md) | two TypeScript nodes after instant pickup, 4 clients at 3 req/s, 60 s | **pass**: 180 of 180, p50 12.8 ms |
| 2026-11-15 | [2026-11-15_075630Z_load_55cbe5b](../../HistoryTest/runs/2026-11-15_075630Z_load_55cbe5b/RUN.md) | two Rust nodes after instant pickup, 4 clients at 3 req/s, 60 s | **pass**: 180 of 180, p50 7.3 ms |
| 2026-11-15 | [2026-11-15_075827Z_load_55cbe5b](../../HistoryTest/runs/2026-11-15_075827Z_load_55cbe5b/RUN.md) | two C++ nodes after instant pickup, 4 clients at 3 req/s, 60 s | **pass**: 180 of 180, p50 8.8 ms |
| 2026-11-15 | [2026-11-15_080015Z_load_55cbe5b](../../HistoryTest/runs/2026-11-15_080015Z_load_55cbe5b/RUN.md) | two Go nodes after instant pickup, 4 clients at 3 req/s, 60 s | **pass**: 180 of 180, p50 7.6 ms |
| 2026-11-15 | [2026-11-15_180114Z_load_0ffd56b](../../HistoryTest/runs/2026-11-15_180114Z_load_0ffd56b/RUN.md) | `--chaos backend`, Go nodes with the backend breaker | **pass**: 270 of 270, 0 errors; worst request 4.4 s (was 30 s) |
| 2026-11-15 | [2026-11-15_185143Z_load_15458df](../../HistoryTest/runs/2026-11-15_185143Z_load_15458df/RUN.md) | `--chaos backend`, TypeScript nodes with the backend breaker | **pass** (harness): 268 of 268, 0 errors; worst request 7.3 s (open finding below) |
| 2026-11-15 | [2026-11-15_185513Z_load_15458df](../../HistoryTest/runs/2026-11-15_185513Z_load_15458df/RUN.md) | `--chaos backend`, Rust nodes with the backend breaker | **pass**: 272 of 272, 0 errors; worst request 3.4 s |
| 2026-11-15 | [2026-11-15_185913Z_load_15458df](../../HistoryTest/runs/2026-11-15_185913Z_load_15458df/RUN.md) | `--chaos backend`, C++ nodes with the backend breaker | **pass** (harness): 271 of 272, 1 answered 502; worst request 3.4 s |
| 2026-11-15 | [2026-11-15_190542Z_load_183eb73](../../HistoryTest/runs/2026-11-15_190542Z_load_183eb73/RUN.md) | `--chaos backend`, TypeScript nodes, rerun | **pass** (harness): 266 of 268, 2 answered 502 after 7.3 s |
| 2026-11-15 | [2026-11-15_190910Z_load_183eb73](../../HistoryTest/runs/2026-11-15_190910Z_load_183eb73/RUN.md) | `--chaos backend`, Python nodes with the backend breaker | **pass** (harness): 271 of 272, 1 answered 502; worst request 3.4 s |
| 2026-11-15 | [2026-11-15_194241Z_load_e991c2c](../../HistoryTest/runs/2026-11-15_194241Z_load_e991c2c/RUN.md) | `--chaos backend`, C++ nodes, gateway with the failover wait | **pass**: 272 of 272, 0 errors (was 1 answered 502); worst request 3.4 s |
| 2026-11-15 | [2026-11-15_194624Z_load_e991c2c](../../HistoryTest/runs/2026-11-15_194624Z_load_e991c2c/RUN.md) | `--chaos backend`, TypeScript nodes, gateway with the failover wait | **pass** (harness): 268 of 268, 0 errors (was 2 answered 502); worst request 7.3 s (open finding) |
| 2026-11-15 | [2026-11-15_200014Z_load_202df90](../../HistoryTest/runs/2026-11-15_200014Z_load_202df90/RUN.md) | `--chaos backend`, TypeScript nodes with temporary timing logs (diagnostic, uncommitted changes) | 268 of 268; found the 7.95 s lookup |
| 2026-11-15 | [2026-11-15_201130Z_load_4fc3c25](../../HistoryTest/runs/2026-11-15_201130Z_load_4fc3c25/RUN.md) | `--chaos backend`, TypeScript nodes with `dns_opt` | **pass**: 272 of 272, 0 errors; worst request 1.4 s (was 7.3 s) |
| 2026-11-15 | [2026-11-15_201455Z_load_4fc3c25](../../HistoryTest/runs/2026-11-15_201455Z_load_4fc3c25/RUN.md) | `--chaos backend`, C++ nodes with `dns_opt` | **pass**: 272 of 272, 0 errors; worst request 2.4 s (was 3.4 s); p95 63 ms in the outage windows |
| 2026-11-15 | [2026-11-15_202308Z_load_23c9807](../../HistoryTest/runs/2026-11-15_202308Z_load_23c9807/RUN.md) | `--chaos backend`, C++ nodes, failover re-plan from 5 ms | **pass**: 272 of 272, 0 errors; worst request 2.4 s; p95 28 ms in the outage windows |
| 2026-11-17 | [2026-11-17_124415Z_load_119d06e](../../HistoryTest/runs/2026-11-17_124415Z_load_119d06e/RUN.md) | `--real-model qwen2.5-coder:7b`, two Python nodes, host Ollama on the PC, 2 clients, 900 s | **fail**: 9 answered, 94 `502`, 3,814 `503`; nodes miss the gateway's silent-answer grace after taking a real job and flap out of routing (open finding) |
| 2026-11-17 | [2026-11-17_130730Z_load_119d06e](../../HistoryTest/runs/2026-11-17_130730Z_load_119d06e/RUN.md) | the same with two Go nodes, 300 s | **fail**: 2 answered, 48 `502`; same cycle, so not specific to one node implementation |
| 2026-11-17 | [2026-11-17_131853Z_load_119d06e](../../HistoryTest/runs/2026-11-17_131853Z_load_119d06e/RUN.md) | 24 h soak, mock backends, 4 clients at 1.5 req/s | **invalid**: the PC shut down unexpectedly after 14 h 43 min (first read as a Windows Update restart; corrected 2026-11-22), before the report was written. docker stats until then: nodes flat, gateway 15 to 35 MiB, each mock backend grew about 3.7 MiB/h (toward its 128 MiB limit) |
| 2026-11-21 | [2026-11-21_154304Z_load_29eced7](../../HistoryTest/runs/2026-11-21_154304Z_load_29eced7/RUN.md) | 24 h soak rerun, same settings, Windows Update paused | **invalid**: the PC crashed (bugcheck 0x1A) after 13 h 37 min, before the report. Until then: nodes flat, gateway 16 to 34 MiB, mock backends 51 to 104 and 23 to 82 MiB |
| 2026-11-22 | [2026-11-22_230600Z_load_445c8c1](../../HistoryTest/runs/2026-11-22_230600Z_load_445c8c1/RUN.md) | `--chaos node`, Go nodes, after the host crash diagnosis | **pass**: 272 answered, 2 expected `503` while node-b was down, 0 errors; worst 11 ms |
| 2026-11-22 | [2026-11-22_230943Z_load_445c8c1](../../HistoryTest/runs/2026-11-22_230943Z_load_445c8c1/RUN.md) | `--chaos backend`, Go nodes | **pass**: 268 of 268, 0 errors; worst request 7.4 s in the crash window (was 4.4 s on 2026-11-15), then normal |
| 2026-11-22 | [2026-11-22_231316Z_load_445c8c1](../../HistoryTest/runs/2026-11-22_231316Z_load_445c8c1/RUN.md) | `--chaos gateway`, Go nodes | **pass**: 272 answered, 18 `503` while the nodes re-attached, 4 dropped connections during the restart; served again in the next window |
| 2026-11-22 | [2026-11-22_231636Z_load_445c8c1](../../HistoryTest/runs/2026-11-22_231636Z_load_445c8c1/RUN.md) | `--chaos partition`, Go nodes | **pass**: 270 of 270, 0 errors; worst 5.0 s (the request in flight to node-b) |
| 2026-11-22 | [2026-11-22_232000Z_load_445c8c1](../../HistoryTest/runs/2026-11-22_232000Z_load_445c8c1/RUN.md) | `--chaos delay`, Go nodes, Alpine netem image (#613) | **pass**: 271 of 271, 0 errors; window p95 2.6 s, worst 4.0 s during the slow third |
| 2026-11-15 | [2026-11-15_213020Z_load_ab99d2e](../../HistoryTest/runs/2026-11-15_213020Z_load_ab99d2e/RUN.md) | `--chaos backend`, C++ nodes, attached node with nothing loaded not planned | **pass**: 272 of 274, 0 errors, 2 retryable `503` at the crash moment; p95 14 ms in the outage windows; failover waits 1 (was 45) |
| 2026-11-15 | [2026-11-15_203513Z_load_f8ad853](../../HistoryTest/runs/2026-11-15_203513Z_load_f8ad853/RUN.md) | `--chaos partition`, Go nodes | **pass** (harness): 252 of 252, 0 errors; 2 requests waited 30 s, dip window 22 requests |
| 2026-11-15 | [2026-11-15_203846Z_load_f8ad853](../../HistoryTest/runs/2026-11-15_203846Z_load_f8ad853/RUN.md) | `--chaos partition`, Python nodes | **pass** (harness): 252 of 252, 0 errors; 2 requests waited 30 s |
| 2026-11-15 | [2026-11-15_205604Z_load_e96a2d4](../../HistoryTest/runs/2026-11-15_205604Z_load_e96a2d4/RUN.md) | `--chaos partition`, Go nodes, delivery-based acknowledgement timeout | **pass** (harness): unchanged, 30 s (the job was never carried) |
| 2026-11-15 | [2026-11-15_205946Z_load_e96a2d4](../../HistoryTest/runs/2026-11-15_205946Z_load_e96a2d4/RUN.md) | `--chaos partition`, Python nodes, same | **pass** (harness): unchanged, 30 s |
| 2026-11-15 | [2026-11-15_210745Z_load_a89ef66](../../HistoryTest/runs/2026-11-15_210745Z_load_a89ef66/RUN.md) | `--chaos partition`, Go nodes, silent-after-answer rule | **pass**: 270 of 270, 0 errors; worst request 6.0 s, dip window 42 requests |
| 2026-11-15 | [2026-11-15_211127Z_load_a89ef66](../../HistoryTest/runs/2026-11-15_211127Z_load_a89ef66/RUN.md) | `--chaos partition`, Python nodes, same | **pass**: 270 of 270, 0 errors; worst request 6.0 s |
| 2026-11-15 | [2026-11-15_222042Z_load_97e3ba6](../../HistoryTest/runs/2026-11-15_222042Z_load_97e3ba6/RUN.md) | `--chaos delay`, Go nodes | **pass**: 271 of 271, 0 errors; 2 requests 3-4 s; node-b got 1 of 88 requests after the delay |
| 2026-11-15 | [2026-11-15_222418Z_load_97e3ba6](../../HistoryTest/runs/2026-11-15_222418Z_load_97e3ba6/RUN.md) | `--chaos delay`, Python nodes | **pass**: 268 of 268, 0 errors; 2 requests 7-8 s; node-b got 0 of 88 after the delay |
| 2026-11-15 | [2026-11-15_223242Z_load_967e637](../../HistoryTest/runs/2026-11-15_223242Z_load_967e637/RUN.md) | `--chaos delay`, Go nodes, fading slow-start penalty | **pass**: 271 of 271, 0 errors; node-b got 21 of 87 after the delay |
| 2026-11-15 | [2026-11-15_223627Z_load_967e637](../../HistoryTest/runs/2026-11-15_223627Z_load_967e637/RUN.md) | `--chaos delay`, Python nodes, same | **pass**: 269 of 269, 0 errors; node-b got 35 of 88 after the delay |

**What the first run found.** A Python node allows 60 jobs a minute and 2 at once, and answers `resource_exhausted`
above that. The gateway counted each refusal as a node failure, so after three in a row it quarantined the node for
30 s. Both nodes hit their limits together, both were quarantined, and the model answered 503 until the quarantine
ended; then the cycle repeated (POST `/v1/admin/scheduler/explain` during the run: both nodes "node is quarantined").
Fixed in the Go gateway: a capacity refusal now fails over without a failure count
([features/gateway-scheduler.md](../features/gateway-scheduler.md) section 2.3).

**What the chaos runs found (2026-11-14).** The first gateway-restart run served nothing after the restart: `deploy/compose.yml` keeps API keys in memory, so the clients' keys were gone and their 401s tripped the auth-failure lockout. `compose.load.yml` now keeps keys in `GATEWAY_STATE_FILE`, as the production gateway file does, and `--require-recovery` fails a run whose last full window is not served ([first run](../../HistoryTest/runs/2026-11-14_191031Z_load_22386c2/RUN.md)). A crashed backend still stalls the requests a node takes right after the crash for 10 to 30 s; a 5 s bound on the backend connect in the Go node did not change that, so the cause is open (probably several backend calls per job, each waiting while the stopped container's name no longer resolves).

**Backend crash, fixed (2026-11-15).** The cause: on Docker Desktop each lookup of a stopped container's name takes about 4 s before it fails, and a node made several backend calls per job. Every node now has a backend circuit breaker (the first failed call opens it; calls then fail at once and jobs are refused with `unavailable`). The worst request after the crash is now about 3.4 s in the Rust, C++ and Python nodes and 4.4 s in the Go node: the one lookup that opens the breaker. Two findings followed. (1) Fixed the same day: the TypeScript node stopped answering for about 8 s after the crash (worst request 7.3 s) because its first lookup of the stopped backend's name took 7.95 s to fail, inside the heartbeat cycle. On Docker Desktop such a lookup takes about 4 s, sometimes about 8 s, measured with glibc and Node.js ([run](../../HistoryTest/runs/2026-11-15_200609Z_node-typescript_202df90/RUN.md)); the node service of `deploy/compose.yml` now sets `dns_opt: ["timeout:1", "attempts:2"]`, which makes it about 2 s, and the worst request is 1.4 s (TypeScript) and 2.4 s (C++). (2) Fixed the same day: when the only other node was at its own job limit, the gateway answered a node fault with 502 (three such answers, all `node_attempts=1`). A request now waits up to 2 s for a node that is only full ([features/gateway-scheduler.md](../features/gateway-scheduler.md) section 2.3), and the C++ and TypeScript reruns had 0 errors. The run notes in HistoryTest carry the details.

**Network partition (2026-11-15).** With `--chaos partition` every request was still answered, but the two sent to node-b right after it lost its network waited the gateway's whole heartbeat timeout (30 s) before failing over, and two of the four clients were stuck meanwhile, so the dip window served 22 requests instead of 44. node-b's held heartbeat had ended normally just after the disconnect, so the gateway believed it alive. The gateway now takes a node that used instant pickup and does not heartbeat again within `GATEWAY_NODE_ACK_TIMEOUT_SEC` plus its hold out of routing: the same runs wait 6 s and serve 42 requests in the dip window ([features/gateway-scheduler.md](../features/gateway-scheduler.md) section 2.3).

**Slow, lossy link (2026-11-15).** With `--chaos delay` every request was answered and p95 did not move: the scheduler's latency score moved the work to node-a once node-b's first two requests (3 to 8 s, TCP retransmissions under the loss) had been measured. But after the link recovered node-b got almost nothing (1 and 0 of about 90 requests in the last minute), because its slow measurement was only refreshed by new jobs. The penalty now fades with a 10 s half-life while a node gets no sample, and the same runs give node-b 21 and 35 of about 88 requests in the last minute ([features/gateway-scheduler.md](../features/gateway-scheduler.md) section 2.4).

**Latency.** Until 2026-11-14 every good answer from a non-Go node took about 1 s, because those nodes picked jobs up only
on their heartbeat (1 s in the test stack). Since 2026-11-15 every node language asks the gateway to hold its heartbeat
(instant pickup, NODE-SPEC 4) and answers in 7 to 13 ms in these runs. The 1 s was the poll delay, not load ([latency-baseline.md](latency-baseline.md), Limitations).

## Limitations

* The backend is the test-only mock: it measures the gateway, the nodes and the protocol, not model speed. A run with a
  real model measures the model and the machine.
* Gateway and nodes share one Docker Desktop VM with the load tool, so the numbers are for that machine only.
* Throughput is capped by the nodes' own limits (`rate_limit_per_min`, `max_concurrent_jobs`). Since 2026-11-15 the
  nodes advertise them and the gateway skips a full node; a request that met a node fault waits up to 2 s for a full
  node to free a slot, then gets a retryable 503.
* One gateway replica. Load across replicas needs Redis and the replicas work ([features/gateway-replicas.md](../features/gateway-replicas.md)).
* No soak has finished 24 h yet: both attempts on the PC (2026-11-17 and 2026-11-21) ended at 13 to 15 h in a host crash (unexpected shutdowns, bugchecks 0x50 and 0x1A), before the report was written. Run long soaks on a stable host, and pause Windows Update restarts on a Windows host. Since 2026-11-22 `report.json.partial` keeps the figures up to the last window when a run is cut short. `--chaos` covers a node crash, a backend crash, a gateway restart, a network partition of a node and a slow, lossy link to a node (one setting: 200 ms ±50 ms, 5 % loss); other delay and loss profiles, and faults between gateway and clients, are not run.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `could not create throwaway key` | Wrong admin key, or the gateway is not the test stack. |
| Many status `0` answers | Connections refused or dropped: the gateway or the host's port range is exhausted. Lower `--concurrency`. |
| `502 upstream_error` | A node failed a job. Read the gateway log line with that `request_id`. |
| `503 no_capacity` with `Retry-After: 1` | Every node is full. Expected above the nodes' capacity; count it with `--allow-status 503`. |
| A run stopped early (host crash, power loss) | `report.json.partial` in `--out` has the figures up to the last finished window; `load.log` has one line per window. On Windows, check the System event log for Kernel-Power 41 and bugcheck 1001 events. |
| `up.log` shows a build error | Build the images once with `docker compose -f deploy/compose.yml build`. |

## Destructive chaos modes

Added 2026-12-12 (PRC-E-17). Each needs `--chaos MODE` **and** its `--allow-*` flag (CWE-250); a lone `--allow-*` flag is refused. Use `--dry-run` first to read the plan.

| Mode | At a third of `--duration` | At two thirds | Bound |
|---|---|---|---|
| `daemon` (`--allow-daemon-restart`) | `sudo -n systemctl restart docker`, then wait up to 120 s for the daemon and `compose start` | none | Docker on Linux with systemd; refused on Podman, on a remote `DOCKER_HOST`, and when any container outside project `p2p-load` is running (a restart stops them too). |
| `disk` (`--allow-disk-fill`) | `dd` fills node-b's `/data` until ENOSPC | the fill file is removed | `/data` is a tmpfs of `--chaos-disk-mb` MiB from `deploy/compose.chaos-disk.yml`; `dd` writes at most that size plus 16 MiB. The host root filesystem is never written. |
| `memory` (`--allow-memory-stress`) | `docker update --memory N --memory-swap N` on node-b, then a shell inside node-b holds `--chaos-stress-mb` MiB for a third of the run | node-b's previous limit is restored | The container's cgroup runs out, not the host; the change is reversible and touches node-b only. |

**Safety checks (exit 2, before anything is torn down).** Every container already in project `p2p-load` must carry the `compose.load.yml` config-file label; otherwise the run is refused and its cleanup runs no `compose down` (a refused run cannot delete someone else's volumes). `--dry-run` skips these checks because it contacts no daemon. Each step is written with its time to `chaos.log`.

**Tests.** `python3 -I scripts/test_load_soak_chaos.py` (11 tests, docker faked: opt-in flags, bounds, remote daemon, dry-run makes no container call, foreign project refused). **Not run live:** the real daemon restart, disk fill and memory run on the owner's PC are PRC-H-09.

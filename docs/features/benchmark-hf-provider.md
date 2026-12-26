# Hugging Face models on a benchmark provider (NBS-41)

Status: **built 2026-12-22**, one file of a GGUF repo and all download servers of Hugging Face since 2026-12-26 (owner request
2026-12-22 07:24Z; nexus-engine plan section 8.8). Code:
`P2P-AI-Nodes/Go/internal/benchprov/hf.go`, tests `hf_test.go`. Command: [p2pbench](../commands/p2pbench.md). Lists:
[hf-provider-lists](../files/hf-provider-lists.md). Lease object: [nexus-bench-api-v1](../files/nexus-bench-api-v1.md#the-lease-object-hf-nbs-41).

## 1. Overview

A developer asks a gateway for the benchmark results of a public Hugging Face model
([benchmark queue](benchmark-queue.md#developer-api-for-hugging-face-models-nbs-39)). The machine that runs the job has
to get that exact model without trusting the gateway, run the benchmark, and keep nothing. This feature does the
fetching part inside `p2pbench`.

## 2. How it works

```mermaid
flowchart TD
  L[lease with hf: repo, commit, files] --> C{recomputed CID = lease CID?}
  C -->|no| R[release the shard, report why]
  C -->|yes| A[huggingface.co: file list at that commit]
  A --> K{open, licence accepted, a whole model of that repo?}
  K -->|no| R
  K -->|yes| D{fits above the disk floor?}
  D -->|no| R
  D -->|yes| F[stream each file: size cap, SHA-256]
  F -->|mismatch, stall, cancel| X[delete the workspace] --> R
  F -->|all verified| J[runner reads NEXUS_BENCH_MODEL_DIR] --> S[submit result] --> Y[delete the workspace]
```

1. The model CID is recomputed from `hf` (canonical manifest) before any folder or connection is made.
2. The repo's file list is read at the pinned commit. The weight files of the lease must be all weight files there, or one
   complete GGUF model of that repo: a single file, or all parts of a split one. Each must have the digest and size that
   Hugging Face gives. Only these files are downloaded.
3. Small config and tokenizer files are fetched first, then the weights, one at a time, into `<workspace>/model`.
4. The runner starts only when every file passed. Heartbeats run during the download; a lost lease stops it.
5. When Hugging Face answers "too many requests" (HTTP 429), the provider pauses as long as the answer says and asks
   again, at most twice per request. Hugging Face counts requests per address, so a provider in an office or a cloud
   network can meet this limit without having sent much itself. The lease stays alive during the pause.

## 3. How it is secure

| Threat | Control |
|---|---|
| Gateway swaps the model behind a CID, or leaves out weight files | CID recomputed locally; every file must equal the one in Hugging Face's own list at that commit, and together they must be a whole model (CWE-345, NIST SI-7) |
| Branch moves between lease and download | Only 40-hex commits are accepted; the commit is part of every URL |
| Changed or cut weight file, bad CDN | Signed size is a hard cap, SHA-256 while streaming, file deleted on mismatch (CWE-494) |
| Redirect to another host, to http, or to another path (SSRF) | Fixed base, https only, a fixed list of Hugging Face's own hosts, no ports, exact resolve-cache path on huggingface.co (CWE-918, CWE-601, CWE-319) |
| Code execution from the repo | Only `.safetensors`/`.gguf` and an exact list of small text files are ever requested; no pickle, no `.py` (CWE-502, CWE-829) |
| Path traversal, links | Strict pattern, `filepath.IsLocal`, `os.Root`, new files only, folders 0700 and files 0600 (CWE-22, CWE-59) |
| Filling the disk, endless downloads | Real sizes checked against free disk above `--floor-mb` before the download and before each file; 60 s without a byte stops it; `--run-timeout` covers download and run (CWE-400) |
| An answer that makes the provider wait without end | A pause after HTTP 429 is at least 1 s and at most 5 minutes whatever the server says, twice per request; a lost lease, `--run-timeout` or stopping the program ends it at once (CWE-400) |
| Leaking credentials or signed links | No token or cookie is sent; error texts and logs never contain a URL (CWE-522, CWE-532) |
| Model whose licence does not allow it | Licence must be named and on the project's list; gated, private and disabled repos refused (CWE-636) |
| Leftovers | Workspace deleted after success, failure, lost lease, Ctrl+C, SIGTERM and SIGHUP; after a crash or `kill -9` at the next start (CWE-459) |

**Not covered.**

- **Small files without a digest.** Hugging Face gives a SHA-256 only for LFS files. Other small files (usually
  `config.json`) are pinned by the commit in the URL and by TLS to huggingface.co, and by nothing else: they are not in
  the model CID, and this code cannot tell if Hugging Face served other bytes. Such a file may not come from the CDN.
- A digest proves *which* file it is, not that it is harmless: the runtime still parses untrusted `.safetensors`,
  `.gguf`, JSON and Jinja chat templates.
- Runners must not turn on `trust_remote_code`: a `config.json` can point to code in another repo.
- The licence is what the publisher wrote on the card; it is not checked against the text and is not legal advice.
- The runner itself is the operator's program and is not sandboxed by `p2pbench`.

## 4. How to use it

On by default for `p2pbench`; `--hf=false` refuses these jobs. The gateway puts `hf` on the lease
(since 2026-12-22). The runner finds the model in `NEXUS_BENCH_MODEL_DIR`:

```sh
#!/bin/sh
set -eu
my-benchmark --model "$NEXUS_BENCH_MODEL_DIR" --suite "$NEXUS_BENCH_SUITE" --out "$NEXUS_BENCH_WORKSPACE/result.json"
```

Ready-made: [`scripts/bench/p2pbench_nexus_hf_runner.py`](../commands/p2pbench-nexus-hf-runner.md) serves the downloaded
folder with nexus-engine's native runtime, runs the shard and signs the record. The desktop app's
[Benchmark provider](benchmark-desktop-kit.md) uses it, so there you only press Start. The other example,
`scripts/bench/p2pbench-nexus-runner.sh`, benchmarks a model that is already being served, so it refuses these jobs
instead of signing a result for the wrong model.

## 5. Dependencies

Go standard library (Go 1.27.5) and this module's `sharepkg` for the CID text. No new modules, so there was nothing to
look up for CVEs (2026-12-22).

## 6. Limitations and known risks

- **Refusals.** For a licence, access or file-list problem, `--hf=false`, or runner exit code 3, `p2pbench` tells the
  gateway not to offer the job again (`refused: true`). Network trouble, a full disk and runner crashes only give the
  shard back, so the same job may come again. A gateway older than 2026-12-22 does not know refusals and may offer the
  job repeatedly.
- The [host list](../files/hf-provider-lists.md) is a copy of the one that Hugging Face publishes. When Hugging Face adds a
  server, jobs that are sent there are refused until the list here is updated; the log names the host. Only
  `us.aws.cdn.hf.co` was seen serving a download, from the United States.
- No resume, and no retry except after HTTP 429: a broken download gives the shard back.
- For a repo with safetensors files all weight files are fetched, also GGUF files beside them: their names do not say which
  ones the model needs.
- Binary tokenizers (`tokenizer.model`) are not fetched, so a repo without `tokenizer.json` may not load.

## 7. Troubleshooting

| Log text | Meaning and fix |
|---|---|
| `the model manifest does not match the lease's model CID` | The gateway sent another model than it promised. Report it to the gateway's operator |
| `redirect to host X refused: it is not on the reviewed list` | Hugging Face uses a CDN host that was not reviewed. See [how to add one](../files/hf-provider-lists.md#changing-the-lists) |
| `the model card names no licence` / `... is not on the accepted list` | Expected for unlicensed models and unknown licences |
| `not enough free disk above the floor for this model` | Free disk space or lower `--floor-mb` |
| `download stalled; stopped` | No data for 60 s. The shard went back to the queue |
| `Hugging Face answered HTTP 429` | Too many requests came from this internet address. The provider waited twice, as long as Hugging Face asked, and still got this answer. The shard went back to the queue; let the provider rest for some minutes, or run fewer programs that use Hugging Face behind the same address |
| `download stopped (cancelled, lease lost or out of time)` | The program was stopped, or `--run-timeout` is too short for this model and connection |

## 8. Test evidence

- Unit tests with hostile servers, race detector: [2026-12-22_075440Z_bench_948f2ae](../../HistoryTest/runs/2026-12-22_075440Z_bench_948f2ae/RUN.md)
  (87 passed, 0 failed, 1 skipped: the live test).
- One live download from huggingface.co: [2026-12-22_075451Z_bench_948f2ae](../../HistoryTest/runs/2026-12-22_075451Z_bench_948f2ae/RUN.md)
  (1 passed). Repeat with `NEXUS_BENCH_HF_LIVE=1 go test -count=1 -v -run '^TestHFLive$' ./internal/benchprov`.
- Whole path with a real gateway, two providers and the native runtime (`scripts/real/nbs_hf_runner_e2e.sh`):
  [SmolLM2-135M, 40 questions](../../HistoryTest/runs/2026-12-22_082624Z_bench_421d221/RUN.md) and
  [Qwen2.5-0.5B, 12 questions](../../HistoryTest/runs/2026-12-22_083049Z_bench_421d221/RUN.md), both passed.
- Waiting after HTTP 429: unit tests with the race detector [2026-12-22_160619Z_bench_aae0403](../../HistoryTest/runs/2026-12-22_160619Z_bench_aae0403/RUN.md)
  (113 passed, 1 skipped: the live test). The whole path with SmolLM2-135M, which had failed twice with HTTP 429 the same
  day, passed with this change; the run is in nexus-engine, `HistoryTest/runs/2026-12-22_153554Z_bench_da3b86c`.
- One chosen file of a GGUF repo through the whole path, a second developer who gets the same score at once, and a model in
  three files against the same model in one: [225411Z](../../HistoryTest/runs/2026-12-26_225411Z_bench_83854f9/RUN.md).
- Not tested: Windows, macOS, a second provider re-running a shard of these jobs.

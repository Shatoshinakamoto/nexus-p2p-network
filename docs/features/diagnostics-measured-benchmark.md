# Measured diagnostics benchmark (P09 truth fix)

## 1. Overview

The public opt-in diagnostics feed (`GET /v1/p2p/diagnostics/public`) publishes a
`benchmarks` block when a node has opted into the `diagnostics.benchmarks.public`
UACL scope. Until this change the block's headline figure —
`predicted_colibri_moe_tok_per_sec` — was computed from a **hard-coded fantasy
peer** (20 GB VRAM at **800 GB/s**, 64 GB RAM at 38.1 GB/s) regardless of the
machine actually serving the request. Every node, on any hardware, advertised the
same invented throughput as if it were measured.

This feature replaces that fabrication with a figure derived from **this node's
real, measured memory bandwidth and size**, and publishes explicit provenance so
a peer can tell a measurement from an unknown. It is the P09
"Diag-Benchmarks-Public / Zero-Central-Diag-Scrape" truth fix from the
2026-12-19 roadmap audit.

## 2. How it works

```
GET /v1/p2p/diagnostics/public  (benchmarks scope on)
        │
        ▼
localMeasuredPeerSpec(peerID)        ── sync.Once, at most one measurement per process
        │
        ├─ measureMemBandwidthGBs()  ── bounded in-process streaming memcpy → effective GB/s
        ├─ readLinuxMemTotalGB()     ── /proc/meminfo MemTotal (Linux); else unmeasured
        └─ VRAM / NVMe               ── left absent/unmeasured (NO fabrication)
        │
        ▼
predictFromMeasured(spec, hot, warm, cold)
        │  (GPU-less node: hot tier served from RAM, not a fake VRAM floor)
        ▼
benchmarks { predicted_colibri_moe_tok_per_sec, measured_ram_gb,
             measured_ram_bw_gbs, ram_size_measured, ram_bandwidth_measured,
             vram_present, nvme_measured, measurement_basis, measured_at_unix }
```

Key components (all in `P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go`):

- **`measureMemBandwidthGBs`** — allocates two 8 MiB buffers and times a bounded
  streaming copy loop (≤ 4096 iterations or ≤ 150 ms), returning effective
  streaming bandwidth in GB/s. A running XOR sink keeps the copy from being
  optimised away. Returns 0 if it cannot run (reported as unmeasured, never
  faked).
- **`readLinuxMemTotalGB`** — parses `MemTotal` from `/proc/meminfo` on Linux with
  a 64 KiB-bounded reader; any other OS or any parse problem returns
  `(0, false)` — unmeasured, not guessed.
- **`localMeasuredPeerSpec`** — runs the measurement **at most once per process**
  (`sync.Once`) and caches it; the public handler only ever reads the cache, so a
  flood of diagnostics requests cannot trigger repeated benchmarking.
- **`predictFromMeasured`** — feeds the measured spec to the existing
  `PredictPeerMoETokPerSec`. On a GPU-less node it serves the hot tier from RAM
  (sets the VRAM-bandwidth term equal to the measured RAM bandwidth) instead of
  letting the predictor apply its 1 GB/s VRAM floor, which would wildly
  understate a CPU node.

## 3. How it is secure

Threat model: the output is served to **untrusted** peers over an opt-in public
endpoint; the input is only the local host's own memory and kernel files.

| Control | Standard |
|---|---|
| No fabricated hardware; every field flagged measured/absent so the feed is self-describing and auditable | CWE-1390 (trust/authenticity of published data); audit "evidence-before-done"/honesty requirement |
| VRAM and NVMe reported absent/unmeasured unless a real probe fills them — the feed never claims a GPU or disk bandwidth it cannot back up | CWE-1390; CISA Secure-by-Design |
| Micro-benchmark bounded by buffer size, iteration count and wall-clock budget, run **at most once** per process; public GETs read only the cache | CWE-400 (resource exhaustion), CWE-835 (unbounded loop); NIST SC-5 |
| `/proc/meminfo` read with a fixed path (no input-derived path) and a 64 KiB limit; no command executed | CWE-78, CWE-22, CWE-400 |
| Output carries only numeric hardware figures and booleans — no secrets, paths or PII | CWE-200, CWE-532; NIST AU-9 |
| Deny-by-default: the whole block is withheld unless the benchmarks scope is opted in, and per-field UACL `IsResourceAllowed` filtering is unchanged | NIST AC-3 |

Fail-closed behaviour: an unmeasurable value is published as `*_measured: false`
with a zero number and named in `measurement_basis`; it is never replaced by a
default dressed up as a measurement.

## 4. How to use it

Opt a node into benchmark sharing (UACL), then query the feed:

```bash
# (benchmarks scope must be opted in via the UACL policy; otherwise the endpoint 404s)
curl -s http://127.0.0.1:8080/v1/p2p/diagnostics/public | jq .benchmarks
```

Example (GPU-less Linux gateway):

```json
{
  "predicted_colibri_moe_tok_per_sec": 3.9,
  "avg_stage_sec": 2.0,
  "measured_ram_gb": 62.6,
  "measured_ram_bw_gbs": 11.8,
  "ram_size_measured": true,
  "ram_bandwidth_measured": true,
  "vram_present": false,
  "nvme_measured": false,
  "measurement_basis": "ram_bandwidth=measured(in-process memcpy); ram_size=measured(/proc/meminfo); vram=absent(no gpu probe); nvme=unmeasured(no disk probe)",
  "measured_at_unix": 1766300000
}
```

The exact numbers vary by machine; a peer reads the `*_measured` flags and
`measurement_basis` to know what is grounded.

## 5. Dependencies

Go standard library only (`bufio`, `io`, `os`, `runtime`, `strconv`, `strings`,
`sync`, `time`). No new third-party dependency — the same minimal-dependency
posture as `bandwidth_peer_ranker.go`, whose `PeerBandwidthSpec` /
`PredictPeerMoETokPerSec` this feature feeds. CVE status: no third-party package
added, so no new SCA surface (checked 2026-12-21).

## 6. Limitations & known risks

- **VRAM and NVMe are not probed** on this gateway build, so a node with a GPU
  still reports `vram_present: false` and the prediction is RAM-served. This is
  deliberate (honest absence beats a fabricated number); a real GPU/disk probe is
  a follow-up that would set the flags and fill the fields.
- RAM **size** is measured only on Linux (`/proc/meminfo`); other OSes report
  `ram_size_measured: false`. RAM **bandwidth** is measured on all platforms.
- The bandwidth figure is a short streaming-copy estimate, not a full STREAM
  benchmark; it is labelled as such via `measurement_basis` and is stable enough
  to rank peers, which is its only use.

## 7. Troubleshooting

- **Endpoint returns 404** — the node has not opted into any diagnostics scope;
  this is deny-by-default, not an error.
- **`predicted_colibri_moe_tok_per_sec` looks low** — expected on a GPU-less node
  (the whole model streams from RAM); check `vram_present`.
- **`ram_bandwidth_measured: false`** — the micro-benchmark could not run; the
  prediction then falls back to the predictor's internal floors and the field is
  flagged so you know it is not grounded.

## 8. Test evidence

See the `HistoryTest/runs/` folder recorded with this change (listed in
`docs/CHANGELOG.md` / `docs/SECURITY-LOG.md`): unit tests in
`diag_benchmark_test.go` (bandwidth positive/bounded, Linux `/proc/meminfo`,
fabricates-nothing, cached-once, GPU-less avoids the fake VRAM floor, real-GPU
uses real VRAM) plus the full `go test -race ./internal/gateway/` suite.

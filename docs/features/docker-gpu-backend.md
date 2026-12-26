# Opt-in GPU backend for docker-p2p (`--backend gpu`)

Added 2026-12-12 (PRC-A-14). Off by default. Nothing in the cloud or in CI runs GPU work.

## 1. Overview
`python3 scripts/p2p.py docker-p2p --backend gpu [--gpu-count N] [--gpu-vendor auto|nvidia|rocm]` reserves GPU device(s)
for the provider Ollama container (`p2p-ollama`) through a generated Compose override, and bounds the jobs. Without the
flag the run is unchanged (CPU, no device reservation, report fact `backend: cpu`).

## 2. How it works
`gpu_compose_override(count, vendor="auto")` in `scripts/p2p.py` writes an owner-only temp file merged after
`docker-compose.yml` (`-f docker-compose.yml -f <override>`), removed when the run ends:

- `auto` / `nvidia` (default): `deploy.resources.reservations.devices: [{count: N, capabilities: [gpu]}]` on
  `p2p-ollama` (no `driver:` key; the engine picks the installed driver). `count` defaults to 1, at most 8.
- `rocm` (`PRC-E-02`, Linux): maps `/dev/kfd` and `/dev/dri` directly and adds `group_add: [video, render]` instead
  of an NVIDIA device reservation.
- Ollama bounds: `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_MAX_LOADED_MODELS=1` (one GPU job at a time),
  `OLLAMA_CONTEXT_LENGTH=4096` (job size), `OLLAMA_LOAD_TIMEOUT=2m` (bounded wait), `OLLAMA_KEEP_ALIVE=5m` (the model
  leaves the GPU after 5 minutes idle; the base file keeps it forever).
- Gateway: `GATEWAY_NODE_MAX_INFLIGHT=1`, `GATEWAY_DEFAULT_CONTEXT_TOKENS=4096` (one request per node, small context).
- A warning on stderr: the GPU may also draw the screen, what is bounded, how to stop (Ctrl+C).

## 3. How it is secure
Follows the standing GPU rules ([nexus-engine gpu-safety-rules](../../../nexus-engine/docs/security/gpu-safety-rules.md)
in the sibling repository): opt-in by a flag whose name says GPU (rule 1), bounded jobs and waits (rules 3, 4), one job at
a time (rule 5), honest warning (rule 8), unit tests (rule 9). Values come from an int checked 1-8 and constants, never
from user text (CWE-94, CWE-770, CWE-400). NIST SC-5, CM-7. `--gpu-count` without `--backend gpu` exits 2.

## 4. How to use it
```
python3 scripts/p2p.py docker-p2p --model llama3.2:1b --backend gpu            # one GPU
python3 scripts/p2p.py docker-p2p --backend gpu --gpu-count 2 --report out.json
```
Needs a Docker engine with GPU support (NVIDIA Container Toolkit on Linux, Docker Desktop with WSL 2 GPU on Windows).

## 5. Dependencies
None new (Python standard library only). CVE check: not applicable (no package added).

## 6. Limitations and known risks
- Not run on a real GPU yet: live run is PRC-E-01 (PC, needs the owner's Windows PC).
- AMD ROCm device mapping (`/dev/kfd`, `/dev/dri`, `video`/`render` groups) is supported via `--gpu-vendor rocm`
  (`PRC-E-02`, unit-tested with Docker faked); live ROCm run on Linux hardware is still required.
- The bounds limit job size; they cannot stop a driver from stalling the display. Close other GPU programs first.

## 7. Troubleshooting
- "could not select device driver ... capabilities: [[gpu]]": the engine has no GPU runtime; run without `--backend gpu`.
- Model too big for the context or VRAM: use a smaller model; context is fixed at 4096 here.

## 8. Test evidence
[2026-12-12_134635Z_p2p-runner_64d722e](../../HistoryTest/runs/2026-12-12_134635Z_p2p-runner_64d722e/RUN.md): `python3 -m unittest scripts.test_p2p_runner` (docker faked; class
`GpuBackendTests`, 6 tests; whole file 62 tests). No live GPU run.

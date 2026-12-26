# Nodes: resource admission (refuse gateway overcommit)

## 1. Overview

A node decides for itself whether its machine has room for the work a gateway sends. Before this change the node
checked GPU use, CPU use and GPU temperature only for `run_inference`, never looked at RAM, and accepted every
`load_model` that passed the allow-list and the two-model cap. A gateway (or a buggy scheduler) could therefore ask a
busy or nearly full machine to load a model that could not fit, pushing the host into swap or the out-of-memory
killer while the supplier was using it.

Every node now:

- reads its own RAM use and free memory when a command is authorized (NODE-SPEC section 8.2);
- refuses `load_model` when the machine is already over a limit (`overloaded`), or when the model is bigger than the
  free RAM plus live free VRAM (`insufficient_memory`);
- refuses `run_inference` when RAM use is above the new `max_ram_util_pct` limit, as it already did for GPU, CPU and
  temperature.

The node fills every input itself. The gateway can't send RAM figures or a model size that the node would trust.

| Language | Readings | Policy | Config field |
|---|---|---|---|
| Python | `p2pnode.hardware.parse_meminfo`, `parse_vm_stat`, `ram_reading`, `ram_status`, `mem_free_bytes` | `p2pnode.policy._overloaded` | `cfg["max_ram_util_pct"]` |
| TypeScript | `parseMeminfo`, `parseVmStat`, `ramReading`, `ramStatus`, `memFreeBytes` (`src/models.ts`) | `overloaded` (`src/policy.ts`) | `cfg.max_ram_util_pct` |
| Go | `ParseMeminfo`, `ParseVMStat`, `RAMReading`, `memFreeBytes` (`internal/node/mem.go`); `ramStatus` in `sys_other.go` / `sys_windows.go` | `overloaded` (`policy.go`) | `Config.MaxRAMUtilPct` |
| Rust | `mem::parse_meminfo`, `parse_vm_stat`, `ram_reading`, `ram_status`, `mem_free_bytes`, `windows_memory` (`src/mem.rs`) | `policy::overloaded` | `Config::max_ram_util_pct` |
| C++ | `p2p::parse_meminfo`, `parse_vm_stat`, `ram_reading`, `ram_status`, `mem_free_bytes` (`src/models.cpp`) | `overloaded` (`src/policy.cpp`) | `Config::max_ram_util_pct` |

The rules are NODE-SPEC section 4 ("Resource admission") and section 8.2. The shared conformance vectors are in
`spec/vectors.json`: 20 new cases under `policy` (51 in all) and the new key `meminfo` (13 `/proc/meminfo` cases, 10
`vm_stat` cases, 9 reading cases). Every language's tests run them.

With this change the MASTER-TODO item "local policy for CPU, GPU, RAM, VRAM, temperature and queue" is covered:

| Resource | Control |
|---|---|
| CPU | `max_cpu_util_pct` (NODE-SPEC 8.1 on Windows) |
| GPU | `max_gpu_util_pct` |
| RAM | `max_ram_util_pct` (new) and the memory fit check on load (new) |
| VRAM | live free VRAM of CUDA and ROCm GPUs counts toward the memory fit check (new) |
| Temperature | `max_temp_c` |
| Queue | `max_concurrent_jobs` and `rate_limit_per_min` |

## 2. How it works

```mermaid
flowchart TD
  C[signed command from the gateway] --> V[envelope verified]
  V --> S[node reads its own state<br/>gpu/cpu util, temp, ram_util_pct,<br/>mem_free_bytes, model size from /api/tags]
  S --> P{policy}
  P -- load_model, digest not loaded yet --> O{any util or temp<br/>above its limit?}
  O -- yes --> R1[overloaded]
  O -- no --> M{size known and<br/>size > mem_free_bytes?}
  M -- yes --> R2[insufficient_memory]
  M -- no --> OK[allowed]
  P -- run_inference --> O2{gpu, cpu or ram util,<br/>or temp, above its limit?}
  O2 -- yes --> R1
  O2 -- no --> OK
  R1 --> E[error code resource_exhausted]
  R2 --> E
```

1. **RAM reading** (NODE-SPEC 8.2), taken when a command is authorized:
   - Linux: `MemTotal` and `MemAvailable` from `/proc/meminfo` (read at most 64 KiB). A line must be exactly
     `<Name>: <digits> kB`; the first occurrence wins; more than 15 digits or a result of 2^53 or more counts as
     unknown.
   - macOS: total is the detected RAM (`hw.memsize`), available is (free + inactive + speculative pages) × page size
     from `vm_stat`. The page size must be 1 to 1,048,576 bytes; the multiplication is checked for overflow.
   - Windows: `GlobalMemoryStatusEx` (`ullTotalPhys`, `ullAvailPhys`). The TypeScript node uses `os.totalmem()` and
     `os.freemem()`, which call the same API.
   - Then: total ≤ 0 or available < 0 means unknown (`ram_util_pct` 0, available −1). Otherwise available is clamped
     to total and `ram_util_pct = 100 × (total − available) ÷ total`.
2. **Free memory for a model** (`mem_free_bytes`): available RAM, capped at the RAM the node reports
   (`hardware.ram_gb`), plus the live free VRAM of `cuda` and `rocm` GPUs from the same `nvidia-smi` / `rocm-smi`
   probe that gives `gpu_util_pct`. −1 when RAM is unknown. Static VRAM figures (Apple unified memory, Windows WMI)
   are not added, because they are not free memory.
3. **Model size** (`model_size_bytes`): the `size` field of the model in the node's own Ollama `/api/tags`. 0 when the
   node doesn't have the model yet (for example one that `allow_pull` would download).
4. **Policy order for `load_model`**: `bad_digest` → `model_not_allowed` → `too_many_models`, then, only when the
   digest is not loaded already, `overloaded` → `insufficient_memory`. A model that is already loaded is never
   refused for load or memory, so a gateway's reconcile or a repeated `load_model` never unloads anything by accident.
5. **Policy order for `run_inference`**: unchanged, but `overloaded` now also fires when `ram_util_pct` is above
   `max_ram_util_pct`. Limits use `>`, so a value equal to the limit passes.
6. Both refusals reach the gateway as error code `resource_exhausted`, with the fixed reason text, so the scheduler
   can pick another node.

Since 2026-12-26 all five nodes check the other three limits at start too: `max_cpu_util_pct` and `max_gpu_util_pct` above 100 are
set to 100 and `max_temp_c` above 110 to 110, each with a `config: ... is above ...` line on stderr (before, such a value
silently switched the check off). A negative value or one that is not a number stops the node.

Config `max_ram_util_pct` is a number from 1 to 100 (default 95). 100 turns the RAM use check off; the memory fit check
on load stays on. Anything else stops the node at start with exit code 2 (bad config).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A gateway loads a model that can't fit and pushes the host into swap or the OOM killer | `insufficient_memory` when the model's own size is above free RAM plus live free VRAM | CWE-770, CWE-400; NIST SP 800-53 SC-5, SC-6 |
| A gateway keeps loading or running work on a busy machine | `overloaded` on load as well as on inference, now including RAM use | CWE-400, SC-6 |
| The gateway lies about sizes or free memory | Every input comes from the node's own OS readings and its own Ollama tags; nothing comes from the command | CWE-807, CWE-602 |
| Malformed or hostile `/proc/meminfo` or `vm_stat` output | Strict line grammar, 15-digit limit, results under 2^53, checked multiplication, 64 KiB read cap; anything else is "unknown" | CWE-1287, CWE-190, CWE-20 |
| A reading failure blocks every job | Unknown RAM (−1) or unknown size (0) skips the memory check, and unknown RAM use counts as 0, so a probe failure degrades to the old behaviour instead of a denial of service | NIST SC-5 (availability) |
| A refusal unloads a model the supplier is using | Load and memory checks apply only to digests that aren't loaded yet | fail safe |
| A config typo disables the check silently | `max_ram_util_pct` must be a number in 1..100 (booleans, strings, NaN refused); the CPU, GPU and temperature limits are held to 100, 100 and 110 with a message | CWE-20 |
| Error text leaks internals | Only fixed reason strings (`overloaded`, `insufficient_memory`) | OWASP ASVS V7.4 |

Following these references does not by itself make the project compliant; that needs a formal assessment.

## 4. How to use it

Nothing is needed for the default (refuse when RAM use is above 95%, and refuse loads that can't fit). To change the
limit, set the key in `node.json`:

```json
{
  "node_name": "my-node",
  "gateway_url": "https://gateway.example.org",
  "gateway_id": "gw-1",
  "gateway_public_key_hex": "<64 hex characters from the gateway operator>",
  "max_ram_util_pct": 90
}
```

If Ollama runs in a container with a memory limit, also tell the node how much RAM it may plan with, so the fit check
uses the container limit instead of the host's free RAM:

```json
{
  "hardware": { "ram_gb": 16 }
}
```

With Docker, set `P2P_NODE_MAX_RAM_UTIL_PCT` (and `P2P_NODE_RAM_GB` for the RAM cap). The peer-node Compose file
defaults to 95; the development stacks (`docker-compose.yml`, `deploy/compose.yml`) default to 100 so a busy build
machine doesn't refuse the end-to-end tests. See [../configuration/peer-node-compose.md](../configuration/peer-node-compose.md),
[../configuration/docker-compose.md](../configuration/docker-compose.md) and
[../commands/node-entrypoint.md](../commands/node-entrypoint.md).

The Node Manager settings form (`p2pmanager`) and the Python Tkinter GUI both show the field. See
[node-manager.md](node-manager.md).

## 5. Dependencies

None added or changed. The readings use only each language's standard library: `/proc/meminfo` and `vm_stat` (run
with a fixed argument list, no shell) on Linux and macOS, and `GlobalMemoryStatusEx` on Windows through `ctypes` in
Python, `syscall` in Go, a direct `kernel32` import in Rust, `<windows.h>` in C++ and `os.totalmem()` /
`os.freemem()` in TypeScript.

## 6. Limitations and known risks

- The fit check is a lower bound. Ollama also needs memory for the context window and the KV cache, so a model that
  passes can still be slow or fail to load. It refuses loads that can't fit, not every load that might not.
- RAM and VRAM are added together. A model that only fits when split between them may load partly on the CPU and run
  slowly. Ollama decides the split, not the node.
- Inside a container, `/proc/meminfo` shows the host's memory, not the container's limit. Set `hardware.ram_gb` (or
  `P2P_NODE_RAM_GB`) to the limit of the container Ollama runs in.
- With `ollama_allow_remote`, the readings describe the node's host, not the Ollama host, so they don't protect that
  machine.
- A model the node doesn't have yet (size 0) is not size-checked. After `allow_pull` downloads it, the next load is.
- Readings can change between the check and the load (another program can allocate memory in between). The check
  narrows the window; it doesn't remove it.
- Apple Silicon and Windows WMI VRAM are not live figures, so on those machines only RAM counts toward the fit check.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Node exits at start: `max_ram_util_pct must be a number from 1 to 100` | A string, boolean, 0 or a value above 100 in `node.json` or `P2P_NODE_MAX_RAM_UTIL_PCT` | Use a plain number such as `95` |
| Gateway logs `resource_exhausted` / `overloaded` for every job | RAM, CPU or GPU use, or GPU temperature, is above the node's limit | Free memory or raise the limit; `100` turns the RAM use check off |
| `resource_exhausted` / `insufficient_memory` on `load_model` | The model is bigger than free RAM plus free VRAM | Pick a smaller model, close other programs, or add memory |
| Docker end-to-end test refuses jobs on a busy PC | The test stack's `P2P_NODE_MAX_RAM_UTIL_PCT` was set below 100 | Leave it unset (100) for test stacks |
| A container node refuses loads that fit the host | `hardware.ram_gb` is set lower than the model | Raise `hardware.ram_gb` to the container's real memory limit |

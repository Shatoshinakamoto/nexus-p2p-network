# `hardware` config block and the node hardware wire fields

Reference for the hardware claim: the config key, the two wire payloads (`/status` and `capabilities`), and the
current label. Read with [../features/node-hardware-claims.md](../features/node-hardware-claims.md); that page
explains that every value is self-reported and never a permission.

## Config key

`node.json` → `hardware` (an object; defaults are `{"cpu_cores": 0, "ram_gb": 0, "gpus": []}` in all five
languages):

| Key | Type | Default | Allowed values | Meaning |
|---|---|---|---|---|
| `cpu_cores` | number (integer) | `0` | `0` or a positive integer | `0` = probe (`runtime.NumCPU` / `available_parallelism` / `os.cpus().length` / `hardware_concurrency`). Positive = use it |
| `ram_gb` | number (decimal) | `0` | `0` or a positive number of GiB | `0` = probe (total RAM). Positive = use it |
| `gpus` | array of objects | `[]` | empty list, or entries `{vendor, model, vram_gb}` | Empty/`[]` = probe (or CPU only when `cpu_cores`/`ram_gb` are set and probing is disabled). Entries are the override, in card order |
| `gpus[].vendor` | string | `""` | `nvidia`, `amd`, `apple`, or any other vendor string | Used as given when present; the probe fills it (`nvidia`/`amd`/`apple`) |
| `gpus[].model` | string | `""` | free string (no length cap in the config) | Card model name. `""` when the operator did not name one |
| `gpus[].vram_gb` | number (decimal) | `0` | positive GiB per card | Whole-card VRAM in GiB, not bytes. `0`/absent = the probe's value for that card, if the operator still probes that card |

Semantics: `0` or an empty `gpus` means "not set" — the node probes. An explicit `gpus: []` with positive
`cpu_cores`/`ram_gb` means "CPU only". `P2P_NODE_GPU_PROBE=0` (all languages, same name and value) disables
probing entirely; the `hardware` block then wins over the probe, so set the block first.

Flattened internal keys — **not** part of the documented config format, only in Rust and C++: `hw_cpu_cores`,
`hw_ram_gb`, `hw_gpu_vram_gb` (array), `hw_gpu_vendors` (array), `hw_gpu_models` (array). They are filled from
the `hardware` block above and are not read from the top level of `node.json` in any language.

## Wire payload 1: `GET /status` on the node

```json
"hardware": {
  "cpu_cores": 16,
  "ram_gb": 64,
  "gpus": [
    {"vendor": "nvidia", "model": "RTX 4090", "vram_gb": 24, "backend": "cuda"}
  ]
}
```

| Field | Type | Meaning |
|---|---|---|
| `cpu_cores` | number | Detected or overridden cores |
| `ram_gb` | number | Total RAM in GiB |
| `gpus[].vendor` | string | `nvidia`, `amd`, `apple`, `intel`, `other` (WMI classification) |
| `gpus[].model` | string | Card name from the probe or config |
| `gpus[].vram_gb` | number | Whole-card VRAM in GiB |
| `gpus[].backend` | string | Runtime implied by the vendor (`cuda`, `rocm`, `metal`, `directml`, `vulkan`, `cpu`) |

The same object appears in `/status` on the Python, TypeScript, Go, Rust and C++ nodes. It is for operators and
the desktop app, not part of the gateway protocol.

## Wire payload 2: `POST /v1/node/capabilities` (and what the gateway stores)

| Field | Type | Meaning |
|---|---|---|
| `cpu_cores` | number | Same as `/status` |
| `system_ram_bytes` | number | Total RAM in **bytes** (`ram_gb * 2^30`) |
| `devices[]` | array | One entry per GPU, or one CPU fallback entry when there are no GPUs |
| `devices[].index` | number | 0-based position among the node's GPUs |
| `devices[].vendor` | string | Same values as `/status` |
| `devices[].model` | string | Same values as `/status` |
| `devices[].vram_total_bytes` | number | Whole card in bytes (`vram_gb * 2^30`) |
| `devices[].vram_free_bytes` | number | Free VRAM at start-up: the probe's free value when the tool reported one, else the whole card |
| `devices[].backend` | string | Runtime (`cuda`, `rocm`, `metal`, `directml`, `vulkan`, `cpu`) |
| `devices[].driver` | string | Driver version from WMI (`""` for nvidia/rocm/apple probes and the CPU fallback) |

The CPU fallback entry is `{"index":0,"vendor":"","model":"cpu","vram_total_bytes":0,"vram_free_bytes":0,"backend":"cpu","driver":""}`.

## Windows GPU VRAM (64-bit registry size)

On Windows the node first tries `nvidia-smi` and `rocm-smi`; if neither answers it falls back to the
`Win32_VideoController` WMI class (`internal/node/gpu.go`, `WMIArgs` / `ParseWMI`). WMI's `AdapterRAM` is a
**32-bit DWORD capped at ~4 GiB**, so without help every card larger than 4 GB is reported as 4 GB (an RX 7900 XT
20 GB and an RX 580 8 GB both became "4 GB"). To avoid that, the fallback additionally reads the true 64-bit VRAM
from the registry value `HardwareInformation.qwMemorySize`. Each present controller is mapped to its driver class
key the canonical way: the Enum key `HKLM\SYSTEM\CurrentControlSet\Enum\<PNPDeviceID>` holds a `Driver` value of
the form `{4d36e968-e325-11ce-bfc1-08002be10318}\<NNNN>`, and `qwMemorySize` lives under
`HKLM\SYSTEM\CurrentControlSet\Control\Class\<that Driver value>`. (A `PNPDeviceID`-prefix match against
`MatchingDeviceId` is **not** reliable — the ID splices `SUBSYS` into the middle, e.g.
`PCI\VEN_1002&DEV_6FDF&SUBSYS_…&REV_EF` vs `MatchingDeviceId` `PCI\VEN_1002&DEV_6FDF&REV_EF` — which read the
RX 7900 XT but fell back to 4 GB for the RX 580 on the PC; the Enum→Driver→Class mapping reads both.) The adapter
**list** still comes only from `Win32_VideoController`, so no ghost/removed adapter is ever added; the registry
value only replaces the VRAM number, and only when present and positive (older drivers that lack the key fall back
to `AdapterRAM` unchanged).
Any VRAM figure from an OS source is bounded to `wmiMaxPlausibleVRAMGB` (2048 GiB) so a corrupt value cannot
inflate a claim (CWE-20). The command is read-only with a fixed argv (no interpolation, CWE-78) under a 5 s timeout
(CWE-400). The `hardware.gpus[].vram_gb` config override (above) still beats every probe and is the exact path for
cards the probe still cannot read.

> The Enum→Driver→Class mapping is PC-verified: it reads the RX 7900 XT as 20 GB and the RX 580 as 8 GB. The
> unit test `TestParseWMIRegistryVRAM` covers the parser (the live PowerShell/registry read cannot run in Linux CI).

## What the gateway does with it

The Go gateway's `claimsOf` reads `devices[].vram_total_bytes` (maximum), `system_ram_bytes` and `cpu_cores`,
clamps each to a sane range and rounds VRAM/RAM to two decimals. With approval on, `limit()` caps them at the
approval's `max_vram_gb` / `max_ram_gb` / `max_cpu_cores`; an over-claim is clamped and logged once per node.
`GET /v1/admin/nodes/attached` exposes `"claimed": {"vram_gb", "ram_gb", "cpu_cores"}` (the approved view),
and `/v1/status` shows clamped values per routed node. See
[../features/node-approval.md](../features/node-approval.md) and
[../features/node-hardware-claims.md](../features/node-hardware-claims.md) for the control flow.

## Current label

Every value is **self-reported** by the node's operator. The words used in the codebase and docs are "claim",
"self-reported" and "not attestation". Nothing here is TPM or GPU attestation; that is PRC-B-54 (HW), and the
node spec points at that row.

## Changing it

Change the `hardware` block in `node.json`, restart the node (capabilities are built at start-up), and re-approve
or re-check the node on the gateway if you changed the limits it was approved with. Do not put real hardware
figures in this repo's examples or docs — they are the operator's machine. Keep `P2P_NODE_GPU_PROBE` at its
default (on) when you want the node to probe at start-up; set it to `0` only for deterministic CPU-only runs.
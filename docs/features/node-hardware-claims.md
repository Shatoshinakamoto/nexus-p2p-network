# Node hardware claims: self-reported, labelled, never a permission

## 1. Overview

Every node tells the gateway what hardware it thinks it has: CPU cores, RAM and each GPU's model, vendor and VRAM.
That report is a **claim by the node's operator**, not an attestation. Nothing proves the numbers are true: a node
can report more (or less) than its machine has, and a gateway or anyone who can change the node's config file can
set them by hand. The project labels every such report everywhere it is exposed, and the gateway uses the numbers
only to choose where a job runs and how much memory it expects to find — never to grant access. Approval (with
limits) is what makes a claim safe to use: the gateway caps what it believes at the approved numbers, and a claim
above them is cut down and logged.

The underlying gap — real TPM or GPU attestation — is not code that can be written for a shared public network
without the owner's hardware and a trust root: see section 6 and [PRC-B-54 (HW)](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md)
for why this row stays open.

This page describes the current behaviour (2026-12-15) across the five node languages (Go, Rust, TypeScript, C++,
Python) and the Go gateway. The exact field names are in
[../files/node-hardware-claims.md](../files/node-hardware-claims.md).

## 2. How it works

### 2.1 What the node reports

Two different payloads carry the hardware, and a normal client sees both:

- `GET /status` on the node returns a small `hardware` object:
  `{"cpu_cores": N, "ram_gb": M, "gpus": [{"vendor": "...", "model": "...", "vram_gb": V, "backend": "cuda"}]}`,
  where `vram_gb` is the whole card in GiB and `backend` is the runtime the node would use (`cuda`, `rocm`,
  `metal`, `directml`, `vulkan`, `cpu`). This is for operators and for the desktop app.
- `POST /v1/node/capabilities` to a gateway returns the `devices` array, one entry per GPU or one CPU fallback
  entry, with byte counts: `{"index": i, "vendor", "model", "vram_total_bytes", "vram_free_bytes", "backend", "driver"}`.
  `cpu_cores` and `system_ram_bytes` (bytes, not GiB) sit beside it.

All five nodes build the same shapes from the same detection code, so a gateway cannot tell which language a node
is written in from its hardware fields.

### 2.2 How the numbers are obtained

Every node has one detector, in four parts: use the `hardware` block of the config when it names anything, probe
live tools when it does not, fall back to a conservative estimate, and apply `P2P_NODE_GPU_PROBE=0` to disable
probing (CI and CPU-only machines).

1. **Config override.** `hardware: {cpu_cores, ram_gb, gpus: [{vendor, model, vram_gb}]}` in `node.json`. A value
   of `0` or an empty `gpus` list means "not set" (0 cores/0 GiB RAM is never a real machine), so the node probes.
   An explicit `gpus: []` with a positive `cpu_cores`/`ram_gb` is "CPU only, no GPU". This is also the fix for the
   Windows WMI under-report below: the operator can name the real card. The Go node reads the same block as
   `HardwareConfig`; TypeScript and Python read it directly; Rust and C++ flatten it internally to
   `hw_cpu_cores`, `hw_ram_gb`, `hw_gpu_vram_gb`, `hw_gpu_vendors`, `hw_gpu_models` (one array per field, same
   order) because their config structs are flat; the flattened keys exist only in those two and are not part of the
   documented config format.
2. **Live probe.** `nvidia-smi` (`--query-gpu=name,memory.total,memory.free,utilization.gpu,temperature.gpu`) and
   `rocm-smi --showproductname --showmeminfo vram --showuse --showtemp --csv` are run with fixed argv, no shell and
   a 5 s timeout (the same bound in every language). The parsers split CSV, skip lines that do not parse, and
   index each GPU by its position in the probe output.
3. **Windows WMI fallback.** When no NVIDIA/AMD card is found and the OS is Windows, the node asks
   `Get-CimInstance Win32_VideoController` and parses `name|AdapterRAM|AdapterCompatibility|DriverVersion`.
   `AdapterRAM` is a 32-bit field, so it under-reports cards above 4 GiB and reports 0 for some newer drivers; the
   node treats that as a real (small) value and says so in the docs. Intel iGPUs and virtual/display adapters are
   skipped by name. The backend is `directml`.
4. **Apple Silicon.** On `darwin/arm64` with nothing found, the node reports one GPU: `vendor: "apple"`,
   `model: "Apple Silicon GPU"`, `backend: "metal"`, and VRAM estimated as 75 % of RAM (unified memory; that is an
   estimate, not a measurement).
5. **CPU only.** When nothing is found and probing is on, the node reports no GPUs; the capabilities `devices`
   array then carries one CPU fallback entry (`model: "cpu"`, VRAM 0, `backend: "cpu"`, `driver: ""`) so the
   gateway always has at least one device to reason about.

The same numbers feed model selection (a node with VRAM only recommends models that fit its budget) and the
heartbeat, which periodically re-probes live VRAM, use and temperature for the free-memory total. The
capabilities message itself is built from the start-up detection (`HW`), not from the heartbeat, so a card added
or removed at run time shows up in the next restart, and the heartbeat's numbers are separate live readings.

### 2.3 What the gateway does with it

The Go gateway reads the capabilities message and extracts three numbers through `claimsOf` in
`P2P-AI-Gateways/Go/internal/gateway/node_approval.go`:

- VRAM: the **maximum** `vram_total_bytes` across `devices`, rounded to two decimals;
- RAM: `system_ram_bytes` divided by 2³⁰, rounded;
- CPU cores: `cpu_cores`, clamped to a sane ceiling.

With approval on, `limit()` then caps each at the approval's `max_vram_gb` / `max_ram_gb` / `max_cpu_cores`. A
claim above the approval is not refused: the gateway uses the approved numbers, and logs **once per node**
(`node attach: peer <id> claims more hardware than approved; using the approved limits …`). The admin endpoint
`GET /v1/admin/nodes/attached` exposes `"claimed": {"vram_gb", "ram_gb", "cpu_cores"}` — the approved view — and
`GET /v1/status` shows the clamped values per routed node. The per-device cap at attach (`devicesOf`) applies the
VRAM limit to each device and keeps the list to 16 entries, so a fake 50-GPU capabilities message cannot grow
memory in the gateway.

None of this is a permission check. A node's `vram_total_bytes` never decides whether it may be attached, routed
to or served work; approval (with the enrollment token and the private key) does that. The claim only sizes the
reservation the gateway asks for and the model it will offer, and the scheduler uses the approved numbers.
`P2P-AI-Gateways/Go/internal/gateway/scheduler.go` uses the node's own `limits` (job concurrency and rate) for
refusals, not hardware.

Two more places read the claim and are deliberately conservative:

- **Model class (orchestrator).** Before a model place is used, the gateway asks the node for the model's real
  parameter count (`model_info`) and compares the measured class with the class claimed from the model name.
  A node that claims a bigger class than the model measures is **blocked** at that key (`blocked: the model
  measures X but the node claimed Y`, CWE-345); blocked keys are refused at hello. This is the only place where
  a claim is actively disproved, and it is per model, not per node.
- **Ollama memory.** For an Ollama node the gateway requires the node to report at least the model size in memory
  before serving it, so a node that reports too little memory is refused; Nexus nodes are exempt because they
  can slice a model over a swarm.

The website, the desktop app and the LAN advert carry counts and names, not raw byte figures, and the ordinary
API (`GET /v1/peers/capabilities`) does not show hardware at all — only the admin-only endpoint does. See
[peer-capabilities.md](peer-capabilities.md) section 3 for that row.

### 2.4 What is still a guess

- WMI's `AdapterRAM` (32-bit) and the Apple 75 % estimate are conservative/approximate by construction.
- The gateway cannot tell a lying node from an honest one. Approval with limits is the mitigation: a node that
  claims more than approved is capped, and a node that claims less than it has simply gets less work.
- The heartbeat re-probes VRAM/use/temperature, but the capabilities message is built at start-up, so the
  gateway's stored claim can lag a hardware change until the next restart (or until the operator re-attaches).

## 3. How it is secure

**Threat model (STRIDE).** Assets: routing decisions, model placement, the memory the gateway reserves and the
operator's approval. Attackers: a node operator who lies (to get apex tier or more memory), an attacker who can
write the node's config file, and a client who reads the admin endpoint.

| Threat | Control | Reference |
|---|---|---|
| A node claims hardware it does not have to get a bigger tier or memory reservation | Claims are used only as a routing/scaling hint, never as a permission; approval caps what the gateway believes at the approved numbers; a claim above them is clamped and logged once per node (`claimsOf`/`limit`, `node_approval.go`); the per-device VRAM cap bounds list growth | NIST AC-6, AC-3, ASVS V1.4, CWE-345 |
| A node reports a huge VRAM list to exhaust gateway memory | `devicesOf` caps each device and keeps ≤16 entries; `claimsOf` clamps each number; the capabilities message body is bounded by the gateway's request limit | NIST SC-5, CWE-770, CWE-20 |
| A config file or env change lies about hardware | The `hardware` block is a documented operator override, not a security boundary; it is read once at start-up and its defaults (0/empty) mean "probe", so an untouched node reports what the machine has | CWE-345 (documented trust boundary) |
| Ordinary API clients see hardware | `GET /v1/peers/capabilities` shows only the routed name, kind, tier, models and record; hardware is on the admin-only `GET /v1/admin/nodes/attached` and on `/status` on the node itself | OWASP API3, CWE-200 |
| A lying model claim wastes the cluster | The orchestrator measures the real parameter count before a model place and blocks a node whose claimed class exceeds the measurement | CWE-345, NIST SI-10 |
| A claim is treated as proof | Every page that shows it labels it a claim or self-reported: this page, `node-approval.md` section 6 ("Not attestation"), `peer-capabilities.md` section 2, and `production-readiness.md` line 52 ("A node's hardware is a claim; there is no hardware attestation.") | ASVS V1.4, CWE-345 |
| Vendor tool hangs block the node | Every probe runs with fixed argv, no shell, a 5 s timeout and a bounded output (the same bound in all five languages), so a stuck driver cannot stall the heartbeat or startup | CWE-400, NIST SC-5 |
| Shell injection through a tool name or argument | No shell is used: `exec.CommandContext`/argv arrays in Go, a list argv in Python/TypeScript, `std::system`-free argv in C++ | CWE-78 |
| Log injection through a hardware value | Values are plain numbers/strings from a fixed set of parsers; the only per-node log line carries the peer id and the approved limits, not the raw claim | CWE-117 |

These are engineering controls, not a compliance claim; formal compliance needs an assessment.

## 4. How to use it

**Check what a node reports.** `GET /status` on the node (or the desktop app's node view) shows `hardware` in
GiB; the gateway's `GET /v1/admin/nodes/attached` shows what the gateway believes after approval. A node that
reports 0 GPUs on a machine with a GPU is a probe problem (driver, tool path, `P2P_NODE_GPU_PROBE=0`), not a
hardware setting — clear it before approving.

**Name hardware exactly.** If the probe is wrong (WMI under-report, a card the parser skips), put the real values
in the node config:

```json
"hardware": {"cpu_cores": 16, "ram_gb": 64, "gpus": [{"vendor": "nvidia", "model": "RTX 4090", "vram_gb": 24}]}
```

`vram_gb` is GiB per card, in the order of the cards. Keep `P2P_NODE_GPU_PROBE` unset (or `1`) when you want the
node to probe at start-up as well; the config block replaces the probe result when it names GPUs.

**Approve a node with limits.** On the Go gateway:

```bash
curl -s -X POST http://<gateway>/v1/admin/nodes/approve \
  -H 'Authorization: Bearer <admin-key>' -H 'Content-Type: application/json' \
  -d '{"peer_id":"<40 hex>","max_vram_gb":24,"max_ram_gb":64,"max_cpu_cores":16}'
```

Approving with limits is what makes the claim usable: the gateway will believe at most those numbers. A node
that claims more is clamped and logged, and the admin endpoint shows the approved numbers under `claimed`.

**Do not treat the claim as attestation.** For a public or multi-operator network, treat the numbers as the
node operator's word. If you need proof of what a machine has, that is a different feature (section 6).

**Troubleshooting a wrong claim**

| Symptom | Cause | Fix |
|---|---|---|
| Node reports 0 GPUs but has one | Probe disabled (`P2P_NODE_GPU_PROBE=0`), tool missing/not on PATH, or WMI skipped the adapter | Clear the env, add the tool, or name the card in `hardware.gpus` |
| VRAM looks small on Windows | WMI `AdapterRAM` is 32-bit (<= 4 GiB) or 0 for the driver | Use the `hardware` override with the exact `vram_gb` |
| VRAM looks small on Apple Silicon | 75 % of RAM is an estimate for unified memory | Expected; use the override for the exact figure if you need one |
| Gateway logs "claims more hardware than approved" | The node claims more than the approval limits | Raise the approval limits, or lower the node's claim; the node is not refused either way |
| Claim changes after a restart but not before | Capabilities are built at start-up; the heartbeat only reports live VRAM/use | Restart the node, or re-attach, after a hardware change |

## 5. Dependencies

No new dependency and no new code: this page documents behaviour already implemented. The detectors use each
language's standard library or a tool already required by the node (`nvidia-smi`, `rocm-smi`, PowerShell/WMI,
`/proc/meminfo`, `sysctl`). CVE check: not applicable (nothing added or upgraded), 2026-12-15.

## 6. Limitations and known risks

- **No attestation.** Nothing here proves the numbers. Real attestation would need a TPM 2.0 quote over the
  measured boot state and/or a signed measurement from the GPU driver (NVIDIA DMI/ROCm measurement), a trust root
  the gateway verifies, and a policy for what a quote means for a shared node. That is PRC-B-54 (HW); the node
  spec says so too (`spec/NODE-SPEC.md` section on attested claims). PRC-H-06 stays open as an HW row.
- **The config override is a trust boundary.** Anyone who can edit `node.json` or set `P2P_NODE_*` can change the
  report. Treat the config file as privileged as the identity key.
- **Start-up snapshot.** The capabilities message is built when the node starts; the gateway keeps it until the
  node re-sends or the heartbeat updates live figures separately.
- **Conservative under-reports** (WMI, Apple estimate) can make a good node look small; the override fixes the
  number, not the parser.
- **A claim above the approval is clamped, not refused** — deliberate, so an operator's smaller approval does not
  take a good node out of service; the log line is the signal to review.

Test evidence: none new — no code was written for this page; the behaviour was re-read in the node and gateway
sources (`internal/node/models.go`, `internal/node/node.go`, `internal/gateway/node_approval.go`,
`internal/gateway/node_attach.go`, `internal/gateway/orchestrator_slots.go`, and the equivalent Rust/TypeScript/
C++/Python detectors and capabilities builders). No run is claimed.
# Code-vs-Weights Threat Classification (Incident Response)

Motivated by the December 24–25, 2026 Alphabet Form 8-K (Item 1.05) disclosure,
where a compromised employee credential granted read access to **"copies of code"**
inside an isolated cloud testing environment even without accessing customer data
or production training datasets:

## Tier-1 Protected Asset Classes

All four classes are separated in `P2P-AI-Gateways/Go/internal/mpagate` (`NEXUS-MPA-EXPORT-V1`)
and monitored in `P2P-AI-Gateways/Go/internal/anomaly`:

1. **`weights`** — Base model weights, checkpoints, and quantized blobs (`.safetensors`, `.gguf`, `.nexus`, `.nxm`, `.nxdb`).
2. **`code`** — Inference kernels, serving engines, routing logic, evaluation harnesses, and standalone test sandboxes. Treated with **the same MFA, hardware-key, default-deny egress, and MPA controls as `weights`**.
3. **`adapter`** — Fine-tuned `.nxu` LoRA adapters and distillation outputs.
4. **`trust_list`** — Gateway peer quarantine lists, revocation registries, and public signing key rings.

## Operational Controls

- **Multi-Party Authorization (`k-of-n`, `k >= 2`):** required before exporting any Tier-1 asset class; signatures are domain-separated by class so a `code` approval cannot replay as a `weights` approval.
- **Off-hours / holiday & ASN pivot monitoring:** `POST /v1/security/anomaly-eval` flags unrecognized ASN pivots, admin bursts, missing MPA receipts, and bulk UTC off-hours/holiday exports.
- **Non-executable container allow-list:** `secscanpack.CheckModelFormatAllowList` blocks pickle-capable formats (`.pt`, `.pth`, `.bin`, `.pkl`, `.ckpt`, `.joblib`).
- **GPU TEE serving note:** When deploying confidential H100/B200 enclaves for private paid inference, prefer async pageable staging + command batching (CUDA graphs equivalent) to keep overhead `< 5%` rather than hitting the `30–40%` synchronous bounce-buffer trap.

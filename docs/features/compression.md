# Compression — Eco-Friendly Bandwidth Reduction

## Overview

The P2P Network GPU supports configurable compression for prompts, attached
files, and inter-cluster activation transfers. This reduces network bandwidth
usage, making the network more eco-friendly and cost-effective, especially
for large context messages that climb the cluster ladder.

## Supported Algorithms

| Algorithm | Ratio | Best For | Latency |
|-----------|-------|----------|---------|
| `zstd-json-binary` | 3.85x | General LLM traffic (default) | Fast |
| `toon-compact` | 3.45x | Token-oriented object notation | Medium |
| `lz4-msgpack` | 2.95x | Ultra-low latency wire | Ultra-fast |
| `none` | 1.0x | Debugging, small payloads | None |

## Configuration

```json
{
  "wire_format": "zstd-json-binary",
  "min_compress_bytes": 1024,
  "max_decompressed_bytes": 67108864,
  "enable_prompt_compression": true,
  "enable_attachment_compression": true,
  "enable_activation_compression": false,
  "compression_level": 3
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `wire_format` | `zstd-json-binary` | Default compression algorithm |
| `min_compress_bytes` | 1024 | Don't compress below this size |
| `max_decompressed_bytes` | 67108864 (64 MiB) | Decompression bomb cap |
| `enable_prompt_compression` | true | Compress user prompts |
| `enable_attachment_compression` | true | Compress attached files |
| `enable_activation_compression` | false | Compress inter-cluster activations |
| `compression_level` | 3 | 1-22 for zstd, 1-12 for lz4 |

## How Compression Works

### Prompt Compression

When a user submits a prompt with attachments:
1. The gateway compresses the prompt using the configured algorithm
2. Compressed prompts are sent to tier 1 clusters
3. Clusters decompress before processing
4. Cluster responses are compressed for the next tier
5. The apex cluster decompresses all tier responses for final synthesis

### File Compression

Attached files are compressed before transfer to clusters:
1. Client uploads file to gateway
2. Gateway compresses file content
3. Compressed file reference is sent to assigned clusters
4. Clusters decompress and process
5. Results are compressed for return trip

### Inter-Cluster Compression (Optional)

When `enable_activation_compression` is true:
1. Tier 1 compresses activation frames before sending to tier 2
2. Tier 2 compresses before sending to tier 3
3. Tier 3 compresses before sending to tier 4 (apex)
4. Each tier decompresses received frames before processing

## Security

- **CWE-409 (Decompression Bomb):** Max decompressed size is capped at 64 MiB.
  Any payload exceeding this is rejected.
- **CWE-400 (Resource Exhaustion):** Compression level and size limits prevent
  abuse.
- **No trusted compressed data:** All compressed payloads are validated after
  decompression. Digest verification (SHA-256) ensures integrity.
- **No code execution:** Compressed data is never executed or interpreted as
  code.

## Bandwidth Savings Example

For a 100 KB prompt with attachments:

| Stage | Uncompressed | Compressed (zstd) | Savings |
|-------|-------------|-------------------|---------|
| Client → Tier 1 | 100 KB | 26 KB | 74% |
| Tier 1 → Tier 2 | 50 KB | 13 KB | 74% |
| Tier 2 → Tier 3 | 30 KB | 8 KB | 73% |
| Tier 3 → Apex | 20 KB | 5 KB | 75% |
| **Total** | **200 KB** | **52 KB** | **74%** |

## Implementation

### C++ (Project A)

- `runtime/include/p2pgpu/compression.hpp` — CompressionEngine interface
- `runtime/src/compression.cpp` — zstd and lz4 with a size cap; NoCompression is the default
- `runtime/include/p2pgpu/adaptive_compression.hpp` (2026-12-26) — picks none, lz4 or zstd per activation frame from the
  measured link speed, ratio and CPU time. Used with `--activation-codec adaptive` ([pipeline-chains.md](pipeline-chains.md)).
  The receiver must allow compressed frames in its signed Ack.
- `CompressionAlgorithm` — swap-in interface for zstd/lz4/toon
- `CompressionConfig` — gateway-configurable limits

### Go gateway (`P2P-AI-Gateways/Go`)

- `GzipBody()` in `internal/gateway/core.go` gzips a request body sent to a node when the body is at least
  `GATEWAY_COMPRESS_MIN_BYTES` (default 1024) and the node said it accepts gzip (`AcceptsGzip` at registration).
- The other gateway languages follow the same rule ([SPEC.md](../../P2P-AI-Gateways/SPEC.md)).
- zstd (PRC-G-12, 2026-12-12), opt-in: `GATEWAY_COMPRESS_ZSTD=1` (default off). Per-peer negotiation: a node lists
  `"zstd"` in its capabilities `compression`; only then the gateway adds `accept_compression: ["zstd"]` to that
  node's signed `run_inference` command (`internal/gateway/compress_zstd.go`, `node_attach.go`). The node answers a
  non-streamed job's copy as `result_zstd_b64` instead of `result_gzip_b64`; the gateway decodes it at most
  `maxResultBytes` and still checks `result_sha256`. With the switch off the gateway ignores `result_zstd_b64`.
- The `toon-compact` and `lz4-msgpack` formats above are not implemented in any gateway; `zstd-json-binary` exists
  only as the zstd path described here (zstd of the node's answer copy, not a JSON-binary wire format). Their
  only Go code was a configuration type in the legacy `p2p-ai-model-network/gateway`, which never compiled and was
  removed on 2026-11-08.

### Go node (`P2P-AI-Nodes/Go`)

- `zcodec/` (shared package, PRC-G-12): `Compress` and `Decompress` for `gzip` and `zstd`, closed allow-list of names.
  `Decompress` reads through a limit+1 reader (decompression bomb, CWE-409), and the zstd decoder has a memory cap,
  an 8 MiB window cap and one goroutine. Library: `github.com/klauspost/compress` v1.20.5.
- Node config `compress_zstd` (default false): when true the node lists `zstd` in `compression`, reads
  `prompt_zstd_b64` and `files[].zstd_b64` (same `max_decompressed_bytes` cap and SHA-256 file check as gzip) and sends
  `result_zstd_b64` only to a gateway whose command carries `accept_compression` with `zstd`. A node with it off
  refuses zstd prompts and files.
- lz4 was measured on 2026-12-26 and is not built ([run](../../HistoryTest/runs/2026-12-26_135344Z_compression_bec0678/RUN.md),
  `pierrec/lz4` v4.2.0): an answer of 16 KB is 10,591 bytes with lz4 and 7,194 with zstd, 47 % more. lz4 saves about 94 µs
  of CPU time per answer, which pays off only on a link above about 290 Mbit/s and then by less than 0.1 ms. That is not
  worth a second dependency.
- Dependency check 2026-12-12: `go list -m -versions` shows v1.20.5 as latest; OSV.dev lists GHSA-259r-337f-4rfw and
  GO-2026-5841 (fixed 1.18.7) and GHSA-fpmh-frq8-7rj8 and GO-2026-6865 (fixed 1.20.2) for the module, none open for 1.20.5.
  `govulncheck` was not installed here: run `govulncheck ./...` in both Go modules.
- Test evidence: [node-go run](../../HistoryTest/runs/2026-12-12_140358Z_node-go_9654735),
  [gateway run](../../HistoryTest/runs/2026-12-12_140403Z_gateway_9654735).

## Future Work

- zstd for HTTP-registered nodes (`accepts_zstd`) and for gateway-to-node prompts
- Adaptive choice in the Go programs (built in the C++ runtime only; HTTP answers gain little from it)
- Compression metrics and monitoring

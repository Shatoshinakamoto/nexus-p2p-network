# Gateway sharded pipelines file (`GATEWAY_SHARDED_PIPELINES_FILE`)

## Location, format, loading
- **What reads it:** the Go gateway (`P2P-AI-Gateways/Go/internal/gateway/sharded_pipelines.go`). It reads the file once at start.
- **Location:** any path. Point `GATEWAY_SHARDED_PIPELINES_FILE` at it, for example `/data/pipelines.json` on the gateway's data volume.
- **Format:** JSON, at most 256 KiB, 1 to 64 pipelines. Parsing is strict: unknown keys and trailing data are refused. If anything is wrong, the start fails with the field named (fail closed, NIST CM-6, CWE-20).
- **Needs:** `GATEWAY_PLAN_KEY_FILE`, because the gateway signs the plans.
- **Reload:** restart the gateway.
- **Permissions:** the file holds no secrets. It decides which peers get authorizations, so keep it writable only by the gateway's operator (`chmod 644`, owned by the deploy user; CWE-732).

## Keys
| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `pipelines` | array | none | 1-64 entries | yes | One entry per split model |
| `pipelines[].head_node` | string | none | `[A-Za-z0-9._-]{1,64}` | yes | Registered name of the `distributed` node that runs stage 0 (p2pshard's `name`). Only this node gets the model's requests and plans (NIST AC-3). If another node registers under the same name, it replaces the first: guard the enrollment token |
| `pipelines[].model.name` | string | none | 1-256 of `A-Z a-z 0-9 . _ : / @ + -` | yes | The model name clients ask for. Listed once in the file |
| `pipelines[].model.digest` | string | none | 64 hex characters (lower case is applied) | yes | SHA-256 of the GGUF file. Both stages refuse a plan whose digest is not the file they loaded (CWE-494) |
| `pipelines[].model.layer_count` | integer | none | 1-4096 | yes | The model's transformer layer count. The head checks it against the file |
| `pipelines[].stages` | array | none | 2-64 (more than 2 needs stage programs of 2026-12-26 or later, C++ engine) | yes | In order: stage 0 is the head, the last stage is the tail; peer ids unique |
| `stages[].peer_id` | string | none | `[A-Za-z0-9._-]{1,128}` | yes | The stage's SPIFFE peer id (`spiffe://<domain>/peer/<id>` in its certificate) |
| `stages[].device_index` | integer | none | 0 for today's stages | yes | Device index in the plan. Each stage process uses one device and picks it with its own `--gpu-device` |
| `stages[].layer_begin`, `layer_end` | integer | none | contiguous, together `[0, layer_count)` | yes | The layer range of the stage |
| `pipelines[].check_stages` | array | none | like `stages`: the same stage 0, the same layer count, and another peer as last stage | no | Added 2026-12-26. The machines that compute a redundant sample (`GATEWAY_SHARD_SAMPLE_SHARE`, [node-output-checks.md](../features/node-output-checks.md)). They see the prompts of the sampled requests, so list only machines you trust with them (CWE-200). p2pshard needs their stage 1 in `head.next` |
| `pipelines[].ttl_s` | integer | 120 | 30-3600 | no | Plan lifetime in seconds. Make it long enough for one answer: the head loads its layers inside this window |
| `pipelines[].engine` | string | `auto` | `auto`, `cpp`, `nexus` | no | Added 2026-12-07 (ADR-038 E5). Which stage engine the head runs. Head nodes advertise `stage_engines` when they register (p2pshard sends its `head.engine`; a node that sends none counts as `cpp`). `cpp` / `nexus`: only heads that advertise that engine get the model, with no fallback to the other engine (fail closed). `auto`: heads running NEXUS first when the gateway's own parity pass list (`GATEWAY_NEXUS_PARITY_LIST_FILE`) has this model name and digest, else C++ heads first. The engine is the head node's own setting, never a request field (NIST AC-6) |
| `pipelines[].fallback_head_node` | string | empty | `[A-Za-z0-9._-]{1,64}`, not equal to `head_node` | no | Added 2026-12-07 (ADR-038 E5). A second head node for the same pipeline (same stage 0 peer id, other engine), for example the C++ head when `head_node` runs NEXUS. When the first head fails before it answers, the gateway retries once on this one; nothing switches engines in the middle of an answer. Only these two nodes ever get the model and its plans (NIST AC-3) |

## Example
```json
{
  "pipelines": [
    {
      "head_node": "shard-head-1",
      "model": {"name": "qwen2.5:32b-split",
                "digest": "<64 hex: sha256 of the GGUF file>",
                "layer_count": 64},
      "stages": [
        {"peer_id": "pc-head", "device_index": 0, "layer_begin": 0, "layer_end": 46},
        {"peer_id": "pc-tail", "device_index": 0, "layer_begin": 46, "layer_end": 64}
      ],
      "ttl_s": 600,
      "engine": "auto",
      "fallback_head_node": "shard-head-cpp"
    }
  ]
}
```

Related pages: [features/split-sessions.md](../features/split-sessions.md), [configuration/p2pshard.md](p2pshard.md), and `PLAN_KEY_FILE` and `SHARDED_PIPELINES_FILE` in `P2P-AI-Gateways/SPEC.md`.

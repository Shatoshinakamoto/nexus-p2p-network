# Media jobs: pictures, speech and music made on NEXUS nodes (ADR-062 MJ1 + MJ2)

Status: **built** 2026-12-07 (gateway and Go node). Off by default. **Not usable with the current NEXUS Engine runtime
(found 2026-12-26):** its P2P-AI profile, which a node needs, has no media routes. The repair is in NEXUS Engine pull
request 615 and is not merged. The chat app part (MJ3, Create mode) lives in
the private master repository. Design and the maintainer's answers D1-D4: [chat-media-jobs-design.md](chat-media-jobs-design.md).

## 1. Overview

A person with an API key asks the gateway for a picture, a short speech clip or a short piece of music. The gateway
checks the prompt, sends a signed `media_job` command to an attached node whose local NEXUS Engine runtime can make
that kind, checks the file that comes back (format, size, digest and the signed NEXUS provenance mark), and stores it
as the person's artifact for 30 days. Every file is marked as AI-made by NEXUS and the mark is checked twice (node
and gateway) before anyone can download it.

| Kind | File | Limits | NEXUS route on the node |
|---|---|---|---|
| `image` | PNG, at most 8 MiB | 64-768 px in steps of 64 (default 512), 1-8 steps | `POST /v1/nexus/image/generate` (task `text-to-image`) |
| `speech` | WAV, at most 16 MiB | speed 0.5-2 | `POST /v1/audio/speech` (`response_format: wav`) |
| `music` | WAV, at most 16 MiB | 1-30 s (default 10) | `POST /v1/nexus/audio/generate` (task `text-to-audio`) |
| `video` | animated GIF, at most 8 MiB | width and height 64-512 in steps of 64 (default 256), 2-16 frames (default 8), 1-12 per second (default 4), 4-30 steps (default 8); width/8 x height/8 x frames at most 16384 | `POST /v1/nexus/video/generate` (task `text-to-video`) |

Since 2026-12-26 a fourth kind, `flow`, runs [media tools](#tool-jobs-kind-flow) on files you upload.

The licence rule of the gateway, the project and the request holds here as it does for chat (since 2026-12-26): a node is
asked only when its model may be used under that rule ([licence-routing.md](licence-routing.md)).

A `video` job makes a short clip with no sound from a description (added 2026-12-26, `DSV-52`). It needs the SD 2.1
picture model on the node's runtime, a NEXUS Engine whose `--p2p-media` also serves the video route, and may take up to
30 minutes. On a 4-core processor a 4-frame clip of 256 px took 102 s
([run](../../HistoryTest/runs/2026-12-26_224514Z_media-video_13cee75/RUN.md)).

## 2. How it works

```mermaid
sequenceDiagram
  participant App as Chat app / client
  participant GW as Go gateway
  participant N as Go node
  participant RT as NEXUS runtime (same computer as the node)
  App->>GW: POST /v1/media/jobs {kind, prompt, options, trust}
  GW->>GW: field checks, child-safety gate, trust floor, daily and running limits
  GW-->>App: 202 {id: mj_..., state: running}
  GW->>N: signed media_job command (attach channel)
  N->>N: field checks, child-safety gate, executor slot
  N->>RT: generate (bearer token from nexus_runtime_token_file)
  RT-->>N: marked PNG / WAV (NEXUS gate + signed mark)
  N->>N: format, size, mark signature with the runtime's key
  N-->>GW: command_result {media: {format, data_b64, sha256}}
  GW->>GW: size before decode, sha256, format, picture size, mark signed by the node's reported key
  GW->>GW: store as the key's artifact (30 days)
  App->>GW: GET /v1/media/jobs/{id} -> done, artifact_id, download_url, mark
```

* **Node side** (`P2P-AI-Nodes/Go/internal/node/media_job.go`): the owner lists the kinds their NEXUS install can make
  in `media_kinds`. After each good handshake with the native runtime (`nexus_runtime_url`), the node reads the
  runtime's signing key from `GET /v1/nexus/production/signing-key` and reports `media{v:1, kinds, signing_key}` in its
  capabilities. Without a valid key, or while the runtime is down, it reports nothing and refuses every `media_job`.
* **Gateway side** (`P2P-AI-Gateways/Go/internal/gateway/media_jobs.go`): picks up to 3 attached nodes that offer the
  kind with a valid key and meet the trust level, least busy first. A node that refuses for its own reasons (403-type
  codes) or sends a bad file is skipped and the next one is tried; a prompt refused by a node's NEXUS gate
  (`invalid_argument`) ends the job, since another node would refuse it too.
* **The mark** (`media_mark.go`, the same code in gateway and node): NEXUS's `nexus-synthetic-mark/1` JSON in a PNG
  `tEXt` chunk `NexusProvenance` (plus `AIGenerated=true`), a WAV `nxPV` chunk or a GIF `NEXUSMRK1.0` extension. The checker takes the mark out,
  checks that the SHA-256 of the remaining file equals `payload_sha256`, and verifies the Ed25519 signature over the
  mark's canonical JSON with the key the node reported (`key_id` = first 16 hex of SHA-256 of the key).
* **Trust** (D2): `trusted` (default: trusted or private nodes), `own` (private nodes only), `any` (public volunteer
  nodes too; only with `GATEWAY_MEDIA_PUBLIC=true`, and the app shows a warning). The key's own `min_trust` is always the
  floor; a request can only raise it.
* **Gate** (D3): the gateway runs NEXUS's lexical baseline before routing: the locked child-safety rule (a minor term
  or an age under 18 together with a sexual term; text folded for case, invisible characters and leet-speak) and the
  intimate-content rule for pictures (`GATEWAY_MEDIA_INTIMATE_RULE`, default on). `GATEWAY_MEDIA_GATE=node` skips the
  gateway check, but only when the job can use trusted or private nodes; the node always runs the child-safety rule
  itself, and NEXUS runs its own gate a third time.
* **Likeness** (D4): `consent_id` (a NEXUS consent record id) is accepted only with `GATEWAY_MEDIA_LIKENESS=own` and
  `trust: "own"`, so voice or face likeness work stays on the person's own private nodes, where the consent record
  lives. No reference pictures or voice samples are uploaded through the gateway.

### 2.1 Routes (gateway)

| Route | Who | Answer |
|---|---|---|
| `GET /v1/media/kinds` | key holder | `{data: [{kind, format, limits, max_prompt_chars, available{trusted, own, any?}}], trust[], per_day, used_today, likeness, gate, retention_days, safeguards{...}}` |
| `POST /v1/media/jobs` | key holder | `202` job view; `422 content_blocked` (rule name), `503 no_media_node`, `429 media_daily_limit` / `media_busy`, `403 media_public_off` / `media_likeness_off`, `400` field errors |
| `GET /v1/media/jobs` | key holder | the key's own jobs, newest first (at most 100) |
| `GET /v1/media/jobs/{id}` | owner | `{id, kind, trust, state: running|done|failed|cancelled, artifact_id?, format?, bytes?, download_url?, width?, height?, mark?, error?{code, reason?}}` |
| `POST /v1/media/jobs/{id}/cancel` | owner | the job view, state `cancelled`; the node's run is stopped too (`cancel_job`) |

Another key's job id answers 404 (no existence leak). The finished file is downloaded with the existing
`GET /v1/artifacts/{id}/download` (attachment, `nosniff`, sandbox CSP).

### Tool jobs (kind `flow`)

A flow job edits your own files with the media tools of the NEXUS Engine runtime (cut by editing the text, captions,
dubbing, cleaning, enlarging, removing a background and more). A flow is data: a list of at most 32 steps, each naming
one tool of a fixed list.

```sh
curl -sS -H "Authorization: Bearer $P2P_API_KEY" -F purpose=user_upload -F file=@talk.wav https://gateway.example/v1/files
curl -sS -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' -d '{
  "kind": "flow",
  "inputs": {"a": "FILE_ID"},
  "flow": {"format": "nexus-media-flow-v1", "inputs": {"a": "sound"}, "outputs": ["cap"], "steps": [
    {"id": "w", "tool": "speech.words", "in": {"sound": "input.a"}},
    {"id": "cap", "tool": "speech.captions", "in": {"words": "w"}}]}
}' https://gateway.example/v1/media/jobs
```

- `GET /v1/media/kinds` lists the tools that nodes can run now (`limits.tools` of the `flow` kind).
- `inputs` names up to 8 files of your own key, 16 MiB together. A job takes no other fields than `kind`, `flow`,
  `inputs` and `trust`.
- A finished job has `results`: one entry for each output with `name`, `format` (`png`, `wav`, `txt` or `json`),
  `bytes`, `artifact_id`, `download_url` and `mark`. A picture or sound carries either the AI mark or the mark
  `nexus-edit-mark/1` (edited, not AI-made), signed by the node's runtime.
- The files travel inside the signed command to the node. The node's runtime keeps no result (`keep: false`).
- A job may run 15 minutes. Operator: add `flow` to `GATEWAY_MEDIA_KINDS`. Node owner: add `"flow"` to `media_kinds`
  and start the runtime with `--profile p2p-ai --p2p-media`, without `NEXUS_MANAGEMENT_TOKEN`.
- The node offers only tools whose models the runtime has, and picture tools only when its picture check is installed.

**The node reads your files.** Choose `trust: "own"` for private recordings; the default `trusted` also allows nodes the
operator trusts.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Child sexual abuse material | Locked child-safety rule on the gateway (before routing) and on the node (before NEXUS); NEXUS's own gate third; refuses, never rewrites; no setting turns it off on the node | NIST SI-10, CWE-20 |
| Unicode tricks around the gate | Lower case, zero-width / soft hyphen / bidi controls removed, leet-speak mapped before matching; linear-time regexp only | CWE-176, CWE-1333 |
| A node faking or swapping output | Mark required; payload digest and Ed25519 signature verified on the node and again on the gateway against the key the node reported over its authenticated session; unsigned, foreign-key, edited and re-encoded files refused; a bad file counts as a node failure | CWE-345, CWE-347, NIST AU-10 |
| Output passed off as human-made | Every stored file carries the signed AI-generated mark; the job view shows it | EU AI Act Art. 50(2) |
| Hostile files reaching browsers | PNG/WAV magic, sizes checked before base64 decoding, PNG dimensions must match the request, artifact served as attachment with `nosniff` and sandbox CSP; only `image/png` and `audio/wav` bypass the artifact extension allow-list, and the header is re-checked | CWE-434, CWE-79 |
| Voice or face likeness misuse | `consent_id` only with `GATEWAY_MEDIA_LIKENESS=own` and own private nodes; no reference uploads | CWE-359, UNX-SEC-18 |
| Public volunteers seeing prompts | Default trust `trusted`; `any` needs the operator switch and the app warns | NIST AC-4 |
| Load and cost | Off by default; per-key daily count (`GATEWAY_MEDIA_PER_DAY`), one running job per key, 5-minute wall time, 3 node tries, executor slot and rate limit on the node, 24 MiB answer caps, at most 5000 job records | CWE-400, CWE-770 |
| A flow that runs a program or reads another file | Fixed list of tools checked on gateway and node; files are only the key's own uploads (another key's id is 404) | CWE-94, CWE-639 |
| Large files exhaust memory | 16 MiB in and out per job, 128 MiB held across jobs, 512 KiB request, one flow per node at a time | CWE-400, CWE-770 |
| Leaks through errors and logs | Fixed error codes and reason words (runtime text never passed on); logs carry rule names and job ids, never prompts | CWE-209, CWE-532, CWE-117 |
| Runtime token exposure | Read from `nexus_runtime_token_file` only, sent only to `nexus_runtime_url`, never in capabilities or results | CWE-798, CWE-200 |

Formal compliance (including the EU AI Act) needs an assessment; these controls alone do not make a deployment
compliant.

## 4. How to use it

Node owner (Go node with a NEXUS install that has the media models):

```json
{
  "nexus_runtime_url": "http://127.0.0.1:8090",
  "nexus_runtime_token_file": "nexus-runtime.token",
  "media_kinds": ["image", "speech"],
  "media_voice": "default"
}
```

Gateway operator:

```sh
export GATEWAY_MEDIA=true                 # off by default
export GATEWAY_MEDIA_KINDS=image,speech   # add music when nodes have MusicGen
export GATEWAY_MEDIA_PER_DAY=50
```

Client:

```sh
curl -sS -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/media/kinds
curl -sS -H "Authorization: Bearer $P2P_API_KEY" -H 'content-type: application/json' \
  -d '{"kind":"image","prompt":"a lighthouse at dawn, watercolor","width":512,"height":512}' \
  https://gateway.example/v1/media/jobs
# -> 202 {"object":"media.job","id":"mj_...","state":"running",...}
curl -sS -H "Authorization: Bearer $P2P_API_KEY" https://gateway.example/v1/media/jobs/mj_...
# -> {"state":"done","artifact_id":"...","download_url":"/v1/artifacts/.../download","mark":{...}}
```

Settings: gateway `GATEWAY_MEDIA*` rows in [gateway-compose.md](../configuration/gateway-compose.md); node keys in
NODE-SPEC section 10 (`media_kinds`, `media_voice`) and the `media_job` command in section 3.2.

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/sha256`, `encoding/base64`, `hash/crc32` in tests). No new
module, so no new CVE surface (checked 2026-12-07: `go.mod` unchanged). The media models and NEXUS's own dependencies
are installed by the node owner (nexus-engine `docs/features/real-media-production.md`).

## 6. Limitations and known risks

* **Picture, speech and music jobs need `--p2p-media` on the runtime.** Without it the runtime's P2P-AI profile answers
  404 to them. Before 2026-12-26 no runtime had the flag, so these jobs could not work with a real runtime.
* A node's operator can read the files of a tool job and can run changed software. The mark check proves which runtime
  key signed a result, not that the tool did what was asked.
* NEXUS has no route that says which media backends are installed, so the node owner lists them in `media_kinds`; a
  wrong list makes jobs fail with `media_backend_missing` and the gateway tries another node.
* The signing key is pinned through the node's authenticated capabilities report (not a separately signed advert).
  A node operator controls their own NEXUS key, so the mark proves "made by that NEXUS install", not that the
  operator is honest; trusted nodes stay the default for that reason.
* The lexical gate has false positives by design and misses paraphrases; NEXUS's model checks are the next layer.
* Job records are kept in gateway memory (24 h); the artifacts themselves follow the artifact store's settings.
* Exported files can be shared further; deleting an artifact does not recall copies (the mark travels with them).
* Speech uses one voice per node (`media_voice`); no voice choice per request yet.

## 7. Troubleshooting

| Answer | Meaning and fix |
|---|---|
| `404 media_off` / route not found | `GATEWAY_MEDIA` is not on. |
| `503 no_media_node` | No attached node offers the kind at that trust level now: check the node's `media_kinds`, that its native lane is up (handshake), and that `GET /v1/nexus/production/signing-key` answers. |
| `422 content_blocked (ms-child-safety-block)` | The prompt was refused by the locked rule; change the prompt. |
| `failed` with `node_refused` / `nexus_refused` | NEXUS refused the request (its gate or a field); change the prompt or options. |
| `failed` with `media_backend_missing` | The node listed a kind its NEXUS install cannot make; fix `media_kinds`. |
| `failed` with `output_refused` / `mark_*` | A node sent a file that failed the mark or size check; the gateway counts it as a node failure. |
| `429 media_busy` | One media job at a time per key; wait or cancel the running one. |

## 8. Test evidence

* Real gateway, node and NEXUS runtime together: [`scripts/media_flow_e2e.py`](../commands/media-flow-e2e.md), run
  [2026-12-26_214504Z_media-flow_029e9b3](../../HistoryTest/runs/2026-12-26_214504Z_media-flow_029e9b3/RUN.md).
* Unit tests of tool jobs: run [2026-12-26_221515Z_media-flow_69e264e](../../HistoryTest/runs/2026-12-26_221515Z_media-flow_69e264e/RUN.md) (`media_flow_test.go`, `media_flow_job_test.go`).
* Go gateway: go vet + 8/8 packages, [2026-12-07_130720Z_gateway_e71e673](../../HistoryTest/runs/2026-12-07_130720Z_gateway_e71e673/RUN.md) (TestMedia* in `media_jobs_test.go`).
* Go node: go vet + 16/16 packages, [2026-12-07_131014Z_node_e71e673](../../HistoryTest/runs/2026-12-07_131014Z_node_e71e673/RUN.md) (`media_job_test.go`).

# Peer capability records and requirements routing

**Status:** implemented 2026-11-08 (platform roadmap phase 2, [platform-roadmap.md](../platform-roadmap.md) section 3).
Go gateway and all five nodes. Probe jobs check a sandbox runner's record before runs with requirements go to it
([probe-jobs.md](probe-jobs.md)); the node's own record stays self-reported (see Limitations).

## 1. Overview

Until now a user could only pick a **model**. With a capability record, each node also tells the gateway what its
image has: the operating system, the CPU architecture, and the programming languages and tools installed. A request
can then ask for a peer that has them:

```json
{"model": "llama3.2:1b", "messages": [{"role": "user", "content": "hi"}],
 "requirements": {"languages": ["python>=3.12"], "os": "linux"}}
```

The gateway sends that request only to a peer whose record meets every requirement, and answers `503` when none does.
Today the record is a routing hint for chat. Once the sandbox runner exists (roadmap phase 3), the same record tells the
gateway which peer can run a job's code.

## 2. How it works

```mermaid
sequenceDiagram
  participant E as node-native-entrypoint.sh
  participant P as probe-platform.sh
  participant N as node (any language)
  participant G as Go gateway
  participant C as API client
  E->>P: P2P_NODE_PLATFORM=auto
  P-->>E: /tmp/platform.json (capability record v1)
  E->>N: node.json with platform_file
  N->>G: POST /v1/node/capabilities {..., "platform": {...}}
  G->>G: ParsePlatform: allow-list every field, mark self_reported
  C->>G: GET /v1/peers/capabilities
  C->>G: POST /v1/chat/completions {"requirements": {...}}
  G->>G: ParseRequirements, then keep only peers whose record meets them
  G->>N: signed run_inference (only to a matching peer)
```

1. **Probe.** At start-up the node image's entrypoint runs `deploy/probe-platform.sh` (unless `P2P_NODE_PLATFORM=off`
   or the operator gives their own file). It looks for a fixed list of tools (`python3`, `node`, `go`, `rustc`, `gcc`,
   `g++`, `clang`, `java`), reads their versions, and reads `/etc/os-release` and `uname`. See
   [commands/probe-platform.md](../commands/probe-platform.md).
2. **Send.** Every node reads `platform_file` (NODE-SPEC section 10) and adds its content as `platform` to its
   capabilities message. The node checks only the shape: a JSON object of at most 16384 bytes whose
   `capabilities_version` is 1.
3. **Validate.** The Go gateway (`P2P-AI-Gateways/Go/internal/gateway/platform_caps.go`) checks every field against an
   allow-list. An invalid record is dropped whole and logged; the node still serves plain chat. The record is always
   stored as `"verification": "self_reported"`.
4. **List.** `GET /v1/peers/capabilities` (any API key) lists the online peers with their record. It follows the same
   rules as `/v1/models`: quarantined and drained peers are left out ([gateway-scheduler.md](gateway-scheduler.md)), and
   with `GATEWAY_MODEL_CATALOG_FILE` a peer lists only catalog models it holds with the pinned digest
   ([model-catalog.md](model-catalog.md)). A key limited to some models sees only those models.
5. **Route.** A chat request (`/v1/chat/completions`, `/api/chat`, `/api/generate`) may carry `requirements`. The
   gateway filters the candidate peers before tier planning, so every stage of a tiered request runs on a matching peer.
   A request may also ask for a minimum benchmark score (`min_score`), which does not need a capability record
   ([minimum-score-routing.md](minimum-score-routing.md)).
6. **Filter the model list.** `GET /v1/models?requirements=<JSON>` takes the same object, URL-encoded, and lists only the
   models that at least one peer meeting it can serve, with `providers`, `clusters` and `digests` counting only those
   peers. It reads the same records as chat routing, so a model in that list is one a chat request with the same
   `requirements` can reach (until the peer goes offline). Without the parameter the list is unchanged. A bad value
   (not one JSON object, an unknown key, an invalid entry, given twice, or longer than 2048 bytes) is a `400`, never an
   unfiltered list.

### Capability record v1

```json
{
  "capabilities_version": 1,
  "os": {"family": "linux", "distro": "debian", "version": "12", "arch": "amd64"},
  "node_language": "go",
  "image": {"name": "p2p-node", "tag": "go", "digest": "sha256:<64 hex, optional>"},
  "toolchains": [
    {"language": "python", "version": "3.13.1", "tools": ["pip", "pytest"]},
    {"language": "javascript", "runtime": "node", "version": "22.11.0", "tools": ["npm"]}
  ],
  "mcp_toolkit": {"name": "dev-core", "version": "1.0.0"},
  "mcp_toolkits": [
    {"name": "fs-workspace", "version": "1.1.0"},
    {"name": "exec-sandbox", "version": "0.1.0"}
  ]
}
```

| Field | Rule (gateway) | Required |
|---|---|---|
| `capabilities_version` | exactly `1` | yes |
| `os.family` | `linux`, `windows`, `darwin` or `freebsd` | yes |
| `os.arch` | `[a-z0-9][a-z0-9._-]{0,31}` (the probe maps `x86_64` to `amd64`, `aarch64` to `arm64`) | yes |
| `os.distro` | same pattern as `arch` (`/etc/os-release` `ID`) | no |
| `os.version` | `N[.N[.N[.N]]]`, each part at most 6 digits | no |
| `node_language` | `[a-z][a-z0-9+#._-]{0,31}` | no |
| `image.name`, `image.tag` | `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`; `name` required when `image` is present | no |
| `image.digest` | `sha256:` + 64 lower-case hex | no |
| `toolchains` | at most 32 entries | no (empty list) |
| `toolchains[].language`, `.runtime` | `[a-z][a-z0-9+#._-]{0,31}`; `language` required | |
| `toolchains[].version` | `N[.N[.N[.N]]]` | yes |
| `toolchains[].tools` | at most 16 entries of `[a-z0-9][a-z0-9+._-]{0,31}` | no |
| `mcp_toolkit` | `{name, version}`, both required when present (roadmap phase 5); kept for older nodes, equals the first entry of `mcp_toolkits` | no |
| `mcp_toolkits` | at most 16 entries `{name, version}`, name `[a-z0-9][a-z0-9._-]{0,31}`, version `N[.N[.N[.N]]]`, no name twice (the toolkits a node's image bundles, [files/mcp-toolkits.md](../files/mcp-toolkits.md)). A record with only `mcp_toolkit` becomes a one-entry list; a record with only the list gets `mcp_toolkit` set to its first entry | no |

Unknown keys are ignored, so later versions can add fields. Any known field that breaks its rule drops the whole
record.

**Hardware is a separate, self-reported claim.** The platform record above is about the image and toolchains; it
says nothing about the machine. The node's hardware is in its `/status` (`hardware`: cores, RAM in GiB, and
`gpus` with vendor/model/`vram_gb`/backend) and in the capabilities message as `devices[]` (byte counts, free
VRAM, driver). Both are the node operator's claims: nothing attests them, the gateway caps them at an approval's
limits when approval is on, and a claim above the limits is clamped and logged — see
[node-hardware-claims.md](node-hardware-claims.md).

### Requirements

| Key | Type | Meaning |
|---|---|---|
| `languages` | list of at most 8 strings | each is `name` or `name<op>version`, `op` one of `>=`, `>`, `==`, `=`, `<=`, `<`. `name` matches a toolchain's `language` or its `runtime` (`node>=22` and `javascript>=22` both work). Versions compare part by part; a missing part counts as 0 |
| `tools` | list of at most 16 strings | each tool must appear in some toolchain's `tools` |
| `os`, `distro`, `arch` | string | exact match on `os.family`, `os.distro`, `os.arch` |
| `mcp_toolkit` | string | the name is any entry of `mcp_toolkits` (or the single `mcp_toolkit`) |
| `verification` | string | the lowest level the record must have: `self_reported`, `probed` or `manifest` ([probe-jobs.md](probe-jobs.md), [toolchain-manifests.md](toolchain-manifests.md)). A node's own record is always `self_reported`; runner records reach `probed` through the probe and `manifest` through a signed manifest |

Every key is optional; all given keys must hold. An unknown key (for example `language` instead of `languages`) is a
`400`, so a typo cannot silently route to any peer. A peer without a valid record never meets requirements.

## 3. How it is secure

**Threat model (STRIDE).** Assets: routing decisions, the dashboards and logs that show records. Attackers: a node
operator who lies or sends hostile text; an API client who sends hostile requirements.

| Threat | Control | Reference |
|---|---|---|
| A peer claims toolchains it does not have (spoofing) | The record is a **routing hint, never a permission**: nothing grants access because of it. It is labelled `self_reported` and a node cannot change that. A wrong claim makes the peer fail the work it gets. Probe jobs raise the level to `probed` and, with the release's signed toolchain manifest, to `manifest` ([toolchain-manifests.md](toolchain-manifests.md)) | ASVS V1.4, CWE-345 |
| HTML, control characters or newlines in a record reach a dashboard or log (tampering) | Every string is allow-listed to `[A-Za-z0-9._+#-]` style characters; the probe applies the same patterns before it prints; the gateway's log line for a bad record names only the field, never the value | CWE-79, CWE-117, CWE-20 |
| Huge records or lists exhaust memory (denial of service) | Nodes read at most 16384 bytes; the gateway's request body limit applies; at most 32 toolchains x 16 tools; at most 8 language and 16 tool requirements | CWE-770, NIST SC-5 |
| A regular expression is slow on crafted input | Only anchored Go `regexp` (RE2, linear time) on the gateway; POSIX `grep -E` with bounds of at most 255 in the probe | CWE-1333 |
| A request with requirements quietly runs on a peer that does not meet them | Filtering happens before tier planning and for the distributed cluster too; no match is a `503` naming the requirements, never a fallback | deny by default, NIST AC-3 |
| A typo in requirements silently matches everything | Unknown keys are refused with `400` | CWE-20 |
| The probe is tricked into running another binary | Fixed tool list, fixed `PATH`, `/etc/os-release` is parsed, never sourced, each probe has a 5 s limit | CWE-426, CWE-94, CWE-400 |
| The listing offers a peer or a model that routing would refuse | The listing uses the scheduler's node states and the model catalog check that routing uses, so quarantined or drained peers and models outside the catalog (or held with another digest) are not shown. A model-limited key sees only its models, as in `/v1/models` | NIST SI-17, CWE-345, CWE-639 |
| A malformed `/v1/models` filter silently returns the whole list | The `requirements` query value is bounded to 2048 bytes, must appear once, must decode as exactly one JSON object and then goes through the same strict `ParseRequirements` as chat requests (unknown keys refused); any failure is a `400` | CWE-20, CWE-235, CWE-770 |
| Peer ids or hardware leak to ordinary API keys (information disclosure) | `GET /v1/peers/capabilities` shows the routed name, kind, tier, models and record only; the internal peer ids and hardware (a hashed `peer_id` appears only when the operator turns on [peer choice](client-selection.md)) stay on the admin-only `GET /v1/admin/nodes/attached` | OWASP API3, CWE-200 |

These are engineering controls, not a compliance claim; formal compliance needs an assessment.

## 4. How to use it

**Node images (default).** Nothing to do: `P2P_NODE_PLATFORM` defaults to `auto` in `docker-compose.yml`,
`deploy/compose.yml` and `deploy/peer-node/compose.yml`.

**Your own record.** Write the JSON, mount it read-only, and point the node at it:

```yaml
# deploy/peer-node/compose.yml override
services:
  p2p-node:
    environment:
      P2P_NODE_PLATFORM: /config/platform.json
    volumes:
      - ./platform.json:/config/platform.json:ro
```

A native node (no container) takes the same file through `platform_file` in `node.json`. Relative paths resolve next
to the config file.

**Switch it off.** `P2P_NODE_PLATFORM=off`, or leave `platform_file` empty.

**List the peers.**

```sh
curl -s -H "Authorization: Bearer $P2P_API_KEY" http://127.0.0.1:8080/v1/peers/capabilities
```

```json
{"object": "list", "capabilities_version": 1, "data": [
  {"name": "docker-live-node-1a2b3c", "kind": "cpu", "cluster": "edge", "models": ["llama3.2:1b"],
   "platform": {"capabilities_version": 1, "os": {"family": "linux", "distro": "debian", "version": "12", "arch": "amd64"},
                "node_language": "python", "toolchains": [{"language": "python", "version": "3.13.1", "tools": ["pip"]}],
                "verification": "self_reported"}}]}
```

**Ask for a peer.**

```sh
curl -s -H "Authorization: Bearer $P2P_API_KEY" -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/v1/chat/completions \
  -d '{"model":"llama3.2:1b","messages":[{"role":"user","content":"hi"}],"requirements":{"languages":["python>=3.12"]}}'
```

**List only the models such a peer serves.**

```sh
curl -s -G -H "Authorization: Bearer $P2P_API_KEY" http://127.0.0.1:8080/v1/models \
  --data-urlencode 'requirements={"languages":["python>=3.12"],"tools":["pytest"]}'
```

The answer has the usual `/v1/models` shape; an empty `data` list means no peer meeting the requirements serves any
model now.

## 5. Dependencies

No new third-party dependency in any language. The gateway uses the Go standard library (`regexp`, `strconv`); the
nodes use the JSON parser each already had (Go `encoding/json`, Python `json`, Node.js `JSON`, Rust `serde_json`,
C++ nlohmann/json 3.11.3); the probe uses POSIX `sh`, `grep`, `head`, `tr`, `cut` and `uname` from the base image.
CVE check: not applicable (nothing added or upgraded), 2026-11-08.

## 6. Limitations and known risks

- **Self-reported only, except for sandbox runs.** A sandbox runner's record is checked by a probe job before runs
  with requirements go to it ([probe-jobs.md](probe-jobs.md)), and those runs match only what the probe confirmed. The
  node's own record (used for chat requirements) is not probed. With the release's signed toolchain manifest
  configured, a probed runner whose image digest the manifest lists is raised to `manifest`
  ([toolchain-manifests.md](toolchain-manifests.md)); the node's own record is not checked against it. Treat the
  record as a hint.
- **Node image, not a sandbox.** The record describes the node's own image. Code does not run there: the sandbox runner
  (phase 3) will have its own record. Today the Python image reports Python, the TypeScript image reports Node.js, and
  the Go, Rust and C++ runtime images report no toolchain at all.
- **Go gateway only.** The Python, TypeScript and Rust gateways have no node attachment port, so they keep no record
  and have no `/v1/peers/capabilities` (they answer `404`). Since 2026-11-11 they fail closed instead of ignoring
  requirements: a chat request with a non-null `requirements` gets `503` `no_capacity` ("this gateway keeps no peer
  capability records"), and `/v1/models?requirements=...` gives an empty list. They do not validate the object, so a
  malformed one is a `503` there and a `400` on the Go gateway. `deploy/smoke.py` skips its capability checks on a
  `404`.
- **Attached nodes only.** Nodes that register over the older HTTP route (`POST /v1/nodes/register`) have no record.
- The record is read once at start-up; restart the node after changing it.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Node exits 2 with `platform_file capabilities_version must be 1` (or `must hold a JSON object`, `larger than 16384 bytes`) | the file is not a v1 record | fix the file, or set `P2P_NODE_PLATFORM=off` |
| `node-native-entrypoint: P2P_NODE_PLATFORM is unreadable` | the path is not mounted or not readable by UID 10001 | mount it read-only and check its mode |
| `node-native-entrypoint: platform probe failed; starting without a platform record` | the probe could not identify the OS or architecture | the node still runs; give your own file |
| Gateway log `peer ... sent an invalid platform record (os.distro is invalid); ignoring it` | a field breaks its rule (section 2) | fix that field; the node serves plain chat meanwhile |
| `503 no peer meets the requirements (...) for this model` | no online peer with that model has a matching record | check `GET /v1/peers/capabilities`; loosen the requirement |
| `400 invalid requirements: unknown key` | typo, for example `language` | use the keys in section 2 |

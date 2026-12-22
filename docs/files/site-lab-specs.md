# `site/assets/lab/specs/<id>.js`: the Visual Lab spec files

Supporting-file page. Feature: [features/site-visual-lab.md](../features/site-visual-lab.md). Checker:
[commands/site-check-labs.md](../commands/site-check-labs.md).

## What it is

One file per lab. It holds everything a lab says: its title, summary, status, the source files it follows, its
formula, its sliders and cases, a `model` function, and hand-worked examples. It is JavaScript, not JSON, because
the model is code.

| Question | Answer |
|---|---|
| Where it lives | `site/assets/lab/specs/<id>.js`. The file name is the lab id |
| What reads it | The site builder (`site/tools/build.mjs` through `labs.mjs` and `lab-pages.mjs`), the checker, and the reader's browser through the two generated scene files |
| What it may contain | Constants, arithmetic and text. No `import`, no page, network, clock or random-number access. The checker refuses those |
| Who approves a change | The repository owner, like any source change. A change to the model needs the cited source read again |

## Format

The file's default export is one object.

| Field | Type | Limits | Required | Meaning |
|---|---|---|---|---|
| `id` | string | lower-case letters, digits, dashes; 3 to 64 characters; equals the file name | yes | Lab id |
| `title` | string | 70 characters | yes | Plain title, no plan row numbers |
| `summary` | string | 320 characters | yes | What the feature does, in plain words |
| `status` | string | `on`, `opt-in`, `experimental`, `planned` | yes | Whether the feature is on by default, off by default, experimental, or not built yet |
| `statusNote` | string | 240 characters | yes | How it is switched on, or what is missing |
| `sources` | list | 1 to 6 entries | yes | Each entry is `{ path, symbols }`: a repository-relative file and 1 to 8 plain names (functions, types, constants) that the file contains |
| `formula` | string | 240 characters | yes | The rule the model follows, as text |
| `archetype` | string | `tiers` (4 nodes), `tree` (4), `mesh` (6), `matrix` (4), `journal` (5), `shield` (4), `wave` (4), `pipeline` (4) | yes | The shape the steps view draws |
| `nodes` | list of strings | exactly the node count of the archetype; 22 characters each | yes | Names of the drawn nodes |
| `controls` | list | 1 to 3 | yes | Sliders: `{ id, label (28), min, max, step, value, unit (12, optional) }`; write a unit in the plural (`slots`), the lab shows the singular for exactly 1. With `min < max`, `step > 0`, at most 4,000 positions |
| `modes` | list | 1 to 3 | yes | Cases the reader can pick: `{ id, label (28) }` |
| `model` | function `(p, mode)` | see below | yes | Works the result out from the clean slider values `p` and the case id `mode` |
| `checks` | list | at least 2 different ones | yes | Hand-worked examples: `{ params, mode, metric, states (optional) }` |

`model` returns `{ metric, steps }`:

- `metric`: `{ label (28), value (a finite number, 0 or more), unit (12), limit (optional number) }`. This is the
  lab's main number. The chart view plots it against the first slider.
- `steps`: 2 to 8 entries of `{ title (60), text (260), node, state, kv, meter, table }`. `node` is the index of
  the node the step lights up. `state` is `ok`, `warn` or `bad`. `kv` is up to 8 rows of
  `[label (28), value (44), class]` with class `hot`, `good`, `warn` or `bad` (optional). `meter` (optional) is
  `{ title, total, parts: [{ value, cls }], marks: [{ value }], left, right }`. `table` (optional) is
  `{ title, head, rows: [{ cells, cls }] }` with at most 8 rows and 4 columns of 44 characters.

A check passes when the model's main number is within one part in a thousand of `metric` and, when `states` is
given, each step has exactly that state.

Short example (the full one is `site/assets/lab/specs/p2p-rate-limit-token-bucket.js`):

```js
export default {
  id: 'example-lab',
  title: 'Rate limit for one caller',
  summary: 'What the feature does, in one or two plain sentences.',
  status: 'on',
  statusNote: 'Always on. GATEWAY_IP_RATE_BURST changes the bucket size.',
  sources: [{ path: 'P2P-AI-Gateways/Go/internal/api/ratelimit.go', symbols: ['TokenBucket', 'Allow'] }],
  formula: 'passed = min(sent, size)',
  archetype: 'shield',
  nodes: ['Caller', 'Refill bucket', 'Take a token', 'Gateway'],
  controls: [{ id: 'burst', label: 'Bucket size', min: 1, max: 80, step: 1, value: 40, unit: 'tokens' }],
  modes: [{ id: 'burst', label: 'One burst of 60' }],
  model(p, mode) {
    const passed = Math.min(60, p.burst);
    return {
      metric: { label: 'Let through', value: passed, unit: 'requests' },
      steps: [
        { title: 'A caller sends 60 requests at once', text: 'Why this step exists.', node: 0, state: 'ok', kv: [['Sent', 60]] },
        { title: 'Each request takes one token', text: 'A full bucket holds its size in tokens.', node: 2, state: passed < 60 ? 'warn' : 'ok', kv: [['Passed', passed]] },
      ],
    };
  },
  checks: [
    { params: { burst: 40 }, mode: 'burst', metric: 40 },
    { params: { burst: 80 }, mode: 'burst', metric: 60 },
  ],
};
```

## Every lab that has a spec

26 lab(s). Each was written for the owner's request of 2026-12-22 to go through every visual lab and
replace made-up numbers with models taken from the code (project thread "Update all project sites and visual
labs"). The cited files are why each lab exists: the lab explains that code.

| Lab id | Title | Status | Follows | Added |
|---|---|---|---|---|
| `p2p-airgapped-bundle-export` | Bringing in a signed package from files, without a network | experimental | `P2P-AI-Nodes/Go/sharestore/sharestore.go`, `P2P-AI-Nodes/Go/cmd/p2pshare/main.go`, `P2P-AI-Nodes/Go/sharestore/filecid.go`, `P2P-AI-Nodes/Go/sharepkg/sharepkg.go` | 2026-12-22 |
| `p2p-artifact-merkle-store` | A block store that checks every block | opt-in | `P2P-AI-Nodes/Go/sharestore/filecid.go`, `P2P-AI-Nodes/Go/sharestore/sharestore.go`, `P2P-AI-Nodes/Go/cmd/p2pshare/main.go` | 2026-12-22 |
| `p2p-backpressure-queue` | How many requests may be open at once | on | `P2P-AI-Gateways/Go/internal/gateway/server.go`, `P2P-AI-Gateways/Go/internal/gateway/config.go` | 2026-12-22 |
| `p2p-bandwidth-fair-share` | Sharing one node's job slots between gateways | opt-in | `P2P-AI-Nodes/Go/internal/node/scheduler.go`, `P2P-AI-Nodes/Go/internal/node/config.go`, `P2P-AI-Nodes/Go/internal/node/upstreams.go` | 2026-12-22 |
| `p2p-batch-coalescer` | Sharing one computer between two model engines | opt-in | `P2P-AI-Nodes/Go/internal/node/slot_split.go`, `P2P-AI-Nodes/Go/internal/node/config.go`, `P2P-AI-Nodes/Go/internal/node/model_class.go` | 2026-12-22 |
| `p2p-capability-token-scope` | A signed permission for one task on another computer | opt-in | `P2P-AI-Nodes/Go/embodiedscope/embodiedscope.go`, `P2P-AI-Nodes/Go/embodiedhands/watch.go`, `P2P-AI-Nodes/Go/cmd/p2phands/main.go`, `P2P-AI-Gateways/Go/internal/gateway/embodied_hands.go` | 2026-12-22 |
| `p2p-cgroup-cpu-quota` | CPU and time limits for a container test | opt-in | `P2P-AI-Nodes/Go/internal/composebroker/plan.go`, `P2P-AI-Nodes/Go/internal/composebroker/policy.go`, `P2P-AI-Nodes/Go/internal/composebroker/server.go`, `P2P-AI-Nodes/Go/internal/composebroker/run.go`, `P2P-AI-Nodes/Go/cmd/p2pcompose/main.go`, `P2P-AI-Gateways/Go/internal/gateway/config.go` | 2026-12-22 |
| `p2p-checkpoint-failover` | When the node running a job is lost | opt-in | `P2P-AI-Gateways/Go/internal/gateway/job_failover.go`, `P2P-AI-Gateways/Go/internal/gateway/server.go`, `P2P-AI-Gateways/Go/internal/gateway/config.go` | 2026-12-22 |
| `p2p-container-token-gate` | Keys the gateway needs before it starts | on | `P2P-AI-Gateways/Go/internal/gateway/config.go`, `P2P-AI-Gateways/Go/gatewayrun/run.go`, `deploy/volunteer/setup.sh`, `deploy/volunteer/compose.yml` | 2026-12-22 |
| `p2p-cow-draft-branch` | Project drafts: change files without touching main | on | `P2P-AI-Gateways/Go/internal/gateway/drafts.go`, `P2P-AI-Gateways/Go/internal/gateway/projects.go`, `P2P-AI-Gateways/Go/internal/gateway/projects_api.go` | 2026-12-22 |
| `p2p-dev-orchestrator-dag` | Places for helper nodes on a Dev-Orchestrator | experimental | `P2P-AI-Gateways/Go/internal/gateway/orchestrator_slots.go`, `P2P-AI-Gateways/Go/internal/gateway/orchestrator.go`, `docs/features/dev-orchestrator.md` | 2026-12-22 |
| `p2p-diag-collector-caps` | What a gateway shares in its public diagnostics | opt-in | `P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go`, `P2P-AI-Gateways/Go/internal/gateway/uacl_opt_in.go`, `P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go` | 2026-12-22 |
| `p2p-fit-card-preflight` | Speed cards decide which node goes first | opt-in | `P2P-AI-Gateways/Go/internal/gateway/fit_routing.go`, `P2P-AI-Gateways/Go/internal/gateway/fit_host.go`, `P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go`, `P2P-AI-Nodes/Go/internal/node/fit_card.go` | 2026-12-22 |
| `p2p-hub-spoke-federation` | Hubs under hubs: how far one request can travel | opt-in | `P2P-AI-Gateways/Go/internal/federation/nested.go`, `P2P-AI-Gateways/Go/internal/gateway/federation_nested.go`, `P2P-AI-Gateways/Go/internal/gateway/federation_hub.go`, `P2P-AI-Gateways/Go/internal/gateway/federation_member.go` | 2026-12-22 |
| `p2p-kv-activation-frame` | The frame that carries results between two model halves | opt-in | `P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp`, `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/stage_protocol.hpp`, `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/framing.hpp`, `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/stage_worker.hpp`, `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/stage_head.hpp` | 2026-12-22 |
| `p2p-lesson-bundle-federation` | Sharing lessons between gateways through a hub | experimental | `P2P-AI-Gateways/Go/internal/gateway/experience_share.go`, `P2P-AI-Gateways/Go/internal/gateway/experience.go`, `P2P-AI-Gateways/Go/internal/gateway/config.go` | 2026-12-22 |
| `p2p-moe-expert-offload` | Speed estimate for a mixture-of-experts model | opt-in | `P2P-AI-Gateways/Go/internal/gateway/bandwidth_peer_ranker.go`, `P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go`, `P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go`, `P2P-AI-Gateways/Go/internal/gateway/uacl_opt_in.go` | 2026-12-22 |
| `p2p-pipeline-stage-split` | Splitting the layers of one model across machines | opt-in | `P2P-AI-Gateways/Go/internal/gateway/nxm_plans.go`, `P2P-AI-Gateways/Go/internal/gateway/plan_sign.go`, `P2P-AI-Nodes/Go/internal/node/nxm_slices.go`, `P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp` | 2026-12-22 |
| `p2p-quant-transcode-gate` | Checking packed weights before a model loads | opt-in | `P2P-AI-Distributed/CPP/runtime/src/gguf.cpp`, `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/gguf.hpp`, `P2P-AI-Distributed/CPP/runtime/src/gguf_inference.cpp`, `P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp` | 2026-12-22 |
| `p2p-quorum-attestation` | How many publishers must agree on a shared skill | opt-in | `P2P-AI-Gateways/Go/internal/gateway/embodied_consensus.go`, `P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go` | 2026-12-22 |
| `p2p-rate-limit-token-bucket` | Rate limit for one caller | on | `P2P-AI-Gateways/Go/internal/api/ratelimit.go`, `P2P-AI-Gateways/Go/internal/gateway/config.go` | 2026-12-22 |
| `p2p-revocation-crl-sync` | How fast a revoked item leaves the sharing hub | opt-in | `P2P-AI-Gateways/Go/internal/gateway/hub_revocations.go`, `P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go`, `P2P-AI-Gateways/Go/internal/gateway/community_hub.go` | 2026-12-22 |
| `p2p-speculative-peer-draft` | Which node goes first: drafting and low-power hints | opt-in | `P2P-AI-Gateways/Go/internal/gateway/phase_routing.go`, `P2P-AI-Gateways/Go/internal/gateway/engine_routing.go`, `P2P-AI-Gateways/Go/internal/gateway/run_affinity.go`, `P2P-AI-Nodes/Go/internal/node/phase_hints.go` | 2026-12-22 |
| `p2p-streaming-sse-relay` | Streaming an answer from a node to the caller | on | `P2P-AI-Nodes/Go/internal/node/executor_sender.go`, `P2P-AI-Gateways/Go/internal/gateway/node_attach.go`, `P2P-AI-Gateways/Go/internal/gateway/server.go` | 2026-12-22 |
| `p2p-universal-account-id` | One account for many gateways | opt-in | `P2P-AI-Gateways/Go/internal/accounts/tokens.go`, `P2P-AI-Gateways/Go/internal/accounts/config.go`, `P2P-AI-Gateways/Go/internal/accounts/service.go`, `P2P-AI-Gateways/Go/internal/gateway/accounts_accept.go` | 2026-12-22 |
| `p2p-vram-budget-balancer` | Sharing one model between two GPUs | experimental | `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/pipeline_planner.hpp`, `P2P-AI-Distributed/CPP/runtime/src/smoke_main.cpp`, `P2P-AI-Distributed/CPP/runtime/tests/test_runtime.cpp` | 2026-12-22 |

`site/tools/fixtures/example-lab.js` is a copy of one spec used only by the tests. It is not a lab of this site.

## How to change it

- Add or convert a lab: follow [features/site-visual-lab.md](../features/site-visual-lab.md#4-how-to-use-it), then
  add its row to the table above.
- Change a model: read the cited source again, change the model, work the examples in `checks` again by hand, and
  run `node site/tools/check-labs.mjs --write --only <id>`.
- Remove a lab: delete the spec, both scene files, the page file `site/content/lab/<id>.page`, the id in both
  allow-lists in `boot.js` and any `lab:` line in another page that names it, and remove its row from the table
  above.
- The two scene files and the page file of a lab are generated. Never edit the scene files by hand. In the page
  file only the `group` and `order` lines are yours to change.

## Risks of getting it wrong

- A model that does not follow the code tells readers something false about the project. The checks reduce this
  risk. They do not remove it: a reviewer has to compare the model with the cited source.
- A status of `on` for a feature that is off by default, or anything but `planned` for a feature that has no
  code, misleads readers about what ships.
- A spec is code that runs in every reader's browser. It must stay pure arithmetic and text. The checker refuses
  the obvious ways out, and review has to catch the rest.
- A lab id added to the allow-lists in `boot.js` without a scene file gives a lab page that cannot load.

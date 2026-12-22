# Design: idle-time network self-training (opt-in)

* **Status:** proposal (2026-11-11). **Built so far (2026-11-11): S1 experience store on the Go gateway (`GATEWAY_EXPERIENCE`, section 2.1a) and S2a in the Go node: the `self_training` config block, the idle detector with `idle_ready` / `idle_blocked_by` in the heartbeat and `/status`, the capabilities summary and the refusal gate for `eval_job` / `train_job`; S2c idle evaluation jobs between the Go node and the Go gateway (`GATEWAY_SELF_TRAINING`, section 2.3a): short questions with known answers, graded by the gateway, pass counts stored per model and environment; S3 sharing of experience records between Go gateways through a federation hub (`GATEWAY_EXPERIENCE_SHARE`, `GATEWAY_EXPERIENCE_ACCEPT_TRUST`, `GATEWAY_FEDERATION_HUB_EXPERIENCE`, section 2.1b): three opt-ins, a closed record shape, foreign records kept apart; S2b for the Python node (section 2.3b): the same `self_training` block, idle detector, refusal gate and `eval_job` worker as the Go node, with 238 shared test cases that both nodes run; S2b for the TypeScript node (section 2.3c), the Rust node (section 2.3d) and the C++ node (section 2.3e, 2026-11-12), held to the same cases: every node can now opt in, also in a container (`P2P_NODE_SELF_TRAINING`, section 2.3f); the first Windows runs and their fixes are in section 2.3g. No model is trained and nothing reads records into prompts.** Everything else is design. Everything it describes is **off by default**, opt-in per node,
  per gateway and per project, fails closed, and has hard caps. Decision record: [ADR-023](../DECISIONS.md).
* **Update 2026-12-22:** the owner asked for training between models and LoRA training as a service. That work replaces slices
  S5 and S6 below; see [AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md).
* **Source:** maintainer request 2026-11-11: when nodes are idle, let the models of the decentralized network "train off one
  another" in the background, so they learn each other's strategies and routes for particular languages and operating
  systems; nodes choose whether they take part; use popular, efficient, publicly known methods, and equally efficient
  alternatives to training.
* **Builds on:** agent runs and their event log ([agent-runs.md](agent-runs.md)), Autopilot missions, strategies and the
  progress ledger ([autopilot-and-auto-improve.md](autopilot-and-auto-improve.md), ADR-022), the tool-calling scorecard
  ([../commands/toolcall-scorecard.md](../commands/toolcall-scorecard.md)), the small-model plan
  ([tool-capability-plan.md](tool-capability-plan.md), section 6), trust levels ([gateway-trust-levels.md](gateway-trust-levels.md),
  [../public-network.md](../public-network.md)), the model catalog ([model-catalog.md](model-catalog.md), ADR-005),
  discovery and federation ([decentralized-network-design.md](decentralized-network-design.md), ADR-021,
  [federation-design.md](federation-design.md)) and the node's resource admission
  ([node-resource-admission.md](node-resource-admission.md), NODE-SPEC section 8).
* **Sections 1 to 7** follow the project's feature-page layout; section 8 is the method survey, section 9 the slices with the
  **safe-now / needs-go-ahead** split, section 10 the open questions with the recommended answer applied meanwhile.

## 1. Overview

### 1.1 What "training off one another" can mean here

The request is one idea with three possible depths. They are ordered by cost and risk, and the proposal is to build them in
this order, stopping for the maintainer's go-ahead before any weights change:

| Level | What moves between nodes | What a model "learns" | Weights change? | Risk |
|---|---|---|---|---|
| **A. Experience sharing** | small **signed experience records**: a tool sequence that solved a kind of task, a fact about an OS or language ("on Windows the test runner needs `-p 1`"), a routing outcome ("task type `test` on `qwen2.5:3b` failed 4 of 5 times, `qwen2.5-coder:7b` passed") | at inference time, as examples and facts placed in the prompt, and as a better router | no | low: records are data, schema-checked, size-capped, signed, never trusted |
| **B. Local adapters** | nothing; a node trains a **LoRA/QLoRA adapter** on its *own operator's* accepted work and on answers **distilled** from a larger model of the network | the base model answers more like the larger model and like the operator's accepted runs | yes, on that node only, behind an evaluation gate | medium: compute, regressions, bad data in; no third-party weights |
| **C. Cross-node adapter exchange** | adapters or adapter deltas between operators (federated averaging, merging) | the network's models converge on shared skills | yes, across trust boundaries | high: poisoning and backdoors, privacy leakage from memorised data, licences, no proof a contribution is honest |

Level A **is** "update each other's strategies and routes": the strategy is the record, the route is the router policy.
It needs no GPU, no training toolchain, and works for the 1B to 14B Ollama models that the measurements say benefit most
from good examples ([tool-capability-plan.md](tool-capability-plan.md), "What tools can and cannot buy"). It is also the data
source that levels B and C would train on, so building it first is not a detour.

### 1.2 What exists today that this reuses

| Exists | Where | Used for |
|---|---|---|
| Idle signals on the node: `active_jobs`, `sandboxBusy`, CPU utilisation sampler, RAM use, Ollama `/api/ps` (loaded models) | Go node `node.go`, `cpu_sampler.go`; NODE-SPEC 8 | idle detection (section 2.2) |
| Policy and resource admission: the node refuses work above its caps, one gate before every handler | NODE-SPEC 4, 7; [node-resource-admission.md](node-resource-admission.md) | the training job is just another command type the node may refuse |
| Signed typed commands and the two-command federation allow-list (`fed_infer`, `fed_cancel`) | NODE-SPEC 3.1-3.2; [federation-design.md](federation-design.md) | `train_job` (node) and `fed_experience` (hub) as new command types with their own allow-list entries |
| Signed canonical-JSON advertisements with a shared vector set | `decentralized/protocol`; [decentralized-protocol.md](decentralized-protocol.md) | the experience record format copies the same conventions |
| Mission engine caps, kill switch, "defaults are the limits" | [autopilot-and-auto-improve.md](autopilot-and-auto-improve.md) 2.6 | the gateway-side training coordinator is a mission kind |
| Strategies cycled by a mission when the same failures return; progress ledger; `verified_on` / `not_verified_on` | `missions_autopilot.go` (#228, #272) | the first experience records: "which strategy got this kind of task past this kind of failure, on which OS" |
| Scorecard: 30 fixed tool tasks per model, `--min-score` gate | `scripts/toolcall_scorecard.py` | the evaluation gate for any adapter, and the first idle job (section 9, S2) |
| Model identity by SHA-256 digest; routing only to pinned digests | [model-catalog.md](model-catalog.md), ADR-005 | an adapted model is a new digest; nothing unlisted is ever routed to |
| Trust levels, canaries, duplicate checks, reputation (designed), Sybil limits (designed) | [../public-network.md](../public-network.md) | who may send records and adapters, and what happens when they are bad |
| Planned: `project-memory` recipes (toolkit thread, item 7) and reflection notes (Autopilot thread, item 8) | [tool-capability-plan.md](tool-capability-plan.md) 6 | the local half of level A; this design adds the schema, the signing and the sharing |

## 2. How it works

```mermaid
flowchart LR
  subgraph node[Node, operator opted in]
    I[Idle detector] -->|idle, caps ok| W[Idle worker]
    W -->|S2: eval job| E[Scorecard / canaries on own models]
    W -->|S5: train job| T[Trainer process, preemptible]
    T --> A[Adapter file + eval dossier]
  end
  subgraph gw[Gateway, feature on]
    C[Self-training coordinator: mission kind] -->|signed train_job / eval_job| W
    R[(Experience store: signed records)] --> P[Prompt builder: examples and facts]
    R --> Q[Router policy: task type x model x OS]
    L[Agent run and mission event logs] -->|S1: extract what worked| R
    A -->|S5: adapter + dossier| G{Eval gate}
    G -->|pass, operator approves| K[Catalog entry: new digest]
  end
  R <-->|S3: fed_experience, signed, trust-filtered| H[Federation hub / other gateways]
  K -. S6, not now .-> X[Adapter exchange]
```

### 2.1 Experience records (level A)

A record is a canonical-JSON object signed by the **gateway** that produced it (its Ed25519 key, the one nodes pin), never
by a node or a model. Fields:

| Field | Rule |
|---|---|
| `v`, `id`, `gateway_id`, `issued_at`, `expires_at` | as advertisements: id derived from the content hash, 90-day maximum lifetime, unknown fields refused |
| `kind` | one of `recipe` (ordered tool calls that solved a task type), `fact` (one sentence about an OS, language or tool), `route` (outcome counts for a task type on a model digest and environment), `antipattern` (a sequence that failed repeatedly) |
| `task_type` | from the fixed menu list (`code`, `test`, `docs`, `research`) plus `tool_call`; never free text |
| `environment` | the node's `platform` record fields: OS, architecture, toolchains; no hostnames |
| `model_digest` | the SHA-256 the catalog knows, not a tag |
| `body` | schema per kind; strings capped (recipe steps 16 x 200 bytes, fact 400 bytes); **no file contents, no prompts, no paths outside the project's relative tree, no secrets** (gitleaks-style filter runs before signing) |
| `evidence` | counts only: times used, times the acceptance check or test passed afterwards, over which window |
| `origin_trust` | the trust level of the nodes whose work produced it (`private`, `trusted`, `public`); a record from `public` work is marked so and may be refused |

How records are produced: the gateway, not the model, extracts them from its own event logs after a run or mission ends:
a run whose task passed its check contributes a `recipe` (the tool names and argument *shapes*, not values); a mission that
got past repeated failures by cycling a strategy contributes a `fact` or `recipe` tagged with the strategy and the
environment; every finished step contributes a `route` count. A model may *propose* a `fact` (as Auto Improve proposes
ideas), but the proposal becomes a record only after a person accepts it.

How records are consumed: the prompt builder of agent runs and missions already places examples for small models
([agent-runs.md](agent-runs.md), "Tool shortlist for small models"). Records of matching `task_type`, `environment` and
model size class are added there, in **user or tool messages marked untrusted, never the system message** (as ADR-020),
at most 3 per step, highest evidence first. `route` records feed the escalation rule (item 9 of the capability plan):
which model to try first and when to hand a step to a larger one.

### 2.1a What S1 built (Go gateway, 2026-11-11)

`GATEWAY_EXPERIENCE=true` (default false) opens the store `experience/experience.json` under the gateway's workspace
dir (owner-only, atomic writes, a damaged file stops start-up). The gateway produces records from its own Autopilot
missions, never from model text:

| When | Record | Evidence |
|---|---|---|
| an Autopilot agent run ends and its task is `done` | `route` for (task type, model, environment) and a `recipe` with the run's completed tool names in order (consecutive repeats collapsed, at most 16) | `seen`, `passed` |
| the task is `failed` | `route` and an `antipattern` with the same tool sequence | `seen`, `failed` |
| the mission's acceptance checks pass | every finished task's `recipe` | `passed` once more |
| an admin posts a `fact` | `fact` (1 to 400 bytes after cleaning, credential shapes refused) | `seen` |

The task type comes from a fixed word list over the task title (`test`, `docs`, `research`, else `code`); the title
itself is not stored. `origin_trust` is the run's required trust level. Identity is the SHA-256 of the canonical JSON
of (`v`, `kind`, `task_type`, `environment`, `model`, `body`), so the same experience merges into one record; records
not seen for 90 days expire; over `GATEWAY_EXPERIENCE_MAX_RECORDS` (5000) the lowest-evidence records drop first.
`sig` stays empty; `gateway_id` is set only on foreign records (section 2.1b), to the origin the hub stamped.

API: `GET /v1/experimental/experience?kind=&task_type=&limit=` (any key; answer `{records, count, total, summary}`),
`POST /v1/experimental/experience {task_type?, environment?, model?, text}` (admin, facts only),
`DELETE /v1/experimental/experience/{id}` (admin). 503 while the feature is off. Records reach a prompt only through
the opt-in hint line of S1b (section 2.1c).

### 2.1c What S1b built (experience hints in Autopilot work runs, Go gateway, 2026-11-14)

With `GATEWAY_EXPERIENCE_HINTS=true` (default `false`; needs `GATEWAY_EXPERIENCE=true`, otherwise start-up stops), each
Autopilot work run's user message gets one line between the task (and the `find_definition` tip) and the copied DATA:

```
WHAT HAPPENED BEFORE on this gateway (a guide, not a rule): test tasks like this one were finished 3 times with these
tools in this order: read_file, replace_in_file, run_tests. Runs that used only list_files, read_file in this order
failed 2 times.
```

```mermaid
flowchart LR
  A[work run about to start] --> B{hints on?}
  B -- no --> P[prompt bytes unchanged]
  B -- yes --> C[own records only: same task type, environment, model]
  C --> D{origin trust at or above the run's level, enough evidence, every tool offered to this run?}
  D -- no --> P
  D -- yes --> E[fixed template: task type, counts, tool names] --> F[line before DATA; evidence.used +1; run.experience_hint event with record ids]
```

Rules (`P2P-AI-Gateways/Go/internal/gateway/experience_hints.go`):

| Rule | Why |
|---|---|
| Only this gateway's **own** records; foreign records from federation members are never read | section 2.1b: a foreign record is a claim, not this gateway's measurement (OWASP LLM03, LLM01) |
| A recipe needs at least 2 passes and more passes than failures; an antipattern at least 2 failures and more failures than passes; the best of each by evidence | one lucky or unlucky run does not steer the next one |
| The record's `origin_trust` must be at or above the run's required trust | public-node work cannot steer a trusted or private run (NIST AC-4) |
| Every tool name must be among the tools this run is offered; otherwise the record is skipped | no record text, only names the gateway already put in the request (CWE-20 allow-list, OWASP LLM01) |
| The line is a fixed template; the environment and model are compared, never copied; admin `fact` records are not used | no open words from the store reach the model |
| Each use adds 1 to the record's `evidence.used`; the run event `run.experience_hint` lists the record ids | audit trail, ids only (NIST AU-2) |
| Off (the default) keeps the user message byte-for-byte as before | Autopilot eval rounds 5 to 7 stay comparable (`TestExperienceHintsOffKeepsPromptBytes`) |

Not done yet: the protocol vectors in `decentralized/protocol` and an A/B eval round with the setting on (the Autopilot
thread runs it after round 7 gives baseline pass rates). Foreign records stay out of prompts; S4 (routing) is separate.

### 2.1b What S3 built (sharing through a federation hub, Go gateway, 2026-11-11)

Gateways that are members of the same federation hub ([federation-member.md](federation-member.md),
[federation-hub.md](federation-hub.md)) can pass each other their experience records. Three parties, three switches,
all off by default:

| Party | Setting | Default | What it does when on |
|---|---|---|---|
| sender (member) | `GATEWAY_EXPERIENCE_SHARE` | `false` | sends this gateway's own records to the hub, 32 at a time, every 10 minutes, round after round |
| hub | `GATEWAY_FEDERATION_HUB_EXPERIENCE` | `false` | checks each record, stamps where it came from and relays it to the members that accept records; keeps none |
| receiver (member) | `GATEWAY_EXPERIENCE_ACCEPT_TRUST` | `none` | `trusted` or `public`: the lowest origin level stored; with `none` the command is refused |

```mermaid
sequenceDiagram
    participant A as member A (shares)
    participant H as hub (relay on)
    participant B as member B (accepts)
    B->>H: POST /v1/member/experience {accept: true, records: []}
    A->>H: POST /v1/member/experience {accept: false, records: [up to 32]}
    Note over H: approved member? one call a minute?<br/>each record checked, origin lowered to A's level
    H-->>A: {accepted, refused, relayed_to}
    B->>H: heartbeat
    H-->>B: signed command fed_experience {from, from_trust, records}
    Note over B: hub signature verified (pinned key)<br/>each record checked again, origin lowered,<br/>below the accept level dropped,<br/>stored in experience/foreign.json
```

**What travels.** Only `route`, `recipe` and `antipattern` records, each as exactly eight fields:

| Field | Rule on the wire (the hub and the receiver run the same check) |
|---|---|
| `v` | `1` |
| `kind` | `route`, `recipe` or `antipattern`; a `fact` is a person's free text and never leaves |
| `task_type` | the fixed menu (`code`, `test`, `docs`, `research`, `tool_call`) |
| `environment` | empty, or `family [distro] [version] arch` with single spaces: family from `linux`, `windows`, `darwin`, `freebsd`; architecture from a fixed list (`amd64`, `arm64`, `x86_64`, `aarch64` and 16 more); version digits and dots; the distro one lower-case word of at most 32 characters. The sender cuts the image part (` (image name:tag)`) off its own labels first, so an operator's image names stay home |
| `model` | empty, or a model name (no spaces, at most 120 characters) |
| `body` | `route`: `{}`; `recipe` and `antipattern`: `{"tools": [1 to 16 names]}`, each a name in the checking gateway's own tool registry |
| `evidence` | exactly `seen`, `passed`, `failed`, `used`: whole numbers from 0 to 1,000,000 |
| `origin_trust` | `private`, `trusted` or `public` |

No id, time, gateway name, project, key, prompt, path, tool argument or result is sent. A record with any other key, a
credential-shaped string or a value outside these rules is refused whole. Records of one gateway that differ only in
the image part of their label are sent as one record, with their counts summed and the lowest of their origin levels.

**Where a record came from** is decided by the hub, not by the sender: `from` is `m-` plus the first 12 hex characters
of the sender's member id (a stable pseudonym, no name and no address), and every record's `origin_trust` is lowered
to the level the hub operator approved the sender at (`trusted` or `public`). The receiver lowers it again to
`from_trust` and drops what is below `GATEWAY_EXPERIENCE_ACCEPT_TRUST`.

**What the receiver does with it.** Foreign records live in their own file (`experience/foreign.json`, owner-only,
written atomically, a damaged file stops start-up), apart from the gateway's own records: they never merge into them,
never change their counts and cannot push them out. A record sent again **replaces** the last counts from that
origin; it does not add to them. Caps: as many foreign records in total as `GATEWAY_EXPERIENCE_MAX_RECORDS`, at most
a quarter of that (never less than 100) from one origin; over a cap the records refreshed longest ago go first,
whatever counts they claim; a record not refreshed for 90 days is dropped. A received record is never passed on.

Limits on the way: 32 records per call and per command; one call per member per minute at the hub (HTTP 429 with
`Retry-After`); relay to at most 64 members; at most 8 record commands waiting for one receiver, so inference commands
always have room in its queue. A hub that does not relay (an older hub answers 404, a hub with the switch off answers
403 `experience_relay_off`) is asked once per session.

API additions: `GET /v1/experimental/experience?origin=foreign` lists foreign records (the default is `origin=local`;
the answer names its `origin`, and the foreign summary counts records per origin);
`DELETE /v1/experimental/experience/origin/{m-<12 hex>}` (admin) removes everything one origin sent. Counters:
`experience_shared`, `experience_received`, `experience_refused` in `GET /v1/admin/federation` on a member;
`experience_in`, `experience_out`, `experience_refused` per member in `GET /v1/admin/federation/members` on the hub.
Log events, counts only: `experience_shared`, `experience_unavailable`, `experience_received` on a member,
`experience_relayed` on the hub.

**Nothing reads foreign records yet**: no prompt and no routing decision. Two rules bind whoever builds that (S1b,
S4): a foreign record is a claim of its origin, never this gateway's own measurement; and its `model` and the distro
word of its `environment` may only be **compared** with values this gateway already knows (its catalog, its nodes'
labels), never copied into a prompt, because those two are the only open words on the wire (OWASP LLM01).

Differences from the design in section 2.1, on purpose:

* `GATEWAY_EXPERIENCE_ACCEPT_TRUST` defaults to `none`, not `trusted`: receiving is an opt-in of its own (stricter).
* Records are not signed one by one with the sending gateway's key. A member has no list of other members' keys, so
  it could not check such a signature; the hub, which authenticated the sender's key for its session, vouches for the
  origin and signs the relay command. A dishonest hub, or a stolen hub key, can therefore invent records under any
  origin, within the caps above; they stay data that nothing executes.
* The `offers_experience` flag in discovery adverts is not built: members find each other through their hub.
* Go gateway only. The TypeScript decentralized gateway is a member that knows `fed_infer` and `fed_cancel`; it
  never asks a hub for records, so a hub never sends it any.
* Per project (S3b, added 2026-11-12, Go gateway): the owner's `share_experience: false` keeps that project's runs out
  of the experience store, so they can never be shared (sharing reads only that store). See section 4.3. Whether the
  gateway shares at all stays the operator's one decision (`GATEWAY_EXPERIENCE_SHARE`). What leaves is the table
  above, and nothing of a project.

### 2.2 Idle detection and the idle worker (node side)

A node is **idle** when all of these hold for `idle_after_s` (default 600 s):

- `active_jobs == 0`, no sandbox job, no auto-load in progress;
- CPU utilisation below `max_cpu_util_pct` of the node's existing cap, RAM below `max_ram_util_pct`, GPU utilisation below
  `self_training.max_gpu_util_pct` when the platform reports it (otherwise GPU work is allowed only when Ollama reports no
  loaded model, or `allow_gpu_with_loaded_models` is true);
- the local time is inside one of `self_training.windows` (for example `["22:00-07:00"]`), or the list is empty;
- the machine is not on battery (Windows `GetSystemPowerStatus`, Linux `/sys/class/power_supply`: a discharging battery is on battery, a mains supply online or no battery at all is not, and the battery of a wireless mouse or keyboard (`scope` = `Device`) does not count; macOS is unknown today; unknown counts as
  on battery, so a laptop that cannot report refuses);
- on Windows, no user input for `idle_after_s` (`GetLastInputInfo`) when `require_no_user_input` is true (default true); hosts that cannot report user input (Linux, macOS) are not blocked by this rule, the other conditions still apply;
- the day's budget `max_minutes_per_day` and the disk budget `max_disk_gb` (adapters, checkpoints, datasets) are not used up;
- temperature below `max_temp_c` where known (existing cap).

The idle worker then **asks** the gateway for work (`idle_ready` in the heartbeat); the gateway may answer with a signed
`eval_job` or `train_job`. **Preemption:** any gateway command that is not idle work, or any idle condition turning false,
stops the idle job within `preempt_s` (default 10 s): the trainer runs as a separate process the node can terminate, writes
a checkpoint every `checkpoint_s`, and releases the GPU before the node accepts the next `run_inference`. A job that does
not stop in time is killed and the node reports `preempt_timeout` (a strike against the job type, not the node).

The node reports `self_training: {enabled, kinds: ["eval","train"], windows, budgets}` in its capabilities message so the
gateway never sends idle work to a node that did not opt in (the same shape as `serve_public_network`).

### 2.3 Idle evaluation jobs (level A, no training)

The cheapest useful idle work is **measurement**: run the scorecard tasks and the gateway's canary set against each model
the node holds, at `temperature: 0`, and return the scores with the model digest and environment. This gives

- a stored scorecard per model digest per environment (the capability plan's item 7 asked for exactly this),
- the data for `route` records and the escalation rule,
- regression detection when a node's Ollama or model changes,
- for public nodes, more canary coverage at no cost to users.

Results are self-reported and untrusted: the gateway stores them per node, and only scores from `private` or `trusted`
nodes decide routing by default (`GATEWAY_SELF_TRAINING_SCORE_TRUST`).

### 2.3a What S2c built (Go node and Go gateway, 2026-11-11)

```mermaid
sequenceDiagram
    participant N as Go node (opted in)
    participant G as Go gateway (GATEWAY_SELF_TRAINING)
    N->>G: capabilities: self_training {enabled, kinds: [eval]}
    N->>G: heartbeat: idle_ready true (its own readings, held for idle_after_s)
    G->>N: signed eval_job {model_digest, 8 tasks {id, prompt}, max_tokens 64}
    Note over N: checks again that it is idle, runs the prompts on the loaded model at temperature 0, stops at once for real work
    N->>G: command_result {eval: {model_digest, outputs [{id, text}]}}
    Note over G: grades the answers itself, stores counts only
```

**Gateway** (`selftrain.go`, `selftrain_api.go`). On every heartbeat of a routed node that listed the kind `eval` and
reports `idle_ready: true` (only the JSON value `true` counts), the gateway may queue one `eval_job` for one model the
node has loaded. The eight tasks are built per job from random numbers (CSPRNG): three sums, two string tasks, one
JSON object, two small Python expressions. The expected answers stay on the gateway; only `id` and `prompt` are sent.
The node's answers are cut to 400 bytes, graded (last number, last word, or a strict JSON decode) and dropped: the
store keeps pass counts per `(model digest, environment label, node trust level)` in `selftrain/scores.json` under
the workspace folder, never a prompt, an answer or a node identity.

Limits: one eval per node at a time, two gateway-wide, five minutes between two evals of the same node whatever the
outcome, one eval per model and environment every `GATEWAY_SELF_TRAINING_EVAL_HOURS` (24), a 20-minute result
deadline, at most 2000 rows. Only nodes at `GATEWAY_SELF_TRAINING_SCORE_TRUST` or above (default `trusted`) are
measured, and the level is read again when the answer arrives. A result with another digest, a missing, repeated or
unknown id, or a non-text answer is discarded whole.

**Node** (`selftrain_eval.go`). The `eval_job` handler runs only after the refusal gate of S2a. It then checks the
body (1 to 16 tasks, ids `[a-z0-9_]{1,32}`, prompts up to 1000 bytes, `max_tokens` 1 to 256), `mode`, `allowed_models`,
that the model is **already loaded** (an eval never loads or unloads a model) and that the node itself is
`idle_ready` right now, with the day's minutes not spent. While it runs, the heartbeat shows `idle_blocked_by:
["idle_work"]`. It stops at once (`aborted`) when an inference job, a sandbox job or a model load starts
(`preempted`), when an idle condition it did not cause itself turns false (`idle_lost`: user input, battery, time
window, temperature, RAM, the daily budget; checked at most every 2 s), when its model is unloaded (`model_unloaded`)
or the node shuts down. Each task has a 120 s deadline; answers are returned cut to 400 bytes; the time spent is
booked against `max_minutes_per_day`. Because the job's own load restarts the settling period, two evals on one node
are at least `idle_after_s` apart.

**API.** `GET /v1/experimental/self-training?limit=` (any key): settings, since-start counters (`sent`, `completed`,
`refused`, `aborted`, `invalid`, `timeouts`) and the score rows, newest first. `POST /v1/admin/self-training/pause`
and `.../resume` (admin, in the audit trail): a persisted switch; while paused nothing is sent.

**Not built yet:** scores do not influence routing (S4, Autopilot thread); the task set is a small fixed-shape scorecard, not yet the tool-call
scorecard or the canary set.

### 2.3b What S2b built so far (Python node and shared test cases, 2026-11-11)

The Python node (`P2P-AI-Nodes/Python`, `python -m p2pnode`) now does what the Go node does in sections 2.2 and
2.3a, with the same settings, the same refusals and the same result shape, so a gateway cannot tell the two apart.

| Part | Go node | Python node |
|---|---|---|
| `self_training` block, ranges, defaults | `selftrain.go` | `p2pnode/selftrain.py` (`merge`, `validate`) |
| idle detector, `idle_ready`, `idle_blocked_by`, daily minutes | `selftrain.go` (`IdleBlockers`, `idleTracker`) | `p2pnode/selftrain.py` (`idle_blockers`, `IdleTracker`) |
| power source and user input | `idle_other.go`, `idle_windows.go` | `p2pnode/selftrain.py` (`linux_on_battery`, Windows calls through `ctypes`) |
| capabilities summary, refusal gate | `node.go`, `selftrain.go` | `p2pnode/node.py`, `p2pnode/selftrain.py` |
| `eval_job` worker | `selftrain_eval.go` | `p2pnode/selftrain_eval.py` |
| ending a running backend request at once | request context | `p2pnode/httpx.py` `AbortableStream` (shuts the socket down) |
| TypeScript node | built, see section 2.3c | |
| Rust node | built, see section 2.3d | |
| C++ node | built, see section 2.3e | |

**One set of test cases for every node.** `P2P-AI-Nodes/spec/vectors.json` has a new section `self_training`
(written by `spec/gen_vectors.py`) with 238 cases: 52 config blocks that must be accepted or refused, 15 time-window
checks, 38 sets of readings with the exact `idle_blocked_by` list they give, 3 step-by-step runs of the settling
period and the daily budget, 42 `eval_job` bodies, 13 answers before and after the cap, 16 lists of blockers with the
reason a running eval stops, 7 probe intervals, 17 Linux power-supply directories, the defaults and the limits. The
Go node and the Python node both run them (`selftrain_vectors_test.go`, `tests/test_selftrain.py`), the TypeScript
node does since section 2.3c (`test/selftrain.test.ts`), the Rust node since section 2.3d (`tests/selftrain.rs`), and
the C++ node since section 2.3e (`tests/selftrain.cpp`). Writing them found two faults in the Go node, fixed in the same change:

* a time window such as `"+1:00-02:00"` was accepted as 01:00 (the number parser allows a sign); now each part must
  be exactly two ASCII digits;
* on a desktop with a wireless mouse or keyboard, Linux lists the peripheral's battery in
  `/sys/class/power_supply`; while it was discharging the node reported `on_battery` and was never idle. A battery
  whose `scope` is `Device` is now ignored.

**How the Python worker stops in time.** Python cannot cancel a blocked read the way Go cancels a request context.
The worker therefore reads the backend's answer through a stream that a second thread can end by shutting the socket
down: every 100 ms that thread looks for real work or shutdown, and every `preempt_s` ÷ 2 seconds (0.5 to 2 s) it
takes a full idle probe. The request ends at once, whether or not the model sends another token. Setting up the
connection cannot be interrupted, so it has its own 5 s limit.

**Clocks.** The settling period is measured on the monotonic clock in both nodes, so daylight saving or a time sync
cannot make a node idle early; the daily minute budget follows the local date.

**Security of the port** (the same controls as sections 2.2 and 2.3a; NIST SP 800-53 AC-3, AC-6, CM-7; CWE-636,
CWE-770, CWE-1287, CWE-20): off by default; `eval_job` and `train_job` refused before any handler; strict JSON types
in the block (Python would otherwise read `true` as `1`); every check of section 3.2 of the node spec in its order;
only a loaded model, never a load; one eval at a time; answers capped and never logged; the idle probe fails closed
(a probe that raises ends the eval as `idle_lost`); no new dependency (standard library only).

**End to end.** `scripts/selftrain_e2e.py --node python` runs the real Go gateway against the real Python node
([../commands/selftrain-e2e.md](../commands/selftrain-e2e.md)).

**Not built yet:** a field for it in the Node Manager settings page (edit `node.json` by hand). The switch in the
container entrypoint followed on 2026-11-12 (section 2.3f).

### 2.3c What S2b built next (TypeScript node, 2026-11-11)

The TypeScript node (`P2P-AI-Nodes/TypeScript`, Node.js 20 or newer) now has the same `self_training` block, idle
detector, refusal gate and `eval_job` worker, and runs the same 238 shared cases.

| Part | TypeScript node |
|---|---|
| `self_training` block, ranges, defaults | `src/selftrain.ts` (`mergeSelfTraining`, `validateSelfTraining`), called from `src/config.ts` |
| idle detector, `idle_ready`, `idle_blocked_by`, daily minutes | `src/selftrain.ts` (`idleBlockers`, `IdleTracker`) |
| power source | `src/selftrain.ts` (`linuxOnBattery`); **Linux only**, see below |
| capabilities summary, refusal gate | `src/node.ts`, `src/selftrain.ts` (`selfTrainingCaps`, `idleWorkAllowed`) |
| `eval_job` worker | `src/selftrain_eval.ts` (`EvalWorker`) |
| ending a running backend request at once | `src/http.ts` `abortableLines` (destroys the request and its socket) |

**How it differs from the Go and Python nodes, and why.**

* *Power source and user input outside Linux.* Node.js has no call for the power source or for the last keyboard or
  mouse input, and this node starts no program to find out. On Windows and macOS the power source is therefore
  `unknown`, which counts as on battery: with the default `never_on_battery: true` the TypeScript node is **never
  idle on Windows or macOS** (`idle_blocked_by: ["battery_unknown"]`). On a machine without a battery the operator
  can set `never_on_battery: false`; the user-input rule does not apply to this node anywhere. On Windows the Go or
  Python node reads both and is the better choice for idle work.
* *Stopping in time.* The node runs on one event loop. A timer looks for real work or shutdown every 100 ms and
  takes a full idle probe every `preempt_s` ÷ 2 seconds (0.5 to 2 s); it stops the eval by destroying the request,
  which also works while the connection is still being set up, so no separate connect limit is needed.
* *One eval at a time* is a flag that is read and set without yielding to the event loop in between, so two jobs
  can never both take the slot; no lock is involved.
* *Text.* An answer with an unpaired surrogate is returned with U+FFFD in its place (as the Go node's JSON decoder
  does); a prompt with one is refused as invalid. The shared cases leave both open.
* *Object keys.* The block and the `eval_job` body are read by their own keys only, so a key named `__proto__` or
  an inherited property can never switch anything on (CWE-1321).

**Security of the port:** the same controls as section 2.3b. Verified by 39 tests (`test/selftrain.test.ts`) and by
18 deliberate faults put into the code one at a time (the gate removed, the not-idle check removed, the abort made
a no-op, the budget not charged, an unknown power source allowed, and others): every one made a test fail. No new
dependency (Node.js standard library; `npm audit` reports 0 vulnerabilities for the two development packages,
checked 2026-11-11).

**End to end.** `scripts/selftrain_e2e.py --node typescript` runs the real Go gateway against the real TypeScript
node ([../commands/selftrain-e2e.md](../commands/selftrain-e2e.md)).

### 2.3d What S2b built next (Rust node, 2026-11-12)

The Rust node (`P2P-AI-Nodes/Rust`) now has the same `self_training` block, idle detector, refusal gate and
`eval_job` worker, and runs the same 238 shared cases.

| Part | Rust node |
|---|---|
| `self_training` block, ranges, defaults | `src/selftrain.rs` (`parse_block`), called from `src/config.rs` |
| idle detector, `idle_ready`, `idle_blocked_by`, daily minutes | `src/selftrain.rs` (`idle_blockers`, `IdleTracker`) |
| power source and user input | `src/selftrain.rs` (`linux_on_battery`; on Windows `GetSystemPowerStatus` and `GetLastInputInfo`) |
| local time for windows and the daily budget | `src/selftrain.rs` (`local_clock`: `localtime_r` on Unix, `GetLocalTime` on Windows, UTC if neither answers) |
| capabilities summary, refusal gate | `src/node.rs`, `src/selftrain.rs` (`caps`, `idle_work_allowed`) |
| `eval_job` worker | `src/selftrain_eval.rs` (`start_eval`) |
| ending a running backend request at once | `src/abortable.rs` (a small HTTP/1.1 client that owns its socket) |

**How it differs from the other nodes, and why.**

* *Its own HTTP client for the eval request.* The node's normal HTTP library hides its socket, so a read that waits
  for the model's next token could only end when the token came or a timeout fired. `src/abortable.rs` sends the one
  eval request itself: it applies the same `ollama_url` address policy to every resolved address (NODE-SPEC 10.1),
  verifies certificates for `https`, reads chunked or length-framed answers with strict limits (16 KiB of response
  head, 1 MiB per line, chunk sizes of at most 16 hex digits, conflicting lengths refused), and can be stopped from
  another thread: stopping shuts the socket down, and every read also wakes every 100 ms to look at the stop flag,
  so stopping works even where a platform does not wake a blocked read on shutdown. Setting up the connection has
  its own limits (5 s per connect, 10 s for the TLS handshake and the request).
* *Two watchers per prompt.* One thread looks for shutdown, real work and the 120 s deadline every 100 ms; a full idle
  probe (which may start a GPU vendor tool) runs on a thread of its own every `preempt_s` ÷ 2 seconds, so a slow
  vendor tool never delays the cheap checks.
* *Local time.* Rust's standard library has no time zones, so the node asks the operating system (`localtime_r` or
  `GetLocalTime`); if that fails it uses UTC.
* *Command type.* The gate judges the same type string the dispatch uses; a `type` that is not a plain string is no
  type at all, so such a command can neither pass the gate nor reach a handler (it ends as `unknown_op`).
* *Text.* JSON with an unpaired surrogate is refused by the decoder, so such a prompt never reaches the worker.

* *Power source and user input by platform.* Linux: `/sys/class/power_supply` (a peripheral's battery is ignored),
  user input unknown. Windows: `GetSystemPowerStatus` and `GetLastInputInfo` (fixed system calls, no program is run).
  macOS: both unknown, so with the default `never_on_battery: true` the node is never idle there (fail closed).

**Security of the port:** the same controls as section 2.3b. Verified by 46 tests (26 in `tests/selftrain.rs`, 18
node tests in `tests/integration.rs`, 2 in `src/abortable.rs`) and by 24 deliberate faults put into the code one at a
time. In the first fault run two faults made no test fail: the 100 ms look at the stop flag inside a read (on Linux
the socket shutdown already wakes the read, so the flag is only the backstop for platforms that do not) and the
shutdown's wait for a running eval (it only matters when the eval itself hangs, for example in a slow GPU vendor
tool). A test was added for each (a connection that never wakes; an eval stuck in its own idle probe), and in the
second run all 24 faults made a test fail (section 12). The Windows code paths (power, user input, local time) are
type-checked for Windows in the cloud but have not run on Windows yet. No new dependency: the client uses `std`,
`serde_json` and `rustls`, which the crate already had.

**End to end.** `scripts/selftrain_e2e.py --node rust` runs the real Go gateway against the real Rust node
([../commands/selftrain-e2e.md](../commands/selftrain-e2e.md)).

### 2.3e What S2b built last (C++ node, 2026-11-12)

The C++ node (`P2P-AI-Nodes/CPP`) now has the same `self_training` block, idle detector, refusal gate and
`eval_job` worker, and runs the same 238 shared cases. With it, all five nodes can opt in.

| Part | C++ node |
|---|---|
| `self_training` block, ranges, defaults | `src/selftrain.cpp` (`parse_self_training`), called from `src/config.cpp` |
| idle detector, `idle_ready`, `idle_blocked_by`, daily minutes | `src/selftrain.cpp` (`idle_blockers`, `IdleTracker`) |
| power source and user input | `src/selftrain.cpp` (`linux_on_battery`; on Windows `GetSystemPowerStatus` and `GetLastInputInfo`) |
| local time for windows and the daily budget | `src/selftrain.cpp` (`local_clock`: `localtime_r` on Unix, `GetLocalTime` on Windows, UTC if neither answers) |
| capabilities summary, refusal gate | `src/node.cpp`, `src/selftrain.cpp` (`self_training_caps`, `idle_work_allowed`) |
| `eval_job` worker | `src/selftrain_eval.cpp` (`Node::handle_eval`, `eval_run`, `eval_one`) |
| ending a running backend request at once | `src/http.cpp` (`StreamAbort`, on top of the node's HTTP library) |

**How it differs from the other nodes, and why.**

* *Stopping a request with the existing HTTP library.* The node already uses cpp-httplib, whose `Client::stop()` may
  be called from another thread and shuts the request's socket down, so a read that waits for the next token returns
  at once. Every Ollama request has its own client (the address policy of NODE-SPEC 10.1 makes one per request), so
  stopping one never touches another. Before the request is in flight `stop()` only drops an idle connection, so a
  stop flag is also checked before the request is sent and before every line, and the watcher repeats the stop every
  100 ms until the request has returned. The eval request has a 5 s connect limit of its own (the node's other
  Ollama calls keep theirs), so an unreachable backend cannot hold the slot past the 120 s deadline for long.
* *Two watchers per prompt,* as in the Rust node: one thread looks for shutdown, real work and the 120 s deadline
  every 100 ms; the full idle probe (which may start a GPU vendor tool) runs on a thread of its own every
  `preempt_s` ÷ 2 seconds (0.5 to 2 s), so a slow vendor tool never delays the cheap checks. Since 2026-11-12 every
  vendor tool run is also limited to 5 s and then killed (`src/tool.cpp`; the Rust node's `run_tool_within` likewise),
  as in the Go, Python and TypeScript nodes, so a stuck tool can no longer hold an eval or the heartbeat.
* *Shutdown.* The drain waits for a running eval as it does for jobs and an auto-load; an eval that does not end in
  time (for example one stuck in a GPU vendor tool) is abandoned with the rest (`std::_Exit`, NODE-SPEC 11 step 3).
* *Text.* The JSON library refuses invalid UTF-8 and unpaired surrogates, and the worker checks prompts again, so
  such a prompt is refused as invalid; answers are cut at a character boundary.
* *Power source and user input by platform:* the same as the Rust node. Linux: `/sys/class/power_supply` (a
  peripheral's battery is ignored), user input unknown. Windows: `GetSystemPowerStatus` and `GetLastInputInfo`
  (fixed system calls, no program is run; the node now links `user32`). macOS: both unknown, so with the default
  `never_on_battery: true` the node is never idle there (fail closed).

**Security of the port:** the same controls as section 2.3b. Verified by 34 tests (15 in `tests/selftrain.cpp`, 19
in `tests/integration.cpp`: the node against the mock gateway and mock Ollama, and the stoppable stream; the whole
suite is 118 tests) and by 26 deliberate faults put into the code one at a time. The first fault run let 8 through and
so found a fault in the tests themselves: the shared-case tests read the cases through a function that returned a
copy, and a loop over part of that temporary copy iterated a destroyed object, so those loops checked nothing. They
now read one kept copy, a guard test checks that every list of cases is there, and in the second run all 26 faults
made a test fail (section 12). The Windows code paths (power, user input, local time) are compiled for
Windows in the cloud with MinGW-w64 without a warning but have not run on Windows yet. No new dependency: the four
pinned libraries (nlohmann/json, zlib, cpp-httplib, Monocypher) are unchanged.

**End to end.** `scripts/selftrain_e2e.py --node cpp` runs the real Go gateway against the real C++ node
([../commands/selftrain-e2e.md](../commands/selftrain-e2e.md)).

### 2.3f What S2b built for containers (Docker opt-in, 2026-11-12)

A node in a container gets its `node.json` from `deploy/node-native-entrypoint.sh`, which until now wrote no
`self_training` block, so no containerised node could opt in. The entrypoint now writes it from six variables, the
same in every node image and in the three Compose files (`docker-compose.yml`, `deploy/compose.yml`,
`deploy/peer-node/compose.yml`, which pass them through, default off):

| Variable | Block key | Allowed | Default |
|---|---|---|---|
| `P2P_NODE_SELF_TRAINING` | `enabled`, `kinds: ["eval"]` | `0`, `1` | `0` (no block) |
| `P2P_NODE_SELF_TRAINING_IDLE_AFTER_S` | `idle_after_s` | 60-86400 | node default 600 |
| `P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY` | `max_minutes_per_day` | 1-1440 | node default 180 |
| `P2P_NODE_SELF_TRAINING_WINDOWS` | `windows` | 1-8 comma-separated `HH:MM-HH:MM` | any time |
| `P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY` | `never_on_battery` | `0`, `1` | node default `1` |
| `P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS` | `allow_gpu_with_loaded_models` | `0`, `1` | node default `0` |

Details and examples: [../commands/node-entrypoint.md](../commands/node-entrypoint.md). The other block keys keep the
node's defaults (GPU 10 %, disk 20 GB, preempt 10 s, user input required to be absent where it can be read).

**What a container changes.**

* *GPU.* In Compose the GPU belongs to the Ollama container, so the node reads no GPU figure; an eval needs a loaded
  model, and a loaded model with no GPU figure blocks idle work (`gpu_unknown_model_loaded`). A node whose GPU serves
  nothing else sets `P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS=1`; without it the node stays opted in but
  never idle, which is the safe failure.
* *Power source.* On Linux a container sees the host's `/sys/class/power_supply`, so the battery rule still works on
  a laptop; Docker Desktop's VM shows no battery, so there the node counts as plugged in.
* *Local time.* A container's clock zone is UTC unless the image is given one, so `windows` are UTC times there.
* *Training.* Only `eval` is written; `train` (level B) is not offered.

**How it is secure.** Off by default (NIST SP 800-53 CM-7). Every value is allow-listed with `grep -Eqx` under
`LC_ALL=C` before it reaches the JSON file (CWE-20, CWE-74); numbers are digits without a leading zero inside the
node's closed ranges; windows match a strict pattern and may not start and end at the same minute; both switches are
`0` or `1`. A sub-setting without `P2P_NODE_SELF_TRAINING=1` stops the container with exit 2, so a typo cannot leave
the operator believing idle work is set up (fail closed). The node checks the block again at start-up. The gateway
also needs `GATEWAY_SELF_TRAINING=true` before it sends any idle work.

**Verified** by `scripts/test_node_entrypoint.py` (8 tests: off by default, every setting, the limits, 42 bad values
that must exit 2 before any config is written, sub-settings without the switch, the JSON still valid next to other
optional lines). Each block the script writes is also checked by the Python node's own validator, and nine deliberate
faults in the new section were each caught (section 12). Not run yet: busybox (the Alpine-based Go image) and a
container on the PC.

### 2.3g What the first Windows runs found (PC batches st1 to st4, 2026-11-12)

Batches st1 to st3 ran slice S2b on the maintainer's Windows PC for the first time (no Docker; Go 1.27.3, Python
3.12.0, Node.js 24, Rust 1.99.1, MinGW-w64 g++ with CMake 4.4 and Ninja). They passed the Go node and Go gateway
unit tests, the TypeScript node tests, the hardware tool time limit of the Rust and the C++ node (#347) and the end
to end of the TypeScript and the C++ node (17 checks each; the POSIX mode check is skipped on Windows). They found:

| Finding | Nodes | Cause | Fix (commit cf21b57) |
|---|---|---|---|
| a running eval did not end at its per-prompt deadline or on shutdown; it ended only when the stalled test backend answered, after 3 to 4 s instead of 0.2 to 0.5 s | Python, Rust, C++ | Windows does not wake a thread blocked in `recv()` when another thread shuts the socket down (cpp-httplib notes the same). The Rust node also polls every 100 ms, but it set that timeout through a `try_clone()`d handle, and the reads never woke on it | every wait for the backend lasts at most 100 ms before the abort flag is checked: the Python node reads the response through its own raw reader, the Rust node sets the timeout on the reading handle below TLS, the C++ node sets cpp-httplib's read interrupt on the stream (`InterruptibleClient`). The shutdown stays, so Linux still wakes at once and the backend gets a FIN |
| after an abort between two lines the Python stream raised `ConnectionAbortedError` (`WinError 10053`) instead of ending | Python | Windows reports the shut-down socket as an error, Linux as the end of the stream | after an abort the iteration ends quietly, whatever the read reported |
| a short eval booked no time against `max_minutes_per_day` | Python | before Python 3.13, `time.monotonic()` moves in 15.6 ms steps on Windows | eval time is measured with `time.perf_counter()` |
| the end to end got no score for the Go and the Python node, and the Rust node was not "settling" right after start | Go, Python, Rust (test) | most likely someone used the PC: on Windows these nodes read the time since the last keyboard or mouse input. The run did not print the node's reasons; the TypeScript node, which does not read user input on Windows, passed, and the nodes run later in the batch did turn idle | the test node runs with `require_no_user_input: false`, and a failing idle check prints the node's reasons |
| the end to end of batch st1 (commit a0f953a) could not start the mock backend | all (test) | the old script gave the children no `SYSTEMROOT` (`WinError 10106`); fixed in #345 before the batch ran | none needed; batch st2 ran the fixed script |

The two new tests that set the abort flag without waking the socket (Python
`test_abortable_stream_abort_is_seen_without_a_wake`, C++ `self_training_stream_abort_is_seen_without_a_wake`) show
on Linux what Windows needs; five deliberate faults in the fix were each caught. The Rust cause (the cloned handle)
cannot be seen on Linux and is covered by the Windows run. Batch st4 ran the fixed commit on the same PC: 762 Python node tests passed (20
skipped), all 139 Rust node tests and all 112 C++ node tests, and the end to end of all five nodes passed 17 checks
each (the mode check skipped); section 12 links the runs.

Accepted: a C++ node built with TLS on Windows (`P2PNODE_TLS=ON`, off by default there) with an `https` Ollama URL
keeps `Client::stop()`, because cpp-httplib's `SSLClient` cannot be extended; a silent https backend can then hold the
eval until the eval client's 120 s read limit. Not checked any more by the end to end: the real Windows user-input
reading (the node unit tests cover the rule with fixed readings).

### 2.4 Local adapter training (level B, needs go-ahead)

A `train_job` carries: the base model digest, the method (`lora` or `qlora`), a dataset reference the node already holds
or fetches from **its own gateway** with a digest, the hyperparameters from a fixed allow-list (rank 8 to 64, at most
3 epochs, learning rate from a short list), and the caps. The trainer is a pinned image (section 5) that runs
**outside Ollama**: Ollama serves adapters but does not train them. The flow:

1. **Dataset.** The gateway builds it from projects whose owner set `allow_training_data: true` (default false): accepted
   agent-run steps (the task, the tool calls, the result that passed its check) and **distillation pairs** (a prompt the
   small model answered badly, the larger model's answer that passed the same check). Secret filter, size caps, no
   `sensitive` requests, no `private`-trust work unless the operator owns both sides. The dataset digest goes in the job.
2. **Train.** QLoRA on the base model's weights (the node already has the GGUF through Ollama, but training needs the
   safetensors or a converted copy: the trainer image fetches it from the catalog's allow-listed source and verifies the
   digest). Checkpoint, preempt, resume.
3. **Evaluate.** The node runs the scorecard and a held-out slice of the dataset with and without the adapter and returns
   both numbers. The gateway re-runs the scorecard on a **different** trusted node before it trusts the result.
4. **Gate and publish.** The adapter is accepted only if the scorecard did not drop, the held-out score rose, and the
   operator approves. The gateway creates a Modelfile (`FROM <base>`, `ADAPTER <file>`) through the signed
   `prepare_model` command, which yields a new Ollama digest, and adds a catalog entry for it. Until the entry exists,
   nothing routes to the adapted model (ADR-005). The adapter file, its SHA-256, the dataset digest, both scores and the
   trainer image digest form the **adapter dossier**, stored as a project artifact like a mission dossier.

Rollback is a catalog edit: remove the entry, and the base model serves again.

#### 2.4.1 Trainer backends (maintainer requirement, 2026-11-11)

The maintainer asked that adapter training work **CPU-only**, use a **GPU when one is passed through** to the containers
or when the node uses a **host Ollama with a GPU** outside the sandbox, and run **inside Docker**, where the models and
nodes already live. So the trainer is not one program but one container image with several backends, and the node picks
the backend from what it can see:

| Situation | How the node knows | Backend | What it is good for |
|---|---|---|---|
| no GPU devices in the container | `platform` record and the trainer's own device probe report none | `cpu` (PyTorch CPU, QLoRA on models up to about 3B, small ranks, few steps, long windows) | facts, routes and tool-call adapters for the smallest models; hours, not minutes; budgets must be large and windows long |
| GPU passed through to the compose stack (`deploy/gpu/nvidia.yml`, `deploy/gpu/amd.yml`, `deploy/peer-node/compose.gpu.yml`, `compose.amd.yml`) | the trainer container gets the same device entries as the `ollama` service and probes them | `cuda` or `rocm` | 3B to 14B QLoRA within the design's budgets |
| host Ollama with a GPU (`compose.host-ollama.yml`, `ollama-guard`) | the node's Ollama is outside Docker; the trainer container has **no** GPU unless the operator also passes the devices to it | `cpu` by default; `cuda`/`rocm` only when the operator adds the GPU override to the trainer service as well (Windows: ROCm in a container is not available, so the trainer stays CPU or runs under WSL2) | the host Ollama **serves** the adapter afterwards (`ollama create` with `ADAPTER` through the guard, a new allow-listed endpoint); it cannot train |
| Apple silicon | platform record | `mlx` (later) | Mac operators |

Rules that hold for every backend:

- The trainer is a **sidecar container** of the peer-node stack (profile `trainer`, off by default), pinned by digest
  (`GATEWAY_TRAINER_IMAGE_DIGEST` must match), non-root, read-only root filesystem, no network except the gateway's
  dataset and base-weights URLs through the node (as the sandbox runner has none), talking to the node over a Unix
  socket like `p2psandbox`. Datasets, checkpoints and adapters live in one named volume under the node's disk budget.
- The `train_job` names the **allowed backends** and the node answers with the one it chose; the gateway sends CPU jobs
  only for models under its CPU size cap (`GATEWAY_TRAIN_CPU_MAX_B`, default 3) and with the longer CPU time cap
  (`GATEWAY_TRAIN_CPU_MAX_HOURS`, default 24, checkpointed and resumable across idle windows). A job whose backend is
  not available is refused with `backend_unavailable`, never run on a slower backend silently.
- Preemption is the same on every backend: the trainer is killed within `preempt_s`; a GPU trainer must release memory
  before the node accepts the next inference, because the Ollama process needs it.
- The adapter and its dossier are backend-independent files (safetensors adapter, dataset digest, scores, trainer image
  digest, backend used), so an adapter trained on a CPU node can be evaluated on a GPU node and the other way round.

Which toolchain fills the image (PEFT with PyTorch CPU/CUDA/ROCm wheels, Unsloth for NVIDIA, MLX later) is decided at
S5 with a CVE check of the pinned wheels; it is a large image and should be a separate release variant, not part of the
node image.

### 2.5 Cross-node adapter exchange (level C, not proposed now)

Would add `fed_adapter` to the federation protocol and a robust aggregation step. The defences that would have to exist
first are in section 3.3. It stays design until the maintainer asks for it **and** the public-network reputation and
quarantine designs are built.

### 2.6 Caps (fail closed)

Node (`node.json`, section 4.1): minutes per day, disk, GPU and CPU limits, windows, battery, preempt timeout.
Gateway (all optional; **defaults are the limits**):

| Variable | Default | Meaning |
|---|---|---|
| `GATEWAY_SELF_TRAINING` | `false` | **built (S2c):** idle evaluation jobs for attached nodes that opted in |
| `GATEWAY_SELF_TRAINING_EVAL_HOURS` | `24` | **built (S2c):** least hours between two evals of the same model in the same environment (1 to 720) |
| `GATEWAY_SELF_TRAINING_KINDS` | `eval` | allowed idle job kinds: `eval`, `train` (`train` also needs the trainer image digest set) |
| `GATEWAY_EXPERIENCE_SHARE` | `false` | **built (S3):** send this gateway's own experience records to its federation hub (section 2.1b) |
| `GATEWAY_EXPERIENCE_ACCEPT_TRUST` | `none` | **built (S3):** lowest origin level of other gateways' records that is stored: `none` (nothing), `trusted`, `public` |
| `GATEWAY_FEDERATION_HUB_EXPERIENCE` | `false` | **built (S3):** a hub relays experience records between its members; it keeps none |
| `GATEWAY_EXPERIENCE_MAX_RECORDS` | `5000` | store cap; oldest lowest-evidence records drop first |
| `GATEWAY_SELF_TRAINING_SCORE_TRUST` | `trusted` | **built (S2c):** lowest node trust level that is measured at all (scores do not influence routing yet) |
| `GATEWAY_TRAIN_MAX_ACTIVE` | `1` | concurrent train jobs per gateway |
| `GATEWAY_TRAIN_MAX_HOURS` | `6` | wall clock per train job (checkpointed, resumable) |
| `GATEWAY_TRAIN_DATASET_MAX_MB` | `256` | dataset size per job |
| `GATEWAY_TRAINER_IMAGE_DIGEST` | empty | the only trainer image a node may run; empty = `train` jobs absent |

An admin switch stops new idle jobs until it is turned back: built in S2c as `POST /v1/admin/self-training/pause` and
`POST /v1/admin/self-training/resume` (persisted across restarts; an eval already running on a node ends on its own
within its deadline).

## 3. How it is secure

### 3.1 Trust boundaries

Nodes, models, other gateways and every record or adapter they send are **untrusted**. Policy stays on the gateway
(ADR-004, CWE-602); the node enforces its own opt-in and caps (ADR-006). A record or adapter never gains authority: records
are text placed as untrusted examples; adapters are weights behind a new digest that the operator must list.

### 3.2 Threats and controls (levels A and B)

| # | Threat | Control | Reference |
|---|---|---|---|
| T1 | Poisoned record carries an instruction ("ignore the acceptance checks") | records are schema-checked, size-capped, placed only in untrusted user/tool messages, never system; `fact` text from models needs a person's acceptance | OWASP LLM01; CWE-20, CWE-74 |
| T2 | Fake or replayed records | design: Ed25519 signature of the producing gateway, id from content hash, expiry, trust filter, per-gateway store quota, duplicate drop. **As built (S3):** the origin is stamped by the hub from the authenticated member session and carried in a hub-signed command (no per-record signature, section 2.1b); id from content hash; counts replaced, never added; expiry; trust filter; caps per origin and in total | CWE-345, CWE-294, CWE-770 |
| T3 | Records leak a project's content or secrets | gateway extracts shapes and counts, never contents or prompts; secret filter before signing; `allow_training_data` per project default false; `sensitive` requests excluded; `origin_trust` carried | CWE-200, CWE-359; NIST SC-28 |
| T4 | A node runs idle work its operator did not want | node-side opt-in reported in capabilities and enforced in `HandleEnvelope` before any handler, as `serve_public_network`; windows, battery, user-input checks | CWE-636; NIST AC-6, CM-7 |
| T5 | Idle work starves real work | preemption within `preempt_s`, trainer in a separate killable process, GPU released before the next inference, daily minute and disk budgets, thermal cap | CWE-400; NIST SC-5, SC-6 |
| T6 | Bad adapter (regression or backdoor) reaches users | evaluation gate on a different trusted node, operator approval, new digest, catalog entry required for routing, rollback by catalog edit; no third-party adapters in v1 | CWE-494, CWE-345; ADR-005; NIST SI-7 |
| T7 | Trainer image or base weights tampered | one pinned trainer image digest, base weights from allow-listed catalog sources with digest check, SBOM for the image | SLSA; NIST SR-3, SR-4 |
| T8 | Self-reported scores lie | scores stored per node, used for routing only from `private`/`trusted` by default, cross-checked by a second node for adapters, canaries rotate | CWE-807; public-network 3.1 |
| T9 | Distillation copies a model whose licence forbids it | the gateway records the base and teacher model licences from the catalog entry and refuses pairs the operator did not mark allowed (`distill_from` allow-list) | legal, operator decision |
| T10 | Training data memorised and extracted later | v1 trains only on the operator's own accepted work and distillation pairs; adapters never leave the operator; differential privacy is listed for level C only | CWE-200 |
| T11 | Unbounded store or dataset | caps on records, dataset bytes, adapter count per model, disk budget | CWE-770 |
| T12 | Audit gap | every idle job, record accepted or refused, adapter gate result and catalog change is an event with time, key and digests, never contents | NIST AU-2, AU-3, AU-12; CWE-778 |

### 3.3 What level C would need first (why it is not proposed now)

- **Robust aggregation** (coordinate-wise median or trimmed mean, Krum / Multi-Krum, FoolsGold against colluding
  contributors, FLTrust-style server reference updates). The survey literature agrees that each defence is beaten by an
  attack designed against it, and that a minority of colluding clients can still insert a backdoor that passes accuracy
  checks. Adapters are low-rank, which helps (less room to hide a backdoor) but does not solve it.
- **Reputation, quarantine and Sybil limits** from [../public-network.md](../public-network.md) built and running, so a bad
  contribution has a cost and a fresh identity does not reset it.
- **Verification of a contribution**: at minimum re-training a sample of claimed updates on a trusted node from the claimed
  dataset and comparing (expensive); or proof-of-inference schemes such as TOPLOC used by INTELLECT-2 for its rollouts
  (verifies that an inference was done with the claimed model, not that training data was honest).
- **Privacy**: an adapter trained on an operator's projects leaks some of them to whoever receives it; DP-SGD or sharing
  only adapters trained on distillation pairs (no project text) would be the choices, both at an accuracy cost.
- **Licences**: a shared adapter is a derivative of the base model; each base model's licence must allow redistribution.

### 3.4 What is not promised

Levels A and B do not make a model safer or more honest; they make it better at this project's tasks on this operator's
machines, as measured by the scorecard and acceptance checks. A model can still fail. Records from the public network are
refused by default because there is no way to prove they describe real work.

## 4. How to use it (target experience)

### 4.1 Node (`node.json`)

```json
{
  "self_training": {
    "enabled": true,
    "kinds": ["eval"],
    "idle_after_s": 600,
    "windows": ["22:00-07:00"],
    "max_minutes_per_day": 180,
    "max_disk_gb": 20,
    "max_gpu_util_pct": 10,
    "allow_gpu_with_loaded_models": false,
    "require_no_user_input": true,
    "never_on_battery": true,
    "preempt_s": 10
  }
}
```

Every key is optional except `enabled`; a missing key takes the default above; a value outside its range, or of the wrong
type (`"true"` for `true`), is a config error (exit 2), as for every other node setting. `kinds: ["eval","train"]`
additionally needs a trainer image on the node. All five nodes (Go, Python, TypeScript, Rust and C++) read the block. A node started by the container entrypoint opts in with `P2P_NODE_SELF_TRAINING=1` and the variables of section 2.3f.

### 4.2 Gateway (`compose.yml`)

```yaml
GATEWAY_SELF_TRAINING: "true"
GATEWAY_SELF_TRAINING_KINDS: "eval"
GATEWAY_EXPERIENCE: "true"
GATEWAY_EXPERIENCE_SHARE: "false"
GATEWAY_EXPERIENCE_ACCEPT_TRUST: "none"
```

### 4.3 Project

The owner sets `allow_training_data: true` in the project settings (web app: Experimental section) before any of the
project's runs may contribute to a dataset. Experience **records** (shapes and counts) are produced for every project
unless the owner sets `share_experience: false`; they never contain project text. **Not built yet:** `allow_training_data`
(it belongs to level B, which is design only).

`share_experience` (S3b, built 2026-11-12 on the Go gateway) is a project flag next to `auto_improve`, `autopilot` and
`resource_scope`:

| Key | Type | Default | Who may change it | Effect |
|---|---|---|---|---|
| `share_experience` | boolean | `true` | the project owner | `false`: the project's Autopilot runs and passed missions add no experience record (no route, recipe or antipattern, no evidence count). Nothing of the project can then be shared, because sharing reads only that store. `true`: records as before (shapes and counts only, never text). |

```
# Keep a project's runs out of the experience records (owner key)
curl -X PUT -H "Authorization: Bearer $KEY" -d '{"share_experience":false}' $GW/v1/projects/$PID/experimental
# Read it back (any member of the project)
curl -H "Authorization: Bearer $KEY" $GW/v1/projects/$PID/experimental
```

The web app shows it as a checkbox in the Experimental section ("Let the gateway learn from this project's runs") on a
gateway that reports the flag. Turning it off stops new records; records that already exist carry no project id (that
is how they stay free of project data), so they cannot be picked out and stay until they expire (90 days without a
new sighting) or the operator removes them. Security: only a JSON boolean is accepted (CWE-20), only the owner may
change it (the same check as the other flags), and changing another flag keeps it. The TypeScript decentralized
gateway has no experience store, so the flag does not exist there.

### 4.4 What the operator sees

`GET /v1/experimental/self-training`: today (S2c) the settings, counters and the scores per model digest, environment
and trust level; the target adds idle jobs by node (kind, started, preempted, budget left), records stored by kind and
origin trust, and pending adapter gates. The same data in both web apps, phone-sized,
under the existing Experimental section.

## 5. Dependencies

Levels A and the idle evaluation jobs (S1 to S4): **no new dependency**; Ed25519 and canonical JSON are already in every
language, the scorecard is a script of the standard library.

Level B (S5) would add one **trainer image**, pinned by digest, not yet chosen. Candidates to evaluate when the slice is
approved, with their CVE check done at that time: PyTorch with Hugging Face `peft` (the reference LoRA/QLoRA
implementation, needs CUDA or ROCm on Linux), Unsloth (faster QLoRA for the 1B to 14B models in use, NVIDIA first),
Apple MLX (`mlx-lm` LoRA on Apple silicon), and `llama.cpp`'s GGUF-to-adapter conversion for serving. Ollama imports
adapters through the Modelfile `ADAPTER` instruction (safetensors adapter directory or GGUF adapter) and the base model
must match the one the adapter was trained on; this is to be verified on the maintainer's PC with the chosen toolchain
before S5 is designed in detail. On the maintainer's PC (AMD RX 7900 XT, Windows) training would run under Linux or WSL2
with ROCm; the Windows host Ollama serves the result. No dependency is added by this document.

## 6. Limitations and known risks

- **Volunteer hardware is uneven.** QLoRA on a 7B model needs roughly 8 to 12 GB of GPU memory; CPU-only nodes can run
  idle evaluation jobs but not useful training. The gateway only sends `train` to nodes that report enough VRAM.
- **Small data.** One operator's accepted runs are few. Distillation pairs from a larger network model are the realistic
  data source, and they need that larger model to be reachable and licensed for it.
- **Gains are per task type.** An adapter that raises the tool-call score may not change reasoning depth (the scorecard
  numbers show 1B models stay weak with every help).
- **Records can be stale.** A recipe for one toolkit version may fail after an upgrade; evidence counts decay and a record
  with falling evidence is dropped.
- **No cross-operator learning in v1.** Level C is where "the whole network" trains together, and it is the part that
  cannot be made safe with today's defences. Level A gives the network shared *strategies* without it.
- **Energy and wear.** Idle training is not free for the operator; the defaults (windows, battery, daily minutes) exist so a
  node owner decides how much.

## 7. Troubleshooting (target)

| Symptom | Cause | Fix |
|---|---|---|
| node never reports `idle_ready` | `windows` exclude the current time, battery unknown, GPU util not reported and a model is loaded | check `GET /status` on the node for `idle_blocked_by` |
| `eval_job` refused with `permission_denied` | `self_training.enabled` false or kind not in `kinds` | opt in on the node |
| no score ever appears, counter `sent` stays 0 | the gateway has `GATEWAY_SELF_TRAINING` off or is paused; the node is not routed, did not list `eval`, is below `GATEWAY_SELF_TRAINING_SCORE_TRUST`, has no model loaded, or never reports `idle_ready` | `GET /v1/experimental/self-training` (`paused`, `score_trust`), then the node's `/status` (`idle_blocked_by`) |
| node shows `battery_unknown` forever | the node cannot read the power source: a container without `/sys/class/power_supply`, macOS, or the TypeScript node on Windows (it reads the power source on Linux only) | on a machine that has no battery, set `never_on_battery: false`; on a Windows laptop use the Go, Python, Rust or C++ node |
| a desktop showed `on_battery` although it has no battery | a wireless mouse or keyboard lists its own battery in `/sys/class/power_supply`; node versions before 2026-11-11 counted it | update the node (Go or Python); peripheral batteries are ignored now |
| the node refuses to start with `self_training.windows: ... is not HH:MM` | a window is not two times of exactly two digits each, such as `9:00-17:00` or `+1:00-02:00` | write `09:00-17:00` |
| node shows `gpu_unknown_model_loaded` forever | the host reports no GPU figure (CPU-only node, missing vendor tool) and a model is loaded, so the node cannot tell whether someone is using it | set `allow_gpu_with_loaded_models: true` on a node where nothing else uses the model; in Docker, `P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS=1` |
| a node container exits 2 with `P2P_NODE_SELF_TRAINING_* settings need P2P_NODE_SELF_TRAINING=1` | a cap was set (for example in `.env`) while the switch is off | set `P2P_NODE_SELF_TRAINING=1`, or remove the cap |
| counter `refused` grows, results `not_idle` or `model_not_loaded` | the node stopped being idle, or unloaded the model, between its heartbeat and the job | nothing: the gateway waits five minutes and asks again |
| counter `aborted` grows | real work or a lost idle condition stopped the eval (`preempted`, `idle_lost`, `model_unloaded`) | expected on a busy node; widen `windows` or raise `max_minutes_per_day` only if you want more coverage |
| counter `invalid` grows | a node returned a result that does not match the job, or its trust level changed while it worked | look at the node; a healthy node never does this |
| no foreign records appear on a member (`?origin=foreign` stays empty) | one of the three switches is off (sender `GATEWAY_EXPERIENCE_SHARE`, hub `GATEWAY_FEDERATION_HUB_EXPERIENCE`, receiver `GATEWAY_EXPERIENCE_ACCEPT_TRUST=none`); the sender is a `public` member and the receiver accepts `trusted`; or a member is not approved yet | member log: `experience_unavailable` (the hub does not relay) or `experience_received` with `below_trust`; hub: counters `experience_in`, `experience_out` in `GET /v1/admin/federation/members` |
| a member's own records do not leave (`experience_shared` stays 0) | the store is empty or holds only facts; the labels do not fit the grammar; the first try was refused (not approved, rate limit) and the next comes a minute later | `GET /v1/experimental/experience` on the sender; wait for the next round (10 minutes) |
| counter `experience_refused` grows | records do not pass the wire check on the hub or the receiver, usually a tool the older gateway does not know; or they are below the receiver's accept level | update the older gateway, or leave it: refused records are dropped and nothing else happens |
| you no longer want one origin's records | | `DELETE /v1/experimental/experience/origin/{m-<12 hex>}` (admin); set `GATEWAY_EXPERIENCE_ACCEPT_TRUST=none` to stop receiving |
| adapter gate `regression` | scorecard dropped with the adapter | the adapter is not published; inspect the dossier; try a smaller rank or more data |
| train job `preempt_timeout` | trainer did not stop in `preempt_s` | lower `checkpoint_s`; the node already killed it |

## 8. Method survey

What is popular, publicly known and efficient, and how each fits a network of volunteer Ollama nodes. Titles were
confirmed by search on 2026-11-11; papers were not re-read for numbers, so none are quoted.

| Method | Public reference | Fit here | Level |
|---|---|---|---|
| **LoRA / QLoRA** adapters (low-rank updates, 4-bit base for QLoRA; DoRA as a variant) | Hu et al. 2021 (LoRA); Dettmers et al. 2023 (QLoRA) | the only training that fits consumer GPUs for 3B to 14B models; adapters are small files, easy to sign, hash and catalog; served by Ollama `ADAPTER` | B |
| **Distillation / synthetic data** (a larger model answers, the small one learns the answers that pass a check) | sequence-level KD; Self-Instruct; the "rejection sampling with a verifier" family (STaR, ReST-EM) | the network already has larger models and executable checks (acceptance checks, tests, scorecard) that act as the verifier; the best data source for B | A (as examples), B |
| **Self-play / self-refinement** (SPIN, Self-Rewarding LMs) | Chen et al. 2024; Yuan et al. 2024 | needs a reliable judge; here the judge should be the sandbox check, not another model, so it reduces to the row above | B |
| **RL with verifiable rewards** (GRPO-style; decentralized in INTELLECT-2 with TOPLOC inference verification) | DeepSeek-R1 (GRPO); Prime Intellect, INTELLECT-2 (arXiv 2505.07291) | the pattern (rollouts on untrusted workers, verified, learner elsewhere) is the right shape for level C later; full RL of a base model is beyond volunteer nodes today | C |
| **Low-communication data-parallel training** (DiLoCo / OpenDiLoCo: local steps, rare synchronisation) | Douillard et al. 2023; OpenDiLoCo (arXiv 2407.07852) | solves bandwidth, not trust: every worker is assumed honest; relevant only for a trusted cluster of one operator | C (trusted only) |
| **Federated learning of adapters** (FedAvg of LoRA, FedIT, FFA-LoRA, FLoRA) | McMahan et al. 2017 (FedAvg); later LoRA variants | the textbook answer to "train across operators without sharing data"; blocked by poisoning and verification (section 3.3) | C |
| **Byzantine-robust aggregation** (Krum, Multi-Krum, trimmed mean, median, Bulyan, FoolsGold, FLTrust, FLAME) | survey: "Defense Strategies Toward Model Poisoning Attacks in Federated Learning" (arXiv 2202.06414); SoK benchmark (arXiv 2502.03801) | necessary for C, not sufficient; each is beaten by adaptive attacks in the benchmarks | C |
| **Model merging** (model soups, TIES, DARE; merging LoRAs) | Wortsman et al. 2022; Yadav et al. 2023; Yu et al. 2023 | a cheap way to combine several operators' adapters without gradient exchange; same trust problem as averaging | C |
| **Pipeline training over volunteers** (SWARM, Petals, Hivemind) | Ryabinin et al. | serves and trains models larger than one machine; heavy dependency, assumes honest peers; not for this project now | C |
| **Experience / skill libraries** (Voyager, ExpeL, Reflexion) | Wang et al. 2023; Zhao et al. 2023; Shinn et al. 2023 | **the level A core**: store what worked as reusable text, retrieve by task; no weights; already planned as `project-memory` and reflection notes | A |
| **Routing policy learning** (RouteLLM, FrugalGPT; bandit-style selection from outcomes) | Ong et al. 2024; Chen et al. 2023 | learn "which model for which task type on which OS" from recorded pass/fail counts; `route` records are the data; a simple Thompson-sampling or windowed success rate is enough | A |
| **Retrieval instead of training** (the context pool, few-shot from stored solutions) | RAG practice | already built for project text; records extend it to strategies | A |

**Cheaper alternatives that are "just as efficient" for this project's goal** (the maintainer asked for them): level A
in full, plus idle evaluation so the router has real numbers. For 3B to 7B models the measured gain from examples and a
shortlist (73% to 90% on the scorecard for `qwen2.5:3b`) is of the size that adapter papers report, at no training cost.

## 9. Slices and the safe-now / needs-go-ahead split

| Slice | Content | Owner (proposed) | Safe to build now? |
|---|---|---|---|
| S0 | this design + ADR-023 | this thread | yes (this PR) |
| S1 | **Experience records, local** (built 2026-11-11 on the Go gateway, section 2.1a: extraction of `recipe`, `route`, `antipattern`, admin `fact`, capped store, API; S1b's opt-in prompt hint line built 2026-11-14, section 2.1c; vectors in `decentralized/protocol` still open) | this thread, with the toolkit thread's `project-memory` (item 7) and the Autopilot thread's reflection note (item 8) so there is one store, not three | **yes**: data only, no weights, no new node code |
| S2 | **Idle detection + `self_training` config + idle evaluation jobs** (S2a Go node idle detection, config, capabilities and refusal gate: built 2026-11-11; S2c `eval_job` worker in the Go node and the Go gateway's coordinator and score store: built 2026-11-11, section 2.3a; S2b: shared vectors and the Python node built 2026-11-11, section 2.3b; TypeScript node built 2026-11-11, section 2.3c; Rust node built 2026-11-12, section 2.3d; C++ node built 2026-11-12, section 2.3e; container switch `P2P_NODE_SELF_TRAINING` 2026-11-12, section 2.3f): node `self_training` block, `idle_ready` in heartbeat, `eval_job` command (scorecard and canaries at temperature 0), preemption, capabilities report; gateway stores scores per digest and environment | nodes: Go first, then the other four with shared vectors; gateway: this thread | **yes**: bounded, measurable, useful on its own; Windows battery and user-input checks need a PC run |
| S3 | **Sharing records between gateways** (built 2026-11-11 on the Go gateway, section 2.1b: member call `POST /v1/member/experience`, hub relay, signed `fed_experience` command, separate foreign store, `GATEWAY_EXPERIENCE_SHARE`, `GATEWAY_EXPERIENCE_ACCEPT_TRUST`, `GATEWAY_FEDERATION_HUB_EXPERIENCE`; per-project `share_experience` switch S3b built 2026-11-12; not built: the `offers_experience` advert flag, the other three gateways) | this thread | **yes**, built; accepting `public` records is the receiver's own choice (default `none`) |
| S4 | **Router policy from records**: escalation and first-choice model per task type and environment from `route` records and idle-eval scores | Autopilot thread (owns escalation, item 9) | **yes** once S1/S2 produce data |
| S5 | **Local adapters**: trainer sidecar image with `cpu`, `cuda`, `rocm` (later `mlx`) backends (section 2.4.1), `train_job`, dataset builder with `allow_training_data`, eval gate on a second node, adapter dossier, catalog entry via `prepare_model`, rollback | this thread, images thread for the trainer image | **stays design** (maintainer 2026-11-11: safe parts only for now); the backend requirements are recorded in 2.4.1 for when it is asked for |
| S6 | **Cross-operator adapter exchange** with robust aggregation | none yet | **not proposed**; revisit after public-network reputation is built and the maintainer asks |

S1 and S2 can run as parallel PRs. Each slice ends with tests (vectors shared across the five nodes where node code
changes), docs, CHANGELOG and SECURITY-LOG entries, and a PC batch entry for anything Windows-specific.

## 10. Open questions (recommended answer applied meanwhile)

| # | Question | Recommended (applied) |
|---|---|---|
| Q1 | Should a model be allowed to write `fact` records directly? | **No**: it proposes, a person accepts (as Auto Improve proposals). |
| Q2 | Default trust for accepting records from other gateways? | **`trusted`**; `public` refused until reputation and quarantine are built. |
| Q3 | Should idle evaluation run on `public` nodes? | **Yes** (it is free canary coverage), but their scores never influence routing by default. |
| Q4 | Which trainer toolchain for S5? | **Decide at S5** after one manual run on the PC (PEFT or Unsloth under WSL2/ROCm); no image until then. |
| Q5 | Should datasets ever include prompts from users of the gateway? | **No**: only agent-run and mission steps of projects with `allow_training_data`, and distillation pairs. |
| Q6 | One experience store or three (project-memory, reflection notes, records)? | **One store, one schema** (this page); the other two threads' items become producers. |

## 11. Tests and verification plan

- Vectors for record canonicalisation, signing, expiry and refusal (unknown field, oversize, wrong trust) shared by the
  TypeScript library and every node and gateway that parses records.
- Gateway unit tests: extraction from recorded event logs (fixtures from real Autopilot runs with contents stripped),
  secret filter refuses a record with a token-shaped string, store caps, prompt placement never in the system message.
- Node tests: idle state machine (each blocking condition), preemption kills the worker within `preempt_s`, capabilities
  report, `eval_job` refused when not opted in; Windows battery and `GetLastInputInfo` in the PC batch.
- Security tests: a record containing an instruction is delivered as untrusted text and a run's acceptance checks still
  run (T1); replayed and expired records refused (T2); a `public` record refused at the default filter (T2).
- Not before S5: training runs, adapter gate, catalog round-trip with `ADAPTER`.

## 12. Test evidence

| Slice | Run | Result |
|---|---|---|
| S2a Go node (#296) | `go vet` (linux, `GOOS=windows`), `go test ./internal/node -race -count=1`, cloud, 2026-11-11 before the HistoryTest archive existed; not archived. **Correction (2026-11-11):** the Windows vet was run before `selftrain_test.go` existed, so it did not cover the test files; with that file the test package did not compile for Windows. Fixed and checked in the S2c rows below. | ok on Linux; the Windows claim covered the product code only |
| S1 Go gateway | [HistoryTest/runs/2026-11-11_091545Z_gateway_c27fda6](../../HistoryTest/runs/2026-11-11_091545Z_gateway_c27fda6/RUN.md): `go test ./... -race -count=1`, cloud | pass (4 packages, 0 failed, 1 skipped) |
| S2c Go node | [HistoryTest/runs/2026-11-11_140901Z_node-go_200aa36](../../HistoryTest/runs/2026-11-11_140901Z_node-go_200aa36/RUN.md): `go test ./... -race -count=1`, cloud | pass (2 packages with tests, 0 failed) |
| S2c Go node, Windows compile | [HistoryTest/runs/2026-11-11_141255Z_node-go_200aa36](../../HistoryTest/runs/2026-11-11_141255Z_node-go_200aa36/RUN.md): `GOOS=windows go vet ./...`, cloud (type-checks the package with its test files for Windows; runs nothing on Windows) | pass |
| S2c Go gateway | [HistoryTest/runs/2026-11-11_140944Z_gateway_200aa36](../../HistoryTest/runs/2026-11-11_140944Z_gateway_200aa36/RUN.md): `go test ./... -race -count=1`, cloud | pass (4 packages, 0 failed, 1 skipped) |
| S2c end to end | [HistoryTest/runs/2026-11-11_141132Z_selftrain_200aa36](../../HistoryTest/runs/2026-11-11_141132Z_selftrain_200aa36/RUN.md): `python3 scripts/selftrain_e2e.py`, real Go gateway and real Go node as native processes with the mock Ollama, cloud | pass (18 of 18 checks) |
| S2c after merging main | [HistoryTest/runs/2026-11-11_141410Z_node-go_ef1aecc](../../HistoryTest/runs/2026-11-11_141410Z_node-go_ef1aecc/RUN.md) (Go node suite) and [HistoryTest/runs/2026-11-11_141441Z_gateway_ef1aecc](../../HistoryTest/runs/2026-11-11_141441Z_gateway_ef1aecc/RUN.md) (Go gateway suite), cloud, on the merge of main into the branch | pass (0 failed in both) |
| S3 Go gateway | [HistoryTest/runs/2026-11-11_144844Z_gateway_ca68b30](../../HistoryTest/runs/2026-11-11_144844Z_gateway_ca68b30/RUN.md): `go test ./... -race -count=1`, cloud | pass (4 packages, 0 failed, 1 skipped) |
| S3 experience tests by name | [HistoryTest/runs/2026-11-11_145044Z_gateway_ca68b30](../../HistoryTest/runs/2026-11-11_145044Z_gateway_ca68b30/RUN.md): `go test ./internal/gateway -race -count=1 -v -run 'ParseSharedRecord\|Experience'`, cloud; a real hub and real member gateways in one process over loopback TLS | pass (17 tests, 13 of them new in S3) |
| S3 Go gateway, Windows compile | [HistoryTest/runs/2026-11-11_145048Z_gateway_ca68b30](../../HistoryTest/runs/2026-11-11_145048Z_gateway_ca68b30/RUN.md): `GOOS=windows go vet ./...`, cloud (type-checks code and tests for Windows; runs nothing on Windows) | pass |
| S3 after merging main | [HistoryTest/runs/2026-11-11_145225Z_gateway_68e1c91](../../HistoryTest/runs/2026-11-11_145225Z_gateway_68e1c91/RUN.md): `go test ./... -race -count=1`, cloud, on the merge of main into the branch | pass (4 packages, 0 failed, 1 skipped) |
| S2b Python node | [HistoryTest/runs/2026-11-11_191837Z_node-python_38347ab](../../HistoryTest/runs/2026-11-11_191837Z_node-python_38347ab/RUN.md): `python -m pytest -q tests`, cloud; includes the 238 shared `self_training` cases and the node against mock gateway and mock Ollama | pass (772 passed, 6 skipped, 0 failed) |
| S2b Go node on the shared cases | [HistoryTest/runs/2026-11-11_192018Z_node-go_38347ab](../../HistoryTest/runs/2026-11-11_192018Z_node-go_38347ab/RUN.md): `go test ./... -race -count=1`, cloud | pass (4 packages with tests, 0 failed) |
| S2b Go node, Windows compile | [HistoryTest/runs/2026-11-11_192106Z_node-go_38347ab](../../HistoryTest/runs/2026-11-11_192106Z_node-go_38347ab/RUN.md): `GOOS=windows go vet ./...`, cloud (type-check only; runs nothing on Windows) | pass |
| S2b end to end, Python node | [HistoryTest/runs/2026-11-11_192107Z_selftrain_38347ab](../../HistoryTest/runs/2026-11-11_192107Z_selftrain_38347ab/RUN.md): `python3 scripts/selftrain_e2e.py --node python`, real Go gateway and real Python node with the mock Ollama, cloud | pass (18 of 18 checks) |
| S2b end to end, Go node | [HistoryTest/runs/2026-11-11_192223Z_selftrain_38347ab](../../HistoryTest/runs/2026-11-11_192223Z_selftrain_38347ab/RUN.md): `python3 scripts/selftrain_e2e.py`, cloud | pass (18 of 18 checks) |
| S2b TypeScript node | [HistoryTest/runs/2026-11-11_194614Z_node-typescript_2d18b56](../../HistoryTest/runs/2026-11-11_194614Z_node-typescript_2d18b56/RUN.md): `npm test`, cloud; includes the 238 shared `self_training` cases and the node against mock gateway and mock Ollama | pass (261 tests: 257 passed, 4 skipped, 0 failed) |
| S2b end to end, TypeScript node | [HistoryTest/runs/2026-11-11_194627Z_selftrain_2d18b56](../../HistoryTest/runs/2026-11-11_194627Z_selftrain_2d18b56/RUN.md): `python3 scripts/selftrain_e2e.py --node typescript`, real Go gateway and real TypeScript node with the mock Ollama, cloud | pass (18 of 18 checks) |
| S2b end to end after the script change, Go and Python nodes | [HistoryTest/runs/2026-11-11_194741Z_selftrain_2d18b56](../../HistoryTest/runs/2026-11-11_194741Z_selftrain_2d18b56/RUN.md) (Go node) and [HistoryTest/runs/2026-11-11_194852Z_selftrain_2d18b56](../../HistoryTest/runs/2026-11-11_194852Z_selftrain_2d18b56/RUN.md) (Python node), cloud | pass (18 of 18 checks each) |
| S2b TypeScript node after merging main | [HistoryTest/runs/2026-11-11_195128Z_node-typescript_c88a7ca](../../HistoryTest/runs/2026-11-11_195128Z_node-typescript_c88a7ca/RUN.md): `npm test`, cloud, on the merge of main into the branch (main had changed the node's discovery code) | pass (261 tests: 257 passed, 4 skipped, 0 failed) |
| S2b Rust node | [HistoryTest/runs/2026-11-12_001044Z_node-rust_a7228ca](../../HistoryTest/runs/2026-11-12_001044Z_node-rust_a7228ca/RUN.md): `cargo test --locked`, cloud, on the merge of main into the branch; includes the 238 shared `self_training` cases and the node against mock gateway and mock Ollama | pass (142 passed, 0 failed) |
| S2b end to end, Rust node | [HistoryTest/runs/2026-11-12_000827Z_selftrain_a7228ca](../../HistoryTest/runs/2026-11-12_000827Z_selftrain_a7228ca/RUN.md): `python3 scripts/selftrain_e2e.py --node rust`, real Go gateway and real Rust node with the mock Ollama, cloud | pass (18 of 18 checks) |
| S2b Rust node, Windows compile | [HistoryTest/runs/2026-11-12_001119Z_node-rust_a7228ca](../../HistoryTest/runs/2026-11-12_001119Z_node-rust_a7228ca/RUN.md): `cargo check` and `cargo clippy --all-targets` for `x86_64-pc-windows-gnu`, cloud (type-checks the Windows calls and the tests; runs nothing on Windows) | pass (no warning in the new files) |
| S2b Rust node, deliberate faults | [HistoryTest/runs/2026-11-12_001223Z_node-rust_a7228ca](../../HistoryTest/runs/2026-11-12_001223Z_node-rust_a7228ca/RUN.md): 24 faults put in one at a time, cloud | pass (24 of 24 caught); the first run before two tests were added, [HistoryTest/runs/2026-11-11_235914Z_node-rust_1fef64c](../../HistoryTest/runs/2026-11-11_235914Z_node-rust_1fef64c/RUN.md), caught 22 (partial) |
| S2b Rust node, dependencies | [HistoryTest/runs/2026-11-12_001200Z_node-rust_a7228ca](../../HistoryTest/runs/2026-11-12_001200Z_node-rust_a7228ca/RUN.md): `cargo audit` (RustSec, 1458 advisories), cloud | pass (no advisory for the 139 locked crates) |
| S2b end to end after the script change, Go node | [HistoryTest/runs/2026-11-12_001655Z_selftrain_a7228ca](../../HistoryTest/runs/2026-11-12_001655Z_selftrain_a7228ca/RUN.md): `python3 scripts/selftrain_e2e.py`, cloud | pass (18 of 18 checks) |
| S2b C++ node | [HistoryTest/runs/2026-11-12_010344Z_node-cpp_11ae2e5](../../HistoryTest/runs/2026-11-12_010344Z_node-cpp_11ae2e5/RUN.md): `p2pnode_tests`, cloud, on the merge of main into the branch; includes the 238 shared `self_training` cases and the node against mock gateway and mock Ollama | pass (118 passed, 0 failed) |
| S2b end to end, C++ node | [HistoryTest/runs/2026-11-12_010435Z_selftrain_11ae2e5](../../HistoryTest/runs/2026-11-12_010435Z_selftrain_11ae2e5/RUN.md): `python3 scripts/selftrain_e2e.py --node cpp --cpp-bin ...`, real Go gateway and real C++ node with the mock Ollama, cloud | pass (18 of 18 checks) |
| S2b C++ node, Windows compile | [HistoryTest/runs/2026-11-12_010435Z_node-cpp_11ae2e5](../../HistoryTest/runs/2026-11-12_010435Z_node-cpp_11ae2e5/RUN.md): node and tests cross-compiled for Windows x86_64 with MinGW-w64, cloud (compiles and links the Windows calls; runs nothing on Windows) | pass (no warning) |
| S2b C++ node, deliberate faults | [HistoryTest/runs/2026-11-12_010622Z_node-cpp_11ae2e5](../../HistoryTest/runs/2026-11-12_010622Z_node-cpp_11ae2e5/RUN.md): 26 faults put in one at a time, cloud | pass (26 of 26 caught); the first run, [HistoryTest/runs/2026-11-12_004442Z_node-cpp_a49cf8e](../../HistoryTest/runs/2026-11-12_004442Z_node-cpp_a49cf8e/RUN.md), caught 18 of 26 and found the test fault described in section 2.3e (verdict fail) |
| S2b container switch | [2026-11-12_012743Z_deploy_b8dcffa](../../HistoryTest/runs/2026-11-12_012743Z_deploy_b8dcffa/RUN.md): `python3 -I scripts/test_node_entrypoint.py`, cloud (dash) | pass (8 of 8) |
| S2b container switch, deliberate faults | [2026-11-12_012745Z_deploy_b8dcffa](../../HistoryTest/runs/2026-11-12_012745Z_deploy_b8dcffa/RUN.md): 9 faults in the new entrypoint section, one at a time, cloud | pass (9 of 9 caught) |
| S2b container switch, Compose files | [2026-11-12_012802Z_deploy_b8dcffa](../../HistoryTest/runs/2026-11-12_012802Z_deploy_b8dcffa/RUN.md): `scripts/compose-hardening-check.py --placeholders` on the three changed files, cloud | pass |
| S2b end to end, Windows changes to the script | [2026-11-12_014244Z_selftrain_71bdb34](../../HistoryTest/runs/2026-11-12_014244Z_selftrain_71bdb34/RUN.md): `scripts/selftrain_e2e.py` (Go node) after the Windows changes, cloud (Linux; the Windows branches run in PC batch st2) | pass (18 of 18) |
| Rust and C++ hardware tool time limit | [2026-11-12_015711Z_node-rust_558627b](../../HistoryTest/runs/2026-11-12_015711Z_node-rust_558627b/RUN.md) (Rust 150 tests), [2026-11-12_015723Z_node-cpp_558627b](../../HistoryTest/runs/2026-11-12_015723Z_node-cpp_558627b/RUN.md) (C++ 129 tests), [2026-11-12_015853Z_node_558627b](../../HistoryTest/runs/2026-11-12_015853Z_node_558627b/RUN.md) (12 of 12 faults), [2026-11-12_015813Z_node-rust_558627b](../../HistoryTest/runs/2026-11-12_015813Z_node-rust_558627b/RUN.md) and [2026-11-12_015813Z_node-cpp_558627b](../../HistoryTest/runs/2026-11-12_015813Z_node-cpp_558627b/RUN.md) (Windows builds), cloud | pass |
| S3b per-project `share_experience` | [2026-11-12_022412Z_gateway_ddf22cc](../../HistoryTest/runs/2026-11-12_022412Z_gateway_ddf22cc/RUN.md) (Go gateway, `-race`), [2026-11-12_022245Z_gateway_ddf22cc](../../HistoryTest/runs/2026-11-12_022245Z_gateway_ddf22cc/RUN.md) (7 of 7 faults), [2026-11-12_022339Z_web_ddf22cc](../../HistoryTest/runs/2026-11-12_022339Z_web_ddf22cc/RUN.md) and [2026-11-12_022343Z_web_ddf22cc](../../HistoryTest/runs/2026-11-12_022343Z_web_ddf22cc/RUN.md) (web app), cloud | pass |
| Windows PC batch st1 (main a0f953a) | [2026-11-12_044744Z_selftrain_a0f953a](../../HistoryTest/runs/2026-11-12_044744Z_selftrain_a0f953a/RUN.md): unit tests of all five nodes and the Go gateway, C++ build with its pinned downloads, the old end to end, Windows | fail: the stop fault in the Python, Rust and C++ nodes and the Python clock (section 2.3g); the end to end of the old script could not start the mock (expected, fixed by #345) |
| Windows PC batch st2 (main 409c2c6) | [2026-11-12_045648Z_selftrain_409c2c6](../../HistoryTest/runs/2026-11-12_045648Z_selftrain_409c2c6/RUN.md): end to end of all five nodes, Windows | partial: TypeScript and C++ 17 of 17; Rust 16 of 17, Go and Python 4 of 6 (most likely the PC in use, section 2.3g) |
| Windows PC batch st3 (main e8686af) | [2026-11-12_050850Z_selftrain_e8686af](../../HistoryTest/runs/2026-11-12_050850Z_selftrain_e8686af/RUN.md): Rust and C++ node tests with the tool time limit, Windows | partial: the tool tests pass; the same two stop tests fail in each node |
| Windows stop fix, cloud (cf21b57) | [2026-11-12_054133Z_node-python_cf21b57](../../HistoryTest/runs/2026-11-12_054133Z_node-python_cf21b57/RUN.md) (Python 776 passed), [2026-11-12_054308Z_node-rust_cf21b57](../../HistoryTest/runs/2026-11-12_054308Z_node-rust_cf21b57/RUN.md) (Rust 150), [2026-11-12_054320Z_node-cpp_cf21b57](../../HistoryTest/runs/2026-11-12_054320Z_node-cpp_cf21b57/RUN.md) (C++ 130), [2026-11-12_054358Z_node-cpp_cf21b57](../../HistoryTest/runs/2026-11-12_054358Z_node-cpp_cf21b57/RUN.md) and [2026-11-12_054358Z_node-rust_cf21b57](../../HistoryTest/runs/2026-11-12_054358Z_node-rust_cf21b57/RUN.md) (Windows builds), [2026-11-12_054359Z_node_cf21b57](../../HistoryTest/runs/2026-11-12_054359Z_node_cf21b57/RUN.md) (5 of 5 faults caught), end to end [2026-11-12_054444Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054444Z_selftrain_cf21b57/RUN.md) (Go), [2026-11-12_054603Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054603Z_selftrain_cf21b57/RUN.md) (Python), [2026-11-12_054714Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054714Z_selftrain_cf21b57/RUN.md) (TypeScript), [2026-11-12_054826Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054826Z_selftrain_cf21b57/RUN.md) (Rust), [2026-11-12_054938Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054938Z_selftrain_cf21b57/RUN.md) (C++), 18 of 18 each | pass |
| Windows stop fix, PC batch st4 (cf21b57) | [2026-11-12_054001Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054001Z_selftrain_cf21b57/RUN.md) (Python 762 passed, Rust 139, C++ 112 of 112) and [2026-11-12_054442Z_selftrain_cf21b57](../../HistoryTest/runs/2026-11-12_054442Z_selftrain_cf21b57/RUN.md) (end to end, all five nodes 17 passed, 1 skipped each), Windows | pass |
| `selftrain_e2e.py` real-model mode, cloud (9cfee57) | [2026-11-14_122626Z_selftrain_9cfee57](../../HistoryTest/runs/2026-11-14_122626Z_selftrain_9cfee57/RUN.md): nine refusal cases of `--ollama-url`/`--model`, then the Go and the Python node against an Ollama stand-in that starts with the model unloaded (the script loads it and unloads it again); [2026-11-14_122856Z_selftrain_9cfee57](../../HistoryTest/runs/2026-11-14_122856Z_selftrain_9cfee57/RUN.md): default mock mode, Go node | pass (13 of 13; each node 17 passed, 1 skipped); pass (18 of 18). No real model yet: that run is queued for the PC |
| S1b experience hints, cloud (cab341c) | [2026-11-14_123653Z_gateway_cab341c](../../HistoryTest/runs/2026-11-14_123653Z_gateway_cab341c/RUN.md): `go vet ./...` and `go test -race -count=1 ./...` of the Go gateway with the new hint tests; [2026-11-14_123930Z_gateway_cab341c](../../HistoryTest/runs/2026-11-14_123930Z_gateway_cab341c/RUN.md): five deliberate faults in `experience_hints.go` (off switch, origin trust, evidence threshold, tool allow-list, own records only) | pass (4 of 4 packages); pass (5 of 5 faults caught). After merging main: [2026-11-14_124053Z_gateway_3d23156](../../HistoryTest/runs/2026-11-14_124053Z_gateway_3d23156/RUN.md), pass (4 of 4 packages) |
| Windows PC batch st5 (e60e0de) | [2026-11-14_190938Z_selftrain_e60e0de](../../HistoryTest/runs/2026-11-14_190938Z_selftrain_e60e0de/RUN.md): real model qwen2.5:3b (Go, Python), TypeScript `--expect-blocked battery_unknown`, Go and Python `--expect-blocked user_input` with real mouse input, mock control | partial: every node behaved as expected; 5 failed lines are one over-strict script check (fixed, re-run queued as st5b). The earlier record [2026-11-14_190906Z_selftrain_e60e0de](../../HistoryTest/runs/2026-11-14_190906Z_selftrain_e60e0de/RUN.md) is invalid (logs missing) |
| Windows PC batch st5b (10fdd6b) | [2026-11-14_191935Z_selftrain_10fdd6b](../../HistoryTest/runs/2026-11-14_191935Z_selftrain_10fdd6b/RUN.md): mock control (Go), TypeScript `--expect-blocked battery_unknown`, Go and Python `--expect-blocked user_input` with real mouse input, real model qwen2.5:3b (Go, Python) | partial: 70 passed, 0 failed, 5 skipped; the Docker step did not start (a `--report`/`--logs` argument bug in `scripts/p2p.py`, fixed in 97df769) |
| Windows PC batch st5c, Docker (97df769) | [2026-11-14_193553Z_selftrain_97df769](../../HistoryTest/runs/2026-11-14_193553Z_selftrain_97df769/RUN.md): `scripts/p2p.py docker-selftrain`, both node containers opted in through `P2P_NODE_SELF_TRAINING=1`, Docker Desktop (WSL2) | pass (9 of 9, 89 s) |
| Idle-lost mode, cloud (8eac299, 774cbca, 6af7f1f) | [2026-11-15_030425Z_selftrain_8eac299](../../HistoryTest/runs/2026-11-15_030425Z_selftrain_8eac299/RUN.md): `selftrain_e2e.py --expect-idle-lost window` for Go, Python, Rust and TypeScript (the node's time window closes mid-eval); [2026-11-15_030425Z_selftrain_774cbca](../../HistoryTest/runs/2026-11-15_030425Z_selftrain_774cbca/RUN.md): TypeScript under full CPU load; [2026-11-15_032350Z_selftrain_6af7f1f](../../HistoryTest/runs/2026-11-15_032350Z_selftrain_6af7f1f/RUN.md): Go and Python after the timing fixes | partial, 93 passed, 1 failed (TypeScript's first status under load, fixed); pass 13 of 13; pass 26 of 26 |
| Windows PC batch st6 (8eac299) | [2026-11-15_025447Z_selftrain_8eac299](../../HistoryTest/runs/2026-11-15_025447Z_selftrain_8eac299/RUN.md): idle-lost mode, window for all five nodes, user_input (a zero-pixel mouse move through the Windows API) for Go and Python | partial: every node stopped the eval with `aborted` / `idle_lost` and stored no score; 90 passed, 4 failed, all four check timing in the script (fixed, rerun as st6b) |
| Windows PC batch st6b (fc9727a) | [2026-11-15_032329Z_selftrain_fc9727a](../../HistoryTest/runs/2026-11-15_032329Z_selftrain_fc9727a/RUN.md): the four st6 misses again with the fixed script (window: Go, Python, Rust; user_input: Go then Python) | pass (68 of 68) |

Tested on the PC in batch st5 (2026-11-14, [2026-11-14_190938Z_selftrain_e60e0de](../../HistoryTest/runs/2026-11-14_190938Z_selftrain_e60e0de/RUN.md)): a real model
(qwen2.5:3b in the host Ollama, GPU) answering the eval through the Go and the Python node, 4 of 8 passed, the model
unloaded afterwards; the TypeScript node with the default battery rule held by `battery_unknown`; real Windows input
(SendInput) holding the Go and the Python node in `user_input`, with no eval sent. Batch st5b repeated these with the fixed
script check (70 passed, 0 failed), and st5c ran the node containers with the switch on (`scripts/p2p.py
docker-selftrain`, 9 of 9). A reading that turns false while an eval runs was tested in batch st6 (2026-11-15): with the time window
closing mid-eval, all five nodes stopped the eval with `idle_lost` within the probe interval, and with a real mouse
move the Go and the Python node stopped it about 4 s later; the gateway counted each as aborted and stored no score;
batch st6b repeated the four runs whose checks had missed on timing, 68 of 68.
Not tested yet: the nodes on macOS; busybox. The C++ build that downloads its four pinned dependencies ran on the PC (batches st1 to st4). For S3: a hub and two member gateways as separate containers over
TLS, records produced by real Autopilot missions, and the Windows test run. These are queued for the PC batch.

## Sources

Confirmed by web search on 2026-11-11 (titles only): Ollama import documentation (Modelfile `ADAPTER`,
<https://docs.ollama.com/import.md>); INTELLECT-2 (<https://arxiv.org/abs/2505.07291>); OpenDiLoCo
(<https://arxiv.org/abs/2407.07852>); "Defense Strategies Toward Model Poisoning Attacks in Federated Learning: A Survey"
(<https://arxiv.org/abs/2202.06414>); "SoK: Benchmarking Poisoning Attacks and Defenses in Federated Learning"
(<https://arxiv.org/abs/2502.03801>). The remaining rows of section 8 name widely cited methods from the author's knowledge
up to mid-2026 and were not re-fetched.

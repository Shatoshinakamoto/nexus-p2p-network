# 08 · The private master's web frontend and the routing studio

<!--
  Purpose: design the master's web frontend (private repository, ADR-043 proposal) as one workspace that takes the
  best ideas of today's AI apps, with plan and prompt visualisation, goals/tasks/roadmaps (FocusQueue-inspired),
  and an advanced routing configuration: NEXUS with or without dynamic slicing, NEXUS proxy, Ollama, multi-Ollama
  plus NEXUS and every combination; till-solved routing, the original tier routing up to tier-4 apex clusters,
  ladder climbing, up/down ladders, all customisable.
  Part of the Brainstormed.md notebook.
  Trust boundaries touched (when built): browser <-> private frontend (admin auth), frontend server -> master
  gateway API (server-side only), routing profiles stored on gateways (validated input).
  Status: brainstorm 2026-12-03, proposed ADR-045 (routing profiles; the UI itself is private). Nothing built.
-->

## 1. Feature synthesis

The table names feature *patterns* these products are known for, as inspiration. Nothing is copied, and no product
endorses P2P-AI. Product names are trademarks of their owners.

| Pattern | Seen in (examples) | The private master repository version |
|---|---|---|
| Projects with their own files, instructions and memory | ChatGPT Projects, Claude Projects | Project = gateway project (workspace, context pool, experience store); per-project routing profile |
| Side-by-side artifact or canvas next to the chat | Claude artifacts, ChatGPT canvas | Right pane shows the artifact: diff, file, plan graph, test report, rendered page |
| Prompt playground with parameters, model compare, structured output | Google AI Studio | **Compare** mode: one prompt fanned out to 2–4 routing profiles, side by side with tokens, latency and cost |
| Agent manager across many tasks; artifacts such as task lists, plans and walkthroughs that you review | Google Antigravity | **Mission control**: every run as a card with its plan, step, node and tier; review artifacts before applying |
| Parallel cloud tasks, each with a diff to review and a pull request | OpenAI Codex | Each task gets its own workspace copy (FocusQueue worktree idea) and ends in a reviewable diff or pull request |
| MCP tools and local integrations | Claude Desktop, Hermes Agent | Toolkits (ADR-019) and node-side MCP; the UI shows which node ran which tool |
| Persistent skills and memory; chat from messaging apps | Hermes Agent, OpenClaw | Experience-store recipes as "skills"; optional messaging bridges later (outside this page) |
| Real-time search and a fast model for quick answers | Grok | Ladder rung 0 for quick answers; web tools node (`internet tools` option) |
| One central plan per task, task queue with priority and status, Today's Focus, clean finish | FocusQueue (credited) | Goals → milestones → tasks → agents, with the central plan every agent reads ([03](03-mid-prompt-and-long-horizon-agents.md) MP-3) |

## 2. Layout

```
┌──────────────┬───────────────────────────────────────────────┬──────────────────────┐
│ Goals        │  Conversation / Mission control               │ Inspector            │
│  ▸ Goal      │  ┌─────────────────────────────────────────┐  │  Routing profile ▾   │
│   ▸ Milestone│  │ plan graph (live)                       │  │  Ladder: climb 0→3   │
│    • Task ●  │  │  [plan]→[act]→[verify ✓]→[act]→…        │  │  Engines: nexus+oll. │
│    • Task ○  │  └─────────────────────────────────────────┘  │  Budget 40k tok/5min │
│ Today's Focus│  messages, tool calls, injected corrections   │  Why this node?      │
│ Projects     │  [steer: ⏎ now | at sentence | after answer]  │  (scheduler Explain) │
│ Nodes/Shards │                                               │  Tokens / cost / time│
└──────────────┴───────────────────────────────────────────────┴──────────────────────┘
```

* **The plan graph is live.** Nodes are plan steps, colour shows state, and a step can be clicked to see the prompt,
  the working set (which files, how many tokens), the node, the tier and the verifier result.
* **The prompt anatomy view.** A stacked bar shows the [03](03-mid-prompt-and-long-horizon-agents.md) MP-1 budget:
  system, tools, plan, map, files, notes and answer, with the tokens NEXUS saved (ToolCards and Airlock) shown as a
  hatched segment. It makes token savings visible, which matches what E2 measured.
* **Steering controls** map directly onto the MPX modes: now, at the next sentence (`boundary`), after the answer,
  and "add context", plus an "extend" button (`extend_tokens`).
* **"Why this node?"** renders the gateway's existing `ExplainKV` map: score components, exclusions and evictions.
  No new data is needed.
* **Ladder animation.** When a run climbs or descends tiers, the inspector shows the rung, the reason (verifier
  failed, low confidence, timeout) and the cost so far.

## 3. Goals, tasks and roadmaps

* **Hierarchy.** Goal → milestones → tasks → agents. Each task has priority, status, a what/why/how summary, the
  agents on it, evidence links and a central plan.
* **Today's Focus** sorts recent work first, then by priority. FocusQueue does the same.
* **Roadmap view.** A timeline of milestones (Gantt) built from task estimates and from measured throughput:
  tokens per hour per shard ([05](05-auto-clustering.md)).
* **Sync.** Boards are L3 CRDT documents ([07](07-tool-only-nodes-and-sync.md)), so the IDE, the desktop app and the
  web frontend edit the same board.
* **Clean finish.** Completing a task archives unmerged work, drops node copies and records a `recipe`.

## 4. The routing studio

### 4.1 Engine combinations

A routing profile names **which engine lanes** may serve each role. Every combination is allowed, and the UI offers
presets.

| Preset | Lanes | Good for |
|---|---|---|
| `ollama` | ollama only | Lowest latency chat; parity reference |
| `nexus-proxy` | nexus-proxy in front of Ollama | Tool runs (−47 to −52 % tokens measured) with Ollama's exact answers |
| `nexus-native` | NEXUS runtime, static slices | Native MPI, hybrid long context (only for models that passed parity, or labelled experimental) |
| `nexus-native+dynamic` | NEXUS runtime with dynamic slicing (big-model slicing, re-slice between sessions) | Models larger than one node's memory |
| `nexus+proxy` | native first, proxy fallback | Long runs that sometimes hit an unproven model |
| `multi-ollama+nexus` | Several Ollama lanes + NEXUS | Councils; plan on NEXUS (steerable), act on Ollama (fast) |
| `custom` | Any subset per role (planner, worker, verifier, summariser) | Everything else |

### 4.2 Strategies

The original modes stay: `ROUTING_MODE=climb|tiered` and the per-request `X-P2P-Mode` header. Proposed strategies
add to them:

| Strategy | Behaviour | Stop rule |
|---|---|---|
| `fixed` | One tier / lane | One answer |
| `tiered` (existing) | Every lower tier writes notes (`num_predict` 128); the top tier answers | One answer |
| `climb` (existing) | Start at the smallest capable tier, move up on failure | First success or top tier |
| `till_solved` | Repeat at the current rung with feedback (test output, verifier notes); climb only after `k` failures | Verifier passes, or budget (tokens, time, cost, rounds) is spent |
| `ladder_up` | Like climb, but every rung **must** pass the verifier before the answer is accepted (no silent acceptance) | Verified success or top |
| `ladder_updown` (yo-yo) | After `s` consecutive successes at a rung, start the next task one rung **lower**; after a failure, jump up one rung (or two, after a failure on a hard task class) | Per task: verified success; per session: adapts |
| `council` | N models at once on chosen rungs; vote or judge (ADR-038 C4) | Quorum |
| `search` | ERA/PUCT tree over candidates on tools nodes ([03](03-mid-prompt-and-long-horizon-agents.md) MP-5) | Budget or verified best |

**The yo-yo is AIMD**, the rule TCP congestion control uses: increase slowly when things go well, back off fast when
they do not. Here a success makes the next task *cheaper* (one rung down) and a failure makes it *safer* (one or two
rungs up).

> **Revised in Pass 7** ([12](18-private-master-audit-and-routing-studio.md) §4, calculations.md section 17). The
> exact numbers do not support the yo-yo as a default. Its hysteresis keeps it on expensive rungs, and a failure on
> a hard task raises the start for the easy tasks that follow. On a 50/50 easy/hard stream it costs 26.5–43.1
> units per task against 22.5 for climbing from the edge. It wins only when every attempt carries a large fixed
> overhead **and** tasks come in long runs.
>
> The default is now **`climb` from `bestStart`**: the start rung is chosen per task class from the Beta
> posteriors and the measured per-attempt overhead, and in a session the previous task's class is a feature.
> That costs 22.5 / 35.2 / 66.4 at overhead 0 / 8 / 32. The studio shows the best start beside the table
> (proposed ADR-052).

**Climbing up to tier 4.** The rungs are today's `GATEWAY_CLUSTERS` tiers, plus `distributed` as the last rung:

| Rung | Cluster | Example |
|---|---|---|
| Tier 1 | edge (cpu, < 16 GB) | 1B–8B |
| Tier 2 | mid (≥ 16 GB) | 14B–32B |
| Tier 3 | apex (≥ 64 GB) | 70B class |
| Tier 4 | distributed (split or sharded models, C++ / NEXUS stages) | 100B+ split over nodes |

The ladder may skip rungs. The `start` and `max` rungs are profile fields.

### 4.3 Escalation signals

| Signal | Source | Cost |
|---|---|---|
| Verifier failed | Tests, build, schema, judge | Free if deterministic |
| Low confidence | Mean token entropy above θ ([01](01-runtime-math-and-throughput.md) RT-5; speculative cascades' deferral rule) | Needs logprobs (NEXUS runtime) |
| Tool error loop | Same tool error twice | Free |
| Timeout / no capacity | `503 no_capacity` with `Retry-After` | Free |
| Keyword-overlap recheck | `cluster-architecture.md` (≥ 15 % at tier 1, ≥ 30 % at apex) | Free; weak signal |

### 4.4 The math behind the defaults

* **Expected cost** of climbing with per-rung cost `c_i` and success probability `p_i`:
  `E[cost] = Σ_i c_i · Π_{j<i} (1 − p_j)`.
* With illustrative numbers (costs 1, 4, 16, 64; success 0.45, 0.60, 0.75, 0.90), climbing from tier 1 (row "climb from tier 0" in calculations.md, which counts from 0) costs
  **10.2** against **64** for apex-only. Success also rises from 0.900 to 0.995, because a later rung gets another
  chance (calculations.md section 6).
* **About 1/6 of apex.** 10.24 / 64 = 0.16. Most tasks stop at a cheap rung, and only the hard tail pays for
  tier 4. Starting at tier 2 instead ("climb from tier 1" in calculations.md) costs 16.8, or about 1/4 of apex.
* **Notes-then-apex (`tiered`) costs more than apex alone:** 66.6 against 64. Its value is quality on hard tasks,
  not cost, so it should be a profile choice and not a default.
* **Best of N in parallel.** With N independent tries at one rung, `P(solved) = 1 − (1 − p)^N`. Three tries at
  tier 2 (p = 0.60) give 0.936 for 3 × 4 = 12 units, in one round's latency. That compares with climbing (10.2
  units, up to four rounds' latency) or apex (64 units). Best of N trades cost for latency and needs a verifier or a
  judge to pick the winner. It is the `council` strategy with N candidates.
* **Ladder down with hysteresis.** The yo-yo moves down only after `s` successes in a row (default 3), and up after
  one failure. The gap between the two thresholds is hysteresis: it stops the ladder from bouncing between two
  rungs on a task mix that sits right at the edge of a rung's ability.
* **Per-attempt overhead changes the answer** (Pass 7). With a fixed cost `V` per attempt (prompt re-read, test
  run), `E[cost from s] = Σ_{i≥s} (c_i + V) · Π_{s≤j<i} (1 − p_j)`. The best start `argmin_s` moves up as V grows:
  edge at V = 0 and 8, mid at V = 32 for the default model; for a hard model (edge 0.05, mid 0.15), apex from V = 8.
  The studio's `bestStart` computes this.
* **The ladder learns** `p_i = P(solved | tier i, task class)` from the experience store's `route` records (pass/fail per model and
  environment, which already exist). It then picks the start rung that minimises expected cost at a target success
  rate. This is the "Dirac notation" idea of [01](01-runtime-math-and-throughput.md) RT-7 done with plain Bayes:
  a Beta(α, β) posterior per (task class, rung).
* **Till-solved budget.** If one attempt succeeds with probability `p`, the expected number of attempts is `1/p`.
  The profile's `max_rounds` should be about `ceil(ln(1 − target) / ln(1 − p))`. For p = 0.3 and a 95 % target,
  that is 9 rounds.

### 4.5 Profile schema (stored on the gateway, edited in the studio)

```json
{
  "routing_profile": 1,
  "name": "coding-default",
  "engines": {"planner": ["nexus-native", "nexus-proxy"], "worker": ["ollama", "nexus-proxy"],
              "verifier": ["tools-node"], "summariser": ["ollama"]},
  "strategy": "climb",
  "ladder": {"start": "edge", "max": "distributed", "up_after_failures": 1, "down_after_successes": 3,
             "skip": []},
  "till_solved": {"max_rounds": 9, "patience": 3},
  "escalate_on": ["verifier_fail", "tool_error_loop", "low_confidence:2.5", "timeout"],
  "budget": {"tokens": 200000, "seconds": 1800, "max_width": 4},
  "verify": {"mode": "tests-first", "commit_point": "after_verify"},
  "steer": {"allow_inject": true, "boundary_default": true}
}
```

* **Validation.** Strict schema, fixed key sets, enumerated values, bounded numbers. This is the same discipline as
  `deploy/volunteer/options.json` (CWE-20).
* **Public part.** The schema and the gateway's evaluation of profiles are public code (ADR-045 proposal), so any
  gateway can use them. The studio UI is in the private frontend, and a simpler editor can live in the public web
  app.

## 5. Security of the frontend

| Threat | Control | Reference |
|---|---|---|
| Admin session theft | WebAuthn for operators; short sessions; same-site cookies; CSRF tokens | OWASP ASVS V3, V4 |
| XSS through model output, board text or node names | All untrusted text rendered as text; strict CSP (no inline scripts); Markdown sanitised | CWE-79 |
| Secrets in the browser | All signing on the server; the browser never holds master keys | CWE-522 |
| Misconfigured profile spends a fortune | Budgets mandatory; dry-run "expected cost" from 4.4 shown before saving | CWE-770 |
| Admin actions without trace | Every master action through the audited admin API ([06](06-repo-split-private-master.md) section 4) | NIST AU-2 |

# Proposal: more public MCP tools, and getting more out of small Ollama models

Status: **proposal, nothing here is built yet** (2026-11-11, requested by Pheonix). It ranks what to add next to the
toolkit registry (ADR-019) and to agent runs. Sources were read on 2026-11-11 and are listed at the end; where a number
is quoted it comes from the paper's abstract, and where something is from memory it says so.

## 1. Where we are

| Area | Today |
|---|---|
| Toolkits | `fs-workspace` (host), `exec-sandbox`, `git`, `os-linux` (sandbox), `context-pool`, `orchestration`, `task-board` (gateway) |
| How a model calls a tool | Native Ollama `tools`; a call written as JSON text is read as a call (`agent_runs_texttools.go`); a bad call is answered with `invalid_arguments` so the model can try again |
| Guard rails | Approval for write and exec tools, per-run budgets and a result cache, finish guard (change then test), every call logged, results marked untrusted |
| Gaps | Every tool of a run is offered at every step; no schema-constrained repair; no examples; no measurement of how well a given model calls tools; no way to add a third-party MCP server safely |

## 2. Public MCP servers: what is worth taking

The official `modelcontextprotocol/servers` repository now holds seven reference servers (Everything, Fetch, Filesystem, Git,
Memory, Sequential Thinking, Time) and says they are "not production-ready solutions"; GitHub, PostgreSQL, SQLite, Puppeteer,
Slack and others were archived or moved to their vendors. Popularity lists are directory marketing, so they are used here
only to see what people reach for: GitHub, Playwright, Context7, Postgres, Git, Sequential Thinking, Sentry, Firecrawl.

Our model is different from a desktop client: tools run on a volunteer's node, in a sandbox with **no network**, for
models we do not trust. So each candidate is judged on: runs offline, licence, what it can touch, and whether we already
have it.

| Candidate | What it gives | Fit | Recommendation |
|---|---|---|---|
| Filesystem, Git (reference) | File and git tools | We have both, with tighter checks | Do not bundle. Borrow missing read tools: `git_show`, `git_blame`, `git_grep` |
| Sequential Thinking (reference) | A scratchpad that makes a model plan in numbered steps | Tiny, no I/O; helps small models most | **Build our own** as a gateway tool `plan_step` (toolkit `orchestration`) |
| Time (reference) | Current time, time zones | Trivial | Build as a gateway tool `time_now` |
| Memory (reference) | Knowledge-graph notes that persist | Useful across runs; reference code is a demo | **Build our own** `project-memory` toolkit on the pool store (per project, role-checked, approval for writes) |
| Linters, formatters, type checkers (ruff, eslint, `go vet`, staticcheck, clippy) | Fast, precise feedback a small model can act on | Local, already partly in the dev images | **New sandbox toolkit `quality`**: fixed commands, structured findings (file, line, rule, message) |
| Security scanners (semgrep, gitleaks, bandit, osv-scanner with an offline database) | Matches the project's own security standard | Local; rule packs and advisory DB must be baked into the image | **New sandbox toolkit `sec-scan`**, read-only |
| Language servers (the idea behind Serena) | Exact "find definition / references / rename" instead of line patterns | Local; one server per language, heavier images | Phase 2: sandbox toolkit `lang-tools` for Go, Python, TypeScript first |
| SQLite / PostgreSQL (archived reference, vendor forks) | Query a project database | Only for a database inside the sandbox | Later: read-only `sqlite_query` on files in the workspace |
| Playwright (Microsoft) | Drive a real browser | Heavy; only safe against the project's own app on loopback | Later, opt-in image `dev-web`, loopback only |
| Fetch, Brave/DuckDuckGo search, Firecrawl | Read the web | Needs network: breaks the sandbox rule; SSRF and prompt-injection risk | Opt-in **gateway** tool `web_fetch` with a domain allow-list set by the operator, size caps, approval; never on the node |
| Context7 (Upstash) | Current library docs | Hosted: the query leaves the machine | Opt-in only. Offline alternative first: index vendored docs into the context pool and use `context_deps` to know which versions matter |
| GitHub, GitLab, Sentry, Slack, Notion, Supabase | Remote services | Need the user's account and token | Not bundled. Reach them through the adapter below, with secrets as files, per project, with approval |
| Docker MCP, Desktop Commander | Control the host | Defeats the sandbox | **No** |

Changed on 2026-11-11 by request of Pheonix: Playwright, web fetch and search, Context7, Docker compose testing and Desktop Commander style tools are wanted on volunteer nodes. The rows above record the first assessment; how they are done safely (internet only through an egress proxy that refuses the LAN, compose files only through an allow-list sanitizer, sessions only inside the sandbox) is in [node-net-compose-desktop-design.md](node-net-compose-desktop-design.md).

Desktop Commander style tools: bundle `desktop-commander` (2026-11-12, [tool-bundles.md](tool-bundles.md) section 1.1) gives Desktop Commander's terminal, process and file tools from the sandbox tools; the upstream server is not bundled (650 npm packages, 2 high advisories on 2026-11-12). Since 2026-11-14 the upstream server is an opt-in runner image with four read-only tools (toolkit `dc-upstream`, [desktop-commander-upstream.md](desktop-commander-upstream.md)), using the external toolkit adapter's ideas below: pinned package, run in the sandbox, tool list hash checked at every call, only named tools offered.

Built so far from this table: `plan_step` and `time_now` (2026-11-11, orchestration 0.3.0, [toolkit-orchestration.md](toolkit-orchestration.md)). `git_show`, `git_blame` and `git_grep` (2026-11-11, git 0.2.0, [sandbox-workspace-tools.md](sandbox-workspace-tools.md)). The `quality` toolkit started as `diagnostics` with the checkers the images already have (2026-11-11, [quality-toolkit.md](quality-toolkit.md)); ruff, eslint and the like still need image changes. Offline `sec-scan` landed 2026-12-25 ([sec-scan.md](sec-scan.md)). Persistent `project-memory` landed 2026-12-25 ([project-memory.md](project-memory.md)). Workspace snapshots (`workspace_snapshot`, `workspace_restore`, 2026-11-11, fs-workspace 1.3.0, [workspace-snapshots.md](workspace-snapshots.md)): a model, or Autopilot, saves the whole copy before a risky change and puts it back in one call, which is what makes several attempts with a small model cheap.

### A safe way to run someone else's MCP server ("external toolkit adapter")

Rather than rewriting every server, add one adapter so a pinned third-party stdio server can become a registry toolkit:

* The server is an image or package **pinned by digest/hash**, listed in a manifest with its licence and SBOM entry.
* It runs inside the sandbox runner: no network, no capabilities, read-only root, the workspace snapshot only.
* The gateway stores a **hash of the server's `tools/list` answer** (names, descriptions, schemas) at review time and
  refuses the toolkit if it changes. That stops a "rug pull" and tool-description poisoning (OWASP LLM01, LLM03; CWE-494).
* Only tools named in the manifest are offered; each keeps our access class (read / write / exec) and approval rule.
* Results stay untrusted data, size-capped, logged like every other call.

Licences were **not** confirmed on the pages read. From memory (to verify before anything is bundled): the reference
servers repository is MIT moving to Apache-2.0, Playwright MCP is Apache-2.0, the GitHub server is MIT.

## 3. Making small models better at calling tools

What the sources say, in short:

* **Fewer tools per step.** Practitioner guidance is about 6 to 8 tools; AgentFlux limits the tools at the selection step
  as part of its design.
* **Check and retry beats one shot.** Tool-DC's training-free "try, check, retry" loop reports up to +25.10% average gain
  on BFCL and ACEBench.
* **Constrain late, not early.** "The Constraint Tax" (models of 0.5B to 1.7B): forcing the schema from the first token
  made every output valid but cut accuracy; on its tool-call task Qwen2.5-1.5B went from 91.5% executable accuracy with a
  prompt-only JSON instruction to 48.0% under a hard schema. "Repair, Not Improvement" (0.6B to 4B) finds the grammar
  gives back *readable* output, not judgment, and can hurt the decision **not** to call a tool.
* **Split selection from arguments.** AgentFlux trains separate adapters for "which tool" and "which arguments" and
  reports a 46% gain for Qwen2.5-7B on MCP-Bench. We cannot fine-tune per node, but the same split works at inference.
* **Ollama itself** supports `tools`, several calls in one message, streaming tool calls, `think`, and `format` with a
  JSON Schema; its docs advise temperature 0 and repeating the schema in the prompt, and say Ollama cloud does not support
  structured outputs. The docs do not say whether `format` and `tools` can be combined, so that needs a test.

Built so far: item 7 as a script ([../commands/toolcall-scorecard.md](../commands/toolcall-scorecard.md); the score is not yet stored with the model), item 1 (2026-11-11, [agent-runs.md](agent-runs.md), "Tool shortlist for small models", `GATEWAY_AGENT_TOOL_SHORTLIST`) items 5 and 6 (examples and temperature 0 for small models, same page), and items 3 and 4 (2026-11-11, see [agent-runs.md](agent-runs.md), "Argument clean-up and helpful refusals"; the refusal carries the field, the allowed values and the signature, and one example call). Item 2 is built (2026-11-11, "Repair step with a forced schema" in [agent-runs.md](agent-runs.md)): `format` is a new optional field of `run_inference`, forwarded by the Go and Python nodes.

Proposed changes, in the order I would build them:

| # | Change | What it does | Why it should work |
|---|---|---|---|
| 1 | **Tool shortlist per step** | For models in the small size classes, offer at most 8 tools: the ones ranked for the task by the `suggest_tools` scorer, plus the ones used so far. The model can ask for more with `suggest_tools` | Fewer, better-matched tools |
| 2 | **Two-stage repair** | When a call is invalid (unknown tool, bad arguments), ask once more with only that tool's schema as Ollama `format` and temperature 0, then validate as today | Constrain late; grammar as repair |
| 3 | **Helpful refusals** | `invalid_arguments` answers carry the failing field, the allowed values and one valid example call | Check and retry needs a usable signal |
| 4 | **Lossless argument clean-up** | Accept `"5"` for an integer, a one-element list for a string, a trailing slash on a path; never guess a missing value | Removes the commonest small-model slips without changing meaning |
| 5 | **Examples in manifests** | Optional `examples` per tool (one good call each), shown only for shortlisted tools | Few-shot beats description alone for small models |
| 6 | **Tool profile per step** | Temperature 0 and a bounded context for steps that must produce a call; `think` on for models that have it | Ollama's own advice |
| 7 | **Tool-calling scorecard** | A fixed set of about 30 tasks (pick the right tool, fill arguments, chain two calls, and *decline* when no tool fits) run against a model on a node; the score is stored and shown with the model, and a run warns or refuses below a threshold | Replaces "tool capable" as a guess with a number; catches regressions |
| 8 | **Macro tools** | A few composite tools that do in one call what takes a small model four (for example read, replace, run tests) | Fewer steps, fewer chances to slip |
| 9 | **Planner and worker** | A larger model (or an opt-in cloud model) writes the step list; small models each do one tool step | Belongs to the Autopilot thread; listed for completeness |

Not proposed now: fine-tuning adapters per node (strong results in AgentFlux, but it needs a training pipeline and
changes what a volunteer downloads).

## 4. Enterprise practice to keep

* **Supply chain:** every toolkit pinned by digest, licence and SBOM recorded, `tools/list` hash checked (SLSA, NIST SR-3, SR-4).
* **Least privilege:** access class and approval per tool, role checks per project, no network on the node (AC-6, SC-7).
* **Evidence:** each call logged with key, tool, outcome and time, never arguments or results (AU-2, AU-3, CWE-532).
* **Measured quality:** the scorecard in CI and in the PC batch, per model, with a pass threshold; per-model tool error
  rates from the existing tool statistics.
* **Untrusted output:** tool results never become instructions; cloud tools and cloud models are opt-in with a warning.

## 5. Suggested order

1. Items 1 to 6 of section 3 (gateway only, cloud-testable), then the scorecard (item 7) with a real-model PC run.
2. Gateway tools `plan_step`, `time_now`; borrowed git read tools.
3. Sandbox toolkits `quality` and `sec-scan`; then `project-memory`.
4. External toolkit adapter; `lang-tools`; opt-in `web_fetch`.

## 6. Second round (2026-11-11): what the measurements say, and what to build next

Requested by Pheonix: more enterprise-grade capability and current research for small models, "bigger is not always
better", better existing toolkits, testing on several operating systems, and telling the model when it has only one.

### What tools can and cannot buy

Measured on the PC with our own scorecard (30 tool tasks, [../commands/toolcall-scorecard.md](../commands/toolcall-scorecard.md)):

| Model | Plain | With the gateway's helpers (shortlist, examples) |
|---|---|---|
| `llama3.2:1b` | 23.3% | 30.0% |
| `qwen2.5:3b` | 73.3% | 90.0% |
| `qwen2.5-coder:7b` | 96.7% | 100% |
| `qwen2.5:14b` | 93.3% (first task set) | not yet measured |

So on tool tasks a 3B model with help comes within a few points of what a 14B model scored alone (on the first task
set, so the two numbers are close but not strictly comparable), and a 7B model makes no mistake. That supports the
idea, within limits that should be stated plainly:

* A model with tools can **check instead of guess**: read the file, run the test, look at the diff, attach the result.
  A text-only model of any size cannot do that, so on tasks whose answer lies in the project a small tool-using model
  can be the better one.
* Tools do not add reasoning depth. A 1B model stays at 30% with every helper. Design decisions and long chains of
  reasoning still favour a larger model.
* The sound architecture is therefore: small models with good tools for the many routine steps, a check after every
  step, and escalation to a larger model only for the steps that keep failing (item 9 below).

### Techniques from research that fit this project

Titles and arXiv ids were confirmed by search on 2026-11-11; the papers were not re-read for numbers, so none are quoted.

| Idea | Source | What it means here |
|---|---|---|
| Code as the action | CodeAct, "Executable Code Actions Elicit Better LLM Agents" | One scratch Python call can replace several tool calls (loop over files, compute, filter). Item 1 |
| Tools designed for the model, with a lint gate on edits | SWE-agent, "Agent-Computer Interfaces Enable Automated Software Engineering" | An edit that breaks syntax is reported in the edit's own result, so the model fixes it at once. Item 2 |
| Retrieve the tools, do not list them all | TinyAgent, "Function Calling at the Edge"; "Less is More: Optimizing Function Calling for LLM Execution on Edge Devices" | Our shortlist does this by word match; embeddings should rank better. Item 6 |
| Several attempts, judged by execution | generate-and-filter with tests as the judge (used by code-generation systems since AlphaCode) | Small models are cheap to sample; snapshots make each attempt undoable. Item 5 |
| Reflect after a failure | Reflexion | One short "what went wrong" note carried into the next attempt. Item 8 |
| A library of what worked | Voyager's skill library | Successful tool sequences kept per project and offered as examples. Item 7 |
| Cascade and routing | FrugalGPT, RouteLLM | Small model first; a larger one only when checks keep failing. Item 9 |

### Capabilities, in build order

| # | Capability | Status | Owner |
|---|---|---|---|
| 0a | `diagnostics`: findings as file, line, column, message ([quality-toolkit.md](quality-toolkit.md)) | built 2026-11-11 | toolkit thread |
| 0b | Workspace snapshots: save and restore the whole copy ([workspace-snapshots.md](workspace-snapshots.md)) | built 2026-11-11 | toolkit thread |
| 0c | The model is told where its code runs and whether another OS exists ([agent-runs.md](agent-runs.md), "Where the code runs"; `environments` answers `current`, `single_environment`) | built 2026-11-11 | toolkit thread (missions: Autopilot thread) |
| 1 | `run_python`: a scratch interpreter in the sandbox (no network, bounded, approval like `run_command`) | built 2026-11-11 (exec-sandbox 0.2.0, [sandbox-workspace-tools.md](sandbox-workspace-tools.md)) | toolkit thread |
| 2 | Lint gate: `replace_in_file` and `apply_patch` report new `diagnostics` findings of the touched file in their own result | built 2026-11-11 (edit 0.3.0, [edit-toolkit.md](edit-toolkit.md); it lists the findings of the file as it is now, not only new ones). Extended the same day to `write_file` in agent runs by the write guard: literal backslash-n line breaks are fixed before approval, a Python or Go file that cannot parse is refused, and the findings come with the write | toolkit thread |
| 3 | `apply_patch` with dry run: a unified diff over several files, applied whole or not at all | built 2026-11-11 (edit 0.3.0, [edit-toolkit.md](edit-toolkit.md)) | toolkit thread |
| 4 | `workspace_diff`: what changed since a snapshot, as unified diffs ([workspace-snapshots.md](workspace-snapshots.md)); "since the copy was made" needs a snapshot saved right after the copy (Autopilot keeps one of its best state) | built 2026-11-12 (fs-workspace 1.4.0) | toolkit thread |
| 5 | Best of N with tests as the judge, for models under 8B, and rollback to the best state (both use 0b) | built 2026-11-11 (PRs #280, #281, [autopilot-and-auto-improve.md](autopilot-and-auto-improve.md)) | Autopilot thread |
| 6 | Tool shortlist ranked by embeddings (the pool's embedding model) instead of words; keep it only if the scorecard improves | partial (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/embedrank`: overflow-safe cosine ranker, `HybridRank` cosine+lexical blender with clean deterministic fallback to word ranking when embeddings are absent/mismatched/zero-norm, and strict scorecard promotion gate; live embedding-model scorecard measurement and gateway shortlist wiring pending) | toolkit thread |
| 7 | `project-memory`: recipes of tool sequences that worked in this project, offered as examples | built (re-checked 2026-12-08): the experience store keeps `recipe` / `antipattern` tool sequences per task type, environment and model, and offers the best-supported one in Autopilot work-run prompts (`GATEWAY_EXPERIENCE_HINTS`, `experience_hints.go`, [network-self-training.md](network-self-training.md) 2.1c) | toolkit thread |
| 8 | Reflection note after a failed attempt | built (re-checked 2026-12-08): grounded reflection, each attempt ends with what the checks measured after it (`missions_autopilot.go`, [autopilot-and-auto-improve.md](autopilot-and-auto-improve.md)) | Autopilot thread |
| 9 | Escalation: after the repair budget is used up, hand that one step to a larger model on the network; the scorecard score stored with each model decides who is "larger" | built: Autopilot's assist model takes over after the first fail-safe retry (operator allow-list `GATEWAY_AUTOPILOT_ASSIST_MODELS`); since 2026-12-12 `GATEWAY_AUTOPILOT_ASSIST_BY_SCORE=on` picks the allow-listed model with the best stored score (`--save-score`, item 12) when a mission names none (`pickAssistByScore`, test `TestPickAssistByScore`). Closed 2026-12-12; remaining work: PRC-F-34 (one run against a real scorecard file) | both |
| 10 | Test matrix across operating systems (below) | built 2026-11-12 for Linux (`test_matrix`, [test-matrix.md](test-matrix.md)); the Windows case and testing the copy's uncommitted changes elsewhere are later steps | toolkit thread |
| 11 | `sec-scan` toolkit (secret scan, dependency audit, static analysis with offline rules); `ruff`, `eslint` and `shellcheck` for `diagnostics` | built (gateway `sec-scan` 0.1.0 in `sec_scan_tools.go`, [sec-scan.md](sec-scan.md), plus `P2P-AI-Gateways/Go/internal/secscan` offline SARIF 2.1.0 normalizer & argv-only `ruff`/`eslint`/`shellcheck` command builder locked to `net.none`, unit tests pass; external `ruff`/`eslint`/`shellcheck` installs in sandbox images and runner spawn wiring remain planned) | toolkit thread with the images thread |
| 12 | Scorecard as an admission gate: a model below a threshold is not given write or exec tools unless the operator overrides | built 2026-12-08, opt-in (`GATEWAY_TOOL_SCORE_MIN`, [tool-score-gate.md](tool-score-gate.md)) | toolkit thread |
| 13 | Offline `lookup_docs` for the languages in the image | built 2026-11-12 for Python and Go (offline-docs 0.1.0, [offline-docs.md](offline-docs.md)); other languages need an offline reference in the images | toolkit thread |

### Testing on more than one operating system (item 10)

Today a project has one copy on one node, and every command and test runs in the sandbox next to it. Since 2026-11-11
the model is told so, and told when no other system exists, so it stops claiming "works everywhere". Real testing on
several systems needs three more things:

1. **A copy per environment.** A second, read-only copy of the same version on a node of each other environment
   (the sync protocol already verifies a copy by its manifest digest, so equal digests mean equal trees).
2. **A tool:** `test_matrix {framework, cwd?}` runs the same fixed test step on every environment that has a copy and
   returns one result per environment (`environment`, `exit_code`, `passed`, `failed`, `output` head), never a merged
   verdict. Uncommitted changes of the working copy are sent as a patch to the other copies' sandboxes, not written to
   those nodes.
3. **Honest reporting:** the run's summary and the mission dossier list "verified on" and "not verified on" per
   environment, as the dossier already does for one.

**Built 2026-11-12 (Linux):** [test-matrix.md](test-matrix.md). It differs from this plan in two places. No second
copy is kept: the other environments get the version's files as run-job inputs by reference. The copy's uncommitted
changes are not sent as a patch: when the copy differs from the version, the other environments are listed as not
tested (`copy_has_changes`) until the changes are committed. The answer has `tested_on` and `not_tested_on`; the
mission dossier does not use it yet.

The Windows runner exists only in the optional Windows VM ([volunteer-windows-vm.md](volunteer-windows-vm.md));
until `test_matrix` is built with a Windows case, the matrix covers the Linux images (Debian, Ubuntu, UBI). The security rules stay as for `run_tests`: exec policy, editor role, no network, results
untrusted and self-reported.

## Sources

* Official reference servers: <https://github.com/modelcontextprotocol/servers>
* Popularity list (indicative only): <https://mcp.directory/blog/most-popular-mcp-tools-2026>
* Tool-DC, "Try, Check and Retry": <https://arxiv.org/abs/2603.11495>
* AgentFlux: <https://arxiv.org/abs/2510.00229>
* "Repair, Not Improvement": <https://arxiv.org/abs/2608.13959>
* "The Constraint Tax": <https://www.alphaxiv.org/abs/2605.26128>
* Practitioner guide: <https://llmconfigurator.com/en/guides/coding-agents/tool-calling-local-models>
* Ollama docs: <https://docs.ollama.com/capabilities/tool-calling>, <https://docs.ollama.com/capabilities/structured-outputs>
* CodeAct: <https://arxiv.org/abs/2402.01030>
* SWE-agent: <https://arxiv.org/abs/2405.15793>
* TinyAgent: <https://arxiv.org/abs/2409.00608>
* "Less is More" (function calling on edge devices): <https://arxiv.org/abs/2411.15399>
* Reflexion, Voyager, FrugalGPT, RouteLLM and AlphaCode are named from the author's knowledge and were not looked up again on 2026-11-11.

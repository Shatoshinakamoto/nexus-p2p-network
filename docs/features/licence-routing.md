# Licence selection, detection and routing

Status: in progress. The licence registry and conflict rules are built (commit `0d779d60`, `P2P-AI-Gateways/Go/internal/licence/`); the flow file `licence` block is built 2026-12-04 (ADR-046 detection, ADR-047 routing; brainstorm page 12 §3.2). The gateway bridge (flow → Requirement/Accepted), agent-run wiring, request-level parser, catalogue validation, and CLI flags were built 2026-12-04 (commit `7be8c74b`). The `routing_profile` strict schema and the engine+licence lane-selection intersection are built 2026-12-04 (`internal/gateway/routing_profile.go`, `agent_runs_exec.go` `ApplyProfileLane`): a profile carries the five fixed licence keys (page 12 §3.2), is validated with the flow validator (one source of truth), and the engine lane intersects the licence decision so a licence refusal (policy) surfaces over a capacity miss. The licence detection resolver is built 2026-12-04 (`internal/licence/detect.go`): ordered evidence (signed UMD → NEXUS component → weight metadata) resolves to one registry id or `unknown`, keeping the whole SPDX expression as evidence, and the catalog records the same fail-closed answer in an additive `licence_detection` on the admin view (`internal/gateway/models_catalog.go` `catalogueDetectionResolver` + `TestModelCatalogDetectionRecord`). The desktop/web checkbox producer UI and a local per-profile store (operator choices only, no secrets) are built 2026-12-04: the panel emits the gateway-validated `licence` block JSON and the desktop catalog shows the detection record. Still open: wiring the produced block into a signed/persisted project routing_profile store and the end-to-end "apply to project/gateway" flow (who may change the accepted set is an operator decision).

## 1. Overview

The licence system answers three questions before a model runs:

1. **What does the person accept?** — a set of accepted licences and required flags, per project, per request, and per account.
2. **What licence does the model have?** — detected from the signed UMD descriptor, weight metadata, or a NEXUS component record; `unknown` when nothing resolves.
3. **Can this model serve this request?** — the intersection of (1) and (2) against the built-in conflict rule.

The built-in conflict rule is the same as UNX-SR-22's export gate: a model whose flags include `unknown` is not routed when the project's `required` set names a specific licence; a model that carries both `commercial-allowed` and `non-commercial` is refused as self-contradictory. These rules cannot be overridden per request, only overridden at the gateway policy level with a recorded operator decision.

## 2. The registry

The registry mirrors nexus-engine UNX-CMP-12 (`registry/unx-license-flags.json`). 17 licences, 11 flags at first; 28 ids and 15 flags since LIC-11, ADR-056 and LTX-E26 (sections 9.9 and 9.8 adds `no-host`, `host-is-distribution`, `distill-derivative`, `output-naming`):

| Flag | Meaning |
|---|---|
| `permissive` | No obligations beyond attribution |
| `commercial-allowed` | May be used in commercial products |
| `attribution` | License notice must be retained |
| `copyleft` | Derived works must use the same licence |
| `share-alike` | Outputs must be shared under the same licence |
| `non-commercial` | May not be used in commercial products |
| `use-restrictions` | Some uses are forbidden |
| `rail` | Redistributable AI Library clause |
| `unknown` | Licence could not be identified |
| `test-fixture` | Test-only artefact |
| `per-voice-dataset-license-varies` | Licence varies per voice or dataset |

Detection returns one of the 25 registry ids or `unknown`. It never infers a permissive licence from the absence of a copyleft flag, and never maps an unrecognised string to a permissive default (CWE-116, NIST CM-7). The resolver (`internal/licence/detect.go`, §3.1 below) takes ordered evidence (signed UMD > NEXUS component > weight metadata) and keeps the whole SPDX expression as evidence; callers must not pass a raw `/api/show` `license` string.

## 3. The flow file `licence` block

Built 2026-12-04. A project's `P2P-AI.md` may include a `licence` key:

```yaml
licence:
  required: [permissive, commercial-allowed]
  accepted: [apache-2.0, mit, "Apache-2.0 OR MIT"]
  unknown: stop
  on_unresolved: stop
  deny_use: [train, redistribute, copy-outputs]
```

All five keys are optional; a block with only `unknown: stop` is valid. The block is validated against the registry vocabulary at parse time (`flow_invalid` on a flag or id the registry does not know), and the flow's values are checked against the owner's ceiling at policy-apply time (`policy_narrow_only` when the flow tries to widen the accepted set, loosen an unknown policy, or drop a deny_use entry).

**An empty or missing `accepted` list accepts nothing.** As soon as the block has any key, a model with a known licence runs only when that licence is in `accepted`. A block with only `unknown: stop` or only `required` therefore refuses every known licence. Name the licences you accept.

Of the three uses in `deny_use`, only `train` changes the choice of a model (it refuses licences with use restrictions). `redistribute` and `copy-outputs` are stored and shown, but refuse nothing today.

The effective block is the key-by-key intersection of the preset, the file, and the policy, recorded in `Sources` as `file` or `file+policy`.

### Files

| File | Role |
|---|---|
| `P2P-AI-Gateways/Go/internal/licence/licence.go` | Registry, flag set, `ParseExpression`, `Flags()`, `Uses()` |
| `P2P-AI-Gateways/Go/internal/licence/detect.go` | Fail-closed licence detection resolver (page 12 §6): ordered `Evidence` → `Detection` (id / ids / source / unknown / reason, whole expression kept) |
| `P2P-AI-Gateways/Go/internal/licence/detect_test.go` | Detection precedence, never-permissive, bounds, unknown-first-class, source normalisation, raw-free-text rejection |
| `P2P-AI-Gateways/Go/internal/gateway/models_catalog.go` | Operator-declared licence validation, `catalogueDetectionResolver`, additive `licence_detection` on the admin catalog view |
| `P2P-AI-Gateways/Go/internal/gateway/models_catalog_test.go` | Catalog validation + detection-record (in-memory and admin-route) |
| `P2P-AI-Gateways/Go/internal/flow/schema.go` | `Flow.Licence`, `LicenceSettings` struct, `parseLicence` validation |
| `P2P-AI-Gateways/Go/internal/flow/policy.go` | `Policy.Licence` ceiling, `applyPolicy` narrow-only check + default fill |
| `P2P-AI-Gateways/Go/internal/flow/presets.go` | `CloneLicenceSettings()` deep copy |
| `P2P-AI-Gateways/Go/internal/flow/licence_test.go` | Parse, policy-narrow, and round-trip tests |

## 3.1 The licence detection resolver (built 2026-12-04)

`P2P-AI-Gateways/Go/internal/licence/detect.go` implements page 12 §6 "Detection": for a model id it
returns one of the 17 registry ids or `unknown`, the **source** the answer came from
(`umd` / `nexus-component` / `weight-metadata` / `none`), and the whole SPDX expression kept as
evidence (`Detection{ID,IDs,Source,Unknown,Reason,Declared,Model}`). It resolves ordered
`Evidence` items with **first resolvable wins** and never reorders them: a signed descriptor's
answer cannot be overridden by a lower-trust value that disagrees, and a bad higher-precedence
entry does not fabricate a licence — it is skipped, and the next lower entry may still resolve.

| | |
|---|---|
| Inputs / trust boundary | the caller supplies only typed `Evidence{Source, Declared}` — a signed UMD/descriptor, a NEXUS component record, or weight metadata already normalised against the registry. The type has **no slot for a raw `/api/show` "license" string** (page 12 §3.5), so a caller cannot route unnormalised node text through by accident |
| Fail-closed unknown | unrecognised, empty, oversized (> 512 bytes, CWE-770) or ambiguous multi-id input never maps to a permissive id. A multi-id expression (`Apache-2.0 OR MIT`) sets `ID: "unknown"` as the single-id answer while `IDs` carries the full resolved set and `Declared` keeps the whole expression — the gate still consumes the expression, not the single-id answer |
| Bounds | 16 evidence items per call (CWE-770), 128 entries by the existing `maxLicenceEntries`; oversized evidence is not parsed at all |
| Precedence | `umd` > `nexus-component` > `weight-metadata` > `none`; an unknown source label normalises to the lowest real tier (weight-metadata), never to a trusted one |
| Evidence recorded | `Detection` carries model id, source, whole declared expression, resolved ids and a reason — so a refusal or an audit line can name what was looked at without re-reading untrusted input (NIST AU-12) |

`P2P-AI-Gateways/Go/internal/gateway/models_catalog.go` uses it for the operator-declared
`licence` field: `catalogueDetectionResolver` records the same fail-closed answer at load time
(empty declaration → `unknown`/`none`), and the admin catalog route exposes an additive
`licence_detection` object per entry next to the existing `licence` string. The routing gate
still consumes the raw expression (`plan()`'s licence filter), so the detection record can never
widen or narrow a route by itself. `parseModelCatalog` still refuses an unrecognised declaration
at load, so a detection record can only ever contain a registry answer or `unknown`.
`P2P-AI-Gateways/Go/internal/licence/detect_test.go` — 12 tests: empty/missing evidence, every
registry id resolves, SPDX expressions kept as evidence with a fail-closed single id, unrecognised
input never permissive, precedence (UMD wins / fall through to resolvable / report first
attempted), oversized evidence and evidence-count bounds, source normalisation (empty →
`none`, unknown label → `weight-metadata`), and raw free text (`"see LICENSE file"`, URLs, sentence
fragments, `"Llama 2 Community License Agreement"`) resolving unknown.

Status addendum 2026-12-05 (D31 compile fix): the D31 gate initially landed with a duplicate `EvaluateLane` symbol (one candidate-lane, one base+manifest) and a call to a not-yet-committed `evaluateLane`; the single-model conjunction is now `EvaluateLaneOne` (`internal/licence/licence.go`), the catalogue load path validates manifest units (bounded, allow-listed scope/source, `internal/gateway/models_catalog.go`), and `server.go` hard-refuses on a refused base/manifest decision, surfacing the scrubbed `licence_pool_denied` reason (D31, no lower-tier fallback, CWE-269/AC-6). Full module `go test ./...` passes.

## 3.2 The `routing_profile` lane and the intersection (built 2026-12-04)

ADR-045's `routing_profile` gains a licence block (page 12 §6 "The profile"): the profile is the
studio UI's gateway-side JSON object with exactly two keys — `"routing_profile"` (the producer
version, `0` today; page 12 §6 moves it to `routing_profile: 2` only when the key set changes) and
`"licence"` — and the licence block carries the five fixed keys of page 12 §3.2 (`required`,
`accepted`, `unknown`, `deny_use`, `on_unresolved`), all optional. The block is validated by
`internal/flow.ParseLicenceBlock` (schema.go), the same validator the flow file uses, so the two
producers cannot drift: an unknown key, id, flag, use, or enum value is a parse error, never a
permissive default (CWE-20, CWE-116, NIST CM-7).

`lane-selection intersection` (`internal/gateway/routing_profile.go` `ParseRoutingProfile`,
`ApplyProfileLane`; wired in `agent_runs_exec.go` `completeOnceEngine`):

| | |
|---|---|
| Strict schema | fixed key set, bounded lists, control characters rejected before the JSON decoder (CWE-20, CWE-400, CWE-170) |
| Intersection | the engine lane (`"nexus-proxy"` / `"ollama"`, the `p2p.model_engine` values) and the licence decision run together: a node must pass both, never either alone (CWE-863, NIST AC-3 / AC-6) |
| Refusal precedence | when no node in the lane survives and a licence refusal is recorded, the **licence** text is returned — a policy answer, not a capacity answer (CWE-863, page 12 §4) |
| Additive | a caller with no profile behaves exactly as today; the empty-lane path is the identity and only touches `finals` in place when it keeps them |
| No node names, no prompt text | refusals carry the model id / lane name / recorded outcome only (CWE-200, CWE-532, NIST AU-12) |
| Trust | the profile is gateway-owned; a client can only narrow (its own request block already narrows against the owner's ceiling) |

`internal/gateway/routing_profile_test.go` — 5 tests: strict top-level keys, licence-block fixed keys,
valid blocks (unknown-only, full), unknown id refused, lane/licence intersection and refusal
precedence, and profile/flow validator agreement.

## 3.2 Detection: resolving a declared licence to an id (built 2026-12-04)

ADR-046 needs a model's licence resolved before it can be checked: the flow-file and
`routing_profile` validators accept ids/SPDX, but a model the operator has only met with a
declaration string needs that string resolved to one of the 25 registry ids (or `unknown`)
before the gate can reason about flags. `internal/licence/detect.go` provides
`Detect`/`DetectOne`, which take **ordered evidence** — signed UMD descriptor first, NEXUS
component record second, normalised weight metadata (catalogue/GGUF/safetensors keys or a
descriptor field) third — and return the first resolvable item:

| Result | Meaning |
|---|---|
| `ID` one of the 27 ids | a single known licence resolved |
| `ID` `unknown`, `Unknown` false, `IDs` set | a known **SPDX expression** resolved to several ids; no single id is asserted (fail-closed single-id answer) |
| `ID` `unknown`, `Unknown` true | no evidence, unrecognised, malformed, or oversized — never mapped to a permissive default |

The whole declared expression is kept in `Declared` as evidence and never rewritten; the
outcome records the source (`SourceUMD`, `SourceNexusComponent`, `SourceWeightMetadata`,
`SourceNone`) and a `Reason` so an audit can name what was looked at. Precedence is the
caller's: `Detect` takes evidence in order and does not reorder it, and the resolver only
treats unknown source labels as the lowest real class. The resolver accepts **only typed
evidence**; it has no input slot for a raw node `/api/show` "license" string (page 12 §3.5),
so unnormalised node text cannot reach the gate by accident. Input is bounded (512 bytes per
item, 16 items) and unrecognised values are skipped as unknown, never defaulted (CWE-20,
CWE-116, CWE-345, CWE-770; NIST CM-7, SI-10, AU-12).

The gateway's **model catalogue** exposes the record as an additive `licence_detection` field
in `List()` / `GET /v1/admin/models/catalog`, derived from the same operator-declared
`licence` field the routing gate already consumes (page 12 §6). An entry with no declared
licence resolves to `unknown`/`SourceNone`; routing does not change, so the record can neither
widen nor narrow a route.

`internal/licence/detect_test.go` — 9 tests: empty/missing evidence, known IDs and SPDX,
every registry id resolves, expression evidence preserved, multi-id expressions keep the set,
unrecognised input never permissive (incl. free text / URLs / "see LICENSE file"), UMD-wins
precedence, fallthrough to lower-precedence evidence, oversized input and evidence-count
bounds, source normalisation, and raw free-text staying unknown.

## 4. Routing outcomes

When the lane selector runs (open), each candidate model produces one of:

| Code | Meaning |
|---|---|
| `routed` | Model passes all checks; nothing new |
| `licence_denied` | Model is in the accepted set but a use it permits is forbidden by `deny_use` |
| `licence_conflict` | Model's flags contradict the project's `required` (e.g. non-commercial model, commercial project) |
| `licence_unknown` | Model's licence resolved to `unknown` and the project did not allow unknown |
| `no_licence_compatible` | No model in the lane passes the constraint |

These are the names inside the decision. An API answer carries `licence_denied` (also for an unknown licence), `licence_conflict`
or `licence_pool_denied`; an agent run ends with `licence_unsatisfied`, `licence_pool_denied` or `licence_unresolved`.

A refusal records model id, descriptor id, aggregated flags, the accepted set used, and the outcome. It does not retry with a different model (CWE-532, NIST AU-12).

**Agent runs.** Since 2026-12-26 a run, its helper runs, a chat with gateway tools, a foreman's model calls and context-pool
summaries follow the same rules as a chat. The key's rule, the project's `licence` block, the request's `licence` field and the
licence headers each hold by themselves, and together the strictest one holds (`stepLicence`, `licence_flow_bridge.go`). A run
whose model does not meet them fails with `licence_unsatisfied`, or `licence_pool_denied` for a part of the model; a rule that
cannot be read stops it with `licence_unresolved` (CWE-863, NIST AC-3, SC-24). The planning
and improving calls of a mission follow the project's block too. A media job follows the rule of the key and of the request's
licence headers: a media node does not name its model, so its licence is unknown and the job is refused with
`licence_denied` unless the rule says `"unknown": "allow-this-request"`.

The field is spelled `licence`. `license` at the top level of a chat or agent run is refused with 400 since 2026-12-26; it used to
be ignored, so the caller believed in a rule that did not hold. Inside `p2p` both spellings work.

### 4.1 Reading a project's accepted set (built 2026-12-08)

`GET /v1/projects/{id}/licence` (any project role; others get 404) returns the effective set that routing applies,
so a client can show it before a request is refused: `active`, `required_flags`, `required_licences`,
`accepted_licences`, `uses`, `allow_unknown`, `redistribute` and `registry` (SPDX id and flags of each named id).
`active:false` means the project has no licence block; the built-in rules (unknown refused, no-host on shared
networks) still apply. Read-only (`licence_view.go`); a flow that cannot be read answers 503 `licence_unresolved`,
as routing fails closed in the same case. Used by the P2P-AI-IDE licence display (roadmap I8b).

## 5. CLI flags (built 2026-12-04)

`p2pai chat` accepts:

| Flag | Argument | Repeatable | What it does |
|---|---|---|---|
| `--licence` | ID or SPDX expression | yes | Adds the id/expression to the request's accepted set. Narrows the project's set; never widens it. |
| `--licence-any` | `ID1,ID2` (OR expression) | yes | Adds an OR expression to the accepted set: the gateway routes to a model whose licence matches any of the named ids. |
| `--licence-required` | FLAG (from `Flags()`) | yes | Adds a required flag the model must carry (e.g. `commercial-allowed`). |
| `--licence-deny-use` | USE (`train`, `redistribute`, `copy-outputs`) | yes | Adds a use to the `deny_use` list. Only `train` refuses models today (section 3). |
| `--licence-unknown` | `stop`, `ask`, or `allow-this-request` | no (last wins) | Sets the `unknown` policy: `stop` = never route an unknown-licence model; `ask` = stop and show the panel; `allow-this-request` = deliberately accept unknown for this run only. |
| `--explain-licences` | — | no | Prints a one-line plain-language description for each id in `--licence` and `--licence-any`, then exits without sending a request. Uses a local mirror of the 17-id registry; unknown ids are shown as-is with a note. |

When project material would be sent to a model whose licence resolved to `unknown` and `unknown: stop` is in effect, the gateway returns a `licence_unknown` refusal (503 `licence_unsatisfied`); the client prints the gateway's message to stderr and exits 1.

**Client-side registry mirror** (`P2P-AI-Clients/Go/cmd/p2pai/main.go`): the `licenceInfoMirror` map holds all 17 ids with their SPDX string, flags, and a plain-language `Plain` line. It is used only by `--explain-licences` so that command works offline. `scripts/licence_mirror_sync_check.py` (added 2026-12-05) fails when the mirror and the gateway's `internal/licence/licence.go` registry differ; ids the mirror does not know are printed as unknown and left to the gateway.

## 6. Desktop / web checkbox UI (built 2026-12-04)

The licence panel shows, per model, the detected source and confidence, and per project, the accepted and required sets. The panel is the producer of the flow file `licence` block; the gateway is the enforcer. A project-level block is reversible by the owner; the built-in conflict rule is not.

### Desktop: acceptance panel + per-profile local store (built 2026-12-04)

- `P2P-AI-Desktop/app/src/licence.ts` — a static, read-only mirror of the authoritative 17-id / 11-flag registry (ids, SPDX, flags, plain-language note) plus `buildLicenceBlock`/`formatLicenceBlock`, which emit exactly the five fixed keys. It contains no fetch and no user-supplied id input: the selectable values come from the compiled-in table (CWE-20, NIST CM-7). A The CI sync-check `scripts/licence_mirror_sync_check.py` (wired into the `scripts` CI job, 2026-12-05) diffs this mirror against the authoritative in-repo Go registry (`P2P-AI-Gateways/Go/internal/licence/licence.go`) and fails closed on drift; see `scripts/test_licence_mirror_sync_check.py`.
- `P2P-AI-Desktop/app/src/components/LicencePanel.tsx` — the checkbox producer: accepted-licence checkboxes (with SPDX + plain text), required-property checkboxes, deny-use checkboxes, and two selects for `unknown`/`on_unresolved` (`ask` | `stop` | `allow-this-request`, defaulting to `ask` = fail closed). It also shows the live JSON it produces. A profile-name field keys a **local** store (`localStorage`, key `p2p-ai.licence-profile.<name>`, name sanitised and bounded) that persists the operator's choices only — no secret, token, or path. Missing/corrupt values are filtered to known ids/flags/uses and fall back to the fail-closed defaults.
- `P2P-AI-Desktop/app/src/pages/Models.tsx` — mounts the panel (per-profile on the Models page).
- The producer is display/producer-only: it never calls the gateway and cannot widen a route. The gateway re-validates against the same registry and enforces narrow-only; a request may only narrow the project's accepted set (CWE-863, NIST AC-3/AC-6, CM-7).

### Detection display (built 2026-12-04)

`internal/licence/detect.go` (see §3.2) supplies the record that makes "detected: X (source Y)" possible,
and the model catalogue serves it additively as `licence_detection` (source, resolved ids or `unknown`,
declared evidence, reason). The desktop Model catalog (G-9) renders it next to each model as a bounded
badge — resolved id or `unknown` (warning vs. ok), the evidence source (`umd` / `nexus-component` /
`weight-metadata` / `none`), and a title carrying the declared evidence and reason. Malformed or missing
records degrade to `unknown`/not-reported in both `P2P-AI-Desktop/core/src/observe.rs`
(`parse_licence_detection`, capped at 32 ids × 80 chars) and the view — never a panic, never a rendered
raw `/api/show` licence string, never a stack trace (CWE-20/116/170/200/345/770). The operator-declared
`licence` field is shown when no detection record exists.

## 7. Security notes

- **CWE-20 / CWE-116**: unrecognised licence strings become `unknown`, never a permissive default.
- **CWE-863 / NIST AC-3**: the intersection of required and accepted decides, not either alone; a request may only narrow the project's set.
- **CWE-15 / NIST AC-6 / CM-7**: the flow file is narrow-only against the owner's ceiling; `policy_narrow_only` is the error code on any widening attempt.
- **CWE-345**: the UMD descriptor is signed by the gateway master key; a node references it by id, so a volunteer cannot advertise a licence the gateway did not sign.
- **CWE-532 / NIST AU-12**: every refusal and every route records the decision; prompts and tool arguments are never logged.
- **CWE-863 (2026-12-07)**: `unknown`/`NOASSERTION` is never an accepted licence. A declaration naming it, alone or in an expression, always takes the unknown path, and request/flow validators refuse it as an `accepted` or `required_licences` entry (`licence.ValidAcceptedEntry`). An accepted entry that is an expression (`"MIT OR GPL-3.0-or-later"`) accepts each id it names; a malformed entry adds nothing. Operator words are case-insensitive (`or` = `OR`).

## 8. Test evidence

`internal/licence/licence_test.go` — 14 tests including `TestTwentyModelSyntheticSet` and
`TestAllIdsResolveEveryCase` (all 17 registry ids resolve; all unmapped inputs produce
`unknown`).

2026-12-07 licence fix: `internal/licence/or_accepted_test.go` plus validator cases in `internal/flow/licence_test.go` and
`internal/gateway/licence_request_test.go` — `HistoryTest/runs/2026-12-07_073139Z_gateway_285df0e` (pass) and
`HistoryTest/runs/2026-12-07_073412Z_scripts_285df0e` (pass).

`internal/licence/detect_test.go` — 9 tests covering the ADR-046 resolver
(`Detect`/`DetectOne`): known IDs/SPDX, whole-registry resolution, expression evidence,
unrecognised-never-permissive (including raw free-text/URLs), UMD precedence and
fallthrough, oversized/count bounds, source normalisation.

`internal/flow/licence_test.go` — 3 tests: `TestLicenceBlockParse` (10 subtests covering all
5 keys, type errors, unknown ids/flags), `TestLicencePolicyNarrow` (7 subtests covering
within-ceiling, widening, flag outside ceiling, more-permissive unknown, equal unknown with
deny_use, dropping a deny_use, nil ceiling), `TestLicenceBlockRoundTrip` (YAML/JSON/TOML via
`Convert` + `Parse`).

`internal/gateway/models_catalog_test.go` — `TestModelCatalogDetectionRecord` confirms the
additive `licence_detection` record is emitted (typed + JSON admin view) and that an
undeclared entry is `unknown`/`SourceNone` without changing the `licence` key.

`internal/gateway/routing_profile_test.go` — strict `routing_profile` schema, licence-block
fixed keys, unknown-id refusal, engine+licence intersection/refusal precedence, and
profile/flow validator agreement.

`internal/licence/licence_test.go` — 14 tests including `TestTwentyModelSyntheticSet` and `TestAllIdsResolveEveryCase` (all 17 registry ids resolve; all unmapped inputs produce `unknown`).

`internal/licence/detect_test.go` — 12 tests: empty/missing evidence, every registry id resolves, SPDX expression kept as evidence with a fail-closed single id, unrecognised input never permissive, precedence (UMD wins / fall through to resolvable / report first attempted), oversized evidence and evidence-count bounds, source normalisation, and raw free-text rejection.

`internal/gateway/models_catalog_test.go` — includes `TestModelCatalogDetectionRecord` (in-memory typed record + JSON-marshalled admin-route record; multi-id fail-closed single id; empty declaration → unknown/none).

`internal/flow/licence_test.go` — 3 tests: `TestLicenceBlockParse` (10 subtests covering all 5 keys, type errors, unknown ids/flags), `TestLicencePolicyNarrow` (7 subtests covering within-ceiling, widening, flag outside ceiling, more-permissive unknown, equal unknown with deny_use, dropping a deny_use, nil ceiling), `TestLicenceBlockRoundTrip` (YAML/JSON/TOML via `Convert` + `Parse`).

## D31 runtime licence manifest (gateway side, 2026-12-05)

`CatalogModel` now carries a `Manifest` (JSON `manifest,omitempty`): one entry per
loadable unit used at run time besides the base model artefact (adapter,
dataset/index shards, merged components, pool members). Entries are validated at
catalogue load — max 256 units, 512-byte declarations, known scopes
(`model`/`adapter`/`dataset`/`index`/`merged-component`/`pool-member`) and known
evidence classes (`nexus-component`/`weight-metadata`/`umd`/`none`) — and an
invalid catalogue fails to load rather than dropping units at routing time.
`llicenceReasonLocked` evaluates the base model and every manifest unit as one
conjunction (`licence.EvaluateLaneOne`) and returns the scrubbed per-unit refusal
mapped to the `licence_pool_denied` path. An empty manifest preserves the
pre-D31 model-only behaviour. See docs/SECURITY-LOG.md 2026-12-05.

## 9. Project licence detection, per-project blocks and NEXUS licence pools (LIC plan, 2026-12-05)

Owner request 2026-12-05 (thread "Add license-aware routing and detection"): accepted licences picked with
checkboxes **and optionally auto-detected from the user's project**, routing only to models whose licences fit,
licence detection for every model format including `.nxm`, and per-part licence tracking in merged/grown NEXUS
models so routing can target **licence pools**. The shared plan (`LIC-1`..`LIC-11`) lives in nexus-engine
`docs/features/licence-detection-and-pools.md` §9; the P2P-AI parts are below.

### 9.1 LIC-8 project licence auto-detect (built)

| Surface | How | Files |
|---|---|---|
| CLI | `p2pai chat --licence-from-project DIR`: reads the project's licence and, when no `--licence`/`--licence-any` was given, sends the suggested accepted set; an unknown or conflicting project licence stops with exit 2 ("choose with --licence") | `P2P-AI-Clients/Go/cmd/p2pai/project_licence.go` |
| Desktop | Licence panel → "Detect from your project": pick LICENSE / package.json / Cargo.toml / pyproject.toml; result, evidence and a **Use suggestion** button. Since 2026-12-06 each project (profile name) keeps its accepted set **and** its last detected licence; saved projects are listed in the name field | `P2P-AI-Desktop/app/src/licenceDetect.ts`, `licenceProfiles.ts`, `components/LicencePanel.tsx` |
| Web | Same control in the web licence panel | `P2P-AI-Web/TypeScript/src/lib/licence-detect.ts`, `components/licence-panel.tsx` |

**Evidence:** `package.json` `license` (string or `{type}`), `Cargo.toml` / `pyproject.toml` `license`
(`[package]`, `[project]`, `[tool.poetry]`; PEP 621 `{ text = ... }`), and LICENSE / LICENCE / COPYING
(+ `.md`/`.txt`) texts identified by 16 phrase fingerprints (one per registry licence; AGPL/LGPL before GPL, NC/SA
Creative Commons before CC-BY). The same table exists in nexus-engine `licence_detect.rs`; the CI sync-check
(`scripts/licence_mirror_sync_check.py`) now diffs all four fingerprint tables.

**Suggestion table** (what gets pre-ticked; the person can tick more):

| Project licence | Suggested accepted model licences |
|---|---|
| `apache-2.0`, `mit`, `bsd-3-clause`, `cc0-1.0`, `cc-by-4.0` | `apache-2.0`, `mit`, `bsd-3-clause`, `cc0-1.0`, `cc-by-4.0` |
| `gpl-3.0`, `agpl-3.0`, `lgpl-3.0`, `cc-by-sa-4.0` | the five above + the project's own licence |
| `cc-by-nc-4.0`, `cc-by-nc-sa-4.0` | the five above + `cc-by-nc-4.0` + the project's own licence |
| model-terms licences (RAIL, Llama, Gemma, FLUX-dev) as a project licence | the five above |
| `unknown`, conflicting sources, or a multi-licence expression (`MIT OR Apache-2.0`) | nothing (fail closed) |

Use-restricted model terms (RAIL, Llama 3.2, Gemma, FLUX-dev) are never pre-ticked: the person ticks them knowingly.

**Security:** files are read client-side only (never uploaded), fixed names only, links refused (CLI: `Lstat` +
handle re-check, CWE-59/367), 256 KiB cap and at most 8 picked files (CWE-400), no regex on untrusted text,
base names only in evidence (CWE-200), unknown/conflict suggest nothing (CWE-20), and the suggestion only fills
the producer: the gateway still validates and enforces the block (CWE-863, NIST AC-3/AC-6).

### 9.2 LIC-9 per-project licence block, end to end (built, web)

- **Store:** `projects.licence` (JSON text, NULL = none), added by an additive migration in `src/lib/db.ts`.
- **Schema:** `licenceBlockSchema` in `src/lib/projects.ts` — the five fixed keys of §3 (`required`, `accepted`,
  `unknown`, `deny_use`, `on_unresolved`), registry ids/flags/uses only, bounded lists, unknown keys refused.
- **API:** `POST /api/projects` and `PATCH /api/projects/:id` accept `licence` (object, or `null` to clear; absent on
  PATCH keeps it). Owner-scoped like every project route (CWE-639).
- **Runs:** `applyProject` attaches the stored block to every run of the project (web UI chat, OpenAI and Ollama
  compatible APIs with `X-P2P-Project` / `p2p_project`); `gatewayRun` sends it as `licence` in the gateway's
  `/v1/chat/completions` body, which `parseLicenceConstraint` validates and `plan()` enforces fail-closed.
- **UI:** Projects → Settings → "Apply a licence block to every chat in this project" opens the licence panel
  seeded from the stored block; Save persists it. Cards show "Licence block: on".
- **Built-in engine (no gateway):** the simulated/local engine has no licence data for its models and does not
  apply the block; licence enforcement needs gateway mode. This is stated in the panel docs here.
- **Fixed on the way:** `PATCH /api/projects/:id` used `projectSchema.partial()`, and zod 4 still fills `.default()`
  values in a partial schema, so `PATCH {name}` reset description, instructions, temperature and output length to
  defaults. `projectPatchSchema` (no defaults) replaces it; regression test in `tests/unit/project-licence.test.ts`.

### 9.2b Desktop per-project licence store (built 2026-12-06)

- **Store:** `P2P-AI-Desktop/app/src/licenceProfiles.ts`, one record per project name in the webview's
  localStorage (`p2p-ai.licence-profile.<name>`, name normalised to 1..64 of `[a-z0-9._-]`): accepted ids, required
  flags, denied uses, the two unknown policies, and `project_licence {id, conflict, evidence[], at}` from the last
  detection (file names only, at most 8 evidence lines of 200 characters).
- **Panel:** reopening a project shows "Last detected for this project: <id>"; the name field lists saved projects.
  A project is saved only after its own record has loaded (switching never copies one project's choices onto
  another) and only once something differs from what was loaded (typing a name saves nothing for partial names).
- **Security:** every read is re-validated against the compiled-in registry mirror; a corrupt or planted record
  reads as defaults; only safe names are listed (at most 64); nothing secret is stored (CWE-20, CWE-116, CWE-200,
  CWE-770). The gateway still enforces the block; the desktop has no chat runs of its own, so the block is copied
  into flows or a gateway request as before.
- **Evidence:** `HistoryTest/runs/2026-12-06_204505Z_licence_749f675` (node --test 38/38, tsc, vite build);
  `2026-12-06_204508Z_licence_749f675` (panel in headless Chromium, 13/13). The full desktop `ui-smoke.mjs` fails
  at its first test with or without this change (`2026-12-06_204524Z_desktop_749f675`); that was test drift,
  fixed on main in c0456b6c. Rerun with the licence store included: `2026-12-06_211907Z_desktop_c0456b6`, 78/78.

### 9.3 LIC-7 licence reports from NEXUS nodes (built: advisory)

- **NEXUS runtime** `POST /api/show` returns `nexus_licence {id, source, conflict, components[]}` (registry ids and
  evidence class only, nexus-engine `licence_gate::describe`).
- **Node** (`P2P-AI-Nodes/Go/internal/node/model_info.go`, `reduceLicenceHint`): the `model_info` command passes it
  on as `licence_hint`, keeping only registry-shaped ids, known evidence classes and at most 16 components; raw
  licence text, paths and any other key are dropped (CWE-20, CWE-200).
- **Gateway** (`node_model_info.go`, `sanitizeLicenceHint`): `/api/show` for a model that lives only on contributor
  nodes shows it as `licence_advisory {id, source, conflict, components, routes: false, reported_by}`. Every id must
  be a registry id, or the whole record is dropped. **It never routes:** the catalogue licence stays the authority,
  because a contributor node can report anything (page 12 §3.5, CWE-345).
- **LIC-7b (done 2026-12-06, `licence_attest.go`, opt-in):** `GATEWAY_LICENCE_ATTESTERS` lists up to 16 peer ids
  of the operator's own nodes. When a catalogue entry declares **no** licence, a report from one of them fills it for
  routing, if all of these hold: the catalogue pins a digest for the model; the node's loaded digest equals the pin
  (checked before the command is sent); the answer is fresh from that node (never the shared `model_info` cache);
  the advisory names one registry id (not `unknown`, not `composite`) with no conflict. Without one on record the
  request is decided as `unknown` (fail closed) and one bounded background collection starts (one per model at a
  time, at most one a minute, 2-minute limit); later requests use the result. Attestations last 24 h, are keyed by
  the pinned digest (a new pin needs a new one), are capped at 1024, and each new or changed one is written to the
  audit trail (`kind: licence`, `path: licence-attested:<id>`, `subject: <peer id>`). A declared catalogue licence
  always wins, and `/api/show` keeps showing reports as advisory (`routes: false`).

### 9.4 LIC-10 routing to a licence pool (built in the gateway, off by default)

- Catalogue manifest units may say `optional: true` ([files/model-catalog.md](../files/model-catalog.md)).
- `licence.EvaluateLaneOnePool(..., allowPartial)`: required units still refuse the model; with `allowPartial`, an
  optional unit that does not fit is listed in `Decision.ExcludedUnits` and the model routes. With
  `allowPartial=false` it is exactly the D31 rule (every unit required).
- `allowPartial` is true only when `GATEWAY_LICENCE_POOLS=true` **and** the node lists the `licence_pool_v1`
  feature. The exclusion goes to the node in the signed `run_inference` body as `licence_pool.exclude` (built by
  the gateway from the catalogue and the request, never copied from the client). Nodes without the feature stay
  refused for that request.
- **LIC-10b (done 2026-12-06): nodes honour pools through a forced NEXUS proxy.** The Go node
  (`P2P-AI-Nodes/Go/internal/node/licence_pool.go`) lists `licence_pool_v1` only while its engine is a **forced**
  `nexus-proxy` (`model_engine nexus-proxy`, no Ollama fallback) whose handshake lists `licence_pool_v1`; the
  capabilities follow a handshake change within one recheck. A pool job is checked (object with only `exclude`,
  1..=64 ids of 1..=128 characters `A-Z a-z 0-9 . _ : / @ + -`, the same allow-list as nexus-engine), sent to the
  proxy as `nexus_licence_pool: {"exclude": [...]}` on `/api/chat` or `/api/generate`, and readiness is checked
  again just before sending. Otherwise the job fails with `invalid_argument` and nothing runs. nexus-proxy refuses
  the field for Ollama-served models; nexus-runtime runs it only when every id is an optional component of the
  `.nxm` v2.1 composite (nexus-engine `docs/features/licence-detection-and-pools.md` §2.8).
- The other nodes (Python, TypeScript, Rust, C++) do not list the feature and keep refusing pool jobs.
- Contract: the gateway's manifest unit `id` must equal the composite's component id, because that is what the
  runtime checks the list against.

### 9.5b LIC-10b test evidence (2026-12-06)

| Run | What | Verdict |
|---|---|---|
| `HistoryTest/runs/2026-12-06_202011Z_licence_a640061` | Node Go all packages, incl. `TestCheckLicencePool`, `TestLicencePoolReadyNeedsForcedProxyWithFeature`, `TestLicencePoolReachesProxyOnly`, `TestCapabilitiesListLicencePoolOnlyWhenReady` | pass |

nexus-engine runs: `2026-12-06_201955Z_licence_4233c8d` (live runtime, real GGUF, 8/8), `201958Z` (unit), `202004Z`
(full proxy and profile suites).

### 9.5c LIC-7b test evidence (2026-12-06)

| Run | What | Verdict |
|---|---|---|
| `HistoryTest/runs/2026-12-06_203025Z_licence_400846d` | Gateway `go vet` + all packages, incl. `TestLicenceAttestationFillsMissingLicence`, `TestLicenceAttestationOnlyFromListedNodes`, `TestLicenceAttestationCatalogueWins`, `TestRecordLicenceAttestationRules`, `TestLicenceAttestersConfig`; `-race` on those | pass |

### 9.6 LIC-11 registry licences added 2026-12-05

`llama3.1`, `llama3.3`, `llama4`, `qwen`, `qwen-research`, `stabilityai-ai-community`, `deepseek`, `mrl` (25 ids
now). Flags, SPDX ids and fingerprints are in nexus-engine `docs/features/licence-detection-and-pools.md` §2.7;
the gateway, CLI, desktop and web mirrors and their fingerprint tables carry the same rows, and
`scripts/licence_mirror_sync_check.py` now takes the ids from each file (no fixed id list) and expects 25.
Since 2026-12-26 `llama3.3` and `llama4` carry `output-naming` like the other Llama licences: a model trained or improved
with their outputs must have "Llama" at the start of its name (nexus-engine plan row DST-13).
Project licence suggestions never pre-tick any of these terms (all carry use restrictions or are non-commercial).

### 9.5 Test evidence (LIC-8, LIC-9, 2026-12-05, merged commit `4b17855`, all `pass`)

| Run | What |
|---|---|
| `HistoryTest/runs/2026-12-05_143448Z_licence_4b17855` | Go CLI tests (24 passed, incl. 6 project-licence) |
| `HistoryTest/runs/2026-12-05_143450Z_licence_4b17855` | Web vitest 170/170 (licence-detect 7, project-licence 5, gateway-licence-body 2) |
| `HistoryTest/runs/2026-12-05_143508Z_licence_4b17855` | Web `tsc --noEmit` clean |
| `HistoryTest/runs/2026-12-05_143510Z_licence_4b17855` | Web `eslint .` clean |
| `HistoryTest/runs/2026-12-05_143515Z_licence_4b17855` | Desktop `node --test` 32/32 (licence-detect 7) |
| `HistoryTest/runs/2026-12-05_143516Z_licence_4b17855` | Desktop `tsc --noEmit` clean |
| `HistoryTest/runs/2026-12-05_143516Z_licence_4b17855-2` | Licence mirror + fingerprint sync-check tests 6/6 |

nexus-engine side (LIC-1..LIC-5): runs `2026-12-05_1431*Z_licence_2d2aace` and `2026-12-05_143251Z_licence_2d2aace` in that repo.

### 9.8 ADR-056 on the registry: serving rule, facts file, receipts (built 2026-12-08)

Pheonix chose (2026-12-08) to build ADR-056 as flags in this registry rather than as a separate bit set, so there is
one licence vocabulary.

- **Registry:** id `mnpl-0.1` (`LicenseRef-MNPL-0.1`, flags `non-commercial`, `no-host`) and four flags:
  `no-host` (MNPL 3.2), `host-is-distribution` and `distill-derivative` (Gemma 1-3), `output-naming` (Llama 3.1/3.2,
  Qwen, Qwen Research). 26 ids, 15 flag names. Mirrors (CLI, desktop, web, Private studio, nexus-engine registry and
  text fingerprints) re-synced; `scripts/licence_mirror_sync_check.py` expects 26.
- **L0 serving rule:** `Requirement.SharedNetwork` (set by the gateway from `GATEWAY_LICENCE_SHARED_NETWORK`, default
  on; a request cannot change it). `Evaluate` step 3b refuses a declaration whose every licence choice carries
  `no-host` ("A OR B" with one hostable branch may be served). A request without a licence constraint goes through
  `ServingReason`, so the rule holds for every request: 403 `licence_conflict`.
- **Facts file:** `GATEWAY_MODEL_LICENCES_FILE` = `deploy/model-licenses.json` (generated by
  `scripts/license_policy.py facts`). Precedence: catalogue entry, then verified facts, then trusted attestation
  (LIC-7b), else unknown ([configuration/model-licenses.md](../configuration/model-licenses.md)).
- **Receipts (D59):** `X-P2P-Model-License` and `X-P2P-License-Obligations` (`attribution`, `output-naming`,
  `host-is-distribution`, `distill-derivative`, `share-alike`, `copyleft`) on answers whose licence is known.
- **L-F1:** `deploy/ollama-models.json` marks `qwen2.5:3b` and `qwen2.5-coder:3b` as `qwen-research`;
  `scripts/ollama_models.py --commercial-only` leaves them out.
- **Built 2026-12-24 (ADR-056 P2 / P3 web+desktop / P4):**
  - **P2 (gateway narrow-only policy & stage enforcement):** optional narrow-only headers (`X-P2P-Project-License`,
    `X-P2P-Accept-Licenses`, `X-P2P-License-Use`), OpenAI `p2p.license` / `licence` and dialect `licence` narrowing,
    per-key `licence` ceiling (`POST`/`PATCH /v1/admin/keys`), pre-dial embeddings/side-model/combo/failover/replanner
    enforcement, and 403 `licence_conflict` (`P2P-AI-Gateways/Go/internal/gateway/licence_headers.go`, `server.go`).
  - **P3 (web & desktop ChooseALicense presets + usable-now share):** curated ChooseALicense presets and live "usable now"
    model share in `P2P-AI-Web/TypeScript` (`src/lib/licence-presets.ts`, `src/app/api/models/route.ts`,
    `src/components/licence-panel.tsx`) and `P2P-AI-Desktop/app` (`src/licencePresets.ts`, `src/components/LicencePanel.tsx`,
    `src/pages/Gateway.tsx`).
  - **P4 (gateway Ollama `/api/show` classification & narrow-only node adverts):** fail-closed layer classifier
    (`internal/licence/classify.go`, `internal/gateway/licence_ollama.go`) strictly below catalog &
    `model-licenses.json`, `p2p.licence` in `/v1/models`, and narrow-only `model_licences` node adverts
    (`licenceFilterLocked`). Still open: IDE client detection extension beyond `I8b` and the cross-method detection
    agreement experiment (queue row 25).

Security: the facts file is strict (unknown keys, version, names, licence typos stop start-up; CWE-20), bounded
(1 MiB, 4096 models; CWE-770), refused when group/world-writable (CWE-732); unverified entries are ignored unless
the operator opts in; L0 cannot be turned off by a request (CWE-863, NIST AC-3).

Test evidence: see the HistoryTest runs listed in the CHANGELOG entry of 2026-12-08 (gateway, licence, scripts,
CLI, desktop, web, nexus-engine).

### 9.7 Test evidence (LIC-7, LIC-10, LIC-11, 2026-12-05)

| Run | What | Verdict |
|---|---|---|
| `HistoryTest/runs/2026-12-05_201848Z_licence_2c6ec26` | Gateway licence + gateway packages: 1 failure (new setting missing from the admin config schema), fixed next commit | fail (fixed) |
| `HistoryTest/runs/2026-12-05_202248Z_licence_bc5e0b1` | Same packages after the fix, incl. `TestLicencePoolRouting`, `TestSanitizeLicenceHint`, `TestEvaluateLaneOnePool` | pass |
| `HistoryTest/runs/2026-12-05_202123Z_licence_2c6ec26` | Node Go `go vet` + all 12 packages, incl. `TestReduceLicenceHint`, `TestCheckLicencePool` | pass |
| `HistoryTest/runs/2026-12-05_202215Z_licence_2c6ec26` | CLI `go vet` + tests | pass |
| `HistoryTest/runs/2026-12-05_202217Z_licence_2c6ec26` | Sync-check tests 6/6 and the repo check (25 ids, fingerprints) | pass |
| `HistoryTest/runs/2026-12-05_202513Z_licence_bc5e0b1` | Web vitest 170/170 | pass |
| `HistoryTest/runs/2026-12-05_202533Z_licence_bc5e0b1` | Web `tsc --noEmit` | pass |
| `HistoryTest/runs/2026-12-05_202536Z_licence_bc5e0b1` | Desktop `node --test` 32/32 + `tsc --noEmit` | pass |

nexus-engine runs for LIC-6/7/11 (real licence texts 11/11, live loader gate 7/7): `2026-12-05_2012*Z`/`2016*Z_licence_a6f8a7c` in that repo.

### 9.9 LTX model licences (2027-01-02)

Mirrors nexus-engine LTX-E26. Registry ids `ltx-2-community` and `ltx-2x-community` (Lightricks community licences of the
LTX video model weights), both with `use-restrictions`, `rail`, `attribution`, `share-alike`, `host-is-distribution` and
`distill-derivative`. Neither is `commercial-allowed`: the licences ask organisations above a yearly revenue of
USD 10,000,000 for a paid licence. Both are in the registry, the CLI, desktop and web lists, the licence-text
fingerprints and the layer classifier. In a licence text, the LTX-2.x agreement's mention of the Apache licence of its
code does not make the weights Apache-2.0. The node's automatic model download list (`benchprov`) was not changed, so it
still refuses these models (NIST CM-7, CWE-636).

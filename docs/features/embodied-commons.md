# Embodied skill and atlas commons (EMB-40, EMB-41, EMB-42)

Plan: [roadmap/EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Code:
`P2P-AI-Gateways/Go/internal/gateway/embodied_commons.go`, verifier `P2P-AI-Nodes/Go/embodiedpack`. Off by default
(`GATEWAY_EMBODIED_COMMONS=on`). Experimental.

## 1. Overview

A NEXUS node that has learned how an app's screens connect (screen atlas) and which routes through them work
(skills) exports that as a signed pack (`nexus-embodb pack-export`, format `nexus-embodb-pack-v1`, nexus-engine
EMB-14). The commons lets a gateway hold those packs for the whole network:

- **EMB-40 commons**: publish, list and fetch packs per app and app version, so a node can use an app it never explored.
- **EMB-41 reputation by replay**: nodes report how often a pack's skills replayed and failed. One vote per key per
  pack and app version; the score is the Wilson lower bound over the reporting keys, where each key is one voice: the
  share of the app versions it reported on where the pack worked.
- **EMB-42 app-update early warning**: when at least *k* distinct reporters (default 5) see a pack fail on an app
  version while it worked on another, the commons lists a warning (for the newest such version) so other nodes switch to a fallback first.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as Node A (publisher)
  participant G as Gateway commons
  participant B as Node B
  A->>A: nexus-embodb pack-export --app notepad
  A->>G: POST /v1/embodied/packs {pack, app_version}
  G->>G: embodiedpack.Parse (signature, canonical head, Merkle root, segments, caps)
  B->>G: GET /v1/embodied/packs?app=notepad
  B->>G: GET /v1/embodied/packs/{id}/pack?segments=skills
  B->>B: nexus-embodb pack-import --trust <publisher key>
  B->>G: POST /v1/embodied/packs/{id}/replays {app_version, ok, fail}
  B->>G: GET /v1/embodied/warnings?app=notepad
```

| Route | Who | Answer |
|---|---|---|
| `POST /v1/embodied/packs` `{pack, app_version}` | any key | 201 summary (200 if the same signed head is already held) |
| `GET /v1/embodied/packs?app=&publisher=&fp=&intent=&limit=` | any key | summaries, best score first (max 200); with `intent=` only packs with a signed skill for it, best reported on first (section 14) |
| `GET /v1/embodied/packs/{id}` | any key | one summary |
| `GET /v1/embodied/packs/{id}/pack[?segments=skills]` | any key | the verified pack, or a subset that still verifies |
| `DELETE /v1/embodied/packs/{id}` | uploader or admin | others get 404 |
| `POST /v1/embodied/packs/{id}/replays` `{app_version, ok, fail}` | any key except the publisher's uploaders | updated summary; with `app` and `intent` beside them the report is about that intent only (section 14) |
| `GET /v1/embodied/warnings?app=` | any key | warnings with `reporters`, `fail_share`, `worked_on` |

A summary holds `id` (`pk_` + 32 hex of SHA-256(head ‖ 0x00 ‖ signature)), `publisher`, `apps`, `app_version`,
`created_at`, `bytes`, `segments`, `score`, `reporters` (distinct keys), `ok_votes` and `fail_votes` (reports, one per
key and app version), per-version counts and `warning`. A pack whose skills carry intent tags also has `intents`: per
app and intent the number of skills and what testers say (section 14).

## 3. How it is secure

| Threat (STRIDE) | Control | Standard |
|---|---|---|
| Forged or altered pack (S, T) | Ed25519 over the exact head before parsing; canonical head (same bytes Rust writes); Merkle root and every segment's length + SHA-256; re-verified when loaded from disk; served copy re-encoded from verified values | CWE-345, CWE-347, CWE-436, NIST SI-7 |
| A skill that sends, pays, publishes, deletes or touches credentials when somebody's agent replays it (T, E) | refused at publish, and checked again for every stored pack at each start: the whole visible name of a step's last element against a list of words (`embodiedpack.IrreversibleSkills`, same rule and shared test list as nexus-database). Text that two programs could read in two ways is refused. A second line of defence, see section 6 | OWASP LLM06, CWE-184, CWE-436, ENW-12 |
| Consumer trusts the commons blindly (E) | the commons never decides trust: `pack-import` still needs the owner's trusted key list and checks every step on the live screen; peer counts capped in NEXUS | OWASP LLM06, plan rule ENW-R4 |
| Privacy (I) | packs have no screen or typed text; votes are counts; reporter key ids never shown; uploader id only to that key/admin; warnings need k ≥ 3 reporters (default 5) | CWE-200, CWE-359 |
| Vote stuffing / Sybil (T) | one vote per key per pack+version, latest replaces; one key is one voice in the score however many versions it named (ENW-36); uploaders of a publisher's packs cannot vote on them; Wilson lower bound; key issuance is the cost | CWE-294 |
| Flooding (D) | 8 MiB per pack, 32 packs per key, 2,048 packs / 512 MiB per gateway, 32 versions and 4,096 votes per pack, 1 publish per key per 5 s, 120 votes per key per hour; a 33rd version replaces the weakest one, where a key's weight is split over the versions it named, so made-up versions cannot shut out real ones (ENW-36) | CWE-400, CWE-770 |
| Storage tampering (T) | owner-only folder/files (POSIX 0700/0600; Windows protected owner-only DACL on the folders, re-applied at start, and on every file from creation, since 2026-12-20 after ENW-PC-1), atomic writes, tampered or unreadable file stops start-up | CWE-367, CWE-636, CWE-732 |
| Log injection / leakage (R, I) | key id, pack id, size and fixed words only | CWE-117, CWE-532, NIST AU-3 |

Writing to these standards does not by itself make a deployment compliant; that needs an assessment.

## 4. How to use it

```bash
export GATEWAY_EMBODIED_COMMONS=on
export GATEWAY_EMBODIED_COMMONS_DIR=/var/lib/p2p-gateway/embodied   # optional; memory only when empty
export GATEWAY_EMBODIED_WARN_K=5
# publish (NEXUS side: nexus-embodb pack-export --app notepad --out notepad.pack)
jq -n --slurpfile p notepad.pack '{pack: $p[0], app_version: "11.2405"}' |
  curl -s -H "Authorization: Bearer $KEY" -H 'content-type: application/json' -d @- https://gw/v1/embodied/packs
# fetch skills only, then import with your own trust list
curl -s -H "Authorization: Bearer $KEY" "https://gw/v1/embodied/packs/pk_<id>/pack?segments=skills" > s.pack
nexus-embodb pack-import --in s.pack --trust <publisher hex>
# report replays
curl -s -H "Authorization: Bearer $KEY" -d '{"app_version":"11.2405","ok":9,"fail":1}' https://gw/v1/embodied/packs/pk_<id>/replays
```

Configuration keys are in [configuration/nexus-fabric.md](../configuration/nexus-fabric.md).

## 5. Dependencies

Go standard library only (gateway and `embodiedpack`). No new third-party module. Go toolchain 1.27.5 as pinned in
`go.mod`.

## 6. Limitations & known risks

- ENW-12 check: a pack whose skills or screen map (`atlas`) have a step targeting an irreversible label (send, pay, purchase,
  delete, publish, password, ...; list `embodiedpack.IrreversibleWords`) is refused with `irreversible_step`. It reads
  the name of the last element of a target, up to 32 words. Until 2026-12-26 it read some names only in part
  ([SECURITY-LOG](../SECURITY-LOG.md)). A stored pack that would be refused today is not offered any more: the start log names
  it, the index forgets it at its next change, and its file stays in `packs/` until you delete it.
- That check reads English labels only; icon-only or translated buttons pass it, which is why executors still classify
  every step from the saga journal and remote hands refuse irreversible steps whatever a skill says. nexus-database leaves
  such steps out when it exports a map; a pack with a map from an older program may be refused, so export it again.
- App versions are free text. They are ordered as people read them (9.0 before 10.0, 2.0-beta before 2.0), by the rule of
  nexus-database; no rule is right for every label.
- Federation (ENW-1, section 9) shares heads only; fetching a body from another gateway needs a key there.
- `app_version` is the uploader's label, not signed in the pack; ENW-11 moves a version fingerprint into the head
  (format change agreed with the nexus thread first).
- Votes are per gateway key; a gateway that hands out keys freely makes votes cheap. Keep key issuance controlled.
- App version labels are what reporters write. Many keys that work together can still push a version that only a single
  key reported on out of a pack's list of 32.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 404 `not_found` on every route | `GATEWAY_EMBODIED_COMMONS` is off |
| 400 `bad_pack` | not a valid `nexus-embodb-pack-v1` (signature, head, root, segment or size), or its skills or screen map are not readable: not the expected JSON, a map step that is not `kind\|target`, a field that is there twice, or one spelled with capital letters |
| 400 `irreversible_step` | a skill or the screen map has a step that sends, pays, publishes, deletes or touches credentials; the message says which; remove it from the pack |
| log line `stored pack=... is no longer offered` | an older gateway accepted this pack and today's check refuses it (section 6) |
| 403 on replays | your key uploaded a pack of this publisher |
| 400 `no_such_skill` on replays | the report names an app and intent for which this pack has no verified skill (see `intents` in its summary) |
| 409 `limit_reached` | 32 packs for this key |
| 429 | publish gap (5 s) or vote budget (120/h) |
| start fails "embodied commons" | a pack file or the index in the commons folder was changed or damaged |

## 8. Test evidence

- [HistoryTest/runs/2026-12-26_182144Z_ci-replay_f236262](../../HistoryTest/runs/2026-12-26_182144Z_ci-replay_f236262/RUN.md):
  the gateway suite and the other affected CI steps with the screen map check and the order of app versions.
- [HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae](../../HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae/RUN.md):
  full gateway suite pass (incl. `embodied_commons_test.go`: switch, Rust vector publish/fetch/subset, refusals,
  caps, votes, warnings at k, delete, persistence, tamper) and `embodiedpack` tests.
- [HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae](../../HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae/RUN.md):
  the Rust `nexus-embodb pack-verify` accepts the Go-made skills-only subset.
- [HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874](../../HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874/RUN.md):
  one key is one voice (ENW-36), accessibility reports without a reachability count (ENW-30) and the gap board
  (ENW-29): the whole gateway suite, and these areas with the race detector.
- [HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95](../../HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95/RUN.md):
  five deliberate faults in the strict reading of skills, each noticed.
- [HistoryTest/runs/2026-12-22_190052Z_embodied-irreversible_a4b1722](../../HistoryTest/runs/2026-12-22_190052Z_embodied-irreversible_a4b1722/RUN.md):
  the check for steps that send, pay or delete (ENW-12): the 61 targets shared with nexus-database, the same answer as its rule
  for 400,000 random targets, stored packs checked again, 20 deliberate changes noticed, the whole gateway suite.

## 9. Commons federation (ENW-1)

Members of one federation learn which packs exist on the other gateways. Only pack **heads** travel (publisher
signature, apps, segment digests, Merkle root, optional public source URL); bodies stay on the publishing gateway.
Code: `P2P-AI-Gateways/Go/internal/gateway/embodied_federation.go`.

A head of a hybrid pack (envelope v2, Ed25519 + ML-DSA-65: what nexus-embodb's CLI and swarm share and NXDB bodies
write by default) travels with its three post-quantum fields `pq_alg`, `pq_public_key`, `pq_signature` (all three
or none; a head missing one is refused, so no head can be downgraded to Ed25519-only on the way). Both signatures
are checked at the hub and at the receiver. The batch cap allows 11 KiB more per head for these fields
(NXDB-58.40). Packs written by an NXDB body are vector-tested: `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-pack-vectors.json`
(written and checked by nexus-database `crates/nxdb/tests/body_pack.rs`), tests `embodiedpack/nxdb_vectors_test.go`
and `internal/gateway/embodied_nxdb_test.go`.

| Party | Switch | What it does |
|---|---|---|
| sender (member) | `GATEWAY_EMBODIED_FEDERATION=share` or `both` (needs `GATEWAY_EMBODIED_COMMONS=on`) | every 10 min after a heartbeat, `POST /v1/member/embodied {accept, heads[]}` with up to 32 of its own packs' heads (rotating); `source` = `GATEWAY_DISCOVERY_PUBLIC_URL` when that is an https URL |
| hub | `GATEWAY_EMBODIED_FEDERATION_HUB=on` | verifies each head (`embodiedpack.Parse`), stamps `from` (`m-` + 12 hex of the member id) and `from_trust` from its member file, relays as signed command `fed_embodied_heads` to accepting members (fan-out 64, 8 queued max), stores nothing |
| receiver (member) | `GATEWAY_EMBODIED_FEDERATION=accept` or `both` | verifies each head again, stores it in memory apart from its own packs (512 per origin, 4,096 total, oldest first), never passes it on; `GET /v1/embodied/federated?app=&publisher=` lists them with a `fetch` link when the origin gave a source |

Security: three opt-ins, all off (NIST CM-7); signatures checked at hub and receiver (CWE-347); provenance from the
hub's member file, not the sender (CWE-807); never re-shared (ENW-R5, no loops or amplification); the source URL is
shown, never fetched by the gateway (no SSRF, CWE-918) and must be a plain https base URL; one call per member per
minute, 32 heads a call, 16 KiB a head (CWE-400, CWE-770); counts-only audit lines (CWE-532).

Fetching a body needs a key on the origin gateway; the node verifies the body against the head (same id, Merkle
root and digests) with `embodiedpack.Parse` and still trusts by publisher key only.

Evidence: `embodied_federation_test.go` (end to end through a real hub with three members, hub and receiver
refusals, caps, relay-off handling); run folder in the plan's evidence section.

## 10. Gap reports and bounty board (ENW-7, ENW-8)

`POST /v1/embodied/gaps` (any key, part of the commons switch):

- `{"kind": "cannot_do", "app": "excel", "app_version": "16.89", "intent": "edit_document"}`: my agent cannot do this
  yet (ENW-8). `intent` comes from the remote-hands intent menu.
- `{"kind": "a11y", "app": "notepad", "app_version": "11.2", "controls": 140, "unlabeled": 12, "unreachable": 3}`:
  counts a node computed from its own atlas (ENW-7): controls seen, controls without a name, controls the keyboard
  cannot reach.
- The same without `unreachable` (ENW-30): the node did not measure it. **Leave the field out unless every counted
  control said yes or no.** Many screen readers only ever say yes. Chrome's accessibility tree writes `focusable`
  only where it is true (checked 2026-12-22 on Chromium 158: a `<div role="button">` that no keyboard can reach
  carries nothing), so "0 unreachable" from it would be false exactly where the fault is. `null`, text or a fraction
  is refused, not read as "not measured".

`GET /v1/embodied/gaps?kind=&app=` lists rows with at least `GATEWAY_EMBODIED_WARN_K` distinct reporters
(`reporters`, `intent` or the medians `median_controls` and `median_unlabeled_share`), most reported first.
`median_unreachable_share` covers only the reporters that measured it, and is shown, with their number in
`reach_reporters`, only when there are `GATEWAY_EMBODIED_WARN_K` of them: with fewer, it would be close to one node's
own number (CWE-359). One entry per key per row (a newer report replaces), 200 reports per key per day, 20,000
entries per gateway, 90 days, memory only. No text fields and no reporter ids anywhere (CWE-20, CWE-359, CWE-294,
CWE-770). Code: `embodied_gaps.go`, tests `embodied_gaps_test.go`. An agent body in nexus-database prints ready
bodies for both kinds (`nxdb body gap reports`); sending them stays the node's decision.

**The same answers as NXDB's own server (NXDB-68, 2026-12-26).** `nxdb serve --embodied` in nexus-database runs a gap
board of its own, so a node may report to either. `embodied_nxdb_gaps_test.go` checks that both give the same answer,
from the vector `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-gaps-vector.json`, which nexus-database writes
(`crates/nxdb/tests/embodied_network.rs`, test keys only). It holds 58 single report bodies with whether a board takes
them (the whole intent menu, the limits, `null`, fractions, text, repeated keys, text after the object), 360 reports of
14 reporters with the exact lists they lead to (k-anonymity for a row and, on its own, for the reachability median,
one entry per reporter, the medians, the rounding and the order), and one signed report. The difference is the
reporter: this gateway knows one by their API key and takes the bare body, while `nxdb serve` gives one token to many
machines, so there a report carries an Ed25519 signature over `NXDB-GAP-REPORT-V1` (CWE-347). Regenerate the vector in
nexus-database and tell this side when the board's rules change. Test evidence:
[`2026-12-26_154729Z_gateway-embodied_4092e21`](../../HistoryTest/runs/2026-12-26_154729Z_gateway-embodied_4092e21/RUN.md).

Which `cannot_do` rows a pack has answered is on
the gap board (section 14).

## 11. Pack v2: app fingerprints, recipes, sounds and vocal gestures (ENW-11, EMB-45, ENW-14)

The commons accepts `nexus-embodb-pack-v2` (nexus-engine `crates/nexus-embodb/src/pack_v2.rs`) as well as v1. The
Go reader `P2P-AI-Nodes/Go/embodiedpack` (`v2.go`) verifies the Rust-written vector
`testdata/pack-v2-vector.json` byte for byte, including the speaker consent signature.

- **App fingerprints (ENW-11).** A v2 head may name, for each app, a version label and either the SHA-256 of the
  app's main binary or a package id. Summaries show `app_fps`. Use `GET /v1/embodied/packs?fp=<value>` to find
  packs for exactly that build. A v1 head with `app_fps`, or with any v2 segment, is refused.
- **Content checks at publish.** `embodiedpack.CheckContent` reads the v2 segments strictly. Unknown,
  duplicate or wrong-case keys are refused, as are out-of-range vocal programs. Failure codes:
  - `recipe_has_values_or_bad_step`: a recipe has a title or step with `@`, a run of 6 or more digits, a malformed
    `{vault:name}` handle, or a `needs` entry outside its `doc_kinds` (EMB-45, CWE-359; a heuristic guard).
  - `needs_consent`, `consent_not_share`, `consent_expired`, `bad_signature`: a voice-derived sound or gesture lacks
    a valid Ed25519 consent signed by the speaker (`nexus-voice-consent-v1`, with the use `share`). An item that is
    not voice-derived must carry no consent (ENW-14, EMB-47).
- **Consent expiry after publish.** When a speaker's consent has expired, downloads leave out the `sounds` and
  `vocal` segments. The rest of the pack still verifies, because the head is unchanged.

## 12. Consensus skills and recipes (ENW-3, EMB-45)

`GET /v1/embodied/consensus?kind=skills|recipes[&app=][&name=]` (code: `embodied_consensus.go`) groups skills and
recipes by app, app fingerprint and name. It counts distinct publisher keys, using the newest pack of each publisher.

- An entry is listed only when at least k distinct publishers published it (`GATEWAY_EMBODIED_WARN_K`, default 5).
  For recipes this is EMB-45's k-anonymity rule.
- `agreed: true` means at least k publishers published the **same whole list**; that list is shown. Otherwise the most
  common step per position is shown, and a list that has already ended votes for ending.
- Each step shows how many publishers have it at that position (`agree` of `of`) and `agreed` (at least k). Positions
  under k are marked `disputed`. `agreeing` counts publishers whose whole list equals the one shown, and `score` is
  their mean commons score.
- Until 2026-12-22 positions alone decided. One publisher with a longer list then hid an agreement, and steps from
  different lists could add up to an "agreed" list nobody had published. In a simulation with 10 % slips the old rule
  found 76 % of the real agreements, the new one all of them (nexus-database `docs/research/nxdb58-network-records.md`).
  NXDB's `GET /v1/pack-consensus` uses the same rule; `TestNXDBConsensusParity` checks both on one vector.
- Skills are compared by action kind, target and the expected screens before and after each step. Recipes are
  compared by step text, needs and checkpoint.
- No publisher keys or uploader ids appear in the answer (CWE-359).

**Limits.** Distinct publisher keys can belong to one person (Sybil). The per-key publish caps and k raise the cost
of faking agreement but do not remove it. Consensus is a signal: nodes still import only from keys their owner
trusts (ENW-R4).

Evidence: [HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1](../../HistoryTest/runs/2026-12-12_192753Z_embodied-v2-consensus-body_213e3e1/RUN.md) (pass).

## 13. Packs in the community hub (ENW-21)

The community hub ([community-hub.md](community-hub.md)) lists packages of kind `embodied-pack`
and `nxdb-pack`, which gives packs search, summaries, verified publishers, federation and leases (a popular pack
stays available while its uploader is offline). The commons stays the place that checks pack content and counts
replay votes. `embodied_hub_bridge.go` joins the two without changing either side:

- A hub listing and a commons pack are the same pack when the listing's signed compat block (`pack_key`,
  `merkle_root`) equals the pack's own signing key and head Merkle root.
- `GET /v1/embodied/hub` returns every hub listing whose pack this commons holds, each with the commons summary
  (`pack`: score, votes, warning state). `?cid=<manifest cid>` asks for one listing. A hub page shows this
  score for pack kinds instead of collecting a second vote.
- `GET /v1/embodied/packs` rows gain `hub: [{cid, name, version, verified}]` (at most 8).

To list a pack: `nexus-share pack --kind embodied-pack ...` on the pack file, then `POST /v1/hub/listings`
(the listing is signed with the share key, which is not the pack key), and publish the pack itself to the
commons as before. Needs `GATEWAY_HUB=on` and `GATEWAY_EMBODIED_COMMONS=on`; with the hub off the route is 404
and the pack list is unchanged.

Security: both join values are signed on both sides, so a listing that names a pack it does not carry can only
link to that pack's real score and cannot change it (CWE-345); the share install still re-verifies the pack
against the block. Mature listings are left out, uploader key ids are never shown (CWE-200), the `cid` value is
checked against the CID grammar (CWE-20), at most 200 rows are returned (CWE-400), and the route is read-only.
Limit: the hub's own works/broken votes are still accepted for these kinds and are not merged with replay votes.
Tests: `embodied_hub_bridge_test.go`. Evidence: `HistoryTest/runs/2026-12-22_103514Z_embodied-hub-bridge_99262e2`.

## 14. Gap board: which gaps have an answer (ENW-29)

Section 10 lists what agents cannot do yet. The board says which of those gaps a published pack has answered. A
sandbox then explores what is really missing, a tester sees which pack still needs a report, and a node that asked
finds the pack to fetch. Code: `embodied_gap_board.go`; tag check `P2P-AI-Nodes/Go/embodiedpack/skills.go`. It is part
of `GATEWAY_EMBODIED_COMMONS=on` and has no switch of its own.

```mermaid
flowchart LR
  G["gap: at least k keys report cannot_do<br/>(app, app version, intent)"] --> B{board}
  P["answer: a pack whose signed skill<br/>is tagged with that intent"] --> B
  R["proof: at least k keys report that intent<br/>of that pack as working, a majority"] --> B
  B -->|all three| C[closed, with the pack that was proven first]
  B -->|no proof yet| O[open, with the packs to test]
  B -->|no pack| E[open, nobody has an answer: explore]
```

| Route | Who | Answer |
|---|---|---|
| `GET /v1/embodied/gaps/board?app=&intent=&status=open\|closed` | any key | rows, open ones first and most asked first (max 200), with `open` and `closed` totals and `min_reporters` |
| `POST /v1/embodied/packs/{id}/replays` `{app_version, ok, fail, app, intent}` | any key except the publisher's uploaders | updated summary; the report counts for that intent only |
| `GET /v1/embodied/packs?app=&intent=` | any key | packs with a verified skill for the intent, best reported on first |

**Rows.** Every row has `app`, `app_version`, `intent`, `reporters`, `asked_at` (when the k-th of today's reporters
first asked) and `status`.

- An open row has `candidates`: up to five packs with a skill for it, with `ok_votes`, `fail_votes` and `needs` (how
  many more good reports close the gap). Most good reports come first, then fewest bad ones, then packs published for
  the asked version, then the newest. A pack with at least k failures and no majority is left out. An empty list means
  that nobody has published an answer.
- A closed row has `closed_at` and `closed_by`: the pack that got its k-th good report first (then the older pack, then
  the lower id), its publisher key and counts, and `after_request` (published after the gap was public).
- A gap opens again when the reports turn, when they are older than 90 days or when the pack is deleted.

**Intent tags.** A skill export (`nexus-embodb-skill-v1`) may carry `intent`, one word of the remote-hands menu, inside
its own digest. NXDB writes it with `nxdb body skill compile ... --intent print`. The gateway counts a tag only when the
export passes the checks an importer makes: exact fields, digest, name, step and parameter limits, a word on the menu,
an app the pack's signed head declares. A pack with a bad tag is still accepted as before; the skill just does not
count, and the uploader sees how many did not in `intents_refused`. Packs without tags look and behave as before.

**Why a report names the intent.** A pack holds many skills, and its overall vote does not say which of them worked. A
simulation compared four gateways under the same demand
([research/enw29-gap-board-simulation.md](../research/enw29-gap-board-simulation.md)): showing the intents of a pack
raised the share of needs that were met from 81 to 89 % and cut the exploration work to a fifth; a board that closed
gaps on overall votes closed 13 % of them with a skill that does not work, one that needs reports about the intent
closed none wrongly and met 91 %. These are simulated numbers, not measurements of a live network.

An intent report does not touch the pack's own vote, score or update warning. A node that also wants to rate the whole
pack sends the report a second time without `app` and `intent`.

```bash
# what is still missing in the spreadsheet app, and what could be tested
curl -s -H "Authorization: Bearer $KEY" "https://gw/v1/embodied/gaps/board?app=excel&status=open"
# fetch the skills of a candidate, import them with your own trust list, try them, then report
curl -s -H "Authorization: Bearer $KEY" "https://gw/v1/embodied/packs/pk_<id>/pack?segments=skills" > s.pack
nexus-embodb pack-import --in s.pack --trust <publisher hex>
curl -s -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"app_version":"16.89","ok":3,"fail":0,"app":"excel","intent":"print"}' \
  https://gw/v1/embodied/packs/pk_<id>/replays
```

**How it is secure**

| Threat (STRIDE) | Control | Standard |
|---|---|---|
| A pack claims what it does not have (S, T) | only a tag inside the skill's digest inside the publisher's signature counts; a report can name only a pair the pack carries (`no_such_skill`) | CWE-345, NIST SI-7 |
| Votes made up by one key (T) | one report per key, pack, version and pair, the newest replaces; in a pack's `intents` one key is one voice however many versions it named; k distinct keys and a majority to close | CWE-294 |
| Self-promotion (T) | keys that upload for the publisher do not count, also when they became uploaders after they reported | CWE-863 |
| Who asked or tested (I) | only gaps with at least k reporters are listed; answers hold counts, never key ids; nothing is written to disk | CWE-359 |
| Free text in answers (T) | app ids, version labels, menu words and whole numbers only | CWE-20, OWASP LLM01 |
| Flooding (D) | the budget of 120 replay reports per key per hour is shared with pack votes; 1,000 live intent reports per key (its own oldest makes room) and 20,000 per gateway; 200 rows, 5 candidates, 64 `intents` rows per pack | CWE-400, CWE-770 |

"Closed" is what k testers say. It is not trust: a node still imports only from publishers its owner listed and checks
every step against the live screen (ENW-R4).

**Limits**

- k keys of one person can close a gap with a bad skill. The people who asked for it then report it as failing, and
  the gap opens again once the failures are no longer outnumbered.
- Gap reports and intent reports live in memory. After a restart the board starts empty and fills as nodes report;
  packs, pack votes and the `intents` lists stay.
- The board covers the packs of this gateway only, not heads learned from other gateways (section 9).
- **Nothing is paid.** The plan row also proposed contributor credits for the publisher of the first answer. That needs
  the project owner's decision and is not built. It would also have to record the moment of closing, because the board
  is worked out again from the reports that are alive now.

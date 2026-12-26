# 06 · Repository split: P2P-AI (public release) and the private master repository (master gateway and its frontend)

<!--
  Purpose: plan how the master gateway, its admin frontend and the later autopilot/auto-improve IDE move into the
  existing private master repository, while P2P-AI becomes the public release repository.
  Covers what moves, what must stay public, the mechanism that avoids a drifting fork, the history clean-up before
  P2P-AI goes public, and the scoped admin access to opted-in gateways. Extends ADR-032 and ADR-037.
  Part of the Brainstormed.md notebook.
  Trust boundaries touched (when built): master -> member gateway admin commands (new, signed, scoped), the module
  and package boundary between the two repositories, repository visibility.
  Status: brainstorm 2026-12-03, proposed ADR-043. Nothing on this page is built. The private master repository exists (confirmed by
  the maintainer on 2026-12-03) and already holds ADR-032 phase 3 (the private master repository, #1, 2026-11-21). An earlier draft of
  this page said it did not exist, because the sandbox's GitHub integration has no access to it (HTTP 403, not 404).
-->

## 1. What the decisions already say

ADR-032 decided four things that this page keeps:

1. The master is "the Go gateway as an open root federation hub plus a small registry service, deployed from
   the private master repository".
2. `decentralized/` is **copied**, not moved, to the private repository, because all nodes and the Go gateway use
   its protocol.
3. Private parts live in the private master repository: hosting, key custody and the Cloudflare setup.
4. The master URL and its public key ship in releases.

**The private repository already exists.** According to [master-gateway-design.md](../features/master-gateway-design.md)
section 7, ADR-032 phase 3 was built and merged there on 2026-11-21 (the private master repository, #1):

* the master registry service (`POST /v1/register`, signed `GET /v1/stuns` and `GET /v1/gateways`);
* the Compose deploy of the Go gateway as the open root hub;
* the copied `decentralized/` code (`gateway`, `gateway-core`, `web`, `directory`).

Phase 6, the live Cloudflare domain, is still open. This page builds on that repository; it does not start a new one.
Its contents were not inspected for this brainstorm, because the sandbox's GitHub integration has no access to it.

ADR-037 then made master sharing **opt in** (`GATEWAY_MASTER` default `off`, node `serve_master` default `false`).

The request adds three things:

* P2P-AI becomes the **public** release repository. It is private today: `gh repo list` shows it as private.
* The master's **frontend** moves to the private repository too.
* The master gets **admin access to opted-in gateways**.

## 2. What moves and what must stay public

**The principle (Kerckhoffs).** Everything a volunteer runs, and everything that decides what the master can do to
them, stays public so it can be audited. Only the master's own operations move. A volunteer must be able to read
exactly what a master admin command can and cannot do on their gateway.

| Part | Today | Goes to | Why |
|---|---|---|---|
| `master.go`, `master_test.go` (member side: the opt-in link, origin `master`) | Public repo | **Stays public** | It runs on volunteers' gateways; it is the trust boundary |
| `federation_hub*.go`, `federation_member*.go` | Public repo | **Stays public** | Anyone can run a hub (ADR-024); the master is just the root hub |
| Node `serve_master` gate (`P2P-AI-Nodes/Go`, `master_origin_test.go`) | Public repo | **Stays public** | Node-side refusal must be auditable |
| Verifiers of master-signed lists (`P2P-AI-Desktop/core/src/master_list.rs`, vectors) | Public repo | **Stays public** | Apps verify the master; the vectors are the spec |
| **New: admin-command verifier and policy on the member side** (section 4) | — | **Public** | The scope rules must be readable by the people they apply to |
| Master registry service, deployment, Cloudflare config, key custody runbooks | The private master repository (ADR-032) | Private | Operations |
| **Master admin frontend** (world map of shards, opted-in gateways, proposals queue, routing studio for the master's own traffic) | — | **Private** | Operations UI |
| Master-only analytics (network-wide demand, Auto-N proposals, EV-1 evolved scheduler weights) | — | Private | Uses aggregated data; proposals flow back to public as PRs |
| P2P-AI-IDE autopilot / auto-improve fork | — | Private (section 6) | Product direction for the master's own development loop |
| Web UI components (`P2P-AI-Web/TypeScript/src/components`) | Public | **Stay public**, consumed by the private frontend as a package | No duplicated UI code |

## 3. The mechanism: consume, do not fork

A copy of the gateway in the private repository would drift the day after the split. NEXUS's integration plan
makes the same argument ("copying drifts the day after", nexus-network-runtime-plan section 5.1). Instead:

```mermaid
flowchart LR
  subgraph P2P-AI public
    GW[Go gateway module<br/>github.com/p2p-network-gpu/p2p-ai-gateway]
    EXT[gateway/ext: extension points<br/>RegisterRoute, RegisterJobKind, Hooks]
    UI[@p2p-ai/ui package<br/>from P2P-AI-Web components]
  end
  subgraph PRV["The private master repository"]
    MG[cmd/master-gateway<br/>imports GW at a pinned version]
    MX[master-only packages:<br/>registry, admin console API, analytics]
    MF[master frontend<br/>Next.js, imports @p2p-ai/ui]
  end
  GW --> MG
  EXT --> MX
  UI --> MF
```

* **Go.**
  * The public gateway module (`go.mod`: `github.com/p2p-network-gpu/p2p-ai-gateway`) gains a small,
    compile-time **extension package**: `RegisterRoute(path, handler, authLevel)`, `RegisterJobKind(name, verifier)`
    and read-only hooks (on attach, on job done).
  * The private `cmd/master-gateway` imports the module at a pinned version and registers its extras.
  * There are no plugins loaded at run time and no `plugin` package, so there is nothing to load from disk
    (CWE-829).
* **Web.**
  * The public `P2P-AI-Web` publishes its components as `@p2p-ai/ui`, a workspace package, versioned.
  * The private frontend depends on that version, so a fix in public reaches private with a version bump.
* **CI between repos.** `scripts/local_ci.py` already posts commit statuses to pull requests "in all three repos".
  The private repository adds one job that builds against the public `main` nightly, so breaking changes to the
  extension points are caught before release.

## 4. Admin access to opted-in gateways: scopes, not a master key to everything

"Admin access" must be explicit, scoped, revocable and logged. Proposed setting on member gateways (public code):

```
GATEWAY_MASTER_ADMIN   off | observe | propose | apply      (default off; needs GATEWAY_MASTER=on)
GATEWAY_MASTER_ADMIN_KEYS   the master's ADMIN public keys (separate from the work/command keys; 1-2 during rotation)
GATEWAY_MASTER_ADMIN_TTL    hours a grant lasts before the owner must renew it (default 168)
```

| Scope | The master can | The master can never |
|---|---|---|
| `observe` | Read health, shard layout, node counts per tier/pool, queue depth, versions, error rates (aggregates; no prompts, no user data) | Read prompts, answers, files, keys, accounts, logs with user content |
| `propose` | Everything in `observe` + send **proposals** (config changes, a cluster size N, model list, an evolved scheduler-weight set, an upgrade notice) that the owner accepts or rejects in their own admin UI | Apply anything |
| `apply` | Everything in `propose` + apply an **allow-listed** set of actions directly: drain or undrain a node, change `GATEWAY_CLUSTER_SIZE_*`, add or remove models from the advertised list, pause master work, rotate the master link | Run commands on nodes (ADR-004), touch the sandbox or isolation level, change trust levels, read secrets, change the owner's own keys or accounts, turn off opt-out |

**Mechanics.**

* Each admin command is a signed envelope: Ed25519, admin key pinned, nonce, issued-at, expiry of 5 minutes or
  less, target gateway id and the scope it needs.
* The member verifies the envelope, checks that the scope is at or below its setting and that the action is on the
  allow-list, then executes it and logs it.
* Every command goes into a local append-only audit log that the owner sees in the admin UI, with a "revoke"
  button that sets the scope to `off` immediately.
* **Two-person rule on the master side** for `apply`. The private console needs two operators to sign. This is
  enforced in private code, and the member checks for two signatures when `apply` is used, which is public code.
* **Kill switch.** `GATEWAY_MASTER_ADMIN=off`, or `GATEWAY_MASTER=off`, ends everything. No master command can
  change either setting.

## 5. Before P2P-AI goes public: history and secrets

Changing a repository from private to public publishes **its whole history**. Before the switch:

1. **List what must never be public:** private deployment notes, key material (even test keys that were ever real),
   internal hostnames, and anything ADR-032 says belongs to the private master repository.
2. **Scan the full history**, not only the tip: `gitleaks detect --log-opts="--all"`. `HistoryTest` runs already
   call gitleaks per run, and `verify` does a secret-pattern scan.
3. **Rewrite or start fresh.**
   * Option A: `git filter-repo --path <private paths> --invert-paths` on a mirror. This changes every commit id,
     so it breaks existing clones, and open pull requests must be recreated.
   * Option B: publish a **fresh public repository** from a cleaned tree, with one squashed "public release" commit
     plus future history. The private repository keeps the full history.
   * Option B is simpler and safer when the history holds anything sensitive.
4. **Rotate** every secret that was ever committed, even if it was removed later.
5. **The size of the history.** `HistoryTest` holds 13,186 tracked files. Decide whether the public repository
   carries it (it is evidence for the site's history explorer) or links to an archive.

## 6. Later: the private P2P-AI-IDE for autopilot and auto-improve

* **GitHub does not allow a private fork of a public repository.** Create `P2P-AI-IDE-Private` as a new private
  repository and push a mirror of P2P-AI-IDE into it (`git push --mirror`). Keep `upstream` pointing at the public
  repository and merge it regularly.
* **What the private IDE adds:**
  * autopilot loops driven by the master: Dev-Orchestrator role (ADR-039 Part F), till-solved routing
    ([08](08-private-frontend-and-routing-studio.md)), ERA/AlphaEvolve-style search on tools nodes
    ([03](03-mid-prompt-and-long-horizon-agents.md));
  * auto-improve proposals against the P2P-AI repositories themselves (ADR-022).
  * Every change still lands as a pull request a person reviews. The Wikipedia RSI article notes that "the time
    spent reviewing AI-generated code became a new bottleneck" (Anthropic, May 2026). Review is the control, not an
    overhead to remove.
* **Flow back.** Generic improvements move to the public IDE as pull requests. Only master-coupled parts stay
  private.

## 7. Phases

| Phase | Work | Repo |
|---|---|---|
| RS-0 | Freeze the move list (section 2); agree scopes (section 4) | both (this page → ADR-043) |
| RS-1 | Extension package in the public gateway; `@p2p-ai/ui` package | public |
| RS-2 | The private master repository exists (phase 3 of ADR-032 merged there 2026-11-21). Add `cmd/master-gateway` on the RS-1 extension package and the admin frontend skeleton on `@p2p-ai/ui` beside the existing registry | private |
| RS-3 | Member-side admin scopes `observe` then `propose` (public code, tests, vectors) | public |
| RS-4 | Master console: opted-in gateways, shard map, proposals | private |
| RS-5 | History scan and the public switch (section 5) | public |
| RS-6 | `apply` scope with two-person signing | both |
| RS-7 | P2P-AI-IDE-Private mirror and autopilot | private |

## 8. Security

| Threat | Control | Reference |
|---|---|---|
| Master compromise takes over every opted-in gateway | Scopes; `apply` allow-list without node execution or trust changes; separate admin keys; two-person rule; short command expiry; owner revoke | NIST AC-6, AC-3; CWE-269 |
| Replay of an old admin command | Nonce + expiry + target id inside the signature | CWE-294 |
| Private code or secrets leak when P2P-AI goes public | Full-history gitleaks scan; filter-repo or fresh repo; rotate secrets | CWE-540, CWE-798 |
| Drift between public and private gateway code | Consume the public module at a pinned version; nightly build against `main` | NIST SA-10 |
| Users cannot audit what the master may do | Member-side verifier and allow-list stay public | Kerckhoffs; NIST SA-8 |

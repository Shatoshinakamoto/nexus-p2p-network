# Remote hands scope grammar (EMB-43, EMB-47, ENW-6, ENW-12)

Plan: [roadmap/EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Code: `P2P-AI-Nodes/Go/embodiedscope`.
A library that both sides of [remote hands](embodied-hands.md) use: the gateway checks a scope when a task is submitted,
the node checks it again and then every step.

## 1. Overview

"Remote hands" lets a node with a body someone else lacks (Windows with Excel, a phone, a printer, a robot arm, a
throwaway VM) do a scoped task for them. This package is the permission grammar every such task must pass. Nothing is
allowed by default, and irreversible actions cannot be expressed at all.

## 2. How it works

1. **Owner offer** (`Policy`): the node's owner switches on capabilities from a fixed menu (`desktop.app`,
   `browser.page`, `document.edit`, `files.organise`, `phone.app`, `device.print`, `device.camera.capture`,
   `robot.move`, `rehearsal.vm`), each for named apps and sandbox kinds (`vm`, `overlay`, `container`,
   `device_envelope`). A robot offer carries the owner's envelope (speed, force, zone).
2. **Signed scope** (`Sign` / `Parse`): the requester signs, for one task: node key, capability, up to 8 apps,
   intents from a menu (`navigate`, `read`, `click`, `type_handle`, `select`, `scroll`, `edit_document`,
   `create_file`, `move_file`, `rename_file`, `print`, `capture`, `move_robot`, `wait`), a reversibility limit
   (`undoable` or `compensable`), sandbox, 1-200 steps, a lease of 10-600 s, at most 30 minutes of validity, vault
   handle names (`vault:address.home.street`; values never travel) and a nonce. Ed25519 over
   `P2P-EMBODIED-SCOPE-V1\n` + canonical JSON.
3. **Admit**: node matches, capability offered, apps and sandbox within the offer, envelope inside the owner's,
   requester allowed, time window, not revoked; if the owner requires it, a revocation list younger than the max
   age (default 1 h) must be held.
4. **Lease** (`Session.Renew`): heartbeats extend the lease, never past the scope's end; a lapsed lease ends the
   session for good (dead-man stop).
5. **Check each step**: intent and app in scope, executor-classified reversibility within the limit (unknown or
   irreversible is always refused), vault handles named in the scope, step budget left.
6. **Revocation list** (`SignRevocations` / `ParseRevocations`): the private master signs lists of revoked
   scope ids and requester keys (`P2P-EMBODIED-REVOCATIONS-V1\n`); a node pins the master keys. `Session.Revoke`
   stops a live session. On the wire the list is `{"list": "<canonical text>", "sig": "<hex>"}`; the list text has sorted keys
   (`issued_at, keys, scopes, v`) so it equals the master's `canonicalize()` (the private master repository
   `GET /v1/embodied/revocations`, `MASTER_EMBODIED_REVOCATIONS=on`); `TestMasterVector` checks the master's vector. That
   address and that switch belong to the private master gateway. Nothing in this repository serves or writes a list: without a master,
   write one with `SignRevocations` and give its file to `p2phands serve --revocations`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Excessive agency of a remote model | deny by default, owner offers, per-task scope, step budget | OWASP LLM06, NIST AC-3, AC-6 |
| Pay / send / publish / delete / change credentials | no such intent or capability exists; irreversible limit not grantable; unclassified steps refused | ENW-12, CWE-636 |
| Forged or altered scope | domain-separated Ed25519, canonical JSON re-encode check | CWE-347, CWE-436, NIST SC-13 |
| Runaway or abandoned task | lease + heartbeat, 30-minute ceiling | CWE-613, ENW-6 |
| Leaked personal values | only vault handle names in scopes and steps | CWE-200, ENW-4 |
| Revoked consent still used | master-signed list, checked at admit and mid-session; stale list fails closed when required | NIST IA-5(2), CWE-636 |
| Physical harm (robots) | owner envelope caps speed/force/zone; scope must fit inside | safety envelope |

## 4. How to use it

```go
s, err := embodiedscope.Parse(raw)                 // from the network
rev, _ := embodiedscope.ParseRevocations(list, masterKeys, time.Now())
sess, err := embodiedscope.Admit(s, ownerPolicy, rev, time.Now())
for each planned step {
    if err := sess.Check(embodiedscope.Step{Intent: "click", App: "excel", Reversibility: "undoable"}, time.Now()); err != nil { stop }
    run the effector, write the receipt
    sess.Renew(time.Now()) // on each heartbeat
}
```

## 5. Dependencies

Go standard library only.

## 6. Limitations & known risks

- The executor (NEXUS saga journal EMB-18, receipts EMB-23) classifies reversibility; a wrong classification is the
  main residual risk, so classification defaults to irreversible when unknown.
- The library checks a revocation list that it is given; it does not fetch one. Since 2026-12-26 `p2phands serve` fetches and
  requires the master's list with `--revocations` and `--revocations-key` ([p2phands](../commands/p2phands.md)). Without them
  a scope or requester that the master revoked is admitted until it expires; then name the requesters you trust
  (`--requesters`). A program built on the Go helper sets `Provider.Revocations` and `RequireRevocations`.

## 7. Troubleshooting

Error words: `bad_scope`, `bad_signature`, `not_for_this_node`, `capability_not_offered`, `app_not_allowed`,
`sandbox_not_offered`, `requester_not_allowed`, `scope_not_yet_valid`, `scope_expired`, `revoked`,
`revocations_stale`, `lease_lapsed`, `intent_not_in_scope`, `irreversible_refused`, `reversibility_over_limit`,
`step_budget_spent`, `handle_not_in_scope`.

## 8. Test evidence

[HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae](../../HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae/RUN.md)
(`embodiedscope` tests: admit/steps, undoable limit and lease, shape refusals, tamper and node checks, robot envelope,
revocations).

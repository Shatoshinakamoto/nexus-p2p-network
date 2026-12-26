# Routing presets on the gateway (NR-13, RS-2d)

<!--
  Purpose: feature page for routing_presets.go, the gateway routes that check and store routing studio presets.
  Built 2026-12-07 by the thread "Restructure P2P-AI network for NEXUS nodes". Opt-in: GATEWAY_ROUTING_PROFILES=on.
-->

## 1. Overview

The routing studio in the private master repository (`master/web/src/studio/routing.ts`) builds a **routing preset**. A preset holds
the two routing request headers (`X-P2P-Engine-Policy` and `X-P2P-Route`) and the `GATEWAY_*` settings they need.
Before this page's work a preset lived only in the operator's browser. With `GATEWAY_ROUTING_PROFILES=on` a gateway can:

* check a preset against its own rules and tiers (a dry run, the "propose" step of brainstorm page 18 section 5);
* store presets under a name, so an operator or a script can fetch the same preset later;
* say which `GATEWAY_*` lines differ from the running gateway.

It never changes the running gateway. Settings still come from the environment at start, and callers still send the
headers themselves.

## 2. How it works

| Route (admin key) | What it does |
|---|---|
| `POST /v1/admin/routing/profiles/check` | Dry run: `{valid, problems[], notes[], sha256}`. |
| `POST /v1/admin/routing/profiles/{name}` | Check, then store. A preset with problems answers 400 and is not stored. |
| `GET /v1/admin/routing/profiles` | List: name, target, sha256, saved_at. |
| `GET /v1/admin/routing/profiles/{name}` | The preset and a fresh check against this gateway now. |
| `DELETE /v1/admin/routing/profiles/{name}` | Remove it. |

The check uses the gateway's own code paths:

* `X-P2P-Engine-Policy` goes through `parseEnginePolicy`.
* `X-P2P-Route` goes through `parseRoute` for chat, or `parseRunRoute` for agent-run starts, with **this
  gateway's** tier names.
* The `gateway_env` lines go through `fabricConfigFromEnv` and `validate`, the same reader and checks the gateway
  runs at start.

The answer's text is the gateway's own fixed refusal message.

The preset document (written by the studio's `buildProfile`):

```json
{
  "kind": "p2p-ai-routing-preset", "version": 1, "target": "run",
  "headers": {"X-P2P-Engine-Policy": "nexus", "X-P2P-Route": "until-solved:edge,apex"},
  "gateway_env": ["GATEWAY_ENGINE_ROUTING=auto", "GATEWAY_AUTO_CLUSTERS=off", "GATEWAY_FIT_ROUTING=on"],
  "warnings": []
}
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malformed or oversized presets | Closed shape (unknown keys refused), fixed kind and version, target `chat` or `run`, 16 KiB body, at most 16 settings lines and 4 warnings from a fixed list | CWE-20, CWE-400 |
| Header or environment injection | No control characters anywhere. Only the two routing headers. Only the `GATEWAY_*` keys the studio writes (engine routing, auto clusters, fit routing, cluster numbers), each once | CWE-93, CWE-113, CWE-78 |
| Reflected input in errors | Fixed messages only; the input is never echoed | CWE-209 |
| Path tricks in names | Names `^[a-z0-9][a-z0-9-]{0,47}$`; `check` is reserved | CWE-22 |
| Store growth | 32 presets at most (409 above) | CWE-770 |
| Lost or clobbered presets | Optional file written owner-only and atomically. An unreadable file makes every route answer 503 and is never overwritten | CWE-732, fail closed |
| A preset changes routing | It cannot. Storing is a record, and settings change only on restart | NIST AC-6, CM-3 |
| Who changed what | Admin writes are recorded by the admin audit trail (`admin_observe.go`) | NIST AU-2 |

**Since RS-2a (2026-12-07):** with `GATEWAY_ADMIN_SCOPES=on` an `admin_propose` key may run the check but not
store or delete; full `admin` keys may store and delete ([admin scopes](admin-scopes.md)). The split is enforced in
`admin_scopes.go` before any handler runs, and `admin_scopes_test.go` proves an `admin_propose` key gets 403 on store and
delete (the old `TODO(security)` in `routing_presets.go` is closed, 2026-12-07).

## 4. How to use it

1. Set `GATEWAY_ROUTING_PROFILES=on`. Optionally set `GATEWAY_ROUTING_PROFILES_FILE=/data/routing-profiles.json`,
   then restart.
2. Download a preset from the studio, then check it:
   `curl -sS -X POST "$GW/v1/admin/routing/profiles/check" -H "Authorization: Bearer $ADMIN_KEY" --data @routing-preset.json`
3. Store it: `POST /v1/admin/routing/profiles/coding` with the same body.
4. To use it, set the listed `GATEWAY_*` lines in the gateway environment, restart, and send the stored headers on
   requests.

## 5. Dependencies

Go standard library only. No new module.

## 6. Limitations and known risks

* No admin scopes yet (see section 3).
* Settings are not applied live. That is deliberate: a restart keeps the configuration change explicit (NIST CM-3).
* A preset checked against one gateway's tiers may be invalid on another. `GET .../{name}` re-checks against the
  current tiers each time.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 404 `routing profiles are off` | `GATEWAY_ROUTING_PROFILES` is not `on` |
| 400 `invalid_profile` with `problems` | The gateway would refuse the headers or settings; the problem texts are the gateway's own |
| 409 `profiles_full` | 32 presets stored; delete one |
| 503 `profiles_unavailable` | The file could not be read; fix or move it and restart |

## 8. Test evidence

`routing_presets_test.go`: off by default and admin-only; the dry run uses the gateway's tiers, policies and setting
checks (6 bad presets); 12 hostile shapes refused without echo; store, list, get, delete, a 0600 file that survives
a restart, the 32-preset cap, and a corrupt file failing closed; two presets written by the real studio accepted.
Run: `HistoryTest/runs/2026-12-07_043532Z_gateway_b9478a1` (the 5 new tests and the full gateway suite pass).

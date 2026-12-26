# Directory of providers

Row DSV-91 of [DECENTRALIZED-SERVICES-PLAN.md](../roadmap/DECENTRALIZED-SERVICES-PLAN.md).

## 1. Overview

Who offers which service on this gateway, since when it is known, and how reachable it was. Every number is what the gateway
measured itself. There are no stars, no score and no ranking; what was not measured is `null`.

## 2. How it works

- Once a minute the gateway notes which approved nodes are there. **Reach** is the share of these minutes in the last 30 days,
  counted from the minute it first heard from the node, and only while the gateway itself ran.
- For **storage**, reach is the share of random block checks that the provider passed ([peer-hosting.md](peer-hosting.md), "Prices").
- Days older than 30 are dropped; a node not seen for 90 days is forgotten. The list is ordered by name.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A node praises itself | Its own claims about reach are not read | CWE-345 |
| The list gives away addresses or keys | An id is a one-way hash of the key; no address, no peer id | CWE-200 |
| Somebody learns of models they may not use | Models are listed as far as your key may use them | CWE-639 |
| The file is damaged | The start stops, so a history is not silently begun again | CWE-636 |
| It grows without end | At most 5000 nodes and 30 days each | CWE-770 |

## 4. How to use it

Set `GATEWAY_DIRECTORY_FILE=/data/directory.json` ([gateway-compose.md](../configuration/gateway-compose.md)), then:

```bash
curl -s "$GW/v1/p2p/directory?service=web" -H "Authorization: Bearer $KEY"
```

`service` is `browser`, `media`, `models`, `sandbox`, `storage` or `web`; without it you get all.

```json
{"object": "list", "measured_by": "GATEWAY_ID", "data": [
  {"id": "p-5f0c...", "name": "attic-pc", "trust": "trusted", "services": ["models", "web"], "models": ["MODEL"],
   "known_since": 1790000000, "reach": {"measure": "minutes_online", "good": 40100, "of": 43200, "days": 30}},
  {"id": "p-91aa...", "name": null, "trust": null, "services": ["storage"], "models": [], "known_since": 1790000000,
   "reach": {"measure": "checks_passed", "good": 59, "of": 60, "days": 30}, "price_micro_usd": {"gib_day": 500, "gib_sent": 2000}}]}
```

## 5. Dependencies

None new; Go standard library.

## 6. Limitations and known risks

- It shows the view of **one** gateway. A break in its own connection looks like a break of every node. It cannot be used with
  `GATEWAY_REDIS_URL`.
- Reach says that a provider was there, not that its work was good or fast.
- Storage providers appear only when the gateway keeps file buckets on them.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| 404 `directory_off` | `GATEWAY_DIRECTORY_FILE` is not set |
| `reach` is `null` | Nothing was measured yet; wait a few minutes |
| The gateway does not start: "damaged" | Move the file away; the history then begins again |

## 8. Test evidence

`provider_directory_test.go`. Run: [gateway](../../HistoryTest/runs/2026-12-26_151143Z_gateway_4a2783a/RUN.md).

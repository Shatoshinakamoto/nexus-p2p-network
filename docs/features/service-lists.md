# Service lists of the gateway (A-10)

Off by default. Switch: `GATEWAY_A10_MARKETPLACE=on`. Routes: [api/gateway.md](../api/gateway.md), the rows marked A-10.

## 1. Overview

With the switch on, the gateway keeps four lists in memory: a fixed catalogue of 20 kinds of service, signed offers of spare
capacity, reservations of that capacity, and records of previews and usage. They let programs find each other and agree.

**The gateway only keeps the lists.** It does not start a service, publish a site, move money or check that an offer is true.
A preview record names a public address; nothing is uploaded there. For sites and files on other people's computers see the plan
of the peer services.

## 2. How it works

```mermaid
flowchart LR
  P[Provider] -->|offer signed with its Ed25519 key| G[Gateway lists]
  U[User key] -->|reserve within the offer| G
  G -->|path: direct, rendezvous or relay| U
  P -->|signed usage receipt| G
```

A restart empties the lists. Each gateway has its own.

## 3. How it is secure

| Risk | Control | Reference |
|---|---|---|
| Somebody replaces another provider's offer | The first key of a `provider_id` stays bound while the offer lives | CWE-345, NIST IA-5 |
| An old offer is sent again | Every offer has a one-time number, remembered until the offer ends | CWE-294 |
| The lists fill the memory | At most 10,000 offers and 100,000 one-time numbers; then new offers are refused | CWE-770, NIST SC-5 |
| An offer points a program at its own network | Addresses must be `https` and public: no private, loopback, link-local or shared (`100.64.0.0/10`) address, no short number forms such as `127.1`, no names without a dot or with local endings such as `.lan` | CWE-918, NIST SC-7 |

A name can still resolve to a private address. A program that opens an address of an offer must check it after the name lookup.

## 4. How to use it

```sh
GATEWAY_A10_MARKETPLACE=on   # in the gateway's environment
curl -s -H "Authorization: Bearer $KEY" http://127.0.0.1:8080/v1/p2p/marketplace/catalog
```

## 5. Dependencies

None beyond the Go standard library.

## 6. Limitations and known risks

- An offer is the provider's word. Nothing measures the capacity.
- The lists are for trying things out on a gateway whose users know each other. Leave them off on an open gateway.

## 7. Troubleshooting

| Answer | Meaning |
|---|---|
| 404 `a10_marketplace_off` | The switch is off |
| "provider capacity registry full" | One of the limits in section 3; entries leave when they expire |
| An offer with a refused address | See the address rule in section 3 |

## 8. Test evidence

Tests: `provider_capacity_test.go`, `a10_http_test.go`, `e_faults_test.go`. Runs:
[gateway](../../HistoryTest/runs/2026-12-26_143933Z_gateway_9e07525/RUN.md) (2,628 passed);
[nodes, clients and apps](../../HistoryTest/runs/2026-12-26_143933Z_nodes_8aa3518/RUN.md);
[code scan, scripts and container stack](../../HistoryTest/runs/2026-12-26_143934Z_ci-checks_8aa3518/RUN.md).

# Public network, consume side: open joining on the federation hub

Phase 3b of the decentralized network ([ADR-021](../DECISIONS.md), [design](decentralized-network-design.md) section 4).

## 1. Overview
The federation hub ([federation-hub.md](federation-hub.md)) normally needs an enrollment token per member and an admin approval.
With `GATEWAY_FEDERATION_HUB_OPEN=true` a member gateway may join **without a token**; it is approved automatically at trust
`public` only. This is the consuming gateway's door in the public network: gateways that offer capacity dial in, and requests
whose key allows `min_trust: public` can run on them. The offering side (a member that finds hubs by discovery) is the next slice.

## 2. How it works
- A hello without a valid token is admitted when open joining is on. The member keeps the normal proof of key possession.
- New open members are recorded as `approved`, trust `public`, `approved_by: open-joining`, with the reserved token id `t000000000000`.
- At most `GATEWAY_FEDERATION_HUB_OPEN_MAX` (default 20, 1..1000) non-revoked open members exist; more get 503 `registry_full`.
- Open-joined members go into the cluster `GATEWAY_FEDERATION_HUB_OPEN_CLUSTER` (default `volunteers`, created on first use; `none` = no cluster; [federation-hub.md](federation-hub.md) 2.6). A cluster is a label only; it never raises trust.
- A member that joined with a token cannot be re-joined tokenless (403), and a revoked member stays out.
- The existing rules stay: plain chat only, pseudonym per user, answers rebuilt and token-capped, entries only at the member's level.
- Admins can revoke any member (`DELETE /v1/admin/federation/members/{id}`).

## 3. How it is secure
Opt-in and default off; fail closed config (cap 1..1000, CWE-636); never above `public` (CWE-269, NIST AC-6); bounded (CWE-770);
no token downgrade or hijack (CWE-287); key proof still required (NIST IA-3). Public requests run only for keys created with `min_trust: public`.

## 4. How to use it
```
GATEWAY_FEDERATION_HUB=on        # plus the usual hub settings
GATEWAY_FEDERATION_HUB_OPEN=true
GATEWAY_FEDERATION_HUB_OPEN_MAX=20
GATEWAY_FEDERATION_HUB_OPEN_CLUSTER=volunteers   # cluster name ([a-z0-9][a-z0-9-]{0,31}) or none
```

Optional (2026-12-07): `GATEWAY_FEDERATION_HUB_OPERATOR=on` makes every open join name a signed-in person and caps
members per person; members set `GATEWAY_FEDERATION_OPERATOR=on`. Settings and answers:
[operator-identity-and-limits.md](operator-identity-and-limits.md) section 4.2.

### Advertising the hub
Set `GATEWAY_DISCOVERY_HUB_URL` (public https member address). The advertisement then carries `offers_public: true`, `hub_url` and
`hub_public_key` (the hub command key). Start-up fails if the URL is set without `GATEWAY_FEDERATION_HUB=on` and `GATEWAY_FEDERATION_HUB_OPEN=true`,
or the open hub has no URL, so the record never promises a door that is shut. Nodes check the new fields strictly (both or neither).

## 5. Dependencies
None new (no package change).

## 6. Limitations and known risks
Open members are strangers: they can give wrong answers or read prompts. Use only for `min_trust: public` keys and say so to users
(design section 4.4). They can fill the cap (availability only). The offering member (a gateway that reads `hub_url` and `hub_public_key` from discovery and joins) is [public-offer-auto.md](public-offer-auto.md).

## 7. Troubleshooting
401 on hello: open joining is off. 503: cap reached. 403: the key is revoked, or joined with a token before.

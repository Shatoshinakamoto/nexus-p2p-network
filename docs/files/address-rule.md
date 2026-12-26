# The address rule: `netguard` and `address_rule.ts`

## What it is

One list of IP address ranges that answers one question: may this program connect to an address that **somebody else
supplied**? Such addresses come from a node that registered itself, a relay or gateway advert, a webhook of an agent
run, a public offer, or a page that a witness is asked to check. Before 2026-12-22 several features had their own,
slightly different lists; now they share this one.

The rule exists once per language. All copies are held together by one test file:

| File | Read by |
|---|---|
| `P2P-AI-Nodes/Go/netguard/netguard.go` | the Go gateway (`P2P-AI-Gateways/Go`) and the Go node module (`P2P-AI-Nodes/Go`); Go code outside this repository can import it too |
| `decentralized/gateway-core/src/address_rule.ts` | the TypeScript gateway's connections to nodes (`node_dial.ts`) |
| `decentralized/protocol/src/address_rule.ts` | the same text again for the protocol library (adverts, peers); a gateway-core test fails when the two files differ |
| `P2P-AI-Nodes/Go/netguard/testdata/address-classes.json` | 91 addresses with their expected class; the Go and the TypeScript tests both read it |

Names are checked by the address they resolve to. A relay address of a node (`--relays`, `p2preach`) that is written as
`localhost` or ends in `.localhost` is refused by name as well, unless private addresses are allowed (since 2026-12-26).

The lists are code, not a setting: no environment variable and no file at run time can change them.

## The four classes

| Class | Meaning | May a program connect? |
|---|---|---|
| `never` | cloud metadata, link-local, multicast, reserved and unallocated space, addresses with a zone | no, whatever the settings say |
| `private` | loopback, private networks, carrier NAT, unique local addresses, IPv6 tunnels | only where the operator allowed private addresses for this use |
| `special` | set aside for documentation, benchmarks and protocol use | treated like `private`; the reach code lets it pass because the NAT labs use these ranges as their "internet" |
| `public` | ordinary public addresses | yes |

An address that fits no entry is `never` for IPv6 outside `2000::/3`, and `public` for IPv4.

## Every entry

Added on 2026-12-22 by the "Build embodied AI network in P2P-AI" work stream after its review of the gateway's
outgoing requests ([SECURITY-LOG.md](../SECURITY-LOG.md)). Sources were looked up the same day: the
[IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and
[IANA IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) special-purpose registries, and the cloud
providers' own pages named below.

### Never

| Range | Why |
|---|---|
| `0.0.0.0/8` | "This network"; `0.0.0.0` reaches the local machine on Linux |
| `169.254.0.0/16` | Link-local. The metadata services of AWS, Google Cloud, Azure, Oracle Cloud and most others answer at `169.254.169.254`, Scaleway's at `169.254.42.42` |
| `224.0.0.0/4`, `240.0.0.0/4` | Multicast; reserved space and the broadcast address |
| `100.100.100.200` | [Alibaba Cloud metadata](https://www.alibabacloud.com/help/en/ecs/overview-of-ecs-instance-metadata), inside the carrier NAT range |
| `168.63.129.16` | [Azure's host-control address](https://microsoft.github.io/AntiSSRF/ipaddressranges); it looks public but answers only the virtual machine that asks |
| `192.0.0.192` | [Oracle Cloud classic metadata](https://docs.oracle.com/en/cloud/iaas/compute-iaas-cloud/stcsg/retrieving-instance-metadata.html) |
| `fd00:ec2::/32` | [AWS over IPv6](https://docs.aws.amazon.com/whitepapers/latest/ipv6-on-aws/supporting-amazon-vpc-services.html): metadata `::254`, DNS `::253`, time `::123` |
| `fd20:ce::254` | [Google Cloud metadata](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata) on IPv6-only machines |
| `fd00:c1::a9fe:a9fe` | [Oracle Cloud metadata](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) on IPv6-only networks |
| `fd00:42::42` | [Scaleway metadata](https://docs.cloud-init.io/en/26.1/reference/datasources/scaleway.html) |
| `64:ff9b:1::/48` | Local-use NAT64 (RFC 8215): each network chooses where the IPv4 part sits, so it cannot be judged |
| every IPv6 address outside `2000::/3` that is not listed on this page | `::`, link-local `fe80::/10`, multicast `ff00::/8`, IPv4-compatible forms, unallocated space |
| an address with a zone (`fe80::1%eth0`) | It names a network card of this machine |

### Private

| Range | Why |
|---|---|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Private networks (RFC 1918), Docker's bridges, home routers |
| `100.64.0.0/10` | Carrier NAT (RFC 6598); VPN overlays use it too |
| `127.0.0.0/8`, `::1` | This machine |
| `fc00::/7`, `fec0::/10` | Unique local and the old site-local addresses |
| `2002::/16`, `2001::/32` | 6to4 and Teredo tunnels: they reach wherever the far end sends them, so they are never `public` |

### Special

| Range | Why |
|---|---|
| `192.0.0.0/24`, `2001::/23` | IETF protocol assignments |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20` | Documentation |
| `198.18.0.0/15` | Benchmarks |
| `192.88.99.0/24` | The former 6to4 relay address |

### IPv4 addresses written inside IPv6

They are judged as the IPv4 address that the connection would really reach:

| Form | Judged as |
|---|---|
| IPv4-mapped (`::ffff:a.b.c.d`) and the public NAT64 prefix (`64:ff9b::a.b.c.d`) | the class of `a.b.c.d` |
| 6to4 (`2002:aabb:ccdd::`) | the class of the IPv4 part, at most `private` |
| Teredo (`2001:0:…`) | the more closed one of its server and its client address, at most `private` |

## Who uses it, and with which switch

| Connection | Private addresses |
|---|---|
| Go and TypeScript gateway to a node that registered itself ([node-endpoint-guard.md](../features/node-endpoint-guard.md)) | `GATEWAY_ALLOW_PRIVATE_NODES` for all, `GATEWAY_NODE_PRIVATE_HOSTS` for single services |
| Gateway to an agent run's webhook ([a2a-server.md](../features/a2a-server.md)) | never; port 443 only |
| Gateway probing or joining public offers, and a federation member that found its hub in an offer ([public-offer.md](../features/public-offer.md), [federation-member.md](../features/federation-member.md)) | never |
| Gateway to an MCP connector ([connectors.md](connectors.md)) | never |
| Go node to a gateway it found by discovery ([node-discovery.md](../features/node-discovery.md)) | never, except a gateway found on the local network by the operator's own LAN search |
| Go node to a relay or a rendezvous service, `p2preach`, `p2pegress` ([native-reach.md](../features/native-reach.md), [p2pegress.md](../commands/p2pegress.md)) | `reach.allow_private_relay`, `--allow-private-relay`, `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE` |
| Sandbox egress proxy ([egress-proxy.md](../features/egress-proxy.md)) | never |
| Witness checking a page ([embodied-trust.md](../features/embodied-trust.md)) | only addresses the operator listed |
| Decentralized gateway to directories and peers ([decentralized-gateway.md](../features/decentralized-gateway.md)) | never; `DGW_DISCOVERY_PRIVATE_ALLOW` opens listed ranges for the advert it sends (test stacks only) |

Addresses that the operator typed into a setting (a model backend, a mail server, a hub address) are not claims of a
stranger and do not go through this rule.

The Python, TypeScript, Rust and C++ nodes are deprecated ([DECISIONS.md](../DECISIONS.md), ADR-034) and get no new
hardening, so they keep their older checks. Use the Go node.

## How to change it

1. Change `netguard.go` **and** both `address_rule.ts` files, and add addresses for the new entry to
   `address-classes.json` (one inside the range, one just outside).
2. Run the tests of both languages:

   ```bash
   (cd P2P-AI-Nodes/Go && go test ./netguard)
   (cd decentralized/gateway-core && npm test)
   (cd decentralized/protocol && npm test)
   ```

3. Add the entry to the tables above with its source and date, and an entry to [SECURITY-LOG.md](../SECURITY-LOG.md).

A new cloud metadata address belongs in `never`. Opening a range that is closed today needs the owner's approval.

## What goes wrong when it is wrong

* **Too open:** someone who registers a node or publishes an advert can make the gateway or a node call services that
  only the operator's network should reach (server-side request forgery, CWE-918), up to the cloud's metadata service
  with the machine's credentials.
* **Too closed:** ordinary nodes are refused. The log line names the setting, the caller sees "node unreachable".
* **Checked in the wrong place:** a check on the text of a URL is not enough, because a name can resolve to any
  address, and to another one the next time (CWE-350, CWE-367). Use `netguard.Control` on the dialer, or `NodeRule.call`
  in TypeScript; both judge the address the connection is really made to.

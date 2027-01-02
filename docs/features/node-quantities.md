# Node hardware numbers with units (OMS-N2)

## 1. Overview

A node tells its gateway how much memory it has. The older fields hide the unit in their name (`vram_total_bytes`,
`vram_gb`), so a node that sends gigabytes where bytes belong is silently believed. The optional field `quantities` puts
the unit beside the number, and the gateway refuses what does not fit.

## 2. How it works

```mermaid
flowchart LR
  C[node.json: link_bandwidth, link_latency] --> N[Go node]
  H[probed memory] --> N
  N -- "quantities" --> G{gateway checks unit and range}
  G -- wrong --> R[400, nothing changes]
  G -- fine --> A[operator's node list; vram and ram may lower the claim]
```

- Both sides use one table of units, `P2P-AI-Nodes/Go/quantity`. Its names are those of the
  [.nxs sheet format](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nxs-sheet-format.md).
- `vram` is the largest single device, `ram` the whole memory. The gateway uses the lower of these and the older fields.
- `bandwidth` and `latency` are what the node's operator wrote. They are shown and used for nothing else.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A number in the wrong unit reaches routing | The expected dimension is fixed per name; bare numbers and unknown units are refused | CWE-1284, NIST SI-10 |
| A node claims more to get more work | The field can only lower a claim; the operator's approval still caps it | CWE-345, NIST AC-6 |
| Huge or hostile text | 32 bytes at most, one simple pattern, exact arithmetic, a limit per name | CWE-400, CWE-20, OWASP ASVS V5 |
| Text in logs and answers | Refusals are fixed texts that name the field only | CWE-117 |

The values are still the node's own word. Nothing measures them.

## 4. How to use it

A Go node sends `vram` and `ram` by itself. To state your line, add to `node.json`:

```json
{ "link_bandwidth": "12.5MB/s", "link_latency": "20ms" }
```

| Key | Type | Default | Allowed | Security effect |
|---|---|---|---|---|
| `link_bandwidth` | text | empty (not stated) | above 0 to 1 TiB/s, in bytes: a 100 Mbit/s line is `12.5MB/s` | Shown to the gateway's operator. A wrong value stops the node at start |
| `link_latency` | text | empty (not stated) | up to `60s` | As above |

The operator reads them with `GET /v1/admin/nodes/attached`, under `claimed.quantities`.

## 5. Dependencies

Go standard library only. Nothing to check for known vulnerabilities.

## 6. Limitations

- Only the Go node sends the field. Nodes in the other languages work as before.
- `Mbit/s` is refused with a hint instead of converted, because the sheet format has no such unit.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| `quantities.vram must be an amount of data (for example 24GiB)` | a time or a rate was sent as memory |
| `unknown unit: write a line speed in bytes, 100 Mbit/s is 12.5MB/s` | divide the bits by eight |
| `quantities has an unknown name` | only `vram`, `ram`, `bandwidth` and `latency` exist |
| `config: link_latency must be a time` or similar at start | correct the value in `node.json` |

## 8. Test evidence

[`2026-12-26_143459Z_gateway_1251931`](../../HistoryTest/runs/2026-12-26_143459Z_gateway_1251931/RUN.md): `quantity` tests and fuzz target, `node_quantities_test.go` (gateway), `quantities_test.go` (node).

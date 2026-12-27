# Read-only sharing of an agent conversation (SHP-N13)

Status: built 2026-12-26 in the Go node (`p2pnode --share-op`). Nothing is shared until a person starts it.
Code: `P2P-AI-Nodes/Go/internal/convshare` (seal, send, list, view), `internal/convo` (reading and cleaning a conversation),
`internal/ownfile`, `internal/teleport/redact.go`, `cmd/p2pnode/share.go`.
Related: [commands/p2pnode-share.md](../commands/p2pnode-share.md) (every argument),
[settings-share relay](settings-shares-relay.md) (the store in the gateway that carries the parts).

## 1. Overview

You show a guest what you and an agent wrote, without giving them a way to write anything. There are two kinds: a **fixed copy**
of what you read and allowed, and a **live view**, to which new messages are added. Each guest gets a link of their own. You can
end each link at once. The gateway in between stores only sealed parts and cannot read them.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as You (p2pnode)
  participant G as Gateway (settings-share relay)
  participant V as Guest (p2pnode)
  P->>P: prepare: read the file, take secrets out, write a draft
  Note over P: you read the draft and change it
  P->>P: start: shows it again, asks "yes"
  P->>G: sealed parts, last one first
  P-->>V: link https://gateway/#nxc1.KEY (you send it, any way you like)
  V->>G: asks for part 0, 1, 2 ...
  V->>V: opens and shows them
  P->>G: revoke: removes every part
```

1. **Prepare** reads a conversation file: JSON with a `messages` list, a plain list, or the JSON Lines files that coding agents
   write. Only what the person and the agent said is taken. System text, thoughts, tool input, tool output and pictures are left
   out; with `--share-tools` the names of the tools stay. Known kinds of keys, private key blocks, passwords in addresses, your
   home folder and the words you name are replaced.
2. **You read the draft.** It is an ordinary JSON file. Change it or delete messages in any editor (save it as UTF-8; a byte-order mark is accepted).
3. **Start** scans the draft again (a key in it stops everything), shows it, names guests, gateway and expiry, and waits for
   `yes`. Then it seals the text for each guest and prints one link for each.
4. **The guest** runs `p2pnode --share-op view` and pastes the link.

**Keys.** A link holds 32 random bytes behind the `#`. HKDF-SHA-256 makes the storage places and one AES-256-GCM key per part out
of them. A part is tied to its place, so parts cannot be exchanged. The text is filled up to one of nine sizes.

**With a guest key** (`--share-op guest-key`, `--share-guest-key`) the link alone opens nothing: the keys also need the guest's
private key (HPKE, RFC 9180, with ML-KEM-768 and X25519, from the Go standard library).

**Live.** The program looks at the conversation file every two seconds. New messages are cleaned, shown to you, and sent after your
`yes`. With `--share-auto` they go without a question, except batches in which something had to be taken out: those are held back.
If the file is rewritten or replaced, the live share stops.

## 3. How it is secure

Trust boundaries: the gateway, the network, the text of the conversation and the guest are untrusted.

| Threat | Control | Standard |
|---|---|---|
| The gateway or somebody on the way reads it | Sealed on your machine; the key is behind the `#` and never sent to a server | CWE-311, CWE-319, NIST SC-8, SC-13 |
| Parts changed, exchanged, left out | AES-256-GCM tag over header and place; number of parts in part 0; a missing part is an error | CWE-345, CWE-354 |
| A secret or a private name goes along | Scan and replacement, then your own reading, then a second scan that refuses; `yes` needed | CWE-200, NIST AC-22 |
| The guest writes to the agent | There is no message from guest to person in the protocol, and nothing reads one | CWE-863, NIST AC-6 |
| A link reaches the wrong person | A link for each guest, few views, expiry, revocation; optional guest key; optional key apart from the link | CWE-613, NIST AC-12 |
| Text that changes a terminal | Control, invisible and direction-changing characters are removed before sealing and refused after opening | CWE-150, CWE-451 |
| Links on a screen of processes or in a shell history | A link is read from standard input, never an argument | CWE-214 |
| Ending a share that is being extended | The list of shares is changed first, under a file lock; a part that was on its way is removed again | CWE-362 |
| The list of shares is stolen | It holds what removes the parts, not the key of the text; mode 0600 | CWE-312, CWE-732 |
| A gateway that redirects or sends endless data | Redirects are not followed, answers are limited, https is needed (http only on this computer) | CWE-601, CWE-400, CWE-918 |

**What the gateway still learns:** the network addresses of you and of each guest, when parts are stored and read, how many parts
there are, their rough sizes, how often they are read, the expiry and view limit, and whether a guest key is used. Parts of one
share that are stored one after the other from one address can be told to belong together.

## 4. How to use it

```bash
# once, on the gateway (home or LAN; "keys" asks for an API key, from guests as well)
GATEWAY_SETTINGS_SHARES=open ./gateway

# you
p2pnode --share-op prepare --share-from session.jsonl --share-out draft.json --share-redact "Example Customer"
#   read draft.json now, change it
p2pnode --share-op start --share-draft draft.json --share-gateway https://gw.example.net --share-guest Ada
p2pnode --share-op list
p2pnode --share-op revoke --share-id 1a2b3c4d

# the guest
p2pnode --share-op view          # then paste the link
```

Live: add `--share-live`. For a guest key see [the command page](../commands/p2pnode-share.md#examples).

## 5. Dependencies

Go standard library only (`crypto/hkdf`, `crypto/hpke`, `crypto/aes`, `crypto/cipher`, Go 1.27.5). No new package, so there was no
new package to check for known vulnerabilities.

## 6. Limitations and known risks

* **Nobody can take back what a guest has read** or copied. Revoking stops further reading.
* **Without a guest key the link is the key.** Whoever gets it can read, up to the number of views.
* **No scan finds everything.** Names, addresses and numbers without a known form are for you to find in the draft.
* **The guest needs `p2pnode`.** There is no web page on purpose: a page that the gateway delivers could read the key.
* A gateway in `keys` mode asks the guest for an API key too. In `open` mode it takes 30 parts per hour from one address, so a busy
  live view waits; the person is told.
* Parts live in the gateway's memory unless it has a folder for them. After its restart the shares are gone.
* At most 30 days, 1,000 views per link, about 3.7 MiB of text at the start and 512 parts in all.
* After ending a live share a small sealed word "ended" stays until the expiry, so that a waiting guest is told.
* The view limit counts openings of the first part. A live view that is open goes on until it ends.
* **Windows and macOS are not tested** (PC check SHP-PC-N13 in the plan).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `nothing was sent: message 3 of the draft holds ...` | A key is in the draft. Take it out |
| `there is nothing behind this link` | Ended, expired, views used up, or `GATEWAY_SETTINGS_SHARES` is off. Ask for a new link |
| `this part does not open with the link` | The link was cut off when it was copied, or another guest key is needed |
| `this share is made for a guest key` | Give `--share-key FILE` |
| `not everything could be removed at the gateway` | It could not be reached. The list says `revoking`: run `revoke` again |
| `the conversation file was rewritten or replaced` | The agent started a new file. Prepare a new draft |

## 8. Test evidence

Archived runs: [2026-12-26_191633Z_fleet_020dea0](../../HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0/RUN.md) (the whole workflow; two tests and the scanner step failed there) and
[2026-12-26_202336Z_fleet_3d14fe2](../../HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2/RUN.md) (the failed steps after the repairs and after joining main: pass).

# `p2pnode --share-op`: show a conversation to a guest, read-only

Status: built 2026-12-26 (SHP-N13). Feature page: [features/session-sharing.md](../features/session-sharing.md).
Code: `P2P-AI-Nodes/Go/cmd/p2pnode/share.go`, `internal/convshare/`, `internal/convo/`.

## Synopsis

```
p2pnode --share-op prepare   --share-from FILE --share-out DRAFT [--share-title TEXT] [--share-redact WORD]... [--share-tools]
p2pnode --share-op start     --share-draft DRAFT --share-gateway URL --share-guest NAME [--share-guest NAME]...
                             [--share-guest-key CARDFILE] [--share-expires 24h] [--share-views 3] [--share-live [--share-auto]]
                             [--share-redact WORD]... [--share-tools] [--share-key-apart] [--share-yes] GATEWAY [--share-state FILE]
p2pnode --share-op list      [--share-state FILE]
p2pnode --share-op revoke    --share-id ID|all GATEWAY [--share-state FILE]
p2pnode --share-op view      [--share-key KEYFILE] [--share-json] GATEWAY
p2pnode --share-op guest-key --share-out KEYFILE

GATEWAY: [--share-ca FILE] [--share-api-key-file FILE]
```

**Privileges:** the ordinary user who owns the files. Never root.

## Arguments

An argument that does not belong to the action ends the program with 2 (CWE-20). It cannot be mixed with other commands, with
`--config` or with `--fleet-*`.

| Argument | Type | Default | Allowed | Effect and security |
|---|---|---|---|---|
| `--share-op` | text | none | the actions above | |
| `--share-from` | file | none | JSON or JSON Lines | The conversation. It is only read |
| `--share-out` | file | none | must not exist | The draft, or the guest's private key. Mode 0600, never written over a file (CWE-59) |
| `--share-title` | text | the file's own title | up to 120 characters | The guest sees it |
| `--share-redact` | text, repeat | none | | A word to take out, in any upper or lower case. **With `start` the words are only looked for:** a draft that still holds one is not sent |
| `--share-tools` | switch | off | | Shows the names of the tools the agent used, never their input or output |
| `--share-draft` | file | none | | The draft you have read |
| `--share-gateway` | URL | none | `https://host[:port]`; `http` on this computer only | Must run with `GATEWAY_SETTINGS_SHARES` |
| `--share-guest` | text, repeat | none | 1 to 80 characters, at most 10 guests | For your own list; the gateway does not get it |
| `--share-guest-key` | file | none | a card `nxg1...`, with one guest | The link then opens only together with that guest's private key |
| `--share-expires` | time | `24h` | `5m` to `720h` | |
| `--share-views` | number | `3` | 1 to 1000 | How often each link can be opened |
| `--share-live` | switch | off | | Goes on with new messages, each batch after your `yes`, until Ctrl-C |
| `--share-auto` | switch | off | with `--share-live` | **No question for new messages.** Batches in which something was taken out are held back. Your reading is gone: use it only where nothing private can come up |
| `--share-key-apart` | switch | off | | Prints key and link apart, to send them two ways |
| `--share-yes` | switch | off | | **Does not ask.** For scripts that have shown the draft to a person before |
| `--share-id` | text | none | 4 or more characters of the id, or `all` | |
| `--share-key` | file | none | mode 0600 | The guest's private key |
| `--share-json` | switch | off | | One JSON object per part |
| `--share-ca` | file | the system's | PEM | Certificate authority of the gateway. Checking cannot be switched off (CWE-295) |
| `--share-api-key-file` | file | none | mode 0600 | For a gateway in `keys` mode |
| `--share-state` | file | `p2pnode/shares.json` in your configuration folder | | List of your shares, with the secret that removes them |

**Environment:** `P2P_FLEET_API_KEY` instead of `--share-api-key-file`.

**Input:** `start` reads your answers and `view` reads the link from standard input. Links are secrets, so they are no arguments (CWE-214).

**Exit codes:** `0` done; `1` refused, not confirmed, unreachable; `2` bad arguments.

**Output:** JSON on stdout (for `view` the conversation), words for a person on stderr. The output of `start` holds the links.

## Examples

```bash
# Basic
p2pnode --share-op prepare --share-from session.jsonl --share-out draft.json
p2pnode --share-op start --share-draft draft.json --share-gateway https://gw.example.net --share-guest Ada

# Common: live, two guests, two hours, one opening each
p2pnode --share-op start --share-draft draft.json --share-gateway https://gw.example.net \
  --share-guest Ada --share-guest Ben --share-live --share-expires 2h --share-views 1

# Advanced: only this guest's own key opens the link
p2pnode --share-op guest-key --share-out my.key                     # the guest; prints card and mark
p2pnode --share-op start --share-draft draft.json --share-gateway https://gw.example.net \
  --share-guest Ada --share-guest-key ada.card                      # you; compare the mark on the phone
p2pnode --share-op view --share-key my.key                          # the guest

# End everything
p2pnode --share-op revoke --share-id all
```

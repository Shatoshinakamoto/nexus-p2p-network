# p2phost

Publish static sites and keep private files on other people's computers, or lend your own computer for that.
What it is and why it is safe: [peer-hosting.md](../features/peer-hosting.md). Source: `P2P-AI-Nodes/Go/cmd/p2phost/main.go`.

Privileges: an ordinary user. Never run it as root (CWE-250).

## Synopsis

```
p2phost init      [--home DIR]
p2phost provider  list | add PEER | remove PEER | copies N | relay URL | no-relays | limit DAY,SENT   [--home DIR]
p2phost publish   --site NAME --dir DIR [--fallback FILE | --not-found FILE] [--days N] [--note TEXT] [--reviewed FILE]...
p2phost preview   --site NAME [--listen ADDR] [--with-parent]
p2phost sites
p2phost releases  --site NAME
p2phost rollback  --site NAME --to N [--days N]
p2phost put       --file FILE [--name NAME]
p2phost files
p2phost get       --name NAME --out FILE
p2phost forget    --name NAME
p2phost push      [--relay-ca FILE]
p2phost check     [--samples N] [--relay-ca FILE]
p2phost recover   [--relay-ca FILE]
p2phost key       --config FILE
p2phost serve     --config FILE [--with-parent]
p2phost status    --config FILE
p2phost limits    [--file FILE]
p2phost bill      [--from DAY] [--until DAY] [--details]
p2phost reports   --config FILE
p2phost refuse    --config FILE --site ID [--note TEXT]
p2phost allow     --config FILE --site ID
p2phost dismiss   --config FILE --site ID
p2phost page      new|list|show|edit|sync|invite|join|remove|export|publish|leave   (below)
```

## Commands

| Command | What it does |
|---|---|
| `init` | Makes the folder and `owner.secret`, prints `owner_key`. An existing secret is never replaced |
| `provider` | The list of providers, the number of copies of each private block, and the relays. `limit DAY,SENT` is the most you pay for a GiB kept a day and a GiB sent, in millionths of a US dollar; `0,0` (the default) accepts free providers only |
| `publish` | Scans the folder, then makes a new signed release on this computer. Nothing is sent |
| `preview` | Shows the newest release in your own browser until you press Ctrl+C |
| `sites` | Your sites with their address and newest release |
| `releases`, `rollback` | The history; make an older release the newest one again, with a new number |
| `put`, `files`, `get`, `forget` | Encrypt a file, list the files, get one back, remove one |
| `push` | Brings all providers up to date. It is also the repair |
| `check` | Asks every provider for random blocks and checks them |
| `recover` | Gets the list of private files from the providers, on a computer that has only `owner.secret` |
| `key` | Prints the provider's key (made at the first use) |
| `serve` | Lends this computer within the limits of the [settings file](../configuration/p2phost-provider.md) |
| `status` | Checks the settings file the way `serve` does, and shows the bytes stored per folder and sent today. Nothing is started |
| `limits` | Checks the [limits file](../configuration/lend-limits.md) of the whole computer the way every lending program does, and shows what is lent now, and why not |
| `bill` | What each provider is owed, for the days on which every check passed. It pays nobody |
| `reports` | What visitors reported about the sites you show, and the sites you refuse |
| `refuse` | Stop showing and keeping a site, within seconds, also while `serve` runs. Its reports are closed |
| `allow` | Take a site off your list of refused ones. It comes back when it is sent again |
| `dismiss` | Close the reports about a site and go on showing it |

## Options

| Option | Type, default | Meaning | Security |
|---|---|---|---|
| `--home DIR` | path; `nexus-p2phost` in the user's settings folder | The owner's folder | Holds `owner.secret`. Whoever reads it can read every private file and publish in your name |
| `--site NAME` | text; for `refuse`, `allow` and `dismiss` the site's id | Your own name for the site; visitors never see it | The site's key is made from this name, so the same name gives the same address |
| `--dir DIR` | path | Folder to publish | Links stop the publish; hidden files are skipped |
| `--fallback FILE` | path in the site | Answers unknown addresses with this file and status 200, for one-page apps | |
| `--not-found FILE` | path in the site; `404.html` when there is one | Answers unknown addresses with status 404 | Not together with `--fallback` |
| `--days N` | 1-400; 180 | Days until the release ends | A short time limits how long an old release can be shown |
| `--note TEXT` | text | A note in your own history, or why you refuse a site | Stays on this computer |
| `--reviewed FILE` | path in the site, repeat | Publish this file although the scan stopped it | **Dangerous:** only after you looked at the file. A site is public |
| `--listen ADDR` | `127.0.0.1:7745` | Address of the preview | Only addresses of this computer are accepted |
| `--to N` | number | Release to go back to | |
| `--file FILE`, `--name NAME` | path; the file's name | The file to keep, and its name in your list | The name is encrypted too |
| `--out FILE` | path | New file to write | An existing file is never overwritten |
| `--samples N` | 1-1000; 16 | Blocks to ask each provider for | |
| `--relay-ca FILE` | PEM file | Certificate of a relay with a private authority | Adds this one authority; checking is never turned off |
| `--file FILE` (`limits`) | path; the file all programs use | Check another file before it takes the place of the one in use | |
| `--config FILE` | JSON file | Settings of a provider | |
| `--from DAY`, `--until DAY` | `2026-12-31`; from the first day until yesterday | Days of the bill (UTC), both included | |
| `--details` | off | `bill`: every day with the provider's signed price, for a disagreement | |
| `--with-parent` | off | `serve`, `preview`: end when standard input closes. For programs that start `p2phost`, such as the desktop app | Nothing keeps running after the other program ended in any way (CWE-404) |

Commands that change files wait 2 seconds for another program that uses the same folder and then stop. A gateway with
[file buckets](../features/file-buckets.md) holds its folder while it runs; `provider` works all the same.

When the scan stops `publish`, the answer is `{"stopped": [{"file", "line", "kind"}]}` with exit code 1. The text that was found
is never printed.

`PEER` is `KEY@host:port`, or `KEY@relay`. `KEY` is what `p2phost key` prints on the provider's computer.

## Shared pages

`p2phost page VERB` writes [pages](../features/shared-pages.md), [tables](../features/shared-tables.md) and [canvases](../features/shared-canvas.md) together with other people. All verbs take `--home`.

| Verb and options | What it does |
|---|---|
| `new --title TEXT --as NAME [--kind page\|table\|canvas] [--file FILE]` | Starts one; default `page`. `--file` is a text or Markdown to start from, or a CSV file for a table, `-` for standard input; the title may then come from it |
| `list` | Your pages, without their text |
| `show --page ID` | One page with its blocks. `others` in a block is text that somebody wrote at the same time. A table or canvas has `parts` instead, and `shown`: the rows of each view in order |
| `edit --page ID` | Reads a JSON list of changes from standard input and prints `{"ids", "page"}`. All of them are made, or none |
| `sync [--page ID] [--relay-ca FILE]` | Gets the changes of the others and stores yours; without `--page` for all pages |
| `invite --page ID --name NAME [--role editor\|reader]` | Prints an invite code. **The code is a key:** give it to this person only (CWE-522) |
| `join` | Reads an invite code from standard input. Never put a code in an argument: other programs can see those (CWE-214) |
| `remove --page ID --member ID` | Takes a member off and makes a new reading key |
| `export --page ID [--out FILE] [--part ID]` | Prints the Markdown as JSON, or writes a new `.md` or `.html`, `.csv` for a table, `.svg` for a canvas; never over an existing file. `--part`: one view or one frame |
| `publish --page ID --site NAME [--days N] [--part ID]` | Makes a site release of it. **A site is public.** It never replaces a site that was made from a folder. Then `push` |
| `form --page ID --form ID` | Syncs and prints the code of an open form. The code lets anybody send a row, and opens nothing |
| `fill` | Reads `{"code", "cells"}` from standard input and sends an answer; without `cells` it prints the form. It needs no page of your own |
| `leave --page ID [--force]` | Removes the page here; for the owner also at the providers. `--force` goes on when a provider does not answer, which then keeps its sealed copy |

A change for `edit` has `do`: `title` (`title`), `add` (`after`, `block`), `set` (`id`, `rev`, `block`), `move` (`id`, `after`) or `remove`
(`id`, `rev`). `after` is the block before it, empty for the top; `#0` is the block that the first change of the list added. `rev` is what
`show` printed: if somebody changed the block since, both texts stay. For a table or canvas `add` has `is` and `fields` instead of `block`, and
`set` has `fields` without `rev`; an empty value removes the field. Fields: [formats](../files/shared-page-formats.md#tables-and-canvases).

## Output and exit codes

JSON on stdout, messages on stderr. The environment names the user's settings folder and, with `P2P_LEND_LIMITS`, the
[limits file](../configuration/lend-limits.md) for `serve`. Nothing else is read from it.

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | It failed; for `push` and `check` also when one provider is not in order |
| 2 | Wrong use; nothing was changed |

## Examples

```bash
# Basic: a site on one provider
p2phost init
p2phost provider add 5f0c...e1@relay
p2phost provider relay "https://relay.example.org:443/pin/PIN"
p2phost publish --site blog --dir ./public
p2phost push

# Common: private files with two copies, and a weekly check
p2phost provider copies 2
p2phost put --file photos-2026.zip
p2phost push && p2phost check --samples 100

# Advanced: a one-page app, and back to release 3
p2phost publish --site app --dir ./dist --fallback index.html --days 30 --note "new menu"
p2phost push
p2phost rollback --site app --to 3 && p2phost push

# A provider that costs something: at most $0.0005 a GiB and day, $0.002 a GiB sent; then the bill of December
p2phost provider limit 500,2000
p2phost bill --from 2026-12-01 --until 2026-12-31 --details

# A page with Bob, kept up to date by a scheduled task
p2phost page new --title "Trip" --as Ann
p2phost page invite --page PAGE_ID --name Bob
p2phost page sync

# As a provider: read reports, stop a site
p2phost reports --config provider.json
p2phost refuse --config provider.json --site SITE_ID --note "copied shop"
```

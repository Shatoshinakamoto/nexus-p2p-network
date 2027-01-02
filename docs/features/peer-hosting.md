# Peer hosting: sites and private files on other people's computers

Rows DSV-01, 02, 03, 05, 10, 11, 12, 13, 15, 70, 71, 81 and 92 of [DECENTRALIZED-SERVICES-PLAN.md](../roadmap/DECENTRALIZED-SERVICES-PLAN.md).
Command: [p2phost.md](../commands/p2phost.md). Provider settings: [p2phost-provider.md](../configuration/p2phost-provider.md).
File formats: [peer-hosting-formats.md](../files/peer-hosting-formats.md). Storage for apps: [file-buckets.md](file-buckets.md).

## 1. Overview

- **An owner** publishes a folder as a web site, or keeps private files, on computers of people they chose.
- **A provider** lends disk space and upload, inside limits they set: folders, bytes per folder, free space to keep, upload per
  day, speed, hours, and which owners.
- Nobody has to open a port. A provider behind a home router is reached through a relay.

A site stays online while its owner's computer is off. A private file can be read by its owner only.

## 2. How it works

```mermaid
flowchart LR
  O[Owner: p2phost] -->|signed release and blocks, TLS with both keys| A[Provider A]
  O -->|encrypted blocks| B[Provider B]
  O -.->|through a relay when there is no open port| C[Provider C]
  A -->|a follower copies the site and checks every block| C
  V[Browser] -->|HTTPS| C
```

1. **Blocks.** Every file is cut into blocks named by their SHA-256 hash (CIDv1, as in [community-hub.md](community-hub.md)).
   Site blocks are 256 KiB, private blocks 1 MiB. Whoever receives a block checks its hash.
2. **A release** is a list of files with their blocks. A small signed record, the *head*, names the release, its number and
   its end date. The site's address is made from the key that signs the head, so no registry is needed.
3. **Publishing** scans the folder for keys and passwords first, and stops when it finds one. Links and hidden files are not
   published (`.well-known` is).
4. **Pushing** asks each provider which blocks it lacks, sends those, then sends the head. The provider switches to the new
   release only when it has every block.
5. **Placing.** Each block of a private file goes to *N* providers, chosen by a hash of block and provider, so a list of
   places is not needed. A site goes complete to every provider in the list.
6. **Checking** asks each provider for random blocks. Pushing again repairs what is missing.
7. **Following.** A provider can follow a site from other providers. It checks the signature, the number and every block, and
   goes on showing the site when the first provider and the owner are gone.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A provider changes a page | Every block is checked against the signed release | CWE-345, NIST SI-7 |
| A provider shows an older release | A provider keeps the highest number it saw on disk and refuses a lower one, also after a restart; every head ends (at most 400 days) | CWE-294 |
| A provider reads private files | AES-256-GCM on the owner's computer; the names of the files are in an encrypted list | CWE-311, NIST SC-28 |
| Blocks are swapped, left out or cut off | Position and "last block" are part of each block's nonce | CWE-354 |
| A stranger uses a provider's disk | Only keys in `owners`, each with its own cap; nobody is allowed by default | CWE-862, CWE-770 |
| Somebody asks for a private block by its hash | It is answered as "not held" to everybody but its owner; a hash gives no claim on a block | CWE-200, CWE-639 |
| Someone in the middle, the relay included | TLS 1.3 with both device keys checked; the relay sees sealed bytes | CWE-295, NIST SC-8 |
| A site attacks another site or the provider's own | Each site has its own host name, so its own browser origin; `nosniff`; no directory of sites | CWE-346, CWE-79 |
| A path leaves the folder | Requests are looked up in the release's list and never become a path on disk | CWE-22 |
| Secrets are published by mistake | The scan stops the publish and never prints what it found | CWE-200, CWE-532 |
| A provider's disk or line fills up | Caps per folder, owner and day; free space is kept; unknown free space counts as none | CWE-400 |

| A site is harmful | Visitors report it on `/report` of the web domain; the provider stops it with one command | NIST IR-6 |
| Reports are used to flood or attack a provider | Slow total rate, 50 per site and 1000 in all, closed reasons, cleaned text, a strict page policy; no address of the reporter is kept | CWE-770, CWE-79, CWE-117, CWE-359 |
| A provider asks more than agreed | Prices are signed for one owner; above the owner's limit nothing new is sent. The limit starts at zero | CWE-345, CWE-294 |
| One customer or a slow reader uses up the provider | An owner gets at most half of the places for requests at once, people without space have places of their own, and half of the lists of sites is shared out evenly. Whoever takes no bytes for 30 seconds loses the place | CWE-400, CWE-770, NIST SC-5 |
| Somebody who has space stores a copy of your public site first | `p2phost` proves with the site's key that the site is yours, and the claim changes to you | CWE-639, CWE-862 |
| A provider claims payment for data it lost | Only days on which the owner's own checks all passed are owed | CWE-345 |

**In the gateway (A-10 routes).** The tenant of a request now comes from the API key; see the
[security log](../SECURITY-LOG.md) of 2026-12-26.

## 4. How to use it

**In the desktop app:** the page **Storage and sites**.

1. *Lend this computer:* add a folder, set the limits, enter the publishing keys of people you know, press **Start lending**.
   It lends until you press **Stop lending** or close the app. New limits hold as soon as they are saved.
2. *Publish a site:* press **Set up publishing** once, choose the folder of the finished site, press **Make release and
   preview**. The site opens in your own browser and only this computer can see it. **Send to providers** makes it public.

A folder that seems to hold keys or passwords is stopped, with the file and line. Remove them, or look at each file and confirm.
The app runs the same `p2phost` with the same folder, so the command line shows the same sites. It never opens a port to other
computers; whoever wants that writes `listen` in `hosting/provider.json` of the setup folder, and the page keeps it.

**On the command line,** as the owner:

```bash
p2phost init                                # prints your owner_key; give it to the provider
p2phost provider add PROVIDER_KEY@relay     # or PROVIDER_KEY@host:7743
p2phost provider relay "RELAY_URL"
p2phost publish --site blog --dir ./public
p2phost preview --site blog                 # look at it in your own browser first
p2phost push
p2phost check
p2phost put --file tax-2026.pdf && p2phost push
```

### Prices

A provider is free unless it sets `prices`. An owner first sets the most they pay: `p2phost provider limit 500,2000` (millionths of a
US dollar for a GiB kept a day, and a GiB sent). Then `push` and `check` ask each provider for its signed price.

- A day is owed only when you checked on it and every check passed. **Run `p2phost check` every day,** for example with a timer; a day
  without a check is not owed. Buckets of a gateway are checked every hour.
- The lowest price of a day counts, for the bytes your own list says were there. Traffic of a site's visitors is not billed.
- `p2phost bill` prints the statement. **It moves no money.** With `--details` it keeps the signed prices, so both sides can check it.

### Reports and takedown

Visitors find a form at `/report` on the provider's web domain. The provider reads with `p2phost reports` and answers with `refuse` or
`dismiss`. A refused site answers 451 within seconds, its blocks are removed, and it is not taken again until `allow`. Each provider
decides for its own computer only: nobody can take a site down everywhere, and there is no shared list.

**Copy `owner.secret` to a safe place.** With it and one list of providers, `p2phost recover` brings private files back on a
new computer. Without it nobody can, we included.

Provider: write a settings file ([example](../configuration/p2phost-provider.md#example)), then
`p2phost key --config FILE` and `p2phost serve --config FILE`.

### Guests: shared pages in an owner's space

[Shared pages](shared-pages.md) store under a key of the page. An owner on your list may let such a key in, at most 64 for each owner. You
enter nothing: its bytes count as the owner's, and when you take the owner off your list the guests go too. A provider that asks for
money takes no guests. The same owner may have up to 64 [inboxes for forms](shared-tables.md#2-how-it-works), where people you do not know
drop in sealed answers; these too count as the owner's bytes and are capped. Requests: [shared-page-formats.md](../files/shared-page-formats.md#guests-of-an-owner-stateguestsjson).

### Own domain names

1. The provider adds the name to `web.domains` and starts `p2phost serve` again.
2. The holder of the name points it at the provider (an `A`, `AAAA` or `CNAME` record) and adds a `TXT` record
   `_nexus-site.www.example.org` with the text `nexus-site=SITE-ID`.
3. The site answers under the name within a minute. Removing the record stops it within five minutes. Two records with different
   site ids, or a wrong one, show nothing.

Pick a `web.domain` whose registered domain you use for nothing else: a person's name beside it under the same registered
domain (`a.example.org` beside `sites.example.org`) could set cookies for `example.org`. A name above `web.domain` is
refused.

**Certificates** come from the provider's own HTTPS proxy in front of `web.listen`; `p2phost` does not accept a certificate
authority's terms for anyone. Caddy, for example, can get one on the first visit and asks `p2phost` first, so that only proved
names get one (`ask http://127.0.0.1:PORT/nexus/domain` in its
[on-demand TLS](https://caddyserver.com/docs/automatic-https#on-demand-tls) settings). The question is answered only to a
caller on the provider's own computer whose request no proxy passed on. Controls: CWE-346, CWE-350, CWE-400, CWE-295.

## 5. Dependencies

No new one. Go standard library, `sharestore`, `internal/reach` (relay and hole punching) and `internal/teleport` (the scan),
all of this module. CVE status of the module: see the security log of 2026-12-26.

## 6. Limitations and known risks

- **Many visitors with many keys** who read slowly but steadily can still use up the places for visitors, and the day's upload. The
  owners' places stay free. The upload budget limits the harm.
- **The proof of a site's owner** covers your own sites, vaults and pages. A member of a shared page can still be the first to store a
  copy of another member's page data at a provider where both have space.
- **Static content only.** Programs that run on a server belong to the sandbox work.
- **A provider sees** the size, number and times of blocks and the owner's key, and everything in a *site*, which is public.
- **`check` shows that a provider can deliver blocks now,** not that it stores them itself.
- **A visitor trusts the provider for the page they see.** The provider checks the release, but an ordinary browser does not,
  so a hostile provider can show something else under its own domain. Checking in the browser is a later row.
- **A new follower cannot know the newest number.** It takes the highest among the providers it asks.
- **Deleting is a request.** A provider we wrote removes blocks an hour after the last claim; a changed program may keep them.
- The desktop page sets storage and network limits, and the [limits file](../configuration/lend-limits.md) for all programs. Lending from the app ends when the app closes; use `p2phost serve` as a service to lend all the time.
- Own domain names work per provider: each one lists the name. A provider sees a bill only when the owner sends it, and paying it is up to both.
- The owner measures and the provider has to trust that measure; it can stop serving an owner who does not pay.
- X25519 is combined with ML-KEM in the TLS sessions, so recorded traffic stays closed to a later quantum computer; the
  signatures are Ed25519 and are not.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| `not_an_owner` | The provider has not entered your `owner_key` in `owners` |
| `owner_full` | Your space there is used up. Forget files, or ask for more |
| `busy` | Outside the provider's hours, its upload for today is used, or all places for requests at once are taken. Try later |
| `older_release` | The provider saw a higher number, usually from another copy of your folder. Publish again there |
| `held_for_another_key` | Another owner of this provider already keeps this site, and your computer did not show the key of the site |
| `the provider has another release; push again` | A push did not finish. Run `p2phost push` |
| `the provider asks ... your limit is ...` | Raise the limit with `p2phost provider limit`, or choose another provider |
| The site answers 451 | This provider refuses it |
| The site answers 410 | The release ended. Publish again, then push |
| Nothing connects through the relay | Both sides need the same relay address, with its pin |

## 8. Test evidence

`P2P-AI-Nodes/Go/internal/peerhost/peerhost_test.go`, `cmd/p2phost/main_test.go` and, for the gateway,
`a10_http_test.go`. Runs: [hosting](../../HistoryTest/runs/2026-12-26_130944Z_node-go_7500757/RUN.md), [gateway](../../HistoryTest/runs/2026-12-26_130950Z_gateway_7500757/RUN.md),
prices, reports and the limits file: [node programs](../../HistoryTest/runs/2026-12-26_151641Z_node-go_4a2783a/RUN.md);
and the desktop page: [commands with the real program](../../HistoryTest/runs/2026-12-26_140332Z_desktop_3ca9080/RUN.md),
[page in a browser](../../HistoryTest/runs/2026-12-26_140337Z_desktop_3ca9080/RUN.md). After the repairs of 2026-12-26: [node programs](../../HistoryTest/runs/2026-12-26_182748Z_node-go_b6c7939/RUN.md).

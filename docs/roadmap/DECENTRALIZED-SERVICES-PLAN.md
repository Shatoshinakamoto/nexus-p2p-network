# Decentralized services plan (A-10): what people use today, provided by people

Owner request of 2026-12-26, section A-10. This page is the detailed plan behind
universal roadmap row U33 of the monolithic workspace. It says, for every service the owner named: what it does, what
we already have, what we build, what we leave out and why, and how a volunteer's computer provides it. The rows
(`DSV-nn`) and the build order are in sections 6 and 7.

**Status words:** `Done` means code, a test and an archived run. `Partial` means some of it runs today. `Open` means not started.
Nothing on this page claims that a commercial product has been reproduced in full.

## 1. The idea in five sentences

1. People use the same few building blocks under many brand names: files, sites, running code, a database, pages and
   boards, web research, and media.
2. We build each block once, so that any volunteer can provide it and any person can use it.
3. A provider decides what to give: which folders, how much disk, network, CPU and GPU, at which hours, free or paid.
4. Nobody has to open a port: a provider at home is reached directly when possible and through a relay when not.
5. Content is addressed by its hash and signed by its owner, so a provider can go away, or lie, without anybody losing
   control of their work.

Rules that hold for every row: study only public documentation and observed behaviour; no other company's name, logo or
look as our own; source is reused only where its licence allows it, with credit; every feature is usable from the app and
not only from a command line; off until the operator turns it on.

## 2. Building blocks

| Block | Used by (named services) | Today | Gap this plan closes |
|---|---|---|---|
| **B1 Peer files** | Vercel, Render, Replit, Supabase, Notion, Canva, Descript | `sharestore` block store, leases, HAVE/GET exchange | private (encrypted) files, copies on several providers, proof that a provider still holds them |
| **B2 Sites** | Vercel, Render, Replit, Figma Sites, Notion Sites, "sites" | a preview record whose URL nobody serves | real publishing: signed releases, rollback, any provider serves, verified by hash |
| **B3 Running code** | Replit, Render, Vercel Functions, Rails, Supabase Functions | sandboxes, Compose graphs | owned by the thread "Build peer sandboxes and tool controls" (rows SBX-*); this plan only uses it |
| **B4 App database** | Supabase, Rails, Notion databases, Replit SQL | NXDB, SQLite-NX, `nexus-catdb` | tenant tables over HTTP, row rules, sign-in for an app's own users, live changes |
| **B5 Documents and boards** | Notion, Figma, FigJam, Canva, Microsoft Designer, product design | sync fabric with LWW, OR-Set and board types, not wired up | shared documents, tables and canvases that work offline |
| **B6 Web research** | Exa, Parallel, Firecrawl | `p2pweb`, `web_search`, `web_fetch`, `web_browse` for models only; `nexus-sitelearn` | the same for people: crawl, map, extract to a schema, watch a page, cited answers |
| **B7 Media jobs** | Runway, Descript, HeyGen, ComfyUI, Canva, Designer | image, speech and music jobs | transcription and text-based editing, video, dubbing, upscaling, flows of steps |
| **B8 Agents that work for hours** | "computer" (agent computers), Replit Agent, Parallel Task | foreman, schedules, channels, embodied hands, projects | one job card: goal, plan, budget, sources, result |
| **B9 Data connections** | Windsor.ai, Supabase, Notion importers | OAuth MCP connectors | scheduled copies from a source to a table or file |
| **B10 Provider limits** | all | capacity advert (what is offered), node resource admission | limits that are enforced where bytes and jobs really move |
| **B11 Money** | all | x402 quotes, receipts, payouts, sessions, all priced by tokens | prices per GiB-day, per GiB sent, per compute minute, per page, per media second |
| **B12 Reach** | all | direct, hole punching, relays, TURN | the same path for files and sites, without a gateway between |

## 3. Service by service

Each table: *have* is code on `main` today; *build* names rows of section 6; *leave out* gives the reason.

### 3.1 Vercel (web hosting and AI gateway)
What it does: deploy from Git or a folder, preview links per change, global delivery, functions, middleware, incremental
pages, image optimisation, domains, instant rollback, staged releases, feature flags, firewall and bot checks, web
analytics, an AI gateway with budgets and fallbacks, sandboxes and workflows.

| Have | Build | Leave out, and why |
|---|---|---|
| AI gateway with budgets, routing and fallbacks; rate limits; sandboxes | Site releases with previews and rollback (DSV-10..13), own domains (DSV-14), image sizes (DSV-17), private analytics (DSV-18), staged release and flags (DSV-19) | A world-wide owned edge network: replaced by many providers. Bot scoring by tracking visitors: against our privacy rules |

*A peer provides it:* holds the site's blocks and answers requests. *Limits:* disk, upload per day, hours. *Paid by:*
GiB-day and GiB sent. *No open port:* the site node keeps an outbound relay tunnel.

### 3.2 Render (web services, workers, databases)
What it does: web, private and static services, background workers, cron jobs, managed Postgres and key-value store,
disks, blueprints (infrastructure as a file), autoscaling, logs.

| Have | Build | Leave out, and why |
|---|---|---|
| Compose graphs, schedules, sandbox life cycle | Static service (DSV-10), disks as encrypted files with copies (DSV-03, DSV-05), a blueprint file that names our blocks (DSV-20) | Services and workers themselves: sandbox thread. A promise of uptime by one home computer: we place copies instead |

*A peer provides it:* CPU, memory and disk through the sandbox; storage through B1. *Paid by:* compute minute, GiB-day.

### 3.3 Replit (build and run in the browser)
What it does: an agent that plans and builds an app, live preview, one-click publishing (autoscale, static, reserved
machine, scheduled), app storage, SQL database, sign-in for users, secrets, checkpoints, security checks, connectors.

| Have | Build | Leave out, and why |
|---|---|---|
| Agent, projects, workspaces, checkpoints, connectors, secret and licence scans | "Publish" from a project's build folder (DSV-15), app storage (DSV-04), app database and sign-in (DSV-40..43) | The running editor and sandbox: sandbox and IDE threads |

### 3.4 Figma, FigJam, Slides, "product design"
What it does: shared vector canvas, components and variables, prototypes, developer view, whiteboard, slides, simple sites,
AI generation from a prompt, a node canvas for AI steps, comments, version history.

| Have | Build | Leave out, and why |
|---|---|---|
| Board type in the sync fabric; model image jobs | Shared canvas with shapes, frames, text, images and comments (DSV-32), components and design values (DSV-33), developer view with sizes and code (DSV-34), export to SVG, PNG and a site (DSV-35) | Reading `.fig` files: an undocumented private format. Plug-in marketplace: later, only sandboxed |

*Reuse:* Excalidraw (MIT) for the whiteboard; Penpot (MPL-2.0) can run as its own container. tldraw is not usable: its
own licence, not open source. *A peer provides it:* only relays and stores encrypted changes; the canvas runs on people's own computers.

### 3.5 Canva and Microsoft Designer (quick design)
What it does: templates, brand kits, resize to many formats, remove a background or object, generate and restyle images,
collages, invitations and social posts, video and slides, approval, print.

| Have | Build | Leave out, and why |
|---|---|---|
| Image generation jobs | Templates as community packages (DSV-36), brand kit (DSV-37), resize to many formats (DSV-36), background removal, erase and upscale as media jobs (DSV-55) | Stock photo libraries: licensed content we do not own; we link open collections with their licence shown. Print orders: a purchase with a third party |

### 3.6 Data tools and Windsor.ai (analytics and data connections)
What it does: copy data from hundreds of marketing and business sources into a warehouse or sheet on a schedule, join and
model it, dashboards, and let an assistant ask questions of it.

| Have | Build | Leave out, and why |
|---|---|---|
| OAuth connectors, schedules, `.nxs` sheets, NXDB | Connection job: source, schedule, table, checks (DSV-60), connector format with a public test (DSV-61), questions and charts over a table (DSV-62) | 350 sources by ourselves: the community adds them as packages. Airbyte connectors: Elastic License 2.0 forbids offering them as a service |

*Reuse:* `dlt` (Apache-2.0) inside a sandbox for sources that need Python. *Rule:* the provider never sees the source's
password. A connection with a secret runs on the person's own computer or in a sandbox they chose, never on a stranger's by default.

### 3.7 Runway (video generation)
What it does: text, image and video to video, camera and character control, upscaling, sound effects, dubbing, voice
isolation, 3D, live avatars, flows of steps.

| Have | Build | Leave out, and why |
|---|---|---|
| Image, speech and music jobs on NEXUS Runtime | Video job type (DSV-52), upscaling (DSV-55), dubbing (DSV-54), flows (DSV-56) | Matching a closed model's quality: we run open-weight models and say so. Every video carries a mark that it is generated (DSV-57) |

*A peer provides it:* GPU time, one job at a time, below the display limits of the GPU safety rules. *Paid by:* output second.

### 3.8 Ruby on Rails ("rails")
What it does: an open-source (MIT) web framework: database models and migrations, views, jobs, mail, storage, live updates.

| Have | Build | Leave out, and why |
|---|---|---|
| Compose graphs | A Rails starter for the sandbox thread, with storage pointed at our file service (DSV-21) | Rewriting Rails: it is free software already; we host it. If the owner meant the hosting company Railway, 3.2 covers it |

### 3.9 Parallel (research for programs)
What it does: search, extract, long research tasks with sources and confidence, "find all" lists, entity search, monitors.

| Have | Build | Leave out, and why |
|---|---|---|
| Web search and fetch tools, evidence records | Research task with sources per statement (DSV-26), find-all list with checks (DSV-27), monitor (DSV-25) | Flights, hotels and shopping: need partner contracts |

### 3.10 Exa (search by meaning)
What it does: search, page contents, find similar pages, cited answers, monitors, agent runs, batches.

| Have | Build | Leave out, and why |
|---|---|---|
| Embeddings, NXDB, web search | Contents and answer calls (DSV-23, DSV-26), "similar pages" over a shared index (DSV-28) | A copy of the whole web: no group of home computers can hold it. We index what members choose, in shards |

### 3.11 Firecrawl (web pages as clean data)
What it does: scrape to Markdown, HTML, links, screenshot or JSON; crawl; map a site; batch; actions in a page; change
tracking; parse documents; monitors.

| Have | Build | Leave out, and why |
|---|---|---|
| `p2pweb` with address rules and pacing, `web_browse`, document conversion | Scrape, map and crawl jobs for people (DSV-22..24), extract to a schema (DSV-23), changes since last time (DSV-25) | Getting around logins, paywalls or bot checks: not lawful for us to offer. Its code: AGPL-3.0, only studied from its public documentation |

*A peer provides it:* an outgoing address and bandwidth. *Protection for that peer:* robots rules, one shared pace per site,
an allow and deny list per provider, no private addresses, no logins.

### 3.12 Descript (edit audio and video as text)
What it does: transcription, edit the recording by editing its text, multitrack, remove filler words, captions, clips,
studio sound, screen and remote recording, AI voices and avatars.

| Have | Build | Leave out, and why |
|---|---|---|
| Speech output jobs | Transcription job with word times (DSV-50), edit list and text editor (DSV-51), captions and clips (DSV-51), clean-up of sound (DSV-55) | Changing where a person looks, or their voice, without their consent |

*Reuse:* whisper.cpp (MIT). The recording stays on the person's computer; only the audio they pick goes to a provider.

### 3.13 HeyGen (speaking avatars)
What it does: a video of a presenter from text, own avatar with a consent step, voices, translation with matching lips,
templates, batches, live avatars.

| Have | Build | Leave out, and why |
|---|---|---|
| Speech output | Dubbing (DSV-54), avatar only after a consent gate (DSV-53), generated-content mark (DSV-57) | Avatars of public figures or of anybody without a recorded, revocable consent. Live avatars: after the consent gate has proved itself |

### 3.14 Agent computers ("computer")
What it does: a person states a goal; an agent works for minutes or hours with a browser, files, code and connected
accounts, uses several models, and returns a finished result.

| Have | Build | Leave out, and why |
|---|---|---|
| Foreman, schedules, projects, browser agent, embodied hands, sandboxes | One job card with goal, plan, budget, stop button, sources and result (DSV-29) | A stranger's computer with a person's signed-in accounts: never by default |

### 3.15 Supabase (backend for an app)
What it does: Postgres, generated REST and GraphQL, sign-in, row rules, live changes, broadcast and presence, file storage
with resumable upload and image sizes, edge functions, vectors, secrets.

| Have | Build | Leave out, and why |
|---|---|---|
| Accounts with passkeys and MFA for our own network, NXDB, block store | File buckets with signed links (DSV-04, DSV-06), tables over HTTP with row rules (DSV-40), sign-in for an app's users (DSV-41), live changes (DSV-42) | GraphQL: no user of ours asked. A shared database on a stranger's computer in clear text: the provider could read it, so a database runs on a provider the owner picked, with encrypted backups elsewhere (DSV-43) |

*Reuse:* PocketBase (MIT), PostgREST (MIT) and Supabase's own open parts (Apache-2.0) run as containers through the sandbox thread.

### 3.16 Notion and "sites" (pages, tables, publishing)
What it does: pages of blocks, databases with table, board, calendar and gallery views, relations and formulas, forms,
comments, permissions, automations, search, import, publish as a site, AI answers and meeting notes.

| Have | Build | Leave out, and why |
|---|---|---|
| Channels, projects, sync types, `.nxs` sheets | Shared page of blocks (DSV-30), tables and views (DSV-31), publish a page as a site (DSV-16), forms (DSV-31), import of Markdown and CSV exports (DSV-38) | Code from Outline (BSL), AFFiNE, AppFlowy and Docmost (AGPL parts): different licence from ours |

*A peer provides it:* stores and passes on encrypted changes; it cannot read a page.

### 3.17 ComfyUI (flows of media steps)
What it does: a graph of model steps, a queue, history, custom nodes, an HTTP interface.

| Have | Build | Leave out, and why |
|---|---|---|
| Media jobs | Our own flow format of media steps, checked before it runs (DSV-56); an optional worker that talks to an unmodified ComfyUI over its HTTP interface (DSV-58) | Its code in our programs: GPL-3.0. Custom nodes on a provider's computer: they run any code, so only inside a sandbox |

### 3.18 Others looked at ("and much more")
| Service kind | Same blocks | Row |
|---|---|---|
| File sync and sharing | B1 | DSV-07 |
| Forms and surveys | B4, B5 | DSV-31 |
| Web analytics | B2, B4 | DSV-18 |
| Password-free links, short links | B2 | DSV-14 |
| Video meetings | B12 and existing WebRTC parts | DSV-59, after the reach work |
| Newsletter and e-mail sending | none | Left out: volunteers' addresses would be blocked as spam sources |

## 4. How a peer provides a service

**What a provider sets** (one page in the desktop app, DSV-70; the same limits on the command line):

| Limit | Meaning | Where it is enforced |
|---|---|---|
| Folders | one or more folders, each with its own size cap; nothing outside them is touched | store open and every write |
| Free disk to keep | stop accepting when the drive has less than this left | every write |
| Upload per day, and speed | bytes sent to others in 24 hours; bytes per second | every answer |
| Hours | days and times when the provider works, in local time | every answer and every new job |
| CPU and memory | cores and GiB for jobs | existing node admission |
| GPU | which card, memory, only when idle; never the display's card without a clear yes | existing GPU safety rules |
| Content | public sites, encrypted files, web fetching, media: each its own switch | per service |
| Price | free, or per unit | quote |

**Reach order:** the same computer or home network, a direct address, hole punching, a volunteer relay, TURN. The person using a
service sees which one is in use. A relay sees only encrypted bytes. A provider that is reachable can offer to be a relay for
others; that is what keeps the network open for people who cannot open ports.

**When providers disappear:** the owner's app keeps a list of who holds what, asks each holder at random times for random
blocks, and copies again when the count falls below the target. Public sites also keep their blocks with the owner.

**What a provider can and cannot do**

| | Public site | Private file | Page or canvas | App database |
|---|---|---|---|---|
| Read it | yes, it is public | no | no | yes, so the owner picks who |
| Change it unnoticed | no, hash and signature | no | no | possible; encrypted backups elsewhere |
| Show an old version | detected by a reader that has seen a newer one | no, the owner holds the list | no, for the same reason | n/a |
| Delete it | yes; other copies stay | yes; other copies stay | yes; others stay | backups |

## 5. Money

- Free is always possible: a provider's price can be zero, and contributed credits already exist.
- The existing quote, receipt and payout path (x402 v2) stays the only money path. This plan adds **units**, not a new ledger:
  GiB-day stored, GiB sent, compute minute, page fetched, output second (DSV-80).
- A person sets a cap first and sees the quote before anything runs. A provider is paid for storage only for periods in
  which its random checks passed (DSV-81).
- No wallet secret in any advert, manifest or log. Real settlement on a public chain stays off until the owner has
  approved the review that the payment pages already ask for.

## 6. Rows

| Row | What | Depends on | Repo | Status |
|---|---|---|---|---|
| DSV-01 | Tenant from the caller's key, not from the request, in the A-10 routes; reservations have an owner and an end | | network | Done |
| DSV-02 | Site and file formats with fixed test vectors: `nexus-site-v1`, `nexus-site-head-v1` (kinds `site` and `vault`) | | network | Done |
| DSV-03 | Private files: encrypted on the owner's computer, blocks on any provider | 02 | network | Done |
| DSV-04 | Buckets: names, folders, list, delete, over HTTP with the gateway's keys | 03 | network | Done |
| DSV-05 | Copies on N providers, random possession checks, repair | 03 | network | Done |
| DSV-06 | Signed links that end; resumable upload | 04 | network, private | Partial: done in the network, open in private |
| DSV-07 | Folder sync between a person's own devices | 04 | network, engine | Open |
| DSV-10 | Static sites: publish a folder, signed release, served and verified by hash | 02 | network | Done |
| DSV-11 | Rollback and protection against an older release being shown | 10 | network | Done |
| DSV-12 | A site node fetches from other providers, checks every block, keeps serving when the owner is offline | 10 | network | Done |
| DSV-13 | The same without an open port, through relays | 12 | network | Done |
| DSV-14 | Own domain names with a proof of control, and automatic certificates | 12 | network, private | Partial: names with a DNS proof are built; certificates come from the provider's HTTPS proxy, which asks first |
| DSV-15 | "Publish" button for a project's build folder, with preview links | 10 | engine, IDE, desktop | Partial: done in the desktop app for any folder; open in engine and IDE |
| DSV-16 | Publish a page or canvas as a site | 10, 30 | network | Done: a page, a table or one view, a canvas or one frame ([shared-pages.md](../features/shared-pages.md)) |
| DSV-17 | Smaller image sizes made when publishing | 10 | engine | Open |
| DSV-18 | Visit counts without cookies or addresses | 12 | network, private | Open |
| DSV-19 | Staged release to a share of visitors | 11 | network | Open |
| DSV-20 | One file that describes site, storage, database and jobs of an app | 10, 04, 40 | network | Open |
| DSV-21 | Rails, Next.js and Astro starters that use these services | 20, sandbox | network | Open |
| DSV-22 | Read a page as Markdown, links or JSON, for people and programs | | network | Done |
| DSV-23 | Extract to a schema, with the source text of each field | 22 | network | Done |
| DSV-24 | Map and crawl a site within limits, shared pace per site across providers | 22 | network | Done |
| DSV-25 | Watch a page or search and report changes | 22 | network | Partial: page and search are watched; open is a message to the person when something changed |
| DSV-26 | Research task: a source for every statement, and what was not found | 22 | network, engine | Partial: done in the network; open is the page in the engine |
| DSV-27 | Find-all lists with a check per entry | 26 | network | Open |
| DSV-28 | Shared index in shards, similar pages | 24 | network, database | Open |
| DSV-29 | One job card for long agent work | 26, sandbox | engine, private | Open |
| DSV-30 | Shared page of blocks, works offline, encrypted for its members | sync fabric | network | Done: document, network, commands, desktop page; history and live cursors are not part of it |
| DSV-31 | Tables, views and forms on shared data | 30 | network | Partial: tables, four views, sealed forms, command line and desktop page ([shared-tables.md](../features/shared-tables.md)); open is a form in a web browser |
| DSV-32 | Shared canvas with comments | 30 | network | Partial: shapes, notes, pen, frames, comments ([shared-canvas.md](../features/shared-canvas.md)); open are pictures on it |
| DSV-33 | Components and design values | 32 | engine | Open |
| DSV-34 | Developer view: sizes, colours, code | 33 | engine, IDE | Open |
| DSV-35 | Export to SVG, PNG and a site | 32, 10 | network | Done: SVG, web page, site, and PNG in the desktop app |
| DSV-36 | Templates as community packages; resize to many formats | 32 | engine, network | Open |
| DSV-37 | Brand kit: colours, fonts, logos, tone | 33 | engine | Open |
| DSV-38 | Import Markdown, CSV and HTML exports | 30 | network | Partial: Markdown into a page, CSV into a table; open is HTML |
| DSV-40 | App tables over HTTP with row rules | sandbox | database, network | Open |
| DSV-41 | Sign-in for an app's own users | 40 | network | Open |
| DSV-42 | Live changes and presence | 40 | network | Open |
| DSV-43 | Encrypted database backups on other providers, with a restore test | 05, 40 | network, database | Open |
| DSV-50 | Transcription with word times | | engine, network | Done |
| DSV-51 | Edit media by editing its text; captions; clips | 50 | engine | Done |
| DSV-52 | Video generation job | | engine, network | Partial: built and proven on one computer; the engine's `--p2p-media` change is not yet on its main branch |
| DSV-53 | Consent record for a person's face or voice: recorded, checked, revocable | | engine, network | Partial |
| DSV-54 | Dubbing into another language | 50, 53 | engine | Done |
| DSV-55 | Upscale, remove background, erase, clean sound | | engine | Done |
| DSV-56 | Flows of media steps, checked before running | 52, 55 | engine | Done |
| DSV-57 | Mark and signed record on generated media | | engine | Done |
| DSV-58 | Optional worker for an unmodified ComfyUI | 56, sandbox | network | Open |
| DSV-59 | Meetings between members | reach | private, engine | Open |
| DSV-60 | Scheduled copy from a source to a table or file | | network, engine | Open |
| DSV-61 | Connector format with a public test; connectors as community packages | 60 | network | Open |
| DSV-62 | Questions and charts over a table | 60 | engine | Open |
| DSV-70 | Provider page in the desktop app: folders, disk, network, hours, CPU, GPU, content, price | 71 | desktop, engine | Partial: folders, disk, network, hours, people, kinds, CPU, memory and GPU; open are content and price |
| DSV-71 | Limits enforced in the storage and site node | 10 | network | Done |
| DSV-72 | One limits file read by every provider program | 71 | network | Done |
| DSV-80 | Prices per GiB-day, GiB sent, compute minute, page and output second in the signed quote | | network | Done: priced and signed; pages are charged, the other units when their services sell them |
| DSV-81 | Storage paid only for periods whose checks passed | 05, 80 | network | Partial: signed prices, limit and statement of checked days; open is paying the statement |
| DSV-90 | Public front end: my sites, files, pages, jobs, and what they cost | 04, 12, 80 | private | Open |
| DSV-91 | Directory of providers per service, with measured reach and age, no invented scores | 12 | private, network | Partial: done in the network, open in private |
| DSV-92 | Reports and takedown for public sites; every provider can refuse a site by its id | 12 | private, network | Partial: done in the network, open in private |
| DSV-93 | A share for each key of the space that all web jobs have together, so that a few keys cannot use it up (like the shares of a hosting provider) | 24 | network | Done |

## 7. Build order

1. **Foundation** (this repository): DSV-01, 02, 03, 05, 10, 11, 12, 13, 71. A person can publish a site and keep private
   files on computers that cannot be reached from outside.
2. **Usable by everybody:** DSV-72, 70, 04, 15, 92, 90. The app shows it; a provider sets limits by clicking.
3. **Money units:** DSV-80, 81, 91.
4. **Web research:** DSV-22, 23, 24, 25, 26. No new kind of trust is needed; the web runner exists.
5. **Pages and canvas:** DSV-30, 31, 32, 16, 35, 38.
6. **Media:** DSV-50, 51, 53, 57, 55, 56, 52, 54.
7. **App backend:** DSV-40..43, 06, 20, 21, after the sandbox thread's services run.
8. **The rest:** 07, 14, 17..19, 27..29, 33, 34, 36, 37, 58..62.

Why this order: files and sites need no running of strangers' code, so they are the safest thing a volunteer can offer, and
pages, media results, backups and app hosting all store their output there.

## 8. Threats that shape the design

| Threat | Rule | Reference |
|---|---|---|
| A provider changes or swaps content | every block is checked against its hash, every release against the owner's key | CWE-345, CWE-347, NIST SI-7 |
| A provider shows an old release | release numbers only grow; a reader keeps the highest seen | CWE-294 |
| A provider reads private files | encryption before upload, key never leaves the owner | CWE-311, NIST SC-28 |
| A provider claims storage it does not have | random blocks requested at random times | CWE-345 |
| One site attacks another in the browser | each site has its own host name, so its own origin | CWE-346 |
| A site node used to reach a home network | fetches only from listed peers, by hash; address rules on names | CWE-918 |
| A provider's disk or line is used up | limits of section 4, enforced at the byte | CWE-400, CWE-770 |
| Illegal content on a volunteer's computer | a provider holds only what it chose; a list of refused site ids; encrypted files are a separate switch | |
| Tenant named by the request | tenant comes from the key | CWE-639, NIST AC-3 |
| Face or voice misuse | no job without a consent record | |

## 9. Licences checked

Read from each project's own licence file on 2026-12-26. "Run" means as a separate program. Nothing listed here is
copied into this repository by this plan; a row that wants to do so checks again and adds the credit.

| Project | Licence | Use |
|---|---|---|
| Excalidraw, Tiptap, Yjs, Loro, Automerge, reearth/ygo, PocketBase, PostgREST, Umami, OpenCut, Dokku, whisper, whisper.cpp, libSQL | MIT | reuse with credit |
| Crawl4AI, dlt, Grist core, Coolify, Caddy, PGlite, Supabase | Apache-2.0 | reuse with credit and notices |
| Penpot, BlockNote (without its XL package) | MPL-2.0 | changed files stay MPL; prefer to run |
| Firecrawl, MinIO, SearXNG, AppFlowy | AGPL-3.0 | run unmodified at most; no code |
| ComfyUI, Shotcut | GPL-3.0 | run unmodified at most; no code |
| Airbyte | Elastic License 2.0 | not used |
| tldraw, Remotion, Open WebUI, NocoDB | own terms | not used |

## 10. Sources

Public documentation read on 2026-12-26: vercel.com/docs, render.com/docs, docs.replit.com, supabase.com/docs,
docs.firecrawl.dev, docs.parallel.ai, exa.ai/docs (its published interface file), descript.com, developers.heygen.com,
docs.dev.runwayml.com, help.figma.com, notion.com, windsor.ai/documentation, docs.comfy.org, and Microsoft's Designer support
page. Canva's own help pages were not readable from here, so its list comes from a third-party overview. "Data", "sites" and "product
design" were read as kinds of product, "computer" as agent computers, "rails" as Ruby on Rails.

## 2026-12-26 - Config wizard on Windows: offered folders are paths Windows accepts

### Fixed
- On a gateway that runs on Windows without a container, the wizard offered `/data/settings-shares`, which the gateway
  refuses because it names no drive. The usual places now get the current drive there. Linux and macOS are unchanged.
  Found by the Windows test run of UIX-30.

## 2027-01-02 - Desktop app: the new pages work with the easy-to-use changes

### Fixed
- After merging with `main`, boxes of several lines on Storage and sites and on shared tables had no label for a screen
  reader. A shared `TextArea` takes the label of its field.
- The sidebar lists Shared pages, Storage and sites and Payments, and the config wizard offers the usual place of the
  provider directory, web jobs, buckets and spaces settings.

## 2026-12-26 - Desktop app: every page is walked with the keyboard (UIX-27)

### Added
- The browser check of the desktop app now goes through every page of both roles with the Tab key alone
  (`P2P-AI-Desktop/app/tests/keyboard-walk.mjs`). It fails when something cannot be reached, does not show the focus, is
  hidden behind something, or traps the Tab key. No page had such a fault. The small arrow and step buttons of a field are
  left out of the Tab order on purpose: arrow keys and typing do the same. A screen reader is not covered. Run: [record](../HistoryTest/runs/2026-12-26_211549Z_desktop_fc1f0b8/RUN.md).

## 2026-12-26 - Gateway admin page: pick instead of type, and a config wizard that can be searched (UIX-30)

### Added
- Admin page of the Go and TypeScript gateways: key names and token caps come from a list. The Go page also lists models, context
  sizes, keys (by name), project owners and token labels. Typing something else always works.
- Config wizard: every number, file and folder has a list of usual values; word lists have tick boxes; model, node key and project
  settings list what this gateway has. It opens with 23 common settings, and a search looks through all 372
  ([features/gateway-admin-gui.md](features/gateway-admin-gui.md), section 17).
- `GET /v1/admin/config/schema` also answers `choices`, `words`, `live` and `common`.
- `scripts/admin_pickers_check.mjs`: browser check of both pages on real gateways
  ([commands/admin-pickers-check.md](commands/admin-pickers-check.md)).

### Fixed
- **Check settings** always answered "too many settings": the page sent every default (244) and the gateway takes 128. The page now
  sends only what differs from a default, and the gateway takes 512.
- **Generate missing secrets** also filled in secrets that have a form of their own or belong to another service (tracing headers,
  account keys), so the settings were refused. It now makes only the gateway's own four.
- The desktop app's built-in list of setup files was out of date: 29 newer gateway and node source files were missing from it, so a
  setup made by the app could not have built them.

## 2026-12-26 - Desktop app and web page: pick instead of type, a short page list, and search (UIX-30)

### Added
- Fields for models, digests, hours, tokens, context windows, Windows VM sizes and shared capacity offer known answers and still
  take typing. **Browse** opens the system's file window for join files, keys, tokens, certificates and GGUF files.
- Gateway settings: pick a setting and one of its values, or put a preset into the draft.
- **Search** (Ctrl+K) opens any page or task; Home starts with what people come to do
  ([features/desktop-easy-use.md](features/desktop-easy-use.md)).
- The web page (`decentralized/web`) offers usual token caps, project counts, group names and example goals in the same way
  ([features/decentralized-web.md](features/decentralized-web.md)).
- Shell commands `pick_file` and `pick_save_file`. They return a path and read or write nothing.
- `tests/ui-smoke.mjs`: `SMOKE_SCHEME=light` or `dark` runs one theme, so the two can run side by side.

### Changed
- The sidebar is in groups and opens with the everyday pages. The line under the list, or Settings, shows every page.
- A field's label points at its control by id, so a screen reader names a field without the buttons beside it.
- Provider capacity: clearing a number field no longer turns it into 0.

### Removed
- Home's "Coming next" note: the Activity, Models and Usage pages show what it announced.

## 2026-12-26 - Receipt lookup, checked commands and loop limits for the desktop core (`P2P-NEXT-*`)

Work of 2026-12-23 that had stayed on one computer, merged with what `main` had gained since.

### Added
- Gateway: `GET /v1/p2p/receipts` for admin keys, by receipt id, by chain or all. `/v1/admin/mesh/discovery` also answers the
  first discovery tier, the operator's opt-in per transport and the attached node counts.
- Desktop core: `RustyFilesPolicy::validate_exec` checks a command request against the folder rules and starts nothing;
  `ReceiptIndexCache` finds verified receipts by id, transaction or chain; `LoopTask::next_ralph_envelope` and
  `approve_kanban_completion` apply the loop's limits and the human approval; `MeshDiscoveryStatus` reads the gateway's answer.

### Changed
- The receipt list and its index are one structure in the gateway. Both signatures are still checked and a repeated receipt id is
  still refused with 409.

### Fixed
- `scripts/history_test.py` works when the temporary folder is on another Windows drive.
- The README of the nodes and of the decentralized gateway, two roadmap pages and the shard routing page no longer link to
  files that are gone, and say what is built.

## 2026-12-26 - Repairs after the security review of the DSV batches 1 to 5

### Changed
- **Hosting provider:** places for requests and on the lists of sites are shared out between owners; visitors have places of their own; a
  reader that takes nothing for 30 seconds loses its place ([features/peer-hosting.md](features/peer-hosting.md)).
- **The owner of a site goes first:** `p2phost` shows the provider that it has the site's key. Bring providers up to date before the
  owners ([files/peer-hosting-formats.md](files/peer-hosting-formats.md)).
- **File buckets:** an upload that a signed link started ends with the link or the API key; one unfinished upload for each link
  ([features/file-buckets.md](features/file-buckets.md)).
- **Web research:** sitemaps only from the site itself, limits for robots.txt rules, for what a watch keeps and for all jobs together
  ([features/web-research.md](features/web-research.md)).
- **Shared canvas:** long texts are broken into lines quickly, and drawn with at most 200 lines.
- Desktop app: closing it also stops a push or check that is under way.
- A `provider_id` of the capacity directory stays with its key for 30 days after the last offer.

### Fixed
- The space of an upload that was removed while it was being sent is free at once.
- [features/shared-pages.md](features/shared-pages.md) says exactly what readers and removed members can still do.

## 2026-12-26 - Web research: trimming a large change is fast

### Fixed
- Cutting a long list of changed lines to size encoded the whole change again after every line left out. Each line is
  now counted once; the result is the same.

## 2026-12-26 - Video jobs (DSV-52)

### Added
- Media job kind `video`: a short clip with no sound from a description, as a GIF with NEXUS's signed mark, checked by
  the node and again by the gateway ([features/media-jobs.md](features/media-jobs.md)). Needs a NEXUS Engine that serves
  the video route under `--p2p-media`.

## 2026-12-26 - Desktop: payment receipts page (P2P-NEXT-PAY-04)

### Added
- P2P-AI Desktop shows the signed usage receipts of its gateway, checks both signatures of each and finds one by id,
  key, chain or transaction ([features/payment-receipts.md](features/payment-receipts.md)). Nothing is paid from it.

## 2026-12-26 - Media tool jobs on provider computers (DSV-50, 51, 53 to 57)

### Added
- Media job kind `flow`: edit your uploaded recordings and pictures with NEXUS media tools on a node
  ([features/media-jobs.md](features/media-jobs.md)). WAV and MP3 (with an ID3 header) can be uploaded.
- `scripts/media_flow_e2e.py`: a whole run with real programs ([commands/media-flow-e2e.md](commands/media-flow-e2e.md)).
- Web research: one key has at most a sixteenth of the space of all web jobs (DSV-93,
  [features/web-research.md](features/web-research.md)).

### Fixed
- Picture, speech and music jobs could not work with a real NEXUS runtime, which hid their routes from nodes. Start the
  runtime with `--p2p-media` (NEXUS Engine change of the same day).

## 2026-12-26 - Shared tables, forms and a canvas (DSV batch 5)

### Added
- **Shared tables:** columns with types, and the same rows as a table, board, calendar or gallery, with sorting and conditions. CSV in and
  out. Works offline and with the members and codes of shared pages ([features/shared-tables.md](features/shared-tables.md)).
- **Forms:** people who are not members send a row. Only the owner of the table can read an answer, not the provider.
- **Shared canvas:** shapes, notes, pen, frames and comments, by mouse or keyboard, with undo. Save it as an SVG picture or a web page, or
  make a site of it ([features/shared-canvas.md](features/shared-canvas.md)).
- `p2phost page`: `--kind`, `--part`, `form`, `fill`, and export to `.csv` and `.svg` ([commands/p2phost.md](commands/p2phost.md#shared-pages)).
- A hosting provider keeps inboxes for forms, inside the owner's space and with caps
  ([files/shared-page-formats.md](files/shared-page-formats.md#inboxes-of-forms-stateinboxesnamejson)).

## 2026-12-26 - Shared pages, and limits by clicking (DSV batch 4)

### Added
- **Shared pages:** several people write a page of blocks together, each on their own computer, also offline. Computers of people you
  chose carry sealed copies. Invite codes, readers and editors, Markdown in and out, and a page can become a web site. Desktop page
  **Shared pages** and `p2phost page` ([features/shared-pages.md](features/shared-pages.md)).
- Desktop app, page **Storage and sites**: the limits of the whole computer by clicking, with one button that pauses all lending
  ([configuration/lend-limits.md](configuration/lend-limits.md)). `p2phost limits` checks the file.
- A hosting provider lets an owner's shared pages into the owner's space, without a new entry in its settings
  ([files/shared-page-formats.md](files/shared-page-formats.md)).

### Changed
- `p2pshard`, `p2psplit`, `p2pegress` and `p2phands` follow the limits file too. **All programs that lend now do.** A computer without the
  file behaves as before.

## 2026-12-26 - One limits file, takedown, prices per unit, web research and a provider directory (DSV batch 3)

### Added
- **Limits file:** one file says how much of a computer is lent, over all programs: pause, kinds, hours, free space, one upload budget
  a day, jobs, processor, memory, graphics card ([configuration/lend-limits.md](configuration/lend-limits.md)).
- **Reports and takedown:** visitors can report a site; a provider stops it with `p2phost refuse`, without a restart
  ([features/peer-hosting.md](features/peer-hosting.md)).
- **Prices per unit:** a GiB kept a day, a GiB sent, a computing minute, a page, a second of output, in the signed x402 quote
  ([features/pay-quotes.md](features/pay-quotes.md#units)). Storage providers sign prices for each owner, and `p2phost bill` counts only
  days on which every check passed. No money moves by itself.
- **Web research** over HTTP with an API key: read a page, extract fields with their source, map, crawl, watch, research
  ([features/web-research.md](features/web-research.md)). Off by default: `GATEWAY_WEB_JOBS`.
- **Directory of providers** with the reach this gateway measured, without scores
  ([features/provider-directory.md](features/provider-directory.md)). Off by default: `GATEWAY_DIRECTORY_FILE`.
- Web runner 0.3.0: a page as Markdown, and up to 1000 links.

## 2026-12-26 - File buckets for apps, and lending and publishing from the desktop app (DSV batch 2)

### Added
- File buckets: an app with an API key keeps encrypted files under names, over HTTP, with copies on computers the operator chose.
  Signed links for one file and a limited time, and uploads that go on after a break (tus 1.0.0). Off by default:
  `GATEWAY_BUCKETS` ([features/file-buckets.md](features/file-buckets.md)).
- Desktop app, page **Storage and sites**: set how much disk, upload and which hours you lend and to whom, and publish a folder
  as a site with a preview first ([features/peer-hosting.md](features/peer-hosting.md)).
- `p2phost sites`, `p2phost status`, and `--with-parent` for programs that start it ([commands/p2phost.md](commands/p2phost.md)).
- Installers built with `--native-bin` ship `p2phost` ([commands/native-bin.md](commands/native-bin.md)).

### Changed
- `p2phost`: only one program at a time changes a home folder; a second one stops with a message.

## 2026-12-26 - Sites and private files on other people's computers; the A-10 routes know their caller (DSV batch 1)

### Added
- `p2phost`: publish a folder as a web site, or keep encrypted files, on computers of people you chose. The site stays online
  while your computer is off. A provider needs no open port: a relay reaches it. A provider can also follow a site and keep
  its own checked copy ([features/peer-hosting.md](features/peer-hosting.md), [commands/p2phost.md](commands/p2phost.md)).
- Limits that a provider sets: folders and bytes per folder, free space to keep, upload per day, speed, hours, owners
  ([configuration/p2phost-provider.md](configuration/p2phost-provider.md)).
- Plan for peer-run versions of popular services, with rows DSV-01 to DSV-92, a build order, and what we leave out and why
  ([roadmap/DECENTRALIZED-SERVICES-PLAN.md](roadmap/DECENTRALIZED-SERVICES-PLAN.md)).
- A-10 routes: `expires_at` and `ttl_seconds` for capacity reservations, `tenant_id` in the catalog, `gates` in a preview.

### Changed
- `POST /v1/p2p/deploy-previews` and `/rollback`: `tenant_id` can be left out. **A tenant name you chose yourself is now 403
  `tenant_mismatch`.** Preview addresses contain the new tenant name.
- `POST /v1/p2p/capacity/reserve`: a reservation ends after an hour, or after `ttl_seconds` (at most a day), or with its offer.
- `POST /v1/p2p/usage-receipts`: the receipt must be signed with the key of the provider's current capacity offer.
- `sharestore`: `Serve` takes any `Reader`; new `List` and `Size`. The free-space check moved from `internal/benchprov` to
  `internal/diskfree`.

### Security
- The four A-10 faults in the [SECURITY-LOG](SECURITY-LOG.md) entry of the same day.

## 2026-12-26 - Distributed runtime: longer chains, recovery, checked answers, confined parser

### Added
- **C++ runtime:** chains of 3 to 64 stages, sealed checkpoints with resume and failover, a fair queue per worker, link
  probe, link-aware planner, adaptive and half-precision activations, `p2p_stage_bench`, `p2p_stage_plan`. Pages:
  [features/pipeline-chains.md](features/pipeline-chains.md),
  [features/split-pipeline-benchmarks.md](features/split-pipeline-benchmarks.md). Tensor parallelism between machines was
  measured and not built: [features/tensor-parallel-evaluation.md](features/tensor-parallel-evaluation.md).
- **Gateway:** every split-model answer is checked for broken text (`GATEWAY_SHARD_DRIFT`), and a share can be computed again
  on other machines (`GATEWAY_SHARD_SAMPLE_SHARE`, pipeline key `check_stages`). Compose files can be read in a confined
  process (`GATEWAY_EXEC_GATEWAY=readonly`, ADR-064). With `GATEWAY_NODE_SESSIONS=failover`, embeddings run on nodes of other
  replicas and survive the crash of the replica that holds the node.
- **p2pshard:** `head.next`, `head.activation_codec`, `queue_wait_s`.
- **Desktop app:** the pages can be built as a package for another program
  ([features/desktop-page-package.md](features/desktop-page-package.md)).
- Checked example bytes for the control messages: `P2P-AI-Distributed/CPP/protocol/message-schemas.md`.

### Changed
- p2pshard lets up to 8 requests wait 30 s for a busy head; before, it answered 429 at once (`queue_wait_s` 0 restores that).
- `p2p_stage_head` prints `next=` instead of `tail=` in its status line.
- Update all gateway replicas in one go when `GATEWAY_REPLICA_RELAY` is on: an older replica refuses the new node adverts.

### Fixed
- **p2pshard:** when a resident head died at start, the error could name no cause, because its error text had not been
  read yet. The node now waits for the process to end first (at most 1 s).
- **Gateway:** after a refused request on a busy computer, later requests on the same connection could end with "the call was
  abandoned" (503), or a search could miss its semantic part, although the client was still there.
- `TestContextPoolEmbeddings` no longer fails when the computer is slow: its node counted as offline after one second.
- `TestHubListSearchAndServeRustManifest` no longer fails when two listings get the same millisecond; it now checks that case.
- The `p2preach` command tests no longer share an unprotected buffer with commands that still run (data race in a test).
- Test builds with the race detector give the confined tool process 1 GiB instead of 512 MiB: the detector's own memory
  counted against the limit, and the process could die in a test run. Normal builds keep 512 MiB.
- C++ runtime on Windows: saving a checkpoint failed every time in MinGW builds that use the old C library (msvcrt.dll). It
  now uses the Windows file calls and, as on Linux, writes to disk before it replaces the old file.
- lz4 frames of size 0 no longer lead to arithmetic on a null pointer in the C++ runtime.

## 2026-12-26 - Community hub: the items that too few people keep (CSH-51)

### Added
- `GET /v1/hub/listings?needs_keepers=true`: only items with fewer than 3 keepers or with a promise that ends within 2 days, fewest
  keepers first. The other filters and pages work as before ([features/community-hub.md](features/community-hub.md)). Older
  gateways ignore the option and send the ordinary list, so a reader checks `availability.recruit` of each row. Runs: [gateway](../HistoryTest/runs/2026-12-26_175237Z_gateway_b6360ca/RUN.md),
  [nodes](../HistoryTest/runs/2026-12-26_175932Z_node-go_b6360ca/RUN.md), [scripts](../HistoryTest/runs/2026-12-26_175932Z_docs_b6360ca/RUN.md); after the merge with
  #825 and #831: [gateway](../HistoryTest/runs/2026-12-26_191658Z_gateway-go_c187cde/RUN.md),
  [nodes](../HistoryTest/runs/2026-12-26_191659Z_node-go_c187cde/RUN.md) (one subtest of a package that this change does not touch
  ran out of time; [it passes three times alone](../HistoryTest/runs/2026-12-26_192429Z_node-go_c187cde/RUN.md)).

## 2027-01-02 — p2preach log race
### Fixed
- `p2preach`: the serve commands' log lines and error messages no longer race each other ([security log](SECURITY-LOG.md)).

## 2026-12-26 - Community hub: collections can be listed (CSH-53)

### Added
- The hub and `p2pshare` accept the package kind `collection`: a signed list of community items, made with NEXUS. The hub reads
  the signed description like for every other kind and does not open the list
  ([features/community-hub.md](features/community-hub.md)). Older gateways answer `bad_manifest (bad_kind)`.

## 2026-12-26 - Community hub: a pack has one score, the measured one (CSH-37)

### Changed
- `POST /v1/hub/votes` refuses votes for `embodied-pack` and `nxdb-pack` items (409 `scored_by_replays`). Their score comes from
  the replays in the embodied commons (`GET /v1/embodied/hub?cid=`). Pack votes stored by an older version are dropped at start.
- `GET /v1/hub/listings/{cid}/votes` has a new field `scored_by`: `votes` or `replays`
  ([features/community-hub.md](features/community-hub.md), section 13).

Checked again after the merge with #832, #835 and #836:
[gateway](../HistoryTest/runs/2026-12-26_210024Z_gateway-go_cc68ddd/RUN.md),
[node](../HistoryTest/runs/2026-12-26_210025Z_node-go_cc68ddd/RUN.md),
[docs and script checks](../HistoryTest/runs/2026-12-26_210026Z_ci-checks_cc68ddd/RUN.md).

After the merge with #829, #834 and #837, with a format-only repair of the desktop shell that `main` carried:
[desktop](../HistoryTest/runs/2026-12-26_222520Z_desktop_c11837f/RUN.md),
[gateway](../HistoryTest/runs/2026-12-26_222520Z_gateway-go_c11837f/RUN.md),
[node, one timing failure under load](../HistoryTest/runs/2026-12-26_222521Z_node-go_c11837f/RUN.md),
[that package alone, passed](../HistoryTest/runs/2026-12-26_223326Z_node-go_c11837f/RUN.md),
[docs and script checks](../HistoryTest/runs/2026-12-26_222522Z_ci-checks_c11837f/RUN.md).
After the merge with #828 and #838:
[gateway](../HistoryTest/runs/2026-12-26_223550Z_gateway-go_8ee7290/RUN.md),
[node](../HistoryTest/runs/2026-12-26_223551Z_node-go_8ee7290/RUN.md),
[docs and script checks](../HistoryTest/runs/2026-12-26_223552Z_ci-checks_8ee7290/RUN.md).
After the merge with #840:
[gateway](../HistoryTest/runs/2026-12-26_230349Z_gateway-go_6e7192b/RUN.md),
[node](../HistoryTest/runs/2026-12-26_230350Z_node-go_6e7192b/RUN.md),
[docs and script checks](../HistoryTest/runs/2026-12-26_230351Z_ci-checks_6e7192b/RUN.md).

## 2026-12-27 - Benchmark provider tests on Windows

### Fixed
- Three provider and kit tests failed on Windows through faults of the tests (a runner path that is not absolute there, a
  path written with the wrong slashes).

### Changed
- The stand-in runner of the provider tests is the test program itself instead of a shell script, so taking, running and
  sending a shard, a failing runner, a lost lease and "keeps nothing" are no longer skipped on Windows. Tests only; no
  program changes.
- The tests of `own`, `swarm-work`, the network-job statements and the benchmark kit's packs now also run on Windows,
  and a new test covers stopping a job there. [Which tests stay out](commands/p2pbench.md#test-evidence).

## 2026-12-26 - One benchmark queue across a federation (NBS-27)

### Added
- Gateways of a federation can run each other's waiting benchmark jobs. The hub keeps signed records and decides nothing
  (`GATEWAY_BENCH_FEDERATION_HUB=queue`, `GATEWAY_BENCH_SWARM_URL=federation`,
  [rules](features/benchmark-queue.md#one-queue-across-a-federation-nbs-27)). Off by default.
- `GET /v1/bench/jobs?all=true` for a full admin, and `paused` on a job that rests.
- `GET /v1/bench/swarm` says `jobs_waiting`, `jobs_paused`, `yielded`, `via` and `records`.

### Changed
- A job accepted from the peer network now waits, instead of being dropped, while its model is not listed or its submitter
  has too many jobs. It ends after 30 days.
- A shard of a job with several shards goes to the peers only with its provider's statement which shard it is.

### Fixed
- Windows: compacting the benchmark queue could be refused, so the file never got shorter. The archive is a copy there now.

Runs: [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md), [225415Z](../HistoryTest/runs/2026-12-26_225415Z_bench_fdd7d95/RUN.md), [225416Z](../HistoryTest/runs/2026-12-26_225416Z_bench_fdd7d95/RUN.md) (failed once).

## 2026-12-26 - Desktop app: this computer as a benchmark provider (NBS-40, NBS-42)

### Added
- **Benchmark provider** on the Network page. Enter a gateway and an API key, press Start, and this computer scores public
  Hugging Face models for that gateway. It is off by default, uses the processor only, runs behind other programs and deletes
  each model afterwards ([features/benchmark-desktop-kit.md](features/benchmark-desktop-kit.md)).
- **Benchmark kit.** `scripts/bench_kit.py` puts `p2pbench`, nexus-engine's runtime and scorer, the signed test packs and, on
  Windows, Python into one folder and checks it. `release_app.py --bench-kit` ships it in an installer. Without it the app says
  that the programs are missing ([commands/bench-kit.md](commands/bench-kit.md)).
- One runner program for Linux, macOS and Windows, `scripts/bench/p2pbench_nexus_hf_runner.py` (so far only run on Linux).
  `p2pbench-nexus-hf-runner.sh` now starts it, with the same settings as before.
- `p2pbench run`: `--ca-file` and `--pin-sha256` for a gateway with its own CA, `--low-priority`, and `--stop-with-stdin` for
  programs that start it ([commands/p2pbench.md](commands/p2pbench.md#flags)).
- `p2pbench` says when it is connected and there is no work, and why a gateway refuses it.

### Fixed
- `p2pbench` does not follow redirects any more, so an API key can't cross the network in clear text. On Windows a runner's
  programs end with it ([SECURITY-LOG](SECURITY-LOG.md)).

Runs: [225402Z](../HistoryTest/runs/2026-12-26_225402Z_desktop_83854f9/RUN.md), [225412Z](../HistoryTest/runs/2026-12-26_225412Z_bench_83854f9/RUN.md), [225414Z](../HistoryTest/runs/2026-12-26_225414Z_bench_fdd7d95/RUN.md) (disk nearly full).

## 2026-12-26 - Benchmarks of Hugging Face models: one run answers everybody, published scores, one file of a repo (NBS-39, NBS-41)

### Added
- **A benchmark that exists already is answered at once.** `POST /v1/bench/hf` used to queue a new run for every API key. Now a
  job is finished with the result that an equal job has, and equal jobs that come later wait for the first one. `fresh: true`
  asks for new runs. Nobody gets a result that their own key produced ([rules](files/nexus-bench-api-v1.md#when-a-result-exists-already)).
- **Published scores with their source.** `imported[]` lists what Hugging Face shows for the model: value, publisher, date, link,
  a ready citation, and whether an independent party ran it, the publisher states it, or it is an open proposal. They are never
  part of the network's own score.
- `network[]` lists results that other gateways and peers have for the same model and benchmark.
- **One file of a GGUF repo.** Name it in `file`, or let the gateway choose by a fixed order. Before, all files of such a repo
  counted as one model: providers downloaded every size and needed room for all of them.
- GGUF models that are split into several files are benchmarked, by the gateway's choice, `p2pbench` and the ready-made runner.
- `p2pbench` accepts all download servers in Hugging Face's published list, so providers outside the United States can take
  these jobs ([list](files/hf-provider-lists.md)).

### Changed
- **Update providers before gateways.** An older `p2pbench` refuses a job for one file of a GGUF repo with several.
- Such a repo gets a new model id, because only one file is pinned now. Jobs from before this change keep theirs.
- When Hugging Face limits the gateway's requests, callers get 503 with `Retry-After` instead of 502, and nobody's request goes
  out until then. A renamed model, or a name in other letter case, is answered with the name to ask for.

Runs: [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), [225410Z](../HistoryTest/runs/2026-12-26_225410Z_bench_fdd7d95/RUN.md), [225411Z](../HistoryTest/runs/2026-12-26_225411Z_bench_83854f9/RUN.md).

## 2026-12-26 - Benchmarks without one gateway: jobs in parts, checks, catalog models, and a gateway's waiting jobs (NBS-35, NBS-36)

### Added
- **Providers without a gateway share the work of one job.** `p2pbench swarm-work` now takes jobs in several shards, checks a
  drawn part of other providers' results, and settles a disagreement with a third run. A run that two others contradict is
  replaced, and a provider to whom this happens three times is left out (`--max-strikes`). Each result comes with a signed
  statement which shard it is or what it checks. The rules are those of `nexus-bench` in nexus-engine; both read the same
  test cases ([features/benchmark-swarm-work.md](features/benchmark-swarm-work.md)).
- **It also benchmarks models that are listed in a hub.** A job may name a catalog package. A provider takes it when its own
  model file is the only model in that package. When its `nexus-runtime` does not know the package, it tells the runtime to
  look at the hub. `--pack` takes only jobs with the test pack that this provider uses.
- **A gateway can offer its waiting jobs to these providers.** With `GATEWAY_BENCH_SWARM_OFFER_MIN`, jobs for models in its hub
  that waited too long go to the peer network, and runs of the providers in `GATEWAY_BENCH_SWARM_PROVIDERS` finish them here.
  Off by default ([features/benchmark-swarm-relay.md](features/benchmark-swarm-relay.md#offering-waiting-jobs-to-peers)).
- **Own providers tell the network what they run.** For a job that is in the peer network, `p2pbench --advert-key` signs which
  shard it runs, and the gateway passes that on, so no peer runs the same shard again.
- `p2pbench --runner-output` shows what the benchmark runner prints, to find out why a run fails.
- Two checks with the real programs and a real model: [nbs_swarm_work_e2e.sh](commands/nbs-swarm-work-e2e.md) has three
  providers, one of which gives wrong answers; the new [nbs_swarm_offer_e2e.sh](commands/nbs-swarm-offer-e2e.md) follows a
  listed model to its score.

### Changed
- **Update the providers of a group together.** Programs from before this change write no statements and run every job alone.
- `p2pbench swarm-work`: a score of the same test that is at most 30 days older than a job answers it (`--reuse-days`), and
  equal jobs wait for the first one.
- Gateway: one shard of a job with several goes to the peer network only together with its provider's signed statement.
  Before, it went out alone and looked like a run of the whole test.
- The automatic benchmarks of a listed model belong to the API key that listed it. They count against its limit of
  unfinished jobs (`GATEWAY_BENCH_MAX_JOBS_PER_KEY`), and the answer to the listing says why when some are missing. Listing the
  same package again queues them once more under this key.
- `p2pbench` sends a finished result up to five times when the gateway can't be reached. When the gateway refuses it, the
  shard goes back at once.

### Fixed
- **Honest providers could get a strike.** The gateway counted a check with another seed, another version of the runner or
  other test data as disagreement. Now only runs of the same test are compared, and two of three runs decide. A record
  that the gateway has lost costs nobody a strike.
- **Whoever lists a model could be given its benchmark.** The automatic jobs belonged to the key that signed the listing, which
  the queue doesn't know. So the account that listed the model could not see or cancel them, and could score its own model.
  Neither this account nor a provider with the signing key gets a benchmark of that model now, whoever asked for it.
- **Automatic benchmarks of a newly listed model could get lost.** On gateways that share a queue over Redis, a gateway that
  was behind the others dropped them without a word. The same happened to jobs it accepted from the peer network.
- **A second `p2pbench` program deleted the running job of the first one** when both used the same `--scratch` folder.

Runs: [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), [225406Z](../HistoryTest/runs/2026-12-26_225406Z_bench_fdd7d95/RUN.md), [225409Z](../HistoryTest/runs/2026-12-26_225409Z_bench_fdd7d95/RUN.md), [225405Z](../HistoryTest/runs/2026-12-26_225405Z_bench_fdd7d95/RUN.md).

## 2026-12-26 - Providers' scores without one gateway: send them to any servers, fetch and check them (NBS-52)

### Added
- `p2pbench hosts push`: sends signed scores (cards, results, bundles) to servers that keep them. `p2pbench hosts pull`:
  fetches what several servers know about a model into a folder that `nexus-bench host check`, `pick` and `export` read.
  `p2pbench hosts keys`: prints the keys an operator admits for confirmations. You name the servers; none is built in.
- Every record is checked on your own computer before it is sent and before it is written, so a server can leave a score
  out but can't make one up. Ask two, and one alone can't hide a bad result.
- `p2pbench own --source URL`: the scores of your own models go out by themselves each time they change.
- `p2pbench` 0.4.0. Pages: [features/host-score-sources.md](features/host-score-sources.md) with the four routes such a
  server has, [commands/p2pbench.md](commands/p2pbench.md#hosts-nbs-52).

### Changed
- `scripts/real/nbs_own_score_e2e.sh` also checks this way out and back, with a stand-in server or a real one
  (`NBS_HOST_SOURCE`).

Runs: [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md), [225404Z](../HistoryTest/runs/2026-12-26_225404Z_gateway_83854f9/RUN.md), [225407Z](../HistoryTest/runs/2026-12-26_225407Z_bench_fdd7d95/RUN.md), [225408Z](../HistoryTest/runs/2026-12-26_225408Z_bench_fdd7d95/RUN.md).

## 2027-01-02 - A public time stamp for the training ledger

### Added
- `p2pwitness` puts the newest record of each chain of the training ledger into an independent log that can only grow, and
  checks later that no chain was written anew. Only a SHA-256 is sent. The ledger works without it
  ([page](commands/p2pwitness.md), row DST-11).

## 2027-01-02 - Borrow a sandbox box on another of my machines (SHP-N8)

### Added
- `p2pnode --box-op claim|run|release|list|lend`: a sandboxed box on this machine, or, when all places here are taken,
  borrowed on another machine of the fleet with the same commands. Off by default; the lender's rules file lists the
  devices and programs. Linux lends; virtual machines are not part of it. Page:
  [features/fleet-borrow-box.md](features/fleet-borrow-box.md).
- The fleet way (`--relays-file`) knows a fifth service, `box`.

## 2027-01-02 - Phone and browser remote control, first slice (SHP-N9)

### Added
- Off-by-default `GATEWAY_REMOTE_CONTROL`: pair a phone or browser with an API key (both sides confirm), see that key's
  agent runs at `/remote`, approve or reject held calls, revoke. Host command
  [`p2pai remote`](commands/p2pai-remote.md). Page: [features/remote-control.md](features/remote-control.md).
- No push notifications and no free-text questions yet.

## 2027-01-02 - Workspaces as tools for models (PSB-16)

### Added
- Package installs in workspaces (PSB-10), off by default: `setup.sh --spaces N --spaces-packages`, and `"packages": true`
  when a workspace is opened. Only a fixed list of registries is reached.
- Agent runs can use the toolkit `space`: open a workspace, write files, run commands, look at the page of a server there,
  close it. Off unless `GATEWAY_SPACES_AGENTS=true`. Changing tools wait for approval per call.
  Page: [features/peer-spaces.md](features/peer-spaces.md).

## 2026-12-27 - Two node tests that failed on Windows under load, and a message that guessed

### Fixed
- `p2pnode` CI runner: when it cannot write its job files it says what the system said (no space, access denied, file in
  use). It used to ask whether the disk is full.
- The tests of the runner's job store and of the browser fetch no longer fail on Windows when all node tests run at once.

## 2026-12-27 - Shared API cases: a case picked alone brings what it needs

### Fixed
- `P2P-AI-Gateways/conformance/run.py --only usage` failed on both gateways, and six other cases failed the same way when picked alone:
  each checks the effect of an earlier case that the filter left out. A case now names those in `needs`, and `--only` runs them
  too ([files/gateway-conformance-cases.md](files/gateway-conformance-cases.md)). Runs without `--only` are unchanged.
- `scripts/test-all.ps1` checks the TypeScript gateway against the shared cases too, as `test-all.sh` does: all 129 passed for both gateways
  on a Windows 11 PC at 940910bbb.

## 2026-12-26 - Teleport and hand-edited files on Windows

### Changed
- Public site: Vercel now builds the pages when it publishes (`site/vercel.json`), and `site/reference/` is no longer
  committed, so published reference pages cannot fall behind the documents. Settings:
  [`configuration/site-vercel.md`](configuration/site-vercel.md).

### Fixed
- `p2pnode --teleport-op` no longer fails with "an object of the repository ends early" or "git cat-file: no message" for a
  checkout with a changed file and much new content (about 90 MiB or more on the PC that found it).
- A run that is stopped right at its start says "stopped", not "git could not be started".
- A changed `.bat` or `.cmd` file keeps its Windows line ends. On Windows the receiving side now says that the other files
  have the line ends of the last commit ([features/teleport-workspace.md](features/teleport-workspace.md), section 6).
- A share draft, a checks file, an access file, an upstreams file and a shard config saved with a UTF-8 byte-order mark
  (Notepad, Windows PowerShell 5.1) are read.
- A teleport pack that was stopped, or whose git ended on its own, while the files of the last commit were counted no
  longer hangs.
- The terminal test of host access waits for the session's end line instead of expecting it at once.
- A link piped into `p2pnode --share-op view` with a byte-order mark before it works; a teleport pack or unpack that is
  stopped at any step says that it was stopped; the page on teleport now says that batch files always arrive byte for byte.

## 2027-01-02 - The decentralized directory answers list requests faster

### Changed
- `GET /v1/adverts` rebuilds the list and its ETag only after a record is stored or expires. Measured on a cloud
  machine: a 304 answer at 5,000 records went from 8.1 ms to 0.5 ms (1,000 records: 2.1 ms to 0.3 ms). The answer and
  the ETag are the same as before.

## 2027-01-02 - Build guides for the open roadmap goals

### Added
- `docs/roadmap/BUILD-GUIDE.md` and `BUILD-GUIDE-ROWS.md`. Documentation only; no roadmap states or totals changed.

## 2026-12-26 - Exact money, numbers with units, scores with their uncertainty, a calculated status report (OMS-N1 to N4)

### Added
- Payment options priced from exchanges say when their rate was read: `extra.ratesAsOf`. Page:
  [features/pay-quotes.md](features/pay-quotes.md).
- A node can send its memory, line speed and latency with their units (`quantities`); the gateway refuses a wrong unit.
  New node settings `link_bandwidth` and `link_latency`. Page: [features/node-quantities.md](features/node-quantities.md).
- The benchmark API shows how sure a score is: `se_micro`, `text` such as `0.510(50)`, and `repeats` when a second provider
  ran the same shard. Page: [files/nexus-bench-api-v1.md](files/nexus-bench-api-v1.md).
- `scripts/network_status.py` makes the [network status report](features/network-status-report.md) from a sheet. Page:
  [commands/network-status.md](commands/network-status.md).

### Changed
- All options of one quote use the same dated copy of the exchange rates.
- Credits are counted in whole numbers from the first step on.

### Fixed
- The bonus for a solved run could pay out a few tokens less than its pool, because each share was rounded down. The
  shares now always add up to the pool.

Tests: [`2026-12-26_143459Z_gateway_1251931`](../HistoryTest/runs/2026-12-26_143459Z_gateway_1251931/RUN.md).

## 2026-12-26 - Audit any project: a plan for 51 kinds of project, and a wider first result from the offline lab

### Added
- `POST /v1/audits/plan`: send your project's file names, or name a project you can read, and get the kinds of project it is
  (web app, contract, firmware, chip design, Linux kernel patch and 46 more), the checks that fit, where each can run and the
  questions a reviewer has to answer. It starts nothing. Off until `GATEWAY_OFFLINE_LAB=on`.
- The offline lab applies 63 more line rules, so contracts, drivers, firmware, mobile, hardware and infrastructure files get a
  result too. `report.md` lists the open review questions and the checks that need your own computer.
- 54 more source and patch file types can be uploaded (for example `.patch`, `.sol`, `.tf`, `.v`, `.dts`), as plain text only.
- Windows checkouts keep the exact bytes of the audit catalogue (`.gitattributes`), so its digest check passes there too.
- Pages: [features/any-project-audit.md](features/any-project-audit.md),
  [files/audit-playbooks-catalog.md](files/audit-playbooks-catalog.md).

## 2026-12-26 - CI: a short outage of a download server no longer fails the C++ job

### Fixed
- `.github/workflows/ci-cd.yml`: the C++ job tries the step that downloads its pinned sources up to three times. A single
  "503" had failed a whole run. The SHA-256 of every file is checked on each attempt, as before.

## 2026-12-26 - An unsteady test of search by meaning

### Fixed
- `TestContextPoolEmbeddings` failed now and then on slow Windows runners: its embedding node sends no heartbeat and
  the test settings took it offline after 1 s. The test now keeps it online. The gateway itself is unchanged.

## 2026-12-26 - Gap reports: one order in every gateway

### Fixed
- `GET /v1/embodied/gaps` listed two rows in changing order when app and version joined to the same text (app `a`, version `b1`; app
  `ab`, version `1`). The app decides now.

## 2026-12-26 - Remote hands only for your own machines (ENW-37)

### Added
- `p2phands serve --fleet-log FILE --fleet-id ID [--fleet-label L]` takes tasks only from the machines on your signed device list.
  The list is looked up again for every task and every step: a machine that you remove is refused, and a task of it that runs is
  stopped. Off by default ([features/embodied-hands.md](features/embodied-hands.md), "Only your own machines").
- Go package `embodiedhands`: `Provider.Requesters`, a list of allowed requesters that may change while the provider runs.

### Security
- Windows: the device list file (`p2pnode --fleet-log`) is created for your account and SYSTEM only. Until now it took over the
  rights of its folder. A file from before is closed to other accounts when it is opened the next time.
- `p2phands serve`, `signal` and `listen` refuse a device list that lost entries they have already seen (an older copy).

## 2026-12-26 - Monthly limits of API keys: a node's token counts are checked (please update)

### Security
- Both gateways charge a key with the token counts that the answering node reports, and checked them too little. They are now
  limited to what the request can have. Affected: gateways whose keys have a monthly cap and whose requests are answered by
  other people's nodes, in `v0.1.0-alpha.1`, `.2`, `.3`, `.5`, in every gateway image published from `main` before this change,
  and in the TypeScript gateway built from source. **Please update**; severity and advice are in the
  [SECURITY-LOG](SECURITY-LOG.md) entry of the same day.

### Changed
- The TypeScript gateway (`decentralized/gateway`) refuses a chat that cannot fit into its key's monthly cap before a node works
  on it (429 `quota_exceeded`), as the Go gateway does since 2026-12-12. A key with little left is refused earlier than before
  ([features/request-and-project-caps.md](features/request-and-project-caps.md)).
- An answer without a usable count is charged with the gateway's estimate, now never with more than the request's output limit.

### Fixed
- CI checks the 129 shared API cases with both gateways on Linux. It had checked the Go gateway only, so two cases that the
  TypeScript gateway failed went unnoticed ([features/gateway-conformance.md](features/gateway-conformance.md)). It also runs
  the 143 tests of the protocol library, the decentralized gateway and the directory, which no job had run.
- Documents: `DGW_ACCOUNTS_MONTHLY_CAP=none` gives a new account the gateway's cap for new keys, not a key without a cap.
  [production-readiness.md](production-readiness.md) says that CI on GitHub is back.
- Building `p2p-winbox-codex` on Windows stops when cargo's folder has a path of more than 20 characters, because of long file
  names in the Codex repository. [features/codex-windows-sandbox.md](features/codex-windows-sandbox.md) section 4 says what to do.
- Windows job runner: when Windows refuses to prepare a workspace because the account has only "Modify" on the work folder, usual
  on a second drive, the message says which right is missing ([features/sandbox-runner.md](features/sandbox-runner.md), section 7).
  Nothing ran without protection before, and nothing does now.

## 2026-12-26 - Offline security lab: gosec v2.31.0

### Changed
- Both lab images build gosec v2.31.0. Older versions read a Go package with a very long list of files only in part
  ([SECURITY-LOG](SECURITY-LOG.md)). Build your lab image again to get it.
- gosec now also reports a Go package that `go build` refuses, for example one with a C file beside it that does not use cgo.
  The lab passes that on as "Go could not fully load", with the other results. Its test projects keep their C file in a folder
  of its own.

## 2026-12-26 - The release workflow stops when a program does not build

### Fixed
- `.github/workflows/release.yml`: the job that builds the gateway for Linux, macOS and Windows went on when a build failed, and
  the release then lacked that file without a word. A failed build now stops the job, and nothing is attached. The four pre-releases
  so far are not affected: `v0.1.0-alpha.3` and `.5` have all five programs, `.1` and `.2` were made before the job existed.
- Each program must name its system and the released commit, unchanged, in its own build record before it is attached.
- Nothing is published either when `P2P-AI-Desktop/core/setup-bundle.list` lags behind the sources: the desktop installer carries
  exactly the files of that list, and CI did not check it (`python3 -I scripts/setup_bundle.py check`).

### Changed
- The job names the Go line that CI tests with (1.27) instead of 1.24, and every action is pinned by commit. The job that builds
  may only read; a second one, which never sees the source, attaches the files.
- [features/release-process.md](features/release-process.md) section 4.5d says how a pre-release is made and checked.
  [production-readiness.md](production-readiness.md): GitHub runs CI again since 2026-12-17.

### Added
- `scripts/test_release_workflow.py`, run by CI: the rules above, because only a version tag starts that workflow.

## 2026-12-26 - CI no longer starts by the clock

### Removed
- The schedule `*/5 * * * *` in `.github/workflows/ci-cd.yml`, there since 2026-12-23 for one complete run on all systems. It had
  started 13 runs of 15 to 38 minutes on commits that had their own run already, and those stood in line with the runs of new
  commits. "Run workflow" on the Actions page starts one by hand.

## 2026-12-26 - Embodied commons: names of buttons that send or pay are read whole (please update)

### Security
- The commons refuses a skill with a step that sends, pays, publishes, deletes or touches credentials. It read some button
  names only in part, so such a skill could be accepted. Affected: gateways with `GATEWAY_EMBODIED_COMMONS=on` (off by
  default) of `v0.1.0-alpha.1`, `.2`, `.3`, `.5` and of every image published from `main` between 2026-12-12 and this
  change. **Please update**; severity and advice are in the [SECURITY-LOG](SECURITY-LOG.md) entry of the same day.
- The same check now reads a pack's screen map (`atlas`) too, at publish and at each start. A pack whose map names such a step,
  or cannot be read, is refused.
- `embodiedpack.IrreversibleSkills` and the new `IrreversibleMapSteps` follow the rule of nexus-database, and pass the same list
  of 61 targets.
- Skills whose text repeats a field, or spells one with capital letters, are refused as not readable (`bad_pack`). No program
  of ours writes such text.

### Changed
- At each start the gateway checks its stored packs again. A pack that would be refused today is not offered any more; the
  log names it, and its file stays in `packs/`.
- A refused pack leaves a log line with the key id, the pack id and the reason code.

### Fixed
- An app-update warning names the newest version on which a pack fails: 10.0 is newer than 9.0. The versions of a pack are
  listed oldest first by the same rule.

## 2026-12-26 - Shared folders keep away from what the machine runs

### Security
- On Windows a folder is also recognised by its other names (junction, short 8.3 name, capital letters). Reading a small state file while
  another program replaces it is tried again instead of failing; the CI job list could come up empty for a moment.
- `p2pnode --host-op serve` refuses a folder that holds the checks file or the jobs of a CI runner on the same machine, also through a link or a
  parent folder, and a folder for writing that holds a program the runner or the terminal starts. It never replaces a file with the content of a
  checks file, a node's config or an access file, and writes nothing into a bare git repository
  ([features/fleet-host-access.md](features/fleet-host-access.md)). `p2pnode --ci-op offer` notes what it uses in `<fleet log>.control`.
  **What you may have to do:** when `serve` now names a folder, share one beside it, or move the runner's files.

## 2026-12-26 - The gap board gives the same answers as NXDB's own server

### Added
- `P2P-AI-Gateways/Go/internal/gateway/embodied_nxdb_gaps_test.go` and the vector
  `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-gaps-vector.json`, written by nexus-database: the accessibility gap board
  here and the one in `nxdb serve --embodied` (NXDB-68) read a report the same way and hide the same things, so a
  node's reports mean the same on both. 58 single report bodies with whether a board takes them, 360 reports of 14
  reporters with the lists they lead to, and one signed report as `nxdb serve` wants it (Ed25519 over
  `NXDB-GAP-REPORT-V1`, CWE-347). The gateway's own rules are unchanged; this only pins them down.
  Page: [features/embodied-commons.md](features/embodied-commons.md) section 10. Test evidence:
  [`HistoryTest/runs/2026-12-26_154729Z_gateway-embodied_4092e21`](../HistoryTest/runs/2026-12-26_154729Z_gateway-embodied_4092e21/RUN.md)
  (whole `internal/gateway` package, 1,803 test functions, 0 failures).

## 2026-12-26 — Public site: rebuilt, one diagram draws again

### Changed
- The committed pages of `site/` are built again from the current documents and sources. They had fallen behind: the
  reference section lists every document on every page, and route pages name source lines, so any new document or moved
  handler changes many built pages until somebody rebuilds.

### Fixed
- The sequence diagram in [features/fleet-host-access.md](features/fleet-host-access.md) draws again (a `;` in a note
  ends a statement in Mermaid).

## 2026-12-26 - Training board: one provider can serve many jobs

### Fixed
- A provider's data key, host card and benchmark results stayed with the first claim they were posted for. The requester of a
  second job got the claim without the key and could not seal any data, so a provider was good for one job per data key
  (30 days). The board now keeps such a record with every claim it is posted for, also over a restart, and removes it with the
  last one ([features/training-board.md](features/training-board.md)). An existing board folder is read as it is. A claim
  that already lacks its key is not repaired: it ends by itself, or its provider takes it back (`p2pai train withdraw CLAIM`).
- After a job was taken back or given to somebody else, `p2pai train provide` left it in the provider's inbox, so the provider
  program counted its claim as open for up to 24 hours and refused the same requester's next job. The file now goes at once. The
  provider program of nexus-engine needs its own update for this.
- `p2pai train push` counted all ledger records of the board as "already there"; it now counts those of your folder.
- On Windows `p2pai train provide` and `train carry` could stop with "board-state.json cannot be written". Windows often refuses to
  rename a file that was just made by a hard link; the state file is now written without one.
- `p2pai --help` names `train carry`, and the usage line of `train list` names the kinds `repeat` and `effect`.

### Changed
- `scripts/real/train_board_e2e.sh` checks a second job for the same providers, and `TRAIN_SKIP=1` runs only the part before the
  training, in under a minute. `TRAIN_SECOND=1` trains the second job as well.
- The page of the training board says that the finished adapter is not sealed on the gateway's disk, that an admin key sees
  jobs for named machines, and how long credits stay held after a failed training.

## 2026-12-26 - Public pages: media jobs do not work with a released engine yet

### Fixed
- The learn page on chat APIs and the media jobs page no longer say that these jobs work: a NEXUS Engine runtime needs a
  change (engine pull request 615, not merged) before a node can reach its media routes.

## 2026-12-26 - A project's check commands belong to its owner; messages and documents that were wrong

### Security
- Approval windows (`GATEWAY_APPROVAL_WINDOW`, off by default): only the project's owner can change the list of check commands,
  and a window keeps to the list it was opened with. Please update: [SECURITY-LOG](SECURITY-LOG.md), entry of the same day.

### Changed (breaking)
- `.p2p/checks.json` is now one of the files that need the project's owner and `"confirm_flow_change": true`, whichever way main is
  written. Others get 403 `flow_change_needs_owner`; the owner without the field gets 409 `flow_change_needs_confirmation`. A list
  that is in a project already stays in force ([files/project-checks.md](files/project-checks.md)).
- When the check commands of a project change, open approval windows hold them for a person. The event `tool.window_held` has the new
  reason `checks_changed`. Open a new window to accept the new list.
- `p2plab`: folders that the built-in rules pass over by their name (`node_modules`, `build`, `.git` and six more) are in
  `skipped_files`, with `/` at the end, and count once each in `skipped_count` ([commands/p2plab.md](commands/p2plab.md)).

### Fixed
- `POST /v1/admin/config/validate` knows the settings that secrets may come from (`GATEWAY_ADMIN_KEY_FILE` and eight more),
  `GATEWAY_COMPRESS_ZSTD` and `GATEWAY_UACL_POLICY_FILE`. It called them unknown. It reads no files and
  says so in its answer.
- Go node: a setting of the wrong type is named with the type it needs, such as `max_temp_c must be a number without quotes`, and
  broken JSON with its line. Both used to be `invalid json`.
- `p2preach`: the message for `too_many_forwards` says that the share of this device can be used up, not only the cap for all.
- `p2plab`: empty lists in `findings.json` are `[]`. `tools` and `findings` were `null`.
- Documents: where `effective_trust` stands in the answer to an approval, and who serves the revocation list of `p2phands`.
- Tests that depended on the speed of the computer.

## 2026-12-26 - Windows commands for owner-only files

### Fixed
- The `icacls` commands in the documents and in two error messages now start with `/reset`. `/inheritance:r /grant:r`
  alone removes inherited entries only, so an entry set on the file itself, such as one for "Users", stayed.
  Each place now has one form for Command Prompt and one for PowerShell, which does not fill in `%USERNAME%`, ends
  with `icacls FILE` to check the list, and says to set the rights before the secret goes in.
- `scripts/p2p.py` (files it overwrites) and `scripts/release-pc.ps1 rotate-key` (a key folder that exists already) run
  `/reset` first too; `rotate-key` now locks each folder before the key goes into it.

## 2026-12-26 - The way between my machines opens by itself

### Added
- `p2pnode --view-op`, `--ci-op`, `--teleport-op` and `--host-op` take `--relays-file` and `--relays-key`: the way to the other machine
  opens over the relays of the signed list. Nobody has to start `p2preach serve` and `p2preach forward` first. Only members of the
  fleet get through, as before ([features/fleet-way.md](features/fleet-way.md)).

## 2026-12-26 - Chats, files and a terminal of my machine without SSH (SHP-N10)

### Added
- `p2pnode --host-op serve|sessions|end` and `can|ls|get|put|chats|chat|terminal`: a machine whose SSH is off can be used by the devices
  that its owner writes into an access file, each ability by itself. The owner sees who is in and can end it at once. Off by
  default; a shell needs a switch of its own ([features/fleet-host-access.md](features/fleet-host-access.md),
  [commands/p2pnode-host.md](commands/p2pnode-host.md), [configuration/host-access.md](configuration/host-access.md)).

## 2026-12-26 - Show a conversation with an agent to a guest, read-only (SHP-N13)

### Added
- `p2pnode --share-op prepare|start|list|revoke|view|guest-key`: a fixed copy or a live view of an agent conversation for a guest,
  encrypted end to end. You read and change a draft first; known kinds of secrets are taken out. Each guest has a link of
  their own with expiry and a limit of views, and each can be ended at once
  ([features/session-sharing.md](features/session-sharing.md), [commands/p2pnode-share.md](commands/p2pnode-share.md)).
- The gateway's settings-share relay carries the sealed parts; it needs no change.

## 2026-12-26 - My machines show each other what is open and what they did (SHP-N12, SHP-N11)

### Added
- `p2pnode --view-op layout-show|layout-set|layout-remove|layout-put|layout-watch`: one small document per machine with its
  workspaces and agent tabs (id, short title, state). Two clients cannot lose each other's change. With `--view-to` it works
  for another machine of the fleet ([features/fleet-views.md](features/fleet-views.md)).
- `p2pnode --view-op usage-show|usage-sync`: agent sessions, model jobs and tokens of all your machines, by label, day and
  model. A machine can only report about itself; a removed machine is marked and left out of the totals.
- `p2pnode --view-op serve`: answers the other machines of the fleet on a loopback port, only for the views you name
  ([commands/p2pnode-view.md](commands/p2pnode-view.md)).
- Go node config `fleet_usage_file` (default off): the node counts its model jobs, tokens and agent loops there.

## 2026-12-26 - A question about a text longer than one model can hold

### Added
- `/v1/chat/completions` takes a long text: `"p2p": {"mode": "map_reduce", "text": ...}`. The gateway cuts it into parts, has
  every part read by the free peers, and answers from the notes. If one part can't be read, the request fails instead of
  giving an answer that looks complete. A larger model can write the answer while a small one reads. New setting
  `GATEWAY_LONG_TEXT_MAX_PARTS` (32; 0 = off). API only so far, and not yet tried with a real model
  ([page](features/long-text.md)).

### Changed
- [architecture.md](architecture.md) said that the mode `pipeline` was not built. It is, as split models. The seven open steps
  of an [old plan](history/p2p-ai-model-network/TODO.md) now name what was built instead or which newer row carries them.

### Fixed
- P2P-AI Desktop: the tests of the file tool failed on Windows, because their set-up used a path form that the tool refuses on
  purpose. The tool itself passed 31 of 31 checks on a Windows PC and is unchanged.

## 2026-12-26 - Documentation site: three new guides, and the pages follow the safety changes of the evening

### Added
- Guide "Training board" (`site/content/learn/training-board.page`): post a training job, offer a computer, collect the result.
  The whole way was run with the real programs and a small model on one Linux computer.
- Guide "Choose where a question runs" (`site/content/learn/choose-tier-and-peer.page`): one memory class, one computer or
  `"model": "auto"`, and the receipt `served` that says what answered. Every answer on the page comes from a run with the gateway,
  two nodes and a small model ([features/client-selection.md](features/client-selection.md)).
- Guide "Folders for AI apps" (`site/content/learn/folders-for-ai-apps.page`): the four rules of the desktop's file tool, set-up, and
  what it answered in a run with the real tool code ([features/desktop-file-tool.md](features/desktop-file-tool.md)).

### Changed
- About 30 guides, two tutorials and four Visual Labs follow the main branch of 26 December: approval of nodes, owner-only
  flow files, licence rules in agent runs and chats with tools, sign-in counters, load limits of a node, the reports of
  `p2plab`, the revocation list of `p2phands`, and shares of port forwards. A second reader tried the changed statements with programs built from main.

### Fixed
- `gen flags` in a page: a named option that belongs to another command of the program now stops the build. It used to vanish from
  the page without a message ([features/site-pages.md](features/site-pages.md)). Test in `site/tools/page-checks.test.mjs`.

## 2026-12-26 - Folder rules for AI apps; 9Router can sign in with an account; a weekly search for inputs that break the parsers

### Added
- P2P-AI Desktop: **Folders for AI apps** on the page Files and history. AI apps such as Claude Code or Cursor can read and
  change files through the new command `p2p-desktop files-mcp`, only in the folders that the person adds, each with its own
  rule: read only, read and change, only add new files, or no access. The page shows the last calls. The tool can't delete
  files or run programs ([page](features/desktop-file-tool.md), rows P2P-NEXT-FS-01 and FS-04). The rules existed in the code
  since 2026-12-18, but nothing used them.
- `GET /v1/sign-in` on the gateway: its id, the account services it accepts and the scopes, so that an app can sign a person
  in from the gateway's address alone. The account service knows the client `9router`
  ([features/gateway-universal-accounts.md](features/gateway-universal-accounts.md) section 4). With the other half in
  [9router-nexus PR 12](https://github.com/Shatoshinakamoto/9router-nexus/pull/12) this finishes NSR-4, 6, 7 and 8.
- A weekly job that gives each of the 36 Go fuzz tests two minutes ([configuration/fuzz-workflow.md](configuration/fuzz-workflow.md)),
  and `scripts/fuzz_all.py`, which does the same by hand ([commands/fuzz-all.md](commands/fuzz-all.md)). PRC-B-06 is closed.
  Test record: `HistoryTest/runs/2026-12-26_162254Z_fuzz_dd9ccf1`; gateway tests: `HistoryTest/runs/2026-12-26_162155Z_gateway_dd9ccf1`.

## 2026-12-26 - Clients choose tier, peer or "auto" and see what answered; policy file guard, safer test records

### Added
- `GET /v1/tiers` and `GET /v1/combos` for every key, the model name `auto`, and an opt-in choice of one peer
  (`X-P2P-Peer`, `GATEWAY_PEER_PICK`, off by default) ([features/client-selection.md](features/client-selection.md);
  NSR-9 to NSR-12).
- Every chat answer has `served` (model, tier, engine, paid, cost) and the headers `X-P2P-Served-Model` and
  `X-P2P-Served-Tier` (NSR-13).
- Two test records of the PC pass of 2026-12-22: the reach tests on Windows (90 passed, 2 skipped) and the remote-hands recheck
  (3 cases passed, 4 not run, so its check ENW-PC-5 stays open).

### Changed
- `X-P2P-Cluster` with a tier name keeps a chat request on that tier (NSR-14). Until now it was ignored unless it said
  `distributed`. An unknown name is refused with 400.
- Optional Desktop Commander image: `unzipper` 0.12.5, `hono` 4.13.26 and `semver` 7.8.6
  ([files/desktop-commander-pin.md](files/desktop-commander-pin.md)). The server and its list of tools are the same.
- Roadmap rows PRC-A-25, PRC-B-02, PRC-B-49, PRC-C-12b, PRC-D-10 and A8 are closed: GitHub Actions run again, and the run of
  2026-12-26 on `main` passed every job. PRC-B-06 (a fuzz job) waited only for that and can be built now.
- The list for contributors in [SECURITY.md](SECURITY.md) has bullets instead of boxes, because it is a list to use again and
  again and was counted as 18 open tasks.
- The old to-do list in `docs/history/p2p-ai-model-network/` is no longer counted: its 7 open rows are for removed code.
- The universal totals now count two plans that they left out: network selection (NSR rows) and the RustyFiles, loop and payment
  plan. The 14 NSR rows without a status were checked in the code: 13 were open and one partly built; six of them are built in this same change.

### Fixed
- The network policy's file setting (`persist_file`) could name a file that is not a policy, such as the gateway's own state
  file, and the next save replaced it. The gateway now refuses its state file, links, folders that lead out, anything that is not a regular file, and
  any existing file that does not hold a saved policy. The answer does not show the path.
- The test recorder missed two forms of key-like values that the CI secret scan reports, and one very long line without a
  break could keep it busy for minutes. Both are repaired, and a gitleaks that fails counts as a finding
  ([commands/history-test.md](commands/history-test.md)).

## 2026-12-26 - Documentation bundle builds again: the bulk goal lists are linked, not copied in

### Added
- `LINK_ONLY` in `scripts/build_docs_bundle.py`: the list of pages that [DOCUMENTATION.md](../DOCUMENTATION.md)
  links to instead of including. Today it has two patterns: `docs/roadmap/universal-100k/*.md` (the twelve generated
  goal lists `D01.md` to `D12.md`, 8,500 rows and about 2.3 MB each) and
  `docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md` (10,200 rows, 2.3 MB). A page on the list is never opened.
  The new last part of the bundle, "Goal lists (linked, not included)", gives each one a line with a link and its
  size in bytes from `stat`. No goal list was changed and no row was lost. The list, the reason and date of each
  entry and how to change it safely:
  [commands/build-docs-bundle.md](commands/build-docs-bundle.md#pages-that-are-linked-not-included).
- `--list` marks such a page with `(link only)`.
- A listed page that is missing or cannot be reached does not stop the tool: it is listed with `size not available`
  and the tool prints a warning on standard error.
- `.gitattributes` keeps the 13 linked pages on LF line endings, so the sizes in the bundle are the same on Windows
  and on Linux.
- 14 unit tests in `scripts/test_build_docs_bundle.py`, 25 in all.

### Changed
- A page over the 2 MiB cap stops the tool with exit code 2 unless it is on the list. The cap itself is unchanged
  (`MAX_FILE_BYTES` is still 2 MiB), and for a repository without listed pages the tool writes the same bytes as
  before.
- `docs/README.md` and `scripts/README.md` say that the bulk goal lists are linked from the bundle.

### Fixed
- `python3 scripts/build_docs_bundle.py` and its `--check` stopped with
  `docs/roadmap/universal-100k/D01.md: larger than 2097152 bytes`, because those 13 pages, added on 2026-12-17, are
  over the cap. The bundle was last rebuilt on 2026-12-14. It is rebuilt and `--check` exits 0: 771 pages copied in
  and 13 linked, 10.1 MB (8.0 MB before; about 40 MB if the 13 pages were copied in).

## 2026-12-26 - Training board: do two machines agree, does an adapter help, and jobs from NEXUS Desktop (LTS-7, LTS-8, DST-8)

### Added
- `p2pai train carry --folder DIR` moves the LoRA jobs that you make in NEXUS Desktop over a gateway: it posts jobs and
  verdicts, fetches offers and adapters, and sends the encrypted data to the machine you confirmed.
- The training board, `p2pai train` and the Go ledger reader know two more signed records of nexus-engine.
  `nexus-lora-replay-v1`: the requester had two machines do the same LoRA training and says how far the adapters are apart.
  `nexus-distil-effect-v1`: benchmark answers without and with an adapter, on the taught skill and on others.
- Only the one who posted both jobs can post a comparison, once per pair of results, and it cannot be taken back.
- `p2pai train list --kind repeat` and `--kind effect`; `push` and `pull` include effects.

### Changed
- Update nexus-engine to the version of the same day before you `pull` a ledger with effects: older versions refuse the
  new kind.

## 2026-12-26 - Workspaces on providers' machines, and a choice of where tools run

### Added
- People and programs can ask a gateway for a workspace that a provider's machine runs: a container of any language, a
  Compose project, or a virtual machine for kernel work. They run commands, keep files, save copies and look at the web page
  it serves. Off by default: `GATEWAY_SPACES`, `P2P_COMPOSE_SPACES`. Page: [features/peer-spaces.md](features/peer-spaces.md).
- `setup.sh --spaces N` lends workspaces, `--spaces-vm` adds virtual machines, `--serve-spaces` lets a gateway hand them out.
  The desktop app's options list has all three.
- An agent run can be limited to tools on a provider's machine, on your own computer, or both, before it starts and while it
  works (`tools_run_on`, `POST /v1/agents/runs/{id}/places`). Every tool and every call says where it runs. Page:
  [features/tool-places.md](features/tool-places.md).
- Website pages **Workspaces** and **Agent runs**.
- Website chat: **Tools** lets a message use tools. You choose where they run before you send it and while the model works, see
  where every call ran, and approve calls in the chat. The answer stays in the chat, also when the page was closed meanwhile.
- `p2pcompose --remove-spaces`; `scripts/peer_spaces_e2e.py` ([page](commands/peer-spaces-e2e.md)).
- Workspaces work under gVisor: names between workspaces, previews and saved copies. A saved copy is refused where gVisor
  would lose the files. `scripts/peer_spaces_e2e.py --isolation gvisor` checks it.
- A workspace whose container ended by itself is started again with its files.
- Plan with 28 rows, 15 of them done: [roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md](roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md).

### Changed
- `setup.sh --node-role tools` accepts `--spaces` as the node's work.
- The compose broker's memory and process limits can be set (`P2P_COMPOSE_BROKER_MEMORY`, `P2P_COMPOSE_BROKER_PIDS`).

### Fixed
- Gateway: after a refused request, the next one on the same connection could come late and be cancelled ("the call was
  abandoned", or a 502). Seen on Windows only, in two GitHub test runs. An error answer no longer sets a time limit on a
  connection whose request was already read to its end.

## 2026-12-26 - Safety and trust fixes in the gateway, the nodes and the web app (please update)

### Security
- **Please update every gateway, node and web app.** 16 faults that we found in our own review are fixed. What each one meant,
  which versions have it and how severe it is: [SECURITY-LOG](SECURITY-LOG.md), entry of the same day.
- Gateway: only the project owner can change the files that steer later runs, whichever way main is written.
- Gateway: servers that register over HTTP wait for the operator's approval like attached nodes.
- Gateway: nodes and API clients no longer share one count of failed sign-ins, and an approval works with the trust level a
  node really gets.
- Account service: sign-in answers the same for an address with and without an account, also when it is locked.
- Web app: the database file can be read by the app's own user only.
- Nodes: a second gateway cannot unload the main gateway's model while that one is busy (Go), and load limits that could never
  trigger are corrected with a message (all five).
- Gateway: licence rules hold in agent runs, helpers, foreman calls, context-pool summaries and chats with gateway tools. The
  project's `licence` block, the request's `licence` field and the licence headers each hold by themselves and together.
- Gateway, `GATEWAY_WORKFLOW_DISPATCH` (off by default): a workflow step keeps the key's lowest trust level, its model list and
  its licence rule. `X-P2P-Trust` can only ask for more, as in a chat.
- `p2phands serve`: `--revocations` fetches the master's signed list of withdrawn keys and scopes. `p2preach serve`: one device
  can no longer take every port forward.
- Offline security lab: a missing target is an error, files that were not scanned are listed, and the report says what was
  seen of the network instead of assuming that there was none.

### Changed (breaking)
- `P2P-AI.md`, `AGENTS.md`, `.p2p-ai/` and the file a flow names under `instructions`: a commit, a snapshot restore and a
  collection from a node's copy now need the project owner and `"confirm_flow_change": true`, as a promote already did.
  Others get 403 `flow_change_needs_owner`; the owner without the field gets 409 `flow_change_needs_confirmation`. The owner's
  first commit into an empty project needs no field. A program that uploads such files must send it
  ([features/project-drafts.md](features/project-drafts.md)).
- With `GATEWAY_NODE_REQUIRE_APPROVAL=true`: approve LAN servers and split-model heads once after the update; until then they get
  no work. `GET /v1/admin/nodes/attached` lists them with their id ([features/node-approval.md](features/node-approval.md)).
  Without that setting nothing changes.
- Agent runs whose model does not meet a licence rule now fail with `licence_unsatisfied`; they used to run. A run whose
  stored rule or project flow cannot be read stops with `licence_unresolved`. A model without a known licence does not meet a
  rule: name it in the catalogue or in the licence facts file, or set `"unknown": "allow-this-request"`
  ([features/licence-routing.md](features/licence-routing.md)).
- Web app: the database, `-wal`, `-shm` and `-journal` files are set to 0600 at start. A backup that runs as another user or
  through a group must run as the app's user. The mode of an existing folder is not changed.
- `p2preach serve`: with more than one allowed device, one device may open half of `--port-forward-max`. Set
  `--port-forward-max-per-device` for another number.
- Nodes: `max_cpu_util_pct` and `max_gpu_util_pct` above 100 count as 100, `max_temp_c` above 110 as 110. Negative values and
  values that are not numbers stop the node.
- `p2plab`: exit code 1 without a report when the target does not exist or is a link.
- `GATEWAY_CONTRIBUTOR_ACCOUNTS=require` refuses the approval of an open-enrolled node without an account, also when a higher
  trust level is named.

### Fixed
- A chat with gateway tools (`p2p.tools`) and a licence rule no longer answers 400 "accepted must be a list".

### Removed
- CI: the schedule that started the whole workflow every 5 minutes. Pushes, pull requests and a start by hand are as before.

### Added
- `p2phands serve`: `--revocations`, `--revocations-key`, `--revocations-max-age-s`. `p2preach serve`: `--port-forward-max-per-device`.
- Approval answers have `effective_trust`; lab reports have `network`, `skipped_files` and `skipped_count`.

## 2026-12-26 - Wrong or surprising behaviour in the gateway, the nodes and the web app

### Changed (breaking)
- `POST /v1/admin/keys` refuses a field it does not know (400 that names it). A cap or an end date that the route cannot set
  used to be ignored, so an operator could believe it was in force.
- Python, Rust, TypeScript and C++ nodes: `serve_master` is `false` by default, as in the Go node. A node that should take work
  of the master gateway needs `"serve_master": true`.
- Go node: `"workspace_root": ""` switches project copies off. It used to mean the default folder; leave the key out for that.
  `mcp_host` with an empty `workspace_root` is a configuration error.
- Agent runs: without `approval_timeout_s` a question waits for half of the run's time, at most 10 minutes. With the default run
  time that is 5 minutes. Before, the run ended first and the model never heard that nobody had answered.
- With Redis stopped, a key that this gateway cannot check gets 503 `unavailable` with `Retry-After`, not 401. The request is
  still refused, and it no longer counts as a wrong key.
- Media jobs follow the licence rule of the key and of the request's licence headers. A media node does not name its model, so
  a rule without `"unknown": "allow-this-request"` refuses the job. The planning and improving calls of a mission follow the
  project's `licence` block, as its agent runs do ([features/licence-routing.md](features/licence-routing.md)).
- `license` at the top level of a chat or agent run is refused with 400. The field is `licence`; the other spelling was ignored.
- Workflow steps (off by default): the node applies the owner's mode, allowed models, load limits and `max_concurrent_jobs`, and
  the model must be loaded. A model without a prompt, or the reverse, is refused. An answer over `max_artifact_bytes` fails.
- The MoE plan (`/v1/nexus/swarm/moe-plan`, off by default) uses the trust this gateway gave a node, not the one in the request.
- Capacity offers (off by default) are refused for more kinds of private address, and when 100,000 one-time numbers are open.
- `p2preach`: a relay written as `localhost` needs `--allow-private-relay`, like `127.0.0.1`.

### Fixed
- Cut answers say so: `finish_reason`, `stop_reason` and `done_reason` are `length` when the output limit ended an answer of an
  attached node.
- Attachments below `GATEWAY_COMPRESS_MIN_BYTES` reach the node readable; such requests ended as 502.
- A request the engine itself refuses (a picture for a text-only model, tools for a model without them, a bad option) is a 400
  `unsupported_request`, not a 502, and the node is not blamed for it.
- A node in mode `ADMIN_ONLY` or `DISABLED` is not offered for user requests.
- With several gateways, the node tells the others at once when a slot is free again (`slot_update_v1`), so they do not answer
  503 until the next heartbeat.
- The Python, Rust, TypeScript and C++ nodes report how many tokens a prompt had, so usage and caps are the same in every
  language.
- The size guess for a mixture model such as `mix:8x7b` counts all its experts. Such a model can now need a larger node; set
  its real size in `GATEWAY_MODEL_VRAM_GB` when the guess is too high.
- Foreman grants with a `board_task`: only the grant that holds the task on the board can finish or release it, and two
  requests at the same time cannot both claim it ([features/foreman-run-grants.md](features/foreman-run-grants.md)).
- Context pool: when the file with a project's vectors could not be read for a moment, search by meaning stayed off until the
  next build. Now only that one search uses words alone. A build whose vectors cannot be saved is a failed build.
- Windows: a good request sent right after a refused one on the same connection could be cancelled at its start (499, or 502 for
  a tool call). An error answer no longer sets a time limit on a connection whose request was already read to its end.
- `served_model_engine` is `nexus-native` for a `nexus/` model.
- The Go node says which `status_listen` failed and why, before it ends. Its sandbox runner is free again before the result of a
  job leaves, so the next call is not refused as busy.
- An `admin_observe` key can use `POST /v1/admin/scheduler/explain`.
- A gateway that takes only open-enrolled nodes starts without `GATEWAY_ENROLL_TOKEN`; `docker-compose.yml` starts without
  `GATEWAY_SIGNING_KEY`, which only HTTP-registered nodes need.
- The web app reads the model list with a `key_issuer` key alone (new right of that role: `GET /v1/models`), and its Join page
  prints the right path of the peer agent.
- Tokens of workflow steps count in `/v1/usage` and toward the monthly caps, with the engine's own number.
- `POST /v1/admin/config/validate` knows every setting that the gateway reads. It called about 120 real ones unknown.
- The licence preset "Open & share-alike" accepts GPL, LGPL and AGPL models; it refused all of them. The licence panels say that
  an empty list accepts nothing, and count the usable models that way.
- A request that only the caller's own engine or route header leaves without a node gets 503 `no_eligible_node` with that reason.
- A chat without a project no longer answers with an empty `X-P2P-Workspace-Id` header.
- Documents corrected where they promised something else than the programs do: split models, desktop app, compose files, workflow
  jobs, licence count and codes, sources of a licence, extractor, node README, quick start.
- The desktop app's built-in copy of the project has the new source files again. Main had 34 files that its list did not name,
  so a set-up from a desktop app built in between could have failed to compile.
- `scripts/test-all.sh` and `scripts/test-all.ps1` stop at once when Pillow is missing, with the command that installs it.
  Before, three required icon tests were skipped and the run failed only at its end. The local CI runner says in each log when
  its own list of checks differs from the one in the tested commit ([commands/local-ci.md](commands/local-ci.md)).
- Public comments and pages say "the private master repository" where they used that repository's name. No behaviour changed.
- `decentralized/run.mjs` stops its directory on SIGTERM too. The lab's JavaScript rules no longer read Python files.

### Added
- At start the gateway names every `GATEWAY_*` variable that is set but that nothing reads, such as a misspelled one.
- A Go node says at start when `gateway_url` is plain `http` to another computer. On Windows the gateway warns when other users may
  be able to read a token file. Both keep working.
- Page [features/service-lists.md](features/service-lists.md) for `GATEWAY_A10_MARKETPLACE`.
- `p2preach serve` warns when an allow-list relay would let nobody in.
- `/v1/admin/uacl/policy` lists the settings that have an effect (`enforced_scopes`); `/v1/admin/mesh/discovery` says that it is
  informational.

## 2026-12-26 - Training board: LoRA training on other machines, and the shared distillation ledger

### Added
- Gateway: a training board, `/v1/training/*`, off by default (`GATEWAY_TRAIN_BOARD`). Providers post signed offers, requesters
  post signed LoRA jobs; claims, sealed training data, adapters and verdicts travel over it. It decides nothing and cannot read
  the data. It also carries the records of the distillation ledger (rows LTS-6, DST-10b). Page:
  [features/training-board.md](features/training-board.md).
- Credits for training: a job may hold credits of its poster, and an accepted adapter moves the provider's price to the
  provider. Nothing is created. Shown as `train` in `/v1/usage`.
- `GET /v1/training/demand`: which kinds of tasks fail most on this gateway (row DST-10c).
- `p2pai train` with eleven subcommands for both sides, among them `provide`, which works together with nexus-engine's
  `nexus-runtime lora-provider`. Page: [commands/p2pai-train.md](commands/p2pai-train.md). The Go client library has the same
  calls as methods.
- `sharepkg` reads LoRA claims, results, verdicts, offers, data keys and the front of sealed packages, tested with files signed
  by the Rust programs.
- `scripts/real/train_board_e2e.sh` runs one job over a real board with the real programs and a real model. Page:
  [commands/train-board-e2e.md](commands/train-board-e2e.md).

### Changed
- `llama3.3` and `llama4` are marked `output-naming` in the gateway, the web app, the desktop app, `p2pai` and the benchmark
  provider's list: a model improved with their outputs must have "Llama" at the start of its name (row DST-13).
- The credits file is written by one writer at a time, and at once after a booking of the training board.

### Tests
- End to end with a real model: `HistoryTest/runs/2026-12-26_154544Z_train-board_9b5c8eb` (pass). Go suites with the race detector:
  `HistoryTest/runs/2026-12-26_155349Z_go_53d5fe2` (pass). Web and desktop: `HistoryTest/runs/2026-12-26_155403Z_web_53d5fe2` (pass).


## 2026-12-26 - Documentation site: the site map names addresses that answer

### Fixed
- `site/sitemap.xml` listed 684 pages without `.html`. The public host takes such an address for a folder and answers "not
  found", so search engines could reach almost none of the pages. The site map names each page as it is served now.
- The description of the lab list showed a placeholder instead of the number of labs. Titles and descriptions of pages can
  name counted facts now, and quotation marks around a value in the head of a `.page` file are not part of the text.

### Added
- `site/robots.txt` names the site map. Two tests check that every address in it is a page and that every page has a title and a
  description that are filled in ([commands/site-tools.md](commands/site-tools.md)).

### Changed
- `site/tools/browse.mjs --live` opens one page at a time with a pause of two seconds, and stops after the host of the
  site refused three pages in a row. A refused page is reported as `refused` instead of as three faults of the page
  ([commands/site-browse.md](commands/site-browse.md)).

## 2026-12-26 - My fleet as local CI runners (SHP-N14)

### Added
- `p2pnode --ci-op offer|run|list|fetch|cancel|verify`: a machine of my fleet runs a check for a commit of another one and answers
  with a result it signed. Off by default. The runner's owner writes the allow-list; the asker names a check and never sends a
  command. The commit travels as a teleport pack, runs in a fresh folder with a small environment and limits on time, output,
  disk and processes, and the folder and every process are gone afterwards. The code of a commit runs as the runner's account:
  read [features/fleet-ci-runners.md](features/fleet-ci-runners.md) first. Commands:
  [commands/p2pnode-ci.md](commands/p2pnode-ci.md), the runner's file:
  [configuration/fleet-ci-checks.md](configuration/fleet-ci-checks.md).
- `--ci-to best` takes the first machine of the gateway's ranking that has the check and room.
- `internal/teleport`: a pack of a commit alone (`CommitOnly`), used by the above.

Not on Windows or macOS yet beyond compiling (check SHP-PC-N14). Test run:
[`2026-12-26_163844Z_fleet-ci_e2d27f8`](../HistoryTest/runs/2026-12-26_163844Z_fleet-ci_e2d27f8/RUN.md).

## 2026-12-26 - Ask the gateway where a job should run (SHP-N6)

### Added
- `p2pnode --fleet-op dispatch` signs the ask for `POST /v1/fleet/dispatch` with this node's key and prints the ranking of my
  machines as a table or with `--json`. Flags: `--fleet-model`, `--fleet-label`, `--fleet-min-vram-gb`
  ([commands/p2pnode-fleet.md](commands/p2pnode-fleet.md), [features/fleet-dispatch.md](features/fleet-dispatch.md)).

## 2026-12-26 - Documentation site: every Visual Lab follows the code

### Changed
- The last 38 labs that were drawn by the two old engines are written new: each has a small model that follows named
  functions and constants of this repository, worked examples that the site check runs, links to the files, and a mark that
  says whether the part is on, off until it is switched on, or an experiment. All 64 labs have this form now. A second
  reader compared every lab with the source. List: [files/site-lab-specs.md](files/site-lab-specs.md).
- The lab list is in eight groups named in plain words, and says what a lab shows and what it does not.
- The site check fails for a lab that has no spec (`LAB_STRICT` in `site/tools/check.mjs`).

### Removed
- The two old lab engines, whose numbers were made up (`_claude_studio.js`, `_gemini_studio.js`).
- The lab about limits and noise on shared updates (differential privacy): no code in this repository does that. Its old
  address leads to the lab about the checks that exist ([configuration/site-vercel.md](configuration/site-vercel.md)).

## 2026-12-26 - Documentation site: old addresses work again

### Fixed
- Old addresses without `.html`, such as `/architecture` or `/wiki`, ended at "not found": the host adds a slash before it
  looks at the redirects, and the redirects did not allow it. They lead to the new pages again
  ([configuration/site-vercel.md](configuration/site-vercel.md)).

### Changed
- `site/tools/serve.mjs` does the slash step before the redirects, as the public host does, and a test follows every old
  address in `site/vercel.json` to a page.

## 2026-12-26 - CI: the secret scan judges the change itself, not other people's unfinished branches

### Changed
- The job "Secret scan (gitleaks, full history)" fails only on a finding in the history of the commit under test. On a pull
  request that is the change and `main`, with every old commit. Other branches are still read in every run, but a finding
  there is a warning ([features/ci-security-scanning.md](features/ci-security-scanning.md)). Before, test values on three
  unfinished branches turned an unrelated pull request red, and the same would have stopped `main` from publishing images.
- `scripts/test_ci_concurrency.py` checks both scans. It fails if the scan that decides reads less than the whole history,
  if it judges other branches again, or if the warning is dropped.

## 2026-12-26 - The gateway saves its last answers when it stops, and nobody is charged without a record

### Fixed
- **A gateway that was stopped lost the end of its work.** The program ended as soon as the stop began, so requests in
  flight were cut off, and the use, credits and strikes of the last seconds were never saved. `gateway` and
  `federation-hub` now wait until the stop is complete: requests get up to five seconds, also those that an attached node
  is still answering, then state is saved and the signed files are closed. A second Ctrl+C ends the program at once.
- **A slow client could block the benchmark queue for everybody.** A client with a user key that sent its request or read
  its answer very slowly kept the queue's lock for that time, and the gateway could not be stopped either. The queue no
  longer waits for a client, and a stop closes the connections that are left.
- **Paid jobs: a charge could be left without a record.** That happened when the client went away or the gateway stopped
  while the payment was settled, and while the disk was full. A charge that has begun is now finished and recorded. A
  paid job that fails, or that the stop cuts off before its answer has begun, gets its refund record. Before every charge
  the gateway tests whether the disk has room for the records ([features/paid-jobs.md](features/paid-jobs.md)).
- A payment that ended with "nothing was charged" can be sent again with the same quote.
- Two gateways on the same files, for example when the new one starts before the old one has ended, no longer make them
  unusable. On the payment ledger they take turns, and each knows what the other has recorded. On the queue file the one
  that writes second stops using it.
- **The queue file and the payment ledger at a stop.** Since 2026-12-23 the gateway closes both when it stops, and the queue
  file before a compaction replaces it, which Windows needs. New now: a request that is still going after that gets an
  error; before, its job was accepted and lost. When the replacement of the queue file fails, the queue goes on with the
  old one only if it is still the same file with the same length.
- **Windows: a file could not be replaced while somebody read it.** An index build of the context pool ended as `failed`
  when its state was asked for at the same moment, and a virus scanner could stop a save of the gateway's state. Every
  place that replaces a file now tries again for up to two seconds, and waits until Windows has written the change to the
  disk (new package `internal/replacefile`; it takes the place of the helper that only the queue had).
- `GET /v1/bench/log` could give lines a wrong number when a compaction ran at the same moment.
- A disk that takes only a part of a line no longer leaves a broken line in the queue file or the payment ledger. The
  gateway takes that part back; if it cannot, it stops using the file.
- The gateway loads the benchmark queue once, also when several first requests arrive together.
- A replica that cannot write its own copy of the shared benchmark queue no longer adds later lines to it.
- A request with a wrong list of connectors (`run_connectors` with an unknown or repeated id) now always gets 400. Before,
  the gateway asked the first service for its tools before it looked at the rest of the list, so the same request got 502
  when that service was slow or down. The `windows-latest` job was red for this reason.
- When a connector's service cannot be reached, the gateway's log now says why. The answer to the caller stays the same
  and names no address.
- Two helpers of the gateway's tests were built into the gateway program because of their file names. One of them opens a
  token file to everybody. Nothing in the gateway called them; they are test files now.

### Added
- 503 `pay_ledger_unavailable`: a payment that could not be recorded is refused before anything is charged
  ([features/paid-jobs.md](features/paid-jobs.md)).
- `gatewayrun.Serve(gw)` for programs that build the gateway themselves ([features/gateway-extensions.md](features/gateway-extensions.md)).
- `stop_grace_period: 1m` for the gateway in `docker-compose.yml`, `deploy/gateway/compose.yml` and
  `deploy/volunteer/compose.yml`. A stop usually takes a few seconds, and up to 45 while a payment is settled; Docker's
  default would end the gateway after 10. If you run it in another way, give it a minute as well.

### Tests
- The Windows build under Wine: `HistoryTest/runs/2026-12-26_130214Z_gateway_271869e`. Of the 35 gateway tests that failed
  on Windows in GitHub Actions on 2026-12-22 (CI run 51073537715), 33 pass there. The other two and twelve more need things
  that Wine does not have, such as owner-only files; they passed on GitHub's `windows-latest` with main of 2026-12-26 (CI
  run 51941691355). Five of the 35 asked for things that Windows does not have (Unix file modes, a clock with fine steps)
  and now ask for them on Unix only or in another way; the others found real faults.
- On Linux, every gateway test now also checks that no file stays open after the gateway has stopped. The whole module with
  the race detector: `HistoryTest/runs/2026-12-26_125917Z_gateway_271869e` (2,169 passed, 0 failed, 20 skipped).
- New tests for slow clients, attached nodes, payments and refunds at a stop, a client that leaves while it is charged, a
  full disk, two gateways on one file and a replica without its copy. Each was run with the old behaviour put back and
  failed there (`HistoryTest/runs/2026-12-26_130500Z_gateway_271869e`).
- `TestNexusSweepRoute` no longer depends on how fast the test computer is.
- `scripts/test-all.sh` prints the last lines of a failed Go test, as `scripts/test-all.ps1` does. Until now the log of the
  Linux and macOS jobs said only that a test had failed.

## 2026-12-22 - Teleport: newer versions of git, and Windows (SHP-N7)

### Fixed
- With git 2.55 the refusal of a pack that names an impossibly large object said "damaged" (`bad_bundle`) instead of
  `too_large`. It was refused either way, before git took any memory.
- On Windows, the private folder with the copies of your changes stayed until the next run when another program, such as a virus
  scanner, had a file in it open at the end. The removal is now tried again for three seconds. Found by reading the code, not
  seen on a PC yet.
- Your own list of ignored files is looked for in `HOME` before the profile folder, as git does it. On Windows with `HOME` set,
  files that `git status` hides from you could have been listed as new.
- The receiving side names the kind of commit ids when it makes the new repository, so a later git with another default (planned
  for git 3.0) takes in packs as before.

### Changed
- The tests of teleport no longer depend on what Git for Windows sets, on the right to make links or on the version of git. They
  ran with git 2.34.1, 2.43.0 and 2.55.0 on Linux.

## 2026-12-22 - Documentation site: pages are compared with the programs, and no page calls your gateway

### Added
- `site/tools/check-pages.mjs` refuses a page that names a command, an option, a route, a script or an environment variable
  that does not exist, a guide without a box that says what does not work, and wording that promises too much. It runs in
  `check.mjs` too. The first run found 95 problems in 40 pages. Page:
  [commands/site-check-pages.md](commands/site-check-pages.md).
- `gen flags` puts the options of a Go program on a page, read from its source. `build.mjs --page` renders one page as a
  trial. Page: [features/site-pages.md](features/site-pages.md).
- The home page and the first page of every section are new and in plain words. The marks of the guides ("run for real",
  "tests pass", "not tested") have an explanation beside them.
- Every route of the API pages has a `curl` command for the reader's own server, or says why there is none.
- 55 guides, tutorials and example pages are written new from the code: 38 guides, 12 tutorials and 5 examples. Four of the
  guides are about parts that had no page: moving a workspace, workflow jobs, licence rules and the service list. Each says
  what is on, what is off until somebody switches it on, and what was never tried. A second reader compared every page
  with the source and ran its commands. The page server of the examples is a file you can download, `site/examples/files/local-page-server.py`.
- `gen flags` and the page check also read options whose name is put together from a constant and a word, such as the 19
  `--teleport-*` options of `p2pnode`.
- `site/tools/browse.mjs` opens every page and every Visual Lab in a real browser, at desktop and at phone size, and
  reports what does not work or does not fit. Command page: [commands/site-browse.md](commands/site-browse.md).

### Fixed
- The buttons "Run against local service" and the calls of four example web apps could never work: the gateway and the
  account service send no permission for pages of other addresses, so a browser hides their answers. The buttons are gone.
- The API pages gave wrong ports for the account service (8081 and 8443; it is 8095) and for the federation hub (8082; it
  has no default and speaks HTTPS), and a wrong limit for request bodies.
- The benchmark page listed a run that the archive marks as invalid beside a valid one. Invalid runs are now named below
  the table with the reason to ignore them.
- The old address `/architecture` led to a page that does not exist. `check.mjs` now tests where redirects lead.
- Long titles in the links to the previous and next page made some pages scroll sideways on a phone.
- 14 guides follow the changes of 23 to 26 December: files and messages of a project, licence rules on a key, sandboxes on
  Windows, limits shared by several gateways, and the settings check.

### Security
- The pages of the site can no longer open connections to the reader's own computer (`connect-src 'self'`). See
  [SECURITY-LOG.md](SECURITY-LOG.md).

## 2026-12-22 - The code scan in CI reads the Go files for Windows and macOS too

### Security
- CI job `sast`: gosec runs three times per Go module, for Linux, Windows and macOS. 24 files that are built only for Windows
  or macOS had been read by Semgrep alone. None of the 20 findings was a fault, but reading the code around them led to the
  entry below ([commands/sast-gate.md](commands/sast-gate.md)).

### Changed
- `scripts/sast_gate.py`: the same rule at the same line counts once, however many reports name it.

## 2026-12-22 - Windows job runner with a helper program: a job's variables stay with its command (please update)

### Security
- `p2psandbox.exe` and `p2p-winbox-codex.exe`: a job's variables can no longer change settings of the programs that start its
  command. Affected: builds from `main` since 2026-11-30, only with `P2P_SANDBOX_BACKEND=codex-elevated` or `windows-mxc`
  (both off by default); no release or published image contains them. **Please update** if you use one of the two;
  severity and advice are in the [SECURITY-LOG](SECURITY-LOG.md) entry of the same day.
- The Windows VM's runner, the Linux runner and the native Linux helpers got the same separation.

### Changed
- With `codex-elevated` and `windows-mxc` a command no longer sees variables named `CODEX_...`, `SBX_...` or `..._PROXY`. It has
  no network there, so a proxy was of no use.
- On Linux with a native helper (`linux-native`, `codex-linux`) a command no longer sees variables that start with `GLIBC_`.
- The helper program's own error text goes to the file in `P2P_SANDBOX_LOG_FILE` instead of the job's result.
- `p2p-winbox-codex --check` answers by the same test as a job: an account that is missing, disabled or has an expired
  password, or a set-up that was changed since, now reads as not set up (`setup_required`). Run `--setup` again then.
- `p2p-winbox-codex`: a command may write in the request's `writable_roots` and nowhere else. Until now a `TEMP` or `TMP` in
  the request's `env` added that folder (the runner always sets both inside the job's workspace).

## 2026-12-22 - Teleport a workspace to another of my machines (SHP-N7)

### Added
- `p2pnode --teleport-op send` and `accept`: the git checkout you work in, with its unpushed commits and uncommitted changes,
  moves to another machine of your fleet, through a relay that sees only ciphertext. `pack`, `unpack` and `confirm` do the
  same with a signed file that you carry yourself. `status` lists what was sent and received.
- You see the receiver, the size and the files, and nothing leaves before you type "yes". A scan stops every pack with a key
  or a password in it. The other machine makes one new folder, or nothing. The old copy is marked as moved if nothing
  changed in it since, and it is never deleted. The inbox is off until you start it with `--teleport-accept on`.
- Pages: [features/teleport-workspace.md](features/teleport-workspace.md),
  [commands/p2pnode-teleport.md](commands/p2pnode-teleport.md).

### Fixed
- `p2pnode --fleet-op ... --fleet-yes no` signed without asking: the switch takes no value, so the `no` was skipped and
  everything behind it was ignored. A word that belongs to no argument now ends the command before anything is signed or sent
  (exit code 2).

Runs: [`2026-12-22_175108Z_teleport_cd28461`](../HistoryTest/runs/2026-12-22_175108Z_teleport_cd28461/RUN.md) (pass, the full replay),
[`2026-12-22_172022Z_teleport_6f0a523`](../HistoryTest/runs/2026-12-22_172022Z_teleport_6f0a523/RUN.md) (fail, the first one: a race in the gateway,
see the next entry).

## 2026-12-22 - Gateway: starting and stopping no longer use one field at the same time without a lock

### Fixed
- The gateway stored its main HTTP server without the lock that its two other servers use, so a stop in the moment of the start
  was a data race (CWE-362). The race detector ended `TestOldUploadCopiesAreRemovedAtStart` with an error in about one of 30
  runs; after the change it passed 400 times in a row. Found by the replay for SHP-N7: [the failed
  run](../HistoryTest/runs/2026-12-22_172022Z_teleport_6f0a523/RUN.md) with its notes, and [the full replay after the
  change](../HistoryTest/runs/2026-12-22_175108Z_teleport_cd28461/RUN.md) (pass).

## 2026-12-22 - Decentralized gateway: one broken request no longer stops it (please update)

### Security
- `decentralized/gateway` and `decentralized/gateway-core`: a single request without a key could end the whole gateway
  process, either with a request path that is not one, or by breaking off in the middle of a chat request while projects
  are on. Both are answered or dropped on their own now. Affected: `v0.1.0-alpha.1`, `.2`, `.3`, `.5` and `main` before this
  change; the Go gateway is not concerned. **Please update**; details are in the [SECURITY-LOG](SECURITY-LOG.md) entry of
  the same day. Runs: `HistoryTest/runs/2026-12-22_174813Z_gateway_c167669` (both suites, 164 passed) and `HistoryTest/runs/2026-12-22_174852Z_gateway_c167669` (started programs).

### Changed
- The same gateways answer 400 `invalid_request` to a path that begins with two slashes (before: 404, or the page behind
  the second slash). This happens when an app's base address ends with a slash; remove that slash.

## 2026-12-22 - Gateways: safer calls to registered nodes, uploads leave no copies, stricter code scan (please update)

### Security
- Go and TypeScript gateway: the address of a node that registers over HTTP is now judged on every connection, not only as
  text at registration. Go gateway: temporary copies of uploads are always removed. Affected: `v0.1.0-alpha.1`, `.2`,
  `.3`, `.5` and every gateway image published from `main` before this change. **Please update**; severity and advice are
  in the [SECURITY-LOG](SECURITY-LOG.md) entry of the same day.
- The same address rule now guards relays, rendezvous services, STUN servers and gateways that a node finds through a
  directory, the hub link in offer mode, connectors, push webhooks and the web witness of remote hands. One list for both
  gateways and the nodes: [files/address-rule.md](files/address-rule.md).
- CI: the SAST gate stops when a scanner could not read some of the code, and uses gosec v2.31.0. The older version had
  skipped its deeper checks on the gateway's largest package ([commands/sast-gate.md](commands/sast-gate.md)).

### Added
- `GATEWAY_NODE_PRIVATE_HOSTS`: single `host:port` pairs of nodes that may have a private address while private nodes are
  off ([features/node-endpoint-guard.md](features/node-endpoint-guard.md)).
- `P2P-AI-Gateways/conformance/node-endpoints.json`: test cases that both gateways read.

### Changed
- Where private nodes are off (`GATEWAY_ALLOW_PRIVATE_NODES=false`, as `docker-compose.yml`, `deploy/compose.yml`,
  `deploy/gateway` and `deploy/volunteer` set it), a node that registers over HTTP under a **name** that leads to a private
  address is refused as well. List such a node in `GATEWAY_NODE_PRIVATE_HOSTS`. Attached nodes need nothing. The default of a
  gateway that is started without these files is unchanged (`true`), but no setting opens cloud metadata addresses.
- A node's address must be scheme, host and port only. An address with a path, a query, a fragment or a user name is
  refused, also for nodes that are already stored.
- A relay, rendezvous service or STUN server on your own network that is given by **name** now needs the same switch as one
  given by address: `reach.allow_private_relay`, `P2P_EGRESS_GATEWAY_ALLOW_PRIVATE=1` or `--allow-private-relay`.
- One-request uploads (`POST /v1/files`): at most 8 at a time per key and 32 in all; more wait up to 10 s and then get 429
  or 503 with `Retry-After` ([features/upload-sessions.md](features/upload-sessions.md)).
- The compose files limit the gateway's `/tmp`.
- In offer mode the hub link does not use the environment's proxy variables; `GATEWAY_FEDERATION_PROXY` still works.

## 2026-12-22 - A benchmark provider waits when Hugging Face says "too many requests" (NBS-41)

### Changed
- `p2pbench`: after HTTP 429 the provider pauses as long as the answer says (`Retry-After`, or the reset time in the
  `RateLimit` header, else one minute) and asks again, at most 5 minutes and twice per request. Before, it gave the shard
  back at once and usually got the same job and the same answer again. Hugging Face counts requests per address, so
  providers behind one address meet this together. Page: [features/benchmark-hf-provider.md](features/benchmark-hf-provider.md).
  Test: `TestHFTooManyRequests` in `HistoryTest/runs/2026-12-22_160619Z_bench_aae0403`.

### Fixed
- `scripts/real/nbs_swarm_work_e2e.sh` could fail by chance: two jobs seen in the same second are ordered by their content
  id, so the pass could take the second job first. The script now waits for the next second between them.
- `scripts/real/nbs_own_score_e2e.sh` says what is wrong when the model answers every question, instead of reporting that
  a floor above the score was accepted.
- All five check scripts that use `nexus-bench` pass with its stricter command line (nexus-engine NBS-56).

## 2026-12-22 - Post-quantum key exchange between my machines: named, shown, and required on request (SHP-N3)

### Added
- Every session between two machines names its key exchange: `post-quantum hybrid` (X25519 with ML-KEM-768), `classical`
  or `unknown`. It is in the log lines of `p2preach serve`, `dial` and `forward` and of `p2pegress`
  (`key_exchange="..."`), in `p2preach forwards list` and its `--json`, and in the Go node's `GET /status`
  (`gateway_key_exchange`, and `key_exchange` per upstream).
- A switch that refuses a session without it, on both ends with a clear message, off by default:
  `--require-post-quantum on|off` (`p2preach serve`, `dial`, `forward`), node.json `reach.require_post_quantum` (Go node,
  on every path to the gateway), `P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM` (`p2pegress`) and
  `GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM` (Go gateway's built-in agent).
- Tests with a relay whose operator writes down every byte: a known text never appears there, on the plain relay, the
  dial allow-list relay and a port forward. A relay that strikes the hybrid out of a hello gets no session.
- Page [features/reach-post-quantum.md](features/reach-post-quantum.md), with a list of what a relay still learns.

### Changed
- The Go node uses TLS 1.3 only for a gateway reached through a relay or a punched path. A gateway that speaks TLS 1.2 only
  no longer works there (log: `reason=no_tls13`). Direct `https` gateways are unchanged.
- `p2preach forwards list` needs the same version as the agent it asks: the list has a new field.
- The Python node refuses `reach.require_post_quantum`: it cannot tell a session's key exchange. Measured: it gets the
  hybrid with OpenSSL 3.5, and a classical key exchange with OpenSSL 3.0.

Runs: `HistoryTest/runs/2026-12-22_153801Z_reach_4b682df` (pass, the full replay),
`HistoryTest/runs/2026-12-22_151440Z_reach_ad10588` (fail, the first one; both causes are explained in its note).

## 2026-12-22 - Public site: every diagram draws and says what its document says

### Fixed
- 41 diagrams in 39 documents were shown as raw source text because of a `;` in a message or brackets without quotes. They
  draw now, and `site/tools/check.mjs` fails when a diagram could not be drawn.
- 33 flowcharts had lost signs: Mermaid drops a `>` in a label and takes `<id>` for a tag, so "TLS >= 1.2" was shown as
  "TLS = 1.2". The build hands both signs over as text now and refuses a drawing that lost one.
- Long file names in headings, long formulas and the forms of two example apps no longer make a page wider than a phone.
- Links to archived runs in [content security policy](features/content-security-policy.md),
  [discovery client access](features/discovery-client-access.md), [request and project caps](features/request-and-project-caps.md),
  [tier prompt check](features/tier-prompt-check.md), [tier routing test](commands/tier-routing-e2e.md) and
  [load test](commands/load-test.md); two of them still held a placeholder. `STATUS.md` no longer links to the removed bridge program.

### Added
- [Site tools](commands/site-tools.md): the first page about `build.mjs`, `check.mjs`, `serve.mjs` and `vendor.mjs`.

Run: [`2026-12-22_154434Z_site_9b05e8a`](../HistoryTest/runs/2026-12-22_154434Z_site_9b05e8a/RUN.md) (44 site tests passed, 0 failed; 200 page views without a finding)

## 2026-12-22 - Signals between your own machines, without a second enrolment (ENW-26)

### Added
- `p2phands signal --event build.finished` and `p2phands listen`: an event on one of your machines reaches the others on
  your signed device list (`p2pnode --fleet-op`). No owner cert, no provider and no second enrolment; a machine that is
  removed from the list is cut off as soon as the others' copies hold the removal. `listen` prints one line of JSON per
  event and starts nothing by itself. Pages: [commands/p2phands.md](commands/p2phands.md#signal-and-listen),
  [features/embodied-body.md](features/embodied-body.md).
- Gateway: `POST /v1/embodied/body/pull` hands out the waiting signals of a machine that is no hands provider. The pull
  proof is tied to the API key of the call. Go: `embodiedhands.Signals`, `embodiedbody.MemberCerts`, `NodePullProof`.
- `scripts/embodied_signals_smoke.sh`: the whole way with the real programs in about 15 s.

### Fixed
- A signal that was fetched more than a minute after it was sent was thrown away by the receiver, although the gateway
  keeps it for ten minutes. The receiver now takes it for as long as a gateway may keep it, and remembers it longer than
  that, so that it still counts once.
- Signals nobody fetched never ran out in the gateway: they kept their places until a restart. Sixteen made-up bodies
  could block a machine for good, and a few thousand ended the relay for everyone. Everything in the relay now ends
  after ten minutes, and a machine that listens keeps its places for the bodies it asked for.

### Changed
- `POST /v1/embodied/body/signals`: `queued_for` counts the machines the cert names, no longer the ones that had room.
  New limit: 512 different receivers per key within ten minutes (429).
- The answer of both pull routes has at most 128 signals and says with `more` whether others wait.
- `docs/features/embodied-remote-hands-scope.md` said that the scope library was not used yet. It has been since
  2026-12-12; the page now says who checks what.

## 2026-12-22 — Vite raised to a fixed version; critical faults in development tools now fail CI

### Security
- `P2P-AI-Web/TypeScript/package-lock.json`: vite 8.3.5 -> 8.3.8. Versions 8.3.0 to 8.3.6 let anyone who can reach the
  development server run code on that computer (GHSA-p4f5-76q4-ffq7, CVE-2026-140097), and CISA lists the fault as
  exploited. Vite comes in through vitest, so it is a test tool and is in no image. The same lock file also gets
  cross-spawn 7.1.2, semver 6.3.2 and 7.8.6, and typescript-eslint 8.74.0 with minimatch 11.0.12.
- `npm run dev` of the web app listens on `127.0.0.1` only. Next.js uses every network address by default.

### Added
- CI job `security-scans`: `npm audit` over every `package-lock.json` in the repository, development tools included,
  fails on critical ([features/ci-security-scanning.md](features/ci-security-scanning.md)). Until now only the production
  dependencies of four packages were checked, so the Vite fault stayed unseen.

Runs: [`2026-12-22_143842Z_web_a80eedd`](../HistoryTest/runs/2026-12-22_143842Z_web_a80eedd/RUN.md), [`2026-12-22_143942Z_security-scan_a80eedd`](../HistoryTest/runs/2026-12-22_143942Z_security-scan_a80eedd/RUN.md)

## 2026-12-22 - Gateway tests: three times faster, and two that no longer fail on a busy machine

### Added
- `scripts/go_test_parts.py` runs the tests of one Go package in several processes: the 1,726 tests of the gateway
  package take about 55 s instead of 190 s. A listed test without a result makes the run fail. Page:
  [commands/go-test-parts.md](commands/go-test-parts.md). CI is unchanged.

### Fixed
- `TestInjectRelayRestartNeedsOwnerOptIn` waited 3 s for the end of a stream that a fake node holds open for 3 s, so the
  busier side lost. It now waits up to 20 s.
- `TestRelayTraceJoin` sent the trace spans once, right after the answer; the gateway that holds the node ends two of
  them a moment later. The test now sends until they are there and fails if they do not come. With a span held back by
  60 ms the old test fails every time and the new one passes. Tests only, the gateway is unchanged.

## 2026-12-22 - Accessibility gap reports without a reachability count (ENW-30)

### Changed
- `POST /v1/embodied/gaps` with `kind: a11y` accepts a report without `unreachable`, for nodes whose screen reader does
  not tell which controls the keyboard cannot reach. Until now such a node could send nothing, or a 0 that is not true.
  A `null`, text or a fraction in the field is refused as before.
- `GET /v1/embodied/gaps`: `median_unreachable_share` covers only the reporters that measured it. It is left out of a row
  until k reporters did; from then on `reach_reporters` says how many. Rows whose reporters all send the field keep
  the same numbers.

## 2026-12-22 - Embodied commons: one key is one voice (ENW-36)

### Fixed
- A pack's `score` counted every (key, app version) report as a vote, and version labels are free text. One key that
  named 32 versions lifted a pack from 0.21 to 0.89 alone. The score now counts keys: each is one voice, the share of
  the versions it reported on where the pack worked. The score of a pack whose reporters each named one version is
  unchanged. The mean score of consensus skills follows.
- The list of 32 app versions per pack could be filled by one key with made-up labels; reports about a real new version
  then got 409 and the app-update warning could not come. A 33rd version now replaces the weakest one, where
  a key's weight is split over the versions it named, so that 409 is gone.

### Added
- Pack summaries show `reporters`, the number of distinct keys behind the score. `ok_votes` and `fail_votes` still
  count reports.

## 2026-12-22 - Gap board: the commons says which "cannot do yet" gaps have an answer (ENW-29)

### Added
- `GET /v1/embodied/gaps/board?app=&intent=&status=open|closed` (Go gateway, part of `GATEWAY_EMBODIED_COMMONS=on`): the
  `cannot_do` gaps with at least k reporters. An open gap lists the packs that could answer it and how many good
  reports each still needs; a closed one names the pack that was proven first. Code `embodied_gap_board.go`.
- Intent tags: a skill export may carry `intent` (one word of the remote-hands menu) inside its own digest.
  `P2P-AI-Nodes/Go/embodiedpack/skills.go` (`VerifySkillExport`, `TaggedSkills`) checks a tag the way NXDB's importer
  does; the vector `testdata/nxdb-intent-pack-vectors.json` was written by nexus-database.
- Pack summaries list `intents` (app, intent, number of skills, reports, score) for packs with tags, and
  `GET /v1/embodied/packs?intent=` finds the packs with a skill for an intent, best reported on first.
- `POST /v1/embodied/packs/{id}/replays` takes `app` and `intent`: the report is then about that intent only.
- `scripts/research/enw29_gap_board_sim.py` and [research/enw29-gap-board-simulation.md](research/enw29-gap-board-simulation.md): the simulation behind the design.

### Changed
- A gap report keeps the time of the reporter's first report when it is repeated (memory only, not shown per key).

Nothing changes for packs without tags, for replay reports without `intent`, or for the commons folder on disk. No
credits are paid for an answer (row ENW-35, the project owner's decision). Feature page:
[embodied-commons.md](features/embodied-commons.md) section 14.

## 2026-12-22 - Public site: no more totals of generated idea lists, and no private repository names

### Changed
- 25 more Visual Labs of the public site are rewritten from the code. Each one names its source files, works out its
  numbers from a rule taken from them, says whether the feature is on by default, and has hand-worked checks that run
  on every build ([features/site-visual-lab.md](features/site-visual-lab.md),
  [files/site-lab-specs.md](files/site-lab-specs.md)). 26 labs now use the format; 29 are still on an old engine and
  carry no `verified` mark.
- The labs show a unit in the singular for exactly 1 ("1 slot"), and slider values with thousands separators.
- The home and roadmap pages no longer show totals of the generated idea lists ("goals verified and released"). The
  audit note of 2026-12-19 at the top of those lists says that "verified" there only means that the rows were counted.
  The lists are still linked, now as "Generated idea lists".

### Removed
- Three Visual Labs whose feature has no code in this repository: `p2p-nxdb-remote-snapshot`,
  `p2p-site-bundle-federation` and `p2p-cold-slice-prefetch`. Their addresses redirect to the closest lab that has
  code ([configuration/site-vercel.md](configuration/site-vercel.md)).

### Security
- Pages and data files of the public site no longer name a private NEXUS repository. The shared file
  `site/tools/ecosystem.mjs` has a new function `hidePrivate()`; the builder writes every page through it, and the
  site check fails when such a name is left ([files/site-ecosystem.md](files/site-ecosystem.md)). The documents in
  the repository are unchanged.

### Added
- `site/tools/ecosystem.test.mjs`: 8 tests of the shared cross-site rules (all spellings, paths, anchors, a long
  hostile text, and a stand-in site that breaks each rule).
  Run: [2026-12-22_141844Z_site_353749b](../HistoryTest/runs/2026-12-22_141844Z_site_353749b/RUN.md)
## 2026-12-22 — Container images are published only after the secret scan and the SAST gate

### Changed
- `.github/workflows/ci-cd.yml`: the job `build-images` ("Publish container images") now also waits for `secret-scan` and
  `sast`. Before, it waited only for the two stack tests, so images were pushed from commits whose scans were red. While
  one of the four jobs is red, nothing is published; the next green push to `main` publishes again.

### Added
- `scripts/test_ci_concurrency.py`: 7 more tests (16 in all). A job with `packages: write` must wait for all four jobs,
  must not have a status function such as `always()` in its `if`, and no gate job may ignore its own failure.
- [files/gitleaks-config.md](files/gitleaks-config.md): one reviewed entry for a made-up test key (`keepTestKey` in
  `fleet_keep_test.go`) that kept the secret scan red on `main` since 12:08 UTC.
- [SECURITY-LOG.md](SECURITY-LOG.md): review of the ten commits that were published on 2026-12-21 and 2026-12-22 with a
  red secret scan. None holds a real credential. Nothing published was changed.

Runs: [workflow test](../HistoryTest/runs/2026-12-22_141150Z_ci_1d87e6a/RUN.md), [secret scan and SAST gate](../HistoryTest/runs/2026-12-22_141151Z_security_1d87e6a/RUN.md), both pass.

Note, 2026-12-22 15:27 UTC: that gate run left out some checks on the largest gateway package. They are being made up
for; see the note in the entry of the same name in `SECURITY-LOG.md`.

## 2026-12-22 - FocusQueue planning rows corrected: ideas only, no licence (FQK-1)

### Fixed
- `docs/roadmap/universal-500k-wave2/E01.tsv`: the 2,500 generated FocusQueue rows said `verified_contract`, 250 of them
  as `NativePort`. FocusQueue publishes no licence and nothing of it was ported. The rows now say
  `ideas_only_no_licence`, as in nexus-engine since its pull request 530, and
  [the index page](roadmap/UNIVERSAL-500K-WAVE2-ECOSYSTEM-INDEX.md) explains it.

Documentation only. No code, `LICENSE` or `NOTICE` file changed.

## 2026-12-22 — CI runs on `main` finish again instead of being cancelled by the next push

### Fixed
- `.github/workflows/ci-cd.yml`: `concurrency.cancel-in-progress` was `true` for every ref, so each push to `main`
  cancelled the CI run before it. 76 of the 98 newest runs on `main` were cancelled and none finished after 09:09 UTC,
  so nobody could confirm that a red secret scan, SAST gate or Windows test was fixed. The value is now
  `${{ github.ref != 'refs/heads/main' }}`: a run on `main` that has started always finishes, the newest push waits
  behind it, and older waiting pushes are dropped. Branches and pull requests still cancel their older run.
- The `desktop` job had no time limit (GitHub's default is 6 hours); it now stops after 30 minutes. It takes 3 to 5.

### Added
- `scripts/test_ci_concurrency.py` (9 tests, standard library only), run in the `scripts` job: fails if a newer push
  would cancel a run on `main` again, if a job sets its own cancel rule, or if a job has no time limit.
- [features/ci-security-scanning.md](features/ci-security-scanning.md): which runs are cancelled and why, what that
  costs, and an open question it showed: `build-images` publishes without waiting for the secret scan or the SAST gate.

## 2026-12-22 — Reach tests: the TCP punch helpers step off a port number that cannot be had (PC find)

### Fixed
- `P2P-AI-Nodes/Go/internal/reach/punch_tcp_test.go`: `TestPunchTCPMappedCandidate` failed on the Windows PC on
  2026-12-22 (check SHP-PC-N15). The agent's TCP listener takes the number of its UDP punch port. Windows reserved
  TCP ports 49697 to 49996 there and hands out ports in sequence, so all 8 tries of the helper `tcpAgent` (49827 to
  49842) fell into that block. After a refused number the helper now asks for one that is free on TCP and on UDP
  below the dynamic range (`freeTCPAndUDPPort`, built on the package's `tcpAndUDPOnOnePort`).
- The same helper now also takes another number when another program holds the port ("address already in use").
  That had failed `TestPunchTCPRefusesWrongKeyAndALPN` once in a cloud run
  ([run of 12:08Z](../HistoryTest/runs/2026-12-22_120832Z_fleet_995160a/RUN.md)).
- `TestPunchTCPPathWhenUDPBlocked` had the same weakness with a single try; it now starts its agent through the new
  helper `tcpHarness`.

### Added
- `TestTCPHelpersTakeAnotherNumber`: holds a port number on TCP and checks that both helpers come back with a
  listener on another number. Without it that branch ran only on a PC that reserves ports, which is how the 8 tries
  went wrong unnoticed.

Test code only; nothing in the product changed. The Windows case itself can only be confirmed on the PC.
Run: [Go job and code scan gate replay](../HistoryTest/runs/2026-12-22_133515Z_reach_c0d1d8a/RUN.md): 60 of 60 Go packages
that have tests, no known vulnerabilities, code scan gate 0 new, and the changed tests 25 times in a row.

## 2026-12-22 - Remote hands: long tasks and long pauses are no longer lost (ENW-PC-5)

Found by the PC check ENW-PC-5 on Windows 11: a task that did all 5 steps in 171 s ended as `stopped` /
`provider_gone`, and a pause of more than 60 s ended as `lease_lapsed` although a heartbeat arrived every 2 s.

### Added
- `P2P-AI-Nodes/Go/embodiedhands/watch.go`: every task has a watch. From admission until the executor returns the
  provider reads its task every third of the lease (30 s at most; `Provider.WatchEvery` can make it more frequent).
  The read is the provider's sign of life, renews the lease from each new heartbeat, and ends a paused task at once
  when the requester cancels or goes silent or the scope ends. It also runs during a simulator rehearsal (ENW-15).
- `embodiedscope.Session.Alive`: the time half of `Check` (lease and scope end) without spending a step.
- `embodiedhands`: `ErrGone` (the gateway no longer knows the provider), `ErrOfferEnded`, `Provider.OnRegister`.
  `Provider.Serve` registers again after a drop, for the rest of the time the body was offered for.
- `p2phands serve --offer-s N` (60 to 28800, default 7200): how long the body is offered. `serve` prints
  `registered again as hp_...` after a reconnect and ends with "the offer has ended" when the time is over.
  `Provider.Serve` ends the offer by the provider's own clock as well, between two tasks, so a gateway that cannot
  be reached does not keep the body offered.
- `p2phands serve --dry-step-s N` (0 to 600, default 1): the dry executor waits that long after each step, so a
  slow task for a test needs no helper program.
- `scripts/embodied_hands_long_smoke.sh`: the real gateway and `p2phands` on one machine: a 100 s task with a 10 s
  lease, a 25 s pause, a requester that goes silent during a pause, a gateway restart and a 60 s offer.
- Tests: `TestHandsE2ELongStep`, `TestHandsE2ELongPause`, `TestHandsE2EPauseEnds`, `TestHandsE2EComesBack`,
  `TestTrustE2ELongRehearsal`, `TestHandsWorkingProviderStaysLive` (gateway); `watch_test.go`, `serve_test.go`
  (`embodiedhands`); `TestSessionAlive` (`embodiedscope`); `TestServeOfferRange`, `TestDryExecWaits`
  (`cmd/p2phands`).

### Changed
- Gateway: `GET /v1/embodied/hands/tasks/{ht}` by the provider's owner, while that provider runs the task, counts as
  the provider's sign of life (a provider cannot poll while it works). A requester's read and a read of a finished
  task do not count, and no read moves the registration's `ttl_s`.
- Gateway: a task is brought up to date whenever it is read, beaten or cancelled, so a task whose provider went
  silent shows `stopped` / `provider_gone` at once instead of when somebody next listed bodies or submitted. A
  heartbeat for such a task answers 409 `task_ended`.
- `embodiedhands`: a registration always names its lifetime (`ttl_s`), 2 hours when the advert gives none, which is
  the gateway's own default. `Provider.Now` is now called from two goroutines while a task runs.
- A stop that only the watch saw after the last step was admitted leaves a finished task `done`; a provider that was
  refused a step is still never reported as `done`.
- `p2phands serve` now ends on the stop signal of a service manager as on Ctrl-C (SIGTERM; on Windows a closed
  console window, a logoff or a shutdown) and removes its registration. Before, a stopped provider stayed in the
  directory for 90 s and counted against the two providers a key may have.

### Fixed
- Bug 1 of ENW-PC-5: a task longer than 90 s was lost as `provider_gone` because the provider gave no sign of life
  while it worked.
- Bug 2 of ENW-PC-5: a gap of more than a lease between two steps (a pause for the person, one slow step, a long
  rehearsal) ended the task as `lease_lapsed` although heartbeats arrived the whole time.
- A heartbeat that arrived after the lease had lapsed was reported as `revoked` instead of `lease_lapsed` when the
  provider had a revocation list configured.
- `p2phands serve` and `Provider.Serve` polled a dropped provider id for ever (after a sleep, a network outage, a
  gateway restart or the end of the 2 hour registration) and never got a task again, without saying so.

Runs: [2026-12-22_133139Z_embodied-long-tasks_0ab6358](../HistoryTest/runs/2026-12-22_133139Z_embodied-long-tasks_0ab6358/RUN.md) (whole gateway package and the node packages with the race
detector, pass) and [2026-12-22_133536Z_embodied-long-smoke_0ab6358](../HistoryTest/runs/2026-12-22_133536Z_embodied-long-smoke_0ab6358/RUN.md) (the real programs, pass). Feature page:
[embodied-hands.md](features/embodied-hands.md), "Long tasks and long pauses" and "Coming back after a drop".

## 2026-12-22 — Benchmark swarm checks no longer leave a runtime running

### Fixed
- `scripts/real/nbs_swarm_relay_e2e.sh` and `scripts/real/nbs_swarm_work_e2e.sh` started the real `nexus-runtime`
  through a shell function sent to the background. The remembered process id was the subshell's, so the cleanup
  stopped the subshell and the runtime kept running after the check, with benchmark sharing on, on a random
  loopback port and with its scratch folder already removed. Both scripts now start the runtime directly, so the
  cleanup stops the runtime itself. Found on 2026-12-22 as twelve left-over processes in the cloud container; the
  checks themselves were not affected (NBS-35, NBS-36). Test history:
  [relay](../HistoryTest/runs/2026-12-22_133119Z_bench_db2b6cc/RUN.md),
  [swarm-work](../HistoryTest/runs/2026-12-22_133134Z_bench_db2b6cc/RUN.md).

## 2026-12-22 — Visual Lab: labs run a model taken from the code

### Added
- A lab format with one file per lab (`site/assets/lab/specs/<id>.js`): title, summary, honest status, cited
  source files, formula, sliders, cases, a `model` function and hand-worked examples. Docs:
  [features/site-visual-lab.md](features/site-visual-lab.md), [files/site-lab-specs.md](files/site-lab-specs.md).
- `site/assets/lab/studio-model.js` (shared rules), `scenes/_structure_studio.js` (steps view) and
  `scenes-gemini/_chart_studio.js` (chart view). Both views of a lab show the same numbers. These files are the
  same as on the NEXUS Database site.
- `site/tools/labs.mjs` and the command `site/tools/check-labs.mjs` (`--strict`, `--write`, `--json`, `--only`).
  Docs: [commands/site-check-labs.md](commands/site-check-labs.md). `site/tools/check.mjs` runs the same checks.
- `site/tools/lab-pages.mjs`: the site build writes `site/content/lab/<id>.page` for every lab that has a spec,
  and a new `gen lab-spec <id>` block renders the page body from the spec.
- Tests: `site/tools/labs.test.mjs` (13), `site/tools/lab-pages.test.mjs` (8), `site/tools/fixtures/example-lab.js`.
- First lab on the new format: `p2p-rate-limit-token-bucket`, following `TokenBucket.Allow` in
  `P2P-AI-Gateways/Go/internal/api/ratelimit.go` and the default limits in `DefaultConfig`.

### Changed
- A lab page with a spec shows whether the feature is on by default, its formula and links to the source files
  it follows.
- The view switcher says "Claude view: the steps" and "Gemini view: the numbers" on every lab.
- `site/assets/site.css`: long file paths and formulas in the lab side panel wrap on a phone.
- `site/content/lab/index.page`: the note at the end says which labs follow the code and which are older
  illustrations, and that no lab shows a measurement.

### Removed
- The `verified` badge and the line "Deterministic 3D simulation of ..." on 54 lab pages. `verified` means
  "checked in the plan with recorded test evidence", and those pages had no such evidence: their numbers came
  from a generic engine, not from the code.

### Known limits
- 57 labs still use the two old generic engines. They are converted or removed next. `check-labs.mjs` prints
  the count.

## 2026-12-22 — Every Go node keeps its fleet's signed log (SHP-N1: keeper, sync, machine-to-machine)

### Added
- **Node keeper** (`P2P-AI-Nodes/Go/internal/fleet/keeper.go`, `keeper_unix.go`, `keeper_windows.go`): this machine's
  own copy of the fleet log in one owner-only file. Every op is verified by the existing rules before it is stored;
  the file only ever gains ops (no rollback); removals are stored first and kept even when the rest of an offer is
  refused; one fleet per file; an OS file lock around load-change-save. Refusals carry one fixed word (`forged`,
  `reordered`, `truncated`, `other_fleet`, `not_pinned`, `rule_broken`, `bad_time`, `oversized`, `malformed`).
- **Sync round** (`internal/node/fleet_keep.go`, `node.FleetSync`): fetch the carrier's removals, then its whole log,
  then send it the removals and the other ops it lacks. Audit lines of fixed words on stderr.
- `p2pnode --fleet-op devices` (read the verified devices and labels, no network), `--fleet-op keep` (a sync round
  every `--fleet-interval`, unattended, pinned fleets only) and `--fleet-op serve --fleet-listen 127.0.0.1:PORT` (a
  machine carries its own copy on loopback, so another of your machines syncs with it through a reach port forward
  and no gateway; `internal/node/fleet_peer.go`).
- Gateway: `GET /v1/fleet/log?removes=1` answers only the remove ops and the ops they stand on
  (`fleet.RemovalOps`, in both copies of the rules file). Any other query on that route is now refused with 400.
- Docs: [features/fleet-membership-log.md](features/fleet-membership-log.md) sections 2.3 to 2.6,
  [commands/p2pnode-fleet.md](commands/p2pnode-fleet.md), [api/gateway.md](api/gateway.md),
  [api/node-local.md](api/node-local.md).
- Runs: [full replay, fail on a port clash in an untouched reach test](../HistoryTest/runs/2026-12-22_120832Z_fleet_995160a/RUN.md),
  [node module again, pass](../HistoryTest/runs/2026-12-22_122608Z_fleet_995160a/RUN.md),
  [first trial, fail on a wrong new test](../HistoryTest/runs/2026-12-22_123032Z_fleet_7a1f6fa/RUN.md);
  after the rebase: [full replay, fail on an untouched lab test that found gitleaks on PATH](../HistoryTest/runs/2026-12-22_123639Z_fleet_60d51cc/RUN.md),
  [node module again, pass](../HistoryTest/runs/2026-12-22_125058Z_fleet_60d51cc/RUN.md).

### Changed
- `p2pnode --fleet-op sync` now runs the keeper's round (removals first; the JSON output has `pulled`, `pushed`,
  `carrier_behind`, `refused`, `removed_now` in place of `accepted`, `duplicate`, `rejected`). With an empty file and
  no `--fleet-id` it still takes the carrier's fleet on trust, and now says `NOT PINNED`.
- Every `--fleet-op` action that may write `--fleet-log` requires it to be this user's own regular 0600 file (not a
  link) and merges into it under a lock instead of writing over it. `show` still reads any readable file.

### Fixed
- Two `p2pnode --fleet-op` commands writing the same `--fleet-log` at once could lose one command's ops (the second
  writer saved over the first). Writes are now merged under a file lock.

### Not built
- Automatic LAN gossip, a keeper inside the node's main loop (`node.json`), the Python node, desktop and phone
  signers, a run on Windows (plan check SHP-PC-N1). See the feature page, section 6.
## 2026-12-22 — Public site: only real site changes are deployed

### Added
- `.github/workflows/site-live.yml`: when a push to `main` changed a file under `site/`, the branch `site-live` is
  moved forward to that commit. Docs: [configuration/site-live-workflow.md](configuration/site-live-workflow.md).
- `site/tools/site-live.test.mjs`: 8 tests that run the workflow's script against a stand-in for the GitHub command.

### Changed
- `site/vercel.json`: Vercel deploys `site-live` and `site-preview/...` branches, and no longer `main`. The Vercel
  project's Production Branch has to be set to `site-live` in the dashboard.

### Removed
- `ignoreCommand` in `site/vercel.json`. A deployment it skips still counts toward Vercel's limit of 100 a day.

### Fixed
- [configuration/site-vercel.md](configuration/site-vercel.md) said it was not documented whether a skipped
  deployment counts. Vercel documents it: it counts. On 2026-12-22 the allowance ran out and new deployments were
  refused; of 134 first-parent commits on the four `main` branches in 24 hours, 3 changed a site.
## 2026-12-22 - Remote hands: reputation gives the same answers as NXDB (ENW-27)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/embodied_nxdb_reputation_test.go` (`TestNXDBReputationVector`): the gateway's
  reputation is replayed against the 21 steps of the vector shared with NXDB
  (`P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-reputation-vector.json`, written by nexus-database). After every
  accepted step the eight reputation numbers must equal NXDB's, and every refused step must be refused with the same
  HTTP status. Four known differences are listed in [embodied-trust.md](features/embodied-trust.md).

### Changed
- One receipt counts for one task from the moment of the report. `POST /v1/embodied/hands/{hp}/tasks/{ht}` answers
  409 `receipt_reused` when a done report names a receipt digest that already counts for another task; the task stays
  running. Before, the digest was only taken when it was proven in the log. This is the rule and the moment NXDB uses.
- `embodiedhands` (provider helper): after that refusal the task is closed as `stopped` with the word
  `receipt_reused` and without the digest, so the requester is not left waiting for the lease to run out.

### Fixed
- A proof attached after a task's outcome had left the 512-outcome book put its receipt back into the gateway's
  receipt table, where nothing removed it again. Such a proof is still accepted for the task but no longer counted.

Run: [2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7](../HistoryTest/runs/2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7/RUN.md), pass (whole gateway package and three node packages).

## 2026-12-22 — NBS-36 `p2pbench swarm-work` checked again after its restore on main

### Changed
- Test evidence only, no code change. The restored tree (`9797caee6`) is identical to the version before the squash
  for every NBS-36 file. Race tests of `sharepkg`, `internal/benchprov` and `cmd/p2pbench` and `go vet` for Windows
  pass ([run](../HistoryTest/runs/2026-12-22_121658Z_bench_9797cae/RUN.md)), and the real end-to-end check with a
  real runtime and the real Qwen2.5-0.5B model passes with `p2pbench` built from that commit
  ([run](../HistoryTest/runs/2026-12-22_121724Z_bench_9797cae/RUN.md)). Linked from
  [benchmark-swarm-work](features/benchmark-swarm-work.md) and [nbs-swarm-work-e2e](commands/nbs-swarm-work-e2e.md).

## 2026-12-22 — Public site: the NEXUS sites reference each other from one checked list

### Added
- One list of the public NEXUS sites, `site/tools/ecosystem.json`, read by `site/tools/ecosystem.mjs`. The same
  files are kept in the four repositories that publish a site. The builder writes from it: a project bar under the
  page header, the "NEXUS projects" row of the footer, the project cards and table on the home page and the
  repository table on the credits page. Docs: [files/site-ecosystem.md](files/site-ecosystem.md).
- `site/tools/check-ecosystem.mjs` and the same rules inside `site/tools/check.mjs`: this site keeps the pages it
  promises to the other sites, links only to pages they promise, and links to no repository outside a public
  allow-list. `--live` asks the other sites over HTTPS. Docs:
  [commands/site-check-ecosystem.md](commands/site-check-ecosystem.md).
- [configuration/site-vercel.md](configuration/site-vercel.md): every key of `site/vercel.json`.
- Visual Lab index: cards for the labs on the other NEXUS sites (`gen ecosystem-labs`).

### Changed
- `site/vercel.json`: Vercel deploys only `main` and branches named `site-preview/...`, and skips a deployment
  when nothing under `site/` changed. On 2026-12-22 the four site projects had made 76 deployments in 24 hours,
  against an account limit of 100 a day.
- Visual Lab (`site/assets/lab/core.js`, `site/assets/site.css`): labels are placed each frame so they do not cover
  each other or leave the stage (a label first drops its second line, then moves a little, and is hidden only when
  no place is free); a narrow stage fits the scene by its shape instead of its width; smaller label type on phones.
- Site rebuilt from the current documents.

### Fixed
- A tutorial linked to this site by its full address; it is now plain text, so the page also works in a local
  preview.
- Phone layout: the buttons under the home page title overlapped; code blocks no longer widen the page.

### Removed
- The hand-written project lists on the home page, the credits page and in the footer.
## 2026-12-22 - Providers take benchmark jobs from the peer network, with no gateway (NBS-36)
### Added
- `p2pbench swarm-work` (`P2P-AI-Nodes/Go/cmd/p2pbench/swarm.go`, `internal/benchprov/swarmwork.go`): reads the signed
  jobs a `nexus-runtime` on this machine holds, witnesses new ones, claims those for the provider's model file, runs a
  job only when the shared rule names this provider the winner among the admitted keys, and publishes the signed
  result. No gateway is involved. Page: [benchmark swarm work](features/benchmark-swarm-work.md).
- `sharepkg`: claim records in Go (`VerifyBenchClaim`, `BenchClaimRank`, `BenchClaimWinner`, `BenchUnix`;
  `SignRecord` signs `nexus-bench-claim-v1`), with `testdata/bench-claim-vectors.json` written by the real
  `nexus-bench` (9 claims, 5 ranks, 14 winner cases).
- `scripts/real/nbs_swarm_work_e2e.sh` ([page](commands/nbs-swarm-work-e2e.md)): real runtime, real model, records
  checked by the real `nexus-bench`.
- Runs: [unit](../HistoryTest/runs/2026-12-22_112518Z_bench_34acd94/RUN.md),
  [real runtime and model](../HistoryTest/runs/2026-12-22_112642Z_bench_34acd94/RUN.md).
## 2026-12-22 — Restored: work that the squash of #761 removed by mistake (NBS-36 and a roadmap page)

### Fixed
- The squash commit of #761 (`fdc456a85`, the test-run recorder change) was built from a tree that was four commits
  behind main. Besides its own change it undid `c0a17345e` (NBS-36, `p2pbench swarm-work`), `9e0590d26`, `4de818ee2`
  and `7a1f6fa22` (Sheprd plan statuses). All of that is back:
  - 30 files are exact copies of the tree before the squash (`7a1f6fa22`); nothing had touched them since. They are
    the NBS-36 Go code, tests and claim vectors, its two docs pages and end-to-end script, both bench run folders,
    and `docs/roadmap/SHEPRD-CONCEPTS-PLAN.md`.
  - The NBS-36 entries are back in this file and in `SECURITY-LOG.md`, and the two bench runs are back in the test
    history index. No line that is on main now was removed.
- The recorder change of #761 and everything merged after it (DST-14) are unchanged.
- Process: a branch is collapsed into one commit only after a true merge of main, and the list of changed files is
  compared with the intended list before and after every squash merge.
- Evidence: [three restored packages and Windows vet](../HistoryTest/runs/2026-12-22_115725Z_node-go_42c5c3b/RUN.md)
  (pass); [whole node module](../HistoryTest/runs/2026-12-22_115858Z_node-go_42c5c3b/RUN.md) (36 of 37 packages; the
  one failure came from a scanner program on the recorder's PATH) and its
  [re-run in CI conditions](../HistoryTest/runs/2026-12-22_120141Z_node-go_42c5c3b/RUN.md) (pass);
  [secret scan](../HistoryTest/runs/2026-12-22_120623Z_security-scan_42c5c3b/RUN.md) (no leaks).

## 2026-12-22 - Distillation records: answers compared one by one (DST-14, Go reader)

### Changed
- `P2P-AI-Nodes/Go/sharepkg/distilrecord.go`: a result or check record may now hold `wins` and `losses` beside the two
  answer totals. With them the training gate fails only when the lost answers are more than chance explains (Wilson 95 %
  bound, computed in whole numbers exactly as nexus-engine's `crates/nexus-distil/src/answers.rs`); the two counts must
  add up to the totals. Records without them are read as before, and the earlier test records are unchanged byte for
  byte. New vector `testdata/distil-result-paired.json`, signed by the Rust writer. Docs:
  [reader](features/distil-ledger-reader.md).

## 2026-12-22 - Providers take benchmark jobs from the peer network, with no gateway (NBS-36)
### Added
- `p2pbench swarm-work` (`P2P-AI-Nodes/Go/cmd/p2pbench/swarm.go`, `internal/benchprov/swarmwork.go`): reads the signed
  jobs a `nexus-runtime` on this machine holds, witnesses new ones, claims those for the provider's model file, runs a
  job only when the shared rule names this provider the winner among the admitted keys, and publishes the signed
  result. No gateway is involved. Page: [benchmark swarm work](features/benchmark-swarm-work.md).
- `sharepkg`: claim records in Go (`VerifyBenchClaim`, `BenchClaimRank`, `BenchClaimWinner`, `BenchUnix`;
  `SignRecord` signs `nexus-bench-claim-v1`), with `testdata/bench-claim-vectors.json` written by the real
  `nexus-bench` (9 claims, 5 ranks, 14 winner cases).
- `scripts/real/nbs_swarm_work_e2e.sh` ([page](commands/nbs-swarm-work-e2e.md)): real runtime, real model, records
  checked by the real `nexus-bench`.
- Runs: [unit](../HistoryTest/runs/2026-12-22_112518Z_bench_34acd94/RUN.md),
  [real runtime and model](../HistoryTest/runs/2026-12-22_112642Z_bench_34acd94/RUN.md).
## 2026-12-22 — Port forward client uses the shared pinned-TLS configuration (SHP-N15 follow-up)

### Fixed
- `P2P-AI-Nodes/Go/internal/reach/portforward.go`: the device side of a forward now builds its TLS configuration with
  the package's existing pinned configuration (`relayTLS`, public-key pin) and then checks the key and the protocol
  name once more, instead of a second hand-written pinning block (gosec G402). Byte counters refuse a negative count
  before converting it (gosec G115, CWE-190). Fixed in code, nothing added to the SAST baseline. The SHP-N15 commits
  were pushed without a local SAST run; the gate replayed locally on that tree showed these 3 new findings.
  Run: [2026-12-22_110013Z_gateway_8f152d6](../HistoryTest/runs/2026-12-22_110013Z_gateway_8f152d6/RUN.md).

## 2026-12-22 — Fleet dispatch: "where should this run?" as a read-only answer (SHP-N6 slice)

### Added
- `POST /v1/fleet/dispatch` (gateway, on only with `GATEWAY_FLEET_LOG`): a device of a fleet sends a signed ask and
  gets its fleet's machines ranked for a job (free slots, fit rate, session path, jobs in flight, hardware claims), a
  fixed reason for each machine that can't take it, and a list of what the gateway does not know. It starts nothing.
- `internal/fleet/ask.go`: the signed ask (Ed25519, own signing domain, 2-minute window, nonce).
- Docs: [features/fleet-dispatch.md](features/fleet-dispatch.md), route in [api/gateway.md](api/gateway.md).
  Run: [2026-12-22_110013Z_gateway_8f152d6](../HistoryTest/runs/2026-12-22_110013Z_gateway_8f152d6/RUN.md).

### Not built
- Starting the job on the chosen machine, a client that signs the ask, and ranking by network path quality (the
  gateway does not hold that data). See the plan row SHP-N6.
## 2026-12-22 - Remote hands: yield and resume (ENW-31)
### Added
- `embodiedhands.Provider.YieldWait` and the gate answer `ErrResync` ("resync"): with a pause budget a running remote-hands task pauses while the person uses the machine and resumes when they leave; the paused step is not admitted and the executor must re-read the screen before asking again. `p2phands serve --yield-wait-s N` (5 to 600, needs a presence switch); line protocol answer `{"ok": false, "error": "resync", "resync": true}`. Off by default; without it a task stops as before.

## 2026-12-22 - Hands benchmark measured, not built (ENW-23)
### Added
- `scripts/research/enw23_hands_benchmark.py` and `docs/research/enw23-hands-benchmark-measurement.md`: 217 app-update items from the ENW-10 simulated apps, two models, paired test and a no-model baseline. Result: a name comparison with no model solves 88 %, the 3B model 42 %, the 1.5B model 32 %; the benchmark was not proposed for the registry (plan row ENW-23 deferred). New plan row ENW-34: executors try the closest control name before asking a model.

## 2026-12-22 — Test-run recorder blanks key-like values and refuses a run the secret scan would flag

### Fixed
- `secret-scan` job red on main again: sixteen `generic-api-key` findings in the logs of four archived runs
  (`2026-12-22_100151Z_reach_11c69fb`, `_101544Z_reach_164e880`, `_102502Z_reach_5f03266`, `_110013Z_gateway_8f152d6`). Each is the `key=` field of
  a port-forward audit line: a key id (hash of a throwaway public test key), not a credential. Sixteen exact
  fingerprints with the reason are in `.gitleaksignore`.

### Changed
- `scripts/history_test.py`: text is now also scrubbed of key-like values, following the gitleaks rule that flagged
  these lines (`[REDACTED:keylike-<8 hex>]`, the same mark for the same value). With `gitleaks` installed, `run` and
  `add` scan the packed run before it exists and refuse it (exit code 3) when anything is found. Seven new tests.
- Docs: `commands/history-test.md`, `files/gitleaks-config.md`, `SECURITY-LOG.md`.
- Evidence: [recorder tests](../HistoryTest/runs/2026-12-22_112812Z_history-test_34acd94/RUN.md) (24 passed),
  [secret scan replay](../HistoryTest/runs/2026-12-22_112829Z_security-scan_34acd94/RUN.md) (no leaks).

## 2026-12-22 - Security checks on main: reviewed entries for three scanner findings

### Fixed
- `sast` job: the Semgrep finding on `P2P-AI-Nodes/Go/internal/benchprov/stop_windows.go` (a fixed `taskkill.exe` call
  by full system path with a numeric process id) is reviewed and recorded in `.sast-baseline.json`.
- `secret-scan` job: two exact fingerprints in `.gitleaksignore` for test values that are not secrets: the public
  USDC-on-Base contract address in `pay_quotes_test.go` (its line was re-aligned, so the older fingerprint no longer
  matched) and the made-up `fleetTestKey` in `fleet_test.go`; and two for the public signer key in
  `sharepkg/testdata/bench-queue-vectors.json`, which landed while this was being checked. No code changed.
- The third `sast` finding (gosec G115 on `P2P-AI-Nodes/Go/sharestore/filecid.go:53`) was fixed in code by the community
  sharing work and is not part of this change; with it on main the gate reports no new finding.
- Docs: `files/gitleaks-config.md`, `files/sast-baseline.md`, `SECURITY-LOG.md`.
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-22_102856Z_security-scan_8a2c70a/RUN.md) (verdict fail, recorded before the `filecid.go` fix was on main: secret scan clean over 2,910 commits; SAST gate with only those two findings).
## 2026-12-22 — Forward a port of a remote dev server to your machine (SHP-N15)

### Added
- `p2preach serve --port-forward-ports` with `--port-forward-keys`, `--port-forward-service`, `--port-forward-max`,
  `--port-forward-max-conns`, `--port-forward-idle` and `--port-forward-admin`: the serving machine lists the loopback
  ports and the device keys that may forward them. Off unless a port is listed.
- `p2preach forward`: a loopback listener on your machine that reaches one listed loopback port of the serving
  machine through the existing reach paths, with TLS 1.3 between the two agents inside the tunnel.
- `p2preach forwards list` and `forwards close`: every open forward with the key id that opened it and the time; close
  one from the serving side.
- Docs: [features/reach-port-forward.md](features/reach-port-forward.md),
  [files/port-forward-lists.md](files/port-forward-lists.md),
  [commands/p2preach.md](commands/p2preach.md#port-forwarding-forward-forwards-and-serve---port-forward--shp-n15-2026-12-22).
  Run: [2026-12-22_100151Z_reach_11c69fb](../HistoryTest/runs/2026-12-22_100151Z_reach_11c69fb/RUN.md).

### Changed
- `p2preach serve`: `--forward` may be left out when `--port-forward-ports` is given.
- `p2preach dial` and `forward` read their relay flags through one shared function; `dial` behaves as before.
## 2026-12-22 - Embodied packs joined to the community hub (ENW-21)
### Added
- `GET /v1/embodied/hub[?cid=]` (`embodied_hub_bridge.go`): community hub listings of kind `embodied-pack` / `nxdb-pack` whose pack the commons holds, each with the commons score, votes and warning state; `GET /v1/embodied/packs` rows gain `hub` (the listings that carry the pack). The join uses the listing's signed `pack_key` + `merkle_root` against the pack's own key and head; read-only, no change to hub or commons state. Plan row ENW-21 partial (community pages do not read it yet).

## 2026-12-22 - File id helper checks the read length before converting it (CSH-16)

### Fixed
- `P2P-AI-Nodes/Go/sharestore/filecid.go`: a read count outside the buffer size is refused before it is converted
  (gosec G115, CWE-190). Fixed, not added to the SAST baseline. Run: [2026-12-22_102941Z_sharestore_510eea7](../HistoryTest/runs/2026-12-22_102941Z_sharestore_510eea7/RUN.md).

## 2026-12-22 — Gateways witness and queue jobs from the peer network (NBS-35 job side)

### Added
- `GATEWAY_BENCH_SWARM_JOBS` (off by default): `witness` signs when this gateway first saw each benchmark job that
  travels between peers; `accept` also queues jobs of the submitter keys in `GATEWAY_BENCH_SWARM_JOB_KEYS` whose model
  this hub lists. `GET /v1/bench/swarm` shows `jobs`, `witnessed`, `jobs_queued`, `jobs_skipped`, `jobs_refused`.
  Docs: [features/benchmark-swarm-relay.md](features/benchmark-swarm-relay.md).
- `sharepkg`: Go reader for job and witness records and a witness signer, pinned to the Rust writer by
  `testdata/bench-queue-vectors.json`.
- Runs: [2026-12-22_101735Z_bench_27170f2](../HistoryTest/runs/2026-12-22_101735Z_bench_27170f2/RUN.md), [2026-12-22_101743Z_bench_27170f2](../HistoryTest/runs/2026-12-22_101743Z_bench_27170f2/RUN.md).

### Fixed
- A benchmark job's `request_id` was shown only after a gateway restart; it is now shown at once.

## 2026-12-22 - Remote hands: presence reaches the gateway within 5 s (ENW-PC-4 finding)
### Changed
- A hands provider with a presence switch (`--yield-idle-s` / `--presence-file`) now polls every 5 s at most, so the gateway's `person_present` flag is at most about 5 s old. The PC check ENW-PC-4 passed on Windows 11 but measured up to 24 s before a new request got 409 after the person arrived (25 s long poll). Tasks accepted in that gap were already refused by the provider before any step; this makes the answer prompt.
- Plan: ENW-PC-4 done (passed on 792321b53).
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-22_101816Z_embodied-presence-poll_ff23d6f/RUN.md) (pass); the PC records are held by the PC pass.

## 2026-12-22 - Embodied network: scored executors for remote hands (ENW-22)
### Added
- **Scored executors**: a hands advert may carry `executor_score`, a benchmark host bundle for the model its executor falls back to, bound to the hands node id and signed by the node key; the body directory shows `executor` (tag, model CID, benchmark ids). A task may carry `min_score`; the gateway answers 409 `score_not_met` with a fixed word unless the model's score is met and confirmed by an admitted key (`GATEWAY_BENCH_HOST_KEYS`). Needs `GATEWAY_BENCH_HOSTS=on`; refused, never ignored, when off. Files: gateway `embodied_executor.go`, node `embodiedhands/executor.go`; `p2phands node-id`, `serve --executor-score`, `request --min-score`.
- Plan: ENW-22 done; ENW-27 partial (advert, witness and consensus already checked against NXDB's vector; reputation has none yet).
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-22_101005Z_embodied-scored-executors_255b2d4/RUN.md) (Windows type-check, node and gateway packages, pass).

## 2026-12-22 — Benchmark results reach the peer network (NBS-35, NBS-36 first part)

### Added
- `GATEWAY_BENCH_SWARM` (off by default; with `_URL`, `_TOKEN_FILE`, `_POLL_SEC`): the gateway hands its own verified
  result records to the benchmark peer network through a nexus-runtime on the same machine, and reads verified
  records of other peers (`GET /v1/bench/federated`, `from: "swarm"`). New route `GET /v1/bench/swarm`. Docs:
  [features/benchmark-swarm-relay.md](features/benchmark-swarm-relay.md).
- `p2pbench swarm-publish`: a provider hands its result records to the peer network
  ([commands/p2pbench.md](commands/p2pbench.md#swarm-publish-nbs-36)).
- `scripts/real/nbs_swarm_relay_e2e.sh`. Runs: [2026-12-22_095813Z_bench_1290ad8](../HistoryTest/runs/2026-12-22_095813Z_bench_1290ad8/RUN.md), [2026-12-22_095819Z_bench_1290ad8](../HistoryTest/runs/2026-12-22_095819Z_bench_1290ad8/RUN.md), [2026-12-22_095918Z_bench_1290ad8](../HistoryTest/runs/2026-12-22_095918Z_bench_1290ad8/RUN.md).

### Changed
- `GET /v1/bench/federated` also answers when only `GATEWAY_BENCH_SWARM=import|both` is set.

## 2026-12-22 - Embodied network: people-first remote hands (ENW-20) and plan part 2
### Added
- **People first** (ENW-20): `embodiedhands.Provider.Presence` and `p2phands serve --yield-idle-s N` (Windows input idle time) / `--presence-file PATH` (any OS). While the machine's own person is using it the provider refuses queued tasks and stops a running task before its next step with `owner_present`; the poll carries `present=0|1`, the directory shows `person_present`, and the gateway answers new submits with 409 `person_present`. Not counted in reputation. Off unless asked for.
- Plan part 2 in `docs/roadmap/EMBODIED-NETWORK-PLAN.md` (section 5a): rows ENW-20..33 on what the community hub, benchmark scores, paid jobs, A2A, the fleet list, NXDB's network records and distillation make possible, each with a worth-it verdict; PC check ENW-PC-4.
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-22_095137Z_embodied-people-first_3bbcfc4/RUN.md) (Windows type-check, node embodied packages, full gateway package, pass).

## 2026-12-22 — Go reader for signed distillation and LoRA job records (DST-10a)

### Added
- `P2P-AI-Nodes/Go/sharepkg/distilrecord.go`: `VerifyDistilRecord` checks the four record kinds of nexus-engine's
  decentralized distillation ledger (plan, result, check, LoRA job) and refuses jobs whose training data may not leave the
  requester's machine. Vectors signed by the Rust writer in `testdata/distil-*.json`. Library only; nothing calls it yet.
  Docs: [features/distil-ledger-reader.md](features/distil-ledger-reader.md), this repository's rows in
  [roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md](roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md).
  Run: [2026-12-22_084418Z_node_1a7a5fb](../HistoryTest/runs/2026-12-22_084418Z_node_1a7a5fb/RUN.md), [2026-12-22_085245Z_node_a222748](../HistoryTest/runs/2026-12-22_085245Z_node_a222748/RUN.md)

## 2026-12-22 — Choose a peer by its benchmark score, and score your own models (NBS-45, NBS-46)

### Added
- `requirements.min_score` on chat and generate requests, and a floor per tier (`GATEWAY_BENCH_TIER_FLOORS`): only peers
  whose own copy of the model scored high enough get the job. Off unless `GATEWAY_BENCH_HOSTS=on`. New optional setting
  `GATEWAY_BENCH_HOST_KEYS` for confirmations. Docs: [features/minimum-score-routing.md](features/minimum-score-routing.md).
- Node config `bench_host_cards` and `p2pbench host-card`: show signed scores of your own models
  ([files/bench-host-bundle.md](files/bench-host-bundle.md)).
- `p2pbench own`: scores your own models while the machine is idle and stops when a user's job arrives
  ([commands/p2pbench.md](commands/p2pbench.md#own-nbs-46)). Not run on Windows yet.
- `scripts/real/nbs_own_score_e2e.sh`, `scripts/real/nbs_min_score_tests.sh`. Runs: [2026-12-22_090414Z_bench_4a1bc9a](../HistoryTest/runs/2026-12-22_090414Z_bench_4a1bc9a/RUN.md), [2026-12-22_090624Z_bench_4a1bc9a](../HistoryTest/runs/2026-12-22_090624Z_bench_4a1bc9a/RUN.md).

### Fixed
- Stopping a benchmark run now also ends the programs that the runner started; before, they could keep running.

## 2026-12-22 — Consensus compares whole lists; a logged receipt counts once (ENW-3, ENW-13)

### Fixed
- `GET /v1/embodied/consensus`: a skill or recipe is `agreed` only when k publishers published the same whole list.
  Position-by-position counting let one longer list hide a real agreement, and could mark a list as agreed that
  nobody had published. Without an agreement the most usual route is still shown, with `agreed: false`.
- Remote-hands reports: a receipt proven in the receipt log counts for one task over all nodes. A second use is
  refused with 409 `receipt_reused`, so one finished task can no longer earn reputation many times.

### Security
- 15 static-analysis findings already on main reviewed and recorded in `.sast-baseline.json`, so the SAST gate passes
  again ([files/sast-baseline.md](files/sast-baseline.md)).

### Added
- `embodiedpack/testdata/nxdb-network-vectors.json`: test vector shared with NXDB (nexus-database d1d1369): witness
  signatures, machine advert and consensus answers. The gateway tests check NXDB's records byte for byte.
  Docs: [features/embodied-commons.md](features/embodied-commons.md),
  [features/embodied-trust.md](features/embodied-trust.md), [api/gateway.md](api/gateway.md).
  Run: [2026-12-22_080824Z_gateway_a97f09d](../HistoryTest/runs/2026-12-22_080824Z_gateway_a97f09d/RUN.md)

## 2026-12-22 — Data race in the agent guardrail summary

### Fixed
- Reading an agent run while its guardrail (`GATEWAY_AGENT_GUARDRAIL=on`) recorded a decision could return a mix of old and
  new counts: the summary was changed in place while the API read it. It is now replaced as a whole
  (`internal/gateway/agent_guardrail.go`). The race detector found it in the CI replay for SHP-N4.
  Runs: [2026-12-22_085331Z_reach_ba5f99f](../HistoryTest/runs/2026-12-22_085331Z_reach_ba5f99f/RUN.md) (found), [2026-12-22_091010Z_gateway_548337d](../HistoryTest/runs/2026-12-22_091010Z_gateway_548337d/RUN.md) (fixed).

## 2026-12-22 — Signed relay directory; device keys for the node and p2pegress (SHP-N4)

### Added
- `p2preach relays keygen|pin|sign|show`: one signed `relays.json` with relay names, addresses and public-key pins, a rising
  version and an expiry time.
- `p2preach serve --relays-file FILE --relays-key KEY`: listens on every relay of the list, each with its own reconnect;
  `p2preach dial --relays-file ... [--to-relays NAMES]` tries the target's relays. Off unless given.
  Docs: [features/relay-directory.md](features/relay-directory.md), [files/relays-json.md](files/relays-json.md),
  [commands/p2preach.md](commands/p2preach.md).
- Go node `reach.dialer_key_file` and `reach.gateway_public_key`, p2pegress `P2P_EGRESS_REACH_DIALER_KEY_FILE` and
  `P2P_EGRESS_REACH_GATEWAY_KEY`: reach a gateway through a relay in dial allow-list mode.
- `scripts/real/relay_directory_e2e.sh`: the real binaries on loopback, including `serve --dial-allow-fleet`.
  Runs: CI replay with Go 1.27.5 of both Go modules [2026-12-22_085331Z_reach_ba5f99f](../HistoryTest/runs/2026-12-22_085331Z_reach_ba5f99f/RUN.md) (58 of 59 packages ok under `-race`, govulncheck v1.9.0: no
  vulnerabilities found; the one failure was a data race in the gateway's agent guardrail that was already on main), fixed and
  passed in [2026-12-22_091010Z_gateway_548337d](../HistoryTest/runs/2026-12-22_091010Z_gateway_548337d/RUN.md); the whole replay on newest main: 59 of 59
  packages, no vulnerabilities found, [2026-12-22_091734Z_reach_dea5875](../HistoryTest/runs/2026-12-22_091734Z_reach_dea5875/RUN.md); real binaries [2026-12-22_091515Z_reach_548337d](../HistoryTest/runs/2026-12-22_091515Z_reach_548337d/RUN.md) (22 checks passed, 0 failed).

### Changed
- `p2preach relay` logs `spki_sha256=<hex>` at start, the value a relay list carries.
- A dial allow-list change now reaches the tunnels to all relays that share the list, not just one.

## 2026-12-22 — Fleet log signer on the node; dial allow-list in the gateway (SHP-N1, SHP-N2)

### Added
- `p2pnode --fleet-op key|show|sync|genesis|add|remove|label`: signs the owner's fleet log with the node identity key,
  offline or against a gateway. The log is verified on the node first, the exact signed text is shown, and nothing is
  signed without `yes`. The API key comes from `P2P_FLEET_API_KEY` or an owner-only file.
  Docs: [commands/p2pnode-fleet.md](commands/p2pnode-fleet.md), [features/fleet-membership-log.md](features/fleet-membership-log.md).
- `P2P-AI-Nodes/Go/internal/fleet`: byte-identical copy of the gateway's fleet rules, plus log files; shared vector
  `P2P-AI-Gateways/Go/internal/fleet/testdata/fleet-log-vector.json` checked by both modules.
- `GATEWAY_REACH_RELAY_DIAL_ALLOWLIST=off|on` (default off), `GATEWAY_REACH_RELAY_MAX_PER_SOURCE`,
  `GATEWAY_REACH_RELAY_ROUTE_BYTES_PER_SEC`: dial allow-list mode of the gateway's volunteer relay.
- `GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE`: the in-process reach agent gives its relay a device list, re-read every 5 s.
- `p2preach serve --dial-allow-fleet LOG --dial-allow-fleet-id ID`: the list from a verified fleet log; a signed remove
  closes the device's sessions after a reload. Docs: [features/relay-dial-allow-list.md](features/relay-dial-allow-list.md),
  [commands/p2preach.md](commands/p2preach.md). Runs:
  [2026-12-22_081849Z_fleet_fa66789](../HistoryTest/runs/2026-12-22_081849Z_fleet_fa66789/RUN.md),
  [2026-12-22_082516Z_fleet_fa66789](../HistoryTest/runs/2026-12-22_082516Z_fleet_fa66789/RUN.md)

### Changed
- `internal/fleet/fleet.go`: `CheckUnsigned` checks an op before it is signed; the rules are unchanged.

## 2026-12-22 — Hugging Face benchmarks run end to end (NBS-41)

### Added
- `scripts/bench/p2pbench-nexus-hf-runner.sh`: serves the model `p2pbench` downloaded with nexus-engine's native runtime
  (CPU, 127.0.0.1), runs one shard and signs the record. Docs:
  [commands/p2pbench-nexus-hf-runner.md](commands/p2pbench-nexus-hf-runner.md).
- `scripts/real/nbs_hf_runner_e2e.sh`: real gateway, real model, two providers. Runs:
  [2026-12-22_082624Z_bench_421d221](../HistoryTest/runs/2026-12-22_082624Z_bench_421d221/RUN.md),
  [2026-12-22_083049Z_bench_421d221](../HistoryTest/runs/2026-12-22_083049Z_bench_421d221/RUN.md).

### Fixed
- `scripts/bench/p2pbench-nexus-runner.sh` ran the same questions for every shard of a split job. It now passes the shard to
  the adapters (needs nexus-engine from 2026-12-22 or later).

## 2026-12-22 — Community hub package mirrors (CSH-14)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/hub_mirror.go`: with `GATEWAY_HUB_MIRROR=on` an admin can upload a listed
  package's CAR (`PUT /v1/hub/listings/{cid}/car`); the gateway checks every block, the signed root and completeness
  in a temporary store, then keeps it under `GATEWAY_HUB_DIR/mirror` (cap `GATEWAY_HUB_MIRROR_MAX_GB`, default 20)
  and serves it (`GET .../car`, DFS CAR); `DELETE .../car` and listing removal drop it. Listings show `mirrored`.
  Uploads may outlast the server's 30 s read timeout (limit grows with the signed size).
- `P2P-AI-Nodes/Go/sharestore`: `WriteCAR` (CAR v1, root first, each block once, refuses incomplete DAGs).
  Docs: [features/community-hub.md](features/community-hub.md) section 14, [api/gateway.md](api/gateway.md),
  [configuration/nexus-fabric.md](configuration/nexus-fabric.md).
  Run: [2026-12-22_073031Z_hub_b8d349b](../HistoryTest/runs/2026-12-22_073031Z_hub_b8d349b/RUN.md), [2026-12-22_073538Z_hub_f245ec6](../HistoryTest/runs/2026-12-22_073538Z_hub_f245ec6/RUN.md)

## 2026-12-22 — Developer benchmark API answers with scores (NBS-39/41, gateway half)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_hf_store.go`: `nexus-bench-api-v1` answers now carry each shard's score
  (`results[].score`, `score_status`) from its signed record, a combined `score`, `shards` and `refusals`. Model details are
  kept in `GATEWAY_BENCH_RESULTS_DIR` under their own SHA-256, survive restarts and compaction, and go to the provider as
  `hf` on the lease. Models without an accepted licence are refused (422 `licence`).
- `POST /v1/bench/leases/release` takes `refused: true`; `p2pbench` sends it for jobs it may never run (also for runner
  exit code 3), so one such job no longer blocks a provider.
- `sharepkg.BenchResult` also returns item scores, interval, benchmark version, item-set digest and hardware.
  Docs: [files/nexus-bench-api-v1.md](files/nexus-bench-api-v1.md), [features/benchmark-queue.md](features/benchmark-queue.md),
  [commands/p2pbench.md](commands/p2pbench.md). Runs: 
  [2026-12-22_081751Z_gateway_f769321](../HistoryTest/runs/2026-12-22_081751Z_gateway_f769321/RUN.md),
  [2026-12-22_081843Z_bench_f769321](../HistoryTest/runs/2026-12-22_081843Z_bench_f769321/RUN.md)

### Changed
- `GATEWAY_BENCH_HF=on` now needs `GATEWAY_BENCH_RESULTS_DIR` (start-up refuses otherwise). Shards of these jobs finish only
  with a valid record for the job's model and benchmark. `POST /v1/bench/jobs` refuses a `request_id` starting with `hf-`.

## 2026-12-22 — Benchmark providers fetch Hugging Face models safely (NBS-41, provider half)

### Added
- `P2P-AI-Nodes/Go/internal/benchprov/hf.go`: for a lease with an `hf` object, `p2pbench` checks the manifest against the
  model CID, downloads the commit-pinned files from huggingface.co (redirects only to `us.aws.cdn.hf.co`), verifies size and
  SHA-256, and passes the folder to the runner as `NEXUS_BENCH_MODEL_DIR`. New flag `--hf` (default on). Needs the gateway
  half to send `hf`.
  Docs: [features/benchmark-hf-provider.md](features/benchmark-hf-provider.md), [files/hf-provider-lists.md](files/hf-provider-lists.md),
  [commands/p2pbench.md](commands/p2pbench.md), [files/nexus-bench-api-v1.md](files/nexus-bench-api-v1.md).
  Runs: [2026-12-22_075440Z_bench_948f2ae](../HistoryTest/runs/2026-12-22_075440Z_bench_948f2ae/RUN.md) (87 passed, 0 failed, 1 skipped: the live test),
  [2026-12-22_075451Z_bench_948f2ae](../HistoryTest/runs/2026-12-22_075451Z_bench_948f2ae/RUN.md) (live download, 1 passed).

### Changed
- `p2pbench` 0.2.0: SIGHUP (closed terminal) now also stops the job and deletes the workspace; a workspace that cannot be
  deleted is logged; a claim answer may be up to 4 MiB.
- `scripts/bench/p2pbench-nexus-runner.sh` refuses Hugging Face jobs, because it benchmarks an already served model.

## 2026-12-22 — My fleet: a signed membership log (SHP-N1)

### Added
- `P2P-AI-Gateways/Go/internal/fleet`: append-only log of Ed25519-signed `add` / `remove` / `label` ops chained by
  SHA-256 (seq + prev); path-local membership checks, forks kept (deepest branch is the main chain), removals win on
  any branch and void the removed device's unseen ops, removals travel first (tried first, reserved slots), label
  allow-list, deterministic commutative merge, bounded sizes. Standard library only.
- `P2P-AI-Gateways/Go/internal/gateway/fleet_log.go`: `GATEWAY_FLEET_LOG=off|on|bound` (default off);
  `GET`/`POST`/`DELETE /v1/fleet/log` and `GET /v1/fleet/devices?label=` for the caller's own log only; `bound`
  requires the genesis device to be a node bound to the caller's contributor account.
  Docs: [features/fleet-membership-log.md](features/fleet-membership-log.md), [api/gateway.md](api/gateway.md),
  [configuration/nexus-fabric.md](configuration/nexus-fabric.md); roadmap SHP-N1 set to partial (node signers open).
  Runs: [2026-12-22_074002Z_gateway_e0d2c34](../HistoryTest/runs/2026-12-22_074002Z_gateway_e0d2c34/RUN.md),
  [2026-12-22_074911Z_gateway_e9812ab](../HistoryTest/runs/2026-12-22_074911Z_gateway_e9812ab/RUN.md) (after rebase)

## 2026-12-22 — Relay dial allow-list (SHP-N2)

### Added
- `P2P-AI-Nodes/Go/internal/reach/relayallow.go`: opt-in dial allow-list mode of the relay
  (`p2preach relay --dial-allow-list on` or `P2P_REACH_RELAY_DIAL_ALLOWLIST=on`, default off). A node registers under
  the SHA-256 of its key and sends the device keys allowed to dial it (at most 64); dialers prove their key with a
  signed relay nonce (`DIALK`); absent routes and unlisted keys both hear `ERR offline`; removing a key closes its live
  sessions at once; memory-only state; caps per source, per route, bandwidth and idle time; counters without
  addresses, keys or payload. New flags: `relay --max-per-source`, `--route-bytes-per-sec`; `serve --dial-allow FILE`
  (re-read on SIGHUP); `dial --dialer-key-file`, `--to-key`; `keygen --public-key`.
  Docs: [features/relay-dial-allow-list.md](features/relay-dial-allow-list.md), [commands/p2preach.md](commands/p2preach.md).
  Runs: [2026-12-22_073928Z_reach_e2915ab](../HistoryTest/runs/2026-12-22_073928Z_reach_e2915ab/RUN.md),
  [2026-12-22_074141Z_gateway_e2915ab](../HistoryTest/runs/2026-12-22_074141Z_gateway_e2915ab/RUN.md)

### Changed
- In allow-list mode the relay answers the anonymous `DIAL` and `PUNCH` verbs as for an absent gateway; the challenge
  carries `dial_allow: true`. Nothing changes with the mode off.

## 2026-12-22 — Developer benchmark API for Hugging Face models (NBS-39, gateway half of NBS-40)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_hf.go`: `POST /v1/bench/hf` `{repo, revision?, suite, tier?}` and
  `GET /v1/bench/hf/{job}` answer `nexus-bench-api-v1` for public Hugging Face models (owner request 2026-12-22
  07:24Z, engine plan 8.8). The revision is pinned to a commit on the fixed host huggingface.co; gated, private,
  disabled and pickle-only repos are refused; the model CID is the CIDv1 of the canonical manifest of `.safetensors` /
  `.gguf` files with their LFS SHA-256; the job is an ordinary, idempotent benchmark-queue job. New setting
  `GATEWAY_BENCH_HF=off|on` (default off; needs `GATEWAY_BENCH=on`).
  Docs: [features/benchmark-queue.md](features/benchmark-queue.md#developer-api-for-hugging-face-models-nbs-39),
  [files/nexus-bench-api-v1.md](files/nexus-bench-api-v1.md), [api/gateway.md](api/gateway.md),
  [configuration/nexus-fabric.md](configuration/nexus-fabric.md), [roadmap row](roadmap/NETWORK-BENCHMARK-SCORING.md).
  Run: [2026-12-22_073514Z_gateway_7bddb2c](../HistoryTest/runs/2026-12-22_073514Z_gateway_7bddb2c/RUN.md) (36 passed, 0 failed, 1 skipped: real-Redis test without a server)


## 2026-12-22 — Benchmarking made decentralized (roadmap)

### Changed
- Owner rule 2026-12-22: network benchmarking follows the decentralized design of the community sharing hub. Pointer
  page [roadmap/NETWORK-BENCHMARK-SCORING.md](roadmap/NETWORK-BENCHMARK-SCORING.md) gains this repo's new rows
  (engine plan section 8.7, decision NBS-D11). Docs only.

## 2026-12-22 — One benchmark queue across gateway replicas (NBS-15)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_shared.go`: with `GATEWAY_REDIS_URL` the benchmark queue log lives in
  Redis (lock + "append if LLEN == N-1" script); every replica verifies and applies the others' lines and mirrors them
  into its queue file; heartbeats, result records and adverts are shared; an existing local queue seeds an empty log.
  `GATEWAY_BENCH_KEY_FILE` is now required with Redis. Compaction is refused for a shared queue.
  Docs: [features/benchmark-queue.md](features/benchmark-queue.md#one-queue-across-replicas-nbs-15), [configuration/nexus-fabric.md](configuration/nexus-fabric.md).
  Run: [2026-12-22_071812Z_gateway_ee0d000](../HistoryTest/runs/2026-12-22_071812Z_gateway_ee0d000/RUN.md)

## 2026-12-22 — Benchmark queue log compaction (NBS-15)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_compact.go`: `POST /v1/bench/compact` (full admin) starts a new queue
  file with a signed checkpoint (jobs, shards, leases, verdicts, strikes, tallies) that continues the hash chain; the
  old file is kept as `<file>.to-<n>.archived`; `GET /v1/bench/log` answers 410 `compacted` before the new file.
  Docs: [features/benchmark-queue.md](features/benchmark-queue.md#log-compaction-nbs-15), [api/gateway.md](api/gateway.md).
  Run: [2026-12-22_071110Z_gateway_14d11ca](../HistoryTest/runs/2026-12-22_071110Z_gateway_14d11ca/RUN.md)

## 2026-12-22 — Confirmed benchmark shards earn contributor credits (NBS-18 follow-up)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_credits.go`: with `GATEWAY_BENCH_CREDIT_TOKENS` > 0 each provider key
  whose shard was confirmed (verified, corrected, calibration_ok) gets that many tokens of pending credit in the
  contributor ledger; a benchmark strike voids it; replay books nothing twice. `/v1/usage` credits show `bench`.
  Docs: [features/benchmark-queue.md](features/benchmark-queue.md#credits-for-checked-work-nbs-18-follow-up),
  [features/contributor-credits.md](features/contributor-credits.md), [configuration/nexus-fabric.md](configuration/nexus-fabric.md).
  Run: [2026-12-22_070456Z_gateway_8367098](../HistoryTest/runs/2026-12-22_070456Z_gateway_8367098/RUN.md)

## 2026-12-22 — Provider side of the sealed item vault (NBS-19)

### Added
- `P2P-AI-Nodes/Go/internal/benchprov/vault.go` and `p2pbench vault-key` / `vault-open`: an X25519 vault key per
  provider, and opening the master's one-job release envelope (X25519 + HKDF-SHA256 + AES-256-GCM, bound to pack and
  job). Vector `internal/benchprov/testdata/bench-vault-envelope.json` from the master's TypeScript tests.
  Docs: [commands/p2pbench.md](commands/p2pbench.md#vault-commands-nbs-19), [features/benchmark-queue.md](features/benchmark-queue.md#sealed-items-nbs-19).
  Run: [2026-12-22_065902Z_bench_ef8b95f](../HistoryTest/runs/2026-12-22_065902Z_bench_ef8b95f/RUN.md)

## 2026-12-22 — Benchmark queue log pages for an off-site replica (NBS-19, gateway part)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_log.go`: `GET /v1/bench/log?from=N&limit=M` (full admin key) serves the
  signed queue log byte-identical, 1,000 lines / 8 MiB a page, reading only complete lines without holding the queue
  lock, so the master registry (the private master repository, `bench_replica.ts`) can keep a verified copy and witness its head.
  Docs: [features/benchmark-queue.md](features/benchmark-queue.md#queue-log-replica-nbs-19), [api/gateway.md](api/gateway.md).
  Run: [2026-12-22_064942Z_gateway_d2a0f90](../HistoryTest/runs/2026-12-22_064942Z_gateway_d2a0f90/RUN.md)

## 2026-12-22 — Community hub votes and "works with" reports (CSH-14, CSH-25)

### Added
- `P2P-AI-Nodes/Go/sharepkg/vote.go`: Go reader of `nexus-share-vote-v1` votes (`VerifyVote`, `TallyVotes`,
  `WilsonLower`, `VoteWithOK`); `SignRecord` signs votes too. Rust-signed vectors `testdata/vote-ed25519.json` and
  `vote-hybrid.json`.
- `P2P-AI-Gateways/Go/internal/gateway/hub_votes.go`: `POST /v1/hub/votes` and `GET /v1/hub/listings/{cid}/votes`
  (tally per target, Wilson lower bound, newest 500 signed texts); stored in `GATEWAY_HUB_DIR/votes.json`.
  See `docs/features/community-hub.md` section 13.
## 2026-12-22 — Benchmark federation between trusted members (NBS-27)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_federation.go`: members with `GATEWAY_BENCH_FEDERATION=share|both` send
  their own signed benchmark result records (finished, non-disputed shards) to the federation hub
  (`POST /v1/member/bench`, every 10 minutes, 8 records); a hub with `GATEWAY_BENCH_FEDERATION_HUB=on` (hello
  feature `bench_v1`) verifies them and relays `fed_bench_records` to accepting trusted members, which verify again,
  keep them in memory and serve them at `GET /v1/bench/federated` and `/v1/bench/federated/{sha256}`.
- `P2P-AI-Nodes/Go/sharepkg/benchrecord.go`: `VerifyBenchResult`, the Go reader of `nexus-bench-result-v1` (canonical
  form, exact keys, Ed25519 or hybrid signature). Vectors signed by the Rust `nexus-bench` (the real 2026-12-21
  Qwen2.5-0.5B GSM8K record and an Ed25519 re-signing).
- Docs: benchmark-queue.md "Federation", api/gateway.md, api/node-port.md, nexus-fabric.md rows, roadmap NBS-27
  (partial: sharing queued jobs between gateways is open). Run: [2026-12-22_060403Z_gateway_15563c1](../HistoryTest/runs/2026-12-22_060403Z_gateway_15563c1/RUN.md)

## 2026-12-22 — Benchmark queue auto-sharding (NBS-16)

### Added
- `POST /v1/bench/jobs` accepts `items` (suite item count). Standard and Full jobs without `shards` are split into
  ceil(items / `GATEWAY_BENCH_SHARD_ITEMS`) shards (default 100 items, at most 256 shards; without `items`
  Standard 4, Full 16; Quick stays 1). `benchAutoShards` in `bench_sched.go`.
- Config `GATEWAY_BENCH_SHARD_ITEMS` (1-100000). Test `TestBenchAutoShardingSplitsLargeSuites`. Run: [2026-12-22_055040Z_gateway_b36d731](../HistoryTest/runs/2026-12-22_055040Z_gateway_b36d731/RUN.md).

## 2026-12-22 — Community hub obeys the master revocation list (CSH-18 reader)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/hub_revocations.go`: with `GATEWAY_HUB_REVOCATIONS_URL` and the pinned
  `GATEWAY_HUB_REVOCATIONS_KEY`, the hub polls the Private master's signed `GET /v1/hub/revocations` list
  (`GATEWAY_HUB_REVOCATIONS_POLL_SEC`, default 300), removes revoked items and publishers' listings, refuses new ones
  (403 `revoked`) and never learns them from federation members. Newer-only; last good list kept in
  `GATEWAY_HUB_DIR/revocations.json`. Cross-language vector `testdata/hub-authority-vector.json` from the master.
- Docs: community-hub.md section 12, nexus-fabric.md rows. Run: [2026-12-22_054241Z_hub_6be36ac](../HistoryTest/runs/2026-12-22_054241Z_hub_6be36ac/RUN.md).

## 2026-12-22 — Verified publisher badge on the community hub (CSH-17)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/hub_publishers.go`: contributor accounts (MFA, scope `contribute`) bind
  nexus-share publisher keys (`POST/GET /v1/contributor/publishers`, `DELETE /v1/contributor/publishers/{key}`,
  admin `GET/DELETE /v1/admin/contributors/publishers[/{key}]`); hub listings carry `verified` and
  `GET /v1/hub/listings?verified=true` filters on it. Bindings in `GATEWAY_HUB_DIR/publishers.json`.
- `p2pshare publisher-proof`: signs the bind challenge with a publisher key file.

## 2026-12-22 — Go node seeding and provider leases (CSH-16)

### Added
- `P2P-AI-Nodes/Go/sharestore`: block store with nexus-share's folder layout, CAR v1 import, dag-pb completeness walk,
  block exchange answers (HAVE/GET) and lease planning/signing within operator caps; vectors written by nexus-share
  (`testdata/`, byte-exact by `.gitattributes`).
- `P2P-AI-Nodes/Go/cmd/p2pshare`: `keygen`, `import`, `check`, `lease` (optionally posts to a gateway's
  `/v1/hub/leases`), `serve` (`POST /v1/share/exchange`, loopback by default). Page `docs/commands/p2pshare.md`;
  feature page section 10.

## 2026-12-22 — Community hub federation between trusted members (CSH-15)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/hub_federation.go`: `GATEWAY_HUB_FEDERATION=off|share|accept|both` (member,
  needs `GATEWAY_HUB=on`) and `GATEWAY_HUB_FEDERATION_HUB=off|on` (hub, hello feature `hub_v1`). Members send their
  own hub listings and active leases (`POST /v1/member/hub`), the hub verifies them and relays them as
  `fed_hub_listings` to accepting trusted members, which verify again and show them in `GET /v1/hub/listings` with
  `from`. Docs: feature page section 9, `docs/api/node-port.md`, `docs/configuration/nexus-fabric.md`.

### Changed
- `community_hub.go`: listings carry an origin; learned listings are memory only, never re-shared, and a local
  listing of the same manifest replaces a learned one.

## 2026-12-22 — Community sharing hub on the gateway (CSH-14) and Go reader of nexus-share records

### Added
- `P2P-AI-Gateways/Go/internal/gateway/community_hub.go` (`GATEWAY_HUB=on`, `GATEWAY_HUB_DIR`): `/v1/hub/listings`
  (list, search, one listing with the signed manifest text, uploader delete), `/v1/hub/listings/{cid}/leases`,
  `/v1/hub/leases`, `/v1/hub/manifests` (node sync). A listed `model` package queues the NBS-16 automatic Quick
  benchmark jobs when `GATEWAY_BENCH=on`. Feature page `docs/features/community-hub.md`.
- `P2P-AI-Nodes/Go/sharepkg`: Go reader of signed `nexus-share-v1` manifests and `nexus-share-lease-v1` leases
  (canonical text, Ed25519 and hybrid Ed25519 + ML-DSA-65, field rules, manifest CID), checked against vectors
  signed by nexus-engine's `nexus-share` tool (`testdata/`, kept byte-exact by `.gitattributes`).

## 2026-12-22 — embodiedpack: ENW-12 check pinned against NXDB (NXDB-58.W12)

### Added
- `P2P-AI-Nodes/Go/embodiedpack/enw12_vectors_test.go` + `testdata/enw12-irreversible-vectors.json` (copied from nexus-database): the Go irreversible-step check and NXDB's `body_pack::irreversible_skills` agree on 52 targets, a skills segment and malformed segments. NXDB now applies the same rule at pack import and on `nxdb serve --packs`. Run `HistoryTest/runs/2026-12-22_042755Z_embodiedpack-enw12_cbd03e2`.


## 2026-12-22 - NBS-18 benchmark verification

### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_verify.go`: sampled second-provider re-runs
  (`GATEWAY_BENCH_VERIFY_PERMILLE`, crypto/rand), item-by-item tolerance (`GATEWAY_BENCH_VERIFY_TOLERANCE`, default
  950), tie-breaks, `corrected` / `needs_attention`, calibration jobs (`POST /v1/bench/calibrations`), strikes and
  quarantine (`GATEWAY_BENCH_MAX_STRIKES`, default 3), credits per verified shard, routes
  `GET /v1/bench/providers/me`, `GET /v1/bench/providers`, `POST /v1/bench/providers/{key}/reinstate`. Job states
  `verifying`, `done`, `needs_attention`; job view `verification`.
- `p2pbench`: runs the lease's `item_shard` / `item_shards` and uploads when the lease says `upload_required`.
- `scripts/real/nbs_provider_e2e.sh`: two real providers, verification on, both credited.

### Fixed
- `internal/dht/server.go`: port conversions are range-checked before narrowing (gosec G115 flagged them on main).

### Changed
- Random assignment no longer offers a re-run to a key that already ran that slice.
- Docs: benchmark-queue feature page, nexus-fabric config, gateway API, p2pbench command, roadmap row NBS-18 built.

## 2026-12-22 - Person-first machine leases on coordinator queues (SHP-N5)

### Added
- `coord_priority.go`: priority classes Human > Agent > Automation on coordinator queue tickets (human only for
  admin-listed key ids), immediate human take-over that sends lower-class holders back to waiting, emergency
  disconnect and resume, read-only resource watchers (long poll on a version, classes and counts only), and
  `PATCH /v1/admin/coord/resources/{id}`. Options, pause and classes persist in `GATEWAY_COORD_QUEUES_FILE`.
  Idea from Sheprd (Apache-2.0, concepts only). Docs: `docs/features/coordinator-queues.md`, `docs/api/gateway.md`.

## 2026-12-21 - NR-14/NR-15 PC PASS recorded; fit-card key-id doc fix

### Verified (PC, owner's Windows machine)
- NR-14 (engine-routing shadow + replay): PASS. Gateway + 2 Go nodes on loopback, CPU Ollama, 60 mixed requests ×2;
  shadow would reroute the first node in 11/12 of 60; trace carries no prompt/model/node names; `engine-replay` cuts
  the modelled p95 5240 → 2577 ms; verdict keep thresholds. Caveat: 58/60 light, so the heavy threshold is not yet
  exercised. Status in `docs/restructure/NEXUS-NODES-RESTRUCTURE.md` set to done.
- NR-15 (route on measured fit cards): PASS. Nodes start on their signed card (`source: signed`) and both move to
  `measured` after samples.

### Fixed
- `docs/features/fit-card-routing.md`: corrected the `GATEWAY_FIT_CARD_KEYS` setup note. `nexus-fit --verify-card`
  prints only the signer's **key id** (a 16-hex SHA-256 fingerprint of the public key), not the 64-hex public key;
  the public key is the `public_key` field in the card's signature object. (Coordinator PC finding.)

### Notes
- Recorded two PC observations in the NR restructure doc: (1) the gateway already measures decode rate from a node's
  `eval_duration` (`genStats`), so the NEXUS-lane under-rating was a runtime bug fixed engine-side (runtime now emits
  `eval_duration`) with no gateway change; (2) a `no_capacity` (503) on a second concurrent request to a busy
  `nexus/` model is the expected per-node `max_concurrent_jobs` fail-closed capacity signal (CWE-770 / NIST SC-5),
  not a bug.

## 2026-12-21 - Mainline DHT (BEP-5) UDP transport, bootstrap and iterative lookup (P01/P06 follow-up)
### Added
- New files in `P2P-AI-Gateways/Go/internal/dht` that turn the #754 foundation into a working node — the socket
  transport the codec change left as a follow-up, built by **reusing the existing hardened layer with no new P2P
  dependency** (coordinator decision 2026-12-21; libp2p/iroh rejected). `server.go` — a UDP socket with a
  transaction-matched request/response layer (`Ping`/`FindNode`/`GetPeers`), `Bootstrap` (seed the routing table
  from configured bootstrap nodes), and a bounded responder that answers `ping`/`find_node`/`get_peers`/
  `announce_peer`. `lookup.go` — α-parallel iterative Kademlia `FindNodeIterative`/`GetPeersIterative`, bounded in
  rounds, total queries and candidate-set size. `token.go` — the `announce_peer` token as a rotating
  HMAC-SHA256 bound to the requester IP (constant-time verify). `peerstore.go` — a bounded, TTL-expiring
  info-hash → announced-peer store. Standard library only; no new dependency.
- Docs: [features/dht-transport.md](features/dht-transport.md). Evidence:
  `HistoryTest/runs/2026-12-21_104145Z_gateway_a4c1042/` (29 unit + loopback end-to-end tests; `go test -race`/`go vet`/gofmt(go1.27.5) clean).
## 2026-12-21 - Real cached_tokens on the OpenAI Responses dialect (NR-9)
### Changed
- The OpenAI Responses non-stream body and streamed final event now report the serving node's real prefix-cache
  hit count in `usage.input_tokens_details.cached_tokens`, instead of a hard-coded `0`. The value is read from the
  node's `prompt_cache_hit_tokens` (emitted by the NEXUS native runtime, NR-9), range-checked and clamped to the
  prompt-token count; a node that does not send the field (e.g. upstream Ollama) yields `0` — honest "not
  measured", never fabricated. Wired for direct HTTP nodes (stream + non-stream) and attached nodes (the
  reassembled final event carries the field through). The distributed head-driver path reports `0` (it has no
  single prefix-cache-hit notion).
### Verified
- `go test ./internal/gateway/` (incl. `TestResponsesCachedTokensEndToEnd`, `TestCachedPromptTokensClamp`) and the
  full `go test -race ./internal/gateway/` (228 s) pass under go1.27.5; 1.27.5 gofmt + `go vet` clean.
## 2026-12-21 — Federation members co-sign paid jobs (NSR-33f)
### Added
- Gateway `pay_federation.go` and `GATEWAY_PAY_FEDERATION_PAYOUT` (`operator` default, `member`): in member mode a
  hub announces `pay_attest_v1`, members that advertise `pay_attest` get the paid job's nonce in `fed_infer` and sign
  their answer with their federation key; the hub verifies it and owes the price to `fed-<member id>` (fee stays with
  the hub). Options and the choice are written down in the plan (NSR-33f).

## 2026-12-21 — Client budget header for prepaid sessions (NSR-30)
### Added
- Gateway `pay_session.go`: session jobs honour `X-P2P-Budget: max=<micro_usd>[;day=..;chains=..]`, the client's
  per-request cap (9Router sends it from its Network Wallet). A job priced above `max` answers 402
  `budget_exceeded` before anything is drawn; a malformed header answers 400.

## 2026-12-21 — Payouts marked paid, prepaid pay sessions, co-signing across replicas (NSR-33c/d/e)
### Added
- Gateway `pay_paid.go`: `POST /v1/p2p/pay/payouts/paid` (admin) records a payout made to a contributor as a signed
  `payout_paid` ledger line (`"NEXUS-PAY-PAID-v1\0"`); `GET /v1/p2p/pay/payouts/paid` lists payment records (own key,
  admins all). Payout totals gain `paid_micro_usd`, `outstanding_micro_usd` and `payments`.
- Gateway `pay_session.go`: prepaid pay sessions. `POST /v1/p2p/pay/sessions` (402 quote for the deposit, one
  settle), chat with `X-P2P-Pay: session` + `X-P2P-Pay-Session` drawn from the balance without a chain call
  (`X-P2P-Pay-Session-Balance`), `GET /v1/p2p/pay/sessions`, `POST /v1/p2p/pay/sessions/{id}/close` and an expiry
  sweep that write `session_close` plus a scaled `refund_due` receipt. Records signed under `"NEXUS-PAY-SESSION-v1\0"`.
- Replica relay adverts carry `attest_key` for `job_attest_v1` nodes; failover node sessions ask relayed nodes for
  their co-signature.
### Changed
- Paid jobs on nodes attached to another replica are now co-signed (relay and failover node sessions); before they
  paid the operator. The replica writing the served record re-verifies the node signature and its peer binding.
- `pay_settle.go` settlement step factored into `paySettle` (shared by paid jobs and session deposits);
  `pay_quotes.go` quote pricing split into `priceOf` + `signQuote`. No behaviour change for paid jobs.

## 2026-12-21 - Benchmark scheduler: random assignment, signed adverts, automatic Quick jobs (NBS-16)
### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_sched.go`: `GATEWAY_BENCH_ASSIGN=random` (default) offers each queued
  shard, in queue order, to one capable active provider drawn with crypto/rand (90 s offers, lapsed offers redrawn
  without that provider, the submitter never drawn); `fifo` keeps first-come. `POST/GET /v1/bench/adverts`: signed
  capability adverts (Ed25519, `NEXUS-BENCH-ADVERT-v1`, at most 24 h) that bound claims, bind the lease to the node
  key (logged as `node`) and make an uploaded record acceptable only if signed with that key for the job's model;
  `GATEWAY_BENCH_ADVERTS=required`. `POST /v1/bench/auto` (full admin): automatic Quick jobs for a catalog item,
  ordered by `posted_at`, owned by the publisher's key, needs derived from the model size. Claims take `caps.slots`.
- `p2pbench --advert-key` (nexus-bench `bench-ed25519.pk8`): signs and posts adverts before claiming, claims with one
  slot, gives back leases bound to another key. Shared vector `testdata/bench-advert-vector.json` in both modules.
- `scripts/real/nbs_provider_e2e.sh` now runs with adverts required and random assignment, and checks automatic Quick
  jobs and the lease-to-record key binding. Evidence:
  [`HistoryTest/runs/2026-12-21_120243Z_bench_6abb33e`](../HistoryTest/runs/2026-12-21_120243Z_bench_6abb33e/RUN.md),
  race tests [`HistoryTest/runs/2026-12-21_115607Z_gateway_6abb33e`](../HistoryTest/runs/2026-12-21_115607Z_gateway_6abb33e/RUN.md).
## 2026-12-21 — Node co-signed paid jobs and contributor payout split (NSR-33b)
### Added
- Node (`P2P-AI-Nodes/Go/internal/node/job_attest.go`): lists `job_attest_v1`; when a signed `run_inference` carries
  `attest_nonce` it signs the `completed` event (`node_attest`) with its identity key. NODE-SPEC 3.3 "Job attestation".
- Gateway (`internal/gateway/pay_served.go`): per paid job nonce sent only to attached `job_attest_v1` nodes on this
  replica; node signature verified with the session key; co-signed `"kind":"served"` ledger records signed under
  `NEXUS-PAY-SERVED-v1`; payout split (price to the node's contributor, fee to the operator; not co-signed -> operator);
  `GET /v1/p2p/pay/payouts`. Docs: [paid-jobs.md](features/paid-jobs.md), [api/gateway.md](api/gateway.md).
- Test evidence: gateway [HistoryTest/runs/2026-12-21_115120Z_gateway_7197867](../HistoryTest/runs/2026-12-21_115120Z_gateway_7197867/RUN.md), node [HistoryTest/runs/2026-12-21_114758Z_node-go_7197867](../HistoryTest/runs/2026-12-21_114758Z_node-go_7197867/RUN.md) + [HistoryTest/runs/2026-12-21_114943Z_node-go_7197867](../HistoryTest/runs/2026-12-21_114943Z_node-go_7197867/RUN.md).

## 2026-12-21 - Benchmark provider client p2pbench (NBS-17)
### Added
- `P2P-AI-Nodes/Go/cmd/p2pbench` + `internal/benchprov`: opt-in provider that measures free disk (above a floor) and
  available RAM, claims the oldest fitting shard, re-checks its needs locally, runs the operator's runner in a
  workspace deleted after every job (and swept at start after a crash), keeps the lease alive (a lost lease stops the
  runner), and submits the result digest; `--upload` sends the result record, `--keep-dir` is the only way to keep
  anything. Command page [commands/p2pbench.md](commands/p2pbench.md).
- Gateway: `GATEWAY_BENCH_RESULTS_DIR` keeps uploaded result records (≤ 1 MiB, content-addressed) and
  `GET /v1/bench/jobs/{id}/shards/{n}/result` serves them to the job's owner.
- `internal/node.AvailableRAM`.
## 2026-12-21 — Exchange prices for paid quotes in non-pegged tokens (NSR-37)
### Added
- `P2P-AI-Gateways/Go/internal/gateway/pay_prices.go`: price list entries with `"usd_pegged": false` take a
  `price_feed` (1-6 tickers from the 12 PAY-registry exchanges, `min_sources`, `max_spread_bps`, `max_age_s`;
  top-level `price_refresh_s`). A background refresher reads the public tickers; quotes use the median of fresh
  answers, round the amount up and show the rate in `extra.usdPrice` / `extra.priceSources`. Stale or split feeds
  drop the option; with no option left the quote routes answer 503 `pay_price_unavailable`.
- Exchange host allow-list documented in [files/pay-price-exchanges.md](files/pay-price-exchanges.md); recorded
  ticker answers in `internal/gateway/testdata/pay-prices/`.
### Changed
- Price lists no longer refuse every non-pegged asset: they refuse one only when it has no `price_feed`.
  Docs: [pay-quotes.md](features/pay-quotes.md), [gateway-compose.md](configuration/gateway-compose.md).
- Test evidence: [HistoryTest/runs/2026-12-21_112656Z_gateway_14c1e23](../HistoryTest/runs/2026-12-21_112656Z_gateway_14c1e23/RUN.md) (22 packages pass, `-race`), live read [HistoryTest/runs/2026-12-21_113202Z_gateway_14c1e23](../HistoryTest/runs/2026-12-21_113202Z_gateway_14c1e23/RUN.md)
  (10 of 12 exchanges answer; Binance 451 / Bybit 403 refuse the cloud host's location).

## 2026-12-21 - Durable first-in-first-out benchmark queue (NBS-15)
### Added
- `P2P-AI-Gateways/Go/internal/gateway/bench_queue.go`: with `GATEWAY_BENCH=on` (off by default) the gateway keeps a
  benchmark job queue (`/v1/bench/jobs`, `/v1/bench/claim`, `/v1/bench/leases/{heartbeat,release,submit}`,
  `/v1/bench/queue`). Strict order by receipt time (or the model's catalog posting time for automatic jobs), signed
  submission receipts, idempotent job ids, resource-fit claims (disk, RAM, VRAM, modality), a submitter never gets its
  own job, released or expired shards keep their original place, per-key caps that never reorder, position and ETA.
- `GATEWAY_BENCH_QUEUE_FILE` / `GATEWAY_BENCH_KEY_FILE`: append-only log, fsynced per change, hash-chained and signed
  per line, replayed at start; a damaged file fails closed (503). Also `GATEWAY_BENCH_MAX_JOBS_PER_KEY`,
  `GATEWAY_BENCH_LEASE_SEC`.
- Docs: [features/benchmark-queue.md](features/benchmark-queue.md), configuration rows in
  [configuration/nexus-fabric.md](configuration/nexus-fabric.md); tests `bench_queue_test.go`.
## 2026-12-21 — Solana pay quotes carry what an x402 SVM payment needs (NSR-36)
### Added
- Price list Solana entries need `fee_payer` (facilitator sponsor) and `token_program` (`spl-token` | `token-2022`);
  the quote's Solana option carries `extra.feePayer`, `extra.tokenProgram`, `extra.decimals` and `extra.memo`
  (= quote id). Both keys are refused on non-Solana entries. Docs: [pay-quotes.md](features/pay-quotes.md).

## 2026-12-21 - A2A push notifications behind an SSRF guard (A2A-4b)
### Added
- `P2P-AI-Gateways/Go/internal/gateway/a2a_push.go`: with `GATEWAY_A2A_PUSH=true` (off by default, needs
  `GATEWAY_A2A` and `GATEWAY_A2A_PUSH_HOSTS`) A2A clients can register webhooks for their own tasks
  (`Create/Get/List/DeleteTaskPushNotificationConfig`, `POST|GET /a2a/rest/tasks/{id}/pushNotificationConfigs[/{configId}]`,
  or `configuration.taskPushNotificationConfig` on a new `SendMessage`). Every state change is POSTed as the same
  `StreamResponse` objects `SubscribeToTask` streams, with `X-A2A-Notification-Token` and an optional Bearer credential.
  The Agent Card reports `pushNotifications: true` only when on.
- Guard: listed hosts only, https on port 443, connect-time check of the resolved address (no private, loopback,
  link-local, CGNAT, documentation, NAT64 or 6to4/Teredo addresses), no environment proxy, no redirects; at most
  4 configs per task, 256 in all, 8 deliveries at a time; secrets never returned or logged.
- Tests: `a2a_push_test.go` (config checks, address guard incl. the real dialer refusing loopback, hostile URLs and
  headers, owner-only access, both bindings, end-to-end delivery to a local TLS webhook).
- Docs: [features/a2a-server.md](features/a2a-server.md#push-notifications-a2a-4b), API and configuration rows.
  Evidence: [Go job replay](../HistoryTest/runs/2026-12-21_100905Z_gateway_af028fa/RUN.md) (gofmt, vet, `go test -race ./...`, govulncheck: pass),
  [docs job replay](../HistoryTest/runs/2026-12-21_101351Z_docs_4486acd/RUN.md) (pass).

## 2026-12-21 - Plan: omasheet concepts (OMS)
### Added
- [roadmap/OMASHEET-CONCEPTS.md](roadmap/OMASHEET-CONCEPTS.md): this repo's rows of the omasheet concepts plan (ideas from omasheet, MIT, no code copied); full
  plan in nexus-engine `docs/roadmap/OMASHEET-CONCEPTS-PLAN.md`, shared `.nxs` format OMS-X1.

## 2026-12-21 - Plan: Sheprd concepts, personal fleet rows (SHP-N)
### Added
- [roadmap/SHEPRD-CONCEPTS-PLAN.md](roadmap/SHEPRD-CONCEPTS-PLAN.md): brainstorm of the Sheprd agent workspace
  (Apache-2.0; concepts only, no code copied). Section 4.7 lists this repository's rows SHP-N1..N15 ("one workspace,
  every machine"), each mapped to what the gateway already has (NAT traversal, reach rendezvous, turn relay, shared
  leases, coordinator queues, node workspace sync, sandbox sessions, remote hands). Docs only.

## 2026-12-21 - Mainline DHT (BEP-5) codec and routing table (P01/P06 tier-1 foundation)
### Added
- New Go package `P2P-AI-Gateways/Go/internal/dht`: a dependency-free, transport-independent foundation for real
  decentralized discovery (the audit's P01/P06 tier-1 gap, #1–#4). `bencode.go` — a bounded, fail-closed bencode
  codec (size/depth/element caps, overflow-checked lengths, strict canonical form). `node.go` — 160-bit `NodeID`,
  XOR distance, and compact node/peer contact parsing. `routing_table.go` — a size-bounded Kademlia k-bucket
  (K=8) routing table with `Closest`. `krpc.go` — the KRPC message layer (ping, find_node, get_peers,
  announce_peer, plus response and error), built and parsed over bencode. Standard library only; no new
  dependency. The UDP socket / bootstrap / iterative-lookup transport is a follow-up (pending the owner's
  reuse-`nexus-swarm`-vs-new-dependency decision).
- Docs: [features/dht-bep5-codec.md](features/dht-bep5-codec.md). Evidence:
  `HistoryTest/runs/2026-12-21_084608Z_gateway_f1ccb8e/` (14 unit tests; `go build`/`go vet`/gofmt clean).

## 2026-12-21 - Plan: network benchmark scoring (NBS)
### Added
- [roadmap/NETWORK-BENCHMARK-SCORING.md](roadmap/NETWORK-BENCHMARK-SCORING.md): this repository's rows of the network
  benchmark scoring plan (queue, scheduler, provider client, verification, federation; full plan: nexus-engine
  `docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md`). Docs only.

## 2026-12-21 - Real measured diagnostics benchmark (P09 truth fix)
### Fixed
- **The public diagnostics benchmark was fabricated.** `GET /v1/p2p/diagnostics/public` computed
  `predicted_colibri_moe_tok_per_sec` from a hard-coded fantasy peer (20 GB VRAM at **800 GB/s**, 64 GB RAM at
  38.1 GB/s) at `fullstack_uacl_and_mesh_api.go` and published it as if measured — the same invented number on every
  machine. It now publishes a figure derived from **this node's measured memory bandwidth and size**, with explicit
  provenance so a peer can tell a measurement from an unknown.
### Added
- `P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go`: measures effective memory bandwidth with a bounded,
  run-at-most-once in-process streaming micro-benchmark and reads RAM size from `/proc/meminfo` (Linux). VRAM and
  NVMe are reported **absent/unmeasured** — nothing is fabricated. `predictFromMeasured` serves the hot tier from
  RAM on a GPU-less node instead of applying a fake VRAM floor. The feed gains `measured_ram_gb`,
  `measured_ram_bw_gbs`, `ram_size_measured`, `ram_bandwidth_measured`, `vram_present`, `nvme_measured`,
  `measurement_basis` and `measured_at_unix`. Standard library only, no new dependency.
- Docs: [features/diagnostics-measured-benchmark.md](features/diagnostics-measured-benchmark.md). Evidence:
  `HistoryTest/runs/2026-12-21_073936Z_gateway_7989aff/` (6 unit tests; full `go test -race ./internal/gateway/`
  237 s ok; gofmt/vet/build clean).

## 2026-12-21 - Plan: community sharing hub (CSH)
### Added
- [roadmap/COMMUNITY-SHARING-HUB.md](roadmap/COMMUNITY-SHARING-HUB.md): this repository's rows of the decentralized
  community sharing hub plan (full plan: nexus-engine `docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md`). Docs only.

## 2026-12-21 - A2A federation agent directory (A2A-4a, opt-in)
### Added
- `P2P-AI-Gateways/Go/internal/gateway/a2a_directory.go`: with `GATEWAY_A2A_DIRECTORY=true` (off by default, needs
  `GATEWAY_A2A`) a federation hub keeps the A2A cards its approved `trusted` members publish over the member link
  (`POST /v1/member/a2a`, hello feature `a2a_dir_v1`) and serves them at `GET /a2a/directory`, signed with the hub's
  own card key (JWS EdDSA over RFC 8785), valid one hour, API key required. Members publish on join and retry on
  heartbeats until the hub accepts. Admin page row, API rows (gateway.md, node-port.md), config row, guide section
  in [features/a2a-server.md](features/a2a-server.md#federation-agent-directory-a2a-4a).
- Status rows: A2A-2 (`nexus a2a`) and A2A-3 (IDE dispatch) built, in
  [features/a2a-protocol-support.md](features/a2a-protocol-support.md).
### Security
- See `SECURITY-LOG.md` (2026-12-21, A2A federation directory). Runs: [Go job](../HistoryTest/runs/2026-12-21_043013Z_gateway_ffdadd6/RUN.md)
  (gofmt, vet, `go test -race ./...` all ok, govulncheck no vulnerabilities; 3 new tests), [docs job](../HistoryTest/runs/2026-12-21_043509Z_docs_ffdadd6/RUN.md).

## 2026-12-21 - A2A 1.0 server on the Go gateway (A2A-1, opt-in)
### Added
- `P2P-AI-Gateways/Go/internal/gateway/a2a.go`, `a2a_rest.go`: with `GATEWAY_A2A=true` (off by default) the gateway
  answers as an Agent2Agent 1.0 agent in front of agent runs: a signed Agent Card at `/.well-known/agent-card.json`
  (JWS EdDSA over the RFC 8785 canonical card, key set at `/a2a/jwks.json`), the JSON-RPC binding at `/a2a/v1` and
  the HTTP+JSON binding under `/a2a/rest`. A task is a run (same id); a write waiting for approval is
  `TASK_STATE_INPUT_REQUIRED`, answered with a data part bound to the arguments' SHA-256; streaming and
  subscribe use SSE. Push notifications, the extended card, gRPC, file URLs and A2A 0.3 are not offered.
- Settings `GATEWAY_A2A`, `GATEWAY_A2A_PUBLIC_URL`, `GATEWAY_A2A_KEY_FILE`, `GATEWAY_A2A_NAME`,
  `GATEWAY_A2A_DEFAULT_MODEL`, `GATEWAY_A2A_DEFAULT_PROJECT`, `GATEWAY_A2A_BLOCK_S` (also on the admin page). Start
  fails without agent runs, an https public URL and a separate card key, or with `GATEWAY_NODE_TRUST=public`.
- Docs: [features/a2a-server.md](features/a2a-server.md), design record and owner decisions D1-D8
  [features/a2a-protocol-support.md](features/a2a-protocol-support.md), API rows in [api/gateway.md](api/gateway.md),
  settings in [configuration/gateway-compose.md](configuration/gateway-compose.md). 9 tests in `a2a_test.go`.
  Evidence: [A2A tests](../HistoryTest/runs/2026-12-21_034330Z_gateway_8be47e1/RUN.md),
  [Go job replay](../HistoryTest/runs/2026-12-21_034417Z_gateway_8be47e1/RUN.md).
## 2026-12-20 - NR-7/NR-8 dual-engine PC findings: parity gate thinking models, native VRAM sizing, Windows VRAM
### Added
- `scripts/nexus_parity_gate.py` `run --think {auto,off,on}` (default `auto`, unchanged behaviour). A thinking
  model (Qwen3.x etc.) emits only `<think>…` inside the 32-token greedy window, so it scored 0/7; `--think off`
  disables reasoning on **both** engines so the model is graded on its answer, keeping the comparison
  apples-to-apples. Recorded as `think` in the result. A runtime that ignores the flag and still prefixes an
  (empty) `<think>…</think>` block is handled too: under `--think off` the gate strips a single leading think block
  from each answer before comparing (PC recheck found the native runtime does exactly this). 5 new tests.
### Changed
- `P2P-AI-Nodes/Go/internal/node/native_lane.go`: native models now report their container byte size as
  `vram_bytes` in capabilities instead of `0`. The gateway's by-name fallback (`ModelVRAMGB`) returns a flat 4 GB
  for a `nexus/` name with no parameter count, so a 1.9 GB container was sized at 4 GB; the real size fixes the
  dual-engine ledger estimate. Unknown size still sends `0` (gateway estimates).
- `P2P-AI-Nodes/Go/internal/node/gpu.go`: the Windows WMI fallback (`WMIArgs`/`ParseWMI`) now reads the true
  64-bit VRAM from the registry (`HardwareInformation.qwMemorySize`) and prefers it over the 32-bit `AdapterRAM`
  (capped at ~4 GiB — it reported an RX 7900 XT 20 GB and an RX 580 8 GB both as 4 GB). Each controller is mapped
  to its class key via `Enum\<PNPDeviceID>\Driver` → `Control\Class\{…}\000N` (a `MatchingDeviceId` prefix match
  fails because `SUBSYS` is spliced into the ID — PC recheck read the 7900 XT but not the RX 580; the
  Enum→Driver→Class mapping reads both). The adapter list still comes only from `Win32_VideoController` (no phantom
  devices); any OS VRAM figure is bounded to 2048 GiB. 2 parser tests; the live registry read is PC-verified.
- `docs/features/dual-engine-slot-split.md`: corrected the discovery-ledger text — a saturated engine with no
  eligible node returns a **retryable 503 `no_capacity`** at once (the bounded `failover_wait` applies only after a
  node *fault*, to an already-full alternate), matching the PC run; added that `max_concurrent_jobs` (default 2)
  caps the split at 1/1 and must be raised for a larger split.
### Notes
- A first PC recheck validated the approach and found two gaps now fixed here (the `MatchingDeviceId` prefix map
  missed the RX 580; the runtime ignores `think:false`). Remaining PC-only follow-ups: re-confirm the RX 580 now
  reads 8 GB via the Enum→Driver→Class map, and a tool-call parity re-run with an instruct model (the coder model
  writes bare JSON without `<tool_call>` tags; the native runtime's Qwen3.5 tool-call parsing is a separate
  runtime-side item relayed to that owner). Evidence:
  [node-go run](../HistoryTest/runs/2026-12-20_224900Z_node-go_d7acb37/RUN.md) and
  [parity-gate run](../HistoryTest/runs/2026-12-20_224839Z_toolkits_d7acb37/RUN.md) (both at the
  recheck head). See
  [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--nr-7nr-8-parity-gate-and-gpu-vram-reporting).
## 2026-12-20 - Split-brain reconcile for decentralized ↔ centralized discovery
### Added
- `P2P-AI-Gateways/Go/internal/gateway/split_brain_reconcile.go`: `Reconcile(mesh, central)` deterministically
  merges the two discovery views back into one after a partition heals (roadmap *P06 / E12 Split-Brain-Recovery /
  Split-Brain-Reconcile*, both were MISSING). Disjoint ids are unioned; a both-sides id heals to the higher
  advertisement sequence; an agreed same-version record is kept once; a **same-version content divergence** or a
  **public-key change for the same id** is reported as a conflict and kept OUT of the merged view (fail-closed,
  never silently guessed). Pure function (no I/O), stably sorted by id so two gateways reach the same merged view;
  every field bounded/validated, views capped at 100k. CWE-345/20/400/770/190/200/1333; NIST AC-3; CISA
  Secure-by-Design. No new dependency (stdlib `sort`/`strings`).
- `docs/features/split-brain-reconcile.md`: feature page (rules table, flow diagram, threat model, usage, limits,
  test evidence).
### Notes
- Resolution layer only: collecting the two views over a transport and acting on the merged result / surfacing
  conflicts to an operator is a tracked follow-up. Records are assumed already signature-verified by the
  discovery-advert layer; reconcile adds the cross-view consistency check. Evidence:
  [HistoryTest run](../HistoryTest/runs/2026-12-20_221627Z_gateway_39d85fe/RUN.md) (11 tests pass under go1.27.5, `-race`). See
  [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--split-brain-reconcile-for-discovery).
## 2026-12-20 - Mutual opt-in handshake for decentralized ↔ centralized discovery
### Added
- `P2P-AI-Gateways/Go/internal/gateway/mutual_optin_handshake.go`: a real cryptographic mutual opt-in handshake
  for the discovery boundary. Each side publishes a **signed** `OptInOffer` (Ed25519 over domain-separated
  canonical bytes, 16-byte nonce, issued/expires window); `VerifySignedOptInOffer` checks shape, an optional
  peer-key pin (constant-time), freshness and the signature fail-closed; `NegotiateMutualOptIn` returns the
  effective `MutualDiscoveryPolicy` as the **intersection** of the local and peer offers, so a cross-boundary tier
  is enabled only when *both* signed offers permit it. `OptInReplayGuard` bounds replays; `GenerateOptInNonce`
  makes CSPRNG nonces. This replaces the local AND-of-four-booleans that let one side declare a "mutual"
  relationship by itself (audit: *P06 / E12 Mutual-OptIn-Handshake* was a STUB). The negotiated policy feeds the
  existing `ResolveFailsafeDiscoveryChain` / `EscalateDiscovery` unchanged. CWE-347/290/345/294/324/613/20/1333/
  400/770/330/200; FIPS 186-5; NIST SC-13/IA-7/SC-12/AC-3. No new dependency (stdlib `crypto/ed25519`,
  `crypto/rand`, `crypto/subtle`, `encoding/hex`).
- `docs/features/mutual-optin-handshake.md`: feature page (flow diagram, threat-model table, usage, limitations,
  test evidence).
### Notes
- Mechanism only: exchanging offers over a concrete transport and wiring the live mesh-discovery API
  (`fullstack_uacl_and_mesh_api.go`) to negotiate instead of building a local policy is a tracked follow-up, kept
  out of this change so the shared API file is untouched. Evidence:
  [HistoryTest run](../HistoryTest/runs/2026-12-20_220057Z_gateway_37f7db5/RUN.md) (12 handshake tests pass under go1.27.5, `-race`). See
  [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--mutual-opt-in-handshake-for-discovery).

## 2026-12-20 - Real probe + escalation for the 5-tier failsafe discovery chain
### Added
- `P2P-AI-Gateways/Go/internal/gateway/decentralized_discovery_escalation.go`: `EscalateDiscovery` walks the
  mutual-opt-in-permitted discovery tiers in decentralized-first order and selects the first tier whose injected
  liveness **probe** reports it reachable. This replaces the placeholder in the mesh-discovery API, which declared
  every tier available with a hard-coded `map[DiscoveryTier]bool{...: true}` and never probed or escalated anything
  (audit: *5-Tier-Failsafe-Escalation* was a STUB). Fully bounded (per-tier timeout + overall deadline, sequential
  probes, ≤5 tiers) and fail-closed: a tier with no probe, or a probe that errors / times out / panics, counts as
  unavailable, and a forbidden tier is never reached because the walk reuses `ResolveFailsafeDiscoveryChain`
  (CWE-285/862/400/770/835/248/200; NIST AC-3, SI-13). `StaticProbe` helper for known-liveness tiers and tests. No
  new dependency (stdlib `context`/`time` only).
- `docs/features/failsafe-discovery-escalation.md`: feature page (flow diagram, threat-model table, usage,
  limitations, test evidence).
### Notes
- Mechanism only: the concrete transport probes (DHT/mDNS/STUN) are separate/larger work (P01); wiring the API call
  site to use `EscalateDiscovery` is a one-line follow-up kept out of this change to avoid touching the shared mesh
  API file. Evidence:
  [HistoryTest run](../HistoryTest/runs/2026-12-20_210142Z_gateway_9f1de64/RUN.md) (11 escalation tests pass under
  go1.27.5, `-race`). See [SECURITY-LOG](SECURITY-LOG.md#2026-12-20--failsafe-discovery-probe--escalation-engine).

## 2026-12-20 - Gateway data files owner-only on Windows (ENW-PC-1 finding)
### Fixed
- **Windows file permissions (CWE-732)**: the PC check ENW-PC-1 found the embodied commons folder (`packs\`, `index.json`, `pk_*.json`) and `GATEWAY_STATE_FILE` inheriting the drive's access list (Authenticated Users: Modify). `os.MkdirAll(0o700)` and `os.CreateTemp` set no access list on Windows. `writeFileAtomic` (every gateway store: state file, commons, credits, projects, schedules and the rest) now creates its temporary file through `accounts.CreatePrivateTemp`, which gives a protected owner-only DACL at creation (POSIX: 0600, unchanged). The commons folder and `packs` get a protected owner-only DACL at every start (`accounts.RestrictDir`), repairing folders made by older builds.
### Added
- `accounts.CreatePrivateTemp`, `accounts.RestrictDir`, `accounts.CheckPrivateFile` (exported wrappers of the existing owner-only helpers); tests `TestWriteFileAtomicOwnerOnly`, `TestCommonsRepairsLooseFolder`, commons persistence test now reads the real mode/DACL.
- PC results 2026-12-20 on adb7893f3: ENW-PC-3 remote hands PASSED (UIA executor drove real Notepad; no action after the lease lapsed). ENW-PC-1 commons flow passed except this finding; the recheck on 6281009fe PASSED (folder repaired at first start, only the user and SYSTEM left on every file).
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-20_111653Z_gateway_fe6973e/RUN.md) (Windows vet, go vet, full accounts + gateway tests, pass).

## 2026-12-20 - Pay quotes carry the token's EIP-712 domain; shared receipt vector (NSR-32 support)
### Changed
- **Price lists**: EVM entries in `GATEWAY_PAY_QUOTES_FILE` now need `eip712_name` and `eip712_version` (the token's EIP-712 domain, e.g. USDC: `USD Coin` / `2`); quotes carry them in `accepts[].extra.name` / `.version` as x402 "exact" EVM payers expect. Price lists without them are refused at start (allow-listed characters only). Existing NSR-31 price lists must add the two keys.
### Added
- `testdata/pay-receipt-vector.json`: fixed NEXUS-PAY-RECEIPT-v1 vector (`TestPayReceiptSharedVector`, `UPDATE_VECTOR=1` rewrites it) used by 9Router's network wallet.
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-20_110719Z_gateway_adb7893/RUN.md) (14 pay tests pass, race) plus full Go CI job on go1.27.5, exit 0.

## 2026-12-20 - Paid chat jobs: x402 402 challenge, facilitator settlement, signed receipts (NSR-33)
### Added
- **Paid capacity on chat** (`pay_settle.go`, off unless `GATEWAY_PAY_FACILITATOR_URL` is set): `X-P2P-Pay: paid` gets HTTP 402 with a signed quote for that key and job; the retry with an x402 v2 `PAYMENT-SIGNATURE` is checked against the quote, verified and settled through the operator's x402 facilitator, then the job runs with its completion limit pinned to the quote. Answers carry `PAYMENT-RESPONSE` and a gateway-signed `X-P2P-Pay-Receipt` (`NEXUS-PAY-RECEIPT-v1`); receipts go to an fsync'd ledger (`GATEWAY_PAY_LEDGER_FILE`), a failed job adds a signed `refund_due` entry. `GET /v1/p2p/pay/receipts` lists a key's own receipts. Settings `GATEWAY_PAY_FACILITATOR_URL`, `GATEWAY_PAY_FACILITATOR_TOKEN_FILE`, `GATEWAY_PAY_LEDGER_FILE`. Free use is unchanged.
- Feature page `docs/features/paid-jobs.md`.
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-20_103613Z_gateway_d8dec17/RUN.md) (paid-job + quote tests, race) and full `go vet ./... && go test -race ./...` on go1.27.5, exit 0 (log in the run).

## 2026-12-20 - Windows CI gate: elevated-only skip and 8.3 temp path
### Fixed
- `scripts/test-all (windows-latest)` stopped at the skip gate on main (45a7fe00) with two required Windows tests skipped:
  - `p2psandbox.TestOpenLogFile` skipped because GitHub's temp folder is an 8.3 short path (`C:\Users\RUNNER~1\...`) that the log-path rule rightly refuses. The test now expands it to its long form (`GetLongPathNameW`) and runs.
  - `sandbox.TestJobCannotEndAProtectedRunner` can only prove its point from a standard account, and GitHub's runners are elevated administrators. A new `[windows-unelevated]` tag in `scripts/required-tests.txt` keeps it required on unelevated runs (the owner's PC batch) and not on elevated ones. `check_required_tests.py` gained `--elevated auto|yes|no`; detection that fails keeps the requirement.

## 2026-12-19 - CI: remove the unused, unpatched Pebble binary from Ubuntu-based images; Windows gate reads only reports
### Fixed
- `scripts/test-all.ps1` passes only `*.json` / `*.xml` reports to the skip gate, like `test-all.sh`. It also passed the `<report>.stderr` side files; an empty one stopped the gate with "empty report" on windows-latest (69cefdc4).
### Security
- `P2P-AI-Distributed/CPP/Dockerfile` (runtime-tests image), `deploy/Dockerfile.node.rust` and `deploy/Dockerfile.node.cpp` delete `/usr/bin/pebble` from the ubuntu:26.04 base. It is Canonical's Pebble service manager (not a dpkg package, built with Go 1.27.3), never used by these images, and it made the `Gateway + node compose smoke` trivy step fail with six fixable HIGH Go stdlib CVEs (fixed in Go 1.27.5).

## 2026-12-19 - Accept hybrid v2 (Ed25519 + ML-DSA-65) embodied packs in the Go reader (NTI-106)
### Added
- **`P2P-AI-Nodes/Go/embodiedpack`** now reads NEXUS hybrid v2 embodied packs that carry both an Ed25519 and an ML-DSA-65 (FIPS 204) signature, alongside v1 (Ed25519 only). The v2 envelope adds `pq_alg`, `pq_public_key`, `pq_signature`; both signatures must verify over the domain-separated message `NEXUS-HYBRID-SIG-V2\n…` (byte-identical to the Rust writer in nexus-engine `crates/nexus-pq-sign`). Envelope version is chosen by the count of `pq_*` fields present (0 ⇒ v1, 3 ⇒ v2, 1–2 ⇒ rejected). ML-DSA-65 is verified with the Go stdlib `crypto/mldsa` (pure/empty-context, wire-compatible with aws-lc-rs); hex field sizes are checked without regexp (Go RE2 repeat cap). Opt-in fail-closed PQ policy via `NEXUS_REQUIRE_PQ`. Adds an exported `SignHybrid` writer. `Parse` signature unchanged (Gateways module still compiles). Cross-library interop proven (a Rust-signed ML-DSA-65 vector verified by the Go reader). Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-19_200905Z_node-go_62922cb/RUN.md).

## 2026-12-19 - Confine UACL policy persist path to the gateway state directory (CWE-22)
### Security
- **`fullstack_uacl_and_mesh_api.go`**: a client-supplied `persist_file` on the UACL policy update route now passes through `confinePersistPath`, which resolves the candidate and requires it to stay within the gateway `StateFile` directory — rejecting absolute paths (`/etc/…`, `C:\…`) and any `..` segment, and requiring a `.json` target — in addition to the existing `..` rejection. Prevents an authenticated admin from pivoting the endpoint into writing files anywhere on disk (CWE-22, NIST AC-3/SC-28). Defense-in-depth on an opt-in, admin-gated path.
## 2026-12-19 - CI: main green again (Go 1.27.5 gofmt, skip gate per platform, Windows vectors, gitleaks)
### Fixed
- `P2P-AI-Nodes/Go/internal/egress/proxy_test.go` formatted with go1.27.5 gofmt (CI's `1.27.x`); 1.27.4 aligned one map literal differently, so `Go (P2P-AI-Nodes/Go)` was red. Use the real 1.27.5 binary (`$(GOTOOLCHAIN=go1.27.5 go env GOMODCACHE)/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/bin/gofmt`): bare `gofmt` does not switch toolchains.
- Skip gate (PRC-E-09): `scripts/required-tests.txt` lines can carry a platform tag (`[windows] <id>`); `check_required_tests.py --platform` (default: current OS). The 46 Windows-only ids are tagged, so `scripts/test-all (ubuntu-latest)` no longer fails with `NOT FOUND`. 7 new gate tests (31 total).
- CI `scripts/test-all` installs the hash-pinned `P2P-AI-Nodes/Python/requirements-gui.txt`, so the required tray/app-icon tests run instead of skipping for missing Pillow.
- `.gitattributes`: gateway `testdata/*-vector.json` kept LF, so `TestDualReceiptSharedVector` / `TestPayQuoteSharedVector` pass on `windows-latest` (CRLF checkout broke the byte compare).
- `.gitleaksignore`: one fingerprint for the public USDC-on-Base contract address in `pay_quotes_test.go` (commit 9a26ced3); see docs/files/gitleaks-config.md.

## 2026-12-19 - Gateway-signed x402 price quotes for paid network use (NSR-31)
### Added
- **`POST /v1/p2p/pay/quotes`, `GET /v1/p2p/pay/quote-key`** (`pay_quotes.go`, off unless `GATEWAY_PAY_QUOTES=on`): price one paid job and answer an x402 v2 `PaymentRequired` object with one `accepts` entry per configured chain (all 13 supported chains mapped to CAIP-2 ids; EVM, Solana, Sui address checks) and the Ed25519-signed quote (`NEXUS-PAY-QUOTE-v1`) in extension `nexus-quote`. Free (price 0) answers `{free:true}`. Settings `GATEWAY_PAY_QUOTES`, `GATEWAY_PAY_QUOTE_KEY_FILE`, `GATEWAY_PAY_QUOTES_FILE`, `GATEWAY_PAY_QUOTE_TTL`. Hooks for NSR-33: `writePaymentRequired` (HTTP 402 + `PAYMENT-REQUIRED` header) and one-time `takeQuote`.
- Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-19_125018Z_gateway_9a26ced/RUN.md) (pay-quote tests, race) plus full `go vet ./... && go test -race ./...` exit 0 (log in the run).
- Shared test vector `P2P-AI-Gateways/Go/internal/gateway/testdata/pay-quote-vector.json` for 9Router / Desktop clients; feature page `docs/features/pay-quotes.md`.

## 2026-12-19 - Verified dual-ledger receipts + network selection / 9Router plan (NSR)
### Security
- **`/v1/p2p/receipts` now verifies both Ed25519 signatures** over a versioned canonical string (`NEXUS-DUAL-RECEIPT-v1`), checks shape (receipt id, mode, chain, exchange, tx hash, 32-byte keys, distinct parties) and refuses replays with 409. Before, any API key could store a receipt whose signatures were only non-empty text. `GET /v1/p2p/ledger/dual` lists receipts to admin keys only; other keys get counts and the chain/exchange registry (`dual_ledger.go`, `dual_ledger_verify_test.go`).
### Added
- **Plan** `docs/features/network-selection-and-9router-plan.md` (NSR ids): one selection model for every client (tier, engine, route, trust, pool, peer, orchestration, budget), 9Router fork support (NSR-1 built in 9router-nexus), NEXUS Engine 9router tab kept separate, free/paid with Agent Passport allowance across all 13 chains, pooled small-device tiers, NEXUS Engine "which model" fixes, plus an audit of the `P2P-NEXT-PAY` code.

## 2026-12-19 - CI fixes proven by local replay; image and toolchain refresh; DCO exemptions file

GitHub Actions on `main` failed in the Linux test-all job, the Windows Go tests, the compose smoke check and the
component-stack trivy scan. Each cause was reproduced and fixed locally before this push.

### Fixed
- `scripts/test-all.sh` / `test-all.ps1`: `go test -json` stderr (`go: downloading ...`) is written to
  `<report>.stderr` instead of being mixed into the JSON report, which the summariser rejected as an unrecognised
  format. The tail of that file is printed when a module fails.
- `scripts/compose-smoke.py`: `--gateway` / `--web` default to `127.0.0.1:$P2P_GATEWAY_HOST_PORT` /
  `$P2P_WEB_HOST_PORT` (digits 1-65535 only, otherwise 8080/3000). CI starts the stack on free ports, so the smoke
  check probed the wrong ports and every check failed. New tests in `scripts/test_compose_smoke.py`.
- Windows timing flakes: `TestGatewayProbeOSCommand` timeout 15 s -> 60 s (cold Windows runner process start);
  `TestPullMovingLongerThanIdle` idle window 150 ms -> 500 ms (scheduler jitter). Both still test the same behaviour.
- `P2P-AI-Nodes/Go/internal/egress/proxy_test.go`: gofmt.

- `.github/workflows/ci-cd.yml` compose-smoke job: the legacy direct-mode smoke step now sets
  `COMPOSE_PROFILES=direct-ollama` next to `COMPOSE_FILE`. The smoke's own `docker compose up web` and
  `restart gateway` calls ran without the profile, so compose refused the project ("gateway depends on undefined
  service ollama") and 4 of 23 checks failed. This was hidden behind the port bug above and only showed in the local
  replay. `docs/commands/compose-smoke.md` examples updated.
- `scripts/p2p.py docker-p2p --no-pull`: Ollama 0.40+ on Linux stores `manifests-v2/.../<tag>` as a link into
  `blobs/`, which the copy refused as a symbolic link, so `--no-pull` failed with any recent Linux Ollama. Such a link
  is now followed only into `blobs/sha256-<hex>`, with the manifest's bytes checked against that name. Two new tests
  in `scripts/test_p2p_runner.py` (link followed; link outside `blobs/` still refused).

### Changed
- Go toolchain `go1.27.5` in the Nodes, Gateways and Clients modules; `golang.org/x/net` v0.64.0.
- Every Dockerfile base-image digest re-pinned to the current upstream image (golang 1.27.5, alpine, debian,
  ubuntu 26.04/24.04, node 22/26, python 3.13). Not refreshed in this change (registry rate limit):
  `node:22-bookworm-slim`, `rust:1.93-bookworm`, `ubi9-minimal`.
- APT snapshot pin 20261109T000000Z -> 20261218T000000Z in all 45 Dockerfiles
  (`scripts/check-dockerfile-pins.py --bump-snapshot`, 0 violations).
- `RUN apk upgrade --no-cache` after `FROM alpine:3.24` in `deploy/Dockerfile.gateway`, `Dockerfile.gateway.go` and
  `Dockerfile.ingress` (the alpine:3.24 digest has not moved, so its busybox/OpenSSL fixes only arrive this way).
- `deploy/Dockerfile.node`, `deploy/Dockerfile.punch-python`: pip is uninstalled after the hash-locked install (as
  `Dockerfile.node.python` already did); its vendored urllib3/msgpack/pkg_resources had fixable HIGH findings.
- `P2P-AI-Web/TypeScript/Dockerfile`: `apk upgrade --no-cache` in the runtime stage (busybox 1.38.0-r12 fix).

### Added
- `scripts/dco-exemptions.txt` + `load_exemptions()` in `scripts/check_dco.py`: the 53 unsigned commits on `main`
  from 2026-12-13 to 2026-12-19 (owner's own account and Claude sessions for the owner, before sign-off was enforced)
  are listed by full SHA with a reason, so the DCO gate passes without rewriting published history. New commits must
  still be signed off. Docs: [files/dco-exemptions.md](files/dco-exemptions.md). Tests: `scripts/test_check_dco.py` 9/9 OK.
## 2026-12-19 - NXDB packs in the embodied commons and hybrid federation heads (NXDB-58.40)
### Added
- `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-pack-vectors.json`: packs written by an NXDB body (nexus-database
  `body_pack.rs`), envelope v1 and hybrid v2; tests `nxdb_vectors_test.go` (verify, subset, refusals) and gateway
  `embodied_nxdb_test.go` (commons publish/serve/subset of both, hybrid federation head relayed end to end).
### Changed
- `embodied_federation.go`: federation heads of hybrid packs carry `pq_alg` / `pq_public_key` / `pq_signature`
  (all or none) and are verified with both signatures at hub and receiver; before, a hybrid pack's head failed the
  Ed25519-only check and was dropped. Batch body cap raised by 11 KiB per head. Builds on the hybrid reader of PR #746.

## 2026-12-18 - RustyFiles MCP, Loop Engineering, 12-Chain/12-Exchange Crypto Ecosystem & Polyglot Fallbacks (`P2P-NEXT-*`)
### Added
- **Multi-Chain & 12-Exchange Dual-Ledger Economic Ecosystem (`crypto_ledger.rs`, `dual_ledger.go`)**: Preserved the internal credit ledger ("credits, no money") and added opt-in support for 13 public crypto chains, 12 public crypto exchanges, free services without a wallet, auto-pay toggle, explicit purchase agreement, post-session batch charging, automatic bidirectional payment-type pairing (`POST /v1/p2p/payment/match`), configurable provider `ProviderRateCard` strategies (`Free`, `PerTokenLinear`, `PerTokenBlock`, `PerToolCall`, `PerSandboxSecond`, `FlatPerRun`, `HybridTokenAndTool`), `ConsumerRateFilter` range filtering, and exact-sum `distribute_payment`.
- **RustyFiles MCP, Loop Engineering & Polyglot Zero-Trust Mesh (`P2P-AI-Desktop/core`)**: Added `rustyfiles.rs`, `loop_engine.rs` (supporting free & paid dev orchestrations), and `polyglot_mesh.rs` (centralized + decentralized zero-trust fallback ladders).
- **Roadmap & API Docs**: Added `docs/roadmap/POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md` and documented `/v1/admin/uacl/policy`, `/v1/admin/mesh/discovery`, `/v1/p2p/diagnostics/public`, `/v1/p2p/ledger/dual`, `/v1/p2p/payment/match`, and `/v1/p2p/receipts` in `docs/api/gateway.md` (`check_api_docs.py` 503/503 PASS).

## 2026-12-16 - Direct-gateway DNS bound for dead-Ollama failover (PRC-F-05, NIST SC-5)

Direct-gateway peer-node layouts (Rust, C++, TypeScript, Python, and the three per-OS twins) no longer wait 4-8 s
for a dead `ollama` container name lookup before the backend breaker opens.

### Changed
- `deploy/peer-node/compose.direct-gateway.yml` and `compose.direct-gateway.os.{debian12,ubi9,ubuntu2604}.yml`: set
  `dns_opt: !override ["timeout:2","attempts:1"]` (one 2 s attempt) instead of resetting the resolver to the system
  default. The bound is looser than the Go-relay layout's `["timeout:1","attempts:2"]` so a slow public resolver still
  gets a 2 s window, while a dead `ollama` lookup fails in about 2 s instead of 4-8 s (availability, NIST SC-5).
  `!override` is required because Compose merges list-valued options across overlay layers.
- `scripts/test_node_dns_opt.py`: asserts the looser direct-gateway bound and rejects an empty/default resolver.
- `docs/configuration/peer-node-compose.md`, `docs/configuration/deploy-compose.md`, `docs/MASTER-TODO.md`: doc
  alignment.
- `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md`: PRC-F-05 closed (BUILD); real Docker run remains PRC-F-03/F-04.
- `docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt` / `UNIVERSAL-ROADMAP-TOTALS.txt`: regenerated (DONE 847, NOT_DONE 367).

Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-16_055603Z_node-dns-opt_28ef77b/RUN.md) (`python -I -m unittest discover -s scripts -p "test_node_dns_opt.py" -v`, 5/5 OK).

## 2026-12-16 - D6 eta probe in the Auto benchmark arithmetic (PRC-G-24, G-02)

The Auto benchmark's model side (`scripts/capacity_model.py`) now reports the D6 eta probe: the machine's
efficiency factor `eta = measured / roofline`, the predicted speed of a second model (`eta x its roofline`),
the signed prediction error against the D6 +/-20 % acceptance, and a 60 s probe-budget check that fails
closed when a measured rate is missing. Real-hardware confirmation of the guardrails remains PRC-G-07.

### Added
- `scripts/capacity_model.py`: `eta_factor`, `eta_error_pct`, `probe_budget_ok`, `eta_table`, and the `eta`
  command in `COMMANDS` with `--model`, `--measured`, `--measured-prefill`, `--measured-other`, `--other-model`
  (all operator inputs range-checked, CWE-20, exit 2).
- `scripts/test_capacity_model.py`: 7 new `EtaProbeTests` cases (ratio, refusal of zero roofline / negative
  measured / zero measured, signed ±20 % error, budget fit vs over-budget, fail-closed without rates, table
  contents with and without measurements, CLI accept + refusal incl. argparse `SystemExit(2)` for an unknown
  model). Suite: 58 tests OK.
- `docs/commands/capacity-model.md`: `eta` command row, new option rows, example, and test-suite notes (now 58).

### Changed
- `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-G.md`: PRC-G-24 row `[x]` with evidence.
- `docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt` and `UNIVERSAL-ROADMAP-TOTALS.txt`: regenerated.

`python -I -m unittest discover -s scripts -p test_capacity_model.py`: 58 tests OK (4.77 s). Evidence:
[HistoryTest run](../HistoryTest/runs/2026-12-16_050726Z_capacity-model_3081b0d/RUN.md).

## 2026-12-15 - Context-pool chunker for tiered attached files (PRC-G-05, R-011)

Tiered chat requests with attached files now split the attachment text into bounded chunks and fan one chunk per
lower-tier model, merging the per-chunk notes into the notes the final tier receives. This closes PRC-G-05 (the
remaining R-011 work after the context pool / attachment intake landed).

### Added
- `internal/gateway/context_pool_chunker.go`: `contextPoolChunker` + `buildChunks`. Reads attachment text via
  `AttachmentStore.ContentPath` (quarantine-respecting); skips binary content (NUL sniff, no untrusted-byte
  deserialization, NIST SI-3); caps each file at 64 KiB and splits by line/token budget (`ContextBudgetTokens`,
  default 2048); fans one chunk per lower-tier node (round-robin over `pre`, capped at 8 chunks, CWE-400/770) via
  `callNonStream` with a bounded "context-pool helper" system prompt (128-token `num_predict`, temp 0.2). Failed
  chunks are logged and skipped (fail-closed, no retry). No prompt/body content is logged (CWE-532/200).
- `internal/gateway/context_pool_chunker_test.go`: `TestBuildChunksSplitsByBudget`, `TestBuildChunksByteCap`,
  `TestBuildChunksMultipleFiles`, `TestContextPoolChunkerIntegration` (4 GB edge + 20 GB mid mock nodes, tiered HTTP
  chat with an uploaded text attachment; asserts the lower-tier node received the chunker prompt and the top-tier
  node served the final).

### Changed
- `internal/gateway/server.go` (`infer()`): after `preStages` in the `len(pre) > 0` tiered branch, chunk attached
  text files and merge chunker notes into the final-tier notes (token counts accumulated).
- `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-G.md`: PRC-G-05 row `[x]`.
- `docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt` and `UNIVERSAL-ROADMAP-TOTALS.txt`: regenerated (DONE 845, OPEN 312).

`go test ./internal/gateway -count=1` PASS (208.9 s). Evidence: [HistoryTest run](../HistoryTest/runs/2026-12-16_043325Z_gateway_6f0b9aa/RUN.md) (pass); bad recorder attempt marked invalid [2026-12-16_043139Z_gateway_6f0b9aa](../HistoryTest/runs/2026-12-16_043139Z_gateway_6f0b9aa/RUN.md).

## 2026-12-15 - Sharded-pipeline live-route bridge (PRC-G-04, R-007)

The sharded stage path (head driver, `p2p_stage_worker`) is now confirmed as the gateway's live chat route, not just
an opt-in side route. The code already did this: `plan()` (`server.go`) sets `useDist` when `g.pipelineFor(c.Model) != nil`
and returns `g.pipelineHeads(c.Model, dist)`, so a model in `GATEWAY_SHARDED_PIPELINES_FILE` is planned onto its
configured head node on the normal chat route; `postNodeOnce` (`server.go:3047`) signs a fresh single-use plan per
attempt via `planForRequest` (`sharded_pipelines.go`) and sends it in the `X-P2P-Plan` header. `serveChat`
(`head_driver.go`) returns `false` when `GATEWAY_HEAD_DRIVER` is off, so the two paths never both answer a request.

### Added
- `TestShardedPipelineModelUsesNormalRouteWhenHeadDriverOff` (`sharded_pipelines_test.go`): with the head driver off,
  three live chat requests for the pipeline model reach only the pipeline head (not a non-head distributed node,
  not a plain GPU node) and each carries a non-empty signed plan header.
- `head_driver.go` `serveChat`: doc comment now states the PRC-G-04 bridge explicitly.
- `features/gateway-head-driver.md` §2 step 3: the live-route bridge.

### Changed
- `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-G.md`: PRC-G-04 row `[x]`.
- `docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt` and `UNIVERSAL-ROADMAP-TOTALS.txt`: regenerated (DONE 844, OPEN 313,
  NOT_DONE 370, 69.5%).

`go test ./internal/gateway -count=1` PASS (245.8 s).

## 2026-12-15 - Gateway tool executor: design page delivered (PRC-H-12, R-023)

`R-023` ("Later: separately secured gateway tool executor") is still 📄 — no implementation exists — but its
design is now written, so the item has a scope, a trust model and a build order before anyone writes code. This
adds the page and links it from the roadmap surfaces; nothing is enabled, nothing changes in the gateway.

### Added
- `docs/features/gateway-tool-executor-design.md`: what exists and what is missing; what the executor is and is
  not (gateway-signed jobs to a separate sandbox, fixed argv from a pinned manifest, no network, read-only root,
  non-root, one job at a time, kill on deadline); a mermaid sequence and six steps; limits reusing the gateway's
  own constants (`MaxToolArgBytes` 2 MiB, 1/300 s tool timeouts, 32 concurrent calls, 48 KiB results, 16 run
  tools) plus proposed executor values; a STRIDE table with CWE/NIST/STIG references; approval and trust
  (`GATEWAY_EXEC_GATEWAY` proposed as a separate switch from `GATEWAY_EXEC`, re-checks after approval, MCP
  exclusion); a build order E0 spike to E4 hardening with tests named per stage; a Dependencies table with "no new
  third-party Go module planned"; limitations (a compromised gateway is not defended against; the copy hop);
  a Troubleshooting table; and test evidence "none new — no code was written, so no test was run and nothing is
  archived".
- `docs/MASTER-TODO.md` section 3: the R-023 line now points at the design page and records what is still not
  built.
- `docs/REQUIREMENTS_TRACEABILITY.md`: the R-023 row keeps 📄 and cites the design page as its design reference.
- `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md`: the PRC-H-12 row is marked delivered (design only) and a
  fifth-pass note is added.
- `docs/README.md`: one index row for the design page.

### Not done
- The executor itself is not built, not enabled and not the default. R-023 stays 📄; ADR-064 is proposed only,
  until E0 is built. PRC-H-12's remaining work is E0 (a spike: echo tool, unsigned/replayed/foreign-peer
  refused, caps enforced, no network visible).

Test evidence: none new — no code was written; the page is a design record. The gateway code was re-read, not
changed (`tool_registry.go`, `edit_lint.go`, `node_workspace_sandbox.go`, `compose_test_tools.go`,
`net_tools.go`, `tool_host.go`, `gateway_sandbox.go`). HistoryTest: not applicable (no run).

## 2026-12-15 - Node enrolment: hardware claims are self-reported and labelled as such (PRC-H-06)

### Added
- `docs/features/node-hardware-claims.md`: a page on how each node reports its hardware today (`hardware.cpu_cores`, `hardware.ram_gb`, `hardware.gpus` in `capabilities` and `/status`, plus the `devices` array), that every claim is self-reported and labelled so, that the gateway uses it as a routing hint and never as a permission, and what real attestation would need (TPM 2.0 quote / NVIDIA DMI+ROCm measurement, PRC-B-54 HW).
- `docs/files/node-hardware-claims.md`: the exact wire field names and the current label.

### Changed
- `docs/features/peer-capabilities.md`: the Capabilities bullet points out that hardware claims are self-reported and are not attestation (links the new page).
- `docs/features/node-approval.md`: its node-side paragraph points at the config block and the exact field names, and labels them self-reported.
- `docs/README.md`: two index rows (feature page and files page).

### Not done
- PRC-H-06 stays open: it is an HW row (real TPM/GPU attestation on real hardware, PRC-B-54), not a code row.

Test evidence: none new — no code was written; the page is documentation of existing behaviour. The code that reports the hardware was re-read (`models.go`, `models.rs`, `models.cpp`, `models.ts`, `config*.go/ts/cpp` and the capabilities builders) and the shared vectors (`spec/vectors.json`) were checked: `max_tokens` only; no `job_log` or hardware key. HistoryTest: not applicable (no run).

## 2026-12-15 - Structured JSON job-log fields in the TypeScript, Rust and C++ nodes (PRC-H-02)

`Go` and `Python` already emitted full job-log fields; `TypeScript` had no JSON job lines at all and `Rust`/`C++` emitted flat `msg` lines. This closes PRC-H-02 by adding the same structured fields to all three: `event_id`, `peer_id`, `job_id`, `stage_id`, `model_digest`, `gateway_request_id` on the accepted line, and the timing fields (`duration_ms`, `load_duration_ns`, `prompt_eval_duration_ns`, `eval_duration_ns`, `tokens`) on the ended line, matching Go/Python. Off by default, so plain text and the shared vectors are unchanged.

### Added
- `P2P-AI-Nodes/TypeScript/src/joblog.ts`: `set_job_json`/`set_job_peer_id`, a bounded per-job context (4096 entries), `event_id` (random 8-byte label), and `fields()` with allow-listed ids/digest; `src/cli.ts` calls `set_job_json(true)` under `--log-json`, `src/node.ts` calls `set_job_peer_id` after `register()`.
- `P2P-AI-Nodes/Rust/src/joblog.rs` + `src/logjson.rs`: `json_line_ext` (extra allow-listed string/number fields), `note`/`fields`/`job_records`, `set_job_json`/`set_job_peer_id`, wired in `src/main.rs` and `src/node.rs`; `tests/joblog.rs` gains `structured_job_log_fields_in_json_mode`.
- `P2P-AI-Nodes/CPP/src/joblog.cpp`, `src/logjson.cpp` (new `json_log_line_ext`), `src/p2p.hpp`, `src/node.cpp` (`jobs_ctx_` per-job map under `jobs_mu_`, JSON/text emitters in `post_event` and `run_inference`); `tests/logjson.cpp` gains `joblog_structured_fields_in_json_mode`.

### Security
- IDs and the digest are allow-listed before writing (`^[A-Za-z0-9._:-]{1,64}$`, 64 lower-case hex), so a peer-influenced id cannot add a JSON key or break the line (CWE-117, no regex engine, no ReDoS). Event ids are random labels, not secrets. Only ids, outcome codes and non-negative integer timings are written — never a prompt, answer, file, tool argument, key or token (NIST AU-3, CWE-532). Per-job context is bounded (CWE-400).

### Tests
- TypeScript: 4/4 pass (`node --test dist/test/joblog.test.js`), including a real node run asserting both lines are JSON objects carrying all six fields and that the prompt never appears.
- Rust: `cargo test --test joblog` 3/3 pass (incl. `structured_job_log_fields_in_json_mode`); full suite green.
- C++: `./p2pnode_tests.exe` 157/157 pass (incl. `joblog_structured_fields_in_json_mode` and the unchanged `job_log_vectors_and_lines`).
- HistoryTest run `2026-12-15_192703Z_node-json-joblog_c287d86` (verdict pass). Feature page: `docs/features/node-job-log.md`, linked from `docs/README.md`.

## 2026-12-14 - Test gate wired into the local runners (PRC-H-01)

`scripts/test-all.sh` and `scripts/test-all.ps1` now capture a report from every Go and Python run and pass it to `scripts/check_required_tests.py` with `scripts/required-tests.txt` before declaring success, so a required test that is skipped, missing or failed fails the local run. GitHub gating stays PRC-A-25.

### Fixed
- Windows path bugs in `P2P-AI-Nodes/Go/internal/lab` that made the package untestable there and would have let a sibling path pass as inside the target: `inside()` now runs the escape check on the slash-normalized `filepath.Rel` result (backslash separator, CWE-22), and `relToTarget()` splits both paths on the normalized form instead of flattening a Windows path to its base name (CWE-22/CWE-200).
- `testhelpers/main.go` (new) builds portable fake tools; `catalog_test.go` and `b5_test.go` build them with `go build` into a temp dir and drop the POSIX `sh`/`curl` skips, so the Windows runner exercises them.

### Added
- `scripts/required-tests.txt`: 1102 ids (845 Go full import paths, 257 Python dotted functions), generated from real passing reports and excluding fuzz seeds and skip-only tests.
- `P2P-AI-Nodes/Go/internal/lab/testhelpers/main.go`: portable fake-tool helper (`silent-tool`, `garbage-tool`, `ok-tool`, `env-tool`, `whatweb`) that the lab tests build and run.

### Notes
- The runner runs each tool once and gates on the same report, so there is no second test run to disagree with the run that passed.
- Two pre-existing gofmt issues remain outside this change: `internal/egress/proxy_test.go` and `internal/node/nexus_receipt_test.go`.

## 2026-12-14 - Traceability audit: a ✅ row must agree with its cited run verdict (PRC-H-13)

`scripts/audit_traceability.py` checked that every cited HistoryTest run exists and reports its verdict, but never compared that verdict with the row's status symbol: a ✅ row citing only a `partial` run still passed. Added the missing check.

### Added
- `scripts/audit_traceability.py`: `status_mismatch()` flags a ✅ row whose cited runs all have verdict `partial` as `symbol-verdict`. A row with no cited run, an unreadable manifest, or a mix that includes a `pass` is left alone; a missing or unverifiable run keeps the existing missing-verdict problem rather than failing closed on a new condition.
- `docs/audits/traceability-audit-2026-12-14.md`: re-run of the real matrix.

### Tests
Negative control on the committed tree (synthetic matrix, removed afterwards): R-999 (✅ citing only a partial run) is flagged `symbol-verdict` and `--check` exits 1; a ✅ row citing a pass run and a 🟡 row with mixed verdicts exit 0. The real matrix re-run: 54 rows, 140 references, 0 broken, exit 0. Also re-verified from a clean `git archive` of HEAD.

## 2026-12-14 - Tier prompt check: retry once, stronger content coverage (PRC-H-05)

`docs/features/tier-prompt-check.md` gains a second, stronger check and the lower tier gets one retry before the climb stops, closing PRC-H-05.

### Added
- `prompt_check.go`: `contentCoverage()` and a small closed `stopWords` list. When the prompt carries at least `contentWordsFloor` (12) content words after stop-word removal, the note must also carry at least `contentWordRatio` (0.8) of them, so a note that re-uses common keywords but drops the actual ask is refused. A short prompt (< 12 content words) keeps the old keyword rule alone. The content check is defence in depth (CWE-693): two independent signals, and the stop-word list can only make the check stricter, never looser.
- `server.go` `preStages`: a failed check re-sends the same lower tier once before the climb stops (PRC-H-05), re-accumulating token counters/ETA. Bounded to one extra lower-tier call per rung.
- `gateway_test.go` `mockNode`: per-hit `replies` sequence so a test can answer drifted first and on-topic second.
- `scripts/required-tests.txt`: 1107 ids (the 5 new PRC-H-05 tests added, now gated too).

### Changed
- `docs/features/tier-prompt-check.md`: documents the retry and content coverage, and the new limitations (short prompts keep the keyword rule alone; one retry only).

### Tests
New: `TestContentCoverage`, `TestTierPromptCheckRetriesOnce`, `TestTierPromptCheckRetryStillStops`, `TestTierPromptCheckShortPromptStillPasses`, `TestTierPromptCheckBoilerplateIsRefused`. Full gateway suite 21/21 packages ok, `go vet` clean, gofmt clean. Full runner `test-all.ps1` exit 0 with `GATE PASSED: 1102 required pattern(s)` (before this change; the gate now checks 1107).

## 2026-12-13 - Offline security lab: ARTEX idle grace tuned + CWE-name fallback

Follow-ups to the activity-based idle fix, from the confirming PC run (gpt-oss:20b found all three
planted flaws, container path clean — but ended `partial` because the 300s grace was ~46s past the
wall budget, and the CWE column was empty because the model named classes without ids).

### Changed
- Default idle grace is now mode-aware: 120s for a static review (its real inter-call gap is ≤~32s, so
  it settles well inside the budget to reach `complete`) and 300s for dynamic. Still overridable by
  `P2P_LAB_ARTEX_IDLE_GRACE_S`. [`cmd/p2plab-artex/main.go`]

### Added
- CWE name→id fallback in the ARTEX converter: when a finding carries no explicit `CWE-nnn`, a
  conservative map fills the id from a well-known class name (e.g. "SQL injection"→CWE-89); an unlisted
  name yields no id rather than a guess (CLAUDE.md: never fabricate a CWE). [`internal/labartex/convert.go`]

### Notes
- A static review that stays busy to the wall budget still ends `partial` with all findings exported — a
  correct, non-failing outcome; `complete` depends on the scan going quiet before the budget, which the
  120s grace makes reliable for a normal static run.

## 2026-12-13 - Offline security lab: ARTEX idle-settle made activity-based (regression fix)

The confirming PC run (gpt-oss:20b) showed the idle-settle shipped in the previous entry was keyed on
ARTEX's status text, which never changes while agents work — so the 300s grace became a fixed cut-off
that stopped a scan mid-run (1 of 3 planted flaws) and wrongly reported it `complete`. The timer now
measures real work.

### Fixed
- **Idle timer cut busy scans short.** The in-lab bridge now exposes a monotonic model-call activity
  count and a busy flag (`Bridge.Activity`), and `WaitForTask` resets its grace on any new activity and
  never settles while a call is in flight or queued. A scan runs until genuinely idle or the wall
  budget. Idle-settle runs only when the activity probe is wired; otherwise the driver runs to the
  budget (no settling on elapsed time alone). This closes a false-clean path (CWE-754): a cut-off scan
  can no longer read as a complete assessment. [`internal/labartex/{artexclient.go,bridge.go}`,
  `cmd/p2plab-artex/main.go`]

### Added
- `P2P_LAB_ARTEX_IDLE_GRACE_S` is now configurable end-to-end: runner env
  `P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S` (rejected on a non-artex image) → the lab runner injects it →
  compose `${P2P_LAB_ARTEX_IDLE_GRACE_S:-0}` on the `lab-sandbox-artex` service. A runner-only
  operational knob (never a job field, not attested). [`internal/sandbox/lab.go`,
  `cmd/p2psandbox/main.go`, `deploy/volunteer/compose.lab.yml`]

### Security
- See SECURITY-LOG 2026-12-13 "ARTEX idle-settle made activity-based". Additive and bounded; loosens no
  security control. Observed-but-unexplained local Ollama HTTP 500s are tracked as a model-server flake.

## 2026-12-13 - Offline security lab: ARTEX run-completion fixes (PC run 2)

A second fair PC run confirmed gpt-oss:20b finds all three planted flaws even with the fixture's
hint comments stripped and no local patches — but the run still ended `partial` with a spurious exit
code. Two fixes so a good run reads as a pass.

### Fixed
- **Spurious exit code −1.** `pg_ctl start` daemonizes the postmaster, so it outlived the driver and
  kept the job's output pipe open (the PID-1 reaper does not apply — PID 1 in the lab is the runner,
  not this driver). The driver now explicitly stops PostgreSQL (`pg_ctl … -m immediate stop`) before
  exit. [`cmd/p2plab-artex/main.go`]
- **Static run idled to the budget.** ARTEX will not close its goal for a source-only review (that
  needs recorded network traffic it has none of offline), so the task sat idle until the wall budget
  and reported `partial`. `WaitForTask` now settles when the task stops advancing for an idle grace
  (`P2P_LAB_ARTEX_IDLE_GRACE_S`, default 300s, 0 disables); the driver treats a settle **with**
  findings as a complete static review and a settle with none as incomplete (fail-closed).
  [`internal/labartex/{artexclient.go,driver.go}`, `cmd/p2plab-artex/main.go`]

### Security
- See SECURITY-LOG 2026-12-13 "ARTEX run-completion fixes". Both are bounded cleanup/liveness fixes;
  no guard changed.

## 2026-12-13 - Offline security lab: ARTEX gate fixes from the gpt-oss:20b PC run

A fair run on the owner's PC proved gpt-oss:20b can drive the ARTEX engine to all the planted findings
(5 findings, complete) inside the sealed no-network container — the model was never the limit. It also
surfaced six issues the branch did not yet fix.

### Fixed
- **ARTEX agents could not read the source (CWE-732).** `grantAgentRead` added only OTHER read bits,
  but the dropped agents share the owning group, and group bits win over other bits when the GID
  matches — so every read was denied and the review found nothing. Now grants GROUP read/traverse too,
  under the target tree only. [`cmd/p2plab-artex/main.go`]
- **Context window too small.** ARTEX's ~48-tool prompt (~16k tokens) truncated on a 16k context; the
  broker now requests `num_ctx` (new `lab_infer_num_ctx`, auto-default 32768 on the ARTEX path).
  [`internal/node/lab_broker*.go`, `config.go`, entrypoint, compose]
- **Spurious exit code.** A worker-spawned background process kept the job's output pipe open after a
  clean finish; the driver now sweeps leftovers before exit, gated on being container PID 1.
  [`cmd/p2plab-artex/cleanup_linux.go`]
- **Native tool-name allow-list (CWE-20).** The native path now drops any tool call naming a tool
  ARTEX did not offer, matching the prompted path. [`internal/labartex/bridge.go`]
- **`ask_operator` disabled in the lab.** The driver turns it off after login so a worker cannot stall
  waiting for an absent human. [`internal/labartex/{driver.go,artexclient.go}`]
- **Finding locations.** Static findings now show `file:line` extracted from ARTEX's evidence when
  present, not the source folder with line 0. [`internal/labartex/convert.go`]

### Added
- **`offline_lab_artex_e2e.py --strip-comments`** uploads a comment- and docstring-free copy of the
  vulnerable fixture so a run shows what ARTEX finds without the planted-flaw names in the prose; the
  on-disk fixture (which documents each flaw per CLAUDE.md) is unchanged.

### Security
- See SECURITY-LOG 2026-12-13 "ARTEX engine: gate fixes from the gpt-oss:20b PC run".

## 2026-12-13 - Offline security lab: native tool-calling for agent engines (opt-in, off by default)

The lab inference broker was deliberately chat-only and dropped any model `tool_calls`, which starved
tool-calling agent models (e.g. gpt-oss:20b) of the function-call channel ARTEX drives through — the root cause
of the earlier empty-answer runs, not a hard model limit. This adds an opt-in native tool-calling path, bounded
and off by default, so a fair agent-model test is possible.

### Added
- **Native tool-calling through the lab broker and bridge.** When enabled, the node's chat-only Unix-socket
  broker and the in-container `labartex` OpenAI bridge carry model tool declarations and tool calls, so an agent
  engine (ARTEX) can use function calls. Off unless `P2P_NODE_LAB_INFER_TOOLS=1` (node) **and**
  `P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS=1` (runner), both from one compose var `P2P_LAB_ARTEX_NATIVE_TOOLS`
  (default `0`). New node config key `lab_infer_tools`; new lab capability/attestation field
  `artex_native_tools`; new env `P2P_LAB_ARTEX_NATIVE_TOOLS` on `cmd/p2plab-artex`. The broker **never executes
  a tool** — it relays the model's structured output only. Bounded: ≤64 tool decls, ≤128 KiB tool JSON, ≤32
  tool calls/reply; conversation trimmed (head+tail) not rejected. Rejected on a non-artex image or without a
  lab inference socket (fail closed). [`internal/node/lab_broker*.go`, `config.go`, `internal/labartex/bridge.go`,
  `cmd/p2plab-artex/main.go`, `cmd/p2psandbox/main.go`, `internal/sandbox/lab.go`, `deploy/node-native-entrypoint.sh`,
  `deploy/volunteer/compose.lab.yml`]

### Security
- See SECURITY-LOG 2026-12-13 "native tool-calling on the chat-only inference broker" — gated, bounded,
  non-executing widening (NIST CM-7, CM-3; CWE-20/74/400 considered).

## 2026-12-13 - Offline security lab: ARTEX report honesty + a container-path e2e gate

After the fourth container run proved the full path works but the local 7B/14B models could not drive ARTEX to a
finding (its planner loops on an invalid call from turn one, before reading any code — a model limit, not the path),
two honesty/ergonomics changes so the gate can be set correctly:

### Fixed
- **ARTEX reports no longer claim "Files scanned: 0".** `Report.Files` is the native tree-scanner's count and does
  not apply to the agent-driven ARTEX engine, which left it 0 and the report printed a misleading "Files scanned: 0".
  `report.md` and the triage prompt now omit the file count for an agent-driven engine (`Report.ScansFileTree`); the
  native engine is unchanged. [`internal/lab/lab.go`, `report.go`, `triage.go`]

### Added
- **`--gate container-path` for the e2e check.** `offline_lab_artex_e2e.py` can now gate on the container path alone:
  it passes once ARTEX **started** and a signed report returned over the full gateway→node→lab slice, regardless of
  the finding count (the model-dependent part). `not_started` still fails under both gates. The default `findings`
  gate is unchanged (requires a complete run, or a partial with ≥1 finding + `--allow-incomplete`). This exists so
  ARTEX can be merged experimental/off by default on the proven container path without claiming the local model found
  anything.

## 2026-12-13 - Offline security lab: ARTEX bridge keeps the task context (from the third PC e2e)

The third container run proved the whole path works on the unmodified branch — ARTEX starts, the isolation
self-test, egress canaries and signed attestation all pass, and the report returns before the time limit. But every
run came back with 0 findings / 0 files scanned: the planner lost the task. Two bridge bugs, now fixed:

### Fixed
- **Long ARTEX conversations were rejected, not trimmed.** `internal/labartex/bridge.go` `toBrokerMessages` returned
  HTTP 400 ("too many messages") once ARTEX's history passed the broker's 64-message ceiling, failing the whole
  task. It now trims to the ceiling (the broker's hard limit is unchanged).
- **Trimming dropped the task.** `capMessages` kept only message index 0 plus the newest turns, so ARTEX's system
  prompt and the task statement were dropped on a long conversation and the planner looped without scanning
  anything. It now keeps a proper **head** (the leading system messages + the first task turn) **and** the recent
  **tail**, dropping only the middle. New unit tests pin both behaviours.
- **e2e verdict tightened.** A budget-hit "partial" with **0 findings** assessed nothing, so it no longer passes even
  with `--allow-incomplete`; only a partial that recorded ≥1 finding can be accepted. [`scripts/offline_lab_artex_e2e.py`]

Still open after these fixes: with the local 7B/14B models on the PC the planner stalls before scanning (model /
tool-calling-depth limit, not the container path). If a rerun still finds nothing, the remaining choice is a stronger
model vs. a gate that verifies only the container path — an owner decision, not a code fix.

## 2026-12-13 - Offline security lab: ARTEX engine runs end-to-end (from the second PC e2e)

The second full gateway→node→lab-runner container run got ARTEX to start — the runner accepted container-root, the
node reached the job socket, and the egress canaries and signed attestation passed — but four code bugs still stopped
a real report (the run finished in 3s with an empty, incomplete report; a later run with local fixes had ARTEX run
for 9 minutes and return a report). Fixed on the branch:

### Fixed
- **ARTEX refused its temp dir (sticky bit lost).** `cmd/p2plab-artex` created/chmod'd its workspace `TMPDIR` with
  the octal `0o1777`, but Go's `os.FileMode` does not map the `0o1000` bit to the sticky bit (sticky is a high
  `os.ModeSticky` bit), so the dir came out plain `0o777` with **no** sticky bit and ARTEX refused it. Now uses
  `os.ModeSticky | 0o777`. [`cmd/p2plab-artex/main.go`]
- **Finished report lost at the time limit.** The gateway sent no `P2P_LAB_MAX_WALL_S`, so the ARTEX driver planned
  for its 1800s default while the runner killed the job at `wall_s`; the completed report never came back. The
  gateway now sends the driver a budget a margin (60s, capped at half) **under** the runner's hard kill, so the
  driver exports the report before the kill. [`P2P-AI-Gateways/Go/internal/gateway/labs.go`]
- **ARTEX's agents could not read the code to review.** In mode A ARTEX drops its agents to uid 10001, but the
  runner places the target source `0600`/`0700` owned by the job owner, so every read was denied → 0 findings. As
  container-root the driver now grants OTHERS read (files) / read+traverse (dirs) on the **target source tree only**,
  skipping the lab's own scratch (DB socket, Postgres data, password file, ARTEX state) and the report output, which
  stay `0700`. Safe only inside the sealed, no-network container. [`cmd/p2plab-artex/main.go`]
- **False pass in the e2e check.** `offline_lab_artex_e2e.py` reported PASS even when the lab `status` was `failed`,
  because the driver still writes the three report files (fail-closed), so the archive looked complete. The script
  now classifies the run from the report's `model_note` into **complete** / **partial** (ARTEX started but hit the
  budget) / **not_started** (infrastructure failure), fails on `not_started` and on a `failed` status, and accepts a
  genuine partial only with `--allow-incomplete`. [`scripts/offline_lab_artex_e2e.py`]
- **Lab runner healthcheck.** The ARTEX image is `debian:bookworm-slim` with no `python3`, so the python socket
  probe kept the service "unhealthy" while it worked. Now a shell `test -S` on the job socket. [`compose.lab.yml`]

Known operational note (not a code change here): after a quick lab-runner restart the gateway still holds the old
(ephemeral) runner signing key and rejects results with `lab_attestation_invalid` until the lab node re-advertises;
restart the lab node after the runner. The ephemeral per-run key is deliberate (no key at rest).

## 2026-12-13 - Offline security lab: ARTEX engine full container path fixed (from the first PC e2e)

The first full gateway→node→lab-runner container run (PR 733 evidence) found the container path did not
work end-to-end — a gap none of the earlier direct-driver runs could show. Five fixes:

### Fixed
- **No report ever returned (gateway).** `POST /v1/labs` set no `collect` and no `P2P_LAB_OUT`, so the lab runner
  produced no report artifact. The gateway now sets `P2P_LAB_OUT=out` (workspace-relative) and collects `out/`, so
  the signed report returns for **both** the native and ARTEX engines. [P2P-AI-Gateways `internal/gateway/labs.go`]
- **The ARTEX runner refused to start (root).** `p2psandbox` refuses to run as root, but the ARTEX container is
  container-root (ARTEX needs it to drop its own agents). The runner now permits container-root **only** when
  `P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1` (set by the ARTEX image alone) **and** `/proc/self/uid_map` shows uid 0 is
  remapped by a user namespace to a non-zero host uid — so it is never real host root (fails closed otherwise).
  [`cmd/p2psandbox/main.go`, unit-tested]
- **The node could not reach the job socket.** As container-root the socket was `root:root 0660`; the ARTEX runner
  now runs as `user: "0:10001"` (the node's group), matching the native lab-sandbox's shared-group mechanism.
  [`deploy/volunteer/compose.lab.yml`]
- **The driver wrote outside the confined workspace.** The runner confines a job to its own workspace with Landlock,
  but `p2plab-artex` wrote fixed `/work/pgdata`, `/work/out`, etc. It now bases the report, PostgreSQL data/socket,
  ARTEX state/data and `TMPDIR` under the job workspace (a `.p2plab-artex` scratch folder), and — as container-root —
  opens the search bit on the workspace so the dropped PostgreSQL/ARTEX-agent users can traverse to their 0700 leaf
  dirs. [`cmd/p2plab-artex/main.go`]
- **Compose tmpfs options Podman rejects.** The ARTEX runner's `/work` and `/tmp` tmpfs mounts dropped the
  `uid=/gid=/mode=` options Podman will not parse (the runner is root and owns the default tmpfs anyway).
- **e2e script:** accepts HTTP 201 for the upload and verifies https with a `--ca-cert` (verification never disabled).

## 2026-12-13 - Offline security lab: ARTEX engine full-path container e2e harness

### Added
- `scripts/offline_lab_artex_e2e.py`: the full gateway→node→lab-runner **container** end-to-end check for the ARTEX
  engine (ADR-063). It uploads a target to a running gateway, starts an `engine: artex` lab through `POST /v1/labs`,
  and asserts the whole sealed path worked — a lab runner picked the job up in a no-network container, the egress
  canaries passed (the gateway returns no report without a signed runner attestation), and a report archive
  (`findings.json` + `findings.sarif` + redacted `report.md`) came back. PC/container-host check, not a cloud one.
- `scripts/testdata/offline-lab-target/app.py`: a small, intentionally vulnerable fixture (planted CWE-89, CWE-78,
  CWE-798 with a fake key) that the e2e has the lab review inside the seal. Ships in no image or installer.
- Docs: [commands/offline-lab-artex-e2e.md](commands/offline-lab-artex-e2e.md),
  [files/offline-lab-target.md](files/offline-lab-target.md); indexed in the docs README.

## 2026-12-12 - Offline security lab: ARTEX engine, increment 6 (finding quality)

PC increment 5 surfaced two finding-quality faults (ARTEX ran and reported, but the report read poorly). Fixed in
`internal/labartex/convert.go`:

### Fixed
- **Static findings were mislabelled `127.0.0.1`.** A source-review finding that carries no ARTEX request asset is now
  anchored to the mounted source path (`/work/target`), not the loopback host, so a `static` report points at the
  file, not a network address it never touched. `dynamic` findings still fall back to the loopback target.
  `BuildReport` takes an explicit fallback location (`driver.go` passes the source path for `static`, the target URL
  for `dynamic`).
- **ARTEX's finding summary was dropped.** The converter kept only the finding name; it now appends ARTEX's `summary`
  to the message when it adds detail, so the one-line finding carries the "why", not just the title.

### Documented
- The two honest ARTEX limitations PC increment 5 confirmed: small local models can stall on the chat-only bridge
  (point the broker at a stronger tool-calling model), and the report `incomplete` flag — not the exit code — is the
  authoritative "not fully assessed" signal. See `docs/features/offline-security-lab.md` §7 and `SECURITY-LOG.md`.

## 2026-12-12 - Offline security lab: ARTEX engine, database password file moved

### Fixed
- **PostgreSQL starts again in the ARTEX lab.** `cmd/p2plab-artex` wrote its temporary password file into
  `/work/pgdata` before `initdb`, and `initdb` refuses a data folder that is not empty, so increment 4 stopped before
  ARTEX started. The file is now a new `0600` file with a random name directly under `/work`, still removed right after
  `initdb`.

## 2026-12-12 - Offline security lab: ARTEX engine, increment 5 (ARTEX runs end-to-end; three run faults fixed)

A PC run with increment 4 confirmed the milestone: in mode A ARTEX now passes its isolation self-test on the
password-auth database, starts, and its agents drive through the JSON tool-calling bridge — `qwen2.5-coder:7b` read
the sample app via the shell and recorded a real high-severity SQL-injection finding. The `initdb` pwfile fix that
unblocked startup is the "database password file moved" entry above; the three run faults the milestone surfaced are
fixed here.

### Fixed
- **Findings were lost at the time limit (CWE-754).** ARTEX was killed on the same timer as the task, before the
  driver could read a finding it had recorded. ARTEX, PostgreSQL and the bridge now run under a process context that
  outlives the task budget by a fixed 30 s grace, so the driver's post-budget findings read reaches a live ARTEX.
  [cmd/p2plab-artex/main.go]
- **The broker rejected most concurrent calls.** ARTEX runs a planner and several workers; the broker answers one at
  a time, so most calls were refused. The bridge now serializes calls onto a single in-flight slot with a small
  bounded queue (sheds load with 429 beyond the cap — CWE-400); the broker's 30/min rate limit is unchanged.
  [internal/labartex/bridge.go]
- **A startup failure wrote no report.** `cmd/p2plab-artex` now writes an `incomplete` report on any startup failure
  (bridge, PostgreSQL, ARTEX, readiness) before exiting non-zero, so a crashed run cannot be read as clean.

## 2026-12-12 - Offline security lab: ARTEX engine, increment 4 (mode A runs; fail-closed reports)

### Fixed
- **Mode-A blocker — ARTEX's isolation self-test now passes.** The PC run showed ARTEX refusing to start because an
  unprivileged agent could open its database. `cmd/p2plab-artex` now forces the PostgreSQL socket and data
  directories to `0700` at runtime (a `tmpfs /work` or an image dir can hand them over group/world-readable, and
  `MkdirAll` does not tighten an existing directory), and initialises PostgreSQL with **scram-sha-256 password auth**
  (a per-run CSPRNG password passed via a `0600` pwfile that is deleted immediately, never on the argv) instead of
  `--auth=trust`. `deploy/Dockerfile.sandbox.lab-artex-debian12` ships the two DB dirs as `0700`.
- **UTF-8 database.** `initdb` now uses `--encoding=UTF8 --locale=C.UTF-8`; the previous SQL_ASCII default broke
  ARTEX's `record_fact` tool.
- **Tool-calling history format.** The loopback bridge re-renders a prior assistant tool call in the same JSON
  protocol it asks the model to emit (`{"tool":…,"arguments":…}`), instead of a prose `[called tool …]` line the
  models were copying verbatim (so their next call could not be parsed). [internal/labartex/bridge.go]
- **Source reachable.** The static/dynamic task goal now tells agents to read `/work/target` with the shell tool;
  ARTEX's file-read tool refuses paths outside its own task workspace, but the shell can read the mounted source.

### Changed
- **Fail-closed reports (CWE-754).** A lab report now carries an `incomplete` flag. A run that errors, whose task
  fails, or that hits the wall-clock budget is marked incomplete: `report.md` leads with a warning and never prints
  the clean "no findings" wording, and the SARIF sets `invocations[0].executionSuccessful=false`. `cmd/p2plab-artex`
  always writes a report (even on failure) and then exits non-zero, so a failed or timed-out ARTEX run can no longer
  exit 0 with an empty report that reads as clean. A budget hit that still produced partial findings stays non-fatal
  (exit 0) but is marked incomplete. [internal/lab/lab.go, internal/lab/report.go, internal/labartex/driver.go,
  cmd/p2plab-artex/main.go]

## 2026-12-12 - Offline security lab: ARTEX engine, PC image build and bring-up fixes

### Fixed
- `deploy/Dockerfile.sandbox.lab-artex-debian12`: `initdb` and `pg_ctl` are linked into `/usr/local/bin`; Debian keeps
  them off `PATH`, so PostgreSQL never started.
- `internal/labartex`: the PostgreSQL DSN names the `artex` role; the bridge token goes to ARTEX as `OPENAI_API_KEY`
  (its `openai` provider reads no other key variable); ARTEX's key and skill folders are under `/work/artex-state`;
  scope is sent as one `{kind,value,reason}` per entry; the driver waits for ARTEX's listener before its first call.
  Of these, the key, scope and wait fixes are checked against ARTEX's source and fakes only, not a live ARTEX.

### Known issue
- The image builds and PostgreSQL and the bridge start, but **ARTEX refuses to start**: its isolation self-test needs a
  root server that drops agent processes to another user, and the lab runs as UID 10002 with no capabilities. Its
  opt-out (`ARTEX_ALLOW_UNISOLATED=1`) is not set. The `artex` engine stays **not runnable** and off by default.

## 2026-12-12 - Offline security lab: ARTEX engine, increment 3 (make ARTEX run in the sealed lab)

### Added
- **Isolation mode A (default):** ARTEX needs to run as root to isolate its own agents, so the ARTEX lab image runs
  as container-root under a user namespace with only setuid-drop capabilities
  (`SETUID/SETGID/CHOWN/DAC_OVERRIDE/FOWNER/SETPCAP/KILL`), `no-new-privileges` kept on and `network_mode: none`;
  `cmd/p2plab-artex` drops PostgreSQL to the non-root `postgres` user (`runuser`) and lets ARTEX drop its own agents.
  New compose profile `offline-lab-artex` in `deploy/volunteer/compose.lab.yml`. [deploy/Dockerfile.sandbox.lab-artex-debian12,
  deploy/volunteer/compose.lab.yml, cmd/p2plab-artex/main.go]
- **Isolation mode B (developer local test only):** runner flag `P2P_LAB_ARTEX_ALLOW_UNISOLATED=1` sets ARTEX's own
  `ARTEX_ALLOW_UNISOLATED=1` (skips its root-based isolation). Off by default, **never** a lab job field and **never**
  set by the shipped public-network build — only a developer sets it on their own machine (Pheonix's scope). The
  sealed no-network container is the sole backstop in B. [internal/labartex/supervise.go, cmd/p2plab-artex/main.go]
- **Tool calls for ARTEX's agents:** `internal/labartex/bridge.go` now carries `tools`/`tool_calls`/tool-result turns
  by best-effort *prompted* tool-calling done entirely in the bridge — the chat-only broker's allow-list is **not**
  widened. Unknown tool names are never fabricated (allow-list checked). [internal/labartex/bridge.go, bridge_test.go]
- **Static-mode source path:** the task goal now names the absolute container path of the target source
  (`P2P_LAB_TARGET_PATH`, default `/work/target`) so ARTEX reads it, not just a label. [internal/labartex/driver.go,
  cmd/p2plab-artex/main.go]
- `compose-hardening-check.py`: `lab-sandbox-artex` added to the per-service capability allow-list with justification
  (accepted risk; see docs/commands/compose-hardening-check.md and SECURITY-LOG). The service passes every hardening
  check (cap_drop ALL + allow-listed caps, no-new-privileges on, read-only root, no network, limits set).

### Note
- Increment 3 is cloud-unit-tested (bridge tool-calling, driver source path, mode-B env, hardening + pin checks). The
  live run — ARTEX starting under mode A and answering the driver, a real `dynamic` target, findings exporting, the
  full gateway→node→lab e2e — is **PC-verified separately** and not claimed working until that HistoryTest evidence
  exists. ARTEX stays off by default; the no-network seal is unchanged.

## 2026-12-12 - Offline security lab: ARTEX engine, increment 2 (image + server orchestration, code)

### Added
- ARTEX lab **driver code** (`internal/labartex`, unit-tested against fakes): `artexclient.go` (bounded ARTEX HTTP
  API client — auth init/login, create task, set scope, poll, list findings, 8 MiB response cap, budget-aware wait
  that returns the last good status at the deadline); `convert.go` (ARTEX findings → the lab's finding shape:
  severity→SARIF level, CWE extraction, capped at `max_findings`); `driver.go` (the fixed
  Init→Login→CreateTask→SetScope→Wait→ListFindings→BuildReport sequence, goal/scope the caller cannot influence,
  scope pinned to `127.0.0.1`/`localhost`); `supervise.go` (hardened ARTEX env — `ARTEX_SANDBOX=off`, LLM pointed at
  the bridge, update check off, streaming off, PostgreSQL over a Unix socket — and the stderr setup-token parser).
- `cmd/p2plab-artex` ([command page](commands/p2plab-artex.md)): the `p2plab` entry baked into the ARTEX image.
  Starts PostgreSQL (Unix socket, no TCP), the bridge, the optional target app (`dynamic`), and `./artex`, then runs
  the driver and writes the standard report via the new exported `lab.WriteReport`. Reads `P2P_LAB_ENGINE`,
  `P2P_LAB_ARTEX_MODE`, `P2P_LAB_INFER_SOCKET`/`_MODEL`, `P2P_LAB_OUT`, `P2P_LAB_TARGET`/`_URL`/`_CMD`,
  `P2P_LAB_MAX_FINDINGS`/`_MAX_WALL_S`, `P2P_LAB_ARTEX_BIN`.
- `deploy/Dockerfile.sandbox.lab-artex-debian12`: multi-stage ARTEX lab image — fork `Shatoshinakamoto/ARTEX` cloned
  at a pinned commit and built unmodified (server + embedded Next.js UI), `p2plab-artex` installed as `p2plab`,
  PostgreSQL added from the dated Debian snapshot (`apt-install-pinned.sh`), runs as UID 10002. Ships ARTEX `LICENSE`
  + a corresponding-source pointer under `/usr/share/doc/artex/` (AGPL-3.0, design §8.3.1). Passes
  `check-dockerfile-pins.py` (all bases digest-pinned, apt via the snapshot installer).
- `internal/lab/report.go`: exported `WriteReport` wrapper so the ARTEX driver reuses the exact
  `findings.json` + SARIF 2.1.0 + redacted `report.md` writer.
- Design [features/offline-security-lab-design.md](features/offline-security-lab-design.md) §8.3.3 build-status
  rewritten to list increment 2's code and the still-unverified image-build/e2e items; feature-page limitations
  updated to match.

### Note
- Increment 2 is **code only**: the ARTEX image build and a live end-to-end run are **not yet verified** (they need a
  real image build and the Windows PC). ARTEX is still **not runnable** as a lab engine and stays off by default; the
  lab envelope (no network, canaries, attestation, allow-list intake) is unchanged.

## 2026-12-12 - Offline security lab: ARTEX engine, increment 1 (modes + broker bridge)

### Added
- ARTEX engine **run modes as a setting** (ADR-063 §8.3.2), default `dynamic`: runner `P2P_SANDBOX_LAB_ARTEX_MODE`
  (`dynamic`|`static`, rejected unless the image carries the `artex` engine), injected into the lab job as
  `P2P_LAB_ARTEX_MODE` by the runner and surfaced in the lab `info` advert as `artex_mode` so the gateway and the
  signed attestation record which mode produced a report. Native-only stays the third capability (don't build in the
  engine). [P2P-AI-Nodes/Go/internal/sandbox/lab.go, cmd/p2psandbox/main.go]
- `internal/labartex`: the loopback **broker→OpenAI-compatible bridge** the arm's-length ARTEX talks to for inference.
  Serves `POST /v1/chat/completions` on `127.0.0.1` only, translates to the chat-only Unix-socket broker and back,
  clamps to the broker's limits, coerces roles to its allow-list, optional minted bearer token, and opens no network
  socket (only dials the broker socket). Unit-tested with a fake broker.
- Design [features/offline-security-lab-design.md](features/offline-security-lab-design.md) §8.3 (feasibility assessed
  against the fork: ARTEX is server-only, needs PostgreSQL and the degraded `ARTEX_SANDBOX=off` mode in the sealed
  container), §8.3.2 (run modes) and §8.3.3 (orchestration + precise build status). Fork `Shatoshinakamoto/ARTEX`
  created and verified (AGPL-3.0 intact). Config/feature docs updated.

### Note
- Increment 1 only: the ARTEX lab image, server orchestration, `dynamic`-mode target-app runner and full e2e are the
  next increment; **ARTEX is not yet runnable** as a lab engine. The lab envelope is unchanged.

## 2026-12-09 - Offline security lab: ARTEX public upstream + AGPL-3.0 compliance plan

### Changed
- [features/offline-security-lab-design.md](features/offline-security-lab-design.md) §8.3/§8.3.1: identified the
  public ARTEX Pheonix named — `BaaRai/ARTEX` (continuation of `Autumn-27/ARTEX`, maintained as `RuoJi6/ARTEX`) —
  and verified it is **AGPL-3.0, not LGPL** (GitHub About + LICENSE, 2026-12-09). Added an AGPL-3.0 compliance plan
  (separate program, never linked/vendored; ship source + licence + notices; publish modifications; §13 network
  clause; optional own fork for control, created only when the ARTEX engine is built) and documented ARTEX's
  out-of-the-box behaviour that the lab forbids (Docker-socket worker/egress-proxy containers, MITM proxy, DNS
  enrichment, update check) and must run without. [features/offline-security-lab.md](features/offline-security-lab.md)
  threat-model and limitations updated to match. No code change; the lab envelope is unchanged.
## 2026-12-13 - API reference covers every route again (34 were missing)

### Added
- [docs/api/gateway.md](api/gateway.md): remote hands, bodies and trust routes (`/v1/embodied/hands/*`, `/v1/embodied/bodies`, `/v1/embodied/body/signals`, `/v1/embodied/reputation/{node_key}`); commons consensus, gap reports and federated heads; contributor account routes (`/v1/contributor/*`); admin `/v1/admin/accounts/feed`, `/v1/admin/contributors`, `/v1/admin/contributors/nodes/{peer_id}` and `/v1/admin/head-driver/plans`.
- [docs/api/node-port.md](api/node-port.md): federation hub route `POST /v1/member/embodied` (ENW-1).
- [docs/api/node-local.md](api/node-local.md): new section listing the gateway routes `p2pnode --contributor` and `p2phands` call.
- `python3 -I scripts/check_api_docs.py` reports 0 missing of 493 routes again. Docs only; no code changed. Evidence: [HistoryTest/runs/2026-12-13_112654Z_docs_d2eddff](../HistoryTest/runs/2026-12-13_112654Z_docs_d2eddff/RUN.md) (pass; check 0 missing, its 15 unit tests, bundle current).

## 2026-12-13 - Connector scopes from GitHub shown as separate items

### Fixed
- Gateway connector status: granted scopes are split on commas as well as spaces. GitHub answers `read:org,repo`,
  which showed as one item in the first live GitHub sign-in on Pheonix's PC (display only; no access decision uses it).

## 2026-12-12 - Head driver: context overflow answers 400 naming the limit; PC results ticked

### Changed
- A request over the distributed head's context (`--n-ctx`, default 512) answered a plain 502 `head_driver_error`; it now answers 400 `context_length_exceeded` with the limit from `GATEWAY_HEAD_DRIVER_ARGS`, and the head keeps running (`internal/gateway/head_driver.go`, test `TestHeadDriverContextFullIs400`). [gateway-head-driver](features/gateway-head-driver.md)

### Verified
- PC pass 2026-12-12 (archive `pc-pass-runs-2026-12-12e.zip`): PRC-C-11b head driver 19/19, PRC-B-30 docker-hub-site 68/0, PRC-B-19 docker-sharded, PRC-B-04b docker-multi, PRC-B-03 / PRC-A-15 / PRC-A-16 docker-p2p streaming and cancellation ticked on the roadmap pages.

## 2026-12-12 - Full PC pass on main recorded

### Changed
- The Windows PC local-ci pass on main f9777bd9 is green on all 4 checks (test-all, desktop, volunteer setup.ps1, scripts) and archived as [HistoryTest/runs/2026-12-12_222404Z_local-ci_f9777bd](../HistoryTest/runs/2026-12-12_222404Z_local-ci_f9777bd/RUN.md); linked from [dev-orchestrator.md](features/dev-orchestrator.md) section 8.

## 2026-12-12 - Site advertisement reaches the test stack's directory; send errors are reported (PC finding, docker-hub-site)

### Fixed
- docker-hub-site failed 3 checks since 2026-11-17: the decentralized gateway refuses to post its advertisement to a private address (867b57a0b), every Compose address is private, and the error was swallowed (`last_status` 0). New opt-in `DGW_DISCOVERY_PRIVATE_ALLOW` (INSECURE — DEV ONLY) lets the advert POST alone reach the listed private ranges (never loopback, nothing wider than /16 or /48); `deploy/compose.hub-site.yml` sets it to the stack's own /24. Production behaviour is unchanged. [decentralized-gateway](features/decentralized-gateway.md), [compose-hub-site](configuration/compose-hub-site.md)

### Added
- A failed advertisement send is kept as a fixed reason word (`last_error` in `/v1/admin/decentralized`, e.g. `address_not_allowed`, `connection_refused`, `tls_name_mismatch`, `http_<status>`) and logged once per directory and reason (`decentralized/gateway/src/advertiser.ts`, tests `tests/advert_send.test.ts`).
## 2026-12-12 - PC-RS-1 re-run: a killed replica frees the upload in 89 s

### Changed
- PC re-run of the mid-part kill at 089816ac: 17/17, completion 89 s after the kill (was 903 s) ([record](../HistoryTest/runs/2026-12-12_222929Z_gateway_089816a/RUN.md)). PC-RS-1a now also checks lease renewal during a slow part.

## 2026-12-12 - Windows PC test-all: reserved TCP ports in punch tests, unused C++ test helper

### Fixed
- Go node `internal/reach` test helper `tcpAgent` (punch_tcp_test.go): the TCP listener must take the OS-chosen UDP punch port number, and on Windows that number can sit in a reserved TCP range (Hyper-V/WSL excluded ports), so `TestPunchTCPMappedCandidate` failed at random with "bind: ... forbidden by its access permissions". The helper now starts a fresh agent on a new port (at most 8 tries) only for that refusal; any other listen failure still fails. The product already turns the TCP path off on such a port (QUIC and relay unchanged); unchanged.
- `P2P-AI-Distributed/CPP/runtime/tests/test_verified_model.cpp`: `read_path` is used only by the POSIX TOCTOU case, so the Windows MinGW `-Werror` build stopped on `-Wunused-function`; it is `[[maybe_unused]]` now.

## 2026-12-12 - PC-RS-3 passed: shared VRAM and relay trace joining across replicas

### Changed
- PC-RS-3 ticked (19/19 on the owner's PC, mock model server, [record](../HistoryTest/runs/2026-12-12_204740Z_gateway_ecb0cbf/RUN.md)); the real-GPU part is PC-RS-3a. [gateway-replicas.md](features/gateway-replicas.md) section 3.4 notes Jaeger 2.x's `/api/v3` query paths.

## 2026-12-12 - docker-p2p smoke: unknown-model check matches the gateway; --no-pull finds Ollama 0.40 manifests (PC findings, Docker Desktop)

### Fixed
- `deploy/smoke.py` expected `404 model_not_found` for an unknown model, but a gateway without a model catalog answers a retryable `503 no_capacity` by design: it cannot tell a model that never existed from one whose only node is briefly gone (federation member out of quota, node backend restarting). The check now accepts exactly 404 `model_not_found` (with a catalog) or 503 `no_capacity` (without), so `--e2e-check` is no longer skipped. The gateway is unchanged.
- `scripts/p2p.py docker-p2p --no-pull` looked only under `manifests/registry.ollama.ai`; Ollama 0.40.22 on Windows writes `manifests-v2/ollama.com`. Both layouts are searched now (error lists every path tried) and the copy is written in the layout the stack's Ollama reads. [p2p-docker-smoke](commands/p2p-docker-smoke.md)

## Fixed
- Gateway: a chat for a model that no registered node at the request's trust level lists answered `503 no_capacity` (retryable) when no model catalog was set; it now answers `404 model_not_found`, as with a catalog and as the docker-p2p smoke expects. A model that a busy, draining, quarantined or offline node lists stays 503 (`internal/gateway/model_known.go`, tests `TestKnowsModelTrustAndState`, `TestUnknownModelIs404WithoutCatalog`). [gateway-scheduler](features/gateway-scheduler.md)
- `scripts/p2p.py docker-p2p --no-pull` looked only under `manifests/registry.ollama.ai`; Ollama 0.40.22 on Windows writes `manifests-v2/ollama.com`. Both layouts are searched now and the copy is written in the layout the stack's Ollama reads. [p2p-docker-smoke](commands/p2p-docker-smoke.md)
## 2026-12-12 - Gateway conformance: capped-key case follows the new cap estimate

### Fixed
- `P2P-AI-Gateways/conformance/cases.json`: the capped key's monthly token cap is 12 (was 5). Since the cap estimate
  counts chat-template tokens (one message = prompt + 4 + 3 + 1), a one-word request is estimated at 9 tokens and a
  cap of 5 refused it before dispatch, so `quota.first-request` and `usage.own` failed on every machine (PC run on
  main 5db63ea6). The cases still check one admitted request that overshoots (10 used, 2 left) and a 429 after it.
## 2026-12-12 - Fix: a replica killed mid-part no longer blocks upload completion for 15 minutes

### Fixed
- Shared uploads (`GATEWAY_UPLOAD_SHARED`): a part write held one 15-minute writer lease, so after a replica died mid-part the other replicas answered 409 busy on completion for 15 minutes (PC-RS-1, completed at 903 s). The lease is now 90 s and the writing replica renews it every 30 s while the body streams; a dead writer's lease lapses within 90 s. Test `TestSharedUploadWriterLeaseRenewsAndLapsesSoon`; [run](../HistoryTest/runs/2026-12-12_203957Z_gateway_af32330/RUN.md).

### Changed
- PC-RS-1 ticked for one host (17/17, [record](../HistoryTest/runs/2026-12-12_204307Z_gateway_ecb0cbf/RUN.md)); the two-host NFS/SMB run is PC-RS-1a.
- Documented: a refused POST declared larger than `GATEWAY_MAX_BODY_BYTES` is not read, so Windows clients may see a reset instead of the 413 (PC: 298/300 at 4.1 MiB; 0 resets up to 3.9 MiB).

## 2026-12-12 - ENW-10 measured: commons skills for small models

### Added
- `scripts/research/enw10_small_model_study.py` and [research/enw10-small-model-study.md](research/enw10-small-model-study.md): Qwen2.5 1.5B/3B on the native NEXUS runtime, 24 simulated app tasks (8 with app-update drift). Replay plus model-on-drift reaches 88 % at 3B, against 58 % for the model alone; pasting skills into the prompt lowers success.

## 2026-12-12 - Offline lab: operator setting to require per-run approval for tools such as REA

### Added
- `GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL` (gateway, empty by default; up to 16 lab catalogue tool ids): tools that
  normally run without approval (for example `rea`) need the owner's `approve_tools` approval on this gateway. It only
  adds gates. The list travels in the signed job as `lab.require_approval`; the runner sets
  `P2P_LAB_REQUIRE_APPROVAL` itself, `p2plab` treats those tools as `per-run`, the attestation carries
  `require_approval`, and the gateway refuses a report whose list differs (422). `POST /v1/labs` returns
  `require_approval` when set. Admin settings row, compose pass-through, docs
  ([features/offline-security-lab.md](features/offline-security-lab.md) section 2.2,
  [configuration/volunteer-compose.md](configuration/volunteer-compose.md), [commands/p2plab.md](commands/p2plab.md)).

### Changed
- Owner's decision (Pheonix, 2026-12-12): REA's read-only release audit keeps running without a per-run approval by
  default, like `checksec`; the setting above is the way to require one.

### Fixed
- Desktop core `agents` tests failed on Windows (3 tests: "no cat program at /bin/cat"): they always rendered the
  Unix command form, which names a real `/bin/cat`. The file-writing tests now use the build target's form, as the
  app does (`cfg!(windows)`), and the Unix-only render check runs on Unix only. App code unchanged.
- `app/src-tauri/src/main.rs`: one Coding agents line was not `rustfmt`-formatted (local-ci/desktop `cargo fmt`).

## 2026-12-12 - Offline lab B5 part 2: per-run tool approvals, HAR recordings in labs, WhatWeb, REA and Hadolint

### Added
- `POST /v1/labs` takes `approve_tools`: up to 16 lab catalogue tool ids the caller approves for this lab only. The
  operator decides which tools may be approved at all with `GATEWAY_OFFLINE_LAB_APPROVABLE` (empty by default = none;
  `all` or a comma list). The runner validates the list, sets `P2P_LAB_APPROVED_TOOLS` itself and signs the list into
  the attestation (`approved_tools`); the gateway refuses a report whose signed list differs (422) and returns
  `approved_tools` with the report ([features/offline-security-lab.md](features/offline-security-lab.md) section 2.2,
  [api/gateway.md](api/gateway.md)).
- Lab scans take `.har` recordings: the built-in `p2plab-web` passive checks (19 rules: CSP, clickjacking, HSTS,
  nosniff, Referrer-Policy, version headers, cookie Secure/HttpOnly/SameSite, CORS, verbose 5xx errors, credentials
  in URL parameters, mixed content, directory listings, sensitive files), and the recorded-capture replica started on
  `127.0.0.1:<free port>` for the scan as the `{url}` target of approved dynamic tools
  ([features/recorded-capture-replica.md](features/recorded-capture-replica.md)).
- Runnable catalogue tools: WhatWeb (dynamic, per-run approval, aggression 1, against the replica only), REA's
  read-only `audit-release-exposure` (binary phase, `node-offline` environment) and Hadolint (Dockerfiles), with
  parsers tested on real output. New catalogue vocabulary: universality `capture`, placeholder `{url}` (dynamic tools
  only), env `node-offline`, parsers `whatweb`, `rea-exposure`, `hadolint`; the catalogue now has 30 entries
  ([files/pentest-tools-catalog.md](files/pentest-tools-catalog.md)).
- Toolbox image: whatweb (Debian snapshot), Hadolint v2.16.1 (static binary from the upstream image, pinned by index
  digest), REA 7.1.0 on Node 22.23.5 from the hash-locked `deploy/lab/rea` lock
  ([files/lab-rea-lockfile.md](files/lab-rea-lockfile.md)); `deploy/lab/NOTICE.md` lists them.

### Changed
- The catalogue's `rea` entry is no longer a planned per-run reverse-engineering entry: it is a runnable binary-phase
  entry that runs only REA's read-only release audit (like `checksec`), so it needs no per-run approval (owner's OK
  given 2026-12-12, with an operator setting to require one; see the entry above).
- `scripts/licence_review.py`: reviews `deploy/lab/rea/package-lock.json` (component `sandbox-lab-rea`, optional
  packages skipped because the image installs with `--omit=optional`); deprecated SPDX `+` ids map to `-or-later`.
  `commander` 2.0.0 (inside REA, MIT per its Readme) added to the licence exceptions. `dependency-licences.md`
  regenerated (2395 packages, 0 need review).

### Fixed
- The REA output reader reports a check whose id does not fit the rule-id pattern as `rea-unnamed-check` instead of
  dropping it.

## 2026-12-12 - Opt-in contributor credits for NEXUS-saved tokens; licence exceptions accepted

### Added
- `GATEWAY_CREDITS_NEXUS_SAVED` (default off; owner decision 2026-12-12): prompt tokens a NEXUS node reports it saved
  by packing the prompt earn its contributor credits like served tokens. Only NEXUS nodes or native `nexus/` models
  count; saved tokens are capped by the request's own prompt estimate plus 64 and by the existing prompt ceiling, so
  one request never earns more than with the option off (`credits.go` `nexusSavedCredit`,
  `creditLedger.servedSaved`). Needs `GATEWAY_CREDITS`. Ledger records and `/v1/usage` credits gain `nexus_saved`
  ([features/contributor-credits.md](features/contributor-credits.md)).

### Changed
- `docs/files/licence-exceptions.txt`, `licence-policy.md`, SECURITY-LOG: the six third-party licence exceptions and
  the semgrep `mcp`/`wcmatch` accepted risk of the lab toolbox are now recorded as accepted by the project owner
  (2026-12-12). `dependency-licences.md` regenerated (2263 packages, 0 need review).

## 2026-12-12 - Recorded-capture replica for the offline lab (B5, part 1)

### Added
- `internal/labreplica` and `p2plab replica`: a HAR recording of the person's own web app is served on loopback,
  from memory, so dynamic lab tools have a target without running the app. It keeps one origin, matches exact
  method, path, query and body, replays recorded sequences in order, and answers everything else with a fixed 404.
  `--summary` lists the covered endpoints with parameter names only
  ([features/recorded-capture-replica.md](features/recorded-capture-replica.md), [commands/p2plab.md](commands/p2plab.md)).
- `scripts/lab_replica_e2e.py` (+ `lab_replica_e2e_browser.mjs`): Chromium records a live local app, then the
  replica serves it inside `unshare -rn` and the same page renders with no network
  ([commands/lab-replica-e2e.md](commands/lab-replica-e2e.md)).

### Security
- Request headers and cookies in the HAR are never read; `Set-Cookie` values become `REDACTED`; only allow-listed
  response headers without CR/LF are replayed; other sites in the capture are never impersonated; loopback-only
  listening is enforced before the file is read ([SECURITY-LOG](SECURITY-LOG.md)).

### Not yet
- The lab does not start the replica by itself, and dynamic catalogue tools are still `planned`. Both come with the
  REA engine (B5b), after the ARTEX engine PR 720 merges.

## 2026-12-12 - Usage page, tokens-saved ledger and Coding agents page (B4)

### Added
- Go gateway: `GET /v1/admin/usage/summary[?days=1..366]` (admin and observe keys) returns this month's prompt and
  completion tokens over every key, up to 366 UTC daily totals (kept with the hourly history and saved in
  `GATEWAY_ADMIN_HISTORY_FILE` as `days`), and the tokens-saved ledger: tokens NEXUS nodes reported saving plus the
  tool output the B3 reducers kept out of agent runs, with the top ten keys
  ([features/usage-page.md](features/usage-page.md), [api/gateway.md](api/gateway.md)).
- `GET /v1/usage` adds `tool_output_bytes_saved` and `tool_output_tokens_saved_est` for a key whose agent runs were
  shortened this month.
- Desktop app **Usage** page (gateway and both roles): KPI tiles, a year-long daily heatmap with a screen-reader
  table, the week's top models and keys, and the tokens-saved panel. Counted in tokens, never money. Cached prompt
  tokens show "not measured".
- Desktop app **Coding agents** page (every role): points Claude Code (Anthropic Messages) and Codex CLI (OpenAI
  Responses) on this computer at a P2P-AI gateway. It writes a Claude Code `--settings` file, a Codex profile file
  and the launchers `p2p-claude` / `p2p-codex`, with the model, effort (off, low, medium, high) and context window.
  It can make a "coding agents" key on this setup's gateway or take a pasted key. The person's own
  `~/.claude/settings.json` and `~/.codex/config.toml` are untouched ([features/coding-agents.md](features/coding-agents.md)).
- `TestAgentCLIsThroughGateway`: real Claude Code 2.1.346 and Codex CLI 0.177.3, configured by the desktop core, answer
  through a test gateway (opt-in via `P2P_AGENT_CLI_BIN` and `P2P_AGENT_CONFIG_BIN`).

### Changed
- Desktop core `keys.rs`: key creation is shared with the Coding agents page (`create_secret`, `secret_ok`); the API
  keys page behaves the same.

### Security
- The agents' key lives only in an owner-only key file; agent files hold its path; no command returns it. Every value
  written into a command or config is allow-listed in Rust. The setup's private CA is trusted only for its own
  gateway address. The app refuses to overwrite a Codex profile it did not write ([SECURITY-LOG](SECURITY-LOG.md)).

## 2026-12-12 - Tool-output reducers for agent runs (B3, opt-in)

### Added
- `GATEWAY_TOOL_OUTPUT_REDUCERS` (default `off`; `all` or a list of `go_test`, `pytest`, `git_status`, `build_log`,
  `dedup`): in agent runs the model reads a shortened copy of what `run_tests`, `run_command`, `run_python` and
  `git_status` return. Passing-test, progress and repeated lines are dropped, every error and failure line is kept,
  and a fail-safe sends the original when one would be lost
  ([features/tool-output-reducers.md](features/tool-output-reducers.md)).
- Results that were shortened carry `output_reduced` (reducers, lines before/after, a fixed note). The run object
  has `reduced_tool_bytes`; `tool.completed` events have `reduced_bytes` and, when the fail-safe stepped in,
  `reduce_fallback` ([features/agent-runs.md](features/agent-runs.md)).
- A corpus of real tool output (17 fixtures: go test, pytest, unittest, cargo, node:test, make + gcc, git status,
  grep, a log-writing program) in `internal/gateway/testdata/reducers`, the gate test `TestToolReducerCorpus`, and
  `scripts/tool_reducer_bench.py` (`capture`, `tokens`)
  ([commands/tool-reducer-bench.md](commands/tool-reducer-bench.md)). Gate met: 56.1% fewer o200k_base tokens,
  every hand-labelled failure line kept.

### Security
- The reducers only drop lines and never shorten the output of data commands (`cat`, `grep`, scripts) beyond exact
  repeats. A fuzz test checks that they never invent text, and a faulty-reducer test checks the fail-safe
  ([SECURITY-LOG](SECURITY-LOG.md)).

## 2026-12-12 - Gateway API dialects: Anthropic Messages and OpenAI Responses (B2, EXPERIMENTAL)

### Added
- `POST /v1/messages` and `POST /v1/messages/count_tokens` (Anthropic Messages) and `POST /v1/responses` (OpenAI
  Responses) on the Go gateway's chat path, so Claude Code, Codex CLI and the vendor SDKs can use the network
  directly: text, tool use and tool results, reasoning, structured output (Responses), and each dialect's own
  streaming events ([features/gateway-api-dialects.md](features/gateway-api-dialects.md),
  [api/gateway.md](api/gateway.md)).
- `GATEWAY_API_DIALECTS` (default `anthropic,responses`, or `none`), listed in the admin settings schema.
- Conformance test with the official `anthropic` and `openai` Python SDKs
  (`internal/gateway/api_dialects_sdk_test.go`, `testdata/dialects/sdk_check.py`; skipped unless
  `P2P_DIALECT_SDK_PYTHON` is set).

### Changed
- The test mock node streams tool calls in their own chunk, as Ollama does.

### Security
- The dialects reuse the chat route's auth, rate limits, validators and caps; server-side resources are refused,
  server/built-in tool declarations are left out and counted (`X-P2P-Tools-Dropped`), no state is stored, error
  text echoes only allow-listed type names ([SECURITY-LOG](SECURITY-LOG.md)).

## 2026-12-12 - Offline lab tool catalogue, explained tool selection and toolbox image (ADR-063, EXPERIMENTAL)

### Added
- Lab tool catalogue ([files/pentest-tools-catalog.md](files/pentest-tools-catalog.md)): 29 security tools with kind,
  phase, languages/ecosystems/IaC/protocols, CWE and OWASP ids, cost, licence, approval and (for 8 runnable tools)
  fixed argv and parser; embedded in `p2plab` and validated at every start.
- Target profiler and selector: `p2plab plan` prints which tools would run on a target and why; every scan report
  now has a "Tool plan" table and `tool_errors` ([commands/p2plab.md](commands/p2plab.md),
  [features/offline-security-lab.md](features/offline-security-lab.md) section 2.1). `p2plab catalog` prints the
  catalogue. New variables `P2P_LAB_MAX_COST`, `P2P_LAB_SEMGREP_RULES`, `P2P_LAB_TRIVY_CACHE`.
- The project's own semgrep rule pack, 14 rules for Python, JavaScript/TypeScript and Go
  ([files/lab-semgrep-rules.md](files/lab-semgrep-rules.md)).
- Toolbox image `deploy/Dockerfile.sandbox.lab-toolbox-debian13`: semgrep 1.189.0, bandit 1.9.4, gosec v2.30.0 + Go
  1.27.5, gitleaks v8.30.1, flawfinder, shellcheck, checksec; pinned by `deploy/requirements/sandbox-lab-toolbox.txt`,
  `deploy/lab/gotools` and the APT snapshot ([files/lab-toolbox-requirements.md](files/lab-toolbox-requirements.md),
  `deploy/lab/NOTICE.md`). Compose picks it with `P2P_LAB_DOCKERFILE` + `P2P_LAB_IMAGE`.
- `scripts/offline_lab_e2e.py --offline` (no-network run, fails on tool errors) and `--require-tools`; checks all three
  report files for the planted secret and the target path ([commands/offline-lab-e2e.md](commands/offline-lab-e2e.md)).
- `scripts/licence_review.py` covers the toolbox lock and the Go tools module (tools-only modules are listed through
  their `tool` directives).

### Changed
- External tools are chosen from the catalogue instead of "whatever is on PATH", run with a fresh minimal environment
  and a private HOME/TMPDIR, and their results are health-checked.
- gosec runs without `-quiet` and only when `go` is present, with `GOPROXY=off`, `GOTOOLCHAIN=local`.
- `Finding.secret` is now written to `findings.json`.

### Fixed
- semgrep in the lab used `--config auto`, which needs the Semgrep Registry; with no network it could never run. It
  now uses the local rule pack with `--metrics off`.
- gosec without the `go` command (the lab-debian12 image) printed an empty result, so Go code looked clean; it is now
  skipped with a reason, and load errors are tool errors.
- `findings.json` kept secret values (the built-in secret rules' matching line, bandit's quoted password) and
  absolute paths from tool messages; all three report files are now redacted ([SECURITY-LOG](SECURITY-LOG.md)).

### Security
- gitleaks build dependency rardecode/v2 raised to v2.2.0 (GO-2025-4020), with mholt/archives v0.1.5; govulncheck
  shows no vulnerabilities in the gosec and gitleaks builds. mcp 1.29.0 and wcmatch 8.5.2 (pinned by semgrep) are
  accepted risk ([SECURITY-LOG](SECURITY-LOG.md)).
## 2026-12-12 - PC (Windows) local-ci fixes after the runner reset

### Fixed
- Gateway head driver config check: the group/world-writable binary check now skips Windows (no Unix mode bits,
  Go reports 0666; the folder ACL protects it, same as `licence_facts.go`). It refused every head driver on Windows.
- `TestLoadFeedKeys`: the 0644 refusal is a Unix-only expectation (Windows uses the DACL check).
- Desktop `LocalBoards.tsx`: `Checkbox` `onChange` passes a boolean (`npm run check` failed).
- `cargo fmt` in `P2P-AI-Desktop/core` (`reach_ops.rs`) and a refreshed `setup-bundle.list`.
## 2026-12-12 - Fix: refused request bodies are drained up to the listener's body cap

### Fixed
- The first drain bound (64 KiB) still lost answers to larger refused POSTs on Windows (PC: 63/300 at 300 KB). `drainRejected` now reads a refused body whole when its declared length is within `GATEWAY_MAX_BODY_BYTES` (node listener: the event bound), with a read deadline of 1 s plus 1 s per MiB (at most 10 s, never more than 16 MiB); a body declared larger is not read and the answer says `Connection: close`. Tests: `reject_drain_test.go` (66 KB, 300 KB, 2 MiB on one kept connection); [run](../HistoryTest/runs/2026-12-12_192638Z_gateway_d0a64ea/RUN.md).

### Changed
- PC-RS-2's recovery target for `GATEWAY_NODE_SESSIONS=shared` now reads "heartbeat timeout plus one sign-in (about 35 s)"; about 10 s is the `failover` figure. [gateway-replicas.md](features/gateway-replicas.md) section 6.

## 2026-12-12 - Pack v2 in the commons, consensus skills and recipes, owner bodies (ENW-11, EMB-45, ENW-14, ENW-3, ENW-9)

### Added
- `embodiedpack` reads `nexus-embodb-pack-v2`: head `app_fps`, segments recipes/sounds/vocal, `CheckContent` (recipe value guard, signed speaker consent). Vector `testdata/pack-v2-vector.json` from nexus-engine a8a4640a.
- Commons: v2 content checks at publish, `?fp=` filter, voice segments dropped from downloads once consent expires, `GET /v1/embodied/consensus` (ENW-3, EMB-45). Page: [features/embodied-commons.md](features/embodied-commons.md) sections 11-12.
- `embodiedbody` package and gateway `embodied_body.go`: owner-signed body certs, node-signed event signals, pull proofs (ENW-9). Page: [features/embodied-body.md](features/embodied-body.md).

## 2026-12-12 - Fix: rejected POSTs no longer end in a reset on Windows; replica e2e script shares one node key

### Fixed
- Error answers (`sendErr`) first read up to 64 KiB of an unread request body, with a 1 s read deadline, so net/http keeps the connection instead of closing it with unread data (Windows turned that into a TCP reset: 23 of 1,200 rejected POSTs in the PC pass). Not for 413, not for bodies declared larger than 64 KiB. Test `reject_drain_test.go`; [run](../HistoryTest/runs/2026-12-12_190915Z_gateway_1a77907/RUN.md).
- `scripts/admin_replicas_e2e.py` gave each gateway its own node key, which replicas sharing Redis now refuse (exit 2 on the PC); Redis-backed replicas share one key file. [Run](../HistoryTest/runs/2026-12-12_191214Z_gateway_1a77907/RUN.md): 24 passed.

## 2026-12-12 - Fix: relayed jobs earn contributor credits (PC-RS-4 finding)

### Fixed
- A chat that entered at a gateway replica without the node (replica relay, or failover home-less dispatch) earned the node's contributor nothing; `contributorOf` skipped relayed nodes and the node's own replica never books relayed jobs. It is now booked once, on the replica with the user request, in the shared ledger. Test `credits_relay_test.go` (never zero, never twice; local, relayed and streamed relayed chats); [run](../HistoryTest/runs/2026-12-12_190238Z_gateway_4c6370c/RUN.md). Docs: [contributor-credits.md](features/contributor-credits.md).

## 2026-12-12 - Remote-hands trust: reputation, witnesses, rehearsal (ENW-13, ENW-5, ENW-15)

### Added
- Gateway `embodied_trust.go`: receipt-log inclusion proofs per task, requester disputes, independent witness asks and signed verdicts, `GET /v1/embodied/reputation/{node}` (also in the body directory). Setting `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS`.
- Physical `done` reports (`robot.move`) need a passing simulator rehearsal `{sim, run, result}`.
- Node packages: `embodiedwitness` (statement signing, criteria, rehearsal), `embodiedhands` `Rehearser`, `Witness`, `WitnessOnce`, SSRF-guarded `HTTPSChecker`. Page: [features/embodied-trust.md](features/embodied-trust.md).

## 2026-12-12 - p2phands command and skill task references for remote hands (EMB-43, ENW-6)

### Added
- `P2P-AI-Nodes/Go/cmd/p2phands` (`keygen`, `serve` with `dry` or `exec` executor and a line protocol for NEXUS's executor, `request` with heartbeats and a dead-man test switch). Page: [commands/p2phands.md](commands/p2phands.md). Smoke script `scripts/embodied_hands_smoke.sh`.
- Remote-hands submit takes an optional `task: {pack, skill}` (commons skill reference, never free text), relayed to the provider's executor.

## 2026-12-12 - Embodied gap reports and bounty board (ENW-7, ENW-8)

### Added
- `embodied_gaps.go`: `POST/GET /v1/embodied/gaps` with kinds `cannot_do` (app, version, intent) and `a11y` (control counts), listed only at k distinct reporters with medians. Page: [features/embodied-commons.md](features/embodied-commons.md) section 10.

### Changed
- Plan: EMB-44 and ENW-4 network sides marked done (remote hands with `rehearsal.vm`; scopes carry handles only); ENW-16 done in the private master repository.

## 2026-12-12 - Commons refuses skills with irreversible steps (ENW-12)

### Added
- `embodiedpack.IrreversibleSkills` (P2P-AI-Nodes/Go/embodiedpack/irreversible.go): finds skills whose steps target send/pay/delete/publish/credential labels. The gateway commons refuses such packs at publish (`irreversible_step`).

## 2026-12-12 - Embodied commons federation: pack heads through the hub (ENW-1)

### Added
- `embodied_federation.go`: `GATEWAY_EMBODIED_FEDERATION=off|share|accept|both` (member) and `GATEWAY_EMBODIED_FEDERATION_HUB=off|on` (hub). Members send their own pack heads (`POST /v1/member/embodied`), the hub verifies and relays them as `fed_embodied_heads`, accepting members store them apart and list them at `GET /v1/embodied/federated` with a fetch link. Bodies stay on the publishing gateway. Page: [features/embodied-commons.md](features/embodied-commons.md) section 9.

## 2026-12-12 - Token-cap estimate counts chat-template tokens; p2p.py checks rootless Podman first (PC findings)

### Changed
- The gateway's token-cap pre-check estimate now adds 4 tokens per message, 3 reply-prime tokens and at least 1 output token (`promptEstimate` in `internal/gateway/caps.go`), so a tiny cap refuses a one-word request up front instead of letting it overshoot. Measured counts still reconcile after completion; the request after an overshoot is refused (tests `TestTinyCapRefusesOneWordRequest`, `TestRequestAfterOvershootIsRefused`). [request-and-project-caps](features/request-and-project-caps.md)
- `scripts/p2p.py` `docker-*` commands and `stack-up` stop with exit 3 before building when rootless Podman lacks the memory, pids or cpu cgroup controllers (as `deploy/volunteer/setup.sh` already did). [container-engines](features/container-engines.md)

### Fixed
- `scripts/e2e_check.py` "monthly token cap enforced -> 429" passes when either of the two capped requests is refused; the PC run 182647Z_gateway_72e270e had the first one refused and read only the second.
## 2026-12-12 - Embodied remote hands relay, body directory and provider helper (EMB-43, ENW-2, ENW-6, EMB-47)

### Added
- Gateway `embodied_hands.go` (`GATEWAY_EMBODIED_HANDS=on`, off by default): provider adverts, `GET /v1/embodied/bodies` directory, signed-scope task submit, provider long poll, requester heartbeat/cancel, provider final report. Page: [features/embodied-hands.md](features/embodied-hands.md).
- Node library `P2P-AI-Nodes/Go/embodiedhands`: provider that re-verifies scopes, admits by the owner's policy and the master revocation list, and gates every executor step (lease from heartbeats, cancel, expiry, revocation).

### Changed
- `embodiedscope` revocation list wire format is now `{list, sig}` with sorted keys so it matches the private master (`GET /v1/embodied/revocations`); a vector from the master is checked by `TestMasterVector`.

## 2026-12-12 - DCO sign-off for contributions (PRC-G-09, PRC-G-10, R-017)

### Added
- The maintainer chose the Developer Certificate of Origin over a CLA. `scripts/check_dco.py` fails on any non-merge commit from 2026-12-13 on without a `Signed-off-by:` matching its author; it runs in the local CI "scripts" check. CONTRIBUTING.md explains `git commit -s`.

## 2026-12-12 - Go node logs why it refuses the gateway certificate (PC finding, PRC-C-01/C-04)

### Fixed
- The Go node wrote nothing when it refused the gateway's TLS certificate (wrong CA, no CA file, wrong pin), so an operator could not tell why it stayed offline; only the gateway logged `tls: bad certificate`. It now logs one line `tls: refused gateway certificate host=... reason=... served_leaf_sha256=... hint="..."` per gateway and reason, at most every 5 minutes, with no pins, paths or keys (`P2P-AI-Nodes/Go/internal/node/tls_reject_log.go`, tests in `tls_reject_log_test.go`; [node-gateway-tls](features/node-gateway-tls.md#7-troubleshooting)).

## 2026-12-12 - Scheduler replay EV-2 to EV-4 (PRC-G-29a/b/c)

### Added
- EV-2: `replay.ESSearcher`/`replay.Search` (seeded (1+lambda)-ES, accept only on a held-out tail); `sched-replay search`.
- EV-3: `internal/sched/costmodel` (least-squares latency model, JSON, held-out error, `Predictor` stub, not wired); `sched-replay costmodel`.
- EV-4: `Reloads` metric in the replay harness; `internal/sched/evict` (LRU vs Belady vs learned); `sched-replay evict`.
- Nothing is applied to the live gateway; a measured PC trial is PRC-G-29d.

## 2026-12-12 - Traceability references and local CI gate (PRC-H-07, PRC-H-08)

### Added
- `scripts/audit_traceability.py`: `path::TestName` references (the test must be in the cited file); `test_audit_traceability.py` now 14 tests.
- Local CI: the P2P-AI `scripts` check runs `audit_traceability.py --check` (and its tests); `test_local_ci.py` checks the wiring.
- Matrix: references for R-004, R-022, R-023, R-035, R-052, R-060, R-062, R-064, R-065, R-067 (R-023 has no implementation and stays design only). Audit report regenerated: 54 rows, 138 references, 0 broken.

## 2026-12-12 - `p2p.py dev debug` and `dev exec` (PRC-H-11, G-08)

### Added
- `dev debug gateway|tools-node --launch-file PATH [--force] [--debug-port N]`: opt-in delve (v1.27.2) / debugpy (1.8.22) variant of one dev service, port on host `127.0.0.1` only, VS Code attach config written without overwriting unless `--force`. `dev exec SERVICE -- ARGV` (no shell). New `deploy/Dockerfile.debug.gateway`, `deploy/Dockerfile.debug.node-python`. Page: [commands/p2p-dev.md](commands/p2p-dev.md). 9 new tests in `DevStackTests`.

## 2026-12-12 - Traceability audit script and destructive chaos modes (PRC-E-25, PRC-E-17)

### Added
- `scripts/audit_traceability.py` (+ `test_audit_traceability.py`, 11 tests): checks every path, symbol, test and HistoryTest run cited in `docs/REQUIREMENTS_TRACEABILITY.md`; generated report `docs/audits/traceability-audit-2026-12-12.md`. [Command page](commands/audit-traceability.md).
- `scripts/load-soak.sh --chaos daemon|disk|memory` with `--allow-daemon-restart`, `--allow-disk-fill`, `--allow-memory-stress`, `--chaos-disk-mb`, `--chaos-mem-limit-mb`, `--chaos-stress-mb` and `--dry-run`; `deploy/compose.chaos-disk.yml` (node-b `/data` as a bounded tmpfs); `scripts/test_load_soak_chaos.py` (11 tests, docker faked). [Command page](commands/load-test.md#destructive-chaos-modes).

### Changed
- `load-soak.sh` cleanup no longer runs `compose down -v` when a destructive-mode safety check refused the run.
- Matrix: R-002, R-009, R-021 mark removed Python/Rust gateway references as history; audit-log pass 4.

## 2026-12-12 - EV-1 scheduler weight replay harness (PRC-G-29)

### Added
- `internal/sched/replay` (deterministic offline simulator, strict bounded parsers, EV-2 `Searcher` stub) and `cmd/sched-replay` (`--trace`, `--weights`, `--fleet`, `--baseline`, `--json`). Docs: [feature](features/sched-replay.md), [command](commands/sched-replay.md). No gateway file changed.

## 2026-12-12 - `scripts/p2p.py dev up|down|status` (NX-5, PRC-G-26)

### Added
- `dev up|down|status` generates a Compose project with one named project-store volume (`p2p-projects`) mounted read-write only into the gateway, tools node and IDE containers; non-root, no privileged, loopback-only port, `--dry-run` prints the plan. Page: [commands/p2p-dev.md](commands/p2p-dev.md). `DevStackTests` in `scripts/test_p2p_runner.py`.

## 2026-12-12 - Desktop: editable "My boards" goal, task and roadmap boards (PRC-G-28, G-17)

### Added
- `P2P-AI-Desktop/app/src/localBoards.ts`, `src/components/LocalBoards.tsx`, `tests/local-boards.test.ts`: local boards with opt-in edit mode, schema-versioned, size-capped, validated on load; shown under the Task boards panel in `pages/Nodes.tsx`. See [desktop-local-boards](features/desktop-local-boards.md). `npm test` now includes the new test file.

## 2026-12-12 - `internal/agent` leaf slice: tool-argument checks and helpers (ADR-051 R-3, PRC-F-28d1)

### Changed
- Moved `workspaceTool` (now `agent.WorkspaceTool`), `agent_args.go`, `agent_repair.go`, `agent_environment.go`, `agent_runs_texttools.go`, the tool-example table and the name allow-list/`safeField`/`capUTF8` helpers to `internal/agent`. `agent_forward.go` in package gateway keeps the old names. No behaviour change. Constants `agentMaxCallsPerStep` and `maxToolArgBytes` now take their value from `agent` (one definition).
- `import_boundary_test.go`: `agent` imports nothing of the gateway.

## 2026-12-12 - `internal/api` leaf slice: rate limits and lockout (ADR-051 R-3, PRC-F-28c1)

### Changed
- Moved `TokenBucket`, `RateLimiter`, `AuthFailTracker` and the ADR-053 helpers `evictOldest`/`rateKey` from package gateway to `internal/api/ratelimit.go`; aliases and forwarders stay behind. No behaviour change. New `AuthFailTracker.Sizes()` replaces a test's access to unexported maps.

## 2026-12-12 - `internal/registry` leaf slice: model catalog, UMD, recommender (ADR-051 R-3, PRC-F-28a1)

### Changed
- Moved the model catalog (load, validation, `Lookup`, `PinnedDigest`, `List`), the UMD block and the recommendation engine from package gateway to `internal/registry` (`catalog.go`, `umd.go`, `recommend.go`). Package gateway keeps type aliases and forwarding funcs; no behaviour change. New exported accessors `Entries()`/`Sources()` replace cross-package reads of unexported fields.
- `import_boundary_test.go`: `registry` may import only the leaf `licence`.
- `Node`/`Registry` stay in gateway (see PRC-F-28a residual in [page F](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md)).

## 2026-12-12 - Gateway package split begins: `sched`, `federation`, `master` leaf packages (ADR-051 R-3, PRC-F-28)

### Added
- `internal/sched` (until-solved-index ladder maths), `internal/federation` (nested-hub rules) and `internal/master` (signed opt-in, released-profile verifier, master origin constants), each with its own tests.
- `internal/gateway/import_boundary_test.go`: parses sub-package imports and fails if a lower-trust package (`api`, `attach`) imports `master`/`federation`, a leaf imports anything of the gateway, or any sub-package imports package `gateway`.

### Changed
- Pure moves with `git mv`; package gateway keeps forwarding aliases (`sched_forward.go`, `federation_forward.go`, wrappers in `master_owner.go`). No behaviour change; the gateway suite passes unchanged.
- Test evidence: [HistoryTest run](../HistoryTest/runs/2026-12-12_151848Z_gateway_c701fbb), gateway suite pass.
- Docs: [architecture.md](architecture.md) "Gateway package seams", ADR-051 status note, [page F](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md) PRC-F-28a..d (`registry`, `attach`, `api`, `agent` not built).

## 2026-12-12 - Failover of a running job to another node, opt-in (PRC-E-26, PRC-F-06)

### Added (off by default)
- `GATEWAY_JOB_FAILOVER=on` (`job_failover.go`): a job whose attached node is lost while it runs (heartbeat expiry, session drop, optional stall after `GATEWAY_JOB_FAILOVER_STALL_SEC`) is re-run from scratch on another eligible node, at most `GATEWAY_JOB_FAILOVER_MAX_MOVES` times (default 1, max 2). A stream that already sent text is not resumed: it ends with the stable code `job_moved_restart_required` (NDJSON `code`, SSE `error.type`). Targets need the same or higher trust level and the same model digest. Moves are counted in the job record (`moves`) and `p2p_gateway_job_moves_total{outcome}`. Docs: [features/job-failover.md](features/job-failover.md), [configuration/gateway-job-failover.md](configuration/gateway-job-failover.md).
- Cross-node recovery test for the file-to-artifact workflow (`job_failover_artifacts_test.go`): the model node dies mid-step, the run finishes on the other node, the artifact is registered once. Test evidence: [HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10](../HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10/RUN.md).

### Changed
- Nothing with the switch off (the legacy plan walk is unchanged).

## 2026-12-12 - Desktop "Contribute this computer" and `p2pnode --contributor` (PRC-B-31 follow-up)

### Added
- Desktop app Account page: opt-in **Contribute this computer** panel (bind, show nodes and score, unbind) for the
  built-in Go node; sign-in with scope `contribute` held in memory only and signed out after each action.
- `p2pnode --config F --contributor bind|status|unbind [--contributor-peer PEER]` (token on stdin, one JSON line out).
- `scripts/contributor_desktop_e2e.py`: real account service + gateway + `p2pnode` (23 checks).

### Fixed
- The gateway's node attachment port now serves the contributor's own routes (`/v1/contributor/challenge|nodes|score`,
  never the admin ones) through the main API pipeline; a node's `gateway_url` is that port, so before this a node
  could not reach them (404, found by the new e2e script).
- Docs: [features/contributor-accounts.md](features/contributor-accounts.md) 4.1, [features/desktop-account-sign-in.md](features/desktop-account-sign-in.md).

## 2026-12-12 - Gateway replicas: node sessions and relayed jobs survive a replica crash (PRC-B-01a)

### Added (off by default)
- `GATEWAY_NODE_SESSIONS=failover` (`shared_node_failover.go`): option C step 2. Another replica takes a stopped replica's node sessions over from HMAC-sealed records in Redis (compare-and-set; capabilities replayed through the normal checks), so nodes keep their tokens; relayed chat jobs are dispatched home-less through a command queue (`P:nsess:cmdq:<peer>`) and an event stream per dispatching replica (`P:nsess:jev:<replica>`), so they survive the crash of the node's replica. A replica silent for three liveness refreshes counts as stopped; one coming back drops the sessions taken from it. Docs: [gateway-replicas.md](features/gateway-replicas.md) section 3.5.
- Numbered job events (`event_seq_v1`, NODE-SPEC section 3): the gateway lists the feature in the auth answer and drops event copies by number; the Go node numbers its events and, with the feature only, sends a lost event again after a network error or 5xx (0.5/1/2/4 s).

### Changed
- `nodeAttach.dispatchOrigin` split into `buildRun`, `promptTokensOf`, `awaitJob` and `answer` (shared with the home-less dispatch); `capabilities` split into `applyCaps` (replayed on takeover). No behaviour change with the switch off.

## 2026-12-12 - Account service email verification (opt-in)

### Added
- `ACCOUNTS_EMAIL_VERIFY=off|on|require` (off by default) with `ACCOUNTS_MAIL_DIR` or `ACCOUNTS_SMTP_ADDR`
  (+ `ACCOUNTS_SMTP_USER`, `ACCOUNTS_SMTP_PASSWORD_FILE`) and `ACCOUNTS_MAIL_FROM`; `POST /v1/me/email/verify`,
  `GET|POST /verify-email`, `POST|DELETE /v1/admin/accounts/{id}/email-verified`; `email_verified` in account views and
  `email_verify` in `/v1/config`. `require` grants `operate` and `contribute` only to confirmed addresses.
- `scripts/account_service_smoke.py` checks email verification with the real binary.
- Docs: [features/account-service.md](features/account-service.md) "Email verification", [commands/p2p-accounts.md](commands/p2p-accounts.md).

## 2026-12-12 - Session-end revocation and a revocation feed for gateways without a hub (PRC-B-39)

### Added
- Account service: gateway tokens carry a pairwise session id `sid` (`s_` + 26 base32). Every session end (sign-out,
  ending it on the account page, refresh reuse, session cap) records a session revocation. `GET /v1/revocations?since=`
  with a per-gateway feed key (`ACCOUNTS_GATEWAY_FEED_KEYS_FILE`, SHA-256 digests, owner-only file).
- Gateway: `GATEWAY_ACCOUNTS_FEED_KEY` (+ `_FILE`), `GATEWAY_ACCOUNTS_FEED_POLL_SEC` (30), `GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC`
  (600, fail closed; 0 = off) poll pinned homes; `GET /v1/admin/accounts/feed`. Hubs carry session revocations in the
  new hub-signed command `fed_acct_sessions`.
- Docs: [features/gateway-universal-accounts.md](features/gateway-universal-accounts.md) section 10.

### Changed
- Gateway tokens now include `sid` (before: only account-API tokens). Verifiers that allow-list claims already allow it.
## 2026-12-12 - Gateway request and project caps, pre-dispatch cap check, tier prompt check, measured ETA (PRC-F-35, F-38, G-06, G-08)

### Added
- Go gateway `caps.go`: opt-in `monthly_request_cap`, `project_monthly_token_cap`, `project_monthly_request_cap` on user keys (admin `PATCH /v1/admin/keys/{id}`, shown in the key record); project named by `X-P2P-Project`, counters saved in `GATEWAY_STATE_FILE`. Docs: [features/request-and-project-caps.md](features/request-and-project-caps.md).
- `capPrecheck` in `infer`: a request whose token estimate (prompt + requested output) cannot fit the key or project cap is refused with 429 before dispatch; usage is reconciled with measured counts afterwards.
- `prompt_check.go` and `GATEWAY_TIER_PROMPT_CHECK` (default on): tier notes are checked against the original prompt and the climb stops on drift. Docs: [features/tier-prompt-check.md](features/tier-prompt-check.md).
- `eta.go`: `: p2p` SSE status carries `eta_s` from measured tokens/s and prompt size, with `eta_basis` and `tokens_per_s` ([features/gateway-metrics.md](features/gateway-metrics.md)).

### Changed
- Token cap now also refuses when used + estimate is above the cap (was: only when used was at or above it). `attachments_test.go` uses a 1000-token cap instead of 1. `mockNode` got a `reply` field.

Test evidence: [HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735](../HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md) (`go test ./...` in P2P-AI-Gateways/Go: 11 packages passed, 0 failed).

## 2026-12-12 - C++ stage cancel, streaming, version negotiation, sanitizer build, C++ node hello check (PRC-E-16, PRC-F-09, PRC-F-10, PRC-F-11, PRC-F-32, PRC-F-39)

### Added
- `P2P-AI-Distributed/CPP`: caller-initiated cancel on `StageHead` (checked between steps, sealed Cancel, loopback and mTLS tests incl. slot release and a dropped peer), per-token streaming (`on_token`, serve `RUNS`/`TOKEN`, `--stream on`), stage Open version negotiation (opt-in, `--protocol-range`), cancel from the caller (SIGINT/SIGTERM, `P2PHEAD1 CANCEL`). Docs: [commands/p2p-stage-head.md](commands/p2p-stage-head.md), [commands/p2p-stage-worker.md](commands/p2p-stage-worker.md), `P2P-AI-Distributed/CPP/protocol/protocol-v0.2.md` sections 8-9, `P2P-AI-Distributed/CPP/docs/features/sharded-inference.md`.
- CMake option `P2PGPU_SANITIZE` (ASan + UBSan for the whole C++ build; `P2P-AI-Distributed/CPP/BUILD.md`).
- `P2P-AI-Nodes/CPP`: the node refuses a gateway `protocol_version` outside its announced 1..1 (the hello already sent `protocol_min/max`); new test `hello_announces_protocol_range_and_checks_the_answer`.

### Fixed
- `execution_plan.hpp` `authorize_plan`: signed integer overflow on a hostile plan lifetime (found by UBSan), see [SECURITY-LOG.md](SECURITY-LOG.md).

### Not done
- PRC-F-37 stays open, split into F-37a (drift check, needs a judge) and F-37b (redundant sampling, needs a second tail); see [roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md).
- Test evidence: [cpp-distributed Release](../HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000) 21/21, [sanitizers](../HistoryTest/runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000) 21/21, [node-cpp](../HistoryTest/runs/2026-12-12_141129Z_node-cpp_0000000) 181/181. Both distributed runs: C++ built without llama.cpp, so the head binary's watcher and signal paths ran only through the library tests.

## 2026-12-12 - zstd negotiation, pull on assignment, structured job log fields (PRC-G-12, G-02, E-11)

### Added
- `P2P-AI-Nodes/Go/zcodec/` (+ tests): bounded gzip/zstd codec shared by the Go node and gateway; dependency `github.com/klauspost/compress` v1.20.5 (OSV checked 2026-12-12). Opt-in zstd: node config `compress_zstd`, gateway `GATEWAY_COMPRESS_ZSTD`, negotiated per peer through capabilities `compression` and the signed command's `accept_compression`; `result_zstd_b64`, `prompt_zstd_b64`, `files[].zstd_b64`. [features/compression.md](features/compression.md). lz4 not built.
- `P2P-AI-Nodes/Go/internal/node/assign_pull.go` (+ test with a fake Ollama): config `pull_on_assign` (default false, needs `allow_pull`): a run for a missing model is pulled, digest-checked, mismatch deleted and refused. [features/node-model-disk-quota.md](features/node-model-disk-quota.md).
- JSON job logs (`--log-json`) of the Go node and Python node carry `event_id`, `peer_id`, `job_id`, `stage_id`, `model_digest`, `gateway_request_id` and timings (`duration_ms`, `*_duration_ns`, `tokens`); plain text mode unchanged. Rust and TypeScript not done.
- `P2P-AI-Gateways/Go/internal/gateway/compress_zstd.go` (+ test); small edits in `node_attach.go` (`decodeResult`, `accept_compression`).

### Changed
- `node.go` capabilities `compression` is now `["gzip"]` or `["gzip","zstd"]`; go.mod/go.sum of both Go modules gain klauspost/compress.
- Test evidence: [node-go](../HistoryTest/runs/2026-12-12_140358Z_node-go_9654735), [gateway](../HistoryTest/runs/2026-12-12_140403Z_gateway_9654735), [node-python](../HistoryTest/runs/2026-12-12_140405Z_node-python_9654735).

## 2026-12-12 - Skip gate, status-schema test, release workflow, licence and stale-row fixes (PRC-E-09, E-10, E-19, G-03, G-11, G-15)

### Added
- `scripts/check_required_tests.py` and `scripts/test_check_required_tests.py` (24 tests): skip gate; [commands/check-required-tests.md](commands/check-required-tests.md). Not wired into CI (PRC-A-25).
- `scripts/test_status_schema.py` (9 tests): static check of the same `/status`, `/healthz` and gateway `/health` fields in all five nodes and the Go gateway; [commands/test-status-schema.md](commands/test-status-schema.md). Source-level only, not a live run.
- `.github/workflows/release.yml`: on a `v*` tag, multi-arch (amd64, arm64) images of gateway, node-go, egress and web to GHCR with BuildKit SBOM and provenance, then SLSA L3 provenance through `slsa-framework/slsa-github-generator` v2.1.0 (referenced by tag, as the generator requires; every other action pinned by SHA). Never run: first run is PRC-E-18 / PRC-A-25.

### Changed
- `deploy/desktop-commander/package.json` + `package-lock.json`: override `exceljs.unzipper` 0.11.6 (MIT) removes `binary`, `buffers` 0.1.1 (no licence) and `chainsaw`; the lockfile loses 84 packages and changes nothing else. Documented in `docs/files/desktop-commander-pin.md` and `docs/files/licence-policy.md`; `dependency-licences.md` not regenerated yet. Not run against a real `.xlsx` (PRC-G-11).
- `STATUS.md`: the `p2p-ai-model-network/worker` and `/gateway` rows now say the folder was removed on 2026-11-08 (PRC-G-15).

### Removed
- `P2P-AI-Nodes/Python/gui/worker_gui.py` and its README: the never-launched Tkinter prototype; nothing in code referenced it and the Node Manager replaces it (PRC-G-03). Mentions updated in `docs/gui-roadmap.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, `STATUS.md`, `P2P-AI-Nodes/Python/README.md`.

Test evidence: [status-schema](../HistoryTest/runs/2026-12-12_135512Z_status-schema_9654735/RUN.md) (9 passed), [skip-gate](../HistoryTest/runs/2026-12-12_135512Z_skip-gate_9654735/RUN.md) (24 passed). Skipped: PRC-G-10 (needs the owner's CLA or DCO choice, PRC-G-09).

## 2026-12-12 - A7 setup switch and second closure pass over MASTER-TODO, production-readiness and the architecture/security pages (PRC-F-00 to PRC-F-39)

### Added
- `P2P_NODE_CONCURRENCY_FROM_OLLAMA` (0|1, default 0, Go node only) in `deploy/node-native-entrypoint.sh`: writes `concurrency_from_ollama` so the node takes `max_concurrent_jobs` from `OLLAMA_NUM_PARALLEL`. `deploy/volunteer/compose.yml` passes it with `OLLAMA_NUM_PARALLEL`; `deploy/volunteer/setup.sh` writes it as 1 with the bundled Ollama and a hardware-profile value (ADR-048 A7). Docs: `commands/node-entrypoint.md`, `configuration/volunteer-compose.md`.
- [roadmap page F](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md): tagged items PRC-F-00 to PRC-F-39.

### Changed
- `MASTER-TODO.md`: 9 `[~]` rows closed with remaining ids (3 stay `[~]`). `production-readiness.md`: API, Supply chain and Containers closed, Limits/Enrolment/Ops text updated, 8 rows stay 🟡. `features/tool-capability-plan.md` item 9 built. `universal-architecture.md` (3), `security-model.md` (3), `protocol-and-api.md` (2), `SECURITY.md` (1) partial rows closed with remaining ids.

Test evidence (not archived in HistoryTest yet): `python3 -I scripts/test_node_entrypoint.py` 35 OK; `python3 -I scripts/test_volunteer_hardware.py` 13 OK; `go test -run TestPickAssistByScore ./internal/gateway` ok.

## 2026-12-12 - Opt-in GPU backend for docker-p2p and closure of 14 partial rows (PRC-A-14, page E)

### Added
- `scripts/p2p.py docker-p2p --backend cpu|gpu` (default `cpu`) and `--gpu-count N` (1-8, default 1): `gpu` writes an
  owner-only Compose override with `deploy.resources.reservations.devices` (`capabilities: [gpu]`) for `p2p-ollama`, sets
  one-job-at-a-time and size/time bounds (Ollama and gateway settings), and prints a warning that the GPU may also draw
  the display. Docs: [features/docker-gpu-backend.md](features/docker-gpu-backend.md),
  [commands/p2p-docker-smoke.md](commands/p2p-docker-smoke.md). No live GPU run yet (PRC-E-01).
- [roadmap page E](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-E.md): 26 new tagged items (PRC-E-01 to PRC-E-26).

### Changed
- `NEXT_TODO.md`: 14 `[~]` rows closed with their remaining ids, 10 stay `[~]` with the reason. C++ `TODO.md` Cancellation stays `[~]`.

Test evidence: [HistoryTest/runs/2026-12-12_134635Z_p2p-runner_64d722e](../HistoryTest/runs/2026-12-12_134635Z_p2p-runner_64d722e/RUN.md) (`scripts.test_p2p_runner`, docker faked: 62 passed, 0 failed).

## 2026-12-12 - Gateway replicas: shared upload storage, shared node sessions, shared attached-node VRAM, relayed trace join (PRC-A-02, PRC-A-06, PRC-B-01, PRC-B-09, PRC-B-16, PRC-B-41)

### Added (all off by default)
- `GATEWAY_UPLOAD_SHARED=on`: upload sessions and files on a volume every replica mounts; the two indexes are kept
  consistent with a Redis lock and version (`shared_files.go`, new package `internal/sharedindex`, writer and completion
  leases in `internal/uploads/manager.go`, `uploads.OpenManager` + `EnableShared`, `AttachmentStore.UseShared`).
  Docs: [features/upload-sessions.md](features/upload-sessions.md) section 8.
- `GATEWAY_NODE_SESSIONS=shared`: pending hellos and sessions (token digests only) recorded in Redis; a node call that
  lands on another replica is forwarded to the holder through Redis (`shared_node_sessions.go`), so the node port needs
  no source-IP affinity. Docs: [features/gateway-replicas.md](features/gateway-replicas.md) section 3.2.
- `GATEWAY_RELAY_SHARED_VRAM=on`: attached nodes (home and relayed entries) take the shared GPU memory reservations by
  peer id (`scheduler.go`, `Registry.SetAttachedVRAM`). Section 3.3.
- `GATEWAY_RELAY_TRACE_JOIN=on`: relayed jobs carry the caller's traceparent inside the relay HMAC; the home replica's
  `relay.serve` and node spans join the trace (`tracer.startContinued`). Section 3.4 and
  [features/request-tracing.md](features/request-tracing.md).
- Admin settings schema lists the four switches.

### Changed
- Node session and workspace grant lookups go through `sessionDigest` / `grantDigest` (same digests as before).
- Tests: [race run](../HistoryTest/runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md) 81 passed / 0 failed; [whole Go module](../HistoryTest/runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md) 10 of 10 packages.
## 2026-12-12 - Project version history and node readings (PRC-B-36b)

### Added
- Go gateway: `GET /v1/projects/{id}/workspace/versions[?limit=N]` and `GET /v1/projects/{id}/workspace/versions/{n}` (viewer): each workspace version with key id, time, source (`editor`, `restore`, `draft_main`, `node_sync`) and counts of added, changed and deleted files; the detail adds changed paths. Bounded to 500 versions and 200 paths each; older versions are not listed (G5).
- Go node: `GET /status` carries `readings` (`cpu_util_pct`, `gpu_util_pct`, `ram_util_pct`, `temp_c`, null when unknown, and the limits) (G3).

### Notes
- PRC-B-36 split into 36a to 36d in the [partial-row closure](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md); 36d (`setup.ps1` volunteer support) was already built 2026-11-15; 36c deferred (ADR-034).

## 2026-12-12 - Contributor accounts with MFA bound to node keys, combined score, shared credits ledger (PRC-B-31, PRC-B-32, PRC-B-33)

### Added
- Account service: scope `contribute` (never default, gateway audiences only), granted only to a passkey or
  password + TOTP sign-in; password-only asks get 403 and the audit event `contribute_needs_mfa`.
- Gateway (`GATEWAY_CONTRIBUTOR_ACCOUNTS=off|on|require`, off by default; `_FILE`, `GATEWAY_CONTRIBUTOR_MAX_NODES`):
  `POST /v1/contributor/challenge`, `POST|GET /v1/contributor/nodes`, `DELETE /v1/contributor/nodes/{peer_id}`,
  `GET /v1/contributor/score`, `GET /v1/admin/contributors`, `DELETE /v1/admin/contributors/nodes/{peer_id}`. A node is
  bound by an Ed25519 proof of its identity key over a single-use challenge. Approvals book a bound node's credits to
  the account; `require` refuses unbound public nodes. Combined score per contributor (pooled reputation x credit quality).
- Go node: `p2pnode --contributor-proof KEYFILE --gateway-id ID --challenge C`.
- Docs: [features/contributor-accounts.md](features/contributor-accounts.md).

### Changed
- `GATEWAY_CREDITS` now works with `GATEWAY_REDIS_URL`: the ledger is shared by replicas in Redis
  (`credits_shared.go`); `GATEWAY_CREDITS_FILE` is refused together with Redis.

## 2026-12-12 - Reach mode switch and LAN paths in link statistics (PRC-B-38)

### Added
- Gateway: `GATEWAY_REACH_MODE` = `auto` (default, unchanged behaviour) | `public` | `off`, a ceiling that only turns reach
  settings off (`reach_mode.go`); in the admin settings schema, so the desktop Gateway settings page offers it; one start
  log line names what it turned off; `GET /v1/admin/reach/stats` gains `mode` and `mode_off` (names only).
- Go node: node.json `reach_mode` (same three words); drops reach blocks (main and upstreams, also `upstreams_file`),
  refuses a relay-name `gateway_url`, skips relay-only adverts in discovery, and `off` also stops LAN discovery.
- Reach dialer: `net=lan|wan` at the end of `p2preach dial outcome=ok ...` and `reach dial kind=punch ... outcome=ok`
  lines (`internal/reach/netscope.go`); fixed words, never addresses.
- Desktop: per-link **LAN (direct, QUIC / TLS over TCP)** badge; Connectivity page shows the gateway's reach mode and the
  settings it turned off.
- Docs: [features/reach-mode.md](features/reach-mode.md); nat-traversal-design 4.9, desktop-app, native-reach,
  lan-discovery, commands/p2preach updated.

## 2026-12-12 - Windows lab test fix and API docs gaps from the PC run

### Fixed
- Gateway `TestWorkspaceToolsNodeAnswers` gives its fake node a 3 s heartbeat allowance (was 1 s), so a stalled
  Windows PC no longer drops the node before the "never answers" case times out (PC run
  `HistoryTest/runs/2026-12-12_131119Z_gateway_9bfb8b0`: 409 instead of 504 once; 20/20 alone and the next full run passed).
- Gateway `TestPlacementFiltersByTrust` closes the plan journal like its sibling tests, so Windows can delete the temp
  dir (PC re-run `HistoryTest/runs/2026-12-12_130429Z_gateway_032ccd4`, 20/20 cleanup failures).
- Node `internal/lab` `TestRunWritesReport` uses `t.Chdir`, so the working directory is restored and Windows can delete
  the temp tree (PC run `HistoryTest/runs/2026-12-12_124356Z_node_b2e46d6`, 5/5 cleanup failures).
- `docs/api/gateway.md`: documented `GET /v1/admin/recommend` and the seven embodied commons routes
  (`check_api_docs` 6 missing -> 0; PC run `2026-12-12_124344Z_docs_b2e46d6`). The 10 Windows-only gateway test
  failures from the same PC run (`2026-12-12_123859Z_gateway_b2e46d6`) are fixed by PR 721.

## 2026-12-12 - codex-linux: installed Codex CLI opt-in (ADR-039 choice O10 B)

### Added
- `p2p-codexbox-linux --codex-cli PATH` and runner setting `P2P_SANDBOX_CODEX_CLI`: run Codex's sandbox stage from
  the owner's installed Codex CLI ("your Codex install (not pinned)") instead of the pinned helper. The helper keeps
  every other control and re-checks the CLI on each call (owner and mode, not in the workspace, `codex --version` in
  the tested range 0.177.x, no bundled bubblewrap beside it); when a check fails the pinned stage runs. The probe
  reports `confinement.stage`. See [features/codex-linux-sandbox.md](features/codex-linux-sandbox.md) §4a.
- Runs: [helper unit + clippy](../HistoryTest/runs/2026-12-12_125014Z_codexbox-linux_0aac111/RUN.md),
  [non-root e2e 7/7](../HistoryTest/runs/2026-12-12_125015Z_codexbox-linux_0aac111/RUN.md),
  [Go node + real helper](../HistoryTest/runs/2026-12-12_125028Z_node-go_0aac111/RUN.md), all pass.

## 2026-12-12 - Windows-only gateway test fixes (PC local-ci red on main)

### Fixed
- Gateway Go tests that failed only on the Windows PC run (main's `local-ci/test-all` was red at step 2 since
  2026-12-07): file-mode checks in the connectors, coord queues, schedules, settings shares, channels, embodied
  commons and chat memory tests now skip on Windows (no Unix mode bits there; Go reports 0666), and the connector
  catalog tests put the temp secret path into JSON with forward slashes (a `C:\Users\...` path made an invalid
  `\U` escape). Product code is unchanged.
## 2026-12-12 - Sandbox runs register each collected file as an artifact (PRC-B-11)

### Added
- `internal/gateway/runs.go` calls `registerJobOutputs` for every file of a run's verified archive (`runOutputsFromZip` in `job_artifacts.go`); the `POST /v1/runs` answer carries `outputs` (`artifacts` with id, sha256, bytes, download_url; `artifacts_skipped` with fixed codes). Downloads use `GET /v1/artifacts/{id}/download`. Tests: `TestRunsOutputsAsArtifacts`, `TestRunOutputsFromZipRefusals`. See [job artifacts](features/job-artifacts.md).

## 2026-12-12 - Gateway starts and supervises the head driver; plan-signed jobs routed (PRC-B-21, PRC-C-07)

### Added
- `internal/gateway/head_driver.go` (+ test): opt-in `GATEWAY_HEAD_DRIVER*` keys, supervised `p2p_stage_head --mode serve` child (fixed argv, allow-listed binary, bounded restarts), plan pool, `POST /v1/admin/head-driver/plans`, and a hook in `Gateway.infer` that serves a chat of a model with an approved signed plan through the head. See [gateway head driver](features/gateway-head-driver.md).
- Surgical edits: `config.go` (field, env load, validation), `server.go` (field, init, route, infer hook, Close).

## 2026-12-12 - Node protocol negotiation and node's own limits on register/heartbeat (PRC-B-52, PRC-B-54)

### Added
- Gateway: `protocol_min`/`protocol_max` in `hello` and `/v1/nodes/register`; highest common version answered as `protocol_version`, else 426 `unsupported_protocol_version`; nodes sending nothing are v1 (`internal/gateway/node_enrol.go`).
- Gateway: `max_concurrent_jobs` and `rate_limit_per_min` on `/v1/nodes/register` and `/v1/nodes/heartbeat`, bounded; scheduled within min(`GATEWAY_NODE_MAX_INFLIGHT`, node's own).
- Nodes (Go, Rust, Python, TypeScript, C++) send `protocol_min: 1, protocol_max: 1` in hello; the Go node refuses an answer other than 1.
- Spec: NODE-SPEC 1.1 and 7.1. Tests: `node_enrol_test.go`.

## 2026-12-12 - Job artifacts (slice D) and encrypted backups (PRC-B-11, PRC-B-57)

### Added
- `registerJobOutputs` (`internal/gateway/job_artifacts.go`): multi-output job helper over the artifact registry.
- `p2p-backupcrypt` (`internal/backupcrypt`, `cmd/p2p-backupcrypt`): opt-in AES-256-GCM seal/open for backup directories.
- `docs/runbooks/backup-restore.md` and `scripts/test_backup_runbook.py` (backup -> encrypt -> restore -> compare).
- No new configuration keys: the helper uses the existing `GATEWAY_UPLOAD_*` and `GATEWAY_ARTIFACT_RETENTION_SEC`; the backup key comes from a 0600 file or `P2P_BACKUP_KEY_HEX`.

## 2026-12-12 - Opt-in JSON logs in the Rust, Python, TypeScript and C++ nodes and the web app (PRC-B-17, PRC-B-18)

### Added
- Nodes: `--log-json` / `P2P_NODE_LOG_JSON=1` (exactly `1`) writes each log line to stderr as `{"ts","level","msg"}`; off by
  default. Quotes, control characters, DEL and U+2028/2029 are escaped so one call is one line (CWE-117); no stacks (CWE-532).
  Files: `Rust/src/logjson.rs`, `Python/p2pnode/logjson.py`, `TypeScript/src/logjson.ts`, `CPP/src/logjson.cpp`.
- Web app: `P2P-AI-Web/TypeScript/src/lib/log.ts`, `WEB_LOG_JSON=1`; the 8 `console.error` calls now use `logError`.
- Tests: Rust 4/4, Python 4/4, TypeScript 5/5, web 5/5 pass. C++ `tests/logjson.cpp` written, CMake target not run (dependencies could not be fetched); see roadmap B page.

## 2026-12-12 - Property fuzz of toolkit parsers (PRC-B-13, partial)

### Added
- `scripts/property_fuzz_toolkit.test.mjs`: dependency-free fixed-seed property fuzz with a time budget
  (`FUZZ_BUDGET_MS`, `FUZZ_SEED`) for the fs-workspace parsers; not coverage-guided. 5 properties, pass 5/0.

### Notes
- PRC-D-07 not built: the Python gateway was retired (ADR-031); see roadmap D page.

## 2026-12-12 - Fuzz targets and opt-in JSON logs (PRC-A-26, PRC-B-05, PRC-B-17)

### Added
- 12 Go fuzz targets for node and gateway decoders (embodiedpack, embodiedscope, receiptlog, labattest, join file,
  routing profile, replay fleet/trace, shared board, context-pool vectors); 20 s each, no crash found.
- Go node `--log-json` / `P2P_NODE_LOG_JSON=1`: one JSON object per log line (off by default).

## 2026-12-12 - Embodied network: commons, remote-hands scopes, receipt log verifier (EXPERIMENTAL)

### Added
- Plan [roadmap/EMBODIED-NETWORK-PLAN.md](roadmap/EMBODIED-NETWORK-PLAN.md): nexus rows EMB-40..47 plus new ENW-1..16
  (commons federation, body directory, consensus skills, split-knowledge errands, witnessed done, leases, accessibility
  gap reports, exploration bounties, one-owner body, irreversible-never-remote, receipt-backed reputation).
- `P2P-AI-Nodes/Go/embodiedpack`: Go reader of NEXUS `nexus-embodb-pack-v1` packs, checked against a pack the Rust
  crate wrote; a Go subset is accepted by the Rust `pack-verify`.
- Gateway [embodied commons](features/embodied-commons.md) (`GATEWAY_EMBODIED_COMMONS`, off by default): publish/list/
  fetch packs, replay votes (Wilson score, no self-votes), app-update warnings at k reporters.
- `P2P-AI-Nodes/Go/embodiedscope`: [remote-hands scope grammar](features/embodied-remote-hands-scope.md).
- `P2P-AI-Nodes/Go/receiptlog`: [receipt log verifier](features/receipt-log-verifier.md) for the Private master's
  EMB-46 log.
- Runs: [gateway + node packages](../HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae/RUN.md) pass,
  [Rust/Go pack interop](../HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae/RUN.md) pass.

## 2026-12-09 - Offline security lab built (ADR-063, EXPERIMENTAL)

### Added
- Offline security lab ([features/offline-security-lab.md](features/offline-security-lab.md)): sandbox-only
  pentests of your OWN code, off by default. Gateway `POST /v1/labs` (`GATEWAY_OFFLINE_LAB`, needs `GATEWAY_EXEC`)
  takes a target as a `file_id` upload xor a held `project_id`+`path` — a strict allow-list with no URL/host/IP
  field (`lab_field_not_allowed`) — and dispatches one signed `lab` job. The lab runner (`p2psandbox` with
  `P2P_SANDBOX_OFFLINE_LAB=on`) runs `lab` jobs only in a `network_mode: none` container, runs egress canaries
  before and after each job, and returns an Ed25519 attestation the gateway verifies (rejecting with
  `lab_egress_detected` if egress was possible). The native engine `p2plab` (`cmd/p2plab`, `internal/lab`) runs a
  built-in RE2 pattern scanner plus `gosec` (and `semgrep`/`bandit`/`trivy` if present) and writes
  `findings.json`, `findings.sarif` (SARIF 2.1.0) and a redacted `report.md`; an optional chat-only node model
  broker (Unix socket, no network) triages findings by rule id and count only.
- Lab signing key is an ephemeral in-process Ed25519 key by default (never on disk or a shared volume the node
  could read); the gateway pins the public key from the node's capability record each attach.
- Lab runner image [`deploy/Dockerfile.sandbox.lab-debian12`](../deploy/Dockerfile.sandbox.lab-debian12) (p2psandbox
  + p2plab + `gosec` v2.30.0, GOSUMDB-verified), overlay
  [`deploy/volunteer/compose.lab.yml`](../deploy/volunteer/compose.lab.yml) (profile `offline-lab`), `setup.sh
  --offline-lab` and the desktop **Offline security lab** option ([commands/p2plab.md](commands/p2plab.md)).

### Changed
- `deploy/node-native-entrypoint.sh`: new `P2P_NODE_LAB_INFER_SOCKET`/`P2P_NODE_LAB_INFER_MODEL` render the model
  broker into `node.json` (Go node only, validated).
- `deploy/volunteer/compose.yml`: gateway service passes `GATEWAY_OFFLINE_LAB*` (off by default).

## 2026-12-08 - Offline security lab design (ADR-063, accepted)

### Added
- Design [features/offline-security-lab-design.md](features/offline-security-lab-design.md) and ADR-063 (proposed):
  sandbox-only pentests of a person's own code and apps. Labs have no network but their own loopback, take targets
  only by upload or project version (no URL/IP fields), run egress canaries before and after, and return a
  runner-signed attestation with a SARIF/Markdown report. Native engine first; ARTEX only arm's-length inside a lab
  (opt-in). L1-L7 answered: every option supported as a setting, recommended defaults, guards kept. Nothing built.

### Fixed
- `P2P-AI-Desktop/core/setup-bundle.list` refreshed for Go files added on main (agent guardrail, licence view,
  node state by peer id); PC `local-ci/desktop` failed its `setup_bundle.py` check on main without it.

Test evidence: [HistoryTest/runs/2026-12-08_205808Z_docs_e5b6152](../HistoryTest/runs/2026-12-08_205808Z_docs_e5b6152) (pass).

## 2026-12-08 - Tool shares (N6), node state by peer_id, .nxm auto plans (NR-21)

### Added
- Gateway `tool_share.go` (`GATEWAY_TOOL_SHARES=on`, default off): N6 tool shares. A project editor's app shares
  picked local tools (`POST /v1/tool-shares`, long-poll `GET .../calls`, answer `POST .../calls/{id}`, Stop
  `DELETE`); agent runs take `tool_shares` and get the new run tool kind `peer` (`peer_<share>__<server>__<tool>`)
  ([features/tool-shares.md](features/tool-shares.md)). Unblocks the desktop redesign's Phase 10.
- Gateway `nxm_plans.go` (`GATEWAY_NXM_PLANS=on`, default off): `POST /v1/admin/plans/auto` picks the fewest stages
  from the `.nxm` slices attached nodes advertise and signs a `P2PGPU-PLAN-V1` plan
  ([features/nxm-auto-plans.md](features/nxm-auto-plans.md)). Go node `nxm_slices.go`: config `nxm_slices`, sent as
  capability `nxm_slices`.

### Changed
- `POST /v1/admin/nodes/state` also takes `peer_id` (40 hex) instead of `node`, so the desktop can drain or
  quarantine an attached node by its peer id; `GET /v1/admin/nodes/attached` shows `admin_state` per node.

Test evidence: [HistoryTest/runs/2026-12-08_201610Z_gateway_7fe9c03](../HistoryTest/runs/2026-12-08_201610Z_gateway_7fe9c03) (pass),
[HistoryTest/runs/2026-12-08_201915Z_node_7fe9c03](../HistoryTest/runs/2026-12-08_201915Z_node_7fe9c03) (pass).

## 2026-12-08 - served_model_engine on chat answers; p2pai mission command

### Added
- Gateway: every chat answer (`/v1/chat/completions`, `/v1/completions`, `/api/chat`, `/api/generate`) carries
  `served_model_engine` (`ollama` or `nexus-proxy`, engine kind only) in the non-stream body and in the last stream
  chunk (`served_engine.go`; P2P-AI-IDE HX-12 / I8a, owner goals G-07 and G-16).
- `p2pai mission start|list|get|events [--follow]|dossier|pause|resume|stop` (Go CLI, `cmd/p2pai/mission.go`; G-19)
  ([commands/p2pai.md](commands/p2pai.md)).

Test evidence: [HistoryTest/runs/2026-12-08_105811Z_gateway_58df9f7](../HistoryTest/runs/2026-12-08_105811Z_gateway_58df9f7) (pass),
[HistoryTest/runs/2026-12-08_110041Z_clients_58df9f7](../HistoryTest/runs/2026-12-08_110041Z_clients_58df9f7) (pass).

## 2026-12-08 - Agent guardrail for agent runs and foreman loops (NR-20) and project licence view

### Added
- `internal/guardrail` (gateway, byte-identical copy in the Go node): Go port of nexus-engine's defensive agent
  guardrail (`mcp_nx::guardrail`, 64b253b4) with the same decision order, reason codes and audit hashes; the shared
  test vectors pass ([features/agent-guardrail.md](features/agent-guardrail.md)). Defensive patterns only; the
  offensive ARTEX console is not part of P2P-AI.
- Gateway `GATEWAY_AGENT_GUARDRAIL` (default `off`) with `_MAX_TURNS`, `_MAX_TOKENS`, `_MAX_SIDE_EFFECTS`,
  `_APPROVAL_AT` and `_HOSTS`: agent runs get turn/token/side-effect budgets, an approval threshold through the
  existing approval gates, an optional host scope for internet tools and hash-chained `tool.guard` events; the run
  view shows `guardrail`.
- Go node config `foreman_guardrail` (default off): the same guardrail on foreman loops (approval = refusal there).
- `GET /v1/projects/{id}/licence`: read-only view of a project's effective licence acceptance (for the
  P2P-AI-IDE licence display, I8b).

Test evidence: [HistoryTest/runs/2026-12-08_081157Z_gateway_0e18d69](../HistoryTest/runs/2026-12-08_081157Z_gateway_0e18d69) (pass),
[HistoryTest/runs/2026-12-08_081437Z_node_0e18d69](../HistoryTest/runs/2026-12-08_081437Z_node_0e18d69) (pass).

## 2026-12-08 - Roadmap: ADR-051 RS-2 ticked

### Changed
- `docs/MASTER-TODO.md` and `docs/DECISIONS.md` (ADR-051): RS-2 is built in the private master repository, PR 32 (Go master gateway
  on the pinned public gateway through `ext` + `gatewayrun`). Docs only, so no test run here; the Private run is
  `HistoryTest/runs/2026-12-08_050647Z_master-gateway_005414e` in the private master repository.

## 2026-12-08 - serde_json 1.0.157 (security)

### Security
- serde_json updated to 1.0.157 in `P2P-AI-Desktop/app/src-tauri`, `P2P-AI-Desktop/core`, `P2P-AI-Nodes/Rust`,
  `P2P-AI-Nodes/nativebox` and `P2P-AI-Nodes/winbox-codex` for RUSTSEC-2026-0650 and RUSTSEC-2026-0649.
  Evidence: `HistoryTest/runs/2026-12-08_073852Z_rust-deps_1301589`.

## 2026-12-08 - Registry restructure (ADR-051 R-1, R-2, RS-1)

### Added
- Gateway `GATEWAY_ROUTE_SNAPSHOT` (default `off`) and `GATEWAY_ROUTE_SNAPSHOT_MS` (1-1000, default 50): requests rank a
  frozen copy of the routing state without the registry lock (`route_snapshot.go`); `AcquireKV` re-checks the live
  node, so capacity stays exact. `BenchmarkRank1024Parallel`: 1.60 ms -> 0.61 ms per rank of 1,024 nodes on 4 cores.
- Public packages `P2P-AI-Gateways/Go/ext` (compile-time extension routes under `/v1/ext/` and `/v1/admin/ext/`,
  read-only attach and job hooks) and `gatewayrun` (the gateway's start-up, shared by `cmd/gateway` and private builds)
  ([features/gateway-extensions.md](features/gateway-extensions.md)).

### Changed
- R-1 complete: every outside registry read goes through `Registry` methods or `Reg.View`; `TestRegistryMutexRatchet`
  is a hard guard (0 direct `.Reg.mu` / `.Reg.Nodes` sites). `/v1/admin/fit` now writes its reply after releasing the lock.
- `AcquireKV` refuses a node that is no longer the registered one (stale plans).

Test evidence: [HistoryTest/runs/2026-12-08_045915Z_gateway_b7c5a42](../HistoryTest/runs/2026-12-08_045915Z_gateway_b7c5a42) (pass; snapshot 0.56 ms vs 1.56 ms per parallel rank).

## 2026-12-08 - ADR-056 licence routing on the existing registry

### Added
- Licence registry id `mnpl-0.1` (Mistral Non-Production Licence, Codestral) and flags `no-host`,
  `host-is-distribution`, `distill-derivative`, `output-naming` (ADR-056 built on ADR-046/047, Pheonix 2026-12-08).
- Gateway rule L0 `GATEWAY_LICENCE_SHARED_NETWORK` (default `on`): a model whose licence forbids hosting is refused
  with 403 `licence_conflict`, also for requests without a licence constraint.
- Gateway `GATEWAY_MODEL_LICENCES_FILE` / `GATEWAY_MODEL_LICENCES_UNVERIFIED` (`licence_facts.go`) and the generated
  `deploy/model-licenses.json` (`scripts/license_policy.py facts`)
  ([configuration/model-licenses.md](configuration/model-licenses.md)).
- Licence receipts `X-P2P-Model-License` and `X-P2P-License-Obligations` (`GATEWAY_LICENCE_RECEIPTS`, default `on`).
- `scripts/ollama_models.py --commercial-only` (ADR-056 L-F1).

### Changed
- `deploy/ollama-models.json`: `qwen2.5:3b` and `qwen2.5-coder:3b` carry `"licence": "qwen-research"` (non-commercial).
- Licence mirrors (CLI, desktop, web) and text fingerprints re-synced; `licence_mirror_sync_check.py` expects 26 ids.
- ADR-056 status: Accepted, L0/facts/receipts built ([DECISIONS.md](DECISIONS.md)).
- Gateway ADR-051 R-1 step: `registry_facade.go` methods replace 26 of the 41 direct `.Reg.mu` lock sites outside
  the registry; `TestRegistryMutexRatchet` baseline lowered to 15 (no behaviour change; covered by the gateway run below).

Test evidence: [HistoryTest/runs/2026-12-08_042346Z_gateway_64d7fc1](../HistoryTest/runs/2026-12-08_042346Z_gateway_64d7fc1)
(gateway + licence packages, pass), [HistoryTest/runs/2026-12-08_042621Z_licence_64d7fc1](../HistoryTest/runs/2026-12-08_042621Z_licence_64d7fc1)
(scripts 26 + 11 tests, mirror sync, CLI, desktop 46/46, web 182/182, pass).

## 2026-12-08 - Opt-in routing left from ADR-049/051/052, tool score gate, roadmap re-check

### Added
- Gateway `GATEWAY_SPEED_SCORE=bandwidth` (ADR-049 point 1, default `tps`): the speed term compares B_eff = tokens/s x
  the GB the gateway placed for the model, so nodes serving big models no longer look slow; `bandwidth_gb_s` in the
  explain view ([features/runtime-routing.md](features/runtime-routing.md)).
- Gateway `X-P2P-Route: climb-best[:tiers]` with `X-P2P-Task-Class` on agent runs (ADR-052, `climb_best.go`): each task
  starts on the rung with the lowest expected climbing cost for its class, from Beta posteriors over the gateway's own
  validated test results.
- Gateway `GATEWAY_TOOL_SCORE_MIN`, `GATEWAY_TOOL_SCORES_FILE`, `GATEWAY_TOOL_SCORE_ALLOW` (tool-capability item 12):
  a model below the scorecard minimum gets no write or exec tools (403 `model_below_tool_score`)
  ([features/tool-score-gate.md](features/tool-score-gate.md)). `scripts/toolcall_scorecard.py --save-score FILE`
  writes that file.
- Gateway tests `BenchmarkRank1024` and `TestRegistryMutexRatchet` (ADR-051 D38 and the R-1 guard).

### Changed
- Gateway ranking builds the per-node explain maps only for the admin explain view and the job record (ADR-049
  point 3): 4.73 ms / 24,603 allocations -> 1.92 ms / 2,075 allocations per rank of 1,024 nodes. Same order.
- Universal roadmap re-checked against the code: MASTER-TODO, NEXT_TODO and OWNER-GOALS rows that were already built
  are ticked or marked partial (D2, D32, A6, A7, ADR-053 Go audit, D63, replicas relay, federation 7h/7i, Pass 7 port,
  G-15); D52 deferred (Go-only nodes). Totals regenerated.
- Test runs: [2026-12-08_030211Z_gateway_8fcbc6c](../HistoryTest/runs/2026-12-08_030211Z_gateway_8fcbc6c/RUN.md)
  (9 packages pass, benchmark 2.05 ms/op), [2026-12-08_030207Z_scripts_8fcbc6c](../HistoryTest/runs/2026-12-08_030207Z_scripts_8fcbc6c/RUN.md)
  (scorecard 12/12).

## 2026-12-07 - Connectivity operator statistics (ADR-026 5b)

### Added
- Gateway: `GET /v1/admin/reach/stats` (admin, `admin_observe`): counts of the in-process volunteer relay
  (`GATEWAY_REACH_RELAY_OFFER`) and the HTTPS rendezvous (`GATEWAY_REACH_RENDEZVOUS`) by `kind:outcome`, quota hits,
  bytes, live registrations and the 50 busiest gateway ids (reach_stats.go taps the services' own log lines; bounded,
  counts only). Rate-limited rendezvous connects are now logged.
- Desktop: Connectivity page "Relay you offer" shows quota hits and the 20 busiest gateways; new panel "Services this
  gateway runs for others" (Gateway and Both) reads the gateway's counters on a click (core `reach_ops.rs`, command
  `reach_op_stats`).
- Docs: nat-traversal-design.md 4.9, volunteer-relay.md, reach-rendezvous.md 4.3, desktop-app.md, api/gateway.md.
- Test runs: [2026-12-07_203653Z_gateway_2b4d86a](../HistoryTest/runs/2026-12-07_203653Z_gateway_2b4d86a/RUN.md), [2026-12-07_203659Z_desktop_2b4d86a](../HistoryTest/runs/2026-12-07_203659Z_desktop_2b4d86a/RUN.md),
  [2026-12-07_203735Z_desktop-ui_0d317bb](../HistoryTest/runs/2026-12-07_203735Z_desktop-ui_0d317bb/RUN.md) (UI smoke 80/80).

## 2026-12-07 - Signed fit cards: model-hash match (NR-15)

### Added
- `GATEWAY_FIT_CARD_MODEL_MATCH` (off|report|require, default report): the gateway compares a signed card's
  `model_sha256` with the digest the node reports; `model_match` in `GET /v1/admin/fit`; `require` drops other cards.
  Evidence: `HistoryTest/runs/2026-12-07_230311Z_gateway_a68925e`.

## 2026-12-07 - Signed fit cards for fit routing (NR-15, nexus-engine RTM-19 gateway half)

### Added
- Gateway `fit_signed.go`: verifies `nexus-fit-card-v1` measured cards from nodes (`fit_signed` capability) against
  pinned keys in `GATEWAY_FIT_CARD_KEYS`; a valid card replaces the node's own claim for that model (`source: signed`,
  `signed_by` in `GET /v1/admin/fit`). Test card copied from nexus-engine (`testdata/fit-cards/measured.json`, test key).
- Go node `fit_signed.go`: config `fit_signed_cards` (tag -> card file) sends the cards; a bad file stops the start.
- Evidence: `HistoryTest/runs/2026-12-07_225556Z_gateway_0016d9b`.

## 2026-12-07 - Opt-in runtime routing: context buckets, exact KV, prefix affinity, tier spill (ADR-048/049/050, B2)

### Added
- Go node (`node.json`, all off by default): `ctx_buckets` rounds a job's context up to 2048..131072 (capped by
  `max_context_tokens`) and reuses a loaded runner whose context is big enough, so the backend stops reloading the
  model for near-equal `num_ctx` values; `result_copy: on_request` sends `result_gzip_b64` only when the command asks;
  `concurrency_from_ollama` takes `max_concurrent_jobs` from `OLLAMA_NUM_PARALLEL` (1-64). `loaded` entries now carry
  `context_tokens` and `kv_bytes_per_token` when known (runtime_hints.go).
- Gateway (all off by default): `GATEWAY_CTX_AFFINITY`, `GATEWAY_KV_EXACT`, `GATEWAY_PREFIX_AFFINITY` (+
  `_ENTRIES`), `GATEWAY_TIER_SPILL_SEC` (runtime_routing.go). Non-streamed jobs now ask the node for the result copy
  (`result_copy: true`; older nodes ignore it).
- Docs: [features/runtime-routing.md](features/runtime-routing.md); DECISIONS ADR-048/049/050 status updates;
  NODE-SPEC config keys and loaded-entry fields; docker-compose.md gateway rows.
- Test runs: [2026-12-07_202607Z_gateway_d266dc6](../HistoryTest/runs/2026-12-07_202607Z_gateway_d266dc6/RUN.md),
  [2026-12-07_202851Z_node-go_d266dc6](../HistoryTest/runs/2026-12-07_202851Z_node-go_d266dc6/RUN.md).

## 2026-12-07 - Chat channels and the browser tool bundle (PRV-23m H3, A10)

### Added
- Gateway: chat channels bridge (`GATEWAY_CHANNELS=on`, off by default): Telegram (long polling), Slack (Events API,
  `POST /v1/channels/slack/events`) and Discord (interactions, `POST /v1/channels/discord/interactions`). Accounts link
  to a key with a one-time code (`POST /v1/channels/links`, `GET /v1/channels`, `DELETE /v1/channels/links/{id}`).
  Ask only: no tools, approvals or connectors. Docs: [features/chat-channels.md](features/chat-channels.md).
- Gateway: tool bundle `browser` (`web_search`, `web_fetch`, `web_browse`) for the chat's Browse mode.
- Test run: [2026-12-07_200413Z_gateway_1c5b78e](../HistoryTest/runs/2026-12-07_200413Z_gateway_1c5b78e/RUN.md).

## 2026-12-07 - Open federation hub joins name a signed-in operator (NR-18 follow-up, B3b)

### Added
- Gateway (hub): `GATEWAY_FEDERATION_HUB_OPERATOR=on` makes every open (tokenless) member hello carry
  `X-P2P-Operator`, an `operate` token checked offline against `GATEWAY_FEDERATION_HUB_OPERATOR_KEYS` (exact
  `_ISSUER` and `_AUDIENCE`). Member records keep the pairwise subject (`operator`); at most
  `GATEWAY_FEDERATION_HUB_OPERATOR_MAX` (default 3) members per person. New refusal codes `operator_required` and
  `operator_limit` (federation_hub_operator.go).
- Gateway (member): `GATEWAY_FEDERATION_OPERATOR=on` with `GATEWAY_FEDERATION_OPERATOR_AUDIENCE` sends a fresh
  operator token on every open hello, from the same sign-in as discovery publishing.

### Changed
- One operator signer per gateway (`sharedOperatorSigner`) serves discovery and federation, so the rotating refresh
  token has one writer; `PUT|DELETE /v1/admin/discovery/operator` now also works when only the federation side is on.
- Docs: operator-identity-and-limits.md section 4.2, public-consume.md, federation-hub.md.
- Test run: [2026-12-07_195052Z_gateway_ed37e02](../HistoryTest/runs/2026-12-07_195052Z_gateway_ed37e02/RUN.md).

## 2026-12-07 - Desktop "Sign this gateway in" (NR-18 follow-up)

### Added
- Go gateway `discovery_operator_admin.go`: admin-only `PUT|DELETE /v1/admin/discovery/operator` stores or removes the
  operator refresh token in `GATEWAY_DISCOVERY_OPERATOR_REFRESH_FILE` (0600, atomic); 404 when the feature is off.
- Volunteer setup `--operator-issuer URL --operator-audience AUD` (with `--open-enrollment`; options.json rows
  "Operator sign-in: ..."), compose passes `GATEWAY_DISCOVERY_OPERATOR*` with the client `p2p-desktop` and the refresh
  file `/data/operator-refresh.token` in the gateway's own data volume.
- Desktop core `operator.rs` + `account::start_with_scopes` / `Signed::into_refresh`; Tauri commands
  `account_operator_status|begin|wait|sign_out`; Account page panel "Sign this gateway in" (scope `operate` only; the
  token goes to the gateway and is never kept by the app).
- Docs: [features/operator-identity-and-limits.md](features/operator-identity-and-limits.md) section 4.1, API rows,
  volunteer-setup and volunteer-compose rows, desktop-account-sign-in note. Evidence: desktop 196 tests + clippy
  (../HistoryTest/runs/2026-12-07_193223Z_desktop_6c644e1/RUN.md), setup
  (../HistoryTest/runs/2026-12-07_193303Z_volunteer_75e9657/RUN.md; the run before it failed only on a stale
  setup-bundle.list), gateway 8/8 packages (../HistoryTest/runs/2026-12-07_193222Z_gateway_6c644e1/RUN.md).

### Fixed
- `P2P-AI-Desktop/core/setup-bundle.list` was stale on main (17 files missing); refreshed.

## 2026-12-07 - Bounded security state evicts, never clears (ADR-053 step 4)

### Security
- Go gateway `bounded_state.go` (`evictOldest`, `rateKey`): the IP/key rate limiter, the auth-failure tracker and its
  lockouts, the reach rendezvous connect budget (gateway and p2preach), the licence-attestation retry pacing and the
  account service's sign-in/sign-up limiter no longer clear their whole map when full; they drop entries that no
  longer matter, then the least recently used eighth. IPv6 addresses are counted per /64 for these limits.
  [features/bounded-security-state.md](features/bounded-security-state.md). Evidence: gateway 8/8 packages
  (../HistoryTest/runs/2026-12-07_191536Z_gateway_739524a/RUN.md), p2preach reach
  (../HistoryTest/runs/2026-12-07_191927Z_node-go_739524a/RUN.md).

### Changed
- ADR-053 status: built for Go too. MASTER-TODO: ADR-053 step 4 and the stale D63 box (sampling options already reach
  nodes since PRV-23b) ticked.

## 2026-12-07 - Media jobs on NEXUS nodes (ADR-062 MJ1 + MJ2)

### Added
- Go gateway `media_jobs.go`, `media_mark.go`, `media_gate.go`, `media_caps.go`: opt-in (`GATEWAY_MEDIA`) routes
  `GET /v1/media/kinds`, `GET|POST /v1/media/jobs`, `GET /v1/media/jobs/{id}`, `POST /v1/media/jobs/{id}/cancel`;
  locked child-safety prompt gate plus the switchable intimate rule; jobs go to attached nodes reporting `media` with a
  signing key, at the requested trust level; outputs need a NEXUS `nexus-synthetic-mark/1` mark signed by that key and
  are stored as the key's artifacts for 30 days. Settings `GATEWAY_MEDIA_KINDS`, `_PUBLIC`, `_GATE`, `_LIKENESS`,
  `_PER_DAY`, `_INTIMATE_RULE`.
- Go node `media_job.go` (+ copies of the mark checker and gate): `media_kinds` / `media_voice` config, capabilities
  `media{v:1, kinds, signing_key}` from the native runtime, `media_job` command calling NEXUS's image, speech and music
  routes with the node's own gate and mark check; `cancel_job` and shutdown stop it (`Executor.SetStop`).
- Docs: `docs/features/media-jobs.md`, NODE-SPEC 3.2 and 10, API rows (gateway, node-local), seven config rows,
  ADR-062 built note. Evidence: gateway 8/8 packages (../HistoryTest/runs/2026-12-07_130720Z_gateway_e71e673/RUN.md), node 16/16 (../HistoryTest/runs/2026-12-07_131014Z_node_e71e673/RUN.md), API docs 0 missing
  (../HistoryTest/runs/2026-12-07_131154Z_docs_e71e673/RUN.md).

### Changed
- Artifacts: a gateway-made artifact may carry a media type (`image/png`, `audio/wav`) that bypasses the extension
  allow-list after its header is checked again.

## 2026-12-07 - NEXUS answer receipts, token savings and the sealed chat memory store (ADR-061 NI1, C1 B, C3 B)

### Added
- Go node `nexus_receipt.go`: an allow-list of NEXUS response headers (execution and runtime mode, quality tier,
  prefix hash, elapsed time, images de-duplicated) reaches the completed event as `nexus_receipt` (NODE-SPEC 3.3).
- Go gateway `nexus_receipts.go`: the job's own key sees `nexus {original, packed, saved, receipt}` on
  `GET /v1/jobs/{id}` and in the stream's `: p2p` comment for answers of `nexus-proxy` nodes or native models;
  `/v1/usage` adds `nexus_tokens_saved` / `nexus_tokens_original` for the month; opt-in admin list
  `GET /v1/admin/nexus/receipts` (`GATEWAY_NEXUS_RECEIPTS_ADMIN`).
- Go gateway `chat_memory.go`: opt-in sealed per-key chat memories `GET|PUT|DELETE /v1/memory`
  (`GATEWAY_CHAT_MEMORY`, `GATEWAY_CHAT_MEMORY_KEY_FILE`; AES-256-GCM, key id as associated data).
- Docs: `docs/features/nexus-receipts-chat-memory.md`, NODE-SPEC 3.3, three config rows, API rows, ADR-061 built note.

### Evidence
- [2026-12-07_122257Z_gateway_59cb2b7](../HistoryTest/runs/2026-12-07_122257Z_gateway_59cb2b7/RUN.md): go vet, 8/8 Go gateway packages pass (receipt and memory tests), API docs 0 missing.
- [2026-12-07_122535Z_node_59cb2b7](../HistoryTest/runs/2026-12-07_122535Z_node_59cb2b7/RUN.md): go vet, 16/16 Go node packages pass (receipt header and forgery tests).

## 2026-12-07 - Dev-Orchestrator head-only swarm runs as an option (ADR-039 M6 option B)

### Added
- `GATEWAY_ORCH_SWARM_COUNT` (`members` default, `head`; Dev-Orchestrator only): with `head`, `POST /v1/nexus/swarm`
  may run one hub node as head without a grant when too few nodes hold swarm places; its NEXUS runtime finds the
  stages by its own peering. Public-trust requests only, and only on nodes whose record says `own_peering`.
- Go node: `nexus_native.swarm.own_peering` when the runtime reports it (NEXUS `grants.own_peering`, nexus-engine
  PR 469).
- Volunteer compose passes `GATEWAY_ORCH_SWARM_COUNT` (default `members`).

## 2026-12-07 - Helper approval cards announced on the parent run (ADR-060 BW3 prep)

### Added
- `run_tree.go`: while the parent waits for a helper, each new helper approval card emits `run.child_waiting
  {step, call, child_run, approval_id, tool}` on the parent's stream (names only; arguments stay on the helper run),
  so an app that watches only the parent can show and decide it against the helper's run id.

### Evidence
- [`2026-12-07_120130Z_gateway_98ab348`](../HistoryTest/runs/2026-12-07_120130Z_gateway_98ab348/RUN.md): go vet, 8/8 Go gateway packages pass (new `TestSpawnChildWaiting`), API docs 0 missing.

## 2026-12-07 - Approval window, run trees and helper agents on the Go gateway (ADR-060 BW1 + BW2)

### Added
- `approval_window.go`: `GET|POST|DELETE /v1/projects/{id}/approval-window` and `PUT …/approval-window/settings`.
  A project's owner or editors open a 15/30/60-minute window (2/4 h with `GATEWAY_APPROVAL_WINDOW_LONG`) in which
  the gateway approves their own runs' workspace writes and, in mode `writes_checks`, `run_command` calls equal to a
  project check command (flow file stage `run` lists and `.p2p/checks.json`); modes `writes_only` and `any_command`
  (`GATEWAY_APPROVAL_WINDOW_ANY_COMMAND`); per-project `owner_only`. Events `tool.window_approved`, `tool.window_held`.
- `run_tree.go`: run `parent` links (Autopilot missions, `parent_run` of the same key), `GET /v1/agents/runs?parent=`,
  `POST /v1/agents/runs/{id}/cancel?tree=1`, and the opt-in `spawn_agent` tool (`GATEWAY_SPAWN_AGENT`; 4 helpers per
  run, one level, sharing the parent's steps, calls and time). Events `run.child_started`, `run.child_finished`.
- Docs: `docs/features/approval-window-run-trees.md`, `docs/files/project-checks.md`, four config rows, API rows,
  four `configSchema` rows in the admin UI.

### Changed
- Agent runs: helper steps count against the parent's `max_steps`; the run view shows `parent`, `children`,
  `child_steps`, `child_tokens`. Autopilot work runs carry `parent: {kind: "mission"}`.

### Evidence
- [`2026-12-07_115400Z_gateway_8f647b7`](../HistoryTest/runs/2026-12-07_115400Z_gateway_8f647b7/RUN.md): go vet, 8/8 Go gateway packages pass (new window and run-tree tests included), API docs 0 missing.

## 2026-12-07 - NEXUS swarm grants: live run fix (ADR-038 E10)

### Fixed
- Go node: `nexus_native.swarm.models[]` now carries `layers` from the runtime. Without it the gateway could plan no
  stages and `POST /v1/nexus/swarm` answered `no_capacity` against real runtimes.

### Evidence
- [`2026-12-07_112621Z_nexus-swarm-live_ca138bc`](../HistoryTest/runs/2026-12-07_112621Z_nexus-swarm-live_ca138bc/RUN.md): live gateway + 2 nodes + 2 runtimes, grant path verified, staged
  generation blocked by the container network (partial).
- [`2026-12-07_112609Z_node-go_ca138bc`](../HistoryTest/runs/2026-12-07_112609Z_node-go_ca138bc/RUN.md): node swarm tests pass.
## 2026-12-07 - Scheduled prompts and shared ratings on the Go gateway (ADR-059 SF1 + SF2); ADR-060, 061, 062 accepted

### Added
- Scheduled prompts (`schedules.go`, `schedule_rules.go`, `schedules_api.go`): `/v1/schedules` create, list, change,
  pause and resume, delete, Run now, inbox and answer removal; kinds `ask` (default), read-only `plan` and opt-in
  `auto` (`GATEWAY_SCHEDULE_AUTO` plus the project owner's opt-in at `/v1/schedules/projects/{pid}/auto`); repeat
  rules hourly, daily, weekdays, weekly, once, plus 5-field cron with a one-hour minimum gap; trust `trusted`
  (default), `own`, `key`, `any`; sealed AES-256-GCM store with its own key file (`GATEWAY_SCHEDULE_KEY_FILE`) or
  plain files (`GATEWAY_SCHEDULE_PLAIN`, warned); caps, daily token cap (`GATEWAY_SCHEDULE_TOKENS_PER_DAY`), one
  retry, no burst after downtime; admin stats and kill switch (`/v1/admin/schedules/stats`, `/pause-all`).
- Shared ratings (`feedback.go`): `POST /v1/feedback` for the key's own answers of the last 7 days, closed reasons,
  `GET /v1/admin/feedback/stats`; opt-ins `GATEWAY_FEEDBACK_COMMENTS` (redacted comment) and
  `GATEWAY_FEEDBACK_REPUTATION` (guarded marks on public nodes, `Registry.FeedbackMark`).
- `docs/features/chat-schedules-feedback.md` (guide); config rows in `docs/configuration/gateway-compose.md`; routes in
  `docs/api/gateway.md`; nine `configSchema` rows in the admin UI.

### Changed
- `missions.go`: Autopilot's auto-approve decision is now the method `autoApprovePending(runID, guard)`, shared with
  scheduled Auto runs (which always apply the guard). Behaviour for missions is unchanged.
- Jobs remember the serving node's name in memory (never shown) for the opt-in rating feed.
- ADR-060, ADR-061 and ADR-062 accepted: B1-B4, C1-C3 and D1-D4 answered (recommended choice as the default, the
  others as options); answers written into the three design pages.

## 2026-12-07 - Dev-Orchestrator swarm places in the Nexus pools (ADR-039 M6)

### Added
- `orchestrator_slots.go`: a slot node with a Nexus claim, a confirmed native lane and a valid
  `nexus_native.swarm` record (64-hex key, `inference: true`) takes a swarm place in its pool while fewer than half
  the pool's places are swarm places (choice O9). The advert's `open_slots.swarm_*` counts follow and the slot board
  shows `swarm` and `claimed_swarm`. Tests in `orchestrator_swarm_test.go`.
- E10 swarm grants (`nexus_swarm.go`, inference and training topics) on a Dev-Orchestrator take a tokenless slot node
  only while it holds a measured swarm place (`slotSwarmLocked`); the owner's token nodes are unchanged.

## 2026-12-07 - Main verification fixes: volunteer CA check, two API doc rows

### Fixed
- `deploy/volunteer/setup.sh` (`--also-join`): the join file's CA check used the regex bound `{1,22000}`, over
  RE_DUP_MAX 255, which breaks Git Bash and musl; it now checks the length with `${#u_ca}` and the characters with an
  unbounded base64 class. `scripts/test_shell_regex_bounds.py` passes again.
- API docs: `POST /v1/member/coord` (CWF-17 hub route) in `docs/api/node-port.md` and the native lane's
  `POST /v1/embeddings` call (ADR-038 E9b) in `docs/api/node-local.md`; `scripts/check_api_docs.py` reports 0 missing.

## 2026-12-07 - NEXUS swarm grants built (ADR-038 E10 + E9d)

### Added
- Gateway `POST /v1/nexus/swarm` (`GATEWAY_NEXUS_SWARM=on`): picks a head and 1-4 stage nodes in one NEXUS swarm for
  the model at the key's trust level, signs a single-use 10-minute grant naming exactly them with the node-command key
  (domain `P2P-AI-NEXUS-GRANT-V1`), sends it, runs on the head through the NEXUS swarm, then revokes it.
- Gateway training groups (`GATEWAY_NEXUS_TRAINING_GRANTS=on`): every 12 h, 24 h topic grants for 2-16 nodes that train
  the same base at the same trust level.
- Go node `nexus_swarm_grants` (default off): `nexus_native.swarm` capability, `nexus_swarm_grant` /
  `nexus_swarm_revoke` commands relayed to the runtime, `run_inference` with a `nexus_swarm` object runs the head
  through the runtime's swarm generate route.
- [features/nexus-swarm-grants.md](features/nexus-swarm-grants.md) status, usage and limits; config rows in
  [configuration/nexus-fabric.md](configuration/nexus-fabric.md) and [features/nexus-native-lane.md](features/nexus-native-lane.md);
  API row in [api/gateway.md](api/gateway.md).

### Evidence
- [`2026-12-07_111213Z_gateway_a3f6ff4`](../HistoryTest/runs/2026-12-07_111213Z_gateway_a3f6ff4/RUN.md) (Go gateway, all packages pass, incl. 7 swarm tests and the shared NEXUS vector) and [`2026-12-07_111440Z_node-go_a3f6ff4`](../HistoryTest/runs/2026-12-07_111440Z_node-go_a3f6ff4/RUN.md) (Go node, all packages pass).
## 2026-12-07 - Sweep jobs stop asking nodes once cancelled

### Fixed
- `runSweep` (`P2P-AI-Gateways/Go/internal/gateway/nexus_sweep.go`): a worker no longer starts a node call after the
  sweep was cancelled (grounded answer found, stop error or deadline). The feeder's `select` could still hand out a
  slice after `cancel()`, so nodes got extra metered calls and `TestNexusSweepRoute` failed now and then under load
  (`node saw hits=5` / `hits=8` with `asked=4`). Found by the main-branch verification pass on 2026-12-07.

## 2026-12-07 - Designs: scheduled prompts and ratings (ADR-059, accepted), approval window and run trees (ADR-060), NEXUS receipts and memory (ADR-061), media jobs (ADR-062)

### Added
- `docs/features/chat-schedules-feedback-design.md`: scheduled prompts (sealed per-key schedules, Ask by default with
  Plan and Auto as opt-ins, repeat rules plus cron, inbox) and opt-in shared ratings (comment and reputation feed as
  operator opt-ins). ADR-059 accepted: S1-S5 answered by the maintainer.
- `docs/features/chat-bypass-subagents-design.md` (ADR-060, proposed): time-boxed approval window, run trees.
- `docs/features/chat-nexus-inspector-design.md` (ADR-061, proposed): NEXUS receipts, token savings, add to the
  answer, chat memory.
- `docs/features/chat-media-jobs-design.md` (ADR-062, proposed): image and speech jobs on NEXUS nodes with a gateway
  prompt gate and provenance checks.

## 2026-12-07 - Restored work lost in squash merge #676

### Fixed
- PR #676 (ADR-039 M11, squash commit 725ec9cc) was merged from a branch whose merge with main dropped two earlier
  pushes: CWF-17 coordinator queues across federation members (f8bce260, 4c3697d5) and the settings-share relay disk
  copy `GATEWAY_SETTINGS_SHARES_DIR` (91b1e5ec, 64418a5e), including their HistoryTest runs. Both are cherry-picked
  back unchanged.
- `TestNexusCouncilRoute` failed about one run in five: it looked for the node name `c1` anywhere in the response, and
  the random receipt digest often contains those letters. It now looks for the quoted JSON value.

Evidence: `HistoryTest/runs/2026-12-07_104643Z_gateway-go_dd9db9e` (fail: the flaky test, see note),
`HistoryTest/runs/2026-12-07_104948Z_gateway-go_d78009c` (pass, council test 40/40).

## 2026-12-07 - NEXUS swarm grants spec (ADR-038 E10 + E9d, accepted)

### Added
- Spec only, no code: [features/nexus-swarm-grants.md](features/nexus-swarm-grants.md). The gateway signs short-lived
  swarm grants (inference swarms and shared `.nxu` training groups) with its node key; the NEXUS swarm carries the
  traffic and trusts members only inside a grant. Accepted 2026-12-07: gateway grants, NEXUS swarm carries.

## 2026-12-07 - Remote connectors CN3: GitHub example entry (ADR-058)

### Added
- `deploy/connectors/github.example.json`: GitHub's read-only remote MCP server (`/mcp/readonly`), scopes `repo` and
  `read:org`, the read tools of the repos, issues and pull request toolsets, `read_only: true`.
- GitHub setup steps, every entry's reason and the GitHub-specific risks in [files/connectors.md](files/connectors.md).
- Test `TestGitHubCatalogExample` loads the example through the gateway's catalog checks.

### Fixed
- The reserved-id test now uses the catalog's real format and checks the reason.

### Evidence
- [`2026-12-07_100906Z_gateway-connectors_23c75ec`](../HistoryTest/runs/2026-12-07_100906Z_gateway-connectors_23c75ec/RUN.md) connector tests incl. the GitHub example, 14/14 pass.
- After merging main (PR 697): [`2026-12-07_101209Z_gateway-connectors_5e0307d`](../HistoryTest/runs/2026-12-07_101209Z_gateway-connectors_5e0307d/RUN.md) same tests, 14/14 pass.

## 2026-12-07 - Network councils (ADR-038 E9c)

### Added
- Go gateway: `POST /v1/nexus/council` behind `GATEWAY_NEXUS_COUNCIL=on` (default off). 2-9 seats (model, role,
  weight, veto) answer one question through the chat path; equal answers are grouped; an optional ballot round lets
  the seats vote when they disagree; NEXUS quorum rules (`majority`, `supermajority`, `unanimous`,
  `weighted_consensus`, `arbiter_veto`) decide approval. Per-seat records, `distinct_nodes` / `distinct_models`,
  usage, `receipt_sha256`; answers marked untrusted ([features/nexus-councils.md](features/nexus-councils.md)).
- Shared `nexusJobCall` for NEXUS network jobs (sweep, council): key re-read, rate limit and quota per call.

### Evidence
- Live: [`2026-12-07_100007Z_nexus-council-live_ca201f6`](../HistoryTest/runs/2026-12-07_100007Z_nexus-council-live_ca201f6/RUN.md)
  (real gateway + real nexus-runtime; four councils; shows the correlated-failure limit of one-model councils).
  Gateway suite: [`2026-12-07_100142Z_gateway_ca201f6`](../HistoryTest/runs/2026-12-07_100142Z_gateway_ca201f6/RUN.md) pass.

## 2026-12-07 - Native NEXUS embeddings (ADR-038 E9b)

### Added
- Go node: the `embed` command for a `nexus/` model runs on the native NEXUS runtime through its OpenAI-form
  `/v1/embeddings` (prefix removed, profile limits applied, every input index checked), never on Ollama. So
  `POST /v1/embeddings` and context-pool vector builds (`"embed_model": "nexus/<name>"`) run on NEXUS nodes
  ([features/nexus-native-lane.md](features/nexus-native-lane.md), [features/context-pool.md](features/context-pool.md)).
- Go gateway: test that a confirmed `nexus/` model on an `embed_v1` node gets signed embed commands with the native
  container digest and that an unconfirmed `nexus/` name never reaches the node (no gateway code change needed).

### Evidence
- [`2026-12-07_095037Z_nexus-native-live_cf1debd`](../HistoryTest/runs/2026-12-07_095037Z_nexus-native-live_cf1debd/RUN.md)
  real nexus-runtime: generate, chat, 2 × 896-dim vectors; pass (`095030Z` **invalid**: the test skipped).
  Node suite: [`2026-12-07_095115Z_node-go_cf1debd`](../HistoryTest/runs/2026-12-07_095115Z_node-go_cf1debd/RUN.md) pass; gateway suite: [`2026-12-07_095208Z_gateway_cf1debd`](../HistoryTest/runs/2026-12-07_095208Z_gateway_cf1debd/RUN.md) pass.
## 2026-12-07 - Remote connectors CN2: connector tools in agent runs (ADR-058)

### Added
- Agent runs take `connectors`, `connector_trust` (`trusted` default, `any`, `own`), `connector_approvals`
  (`reads_once` default, `every_call`) and `max_connector_calls` (default 16). The run gets the listed connector
  tools of the key's own sign-in as `<connector>__<tool>` ([features/chat-connectors.md](features/chat-connectors.md)).
- Routes `GET /v1/connectors/{id}/tools` and `GET|PUT /v1/connectors/settings` (per-key defaults).
- MCP Streamable HTTP client in the gateway (JSON and SSE answers, protocol versions 2025-03-26 to 2025-11-25).
- Approvals of connector calls carry `access: "connector"`, `connector`, `connector_name`, `remote_tool` and
  `connector_access`; run and tool views show the connector fields.

### Changed
- Connector ids `settings` and `oauth` are reserved. The CN1 route test uses a distinctive code value (a random key
  id could contain the old one).

### Evidence
- [`2026-12-07_095725Z_gateway-connectors_7e7595e`](../HistoryTest/runs/2026-12-07_095725Z_gateway-connectors_7e7595e/RUN.md) connector, approval, missions and schema tests, 33/33 pass; [`2026-12-07_095746Z_gateway-connectors_7e7595e`](../HistoryTest/runs/2026-12-07_095746Z_gateway-connectors_7e7595e/RUN.md) Go gateway module, 8/8 packages ok; [`2026-12-07_100029Z_gateway-connectors_7e7595e`](../HistoryTest/runs/2026-12-07_100029Z_gateway-connectors_7e7595e/RUN.md) check_api_docs, 0 missing.
- After merging main (PR 695): [`2026-12-07_100307Z_gateway-connectors_1e80df7`](../HistoryTest/runs/2026-12-07_100307Z_gateway-connectors_1e80df7/RUN.md) Go gateway module, 8/8 packages ok;
  [`2026-12-07_100556Z_gateway-connectors_1e80df7`](../HistoryTest/runs/2026-12-07_100556Z_gateway-connectors_1e80df7/RUN.md) check_api_docs, 0 missing.

## 2026-12-07 - Gateways and Dev-Orchestrators behind NAT as extra upstreams (ADR-039 follow-up)

### Added
- `p2pegress` (mode gateway): `P2P_EGRESS_REACH_EXTRA`, one reach dialer (relays, rendezvous) per extra gateway behind
  NAT, chosen by the gateway id in the relay name; shared CA, STUN and punch settings.
- Volunteer setup: `--also-join FILE|auto|auto-orch` accepts relay-name gateways and hubs with their relays and
  rendezvous (written as `P2P_RELAY_REACH_EXTRA`, passed by `compose.remote-gateway.yml`); a main gateway behind NAT
  can be combined with extra upstreams; picks get `--join-pick-punch` when STUN servers are set.
- `p2pnode --join-pick-orch` prints hubs behind NAT (relays and rendezvous); `--join-pick-punch` also applies to it.
- Docs: `--master-root-keys` row in `commands/volunteer-setup.md` (missing from the earlier change).

### Changed
- `DiscoverOrchestrators` entries carry the hub's rendezvous services and STUN servers.

### Evidence
- `HistoryTest/runs/2026-12-07_095909Z_node-go_347a3a9` (Go node and p2pegress: gofmt, vet, all tests pass), `HistoryTest/runs/2026-12-07_100004Z_volunteer_347a3a9` (setup upstreams 10/10 incl. `test_nat_upstreams`, options, API docs), `HistoryTest/runs/2026-12-07_100021Z_volunteer_347a3a9` (all 12 volunteer setup suites pass).

## 2026-12-07 - Master-signed verified Dev-Orchestrator list (ADR-039 follow-up)

### Added
- Go node: `master_root_keys` (0-2 base64 root public keys). With it, `p2pnode --join-pick-orch` trusts only the
  master-signed `GET /v1/adverts/verified` list (`master_list.go`, the same two-level key format as `/v1/stuns`) and
  ignores the directory's unsigned `operator_verified` field. Discovery entries gain `master_signed`.
- Volunteer setup: `--master-root-keys K[,K]` (pick config and `.env` `P2P_MASTER_ROOT_KEYS`); options catalogue
  entry `master-root-keys`, pattern `root_keys`.
- The master registry side (the private master repository) signs the list; see its CHANGELOG.

### Fixed
- `P2P-AI-Nodes/Go/internal/node/nexus_backend.go`: gofmt (comment alignment from main).

### Evidence
- `HistoryTest/runs/2026-12-07_094550Z_node-go_4c4af4f` (Go node vet + all packages pass, `master_list_test.go`), `HistoryTest/runs/2026-12-07_094654Z_volunteer_4c4af4f` and `HistoryTest/runs/2026-12-07_094714Z_volunteer_4096583` (fail: only the options catalogue rule, the root-keys regex was inline instead of `root_keys_re`), `HistoryTest/runs/2026-12-07_094735Z_volunteer_1ea7925` (setup upstreams 9/9, options 20/20 and the catalogue check pass), `HistoryTest/runs/2026-12-07_095024Z_api-docs_4e1c03c` (API docs 0 missing; `2026-12-07_094936Z_api-docs_1ea7925` is marked invalid, it ran before the checker change was committed); master registry in the private master repository, `HistoryTest/runs/2026-12-07_095002Z_registry_7d585a4` (85/85). After main (cf1debdc) was merged in: `HistoryTest/runs/2026-12-07_095048Z_node-go_2273c03` (Go node, gofmt + vet + tests pass) and `HistoryTest/runs/2026-12-07_095142Z_volunteer_2273c03` (setup, options and API docs pass).

## 2026-12-07 - Network sweep jobs (ADR-038 E9a)

### Added
- Go gateway: `POST /v1/nexus/sweep` behind `GATEWAY_NEXUS_SWEEP=on` (default off). Answers a question over a large
  `text` or `documents` list by cutting it into slices, ranking them with BM25 and asking nodes about them in
  parallel through the normal chat path, until an answer is grounded: its evidence appears verbatim in the slice and
  contains the answer's words. Modes `until_answered` and `full`; per-slice records, token usage, question and corpus
  digests; answers marked untrusted ([features/nexus-sweep-jobs.md](features/nexus-sweep-jobs.md)). Same prompt,
  reply format and stop rule as NEXUS `sweep_exec`, plus the answer-in-evidence check found by the live run.

### Evidence
- Live, real gateway + real nexus-runtime (qwen2.5 0.5B q8_0):
  [`2026-12-07_093601Z_nexus-sweep-live_4e8d90c`](../HistoryTest/runs/2026-12-07_093601Z_nexus-sweep-live_4e8d90c/RUN.md) pass
  (no false answer; injected answer refused), [`093342Z`](../HistoryTest/runs/2026-12-07_093342Z_nexus-sweep-live_4e8d90c/RUN.md)
  (previous build), [`093256Z`](../HistoryTest/runs/2026-12-07_093256Z_nexus-sweep-live_4e8d90c/RUN.md) **invalid** (old binary).
  Gateway Go suite: [`2026-12-07_093906Z_gateway_4e8d90c`](../HistoryTest/runs/2026-12-07_093906Z_gateway_4e8d90c/RUN.md) pass.

## 2026-12-07 - Remote connectors CN1: OAuth 2.1 sign-in and sealed token store (ADR-058)

### Added
- Go gateway: `GATEWAY_CONNECTORS` (off by default), `GATEWAY_CONNECTORS_FILE`, `GATEWAY_CONNECTOR_KEY_FILE`,
  `GATEWAY_CONNECTOR_STORE_FILE`, `GATEWAY_CONNECTOR_CALLBACK_URL` (admin settings schema rows added).
- Routes `GET /v1/connectors`, `GET|DELETE /v1/connectors/{id}`, `POST /v1/connectors/{id}/connect`,
  `GET /v1/connectors/oauth/callback` ([features/chat-connectors.md](features/chat-connectors.md),
  [files/connectors.md](files/connectors.md)).
- OAuth 2.1 client per the MCP authorization spec: RFC 9728 and RFC 8414 discovery, PKCE S256, RFC 8707 resource,
  RFC 9207 issuer check, refresh with rotation, RFC 7009 revoke. Tokens sealed with AES-256-GCM in an owner-only store.

### Evidence
- [`2026-12-07_093040Z_gateway-connectors_60fd358`](../HistoryTest/runs/2026-12-07_093040Z_gateway-connectors_60fd358/RUN.md) Go gateway module, 8/8 packages ok;
  [`2026-12-07_093650Z_gateway-connectors_60fd358`](../HistoryTest/runs/2026-12-07_093650Z_gateway-connectors_60fd358/RUN.md) the 6 connector tests and the config schema test, 7/7 pass;
  [`2026-12-07_093653Z_gateway-connectors_60fd358`](../HistoryTest/runs/2026-12-07_093653Z_gateway-connectors_60fd358/RUN.md) check_api_docs: connector routes documented (exit 1 only for 3 node routes already missing on main).
- After merging main: [`2026-12-07_094030Z_gateway-connectors_3e22c2b`](../HistoryTest/runs/2026-12-07_094030Z_gateway-connectors_3e22c2b/RUN.md) Go gateway module, all packages ok;
  [`2026-12-07_094008Z_gateway-connectors_3e22c2b`](../HistoryTest/runs/2026-12-07_094008Z_gateway-connectors_3e22c2b/RUN.md) connector + schema tests 7/7.
## 2026-12-07 - Dev-Orchestrator blocks outlive a restart; unblock and release from the slot board (ADR-039 follow-up)

### Added
- Go gateway: `GATEWAY_ORCH_BLOCKS_FILE` keeps a Dev-Orchestrator's blocked node keys across restarts (owner-only,
  rewritten atomically, strict load; a malformed file stops the start). `POST /v1/admin/orchestrator/slots/unblock`
  and `/release` (full admin key only); the slot board answers a `blocked` list. The volunteer setup sets
  `/data/orchestrator-blocks.json`.
- Desktop app: **Release** (asks once more) and **Unblock** on the Dev-Orchestrator slot board; core
  `Admin::slot_action`, Tauri command `slot_action`.

### Changed
- An over-claim block now lasts until the owner lifts it (before: until the gateway restarted).

### Evidence
- `HistoryTest/runs/2026-12-07_092629Z_gateway_781193c` (Go gateway vet + all 8 packages pass), `HistoryTest/runs/2026-12-07_092909Z_desktop_781193c` (desktop core, app and Tauri: fmt, clippy, 193 Rust tests and the app tests pass), `HistoryTest/runs/2026-12-07_093027Z_volunteer_781193c` (fail: only `test_volunteer_options.py`, 3 tests, from main PR 683's `--offer-relay`; red on main too; the other suites pass); after main (0f7a1131, with the `--offer-relay` options fix) was merged in, all pass: `HistoryTest/runs/2026-12-07_093237Z_volunteer_01ab6ed`, `HistoryTest/runs/2026-12-07_093302Z_gateway_01ab6ed`, `HistoryTest/runs/2026-12-07_093557Z_desktop_01ab6ed`.

## 2026-12-07 - Directory rendezvous accepts the TURN fields (follow-up to PR 688)

### Fixed
- `decentralized/directory/src/rendezvous.ts`: `POST /v1/reach/connect` now accepts the optional phase 7 fields
  `turn_cands` (at most 2 public, canonical `ip:port`) and `turn_lend` (boolean), with the Go service's rules, and puts
  them in the gateway's inbox offer (left out when unused). Before, the directory refused TURN-borrowing dialers as
  unknown fields. Docs: [reach-rendezvous.md](features/reach-rendezvous.md), [turn-relay.md](features/turn-relay.md).
## 2026-12-07 - API docs: node-port discovery routes

### Fixed
- `docs/api/node-port.md` now lists `GET /v1/probe` and `GET /v1/discovery/advert` on the gateway's node port (LAN
  discovery, PR 683); `scripts/check_api_docs.py` reported 3 missing routes on main. Evidence: `scripts/check_api_docs.py`
  0 missing (`HistoryTest/runs/2026-12-07_093133Z_api-docs_fd166c9`, pass).

## 2026-12-07 - Operator-run TURN for UDP-blocked networks (ADR-026 phase 7)

### Added
- Optional, operator-run TURN (RFC 8656) as one more direct-path candidate, Go only, off by default
  ([features/turn-relay.md](features/turn-relay.md)). Pheonix's choice: "Both, lending first".
  - Gateway agent: keeps an allocation on each of its operator's TURN servers (UDP, TCP or TLS to the server), serves
    QUIC on it with the pinned certificate, and adds the relayed address to its signed punch answers.
  - Lending: a dialer that sets `turn_lend` gets short-lived TURN credentials for the gateway's TURN server inside the
    signed answer, allocates there (TCP or TLS works where UDP is blocked) and dials QUIC to the gateway's relayed
    candidate.
  - The node's own TURN: a dialer offers its relayed address in `turn_cands`; gateways with TURN, or with
    `TURNPeers` on, probe and permit it.
- `p2preach serve`: `--turn`, `--turn-secret-file`, `--turn-ttl`, `--turn-ca`, `--turn-lend`, `--turn-lend-allow`,
  `--turn-peers`, `--turn-peer-allow`. `p2preach dial`: `--turn`, `--turn-secret-file`, `--turn-ttl`, `--turn-ca`,
  `--turn-borrow`.
- Go gateway: `GATEWAY_REACH_SERVE_TURN`, `_TURN_SECRET_FILE`, `_TURN_TTL`, `_TURN_CA_FILE`, `_TURN_LEND`,
  `_TURN_LEND_ALLOW`, `_TURN_PEERS`, `_TURN_PEER_ALLOW` (admin settings schema rows added).
- Go node: node.json `reach.turn` (`borrow`, `urls`, `secret_file`, `ttl_s`, `ca_file`); kept in discovery auto mode.
- `reachagent` exports `TURNSetup`, `TURNConfig`, `ParsePrefixList`, `ParseTURNURL`.
- Desktop Connectivity page: the path `turn` ("Through TURN (QUIC)").

### Changed
- The punch "same NAT" rule now asks whether this side's single public IPv4 address is one of the peer's, so a TURN
  relayed candidate in the answer does not hide a shared NAT.
- Optional protocol fields `turn_cands`, `turn_lend` (offer, punch, rendezvous connect and offer) and `turn` (answer);
  older agents ignore them. Older rendezvous services refuse connects that carry them.
- Node and gateway modules now require `github.com/pion/turn/v4` v4.1.4 (with `pion/stun/v3` v3.1.7 and
  `pion/dtls/v3` v3.1.16).

### Security
- See SECURITY-LOG 2026-12-07 (operator-run TURN) and the accepted risk for TURN's HMAC-SHA-1. Evidence: `HistoryTest/runs/2026-12-07_091427Z_turn_97fd410` (pass).
## 2026-12-07 - Dual-engine memory ledger and slot split (NR-7)

### Added
- Go node: while Ollama and the native NEXUS lane both serve models, an optimiser splits parallel slots between the
  engines under one memory budget, `max_concurrent_jobs` and the ADR-039 class caps, weighted by the gateway's demand
  shares; `slots` go on the `ollama` and `nexus-native` lanes and the node refuses a job over its engine's slots
  (`resource_exhausted`). Config `slot_split` ([features/dual-engine-slot-split.md](features/dual-engine-slot-split.md)).
- Go gateway: per-engine in-flight caps from a node's lane slots (also counted as saturated for failover waits),
  decayed per-engine demand shares sent as `engine_demand` in the heartbeat answer to native-lane nodes, and
  `engine_ledger` per dual-engine node in `GET /v1/status`.

### Evidence
- [`2026-12-07_090852Z_gateway_9fc70df`](../HistoryTest/runs/2026-12-07_090852Z_gateway_9fc70df/RUN.md) gateway Go suite pass;
  [`2026-12-07_091125Z_node-go_9fc70df`](../HistoryTest/runs/2026-12-07_091125Z_node-go_9fc70df/RUN.md) node Go suite pass.

## 2026-12-07 - Volunteer setup and desktop app: rendezvous-only gateways (ADR-026, option C follow-up)

### Added
- `setup.sh --rendezvous URL[,...]` without `--relay`: this computer's gateway runs the connectivity agent with no
  relay and is reached by hole punching only (named `<id>.reach.p2p-ai.invalid`, like a relayed gateway). Nodes join
  with `--gateway-rendezvous` alone. Both need STUN servers (refused with `--stun off`)
  ([features/reach-rendezvous.md](features/reach-rendezvous.md) section 4.2).
- `p2pnode --join-pick-punch`: `--join-pick` may then pick a rendezvous-only gateway; the pick lines gain
  `rendezvous=`. `setup.sh --join auto` passes it when STUN servers are set.
- Desktop app: join files with `reach_rendezvous` and no `reach_relays` are issued and imported; the Built-in engine
  joins such gateways with a punch-only node.json `reach` block and the public STUN set.
- `options.json`: the `--offer-relay` option (missing since PR 683, so `volunteer_options.py check` failed).

### Changed
- `--rendezvous` no longer needs `--relay`, and `--gateway-rendezvous` no longer needs `--gateway-relays`.
- `compose.reach-gateway.yml`: `P2P_REACH_RELAY` may be empty (rendezvous-only); the agent refuses to start with
  neither a relay nor a rendezvous service.
- `--join-pick-orch` never prints a punch-only Dev-Orchestrator (extra upstreams behind NAT are not supported yet).

### Security
- See SECURITY-LOG 2026-12-07 (rendezvous-only gateways in the volunteer setup). Evidence: `HistoryTest/runs/2026-12-07_090844Z_reach-c-setup_0517f1a` (pass: setup tests
  68/68, Go node package, desktop core and clippy, UI smoke 80/80).

## 2026-12-07 - Remote connectors and GitHub design (ADR-058, accepted)

### Added
- Design page [features/chat-connectors-design.md](features/chat-connectors-design.md) and ADR-058 (accepted):
  operator-listed remote MCP connectors, the gateway as OAuth 2.1 client with tokens encrypted at rest and never
  leaving the gateway, a `connector` toolkit kind with approved calls in agent runs, GitHub read-only first. Docs
  only; choices C1-C5 answered by the maintainer the same day.
## 2026-12-07 - Native NEXUS lane in the Go node (NR-8)

### Added
- Go node: `nexus_runtime_url`, `nexus_runtime_token_file`, `nexus_runtime_tls` start a native lane against
  `nexus-runtime serve --profile p2p-ai`. Runtime containers that the parity pass list pins (`runtime_model`,
  `runtime_digest`, engine version) are served as `nexus/<name>` models; the lane is advertised as
  `engines` kind `nexus-native` plus a `nexus_native` record ([features/nexus-native-lane.md](features/nexus-native-lane.md)).
- Gateway: a node's `nexus/` models are routed only when the gateway's own pass list confirms them; `GET /v1/models`
  adds `p2p.engine` (`nexus-native` or `ollama`) and `p2p.engines` (lane kinds of the providers).
- Parity pass list: optional `runtime_model` + `runtime_digest` pair; `scripts/nexus_parity_gate.py run` records the
  runtime container digest and `add` writes the pair; shared vectors `valid-native-pin.json`, `invalid-native-half.json`.

### Changed
- `model_engine: nexus-runtime` is still refused, now with a message pointing to the native lane keys.
- Go node: Ollama models named `nexus/...` are no longer advertised or served (the namespace belongs to the runtime).

### Evidence
- [`2026-12-07_085349Z_gateway_42967e2`](../HistoryTest/runs/2026-12-07_085349Z_gateway_42967e2/RUN.md) gateway Go suite pass;
  [`2026-12-07_085610Z_node-go_42967e2`](../HistoryTest/runs/2026-12-07_085610Z_node-go_42967e2/RUN.md) node Go suite pass.
- [`2026-12-07_085704Z_nexus-native-live_42967e2`](../HistoryTest/runs/2026-12-07_085704Z_nexus-native-live_42967e2/RUN.md):
  node native lane on a real nexus-runtime (qwen2.5 0.5B q8_0), pass.
- [`2026-12-07_090059Z_desktop-ui-smoke_0cea859`](../HistoryTest/runs/2026-12-07_090059Z_desktop-ui-smoke_0cea859/RUN.md):
  desktop UI smoke 80/80 after the ui-smoke fix (PR 680), including the E5 Split page Engine tile ("C++ runtime") in
  both themes, which the E5 run could not reach.
- [`2026-12-07_085713Z_nexus-parity_42967e2`](../HistoryTest/runs/2026-12-07_085713Z_nexus-parity_42967e2/RUN.md) parity gate script 26/26.
## 2026-12-07 - Rendezvous-only adverts: gateways with no relay can be found through discovery (ADR-026, option C)

### Added
- Signed adverts may carry `reach.stun` (0-4 public `host:port` STUN servers; the key is present only when set, so
  existing adverts keep their exact bytes). A `reach` object is valid with at least one relay, or with at least one
  rendezvous service and one STUN server. New shared vectors `advert_reach_rendezvous` and
  `advert_reach_rendezvous_refused` (13 refusal cases) in `decentralized/protocol`.
- Go gateway and hub: `GATEWAY_DISCOVERY_REACH_STUN` (admin settings schema row added); with
  `GATEWAY_DISCOVERY_REACH_RENDEZVOUS` and no relays, the gateway advertises itself as rendezvous-only.
- Go node: discovery accepts rendezvous-only adverts and connects by punching (no relay fallback); the volunteer
  setup's `--join auto` pick skips them, because its relay sidecar cannot punch
  ([features/reach-rendezvous.md](features/reach-rendezvous.md) section 4.1, NODE-SPEC section 10).

### Changed
- `GATEWAY_DISCOVERY_REACH_RENDEZVOUS` no longer needs relays when `GATEWAY_DISCOVERY_REACH_STUN` is set.

### Security
- See SECURITY-LOG 2026-12-07 (rendezvous-only adverts). Evidence: `HistoryTest/runs/2026-12-07_083353Z_reach-rendezvous-only_838db46` (pass: TS protocol 18/18, TS directory
  34/34, Go node and gateway packages green).

## 2026-12-07 - LAN discovery: nodes find gateways on the same network (ADR-026, option B)

### Added
- Public Go package `P2P-AI-Nodes/Go/lanfind`: a small multicast DNS / DNS-SD subset (one question,
  `_p2p-ai._tcp.local.`, unicast answers to local askers, rate-limited) shared by the gateway and the node.
- Go gateway and hub: `GATEWAY_DISCOVERY_LAN=on` (needs `GATEWAY_DISCOVERY_TLS_PIN=auto`) and
  `GATEWAY_DISCOVERY_LAN_IFACE` answer LAN discovery on UDP 5353 and serve the signed advert on the node port at
  `GET /v1/discovery/advert` (404 while off). Works beside advertising or alone as a LAN-only gateway (no
  directories; LAN URLs allowed). Both settings are in the admin settings schema (`discovery_lan.go`).
- Go node: node.json `discovery_lan` (bool) adds LAN gateways to `suggest` and `auto` discovery after checking the
  advert's signature, the answer's gateway id and the certificate against the signed pin; `discovery_directories` may
  then be empty ([features/lan-discovery.md](features/lan-discovery.md), NODE-SPEC section 10).

### Changed
- The node module now requires `golang.org/x/net` v0.62.0 directly (it was already in go.sum through quic-go).

### Security
- See SECURITY-LOG 2026-12-07 (LAN discovery). Evidence: `HistoryTest/runs/2026-12-07_081855Z_lan-discovery_c1fa68c` (pass: lanfind 6/6, node and gateway packages green, LAN tests 5/5).

## 2026-12-07 - Volunteer relays: anyone with a public port can carry gateways behind NAT (ADR-026, option A)

### Added
- `p2preach relay --self-signed DIR` and `--public-port`: the relay makes its own P-256 certificate once (0600,
  `O_EXCL`, owner-only folder, name checked on reuse) and logs its pinned URL
  `https://<name>[:port]/pin/<sha256 of the certificate>`; `--name` may be an IP address
  (`P2P-AI-Nodes/Go/internal/reach/relaycert.go`, [features/volunteer-relay.md](features/volunteer-relay.md)).
- Pinned relay URLs everywhere a relay URL is read: the gateway agent and node dialer accept exactly the pinned
  certificate (constant-time SHA-256 check) instead of a CA. Adverts, directories and join files carry them unchanged.
- Go gateway and hub: `GATEWAY_REACH_RELAY_OFFER=on` and eight `GATEWAY_REACH_RELAY_*` settings run the relay
  in-process on its own port (`reach_relay_offer.go`); all nine are in the admin settings schema. The public
  `reachagent` package also re-exports the relay, the STUN responder and the certificate helpers.
- `setup.sh --offer-relay PORT` and `deploy/volunteer/compose.reach-relay.yml`: the `reach-relay` container, its
  certificate volume kept across `--force` (`P2P_RELAY_OFFER_PORT`, `_NAME`, `_VOLUME`), and the pinned URL printed at
  the end of setup.
- Desktop Connectivity page: "Relay you offer" panel (pinned URL, gateways registered now, connections carried,
  refused and failed, bytes, punch help, last problem) from the `reach-relay` log (`connectivity::relay_offer_status`).

### Changed
- `setup.sh --relay` / `--gateway-relays`, desktop join files (`reach_relays`) and the Connectivity page's relay lists
  accept a volunteer relay's pinned URL; any other path is still refused.

### Fixed
- Desktop Models page: a node status without the ADR-039 `upstreams` list (an older node, or the UI smoke's mock) no
  longer crashes the page; this crash made 50 of 78 UI smoke checks fail on main since ADR-039 M4.

### Security
- See SECURITY-LOG 2026-12-07 (Volunteer relays). Evidence: `HistoryTest/runs/2026-12-07_080815Z_reach-relay_3ec5974` (pass: Go reach and p2preach, gateway relay offer 5/5, desktop core 19/19, setup refusals 4/4, UI smoke 78/78).

## 2026-12-07 - Settings-share relay: shares can survive a gateway restart

### Added
- `GATEWAY_SETTINGS_SHARES_DIR` (absolute path, empty = memory only as before): each share is kept as `<id>.nxe`
  (ciphertext) and `<id>.json` (expiry, use limit, uses, revoke hash), written atomically, mode 0600 in a 0700 folder.
  On start expired, used-up, damaged and stray files are removed. Admin UI shows the setting.
- Tests `TestSettingsSharesSurviveRestart`, `TestSettingsSharesDirMustBeAbsolute`.

### Changed
- A GET now saves the new use count before answering; if that save fails the share is deleted (fail closed).

### Evidence
- `HistoryTest/runs/2026-12-07_080057Z_gateway-go_91b1e5e` (all 8 Go packages ok); NEXUS end to end 24/24 incl. a
  real restart: nexus-engine `HistoryTest/runs/2026-12-07_075539Z_settings-share-e2e_c03aaf6`.

## 2026-12-07 - API docs: foreman test-run route

### Fixed
- `POST /v1/node/foreman_test` (foreman grant-scoped test runs, PR 677) was missing from the API reference; it now has
  a row in [api/node-port.md](api/node-port.md), and `scripts/check_api_docs.py` reports 0 missing routes.

## 2026-12-07 - Chat answer options: sampling pass-through, Think, structured output, engine on the job (PRV-23b)

### Fixed
- `top_p`, `top_k`, `seed` and `stop` on a chat request were accepted but never reached the model: the gateway's
  signed `run_inference` command and the Go node's Ollama call both dropped them. Both now pass them on, the node
  re-checking each value (`samplingOptions`).

### Added
- `think` / `reasoning_effort` on chat requests; the Go node sends Ollama's `think` and returns `message.thinking` as
  `reasoning` token events (NODE-SPEC 3.3); the gateway answers with `reasoning_content` (OpenAI) or
  `message.thinking` (Ollama), never inside the answer text or its hash.
- OpenAI `response_format` (`text`, `json_object`, `json_schema`) becomes the node's `format` (bounded).
- `GET /v1/jobs/{id}` includes `engine`.
- Docs: [features/chat-answer-options.md](features/chat-answer-options.md), NODE-SPEC section 3 and 3.3, `docs/api/gateway.md`.

### Evidence
- [gateway suite](../HistoryTest/runs/2026-12-07_082421Z_gateway-answer-options_9c14b6f/RUN.md), [node suite](../HistoryTest/runs/2026-12-07_082640Z_node-go-answer-options_9c14b6f/RUN.md)

## 2026-12-07 - Desktop UI smoke test green again

### Fixed
- `P2P-AI-Desktop/app/tests/ui-smoke.mjs`: the mocked node status had no `upstreams` list (added by ADR-039 M4), so the
  Models page crashed (`upstreams.length` of undefined) and about 20 checks per colour scheme timed out after it. The
  mock now carries `upstream_mode` and two upstreams (one hostile name), and the Models check also checks the Upstreams
  panel. The Nodes check's `Refresh` button is matched exactly.

### Added
- Smoke check for the read-only Task boards panel (hostile board text stays text). The panel's button is now
  "Refresh boards".

Evidence: `HistoryTest/runs/2026-12-07_083033Z_desktop_00dcfa1` (80 passed, 0 failed).

## 2026-12-07 - Web tools on native nodes (ADR-057 NB7)

### Added
- `P2P-AI-Nodes/Go/internal/webbroker`: runs the web runner without containers. The host side runs the egress proxy
  in-process and hands the confined runner its node connections and proxy connections over `SOCK_SEQPACKET`
  channels (`SCM_RIGHTS`); the runner itself holds no socket rights ([features/native-web-tools.md](features/native-web-tools.md)).
- `p2pweb --native-host` and `p2pweb --brokered`, with `P2P_WEB_NATIVE` (`brokered` default, `unsandboxed`),
  `P2P_WEB_NATIVEBOX`, `P2P_WEB_WORK_DIR` and `P2P_WEB_EGRESS_*` ([commands/p2pweb.md](commands/p2pweb.md)).
- Web runner network value `unconfined`; Go node key `web_allow_unconfined` and gateway setting
  `GATEWAY_NET_ACCEPT_UNCONFINED` (both default off) to use such a runner ([configuration/gateway-compose.md](configuration/gateway-compose.md)).
- Desktop app, Built-in sandbox: **Web tools** setting (Sandboxed (recommended) / Off / Without sandbox (not safe),
  Linux only; Off elsewhere); the engine starts and stops `p2pweb --native-host` with the node.
- `scripts/native_bin.py` builds and checks `p2pweb` on Linux too; `scripts/native_sandbox_e2e.py --web brokered|unsandboxed`
  ([commands/native-bin.md](commands/native-bin.md), [commands/native-sandbox-e2e.md](commands/native-sandbox-e2e.md)).

### Changed
- The web runner info record keeps network `unconfined` (it was turned into `direct`); `p2pweb --brokered` refuses the browser.
- Desktop core: `EnvList` type for child environments (clippy `type_complexity`).

Evidence: `HistoryTest/runs/2026-12-07_080857Z_native-web_f4ea4a3`, `HistoryTest/runs/2026-12-07_080912Z_native-web_f4ea4a3`, `HistoryTest/runs/2026-12-07_081321Z_native-web_f21b8fc`.

## 2026-12-07 - Split sessions choose NEXUS Engine or the C++ stages (ADR-038 E5)

### Added
- Gateway pipelines file: `engine` (`auto` | `cpp` | `nexus`, default `auto`) and `fallback_head_node`. `auto` puts
  NEXUS heads first only when the gateway's parity pass list has the model name and digest, else C++ heads; a head
  that fails before answering is retried once on the fallback head (`sharded_pipelines.go`,
  [configuration/gateway-sharded-pipelines.md](configuration/gateway-sharded-pipelines.md)).
- `POST /v1/nodes/register`: optional `stage_engines` for `distributed` nodes (`cpp`, `nexus`), kept in the shared
  registry and shown in `/v1/status`.
- p2pshard: `head.engine` and `--engine cpp|nexus`; `nexus` runs `nexus-runtime stage head` with the same flags and
  registers `stage_engines`.
- p2psplit: `--engine auto|cpp|nexus` on `init`, `run` and `check`; `split/run.json` records the engine used and why;
  the tail stage accepts the NEXUS worker's ready line.
- Desktop Split page: an Engine tile (setting and last start).

### Changed
- The p2psplit helper CA no longer has a URI name constraint (rustls, used by the NEXUS stage, refuses one); DNS and
  IP constraints stay. Setups made before this keep working with the C++ stages; `init` again to use NEXUS.

### Evidence
- [`2026-12-07_082119Z_gateway_6cf0685`](../HistoryTest/runs/2026-12-07_082119Z_gateway_6cf0685/RUN.md) gateway Go suite pass; [`2026-12-07_082358Z_node-go_6cf0685`](../HistoryTest/runs/2026-12-07_082358Z_node-go_6cf0685/RUN.md) Go node
  suite pass; [`2026-12-07_082454Z_desktop_6cf0685`](../HistoryTest/runs/2026-12-07_082454Z_desktop_6cf0685/RUN.md) desktop core split_info 7/7 + typecheck.
- [`2026-12-07_082510Z_split-nexus-interop_6cf0685`](../HistoryTest/runs/2026-12-07_082510Z_split-nexus-interop_6cf0685/RUN.md): the new split CA with every NEXUS/C++ pairing on qwen2.5 0.5B, 8/8.
- [`2026-12-07_082511Z_desktop-ui-smoke_6cf0685`](../HistoryTest/runs/2026-12-07_082511Z_desktop-ui-smoke_6cf0685/RUN.md): desktop UI smoke **fail**, the same on main (Models R3 check), so the
  Split page check is not reached.
## 2026-12-07 - Foreman grants: grant-scoped test runs and shard pairing (NR-10 follow-ups)

### Added
- `max_test_runs` on `POST /v1/foreman/grants` (0..50, default 0) and `POST /v1/node/foreman_test`
  (`foreman_tests.go`): a foreman loop may run the project's tests (six fixed frameworks) on its grant's copy. The
  gateway builds and signs the `run_job` exactly like a direct `run_tests` call; exec, workspace tools, project role
  and owner key are checked at grant time and on every run. The Go node offers `run_tests` to its model only for such
  grants and forwards only `framework` and `cwd`.
- Hub-side routing on member shards (`federation_hub_shard_route.go`, NR-6/NR-13): a Federation Hub with automatic
  clusters on orders member gateways inside each tier by their shard summaries (a free shard of the request's trust
  class first). Ordering only; project placement still leads.
- Desktop **Task boards** panel on the Gateway page (`core/src/boards.rs`, command `fabric_boards`,
  `components/Boards.tsx`): read-only list of the gateway's NR-11 boards and one board's tasks
  ([features/desktop-boards-page.md](features/desktop-boards-page.md)).
- Foreman shard pairing (`foreman_pairing.go`): with automatic clusters on, a grant's model calls start in the model
  shard paired with its tools node's shard; the home and other routing state keyed by the grant end with the grant.

Evidence: `HistoryTest/runs/2026-12-07_072954Z_gateway_c4d139c` (cloud; full gateway and Go node suites, pass).
Later in the batch: `HistoryTest/runs/2026-12-07_081319Z_gateway_f2dc16b` (gateway suite, desktop core 184/184) and
`HistoryTest/runs/2026-12-07_081319Z_desktop_f2dc16b` (desktop view; ui-smoke failures match main's).

## 2026-12-07 - Codex Linux sandbox backend `codex-linux` (ADR-039 M11)

### Added
- `P2P-AI-Nodes/codexbox-linux`: helper `p2p-codexbox-linux` (`exec`, `probe`, `version`) around OpenAI Codex's
  `codex-linux-sandbox` at tag `rust-v0.172.0`, with the same command line as `p2p-nativebox`. System bubblewrap only
  (root-owned, ≥ 0.12.0 or the operator's `--accept-unfixed-bwrap`), never Codex's bundled copy.
- `p2psandbox`: `P2P_SANDBOX_BACKEND=codex-linux`, `P2P_SANDBOX_CODEXBOX`, `P2P_SANDBOX_CODEX_BWRAP_UNFIXED`; the runner
  reports `backend: "codex-linux"`, `isolation: "host-os"`.
- Gateway: `codex-linux` in `flow.LinuxBackends` / `FlowLinuxBackends`, default `GATEWAY_FLOW_LINUX_BACKENDS` is now
  `container,linux-native,codex-linux`; `linux.backends` and owner `linux_backends` may name it.
- Docs: [features/codex-linux-sandbox.md](features/codex-linux-sandbox.md),
  [commands/p2p-codexbox-linux.md](commands/p2p-codexbox-linux.md), `commands/p2psandbox.md`, NOTICE.
  Evidence: `HistoryTest/runs/2026-12-07_080852Z_codexbox-linux_47549fc`, `HistoryTest/runs/2026-12-07_081410Z_codexbox-linux_a98ce5c`, `HistoryTest/runs/2026-12-07_081415Z_codexbox-linux_a98ce5c`, `HistoryTest/runs/2026-12-07_081422Z_gateway_a98ce5c`, `HistoryTest/runs/2026-12-07_081658Z_node-go_a98ce5c`.

### Changed
- `sandbox.NativeCheck` takes runner options and passes `PATH` to the probe; `sandbox.CheckHelperPath` shared by both
  host helpers.

## 2026-12-07 - Routing setup: combos, pool picker, decision model and NEXUS inject relay (ADR-039 M9/M10)

### Added
- Go gateway `GATEWAY_ROUTING_SETUP_FILE`: owner routing setup with an `ollama` and a `nexus` setup of combos
  (ordered models, fallback before the first byte, tiers `own`/`slot`/`standby`, per-combo request and token budgets,
  RTK tool-output compression). Clients call `combo:<name>` or `combo:auto` (pool picker: rules, `nexus-first`, or a
  local decision model that reads option-letter logprobs from a loopback Ollama, choice O8). Admin routes
  `GET|PUT /v1/admin/routing/setup`, `POST /v1/admin/routing/setup/check`, `POST /v1/admin/routing/dry-run`.
  Answers carry `X-P2P-Combo`, `X-P2P-Combo-Model` and `X-P2P-RTK-Saved`.
- NEXUS mid-prompt injection relay: `nexus.inject_relay` + `"nexus_inject": true` on a streamed nexus combo request
  returns `X-P2P-Nexus-Session`; `POST /v1/nexus/sessions/{id}/inject` (same key) reaches the serving node by a signed
  `inject_job` command. Go node: capability `inject_relay_v1` (nexus-proxy engine), `inject_ready` job event,
  `inject_job` command passed to the local proxy.
- Docs: [features/gateway-routing-setup.md](features/gateway-routing-setup.md),
  [configuration/gateway-routing-setup.md](configuration/gateway-routing-setup.md).
  Evidence: `HistoryTest/runs/2026-12-07_072920Z_gateway_df0a588`, `HistoryTest/runs/2026-12-07_073135Z_node-go_df0a588`, after merging main: `HistoryTest/runs/2026-12-07_073537Z_gateway_58e4b06`, `HistoryTest/runs/2026-12-07_073811Z_node-go_58e4b06`.
## 2026-12-07 - Coordinator queues across federation members (CWF-17)

### Added
- `GATEWAY_COORD_QUEUES_FEDERATION` (`P2P-AI-Gateways/Go/internal/gateway/coord_federation.go`): hub resources created
  with `"shared": true` can be joined by keys of approved trusted members through `/v1/coord/hub/...` on their own
  gateway; the hub keeps one line for all sites ([features/coordinator-queues.md](features/coordinator-queues.md)).

### Changed
- Coordinator join and ticket operations are shared helpers (`joinLocked`, `coordTicketOp`) used by local keys and
  members; resources carry `shared` (also kept in `GATEWAY_COORD_QUEUES_FILE`).

### Evidence
- [`HistoryTest/runs/2026-12-07_080426Z_gateway-coord-federation_f8bce26`](../HistoryTest/runs/2026-12-07_080426Z_gateway-coord-federation_f8bce26/RUN.md)

## 2026-12-07 - Coordinator queues survive gateway restarts (CWF-16)

### Added
- `GATEWAY_COORD_QUEUES_FILE` (`P2P-AI-Gateways/Go/internal/gateway/coord_queues_file.go`): resources and live tickets
  of the coordinator queues are kept in an owner-only file and loaded at start; deleted keys' tickets are dropped,
  expired leases end on load, a bad file makes the routes answer 503 ([features/coordinator-queues.md](features/coordinator-queues.md)).

### Evidence
- [`HistoryTest/runs/2026-12-07_075618Z_gateway-coord-file_aa6f947`](../HistoryTest/runs/2026-12-07_075618Z_gateway-coord-file_aa6f947/RUN.md)
## 2026-12-07 - Master owner opt-in signer and released-profile verifier (NR-13 RS-6)

### Added
- Go gateway `POST /v1/admin/master/optin` (full admin key, `GATEWAY_MASTER_GRANTS=on`): signs the owner's opt-in
  for the master (`P2P-AI-MASTER-OPTIN-V1`) with the gateway's discovery key, for a pinned master grant key, scopes
  `[]` / `observe` / `observe`+`propose` and 1 to 365 days. The owner posts it to the master's `/v1/master/optins`.
- Go gateway `POST /v1/admin/master/released/verify`: checks a master-released profile document (pinned key,
  gateway id, profile hash, approver differs from applier) before the owner applies it by hand. Never applies.
- `testdata/master-owner/vector.json`, written by the private master repository, `master_owner_vector.test.ts`, so both sides agree
  on the opt-in and released-document bytes.
- Docs: [master-scope-grants.md](features/master-scope-grants.md) sections 2.1 and 2.2; the three master routes in
  [api/gateway.md](api/gateway.md).

## 2026-12-07 - Toolchain packs for the built-in native sandbox (ADR-057 NB5)

### Added
- `P2P-AI-Nodes/Go/internal/packs`: pinned toolchain packs (Node.js 26.14.0 for Linux amd64/arm64 and Windows,
  embeddable Python 3.15.2 for Windows), downloaded over HTTPS from allow-listed hosts, checked against SHA-256 pins
  before unpacking, unpacked with traversal, symlink and size defences, recorded in `packs.lock.json`
  ([features/toolchain-packs.md](features/toolchain-packs.md), [files/toolchain-packs-manifest.md](files/toolchain-packs-manifest.md)).
- `p2psandbox --install-packs [--packs ...]` and `P2P_SANDBOX_PACKS_DIR`: native runners put installed packs on the
  job `PATH`, read-only, and list them as `toolchains` in their capability record ([commands/p2psandbox.md](commands/p2psandbox.md)).
- Desktop app: **Install toolchains** in the Built-in sandbox panel; the engine passes the packs folder to the runner.
- `scripts/native_sandbox_e2e.py --packs-dir` ([commands/native-sandbox-e2e.md](commands/native-sandbox-e2e.md)).

Evidence: `HistoryTest/runs/2026-12-07_070851Z_native-sandbox_c20119e`, `HistoryTest/runs/2026-12-07_072851Z_native-sandbox_ab1732a`.

## 2026-12-07 - Native reach: gateways behind NAT without p2preach or Docker (ADR-026 phase 6)

### Added
- Go node: node.json `reach` block (`relays`, `rendezvous`, `stun`, `punch`, `ca_file`, `allow_private_relay`, the
  Python node's keys) dials a gateway behind NAT in-process, with the direct punched path after the first relayed
  connection; also per extra upstream (`upstreams[].reach`). Replaces `p2preach dial` + `gateway_proxy` on computers
  without Docker (`P2P-AI-Nodes/Go/internal/node/reach_client.go`, [features/native-reach.md](features/native-reach.md)).
- Go gateway and hub: `GATEWAY_REACH_SERVE=on` and `GATEWAY_REACH_SERVE_*` run the relay tunnel, hole punching,
  rendezvous registration and optional router mapping in-process (`reach_serve.go`), keyed by the discovery key so the
  relay name matches the advert. New public package `P2P-AI-Nodes/Go/reachagent` re-exports the agent for the gateway
  module. The 13 settings are in the admin settings schema.
- Relay private-CA option: `reach.ca_file` (node) and `GATEWAY_REACH_SERVE_CA_FILE` (gateway).

### Changed
- Node discovery probes a gateway whose advert names its relay host through that advert's signed relays; before,
  such gateways always failed the probe. Auto mode passes the picked advert's relays and rendezvous to the node's
  dialer and clears them when it later picks a normal gateway. `DiscoveryEntry` gains `rendezvous`.
- Desktop Built-in engine: a join file for a gateway behind NAT now writes node.json's `reach` block instead of being
  refused ("use Docker").
- The gateway module now links quic-go v0.65.0 (and x/crypto v0.59.0, x/net v0.62.0) through the node module.

### Security
- See SECURITY-LOG 2026-12-07 (Native reach). Evidence: `HistoryTest/runs/2026-12-07_071715Z_reach-native_dc8f86f` and, after merging main, `HistoryTest/runs/2026-12-07_072303Z_reach-native_7a589f7`.
## 2026-12-07 - Dev-Orchestrators listed only with a signed-in operator; nodes find verified hubs (ADR-039 M5)

### Added
- Directory: a Dev-Orchestrator advert needs a valid operator token (`X-P2P-Operator`); without one it gets 401
  `operator_required`, even with `DIRECTORY_OPERATOR=off`. New setting `DIRECTORY_ORCH_WITHOUT_OPERATOR`
  (`refuse` default, `allow` INSECURE, DEV ONLY). `GET /v1/adverts` adds `operator_verified` (advert ids published
  with a valid operator token; never the person). The per-person caps (1 Dev-Orchestrator per person) came with NR-17.
- Go node: `p2pnode --join-pick-orch` and `DiscoverOrchestrators`: with `help_dev_orchestrators: auto`, picks the
  fastest verified Dev-Orchestrator with an open place for the node's role; new key `help_dev_allow_unverified`
  (only with `auto`).
- `setup.sh --also-join auto-orch` (needs `--directories` and `--help-dev-orchestrators auto`): adds that hub as a
  tokenless `dev-orchestrator` upstream.
- Master registry (the private master repository): the same change.

### Evidence
- `HistoryTest/runs/2026-12-07_071403Z_directory_ddb6f13` (34/34), `HistoryTest/runs/2026-12-07_071415Z_node-go_ddb6f13`
  (vet + all packages pass), `HistoryTest/runs/2026-12-07_071503Z_volunteer_ddb6f13` (117/117).

## 2026-12-07 - Phase routing: eco nodes for short prompts, draftless decoding for copy-heavy tool turns (P11-5, P11-7)

### Added
- Go node keys `power_mode` (`eco`) and `draftless_spec` (`ngram`, `prompt_lookup`, `mtp`, `grammar_jump`)
  (`P2P-AI-Nodes/Go/internal/node/phase_hints.go`): strictly validated, sent in capabilities only when set.
- `GATEWAY_PHASE_ROUTING` (default `off`; `phase_routing.go`): with `on`, inside the existing ranking tiers the gateway
  prefers eco-mode nodes for prompts under 2048 tokens and draftless-decoding nodes for prompts over 8192 tokens or
  agent-run turns right after a file-reading tool. Never moves a call across tiers, never changes GPU power
  ([features/phase-routing.md](features/phase-routing.md)).
## 2026-12-07 - Go gateway tests pass on Windows again (main b2cb323 follow-up)

### Fixed
- `engine_shadow.go` (NR-14): the gateway now closes the shadow trace file when it stops (`Gateway.Close`). Before,
  the handle stayed open for the life of the process, and on Windows the file could not be deleted or rotated.
  (PR 665 closes it in the test; this closes it in the product.)
- `TestOperatorVector` failed on Windows because Git checked `operator-vector.json` out with CRLF
  (`core.autocrlf=true`). The vector itself did not change. `.gitattributes` now keeps
  `decentralized/directory/tests/fixtures/**` LF, and the test ignores CRLF only.
- `TestRoutingPresetsStoreListGetDeleteAndPersist` skips the POSIX `0600` mode check on Windows (Go reports `0666`
  there); PR 665 did the same for the shadow and boards tests. Evidence: `HistoryTest/runs/2026-12-07_061845Z_gateway_b2cb323`
  (PC, before: 4 failures) and `HistoryTest/runs/2026-12-07_065633Z_gateway_a6696d6` (cloud, after: pass).

## 2026-12-07 - Security leftovers: web passkeys, winbox-codex output bound, API docs, stale TODO(security) markers

### Added
- **Passkeys as a second factor in the web app** (closes the `TODO(security)` "TOTP is phishable" in
  [features/mfa.md](features/mfa.md#passkeys-webauthn-2026-12-07)): `P2P-AI-Web/TypeScript/src/lib/webauthn.ts`
  (verifier, a port of the account service's checks), `src/lib/passkeys.ts` (ceremonies, storage),
  `src/lib/passkey-client.ts` (browser), routes `POST /api/auth/mfa/passkeys/options`, `POST /api/auth/mfa/passkeys`,
  `DELETE /api/auth/mfa/passkeys/{id}`, `POST /api/auth/mfa/passkey-options`, and `{challenge, passkey}` on
  `POST /api/auth/mfa/verify`; Security page passkey card and **Use a passkey** on sign-in; tables `user_passkeys`
  and `webauthn_challenges`. Off until `WEB_WEBAUTHN_ORIGIN` is set (also passed by `docker-compose.yml`,
  `deploy/gateway/compose.yml` and `deploy/volunteer/compose.website.yml` as `WEBSITE_WEBAUTHN_ORIGIN`).
- **winbox-codex memory guard** (`P2P-AI-Nodes/winbox-codex/src/memguard.rs`, closes the `TODO(security)` in
  `run_windows.rs`): the Codex library's in-memory output capture is bounded; a command whose output grows the
  helper past 4 x `max_output_bytes` + 128 MiB is ended and reported as `output_limited: true`, exit code 125
  ([commands/p2p-winbox-codex.md](commands/p2p-winbox-codex.md)); `p2psandbox` prints one line for it.
- API docs for the 16 routes the coverage check listed as missing: gateway fit, engine shadow, routing profiles, fabric
  boards, master grants, foreman grants, project checkpoints; node port `model_call` and `foreman_report`; hub
  `/v1/member/boards`; web `/api/auth/account*` ([api/gateway.md](api/gateway.md), [api/node-port.md](api/node-port.md),
  [api/web.md](api/web.md)). `scripts/check_api_docs.py`: 0 missing.

### Changed
- `/api/auth/login` answers `methods` with `mfaRequired`; `GET /api/auth/mfa` adds `totp`, `passkeys`,
  `passkeysAvailable` (`enabled` now means any factor). A passkey counts as MFA for `MFA_REQUIRE_ADMIN`; **Reset 2FA**
  also removes passkeys; turning the authenticator app off keeps passkeys and their recovery codes.
- New recovery codes and turning the authenticator app off accept a recovery code as the second proof too.

### Fixed
- **Licence routing** (reported by the Private studio parity run): an accepted entry that is an SPDX expression
  (`--licence-any "MIT OR GPL-3.0-or-later"`, flow `accepted: ["Apache-2.0 OR MIT"]`) now accepts each id it names
  instead of matching nothing; `unknown`/`NOASSERTION` is never an accepted licence (the evaluator takes the unknown path
  and the request/flow validators refuse it); the `isOperator` comment now says lower-case `or`/`and` are operators
  ([features/licence-routing.md](features/licence-routing.md)).
- AUD-P2P-11: `gofmt` on `licence_combine_test.go`, `plan_sign.go`, `plan_sign_test.go` (whitespace only).
- Stale `TODO(security)` markers: `routing_presets.go` (the propose/apply split is enforced by admin scopes,
  `admin_scopes.go`, proven by `admin_scopes_test.go`) and the CLI licence mirror in `P2P-AI-Clients/Go/cmd/p2pai/main.go`
  (guarded by `scripts/licence_mirror_sync_check.py` since 2026-12-05).
- Web browser smoke test: the Projects step used `getByLabel("Name")`, which also matched the licence panel's
  "Licence profile name" field (strict-mode failure on main since 2026-12-05); it now matches exactly.

## 2026-12-07 - Dev-Orchestrator setup, slot invitations and desktop views (ADR-039 M4)

### Added
- `setup.sh --role dev-orchestrator` (and `--role gateway --dev-orchestrator`, the desktop app's switch): a
  gateway-only private hub with `GATEWAY_ROLE`, the eight `GATEWAY_ORCH_SLOTS_*` caps, `P2P_GATEWAY_ROLE` and
  `P2P_ORCH_SLOTS`; `--slots POOL=N,...` lowers caps. Approval is off (slot nodes are measured); open enrollment,
  the master gateway, the website and account homes are refused. New options `dev-orchestrator` and `slots` in
  `options.json`; compose passes the role and caps to the gateway.
- Join files (`p2p-join/1`): optional `role` (`gateway` or `dev-orchestrator`); a Dev-Orchestrator may issue a slot
  invitation without `enroll_token`. Go node `--join-check` prints `role`; desktop core `issue_with(.., slot)`;
  the desktop app never imports a Dev-Orchestrator file as a main gateway.
- `--also-join` accepts a Dev-Orchestrator file with `--help-dev-orchestrators ask|auto` (kind `dev-orchestrator`).
- Go node loopback `/status`: `upstream_mode` and `upstreams` (`Scheduler.States`).
- Desktop app: *Slot invitation* box and read-only **Dev-Orchestrator slots** panel (core `orch.rs`, command
  `slot_board`) on the Nodes page; **Upstreams** panel on the Models page.
- Tests: `scripts/test_volunteer_dev_orchestrator.py`, `core/tests/slot_board.rs`, more cases in the join, issue,
  current-setup, node status and scheduler tests. Evidence: `HistoryTest/runs/2026-12-07_034812Z_node-go_25ad5a0`, `HistoryTest/runs/2026-12-07_034903Z_desktop_25ad5a0`, `HistoryTest/runs/2026-12-07_034918Z_desktop_25ad5a0`, `HistoryTest/runs/2026-12-07_034924Z_volunteer_25ad5a0`.

### Changed
- Desktop core `ollama.rs`: a plain string instead of `format!` without arguments (clippy).

## 2026-12-07 - Fit routing: one bandwidth budget per host (NR-15)

### Added
- Gateway `fit_host.go`: an optional `host` id in the fit card, bound to the node's sign-in address; fit routing counts
  the jobs in flight on every node of that machine. Go node config `fit_host` (`""`, `auto`, or hex).
  Evidence: `HistoryTest/runs/2026-12-07_065451Z_gateway_311338f`.

## 2026-12-07 - Plan: master grant issue route built (NR-13)

### Changed
- `docs/restructure/NEXUS-NODES-RESTRUCTURE.md` NR-13 row: the master's two-factor grant issue route is built in
  the private master repository (`grant_issue.ts`); evidence is in that repository's HistoryTest.

## 2026-12-06 - Native sandbox follow-ups: linux.backends and installer-shipped programs (ADR-057)

### Added
- Gateway: `GATEWAY_FLOW_LINUX_BACKENDS` (default `container,linux-native`), the owner setting `linux_backends` and
  the flow key `linux.backends` decide whether the Linux (default) copy may go to the container runner, the built-in
  native runner or both, in preference order. Narrow only; no allowed backend online is `no_capacity`
  ([features/node-workspace-sync.md](features/node-workspace-sync.md), [files/flow-file.md](files/flow-file.md)).
- Desktop app: an installer can ship `p2pnode`, `p2psandbox` and `p2p-nativebox` as the resource `native-bin/` with a
  `SHA256SUMS` list; the Setup page's status check and **Start** copy them into the setup's `native-bin/` after
  checking every hash, and keep programs the person put there themselves (`core/src/builtin.rs` `install_bundled`).
- `scripts/native_bin.py` (build and check the programs) and `release_app.py build --native-bin`
  ([commands/native-bin.md](commands/native-bin.md), [commands/release-app.md](commands/release-app.md)).

Evidence: `HistoryTest/runs/2026-12-06_201531Z_gateway_ab1f199`, `..._201737Z_desktop_ab1f199`,
`..._201742Z_release_ab1f199`, `..._201746Z_desktop_ab1f199`.

## 2026-12-07 - The `operate` scope needs a multi-factor sign-in (NR-16 follow-up)

### Changed
- Account service: a sign-in that asks for `operate` is refused unless it used a passkey or password plus TOTP
  (audit event `operate_needs_mfa`). Other sign-ins are unchanged. Evidence: `HistoryTest/runs/2026-12-07_065101Z_accounts_258de49`.
## 2026-12-06 - Cost-aware until-solved escalation and solved-run bonus credits (P11-4, P11-8)

### Added
- `X-P2P-Route: until-solved-index[:TIER,...]` for agent runs (`P2P-AI-Gateways/Go/internal/gateway/ladder_index.go`,
  opt-in, experimental): after each test result the run moves to the rung with the lowest expected cost per success
  (Bayesian easy/hard posterior). It may skip rungs while failing, and after a pass it starts again from the
  cheapest rung. Under the pass-11 priors a seeded simulation costs 19 % less per solved task than the fixed
  two-failure rule. Default `until-solved` is unchanged
  ([features/engine-routing-and-auto-clusters.md](features/engine-routing-and-auto-clusters.md)).
- `GATEWAY_CREDITS_SOLVED_BONUS_PCT` (default 0 = off, 0..50; `run_bonus.go`): an agent run that ends completed with
  its last test result passing adds this percent of its credited model tokens as a bonus. The bonus is split 21 : 63 : 16
  over small-model, top-tier and tools-node contributors, so tools-only nodes earn credits for the first time. It is
  pending credit with the usual hold and strike voiding; `/v1/usage` credits gain `bonus`
  ([features/contributor-credits.md](features/contributor-credits.md)).

Evidence: `HistoryTest/runs/2026-12-06_201839Z_gateway_c9c23a1` and `HistoryTest/runs/2026-12-07_065050Z_gateway_cc0306c` (cloud, after rebasing on main); PC run pending.

## 2026-12-06 - Agent runs keep their prompt cached; long prompts count as heavy (P11-1, P11-2)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/run_affinity.go`: an agent run's next model call prefers, inside its tier,
  the node that served its previous call while that node is free (`GATEWAY_RUN_AFFINITY`, default `true`). Before,
  runs stuck to a shard (NR-6) but the queue term could move steps between nodes, and each move re-read the whole
  conversation (about 18 s at 12k tokens on an RTX 3060). `inference.completed` events gain `node_changed` and
  `prefill_s` ([features/agent-runs.md](features/agent-runs.md), "Node affinity"). Design: arena-nexus-engine
  `P2P-AI/09-agent-locality-exact-decoding-escalation-and-credit.md`. Evidence: `HistoryTest/runs/2026-12-06_112415Z_gateway_1d4cc42` (cloud) and `HistoryTest/runs/2026-12-06_145843Z_gateway_4272f38` (PC local-ci 4/4).

### Fixed
- Engine heaviness (`engine_routing.go`): a prompt longer than 32,768 tokens now counts as long context even with
  the default `num_ctx`, and the heavy/light thresholds use a 1e-9 tolerance, so `0.35 + 0.10` (binary64
  0.44999…) is heavy as the documented rule says. Before, neither a long document nor a large requested window
  alone could make a request heavy ([features/engine-routing-and-auto-clusters.md](features/engine-routing-and-auto-clusters.md)).

## 2026-12-07 - Coordinator queues: shared PC/GPU turns across machines (CWF-11)

### Added
- Go gateway `coord_queues.go`, off by default (`GATEWAY_COORD_QUEUES=on`): admin-made shared resources (capacity,
  lease, fifo or fair order), user tickets with `.../wait` long poll that answers the moment a turn is granted (no
  polling), renew and release, bounded backfill. `POST /v1/foreman/grants` accepts `coord_ticket`: the grant needs a
  held turn, is capped at its lease and is revoked with it
  ([features/coordinator-queues.md](features/coordinator-queues.md); [api/gateway.md](api/gateway.md);
  [configuration/nexus-fabric.md](configuration/nexus-fabric.md)). Network form of nexus-engine's coordinator
  resource queues (`COORDINATOR-WORKFLOWS-PLAN.md` CWF-11).
- Evidence: `HistoryTest/runs/2026-12-07_063440Z_coord-queues_b2cb323` (go vet, 7 coord tests, full gateway package pass; waiter woke 1 ms after the release).

## 2026-12-07 - Settings-share relay for NEXUS share codes

### Added
- Go gateway `/v1/settings-shares/{id}` (PUT/GET/DELETE), off by default: `GATEWAY_SETTINGS_SHARES=open|keys`,
  `GATEWAY_SETTINGS_SHARES_MAX`. Holds only end-to-end encrypted NEXUS settings envelopes in memory, with expiry,
  use limits and revoke ([features/settings-shares-relay.md](features/settings-shares-relay.md); route table
  [api/gateway.md](api/gateway.md); SPEC.md section 1). Admin UI setting rows.
- Evidence: `HistoryTest/runs/2026-12-07_053655Z_gateway_9aa43b0` (Go module passes); end to end with NEXUS `nexus-settings` 20/20 in nexus-engine
  `HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4`.

## 2026-12-07 - Operator identity on adverts, per-person caps, rate-limit switch (NR-16, NR-17, NR-18)

### Added
- Account scope `operate` (never a default; refused at the service itself). A gateway operator's token for a
  directory audience. Vector for the TypeScript side: `decentralized/directory/tests/fixtures/operator-vector.json`.
- Directory `src/operator.ts`, `DIRECTORY_OPERATOR=on` with `DIRECTORY_OPERATOR_ISSUER`, `_AUDIENCE`, `_KEYS`: each
  publish needs `X-P2P-Operator` (pinned EdDSA keys, one use per token).
- Per-person caps `DIRECTORY_MAX_PER_OPERATOR` (3) and `DIRECTORY_MAX_ORCH_PER_OPERATOR` (1 Dev-Orchestrator), and the
  switch `DIRECTORY_RATE_LIMITS=on|off` for the token bucket and the per-source and per-person caps.
- Gateway `discovery_operator.go`, `GATEWAY_DISCOVERY_OPERATOR=on`: trades a stored refresh token for an `operate`
  token every round, saves the rotated refresh token first, sends the header to every directory; fails closed.
- Plan page `docs/brainstorm/21-public-gateway-identity-limits-and-master-hosting.md` (also NR-19, the master behind a
  Cloudflare Tunnel with a Worker failsafe) and feature page `docs/features/operator-identity-and-limits.md`.
  Evidence: `HistoryTest/runs/2026-12-07_052239Z_directory_54e0327` (33/33), `HistoryTest/runs/2026-12-07_052244Z_gateway_54e0327` (go vet + full Go suite pass).

## 2026-12-07 - Master grant cross-check with the Private master (NR-13)

### Added
- `testdata/master-grants/vector.json` and `TestMasterGrantVectorFromTheMasterSide`: a grant and signed request made
  by the private master issuer (`fe672eb`) pass this gateway's checks; replay, changed body and expiry are refused.
  Evidence: `HistoryTest/runs/2026-12-07_050011Z_gateway_4d7b434`.

## 2026-12-06 - Desktop setup options gated by hardware

### Added
- `P2P-AI-Desktop/core/src/hardware.rs`: reads this computer's threads, memory, free disk at the setup folder,
  hardware virtualization and GPUs (fixed programs only), and checks them against minimum-hardware entries.
- `deploy/volunteer/options.json`: a `hardware` key at the top level (any Docker/Podman setup), on options and on
  choice values (Windows VM, universal sandbox, NEXUS, browser, website, split model, Codex Windows jobs, the
  everything image, GPU profiles, GPU vendor, split backends). Checked by `scripts/volunteer_options.py` and the core.
- Desktop Setup page: a "This computer" line with Check again; options and choice values the computer cannot run are
  greyed out with the requirement that fails and why; below the baseline the whole form, Set up and Start are
  greyed out with an explanation (and Turn on virtualization when that is the cause). Recommended values that do not
  fit are left out and named. Shell command `hardware_facts`; `run_setup` refuses such requests again. A confirmed
  **Show anyway** checkbox (not saved) lifts the greying and the shell check for that session.
  ([features/hardware-gating.md](features/hardware-gating.md)).

## 2026-12-07 - Master scope grants (NR-13, RS-2b)

### Added
- `master_grants.go`: the gateway owner opts in with `GATEWAY_MASTER_GRANTS=on`, the pinned
  `GATEWAY_MASTER_GRANT_KEYS` and `GATEWAY_ADMIN_SCOPES=on`. The master can then read (`observe`) or dry-run
  (`propose`) on this gateway with a signed grant of at most 30 days that names this gateway. Each request carries a
  session-key proof over method, path, body hash and a one-time nonce. Owners revoke grants with
  `GATEWAY_MASTER_GRANTS_REVOKED` or `POST /v1/admin/master/grants/revoke`, and see them with
  `GET /v1/admin/master/grants`.
- Hooks: a first step in `Gateway.auth`, two `Gateway` fields, one route case and three config settings.
- Docs: `docs/features/master-scope-grants.md`, three `nexus-fabric.md` rows, the README index, `admin-scopes.md`
  and the NR-13 row. Evidence: `HistoryTest/runs/2026-12-07_045127Z_gateway_4067a45`.

## 2026-12-07 - Scoped admin keys: admin_observe and admin_propose (NR-13, RS-2a)

### Added
- `admin_scopes.go`, opt-in with `GATEWAY_ADMIN_SCOPES=on`. Role `admin_observe` reads an allow-list of admin views.
  Role `admin_propose` also runs the two dry runs (routing preset check, config validate). Neither role can write,
  mint keys, list keys or tokens, or use the user API. While the switch is off, both roles are refused everywhere.
- Hooks: one check in `Gateway.auth`, two roles in `validRole`, the role error text, and the config switch.
- Docs: `docs/features/admin-scopes.md`, `docs/api/gateway.md` (key roles), the `nexus-fabric.md` row, the README
  index and the NR-13 row. Evidence: `HistoryTest/runs/2026-12-07_044156Z_gateway_47026a9`.

## 2026-12-07 - Gateway checks and stores routing studio presets (NR-13, RS-2d)

### Added
- `routing_presets.go`, opt-in with `GATEWAY_ROUTING_PROFILES=on`, with optional `GATEWAY_ROUTING_PROFILES_FILE`.
  It adds the admin routes `POST /v1/admin/routing/profiles/check` (dry run) and
  `POST|GET|DELETE /v1/admin/routing/profiles/{name}`, and `GET /v1/admin/routing/profiles`.
  Presets from the private master's studio are checked with the gateway's own header, tier and settings code. Up to
  32 presets are stored, nothing changes live, and a bad file fails closed.
- Hooks: two `FabricConfig` fields and their reads and checks, two `Gateway` fields, and one admin route line.
- Docs: `docs/features/routing-presets-endpoint.md`, two `nexus-fabric.md` rows, the README index and the NR-13
  row. Evidence: `HistoryTest/runs/2026-12-07_043532Z_gateway_b9478a1`.

## 2026-12-07 - Project memory and settings copied into the repository

### Added
- `docs/project-memory/`: Markdown copy of the NexusEngine Claude project's memory (index + 44 topic files),
  its configured instructions and the owner's standing workflow rules, with a per-repo README and a SHA-256
  `manifest.json` (schema `nexus-project-memory/v1`). Redacted public copy (rules R01..R08).
- `scripts/sync_project_memory.py` (refresh + `check`) and `scripts/test_sync_project_memory.py` (7 security tests);
  the same two files are in all six project repositories. Evidence: [`HistoryTest/runs/2026-12-07_043754Z_project-memory_cbc3ad1`](../HistoryTest/runs/2026-12-07_043754Z_project-memory_cbc3ad1/RUN.md).
- Docs: [`features/project-memory-snapshot.md`](features/project-memory-snapshot.md), [`commands/sync-project-memory.md`](commands/sync-project-memory.md).

## 2026-12-07 - NR-13 status: routing studio mirror kept in step

### Changed
- NR-13 row: the private master's routing studio now offers `GATEWAY_ENGINE_ROUTING=shadow` and
  `GATEWAY_FIT_ROUTING`, pinned to `b6950d90`. Its drift check found the gap. Evidence is in the private master repository
  `HistoryTest/runs/2026-12-07_042624Z_web-studio_d876d67`.

## 2026-12-07 - Shared boards past the eighth sync; master anti-entropy decision (NR-11)

### Fixed
- `federation_boards.go`: a member now sends its shared boards in a window of 8 that rotates through them, so boards
  past the eighth reach the hub. Before this, only the first 8 boards by name ever synced. A new field in
  `fabricBoardStore` holds the window position. Test: `TestSharedBoardsPastTheEighthSync`. Evidence:
  `HistoryTest/runs/2026-12-07_041736Z_gateway_fa54edc`.

### Decided
- Bucket-level Merkle anti-entropy for member to hub/master inventories is not built. A size measurement showed no
  real gain at the 256-model cap (`HistoryTest/runs/2026-12-07_042011Z_gateway_fa54edc`). `docs/features/sync-fabric.md` and the NR-11 row say so.

## 2026-12-07 - Go node fit card from nexus-fit (NR-15 follow-up)

### Added
- Go node `fit_card.go`: config `fit_report` (a `nexus-fit --eta X --json` report) and `fit_models` (report name to
  served tag). The node sends capabilities `fit_card` for mapped models that it may serve and has installed. Bad
  input stops the start. Hooks: two config fields and their path line, one `Node` field, the load after the parity
  list, and the caps line after `engines`.
- Docs: NODE-SPEC keys, `docs/features/fit-card-routing.md` section 4, and the NR-15 row. Evidence:
  `HistoryTest/runs/2026-12-07_041341Z_node-go_4708935`.

## 2026-12-07 - Fit-card routing (NR-15)

### Added
- `fit_routing.go`: an optional node capability `fit_card`, parsed strictly, and a per-(node, model) decode
  measurement in `Registry.Release`. `GATEWAY_FIT_ROUTING=on` orders each tier by predicted completion time.
  Measurement replaces cards after three jobs and discounts overstated cards at once. `GET /v1/admin/fit` keeps
  claimed and measured rates apart.
- `engine-replay` reports a `fit` policy. A falsifier test shows fit beating label routing when NEXUS nodes are
  slower.
- Hooks: two `Node` fields, the attach caps line, the Release line, the `fitRoute` line after `engineRoute`, the
  admin route and the config switch.
- Docs: `docs/features/fit-card-routing.md`, NODE-SPEC `fit_card`, the `nexus-fabric.md` row, the NR-15 row, the
  README and `engine-replay.md`. Evidence: `HistoryTest/runs/2026-12-07_035950Z_gateway_2c54223`.

## 2026-12-07 - Engine routing shadow mode and offline replay (NR-14)

### Added
- `GATEWAY_ENGINE_ROUTING=shadow`: routes as `off` and records what `auto` would do. Counters are at
  `GET /v1/admin/engine/shadow`. `GATEWAY_ENGINE_SHADOW_FILE` writes a counts-only JSONL trace (0600, 64 MiB cap).
  File: `engine_shadow.go`; hooks in `engineRoute`, the config and the admin route.
- `engine_replay.go` and `cmd/engine-replay`: replay a trace against a fleet file. They compare off with auto and
  give an EV-1 threshold proposal checked on a held-out tail (proposal only).
- Docs: `docs/features/engine-routing-shadow-and-replay.md`, `docs/commands/engine-replay.md`,
  `nexus-fabric.md` rows, the NR-14 row and the README index. Evidence: `HistoryTest/runs/2026-12-07_034819Z_gateway_5670c1a`.

## 2026-12-07 - Foreman grants claim and release board tasks (NR-11 step 3)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/foreman_boards.go`: `POST /v1/foreman/grants` takes an optional
  `board_task {board, task}` (admin keys, boards on). The grant claims the task. The node's report writes only its
  status word; failed, stopped, budget and revoke release the task. A held task is refused with 409 `task_claimed`.
- Hooks in `foreman.go`: the allowed field, the parse, the claim after issue, the release on revoke and on report,
  and `board_task` in the grant view.
- Docs: `docs/features/foreman-run-grants.md`, `sync-fabric.md`, NR-11 row. Evidence: `HistoryTest/runs/2026-12-07_033759Z_gateway_cb67e5b`.

## 2026-12-07 - Shared CRDT task boards over the federation link (NR-11 step 2)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/fabric_boards.go`: task boards for admins (`GATEWAY_FABRIC_BOARDS=local`),
  routes `GET/POST /v1/admin/fabric/boards[/{name}]` (add, set, claim, remove, share, unshare, delete), optional
  `GATEWAY_FABRIC_BOARDS_FILE`.
- `federation_boards.go`: `GATEWAY_FABRIC_BOARDS=shared` exchanges boards an admin shared with the hub
  (`POST /v1/member/boards`, hello feature `boards_v1`), signed and sequenced both ways; members converge through
  the hub in one round each.
- `internal/syncfabric/board_checked.go`: `DecodeBoard`, `Board.Encode`/`Digest`, `MergeChecked`, `Open`.
- Hooks: Gateway fields `boards`/`boardsOnce`, admin route case, hub route and hello feature, member heartbeat call
  and hello flag, `FabricConfig.Boards`/`BoardsFile`.
- Docs: `docs/features/sync-fabric.md`, `docs/configuration/nexus-fabric.md`, NR-11 row of the restructure plan.
  Evidence: `HistoryTest/runs/2026-12-07_033202Z_gateway_11f298d`.

## 2026-12-06 - Dev-Orchestrator slots: enrollment, class measurement, leases (ADR-039 M3b-M3d)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/orchestrator_slots.go`: on a Dev-Orchestrator, nodes without the enrollment
  token come in through the slot pools. Each gets a place by the claimed class of its biggest catalog model and its
  engine, plus a tools place per sandbox OS; a full pool puts it on that pool's standby list (no tool records, model
  overflow only), and a full standby list refuses it. A model place is used only after measurement: `model_info`
  parameter count, an Ollama memory check and a 120-second check prompt; an over-claim blocks the node key. Leases end
  after 2 minutes without a heartbeat; 30 minutes without work (or 2 minutes on standby for its main upstream) while
  another node waits moves the holder to standby and promotes the oldest waiting node. The advert's `open_slots` now
  counts places in use, heartbeat answers carry `orchestrator_slot`, and `GET /v1/admin/orchestrator/slots` shows the
  board ([features/dev-orchestrator.md](features/dev-orchestrator.md)).
- Go node `model_class.go`: the node reads each loaded model's parameter count from its own backend and reports
  `params_b` per loaded model and `model_class {model, params_b, class}`, so the owner configures no class; the
  gateway's slot claim uses it (still measured). Evidence: `HistoryTest/runs/2026-12-06_103954Z_gateway_37132f6`, `HistoryTest/runs/2026-12-06_105418Z_gateway_c7e28cd`, `HistoryTest/runs/2026-12-06_105332Z_node-go_c7e28cd`.

## 2026-12-06 - Desktop UI smoke test brought up to date (78/78 pass)

### Fixed
- `P2P-AI-Desktop/app/tests/ui-smoke.mjs` failed at its first Setup check and then everywhere
  (`HistoryTest/runs/2026-12-06_204524Z_desktop_749f675`). The app had moved on and the test had not: the mocked
  Rust core did not answer `setup_folder_info` / `prepare_setup` (bundled setup files), the source-checkout field
  is now behind its link, the recommended all-in-one choices ask to confirm several things that open something, the
  STUN default is now public servers and master sharing is off by default (ADR-037 P1), and the Windows VM option was
  renamed. One confirmation left open by the first failure then blocked every later click.
- The test now mocks those commands, checks the carried setup files open on first launch (written only to the app's
  own folder), answers each open-something pair, and cancels any dialog a failed check leaves open so one failure no
  longer hides the rest. Failure lines name the locator Playwright waited for; `SMOKE_TIMEOUT_MS` shortens waits while
  fixing a check. Evidence: `HistoryTest/runs/2026-12-06_211632Z_desktop_595b27d` (78 passed, 0 failed).

## 2026-12-06 - Desktop remembers each project's licence choices and detected licence

### Added
- `P2P-AI-Desktop/app/src/licenceProfiles.ts`: validated per-project licence records (accepted set, flags, uses,
  unknown policies, last detected project licence) and the saved-project list; tests
  `tests/licence-profiles.test.ts` (in `npm test`).
- Licence panel shows a project's last detected licence and lists saved projects.

### Fixed
- Switching the profile name could write the previous project's choices under the new name before the new record
  loaded, and typing a name saved a record for every partial name. Saving now waits for the load and for a change.
- Docs: `docs/features/licence-routing.md` §9.1, §9.2b. Evidence: `HistoryTest/runs/2026-12-06_204505Z_licence_749f675`,
  `2026-12-06_204508Z_licence_749f675`; unrelated pre-existing ui-smoke failure `2026-12-06_204524Z_desktop_749f675`.

## 2026-12-06 - Licence attestations from the operator's own nodes (LIC-7b)

### Added
- `GATEWAY_LICENCE_ATTESTERS` (default empty = off; `P2P-AI-Gateways/Go/internal/gateway/licence_attest.go`): a
  fresh licence report from a listed node, bound to the catalogue's pinned digest, fills a model's missing
  catalogue licence for routing. A declared catalogue licence always wins; until a report arrives the model is
  `unknown` and one bounded background collection starts. Each attestation is audited. Admin config schema row
  added. Docs: `docs/features/licence-routing.md` §9.3 and §9.5c, `docs/configuration/deploy-compose.md`.
  Evidence: `HistoryTest/runs/2026-12-06_203025Z_licence_400846d`.

## 2026-12-06 - Go node honours licence pools through a forced NEXUS proxy (LIC-10b)

### Added
- Go node `licence_pool.go`: lists `licence_pool_v1` only while its engine is a forced `nexus-proxy` whose handshake
  lists it; checks `licence_pool.exclude` (1..=64 ids, fixed character set, no other key) and forwards it as
  `nexus_licence_pool`, re-checking readiness just before sending. Pool jobs it cannot honour still fail with
  `invalid_argument`. nexus-engine's proxy and runtime honour the field (its commit 4233c8d5).
- Docs: `docs/features/licence-routing.md` §9.4 and §9.5b, `P2P-AI-Nodes/spec/NODE-SPEC.md` (features, model
  metadata). Evidence: `HistoryTest/runs/2026-12-06_202011Z_licence_a640061`.

## 2026-12-06 - Dev-Orchestrator mode in the Go gateway (ADR-039 M3a)

### Added
- `GATEWAY_ROLE=dev-orchestrator` (`P2P-AI-Gateways/Go/internal/gateway/orchestrator.go`): one developer's private
  hub. At start it refuses federation (member or hub), the master gateway, an offered hub, client access and open
  enrollment. Eight lower-only slot caps `GATEWAY_ORCH_SLOTS_*` (defaults 10/5/20/10/40/20 model slots, 12 tools, 3 per
  OS). The signed discovery advert adds `role` and `open_slots` (counts only); a plain gateway's advert is
  unchanged. Slot enrollment, class measurement, leases and the standby list follow in M3b-M3d
  ([features/dev-orchestrator.md](features/dev-orchestrator.md)). Evidence: `HistoryTest/runs/2026-12-06_091524Z_gateway_05ee391`.

### Fixed
- PC evidence for M2 (PR 659): local-ci 4/4 on c0d2a9cb (2026-12-06 07:52 UTC) is recorded in
  `HistoryTest/runs/` (see the M3a PR).

## 2026-12-06 - Built-in native sandbox, no Docker or VM (ADR-057 NB1-NB4)

### Added
- `P2P-AI-Nodes/nativebox/`: `p2p-nativebox`, a Rust helper that confines one job step. Linux backend
  `linux-native` (`exec`, `probe`): Landlock, seccomp-BPF, best-effort user/net/IPC/mount namespaces, rlimits, then
  `execve` in place. Windows backend `windows-mxc` (`run`, `check`): Microsoft MXC ProcessContainer through the
  ADR-036 JSON contract ([commands/p2p-nativebox.md](commands/p2p-nativebox.md)).
- `p2psandbox`: `P2P_SANDBOX_BACKEND=linux-native` (with `P2P_SANDBOX_NATIVEBOX`, `P2P_SANDBOX_READ_ROOTS`,
  `P2P_SANDBOX_MAX_JOB_MEMORY_MB`) and, on Windows, `windows-mxc`; start-up proof through the helper; subreaper;
  record `isolation: host-os` with the backend name ([commands/p2psandbox.md](commands/p2psandbox.md)).
- Gateway: backends `linux-native` and `windows-mxc` in runner records and flow files (`windows.backends`); a
  Linux copy on a native runner records its backend. `GATEWAY_FLOW_WINDOWS_BACKENDS` now defaults to
  `vm,appcontainer,codex-elevated,windows-mxc` (host backends still need `GATEWAY_ACCEPT_HOST_RUNNERS`).
- Desktop app: the Built-in engine (`core/src/builtin.rs`: Auto rule, `node.json`, runner environment) and the
  Setup panel **Built-in sandbox** (Join, Start, Stop) ([features/desktop-app.md](features/desktop-app.md)).
- `scripts/native_sandbox_e2e.py`: gateway + Go node + native runner end-to-end check on Linux or Windows
  ([commands/native-sandbox-e2e.md](commands/native-sandbox-e2e.md)).
- ADR-057 and [features/native-sandbox.md](features/native-sandbox.md).

### Fixed
- A `linux-native` runner sent no platform record (the container's probe script is not on a desktop), so the
  gateway refused its sandbox record and tools answered `tool_unavailable`; `auto` now reports the OS and CPU.
  Evidence: `HistoryTest/runs/2026-12-06_124852Z_native-sandbox_f082615` (10/10).
- `windows-mxc` jobs keep Win32k system calls (every other MXC UI limit stays on): with MXC's default PowerShell, git,
  node and whoami could not start, and the gateway's PowerShell OS probe never confirmed the runner. Windows PC
  end-to-end 10/10: `HistoryTest/runs/2026-12-06_130107Z_native-sandbox_edf8354`.

## 2026-12-06 - Desktop options test fills "not" rules

### Fixed
- `P2P-AI-Desktop/core/tests/options_list.rs` `every_choice_value_becomes_its_flag` only filled `requires` rules that
  name a value (`is`), so `upstream-mode` (which needs `also-join` to be set, a `not` rule from M1c) failed on the PC
  desktop check. The test now fills such rules with a valid sample of the required option's kind. Test-only change.
  Evidence: `HistoryTest/runs/2026-12-06_064906Z_desktop_80466e6`.

## 2026-12-06 - Go gateway reads node free slots and standby (ADR-039 M2)

### Added
- `P2P-AI-Gateways/Go/internal/gateway/upstream_load.go`: the gateway reads `available_slots`, `queued` and
  `standby` from an attached node's heartbeat. A node on standby for its main upstream gets no new job and is not
  counted as capacity (`p2p.providers`, federation capacity record, discovery advert) but stays in the model list;
  new work goes only into the slots the node says are free; the failover wait treats both as busy. Admins see the
  report under `scheduler.upstream` in `GET /v1/status`. Nodes that send none of the fields are routed as before
  ([features/multi-upstream-nodes.md](features/multi-upstream-nodes.md)). Evidence: `HistoryTest/runs/2026-12-06_052955Z_gateway_0919e88`.

## 2026-12-05 - Licence advisory, gateway licence pools, 8 more licences (LIC-7, LIC-10, LIC-11)

### Added
- **LIC-11:** `llama3.1`, `llama3.3`, `llama4`, `qwen`, `qwen-research`, `stabilityai-ai-community`, `deepseek`, `mrl`
  in the gateway registry, CLI/desktop/web mirrors and all licence-text fingerprint tables (25 ids).
- **LIC-7:** nodes pass a NEXUS backend's licence report as `licence_hint`; the gateway's `/api/show` shows it as
  `licence_advisory` with `routes: false`.
- **LIC-10:** catalogue manifest units can be `optional`; `GATEWAY_LICENCE_POOLS` (default `false`) leaves
  optional units that do not fit out, only on nodes listing `licence_pool_v1`, and sends `licence_pool.exclude`
  to the node. Nodes refuse such jobs until their backend chain can honour them (LIC-10b).

### Changed
- `scripts/licence_mirror_sync_check.py` reads ids from the CLI mirror instead of a fixed list; expects 25 ids.

## 2026-12-05 - Brainstorm passes 6 to 10 merged from PR 658, without the private mirror

### Added
- The work of PR 658 (Arena brainstorm passes 6 to 10): node per-job token sender and cancel into prefill, NEXUS
  Engine profile contract and limits, tool-safe routing, directory client-address and limiter fixes, capacity model
  sections 13 to 23, license policy reference rules, brainstorm pages and proposed ADRs. Entries for each pass follow
  below with their original dates.

### Changed
- Squashed into one commit, and the PR's mirror of the private repository was **left out** at the
  maintainer's decision (2026-12-05): private code stays out of this public repository and its history. Port those
  private changes from branch `arena/ba6119b1-p2p-ai` into the private master repository.
- Ids renumbered because main gained the same numbers in parallel: brainstorm pages 09-14 of the PR are now 15-20,
  its ADR-046..054 are ADR-048..056, its ideas D23..D55 are D31..D63, and its experiment queue rows 11..21 are 16..26.
  Main's own pages 09-14, ADR-046/047, D23-D30 and rows 11-15 are unchanged.
- Conflicts resolved by keeping both sides (engine lanes and NEXUS features on nodes, licence filter then tool-safe
  filter in `plan()`, both CI checks). The directory rendezvous budget takes the PR's /64-aware LRU; the directory
  rate limiter keeps main's move-to-end LRU.

## 2026-12-05 - Desktop: fix the Ollama install command's return type

### Fixed
- `ollama_install` in `P2P-AI-Desktop/app/src-tauri/src/main.rs` (from the Ollama installer change on main) returned
  the blocking task's `Result<Result<String, String>, String>` where `Result<String, String>` was expected, so the
  Tauri shell did not compile and the PC `local-ci/desktop` clippy step failed (E0308). It now unwraps the join result
  with `?`; the installer's own result is passed through unchanged.

## 2026-12-05 - Desktop: rustfmt the Tauri shell import list

### Fixed
- `P2P-AI-Desktop/app/src-tauri/src/main.rs` import list (from the Ollama installer change on main) was not
  rustfmt-formatted, so the PC `local-ci/desktop` check failed at `cargo fmt -- --check`. Formatting only; no code
  change.

## 2026-12-05 - Web: escape apostrophe in the licence panel

### Fixed
- `P2P-AI-Web/TypeScript/src/components/licence-panel.tsx` line 131 used a bare `'` in JSX text, which fails the
  `react/no-unescaped-entities` lint rule and so failed the PC `test-all` Web step. It is now `&apos;`; the text shown
  is unchanged. Evidence: `HistoryTest/runs/2026-12-05_135206Z_local-ci_8c27026` (PC fail) and
  `HistoryTest/runs/2026-12-05_135150Z_web_8c27026` (lint pass after the fix).

## 2026-12-05 - local-ci: read gh and git output as UTF-8 (Windows)

### Fixed
- `scripts/local_ci.py` decoded `gh api` and `git` output with the Windows code page (cp1252). The title of PR 658
  has an en dash, which cp1252 cannot decode, so every scheduled pass on the PC failed from 2026-12-04 01:26 UTC and no
  PR got checked. Output is now decoded as UTF-8 with replacement characters for bad bytes; regression test
  `Utf8OutputTests` in `scripts/test_local_ci.py` ([commands/local-ci.md](commands/local-ci.md#troubleshooting)).
## 2026-12-05 - Dependabot updates merged (PRs 650, 651, 652)

### Changed
- CI actions: `actions/setup-go` 7.0.0 to 7.1.0 and `anchore/sbom-action` 0.24.3 to 0.24.4, still pinned by commit sha (PR 650).
- Base images: digests refreshed across 37 Dockerfiles, Ollama 0.40.16 to 0.40.19, all still pinned by digest (PR 651).
- Python locks: `aioquic` 1.8.0 to 1.9.2 (`deploy/requirements/node-punch.*`) and `numpy` 2.5.4 to 2.5.5
  (`deploy/requirements/sandbox-dev-data.*`), hash-pinned (PR 652). `P2P-AI-Nodes/Python/requirements-punch.txt` still
  pins `aioquic==1.8.0`; align it in a follow-up.
- Checked before merging: Dockerfile pin check, hash-locked installs, QUIC tests 10/10 and pip-audit (no known
  vulnerabilities). Run: `HistoryTest/runs/2026-12-05_185231Z_deps-bump_3c8a238`. Docker image builds were not run.

### Fixed
- Leftover merge-conflict markers removed from the top of this changelog (from merge `da2aa405`); both sides kept.

## 2026-12-05 - Private master gateway zip removed from the public repo (AUD-P2P-06)

### Removed
- the uploaded zip of the private master repository (private master gateway source, no secrets) deleted from `main` at the maintainer's
  decision. It remains in git history (commit bcbec64c); no history rewrite was chosen. The code lives in the private master repository.

## 2026-12-05 - Auto recommendation engine: UMD catalog block, pure ranking and /v1/admin/recommend route (brainstorm 02 §4/§5, plan 15)
### Added
- **`P2P-AI-Gateways/Go/internal/gateway/models_umd.go`** (brainstorm 02 / proposed ADR-040): optional per-model `umd` descriptor (`params_b`, `active_b`, `kv_heads`, `head_dim`, `native_ctx`, `weights_gb`, `quality`, `quality_source`, `decode_tps`, `prefill_tps`, `slots`) plus the pure, deterministic `ModelCatalog.Recommend` ranking: memory fit (weights + per-slot KV estimate + 0.5 GB overhead, slots shrunk or model dropped), use-class targets chat=15 / agent=30 / batch=5 tok/s, utility `Q × min(1, sqrt(T/T_target))`, neutral priors and `quality_known`/`speed_known` labelling for unmeasured numbers, top/faster/smarter picks and a plain-language sentence. Licence gate delegates to `licence.EvaluateLaneOne` (D31 per-unit manifest conjunction) so a refused model can never appear in a recommendation.
- **`P2P-AI-Gateways/Go/internal/gateway/recommend_route.go`**: `GET /v1/admin/recommend` behind the shared admin guard, with bounded query params (`memory_gb` 0-65536, `decode_tps` 0-10000000, `reference_params_b` 0-100000, `context_tokens` 0-131072, `max_slots` 0-64, `use` closed set chat/agent/batch, `require`/`accepted` CSV lists, `allow_unknown`), 400 on bad/unknown tokens, and an envelope (`enabled`, `use`, `sentence`, `picks`, `skipped_licence`, `licence_gate`, plus effective policy echo) with no prompt/token/path/node data.
- **`P2P-AI-Gateways/Go/internal/gateway/models_umd_test.go`**: 9 tests (determinism/order, memory fit, speed scaling, unknown-use normalisation, licence-gate skip/count, empty catalog, UMD boundary validation, HTTP auth/bounds, HTTP with catalogue+policy) covering the whole surface including 401/403/400.
### Changed
- **`models_catalog.go`**: optional `UMD *ModelUMD` field on `CatalogModel` and `validateCatalogUMD` at load (fail-closed bounds: finite, ≤100000 params_b, ≤10000 weights_gb, quality ≤100, TPS ≤10000000, native_ctx ≤1<<24, slots ≤1000, active_b ≤ params_b, quality_source ≤256 bytes); `umd` echoed on the admin models route.
- **`server.go`**: registers `GET /v1/admin/recommend`.
- **Docs**: new `docs/brainstorm/15-auto-recommendation-implementation.md`; `docs/README.md` index; `docs/files/model-catalog.md` `umd` key rows, per-block key table, JSON example and a misconfiguration bullet.
### Security notes
- **Standards:** NIST SP 800-218 PW.4/PW.5, SP 800-53 AC-3/AC-6/CM-7/SI-10/AU-12/CWE-20/863/770/532; OWASP ASVS V5.1/V5.3; brainstorm 02 §4/§5.
- **CWE:** CWE-20/SI-10 (closed allow-lists, ranges, NaN/Inf rejection, 400 never a guess), CWE-863 (licence gate same as routing, no lower-tier fallback), CWE-770/CWE-400 (bounded catalog/inputs/lists, O(n log n)), CWE-532/AU-12 (no prompt/token/path; `safeShortToken` for error text), CWE-190/CWE-704 (finite numeric checks before arithmetic).
- **Verification:** `gofmt` clean on changed files; `go vet ./internal/gateway/` clean; `go test ./internal/gateway/ -run 'TestRecommend|TestValidateCatalogUMD' -count=1` pass (9 tests). No new third-party dependency.
- **Not performed:** live CVE/SCA scan not run this session. On tooled host: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .`; `trivy fs --scanners vuln,secret,misconfig D:/Github/P2P-AI-main`.
- **Remaining:** `p2pai recommend` CLI command (plan 15; not yet created — the CLI cmd tree has no recommend surface), measured bench priors replacing declared values, desktop wiring of the route.

## 2026-12-05 - D31 runtime manifest ingest seam + golden integration test (gateway, page 12 §2.5)

### Added
- **`P2P-AI-Gateways/Go/internal/gateway/models_catalog_nexus.go`** (D31): pure, fail-closed ingestion of a NEXUS runtime verify `license_manifest` payload into gateway `licence.ManifestUnit` records (`IngestNexusLicenseManifest`), plus the production envelope seam `IngestNexusLicenseManifestFromVerifyResponse` that extracts `license_manifest` from a full NEXUS verify response (`report`/`composite`/`license_manifest`) without parsing NEXUS-owned report fields. Bounds/vocabularies mirror the NEXUS and catalogue limits (max 256 units, 512-byte declaration, known scope/source allow-lists); malformed/unknown-field JSON is refused (no permissive view), NEXUS `complete=false` is honoured, per-unit violations drop the unit and mark the result incomplete, and an oversize manifest collapses to a single `__manifest__` unknown marker. The NEXUS `aggregate` (summary/flags) is accepted for audit but never routed on (CWE-345). A missing/null manifest in a verify response yields an empty, incomplete result (CWE-863).
- **`P2P-AI-Gateways/Go/internal/gateway/models_catalog_nexus_test.go`**: golden integration tests feed a representative NEXUS-shaped manifest (permissive backbone + adapter, NC dataset, unknown index unit, `aggregate`, `complete=true`) through ingestion, catalogue `parseModelCatalog` round-trip, and `licence.EvaluateLaneOne` conjunction (refused on restrictive/unknown unit; permissive-only routes); verify-response envelope seam; and fail-closed cases: bad scope/oversized declaration → incomplete + dropped, NEXUS `complete=false` honoured, malformed payload refused, 257-unit manifest → single unknown marker, and catalogue load rejects a 257-unit manifest.

### Changed
- **`docs/files/model-catalog.md`**, **`docs/features/licence-routing.md`**: document the `manifest` catalogue field and the NEXUS verify-response ingest seam.
- **`docs/SECURITY-LOG.md`**: add D31 ingest-seam entry.

### Security notes
- **Standards:** NIST AC-3/AC-6/CM-7/SI-10/AU-2/AU-3/AU-12/SC-28, SP 800-218 PW.4/PW.5, OWASP ASVS V5.1/V5.3, ADR-046/ADR-047/page 12 §2.5 D31.
- **CWE:** CWE-20/CWE-116 (allow-listed scope/source, strict JSON, no permissive default), CWE-345 (NEXUS aggregate/flags recorded but never a routing input; declared expression resolved by the authoritative registry), CWE-400/CWE-770 (256-unit + 512-byte bounds, fail closed), CWE-665 (per-unit conjunction blocks component laundering), CWE-863 (missing/null/incomplete/oversize/malformed → no route).
- **Verification:** `gofmt` clean on changed files; `go vet ./internal/gateway/ ./internal/licence/` clean; `go test ./internal/gateway/ -run 'TestNexusManifest|TestNexusVerifyResponseSeamD31' -count=1` pass (3 tests); `go test ./internal/gateway/ ./internal/licence/ -count=1` pass. No new third-party dependency.
- **Not performed:** live CVE/SCA scan not run in this session. On a tooled host: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .`; `trivy fs --scanners vuln,secret,misconfig D:/Github/P2P-AI-main`; `cd D:/Github/nexus-engine && cargo audit`.
- **Remaining D31 work:** wire `IngestNexusLicenseManifestFromVerifyResponse` into the live gateway catalog-build/population path that consumes a NEXUS verify result (the function + test seam exist; the call site depends on that integration surface); authoritative per-component licence emission across formats and aggregate AND-of-required-parts stamping for merges remain NEXUS-owned.

## 2026-12-05 - RS-5 full-history secret scan; stale token-cap items ticked

### Added
- `docs/security/history-scan-2026-12-05.md`: gitleaks over the full history of P2P-AI (2,143 commits) and
  P2P-AI-IDE (159). Two real historical secrets (dev `.env`, already rotated; one throwaway federation hub key in a
  test log), the private zip, and the rest triaged as fixtures. Run: `HistoryTest/runs/2026-12-05_152441Z_security-scan_3a59857`.

### Changed
- MASTER-TODO: the two "cap generated tokens" items ticked; the node side was done on 2026-11-08 (section 5).

## 2026-12-05 - Audit follow-ups: gateway-core limiter, pinned node requirements, BOM (AUD-P2P-09, -10, -13)

### Fixed
- `decentralized/gateway-core` `RateLimiter`: least-recently-used eviction instead of clearing every bucket when full
  (AUD-P2P-13); flood test added. Run: `HistoryTest/runs/2026-12-05_150552Z_gateway-core_ee83d37` (65/65 pass).
- `P2P-AI-Nodes/Python/requirements.txt` pinned exactly to the hashed lock's versions (AUD-P2P-09).
- Leading byte-order mark removed from `P2P-AI-Gateways/SPEC.md`; `DOCUMENTATION.md` and the site rebuilt (AUD-P2P-10).

## 2026-12-06 - Go node runs foreman loops under run grants (NR-10, part 2)

### Added
- Go node `foreman.go`: config `foreman` (default false) adds capabilities feature `foreman_v1`; `run_grant` starts a
  bounded agent loop (model calls through the gateway, five allow-listed fs-workspace tools on the grant's copy) that
  ends with `POST /v1/node/foreman_report`; `run_grant_revoke` stops it.
- Gateway: grants take `goal` (required) and `project_id` (the node holding the ready copy), go only to nodes listing
  `foreman_v1`, and store the node's report (untrusted), which ends the grant (`state: finished`).
- Runs: `HistoryTest/runs/2026-12-06_201122Z_node-go_b172e9c` (pass), `HistoryTest/runs/2026-12-06_201217Z_gateway_b172e9c` (pass).

## 2026-12-05 - Foreman run grants for tools nodes (NR-10, part 1)

### Added
- `foreman.go` and setting `GATEWAY_FOREMAN` (default off): `POST/GET/DELETE /v1/foreman/grants`, signed node commands
  `run_grant` / `run_grant_revoke`, node route `POST /v1/node/model_call` (budgeted, bound to one tools node, routed
  like agent steps). Docs: `features/foreman-run-grants.md`, NODE-SPEC 3.2. Run: `HistoryTest/runs/2026-12-05_200400Z_gateway_717cc2f` (pass).

## 2026-12-05 - Engine lane in the Python, Rust, TypeScript and C++ nodes (NR-9)

### Added
- The four deprecated (ADR-034) nodes send `engines: [{"kind": "ollama"}]` in their capabilities (NODE-SPEC 3.2),
  the only lane they serve. Tests assert it. Runs: `HistoryTest/runs/2026-12-05_195809Z_node-python_50c0b20` (pass),
  `HistoryTest/runs/2026-12-05_195839Z_node-ts_50c0b20` (pass, 343), `HistoryTest/runs/2026-12-05_195901Z_node-rust_50c0b20`
  (pass), `HistoryTest/runs/2026-12-05_195923Z_node-cpp_50c0b20` (**invalid**: the container's network policy refused the
  pinned nlohmann/json download, so the C++ code was not compiled here).

## 2026-12-05 - Federation inventory digests (NR-11 wiring, step 1)

### Added
- `federation_inventory.go` and setting `GATEWAY_FABRIC_INVENTORY_SYNC` (default off): hub feature `inventory_v1`;
  members send a syncfabric Merkle root with each capacity record and only the digest while it is unchanged; the
  hub recomputes roots, answers 409 `inventory_resync` when it has no matching inventory, and shows counters in
  `inventory_sync`. Tests `federation_inventory_test.go`. Run: `HistoryTest/runs/2026-12-05_195324Z_gateway_35ec616` (pass).

## 2026-12-05 - Tools nodes paired by shard; shards in federation adverts (NR-6, part 2)

### Added
- `tools_pairing.go`: with `GATEWAY_AUTO_CLUSTERS` on, a project remembers its agent run's home shard; its workspace
  copy then prefers an idle allowed node in that shard, then in the paired tools shard (ordering only).
- `federation_shards.go`: hello feature `shards_v1` and optional capacity field `shards` (per-family counts, no node
  names); strict hub parser; shown per member in `GET /v1/admin/federation/members`.
- Tests `tools_pairing_test.go`. Run: `HistoryTest/runs/2026-12-05_145308Z_gateway_267c79b` (pass).

### Fixed
- `defaultFabric()` had `SizeMixed: 0`, so a config built in code with automatic clusters on failed validation; it is
  now 8 (equal to the NEXUS size, as when read from the environment).
## 2026-12-05 - Directory limiter LRU eviction (AUD-P2P-12)

### Fixed
- `decentralized/directory`: the per-source rate limiter and the rendezvous connect budgets evict the least recently
  used source instead of clearing every entry when full; new flood and LRU tests. Evidence: `HistoryTest/runs/2026-12-05_145159Z_directory_f9cf0c5` (15 pass).
  The same fix goes to the private master repository, `master/registry` (AUD-PRV-01).

## 2026-12-05 - Universal roadmap with totals, owner goal map (UR-1)

### Added
- **`docs/roadmap/UNIVERSAL-ROADMAP.md`**: one index of every roadmap, to-do and status table in the repository, like
  nexus-engine's master roadmap; generated `UNIVERSAL-ROADMAP-TOTALS.txt` and `UNIVERSAL-ROADMAP-CHECKLIST.txt`.
- **`docs/roadmap/OWNER-GOALS-2026-12-05.md`**: the 30 goals of the maintainer's 2026-12-05 request, each mapped to
  the repository, document and ids that own it, with today's status.
- **`scripts/universal_roadmap_inventory.py`** (standard library only, `--check` mode) and its tests
  `scripts/test_universal_roadmap_inventory.py`; command page `docs/commands/universal-roadmap-inventory.md`.

## 2026-12-05 - Agent runs stick to their home shard (NR-6, part 1)

### Added
- `run_route.go`: with `GATEWAY_AUTO_CLUSTERS` on, an agent run's first model call fixes a home shard and later calls put that shard's nodes first inside each tier (ordering only; nothing dropped), so prefix caches and workspace copies stay warm. State is bounded and dropped when the run ends. Plan gains NR-15 (route on measured fit cards, from the runtime-methods work). Test evidence: `HistoryTest/runs/2026-12-05_144010Z_gateway_5086c2c` (go vet + full suite, pass).

## 2026-12-05 - Project licence auto-detect, per-project licence blocks, fingerprint sync-check (LIC-8, LIC-9)

### Added
- **CLI** `p2pai chat --licence-from-project DIR` (`P2P-AI-Clients/Go/cmd/p2pai/project_licence.go`): detects the
  project's licence (package.json / Cargo.toml / pyproject.toml / LICENSE texts) and sends the suggested accepted
  set when no `--licence` is given; unknown or conflicting stops with exit 2.
- **Desktop and web licence panels:** "Detect from your project" file picker with evidence and a "Use suggestion"
  button (`P2P-AI-Desktop/app/src/licenceDetect.ts`, `P2P-AI-Web/TypeScript/src/lib/licence-detect.ts`).
- **Web per-project licence block (LIC-9):** `projects.licence` column (additive migration), strict
  `licenceBlockSchema`, POST/PATCH accept `licence`, every run of the project carries it, and `gatewayRun` sends
  it to the gateway's `/v1/chat/completions` as `licence`. Projects → Settings → "Apply a licence block".
- **`scripts/licence_mirror_sync_check.py`:** also diffs the licence-text fingerprint tables (CLI, desktop, web,
  and nexus-engine `licence_detect.rs` when present); new drift test.
- Docs: `features/licence-routing.md` §9 (LIC-7..LIC-10), `commands/p2pai.md`.

### Fixed
- **Web `PATCH /api/projects/:id`** reset description, instructions, temperature and output length to defaults
  when they were not in the body (zod 4 `.partial()` keeps `.default()`); now `projectPatchSchema` without defaults.
- Web licence panel: unescaped `'` lint error (`react/no-unescaped-entities`).

## 2026-12-05 - Until-solved and ladder routing on agent runs (NR-5)

### Added
- **`P2P-AI-Gateways/Go/internal/gateway/run_route.go`**: with `GATEWAY_ENGINE_ROUTING=auto`, a run-start request may carry `X-P2P-Engine-Policy` and `X-P2P-Route`; besides climb-up/down/custom, runs accept `until-solved[:tiers]` (climb one tier after 2 failing `run_tests`/`test_matrix` results in a row) and `ladder-bounce[:tiers]` (also climb down after a pass). The rung only reorders nodes (current tier first, every other node kept as failover). Each move is a `route.climbed` run event.

### Changed
- Test evidence: `HistoryTest/runs/2026-12-05_143207Z_gateway_f9408e9` (**fail**: `route.climbed` was missing from `agentEventTypes`, fixed in the next commit) and `HistoryTest/runs/2026-12-05_143453Z_gateway_3f67e96` (go vet + full suite, pass).
- `agent_runs_api.go` (parse the headers at start; 400 on a bad value), `agent_runs_exec.go` (run id on the model-call context, reorder before the call, rung update after a test result, route state dropped when the run ends).

### Fixed
- `nexus_fabric_test.go`: table test copied `Node` (holds an atomic) by value; `go vet` copylocks now clean.

## 2026-12-05 - Security and source audit

### Added
- [security/audit-2026-12-05.md](security/audit-2026-12-05.md): scanners run over the whole repository (cargo-audit, govulncheck, npm audit, pip-audit, gitleaks, hidden characters), findings AUD-P2P-01..11 and the open checklist. Evidence: `HistoryTest/runs/2026-12-05_143130Z_security-scan_7521cce`, `HistoryTest/runs/2026-12-05_143049Z_security-audit_7521cce`.

### Fixed
- Go client builds with Go 1.27.4 (`toolchain` line), clearing 10 standard library advisories (AUD-P2P-01).
- Desktop Commander npm tree: `cross-spawn`, `ws`, `glob`, `minimatch` overrides (AUD-P2P-02); [files/desktop-commander-pin.md](files/desktop-commander-pin.md) updated.
- Mission runner logs and Auto Improve Markdown export drop all bidi and zero-width characters (AUD-P2P-04).

### Changed
- Tests write invisible characters as `\u` escapes instead of literally (AUD-P2P-05).

## 2026-12-05 - Sync fabric building blocks (NR-11)

### Added
- **`P2P-AI-Gateways/Go/internal/syncfabric`** (new package, standard library only, not imported by the gateway yet): hybrid logical clocks with future-skew refusal, LWW registers, observed-remove sets, a task-board CRDT with claims, 256-bucket Merkle digests for anti-entropy, Ed25519-signed envelopes with per-writer replay checks and size caps. Design: brainstorm/07 TN-2/TN-3. Feature page [features/sync-fabric.md](features/sync-fabric.md). Test evidence: `HistoryTest/runs/2026-12-05_142901Z_gateway_7a50405` (pass).

## 2026-12-05 - NEXUS-node restructure: engine lanes, engine routing, routing modes, automatic clusters (NR-1..NR-4)

Plan and status for the whole request: [restructure/NEXUS-NODES-RESTRUCTURE.md](restructure/NEXUS-NODES-RESTRUCTURE.md).
Everything below is opt-in; with default settings the gateway behaves exactly as before.

### Added
- **Engine lanes (NR-1, ADR-041 item 1)**: nodes may send an `engines` capability list (`ollama`, `nexus-proxy`, `nexus-native`, `nexus-swarm`; bounded, allow-listed). Gateway `engine_lanes.go` keeps lanes per node, derives them from `model_engine` for older nodes, and maps each node to an engine pool (`ollama`, `nexus`, `mixed`, `tools`). Admin status shows `engine_lanes`, `engine_pool`. Go node `engine_lanes.go` sends `ollama` and, with the NEXUS proxy, `nexus-proxy` (no native lane before ADR-038 E4). NODE-SPEC updated.
- **Engine routing (NR-2, ADR-041 item 2)**: `GATEWAY_ENGINE_ROUTING=auto` turns on a heaviness classifier (heavy -> NEXUS lanes first, light -> Ollama first, reorder inside each VRAM tier only, hysteresis band) and the `X-P2P-Engine-Policy` header (`auto`, `ollama`, `nexus`, `nexus-proxy`, `nexus-native`, `nexus-slice`, `mixed`). `engine_routing.go`.
- **Routing modes (NR-3)**: `X-P2P-Route` header: `climb-up`, `climb-down`, `custom:STEP,...` over the tier ladder. `route_ladder.go`.
- **Automatic clusters (NR-4, ADR-042)**: `GATEWAY_AUTO_CLUSTERS=engine|total`, `GATEWAY_CLUSTER_SIZE_{OLLAMA,NEXUS,MIXED,TOOLS,TOTAL}`, `GATEWAY_CLUSTER_MERGE_BELOW`, `GATEWAY_CLUSTER_MERGE_AFTER`, `GATEWAY_CLUSTER_MAX_SHARDS`, `GATEWAY_CLUSTER_REBALANCE_SEC`. Shards keyed by tier, pool and trust class; new shards open as volunteers join; small shards merge after a hysteresis time; uneven shards are evened out; admin status `shards`. `autocluster.go`, `nexus_fabric_config.go`.
- Test evidence: `HistoryTest/runs/2026-12-05_142122Z_gateway_37f62c3` (gateway suite, 7 packages pass), `HistoryTest/runs/2026-12-05_142355Z_node-go_37f62c3` (Go node suite, 12 packages pass), `HistoryTest/runs/2026-12-05_142438Z_gateway_37f62c3` (govulncheck: no vulnerabilities found).
- Docs: [features/engine-routing-and-auto-clusters.md](features/engine-routing-and-auto-clusters.md), [configuration/nexus-fabric.md](configuration/nexus-fabric.md), the restructure plan, CREDITS row for the arena-nexus-engine research package.

### Changed
- `core.go` (Node `Lanes`, `Role`, `Shard`; registry shard book reconciled on register, remove and rebalance), `node_attach.go` (reads lanes and role), `server.go` (engine route after planning in the chat path; status fields), `config.go` (`Fabric` settings), DECISIONS ADR-041/042 status.

## 2026-12-05 - Licence mirror CI sync-check (D29/D31 gate)

### Added
- **`scripts/licence_mirror_sync_check.py`**: fail-closed CI sync-check that diffs the three licence consumer mirrors (desktop TS `P2P-AI-Desktop/app/src/licence.ts`, web TS `P2P-AI-Web/TypeScript/src/lib/licence.ts`, CLI Go `P2P-AI-Clients/Go/cmd/p2pai/main.go`) against the authoritative in-repo Go registry (`P2P-AI-Gateways/Go/internal/licence/licence.go`). Uses a brace-counting parser for Go map literals (SECURITY: nested `[]string{...}` means a non-greedy regex would truncate and silently drop entries — CWE-20). Optional `--require-nexus` cross-checks the sibling `nexus-engine/registry/unx-license-flags.json` when both repos are present.
- **`scripts/test_licence_mirror_sync_check.py`**: regression coverage for clean pass + corrupted SPDX / missing flag / missing id / extra id (5 cases, temp-copy fixtures; never mutates the working tree).
- **`.github/workflows/ci-cd.yml` (`scripts` job)**: runs the sync-check test and the check on every PR/push.

### Changed
- Cleared the `TODO(security): sync-check in CI` markers in the three mirror files and updated `docs/MASTER-TODO.md` (D29/D31), `docs/SECURITY-LOG.md`, `docs/features/licence-routing.md`, and `docs/brainstorm/14-runtime-restructure-and-cross-repo-plan.md` to record the landing.

## 2026-12-05 - D31 runtime licence manifest gate (gateway, page 12 §2.5)

### Fixed
- **Compile-fix (D31):** removed a duplicate `EvaluateLane` symbol and restored the missing single-model conjunction as `EvaluateLaneOne` (base model evaluated, then manifest units only when the base routes; manifest/bounds fail closed, CWE-20/CWE-770/CWE-863, NIST AC-3/AC-6). `server.go` now treats a refused manifest/base decision as a hard refusal and surfaces the scrubbed `licence_pool_denied` reason (no lower-tier fallback). `go vet ./internal/licence ./internal/gateway` and `go test ./... -count=1` pass.

### Added
- **`P2P-AI-Gateways/Go/internal/licence/licence.go`** (D31): `LicencePoolDenied` outcome for "base model acceptable, but a required runtime manifest unit is not" (distinct from model-level denial/conflict/unknown). `Candidate.Manifest []ManifestUnit` and `ManifestUnit{ID, Declared, Source, Scope}` carry bounded, content-free manifest metadata (no prompt/secret content). `EvaluateLane` applies a fail-closed conjunction after a routed base model via `evaluateManifest`; manifest evaluation is bounded by `maxLicenceEntries` (CWE-770), each unit is resolved against the registry with the same `Requirement`/`Accepted` set (CWE-20/CWE-863, NIST AC-3/AC-6), and refusal reasons use scrubbed labels (`safeUnitLabel`, CWE-117/CWE-532/NIST AU-12). Refusal ranking is `licence_pool_denied > licence_conflict > licence_denied > licence_unknown`. Empty manifest preserves pre-D31 behaviour.
- **`P2P-AI-Gateways/Go/internal/licence/licence_test.go`**: `TestRuntimeManifestConjunctionD31` (empty/all-ok, unknown unit fail-closed, NC conflict, unaccepted known unit, synthetic merged-artefact no-laundering case, base refusal preserved, oversized-manifest fail-closed, pool-denial ranking).

### Changed
- **`P2P-AI-Gateways/Go/internal/gateway/server.go`**, **`internal/gateway/agent_runs_exec.go`**: surface D31 pool-denial reason/code (`licence_pool_denied`) in licence-lane 503 responses; keep `licence_denied` for other licence refusals (backward-compatible error code).
- **Docs:** `docs/MASTER-TODO.md` D31 bullet marked landed for the gateway gate; `docs/SECURITY-LOG.md` D31 entry updated from design-only to landed-gate; `docs/brainstorm/14-runtime-restructure-and-cross-repo-plan.md` queue item 2 updated.

### Security notes
- **Standards:** NIST AC-3/AC-6/CM-7/SI-10/AU-2/AU-3/AU-12/SC-28, SP 800-218 PW.4/PW.5, OWASP ASVS V5.1/V5.3, ADR-046/ADR-047/page 12 §2.5.
- **CWE:** CWE-20/CWE-116 (registry allow-list, no permissive default), CWE-117/CWE-532 (scrubbed, content-free refusal/audit), CWE-400/CWE-770 (manifest bound), CWE-665 (no merge laundering), CWE-863 (fail-closed conjunction).
- **Not performed:** no live CVE/SCA scan run in this session. Run on a tooled host: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .`; `trivy fs --scanners vuln,secret,misconfig D:/Github/P2P-AI-main`; `cd D:/Github/nexus-engine && cargo audit`; `npm audit --omit=dev` in `P2P-AI-Desktop/app` and `P2P-AI-Web/TypeScript`.
- **Remaining D31 work (design/nexus-owned):** authoritative per-component licence emission across formats, aggregate AND-of-required-parts stamping for merges, end-to-end manifest population into gateway candidates.

---

## 2026-12-04 - licence detection record in model catalogue view (ADR-046 / page 12 §6)

The Go gateway's model catalogue now exposes a fail-closed `licence_detection` record per
catalogue entry (source + resolved id(s) + declared evidence + unknown/reason). This is
additive metadata for operators and the studio UI; routing still consumes the operator-declared
`licence` expression, so the record cannot widen or narrow a route by itself.

### Added
- **`P2P-AI-Gateways/Go/internal/licence/detect.go`** (new): `Detect`/`DetectOne` resolve ordered
  licence evidence (signed UMD → NEXUS component record → normalised weight metadata) to one of the
  17 registry ids or `unknown`, keeping the whole declared expression as evidence. No I/O; no raw
  `/api/show` license input (page 12 §3.5). Unrecognised/oversized/empty evidence resolves to
  `unknown` (never a permissive default) and the reason is recorded (CWE-20, CWE-116, CWE-345,
  CWE-770, NIST CM-7, AU-12).
- **`P2P-AI-Gateways/Go/internal/licence/detect_test.go`** (new): resolver tests (known IDs/SPDX,
  all registry IDs, expression evidence, unrecognised-never-permissive, precedence/fallthrough,
  oversized bound, source normalisation, raw free-text strings stay unknown).

### Changed
- **`P2P-AI-Gateways/Go/internal/gateway/models_catalog.go`**: each loaded catalogue entry carries a
  derived `detectedLicence` (`json:"-"`); `List()` emits `licence_detection` alongside the existing
  `licence` key. `catalogueDetectionResolver` maps the operator-declared catalogue licence field to
  `SourceWeightMetadata` (normalised catalogue/descriptor evidence) or `SourceNone/unknown` when
  undeclared; it never reads node-supplied `/api/show` text.
- **`P2P-AI-Desktop/core/src/observe.rs`** + **`app/src/ipc.ts`** + **`app/src/pages/Gateway.tsx`**:
  the desktop Model catalog (G-9) reads and displays the additive `licence_detection` record
  (id/source/declared/unknown) as a bounded, fail-closed badge; malformed or missing records degrade
  to "unknown/not reported" (no panic, no raw node licence text rendered as HTML).
- **Desktop/web licence acceptance producer UI (ADR-046, brainstorm page 12 §3.2):** a checkbox-style
  panel lets an operator select accepted licences and required properties and produces the flow-file
  `licence` block the gateway enforces (fail-closed, narrow-only). Desktop: `app/src/licence.ts`
  (static 17-id/11-flag registry mirror) + `app/src/components/LicencePanel.tsx` mounted on the
  Models page (`app/src/pages/Models.tsx`), with a local per-profile store (operator choices only,
  no secrets, no credential/path) keyed by a sanitized profile name so the selection survives reload.
  Web: `P2P-AI-Web/TypeScript/src/lib/licence.ts` + `src/components/licence-panel.tsx` mounted on
  the Projects page, same local per-profile store. The panel is the PRODUCER only; the gateway
  re-validates and enforces (CWE-863 / NIST AC-3). Unknown is never treated as permissive.

### Security notes (this change)
- **Standards:** CWE-20/CWE-116 (unknown stays unknown), CWE-345 (ordered evidence; no raw node
  licence string), CWE-770 (input/count bounds), NIST CM-7 (registry allow-list only), NIST AU-12
  (source/evidence recorded), SSDF PW.4/PW.5.
- **CVE/deps:** no new dependency. No live CVE scan was run in this session (osv-scanner / govulncheck /
  trivy / `go list -m -json all | govulncheck` not executed). Verify before release with:
  `cd P2P-AI-Gateways/Go && govulncheck ./... && osv-scanner -r .` and `trivy fs --scanners vuln .`
  from the repo root (or your pinned scanner).

### Tests
- `go test ./internal/licence/ -count=1` (pass).
- `go test ./internal/gateway/ -run TestModelCatalog -count=1` (pass, includes
  `TestModelCatalogDetectionRecord`).
- `cargo test --manifest-path P2P-AI-Desktop/core/Cargo.toml --lib` (87 passed, includes the new
  `observe::tests::model_catalog_parses_licence_detection`).
- `npm run check` in `P2P-AI-Desktop/app` (tsc clean).
- `tsc --noEmit` in `P2P-AI-Web/TypeScript` (clean; run with the repo's pinned `tsc` — no new deps added).
- Go/Rust/TS runtime tests for the new desktop/web UI: the panel is pure producer UI (no fetch, no
  server call); the registry mirror was diffed against the authoritative Go registry
  (`P2P-AI-Gateways/Go/internal/licence/licence.go`) id-by-id, SPDX-by-SPDX, flag-by-flag — see
  "Registry mirror check" below.
- `go vet ./internal/licence/ ./internal/gateway/` and `go build ./...` clean.

### Docs updated
- `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/features/licence-routing.md`.

---

## 2026-12-04 - Licence detection resolver and catalog detection record (D29/D30, page 12 §6)

### Added
- **`P2P-AI-Gateways/Go/internal/licence/detect.go`** (new): the page-12 §6 detection resolver. `Detect(model, evidence)` takes ordered `Evidence{Source, Declared}` (signed UMD, NEXUS component, normalised weight metadata) and returns a `Detection` with one registry id or `unknown`, the source, the resolved ids, and the whole SPDX expression kept as evidence. First resolvable evidence wins; an unrecognised, empty or oversized (512-byte, CWE-770) input is never mapped to a permissive default (CWE-20, CWE-116); 16-evidence and 128-entry bounds. The type has no slot for a raw `/api/show` "license" string (page 12 §3.5, CWE-200). `detect_test.go` (new): 12 tests covering precedence, never-permissive unknowns, bounds, source normalisation and raw-free-text rejection.
- **`P2P-AI-Gateways/Go/internal/gateway/models_catalog.go`** (modified): `CatalogModel.detectedLicence` (derived, `json:"-"`) computed by the new `catalogueDetectionResolver` at load time, and `List()` exposes an additive `licence_detection` object per entry (model id, id, ids, source, unknown, declared expression, reason) next to the existing `licence` string. The routing gate still consumes the raw expression, so the record cannot widen or narrow a route by itself; an empty declaration is `unknown`/`none` (fail-closed, CWE-20) and an unrecognised one is already refused at load.
- **`P2P-AI-Gateways/Go/internal/gateway/models_catalog_test.go`** (modified): `TestModelCatalogDetectionRecord` asserts the in-memory typed record and the JSON-marshalled admin-route record: single id → that id from `weight-metadata`; multi-id expressions (`OR`, `AND`) → fail-closed single id `unknown` with the full resolved set and expression preserved as evidence; missing declaration → `unknown`/`none` with no `licence` key; and the raw `licence` key untouched.

### Changed
- **Docs:** `docs/features/licence-routing.md` (status + new §3.1 detection resolver + §3.1/§3.2 section renames, Files table and §8 test evidence), `docs/MASTER-TODO.md` (D29/D30 notes the detection resolver and catalog record), `docs/SECURITY-LOG.md` (new 2026-12-04 entry), `docs/CHANGELOG.md` (this entry).

### Security notes
- **Standards applied:** NIST SP 800-53 AC-3, AC-6, CM-7, AU-12, SI-10; NIST SP 800-218 PW.4/PW.5; OWASP ASVS V5.1, V5.3; CWE-20, CWE-116, CWE-170, CWE-200, CWE-400, CWE-770, CWE-863; ADR-046, ADR-047, brainstorm page 12 §2.2/§6.
- **Dependencies & CVE status:** no new third-party dependency. No live SCA/CVE scan was run in this session (`govulncheck`, `osv-scanner`, `trivy` not installed/executed here). Run on a tooled host: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .` and `trivy fs --scanners vuln P2P-AI-Gateways/Go`.
- **Docs updated:** `docs/features/licence-routing.md`, `docs/MASTER-TODO.md`, `docs/SECURITY-LOG.md`, `docs/CHANGELOG.md`.
- **Risks / assumptions:** the resolver is a pure function of the caller's evidence, so its correctness depends on the caller not placing a raw `/api/show` license string in `Evidence` (enforced by the type having no such field, not by a runtime check); the catalog record is additive and the routing gate is unchanged. No per-project profile store or studio-UI producer is wired yet.
- **Verify with:** `cd P2P-AI-Gateways/Go && go test ./internal/licence ./internal/gateway -run 'TestDetect|TestModelCatalogDetectionRecord' -count=1 && go vet ./internal/gateway ./internal/licence && go build ./...`

## 2026-12-04 - routing_profile licence block and engine+licence lane-selection intersection (D29/D30, page 12 §6)

### Added
- **`P2P-AI-Gateways/Go/internal/gateway/routing_profile.go`** (new): the strict `routing_profile` schema and lane selector (ADR-045 decision 4, ADR-047, brainstorm page 12 §3.2/§6). `ParseRoutingProfile` accepts a JSON object with only `routing_profile` (version 0, omitted allowed) and `licence`; control bytes are rejected before decode (CWE-170, CWE-400) and unknown top-level keys / a non-zero version are hard errors (CWE-20). The licence block is decoded and validated by `flow.ParseLicenceBlock`, the same five-key registry-vocabulary validator the flow file's `licence` key uses, so the two producers cannot drift (one source of truth, NIST CM-7). `ApplyProfileLane(finals, c, lane)` intersects the engine lane (`"nexus-proxy"` / `"ollama"`, the `p2p.model_engine` values) with the licence decision already recorded on `c.LicenceOutcome`: a node must pass both, never either alone (CWE-863, NIST AC-3/AC-6); when the intersection is empty and a licence refusal exists, the licence (policy) outcome is surfaced over a generic capacity miss (no node names, no prompt text — CWE-200, CWE-532). Empty lane + nil licence is a no-op (additive, behaves exactly as today).
- **`P2P-AI-Gateways/Go/internal/gateway/routing_profile_test.go`** (new): 5 tests — strict top-level keys, licence-block fixed keys, valid blocks (unknown-only + full five-key), unrecognised licence id refused (never mapped permissive, CWE-116), engine+licence intersection and refusal-precedence, and profile/flow validator agreement.

### Changed
- **`P2P-AI-Gateways/Go/internal/flow/schema.go`**: added `ParseLicenceBlock(raw json.RawMessage)` so the routing profile and the flow file share one licence-block validator; added `encoding/json` import. No change to the flow file's own parse path.
- **`P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go`**: `completeOnceEngine` applies the engine preference through `ApplyProfileLane` when a licence constraint is active, so the engine lane intersects the licence decision and a policy refusal is recorded/surfaced (CWE-863); the no-licence path keeps the original `filterNodesByEngine` contract unchanged.
- **Docs:** `docs/features/licence-routing.md` (status + new §3.1 profile/intersection table), `docs/MASTER-TODO.md` (D29/D30 notes the routing_profile schema + lane intersection), `docs/SECURITY-LOG.md` (2026-12-04 entry).

### Security notes
- **Standards applied:** NIST SP 800-53 AC-3, AC-4, AC-6, CM-7, SI-10, AU-12; NIST SP 800-218 PW.4/PW.5; OWASP ASVS V5.1, V5.3; CWE-20, CWE-116, CWE-170, CWE-200, CWE-400, CWE-532, CWE-863; ADR-045/046/047, brainstorm page 12 §3.2/§4/§6.
- **Dependencies & CVE status:** no new third-party dependency. No live SCA/CVE scan was run in this session (`govulncheck`, `osv-scanner`, `trivy` not installed/executed here). Run on a tooled host: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .` and `trivy fs --scanners vuln P2P-AI-Gateways/Go`.
- **Docs updated:** `docs/features/licence-routing.md`, `docs/MASTER-TODO.md`, `docs/SECURITY-LOG.md`, `docs/CHANGELOG.md`.
- **Risks / assumptions:** the profile is parsed/validated now but no per-project profile store or studio-UI producer is wired yet (desktop/web checkbox UI and profile persistence remain open per MASTER-TODO D29/D30). `ApplyProfileLane` is additive and no-op without a profile/constraint; `p2p.model_engine` contract is preserved. Formal compliance requires assessment.
- **Verify with:** `cd P2P-AI-Gateways/Go && go test ./internal/flow ./internal/licence ./internal/gateway -run TestRoutingProfile -count=1 && go vet ./internal/gateway ./internal/flow && go build ./...`

## 2026-12-04 - Brainstorm page 13: the barebone sandboxed node — one runner, same posture as a container, every OS

### Added
- **`docs/brainstorm/13-barebone-sandboxed-node.md`** (new, design): a barebone node that runs untrusted
  tools with the same guarantees as a Docker container, without shipping a container runtime. The Windows
  half reuses the ported Codex sandbox helper (`P2P-AI-Nodes/winbox-codex/`, `CODEX_TAG = rust-v0.172.0`,
  already built as C1/C3/C5 — C2 picker and C4 TandemForge open). A proposed Linux helper (`p2p-sandbox-linux`)
  applies the same JSON contract with `unshare` + Landlock + seccomp + cap-drop + no network. A no-egress
  egress proxy owns all web traffic (operator allow-list, SSRF filter, loopback-only channel) so Playwright
  works without the sandbox getting network. Cross-distro confiner plugins (Landlock on Debian/UBI/Ubuntu,
  userns + cap-drop on RHEL 8) share one contract. Includes a posture table (Docker vs Windows native vs
  Linux native), a STRIDE threat-model table, honest open risks (Landlock is filesystem-only; RHEL 8 has no
  Landlock; `--no-sandbox` is only acceptable while the outer sandbox is stronger), a 6-step build/test plan,
  and the exact verify commands. No code in this page.

### Security notes
- **Standards applied:** NIST SP 800-53 AC-3/AC-4/AC-6 (deny by default, least privilege, command/information
  flow), SC-7 (boundary protection / no egress by default), CM-6 (configuration settings), SI-10 (fail closed on
  enforcement failure), PS.3 (pinned, independently reviewed Cargo workspace), ASVS V5.1 (input validation);
  CWE-20, CWE-22, CWE-40/41/73 (path traversal/encoding), CWE-78 (shell injection / BatBadBut), CWE-209
  (error message disclosure), CWE-441 (confused deputy), CWE-532 (insertion of sensitive info into log files),
  CWE-693 (protection mechanism failure), CWE-770 (allocation of resources without limits or throttling);
  OWASP ASVS and LLM01/LLM03 (tool inputs remain untrusted data).
- **Key properties:** one JSON contract on stdin/stdout, validated before any confinement call, unknown fields
  refused, absolute paths only, no shell wrappers, model-originated jobs never use the non-OS-limited
  `codex-restricted` backend. The runner fails closed if Landlock or seccomp cannot be installed.
- **Dependencies & CVE status:** no new dependency. No live CVE/SCA scan was run this pass on the pinned
  Codex crates (`rust-v0.172.0`) or on the `dev-web-debian12` pins (`playwright-core` 1.64.1, Debian
  chromium) — the scans are in §10 step 6 of the page. Give the owner the commands (above) to run them.
- **Docs updated:** `docs/README.md` (index row), `docs/CHANGELOG.md` (this entry). `docs/SECURITY-LOG.md`
  is not touched: this is a design page with no change applied to a released component.
- **Verify with:** `cargo audit` in `P2P-AI-Nodes/winbox-codex/` and `trivy fs --scanners vuln,secret <image
  dir>` on the owner's Windows PC (`windows-test-pc.md`); both are absent on this machine, so no result is
  claimed.

## 2026-12-04 - Licence bridge: flow block → Requirement/Accepted on the agent-run path, request parser, catalogue validation

### Added
- **`P2P-AI-Gateways/Go/internal/gateway/licence_flow_bridge.go`** (new): `resolveProjectLicence` reads the project's effective `licence` block through `flow.Resolve` (preset → file → policy, in that order) and maps it to a `*licence.Requirement` / `licence.Accepted`; `licenceFromFlowSettings` is the pure mapping (empty block = no-op; empty accepted set = no accepted-set filter, not deny-all; single ids canonicalised via `ParseExpression`, SPDX expressions kept whole); `stepLicence(run, pr)` is the entry point from the agent-run path; `combineLicence` deep-copies the project requirement and intersects the run's stored constraint with it (`required` union via `mergeStringLists`, `accepted` intersection via `intersectLicenceIDs` which fails closed on non-array input, `deny_use` union, `unknown` via `stricterUnknown` rank `stop=0 < ask=1 < allow-this-request=2`).
- **`P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go`** (modified): `execAgentRun` now calls `g.stepLicence(run, stepPr)` after `agentAccess` and before `loggedAgentComplete`/`completeOnceEngine`; on a `licence_unsatisfied` error the run is stopped with `licence_err.code` (503) rather than silently continuing. The run's `Licence` field (`agentRun.Licence`, `any`, `json:"licence,omitempty"`) holds a validated `Map` parsed once at start, so a key cannot widen the constraint mid-run.
- **`P2P-AI-Gateways/Go/internal/gateway/licence_request.go`** (new): `parseLicenceConstraint(v any)` — strict key allow-list (`required`, `required_licences`, `accepted`, `deny_use`, `unknown`, `on_unresolved`, `redistribute`), caps (`maxLicenceList=32`), canonicalisation via `ParseExpression`, matching the flow-bridge semantics exactly.
- **`P2P-AI-Gateways/Go/internal/gateway/models_catalog.go`** (modified): the catalogue `Licence` field is exposed and `validateCatalogueLicence` rejects unknown ids/flags/expressions at index time, so a model descriptor cannot carry a licence outside the registry.
- **`P2P-AI-Gateways/Go/internal/gateway/licence_request.go`, `licence_request_test.go`, `licence_combine_test.go`, `licence_flow_bridge_test.go`** (new): request parser (9 cases incl. 33-entry cap and 400 status), combine semantics (7 cases), and 8 flow-bridge tests including the flags-only and empty-accepted cases.
- **`P2P-AI-Clients/Go/cmd/p2pai/main.go`** (modified): `--licence` (repeatable), `--licence-any ID1,ID2` (OR expression), `--licence-required` (repeatable), `--licence-deny-use` (repeatable), `--licence-unknown {stop|ask|allow-this-request}`, `--explain-licences` (plain-language mirror, offline, then exit without sending a request). `licenceFlagMap` merges `--licence` and `--licence-any` into the accepted list; `licenceInfoMirror` holds all 17 ids with SPDX + flags + one plain sentence.
- **`docs/commands/p2pai.md`** (modified): the `chat` row lists every licence flag with its semantics.
- **`docs/features/licence-routing.md`** (modified): status updated (bridge, agent-run wiring, request parser, catalogue validation, CLI built in `7be8c74b`); §5 rewritten as a full flag table; TODO for a CI check that the client mirror and the gateway registry stay in sync.
- **`docs/CHANGELOG.md`** (modified): this entry.

### Changed
- No existing behaviour changed for callers that do not set a licence: `stepLicence` returns `(nil, Accepted{}, nil)` when the project has no block and `parseLicenceConstraint(nil)` returns `(nil, nil, nil)`, so the lane selector is untouched.

### Security notes
- **Standards applied:** NIST SP 800-218 PS.3 (validated, enumerated inputs), SP 800-53 AC-3/AC-6 (deny by default, least privilege; narrow-only), CM-7 (configuration change control), AU-12 (safe diagnostics); OWASP ASVS V5.1/V5.3; CWE-20, CWE-863 (missing authorization), CWE-116, CWE-15, CWE-770.
- **Key properties:** a request can only narrow — the combine step unions required and deny_use but intersects accepted and never loosens `unknown` past `allow-this-request` (rank `stop=0 < ask=1 < allow-this-request=2`); a non-array accepted list or an unparseable run constraint fails closed to the project pair; `intersectLicenceIDs` returns the base when the request side is absent rather than an empty set; `stricterUnknown` treats a missing/unknown value as `stop` (rank 0) so a malformed value can never be silently permissive.
- **Dependencies & CVE status:** no new Go module dependency was added by this change. No live SCA/CVE scan was run on this machine (`govulncheck`, `osv-scanner` and `trivy` are not installed); run `govulncheck -scan symbol ./...` on a host with Go 1.27.4 to verify the gateway module.
- **Docs updated:** `docs/CHANGELOG.md`, `docs/features/licence-routing.md`, `docs/commands/p2pai.md`, `docs/SECURITY-LOG.md`.
- **Verify with:** `cd P2P-AI-Gateways/Go && go build ./... && go vet ./internal/flow/ ./internal/licence/ && go test ./internal/flow/ ./internal/licence/ ./internal/gateway/ -count=1`; `cd P2P-AI-Clients/Go && go build ./... && go test ./...`.

## 2026-12-04 - Flow file `licence` block: fixed-key, registry-validated schema with narrow-only policy

### Added
- **`P2P-AI-Gateways/Go/internal/flow/schema.go`**: a `Licence *LicenceSettings` field on `Flow` (json/yaml/toml tag `licence`), the `LicenceSettings` struct (`Required`, `Accepted`, `Unknown`, `DenyUse`, `OnUnresolved`), the `LicenceAsk`/`LicenceStop`/`LicenceAllowThisRequest` constants, a `parseLicence` function that checks the fixed key set and validates every value against the `internal/licence` registry (17 ids, 11 flags, 3 uses), and `"licence"` added to `topKeys` and wired into `fromTree` after the `windows` block. Any unknown key, unrecognised flag, unresolvable SPDX id, or out-of-range `unknown`/`on_unresolved` value is a `flow_invalid` at parse time.
- **`P2P-AI-Gateways/Go/internal/flow/policy.go`**: a `Licence *LicenceSettings` field on `Policy` (the owner's ceiling), `"licence"` added to the `src` key list so the source of the effective value is recorded, and an `applyPolicy` branch that enforces the narrow-only rule: the flow's `required` and `accepted` lists must be subsets of the ceiling's; its `unknown`/`on_unresolved` value must not be more permissive than the ceiling's; its `deny_use` must be a superset of the ceiling's. Fields the flow left empty are filled from the ceiling (the owner's own values, so the fill can never widen the flow). `Resolve` merges the file's licence block key by key into the preset's before the policy check.
- **`P2P-AI-Gateways/Go/internal/flow/presets.go`**: `Flow.CloneLicenceSettings()` (a deep copy of the three lists plus the two strings) and its call in `Clone()` so a preset's licence block is never shared with its callers.
- **`P2P-AI-Gateways/Go/internal/licence/licence.go`**: two new accessors: `Flags()` (the union of every registry entry's flag set, sorted — the 11 flag names) and `Uses()` (the three use names the accepted set is checked against: `train`, `redistribute`, `copy-outputs`).
- **`P2P-AI-Gateways/Go/internal/flow/licence_test.go`**: `TestLicenceBlockParse` (10 cases: valid full block, empty block, unknown key, non-mapping, unknown flag, wrong-type required, unknown accepted id, expression with unknown id, out-of-range `unknown`, out-of-range `deny_use`), `TestLicencePolicyNarrow` (within-ceiling, widening accepted, flag outside ceiling, more-permissive unknown, equal unknown, dropping a deny_use, nil ceiling), `TestLicenceBlockRoundTrip` (YAML/JSON/TOML round-trip through `Convert` with a populated licence block).

### Changed
- No existing behaviour changed. The `licence` key is new to the flow schema; files that do not name it parse identically to before (the field is `omitempty` and nil by default).

### Security notes
- **Standards applied:** NIST SP 800-218 PS.3 (validated, enumerated inputs), SP 800-53 AC-3/AC-4/AC-6/CM-7 (deny by default, least privilege, configuration change control, narrow-only), AU-12 (safe diagnostics), OWASP ASVS V5.1/V5.3, CWE-15, CWE-20, CWE-863, CWE-116.
- **Dependencies & CVE status:** no new Go module dependency was added by this change. No live SCA/CVE scan was run on this machine (`govulncheck`, `osv-scanner` and `trivy` are not installed); run `govulncheck -scan symbol ./...` on a host with Go 1.27.4 to verify the gateway module.
- **Docs updated:** `docs/SECURITY-LOG.md` (new entry at top), this CHANGELOG entry.
- **Verify with:** `cd P2P-AI-Gateways/Go && go build ./... && go vet ./internal/flow/ ./internal/licence/ && go test ./internal/flow/ ./internal/licence/ -count=1`.

## 2026-12-04 - Ollama install from the desktop app: pinned release installers, hash checked before they run, Setup page panel

### Added
- **`P2P-AI-Desktop/core/src/ollama.rs`** (new module, no new crate): downloads one of Ollama's own release
  installers — `install.ps1` on Windows, `install.sh` on Linux, version 0.40.21 — from the URL in a compiled-in
  lock, checks its SHA-256 against the pinned value **before the file is created**, reads through a 4 MiB cap
  with a 120 s limit and at most 3 redirects (GitHub's release URLs 302 to a signed asset URL), runs the
  installer as a fixed program with a fixed argument list (`powershell.exe -NoProfile -NonInteractive
  -ExecutionPolicy Bypass -File <installer>` on Windows, `pkexec sh <installer>` on Linux, the OS's own
  polkit prompt for the password, stdin closed), then polls `/api/version` for up to 15 s and returns one plain
  sentence. A mismatch or an oversized answer deletes the temp folder and fails the install; the folder is
  removed on every exit path. macOS and any other system get `https://ollama.com/download` as a text answer
  (the Setup page links to it) instead of an automatic install.
- **`P2P-AI-Desktop/core/tests/ollama.rs`** (new, 7 tests): the real lock parses into two entries, every entry
  is a release asset whose tag matches the version, every field shape is enforced (name, version, bare file
  name with no path or drive letter, 64 lowercase hex, https-only plain host — a raw `192.0.2.1` host is
  refused), a realistic broken lock is refused, CRLF parses, `entry_for` answers by OS name and refuses
  everything else, and the digest check is exact.
- **`P2P-AI-Desktop/app/src/pages/Setup.tsx`**: an **Ollama** panel above the settings — the state from Rust
  only (installed/version, or Not installed with whether the app can install for this OS), an **Install Ollama**
  button behind an in-app confirmation card that says the app downloads Ollama's own installer, checks its
  SHA-256 and runs it and that this computer is not sandboxed, a **Check again** button, and — for macOS or a
  system without a lock entry — a plain **Download Ollama instead** link to the fixed official page. The
  Rust command takes no input from the webview, so no URL, path or argument can be supplied from the page.
- **`P2P-AI-Desktop/app/src/ipc.ts`**: `checkHost()` (the Docker/engine/Ollama line's second source, added
  because the Setup page needed it) and the existing `ollamaStatus`/`ollamaInstall` wrappers kept.
- **`P2P-AI-Desktop/core/src/lib.rs`**: the module is named in the crate header.
- **Docs**: `docs/features/desktop-ollama-install.md` (overview, flow, controls table, usage, dependencies,
  limitations, troubleshooting), `docs/files/ollama-installer-lock.md` (the lock format, both entries, where
  each hash came from, how to change one, risks, test evidence), and `docs/README.md` links.

### Verification
- `cargo test` in `P2P-AI-Desktop/core`: **156 passed, 0 failed, 13 ignored** (the 86 lib tests plus the
  integration binaries, including the new 7 `ollama` tests); `cargo build --release` clean.
- `npm run check` (tsc --noEmit) clean; `npm run build` (tsc && vite build) succeeds; `npm test` 25/25.
- Not performed here: a real download and install of Ollama (this change has no Windows PC run of the
  installer); no live advisory scan — see the Security Notes and `docs/SECURITY-LOG.md`.
- The build-generated `P2P-AI-Desktop/app/src-tauri/gen/schemas/windows-schema.json` is included here; it is
  `tauri_build`'s output for the Windows target and is semantically identical to the checked-in
  `desktop-schema.json`/`linux-schema.json` (same 11 definitions, no differing key; byte-identical after
  newline normalisation), so it produces no schema diff. It is the file the earlier entry on this date calls
  "Added"; that commit left it untracked.

## 2026-12-04 - Audit fixes: Go 1.27.4 toolchain pin (node), ed25519-dalek v3 (node) and the generated Windows Tauri schema

### Fixed
- **`P2P-AI-Nodes/Go/go.mod`:** added `toolchain go1.27.4`. The node was audited with go1.27.3 and govulncheck reported **GO-2026-6859** (net/http MaxBytesReader header race, fixed in go1.27.4) found through the proxy/HTTP client paths. The pin makes every build, test and scan run on the fixed standard library. Verified with go1.27.4: build clean, vet clean, all 8 `internal/...` test packages pass, `govulncheck -scan symbol ./...` reports no vulnerabilities.
- **`P2P-AI-Nodes/Rust/Cargo.toml` / `Cargo.lock`:** `ed25519-dalek` bumped from `2` to `3`, which transitively replaced `curve25519-dalek 4.1.3` (RUSTSEC-2026-0620, scalar-multiplication bug in the AVX-512 backend, fixed in 5.1.0) with 5.1.0 and `ed25519-dalek 3.0.0`. Verified: `cargo audit` clean (140 crates, no advisories), `cargo build` OK (one pre-existing `fetch_update` deprecation warning in `src/node.rs:1026`, unrelated), `cargo test` 31 passed.

### Added
- **`P2P-AI-Desktop/app/src-tauri/gen/schemas/windows-schema.json`** — the build's own `tauri_build` output, generated by the existing `build.rs` (not hand-written). It is byte-identical in shape to the checked-in `desktop-schema.json`/`linux-schema.json` (same 117,263 bytes and content, so it produces no schema diff), and it was generated rather than copied so the Windows schema is what the build actually emits.

### Verification
- Node Go: `GOTOOLCHAIN=go1.27.4 go build ./...`, `go vet ./...`, `go test ./internal/...` all pass; `govulncheck -scan symbol ./...` clean.
- Node Rust: `cargo audit` clean; `cargo build` OK; `cargo test` 31/31.
- `P2P-AI-Desktop/app/src-tauri`: builds; `cargo audit` reports the 7 accepted Linux-only warnings already recorded in `docs/SECURITY-LOG.md` (keyring/D-Bus/gtk3 build paths), no vulnerabilities.
- `P2P-AI-Gateways/Go`: builds and tests pass on go1.27.4; govulncheck clean.
- `python3 -I -m unittest discover -s scripts -p "test_*.py"`: **603 tests, 148 failures + 20 errors, 11 skipped** — identical on clean `main` (same counts), so these are pre-existing environmental failures, not regressions from this change. (They cluster around `fed-setup`/`reach-keygen` helper output and two desktop/universal option tests.)
- **the uploaded zip of the private master repository in the repo root** is a pre-existing tracked upload (commit `bcbec64c`) of the unpacked folder of that zip that is otherwise not tracked as a folder. It is a 136-entry zip; this change does not add or remove it.

## 2026-12-04 - Gateway plan journal (durable leases across a restart)

### Added
- **`P2P-AI-Gateways/Go/internal/gateway/plan_sign.go`: `PLAN_JOURNAL_FILE`** — an append-only
  record of every plan the gateway signs. One JSONL line per plan (plan id, session id, model
  name + digest, peer ids, issue/expiry, nonce hex; no key material) is fsynced **before** the
  plan is returned, so a plan is never reported issued unless its record is durable. At start the
  gateway re-loads the file, so `Live(now)` still reports the live leases after a crash (the
  gateway-side half of the worker's `PlanLedger`). Fail closed: a corrupt or malformed journal
  stops the start (`NIST AU-12`); a symlinked path is refused (`CWE-59`, `CWE-22`); the file is
  created `0600` when missing (`CWE-377`); and a journal without a plan key is refused at
  config. The admin UI config schema gained `PLAN_JOURNAL_FILE`.
- **Tests** (`TestPlanJournal*`): a record is appended after each sign and survives a reload;
  live leases are reported and none are live after expiry; a corrupt file fails closed; a
  journal without a key is refused; and journaling is off when `PLAN_JOURNAL_FILE` is unset.
- **Docs**: `docs/features/gateway-plan-signing.md` gains section 6a (the journal) and a
  troubleshooting row; `docs/MASTER-TODO.md` §10 and `NEXT_TODO.md` P3.2 mark the journal and
  lease-tracking item as built (the scheduler wiring and KMS/HSM for the plan key remain open).

### Verification
`go build ./...` and `go test ./internal/gateway/` pass on the Go gateway (the full package
suite, including `TestConfigSchemaMatchesConfig` and the four new `TestPlanJournal*` tests);
the nodes and clients Go modules build clean.
## 2026-12-04 - Pass 10: license-aware routing planned (ADR-056); reference rules and project license detection built

### Added
- Brainstorm page [14 License-aware routing](brainstorm/20-license-aware-routing.md) with decision rows D53–D63. It covers:
  - a project's SPDX license plus a checkbox multi-select of model-license groups;
  - four layers of "conflict": serving, use, obligations, preferences;
  - restriction bits and one AND per model, where every stage of a job must pass;
  - a narrow-only policy, as with `X-P2P-Trust`;
  - license receipts on every answer;
  - client-side project detection;
  - the queueing cost of narrow policies;
  - a five-phase plan.
- [ADR-056](DECISIONS.md) (proposed; the reference rules are built).
- `scripts/license_policy.py` (`models`, `matrix`, `detect`, `separation`, `capacity`, `report`), with 25 tests in `scripts/test_license_policy.py`, and the command page [commands/license-policy.md](commands/license-policy.md).
- Generated golden tables [brainstorm/license-matrix.md](brainstorm/license-matrix.md):
  - 21 models × 8 presets;
  - multi-stage jobs;
  - capacity;
  - detection margin: 45/47 choosealicense.com licenses named, 0 wrong;
  - this repository detected as Apache-2.0.
- Finding L-F1: `deploy/ollama-models.json` and the web seed list `qwen2.5:3b` / `qwen2.5-coder:3b`, which are under the non-commercial Qwen Research license. Not changed yet (ADR-056 P1).
- D63 documents audit finding A10. Attached nodes drop `top_p`, `top_k`, `seed` and `stop`, because `node_attach.go` maps only three options.

### Tests
- [HistoryTest/runs/2026-12-04_032953Z_license-policy_3a0bcdd](../HistoryTest/runs/2026-12-04_032953Z_license-policy_3a0bcdd/RUN.md) (25 tests, pass). A mutation check killed 5/5 mutants.

## 2026-12-04 - Pass 9: node streams at the model's rate (A1), cancel reaches prefill (A9), brainstorm page 19 (ADR-055)

### Changed
- **Go node, A1:** new `internal/node/executor_sender.go`, one token sender per job.
  - Before, the node made one blocking POST every 8 tokens. Now the first token goes alone, and each later event carries everything that accumulated during the previous POST (at most 512 tokens and 16 KiB of JSON-encoded text).
  - Mock at 100 ms per event: 78 → 165 tok/s, and 2.55 s → 1.21 s for a 1 s decode.
  - Order, `result_sha256` and `token_events` are unchanged.
- **Go node, A9:** each job has a context. `cancel_job` and shutdown close the Ollama or NEXUS request at once, also during prefill: a 30 s fake prefill now ends in 0.2 s instead of 30 s.
  - New `Ollama.StreamCtx`.
  - A caller-cancelled NEXUS request no longer marks NEXUS down.
- **Go gateway:** `/v1/node/events` reads an authenticated peer's body with a limit of `max(GATEWAY_MAX_BODY_BYTES, 64 KiB)`. A lowered client body limit can no longer fail a node's job with 413.
- NODE-SPEC 3.3: new "Token batching" paragraph. §11: Cancellation and Shutdown now describe closing the backend request during prefill.
- `TestShutdownAbandonsJobsStuckInOllama` is now `TestShutdownStopsJobsStuckInOllama`: the job is stopped and the node drains.

### Added
- [ADR-055](DECISIONS.md).
- Brainstorm page [13 Serving phases, energy and queues](brainstorm/19-serving-phases-energy-and-queues.md) with decision rows D43–D52. It covers:
  - prefix cache before speculative decoding (Amdahl, with a node-side `draft_num_predict` policy);
  - the KV-shipping break-even and Mamba state migration;
  - short-job lanes (Cobham);
  - Bloom, Count-Min and HyperLogLog sketches;
  - joules per token (Horowitz, Landauer);
  - Hedge engine choice;
  - a Kuramoto heartbeat check.
- `scripts/capacity_model.py` commands `agent`, `migrate`, `queue`, `sketch`, `energy` and `hedge`, which generate calculations.md §18–23. The script now has 48 tests.

### Tests
- [HistoryTest/runs/2026-12-04_010415Z_node-go_fea64e6](../HistoryTest/runs/2026-12-04_010415Z_node-go_fea64e6/RUN.md) (Go node, 12 packages, pass), [2026-12-04_010511Z_gateway-go_fea64e6](../HistoryTest/runs/2026-12-04_010511Z_gateway-go_fea64e6/RUN.md) (Go gateway, pass), [2026-12-04_010723Z_capacity-model_fea64e6](../HistoryTest/runs/2026-12-04_010723Z_capacity-model_fea64e6/RUN.md) (48 tests, pass).
- The node race subset (`-race`, stream, cancel, shutdown, executor and NEXUS tests) passed.
- Each new test fails when its fix is reverted.

## 2026-12-04 - Pass 8: P2P-AI ↔ NEXUS Engine compatibility (ADR-054): limits, token ledger, tool-safe routing, profile contract

### Added
- **Profile contract** `deploy/nexus/profile-contract.json` (nexus-engine `a8fd0d7`) and `scripts/nexus_profile_contract.py` (`check`, `show`; [command page](commands/nexus-profile-contract.md), [file page](files/nexus-profile-contract.md)). It compares both repositories' constants (features, routes, C8 limits, copy names, `x-nexus-*` headers, advert OS names) and fails closed on anything it cannot find. 12 tests, including one against a real checkout.
- **C1, Go node:** keys `nexus_max_tokens` (default 4096), `nexus_max_body_bytes` (4 MiB) and `nexus_max_concurrent` (8), with the proxy's ranges; an optional handshake `limits` record overrides them. In `auto` an over-limit call or a full proxy goes straight to Ollama; forced `nexus-proxy` refuses token and body overruns locally. Entrypoint variable `P2P_NODE_NEXUS_MAX_TOKENS`; the volunteer overlay passes `P2P_NEXUS_MAX_TOKENS` to both proxy and node.
- **C2, node and gateway:** the proxy's token-ledger headers become `nexus_tokens{original, packed, saved}` in the completed event (NODE-SPEC 3.3). New Go gateway counter `p2p_gateway_nexus_prompt_tokens_total{cluster, kind}` ([gateway-metrics.md](features/gateway-metrics.md)).
- **C3, Go gateway:** requests with tools skip `nexus-proxy` nodes whose handshake lacks `tool-calls-out`. The admin status shows `nexus_features`.
- [ADR-054](DECISIONS.md), including the upstream asks U1–U3 for nexus-engine.

### Changed
- Go node: capabilities are re-sent when the Nexus engine version, features or limits change, not only the engine kind (G1). A 501 from the proxy falls back for that request and no longer takes Nexus out of use (G3). A 503/429 handshake keeps the last state.
- NODE-SPEC 3.3 now documents `prompt_eval_count` (sent since ADR-038 E2) and `nexus_tokens`; section 10 documents the `nexus_max_*` keys.
- [features/nexus-model-engine.md](features/nexus-model-engine.md) §2.1 (contract, the `mac`/`macos` naming difference, ADR-039 advert fields not yet known to nexus-engine), security table, troubleshooting.
- `P2P-AI-Desktop/core/setup-bundle.list` refreshed.

### Tests
- [HistoryTest/runs/2026-12-04_002149Z_node-go_87674d6](../HistoryTest/runs/2026-12-04_002149Z_node-go_87674d6/RUN.md) (Go node, 12 packages), [2026-12-04_002249Z_gateway-go_87674d6](../HistoryTest/runs/2026-12-04_002249Z_gateway-go_87674d6/RUN.md) (Go gateway, 6 packages), [2026-12-04_002529Z_nexus-contract_87674d6](../HistoryTest/runs/2026-12-04_002529Z_nexus-contract_87674d6/RUN.md) (contract 12/12), [2026-12-04_002543Z_entrypoint_3ec25b6](../HistoryTest/runs/2026-12-04_002543Z_entrypoint_3ec25b6/RUN.md) (entrypoint 29/0, 1 skipped). Go 1.27.4 in the cloud sandbox for the first time on this branch.

## 2026-12-03 - Pass 7: the private master repository's code audited from a local mirror; directory client-address fixes; routing math

### Security
- **P7-S1 (CWE-348):** `decentralized/directory` used the leftmost `X-Forwarded-For` entry from any peer when `DIRECTORY_TRUST_PROXY=1`.
  - New `src/client_ip.ts` (a port of the gateway's `client_ip.go`) believes forwarded addresses only from `DIRECTORY_TRUSTED_PROXIES`, read right to left. `DIRECTORY_CLIENT_IP_HEADER` selects the header.
  - Trust-proxy without a list stops start-up.
  - The limiter evicts its oldest key instead of clearing.
- **P7-S3 (CWE-770):** the rendezvous connect budget no longer clears at 10,000 sources. New `rateKey()` counts an IPv6 /64 as one source for the limiter, the per-source cap and the connect budget.
- Details in [SECURITY-LOG.md](SECURITY-LOG.md), feature pages [decentralized-directory.md](features/decentralized-directory.md) and [reach-rendezvous.md](features/reach-rendezvous.md). Directory tests 24/24 (`tests/client_ip.test.ts` new, `rendezvous.test.ts` extended).

### Added
- (Not merged into main, 2026-12-05: the mirror of the private repository from PR 658 was **not merged** into public P2P-AI (maintainer's decision 2026-12-05); its changes stay on branch `arena/ba6119b1-p2p-ai` until ported to the real private master repository.) the folder with the mirror of the private repository: a local mirror of the private repository, imported from the uploaded zip of the private master repository (commit `bcbec64`) because agent sessions get HTTP 403 on the real repository.
  - Provenance, sync-back steps and the **remove-before-public** gate (RS-5) are in `LOCAL-MIRROR.md` in the private master repository.
  - `.gitattributes` marks the folder and the zip `export-ignore`, so release archives never contain them.
  - `scripts/build_docs_bundle.py` skips the folder, so its private pages stay out of `DOCUMENTATION.md`.
  - Private work in it, recorded in its own CHANGELOG and SECURITY-LOG: the registry got P7-S1 to P7-S3, a protocol pin bump with a drift test (P7-F2), and the routing studio in the master web app. Registry 34/34, web 70/70.
- [brainstorm/18-private-master-audit-and-routing-studio.md](brainstorm/18-private-master-audit-and-routing-studio.md): the private code measured; findings and fixes; the "evict or refuse, never clear" rule; the routing studio; the ladder result; RS-2 admin scopes planned from the existing admin API.
- `scripts/capacity_model.py` section 17 (`yoyo` command): ladder strategies as exact Markov chains (`climb_cost`, `yoyo_cost`, `best_start_cost`, `classifier_start_cost`).
  - The yo-yo ladder costs 26.5–43.1 per task against 22.5 for climbing at no overhead.
  - Per-class best start wins: 22.5 / 35.2 / 66.4 at overhead 0 / 8 / 32.
  - calculations.md regenerated (17 tables), 8 new tests (40/40).
- Proposed [ADR-052](DECISIONS.md) (routing default: climb from a per-class best start) and [ADR-053](DECISIONS.md) (bounded security state evicts or refuses, never clears).
- Brainstormed.md D39–D42 and experiment queue row 21.
- Tests: [HistoryTest/runs/2026-12-03_233011Z_directory_df710fd](../HistoryTest/runs/2026-12-03_233011Z_directory_df710fd/RUN.md) (directory 24/24), [HistoryTest/runs/2026-12-03_233018Z_docs_df710fd](../HistoryTest/runs/2026-12-03_233018Z_docs_df710fd/RUN.md) (capacity_model 40/40); private runs `HistoryTest/runs/2026-12-03_233030Z_master-registry_df710fd` (34/34) and `HistoryTest/runs/2026-12-03_233132Z_master-web_df710fd` (70/70) in `HistoryTest/` in the private master repository.

### Changed
- [brainstorm/08](brainstorm/08-private-frontend-and-routing-studio.md) §4: the default strategy is `climb` from `bestStart` instead of `ladder_updown`. The per-attempt overhead formula was added.
- `P2P-AI-Desktop/core/setup-bundle.list` refreshed (`setup_bundle.py update`). It was already stale on `main` at `0a0ef43`, which added `nexus_parity*.go` and `nexus_tool_loop_test.go`.

## 2026-12-03 - Pass 6: Brainstorm deepened (hot-path source audit, rotation/tensor-network compression, evolution, restructure)

### Added
- [brainstorm/15-source-audit-hot-path.md](brainstorm/15-source-audit-hot-path.md): a line-level audit of the stream, ctx, scheduler and cancel paths.
  - The findings, A1 to A9, include:
    - streaming capped at 8 tokens per round trip (80 tok/s at 100 ms);
    - `num_ctx` reload thrash;
    - a mixed-model speed score and a tier-first sort;
    - the scheduler's serial section;
    - a duplicate result copy;
    - cancel not reaching prefill.
  - Also on the page: prefix-affinity routing and a measurement plan.
- [brainstorm/16-quantum-gates-tensor-networks-and-evolution.md](brainstorm/16-quantum-gates-tensor-networks-and-evolution.md): QG-1 to QG-7, EVO-1 and EVO-2.
  - Hadamard and rotation quantization (QuaRot, SpinQuant, TurboQuant KV).
  - MPO / tensor-train compression (CompactifAI).
  - A closed operation set for the UMD.
  - Exact session migration.
  - Mutation-only evolutionary programming, and evolutionary model merging (Sakana).
- [brainstorm/17-restructure-registry-snapshot-and-packages.md](brainstorm/17-restructure-registry-snapshot-and-packages.md): the restructure, with measured package and lock counts.
  - A registry facade and a copy-on-write routing snapshot.
  - Package seams so that the private master repository imports the public module.
  - A node `jobstream` type.
- `scripts/capacity_model.py`: new commands `stream`, `kvfmt`, `tensor` and `prefix`, and report sections 13 to 16.
  - Tests now number 32.
  - [calculations.md](brainstorm/calculations.md) was regenerated, and the [command page](commands/capacity-model.md) updated.
- ADR-048 to ADR-051 (Proposed) in [DECISIONS.md](DECISIONS.md): streaming and ctx hygiene, the bandwidth-normalised score with tier spill, prefix affinity, and the registry snapshot with package seams.
- Brainstormed.md: D31 to D38, EV-5 and EV-6, and experiment queue rows 16 to 20. Research sources and CREDITS were extended.

## 2026-12-03 - Pass 5: Deep-research brainstorm for P2P-AI (runtime math, Auto, NEXUS routing, auto-clustering, repo split, sync, private frontend)

### Added
- **[brainstorm/12-license-selection-and-routing.md](brainstorm/12-license-selection-and-routing.md)**: licence selection, detection and routing (D29, D30). The end user accepts licences as checkboxes per project and per request (a request may narrow, never widen); the network detects a model's licence from its signed descriptor, NEXUS component record or weight metadata, keeping the whole SPDX expression as evidence and answering `unknown` (ask, never guess) when it cannot; a request is refused or escalated — `licence_denied`, `licence_conflict`, `licence_unknown`, `no_licence_compatible` — when a model's flags conflict with the project's, and never silently falls back to an incompatible model. The built-in conflict rule mirrors nexus-engine's `UNX-SR-22` export gate. D29/D30 reuse the 17-licence / 11-flag vocabulary from `/d/Github/nexus-engine/registry/unx-license-flags.json` and the `routing_profile` schema from ADR-045; `p2p.model_engine` keeps its exact contract (`any` | `nexus-proxy` | `ollama`, `400 invalid_request` otherwise).
- **[brainstorm/Brainstormed.md](brainstorm/Brainstormed.md)**: a living idea notebook in the style of nexus-engine's `Brainstormed.md`.
  - Contents: north star, evidence labels, ideas D1-D30, EV-1 to EV-4 (evolve and learn the control plane, proposals only) and an experiment queue.
  - It links pages 01-12, `calculations.md` and `research-sources.md`.
  - Nothing on these pages is built. Every page says what exists, cites the code it would change, and ends with its security table and experiments.
- **The deep-dive pages:**
  - [01](brainstorm/01-runtime-math-and-throughput.md) Runtime math (RT-1 to RT-8).
  - [02](brainstorm/02-auto-benchmark-and-recommendation.md) Auto benchmark and the UMD.
  - [03](brainstorm/03-mid-prompt-and-long-horizon-agents.md) Mid-prompt and long-horizon agents (MP-1 to MP-6).
  - [04](brainstorm/04-nexus-integration-and-engine-routing.md) NEXUS integration (NX-1 to NX-6).
  - [05](brainstorm/05-auto-clustering.md) Auto-clustering.
  - [06](brainstorm/06-repo-split-private-master.md) The repo split and the private master repository (RS-0 to RS-7).
  - [07](brainstorm/07-tool-only-nodes-and-sync.md) Tool-only nodes and the sync fabric (TN-1 to TN-3).
  - [08](brainstorm/08-private-frontend-and-routing-studio.md) The private frontend and routing studio.
- **`scripts/capacity_model.py`** ([command page](commands/capacity-model.md)): an offline, stdlib-only calculator that generates [brainstorm/calculations.md](brainstorm/calculations.md).
  - It covers KV per token, the decode roofline, slots on one copy, model fit by format, the Auto score, tier ladders, pipeline balance, k-of-n voting, Erlang C, Strassen, golden-section and speculative decoding.
  - `scripts/test_capacity_model.py` has 27 tests, including a check that the generated page is current.
  - Archived run: `HistoryTest/runs/2026-12-03_222809Z_docs_ddb6783` (27/0, cloud container).
- **Proposed ADR-040 to ADR-047** in [DECISIONS.md](DECISIONS.md) (all Proposed, none accepted):
  - 040 Auto/UMD; 041 NEXUS engine classes and routing; 042 auto-clustering;
  - 043 repo split and admin scopes; 044 tool-only orchestrators and sync; 045 routing profiles;
  - 046 licence selection and detection; 047 licence-based request routing.
- **Root [`CREDITS.md`](../CREDITS.md)**, with a pointer in `NOTICE`.
  - It credits FocusQueue as inspiration only: no licence is published, so no code was copied.
  - It also credits google-research repos (ERA, paper-orchestra, OO-Harness and others), NEXUS Engine and the papers used.

### Added (handoff)
- [HANDOFF.md](HANDOFF.md): a session handoff page with the in-flight state, the ordered "Open next" list and prompts for new sessions in P2P-AI and the private master repository. Rule 0 in `AI_INSTRUCTIONS.md` points every session to it.

### Corrected
- [brainstorm/06](brainstorm/06-repo-split-private-master.md), ADR-043 and both TODO lists now record that the private master repository **already exists**. It holds ADR-032 phase 3 (the private master repository, #1, 2026-11-21), as the maintainer confirmed on 2026-12-03. The first draft said it did not exist, because the sandbox's GitHub integration cannot see the repository (HTTP 403). RS-2 is now "add `cmd/master-gateway` and the admin frontend to the existing repository".

### Findings (audit, for later code changes)
- **KV size estimate.** The gateway's fixed KV rule of thumb is between 0.63x and 4.91x the architecture-exact value at 32k context, depending on the model. Brainstorm RT-2 proposes node-reported `kv_bytes_per_token`.
- **Setup profiles.** Every `deploy/volunteer/setup.sh` profile uses `OLLAMA_NUM_PARALLEL=2` regardless of the device. The roofline suggests a measured per-device slot count (RT-1); this must be measured first.
- **Clusters.** `Registry.assign` maps nodes to static clusters, and no cluster is ever created automatically (ADR-042 proposal).

## 2026-12-03 - Pass 4: Gateway tool loops on NEXUS nodes & real PC token-savings measurement (ADR-038 Phase E2)

### Added
- **Real `prompt_eval_count` propagation (`P2P-AI-Nodes/Go/internal/node/executor.go`, `P2P-AI-Gateways/Go/internal/gateway/node_attach.go`)**: Go nodes now forward bounded whole-integer `prompt_eval_count` (`[0, 1e9]`, `CWE-20`) from Ollama / `nexus-proxy` in their `completed` events; gateway `chatChunk` adopts valid positive counts (`[1, 1e9]`) so agent/chat tool metering reflects real NEXUS ToolCard + Data Airlock prompt tokens (fallback estimate also includes serialized `tools` bytes).
- **Tool-loop `model_engine` selection & automatic `nexus-proxy` cluster preference (`P2P-AI-Gateways/Go/internal/gateway/{server.go,agent_runs.go,agent_runs_api.go,agent_runs_exec.go,chat_tools.go}`)**:
  - Optional `model_engine` (`"any"` default, `"nexus-proxy"`, `"ollama"`; `400 invalid_request` otherwise) on `/v1/agents/runs` and `/v1/chat/completions` (`p2p.model_engine`).
  - Automatic cluster-tier `nexus-proxy` preference (`preferNexusInCluster`) for tool-bearing runs (`len(tools) > 0`) strictly after `NIST AC-4` trust and origin filtering; run views, `inference.completed` events, and `p2p` responses report `served_model_engine` (`"nexus-proxy"`, `"ollama"`, or `"mixed"`, never node names — `CWE-200`).
  - Added `P2P-AI-Gateways/Go/internal/gateway/nexus_tool_loop_test.go`, `scripts/measure_nexus_tool_savings.py`, and [features/nexus-tool-loop.md](features/nexus-tool-loop.md).
- **Real PC token-savings measurement (`HistoryTest/runs/2026-12-03_092240Z_nexus-tool-savings_960f50e`)**: On live local Ollama fronted by release `nexus-proxy --profile p2p-ai` (`v0.1.0`, 14 `fs-workspace` tools + ~6 KiB `read_file` tool result), Step 2 prompt tokens dropped by **81.19%** (`3,322` -> `625`) on `llama3.2:1b` (**51.77%** 2-step net reduction) and **66.14%** (`4,841` -> `1,639`) on `qwen2.5:3b` (**47.34%** 2-step net reduction). Full gateway tests (`2026-12-03_091854Z_gateway-go_960f50e`) and node E2 tests (`2026-12-03_092239Z_node-go_960f50e`) passed.

## 2026-12-02 - Pass 3: `NEXT_TODO.md`, `MASTER-TODO.md`, and C++ `M0`–`M8` reconciliation + Windows Go archived verification

### Changed
- **Full `NEXT_TODO.md` reconciliation (`218` -> `27` genuinely open items)**: Marked completed/verified items `[x]` with `docs/MASTER-TODO.md` and `HistoryTest/runs/` evidence, marked retired non-Go gateway (`Python`/`TS`/`Rust`), `NodeBridge`, 4×5 matrix, Python Node Manager, and deprecated Compose items `[x]` as superseded under `ADR-025`, `ADR-027`, `ADR-031`, and `ADR-034`, and rewrote `G0`–`G9` status lines for the Go-only gateway architecture (closing `docs/MASTER-TODO.md:281`). Kept multi-host LAN S2, real AMD/Intel/Apple GPU hardware runs, 24 h soak, CI Docker minutes block, and paused releases honestly open.
- **Refreshed `docs/MASTER-TODO.md` and `P2P-AI-Distributed/CPP/docs/ROADMAP.md` (`M0`–`M8`)**: Updated `"Where we are"` to `2026-12-02` aligned with active Claude tracks `ADR-038` (`E4`–`E10`) and `ADR-039` (`M1c`–`M12`), annotated `M0` Done, `M1` single-host 2-GPU Vulkan verified (`2026-11-23_110642Z_sharded_c685296`) with two-machine LAN S2 open, `M2`–`M6` open, and `M7`–`M8` superseded into Go Gateway + `P2P-AI-Desktop` + `p2p-accounts` + Federation Hub.
- **Archived Windows Go verification runs (`HistoryTest/runs/`)**: `2026-12-02_204138Z_gateway_38466eb` (`P2P-AI-Gateways/Go` `5/5` packages PASS) and `2026-12-02_204606Z_node-go_38466eb` (`P2P-AI-Nodes/Go` `6/8` packages PASS; 5 Windows AppContainer isolation tests exited `0xC0000142` in non-interactive subshell vs. interactive desktop pass `2026-12-02_033436Z_node-go_3452118`).

## 2026-12-02 - Public Vercel documentation website Pass 2 (`site/`) & `M#` roadmap reconciliation

### Added
- 4 new dual-engine Three.js Visual Lab topics (8 new 3D scenes across `site/assets/lab/scenes/` and `site/assets/lab/scenes-gemini/` -> 10 topics / 20 scenes total): `multi-upstream-dev-orchestrator`, `ed25519-federation-hub-mesh`, `hermes-mcp-and-workspace-sync`, and `nexus-parity-and-dual-router`, with live Structural ↔ Gemini 3D switcher in `site/assets/lab/boot.js`.
- 2 new full-stack Learn guides (`multi-upstream-and-dev-orchestrators.page`, `accounts-federation-and-reputation.page`), 2 interactive follow-along Tutorials (`multi-upstream-node-and-slots.page`, `federation-accounts-and-nexus-parity.page`), 1 standalone zero-mock loopback web app (`site/examples/apps/accounts-and-federation/` inspecting Gateway `:8080`, Accounts `:8081`, and Federation `:8082`), and `site/content/benchmarks/sharded-vulkan-and-soak.page` (verified RX 7900 XT + RX 580 Vulkan sharded splits, chaos failover latencies, and invalidated 24 h soak accounting).
- Inline expandable `<details class="fold">` run-detail cards in `site/assets/history-explorer.js` and `site/tools/lib/test-history.mjs` exposing scrubbed `RUN.md` scope, results, duration, command, invalidation note, and artifact filenames across all 1,546 archived `HistoryTest` runs.
- `site/content/roadmap/milestones-and-m-variants.page` + extended `site/tools/lib/roadmap.mjs` tracking `ADR-039` (`M0`–`M12`), `ADR-038` (`E0a`–`E10`), `ADR-032`/`ADR-037` (`M1`–`M7`, Phases 1–6), `P2P-AI-Distributed/CPP` (`M0`–`M8` + `TODO.md`), `NEXT_TODO.md` (`P0`–`P4` + `G0`–`G9`), and `docs/MASTER-TODO.md`.

### Changed
- Reconciled stale/superseded roadmap items honestly: marked completed C++ sharded KV-cache session slots and real-GGUF stage loading in `P2P-AI-Distributed/CPP/docs/TODO.md` citing 2026-11-23 Vulkan runs; updated `docs/features/multi-upstream-dev-orchestrators-plan.md` status/evidence for shipped `M0`, `M1a`, and `M1b`; marked retired Python/TS/Rust gateway and NodeBridge items in `NEXT_TODO.md` and `docs/MASTER-TODO.md` as superseded by `ADR-031` (2026-11-17).

## 2026-12-02 - Public Vercel documentation website (`site/`)

### Added
- `site/` static public documentation website built on the NEXUS Engine site generator architecture and populated from the P2P-AI codebase (`site/tools/build.mjs`, `site/tools/check.mjs`, `site/tools/serve.mjs`, `site/vercel.json`, `site/.vercelignore`, `site/README.md`).
- Full-stack architecture, P2P protocol & NAT traversal, C++20 distributed sharded runtime math, multi-language parity & Hermes, security & isolation, and configuration guides under `site/content/learn/`.
- Dual-engine Three.js Visual Lab (`site/assets/lab/boot.js`, `site/assets/lab/scenes/*.js`, `site/assets/lab/scenes-gemini/*.js`) with 6 interactive 3D scenes (`mandatory-p2p-inference`, `distributed-tensor-pipeline`, `stun-nat-hole-punching`, `drafts-node-consensus`, `segmented-docker-sandbox`, `tandemforge-quorum-scheduler`) and a live switcher between the Structural Visualizer and Gemini 3D Packet & Math Simulation engines.
- Interactive follow-along tutorials (`site/content/tutorials/`) and 2 zero-mock standalone runnable web apps (`site/examples/apps/p2p-web-chat/`, `site/examples/apps/peer-mesh-console/`) calling a local loopback Go gateway (`:8080`).
- Live Go HTTP API extractor (`site/tools/lib/api.mjs`, 228 deduplicated routes across `gateway`, `accounts`, and `federation`), environment variable scanner (`site/tools/lib/envscan.mjs`, 703 names, never values), `Benchmarks` tab (`site/content/benchmarks/`, TandemForge & perf `HistoryTest` runs with honest invalidation badges), `TestHistory` interactive explorer (`site/content/test-history/`, `site/assets/history-explorer.js`, all 1,546 `HistoryTest` runs across 230 areas), 378 allow-listed reference docs (`site/tools/lib/docs.mjs`), and Roadmap dashboard (`site/content/roadmap/`).

## 2026-12-02 - NEXUS Engine parity gate and pass list (ADR-038 phase E3)

### Added
- `scripts/nexus_parity_gate.py` (`run`, `check`, `add`): compares a NEXUS Engine native runtime with Ollama on one
  model (six greedy prompts with known answers, 32 tokens, plus one tool call) and keeps the pass list
  ([features/nexus-parity-gate.md](features/nexus-parity-gate.md), [commands/nexus-parity-gate.md](commands/nexus-parity-gate.md)).
- `deploy/nexus/parity-pass-list.json`, empty: no model has passed yet ([files/nexus-parity-pass-list.md](files/nexus-parity-pass-list.md)).
  Shared test vectors in `scripts/testdata/nexus-parity/`.
- Go node: config key `nexus_parity_list`; while Nexus is in use, capability `nexus.parity_models[{model, digest}]`.
- Go gateway: `GATEWAY_NEXUS_PARITY_LIST_FILE`; a node's parity claim counts only when the gateway's list confirms
  it; confirmed models appear per node as `nexus_parity_models` in `GET /v1/status`. Routing does not use it yet (E5).

### Changed
- Go node: the `model_engine nexus-runtime` refusal now names the missing native backend (ADR-038 E4) instead of the
  parity gate.

## 2026-12-02 - Volunteer node serves more gateways from join files (ADR-039 phase M1c, EXPERIMENTAL)

### Added
- `setup.sh --also-join FILE|auto` (repeatable, up to 7; role `node`): the node also serves these gateways. A join file
  (`p2p-join/1`) is checked by the new `p2pnode --join-check` in the node image with no network; `auto` makes one more
  discovery pick. Setup writes `gateway/upstreams.json`, `gateway/upstream-upN-ca.pem`, `secrets/upstream_token_1`..`7`
  and adds the overlay `compose.upstreams.yml`; `P2P_RELAY_TARGETS` lists the main gateway and these gateways only.
- `setup.sh --upstream-mode main-first|parallel` and `--help-dev-orchestrators off|ask|auto` (need `--also-join`);
  `.env` keys `P2P_NODE_UPSTREAM_MODE`, `P2P_NODE_HELP_DEV_ORCHESTRATORS`; entrypoint variables
  `P2P_NODE_UPSTREAMS_FILE`, `P2P_NODE_UPSTREAM_MODE`, `P2P_NODE_HELP_DEV_ORCHESTRATORS` (Go node only).
- Go node: config key `upstreams_file` (the `upstreams` array in its own file, not with `upstreams`) and
  `p2pnode --join-check` ([features/multi-upstream-nodes.md](features/multi-upstream-nodes.md), NODE-SPEC section 10).
- `deploy/volunteer/options.json`: the three new options (EXPERIMENTAL, role node); `docs/run-without-the-app.md`
  regenerated.
- Tests: `scripts/test_volunteer_upstreams.py`, new cases in `scripts/test_node_entrypoint.py`,
  `internal/node/joinfile_test.go`.

## 2026-12-02 - Go node serves several gateways (ADR-039 phase M1b)

### Added
- Go node: config `upstreams` (up to `max_upstreams` - 1 extra gateways or Dev-Orchestrators), `main_weight`,
  `help_dev_orchestrators` (`off` default, `ask`, `auto`) and `separate_node_keys` (default true). Each extra upstream
  is its own session (hello, sign-in, heartbeats, command checks) with its own pin, enrollment token, trust mode, node
  key and work folder (`<workspace_root>.upstreams/<name>`); all share one job cap and scheduler
  ([features/multi-upstream-nodes.md](features/multi-upstream-nodes.md), NODE-SPEC section 10).

### Changed
- Go node: job ids with control characters are refused (`invalid_argument`), so executor keys of different upstreams
  can never collide.
- Go node: the main-first model-load guard now also refuses a standby upstream's load while a main job is still
  running (before: only while main had work queued or had sent work within `main_idle_s`), as NODE-SPEC section 7 says.

## 2026-12-01 - Go node upstream scheduler (ADR-039 phase M1a)

### Added
- Go node: upstream scheduler (`internal/node/scheduler.go`). One `max_concurrent_jobs` cap for every upstream,
  bounded per-upstream queues, modes `main-first` (default) and `parallel`, and a model-load guard for standby
  upstreams. Config keys `upstream_mode`, `max_upstreams`, `queue_depth`, `queue_wait_s`, `main_idle_s`,
  `reserve_for_main` ([features/multi-upstream-nodes.md](features/multi-upstream-nodes.md), NODE-SPEC sections 7, 10).
- Go node heartbeat `status`: `available_slots`, `queued`, `standby` (ignored by gateways until M2).

### Changed
- Go node `run_inference` admission goes through the scheduler. With one upstream (all nodes today) behaviour is
  unchanged: admit, or refuse with `resource_exhausted`.

## 2026-12-01 - Advert fields for Dev-Orchestrators and sandbox OSes (ADR-039 phase M0)

### Added
- Optional signed advert fields `role` (`gateway` | `dev-orchestrator`), `open_slots` (13 capped slot counts, only for
  a dev-orchestrator) and `offers.sandbox_os` (1-4 of linux, windows, mac, universal), with strict shapes in the protocol
  reference and 21 new shared vectors ([features/decentralized-protocol.md](features/decentralized-protocol.md)).

### Changed
- Go gateway: the hub choice accepts the fields and never picks a dev-orchestrator. Go node: auto-join accepts the
  fields and skips dev-orchestrators (`dev-orchestrator (opt-in only)`). The decentralized gateway's peer list skips them.
- Deprecated Python, TypeScript, Rust and C++ nodes (minimal compat, ADR-034): accept `role: gateway` and
  `offers.sandbox_os`, refuse dev-orchestrator records.

### Fixed
- Go gateway test `TestWorkspaceSyncNodeRestart`: the fake node "restart" now stops the old node's heartbeat loop.
  Its superseded token caused ~29 failed authentications from 127.0.0.1 (limit 10 per minute), so on a busy PC the
  owner's next request was refused with 429 `locked_out`. Test-only change.
- Go node Windows sandbox test `TestJobLimitsHold` (failed ~1 in 10 on the PC, main too): the spawn probe counted a
  child as started when `Start` returned, but Windows can end a child that exceeds the job's active-process limit
  right after. It now counts children still alive after one second. PC: 60/60 passes (before: 9/10). Test-only.

## 2026-12-01 - Go node prefers NEXUS Engine when found (ADR-038 phases E1a and E1b, EXPERIMENTAL)

### Added
- Go node: config `model_engine` (`auto` default, `ollama`, `nexus-proxy`; `nexus-runtime` reserved and refused),
  `nexus_url` (default `http://127.0.0.1:11435`), `nexus_token_file`, `nexus_tls`. With `auto` and a token, inference
  (run_inference, embed, eval jobs) goes to a NEXUS Engine proxy that answers the P2P-AI profile handshake, with
  per-request fallback to Ollama; model management stays on Ollama. Capabilities carry `model_engine` and `nexus`.
- Go gateway: reads `model_engine` and the Nexus version strictly and shows them per node in `GET /v1/status`.
- Node entrypoint: `P2P_NODE_MODEL_ENGINE`, `P2P_NODE_NEXUS_URL`, `P2P_NODE_NEXUS_TOKEN_FILE` (Go node only).
- Volunteer stack: `compose.nexus.yml` (NEXUS Engine proxy built from a pinned nexus-engine commit, P2P-AI profile,
  internal network only), `setup.sh --nexus` (writes `secrets/nexus_token`, kept across `--force`, and
  `P2P_NEXUS_REF`), option `nexus` in `options.json`, so the desktop app shows "NEXUS Engine in front of Ollama".
- Go node: opt-in `TestNexusLiveProxy` against a real nexus-proxy (`P2P_NEXUS_LIVE_URL`, `P2P_NEXUS_LIVE_TOKEN_FILE`).
- Docs: [features/nexus-model-engine.md](features/nexus-model-engine.md); NODE-SPEC section 10; volunteer compose and
  setup pages; plan table splits E1 into E1a and E1b, both built.

## 2026-12-01 - Plan: nodes serving several gateways, and Dev-Orchestrators (ADR-039, accepted)

### Added
- Design [features/multi-upstream-dev-orchestrators-plan.md](features/multi-upstream-dev-orchestrators-plan.md) and
  ADR-039 (accepted the same morning, all choices answered): a Go node serving several gateways or Dev-Orchestrators at once (main first or parallel, bounded
  queues, no overload), the owner-only Dev-Orchestrator role with measured class slots (big/medium/small for Nexus and
  Ollama, 12 tools slots with 3 per sandbox OS), threat model, phases M0-M6 and choices O1-O5. Docs only, nothing built.

## 2026-12-01 - Plan: Nexus Engine as the network's runtime (ADR-038, accepted)

### Added
- Design [features/nexus-network-runtime-plan.md](features/nexus-network-runtime-plan.md) and ADR-038 (accepted the same night, all choices answered),
  extending ADR-033: node `backend: auto` that prefers Nexus, a Nexus stage worker for split sessions with C++
  fallback, Nexus capabilities on the network, P2P-AI node and gateway inside NEXUS Desktop, a separate "P2P-AI
  Network" tab there, and the advert-field catch-up for the IDE, TandemForge and Nexus. Docs only, nothing built.

## 2026-12-01 - Joining gateways that run tools, and the public network (ADR-037 phase P4, EXPERIMENTAL)

### Added
- Protocol: optional signed advert field `tls_pin_sha256` (64 lowercase hex, the gateway's TLS leaf), with shared
  vectors `advert_tls_pin` and `advert_tls_pin_refused` (6 cases). Checked by the reference, the Go gateway and the Go
  node; the deprecated nodes accept it.
- Go gateway: `GATEWAY_DISCOVERY_TLS_PIN=off|auto` (auto = the fingerprint of `GATEWAY_TLS_CERT`, re-read for every
  advert); the node port answers the signed `GET /v1/probe` too.
- Go node: `tls.pin_only` (trust by the pinned leaf alone; needs a pin, refuses `ca_file`); auto mode takes the pin from
  the chosen advert, probes check it, and a new pin on the gateway in use rejoins; entries carry `tls_pin_sha256` and
  `relays`; `p2pnode --join-pick` prints one auto-mode pick as checked `key=value` lines.
- Volunteer setup: `--join auto --directories LIST [--want-sandbox]` (find an open gateway once, no token, pin-only
  trust, relay locked to it; exit 6 when none qualifies) and `--open-enrollment --advertise-to LIST` ("Let nodes from
  the public network join"). Entrypoint: `P2P_NODE_OPEN_JOIN`, `P2P_NODE_TLS_PIN_ONLY`.
- Desktop app: "How to find the gateway", "Discovery directories", "Only gateways that run tools", "Let nodes from the
  public network join" and its directories; all read back on Open; a **Find again** button for a node that found its
  gateway itself.
- Go node: `discovery_want_sandbox` keeps only gateways whose signed advert says `offers.sandbox` (rejected entries
  read `no sandbox offered`); list entries carry `offers_sandbox`.
- Volunteer setup: `--serve-public-network` (`P2P_NODE_SERVE_PUBLIC_NETWORK`, Go node `serve_public_network`, off by
  default) and the matching desktop option "Run requests from the public network", kept on Set up again.

## 2026-12-01 - Signed `offers.sandbox` in gateway adverts (ADR-037 phase P3c)

### Added
- Discovery adverts carry the optional field `offers: {"sandbox": true}` when the gateway runs its own sandbox
  (`GATEWAY_SANDBOX=local` or `GATEWAY_LOCAL_TOOL_PEERS`). The protocol reference, the Go gateway's advert parser and
  the Go, Python, TypeScript, Rust and C++ nodes accept exactly that shape and refuse any other (`bad_shape`).
- Shared vectors `advert_offers` and `advert_offers_refused` (5 cases), with tests in every implementation.

### Fixed
- Desktop app: the node's work choice (`node-role`, P3a) moved from the role group to "Models and Ollama", so the
  container engine is again the first group after the role switch (the PC desktop check on `ee7b6ca0` caught it);
  a new desktop test pins the placement.
- Go gateway: `GATEWAY_SANDBOX_SOCKET` is checked as a slash path on every OS (the built-in node's own rule), and
  the P3b tests use OS-native temp folders, so the gateway suite passes on Windows (PC check on `f0f7d1bc`).
- Go node: the built-in node's key-mode test checks owner-only modes on Unix only (Windows has no POSIX modes; PC
  check on `11562a9b`).

## 2026-12-01 - The gateway's sandbox built into the gateway (ADR-037 phase P3b, EXPERIMENTAL)

### Added
- Go gateway: `GATEWAY_SANDBOX=local` with `GATEWAY_SANDBOX_SOCKET`, `GATEWAY_SANDBOX_DATA_DIR`,
  `GATEWAY_SANDBOX_NODE_URL` and `GATEWAY_SANDBOX_NODE_CA_FILE` (`gateway_sandbox.go`): the gateway runs a tools-only
  node in its own process that attaches to its own node listener and uses a `p2psandbox` runner; its peer id joins
  `GATEWAY_LOCAL_TOOL_PEERS` automatically. In the admin settings schema.
- Go node: public package `builtin` (start a tools-only node inside another program) and `EnrollTokenValue` (an
  embedder's in-memory token, never read from JSON).
- Volunteer setup: `--gateway-sandbox local` with the overlay `compose.gateway-sandbox-local.yml`; "Gateway's own
  sandbox" now offers "Built into the gateway" and "Separate tools node".

### Changed
- `compose.gateway-sandbox.yml` now holds only the runner; the P3a tools node moved to
  `compose.gateway-sandbox-node.yml` (setup adds both).
- The gateway's Go module needs Go 1.27 and imports `P2P-AI-Nodes/Go` through a `replace` directive; both gateway
  Dockerfiles copy the node sources too (build context is still the repository root).

## 2026-12-01 - Node roles and the gateway's own sandbox (ADR-037 phase P3a, EXPERIMENTAL)

### Added
- Go node: `role` in node.json (`both` default, `models`, `tools`), checked before any handler (`role_denied`) and
  reported in capabilities. A tools node never asks Ollama; a models node reports no sandbox, web or compose runner.
  `p2pnode --keygen FILE` makes or reads the identity key and prints its peer id. The image entrypoint reads
  `P2P_NODE_ROLE`.
- Go gateway: `GATEWAY_TOOL_HOST` (`any` default, `tools-node`, `gateway`) decides which nodes may run tools;
  `GATEWAY_LOCAL_TOOL_PEERS` lists the gateway's own tools nodes (trust `private`, no approval needed). Models from a
  tools node are ignored. Both are in the admin settings schema.
- Volunteer setup: `--node-role`, `--gateway-sandbox off|tools-node` and `--tool-host`, with the overlay
  `compose.gateway-sandbox.yml` (a tools-only node and a Linux runner with no network beside the gateway). The tools
  node's key is made at setup in its own named volume, kept across `--force`.
- `options.json`: "Work this node takes", "Gateway's own sandbox" and "Where the gateway runs tools" (experimental);
  the desktop app reads them back on Open (Set up again keeps them). `docs/run-without-the-app.md` re-rendered.
- Tests: `scripts/test_volunteer_gateway_sandbox.py` (12), node entrypoint role tests, Go gateway and node role tests,
  desktop `node_role_and_gateway_sandbox_come_back`.

## 2026-11-30 - Windows jobs on this computer: the own gateway accepts the Codex runner

### Fixed
- `setup.sh --windows-jobs codex-elevated` with this computer's own gateway now adds
  `compose.windows-host-local.yml`, which sets `GATEWAY_ACCEPT_HOST_RUNNERS=true`. The Codex runner reports isolation
  `host-os` (ADR-036), and without the setting the gateway treated the winhost node as having no runner. A remote
  gateway's operator still decides for their gateway. Found while preparing the PC click-through.
- With `--dev-tools`, `--windows-jobs codex-elevated` also turns on `GATEWAY_EXEC=admin` (a Windows environment to run
  in), as the Linux environment and the Windows VM already did.
- Start runner failed with role Both ("the gateway's public key is not in gateway/ yet"): the own gateway's key lived
  only in its volume. `setup.sh` now copies it to `gateway/` when it starts the stack with Windows jobs on this
  computer, and the app copies it from the running gateway at Start runner when it is missing (the format is checked:
  64 lowercase hex). Found in the PC click-through.
- The "Windows jobs on this computer" panel went back to "Codex sandbox setup: Needed" and turned Start runner off
  after Start or Stop runner, because that refresh skipped the Codex check; it now keeps the last check's answer.

## 2026-11-30 - Container engine and "Windows jobs run in" pickers (ADR-037 phase P2)

### Added
- `setup.sh --windows-jobs vm|codex-elevated` (default `vm`): `codex-elevated` runs the gateway's Windows jobs on this
  Windows computer through OpenAI Codex's sandbox (ADR-036) instead of the Windows VM. Setup adds
  `compose.windows-host.yml` (and `compose.windows-host-remote.yml` for a remote gateway), writes `P2P_WINDOWS_JOBS`
  and `P2P_WINDOWS_HOST_RUNNER_PORT=7400`, and prints `setup: windows-jobs: ready|missing` for the app. Refused on
  Linux and macOS, with Podman, with `--windows`/`--windows-auto` and for `--role gateway`.
- `options.json`: group "Container engine" right after the role (the `engine` option moved out of Advanced), and group
  "Windows jobs" with the `windows-jobs` choice (experimental, needs the second confirmation); the Windows VM options
  now require `windows-jobs` = `vm`.
- Desktop Setup page: panel "Windows jobs on this computer" (programs in `winbox-bin`, Codex setup state, runner on
  127.0.0.1) with Set up (needs admin), Start runner / Stop runner, Check again and Remove. The app starts
  `p2psandbox.exe` with fixed settings and stops it when it closes (core `winjobs.rs`, commands `winjobs_*`).
- `scripts/test_volunteer_windows_jobs.py` (8 tests), `core/tests/winjobs.rs` (6 tests), new readback and model tests.

### Changed
- Desktop: an option switched off by another choice no longer asks for its second confirmation (it is not sent).
- Desktop "Set up again" reads `P2P_WINDOWS_JOBS` back; an older setup keeps `vm`.
- ADR-037: AppContainer and Codex restricted move from the P2 picker to P6 (native Windows mode): the Windows runner
  serves only `vm` and `codex-elevated`, and `codex-restricted` never runs gateway work.

## 2026-11-30 - Public STUN by default and master gateway opt in (ADR-037 phase P1)

### Added
- `setup.sh --stun public|custom|off` (default `public`): the connectivity agents and the desktop NAT check ask
  Google, Cloudflare and Nextcloud STUN servers unless the person types their own list (`custom`, implied by
  `--stun-servers`) or turns STUN off. Setup writes `P2P_REACH_STUN_MODE` and prints which servers are asked.
- `options.json` option `stun` (Connectivity group, not experimental); `stun-servers` is now "Your STUN servers" and
  only counts with `stun` = `custom` (`requires`).
- Desktop Connectivity page: a "Source" row for the STUN list (public, your own, off).
- [features/desktop-config-gateway-sandbox.md](features/desktop-config-gateway-sandbox.md) and ADR-037 (accepted):
  the desktop setup plan, phases P1 to P6.

### Changed
- Sharing with the P2P-AI master gateway is opt in: `setup.sh --master` defaults to `off`; the Go gateway's
  `GATEWAY_MASTER` defaults to `off`; the Go node's `serve_master` defaults to `false` (`P2P_NODE_SERVE_MASTER`
  default `0`); the volunteer compose files fall back to `off`/`0`. Choosing On in the app needs the second
  confirmation. The desktop app fetches the P2P-AI-Stuns list only when `P2P_MASTER=on`.
- The master option's warning and the setup note now say STUN still works through the chosen STUN servers.
- Desktop "Set up again" reads `P2P_REACH_STUN_MODE` back; an older setup with a typed list comes back as `custom`.

## 2026-11-30 - Universal image: gitleaks reports its version

### Fixed
- `deploy/Dockerfile.sandbox.universal-lite-debian12`: gitleaks is built with its version set at link time, so
  `gitleaks version` prints `v8.30.1` instead of a placeholder (found in the first PC build,
  [HistoryTest run](../HistoryTest/runs/2026-11-30_114947Z_universal-image_afefefe/RUN.md)).

## 2026-11-30 - Codex Windows sandbox: connecting nodes, system variables and our own loopback block (ADR-036)

### Added
- Go node `sandbox_addr` (`127.0.0.1:<port>` only, port 1024-65535, not together with `sandbox_socket`): a node
  running natively on Windows dials the Windows runner's loopback TCP listener directly.
- `deploy/volunteer/compose.windows-host.yml` and `compose.windows-host-remote.yml` (EXPERIMENTAL, Docker Desktop):
  a second volunteer node (`<name>-winhost`) whose Windows jobs run on the host through the Codex sandbox, reached
  through a p2pegress socket bridge to `host.docker.internal:<P2P_WINDOWS_HOST_RUNNER_PORT>`.
- `scripts/codex_windows_e2e.py`: native Windows end-to-end check (gateway, runner in `codex-elevated`, node with
  `sandbox_addr`, sync, `windows.exec.run_command`, sandbox account check, `[vm]` refusal);
  [commands/codex-windows-e2e.md](commands/codex-windows-e2e.md).
- `p2p-winbox-codex --install-netblock` (started elevated by `--setup`): P2P-AI's own WFP filters that block every
  connect and accept of the Codex offline sandbox account, loopback included (`src/netblock.rs`); `--uninstall
  --yes` removes them.

### Fixed
- The helper now gives every command `SystemRoot`, `windir`, `ComSpec`, the `Program Files` folders, a fixed
  `PATHEXT`, `OS`, `PROCESSOR_ARCHITECTURE` and `NUMBER_OF_PROCESSORS` (checked values). Without them PowerShell
  failed to load (the gateway's run probe reported the runner as "mismatch") and Winsock did not start.
- Windows runner in `codex-elevated` mode, found in the live PC run: every job step answered `setup_required`
  (the helper looked for its setup under the step's workspace `LOCALAPPDATA`), then failed with
  CreateProcessWithLogonW error 267 (the step's `USERPROFILE` pointed at the workspace, which the Codex library then
  treats as the protected profile), and the program's own name reached it as a first argument. The runner now hands
  the helper its own `LOCALAPPDATA` and `USERPROFILE` and passes the argv once.
- `scripts/codex_windows_e2e.py` retries a sync while the gateway is still probing the new runner.

### Security
- Jobs in `codex-elevated` could reach services on 127.0.0.1: Codex's Windows Firewall loopback rules do not apply
  to loopback traffic. Fixed by the WFP block above; the runner's start-up check refused to start until then. See
  [SECURITY-LOG.md](SECURITY-LOG.md).

## 2026-11-30 - Codex Windows sandbox as an opt-in Windows backend (ADR-036, C1 and C3)

### Added
- `P2P-AI-Nodes/winbox-codex/`: the helper program `p2p-winbox-codex.exe` around OpenAI Codex's Windows sandbox
  (crate `codex-windows-sandbox`, tag `rust-v0.172.0`, Apache-2.0). One JSON request on stdin, one result on stdout;
  backends `codex-elevated` (separate sandbox account, firewall + WFP network block, read/write ACLs; one-time
  `--setup`) and `codex-restricted` (restricted token, for a person's own commands only); `--check`, `--setup`,
  `--uninstall --yes`, `--version`. Codex's command runner and setup programs are copied unchanged into
  `vendor/codex/` and built beside it. See [features/codex-windows-sandbox.md](features/codex-windows-sandbox.md) and
  [commands/p2p-winbox-codex.md](commands/p2p-winbox-codex.md).
- Windows sandbox runner: `P2P_SANDBOX_BACKEND` (`vm` default, `codex-elevated`) and `P2P_SANDBOX_CODEX_HELPER`.
  With `codex-elevated` every step runs through the helper after a start-up proof (setup complete, a `whoami` probe
  runs as another account, a write into a sibling folder of the work root fails, a loopback connection fails).
- The Windows runner's info record carries `isolation`, `backend` and `backends` (`container`/`vm` in the VM,
  `host-os`/`codex-elevated` on a desktop), for the gateway's Windows backend routing (PR 637).
- ADR-036 in [DECISIONS.md](DECISIONS.md); NOTICE credits Codex.

## 2026-11-30 - Go gateway: Windows sandbox backends (with the Codex Windows sandbox), OS-named tools and the universal copy

### Added
- Sandbox records may carry `backend` and `backends` (`vm`, `appcontainer`, `codex-elevated`, `codex-restricted`),
  checked against `isolation`; older Windows records are read as `vm` or `appcontainer`.
- Windows copies go only to runners whose backend the project allows, in preference order:
  `GATEWAY_FLOW_WINDOWS_BACKENDS` (default `vm,appcontainer,codex-elevated`), the owner's `windows_backends` flow
  setting and the new flow key `windows.backends`. The sync state and `GET .../copies` show `backend`.
  See [features/node-workspace-sync.md](features/node-workspace-sync.md).

- OS-named workspace tools (ADR-035 U1): `linux.<toolkit>.<tool>`, `windows.<toolkit>.<tool>` and
  `gateway.<toolkit>.<tool>` on `POST .../workspace/tools/{tool}` pick the copy strictly (`copy_os_unavailable`);
  with two copies a plain call without `os` is `os_prefix_required`; `GET .../workspace/tools?names=os` lists them.
  See [features/node-workspace-tools.md](features/node-workspace-tools.md).
- Universal sandbox copy (ADR-035 U2a): copy kind `universal` (`{"os": "universal"}`) placed only on runners that
  report `copy_kind: "universal"` (new `P2P_SANDBOX_COPY_KIND` in p2psandbox), refused with `copy_kind_not_allowed`
  when the gateway or owner copy kinds leave it out; tools `universal.<toolkit>.<tool>`.
- Universal sandbox container (ADR-035 U2b): image `deploy/Dockerfile.sandbox.universal-lite-debian12` (dev-all plus
  pyright, typescript-language-server, gopls, gitleaks, osv-scanner and hook-free git settings; npm pins in
  `deploy/universal-tools/`), overlay `deploy/volunteer/compose.universal.yml` (runner `universal` and node
  `p2p-node-universal`, profile `universal`) with `compose.universal-remote.yml` for a remote gateway, setup option
  `--universal` (app checkbox "Universal sandbox", experimental). The platform probe reports the new tools.
  See [configuration/volunteer-compose.md](configuration/volunteer-compose.md) and [features/dev-images.md](features/dev-images.md).

### Security
- A runner reporting `codex-restricted` never gets code from the gateway; the value is refused in the gateway
  ceiling, owner settings and flow files.

## 2026-11-24 - Go gateway: flow file package, flow routes, project drafts, one copy per kind and sync through drafts (ADR-035 U5a, U5b, U1a, U1b, U4a)

### Added
- `internal/flow/`: reads the flow file in all four forms (`P2P-AI.md` with a YAML or TOML header,
  `.p2p-ai/flow.yaml`, `.p2p-ai/flow.json`) into one checked structure; strict parsers with size, depth and key
  limits; six presets (`universal-first` default, `os-direct`, `universal-only`, `matrix-test`, `review`, `port`);
  merge with owner and gateway policy that can only narrow (`policy_narrow_only`); conversion between the forms.
  See [files/flow-file.md](files/flow-file.md).
- Project drafts: `/v1/projects/{id}/drafts` routes to start, list, read, commit to, promote and delete draft lines.
  Promote needs main unchanged since the draft started; flow-control files need the owner and
  `confirm_flow_change`. See [features/project-drafts.md](features/project-drafts.md).
- Dependency `github.com/pelletier/go-toml/v2` v2.4.3 (direct) for the TOML header.
- Flow routes (U5b): `GET /v1/projects/{id}/flow` (effective flow of main, named flows, preset preview, notes and
  `AGENTS.md` as untrusted text), `POST .../flow/validate` (check and convert), `GET`/`PUT .../flow/settings` (owner
  settings). Gateway ceiling `GATEWAY_FLOW_COPY_KINDS`, `GATEWAY_FLOW_SYNC_METHODS`, `GATEWAY_FLOW_DEFAULT_PRESET`,
  `GATEWAY_FLOW_ALLOW_REGISTRIES`, `GATEWAY_FLOW_MAX_STEPS`, `GATEWAY_FLOW_WALL_MINUTES`, `GATEWAY_FLOW_IMAGES`.
- YAML schema errors now carry the line of the key.
- The admin settings page lists the `GATEWAY_FLOW_*` keys (agents group).
- One node copy per kind (U1b): a project keeps a default copy and a Windows copy side by side; `os` on the sync
  state, delta, tool list and tool calls names the copy; `GET /v1/projects/{id}/copies` lists them; deleting a
  project drops every copy. A Windows copy no longer replaces the default one (and the other way round).
- Sync through drafts (U4a): `{"draft_id"}` on `POST .../workspace/sync` copies a draft to a node, and a
  collection from that copy commits into the draft instead of main. `GET .../copies` shows `behind_draft` or
  `draft_gone`; new errors `copy_not_from_draft` and `draft_gone` (409).

### Changed
- Workspace commit code split into `parseCommitChanges`, `placeCommitFiles` and `applyCommitChanges`, shared by
  workspace and draft commits. Behaviour unchanged.

## 2026-11-23 - Design: universal sandbox, per-OS copies and the `P2P-AI.md` flow file (ADR-035, proposed)

### Added
- `docs/features/universal-sandbox-and-flows-design.md`: a universal sandbox container on by default with OS-neutral
  toolkits, one project copy per kind (`universal`, `linux`, `windows`, `macos`) synced through gateway draft lines,
  the `P2P-AI.md` flow file (Markdown body, strict YAML header, presets), new containers, threat model, phases U0-U9
  and choices S1-S6. Nothing is built.
- `docs/features/network-capabilities-brainstorm.md`: further network capabilities with and without Nexus Engine.
- ADR-035 (proposed) in `docs/DECISIONS.md`. S1 answered the same day: all four flow formats (Markdown + YAML header default; Markdown + TOML header, `.p2p-ai/flow.yaml`, `.p2p-ai/flow.json`; one source per project, `flow_ambiguous` otherwise).
- S2-S6 answered the same day (support all): sync methods `drafts` (default), `shared-volume`, `git`; all three
  default presets selectable; lite/full/UBI 9 images, keep-copies and package installs as settings with safe defaults.
- ADR-035 status: accepted 2026-11-23 with these answers.
### Tests
- [Docs checks](../HistoryTest/runs/2026-11-23_215032Z_docs_bab6845/RUN.md): pass (api-docs gaps pre-existing on main); [after the answers](../HistoryTest/runs/2026-11-23_215930Z_docs_145e22f/RUN.md): pass.

## 2026-11-23 - volunteer_stack_e2e.sh on a Windows podman machine

### Fixed
- `scripts/volunteer_stack_e2e.sh`: on a Windows podman machine (Hyper-V or WSL), where shared files show as mode
  0666 inside the VM, the `tls/` mode test checks only that the gateway's user reads the server key and certificate,
  and prints `SKIP` for the CA-key half with the reason. Docker and Linux Podman keep the full test.
### Tests
- [Hyper-V machine at main](../HistoryTest/runs/2026-11-23_163343Z_container-engine_6e67f74/RUN.md): fail, only the
  old mode test; [after the fix](../HistoryTest/runs/2026-11-23_165600Z_container-engine_579217d/RUN.md): pass 29/29;
  [Docker Desktop](../HistoryTest/runs/2026-11-23_170023Z_container-engine_579217d/RUN.md): pass 28/28 with the full test.

## 2026-11-23 - Desktop app: cookie 0.18.3

### Security
- `cookie` 0.18.2 → 0.18.3 in `P2P-AI-Desktop/app/src-tauri/Cargo.lock` (RUSTSEC-2026-0594). See SECURITY-LOG.

## 2026-11-23 - Sharded inference: several sessions per tail worker (rank 10)

### Added
- Session slots in the stage runtime: `GgmlStageConfig::sessions` (1-16) gives a stage that many KV caches next to one loaded copy of the weights; `GgmlStageExecutor::session(i)` is slot `i`. `p2p_stage_worker --sessions N` serves up to N head sessions at the same time, one thread and one slot each, and accepts nothing while every slot is busy. Log lines name the slot. See [P2P-AI-Distributed/CPP/docs/features/sharded-inference.md](../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md) "Session slots" and [commands/p2p-stage-worker.md](commands/p2p-stage-worker.md).

### Changed
- `StageServer` can serve sessions on several threads (`serve_session(ch, compute, &steps)`); the replay check, plan authorization and ledger record are one step under a lock. `run_stage_worker` has a form that takes the slot list; the old form is one slot and behaves as before.

### Security
- See SECURITY-LOG 2026-11-23 (Sharded inference session slots).

## 2026-11-23 - Gateway: enrollment limits and contributor credits (rank 9c)

### Added
- Enrollment limits for open enrollment: `GATEWAY_NODE_OPEN_PER_ADDRESS_DAY` (default 3 new node keys a day per IPv4 /32 or IPv6 /64) and `GATEWAY_NODE_OPEN_PER_RANGE_DAY` (default 10 per IPv4 /24 or IPv6 /56); past them hello answers 429. See [features/open-enrollment.md](features/open-enrollment.md) section 2.1.
- Contributor credits, no money (`GATEWAY_CREDITS`, `GATEWAY_CREDITS_HOLD_DAYS`, `GATEWAY_CREDITS_FILE`): an approval may name a `contributor_key`; tokens the node serves become credits for that key after a holding period, voided by any strike or quarantine of the node, and carry the key past its monthly cap. `/v1/usage` and `/v1/admin/usage` show `credits`. Needs reputation and node approval; refused with Redis. See [features/contributor-credits.md](features/contributor-credits.md).
- `GATEWAY_CONTRIBUTOR_TERMS_VERSION`: approvals must record the contributor terms in force (`terms_version`); after the version changes, nodes approved under the old one get no work until approved again (`terms_outdated` in the node list).

### Fixed
- Reach: the TCP direct path reported a round trip of 0 on Windows when the connect was faster than the clock's tick (found by the PC run [2026-11-23_075205Z_reach-gateway_d22563d](../HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d/RUN.md)); it is now at least 1 microsecond.
- Reach and p2preach tests: the harnesses pick a port number free on both TCP and UDP, because Windows reserves blocks of ports per protocol (PC runs r8e to r8g); the PC re-run [2026-11-23_081225Z_reach_4cbc3cc](../HistoryTest/runs/2026-11-23_081225Z_reach_4cbc3cc/RUN.md) passes.

### Security
- See SECURITY-LOG 2026-11-23 (Gateway enrollment limits and contributor credits).

## 2026-11-23 - Gateway: output checks of public nodes (rank 9b)

### Added
- Known-answer canaries (`GATEWAY_CANARY_FILE`, `GATEWAY_CANARY_EVERY`): after a request a public node completed, now and then the same node gets a prompt from the operator's pool; an answer without any expected text is a strike against its record.
- Duplicate checks (`GATEWAY_DUPLICATE_SHARE`, `GATEWAY_DUPLICATE_MIN_SIMILARITY`): a share of temperature-0 answers from public nodes are re-run on a trusted or private node and compared; a low word overlap is a strike.
- Metric `p2p_gateway_output_checks_total`. Both need `GATEWAY_REPUTATION=on`. See [features/node-output-checks.md](features/node-output-checks.md).

### Security
- See SECURITY-LOG 2026-11-23 (Gateway output checks of public nodes).

## 2026-11-23 - Gateway: reputation of public nodes (rank 9a)

### Added
- `GATEWAY_REPUTATION` (off by default): the Go gateway scores public-level nodes by their record (completed requests, failures, and strikes from its own checks), gives new nodes little traffic until they have one (slow start), and quarantines a node whose record falls below `GATEWAY_REPUTATION_QUARANTINE` until an admin clears it. Old behaviour fades with `GATEWAY_REPUTATION_HALF_LIFE_DAYS`; `GATEWAY_REPUTATION_FILE` keeps the records across restarts. Status and explain show the score; metric `p2p_gateway_reputation_quarantines_total`. See [features/node-reputation.md](features/node-reputation.md).

### Security
- See SECURITY-LOG 2026-11-23 (Gateway reputation of public nodes).

## 2026-11-23 - Reach 5b: per-link stats on the Connectivity page

### Added
- Desktop Connectivity page: a **Links** table under the node's panel, one row per gateway reached: path, round trip, bytes sent and received, direct, relayed and failed connections, since when, and the last upgrade attempt (`AgentStatus.links`, `LinkStats` in `P2P-AI-Desktop/core/src/connectivity.rs`).
- Go direct-path connections report their round trip (`RTT()`): QUIC's smoothed RTT, or the TCP connect time for the phase 4b path.

### Changed
- `p2preach dial` connection lines end with `rtt_ms=<n>` (after `path=`) and `gateway=<id>`; failed lines end with `gateway=<id>`. The Python node's dialer adds `gateway=<id>` to its lines. Older readers of these lines still match.
- `scripts/punch_nat_e2e.py` checks the new fields on the direct connection's line.

### Security
- See SECURITY-LOG 2026-11-23 (Reach 5b per-link stats).

## 2026-11-23 - Reach: IPv6 direct path

### Added
- The punch candidates of both agents include up to 2 of the host's global IPv6 addresses when the UDP socket is dual-stack (the default `--punch-bind :0`), so two IPv6 hosts get a direct QUIC path through their routers' stateful firewalls, with no NAT and no relay (`interfaceCands` in `internal/reach/punch.go`).
- `scripts/punch_nat_e2e.py --scenario ipv6` with the TEST ONLY overlay `deploy/compose.punch-ipv6.yml` (dual-stack test networks with RFC 3849 prefixes, IPv6 home-router firewalls, IPv4 UDP dropped at NAT B).

### Changed
- The gateway agent accepts a punch request with at most one public address per family (was: one in all), and the same-NAT rule for LAN candidates compares public IPv4 addresses only.

### Security
- See SECURITY-LOG 2026-11-23 (Reach IPv6 direct path).

## 2026-11-23 - Reach phase 4b: direct path over TCP (router-mapped)

### Added
- `p2preach serve --punch-tcp` (opt-in, needs `--punch`): the gateway agent also listens for TLS 1.3 over TCP on its punch socket's port number, with the same pinned certificate, 2-byte port header and `--forward` map as QUIC (ALPN `p2preach-tcp/1`). With `--portmap` that TCP port is mapped on the router too (PCP protocol 6 or NAT-PMP opcode 2), as a second lease deleted on stop. When the router gives it its own external port, that address joins the signed candidates.
- The Go dialer (`p2preach dial`, `reach.Dialer`) tries TLS over TCP to the signed candidates at the same time as QUIC and keeps the first verified handshake, so a dialer whose network blocks UDP gets a direct path (`path=tcp`) instead of the relay. No wire change: older relays, rendezvous services, agents and dialers work unchanged.
- Desktop Connectivity page: the node side's path can be "Direct (TLS over TCP)"; TCP streams count as direct connections; the TCP mapping is shown; unknown `path=` values are ignored.
- `scripts/punch_nat_e2e.py --scenario portmap-tcp` with the TEST ONLY overlay `deploy/compose.punch-portmap-tcp.yml` (router B drops all UDP).

### Changed
- `reach portmap` log lines carry `transport=udp|tcp`; `reach dial kind=punch ... outcome=ok` carries `path=quic|tcp`.

### Security
- See SECURITY-LOG 2026-11-23 (Reach phase 4b).

## 2026-11-23 - C++ node: TLS on Windows

### Added
- The C++ node's Windows/MinGW build has https, mTLS and pins when CMake finds a static OpenSSL >= 3.0 (MSYS2 `mingw-w64-x86_64-openssl`); TLS is then on by default. OpenSSL is linked statically, and `crypt32` is linked for the Windows certificate store check.

### Fixed
- `scripts/tracing_e2e.py` on Windows: the gateway build is named `gateway.exe`, the gateway gets `SystemRoot`, `TEMP` and `TMP`, and dual-stack listener names (`:::port`) count as wildcard binds.

### Tests
- PC runs [2026-11-23_050728Z_security_2f057d8](../HistoryTest/runs/2026-11-23_050728Z_security_2f057d8/RUN.md) (fail: test-harness faults, fixed) and [2026-11-23_051732Z_security_3a1e4e0](../HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0/RUN.md) (pass): Go federation and tracing tests, `tracing_e2e.py` 16/16, C++ 158/158 with TLS on Windows, web unit 156/156, the scanner signature check.

## 2026-11-23 - CI scanner downloads: trivy signature check

### Changed
- `scripts/ci-install-scanners.sh` checks trivy's Sigstore bundle with a hash-pinned cosign 3.1.3 (exact release-workflow identity for the pinned tag) after the SHA-256 check. gitleaks has no published signature and stays hash-pinned.

### Security
- See SECURITY-LOG 2026-11-23 (CI scanner downloads).

## 2026-11-23 - Tracing follow-ups: federation members, website trace context, viewer bound

### Added
- Federation (Go gateway): a hub announces `trace_v1`; a member that sees it sends `trace_context: true` in its record, and the hub adds its `node.attempt` span's `traceparent` to `fed_infer`. The member records its own `federation.request` trace (its own sampling) with a span link to the hub's attempt; its node attempts are children of it. OTLP export carries span links (`tracing.go`).
- Website: every chat completion relayed to the gateway carries a fresh W3C `traceparent` (`src/lib/tracecontext.ts`, CSPRNG ids), and the job's logs show `trace <id>`. `WEB_TRACING_SAMPLE` (0..1, default 1) sets the sampled flag. A gateway uses it only with `GATEWAY_TRACING_TRUST_PARENT=true`.
- Volunteer trace viewer: `deploy/volunteer/tracing/jaeger.yaml` (mounted read-only, `--config`) keeps at most `TRACES_MAX_TRACES` traces (default 20000) and opens only OTLP/HTTP and the viewer.

### Changed
- `scripts/tracing_e2e.py` starts Jaeger with that configuration and checks the listeners and the trace bound.

### Security
- See SECURITY-LOG 2026-11-23 (tracing follow-ups).

## 2026-11-23 - Gateway replicas phase 2: the replica relay

### Added
- `GATEWAY_REPLICA_RELAY` (Go gateway, `shared_relay.go`): with Redis shared by several replicas, every replica routes the nodes attached to the other replicas. Each replica advertises its routed nodes in Redis every 2 s; a job for another replica's node goes to that replica's Redis queue as a signed forward request, runs there as usual, and comes back as signed, numbered records on the caller's answer stream. Chat only; the node keeps one home replica ([features/gateway-replicas.md](features/gateway-replicas.md#31-phase-2-as-built-the-replica-relay-2026-11-23)).
- An API-only replica (no `GATEWAY_NODE_LISTEN`) with the relay loads the deployment's existing node key file and checks it against the shared public key at start.

### Security
- See SECURITY-LOG 2026-11-23 (replica relay).

### Tests
- `shared_relay_test.go`. PC runs [2026-11-23_043900Z_gateway_53fa5d8](../HistoryTest/runs/2026-11-23_043900Z_gateway_53fa5d8/RUN.md) (fail, admin settings list) and [2026-11-23_044400Z_gateway_9a5fc47](../HistoryTest/runs/2026-11-23_044400Z_gateway_9a5fc47/RUN.md) (pass, full module plus real Redis).

## 2026-11-23 - The desktop app carries its setup files; the all-in-one is the default; Go nodes only (ADR-034)

Volunteers no longer find or type a `deploy/volunteer` folder: the app writes its own copy to `%APPDATA%\P2P-AI` or `~/.p2p-ai` (or a folder chosen with **Choose folder**) and keeps keys, certificates and settings there across updates. Guide: [features/bundled-setup.md](features/bundled-setup.md).

### Added
- `P2P-AI-Desktop/core/src/bundle.rs` and `core/build.rs`: the files on `core/setup-bundle.list` ([list](files/setup-bundle-list.md)) are embedded and written to the data folder; edited files are kept as `<file>.local-<id>`, setup's own files are never touched.
- `scripts/setup_bundle.py update|check` ([command](commands/setup-bundle.md)); the local CI `desktop` check runs `check` and the core crate's tests.
- Shell commands `setup_folder_info`, `prepare_setup`, `pick_folder` (system folder dialog via `rfd` 0.15.4), `virt_check`, `virt_fix`.
- Setup page: **Setup folder** panel (Choose folder, Use default, setup files version, source-checkout option) and **Windows VM: turn on virtualization** with per-OS steps and **Do it for me** buttons (`core/src/virt.rs`).
- `setup.sh --windows-auto`: the VM when this computer can run it, otherwise `setup: windows-skipped: <code>` and setup goes on; `P2P_WINDOWS_AUTO` in `.env` ([command](commands/volunteer-setup.md), [configuration](configuration/volunteer-compose.md)).
- `setup.sh --images auto|pull|build` and `deploy/volunteer/images.lock` ([file](files/images-lock.md)): pull digest-pinned images, else build from the bundled sources. The lock is empty while releases are paused.
- `options.json` key `recommended` ([format](files/volunteer-options.md)): the app preselects the Desktop Commander Linux image, docs-only web with the Playwright browser, and the Windows VM with Git, Python, Node.js and PowerShell.
- [ADR-034](DECISIONS.md#adr-034--go-nodes-only-in-setups-deprecate-the-python-typescript-rust-and-c-nodes-keep-their-code) and `DEPRECATED.md` in the Python, TypeScript, Rust and C++ node folders.

### Changed
- The `windows` option sends `--windows-auto` (`--windows` stays for scripts and still stops without KVM). Setup checks Docker's memory for the VM before building its image.
- `deploy/peer-node/setup.sh --lang` / `setup.ps1 -Lang`: only `go` unless `P2P_ALLOW_DEPRECATED_NODE=1` ([command](commands/peer-node-setup.md)).

### Fixed
- Windows: no `unused_mut` warning in `bundle.rs`, and the setup folder is shown as `deploy\volunteer` instead of a mixed `deploy/volunteer` (found by the PC run).

### Tests
- Cloud: [core 129 passed, 12 ignored (live tests)](../HistoryTest/runs/2026-11-23_095909Z_desktop-bundle_14259fc/RUN.md), [Tauri shell fmt, clippy, tests](../HistoryTest/runs/2026-11-23_095914Z_desktop-shell_14259fc/RUN.md), [view 20 passed and build](../HistoryTest/runs/2026-11-23_095930Z_desktop-view_14259fc/RUN.md), [options list, bundle list, peer-node 26 passed](../HistoryTest/runs/2026-11-23_095932Z_volunteer-options_14259fc/RUN.md), [OSV for rfd and windows-sys: no advisories](../HistoryTest/runs/2026-11-23_095951Z_dependency-scan_14259fc/RUN.md).
- Cloud live run of the extracted setup: [invalid, Docker Hub 429](../HistoryTest/runs/2026-11-23_095950Z_desktop-bundle-live_14259fc/RUN.md).
- Windows PC: [first run, partial (found the two fixes above)](../HistoryTest/runs/2026-11-23_101253Z_desktop-bundle-pc_b043ee2/RUN.md), [core tests and the live setup with Docker Desktop pass, `windows-skipped: kvm-missing`](../HistoryTest/runs/2026-11-23_103000Z_desktop-bundle-pc_0d57332/RUN.md), [Tauri shell and Windows release build pass](../HistoryTest/runs/2026-11-23_103817Z_desktop-bundle-pc_0d57332/RUN.md).

## 2026-11-23 - The volunteer stack runs on a Hyper-V podman machine (container engines W4)

### Fixed
- 20 Dockerfiles: the APT snapshot installer is bind-mounted from a one-file `scratch` stage (`apt-installer`) instead of from the build context. Podman machines with SELinux enforcing (the Windows Hyper-V machine) refused the old mount (`cannot open /tmp/apt-install-pinned.sh: Permission denied`). Works on Docker and Podman; the script is still never part of an image ([files/os-package-pinning.md](files/os-package-pinning.md)).
- `deploy/Dockerfile.stuns`: the Go image names its registry (`docker.io/library/golang`, rule D9).
- `deploy/volunteer/compose*.yml`: every mount of the socket volumes carries `z` (shared SELinux label). With SELinux enforcing, the tmpfs took the first container's private label and the sandbox runner failed with `bind: permission denied`. Ignored where SELinux is off.

### Changed
- [features/container-engines.md](features/container-engines.md): Hyper-V podman machine on Windows: what works (rootless, cgroup v2 with all controllers), admin needed for machine start/stop, only the user folder shared into the VM, Docker Desktop blocked while it runs; troubleshooting rows.

### Tests
- [PC, Hyper-V machine](../HistoryTest/runs/2026-11-23_072914Z_container-engine_671afd5/RUN.md): fail, 2 runs; found the drive-sharing and SELinux blockers. [Stage mount on both engines](../HistoryTest/runs/2026-11-23_072916Z_container-engine_e8e3aa2/RUN.md): partial, the changed step passes on Docker and Podman; [PC, Hyper-V machine, runs 3-4](../HistoryTest/runs/2026-11-23_111502Z_container-engine_8450e14/RUN.md): **pass**, setup rc 0, all services healthy, both isolation probes 26/26, limits enforced.

## 2026-11-23 - Test scripts run on Docker or Podman (container engines W5)

### Added
- `scripts/container-engine.sh`: sourced helper for the shell test scripts. It picks the engine from `P2P_CONTAINER_ENGINE` like `container_engine.py` (Docker first in `auto`), runs `docker` as `podman` on Podman, and has helpers for the default network, a network's gateway and the internal-network check. Page: [commands/container-engine-sh.md](commands/container-engine-sh.md).
- `container_engine.tmpfs_owner()`: the tmpfs owner option per engine (`uid=`/`gid=` on Docker, `U` on Podman).

### Changed
- 13 Python e2e scripts and 10 shell test scripts follow the engine setting instead of calling `docker` directly (list in [features/container-engines.md](features/container-engines.md)).

### Fixed
- `site-image-smoke.sh`: on Podman the admin routes are allowed from Podman's bridge (`10.88.0.0/16`); before, two checks got 404.
- `sandbox-session-e2e.sh` and the Python runner e2es: tmpfs mounts no longer use `uid=`/`gid=` on Podman, which refuses them.
- `shell_session_stack_e2e.py`: the throw-away key gets 20 requests a second. With the default 5 it failed 6 of 16 checks on Docker and Podman alike (rate limited).

### Tests
- [Unit](../HistoryTest/runs/2026-11-23_031605Z_container-engine_82ee42d/RUN.md): 121 passed, 1 skipped. [Scripts on both engines](../HistoryTest/runs/2026-11-23_031636Z_container-engine_82ee42d/RUN.md): partial, five scripts pass on Podman 4.9.3 and Docker 29.10; one Docker flake in the sandbox session e2e; four scripts only syntax checked.

## 2026-11-23 - Plan: Nexus Engine models in P2P-AI (ADR-033, accepted)

### Added
- [features/nexus-engine-integration-design.md](features/nexus-engine-integration-design.md): design for serving Nexus Engine models beside Ollama models (a Go node `backend` setting, proxy first, native runtime after a parity gate), a P2P-AI profile inside Nexus Engine, which Nexus developer APIs may pass the gateway, gateway-run tool loops over volunteers' Docker toolkits across networks, OS-named tools (`linux.filesystem.read_file`, shown as `linux:filesystem`) with one copy per OS, a tool share connector for coding agents, threat model, phases N0-N10 and choices N1-N8. Nothing is built.
- [DECISIONS.md ADR-033](DECISIONS.md#adr-033--nexus-engine-models-join-p2p-ai-as-a-node-backend-tool-loops-stay-on-the-gateway-os-named-toolkits) (accepted the same day: N1 both backends with the native runtime experimental, N3/N4 gateway loop with own-machine opt-in, N5 all three sharing ways, N2 and N6-N8 as recommended).

### Tests
- Docs checks: [first run fail](../HistoryTest/runs/2026-11-23_093725Z_docs_1b683da/RUN.md) (3 web routes already undocumented on main, not from this change), [second run invalid](../HistoryTest/runs/2026-11-23_093751Z_docs_1b683da/RUN.md) (harness bug), [third run pass](../HistoryTest/runs/2026-11-23_093802Z_docs_1b683da/RUN.md).
## 2026-11-23 - Resident split head: the first GPU keeps its layers loaded between requests

Every answer of a split model used to reload the head's layers: about a minute per answer for a 32B model on the maintainer PC. The head now stays loaded. Guide: [features/split-sessions.md](features/split-sessions.md).

### Added
- `p2p_stage_head --mode serve [--layers BEGIN:END]` ([command](commands/p2p-stage-head.md#serve-protocol---mode-serve)): loads its layers once (at start with `--layers`), then answers one request after another from stdin in a bounded line protocol. Every request's plan is authorized like a one-shot plan and must assign the loaded layers.
- p2pshard `head.mode` (`resident` by default, or `per_request`), `head.layers` and `head.load_timeout_s` ([configuration](configuration/p2pshard.md)). With `head.layers`, the layers load before the node registers. A head that fails, hangs past `run_timeout_s` or breaks the protocol is stopped, and the next request starts a fresh one.

### Changed
- `p2psplit run` writes `mode: resident` and the head's layer range, so the desktop app's split model loads both GPUs once at Start.
- `split_helper_e2e.py` checks that the head stayed resident. `split_session_e2e.py` waits briefly for the tail's session line, because a resident head answers before the tail logs the closed connection.

### Tests
- Helper e2e, native, 0.5B on CPU: 10 of 10, answers 0.4 s instead of about 2 s ([run](../HistoryTest/runs/2026-11-23_082354Z_split-helper_4e1fb82/RUN.md)).
- Gateway-path e2e with the default resident head: 11 of 11, second answer 0.3 s ([run](../HistoryTest/runs/2026-11-23_082354Z_split-sessions_4e1fb82/RUN.md)).
- C++ test_mtls 358/0, ctest 19/19, Windows cross-build; Go 31 pass with race checks; Windows and macOS vet ([run](../HistoryTest/runs/2026-11-23_082354Z_sharded_4e1fb82/RUN.md)).
- Maintainer PC, both GPUs: 32B second answer 1.2 s instead of about 55 s through the gateway, and 2.5 s through the Docker Desktop helper path. 0.5B and 32B pass on both paths, test_mtls 353/0, Go 29 pass on Windows ([run](../HistoryTest/runs/2026-11-23_083000Z_split-sessions_0b11c66/RUN.md)).

### Fixed
- p2pshard's lazy-mode start line no longer shows layers `0:0` as if they were loaded.
## 2026-11-23 - git_commit (checkpoint and patch) and gateway replicas phase 1

### Added
- `git_commit` (new toolkit `commit` 0.2.0, gateway kind, write class): saves the agent's work with a commit message. The workspace copy's changes come back as the project's next version (the delta collection) and that version is kept as a named **checkpoint** (a snapshot with `kind: checkpoint`, the message and the previous checkpoint). Mode `patch` also returns a `git format-patch` style patch of the change, which `git am` takes; it can be downloaded again at `GET /v1/projects/{id}/checkpoints/{checkpoint id}/patch` (viewer). The first `git_commit` of a project first keeps the project as it was as a "Starting point" checkpoint. Offered only where workspace sync is on ([features/git-commit-tool.md](features/git-commit-tool.md)).
- Gateway replicas phase 1 (`shared_nodes.go`): with `GATEWAY_REDIS_URL`, node approvals live in Redis, so an approval or revocation on one replica holds on every replica within about 2 s; all replicas must use the same node signing key (checked at start). Phase 2 (any replica serving the node port) is not built ([features/gateway-replicas.md](features/gateway-replicas.md)).

### Changed
- Snapshots carry `kind`, `message` and `prev` (empty for ordinary snapshots). The delta collection signals when it ends, so `git_commit` can wait for it.

### Security
- See SECURITY-LOG 2026-11-23 (git_commit; shared node approvals).

### Tests
- PC (Windows) full Go gateway suite: see [features/git-commit-tool.md](features/git-commit-tool.md#8-test-evidence). Cloud full run with a real Redis for phase 1: [2026-11-23_034334Z_gateway_11b3f9b](../HistoryTest/runs/2026-11-23_034334Z_gateway_11b3f9b/RUN.md).

## 2026-11-23 - Agent tools: rerun_failures and format_check (ADR-019 T4)

### Added
- `rerun_failures` (toolkit `exec-sandbox` 0.4.0): runs only the tests `run_tests` reported as failed, verbosely, for pytest, unittest, go and cargo; same `structured.tests` answer, same approval as `run_tests` ([features/sandbox-workspace-tools.md](features/sandbox-workspace-tools.md#exec-sandbox-040-rerun_failures-2026-11-23-adr-019-t4)).
- `format_check` (toolkit `quality` 0.2.0): which lines `gofmt`, `rustfmt`, `clang-format` (with the project's own `.clang-format` only) or a whitespace check would change, as file and line findings; changes no file; read class like `diagnostics` ([features/quality-toolkit.md](features/quality-toolkit.md)).
- `deploy/smoke_toolkits.py` runs every `format_check` checker through the real runner and checks that `rerun_failures` refuses an option as a name.

### Changed
- Bundle `review` 0.2.0 includes `format_check`. Small models get an example call for both tools.

### Fixed
- `format_check` rust checker on Windows: rustfmt names files as extended paths (`\\?\C:\...`), which made the checker program stop with a path error; the prefix is dropped and resolved paths are compared (found by the PC local-ci run of PR 626).

### Security
- The shared file walk of `diagnostics` and `format_check` passes a file name that starts with `-` as `./name`, so no checker program reads it as an option (CWE-88). See SECURITY-LOG 2026-11-23.

### Tests
- Gateway suite with `-race` [2026-11-23_032941Z_gateway_856530f](../HistoryTest/runs/2026-11-23_032941Z_gateway_856530f/RUN.md) (fail, one bundle count test), re-run [2026-11-23_033343Z_gateway_06b9c7f](../HistoryTest/runs/2026-11-23_033343Z_gateway_06b9c7f/RUN.md) (pass); real runner code [2026-11-23_033522Z_toolkits_06b9c7f](../HistoryTest/runs/2026-11-23_033522Z_toolkits_06b9c7f/RUN.md) (pass).

## 2026-11-23 - Universal accounts A3: desktop app sign-in

### Added
- Desktop app **Account** page ([features/desktop-account-sign-in.md](features/desktop-account-sign-in.md)): sign in with a P2P-AI account in the system browser (RFC 8252 loopback redirect, PKCE S256, client `p2p-desktop`). The refresh token is kept in the OS keychain. The page shows the profile, a password change (also for an operator's one-time password) and where the account is signed in, with End. Sign-out revokes at the account service. On a gateway computer, **Use for my gateway** fills Setup's `accounts-homes` option from the home's `/v1/keys`, and **Check my gateway** asks the running gateway with an account token.
- `P2P-AI-Desktop/core/src/account.rs` and the live test `core/tests/account_live.rs` against the real `cmd/p2p-accounts`; shell `src-tauri/src/account_cmds.rs` with ten commands.
- User guide section 1.7 (Account).

### Changed
- `core/src/admin.rs`: the stack's TLS client is shared (`stack_client`, `read_env`) by the admin API and the account check.
- Desktop shell depends on `keyring` 4.2.0 (same as the IDE); core names `getrandom` 0.2.17 directly (already locked).

### Security
- See SECURITY-LOG 2026-11-23: keychain-only refresh token, loopback listener limits, rotation under one lock; accepted risk for keyring's unmaintained zbus 5 crates on Linux.

### Tests
- Core [2026-11-23_031537Z_desktop_32f7a22](../HistoryTest/runs/2026-11-23_031537Z_desktop_32f7a22/RUN.md); live sign-in [2026-11-23_031721Z_desktop_32f7a22](../HistoryTest/runs/2026-11-23_031721Z_desktop_32f7a22/RUN.md) (an earlier recording that ran nothing is kept as invalid: [2026-11-23_031541Z_desktop_32f7a22](../HistoryTest/runs/2026-11-23_031541Z_desktop_32f7a22/RUN.md)); shell [2026-11-23_031541Z_desktop_32f7a22-2](../HistoryTest/runs/2026-11-23_031541Z_desktop_32f7a22-2/RUN.md); view and UI smoke 72/72 [2026-11-23_031734Z_desktop_32f7a22](../HistoryTest/runs/2026-11-23_031734Z_desktop_32f7a22/RUN.md); OSV check [2026-11-23_031200Z_desktop_32f7a22](../HistoryTest/runs/2026-11-23_031200Z_desktop_32f7a22/RUN.md).

## 2026-11-23 - TandemForge signs in with a P2P-AI account (ADR-030 A3): end-to-end check

### Added
- `scripts/tandemforge_accounts_e2e.mjs` ([commands/tandemforge-accounts-e2e.md](commands/tandemforge-accounts-e2e.md)): TandemForge's new account sign-in, checked through its UI with the real account service and Go gateway in Chromium (23 checks).

### Tests
- TandemForge 2afa99f (branch `claude/project-thread-w0i40c`): [Python tests 1020 passed](../HistoryTest/runs/2026-11-23_033504Z_tandemforge-python_2afa99f/RUN.md), [static checks](../HistoryTest/runs/2026-11-23_033736Z_tandemforge-static_2afa99f/RUN.md), [real end to end 23 of 23](../HistoryTest/runs/2026-11-23_033802Z_tandemforge-accounts-e2e_2afa99f/RUN.md). The IDE's sign-in is in P2P-AI-IDE PR 27, with its own HistoryTest runs.
- TandemForge 261eb38 (same PR): embedded node synced to c78b9fd with the master gateway opt-out switch: [Python tests 1022 passed](../HistoryTest/runs/2026-11-23_034330Z_tandemforge-python_261eb38/RUN.md), [node page switch 4 of 4](../HistoryTest/runs/2026-11-23_034534Z_tandemforge-node-ui_261eb38/RUN.md).
- TandemForge Windows mission-check sandbox and model-speed benchmark (same PR), four rounds on the Windows PC: check sandbox [round 1 fail](../HistoryTest/runs/2026-11-23_042904Z_tandemforge-check-sandbox-win_ee29473/RUN.md), [round 2 pass 67](../HistoryTest/runs/2026-11-23_050838Z_tandemforge-check-sandbox-win_71c73b3/RUN.md), [round 3 pass 68](../HistoryTest/runs/2026-11-23_053226Z_tandemforge-check-sandbox-win_86ee9fe/RUN.md); whole Python suite [931/23 fail](../HistoryTest/runs/2026-11-23_043254Z_tandemforge-python-win_ee29473/RUN.md), [936/18 fail](../HistoryTest/runs/2026-11-23_051208Z_tandemforge-python-win_71c73b3/RUN.md), [954/1 fail](../HistoryTest/runs/2026-11-23_053508Z_tandemforge-python-win_86ee9fe/RUN.md), [the last one re-run 2/2](../HistoryTest/runs/2026-11-23_054339Z_tandemforge-python-win_005c455/RUN.md); model speed [round 1 invalid (prompt cache)](../HistoryTest/runs/2026-11-23_050209Z_tandemforge-model-bench_ee29473/RUN.md), [round 2](../HistoryTest/runs/2026-11-23_052816Z_tandemforge-model-bench_71c73b3/RUN.md).
## 2026-11-23 - Split a big model across this computer's GPUs from the desktop app (S5)

The desktop app's "Split a big model across my GPUs" checkbox (`setup.sh --split-model`) now works end to end: setup prepares a split helper once, and while the app is open it keeps the two native stages running on this computer's GPUs. The gateway in Docker serves the split model like any other. Guide: [features/split-sessions.md, From the desktop app](features/split-sessions.md).

### Added
- `p2psplit` ([command](commands/p2psplit.md)), a new Go program in `P2P-AI-Nodes/Go`. `init` reads the GGUF, picks the split (70 % head by default), issues a name-constrained CA and the stage certificates, and writes the owner-only `split/` folder and the public `split-gateway/` folder. `run` checks the gateway's plan key and id, then starts and supervises the tail stage and the p2pshard head node. `check` validates the state.
- `deploy/volunteer/compose.split.yml` ([configuration](configuration/volunteer-compose.md)): the gateway's plan key, the pipelines file and the helper's CA.
- `setup.sh --split-model`, `--split-model-file`, `--split-at`, `--split-gpus`, `--split-backend` ([command](commands/volunteer-setup.md)); a `split` group in `options.json`.
- Desktop app: a split model panel on the Models page with Start (asks first), Stop, the model's numbers and the last log lines. The app stops the helper when it exits.
- `scripts/split_helper_e2e.py` ([command](commands/split-helper-e2e.md)), native and compose modes.
- `p2p_stage_worker` and `p2p_stage_head --max-model-bytes` (1 MiB to 4 TiB, default 8 GiB). p2pshard and `split_session_e2e.py` pass the file size for models over 8 GiB.

### Fixed
- Windows: the stage programs and p2pshard refused owner-only files whose DACL also holds OWNER RIGHTS (S-1-3-4), which Windows adds in user folders. It is accepted now when the file's owner is this account, SYSTEM or Administrators ([stage-worker-files.md](files/stage-worker-files.md#windows)). Permission errors now print the icacls or chmod command that fixes them.
- A 32B model (19 GB) was refused by the fixed 8 GiB model-file cap.
- `stage_worker_pubkey.cmake` expects the Windows refusal wording on Windows.

### Tests
- Helper end to end, native, Qwen2.5-0.5B: 9 of 9 ([run](../HistoryTest/runs/2026-11-23_065859Z_split-helper_73f55e5/RUN.md)).
- Go splitlocal and shard: 24 of 24, Windows and macOS vet ([run](../HistoryTest/runs/2026-11-23_065901Z_split-helper_73f55e5/RUN.md)).
- C++: test_mtls 326/0, ctest 19/19, clean Windows cross-build of 17 programs ([run](../HistoryTest/runs/2026-11-23_065901Z_sharded_73f55e5/RUN.md)).
- Desktop UI smoke, light and dark, with the split panel: 74 of 74 ([run](../HistoryTest/runs/2026-11-23_070513Z_desktop_c89214f/RUN.md)).
- Maintainer PC at d6d61cd2, which found the two faults fixed above: partial ([run](../HistoryTest/runs/2026-11-23_065913Z_split-sessions_d6d61cd/RUN.md)).
- Maintainer PC at 1a085e5f, both GPUs: 0.5B split 12 and 32B split 46 each 11 of 11 with no workaround, test_mtls 321/0, Go 22 pass. The one ctest failure was the test expecting the POSIX wording on Windows (fixed). ([run](../HistoryTest/runs/2026-11-23_070000Z_split-sessions_1a085e5/RUN.md)).
- Maintainer PC at ad50b30f, the whole desktop path in Docker Desktop on both GPUs: setup.sh --split-model plus the helper e2e in compose mode, 6 of 6 for 0.5B and 6 of 6 for 32B ([run](../HistoryTest/runs/2026-11-23_073500Z_split-helper_ad50b30/RUN.md)).

## 2026-11-23 - Split sessions started by the gateway (S5), and native Windows stage programs

A split model can now be used like any other model: a client asks the gateway, the gateway signs a fresh single-use plan for each request and sends it to the head node, and the head runs the first layers while the tail runs the rest. Guide: [features/split-sessions.md](features/split-sessions.md).

### Added
- Go gateway: `GATEWAY_SHARDED_PIPELINES_FILE` ([configuration](configuration/gateway-sharded-pipelines.md)). The file lists split models: head node, digest, layer count, stages and plan lifetime. A request for one of those models goes only to its head node, with a signed plan in the `X-P2P-Plan` header. Every issued plan is audit-logged. The setting is also in the admin config schema and in `SPEC.md`.
- `p2pshard` ([command](commands/p2pshard.md), [configuration](configuration/p2pshard.md)), a new Go program in `P2P-AI-Nodes/Go`. It registers as a `distributed` node, verifies the gateway's signed requests, runs `p2p_stage_head` once per request and answers in Ollama format, streamed or not.
- `p2p_stage_head --prompt-format chatml`: chat turns as `ROLE<TAB>BASE64` lines. The ChatML markers are inserted by token id.
- `scripts/split_session_e2e.py` ([command](commands/split-session-e2e.md)): the whole path on one host with real binaries and a real model, on Linux or Windows.
- C++ `secure_file` module: one place that reads the seed, trust, plan and prompt files on POSIX and Windows.

### Changed
- The C++ mTLS transport, `p2p_stage_worker`, `p2p_stage_head`, `test_mtls` and `fuzz_text` now build and run on Windows (Winsock; DACL checks instead of mode bits, [stage-worker-files.md](files/stage-worker-files.md#windows)). They also compile against OpenSSL 4.x: `SSL_set1_ipaddr` and `ASN1_STRING_get_length` are used where the old calls are deprecated.
- `MtlsTransport::connect` waits with `poll` instead of `select`.

### Tests
- Cloud, Linux CPU, Qwen2.5-0.5B split 12:24 through the real gateway: 11 of 11 checks ([run](../HistoryTest/runs/2026-11-23_044252Z_split-sessions_d6d61cd/RUN.md)).
- p2pshard 16 and gateway pipeline/schema 6 unit tests, plus the full gateway suite ([run](../HistoryTest/runs/2026-11-23_044252Z_split-sessions_d6d61cd-2/RUN.md)).
- C++ on Linux: test_mtls 317/0, test_sharded 141/0, ctest 19/19 ([run](../HistoryTest/runs/2026-11-23_044252Z_sharded_d6d61cd/RUN.md)). Windows cross-build of all 17 programs ([run](../HistoryTest/runs/2026-11-23_044252Z_sharded_d6d61cd-2/RUN.md)).

## 2026-11-23 - Sharded runtime on two real GPUs: 32B split and Qwen3 MoE

The PC runs from the sharded GPU plan (S2 and the real MoE check), single host as Pheonix chose. Guide: [sharded-inference.md, GPU stages](../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md#gpu-stages).

### Tests
- Windows Vulkan build on the PC (MSYS2), test_inference 54 of 54 ([run](../HistoryTest/runs/2026-11-23_033300Z_sharded_901474c/RUN.md)).
- Qwen2.5-0.5B split 12:12, head on the RX 7900 XT, tail on the RX 580: equals single-node llama.cpp ([run](../HistoryTest/runs/2026-11-23_034600Z_sharded_901474c/RUN.md)).
- Qwen2.5-32B Q4_K_M (fits on neither card): split 42:22 refused by the free-memory check before allocating ([run](../HistoryTest/runs/2026-11-23_034800Z_sharded_901474c/RUN.md)); split 46:18 runs at 4.92 tokens/s with every weight on the GPUs ([run](../HistoryTest/runs/2026-11-23_035000Z_sharded_901474c/RUN.md)).
- qwen3-coder:30b (Qwen3 MoE, Ollama's own file) split 36:12: the same 12 tokens as single-node llama.cpp, 3.80 tokens/s ([run](../HistoryTest/runs/2026-11-23_035300Z_sharded_901474c/RUN.md)). This closes the open item about the quantized MoE fixtures' drift.

### Changed
- CPP TODO: GPU stages done on real GPUs; the MoE drift item closed; open items now the 1-vs-2-GPU benchmark, two machines and ROCm/CUDA stage builds.
- PC build notes: the MSYS2 package list also needs `mingw-w64-x86_64-spirv-headers`.

## 2026-11-23 - Desktop app: the master's signed P2P-AI-Stuns list (ADR-032 phase 5)

### Added
- Desktop core `master_list`: fetches the master registry's `GET /v1/stuns` and verifies it the way the registry's `verifyMasterList` does: a root-signed online key certificate, the online key's signature over the list, its kind and its one-hour window, with a strict JSON parse and canonical JSON identical to the protocol's. Entries are shape-checked. Nothing is fetched when the setup opted out (`P2P_MASTER=off`) or when neither the release nor `.env` (`P2P_MASTER_REGISTRY_URL`, `P2P_MASTER_ROOT_KEYS`) names a registry and a root key, which is the default until the master is live.
- Shell command `master_stuns(dir)`. Connectivity page: the P2P-AI-Stuns row lists the verified servers (Project or Volunteer), or why there are none. Setup page: **Use P2P-AI-Stuns** beside **Use TandemForge template** fills in up to four listed servers.
- Tests: vectors signed by the registry's own code (`core/tests/master_list_vectors.rs`, `tests/data/master/`), a live test against a running registry (`core/tests/master_stuns_live.rs`, ignored by default) and UI smoke checks. [run](../HistoryTest/runs/2026-11-23_031548Z_desktop-stuns_fb48f8e/RUN.md) (cloud, 0 failed).

## 2026-11-23 - Files and history page checked on the PC with a real agent run

### Added
- `P2P-AI-Desktop/core/tests/file_history_live.rs` (ignored by default): reads a real node's `/changes` answers from `P2P_LIVE_FILES_DIR` with the app's own parsers and checks that every kind is read, newest first, with lines counted.

### Tests
- PC, Docker Desktop, main 901474c0, `setup.sh --role both --ollama host --models qwen2.5-coder:7b --dev-tools`: a real agent run edited `notes.md`, made `docs/`, wrote `docs/README.md` and `src/util.py` (each write approved by the throw-away test driver), then direct calls moved, created and deleted files. The node recorded 8 entries, read the way the app reads them; a bad copy id answered 400; the live test passed. Run: [PC Files and history](../HistoryTest/runs/2026-11-23_032033Z_desktop_901474c/RUN.md).

## 2026-11-22 - Podman on Windows (PC run): two fixes, and setup refuses a rootless Podman that cannot set resource limits

### Fixed
- `deploy/volunteer/setup.sh` on a podman machine (Windows, macOS): the certificate helpers no longer pass `--user` with this computer's uid. Git Bash's uid (such as 197609) cannot be mapped by the VM ("doesn't map UID 197609"); the helpers keep the image's own non-root user there.
- Same: the shared host drive has no Linux modes (every file reads 0777, `chmod` is refused), so the step that opens the gateway key to the gateway accepts a key that is already readable instead of stopping.

- `P2P-AI-Desktop/app/src-tauri/THIRD-PARTY-NOTICES.txt` regenerated: `Cargo.lock` on `main` had moved to `url` 2.5.9 and `form_urlencoded` 1.2.3 without it, so `release_app.py build` stopped at its licence gate (PC build 2026-11-22, [run](../HistoryTest/runs/2026-11-22_205112Z_release-app_680f313/RUN.md); with it regenerated, the real Linux build passed in 2 min 9 s with cargo in a Docker volume). Same 379 packages, all licences allowed.

### Security
- Setup now stops (exit 3, before building) when rootless Podman cannot set the stack's memory, pids and cpu limits (no delegated cgroup controllers). This is the case for Podman's WSL machine on Windows (the PC run failed with `crun: open memory.max`) and for cgroup v1 hosts. On Windows use Docker Desktop for now; a Hyper-V podman machine is plan item W4.
- Correction: the 2026-11-21 cloud rootless Podman run was on cgroup v1 without controllers, so its containers ran without those limits. A dated note is on that run.

### Tests
- PC, Podman 5.8.10 WSL machine (rootless): 3 setup runs; the first two found the two problems above, the third built every image and stopped at container start on the missing memory controller. Run: [PC Podman](../HistoryTest/runs/2026-11-22_195800Z_container-engine_78d5d2e/RUN.md).

## 2026-11-22 - Load test keeps its figures when a run is cut short; chaos round on the PC

### Added
- `scripts/load_test.py`: prints one line per finished window and, with `--out FILE`, rewrites `FILE.partial` (the report so far, `"partial": true`, no verdict) after every window, through a temp file and `os.replace`. The final report replaces it. A run cut short by a host crash keeps its figures up to the last window. On Windows it also asks the OS not to idle-sleep while it runs (`SetThreadExecutionState`, no privilege, ends with the process). `scripts/test_load_test.py` (new, 6 tests): partial report during a run against a fake gateway, final report replaces it, admin key never in any output, atomic write, option and target refusals.

### Verified
- Five chaos runs on the PC with Go nodes (node crash, backend crash, gateway restart, partition, slow link), 180 s each with the 2026-11-14/15 settings: all **pass** ([node](../HistoryTest/runs/2026-11-22_230600Z_load_445c8c1/RUN.md), [backend](../HistoryTest/runs/2026-11-22_230943Z_load_445c8c1/RUN.md), [gateway](../HistoryTest/runs/2026-11-22_231316Z_load_445c8c1/RUN.md), [partition](../HistoryTest/runs/2026-11-22_231636Z_load_445c8c1/RUN.md), [delay](../HistoryTest/runs/2026-11-22_232000Z_load_445c8c1/RUN.md)). The per-window lines and the partial report worked on Windows. Host crash diagnosis: [run](../HistoryTest/runs/2026-11-22_230000Z_pc-host_7fe2826/RUN.md).

## 2026-11-22 - Second 24 h soak attempt recorded (host crash at 13 h 37 min)

### Changed
- `docs/commands/load-test.md`, `docs/MASTER-TODO.md`: the 24 h soak rerun (started 2026-11-21 15:43 UTC from main 29eced7, Windows Update paused) ended when the PC crashed (bugcheck 0x1A) after 13 h 37 min, before the load report; recorded **invalid** ([run](../HistoryTest/runs/2026-11-21_154304Z_load_29eced7/RUN.md)). Memory until then had the same shape as the first attempt.

### Fixed
- The first attempt ([run](../HistoryTest/runs/2026-11-17_131853Z_load_119d06e/RUN.md)) was recorded as stopped by a Windows Update restart. The event log shows an unexpected shutdown instead (Kernel-Power 41, no planned restart); a dated correction note is added to the run and the docs now say so.

## 2026-11-22 - Status reads no longer crowd out chats at ollama-guard

Found by the PC re-run with two Go nodes on main 680f313 ([run](../HistoryTest/runs/2026-11-22_194838Z_load_680f313/RUN.md), recorded **partial**). The fixes of 2026-11-21 held: the run passed, the Go nodes loaded the model themselves, and no busy node was dropped. But the guard refused 564 requests, all "too many requests in flight" (none for the rate limit), and 1,362 of 1,452 requests got `503` "no capacity". Status reads and chats shared the guard's 8 in-flight slots. Reads the Go nodes had stopped waiting for kept their slots while new ones were started. A refused read then made a node report no model, or fail a job's policy check.

### Fixed
- Go node (`ollama.go`): each status path has at most one read in flight. A caller that stops waiting leaves the read running (bounded by `StatusColdTimeout`), later callers join it, and its answer fills the cache. A `429` or `503` answer to a status read uses the last good reading, as a timeout does. `StatusRetry` is gone; the single running read replaces it.
- `deploy/ollama_guard.py`: the status reads (`GET /api/tags`, `/api/ps`, `/api/version`) have their own in-flight pool of `GUARD_MAX_CONCURRENT` slots, so they and chat calls can no longer refuse each other.

### Tests
- Go node package with `-race`: pass, including two new tests, one showing that given-up reads do not pile up (one read in flight) and one showing that a `429` or `503` uses the last reading ([run](../HistoryTest/runs/2026-11-22_200325Z_node-go_e986e7a/RUN.md)). The run's only failure is a data race in `internal/reach`, a package this change does not touch; two re-runs of that package passed (see the run's note).
- Guard: 11 of 11, including a new test that serves a status read while a chat holds the only chat slot. That test fails on the old guard ([run](../HistoryTest/runs/2026-11-22_200424Z_ollama-guard_e986e7a/RUN.md)).
- A mock with a 6 s `/api/tags` through the guard, 8 clients and 40 requests: 0 refusals with Go nodes ([run](../HistoryTest/runs/2026-11-22_200433Z_busy-heartbeat_e986e7a/RUN.md)) and with Python nodes ([run](../HistoryTest/runs/2026-11-22_200518Z_busy-heartbeat_e986e7a/RUN.md)). The busy-model mock still passes with Go nodes ([run](../HistoryTest/runs/2026-11-22_200619Z_busy-heartbeat_e986e7a/RUN.md)). The cloud runs did not reproduce the PC's in-flight refusals, so the PC re-run is the real check.
- PC re-run after the merge (2026-11-23, f873d32, two Go nodes, qwen2.5-coder:7b, 300 s): **pass**, 150 of 150 answered outside the first minute's model load (30 `503` while the 7b model auto-loaded), 0 errors, 0 guard refusals, 0 heartbeat drops, p95 3.2 s ([run](../HistoryTest/runs/2026-11-23_015839Z_load_f873d32/RUN.md)). The 11-22 run had 73 answered and 564 refusals.

## 2026-11-22 - PC local CI covers the IDE's VS Code extension

### Changed
- `scripts/local-ci.json`: new P2P-AI-IDE check `vscode-extension` (`npm ci --ignore-scripts`, `npm run check`, `npm test`) and an npm audit gate step for `vscode-extension` in `supply-chain`. Each step has `if_file: vscode-extension/package.json`, so older IDE commits skip it. The display-needing integration test is not run on the PC, because it would open a window. See [features/local-ci.md](features/local-ci.md).

### Tests
- The new steps pass on IDE PR #24 (14/14 unit tests, audit gate passed): [HistoryTest/runs/2026-11-22_112639Z_local-ci_5f9558f](../HistoryTest/runs/2026-11-22_112639Z_local-ci_5f9558f/RUN.md). `test_local_ci.py` 24/24 and `local_ci.py check-config` pass.

## 2026-11-22 - url 2.5.9 in the Rust lockfiles (RUSTSEC-2026-0592)

### Security
- `P2P-AI-Nodes/Rust/Cargo.lock` and `P2P-AI-Desktop/app/src-tauri/Cargo.lock`: `url` 2.5.8 -> 2.5.9 (with `form_urlencoded` 1.2.2 -> 1.2.3) for RUSTSEC-2026-0592. See SECURITY-LOG 2026-11-22.

### Tests
- Rust node tests pass on the bumped lockfile ([HistoryTest/runs/2026-11-22_103459Z_node-rust_69136f1](../HistoryTest/runs/2026-11-22_103459Z_node-rust_69136f1/RUN.md)).

## 2026-11-22 - Universal accounts A3: website sign-in and the volunteer gateway overlay

### Added
- Website: "Sign in with a P2P-AI account" ([features/web-account-sign-in.md](features/web-account-sign-in.md)). New `src/lib/universal-accounts.ts`, routes `/api/auth/account`, `/api/auth/account/start` and `/api/auth/account/callback`, and a button on the login page. Account users chat with their own short-lived gateway token (audience `WEB_ACCOUNTS_GATEWAY_ID`, scope `chat`). Sign-out revokes the session at the account service. Settings: `WEB_ACCOUNTS_HOME`, `WEB_ACCOUNTS_CLIENT_ID`, `WEB_ACCOUNTS_REDIRECT_URL`, `WEB_ACCOUNTS_GATEWAY_ID` ([configuration/web-env.md](configuration/web-env.md)), passed through by `docker-compose.yml` and `deploy/gateway/compose.yml`.
- `deploy/volunteer/setup.sh --accounts-homes 'https://home|<key>'` and the overlay `compose.accounts.yml`: the volunteer's own gateway accepts account tokens (`GATEWAY_ACCOUNTS_*`), with a generated `secrets/accounts_key` kept across `--force`. New app option `accounts-homes` (experimental) in `options.json`.
- `scripts/web_accounts_e2e.py` ([commands/web-accounts-e2e.md](commands/web-accounts-e2e.md)): real account service + gateway + built website on loopback, 21 checks.

### Changed
- Account service: `ACCOUNTS_WEB_CLIENTS` redirects may use `http://127.0.0.1:<port>` or `http://[::1]:<port>` for local tests (INSECURE — DEV ONLY); everything else stays `https://`.

### Security
- See SECURITY-LOG 2026-11-22: state + PKCE, no takeover of local users by e-mail, sealed refresh tokens, single-flight rotation; setup refuses the shared `volunteer-gw` id with accounts on.

### Tests
- Website unit suite 152/152, incl. 26 new account tests ([HistoryTest/runs/2026-11-22_015622Z_web_c4c9408](../HistoryTest/runs/2026-11-22_015622Z_web_c4c9408/RUN.md)); account service tests ([2026-11-22_015640Z_accounts_c4c9408](../HistoryTest/runs/2026-11-22_015640Z_accounts_c4c9408/RUN.md)); real end-to-end, all pass ([2026-11-22_015651Z_web_c4c9408](../HistoryTest/runs/2026-11-22_015651Z_web_c4c9408/RUN.md)), first attempt kept as fail ([2026-11-22_015300Z_web_c4c9408](../HistoryTest/runs/2026-11-22_015300Z_web_c4c9408/RUN.md)); volunteer role tests 22/22 ([2026-11-22_014353Z_volunteer_fe64748](../HistoryTest/runs/2026-11-22_014353Z_volunteer_fe64748/RUN.md)); desktop tests ([2026-11-22_014357Z_desktop_fe64748](../HistoryTest/runs/2026-11-22_014357Z_desktop_fe64748/RUN.md)).

## 2026-11-21 - Docker or Podman for setup, p2p.py and the release scripts

### Added
- One engine setting, `P2P_CONTAINER_ENGINE` = `auto` | `docker` | `podman` (default `auto`: Docker first, then Podman; owner's choice E1), so the project no longer depends on Docker Desktop's WSL 2 engine on Windows ([features/container-engines.md](features/container-engines.md)). Shared by `scripts/container_engine.py` (new) for the Python tools.
- `deploy/volunteer/setup.sh --engine E`: every engine call follows the setting; Podman runs `podman compose` with the Docker Compose v2 provider (E2). Podman variants for the engine kind, the bridge address, memory and the internal-network check. New Podman-only overlay `compose.podman.yml` (tmpfs `U` option). New app option `engine` in `options.json` (Podman marked experimental).
- `scripts/p2p.py`: compose calls, volumes and `doctor` follow the setting; `doctor` names Podman backends (`podman`, `podman-machine-wsl2`, `podman-machine-hyperv`).
- `scripts/release.py`, `scripts/release_app.py`: builds, saves, tool containers and the Linux installer build follow the setting; rootless Podman gets `--userns=keep-id`. `publish` still needs Docker (buildx) and says so.
- `scripts/check-dockerfile-pins.py` rule D9: a pinned image must name its registry.
- Desktop app (W3): `core/src/engine.rs` (new) picks the engine from the setup's `.env` (`P2P_CONTAINER_ENGINE`, now written by `setup.sh`), then the app's environment, else Docker then Podman. Status, Start/Stop, the compose calls and the NAT check run that engine; the Setup page's host line names it ("Podman 5.6.2 is running."); Open reads the `engine` option back from `.env`.

### Changed
- Every image reference in Dockerfiles, compose files and scripts is fully qualified (`docker.io/library/golang:...`, `docker.io/ollama/ollama:...`); digests are unchanged. Podman refuses short names without an alias.
- Volunteer healthchecks (`ollama-guard` and `sandbox` in `compose.yml`, `ollama-mock` in `compose.mock-ollama.yml`) are written without spaces: Podman 4.9 to 5.6 split `CMD` arguments at spaces through the Docker-compatible API.
- `check-dockerfile-pins.py` skips `HistoryTest/`.

### Security
- On Podman, `setup.sh` refuses rootful Podman for internal networks (exit 5): Podman has no `inhibit_ipv4`, and a test container on a rootful internal network reached a host service. Rootless Podman passed (see SECURITY-LOG).
- `--docker-tests` is refused on Podman (exit 2) until the compose broker is tested there.

### Tests
- Unit: `test_container_engine.py` (new, 11), `test_p2p_runner.py` (45), `test_release.py` + `test_release_app.py` (61), volunteer suites (86), `test_check_dockerfile_pins.py` (D9 test new; the repository test still fails on the 2 violations already on `main`: `Dockerfile.netem` D2, `Dockerfile.punch-test` D3). Run: [unit](../HistoryTest/runs/2026-11-21_173627Z_container-engine_003c9ed/RUN.md).
- Podman 5.6 (nested, cloud test machine), `setup.sh --engine podman --mock-ollama`: rootful stops at the network check as designed (exit 5); rootless: all services healthy, network check passed, `probe-backend` and `probe-gateway` isolated (23/23 checks each). Run: [Podman 5.6](../HistoryTest/runs/2026-11-21_165000Z_container-engine_003c9ed/RUN.md).
- Desktop app: core 64 lib tests (4 new in `engine`) and `current_setup` (new engine read-back test), webview 17 tests, `cargo check` and `cargo clippy -D warnings` of the shell clean. Run: [desktop W3](../HistoryTest/runs/2026-11-21_174859Z_desktop_7548d96/RUN.md).
- Not yet run: Windows or macOS `podman machine` (planned on the PC after the soak), the desktop app clicked through on Podman.

## 2026-11-21 - P2P-AI-Stuns packaging (ADR-032 phase 4, p2preach 0.4.0)

### Added
- `p2preach stuns`: the P2P-AI-Stuns server. It runs the STUN responder and every 300 s signs its registration (Ed25519, the master registry's `P2PSTUNS-REG-V1` format) and posts it to the master registry. With no registry address (the default until the master is live) it only answers STUN. `p2preach stuns-register` posts one registration. Every flag also reads a `STUNS_*` variable.
- `deploy/Dockerfile.stuns` (static binary on `scratch`, UID 10008) and `deploy/stuns/` (`compose.yml`, `.env.example`, `README.md`): one hardened server that publishes only 3478/udp and keeps its key in its own volume.
- `scripts/release.py`: image `stuns`, and `p2preach` in the `binaries` archives (Linux, Windows, macOS on amd64 and arm64). Nothing is released (release pause).
- Docs: [features/p2p-ai-stuns.md](features/p2p-ai-stuns.md), [configuration/stuns-compose.md](configuration/stuns-compose.md), and `stuns` / `stuns-register` in [commands/p2preach.md](commands/p2preach.md).
- Tests: [run](../HistoryTest/runs/2026-11-21_182017Z_stuns_e365c82/RUN.md) (cloud, 0 failed).

## 2026-11-21 - TypeScript, Rust and C++ nodes: bounded status reads while busy

### Changed
- TypeScript, Rust and C++ nodes: Ollama `/api/tags` and `/api/ps` reads (the heartbeat loop and the policy check before a job is acknowledged) are bounded to 2 s; after a timeout the last good reading (at most 60 s old) is used and the backend is not asked again for 2 s; with no usable reading a read gets 30 s. The same bounds as the Go and Python nodes, so all five nodes now follow NODE-SPEC section 3 "Heartbeats while busy" (`STATUS` in `src/ollama.ts`, `StatusBounds` in `src/ollama.rs` and `src/p2p.hpp`).
- A read that times out after the connect no longer opens the backend breaker in these nodes (the backend is busy, not gone); a refused connect or failed lookup still does, and an open breaker is never hidden behind the cached reading. NODE-SPEC section 3 now says so.

### Tests
- The first PC run failed 4 Rust `status_timeout` tests: on Windows a read time-out is WSAETIMEDOUT with the OS text, so the Rust node now checks the error kind, not ureq's Linux text [PC run](../HistoryTest/runs/2026-11-21_210307Z_node-rust_706ac5b/RUN.md); cloud re-run [run](../HistoryTest/runs/2026-11-21_210220Z_node-rust_20652bb/RUN.md).
- New `status_timeout` tests in each node (5 cases each, the same as the Python node's). Full suites in the cloud: TypeScript 342 passed [run](../HistoryTest/runs/2026-11-21_194750Z_node-ts_ee0c5fd/RUN.md); Rust 202 passed [run](../HistoryTest/runs/2026-11-21_194750Z_node-rust_ee0c5fd/RUN.md); C++ 176 passed [run](../HistoryTest/runs/2026-11-21_194827Z_node-cpp_ee0c5fd/RUN.md).

## 2026-11-21 - Dockerfile pin check green on main again

### Fixed
- `scripts/check-dockerfile-pins.py` skips `HistoryTest/`: its archived test inputs (old stand-in Dockerfiles) are a development record that is never built, and append-only, so the check failed on main on files nobody may change.
- `deploy/Dockerfile.punch-test` (TEST ONLY): the seven Alpine packages are installed at exact versions (D3).
- `deploy/Dockerfile.netem` (TEST ONLY, `scripts/load-soak.sh --chaos delay`): now Alpine 3.24 (pinned by digest) with `iproute2-tc=7.0.0-r0`, instead of an unpinned `apt-get install iproute2` on Ubuntu (D2). load-soak.sh builds it from stdin with no context, so the bind-mounted APT snapshot installer can't be used there.

### Docs
- `docs/files/os-package-pinning.md`: table of the pinned Alpine packages and how to update them; `docs/commands/check-dockerfile-pins.md`: HistoryTest is skipped.

### Tests
- Pin check 38 Dockerfiles, 0 violations; its unit tests 12 passed ([run](../HistoryTest/runs/2026-11-21_182414Z_dockerfile-pins_fdd0b28/RUN.md)).
- Both images build on the PC and `tc -V` reports iproute2 7.0.0 ([run](../HistoryTest/runs/2026-11-21_182428Z_dockerfile-pins_fdd0b28/RUN.md)).

## 2026-11-21 - Notices script treats the app's own stand-in packages as project code

### Changed
- `scripts/third_party_notices.py`: a `file:` folder inside the app (a lockfile key outside `node_modules/`) is the project's own code and is not listed as a third-party package; before, it stopped the script with "unexpected package path". The IDE needs this for `app/stubs/jschardet`, a stand-in that keeps the LGPL-2.1+ `jschardet` (an unused dependency of the new editor services) out of the installers ([commands/third-party-notices.md](commands/third-party-notices.md)).

### Tests
- New `scripts/test_third_party_notices.py`: the stand-in is skipped, keys with `..` or absolute paths still fail, dev-only packages stay out; with `scripts/test_release_app.py`, 20 passed ([run](../HistoryTest/runs/2026-11-21_172952Z_licence-notices_46e91a7/RUN.md)).

## 2026-11-21 - C++ node tests: crash on Windows fixed

### Fixed
- `P2P-AI-Nodes/CPP/tests/unit.cpp`: `vectors()` returns a reference to one parsed copy, as `tests/selftrain.cpp` does. The new activity and job-log vector tests looped over a subobject of a returned copy, which was already destroyed; Linux survived it, the Windows (MinGW) build crashed in `activity_limit_vectors` (found by the PC run of PR 610).

### Tests
- Windows PC, 146 passed [run](../HistoryTest/runs/2026-11-21_191200Z_node-cpp_f87fc76/RUN.md); cloud, 171 passed [run](../HistoryTest/runs/2026-11-21_191456Z_node-cpp_f87fc76/RUN.md).
## 2026-11-21 - Compose stack: e2e_check, a real browser through the P2P route, no-download model

### Added
- `scripts/p2p.py docker-p2p` options ([commands/p2p-docker-smoke.md](commands/p2p-docker-smoke.md)): `--e2e-check` runs `scripts/e2e_check.py` (the native matrix's API check) through the stack's ingress; `--browser` (and `--chromium FILE`) runs the new Playwright test `P2P-AI-Web/TypeScript/tests/compose/p2p-route.spec.ts`: a real Chromium signs in through the ingress, chats through the P2P route, contacts only the web origin, and cannot reach any Ollama address; `--no-pull` (and `--models-dir DIR`) copies the model from a local Ollama models folder instead of downloading it, checked by SHA-256; `--no-build` uses images already on the host.
- `playwright.config.ts`: Compose mode (`E2E_COMPOSE_WEB_URL`, loopback only): runs `tests/compose` and starts no web server.

### Changed
- `docker-p2p` gives the web a per-run `WEB_DATA_KEY`, as the production Compose files do, so the web issues per-user gateway keys.
- `deploy/smoke.py`: for a model whose `/api/show` capabilities lack `embedding` (Ollama 0.40 and later refuse those), the embeddings check expects an error answer instead of vectors or a 503.

### Tests
- Cloud, Go node, llama3.2:1b: pass, e2e_check 18/18, browser 1/1, smoke 31/31, web smoke 21/21 [run](../HistoryTest/runs/2026-11-21_182844Z_docker-p2p_d372a09/RUN.md). Runner unit tests 55/55 [run](../HistoryTest/runs/2026-11-21_181540Z_p2p-runner_ecf8cbd/RUN.md).

## 2026-11-21 - Tier routing end-to-end check on the Go node port

### Added
- [scripts/tier_routing_e2e.py](../scripts/tier_routing_e2e.py) ([commands/tier-routing-e2e.md](commands/tier-routing-e2e.md)): the port of the removed `e2e_tiers.py`. The real Go gateway, three Go nodes on the node port claiming edge, mid and apex hardware, one HTTP node of kind `distributed`, and one real Ollama behind metadata-only audit proxies. Checks climb, tiered (notes stages on edge and mid from a compressed copy, apex synthesis with the full conversation and the original question), the distributed cluster and usage metering, with evidence from `/v1/jobs/{id}` and each node's `/activity` list.

### Changed
- `--web` runs the web app's live Playwright suite on the same stack (the removed `e2e-tiers.ps1 -Web`). `P2P-AI-Web/TypeScript/tests/live/live.spec.ts`: the usage check expects the user's own gateway key when per-user keys are on (the default since they were added) and the shared `web-service` key otherwise. `playwright.config.ts`: optional `PW_CHROMIUM_PATH`.

### Tests
- With `--web`: 22 passed, 0 failed, 1 skipped; web suite 3 of 3 [run](../HistoryTest/runs/2026-11-21_175543Z_e2e-tiers_b40fcbf/RUN.md).
- Cloud, Ollama 0.12.6 on CPU, granite4:3b: 20 passed, 0 failed, 1 skipped (node-port commands are not gzip-compressed, so the byte counters are equal) [run](../HistoryTest/runs/2026-11-21_173741Z_e2e-tiers_14344f0/RUN.md).

## 2026-11-21 - Request attribution: one id from the client to the node

### Added
- The Go gateway puts its own request id (the `X-Request-Id` the client gets, `req-` and 16 hex) in every `run_inference` it signs for an attached node, as `gateway_request_id` (NODE-SPEC 12). The client's own `X-Request-Id` never reaches a node.
- All five nodes log `job <job id> accepted (gateway request <id>)` when they take a `run_inference` job and `job <job id> ended: completed` or `ended: error <code>` for every terminal event. New files `joblog.go`, `p2pnode/joblog.py`, `src/joblog.ts`, `src/joblog.rs`, `src/joblog.cpp`; shared vectors `job_log` in `P2P-AI-Nodes/spec/vectors.json`. How to follow a request: [features/gateway-structured-logs.md](features/gateway-structured-logs.md).

### Tests
- Gateway [run](../HistoryTest/runs/2026-11-21_170017Z_gateway_ed416b1/RUN.md); Python node 1073 passed, 8 skipped [run](../HistoryTest/runs/2026-11-21_170017Z_node-python_ed416b1/RUN.md); Go node [run](../HistoryTest/runs/2026-11-21_170501Z_node-go_ed416b1/RUN.md); TypeScript 332 passed [run](../HistoryTest/runs/2026-11-21_170327Z_node-ts_ed416b1/RUN.md); Rust 196 passed [run](../HistoryTest/runs/2026-11-21_170343Z_node-rust_ed416b1/RUN.md); C++ 170 passed [run](../HistoryTest/runs/2026-11-21_170402Z_node-cpp_ed416b1/RUN.md).

## 2026-11-21 - Activity list in every node language

### Added
- `GET /activity?limit=N` (NODE-SPEC 9.1) on the loopback status server of the Python, TypeScript, Rust and C++ nodes, matching the Go node: the last commands the gateway sent, newest first, metadata only, a ring of 500 with at most 256 waiting. The desktop app's Activity page now works with any node language. New files `p2pnode/activity.py`, `src/activity.ts`, `src/activity.rs`, `src/activity.cpp`.
- Shared conformance vectors `activity` in `P2P-AI-Nodes/spec/vectors.json` (text cleaning by code points, outcome mapping, kept fields per command type, limit parsing), checked by all five nodes including Go (`activity_vectors_test.go`).

- `GET /changes` (NODE-SPEC 9.2, file history of project copies) on the Python node, matching the Go node: the same `.hist-<id>.jsonl` file beside each copy, recorded after write tools (`created`, `changed`, `mkdir`, `moved`, `deleted`, `restored`) and copy refreshes (`synced`), removed with the copy by `workspace_drop` and `workspace_prune`. New file `p2pnode/file_history.py`. The desktop app's Files and history page now works with the Python node (TandemForge's embedded node). `docs/api/node-local.md` lists `/changes`, which it was missing.
- Shared conformance vectors `file_history` (line counts and what each write tool records), checked by the Go and Python nodes.

### Changed
- The Python, TypeScript, Rust and C++ status servers answer 405 to POST, PUT, PATCH and DELETE (they answered 404 or 501 before). NODE-SPEC 9.1 now spells out the limit rule: an optional sign and 1 to 18 ASCII digits after URL decoding, anything else means 100.

### Tests
- File history: Python 1056 passed, 8 skipped [run](../HistoryTest/runs/2026-11-21_164700Z_node-python_c9fdcb1/RUN.md); Go node package [run](../HistoryTest/runs/2026-11-21_165008Z_node-go_c9fdcb1/RUN.md).
- Python 1026 passed, 8 skipped [run](../HistoryTest/runs/2026-11-21_163623Z_node-python_bbc3b5c/RUN.md); TypeScript 329 passed [run](../HistoryTest/runs/2026-11-21_164016Z_node-ts_bbc3b5c/RUN.md); Rust 194 passed [run](../HistoryTest/runs/2026-11-21_164031Z_node-rust_bbc3b5c/RUN.md); C++ 169 passed [run](../HistoryTest/runs/2026-11-21_164051Z_node-cpp_bbc3b5c/RUN.md); Go node package [run](../HistoryTest/runs/2026-11-21_163931Z_node-go_bbc3b5c/RUN.md).

## 2026-11-21 - Go nodes no longer flood a shared ollama-guard with status reads

Found by the PC run with two Go nodes behind ollama-guard ([run](../HistoryTest/runs/2026-11-21_153401Z_load_9693314/RUN.md)): the nodes sent `/api/ps` in bursts above the guard's 20 requests a second, the guard refused 499 status reads and 47 chat calls with `429`, and the gateway answered `502` 26 times. Every refused `/api/ps` read looked like "nothing loaded", so auto-load also sent 40 loads of a model that was already loaded.

### Fixed
- Go node (`ollama.go`): callers of `Tags` and `Ps` that arrive while a read of the same path runs wait for it, and an answer younger than `StatusFresh` (500 ms) is reused. A load, unload, pull or delete by the node drops that reuse, so it never acts on its own old reading.
- Go node (`node.go`): `AutoLoad` skips the round when `/api/ps` fails, and "auto-load failed" now names the reason (status code, timeout or network error).
- `deploy/ollama_guard.py`: a refusal log line names its reason, for example `refused GET 429 (rate limit)` or `(too many requests in flight)`.

### Added
- `busy_heartbeat_e2e.py --guard` (the real guard between nodes and Ollama, plus a check that it refused nothing), `--mock-tags-ms` and `--mock-no-stall`; mock settings `MOCK_OLLAMA_TAGS_MS` and `MOCK_OLLAMA_BUSY_STALL`.

### Tests
- Same load through the guard, two Go nodes: 186 `/api/ps` reads before, 58 after ([run](../HistoryTest/runs/2026-11-21_160341Z_busy-heartbeat_e2a46c4/RUN.md)).
- Go node suite with `-race` passes ([run](../HistoryTest/runs/2026-11-21_155554Z_node-go_e2a46c4/RUN.md)); guard tests 10 of 10 ([run](../HistoryTest/runs/2026-11-21_155649Z_ollama-guard_e2a46c4/RUN.md)); mock drift check ([run](../HistoryTest/runs/2026-11-21_155656Z_mock-ollama_e2a46c4/RUN.md)).
- PC-like mock through the guard (2.3 s `/api/tags`, 8 clients, 80 requests), 0 refusals: Go nodes ([run](../HistoryTest/runs/2026-11-21_155700Z_busy-heartbeat_e2a46c4/RUN.md)), Python nodes ([run](../HistoryTest/runs/2026-11-21_155825Z_busy-heartbeat_e2a46c4/RUN.md)). The busy-model mock still passes: Go ([run](../HistoryTest/runs/2026-11-21_160014Z_busy-heartbeat_e2a46c4/RUN.md)), Python ([run](../HistoryTest/runs/2026-11-21_160043Z_busy-heartbeat_e2a46c4/RUN.md)).
- The cloud runs did not reach the PC's bursts above 20 a second. The PC re-run with Go nodes is still to do, after the 24 h soak that holds PC Docker until about 15:45 UTC on 2026-11-22.

## 2026-11-21 - Nodes load models again when Ollama is slow to list them

Found by the PC re-run of the busy keep-alive fix (`load-soak.sh --real-model qwen2.5-coder:7b`, main 29eced7). On the PC, Ollama with 54 installed models takes about 2.3 s for every `/api/tags`. The 2 s bound added on 2026-11-17 cut every read short, so a node never had a reading to fall back on, never loaded or advertised the model, and all of the about 2,970 requests in each run (Python and Go nodes) were refused with `503` "no capacity". The run still printed `VERDICT pass`, because `503` was an allowed status.

### Fixed
- Go and Python nodes: while a node has no usable cached reading (the first read, or one older than 60 s), a status read gets a 30 s bound (`StatusColdTimeout`, `STATUS_COLD_TIMEOUT_S`) instead of 2 s. With a reading to fall back on, the 2 s bound stays. NODE-SPEC section 4 "Heartbeats while busy".
- `load-soak.sh --real-model` passes `--min-ok-rps 0.01` to `load_test.py`, so a real-model run in which nothing is answered fails. A `--min-ok-rps` after `--` still wins.

### Tests
- PC before this fix (main 29eced7): Python nodes 0 of 2,966 answered ([run](../HistoryTest/runs/2026-11-21_150252Z_load_29eced7/RUN.md)), Go nodes 0 of 2,968 ([run](../HistoryTest/runs/2026-11-21_151017Z_load_29eced7/RUN.md)); both printed `VERDICT pass`, recorded as fail.
- PC with this fix (96933140): Python nodes 110 of 110 answered, 0 errors, p95 4.8 s ([run](../HistoryTest/runs/2026-11-21_152828Z_load_9693314/RUN.md)). Go nodes 105 of 131, with 26 `502`s and an error rate of 0.031, so the run failed ([run](../HistoryTest/runs/2026-11-21_153401Z_load_9693314/RUN.md)). Both runs had no "did not heartbeat again" and no "closed its held heartbeat" line, so busy nodes stayed routed (on 2026-11-17: 9 of 103 and 2 of 50). The Go `502`s came from ollama-guard's rate limit, which refused chat calls with `429` while the Go nodes polled `/api/ps` heavily; Go auto-load failed for the same reason. That is an open follow-up, not fixed here.
- Cloud: Go node suite passes ([run](../HistoryTest/runs/2026-11-21_152043Z_node-go_9a1fd95/RUN.md)); Python node suite 981 passed, 11 skipped ([run](../HistoryTest/runs/2026-11-21_152203Z_node-python_9a1fd95/RUN.md)); busy-model mock e2e 4 of 4 for Python ([run](../HistoryTest/runs/2026-11-21_152521Z_busy-heartbeat_9a1fd95/RUN.md)) and for Go nodes ([run](../HistoryTest/runs/2026-11-21_152618Z_busy-heartbeat_9a1fd95/RUN.md)).

## 2026-11-21 - Go gateway: client address behind a trusted proxy or tunnel

### Added
- `GATEWAY_TRUSTED_PROXIES` and `GATEWAY_CLIENT_IP_HEADER` (`internal/gateway/client_ip.go`): behind a reverse proxy or a Cloudflare Tunnel (the master hub, ADR-032), the per-IP limits and logs use the client address the listed proxies forward instead of the proxy's own. Off by default. Also in the admin config wizard. Tests: [run](../HistoryTest/runs/2026-11-21_161120Z_gateway_119c002/RUN.md) (cloud, 0 failed).

## 2026-11-21 - Master gateway sharing switch for gateways and nodes (ADR-032 accepted, phase 2)

### Added
- ADR-032 is accepted with the maintainer's chosen answers M1-M7 ([features/master-gateway-design.md](features/master-gateway-design.md)).
- Go gateway `GATEWAY_MASTER` (`on` default, `off`), `GATEWAY_MASTER_URL` and `GATEWAY_MASTER_HUB_KEYS` (`internal/gateway/master.go`). With sharing on, a known master address, a member key file and no other hub, the gateway joins the master as an open federation member with no gateway token quota and nodes at trust `public` and up; the concurrency limit stays, so the owner's requests come first. The master address and key are empty until the master is live, so sharing is dormant and nothing is sent. The start-up log says which mode runs. The admin config wizard lists the three settings.
- New signed command origin `master`. All five nodes (Go, Python, TypeScript, Rust, C++) have `serve_master` (bool, default `true`), report it in `capabilities` and refuse master work when it is `false`; the gateway sends master work only to nodes that reported `true`. Master code counts as a stranger's code for host runners, like public-network code.
- `setup.sh --master on|off` writes `P2P_MASTER` (gateway) and `P2P_MASTER_NODE` (node, `P2P_NODE_SERVE_MASTER`); `off` prints what opting out costs. The volunteer compose gives the gateway a member key file in its data volume.
- `options.json`: option `master` in the Connectivity group and a new `warns` key; the desktop Setup page shows the opt-out warning while **Off (opt out)** is chosen, and reads the choice and the STUN list back from `.env`.

### Changed
- The gateway's node filter for open-hub work is now one per-origin check (`nodeServesOrigin`), which refuses unknown origins.

- Tests: [run](../HistoryTest/runs/2026-11-21_151330Z_master_9ef70b0/RUN.md) (all suites passed, 0 failed, cloud).

### Follow-up
- TandemForge's vendored Python node needs the `serve_master` sync.

## 2026-11-21 - Master gateway design (ADR-032, proposed) and setup STUN servers with a TandemForge template

### Added
- [features/master-gateway-design.md](features/master-gateway-design.md) and ADR-032 (proposed): a private master gateway on a Cloudflare domain that gateways and P2P-AI-Stuns servers register with, signed STUN lists for the apps, and an opt-out for gateways and nodes. Waiting for the maintainer's answers M1-M7.
- `setup.sh --stun-servers host:port[,...]` (1-4, any role), written as `P2P_REACH_STUN_SERVERS`; the gateway's `reach-agent` gets it as `--stun` and the node's `gateway-relay` as `P2P_EGRESS_REACH_STUN`.
- `options.json`: new group "Connectivity (STUN servers)", option `stun-servers`, and a new `presets` key; the desktop app shows **Use TandemForge template** (TandemForge's four public STUN servers) and **Clear** buttons beside the field.
- Desktop Connectivity page: the setup's own STUN servers are asked by the NAT check (which now also works with no relay) and listed in a new "STUN servers for this setup" panel, with a P2P-AI-Stuns row that says no list is published yet.
- Tests: [run](../HistoryTest/runs/2026-11-21_121500Z_stun_e2b05f6/RUN.md) (187 passed, 0 failed, cloud).

## 2026-11-21 - 24 h soak attempt recorded (stopped at 14 h 43 min)

### Changed
- `docs/commands/load-test.md`, `docs/MASTER-TODO.md`: the 24 h soak started on the PC 2026-11-17 13:19 UTC was stopped by a Windows Update restart after 14 h 43 min, before the load report was written, so it is recorded as **invalid** ([run](../HistoryTest/runs/2026-11-17_131853Z_load_119d06e/RUN.md)). Memory until then: both nodes flat, gateway 15 to 35 MiB, each mock backend about 3.7 MiB/h. The page now says to pause Windows Update restarts before a long run.

## 2026-11-21 - Status pages brought up to date; API route check passes again

### Changed
- [MASTER-TODO.md](MASTER-TODO.md): "Where we are" and "Who is working on what" rewritten for `main` 29eced74 (local CI on the PC, rotated dev secrets, release pause, Go-only gateway); new section 15 lists the open items of ADR-025 to ADR-032; the phase 2 and 3 follow-ups for the removed gateways are struck as moot (ADR-031).
- [production-readiness.md](production-readiness.md): reviewed against 29eced74: local CI, universal accounts, tracing, GPU stages, the invalid 24 h soak, rotated secrets, the release pause.
- `STATUS.md`: 2026-11-21 entry with the ranked plan that follows.

### Fixed
- `scripts/check_api_docs.py` reported 13 routes as missing. The four `/v1/reach/*` rendezvous routes the Go gateway, its hub port and the discovery directory serve are now listed in [api/gateway.md](api/gateway.md), [api/node-port.md](api/node-port.md) and [api/decentralized.md](api/decentralized.md). `/v1/traces` (the OTLP collector), `/v1/hub/audiences` (the account service) and the Python node's `/v1/reach/connect` are calls to other services, now listed as `client_only`. Result: 372 routes, 0 missing; checker tests 26 passed ([run](../HistoryTest/runs/2026-11-21_161833Z_docs_390e707/RUN.md)).

## 2026-11-21 - C++ node: instant-pickup timing test tolerates a loaded PC

### Changed
- `P2P-AI-Nodes/CPP/tests/integration.cpp` `run_asks_for_a_hold_and_skips_the_sleep`: interval 1.0 s, holds of 600 ms (still at least half the interval) and a 5.0 s bound for six held heartbeats (about 3.6 s expected; the broken sleep-between-beats behaviour takes at least 6 s). The old 0.2 s / 150 ms / 1.15 s numbers failed on the Windows PC under the 24 h soak load while the code was correct. Test-only, no product or security change.

### Tests
- C++ node suite on main 46e91a7 plus this change: 164 passed, 0 failed ([run](../HistoryTest/runs/2026-11-21_170021Z_node-cpp_46e91a7/RUN.md)).

## 2026-11-21 - Linux installer builds keep cargo off Windows drives

### Changed
- `scripts/release_app.py build --platform linux`: the `git archive` of the release commit is unpacked into a fresh Docker volume (random name, removed after the build), Cargo's `target/` stays in it, and the crate cache is the Docker volume `p2p-ai-tauri-cargo`. Only the source tarball and the finished `.deb`/`.rpm` pass through a host folder. Before, the build tree and crate cache were bind-mounted from the host; on the Windows release PC Docker Desktop runs containers in a WSL 2 VM, so cargo worked across the Windows/Linux file boundary, which is slow and made WSL show its "I/O intensive operation like cargo on your Windows drives" tip ([Microsoft note](https://learn.microsoft.com/en-us/windows/wsl/filesystems#file-storage-and-performance-across-file-systems)).
- `--cache-dir` now defaults to none (the Docker volume); setting it still bind-mounts a host folder. The old default folder `~/.cache/p2p-ai-tauri-cargo` is no longer used and can be deleted.
- `scripts/release.py binaries`: on Windows hosts without `--cache-dir`, the Go module and build cache is the Docker volume `p2p-ai-gocache` instead of `~/.cache/p2p-ai-gocache` (same WSL slowness). POSIX hosts keep the host folder.
- `deploy/Dockerfile.build.tauri-linux` creates `/home/builder/.cargo` owned by UID 10001, so a new cache volume gets that owner.

### Tests
- `scripts/test_release_app.py`: 15 passed, including 3 new tests for the mounts ([run](../HistoryTest/runs/2026-11-21_121135Z_release-app_15441e7/RUN.md)). The real container build was not run in the cloud (no Docker daemon there); the next PC Linux build exercises it.
- `scripts/test_release.py` + `scripts/test_release_app.py`: 60 passed, with 2 new tests for the Go cache volume ([run](../HistoryTest/runs/2026-11-21_154302Z_release_e5d8da1/RUN.md)).

## 2026-11-18 - Desktop app and IDE v0.1.0 release candidates (draft)

### Added
- Draft GitHub releases `desktop-v0.1.0` (P2P-AI) and `v0.1.0` (P2P-AI-IDE): Windows NSIS and MSI, Linux deb and rpm, CycloneDX SBOM, notices and a cosign-signed `SHA256SUMS` made with the key in `docs/files/release-signing-key.pub`. Built from the tagged commits on the owner's PC; not published yet. Build and sign: [run](../HistoryTest/runs/2026-11-18_011537Z_installers_14b630b/RUN.md); upload: [run](../HistoryTest/runs/2026-11-18_041200Z_installers_14b630b/RUN.md).

### Security
- The release tags are annotated but not GPG/SSH-signed (no signing key on the PC yet); the Windows installers have no Authenticode signature (owner's choice). The Linux builder image scan (trivy) found 196 fixable HIGH Debian findings, mostly WebKitGTK; the image is build-only and not shipped. Follow-up: package-upgrade layer or a Debian 13 base.

## 2026-11-18 - Python node on Windows: toolkit files keep their bytes, a stopped Ollama is not hidden by the status cache

### Fixed
- `scripts/local_ci.py`: a reused worktree is checked out again from scratch when a `.gitattributes` changes. Git leaves unchanged files alone when only the attributes change, so the PC's worktree kept the CRLF toolkit files after `-text` was added, and 5 `test_toolhost` tests still failed there while a fresh clone passed. The runner picks this up once it is on `main` (runner update: `git fetch --depth 1 origin main && git reset --hard origin/main` in the runner clone).
- `.gitattributes`: the node toolkits (`P2P-AI-Nodes/Python/p2pnode/toolkits/`, `P2P-AI-Nodes/Go/internal/node/toolkits/`) are checked out byte for byte (`-text`). With `core.autocrlf=true`, Windows checkouts turned them into CRLF, their SHA-256 pins no longer matched, and the workspace tools stayed off (6 `test_toolhost` failures on the PC). An existing Windows clone needs one fresh checkout of those folders.
- `p2pnode/ollama.py` `_status_read`: a connect that times out trips the breaker and is now raised instead of answered from the cache. On Windows a connect to a stopped local Ollama takes about 2 s (longer than `STATUS_TIMEOUT_S`), so the node kept advertising its last model list for up to `STATUS_STALE_S` (60 s). This was found by `test_backend_breaker` on the PC. A slow read on a live backend still uses the cache. New test `test_a_connect_timeout_is_an_outage_not_a_slow_read`.
- Tests `test_toolhost::test_config_requires_workspace_root_for_tools` and `test_workspace::test_config` used `/usr/bin/node` and `/srv/ws`, which are not absolute on Windows; they now build an absolute path for the OS. Tests: [run](../HistoryTest/runs/2026-11-18_011600Z_node-python_14b630b/RUN.md) (Linux; the Windows run is on the PC's local CI).

## 2026-11-17 - User guide with screenshots of the desktop app and the website

### Added
- [docs/user-guide.md](user-guide.md): a friendly screenshot tour of every page of the desktop app (Node and Gateway views, light and dark) and the website (chat, projects, keys, usage, joining, account security, admin pages), with what each page shows and how to use it.
- `docs/images/desktop/` (27 pictures) and `docs/images/web/` (13 pictures), taken from the real interfaces with sample data.
- `P2P-AI-Desktop/app/tests/docs-shots.mjs` and `P2P-AI-Web/TypeScript/scripts/docs-shots.mjs`: retake the pictures from the current code ([commands/docs-screenshots.md](commands/docs-screenshots.md)).

### Changed
- README.md: a "See it" section with screenshots linking into the user guide; tutorial.md and docs/README.md link the guide.

### Tests
- Desktop screenshots: [run](../HistoryTest/runs/2026-11-17_224837Z_docs-shots_858ff7d/RUN.md), 27 pictures, exit 0. Website screenshots: [run](../HistoryTest/runs/2026-11-17_224909Z_docs-shots_858ff7d/RUN.md), 13 pictures, exit 0. TandemForge's 18 screenshots (its evidence lives here): [run](../HistoryTest/runs/2026-11-17_225358Z_tandemforge-docs-shots_7bd3cd1/RUN.md).

## 2026-11-17 - Go node tests run on Windows: no p2preach hang, no POSIX mode checks there; npm audit gate in local CI

### Changed
- `scripts/local-ci.json`: P2P-AI-IDE `supply-chain` and TandemForge `frontend` run each repo's `scripts/npm_audit_gate.py` (and its unit tests) instead of `npm audit --audit-level=high`: shipped dependencies stay strict, and dev-only advisories with no fix are let through only when listed with an expiry (owner's choice for GHSA-fc5q-39xc-vjpf, picomatch). Branches without the script fail that step until they merge `main`.

### Fixed
- `cmd/p2preach` `TestRelayCommandArguments` hung on the Windows PC until the 10-minute `go test` timeout: Windows has no POSIX modes, so the "mode 0644 key" case loaded its key and `serve` started for real. That case now runs on POSIX only, and every argument case is bounded to 15 s, so a case that starts a command fails with a message instead of hanging. `TestKeygen`'s mode checks are POSIX-only too.
- `internal/node` `TestHistoryFileBoundsLinksAndDrop` expected mode 0600, which Windows never reports; the mode check is POSIX-only, and the link checks are skipped (logged) when Windows refuses to create a symbolic link without Developer Mode. The product's checks are unchanged. Tests: [run](../HistoryTest/runs/2026-11-17_233305Z_node-go_858ff7d/RUN.md) (Linux; Windows test binaries compile, the PC run is still to do).

## 2026-11-17 - Release script reads its secrets from the environment; test image clean-up

### Added
- `scripts/release-pc.ps1 -FromEnv`: the `sign`, `publish` and `rotate-key` stages read `COSIGN_PASSWORD` and `GHCR_TOKEN` from the process or the current user's environment instead of prompting, so the operator can leave a run unattended ([commands/release-pc.md](commands/release-pc.md)). With `rotate-key`, `COSIGN_PASSWORD` is the new key's passphrase (16 characters or more, unchanged rule).
- `release-pc.ps1 -Stage delete-test-images`: deletes the `p2p-ai-test-*` GHCR packages left by test publishes (only names that match `^p2p-ai-test[a-z0-9-]*$`; a missing package is reported, not an error).

### Fixed
- `release.py verify --images` on a multi-arch release wanted an SPDX attestation on the image index, but `publish --platforms` attests the SBOM and provenance on each platform manifest. The index is now checked for its signature only, every platform manifest for provenance and SBOM, and an image with no platform line fails. Tests: [run](../HistoryTest/runs/2026-11-17_200909Z_release_325d395/RUN.md), 43 of 43 pass.
- `release.py verify --images` failed with `UNAUTHORIZED` on private GHCR packages: it now pulls with `REGISTRY_USERNAME`/`REGISTRY_PASSWORD` when they are set, through the same owner-only temporary Docker config as `publish` (token never on a command line). Tests: [run](../HistoryTest/runs/2026-11-17_200627Z_release_3017a96/RUN.md), 41 of 41 pass.

- PC, multi-arch GHCR test release (gateway and node-go, amd64 and arm64): pushed, signed, provenance and SBOM attested per platform, and `verify --images` passes ([run](../HistoryTest/runs/2026-11-17_201200Z_release_32ae35c/RUN.md)); all eight installers built and signed ([run](../HistoryTest/runs/2026-11-17_194142Z_installers_3017a96/RUN.md)).

### Changed
- New release signing key in `docs/files/release-signing-key.pub` (rotated on the PC; the old key's passphrase was too short to use). No public release was signed with the old key.

### Tests
- PC unattended run ([run](../HistoryTest/runs/2026-11-17_192805Z_installers_728f134/RUN.md)): key rotated, test packages deleted, desktop Windows `.exe`/`.msi` and Linux `.deb`/`.rpm` built (the Linux builder now works on Rust 1.93). The IDE stopped at the licence gate (stale notices file, fixed in P2P-AI-IDE); sign and publish were not reached.

## 2026-11-17 - Security to-do sweep, part 7: Windows toolkit isolation

### Added
- Go node on Windows: with `mcp_host.network_isolation` `auto` or `required`, the workspace toolkit runs in an
  AppContainer with no capabilities (`toolhost_windows.go`): no network (loopback included), files only in the
  toolkit folder and `workspace_root`, no child processes, and it dies with the node ([feature](features/node-workspace-tools.md#start-and-supervision)).
  `required` is now accepted on Windows. `golang.org/x/sys` is a direct dependency (it was already in the module graph).

### Fixed
- Toolkit start under `auto`: a toolkit refused at the handshake (wrong server, version, MCP version or manifest) is
  no longer retried without isolation; only a child that never answers `initialize` falls back.

### Known (not changed)
- Windows only, also on main: `TestHistoryFileBoundsLinksAndDrop` fails its file-mode check, and
  `cmd/p2preach` `TestRelayCommandArguments` hangs until the test timeout.

Test runs: [Linux and Windows vet](../HistoryTest/runs/2026-11-17_201651Z_node-go_787ab81/RUN.md), Windows PC rounds [1](../HistoryTest/runs/2026-11-17_195600Z_node-go_ed5ecfe/RUN.md) (fail), [2](../HistoryTest/runs/2026-11-17_200500Z_node-go_c45565d/RUN.md) (fail), [3](../HistoryTest/runs/2026-11-17_201348Z_node-go_93d41c3/RUN.md) (partial) and [4](../HistoryTest/runs/2026-11-17_201658Z_node-go_787ab81/RUN.md) (pass).

## 2026-11-17 - Security to-do sweep, part 6: passkey sign-in on the account service

Pheonix chose the universal account service as the first home for passkeys (2026-11-17).

### Added
- Passkey (WebAuthn) sign-in on `p2p-accounts`: a "Sign in with a passkey" button (no email or password), an "Add a
  passkey on this device" step after a password sign-in, and `GET`/`DELETE /v1/me/passkeys` ([feature](features/account-service.md#passkeys-webauthn)).
  ES256, EdDSA and RSA 3072+, user verification required, no attestation, up to 10 per account. No new settings and no
  new Go module.
- `scripts/account_passkey_browser.mjs`: headless Chromium with a virtual authenticator against the real binary
  ([command](commands/account-passkey-browser.md)).

### Fixed
- The account service's sign-in page did not work in real browsers: with `Referrer-Policy: no-referrer`, the browser
  sent `Origin: null` on the form POST and the CSRF Origin check refused it ("The form expired"). The pages now send
  `Referrer-Policy: same-origin`. The smoke test missed this because it sends no Origin header.

### Tests
- Unit and attack tests, race detector, 21 test functions, 30 s CBOR fuzz ([run](../HistoryTest/runs/2026-11-17_194116Z_accounts_76ed3dd/RUN.md)); browser test
  12 of 12 ([run](../HistoryTest/runs/2026-11-17_194219Z_accounts_76ed3dd/RUN.md)); smoke test 25 of 25 ([run](../HistoryTest/runs/2026-11-17_194223Z_accounts_76ed3dd/RUN.md)).

## 2026-11-17 - Busy nodes stay routed while a real model runs

Found by the first real-model load runs (`load-soak.sh --real-model qwen2.5-coder:7b` on the PC): only 9 of 103 (Python nodes, [run](../HistoryTest/runs/2026-11-17_124415Z_load_119d06e/RUN.md)) and 2 of 50 (Go nodes, [run](../HistoryTest/runs/2026-11-17_130730Z_load_119d06e/RUN.md)) requests were answered. A busy node's next heartbeat came about 20 s late; the gateway's 6 s silence rule (acknowledgement timeout plus hold) then failed a second job queued for it, took the node out of routing and so also failed the job it was streaming. Every earlier soak used the instant mock Ollama.

### Fixed
- Go gateway (`node_attach.go`, busy keep-alive): every authenticated node request (heartbeat, token event, command result) counts as contact, and the silence and acknowledgement rules count from the latest one; a node running a job it acknowledged gets `GATEWAY_HEARTBEAT_TIMEOUT_SEC` (default 30 s) instead of the 6 s rule. Idle nodes and real partitions keep the fast failover. No new setting.
- Go and Python nodes: Ollama `/api/tags` and `/api/ps` reads on the heartbeat loop and in the job policy check are bounded to 2 s; after a timeout the last good reading (at most 60 s old) is used and the backend is not asked again for 2 s. Other backend errors still fail at once. NODE-SPEC section 4 "Heartbeats while busy".

### Added
- `scripts/busy_heartbeat_e2e.py` ([commands/busy-heartbeat-e2e.md](commands/busy-heartbeat-e2e.md)): real gateway, two real nodes, real Ollama or the new busy-model mock (`MOCK_OLLAMA_BUSY_S` in `deploy/mock_ollama.py`: 8 s answers, status reads stall while one runs).

### Tests
- Busy-model mock BEFORE the fix (main bf6c7c3): Python nodes 0 of 12 answered ([run](../HistoryTest/runs/2026-11-17_141428Z_busy-heartbeat_bf6c7c3/RUN.md)), Go nodes 0 of 12 ([run](../HistoryTest/runs/2026-11-17_141553Z_busy-heartbeat_bf6c7c3/RUN.md)), with the PC's 502s and log lines (fail, as expected).
- AFTER the fix: Python 12 of 12 ([run](../HistoryTest/runs/2026-11-17_141510Z_busy-heartbeat_75bd1b3/RUN.md)), Go 12 of 12 ([run](../HistoryTest/runs/2026-11-17_141645Z_busy-heartbeat_75bd1b3/RUN.md)), no false departure, both nodes online at every sample.
- Real Ollama on the cloud machine (qwen2.5:0.5b on CPU, 2 clients, 10 requests, answers about 15-17 s each): Python nodes 10 of 10 ([run](../HistoryTest/runs/2026-11-17_151030Z_busy-heartbeat_75bd1b3/RUN.md)), Go nodes 10 of 10 ([run](../HistoryTest/runs/2026-11-17_151155Z_busy-heartbeat_75bd1b3/RUN.md)), no false departures, both nodes online at every sample. An earlier real-Ollama run is kept and marked invalid: the cloud Ollama runner wedged ([run](../HistoryTest/runs/2026-11-17_141735Z_busy-heartbeat_75bd1b3/RUN.md)). The PC re-run with `qwen2.5-coder:7b` is still to do.
- Gateway unit tests, all packages pass ([run](../HistoryTest/runs/2026-11-17_140835Z_gateway_75bd1b3/RUN.md)); Go node all pass ([run](../HistoryTest/runs/2026-11-17_141039Z_node-go_75bd1b3/RUN.md)); Python node 979 passed, 11 skipped ([run](../HistoryTest/runs/2026-11-17_141117Z_node-python_75bd1b3/RUN.md)); mock drift check 9 of 9 ([run](../HistoryTest/runs/2026-11-17_141424Z_mock-ollama_75bd1b3/RUN.md)).
- Still to do on the PC: re-run `load-soak.sh --real-model qwen2.5-coder:7b` for Python and Go nodes once the 24 h soak frees Docker.

## 2026-11-17 - Admin GUI PC pass, first real-model load runs, 24 h soak started

### Added
- `scripts/admin_replicas_e2e.py` and `scripts/admin_phone_check.mjs`: sections B-D of the admin GUI PC checklist on real binaries: two Go gateways on a real Redis (shared audit, usage history and job list, Redis outage fallback, history file reload), the admin allow-list on the Go gateway, and the admin page at 390 px in a real browser (the `--rust` and `--python` checks were dropped when this merged after ADR-031; [run](../HistoryTest/runs/2026-11-17_183016Z_admin-gui_d07970b/RUN.md)) ([command](commands/admin-replicas-e2e.md)).
- `scripts/load-soak.sh --real-model MODEL` with the TEST ONLY overlay `deploy/compose.load-real.yml`: both test nodes serve a model of the host's Ollama through ollama-guard ([command](commands/load-test.md), [configuration](configuration/compose-load.md#real-model-overlay)).

### Tests
- Cloud 41 of 41 ([run](../HistoryTest/runs/2026-11-17_084453Z_admin-gui_ddb634a/RUN.md)). Windows PC: native tests of all four gateways pass, govulncheck finds GO-2026-6859 in the PC's Go 1.27.3 standard library (fixed in 1.27.4) ([run](../HistoryTest/runs/2026-11-17_085054Z_admin-gui_259cd1a/RUN.md)); B 18/18 and C 10/10 on Go and Rust ([run](../HistoryTest/runs/2026-11-17_090500Z_admin-gui_119d06e/RUN.md)); D 15 of 17 in headless Edge, each page logging one browser-level 404, most likely `/favicon.ico` ([run](../HistoryTest/runs/2026-11-17_091600Z_admin-gui_ac649a2/RUN.md)). Harness-fix attempts are kept too ([1](../HistoryTest/runs/2026-11-17_085500Z_admin-gui_259cd1a/RUN.md), [2](../HistoryTest/runs/2026-11-17_091427Z_admin-gui_3a5ed45/RUN.md)).
- Real-model load runs **fail** (qwen2.5-coder:7b on the PC's host Ollama): with Python nodes 9 of 103 answered ([run](../HistoryTest/runs/2026-11-17_124415Z_load_119d06e/RUN.md)), with Go nodes 2 of 50 ([run](../HistoryTest/runs/2026-11-17_130730Z_load_119d06e/RUN.md)). Open finding: after a node takes a real job its next heartbeat comes about 20 s later, past the gateway's silent-answer grace (`GATEWAY_NODE_ACK_TIMEOUT_SEC` 5 s plus the hold), so the gateway marks it departed, fails the job with 502 and both nodes flap in and out of routing.

## 2026-11-17 - Python node: direct QUIC path through both NATs (ADR-026 phase 2b, part 2)

## 2026-11-17 - Account service on Windows: secret files written again

### Fixed
- On Windows every write of the account service's state and key files failed with "Access is denied.", so the service could not start and 16 Go tests failed in local-ci. Cause: the protected DACL was set on a handle from `os.CreateTemp`, which has no `WRITE_DAC` right. The temporary file is now created with `CreateFileW(CREATE_NEW)` carrying the protected owner-only DACL, the same way the node key file is (`internal/accounts/perms_windows.go`, `store.go`).
- `docs/SECURITY-LOG.md`: the body of the 2026-11-17 "Account service: owner-only file checks on Windows (DACL)" entry had been merged under the "TandemForge Windows sandbox" heading, replacing that entry's body; both are restored.

### Tests
- Linux with the race detector: pass ([run](../HistoryTest/runs/2026-11-17_135504Z_accounts_a5688df/RUN.md)). Windows: `go vet` and a test build pass ([run](../HistoryTest/runs/2026-11-17_135512Z_accounts_a5688df/RUN.md)); the tests themselves run in the next local-ci run on the Windows PC. Full Go module on Linux: pass ([run](../HistoryTest/runs/2026-11-17_135513Z_gateway_a5688df/RUN.md)).

## 2026-11-17 - Sharded runtime: Qwen3 MoE stages

Second half of the "Qwen3 dense then Qwen3 MoE" step Pheonix chose. Guide: [sharded-inference.md, Qwen3 MoE](../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md#qwen3-moe-qwen3moe).

### Added
- C++ stage executor: Qwen3 mixture-of-experts models (`qwen3moe`, for example Qwen3-30B-A3B and qwen3-coder:30b). Each layer's FFN routes every token to its top `expert_used_count` experts and sums their outputs, the same graph as llama.cpp.
- `P2P-AI-Distributed/CPP/tools/make_tiny_qwen3moe.py`: writes a tiny random qwen3moe GGUF (f32 or Q8_0) for tests, so the MoE path can be checked without a 17 GB download.
- `test_sharded`: ten MoE metadata refusal cases and one accepted header, written as small GGUF files by the test itself.

### Changed
- The stage graph's node limit also grows with the number of active experts.

### Tests
- CPU: full ctest with Qwen2.5-0.5B, Qwen3-0.6B split, tiny MoE f32 split equal to llama.cpp; the two Q8_0 MoE fixtures differ from llama.cpp after a few tokens ([run](../HistoryTest/runs/2026-11-17_131828Z_sharded_8bd0142/RUN.md)).
- Diagnostic: with llama.cpp's baseline on an f32 KV cache (temporary patch), both Q8_0 MoE fixtures match all 12 tokens, so the difference is the baseline's f16 KV cache on near-tied logits, not the MoE graph ([run](../HistoryTest/runs/2026-11-17_132313Z_sharded_8bd0142/RUN.md)).
- Vulkan (Mesa llvmpipe): Qwen3-0.6B and the tiny MoE f32 split equal llama.cpp with the experts on the device; the Q8_0 fixtures differ (experts only at the 12th token, all matrices a few tokens in) ([run](../HistoryTest/runs/2026-11-17_132529Z_sharded_8bd0142/RUN.md)).
- The real 30B MoE model has not been run. It belongs with the PC run.

## 2026-11-17 - Sharded runtime: a stage can run on a GPU

Pheonix chose Vulkan first, the project's own stage runtime (not llama.cpp RPC), Qwen3 next, and tests on the PC only for now. Plan: "Sharded inference and GPU backends plan" (project doc). Guide: [sharded-inference.md, GPU stages](../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md#gpu-stages).

### Added
- C++ stage executor: `GgmlStageConfig::backend` and `gpu_device_index`. A stage's weights and KV cache go to one GPU device (Vulkan, ROCm/HIP, CUDA or Metal, as compiled in), and each step runs through a ggml scheduler with the CPU as fallback.
- `p2p_stage_worker` and `p2p_stage_head`: `--backend cpu|vulkan|rocm|hip|cuda|metal` and `--gpu-device N` ([worker](commands/p2p-stage-worker.md), [head](commands/p2p-stage-head.md)). A startup line names the device and how much memory the stage uses.
- `resolve_inference_device()` (gguf_inference.hpp): the device rule the whole-model engine already used, shared with the stages.
- `test_sharded`: `P2PGPU_TEST_STAGE_BACKEND`, `P2PGPU_TEST_HEAD_GPU`, `P2PGPU_TEST_TAIL_GPU` run the real-model split on a GPU and compare it with single-node llama.cpp on the CPU. For the PC run with a 32B model: `P2PGPU_TEST_SPLIT` (uneven split), `P2PGPU_TEST_MAX_MODEL_GIB` and `P2PGPU_TEST_BASELINE=0`, plus a tokens-per-second line.
- Stage executor: Qwen3 dense models (`qwen3`): a norm on each Q and K head, no biases, and the head size from `attention.key_length` ([guide](../P2P-AI-Distributed/CPP/docs/features/sharded-inference.md#qwen3-dense)).

### Changed
- Weights the device cannot use for their op stay in host memory. Example: the 0.5B model's 145 MB output matrix is larger than the software Vulkan driver's largest storage buffer, so it stays on the CPU.
- Stages check the device's free memory before allocating, and the graph size grows with the stage's layer count.

### Fixed
- `test_inference` assumed no GPU device would ever be present. With one, loading its non-runnable test file gives `ModelNotAllowed`, which is right.

### Tests
- S0, before the change: the real Qwen2.5-0.5B split on the CPU, 19 of 19 suites ([run](../HistoryTest/runs/2026-11-17_085509Z_sharded_7d7ef72/RUN.md)).
- CPU build after the change: 19 of 19 ([run](../HistoryTest/runs/2026-11-17_090744Z_sharded_b2cf6ca/RUN.md); re-run [run](../HistoryTest/runs/2026-11-17_091006Z_sharded_8639108/RUN.md)).
- Vulkan build, both stages on Vulkan with Mesa's software driver: first run 18 of 19 because of the test expectation above ([run](../HistoryTest/runs/2026-11-17_090832Z_sharded_b2cf6ca/RUN.md)), re-run 19 of 19 plus the whole-model Vulkan smoke ([run](../HistoryTest/runs/2026-11-17_091053Z_sharded_8639108/RUN.md)). The split's 12 tokens equal the CPU baseline.
- Test knobs for the PC run: 19 of 19 with an uneven 16:8 split ([run](../HistoryTest/runs/2026-11-17_124621Z_sharded_b0085b4/RUN.md)); 19 of 19 after freeing the first stage pair before the tamper check ([run](../HistoryTest/runs/2026-11-17_125010Z_sharded_620d6a9/RUN.md)).
- Qwen3-0.6B split 14:14: the same 12 tokens as single-node llama.cpp, on the CPU ([run](../HistoryTest/runs/2026-11-17_125720Z_sharded_9ff9c55/RUN.md)) and with both stages on Vulkan ([run](../HistoryTest/runs/2026-11-17_125859Z_sharded_9ff9c55/RUN.md)). Each run also has the full ctest with Qwen2, 19 of 19.
- Not yet run on a real GPU. The 7900 XT + RX 580 run on Pheonix's PC is next (single host).

## 2026-11-17 - Go node: file history of project copies

### Added
- NODE-SPEC 9.2 and the Go node's file history (gap G2 for the desktop Files and history page): every file a workspace tool created, changed, moved or deleted, folders made, snapshot restores and copy refreshes, with sizes and line counts, kept per project copy in `.hist-<id>.jsonl` and served on the loopback status server as `GET /changes`. Metadata only; removed with the copy.

### Tests
- Cloud: 4 new tests and every Go package ([run](../HistoryTest/runs/2026-11-17_130005Z_node-go_b21c1a0/RUN.md)).

## 2026-11-17 - Desktop app and IDE installers, licence gate, multi-arch images with signed provenance

Thread "Ship signed installers and releases". Pheonix's choice (2026-11-17): the first installers have no Authenticode
signature; cosign-signed `SHA256SUMS` only.

### Added
- `scripts/release_app.py` (`build`, `sign`, `verify`, `upload`): Windows NSIS/MSI and Linux .deb/.rpm installers for the
  desktop app (`--app desktop`, tag `desktop-vX.Y.Z`) and the IDE (`--app ide --repo ...`), with LICENSE, NOTICE, notices,
  SBOM and build info; signed with the project cosign key; uploaded to a **draft** GitHub release with `gh`
  ([command](commands/release-app.md), [feature](features/desktop-installers.md)). Optional `--sign-thumbprint` for Authenticode later.
- `deploy/Dockerfile.build.tauri-linux`: pinned, non-root build environment for the Linux packages.
- `scripts/release-pc.ps1`: runs the build, sign, publish and upload stages on the Windows PC, reading the cosign passphrase and GHCR token with `Read-Host -AsSecureString` ([command](commands/release-pc.md)).
- `scripts/third_party_notices.py`: deny-by-default licence gate and `THIRD-PARTY-NOTICES.txt`, now committed in
  `P2P-AI-Desktop/app/src-tauri/` and bundled into the app ([command](commands/third-party-notices.md)).
- `release.py publish --platforms linux/amd64,linux/arm64`: multi-arch images with buildx, `cosign sign --recursive`, and
  cosign-signed SLSA provenance and SBOM per platform; `verify --images` checks them ([command](commands/release.md)).
- `release.py sign --dir` (a folder inside `dist/` only).
- Licence review of what ships: [files/licence-review.md](files/licence-review.md).

### Changed
- `tauri.conf.json` of the desktop app: publisher, licence, per-user NSIS install, SHA-256 signing digest, licence resources.
- `release.py publish` checks that `COSIGN_PASSWORD` unlocks `cosign.key` and that it matches `cosign.pub` before it builds or pushes anything. The first PC run pushed a test image and only then failed to sign it.
- The Linux builder now uses `rust:1.93-bookworm`; Tauri 2.12 needs Rust 1.90 or later, and the first PC build failed on 1.88.
- `release-pc.ps1` works in Windows PowerShell 5.1 without `-Root`, and has a `rotate-key` stage.

### Tests
- Cloud: release_app and notices unit tests 12 of 12 ([run](../HistoryTest/runs/2026-11-17_085240Z_release_13b1bc5/RUN.md)); release.py
  35 of 36, the one failure is on main already (desktop-commander sandbox missing from `IMAGES`)
  ([run](../HistoryTest/runs/2026-11-17_085241Z_release_13b1bc5/RUN.md)); licence gate on the desktop app
  ([run](../HistoryTest/runs/2026-11-17_085241Z_release_13b1bc5-2/RUN.md)); Linux .deb/.rpm build with the licence files installed
  ([run](../HistoryTest/runs/2026-11-17_085431Z_installers_13b1bc5/RUN.md); an earlier attempt is marked invalid:
  [run](../HistoryTest/runs/2026-11-17_085339Z_installers_13b1bc5/RUN.md)). Windows installers, the Docker builder, signing and the
  upload are pending the first PC run.
- PC, first run: desktop Windows NSIS + MSI built; the Linux builder failed on Rust 1.88 (fixed: 1.93); a GHCR test push succeeded but signing failed on the passphrase, leaving an unsigned test image (fixed: key check before push) ([run](../HistoryTest/runs/2026-11-17_124411Z_installers_db30056/RUN.md)). Cloud unit tests after the fixes ([run](../HistoryTest/runs/2026-11-17_124344Z_release_479c891/RUN.md)).

## 2026-11-17 - Opt-in end-to-end request tracing (OpenTelemetry)

From the resolved-threads audit (2026-11-17): tracing across the gateway, nodes and the desktop app, opt-in, with no prompt contents or secrets in spans. Feature page: [features/request-tracing.md](features/request-tracing.md).

### Added
- Go gateway: `GATEWAY_TRACING=otlp` records a span tree per request (`gateway.request`, one `node.attempt` per node tried, and for attached nodes `node.ack_wait`, `node.generate` and the node-reported `backend.load`, `backend.prompt_eval`, `backend.eval`) and sends it as OTLP/HTTP JSON to `GATEWAY_TRACING_ENDPOINT`. Also `GATEWAY_TRACING_SAMPLE`, `GATEWAY_TRACING_TRUST_PARENT`, `GATEWAY_TRACING_SERVICE_NAME` and the secret `GATEWAY_TRACING_HEADERS(_FILE)` ([configuration/gateway-tracing.md](configuration/gateway-tracing.md)). Standard library only.
- HTTP nodes, the local Ollama and embedding calls receive a W3C `traceparent`; attached nodes in all five languages need no change.
- Access log lines of traced requests carry `trace_id`; `/metrics` gets `p2p_gateway_trace_spans_exported_total`, `p2p_gateway_trace_spans_dropped_total` and `p2p_gateway_trace_export_failures_total`; the admin settings catalog lists the tracing keys.
- Volunteer setup: `setup.sh --tracing` and the desktop app's **Request tracing** checkbox (Extras, experimental) add `deploy/volunteer/compose.tracing.yml`, a local Jaeger 2.23.0 viewer at `http://localhost:16686` (127.0.0.1 only).
- `docker-compose.yml` and `deploy/gateway/compose.yml` pass the tracing keys through from `.env`.
- `scripts/tracing_e2e.py`: the tracing against a real Jaeger ([command](commands/tracing-e2e.md)).

### Tests
- Cloud: Go gateway vet, full suite and 15 tracing tests passed ([run](../HistoryTest/runs/2026-11-17_085503Z_tracing_25c2313/RUN.md); recorded as fail because a pinned old govulncheck could not load the module, re-run passed: [govulncheck](../HistoryTest/runs/2026-11-17_085725Z_tracing_25c2313/RUN.md)). Real Jaeger 14 of 14 ([run](../HistoryTest/runs/2026-11-17_085728Z_tracing_25c2313/RUN.md)). Volunteer option, compose hardening and desktop core ([run](../HistoryTest/runs/2026-11-17_085734Z_tracing_25c2313/RUN.md)). A data race in the exporter's start, found with `-race`, is fixed; tracing tests 30 times with `-race` and the full suite pass ([run](../HistoryTest/runs/2026-11-17_124915Z_tracing_644074c/RUN.md)).

## 2026-11-17 - Security to-do sweep, part 5: p2psandbox firewall note

### Changed
- `P2P-AI-Nodes/Go/cmd/p2psandbox/main_windows.go`: the `TODO(security)` about firewall rules that name the program
  also covering a copy of it is closed. The VM setup (`deploy/volunteer/windows/oem/p2p/setup-runner.ps1`, step 4)
  already names the local port and `LocalSubnet` in the only allow rule, which is inbound; the comment now says so.
  Comment only, no code change. Checked with gofmt and `GOOS=windows go vet` ([run](../HistoryTest/runs/2026-11-17_125639Z_node-go_8018c5b/RUN.md)).

## 2026-11-17 - Python node: built-in relay dial (ADR-026 phase 2b, part 1)

Pheonix: D8 "both" (2026-11-16: ship `p2preach` first, then a native Python dial side) and "Keep moving forward with the rest" (2026-11-17).

### Added
- Python node: `reach` block in `node.json` (`relays`, `ca_file`, `allow_private_relay`). The node reaches a gateway behind NAT through its relays by itself, without a separate `p2preach dial` process; TLS to the gateway stays end to end ([feature](features/python-node-reach.md), NODE-SPEC section 10).
- `p2pnode/reach.py` and `tests/test_reach.py`, including an interop test with the real `p2preach relay` and `p2preach serve` (set `P2PREACH_BIN`).

### Tests
- Cloud: 27 of 27 reach tests with the Go interop, whole Python node suite 952 passed ([run](../HistoryTest/runs/2026-11-17_124717Z_node-python_8703dd3/RUN.md)); 969 passed after merging main ([run](../HistoryTest/runs/2026-11-17_125153Z_node-python_ddcfc2b/RUN.md)).

## 2026-11-17 - Security to-do sweep, part 4: gateway certificate revocation decided

### Changed
- The open CRL/OCSP item for the gateway certificate is closed as an accepted risk: nodes rely on pins and short-lived
  certificates instead ([features/node-gateway-tls.md](features/node-gateway-tls.md#why-nodes-do-not-check-crl-or-ocsp)). Docs only, no code change.

## 2026-11-17 - Desktop app: Network page

### Added
- Network page (redesign R6). On a node: which gateway the node works for, the address it dials, local or through the relay, how the gateway's certificate is checked, and whether the node is joined. With a gateway: a map of the hub, this gateway, its member gateways and its nodes by cluster.
- Core `network.rs` and the shell command `node_link` (51 commands in all; the count in `main.rs` was also behind by two since the Connectivity page).

### Tests
- Cloud: core and shell, node unit tests 17 of 17, UI smoke 62 of 62 ([run](../HistoryTest/runs/2026-11-17_125123Z_desktop_f6b2b81/RUN.md)); the node link from a real setup's `.env` on the PC ([run](../HistoryTest/runs/2026-11-17_125247Z_desktop_f6b2b81/RUN.md)).

## 2026-11-17 - Housekeeping: web search and Context7 lookup, Linux image builds, large-repo pool test

### Added
- Go gateway tools `web_search` and `docs_lookup` (toolkits `web-search`, `docs-lookup` 0.1.0), off by default: a `web_fetch` of the operator's template `GATEWAY_NET_SEARCH_URL` / `GATEWAY_NET_DOCS_URL` (for example DuckDuckGo HTML, SearXNG, Context7), with the caller's words escaped for their place and the first call per run to the provider's host waiting for the owner ([feature](features/web-search.md)).
- `TestLargeRepoBuild`: context pool build, load, search and rebuild on a large real corpus, run on demand with `CONTEXTPOOL_LARGE_REPO`.
- `.gitleaksignore` for the five rotated development values of commit `3a6d2fd` ([files](files/gitleaks-config.md)).

### Changed
- UBI 9 sandbox images: `gcc` pin 11.5.0-14.el9 to 11.5.0-17.el9_9 (the old build left the repositories) ([pins](files/os-package-pinning.md)).

### Fixed
- Context pool: a no-change rebuild read again every file refused for its content (3 418 of 43 390 in the large test); those keep their verdict now while path and digest match ([feature](features/context-pool.md)).

### Tests
- Cloud image builds, first on real images: desktop-commander-debian12 ([run](../HistoryTest/runs/2026-11-17_084403Z_sandbox-images_975420c/RUN.md)), dev-all-debian12 ([run](../HistoryTest/runs/2026-11-17_084939Z_sandbox-images_cc11aa0/RUN.md)), dev-core-debian12 ([run](../HistoryTest/runs/2026-11-17_084837Z_sandbox-images_975420c/RUN.md)), dev-core-ubuntu2604 ([run](../HistoryTest/runs/2026-11-17_084940Z_sandbox-images_cc11aa0-2/RUN.md)), dev-core-ubi9 after three failed attempts that are kept with notes ([run](../HistoryTest/runs/2026-11-17_091251Z_sandbox-images_bee8953/RUN.md)).
- Desktop Commander end-to-end on the real image, 17 of 17 ([run](../HistoryTest/runs/2026-11-17_084845Z_desktop-commander_975420c/RUN.md)); test matrix on the three real dev-core images, 20 of 20 ([run](../HistoryTest/runs/2026-11-17_091317Z_test-matrix_bee8953/RUN.md)).
- Gateway and contextpool packages pass ([run](../HistoryTest/runs/2026-11-17_091331Z_gateway_bee8953/RUN.md)); large-repo test fail then pass after the fix ([run](../HistoryTest/runs/2026-11-17_091512Z_contextpool_bee8953/RUN.md), [run](../HistoryTest/runs/2026-11-17_124409Z_contextpool_1f024b5/RUN.md)).
- Licence review unit tests 11 of 11 ([run](../HistoryTest/runs/2026-11-17_091628Z_licence-review_bee8953/RUN.md)); report regenerated after Next.js 16.4.6, unchanged, 1 package still open ([run](../HistoryTest/runs/2026-11-17_091629Z_licence-review_bee8953/RUN.md)).
- gitleaks 8.30.1 full history: the rotated values are ignored; 45 older findings remain, sampled as test fixtures and placeholders, handed to the security thread for triage ([run](../HistoryTest/runs/2026-11-17_091632Z_secrets_bee8953/RUN.md)).

## 2026-11-17 - Per-dependency licence review

### Added
- `scripts/licence_review.py` ([command](commands/licence-review.md)): lists every third-party package of the shipped npm, Cargo, Go and hash-locked Python lockfiles with its licence and checks it against the new [licence policy](files/licence-policy.md). Unknown or missing licences are "review", never guessed as allowed. Report: [files/dependency-licences.md](files/dependency-licences.md); exceptions: [files/licence-exceptions.txt](files/licence-exceptions.txt). Unit tests in `scripts/test_licence_review.py`.

### Findings
- 2 283 packages: 2 197 allowed, 84 conditional (MPL-2.0 CSS crates in the desktop shell, LGPL `sharp-libvips` prebuilt libraries, `lightningcss` build tools), 1 accepted, 1 open: `buffers` 0.1.1 in the Desktop Commander image declares no licence.

## 2026-11-17 - Security to-do sweep, part 3: gateway `key_issuer` role for per-user keys

### Added
- Go gateway role `key_issuer`: it may `POST /v1/admin/keys` for role `user` only (the new key records the issuer as `issuer`) and `DELETE /v1/admin/keys/{id}` for keys it created (any other id answers 404). Every other route answers 403; 5 requests/s, burst 20, per issuer key. Only an admin can create one ([SPEC](../P2P-AI-Gateways/SPEC.md), [API](api/gateway.md)).
- Web app `GATEWAY_KEY_ISSUER_KEY` (and `_FILE`): when set, per-user gateway keys are issued and revoked with it instead of `GATEWAY_ADMIN_KEY`, so the web server no longer needs the admin key for them ([config](configuration/web-env.md), [feature](features/per-user-gateway-keys.md)). Both compose files pass `WEB_GATEWAY_KEY_ISSUER_KEY`.

### Tests
- Go gateway `go vet` and `go test ./...`, 5 of 5 packages ok, with 4 new key_issuer tests ([run](../HistoryTest/runs/2026-11-17_091317Z_gateway_36a3944/RUN.md)).
- Web unit tests 126 passed, with the new issuer-key test ([run](../HistoryTest/runs/2026-11-17_091321Z_web_36a3944/RUN.md)).

## 2026-11-17 - local-ci: fixes from the first PC passes

### Fixed
- `CARGO_TARGET_DIR` is now opt-in per check (`shared_cargo_target`, on for the IDE's Rust checks). Set for every check, it made P2P-AI's gateway conformance step miss the Rust binary in `./target` (false failures on PRs #563 and #564).
- New step key `if_file`: a step whose file the commit lacks is skipped (older PR branches without `scripts/test_local_ci.py`), and `venv` steps skip requirement files the commit lacks (PR #559).

### Tests
- PC, first scheduled passes over 10 commits: IDE 3 of 3 commits green; P2P-AI and TandemForge red on real findings, listed in the run ([run](../HistoryTest/runs/2026-11-17_085636Z_local-ci_debaf30/RUN.md)).
- Cloud: 24 of 24 ([run](../HistoryTest/runs/2026-11-17_124605Z_local-ci_dcf890c/RUN.md)).

## 2026-11-17 - Desktop app: Security page checked on real stack output

### Tests
- Windows PC, setup from main 9891896a with web tools: the isolation probes run with the app's arguments (3 networks, 20 checks each, all isolated) and real egress proxy lines (3 refused) are read correctly by core `security.rs`; new `tests/security_live.rs`, ignored by default ([run](../HistoryTest/runs/2026-11-17_124343Z_desktop_2c13468/RUN.md)).

## 2026-11-17 - Go gateway accepts universal account tokens (ADR-030 phase A2a); Go 1.27.4 pinned

### Added
- Go gateway: `GATEWAY_ACCOUNTS_ACCEPT` (off by default), `GATEWAY_ACCOUNTS_HOMES` and `GATEWAY_ACCOUNTS_KEY` (or `_FILE`). A 5-minute token from a pinned account service becomes that account's own user key on the gateway, so caps, usage, projects and trust work as for any key. Scopes are checked per route, and admin, node and federation routes refuse these tokens ([feature](features/gateway-universal-accounts.md), [settings](configuration/gateway-compose.md)). The three settings are in the gateway's settings schema, so the desktop app's Gateway settings page shows them.
- `scripts/gateway_accounts_e2e.py` ([command](commands/gateway-accounts-e2e.md)).

### Changed
- `P2P-AI-Gateways/Go/go.mod` has `toolchain go1.27.4`: Go 1.26.0 to 1.26.10 have standard library vulnerabilities that reach the gateway.

### Tests
- Full Go gateway module: the first run failed 2 settings-schema tests, which were fixed ([run](../HistoryTest/runs/2026-11-17_091233Z_gateway_7435590/RUN.md)); after the fix all packages pass ([run](../HistoryTest/runs/2026-11-17_091524Z_gateway_babbfc1/RUN.md)).
- Real gateway with the real account service: 14 of 14 ([run](../HistoryTest/runs/2026-11-17_091705Z_accounts_babbfc1/RUN.md)). Account service smoke test: 25 of 25 ([run](../HistoryTest/runs/2026-11-17_091714Z_accounts_babbfc1/RUN.md)).
- `go vet` and `govulncheck` on the whole module with the pinned toolchain: no vulnerabilities ([run](../HistoryTest/runs/2026-11-17_091716Z_gateway_babbfc1/RUN.md)).

## 2026-11-17 - Python node workspace tools checked on Windows

### Fixed
- `scripts/shell_session_stack_e2e.py` `child_env`: on Windows the children (Python, the Go gateway) now get
  `SystemRoot`, `SystemDrive` and a private `TEMP`; without them the mock Ollama never started.

### Tests
- Windows PC: `tests/test_toolhost.py` 11 passed, 6 POSIX-only skipped ([run](../HistoryTest/runs/2026-11-17_185018Z_node-python_7d1c3e0/RUN.md)).
- Windows PC: `python_node_delta_e2e.py --tools` on the real Go gateway, 19 of 19 ([run](../HistoryTest/runs/2026-11-17_185041Z_node-python_7d1c3e0/RUN.md)).

## 2026-11-17 - Python node: workspace tools (tools_v1)

The Python node, which TandemForge embeds, now runs the gateway's workspace file tools like the Go node (ADR-028 client
side; Pheonix chose on 2026-11-17 to reuse the Node.js toolkit).

### Added
- `p2pnode/toolhost.py`: the fs-workspace toolkit under Node.js 22.13+ with the Go node's flags, environment,
  handshake, manifest pin, limits and supervision, and the signed `workspace_tool` command with the Go node's checks.
  `tools_v1` and the `tools` description are advertised only while the toolkit runs.
- `p2pnode/toolkit.py` and `p2pnode/toolkits/fs_workspace/`: a byte-for-byte copy of the Go node's toolkit, every
  file pinned by SHA-256; the manifest digest uses Go's JSON encoding, so one pin serves both nodes.
- `mcp_host` in the Python node's `node.json` (same keys and ranges as the Go node; needs `workspace_root`).
- `scripts/python_node_delta_e2e.py --tools [--node]`: the edits are made through the real Go gateway's tool routes.
- The PyInstaller build of the Python node ships the toolkit files.

### Tests
- Cloud: Python node suite 940 passed, 9 skipped ([run](../HistoryTest/runs/2026-11-17_091310Z_node-python_5bb4573/RUN.md)).
- Cloud: real Go gateway with tools 19 of 19 ([run](../HistoryTest/runs/2026-11-17_091608Z_node-python_5bb4573/RUN.md)), without
  tools 14 of 14 ([run](../HistoryTest/runs/2026-11-17_091615Z_node-python_5bb4573/RUN.md)).
- Cloud: bandit (Low only, reviewed) and semgrep (clean) ([run](../HistoryTest/runs/2026-11-17_091621Z_node-python_5bb4573/RUN.md)).

## 2026-11-17 - Desktop Connectivity page (ADR-026 phase 5)

Pheonix: "Keep moving forward with the rest" (2026-11-17); decision Q2 (public STUN opt-in).

### Added
- Desktop app: the **Connectivity** page, in every role. "Can others reach me?" runs the reach image's NAT check against this setup's relays (public STUN servers only when ticked; the public address hidden until Show), lists the setup's relays and rendezvous, and shows what the gateway's and node's connectivity agents report: relay tunnel, rendezvous, punches, direct and relayed connections, router mapping ([feature](features/desktop-app.md)).
- `p2p_desktop_core::connectivity`: `.env` allow-lists, the locked-down `docker run` arguments, the `natcheck --json` parser, address masking and the agent log parser ([core](features/desktop-app-core.md#connectivity-connectivity-added-2026-11-17)); Tauri commands `reach_status` and `nat_check`.
- `core/tests/natcheck_live.rs` (ignored by default, `P2P_LIVE_DOCKER=1`): the NAT check with the real reach image.

### Changed
- Docs: the desktop app has fifty commands with the Security page (the pages said thirty-nine and forty-two).

### Tests
- Cloud: core, shell and view tests, UI smoke 54 of 54 ([run](../HistoryTest/runs/2026-11-17_090655Z_desktop_dc53265/RUN.md)); after merging the Security page, 58 of 58 ([run](../HistoryTest/runs/2026-11-17_091232Z_desktop_e58ac0e/RUN.md); two earlier tries failed on formatting and a duplicate helper, see their notes).
- PC: the NAT check live with Docker, 1 of 1 ([run](../HistoryTest/runs/2026-11-17_090736Z_desktop_dc53265/RUN.md)).

## 2026-11-17 - Desktop app: Security page

### Added
- Security page (redesign R3, V10 and V7), for every role: **Run the isolation check** runs this setup's isolation probes again and shows each network's checks; **Outgoing requests** lists what web tools sent through the egress proxy, refused ones marked, with a filter; on a node, the refused commands by reason; with a gateway, a pointer to the Audit log.
- Core `security.rs` (probe choice from `.env`, fixed probe arguments, fail-closed probe parsing, egress log parsing) and the shell commands `isolation_check` and `egress_log` (48 commands in all).

### Tests
- Cloud: core and shell fmt, clippy and tests, node unit tests 16 of 16, UI smoke 56 of 56 with two new checks ([run](../HistoryTest/runs/2026-11-17_090854Z_desktop_412d9d9/RUN.md)). Not yet run against a live stack.

## 2026-11-17 - Security to-do sweep, part 2: web app without inline style attributes; Next.js 16.4.6

### Changed
- The web app's page CSP is `style-src-attr 'none'` (was `'unsafe-inline'`). The four bars that used `style` props (usage limits, usage chart, chat stage progress, getting started) are SVG attributes now, through the new `Fill` and `Columns` components ([features/content-security-policy.md](features/content-security-policy.md)).

### Security
- Next.js 16.4.3 to 16.4.6 (and `eslint-config-next`): GHSA-mfr8-8qww-v76h, moderate, affects 16.3.0-16.4.4. The app does not use the affected `unstable_cache` path.

### Tests
- Cloud: unit 125 passed ([run](../HistoryTest/runs/2026-11-17_090302Z_web_db23e15/RUN.md)); browser suite 20 passed with the new no-style-attribute check ([run](../HistoryTest/runs/2026-11-17_090328Z_web_db23e15/RUN.md)); `npm audit --omit=dev` 0 ([run](../HistoryTest/runs/2026-11-17_090400Z_web_db23e15/RUN.md)).

## 2026-11-17 - Universal accounts phase A1: the account service (`p2p-accounts`)

Pheonix took the recommended answers to ADR-030's U1-U6 (2026-11-17); this is the first phase.

### Added
- `P2P-AI-Gateways/Go/cmd/p2p-accounts` and `internal/accounts`: the home of universal accounts ([feature](features/account-service.md), [command](commands/p2p-accounts.md), [data files](files/account-service-data.md)). It has email + password accounts (PBKDF2-HMAC-SHA-256, 600,000 iterations), optional TOTP, a sign-in page with OAuth 2.0 code + PKCE for the IDE, TandemForge, the desktop app, the CLI and listed web apps, refresh tokens that rotate with replay detection, 5-minute Ed25519 access tokens for one gateway with a different user id per gateway, an account API (profile, password, TOTP, sessions), an admin API, and JSON audit records.
- `scripts/account_service_smoke.py` ([command](commands/account-service-smoke.md)).

### Tests
- Unit and attack tests with the race detector, 12 of 12 test functions ([run](../HistoryTest/runs/2026-11-17_090141Z_accounts_b09f584/RUN.md)).
- Real binary smoke test, 25 of 25 checks ([run](../HistoryTest/runs/2026-11-17_090202Z_accounts_b09f584/RUN.md)).
- `govulncheck` with Go 1.27.4: no vulnerabilities ([run](../HistoryTest/runs/2026-11-17_090215Z_accounts_b09f584/RUN.md)). With the container's Go 1.26.0: 31 standard library findings, so build with Go 1.27.4+ ([run](../HistoryTest/runs/2026-11-17_090229Z_accounts_b09f584/RUN.md)).

## 2026-11-17 - Desktop app: Node pages and Sign-ins and keys checked on a real stack

### Tests
- Windows PC, real setup from main 4a3de497 (node plus gateway, llama3.2:1b, website): Sign-ins and keys, the website read back on Open, Models and Activity, 5 of 5 ([run](../HistoryTest/runs/2026-11-17_085719Z_desktop_4a3de49-2/RUN.md)); build ([run](../HistoryTest/runs/2026-11-17_085719Z_desktop_4a3de49/RUN.md)).
- Found while testing: back-to-back chat requests can fail with 502 when the node accepts a job after the gateway's 5 s wait (the node took 9.4 s); handed to the real-model and soak test thread.

## 2026-11-17 - Security to-do sweep, part 1: FIPS password hash option, DNS-rebinding check, TandemForge CSP

From the resolved-threads audit; Pheonix: "finish those for me" (2026-11-17).

### Added
- `DGW_ACCOUNTS_HASH=scrypt|pbkdf2` on the decentralized gateway: `pbkdf2` stores new passwords as PBKDF2-HMAC-SHA-256 with 600000 iterations for FIPS 140-3 deployments. Both kinds always verify, and each person's hash moves to the chosen kind at their next sign-in ([features/decentralized-accounts.md](features/decentralized-accounts.md)).
- `connectLookup()` and `addressBlocked()` in the shared protocol library (and the TypeScript node's identical copy): a connect-time check of the resolved address against loopback, private, link-local, metadata, multicast, NAT64, 6to4 and Teredo ranges ([features/decentralized-protocol.md](features/decentralized-protocol.md)).

### Changed
- The TypeScript gateway posts its advertisement to directories through `connectLookup` (it used `fetch`, which had no address check), still without redirects.
- TandemForge (its PR #161, merged): the desktop UI has a strict Content-Security-Policy on both of its sources (bundled `csp` was `null`; the backend's dropped `'unsafe-inline'`).

### Tests
- Cloud: protocol 14 passed ([run](../HistoryTest/runs/2026-11-17_085404Z_decentralized-protocol_dbacfaa/RUN.md)), decentralized gateway 81 passed ([run](../HistoryTest/runs/2026-11-17_085406Z_decentralized-gateway_dbacfaa/RUN.md)), TypeScript node 327 passed ([run](../HistoryTest/runs/2026-11-17_085440Z_node-typescript_dbacfaa/RUN.md)).
- TandemForge: all 17 pages under the new CSP with 0 violations plus a negative control ([run](../HistoryTest/runs/2026-11-17_084030Z_tandemforge_45b0c36/RUN.md)); backend 911 passed, 6 skipped ([run](../HistoryTest/runs/2026-11-17_084329Z_tandemforge_45b0c36/RUN.md)). Two earlier suite runs are kept as invalid (test setup).

## 2026-11-17 - Universal accounts design (ADR-030, accepted)

Pheonix asked for one account kept on the gateway of gateways, used by P2P-AI, the IDE and TandemForge (2026-11-17).

### Added
- [features/universal-accounts-design.md](features/universal-accounts-design.md): home account service beside a hub, browser sign-in with PKCE, 5-minute tokens for one gateway with pairwise subjects, encrypted temporary copies on visited gateways (key in memory, purged after 24 h), changes pushed back within seconds with conflicts kept as versions, git history with quotas, proposed gateway settings, threat model, phases A0-A7 and choices U1-U6.
- ADR-030 in [DECISIONS.md](DECISIONS.md), accepted 2026-11-17 when Pheonix took the recommended answers to U1-U6; the IDE plan's section 13 links the design.

## 2026-11-17 - MCP exec sessions: models call sandbox tools with per-call approvals (T4)

Toolkit phase T4 (ADR-019): models could call sandbox tools only in agent runs. MCP clients such as the P2P-AI IDE (phase I5) can now too.

### Added
- `GATEWAY_MCP_EXEC` (default `false`; needs `GATEWAY_MCP_ENDPOINT` and `GATEWAY_EXEC`): MCP sessions opened with `?access=exec` by an editor whose key the exec policy covers. They list the write tools plus the sandbox tools (`run_command`, `run_tests`, `test_matrix`, `run_python`, git reads, `diagnostics`, `lookup_docs`, OS info, shell sessions where on) ([features/remote-mcp-endpoint.md](features/remote-mcp-endpoint.md#exec-sessions-sandbox-tools-with-approvals)).
- Per-call approvals in exec sessions, with the same shape as agent-run approvals: a call that runs caller-chosen code answers the tool error `approval_pending` with `approval_id` and `arguments_sha256`; `GET`/`POST /v1/projects/{id}/mcp/approvals` (with `Mcp-Session-Id`) lists and decides; the same call again runs once.
- `tools/list` gives each tool `_meta["p2p-ai/approval"]` (`auto`, `session`, `required`); `GET /v1/toolkits` gives `mcp_sessions` per tool.

### Tests
- Cloud: `go vet` and `go test ./... -race` of the Go gateway module ([run](../HistoryTest/runs/2026-11-17_084346Z_gateway_6e68237/RUN.md)).

## 2026-11-17 - Automatic checks again, without GitHub Actions (local-ci)

Pheonix: "We dont have github action usage available. But i have gh logged in on this pc if that helps" (2026-11-17). Every Actions job in all three repositories stops with "recent account payments have failed or your spending limit needs to be increased".

### Added
- `scripts/local_ci.py` and `scripts/local-ci.json`: a checker for the owner's PC that runs the old CI checks on main and on every open PR head in P2P-AI, TandemForge and P2P-AI-IDE, and posts the results as commit statuses `local-ci` and `local-ci/<check>` (REST API, no Actions minutes). Subcommands `once`, `check-config`, `status`, `print-task` ([command](commands/local-ci.md), [configuration](configuration/local-ci.md), [feature](features/local-ci.md)).
- `scripts/test_local_ci.py`: config allow-lists, fork and author filters, token scrubbing, timeouts, and a full pass against a local origin with a fake `gh`.

### Tests
- Cloud: 23 of 23 ([run](../HistoryTest/runs/2026-11-17_084148Z_local-ci_2a606ae/RUN.md)).
- Cloud dry run on the real P2P-AI-IDE repository, main and PR #4: core, webview and supply-chain pass; shell fails as expected without WebKitGTK in the cloud ([run](../HistoryTest/runs/2026-11-17_084533Z_local-ci_c32d57f/RUN.md)). Tests after the CA/proxy fix: 23 of 23 ([run](../HistoryTest/runs/2026-11-17_084518Z_local-ci_c32d57f/RUN.md)).

## 2026-11-17 - Router port mapping with PCP and NAT-PMP (ADR-026 phase 4)

Pheonix: "Keep moving forward with the rest" (2026-11-17); decision Q4a (PCP and NAT-PMP, opt-in, no UPnP-IGD).

### Added
- `p2preach serve --portmap off|auto|ROUTER` (default `off`): maps the punch socket's UDP port on the home router with PCP, falling back to NAT-PMP, and offers the mapped address as the first punch candidate. A punch now also works when the dialer is behind a symmetric NAT ([features/reach-portmap.md](features/reach-portmap.md), [commands/p2preach.md](commands/p2preach.md#serve-router-port-mapping---portmap-phase-4)).
- `deploy/compose.punch-portmap.yml` and `scripts/punch_nat_e2e.py --scenario portmap` (also in `all`): miniupnpd on router A, NAT B symmetric ([config page](configuration/compose-punch-portmap.md)).

### Changed
- `deploy/compose.punch-test.yml`: no host masquerade on the test `wan` network. Docker's host rule rewrote new flows forwarded into a LAN, which hid any port mapping; the earlier scenarios were not affected ([config page](configuration/compose-punch-test.md)).
- `deploy/Dockerfile.punch-test`: adds `miniupnpd-nftables` and `nftables` (test image only).

### Fixed
- `P2P-AI-Nodes/Go/internal/node`: the breaker's probe interval is atomic; a test changed it while a prober from an earlier test read it (a data race under `go test -race`).

### Tests
- PC, all five two-NAT scenarios: 66 of 66; with the router mapping, the punch succeeded through a symmetric NAT and the mapping was gone after the agent stopped ([run](../HistoryTest/runs/2026-11-17_084400Z_reach_b73cc5f/RUN.md)). The first try failed on the test network's masquerade ([run](../HistoryTest/runs/2026-11-17_082900Z_reach_8691cfd/RUN.md)).
- Cloud: Nodes Go module with `-race`, vet, gofmt, govulncheck clean ([run](../HistoryTest/runs/2026-11-17_084755Z_reach_26eb878/RUN.md)).

## 2026-11-17 - Python node brings copy changes back (delta_v1)

### Added
- Python node: `workspace_delta` (`delta_v1`). It sends the files that changed in a project copy back to the gateway, as the Go node does. Copies now save their manifest (`entries` in `.meta-<id>.json`) ([feature](features/node-workspace-sync.md#python-node)).
- `scripts/python_node_delta_e2e.py`: the Python node and a real Go gateway, copy, edit, delta, copy back ([command](commands/python-node-delta-e2e.md)).

### Fixed
- Python node: the results of workspace commands go at the top level of the command result, as the Go node sends them. Before, they were nested under `result`, so a real Go gateway refused every copy from a Python node (`manifest_mismatch`). Unit tests with the mock gateway had not caught it; the new real-stack check did.

### Tests
- Real Go gateway: 14 of 14 ([run](../HistoryTest/runs/2026-11-17_084353Z_node-python_24eb9fd/RUN.md)).
- Python node suite: 923 passed, 9 skipped ([run](../HistoryTest/runs/2026-11-17_084400Z_node-python_24eb9fd/RUN.md)).

## 2026-11-17 - Desktop app: Sign-ins and keys; Open keeps the website and Windows choices

Pheonix's ask of 2026-11-17: the values the setup makes, such as the website admin e-mail and password, should be visible in the desktop app. Guide: [features/desktop-app.md](features/desktop-app.md).

### Added
- Setup page, **Sign-ins and keys**: the website address and admin e-mail, gateway API, id and address for nodes, node name and models, Windows VM user, and the secrets setup made (website admin password, gateway admin key, node enrollment token, Windows VM password) masked until **Show**, with **Copy**. The signing key and website data key are listed as never shown.
- Core module `setup_info.rs`; Rust commands `setup_details` and `reveal_secret` (46 in all).

### Fixed
- Open read back only seven settings, so an existing setup's Website box, its admin e-mail and the Windows VM choices showed as defaults and Set up again with Replace dropped them. They now come back from `.env` (`COMPOSE_FILE`, `WEBSITE_ADMIN_EMAIL`, `P2P_WINDOWS_*`).

### Tests
- Core, shell and UI smoke 52 of 52 ([run](../HistoryTest/runs/2026-11-17_084109Z_desktop_63c480c/RUN.md)).


## 2026-11-17 - Node Manager and the old Compose stacks are deprecated

Pheonix's answers to the two calls ADR-025 left open: "Retire it, desktop app only" (Node Manager) and "Deprecate now, remove later" (`deploy/peer-node`, `deploy/everything`, `deploy/gateway`). Recorded as the ADR-025 follow-up in [DECISIONS.md](DECISIONS.md).

### Deprecated
- The Python Node Manager (`p2pmanager`): its dashboard shows a fixed notice, it logs one warning at start, and the Windows installer's welcome page says so. It still works; it is removed in a later release. Use the P2P-AI desktop app.
- `deploy/peer-node`, `deploy/everything` and `deploy/gateway`: their setup scripts print a notice on stderr only (stdout and exit codes unchanged), their READMEs and `deploy/gateway/compose.yml` carry a banner, and the release archives' README-RELEASE.txt starts with a deprecation line. Removed after the next release; use `deploy/volunteer` and the desktop app.

### Changed
- The website's Support page lists the desktop app instead of the Node Manager.

### Removed
- Dependabot PR #62 closed: it bumped `@bufbuild/buf` in `p2p-ai-model-network/protocol`, a folder that no longer exists.


## 2026-11-17 - TandemForge gateway missions: Stop, and the panel checked in a browser

### Added
- `scripts/tandemforge_gateway_mission_e2e.py --ui [--shots DIR]`: TandemForge's backend serves its built UI with a per-launch token, and the new `scripts/tandemforge_gateway_mission_ui.mjs` clicks through the mission's gateway panel in Chromium on the real Go gateway, Go node and sandbox runner, including Stop ([command](commands/tandemforge-gateway-mission-e2e.md)).

### Changed
- The e2e script hands the gateway key to its TandemForge child through an owner-only file instead of argv (`--client WORK URL KEY_FILE`).

### Tests
- Cloud, real stack with the browser: 36 of 36 ([run](../HistoryTest/runs/2026-11-17_082444Z_tandemforge_2a94c32/RUN.md), [after the argv change](../HistoryTest/runs/2026-11-17_082847Z_tandemforge_2a94c32/RUN.md)). The first browser run failed and found a TandemForge Stop gap, fixed in TandemForge `2a94c32` ([run](../HistoryTest/runs/2026-11-17_082158Z_tandemforge_73a7764/RUN.md)). TandemForge suite 911 passed, 6 skipped ([run](../HistoryTest/runs/2026-11-17_082521Z_tandemforge_2a94c32/RUN.md)).

## 2026-11-17 - Volunteer setup points gateways and nodes at a rendezvous (ADR-026 phase 3b)

Pheonix: "Keep moving forward with the rest" (2026-11-17).

### Added
- `setup.sh --rendezvous URL[,URL...]` (a gateway behind NAT, with `--relay`) and `--gateway-rendezvous` (its nodes, with `--gateway-relays`): rendezvous services as a fallback for the hole-punch signaling ([commands/volunteer-setup.md](commands/volunteer-setup.md)). They are written as `P2P_REACH_RENDEZVOUS` and `P2P_RELAY_REACH_RENDEZVOUS` and passed to the reach agent (`--rendezvous`) and the node's gateway relay (`P2P_EGRESS_REACH_RENDEZVOUS`).
- The desktop app's options list gets both, and join files carry `reach_rendezvous` (only with `reach_relays`).
- `remote_gateway_e2e.py --via-reach` also runs a throw-away `p2preach rendezvous` and checks the new options.

### Tests
- PC: full node join through a relay with the rendezvous configured, 24 of 24 ([run](../HistoryTest/runs/2026-11-17_081823Z_reach_705d292/RUN.md)).
- Cloud: volunteer reach and options tests, desktop core 75 passed ([run](../HistoryTest/runs/2026-11-17_081831Z_reach_705d292/RUN.md)).

## 2026-11-17 - Rendezvous for hole punching, beside the relays (ADR-026 phase 3b)

Pheonix's choice of 2026-11-17 ("Both so there is fallbacks here"): relays keep carrying the punch signaling, and an HTTPS rendezvous is a second path, or the only one where no relay is set. Specification: [features/reach-rendezvous.md](features/reach-rendezvous.md).

### Added
- The `/v1/reach/*` rendezvous protocol (register, inbox long poll, answer, connect) in `P2P-AI-Nodes/Go/internal/reach/rendezvous.go`, with the client side for both agents. Shared vectors in `decentralized/protocol/vectors/reach-rendezvous.json`.
- `p2preach rendezvous` (standalone service) and `--rendezvous`, `--stun` on `p2preach serve` and `dial`. `--relay` is now optional when a rendezvous is given ([commands/p2preach.md](commands/p2preach.md#rendezvous-punch-signaling-over-https-phase-3b)).
- `P2P_EGRESS_REACH_RENDEZVOUS` and `P2P_EGRESS_REACH_STUN` for the reach sidecar ([commands/p2pegress.md](commands/p2pegress.md)).
- Go gateway and hub: `GATEWAY_REACH_RENDEZVOUS`, `_HOST`, `_MAX` (off by default; needs TLS), on the API listener and the hub member listener, with admin settings rows.
- TypeScript directory: `DIRECTORY_REACH_RENDEZVOUS`, `_HOST`, `_MAX` (off by default; needs HTTPS).
- `deploy/compose.punch-rendezvous.yml` and `scripts/punch_nat_e2e.py --scenario rendezvous|rendezvous-dir|all`: two NATs with no relay at all ([config page](configuration/compose-punch-rendezvous.md)).

### Fixed
- `docs/CHANGELOG.md`: removed merge-conflict markers left at the top by an earlier merge on this branch.

### Tests
- PC, all four two-NAT scenarios: 50 of 50. With no relay, the first connection already went over the punched QUIC path, through the Go rendezvous and through the TypeScript directory ([run](../HistoryTest/runs/2026-11-17_080321Z_reach_a773b6e/RUN.md)).
- Cloud: Go reach agent and commands (also `-race`), Go gateway, TypeScript directory 13 of 13 ([run](../HistoryTest/runs/2026-11-17_080329Z_reach_d220965/RUN.md)).

## 2026-11-17 - Desktop app: mission and experimental controls checked on the PC

### Tests
- Real Windows window against a real Go gateway over TLS: pause, resume, stop, missions off and on, idle evaluations paused and resumed, 7 of 7 ([run](../HistoryTest/runs/2026-11-17_075711Z_desktop_b34c26b/RUN.md)); release build ([run](../HistoryTest/runs/2026-11-17_075702Z_desktop_b34c26b/RUN.md)).

## 2026-11-17 - Node activity list (G1) and the desktop app's Models and Activity pages (R3)

Pheonix's go-ahead of 2026-11-17 ("keep moving forward ... a few tabs are missing there for the node"). Plan: [restructure/desktop-visibility-and-redesign.md](restructure/desktop-visibility-and-redesign.md) (R3, gap G1, pages V2/V3 and V8).

### Added
- Go node: **`GET /activity`** on the loopback status server (NODE-SPEC 9.1): the last 500 commands the gateway sent, newest first, with the command, workspace tool and path, model name, outcome (ok, refused, failed, forwarded), error code and time taken. Never contents. New file `internal/node/activity.go`.
- Desktop app, **Models** page (Node, Both): served models, what Ollama holds on disk and in memory, and this computer's CPU, memory and GPU readings, read through the node container.
- Desktop app, **Activity** page (Node, Both): the node's activity list with a refused-and-failed filter; on a gateway-only computer it points to Live jobs and the Audit log.
- Core module `node_local.rs`; Rust commands `local_node` and `node_activity` (44 commands in all); `bytesText()` in view.ts.

### Tests
- Go node: activity tests and every Go package pass ([run](../HistoryTest/runs/2026-11-17_071021Z_node-go_b9edb73/RUN.md)); a first attempt stopped on an unformatted file already on main and is kept with a note ([run](../HistoryTest/runs/2026-11-17_071002Z_node-go_b9edb73/RUN.md)).
- Desktop: core and shell tests, UI smoke 50 of 50 ([run](../HistoryTest/runs/2026-11-17_071131Z_desktop_b9edb73/RUN.md)). A live check against a running node stack is still to do.

## 2026-11-17 - Hubs behind NAT: members reach a hub through a relay (ADR-026 phase 3a)

Pheonix's ask of 2026-11-17 ("Continue on with phase 3"). Design: [features/nat-traversal-design.md](features/nat-traversal-design.md#48-the-gateway-of-gateways-hub-and-hubs-behind-nat).

### Added
- `GATEWAY_FEDERATION_PROXY` (Go member gateway), `DGW_FEDERATION_PROXY` (TypeScript member) and `DGW_HUB_PROXY` (Federation Hub site): an `http://host:port` CONNECT proxy for the hub link only. With the reach sidecar (`p2pegress` gateway mode with relays) as the proxy, a member reaches a hub behind NAT at `https://<hub id>.reach.p2p-ai.invalid:8443` with no port forwarded at the hub. TLS to the hub is still verified inside the tunnel.
- `decentralized/gateway/src/connect_proxy.ts`: the CONNECT agent for Node's https (standard library only).
- `deploy/fed_init.py`: `FED_INIT_HUB_REACH_ID` adds the hub's relay name to its test certificate.
- `deploy/compose.federation-reach.yml` and `scripts/p2p.py docker-federation --via-reach`. The hub is behind one NAT and both members behind another, with a relay between them. All federation phases run through the relay, then checks prove the relay path was used ([command page](commands/p2p-docker-federation.md#through-a-relay---via-reach), [config page](configuration/compose-federation-reach.md)).

### Tests
- PC: [first run](../HistoryTest/runs/2026-11-17_071139Z_federation_f38719f/RUN.md) failed one over-broad log check (the hub's audit log records client addresses by design), with everything else passing. [Rerun](../HistoryTest/runs/2026-11-17_071337Z_federation_ea821d2/RUN.md): 56/56 pass. The hole punch to the hub succeeded and later links went over QUIC.
- Cloud: Go gateway, TypeScript gateway and runner suites ([run](../HistoryTest/runs/2026-11-17_071343Z_federation_ea821d2/RUN.md)).

## 2026-11-17 - TandemForge missions checked on a real gateway, node and sandbox (ADR-028 C4c)

### Added
- `scripts/tandemforge_gateway_mission_e2e.py` ([commands/tandemforge-gateway-mission-e2e.md](commands/tandemforge-gateway-mission-e2e.md)):
  TandemForge's mission client against this checkout's Go gateway, Go node and sandbox runner with a scripted model.

### Fixed (TandemForge PR, commit 86330e2)
- Found by this check: missions asked for `run_tests` even where the key may not execute, and a 429 on an approval
  ended the mission. The client now asks only for offered tools and retries 429/503 after `Retry-After` (bounded).

### Test evidence
- [Real stack, 14 passed, 0 failed](../HistoryTest/runs/2026-11-17_065559Z_tandemforge_86330e2/RUN.md);
  [TandemForge suite, 906 passed, 6 skipped](../HistoryTest/runs/2026-11-17_065625Z_tandemforge_86330e2/RUN.md);
  [Bandit, no issues](../HistoryTest/runs/2026-11-17_065827Z_tandemforge_86330e2/RUN.md);
  [Semgrep, 0 findings](../HistoryTest/runs/2026-11-17_065828Z_tandemforge_86330e2/RUN.md);
  [Bandit on the script, fail on a triaged false positive](../HistoryTest/runs/2026-11-17_065831Z_tandemforge_cb5d6b7/RUN.md).

## 2026-11-17 - Desktop app: mission and experimental controls (admin port step 4)

Pheonix's go-ahead of 2026-11-17 ("Continue on with the next steps"). Guide: [features/desktop-app.md](features/desktop-app.md), core: [features/desktop-app-core.md](features/desktop-app-core.md).

### Added
- Desktop app, Missions page: **Pause**, **Resume** and **Stop** any mission (only the actions its state allows; each asks first, Stop in red) and **Dossier**, an Autopilot mission's completion record with its check output shown as text.
- Desktop app, Experimental page: **Switch every mission off** / **Switch missions on** (the gateway's kill switch) and **Pause** / **Resume idle evaluations** ("auto-train", admin-only).
- Core module `experimental_control.rs`; Rust commands `mission_action`, `mission_dossier` and `experimental_switch` (42 commands in all); `has_dossier` on mission rows; the ignored live test `core/tests/experimental_live.rs`.

### Not ported, on purpose
- A project's Autopilot and Auto Improve switches, starting a mission, proposals and step approvals: the gateway gives them to the project's owner or editor or the run's own key, never the admin key, so they stay in the website and TandemForge.

### Tests
- Cloud: core and shell tests, UI smoke 42 of 42 ([run](../HistoryTest/runs/2026-11-17_063744Z_desktop_31077f5/RUN.md)); live against a real Go gateway over TLS ([run](../HistoryTest/runs/2026-11-17_063801Z_desktop_31077f5/RUN.md)). An earlier run that skipped the core tests after a format failure is marked invalid ([run](../HistoryTest/runs/2026-11-17_063632Z_desktop_c90ddbe/RUN.md)).

## 2026-11-17 - Desktop app: the logo in the window header

Follow-up to "One logo for every app" (Pheonix's ask of 2026-11-17), now that the desktop redesign PR is merged.
Guide: [features/branding.md](features/branding.md).

### Changed
- The desktop app's sidebar header shows the P2P-AI logo with the desktop badge (`public/logo.png`, built by
  `branding/make_icons.py`) instead of the inline drawn mark; the webview also gets it as its tab icon.

### Tests
- `tests/ui-smoke.mjs`: new check that the logo loads same-origin under the app's CSP; the two XSS checks that
  allowed no `<img>` at all now ignore only the logo (`img:not([src="/logo.png"])`), so an injected image still
  fails. First run failed 38/4 on exactly those checks
  ([run](../HistoryTest/runs/2026-11-17_065057Z_desktop_cec3362/RUN.md)); after the fix 42 of 42, unit tests 16 of
  16 ([run](../HistoryTest/runs/2026-11-17_065217Z_desktop_3a2d436/RUN.md)).

## 2026-11-17 - One logo for every app

Pheonix's ask of 2026-11-17: "For our logo across all applications is this" (the brain with network nodes) and "add
something to it to make it different for each one"; for the tray, the app badge goes in the upper-left because the
status light takes the lower-right. Guides: [features/branding.md](features/branding.md),
[commands/make-icons.md](commands/make-icons.md), [files/branding-assets.md](files/branding-assets.md).

### Added
- `branding/p2p-ai-logo.png` (the official logo), a transparent cut-out and per-app reference images.
- `branding/make_icons.py`: builds every icon from the logo (`--check` finds stale icons, `--ide-root` and
  `--tandemforge-root` also write the P2P-AI-IDE and TandemForge icons) and `branding/verify_icons.py` (sizes, formats, transparency, badge colours).
- Website: `favicon.ico`, `icon.png` and `apple-icon.png` with the globe badge (Next.js app-router conventions).
- TandemForge (Pheonix said yes, 2026-11-17): the logo with an orange anvil badge, in the TandemForge repository.
- Node Manager: the dashboard shows the logo with the Node badge in its tab and header (`/static/logo-node.png`,
  allow-listed, needs a session).

### Changed
- Desktop app icons: the logo with the monitor badge, now the full Tauri set (PNG sizes, `icon.ico`, `icon.icns`).
- Node tray: the logo with the Node badge upper-left and the status light (green, amber, red, grey) lower-right;
  falls back to the old drawn dot if the logo file is missing.
- Node installers and packages (Windows `.exe`, macOS app, Linux menu entry): the logo with the Node badge
  (`tray.make_app_icon`); the PyInstaller spec bundles the two logo PNGs.

### Removed
- `P2P-AI-Desktop/app/tools/make_icon.py` (placeholder icon drawer), replaced by `branding/make_icons.py`.

### Tests
- Icons up to date and verified for P2P-AI and the IDE, 29 of 29
  ([run](../HistoryTest/runs/2026-11-17_061910Z_branding_2901128/RUN.md)).
- Icons for P2P-AI, the IDE and TandemForge, 52 of 52
  ([run](../HistoryTest/runs/2026-11-17_063109Z_branding_ca04a40/RUN.md)); TandemForge webview build emits the new
  tab icon ([run](../HistoryTest/runs/2026-11-17_063055Z_tandemforge_bfb41ca/RUN.md)).
- Website build emits all three icons ([run](../HistoryTest/runs/2026-11-17_062013Z_web_2901128/RUN.md)).
- Node Python suite with the new tray, app icon and dashboard logo tests ([run, 912 passed, 6 skipped](../HistoryTest/runs/2026-11-17_061922Z_node-manager_2901128/RUN.md)).

## 2026-11-17 - TandemForge runs mission steps on a gateway from the mission view (ADR-028 C4b)

TandemForge PR #158: a mission panel runs the next step on a gateway (agent run on a node copy) and turns the changed
files into normal proposals for review; a per-project switch (off by default) gates whole missions on public
gateways. No change in this repository.

### Test evidence
- [Suite at 4b2fab9, fail (settings test), analysed](../HistoryTest/runs/2026-11-17_064115Z_tandemforge_4b2fab9/RUN.md);
  [suite at 9cea02c, 904 passed, 6 skipped](../HistoryTest/runs/2026-11-17_064320Z_tandemforge_9cea02c/RUN.md);
  [Bandit, fail on an unchanged, triaged line](../HistoryTest/runs/2026-11-17_064238Z_tandemforge_4b2fab9/RUN.md);
  [Semgrep, 0 findings](../HistoryTest/runs/2026-11-17_064238Z_tandemforge_4b2fab9-2/RUN.md);
  [type check, i18n, lint](../HistoryTest/runs/2026-11-17_064242Z_tandemforge_4b2fab9/RUN.md).

## 2026-11-17 - TandemForge runs missions on a gateway: backend client (ADR-028 C4a)

Pheonix's ask of 2026-11-17: the gateway orchestrates missions, volunteer nodes do the work; decisions D1-D5 in the
TandemForge plan doc. TandemForge PR #157.

### Added
- TandemForge `p2pai_missions.py`: uses this repository's projects, workspace sync and delta, and agent runs
  ([agent-runs.md](features/agent-runs.md), [node-workspace-sync.md](features/node-workspace-sync.md)) to run an
  Auto Pilot mission on a gateway connection, with file tools and `run_tests`, and brings the changed files back for
  review. No gateway change.

### Test evidence
- [Suite, 899 passed, 6 skipped](../HistoryTest/runs/2026-11-17_063308Z_tandemforge_7367a1f/RUN.md);
  [Bandit, no issues](../HistoryTest/runs/2026-11-17_063434Z_tandemforge_7367a1f/RUN.md);
  [Semgrep, 0 findings](../HistoryTest/runs/2026-11-17_063434Z_tandemforge_7367a1f-2/RUN.md).

## 2026-11-17 - Desktop app: federation controls (admin port step 3)

Pheonix's go-ahead of 2026-11-17 ("Move forward with step 3"). Guide: [features/desktop-app.md](features/desktop-app.md), core: [features/desktop-app-core.md](features/desktop-app-core.md).

### Added
- Desktop app, Federation page: on a hub, **Approve**, change the level of, **Revoke** and move member gateways between clusters; **Clusters** with **Make cluster** and **Delete** (empty only); **Join tokens** with **Revoke** and **Write token file** (the token goes from Rust into a new owner-only file and never reaches the page). On a member, **Leave hub**. Each change asks first.
- Core module `federation.rs`; Rust commands `federation_lists`, `federation_change` and `create_federation_token` (39 commands in all); the ignored live test `core/tests/federation_live.rs`.

### Fixed
- Federation page: a waiting member the hub already reports as public now gets **Approve** at level public (it had none); writing a token file refreshes the **Join tokens** count too. Both found by the PC window check.

### Tests
- Cloud: core and shell tests, UI smoke 40 of 40 ([run](../HistoryTest/runs/2026-11-17_051606Z_desktop_6511d9c/RUN.md)); live against a real Go hub and member gateway over TLS, the member joining with the token file the app wrote ([run](../HistoryTest/runs/2026-11-17_051719Z_desktop_6511d9c/RUN.md)).
- PC (Windows, commit 17b2e9e): build ([run](../HistoryTest/runs/2026-11-17_062139Z_desktop_17b2e9e/RUN.md), partial: the source bundle lacked `deploy/volunteer`), tests re-run with it, all pass ([run](../HistoryTest/runs/2026-11-17_062139Z_desktop_17b2e9e-2/RUN.md)); window check of the real app against a real hub and member gateway: cluster, token file, join, approve, move, revoke and delete all worked ([run](../HistoryTest/runs/2026-11-17_062139Z_desktop_17b2e9e-3/RUN.md), partial: two UI bugs, fixed below).
- After the fixes: UI smoke 40 of 40, which now covers both ([run](../HistoryTest/runs/2026-11-17_062005Z_desktop_e05a099/RUN.md)); the same test against the old page fails both Federation checks.

## 2026-11-17 - TandemForge saves gateway usage counters (ADR-028 C3 follow-up)

Pheonix's ask of 2026-11-17: "create a persistent saved limit and usage counter". TandemForge PR #155.

### Changed
- TandemForge saves each gateway connection's calls and output tokens (last minute, today, in total) in an owner-only
  `usage.json` before every call, so the per-connection caps hold across restarts. A call whose count cannot be saved
  is refused; a malformed counters file is refused, not reset. The Gateways page shows the counters, can reset them,
  and can save caps for the gateway from settings.

### Test evidence
- [Suite at 8415fcf, fail (3 phase 1 provider tests, in-memory case)](../HistoryTest/runs/2026-11-17_060858Z_tandemforge_8415fcf/RUN.md);
  [suite at a8ff0d3 after the fix, 889 passed, 6 skipped](../HistoryTest/runs/2026-11-17_061113Z_tandemforge_a8ff0d3/RUN.md);
  [Bandit, no issues](../HistoryTest/runs/2026-11-17_061235Z_tandemforge_a8ff0d3/RUN.md);
  [Semgrep, 0 findings](../HistoryTest/runs/2026-11-17_061235Z_tandemforge_a8ff0d3-2/RUN.md);
  [type check, i18n, lint](../HistoryTest/runs/2026-11-17_061024Z_tandemforge_8415fcf/RUN.md).

## 2026-11-17 - Hole punching through both NATs (ADR-026 phase 2)

Pheonix's ask of 2026-11-17: "Move on to phase two". Guides: [commands/p2preach.md](commands/p2preach.md),
[features/nat-traversal-design.md](features/nat-traversal-design.md).

### Added
- `p2preach` 0.3.0: a direct QUIC path between the node's agent and the gateway's agent through both NATs (UDP hole
  punching). The first connection uses the relay; the punch runs in the background and new connections use QUIC when
  it works; symmetric NATs and blocked UDP stay on the relay. Signaling rides the relay connection (`PUNCH`, a signed
  answer with the gateway's QUIC certificate). `relay --stun` (STUN on the relay's port, on), `serve --punch`,
  `--punch-bind`, `dial --punch` (on). p2pegress: `P2P_EGRESS_REACH_PUNCH` (on), so volunteer nodes punch too.
- `deploy/compose.punch-test.yml`, `deploy/Dockerfile.punch-test` and `scripts/punch_nat_e2e.py` (TEST ONLY): two NAT
  routers in containers; cone pair punches (17 ms), symmetric pair falls back, 22 of 22 on the Windows PC
  ([run](../HistoryTest/runs/2026-11-17_054517Z_reach_404c2cc/RUN.md)).
- Dependency: `github.com/quic-go/quic-go` v0.65.0 with `golang.org/x/crypto` v0.59.0, `x/net` v0.62.0, `x/sys`
  v0.50.0 (OSV, govulncheck and KEV checked 2026-11-17).

### Fixed
- Relay: the 10 s handshake deadline also covered the wait for a gateway's data connection, so the relay's
  `ERR timeout` answer was cut mid-record and the dialer saw `tls: bad record MAC`. The wait now has its own deadline
  (`RelayConfig.HandshakeWait`, test `TestRelayAnswersTimeoutCleanly`).

### Tests
- Cloud: punch upgrade, fallback, forged answers, candidate rules, relay and gateway refusals, race detector, whole
  module, govulncheck ([run](../HistoryTest/runs/2026-11-17_054636Z_reach_404c2cc/RUN.md); the run before it failed
  only in its own Python step, see its notes).

## 2026-11-17 - A full node join through a relay (ADR-026)

Pheonix's ask of 2026-11-17: finish a full node join through a relay alongside phase 2. Guides:
[commands/remote-gateway-e2e.md](commands/remote-gateway-e2e.md), [commands/p2preach.md](commands/p2preach.md).

### Added
- `scripts/remote_gateway_e2e.py --via-reach`: a real volunteer node stack joins a gateway it knows only by its relay
  name, through a reach relay and the gateway's agent, with enrollment, approval, a chat, a restart and the relay's
  target policy checked. Windows PC: 21 of 21 ([run](../HistoryTest/runs/2026-11-17_051849Z_reach_2441246/RUN.md)).
- `p2preach` 0.2.2: `serve --connect HOST:PORT` connects to another address than the relay URL's (split DNS, tests);
  the certificate and the signed registration still use the URL's name.

## 2026-11-17 - TandemForge routes work to gateway connections (ADR-028 C3)

Changes are in the TandemForge repository (commit `3f41b98`, PR #154); this repository gets the test evidence.

### Added
- Model refs `p2pai:<connection>/<model>` in every TandemForge model picker; a per-project setting for which
  gateways may answer (this computer only by default, my gateways, public gateways too), enforced by the router;
  calls-per-minute and daily output-token caps per connection; Auto Pilot never auto-applies edits a public gateway
  helped write.

### Security
- SECURITY-LOG 2026-11-17 (routing to gateway connections on TandemForge).

### Test evidence
- [suite, 885 passed, 6 skipped](../HistoryTest/runs/2026-11-17_055556Z_tandemforge_3f41b98/RUN.md), [Bandit, one triaged finding in an unchanged line](../HistoryTest/runs/2026-11-17_055719Z_tandemforge_3f41b98/RUN.md), [Semgrep, 0 findings](../HistoryTest/runs/2026-11-17_055720Z_tandemforge_3f41b98/RUN.md), [type check, i18n, lint](../HistoryTest/runs/2026-11-17_055726Z_tandemforge_3f41b98/RUN.md).

## 2026-11-17 - TandemForge keeps several gateway connections (ADR-028 C2)

Changes are in the TandemForge repository (commit `1df3340`, PR #153); this repository gets the test evidence.

### Added
- TandemForge's new **P2P-AI gateways** page and `/api/p2pai/connections/*`: connections added from discovery
  (`discover_clients`, pinned gateway key), on this computer or network, or by address; one owner-only key each;
  trust labels `mine`, `local`, `public`; consent off by default, plus an acknowledgement for public gateways.
  TandemForge vendors the Python node at `429f874`.

### Security
- SECURITY-LOG 2026-11-17 (gateway connections on TandemForge).

### Test evidence
- [suite, 873 passed, 6 skipped](../HistoryTest/runs/2026-11-17_054042Z_tandemforge_1df3340/RUN.md), [Bandit](../HistoryTest/runs/2026-11-17_054204Z_tandemforge_1df3340/RUN.md),
  [Semgrep, fail on one triaged false positive in an unchanged line](../HistoryTest/runs/2026-11-17_054204Z_tandemforge_1df3340-2/RUN.md),
  [type check, i18n, lint](../HistoryTest/runs/2026-11-17_054208Z_tandemforge_1df3340/RUN.md), [browser check](../HistoryTest/runs/2026-11-17_054254Z_tandemforge_1df3340/RUN.md).

## 2026-11-17 - Python node lists gateways open to users (ADR-028 C2)

### Added
- `p2pnode.discovery.discover_clients(directories, probes=3)`: verified, self-probed list of gateways whose advert
  carries `client_access`, for client apps such as TandemForge
  ([discovery-client-access.md](features/discovery-client-access.md)). Verified adverts now keep `contact` and the
  node counts.

### Test evidence
- [Python node suite, 909 passed, 7 skipped](../HistoryTest/runs/2026-11-17_052759Z_node-python_702a080/RUN.md), [Bandit, nothing at medium or higher](../HistoryTest/runs/2026-11-17_053046Z_node-python_702a080/RUN.md), [Semgrep p/python, no findings](../HistoryTest/runs/2026-11-17_053047Z_node-python_702a080/RUN.md).

## 2026-11-17 - Gateways can list themselves for users (`client_access`, ADR-028 C1)

### Added
- Optional signed `client_access` block in the discovery advert: how people get access (`key` or `signup`), the API
  URL, the features (`chat`, `openai_api`, `agent_runs`), the terms and the operator's prompt-logging statement.
  Off by default; the Go gateway emits it with `GATEWAY_DISCOVERY_CLIENT_ACCESS=key|signup` and the other
  `GATEWAY_DISCOVERY_CLIENT_*` settings ([discovery-client-access.md](features/discovery-client-access.md)).
- Shared vectors `advert_client` and `advert_client_refused` (14 cases), run by the TypeScript library and node, the
  Python, Go, Rust and C++ nodes and the Go gateway's hub choice.

### Changed
- Every advert parser accepts the new key and refuses a bad block with `bad_shape`. Parsers older than this refuse
  a record that carries it, which is why it is off by default.

### Security
- SECURITY-LOG 2026-11-17 (client access statements in adverts).

### Test evidence
- All pass: [protocol library 13/13](../HistoryTest/runs/2026-11-17_051615Z_protocol_bfb5d13/RUN.md), [Go gateway package ok](../HistoryTest/runs/2026-11-17_051616Z_gateway_bfb5d13/RUN.md), [Go node package ok](../HistoryTest/runs/2026-11-17_051749Z_node-go_bfb5d13/RUN.md), [Python node 908 passed, 7 skipped](../HistoryTest/runs/2026-11-17_051820Z_node-python_bfb5d13/RUN.md), [TypeScript node 327/327](../HistoryTest/runs/2026-11-17_052058Z_node-ts_bfb5d13/RUN.md), [Rust node 188/188](../HistoryTest/runs/2026-11-17_052113Z_node-rust_bfb5d13/RUN.md), [C++ node 164/164](../HistoryTest/runs/2026-11-17_052133Z_node-cpp_bfb5d13/RUN.md). No new dependencies.

## 2026-11-17 - Plan for an agentic IDE (docs only)

Requested by Pheonix on 2026-11-17. Nothing is built. Pheonix answered D1-D4 the same day (ADR-029): Monaco with
VS Code / VSCodium extension support in Tauri, a side VSCodium / VS Code extension, a new `P2P-AI-IDE` repository,
configurable local or gateway agent tools, key-per-gateway sign-in now and universal accounts sketched for later.

### Added
- `docs/restructure/agentic-ide-plan.md`: an end-user IDE app (Tauri + React + Monaco with a VS Code-style layout),
  chat with history, local and gateway-side agent work, Autopilot and Auto Improve switches, local / public / manual
  gateways, TandemForge reach through gateways, threat model, phases I0-I7, side track X and decisions D1-D4. `docs/DECISIONS.md`: ADR-029. Linked from `docs/README.md`.

### Test evidence
- Link check of the new page: `HistoryTest/runs/2026-11-17_025908Z_docs_4e61a2b` (319 links, 0 missing); after the answers `HistoryTest/runs/2026-11-17_043350Z_docs_c64d52c` (356 links, 0 missing).

## 2026-11-17 - Volunteer setup: live logs, the website as an opt-in container, and every Linux toolkit in one list

Pheonix's asks of 2026-11-17: real-time container logs, the website (P2P-AI-Web) next to the all-in-one setup's gateway, and checkbox control of the extra containers and node toolkits. Guides: [features/desktop-app.md](features/desktop-app.md), [configuration/volunteer-compose.md](configuration/volunteer-compose.md), [features/dev-images.md](features/dev-images.md).

### Added
- Desktop app, Containers page: **Follow** streams one container's new log lines live (`docker compose logs --follow`), masked, up to 4000 lines in the view, stopped after 30 minutes or on exit. Rust commands `follow_logs` and `stop_logs` (33 commands in all).
- `deploy/volunteer/compose.website.yml` and `setup.sh --website --website-admin-email ADDRESS` (roles both and gateway): the website on `http://localhost:3000`, on an internal network with the gateway only, TLS checked against the setup's own CA, secrets as files. Setup page group **Extra containers** with the Website checkbox (off by default).
- Web app: `GATEWAY_ADMIN_KEY_FILE` and `ADMIN_PASSWORD_FILE` (`secretFromEnv`, either the value or the file, never both).
- Windows VM toolkits (Pheonix's choice 2026-11-17, "Setup downloads them"): `setup.sh --windows-git`, `--windows-python`, `--windows-node`, `--windows-pwsh` and four checkboxes in the Setup page's Windows VM group, with a **Select all** button (only for groups marked `select_all` in `options.json`). The VM image build downloads the chosen installers, pinned in the new `deploy/volunteer/windows/toolkits.lock` (Git for Windows 2.56.1, Python 3.14.10, Node.js 26.13.1 LTS, PowerShell 7.7.0), and refuses any SHA-256 mismatch; the VM's first logon checks them again and installs them (`oem/p2p/install-toolkits.ps1`); the runner's PATH gets their folders ([files/windows-toolkits-lock.md](files/windows-toolkits-lock.md)).
- Go gateway: `GET /v1/admin/usage/history` also answers `top_models` (ten heaviest models in the window). The hourly history counts tokens per model (at most 32 per hour; others and malformed names as `other`), in memory, in Redis with shared state, and in the admin history file (`by_model`). Desktop app: **Top models, 24 h** on Gateway overview, ported from the website's admin page. Cloud: Go suite ([run](../HistoryTest/runs/2026-11-17_032041Z_gateway_5c6ee41/RUN.md)), desktop core and view, UI smoke 36 of 36 ([run](../HistoryTest/runs/2026-11-17_032216Z_desktop_5c6ee41/RUN.md)).
- Desktop app, Nodes page: **Load a model on nodes** (admin port step 2, the gateway's equivalent of the website's model slots): pick a model, an optional digest and the attached nodes (and the gateway's own Ollama), confirm, and see each target loaded or failed. Core `control::pull_model` on `POST /api/pull` with its own 62-minute timeout (`Admin::post_long`), and the ignored live test `core/tests/pull_live.rs`; Rust command `pull_model` (36 commands in all). Cloud: core and view tests, UI smoke 38 of 38 ([run](../HistoryTest/runs/2026-11-17_033148Z_desktop_3cf6514/RUN.md)); live against a real Go gateway over TLS, 3 of 3 ([run](../HistoryTest/runs/2026-11-17_033252Z_desktop_3cf6514/RUN.md)); one earlier record marked invalid ([run](../HistoryTest/runs/2026-11-17_033123Z_desktop_3064ea8/RUN.md)).
- Desktop app, Gateway overview: **Rebalance** and each node's **Drain**, **Quarantine** and **Ready**, ported from the website's admin pages (each asks first); the node table shows the scheduler state and cluster. Core module `control.rs`; Rust commands `gateway_rebalance` and `set_node_state` (35 commands in all). Cloud: core and view tests, UI smoke 36 of 36 ([run](../HistoryTest/runs/2026-11-17_031305Z_desktop_5273a22/RUN.md)).
- `--linux` and the Setup page's Linux list: `dev-data-debian12`, `dev-systems-debian12`, `dev-web-debian12`, `desktop-commander-debian12` and `dev-all-debian12` ("Everything"), the new `deploy/Dockerfile.sandbox.dev-all-debian12` with every Debian 12 toolkit in one image.

### Tests
- PC: the website for real, dk16 found a setup bug at the probe step ([run](../HistoryTest/runs/2026-11-17_024827Z_volunteer_a9dd70e/RUN.md), partial), fixed and passing in dk17 ([run](../HistoryTest/runs/2026-11-17_030830Z_volunteer_ceb78be/RUN.md)); Windows toolkits stage: dk17 found the missing parent folder ([run](../HistoryTest/runs/2026-11-17_030930Z_volunteer_ceb78be/RUN.md), fail), dk18 downloaded all four and matched every pin ([run](../HistoryTest/runs/2026-11-17_031400Z_volunteer_e6f6814/RUN.md)); app build dk17, every step ok ([run](../HistoryTest/runs/2026-11-17_031000Z_desktop_ceb78be/RUN.md)).
- Windows toolkits, cloud: [run](../HistoryTest/runs/2026-11-17_030419Z_volunteer_16e1629/RUN.md) (16 setup tests, options check, pins), [run](../HistoryTest/runs/2026-11-17_030423Z_volunteer_16e1629/RUN.md) (real Node.js download matched its pin; a wrong pin exits 4 and keeps nothing), [run](../HistoryTest/runs/2026-11-17_030424Z_desktop_16e1629/RUN.md) (16 model tests, UI smoke 34 of 34 incl. Select all).
- Cloud: options check, 13 setup tests, Dockerfile pins (the new file passes; 9 older findings) ([run](../HistoryTest/runs/2026-11-17_024149Z_volunteer_a9dd70e/RUN.md)); core tests and UI smoke 32 of 32 ([run](../HistoryTest/runs/2026-11-17_024151Z_desktop_a9dd70e/RUN.md)); web secret-file tests 4 of 4 ([run](../HistoryTest/runs/2026-11-17_024201Z_web_a9dd70e/RUN.md)).

## 2026-11-17 - Desktop app: Agent runs page and saving gateway settings (redesign R2)

The next steps of [restructure/desktop-visibility-and-redesign.md](restructure/desktop-visibility-and-redesign.md) (G-5, G-14). Guide: [features/desktop-app.md](features/desktop-app.md).

### Added
- Go gateway: `GET /v1/admin/agents/runs?limit=N` (admin only) lists every key's agent runs, newest first, with counts per state and approvals waiting; never a run's result or tool arguments. 404 when agent runs are off ([api/gateway.md](api/gateway.md)).
- Desktop app page **Agent runs** on that route, and **Save to this setup** plus **Saved in this setup** on Gateway settings: settings that pass the gateway's check are kept in `deploy/volunteer/gateway-settings.env` and apply on the next Start ([configuration/gateway-settings-env.md](configuration/gateway-settings-env.md)).
- Core module `gwsettings.rs`; Rust commands `gateway_agent_runs`, `gateway_saved_settings`, `save_gateway_settings` (31 commands in all).
- `deploy/volunteer/compose.yml`: the gateway loads the optional `gateway-settings.env` (`env_file`, `required: false`); its own `environment:` entries still win. `.gitignore` and `.dockerignore` list the file.
- Go gateway: `POST /v1/admin/config/validate` takes `"overlay": true` and then judges the proposal on top of its own running settings.

### Fixed
- Found in the PC window check: checking or saving one setting always failed with "GATEWAY_ADMIN_KEY is required", because the gateway judged the proposal as a whole configuration on its own. The app now asks for overlay mode, and sends removed settings as empty values so a removal is checked too.

### Tests
- Cloud: core fmt, clippy, 54 Rust tests ([run](../HistoryTest/runs/2026-11-17_020203Z_desktop_c226d6f/RUN.md)); view tests 15, build, audit 0, UI smoke 32 of 32 ([run](../HistoryTest/runs/2026-11-17_020224Z_desktop_c226d6f/RUN.md)); Go gateway suite ([run](../HistoryTest/runs/2026-11-17_020245Z_gateway_c226d6f/RUN.md)); Compose precedence check ([run](../HistoryTest/runs/2026-11-17_020446Z_volunteer_c226d6f/RUN.md)). After the overlay fix: Go gateway suite with `TestConfigValidateOverlay` ([run](../HistoryTest/runs/2026-11-17_021606Z_gateway_d7f1d7f/RUN.md)); core tests ([run](../HistoryTest/runs/2026-11-17_021745Z_desktop_d7f1d7f/RUN.md)). PC: builds dk13 ([run](../HistoryTest/runs/2026-11-17_020500Z_desktop_c226d6f/RUN.md)) and dk14 with the fix ([run](../HistoryTest/runs/2026-11-17_021545Z_desktop_d7f1d7f/RUN.md)), 58 Rust tests each, release exe; real window check, 5 of 5: a saved setting reached the running gateway and `P2P_ONLY=false` was refused ([run](../HistoryTest/runs/2026-11-17_022200Z_desktop_d7f1d7f/RUN.md)). Build dk12 of the earlier window-check fixes passed too ([run](../HistoryTest/runs/2026-11-17_015600Z_desktop_e072fff/RUN.md)).

## 2026-11-17 - Desktop app: Why this node?, Missions, Federation, Experimental and Gateway settings (redesign R2, slice 3)

More R2 pages from [restructure/desktop-visibility-and-redesign.md](restructure/desktop-visibility-and-redesign.md) (G-4, G-8, G-13, G-14, G-16). Guide: [features/desktop-app.md](features/desktop-app.md).

### Added
- Pages **Why this node?** (the scheduler's dry-run explanation for a model: candidates with score parts, nodes left out with reasons), **Missions** (Autopilot and auto-improve missions with checks, tasks and tokens), **Federation** (member link, hub members, discovery), **Experimental** (which features are on, limits, idle evaluation pass rates) and **Gateway settings** (every setting with default, range and help, presets, and a check of planned values that saves nothing). Read-only; gateway roles only.
- Core module `insight.rs` and Rust commands `gateway_explain`, `gateway_missions`, `gateway_experimental`, `gateway_federation`, `gateway_settings`, `check_settings` (28 commands in all).

### Fixed
- Found in the real window check on the PC: Home now reads its container table again after Start or Stop in the header; the page header keeps its buttons on one line beside a long description; Why this node? says when no node is registered.

### Changed
- On windows 800 px and wider the sidebar keeps to the window's height and scrolls on its own.

## 2026-11-17 - Test records: TandemForge fixes for the PC's local-ci failures

### Tests
- TandemForge PR 164 (merged): Python suite 917 passed ([run](../HistoryTest/runs/2026-11-17_132438Z_tandemforge_b279d97/RUN.md)); desktop audit/lint/build fail then pass after the lint fix ([run](../HistoryTest/runs/2026-11-17_132635Z_tandemforge_b279d97/RUN.md), [run](../HistoryTest/runs/2026-11-17_132710Z_tandemforge_d410dc6/RUN.md)); `cargo fmt --check` ([run](../HistoryTest/runs/2026-11-17_132644Z_tandemforge_b279d97/RUN.md)).


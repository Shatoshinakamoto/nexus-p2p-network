## 2026-12-26 — Gateway admin page: lists of usual values (UIX-30)
- **Type:** hardening by design of a new feature, and two faults in the config wizard that were not security faults
- **CVE / CWE / advisory:** none; CWE-20, CWE-79, CWE-319, CWE-400, CWE-522, CWE-602; NIST SI-10
- **Severity:** not scored
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway` (`config_choices.go`, `admin_ui.go`, `assets/`), `decentralized/gateway-core/assets`
- **What changed:** the admin-only schema route also sends usual values. The page writes them with `textContent`, at most 300 a list.
  A secret never gets a list, and a test refuses one. Values that open the gateway to other computers say so. After a refused check
  the page leads to the setting to fix and never to the one that turns TLS off. The limit of settings per check went from 128 to 512;
  each value is still at most 4096 characters and the body limit is unchanged.
- **Why it is secure now:** a list only suggests. The gateway checks every value as before (NIST SI-10, CWE-602), and the page still
  runs under `default-src 'none'` with no inline code.
- **Dependencies:** none added.
- **Verification:** `TestConfigChoicesPass`, `TestConfigChoicesCover`, `TestProposedSettingsLimit`, `TestAdminPagePickers`, and the
  browser check. Runs: [Go gateway](../HistoryTest/runs/2026-12-26_165939Z_gateway-go_ab7755b/RUN.md), [TypeScript gateway and conformance](../HistoryTest/runs/2026-12-26_165939Z_gateway-ts_ab7755b/RUN.md), [browser](../HistoryTest/runs/2026-12-26_165941Z_admin-page_ab7755b/RUN.md), [desktop](../HistoryTest/runs/2026-12-26_170333Z_desktop_ab7755b/RUN.md).

## 2026-12-26 — Desktop app: file windows and pickers (UIX-30)
- **Type:** hardening by design of a new feature; no fault was fixed
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-79, CWE-93, CWE-400; NIST AC-3, AC-6, SI-10
- **Severity:** not scored; new surface: two shell commands that open the system's file window
- **Affected:** `P2P-AI-Desktop/app` (`src/easy.ts`, `src/components/ui/pickers.tsx`, `src-tauri/src/main.rs`)
- **What changed:** `pick_file` and `pick_save_file` take a kind from an allow-list and a plain file name, and return one path the
  person chose. The page still has no file or dialog permission. Lists show names from gateways, nodes and Ollama as text,
  at most 300. Secrets are not offered in the settings picker.
- **Why it is secure now:** least privilege (NIST AC-6): the person's own choice in the system's window is the only way a path
  comes back, and every command that uses the path or value checks it again.
- **Dependencies:** none added.
- **Residual risk:** the windows have not been opened on a real desktop yet.
- **Verification:** hostile names, kinds and values in `tests/easy.test.ts` and the shell's tests; the browser test under the
  app's Content-Security-Policy. Runs: [desktop CI job](../HistoryTest/runs/2026-12-26_133357Z_desktop_df00e5e/RUN.md),
  [browser test](../HistoryTest/runs/2026-12-26_133403Z_desktop_df00e5e/RUN.md).

## 2026-12-26 — Receipt lookup for admins only; command requests checked against allow-lists
- **Type:** hardening (new code, before its first use)
- **CVE / CWE / advisory:** none; CWE-200, CWE-294, CWE-347, CWE-426, CWE-526, CWE-770; NIST AC-6, SI-10
- **Severity:** not scored; the reviewed draft was never on `main`.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/dual_ledger.go`, `fullstack_uacl_and_mesh_api.go`,
  `P2P-AI-Desktop/core/src/{crypto_ledger,rustyfiles,loop_engine,polyglot_mesh}.rs`
- **What changed against the draft of 2026-12-23:** the draft let every key read all receipts, took receipts without checking the
  signatures and replaced one with the same id; it now needs an admin key, verifies both signatures and refuses the id. The
  variables of a command were filtered by a deny-list that let `NODE_OPTIONS`, `PYTHONPATH` or `RUSTC_WRAPPER` through; now
  only eleven display, language and log variables pass. The mesh answer called every transport healthy and stated a
  zero-trust proof, both constants; these fields are gone.
- **Why it is secure now:** who may read is decided on the server for each request (NIST AC-6), the index holds at most 2,000
  receipts, and nothing unverified enters it.
- **Residual risk:** `validate_exec` checks text only. An allowed interpreter or build tool runs the code it is pointed to, and links
  in the folder path are not resolved, so whatever starts the command needs a sandbox. Nothing calls it yet.
- **Dependencies:** none added.
- **Verification:** `go vet` and the gateway tests of the receipts, payment and mesh routes; 147 library tests of the desktop core.

## 2026-12-26 — Repairs after a security review of peer hosting, buckets, web research and the canvas
- **Type:** patch and hardening, before the first release of these parts (DSV batches 1 to 5)
- **CVE / CWE / advisory:** none; CWE-400, CWE-407, CWE-441, CWE-613, CWE-639, CWE-770, CWE-772
- **Severity:** not scored; the code was not in a release. KEV: no
- **Affected:** `internal/peerhost`, `internal/shareddoc` (nodes); `buckets_http.go`, `web_jobs.go`, `web_jobs_run.go`, `internal/webread`,
  `provider_capacity.go` (gateway); desktop `canvas.ts`, `SharedCanvas.tsx`, `hosting_cmds.rs`
- **What changed:** answers have a time limit, and places and lists have a share for each owner. The key of a site decides whose it is.
  Uploads end with the permission that started them. A crawl reads lists of pages from its own site only. Work on foreign rules and
  texts, and what jobs store, is bounded. Short runs of the desktop app end with it.
- **Why it is secure now:** one person's use has a limit below that of all (NIST SC-5), a permission ends everywhere at once (CWE-613,
  NIST AC-3), and time grows in line with the size of foreign input (CWE-407).
- **Accepted risk:** many visitors with many keys can use up the visitors' places; every member of a shared page can delete its stored
  copies, and a removed member can open new member lists; who owns a `provider_id` is forgotten at a restart of the gateway.
- **Verification:** node and gateway packages with the race detector: [node programs](../HistoryTest/runs/2026-12-26_182748Z_node-go_b6c7939/RUN.md), [gateway](../HistoryTest/runs/2026-12-26_183108Z_gateway_b6c7939/RUN.md);
  [desktop logic](../HistoryTest/runs/2026-12-26_183636Z_desktop_b6c7939/RUN.md), [desktop with the real program](../HistoryTest/runs/2026-12-26_183638Z_desktop_b6c7939/RUN.md),
  [pages in a browser](../HistoryTest/runs/2026-12-26_183656Z_desktop_b6c7939/RUN.md), [Windows builds under Wine](../HistoryTest/runs/2026-12-26_184348Z_node-go_b6c7939/RUN.md) (the two failures appear only under Wine);
  [SAST gate](../HistoryTest/runs/2026-12-26_183839Z_security-scan_b6c7939/RUN.md), [govulncheck](../HistoryTest/runs/2026-12-26_184239Z_security-scan_b6c7939/RUN.md) (2026-12-26): no new finding. No new dependency. Each repair
  has a permanent test. Not tested: a real Windows PC and two homes behind real routers.

## 2026-12-26 — Video job outputs are checked like pictures and sound
- **Type:** hardening (new job kind)
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-125, CWE-400
- **Severity:** no CVE; KEV no.
- **Affected:** gateway and Go node media jobs
- **What changed:** a `video` job returns a GIF. Node and gateway take only a file with NEXUS's mark, signed by the
  runtime's key over exactly the other bytes, at the size asked for; frames, steps and size are bounded.
- **Why it is secure now:** an unmarked, changed or oversized file is refused and counted against the node. Opt-in: no
  gateway offers video unless the operator lists it.
- **Dependencies:** none added.
- **Verification:** `go test` (GIF mark cases and one job through a fake node); a real clip end to end:
  [2026-12-26_224514Z_media-video_13cee75](../HistoryTest/runs/2026-12-26_224514Z_media-video_13cee75/RUN.md).

## 2026-12-26 — Desktop payment receipts page checks what it shows
- **Type:** hardening (new read-only page)
- **CVE / CWE / advisory:** none; CWE-347, CWE-522, CWE-79, CWE-400
- **Severity:** no CVE; KEV no.
- **Affected:** P2P-AI-Desktop core and app
- **What changed:** receipts are read with the admin key in Rust and both signatures are checked again before display.
- **Why it is secure now:** a changed amount is not shown as a receipt; the page cannot change or pay anything.
- **Dependencies:** none added.
- **Verification:** [2026-12-26_223141Z_desktop_f7b2a61](../HistoryTest/runs/2026-12-26_223141Z_desktop_f7b2a61/RUN.md)

## 2026-12-26 — Media tool jobs: files travel to a node and results are checked
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none; CWE-94, CWE-639, CWE-345, CWE-400, CWE-770; NIST SP 800-53 AC-3, SC-5, SI-7, SI-10
- **Severity:** no CVE, so no score or EPSS; KEV no.
- **Affected:** gateway and Go node media jobs
- **What changed:** job kind `flow` with a fixed tool list checked on both sides, only the key's own files, size and time
  limits, signed AI or edit mark on every picture and sound, a broken AI mark never counts as an edit.
- **Why it is secure now:** a flow is data and cannot name a program, path or address. **Accepted risk:** the node that
  runs a job reads its files; `trust: "own"` keeps them on the owner's computers.
- **Verification:** [2026-12-26_221515Z_media-flow_69e264e](../HistoryTest/runs/2026-12-26_221515Z_media-flow_69e264e/RUN.md), [2026-12-26_214504Z_media-flow_029e9b3](../HistoryTest/runs/2026-12-26_214504Z_media-flow_029e9b3/RUN.md)

## 2026-12-26 — Shared tables, sealed forms, inboxes at a provider, shared canvas
- **Type:** hardening of new features (DSV-16, 31, 32, 35, 38)
- **CVE / CWE / advisory:** none
- **Severity:** not applicable
- **Affected:** `internal/shareddoc` (`record.go`, `table.go`, `form.go`, `canvas.go`), `internal/peerhost` (`forms.go`, `inbox.go`, `pages.go`,
  `provider.go`), `cmd/p2phost`; desktop `pages.rs`, `hosting_cmds.rs`, `SharedTable.tsx`, `SharedCanvas.tsx`, `table.ts`, `canvas.ts`
- **What changed:** members share tables and drawings. **New way in:** anybody who has a form code can leave a sealed answer at a provider.
- **Why it is secure:** answers are sealed for the owner with HPKE of the Go standard library, ML-KEM-768 with X25519 (CWE-311, NIST SC-13);
  table and form are part of the seal and an answer becomes a row once (CWE-345, CWE-294). Only an owner on the provider's list makes an
  inbox, and a wrong name and somebody else's inbox answer the same (CWE-862, CWE-204). Rate, number and size are capped inside the
  owner's space (CWE-770). Records have closed fields with a check each (CWE-20). CSV cells cannot start a formula (CWE-1236). Pictures and
  pages hold only checked numbers, closed words and escaped text (CWE-79).
- **Accepted risk:** an answer does not prove who sent it, and whoever has the code can fill the inbox. A provider sees the network
  address of a sender. The name on a canvas comment is what the writer's app says.
- **Verification:** all node packages with the race detector ([run](../HistoryTest/runs/2026-12-26_175702Z_node-go_352eaea/RUN.md)); desktop [with the real program](../HistoryTest/runs/2026-12-26_175952Z_desktop_352eaea/RUN.md),
  [core](../HistoryTest/runs/2026-12-26_180000Z_desktop_352eaea/RUN.md), [interface logic](../HistoryTest/runs/2026-12-26_180007Z_desktop_352eaea/RUN.md) and [interface in a browser](../HistoryTest/runs/2026-12-26_180009Z_desktop_352eaea/RUN.md); Windows builds under [Wine](../HistoryTest/runs/2026-12-26_180240Z_node-go_352eaea/RUN.md), where
  two tests fail that fail only under Wine.
  [SAST gate](../HistoryTest/runs/2026-12-26_180147Z_security-scan_352eaea/RUN.md): no new finding. [govulncheck](../HistoryTest/runs/2026-12-26_180147Z_security-scan_352eaea-2/RUN.md) and `npm audit`: none
  (2026-12-26). No new dependency. Not tested: a real Windows PC, two homes behind real routers, a form with thousands of answers.

## 2026-12-26 — Shared pages, guests at a provider, and the limits file in every lending program
- **Type:** hardening of new features (DSV-30, 70, 72)
- **CVE / CWE / advisory:** none
- **Severity:** not applicable
- **Affected:** `internal/shareddoc`, `internal/peerhost` (`pages.go`, `guests.go`, `provider.go`), `cmd/p2phost`, `internal/shard`,
  `internal/egress`, `cmd/p2pegress`, `cmd/p2phands`; desktop `pages.rs`, `lending.rs`, `hosting_cmds.rs`, `SharedPages.tsx`
- **What changed:** people write pages together through providers that cannot read them. The last four programs that lend follow the
  limits file, and the desktop app edits it.
- **Why it is secure:** copies and the member list are sealed and signed; a copy counts only from a member whom the owner's list lets
  write (CWE-862, CWE-345), and older ones are ignored (CWE-294). Removing a member makes a new reading key. The joined document has one
  accepted spelling and caps (CWE-20, CWE-770), and a clock far ahead is refused. Text is never markup (CWE-79). Codes go through standard
  input (CWE-214). Only an owner on a provider's list may bring a guest, inside the owner's own space. An invalid limits file stops the
  lending in the four programs too (CWE-636).
- **Accepted risk:** a removed member can still delete the stored copies of that page; members store them again. The owner knows the
  members' secrets. An invite code is a key for whoever holds it. `owner.secret` alone does not restore pages.
- **Verification:** all node packages with the race detector ([run](../HistoryTest/runs/2026-12-26_160810Z_node-go_ff2c40f/RUN.md), and
  [one package again](../HistoryTest/runs/2026-12-26_161115Z_node-go_ff2c40f/RUN.md)); desktop [core](../HistoryTest/runs/2026-12-26_161126Z_desktop_ff2c40f/RUN.md),
  [with the real program](../HistoryTest/runs/2026-12-26_161119Z_desktop_ff2c40f/RUN.md), [interface](../HistoryTest/runs/2026-12-26_161134Z_desktop_ff2c40f/RUN.md);
  [SAST gate](../HistoryTest/runs/2026-12-26_161402Z_security-scan_ff2c40f/RUN.md) with five reviewed findings (G703, G704);
  [govulncheck](../HistoryTest/runs/2026-12-26_161402Z_security-scan_ff2c40f-2/RUN.md) and `npm audit`: none (2026-12-26). No new dependency. Windows builds
  ran under [Wine](../HistoryTest/runs/2026-12-26_161428Z_node-go_ff2c40f/RUN.md) only. Not tested: a real Windows PC, two homes behind real routers.

## 2026-12-26 — Limits file, takedown, unit prices, web research, provider directory
- **Type:** hardening of new features (DSV-22 to 26, 72, 80, 81, 91, 92)
- **CVE / CWE / advisory:** none
- **Severity:** not applicable
- **Affected:** node module `internal/lendlimits`, `internal/peerhost`, `internal/webrunner`, `internal/node`; gateway `web_jobs*.go`,
  `internal/webread`, `pay_units.go`, `provider_directory.go`
- **What changed:** a computer that lends obeys one file of limits. A site can be reported and refused. Quotes and storage
  statements know prices per unit. The gateway reads websites for its API keys, through the web runners of nodes.
- **Why it is secure:** an invalid limits file stops the lending (CWE-636). Reports are untrusted text with a slow rate and caps, and
  no address is kept (CWE-770, CWE-359). A price is signed for one owner and a time, the owner's limit starts at zero, and only days
  that the owner measured count (CWE-345, CWE-294). The gateway opens no website itself, and every address passes three checks
  (CWE-918). The model that reads pages has no tools, and what it says counts only with words on the page (OWASP LLM01, LLM09). Jobs
  belong to one key (CWE-639), and one pace per site protects websites (CWE-406). New routes are off by default (NIST CM-7).
- **Accepted risk:** a quote does not prove that a sentence follows from it. A node can change a page it reads. A provider has to trust
  the owner's measure. `p2pshard`, `p2psplit`, `p2pegress` and `p2phands` do not read the limits file yet (done in batch 4, above).
- **Verification:** all packages of both Go modules with the race detector ([gateway](../HistoryTest/runs/2026-12-26_151143Z_gateway_4a2783a/RUN.md),
  [node](../HistoryTest/runs/2026-12-26_151641Z_node-go_4a2783a/RUN.md)); [SAST gate](../HistoryTest/runs/2026-12-26_152312Z_security-scan_4a2783a/RUN.md) with two reviewed
  G703 findings (the path of the limits file); [govulncheck](../HistoryTest/runs/2026-12-26_152313Z_security-scan_4a2783a/RUN.md): none
  (2026-12-26). No new dependency. Not tested: a real Windows PC, a real website through a volunteer, a real model.

## 2026-12-26 — File buckets and the hosting page: new routes, tokens and programs
- **Type:** hardening of a new feature (DSV-04, 06, 15, 70)
- **CVE / CWE / advisory:** none
- **Severity:** not applicable
- **Affected:** `internal/peerhost`, `bucketstore`, gateway `buckets_http.go`, desktop `hosting.rs`, `hosting_cmds.rs`
- **What changed:** the gateway can store files of its API keys, encrypted, and three kinds of address work without a key: a
  signed link, an upload in progress, a file of a public bucket. The desktop app runs `p2phost`.
- **Why it is secure:** off by default; public buckets need a second switch. A bucket is found by key and name together (CWE-639).
  Links are authenticated tokens that end with their time or their key (CWE-613); tokens stay out of the access log (CWE-532).
  Uploaded content cannot run on the gateway's address (CWE-79). Limits per file, key and gateway hold under parallel uploads
  (CWE-367, CWE-770). The app starts one fixed program with values that cannot become options (CWE-88), saves limits only after
  that program accepted them, and the program ends with the app (CWE-404).
- **Accepted risk:** the gateway's operator holds the keys and can read bucket files; the page says so. Two transfers may change
  the same name at once: the last one to finish wins.
- **Verification:** tests with a second key, changed links, active content, parallel uploads at the limit, a crash during an
  upload and recovery on an empty computer ([engine](../HistoryTest/runs/2026-12-26_140231Z_node-go_3ca9080/RUN.md), [gateway](../HistoryTest/runs/2026-12-26_140245Z_gateway_3ca9080/RUN.md),
  [desktop](../HistoryTest/runs/2026-12-26_140332Z_desktop_3ca9080/RUN.md)); SAST gate without a new finding; govulncheck of both Go modules and
  `npm audit`: none (2026-12-26). Not tested: a Windows PC, and two homes behind real routers.

## 2026-12-26 — A-10 marketplace routes: the caller's key decides the tenant
- **Type:** patch
- **CVE / CWE / advisory:** none assigned; CWE-639, CWE-862, CWE-345, CWE-190, CWE-770, CWE-772; OWASP API1:2023
- **Severity:** our own assessment: 5.4 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`; no EPSS without a CVE; KEV no
- **Affected:** gateways built from `main` since 2026-12-26 (`fce20e38`), only with `GATEWAY_A10_MARKETPLACE=true` (off by
  default). Files `a10_http.go`, `provider_capacity.go`, `deploy_preview.go`, `usage_receipt.go`. Found by our own review
  (row DSV-01); no report of misuse.
- **What was wrong:** the routes checked that a caller had an API key and then forgot whose it was.
  (1) `tenant_id` came from the request, so any key could publish previews for, and roll back, another tenant.
  (2) Any key could release anybody's capacity reservation, and none ever ended, so capacity could be blocked for good.
  (3) Reserved amounts had no upper limit, so their sums could overflow and pass the budget check.
  (4) A usage receipt was accepted from any key that signed it, in any provider's name.
- **What changed:** the tenant is a hash of the API key's id, and another `tenant_id` in the body is refused. Reservations and
  previews are stored per tenant, so ids of others are neither blocked nor revealed. Reservations end by themselves, are
  bounded like an offer, and are limited to 100 per key; previews to 200. A receipt must carry the key of the provider's
  current offer.
- **Why it is secure now:** authorization on every object from the authenticated identity (NIST AC-3, ASVS V4.2.1), limits on
  what one caller can hold (NIST SC-5).
- **Residual risk:** `secret_scan_ok` and `license_gate_ok` are still the publisher's word, because the gateway never sees the
  files; every answer now says so. The preview address is a record: the gateway serves nothing there.
- **Verification:** `TestA10MarketplaceHTTPRoutesAuthGateAndLifecycle` with a second key that attacks the first, and
  `TestReservationsBelongToATenantAndEnd` ([run](../HistoryTest/runs/2026-12-26_130950Z_gateway_7500757/RUN.md)).

## 2026-12-26 — Peer hosting: new listener and stored data of other people
- **Type:** hardening of a new feature (`p2phost`, DSV-02, 03, 05, 10 to 13, 71)
- **CVE / CWE / advisory:** none
- **Severity:** not applicable
- **Affected:** `P2P-AI-Nodes/Go/internal/peerhost`, `cmd/p2phost`
- **What changed:** a program that keeps blocks for named owners and can show public sites. It is not part of the node: nothing
  runs until a person starts it with their own settings file. Defaults: this computer only, no owners, no web side.
- **Why it is secure now:** the controls are in the table of [peer-hosting.md](features/peer-hosting.md#3-how-it-is-secure).
- **Dependencies:** none added. `govulncheck` on both modules: no known vulnerability on 2026-12-26 (govulncheck v1.9.0, Go 1.27.5). gosec: 4 path
  findings, read and accepted with reasons in `.sast-baseline.json`; Semgrep: none.
- **Residual risk:** a visitor's browser does not check the signed release itself; signatures are Ed25519 and not
  post-quantum; a changed provider program may keep blocks it was asked to delete.
- **Verification:** hostile records, a hostile provider, strangers and other owners, restart, a relay in between
  ([run](../HistoryTest/runs/2026-12-26_130944Z_node-go_7500757/RUN.md)).

## 2026-12-26 — Confined compose reader, checks of split answers, lz4 null pointer arithmetic
- **Type:** hardening and patch
- **CVE / CWE / advisory:** none; CWE-693, CWE-250, CWE-345, CWE-476, CWE-770, CWE-918
- **Severity:** not scored. No known way to use the lz4 fault: it was undefined behaviour with no wrong read or write seen.
- **Affected:** `P2P-AI-Gateways/Go/internal/toolexec`, `internal/gateway/{tool_executor,shard_checks,shared_embed}.go`,
  `P2P-AI-Distributed/CPP/runtime`
- **What changed:** (1) `GATEWAY_EXEC_GATEWAY=readonly` reads compose files in a process without files, network or programs.
  (2) Split-model answers are scanned, and a share can be repeated on other machines. (3) The C++ runtime passed a null
  pointer to lz4 for an empty input and for a frame that declares size 0, which a peer could send where compressed frames
  are accepted. (4) New stage options take addresses only from the operator's list, never from a plan.
  (5) On Windows the temporary checkpoint file is created with `CREATE_NEW` and without following links. The exclusive
  mode of `fopen` did this job before, but MinGW builds with msvcrt.dll refuse it, so no checkpoint was saved at all
  there (it failed closed: nothing was written in the clear).
- **Why it is secure now:** least privilege and process separation (NIST SC-39, AC-6); output integrity (NIST SI-7); no
  undefined arithmetic on values from a peer (NIST SI-10, SSDF PW.8). Start-up fails when the confinement does not work.
- **Accepted risk:** checkpoints use XChaCha20-Poly1305, which is not FIPS-approved. They are off by default; do not use them
  where FIPS is required. A sample on `check_stages` shows the prompt to those machines, which the operator chooses.
- **Dependencies:** none added.
- **Verification:** `HistoryTest/runs/2026-12-26_164047Z_cpp-distributed-windows_65abad2` (19 of 19, Windows build under Wine);
  `HistoryTest/runs/2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e` (24 of 24 with ASan and UBSan; the
  two runs before it show the lz4 fault), `HistoryTest/runs/2026-12-26_135844Z_gateway_2b10267`,
  `HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678`

## 2026-12-26 — Community hub: votes cannot give a pack a second score (CSH-37)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345; OWASP API6
- **Severity:** not scored; a vote was never a trust signal.
- **Affected:** `internal/gateway/hub_votes.go`, `embodied_hub_bridge.go`
- **What changed:** votes for `embodied-pack` and `nxdb-pack` listings are refused, and dropped when `votes.json` is loaded.
- **Why it is secure now:** a pack's only score is the one that replays in the embodied commons give it, so many made-up
  voter keys cannot show a good score beside a bad measured one. The kind is read from the signed manifest of the listing.
- **Dependencies:** none added.
- **Verification:** `TestHubPacksTakeNoVotes` and the gateway's whole test suite ([run](../HistoryTest/runs/2026-12-26_132846Z_hub_69cf454/RUN.md)).

## 2027-01-02 — p2preach: standard error is no longer written by two goroutines at once
- **Type:** patch
- **CVE / CWE / advisory:** CWE-362 (race condition); no CVE
- **Severity:** low, not scored (garbled or lost log lines; found by `go test -race`); KEV no
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2preach` (the global logger and `fmt` writes to the same standard error)
- **What changed:** `run` wraps standard error in one locked writer, and drops writes that arrive after it returned.
- **Why it is secure now:** every write to the caller's writer holds the same lock (CWE-362).
- **Verification:** `go test -race -count=5 ./cmd/p2preach` and the node suite; see `HistoryTest/`.

## 2026-12-26 — A benchmark queue shared by the gateways of a federation (NBS-27)

- **Type:** hardening (new feature with its controls), off by default
- **CVE / CWE / advisory:** none; CWE-285, CWE-345, CWE-347, CWE-400, CWE-613, CWE-770, CWE-807
- **Severity:** not applicable
- **Affected:** `internal/gateway/bench_fed_queue.go`, `bench_swarm_*.go`, `benchnet/store.go`
- **What changed:** trusted members exchange signed job, claim, part and result records through the hub. A run that waits
  for a check is shown as a statement of its digest first, so a second provider can't copy it. Trust taken away at the hub
  removes that gateway's records and pauses its jobs elsewhere. Accepted jobs end after 30 days.
- **Why it is secure now:** records are verified at the hub and at each gateway, the hub's answer is signed and bound to
  the request, the origin comes from the member's session, and records, calls and jobs are capped (NIST AC-3, SC-5, SI-7).
- **Accepted risks:** a trusted gateway vouches for its providers and its clock; a shared job can't be taken back.
- **Verification:** Go race tests [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), SAST and vulnerability scan [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md); real hub and two gateways [225415Z](../HistoryTest/runs/2026-12-26_225415Z_bench_fdd7d95/RUN.md) (one earlier run failed without a found cause [225416Z](../HistoryTest/runs/2026-12-26_225416Z_bench_fdd7d95/RUN.md)).

## 2026-12-26 — Compaction of the benchmark queue on Windows: the archive is a copy

- **Type:** patch (reliability of an audit log)
- **CVE / CWE / advisory:** none; CWE-362
- **Severity:** low; no data is lost, the queue file may only never shrink
- **Affected:** `internal/gateway/bench_compact.go`
- **What changed:** on Windows a file with a second name (hard link) was seen to refuse, now and then, to be replaced.
  That was seen in another program on the owner's PC and was not reproduced for the gateway. The archive is now a copy
  there, written under a temporary name, synced and then renamed; a disk without hard links gets the same.
- **Why it is secure now:** the old lines are kept complete and owner-only before anything is replaced (NIST AU-9, AU-11);
  a file under the archive name that is not the same content is never touched.
- **Verification:** unit tests of the compaction on Linux [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md); the Windows path is compiled and vetted but has not run on Windows.

## 2026-12-26 — Desktop app: a benchmark provider with its own programs and an API key (NBS-40, NBS-42)
- **Type:** hardening (controls of a new feature)
- **CVE / CWE / advisory:** none. CWE-494, CWE-426, CWE-78, CWE-526, CWE-522, CWE-295, CWE-404.
- **Severity:** not scored; new code that was never in a release.
- **Affected:** the desktop app, when its installer or the setup folder has a benchmark kit.
- **What changed:** the app can start `p2pbench` with the programs of the kit. It downloads public models from Hugging Face,
  runs them with `nexus-runtime` and sends signed scores to a gateway that the person names.
- **Why it is secure:**
  - Nothing runs before the person presses Start (NIST AC-3), and nothing here can start a program on the graphics card.
  - Each start compares every file of the kit with its list (NIST SI-7). Programs start by absolute path, without a shell, with
    a fixed argument list and a short list of environment variables.
  - The API key is in an owner-only file and never goes back to the page. It is sent to the gateway that it was saved for and to
    no other. A gateway's own CA is trusted for that gateway alone.
  - The programs end with the app, also when the app crashes.
- **Accepted risk:** the kit's digests show damage and mix-ups, not who made it. Whoever can write into the app's or the setup
  folder could change the app as well; the signature of the installer covers the origin. The runner is not in a sandbox, and
  the kit's Python on Windows gets fixes only with a new kit.
- **Dependencies:** none added to the app. The kit's own are in
  [commands/bench-kit.md](commands/bench-kit.md#dependencies) with the result of the last check.
- **Verification:** desktop checks [225402Z](../HistoryTest/runs/2026-12-26_225402Z_desktop_83854f9/RUN.md) and the real kit on Linux [225412Z](../HistoryTest/runs/2026-12-26_225412Z_bench_83854f9/RUN.md). Not run in the packaged Windows app yet.

## 2026-12-26 — Benchmarks of Hugging Face models: shared results, published scores, more download servers (NBS-39, NBS-41)
- **Type:** hardening (security review of opt-in functions)
- **CVE / CWE / advisory:** none. Weaknesses addressed: CWE-345 and CWE-347 (whose result answers whom), CWE-20, CWE-150 and CWE-1007
  (texts of strangers in the answer), CWE-770 and CWE-400 (Hugging Face's request limit, jobs that hold others back), CWE-918 and
  CWE-601 (redirects).
- **Severity:** not scored; KEV n/a. Only gateways with `GATEWAY_BENCH_HF=on` (off by default) and providers that serve them.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/bench_hf*.go`, `bench_queue.go`; `P2P-AI-Nodes/Go/internal/benchprov/hf.go`;
  `scripts/bench/p2pbench-nexus-hf-runner.sh`.
- **What is new and how it is controlled:**
  1. A result can finish the job of another key. Only a run that the queue stands by is taken, read and verified again before
     use; an unchecked one never by a gateway that checks results now; never a run of the key that asks. It earns nobody a
     second credit or strike. An equal job holds others back for at most 6 hours.
  2. Published scores are text from strangers. Benchmark names come from a reviewed list, each entry is decoded by itself, texts
     lose invisible characters, links are https to a plain host name and never opened. They are signed with the queue key when
     kept, labelled in the answer, and never part of a score of the network.
  3. A provider accepts redirects to 14 more hosts. All end with `.hf.co` and are in the list that Hugging Face publishes. The
     two Amazon S3 hosts of that list are left out, because any customer of Amazon can store files under these names. Weights
     are still checked by SHA-256, so a host can fail a download but not change a model.
  4. A provider accepts one GGUF model of a repo instead of all weight files. It must be complete, and each file must have the
     digest and size in Hugging Face's own list, so a gateway still can't leave out a part or swap a file.
- **What was wrong:** when Hugging Face refused lookups because of too many requests, the gateway went on asking, so one
  developer could keep the limit used up for everybody. Now no lookup goes out until the time that Hugging Face names.
- **Accepted risk:** who asks for a model and gets the answer at once can tell that somebody asked before. Neither the key nor the
  job of the other is shown.
- **Dependencies:** none added or changed, so no CVE lookup was needed.
- **Verification:** Go race tests [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), SAST and vulnerability scan [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md); real downloads [225410Z](../HistoryTest/runs/2026-12-26_225410Z_bench_fdd7d95/RUN.md) and [225411Z](../HistoryTest/runs/2026-12-26_225411Z_bench_83854f9/RUN.md).

## 2026-12-26 — Benchmark queue: who may score a model, and what a check may count against a provider (NBS-16, NBS-18)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-285 and CWE-345 (1), CWE-345 (2), CWE-347 and CWE-20 (3), CWE-390 (4).
- **Severity:** not scored; KEV n/a. Only gateways with `GATEWAY_BENCH=on` (off by default).
- **Affected:** gateway builds of `main` from 2026-12-21 to this change: `community_hub.go`, `bench_queue.go`, `bench_sched.go`,
  `bench_verify.go`, `bench_swarm_jobs.go`.
- **What was wrong:**
  1. The automatic benchmarks of a listed model belonged to the key that signed the listing. The queue compares owners with
     API key ids, so the account that listed a model could be given its own model to score, and could not see or cancel the
     jobs. The cap for unfinished jobs counted per signing key, and anyone can make new ones.
  2. A check that was run with another seed, runner version, data set or number of questions counted as disagreement, so an
     honest provider could be struck and shut out. A record that the gateway had lost counted as a wrong one.
  3. A checked job accepted records that do not verify or have no answers to compare, so a provider could escape the check.
  4. On gateways with a shared queue, automatic jobs and jobs from the peer network were added without reading first what the
     other gateways had written. The queue refused such a line, and the refusal went unnoticed: the job was lost.
- **Why it is secure now:** (1) The jobs belong to the API key that listed the model, and neither this key nor a provider
  whose node key signed the listing is ever given a benchmark of the model, whoever asked for it (NIST SP 800-53 AC-3, AC-5).
  (2) Only runs with the same benchmark version, data, settings and number of questions are compared; two of three decide;
  a strike needs a run of the same test that two others contradict (SI-7). (3) A checked job takes only records that verify,
  name its model and benchmark and carry an answer for every question. (4) Every change of the queue takes the same path
  as a request: lock, catch up, write; when the queue is not available, the caller is told.
- **Dependencies:** none added or changed.
- **Found by:** our own review and the check with the real programs. We know of no use of any of these faults.
- **Verification:** a test for each fault: [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md).

## 2026-12-26 — `p2pbench`: redirects, and runners that kept running on Windows
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-319 and CWE-522 (1), CWE-404 (2).
- **Severity:** not scored; KEV n/a. (1) needs a gateway, or somebody who can answer in its name, that sends a redirect.
- **Affected:** `p2pbench run` and `once` before this change; (2) only on Windows.
- **What was wrong:**
  1. `p2pbench` followed redirects of the gateway. Go sends the API key along when the host stays the same, also when the
     redirect leads from https to http, so the key could cross the network in clear text.
  2. A runner's child processes, such as a model server, were ended with `taskkill /T` when a job was stopped. When the runner
     had ended first, or `p2pbench` itself was ended, they went on running.
- **Why it is secure now:** (1) No redirect is followed; the answer counts as a failed request (NIST SP 800-53 SC-8). (2) On
  Windows the runner starts in a job object that ends every process in it when the job is over or `p2pbench` ends. On Linux and
  macOS the whole process group is ended after every job, as before.
- **New options:** `--ca-file` and `--pin-sha256` use the node's own certificate rules, so a gateway with a private CA needs no
  weaker setting. `--stop-with-stdin` ties `p2pbench` to the program that started it.
- **Dependencies:** none added or changed (`golang.org/x/sys` was in use already).
- **Verification:** Go race tests [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), SAST and vulnerability scan [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md). The Windows part is compiled and vetted here, not run on Windows yet.

## 2026-12-26 — `p2pbench`: programs that share a work folder, and what a runner prints
- **Type:** patch; hardening
- **CVE / CWE / advisory:** none. CWE-362 and CWE-459 (work folder), CWE-532, CWE-117, CWE-150 and CWE-400 (runner output).
- **Severity:** not scored; KEV n/a. A fault of availability on the provider's own computer.
- **Affected:** `P2P-AI-Nodes/Go/internal/benchprov` before this change, when two `p2pbench` programs use one `--scratch` folder.
- **What changed:** at its start `p2pbench` deletes what a crash left behind. It also deleted the folder of a job that another
  `p2pbench` was running, so that job failed. Now each program holds a lock beside its folder until the job is over, and only
  folders without a live lock are deleted. The system frees the lock when a program ends in any way, so a crash still leaves
  nothing for good (owner rule: providers keep nothing). New and off by default: `--runner-output` logs what the runner prints.
- **Why it is secure now:** the lock is taken before the folder is made; links are not followed, and only the exact name pattern
  is ever deleted (CWE-59). The runner's text can hold test questions, so it stays unread unless asked for; control characters
  are replaced, and length and number of lines are limited.
- **Accepted risk:** on a drive without file locks the old behaviour remains; use one folder per program there. The Windows
  version is built and checked with `go vet`, and was not run yet.
- **Verification:** Go race tests [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), SAST and vulnerability scan [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md).

## 2026-12-26 — Benchmarks without a gateway: shards, checks, catalog packages and offers (NBS-35, NBS-36)
- **Type:** hardening (security review of opt-in functions)
- **CVE / CWE / advisory:** none. Weaknesses addressed: CWE-345 and CWE-347 (whose runs, checks and witnesses count), CWE-285 (who
  finishes a gateway's jobs), CWE-200 (what an offer tells), CWE-362 and CWE-833 (two programs at one shard, order of locks),
  CWE-400 and CWE-770 (floods of records, copies of jobs).
- **Severity:** not scored; KEV n/a. Off unless the owner of a runtime shares benchmark records and starts `swarm-work`, or an
  operator sets `GATEWAY_BENCH_SWARM_OFFER_MIN`.
- **Affected:** `P2P-AI-Nodes/Go/{benchnet,sharepkg,internal/benchprov,cmd/p2pbench}`, `P2P-AI-Gateways/Go/internal/gateway/bench_swarm_*.go`.
- **What changed in `swarm-work` of 2026-12-22:** made-up witnesses of strangers could move a job ahead; now only admitted
  providers give a job its place. A flood of jobs could use up the room that runtimes have for the records of one key, with
  this provider's own witnesses; now there are caps. A flood of records could push honest ones out of the 5,000 that were
  read; now all that a runtime can hold are listed, and those of strangers are not fetched. Copies of one job could keep a
  provider busy; now one score answers them all.
- **What is new:** jobs in several shards, checks and tiebreaks, jobs for catalog packages, and a gateway that offers its waiting
  jobs. The threats and controls are listed in [benchmark-swarm-work](features/benchmark-swarm-work.md#3-how-it-is-secure) and
  [benchmark-swarm-relay](features/benchmark-swarm-relay.md#3-how-it-is-secure).
- **Why it is secure now:** nothing counts because a server says so. Each record is verified by whoever uses it, a shard has a
  signed statement of its producer, and the draw that picks results for a check can't be chosen by anybody (NIST SP 800-53
  SI-7). Whose runs count is a list that the operator writes, empty by default (AC-3). Who published, listed or asked for a
  model never scores it (AC-5).
- **Accepted risk:** listed providers who work together can outvote honest ones, and one could sign a copy of another's answers
  as its own check. An offer is public and can't be called back.
- **Dependencies:** none added or changed, so no CVE lookup was needed.
- **Verification:** Go race tests [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), SAST and vulnerability scan [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md); real runtime and model [225406Z](../HistoryTest/runs/2026-12-26_225406Z_bench_fdd7d95/RUN.md), [225409Z](../HistoryTest/runs/2026-12-26_225409Z_bench_fdd7d95/RUN.md).

## 2026-12-26 — Host score sources: records from servers nobody has to trust (NBS-52)
- **Type:** hardening (security review of a new opt-in client)
- **CVE / CWE / advisory:** none. Weaknesses addressed: CWE-347 and CWE-345 (changed records, records about something else),
  CWE-319, CWE-601, CWE-918 (where records go), CWE-200 (what leaves with them), CWE-22 and CWE-59 (names and links in the
  output folder), CWE-294 (an old list of keys), CWE-117 (text of a server in the terminal), CWE-400, CWE-770, CWE-835
  (answers and pages without end).
- **Severity:** not scored; KEV n/a. No vulnerability remediated. No module added, so no CVE lookup was needed.
- **Affected:** new `P2P-AI-Nodes/Go/internal/benchprov/hosts.go` and `cmd/p2pbench/hosts.go`; `cmd/p2pbench/own.go`
  (`--source`), `main.go`.
- **What changed:** `p2pbench` can send a provider's signed scores to servers that the owner names, and fetch the scores of
  other providers from such servers. Off unless a server is named.
- **Why it is secure now:** what a server says never counts by itself. Each record is verified here, must be about the model
  and benchmark that was asked for, and gets the name of its own content (NIST SP 800-53 SI-7). Reading several servers and
  writing the union takes the last word from any single one. Records go to the given https address only, without
  redirects; the node id, the model tag and the proof of a bundle stay here, and no key is read (SC-8, AC-4). Answers,
  pages, waits and the whole call are bounded (SC-5).
- **Accepted risk:** a server can hide records and sees the address of whoever asks. A signature proves who made a score,
  not that it is true; that is what confirmations by admitted keys are for. What is sent is public.
- **Verification:** Go race tests [225359Z](../HistoryTest/runs/2026-12-26_225359Z_bench_83854f9/RUN.md), SAST and vulnerability scan [225401Z](../HistoryTest/runs/2026-12-26_225401Z_sast_83854f9/RUN.md); real runtime and model [225405Z](../HistoryTest/runs/2026-12-26_225405Z_bench_fdd7d95/RUN.md), [225406Z](../HistoryTest/runs/2026-12-26_225406Z_bench_fdd7d95/RUN.md), [225409Z](../HistoryTest/runs/2026-12-26_225409Z_bench_fdd7d95/RUN.md).

## 2027-01-02 — Lending sandbox boxes to other machines of the fleet (SHP-N8): new surface and accepted risks
- **Type:** hardening | accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-78, CWE-306, CWE-639, CWE-693, CWE-863, CWE-400, CWE-613, CWE-1188
- **Severity:** not scored. A new way to run commands on a machine, off by default. No new dependency.
- **Affected:** `P2P-AI-Nodes/Go/internal/fleetci` (`box.go`, `boxnet.go`; input file in `supervise.go`, `exec.go`),
  `cmd/p2pnode/box.go`, `internal/fleetway` (service `box`).
- **What changed:** see [features/fleet-borrow-box.md](features/fleet-borrow-box.md), section 3.
- **Why it is secure:** deny by default (borrowers and programs), fleet membership and device-key TLS before a request is
  read, a working sandbox required, limits on places, time, output, disk, processes and input (NIST AC-3, AC-6, IA-3, SC-5).
- **Accepted risks:** listed programs can run any code inside the sandbox; with `writes` that code can read the account's
  files and keys (needs a second explicit key); disk is measured, not reserved.
- **Verification:** `go test -race`, `go vet` (3 systems), gosec with `sast_gate.py` (pass), gitleaks:
  [2027-01-02_121952Z_fleet_9871470](../HistoryTest/runs/2027-01-02_121952Z_fleet_9871470/RUN.md), 432 passed, 0 failed, 7 skipped.

## 2027-01-02 — Phone remote control: a new unauthenticated surface, off by default (SHP-N9)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-287, CWE-307, CWE-352, CWE-79, CWE-384, CWE-639, CWE-319
- **Severity:** not scored (new feature, no known vulnerability)
- **Affected:** gateway `remote_control.go`, `assets/remote.*`; Go client `p2pai remote`.
- **What changed:** routes under `/remote` can be reached without an API key: pairing by one-time code with dual
  approval, then a cookie session that answers held approvals of one key.
- **Why it is secure now:** off by default; limits on code guesses; CSRF checks; strict CSP; HTTPS required off this
  machine; a phone approves only project file writes unless the host opts in (NIST AC-3, AC-6, AC-7, CM-7).
- **Accepted risk:** whoever holds the unlocked phone can decide within its scope until revoked; `allow_publish` is all
  or nothing; pairings are per process.
- **Verification:** Go tests with hostile input and a headless Chrome run; HistoryTest run folders are listed in the
  SHP-N9 plan row. No real phone, HTTPS certificate or proxy was tested.

## 2027-01-02 — An allow-listed way out for package installs (PSB-10)
- **Type:** accepted risk (new way out, off by default)
- **CVE / CWE / advisory:** none; CWE-441, CWE-918, CWE-668, CWE-770
- **Severity:** not scored. No new dependency.
- **Affected:** compose broker (`space_packages.go`, `space.go`), gateway `spaces.go`, website start form,
  `compose.spaces-packages.yml`, `setup.sh`.
- **What changed:** a provider may let workspaces fetch packages through the egress proxy.
- **Why it is secure:** two switches (provider and owner); the workspace network stays internal; the proxy allows listed
  hosts only, no private address; only a labelled container is connected; such a network cannot be joined (NIST SC-7, AC-4).
- **Accepted risk:** downloads leave from the provider's address, and a tunnel to a listed registry can carry uploads.
- **Verification:** `TestSpacePackages` on a real engine: listed mirror reached, unlisted host refused, no route past the
  proxy, no way out without the switch.

## 2027-01-02 — Workspaces as tools for models (PSB-16)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-639, CWE-400, OWASP LLM01 and LLM06
- **Severity:** not scored (new feature, off by default). No new dependency.
- **Affected:** gateway `space_tools.go`, `spaces.go`, `tool_registry.go`, `tool_route.go`; `deploy/toolkits/space.json`.
- **What changed:** models in agent runs can use a workspace through six tools.
- **Why it is secure:** a switch of its own (`GATEWAY_SPACES_AGENTS`, default `false`); changing calls wait for the run
  owner's approval; a run reaches only its own workspaces; the provider's trust level is checked at every call; results are
  bounded; the workspace has no internet and no secrets (NIST AC-3, AC-4, AC-6).
- **Verification:** `go test ./internal/gateway ./internal/nodes`, SAST gate, gitleaks. Not tried with a real model.

## 2026-12-30 — Lockfile patch bumps for `zbus` and `zvariant` (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0741`)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** `RUSTSEC-2026-0740` (D-Bus message disconnect / memory exhaustion), `RUSTSEC-2026-0741` (untrusted data memory exhaustion / panic)
- **Affected:** `P2P-AI-Desktop/app/src-tauri/Cargo.lock` (`zbus` `5.19.1 -> 5.19.2`, `zvariant` `5.15.1 -> 5.15.2`, `zvariant_utils` `4.2.0 -> 4.2.1`).
- **What changed:** Patched lockfile via `cargo update -p zbus --precise 5.19.2` and `cargo update -p zvariant --precise 5.15.2` with zero manifest changes or new ignores.
- **Why it is secure now:** Removes both vulnerabilities reported by live `cargo audit` (NIST SI-2, RA-5, SSDF RV.1.1).
- **Verification:** `cargo audit` returned 0 vulnerabilities (only pre-existing unmaintained/yanked/ignored warnings remain).

## 2027-01-02 — Less work per list request in the decentralized directory
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400 (resource use per request)
- **Affected:** `src/store.ts`, `src/server.ts` of the decentralized directory
- **What changed:** every `GET /v1/adverts`, 304 answers included, sorted and hashed all records; the result is now kept
  until a record is stored or expires. The rate limit is unchanged.
- **Why it is secure now:** a request costs a check for expired records instead (NIST SC-5). Expired records are still
  dropped before every answer.
- **Verification:** unit tests, including one for publish and expiry: [`2027-01-02_140551Z_directory-listing_bc86421`](../HistoryTest/runs/2027-01-02_140551Z_directory-listing_bc86421/RUN.md).

## 2027-01-02 — The public site is built at publish time
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-1357 considered for the packages now installed at publish time)
- **Severity:** not a vulnerability; KEV no
- **Affected:** `site/vercel.json`, `site/.vercelignore`, `site/tools/build.mjs`
- **What changed:** Vercel installs the locked build packages (`npm ci --ignore-scripts`) and runs the site builder; the
  builder and page sources are removed before anything is served.
- **Why it is secure now:** locked versions with integrity hashes, no install scripts (NIST SA-12), no secrets read,
  response headers unchanged. The one value taken from the environment into a page is checked to be a commit hash.
- **Verification:** `npm audit` in `site/tools`, the site checks and a preview deployment; see the run archived in
  `HistoryTest/` with this change.

## 2026-12-29 — Lockfile patch bumps for `tiny_http` and `zbus` (RustSec advisories)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** `RUSTSEC-2026-0729` (HTTP header injection, CR/LF), `RUSTSEC-2026-0730` (HTTP request smuggling, `Transfer-Encoding`), `RUSTSEC-2026-0724` (D-Bus unknown header field disconnect)
- **Severity:** Medium — `tiny_http` 6.3, `zbus` 5.5 (RustSec advisory scores; live `cargo audit` run 2026-12-29)
- **Affected:** `P2P-AI-Nodes/Rust/Cargo.lock` (`tiny_http` dev-dependency `0.12.0 -> 0.12.2`); `P2P-AI-Desktop/app/src-tauri/Cargo.lock` (`zbus` `5.19.0 -> 5.19.1`, `zbus_macros` `5.19.0 -> 5.19.2`).
- **What changed:** Patched both lockfiles to the minimal fixed versions via `cargo update -p ... --precise ...` with zero manifest changes or new ignores.
- **Why it is secure now:** Removes all reported vulnerabilities from `cargo audit` in both crates (NIST SI-2, RA-5, SSDF RV.1.1).
- **Verification:** `cargo audit` exited `0` in `P2P-AI-Nodes/Rust`, `P2P-AI-Desktop/core`, and `P2P-AI-Desktop/app/src-tauri` (with existing accepted `--ignore RUSTSEC-2024-0429 --ignore RUSTSEC-2024-0370`).

## 2026-12-26 — Money without floating point, and node numbers that carry their unit
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-681, CWE-682, CWE-1284, CWE-367, CWE-345, CWE-1236
- **Severity:** not scored; no way to gain credits or pay less was found in the old code. A split lost at most one token per
  contributor. No new dependency (Go and Python standard library only).
- **Affected:** gateway `credits.go`, `run_bonus.go`, `pay_prices.go`, `pay_quotes.go`, `bench_hf.go`, `bench_hf_store.go`,
  `node_attach.go`, `node_approval.go`; Go node `config.go`, `node.go`.
- **What changed:** credit amounts are whole numbers from the moment a node's count is read; a quote converts every option
  from one dated copy of the rates; a node's `quantities` with a wrong or missing unit refuse the whole message; the
  benchmark API states the standard error of a score; a report program reads the test index.
- **Why it is secure now:** a test reads the source of the money files and fails when a new function uses a float
  (CWE-681). A price refresh cannot mix two rates in one quote (CWE-367). A unit mistake can't reach routing, and the new
  numbers can only lower what a node claims (CWE-1284, CWE-345, NIST SI-10, AC-6). Text from the test index can't become
  a formula (CWE-1236).
- **Residual risk:** `ratesAsOf` is information beside the signed amount, like `usdPrice`; it is not signed. Hardware numbers
  are still the node's own word.
- **Verification:** `HistoryTest/runs/2026-12-26_143459Z_gateway_1251931`.

## 2026-12-26 — More source types may be uploaded; audit plans that start nothing
- **Type:** hardening (new feature with its controls) and a wider upload allow-list
- **CVE / CWE / advisory:** none; CWE-434, CWE-79 (uploads); CWE-639, CWE-918, CWE-20, CWE-400 (plan route); CWE-532 (reports)
- **Severity:** not scored; no weakness is fixed.
- **Affected:** `P2P-AI-Gateways/Go/internal/uploads/policy.go`, `internal/gateway/audits.go`, `P2P-AI-Nodes/Go/auditplan`,
  `P2P-AI-Nodes/Go/internal/lab`
- **What changed:** 54 source and patch extensions joined the upload allow-list. `POST /v1/audits/plan` recognises a project and
  plans its audit. The lab applies the shared catalogue's rules.
- **Why it is secure now:** the new types must sniff as text and are stored and sent only as `text/plain` attachments. Scripts
  that a click or a web server can start (shell, batch, PowerShell, PHP, Perl), HTML, XML and SVG stay refused. An operator
  who set `GATEWAY_UPLOAD_ALLOWED_EXTENSIONS` keeps exactly that list. The plan route needs a key and a statement, takes no
  address, and gives no step that runs the project's code to the network (NIST AC-6, CM-7).
- **Also repaired:** the lab reads the start of a file through `os.OpenInRoot`, so a file that is swapped for a link during the
  walk gives nothing (CWE-22, CWE-59, CWE-367; found by gosec G703 in `internal/lab/profile.go`).
- **Dependencies:** none added.
- **Verification:** [gateway suite](../HistoryTest/runs/2026-12-26_141041Z_gateway_03850ed/RUN.md), [node suite and offline lab](../HistoryTest/runs/2026-12-26_141049Z_node-go_03850ed/RUN.md), [code, secret and vulnerability scans](../HistoryTest/runs/2026-12-26_141050Z_security-scan_03850ed/RUN.md).

## 2026-12-26 — Gateways: a node's token counts are limited before a key is charged (please update)
- **Type:** patch
- **CVE / CWE / advisory:** none assigned. CWE-1284, CWE-20, CWE-770; OWASP API4
- **Severity:** 5.4 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`, our own assessment; no EPSS without a CVE; KEV no
- **Affected versions:** the Go gateway of the pre-releases `v0.1.0-alpha.1`, `v0.1.0-alpha.2`, `v0.1.0-alpha.3` and
  `v0.1.0-alpha.5` and of every image published from `main` before this change, and the TypeScript gateway
  (`decentralized/gateway`), which is built from source. It matters where keys have a monthly cap and other people's nodes
  answer the requests. A gateway that sends them to its owner's nodes only is not concerned.
- **What was fixed:** a key's monthly use is counted with the numbers that the answering node reports, and both gateways
  checked those numbers too little, so a key's limit could be wrong. No key, prompt or answer was exposed. The credits that
  contributors earn have a limit of their own and were not affected.
- **What to do:** update the gateway. `GET /v1/admin/usage` shows the use of each key: a number that does not fit what the key
  did comes from before the update, and starts anew with the next month.
- **Why it is secure now:** a reported count is taken only within what the request can have: its output limit for the reply, its
  size for the prompt. That happens once, where an answer enters the gateway, before metering, usage or credits read it
  (CWE-1284, NIST SI-10). Anything else counts as missing, and the gateway's own estimate is charged, under the same limit
  (CWE-636). The TypeScript gateway also refuses a chat that cannot fit into the key's month before a node works on it, as the
  Go gateway does since 2026-12-12 (CWE-770, NIST SC-5).
- **Accepted risk:** a node can still report less than it did. The gateway has no tokenizer of the model to check that with
  ([features/request-and-project-caps.md](features/request-and-project-caps.md), section 6).
- **Found by:** our own review while the TypeScript gateway got the Go gateway's check. No sign that anybody used this is
  known.
- **Dependencies:** none added or updated.
- **Verification:** the tests of both gateways, false counts of every kind for plain and streamed answers, attached nodes,
  attachments, embeddings, swarm runs and a hub's answers, the 129 shared API cases with both gateways, and 24 deliberate faults, each noticed by a
  test ([run](../HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95/RUN.md)).

## 2026-12-26 — Device list file on Windows: rights, and older copies
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-732, CWE-276, CWE-294
- **Severity:** low, own estimate: needs a second account on the same computer that may write to the folder. Not in CISA KEV (no CVE).
- **Affected:** Windows only, `p2pnode --fleet-log` files, versions before this change. The entries of the list are signed, so no
  machine could be added; an older valid copy could be put back until the next sync.
- **What changed:** the file is created with rights for the user and SYSTEM only, an open file of the user's own is closed when it is
  opened, and one that another account owns is refused (`internal/fleet/keeper_windows.go`). Long-running programs that decide by the
  list refuse a copy that lost entries (`Keeper.Follow`).
- **Why it is secure now:** least privilege on the file (NIST AC-3, AC-6), and the list never goes back while a program runs (SI-7).
- **Verification:** Linux and Wine (not Windows) [2026-12-26_143622Z_fleet-file_112b6c5](../HistoryTest/runs/2026-12-26_143622Z_fleet-file_112b6c5/RUN.md); closing an existing file is tested by
  GitHub's Windows job (`TestLogFileIsClosedToOtherAccounts`) and by a repeat on the PC. Found by
  [2026-12-26_143732Z_embodied-signals-windows_ad3b94a](../HistoryTest/runs/2026-12-26_143732Z_embodied-signals-windows_ad3b94a/RUN.md).

## 2026-12-26 — Offline security lab: gosec v2.31.0 in the lab images
- **Type:** update of a scanner
- **CVE / CWE / advisory:** none; CWE-754
- **Severity:** not scored; an incomplete scan, which the lab's report named as such.
- **Affected:** lab images built from `deploy/Dockerfile.sandbox.lab-debian12` or
  `deploy/Dockerfile.sandbox.lab-toolbox-debian13` before this change. They are built on the volunteer's machine; none is
  published.
- **What was wrong:** gosec v2.30.0 and older read a Go package with a very long list of files only in part (entry "SAST gate: a
  scan that skipped code" of 2026-12-22). The lab then said that results may be incomplete.
- **What changed:** both images build gosec v2.31.0 from source, with the hash of every module in `deploy/lab/gotools/go.sum`
  or checked against sum.golang.org. **What to do:** build your lab image again.
- **Dependencies:** gosec v2.31.0 (released 2026-12-21) instead of v2.30.0, gitleaks v8.30.1 as before. OSV.dev has no entry for
  the 105 modules of the two, and `govulncheck` finds nothing in the two programs, built with Go 1.27.5 (2026-12-26).
  Licences: none that needs a review ([files/dependency-licences.md](files/dependency-licences.md)).
- **Residual risk:** the two images were not built here, for lack of a container engine; the tools were built and run the way
  the images do it.
- **Verification:** the lab's 38 tests and `scripts/offline_lab_e2e.py --offline`, both with the six real tools: 14 findings in
  the test project, 0 tool errors ([run](../HistoryTest/runs/2026-12-26_125016Z_ci-replay_6f8a978/RUN.md)).

## 2026-12-26 — Release workflow: least rights, pinned actions, no hidden build error
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-754, CWE-1357; NIST AC-6, SA-10, SI-7, SSDF PS.2, PS.3, PO.5
- **Severity:** not scored; nothing wrong was published.
- **Affected:** `.github/workflows/release.yml`, job `binaries-multi-os` (the gateway as a program file)
- **What was wrong:** the job went on when a build failed, took `actions/setup-go` by a tag that can move, and compiled with a
  token that may change the release.
- **What changed:** a failed build stops the job. All actions are pinned by commit. Building and attaching are two jobs: the
  first may only read, the second does not check out the repository. Each program's build record must name its system and the
  released commit without changes, and the checksums are checked again before the upload.
- **Why it is secure now:** no job holds more than it needs (NIST AC-6), and what is attached is what was built from the tag
  (NIST SI-7, SA-10). `scripts/test_release_workflow.py` checks the rules in CI.
- **Dependencies:** none added. `actions/setup-go` v7.1.0 instead of v5, `actions/upload-artifact` v7.0.2 and
  `actions/download-artifact` v8.0.2, all with the pins that the workflows had already.
- **Accepted risk:** the workflow does not look whether the tagged commit passed CI, and it does not scan the images. The person who
  makes the tag checks that ([features/release-process.md](features/release-process.md), section 4.5d). The program files are
  not code-signed.
- **Verification:** `scripts/test_release_workflow.py` (10 deliberate mistakes in the workflow, each noticed), and the scripts of
  both jobs run outside GitHub: five builds, two builds that must stop, one upload of six files with a stand-in for `gh`,
  and five that must stop
  ([run](../HistoryTest/runs/2026-12-22_191030Z_release-workflow_8436541/RUN.md)). The images, their signatures and the real
  upload run on GitHub only and are checked with the next pre-release.

## 2026-12-26 — Embodied commons: a pack with a step that sends or pays could be accepted (please update)
- **Type:** patch
- **CVE / CWE / advisory:** none assigned. CWE-184, CWE-20, CWE-436; OWASP LLM06
- **Severity:** 3.0 low, `CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:N/I:L/A:N`, our own assessment; no EPSS without a CVE; KEV no
- **Affected versions:** gateways with `GATEWAY_EMBODIED_COMMONS=on` (off by default): the pre-releases `v0.1.0-alpha.1`,
  `v0.1.0-alpha.2`, `v0.1.0-alpha.3` and `v0.1.0-alpha.5`, and every gateway image published from `main` between 2026-12-12
  and this change.
- **What was fixed:** the commons promises to refuse a skill with a step that sends, pays, publishes, deletes or touches
  credentials. It read some button names only in part, and the text of the skills less strictly than programs that import
  them do, and could accept such a skill. The same promise now holds for the pack's screen map, from which routes are planned.
- **What to do:** update the gateway. Packs that it accepted before are checked again at the start, and one that would be
  refused today is not offered any more; the log names it. If you imported skills from a commons, update nexus-database as
  well: since 2026-12-22 it leaves such steps out, also when they were imported earlier.
- **Why it is secure now:** a name is read whole, by the same rule as in nexus-database. One list of 61 targets is a test on
  both sides, and both gave the same answer for 400,000 random targets. Text that two programs could read in two ways is
  refused (CWE-436). Skills and screen map are checked by the same function. The time grows with the length of a target, not with its square (CWE-407, NIST SC-5). A refusal is on
  record (NIST AU-2).
- **Accepted risk:** as before, this is a check of English labels: an icon or a label in another language is not
  recognised. An agent that replays a skill still judges each step itself, imports only from publishers its owner listed,
  and remote hands refuse irreversible steps whatever a skill says.
- **Found by:** the review of nexus-database on 2026-12-22 and a second look at this check on 2026-12-26. No sign that such a
  skill was ever published is known.
- **Dependencies:** none added or updated.
- **Verification:** the shared list, 400,000 random targets given to both rules, stored packs of an older gateway, 25 deliberate
  changes in copies of the code, each noticed by a test, and the whole gateway package, 1,753 tests with 0 failures
  ([run](../HistoryTest/runs/2026-12-22_190052Z_embodied-irreversible_a4b1722/RUN.md) with 20 of the changes,
  [run](../HistoryTest/runs/2026-12-26_133427Z_ci-replay_e2a4b95/RUN.md) with the other five).

## 2026-12-26 — A shared folder could hold what the CI runner runs
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-94, CWE-426, CWE-552, CWE-59; NIST SP 800-53 AC-3, AC-6, CM-5
- **Severity:** no CVSS score was made. It needs a device that the owner gave `files_write`, a folder with `"write": true` that holds the
  runner's checks file, and a later start of the runner. Then that device could decide what the runner runs. No use of it is known. The code was on
  main for less than a day and in no release. EPSS and KEV: do not apply (no CVE).
- **Affected:** `P2P-AI-Nodes/Go`: `internal/hostapi` (`p2pnode --host-op serve`) since pull request 836.
- **What changed:** the server refuses folders with the runner's checks file or jobs, and folders for writing with its programs, with and without
  links and under second names. The runner notes these places next to the fleet log and does not start when it cannot. A file whose content is
  a checks file, a node's config or an access file is never replaced. Bare git repositories take nothing. On Windows names are resolved by the
  system itself (`GetFinalPathNameByHandle`), so junctions and short names are seen through. No new dependency.
- **Why it is secure now:** the list is read again with the access file, for every session and while one is open; a damaged list closes everything (CWE-636).
- **Verification:** `HistoryTest/runs/2026-12-26_205858Z_fleet_709f06d` (changed packages with the race detector, DCO, secret scan, SAST gate: pass); whole workflow replay after merging main
  `HistoryTest/runs/2026-12-26_222408Z_ci_9003c61` (pass); Go tests of the node program on a Windows 11 PC at commit 9003c61e6: 1805 passed, 0 failed,
  143 skipped, `go vet` clean (run by the project owner's test PC, not archived here)

## 2026-12-26 — Training board: the finished adapter is readable for the operator (now documented)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-311
- **Severity:** not scored; needs access to the gateway's disk or account
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/train_files.go`, boards with `GATEWAY_TRAIN_BOARD=on` (off by default)
- **What changed:** documentation only. The risk table covered the sealed training data and did not say that adapter and
  receipt lie unsealed on the disk for at most 30 days. Training text can sometimes be read back out of an adapter.
- **Why it is accepted:** sealing needs a requester's key inside the signed job and new record versions in nexus-engine. Until
  then the folder is for the gateway's account only (NIST SP 800-53 AC-3), files are served to the two parties only, and the
  page tells users to choose a gateway whose operator may see the adapter.
- **Verification:** read in the code; the access rules are tested in `train_board_test.go` (`TestTrainBoardWholeJob`).

## 2026-12-26 — A project's check commands belong to its owner
- **Type:** patch
- **CVE / CWE / advisory:** none assigned; CWE-269, CWE-862, CWE-367
- **Severity:** our own assessment with CVSS 3.1: 5.4 medium `AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:H/A:N`; no EPSS without a CVE; KEV no
- **Affected:** gateways with `GATEWAY_APPROVAL_WINDOW` on (off by default): v0.1.0-alpha.1, .2, .3 and .5, and builds from `main`
  before this change. Files: `drafts.go`, `flow_guard.go`, `approval_window.go`
- **What was wrong:** the list of commands that an approval window approves by itself, `.p2p/checks.json`, was not one of the files
  that only the project's owner may change.
- **What changed:** the file has the same rule as the flow file on every way to write main. A window remembers a SHA-256 of the
  commands it was opened with; when the list differs at a decision, the command goes to a person.
- **Why it is secure now:** one check inside the store's lock serves every writer of main (NIST AC-3, AC-6, CM-5), and what a person
  agreed to when they opened the window is what the window approves (CWE-367).
- **What to do:** update, then let the owner of each project with editors read `.p2p/checks.json` once: a list that is there already
  stays in force. Until the update, turn approval windows off or use the mode `writes_only`.
- **Accepted risk:** a command such as `make test` runs what the workspace copy says, and a run may edit that copy. The sandbox is the
  barrier there ([files/project-checks.md](files/project-checks.md)).
- **Dependencies:** none added or changed.
- **Found by:** our own review. We know of no use of this fault.
- **Verification:** `TestWindowKeepsTheCheckListItWasOpenedWith`, `TestWindowHoldRules` and
  `TestDirectCommitKeepsFlowFilesForTheOwner`; run:
  [gateway and Go node, 4,761 tests](../HistoryTest/runs/2026-12-26_203020Z_gateway_95a45be/RUN.md)

## 2026-12-26 — Windows commands for owner-only files were incomplete
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-732
- **Severity:** low (not scored); needs a file that already has its own entry for another account; EPSS n/a, KEV no
- **Affected:** node key, stage worker, split session, gateway data folder and release key folder documents; the
  permission messages of the Go shard programs and the C++ runtime
- **What changed:** `icacls ... /reset` (with `/t` for folders) runs before `/inheritance:r /grant:r`, also in
  `scripts/p2p.py` (`secure_temp_file`) and `scripts/release-pc.ps1` (`rotate-key`, which now sets the rights before
  the key is written). `scripts/backup.py` only restricts files and folders it has just created and is unchanged.
- **Why it is secure now:** `/reset` replaces the file's own entries with inherited ones, which `/inheritance:r` then
  removes (NIST AC-3, AC-6). Anyone who used the old command should run `icacls FILE` and check who is listed.
- **Verification:** the gap was seen on Windows (check NF-PC-1, 2026-12-26). The `/reset` and grant pair was then run on Windows
  on new files with an explicit "Users" entry, in Command Prompt and in PowerShell (with `"${env:USERNAME}:F"`):
  only the own account was listed. The `(OI)(CI)` folder forms were not run.

## 2026-12-26 — The way between two machines over the relays of a signed list
- **Type:** hardening (security design of a new feature)
- **CVE / CWE / advisory:** none; CWE-441, CWE-294, CWE-613, CWE-668, CWE-863, CWE-1188; NIST SP 800-53 AC-2(3), AC-3, CM-7, SC-8
- **Severity:** none; no fault was fixed. Nothing connects to a relay without `--relays-file` and `--relays-key`.
- **Affected:** `P2P-AI-Nodes/Go`: new `internal/fleetway`, `cmd/p2pnode/way.go`; `internal/reach/tunnel.go` can ask for the local target of each
  connection (`Targets`). No new dependency.
- **What changed:** the services of `p2pnode` register at the relays of a signed list themselves, and the other side dials them there.
- **Why it is secure now:** only relays that enforce a list of keys are used, and they get the members of the fleet log. Every
  service still checks key, membership and switches itself. A number leads to a loopback port only while the program that offered it lives.
- **Verification:** `HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0` (the whole workflow; two tests and the scanner step failed there) and `HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2` (the failed steps after the repairs and after joining main: pass).

## 2026-12-26 — New access to chats, files and a terminal of a machine without SSH (SHP-N10)
- **Type:** hardening (security design of a new feature)
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-78, CWE-287, CWE-362, CWE-552, CWE-613, CWE-862, CWE-1188;
  NIST SP 800-53 AC-3, AC-6, AC-12, AC-17, AU-2, AU-3, IA-3, SC-8
- **Severity:** none; no fault was fixed. Off until a person writes an access file and starts `serve` with `--host-accept on`.
- **Affected:** `P2P-AI-Nodes/Go`: new `internal/hostapi`, `cmd/p2pnode/host.go`, `rawterm_*.go`. No new dependency.
- **What changed:** devices of a fleet can read conversations, get and put files and open a shell, each ability given by itself.
- **Why it is secure now:** both device keys are proven, and fleet log, access file and switches are read again for every session
  and twice a second while one is open. Files stay in the listed folders through `os.Root`; links, names for secrets and git's own
  folder are refused. Every session is listed and can be ended at once.
- **Accepted:** `terminal` is a login to the account, equal to SSH; a program started with `setsid` goes on after it, as with SSH.
- **Verification:** `HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0` (the whole workflow; two tests and the scanner step failed there) and `HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2` (the failed steps after the repairs and after joining main: pass).

## 2026-12-26 — New read-only sharing of agent conversations (SHP-N13)
- **Type:** hardening (security design of a new feature)
- **CVE / CWE / advisory:** none; CWE-200, CWE-311, CWE-345, CWE-150, CWE-214, CWE-362, CWE-613; NIST SP 800-53 AC-6, AC-12, AC-22, SC-8, SC-13
- **Severity:** none; no fault was fixed. Nothing is shared until a person starts it.
- **Affected:** `P2P-AI-Nodes/Go`: new `internal/convshare`, `internal/convo`, `internal/ownfile`, `internal/teleport/redact.go`,
  `cmd/p2pnode/share.go`. No new dependency, no change in the gateway.
- **What changed:** a person can show a conversation with an agent to a guest through the settings-share relay of a gateway.
- **Why it is secure now:** the text is sealed with AES-256-GCM on the person's machine, with keys that HKDF-SHA-256 makes from 32 random
  bytes in the link; optionally also bound to the guest's own key with HPKE (ML-KEM-768 and X25519). The person reads a draft and
  says yes; a draft with a known kind of key in it is refused. The guest has no way to send anything. Expiry, view limit and
  revocation for each guest.
- **Accepted:** without a guest key the link is the key; the gateway sees addresses, times, number and rough sizes of parts; no
  scan finds every private word, so the person has to read the draft.
- **Verification:** `HistoryTest/runs/2026-12-26_191633Z_fleet_020dea0` (the whole workflow; two tests and the scanner step failed there) and `HistoryTest/runs/2026-12-26_202336Z_fleet_3d14fe2` (the failed steps after the repairs and after joining main: pass).

## 2026-12-26 — New exchange between the machines of one fleet: layout, sessions and use (SHP-N12, SHP-N11)
- **Type:** hardening (security design of a new feature)
- **CVE / CWE / advisory:** none; CWE-287, CWE-290, CWE-294, CWE-362, CWE-367, CWE-770, CWE-863, CWE-1188, CWE-200, CWE-150;
  NIST SP 800-53 AC-2(3), AC-3, AC-6, AU-3, IA-3, SC-8
- **Severity:** none; no fault was fixed. Off until a person starts `serve` or sets `fleet_usage_file`.
- **Affected:** `P2P-AI-Nodes/Go`: new `internal/fleetview`, `internal/node/fleet_usage.go`, `cmd/p2pnode/view.go`; one hook each in
  `executor.go`, `foreman.go`, `config.go`. No new dependency.
- **What changed:** machines of one fleet can read each other's list of workspaces and agent tabs, change it when allowed, and
  exchange numbers about model jobs and agent loops.
- **Why it is secure now:** the session is teleport's (mutual TLS 1.3 by device key, post-quantum key exchange always). The fleet
  log is read for every session and once more under the file lock before a change, so a removed device is out at once. Records are
  filed under the proven key and cannot name another machine. Reading and changing are separate opt-ins. No field can hold a
  path, prompt or answer, and titles that look like a path are refused.
- **Accepted:** every member of the fleet can read what `serve` shares; the numbers are each machine's own word.
- **Verification:** tests with a lying member, replay, oversized and broken input, a device removed in the middle of a session,
  three processes on one file, and the real programs through a relay that records every byte; gosec v2.31.0 without a finding in
  the new files. Run
  [`2026-12-26_161429Z_fleet-views_3c4e4c2`](../HistoryTest/runs/2026-12-26_161429Z_fleet-views_3c4e4c2/RUN.md): 553 tests passed, 0 failed.

## 2026-12-26 — Files for AI apps only in chosen folders
- **Type:** hardening
- **CVE / CWE / advisory:** none; design against CWE-22, CWE-59, CWE-67, CWE-269, CWE-367, CWE-400, CWE-532
- **Severity:** not scored (new feature, no known fault)
- **Affected:** `P2P-AI-Desktop/core/src/files_mcp.rs`, `app/src-tauri/src/main.rs`, `app/src/components/FileToolRules.tsx`
- **What changed:** `p2p-desktop files-mcp` gives AI apps files over stdio. The rules of `rustyfiles.rs`, which nothing used
  before, now decide every call.
- **Why it is secure now:** off and empty until the person changes it; a damaged settings file refuses everything. The rule is
  looked up for the real path after all links. The tool's own settings, SSH keys and other key places stay closed whatever
  the rules say. Nothing is replaced without being asked, and there is no tool to delete or run (NIST SP 800-53 AC-3, AC-6).
- **Accepted risk:** outside Linux another program that already runs as the person could swap a folder for a link between the
  check and the opening. A hard link that somebody else placed in an allowed folder can't be recognised. An AI app that keeps
  its own file tool is not bound by these rules; the page says so.
- **Verification:** `files_mcp.rs` tests (hostile paths, links, pipes, own settings), the browser test, a session with the built
  program on Linux: `HistoryTest/runs/2026-12-26_194742Z_desktop_7b7dfcc`.

## 2026-12-26 — A gateway names its account services; fuzz findings stay out of the public log
- **Type:** hardening
- **CVE / CWE / advisory:** none; design against CWE-200, CWE-441, CWE-532
- **Severity:** not scored (new features, no known fault)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/accounts_accept.go`, `internal/accounts/config.go`, `.github/workflows/fuzz.yml`
- **What changed:** `GET /v1/sign-in` answers without a key: gateway id, account services, scopes. `9router` is a built-in native
  client of the account service. A weekly job fuzzes all Go parsers.
- **Why it is secure now:** the route shows public values only and is 404 while accounts are off. `9router` may only use a loopback
  redirect with PKCE, like the other native clients (RFC 8252). The fuzz job has a read-only token and no secrets, prints no
  failing input and uploads nothing (NIST SP 800-53 AC-6, SP 800-218 RV.1).
- **Accepted risk:** a dishonest gateway can name another gateway's id and use the token there for up to 5 minutes. Apps have to
  show the gateway id and the account service before the sign-in; 9Router does.
- **Verification:** `TestSignInInfo`, the redirect cases in `accounts_test.go`, `scripts/test_fuzz_all.py`; all gateway tests pass:
  `HistoryTest/runs/2026-12-26_162155Z_gateway_dd9ccf1`. All 36 fuzz tests pass: `HistoryTest/runs/2026-12-26_162254Z_fuzz_dd9ccf1`.

## 2026-12-26 — A client's choice of tier, peer or model only narrows
- **Type:** hardening
- **CVE / CWE / advisory:** none; design against CWE-863, CWE-636, CWE-204, CWE-200, CWE-639, CWE-113
- **Severity:** not scored (new feature, no known fault)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/client_selection.go` and the chat route
- **What changed:** `X-P2P-Cluster: <tier>`, `X-P2P-Peer`, the model `auto`, `GET /v1/tiers`, `GET /v1/combos` and the `served`
  record. An unknown tier name was ignored before, so the request ran on any tier; it is now refused.
- **Why it is secure now:** the choice filters the nodes that trust, licence and requirements already allowed (NIST SP 800-53
  AC-4, AC-6), also for drafts and after a fault. No match is an error. Peer choice is off by default, never covers private
  nodes, and refuses unknown and private peers with the same text. Lists hold counts only. `auto` never picks a cloud model.
- **Accepted risk:** `peer_id` is a plain hash, so someone who already knows a peer's internal id can recognise it. Peer names
  are in the same list anyway.
- **Verification:** `client_selection_test.go`; all gateway packages pass and the SAST gate names nothing new: `HistoryTest/runs/2026-12-26_153031Z_gateway_b03f8c8`.

## 2026-12-26 — The policy file setting cannot replace another file
- **Type:** patch
- **CVE / CWE / advisory:** no CVE; CWE-73 (external control of a file name), CWE-59 (links), CWE-209 (no path in the answer)
- **Severity:** not scored. Only an administrator of the gateway can set the file name, and only inside the gateway's own data
  folder.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go`
- **What changed:** the name was already held inside the data folder, but every file there could be named, the gateway's state
  file included, and the next save replaced it. `checkPersistTarget` refuses the state file (upper and lower case count as
  equal), links, a folder in the path that is a link out of the data folder (`os.Root`), anything that is not a regular file, files over the size limit, and every existing file that does not have
  exactly the fields of a saved policy.
- **Why it is secure now:** a save can only create a new file or replace an earlier policy (deny by default, NIST SP 800-53
  SI-10, AC-3).
- **Limits:** the check and the save are two steps, so a program that can already write to the data folder could swap the file
  in between. Such a program can change every file there without the gateway.
- **Verification:** `TestUACLPersistFileNeverReplacesAnotherFile` and `TestUACLPersistFileRefusedOverHTTP`. All Go packages of the gateway pass and the
  SAST gate names nothing new: `HistoryTest/runs/2026-12-26_150205Z_gateway_1bfe773`.

## 2026-12-26 — Desktop Commander image: unzipper, hono and semver
- **Type:** CVE remediation
- **CVE / CWE / advisory:** GHSA-2756-j7rr-9464 (unzipper), GHSA-fchq-xxfc-3c5m (hono), GHSA-rfgr-cjwv-66j6 (semver)
- **Severity:** `npm audit` rates the unzipper advisory high. No score was looked up in EPSS or KEV.
- **Affected:** `deploy/desktop-commander/` (optional sandbox image; no network, read-only tools)
- **What changed:** overrides unzipper 0.12.5, hono 4.13.26, semver 7.8.6; the lock was resolved as of 2026-12-13, so every
  package is at least 13 days old.
- **Why it is secure now:** the versions named by the advisories are gone from the lock (NIST SP 800-53 SI-2).
- **Accepted risk, unchanged:** zod 3 (GHSA-mrhx-c7xc-m3w5, high): the fixed line breaks the server (AUD-P2P-03).
- **Verification:** `npm audit` names only zod. The digest of the 25 tools is unchanged, the client's 6 tests pass, and exceljs
  read a workbook of 2,000 rows. The image itself was not built for this change.

## 2026-12-26 — Test recorder: both forms of the scanner's key rule, bounded patterns, a failing scanner refuses
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-532, CWE-1333, CWE-636
- **Severity:** none. No credential was found.
- **Affected:** `scripts/history_test.py` (development tool; not in any release)
- **What changed:** key-like values are found in both forms of the gitleaks rule and also without a digit; the patterns for
  e-mail addresses and passwords in addresses are bounded; a time-out or an unclear answer of gitleaks refuses the record.
- **Why it is secure now:** a run that the CI scan would report cannot be stored when gitleaks is installed, and one long line
  cannot stop the recorder (NIST SP 800-53 AU-9).
- **Verification:** `python3 -I scripts/test_history_test.py`: 30 passed.

## 2026-12-26 — Documentation bundle: bulk goal lists linked from a fixed list, the 2 MiB page cap kept
- **Type:** hardening (docs tool; no vulnerability fixed)
- **CVE / CWE / advisory:** none. CWE-400 (the page cap, unchanged), CWE-22 and CWE-59 (root check before a size is taken), CWE-116 and CWE-117 (file names encoded on output), CWE-200 (the list cannot name a page of a skipped folder).
- **Severity:** not scored. No vulnerability and no known exploit. Python standard library only and no new dependency, so no CVE lookup was needed.
- **Affected:** `scripts/build_docs_bundle.py`, `scripts/test_build_docs_bundle.py`, `.gitattributes`, `DOCUMENTATION.md` (rebuilt). Docs: `docs/commands/build-docs-bundle.md`.
- **What changed:** thirteen generated goal lists (`docs/roadmap/universal-100k/D01.md` to `D12.md` and `docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md`, about 2.3 MB each) are over the tool's 2 MiB page cap. The tool stopped on them, as it is meant to, so the bundle could not be rebuilt after they were added on 2026-12-17 (its last rebuild was on 2026-12-14). The cap was not raised, and the pages were not split or changed. A fixed list in the script, `LINK_ONLY`, now names the pages that the bundle links to instead of including, with two patterns for these 13 pages. A page on the list is never opened: the bundle gets one line for it, with a link and the size that `stat` reports. Every other page over the cap still stops the tool with exit code 2, when it writes and with `--check`.
- **Why it is secure now:** the 2 MiB page limit that the tool has had since it was added on 2026-11-12 stays in force, and no page gets past it by being read (input validation and resource limits, NIST SI-10, CWE-400): a listed page costs one `stat` call whatever its size, and the bundle is 10.1 MB instead of about 40 MB. The size is taken only after the root check that included pages get, in one shared function, so a symbolic link out of the repository gets no line and no size (CWE-22, CWE-59). A file name reaches the bundle and the warnings only percent-encoded, so it cannot end the link, start other markup or add a line (CWE-116, CWE-117). The list is applied to the pages the bundle would hold anyway, so it cannot name a page under `HistoryTest/` or the mirror of the private repository (CWE-200). The list is in the script, not an option and not a file read at run time, and a unit test pins its two entries, so widening it is a reviewed change. This follows the project's standards; it is not a compliance claim.
- **Accepted risk:** a page on the list is in the bundle only as a link, so a pattern that is too broad would leave pages out without an error. `--list` marks every such page, the bundle says how many it links, and the command page gives the steps for a new entry. `--check` does not see a change of a linked page that keeps its size. The listed size is the size on disk: `.gitattributes` now keeps the 13 pages on LF line endings, but a Windows clone made earlier with CRLF line endings lists other sizes until those files are checked out again.
- **Verification:** `python3 -I scripts/test_build_docs_bundle.py`: 25 passed on Python 3.11, 3.12 and 3.13. The tests cover a page over the real cap on the list (linked, not read), the same bytes off the list (exit code 2), a symbolic link out of the root, a name with markup in it, and a missing page. `python3 scripts/build_docs_bundle.py`, then `--check`: exit 0, 771 pages copied in and 13 linked. The changed tool and the tool from `main` write the same bytes when no page is on the list. Bandit 1.9.4 and Semgrep 1.184.0 (`p/default`) on the script: no finding. `git status --short docs/roadmap`: empty, so the 13 pages are unchanged.

## 2026-12-26 — Training board: two more signed records, and files carried between NEXUS Desktop and a gateway (LTS-7, LTS-8, DST-8)
- **Type:** hardening (new features with their controls)
- **CVE / CWE / advisory:** none; CWE-22, CWE-345, CWE-400, CWE-459, CWE-862; NIST SP 800-53 AC-3, AC-4, SI-7
- **Severity:** not scored; no released weakness is fixed
- **Affected:** `P2P-AI-Clients/Go/cmd/p2pai/{train,train_carry,train_provide}.go`, `P2P-AI-Clients/Go/p2pai/training.go`,
  `P2P-AI-Gateways/Go/internal/gateway/train_board.go`, `P2P-AI-Nodes/Go/sharepkg/distilrecord.go`
- **What changed:** `p2pai train carry` moves the files of one exchange folder over a gateway. The board and the Go reader know the
  record of a repeated training and the record of benchmarks before and after a lesson.
- **Why it is secure now:** the carrier decides nothing. Data leaves only as the sealed package that the person released, for the
  claim named beside it; anything not sealed is refused. Only names that are content ids count, and a job's name has to be the
  id of its bytes. A job the person removed is taken back from the board while its data is still here. Only the one who ordered
  both jobs can post their comparison, once, and `agrees` and `improved` have to follow from the numbers in the record.
- **Accepted risks:** the machine that trains can read the rows; its deletion is its own word.
- **Dependencies:** none added or raised.
- **Verification:** [`2026-12-26_181341Z_go_8d1ee0c`](../HistoryTest/runs/2026-12-26_181341Z_go_8d1ee0c/RUN.md) (all Go tests with the
  race detector), [`2026-12-26_182305Z_train-board_8d1ee0c`](../HistoryTest/runs/2026-12-26_182305Z_train-board_8d1ee0c/RUN.md) (real
  programs and a real model): passed.

## 2026-12-26 — Strangers' programs on providers' machines (workspaces), and the place of every tool
- **Type:** accepted risk (opt-in feature) and hardening (tool places)
- **CVE / CWE / advisory:** none; CWE-250, CWE-269, CWE-345, CWE-346, CWE-352, CWE-598, CWE-639, CWE-668, CWE-770, CWE-636; NIST AC-3, AC-6, SC-7, SC-39, CM-7
- **Severity:** not scored; new feature, off by default on the gateway and on the provider.
- **Affected:** compose broker, Go node, Go gateway, website, volunteer setup (`compose.spaces.yml`).
- **What changed:** a provider who sets `P2P_COMPOSE_SPACES` runs containers for people the gateway serves. Agent runs got a
  list of places where their tools may run.
- **Why it is secure now:** the broker is still the only holder of the engine socket and has no network; it checks the
  gateway's signature on every command. A workspace has no network, capabilities, host path, device or published port, and
  has limits and an end time. Previews live on an origin of their own behind a one-time ticket. A workspace belongs to one
  key, and others get 404. The gateway refuses a tool call outside the chosen places at the call and again after an approval.
- **Accepted risk:** a container shares the provider's kernel, so a kernel bug can let a program out. Providers who lend to
  strangers can demand gVisor or a VM runtime (`P2P_COMPOSE_SPACES_ISOLATION`). gVisor was tried with every check on
  2026-12-26; Kata was not. Under gVisor the broker's program for previews runs inside the workspace, where its owner could
  change what it sends; that was always treated as a stranger's data. A
  provider can read everything in a workspace on their machine; the website and the pages say so.
- **Verification:** unit tests of the broker, node, gateway and website; `scripts/peer_spaces_e2e.py --web` on a real engine
  and in a real browser; `setup.sh --spaces` as a whole stack. Runs: [features/peer-spaces.md](features/peer-spaces.md), section 8.

## 2026-12-26 — Public test keys in the secret scan's exception list
- **Type:** accepted risk (false positives)
- **CVE / CWE / advisory:** none
- **Severity:** none; no real credential was found
- **Affected:** `.gitleaksignore`
- **What changed:** twenty-one exact fingerprints for public keys and one content id in three test vector files. The files are on
  branches that are not merged yet. The scan reads other branches only for a warning now, and would stop the change that brings
  the files to `main`.
- **Why it is secure now:** a fingerprint names one commit, file, rule and line; any other finding still fails the scan (CWE-798, NIST IA-5).
- **Verification:** `gitleaks git --config .gitleaks.toml` over 3,271 commits, no leaks found.

## 2026-12-26 — Safety and trust fixes in the gateway, the nodes and the web app (please update)
- **Type:** patch
- **CVE / CWE / advisory:** none assigned; the CWE ids are in the table.
- **Severity:** our own assessment with CVSS 3.1; no EPSS without a CVE; KEV no.
- **Affected versions:** the pre-releases v0.1.0-alpha.1, .2, .3 and .5 and builds from `main` before this change, as far as they
  contain the part named; (13) and (16) only builds from `main`.

| No. | Part | What was wrong | Severity | CWE |
|---|---|---|---|---|
| 1 | Gateway, project files | The owner's say over the files that steer later runs held for a draft's promote, not for the other ways to write main | 6.5 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` | 862, 269, 15 |
| 2 | Account service | Sign-in answers differed between addresses with and without an account | 5.3 medium `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 204, 208 |
| 3 | Gateway, `GATEWAY_NODE_REQUIRE_APPROVAL` | The approval covered attached nodes only, not servers registered over HTTP with the enrollment token | 8.1 high `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 862, 284 |
| 4 | Web app | The database file had the default file mode, so other users of the computer could read it | 5.5 medium `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 732, 276 |
| 5 | Gateway | Nodes and API clients shared one count of failed sign-ins per address | 4.3 medium `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` | 645 |
| 6 | Gateway, approvals | The approval's trust level was used for credits and the audit line where the node really had a lower one | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 863 |
| 7 | Go node, several gateways | A second gateway could unload a model while the main one was busy | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L` | 400 |
| 8 | All five nodes | A load or temperature limit that no reading can reach was accepted without a word | not scored | 1284 |
| 9-12 | Offline security lab (`p2plab`) | A missing target, unread files, files with very long lines and an unchecked network looked like a clean, offline result (four faults) | not scored | 636, 754 |
| 13 | `p2preach serve` | One allowed device could hold every port forward | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L` | 770 |
| 14 | `p2phands serve` | It had no way to learn that the master withdrew a key or a scope | 5.4 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` | 299, 613 |
| 15 | Gateway, agent runs | A licence rule of the project, the request or a header did not hold in agent runs; only a rule on the key did | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 863 |
| 16 | Gateway, `GATEWAY_WORKFLOW_DISPATCH` (off by default) | A workflow step was not held to the key's lowest trust level, model list and licence rule | 6.5 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 863, 639 |

- **What to do:** update. If you run with approval on, approve your LAN servers once ([features/node-approval.md](features/node-approval.md)).
  Look at the history of `P2P-AI.md`, `AGENTS.md` and `.p2p-ai/` in projects that have editors. Start `p2phands serve` with
  `--revocations`. Where other people use the web app's computer, treat the sealed secrets and sessions in its database as seen:
  change passwords and provider keys. Until the update: give the enrollment token only to people you would approve, make
  people viewers instead of editors, and set the database file to 0600 by hand.
- **Why it is secure now:** (1) one check inside the store's lock serves every writer of main and refuses when a flow file cannot
  be read (NIST AC-3, AC-6, CM-5). (2) Unknown addresses pass the same counter, lock and password hash. (3) A server starts
  held, and ranking, reservation and dispatch all refuse a held one (deny by default, NIST AC-3, IA-3). (4) Owner-only mode
  at every start (NIST SC-28). (5) Separate counters with the same limit (NIST AC-7, SC-5). (6) One function gives the level for
  every use. (15, 16) Runs and workflow steps use the same merge and the same trust check as chats, and a rule that cannot be read stops the
  step (NIST AC-3, AC-4, SC-24). (14) Lists are verified with the pinned master keys, must be fresh and cannot go backwards (CWE-294, CWE-347).
- **Accepted risk:** with open sign-up (off by default) the account service still says that an address is taken. An HTTP server
  has no key of its own, so its approval is bound to its name and address; use HTTPS or a trusted network for it. Without
  `--revocations` a withdrawn scope stays valid until it expires, and `p2phands` says so at start.
- **Dependencies:** none added or changed.
- **Found by:** our own review. We know of no use of any of these faults.
- **Verification:** tests for every fix and the checks of the GitHub workflow, run locally:
  [gateway, 2,489 tests with the race detector](../HistoryTest/runs/2026-12-26_133440Z_gateway_23597fd/RUN.md);
  [nodes and clients in five languages, 3,620 tests](../HistoryTest/runs/2026-12-26_133441Z_nodes_b5771a7/RUN.md);
  [code scan, first stopped by one finding](../HistoryTest/runs/2026-12-26_133441Z_sast_b5771a7/RUN.md);
  [code scan after its review](../HistoryTest/runs/2026-12-26_133441Z_sast_23597fd/RUN.md);
  [scripts, web app, component stack, protocol, secret scan](../HistoryTest/runs/2026-12-26_133442Z_ci-checks_23597fd/RUN.md).

## 2026-12-26 — Owner limits and licence rules in the remaining places
- **Type:** patch
- **CVE / CWE / advisory:** none assigned; the CWE ids are in the table.
- **Severity:** our own assessment with CVSS 3.1; no EPSS without a CVE; KEV no.

| No. | Part | What was wrong | Severity | CWE | Affected |
|---|---|---|---|---|---|
| 1 | Go node, workflow steps (`workflow_worker`, off by default) | A step did not pass the owner's mode, allowed models, load limits and number of jobs | 5.4 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L` | 863, 770 | builds from `main` |
| 2 | Gateway, media jobs and missions | The licence rule of a key (media) or of a project (planning calls) did not hold | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 863 | the pre-releases v0.1.0-alpha.1, .2, .3 and .5 and builds from `main` |
| 3 | Gateway, workflow steps (off by default) | Their tokens did not count toward the key's monthly cap | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L` | 770 | builds from `main` |
| 4 | Gateway, capacity offers (off by default) | Some private addresses passed the address check, and the list of one-time numbers had no limit | 4.3 medium `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L` | 918, 770 | builds from `main` |
| 5 | Gateway, MoE plan (off by default) | The plan believed the trust level in the request; nothing runs by this plan | not scored | 807 | builds from `main` |
| 6 | Gateway | A misspelled `license` field was ignored, so a caller believed in a rule that did not hold | not scored | 636 | all pre-releases |
| 7 | Gateway, foreman grants on a shared task board (off by default) | A grant whose claim had been replaced by another gateway's could still finish or release the task | 4.2 medium `AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:L` | 863, 367 | the pre-releases v0.1.0-alpha.1, .2, .3 and .5 and builds from `main` |

- **What to do:** update the gateway and the nodes. Where a licence rule and media jobs are used together, see the changelog.
- **Why it is secure now:** (1) the step passes the same check as an ordinary run and holds a slot until it ends (NIST AC-3, SC-5).
  (2) The rule is applied before a node is chosen, and a project rule that cannot be read stops the call (NIST SC-24). (3) The
  node's number is bounded by what the step was allowed. (4) Allowed is only an address or name that is public by its form; a program
  that opens it must still check the resolved address. (5) An unknown node counts as public. (7) Holder check and write happen under
  one lock; until two gateways have exchanged their boards, each still sees only its own claim.
- **Dependencies:** none added or changed.
- **Found by:** our own review. We know of no use of any of these faults.
- **Verification:** [gateway](../HistoryTest/runs/2026-12-26_143933Z_gateway_9e07525/RUN.md) (2,628 passed);
  [nodes, clients and apps](../HistoryTest/runs/2026-12-26_143933Z_nodes_8aa3518/RUN.md);
  [code scan, scripts and container stack](../HistoryTest/runs/2026-12-26_143934Z_ci-checks_8aa3518/RUN.md).

## 2026-12-26 — Safer defaults and answers that say what happened
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-1188 (default of `serve_master`), CWE-20 (ignored key fields), CWE-645 and CWE-703 (stopped Redis)
- **Severity:** no fault that others can use; not scored.
- **Affected:** the Python, Rust, TypeScript and C++ nodes; the Go gateway and node; all versions before this change.
- **What changed:** (1) four nodes took work of the master gateway unless told otherwise; now all five need a yes. (2) Creating a
  key with a field the gateway cannot set is refused. (3) When the shared key store does not answer, the gateway says 503 and does
  not count a wrong key, so an outage locks nobody out. (4) A set but unread `GATEWAY_*` variable is named at start; only its
  name is logged, never its value (CWE-532). (5) The role `key_issuer` may read the model list, and nothing else that is new.
- **Why it is secure now:** deny by default (NIST CM-7, AC-3). In (3) the request is refused as before (NIST SC-24), and a wrong key
  still counts when the store answers (NIST AC-7).
- **Dependencies:** none added or changed.
- **Verification:** [gateway](../HistoryTest/runs/2026-12-26_143933Z_gateway_9e07525/RUN.md) (2,628 passed);
  [nodes, clients and apps](../HistoryTest/runs/2026-12-26_143933Z_nodes_8aa3518/RUN.md);
  [code scan, scripts and container stack](../HistoryTest/runs/2026-12-26_143934Z_ci-checks_8aa3518/RUN.md).

## 2026-12-26 — Training board on the gateway: sealed data, files for the two parties only, credits that are moved and never made
- **Type:** hardening (controls of a new feature that is off by default)
- **CVE / CWE / advisory:** none; CWE-200, CWE-209, CWE-294, CWE-345, CWE-347, CWE-362, CWE-639, CWE-770, CWE-863
- **Severity:** not scored. No new dependency (Go standard library).
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/train_*.go`, `credits.go`, `P2P-AI-Nodes/Go/sharepkg/loraservice.go`,
  `P2P-AI-Clients/Go/cmd/p2pai/train*.go`
- **What changed:** the gateway can carry LoRA jobs between machines. Records are verified before they are stored and again at
  each start. Training data passes only as a package sealed to the provider's key, and `p2pai train send` refuses anything
  else. Files go to the requester's and the provider's key only, not to an admin key. An offer names its board and account in
  the signed text. Credits are taken from the poster when the job arrives and moved once per claim; the credits file is written
  at once and by one writer at a time. An error of the disk reaches a caller as fixed words, without a path; a first
  version showed the letters of a temporary file's path, found by a full disk during the tests.
- **Why it is secure now:** a gateway operator learns who trains what for whom, but not the data (NIST AC-4, SC-8). Nobody can
  fetch other people's files or use their offers (OWASP ASVS V4, NIST AC-3), or fill the store (NIST SC-5).
- **Accepted risk:** the provider that trains can read and keep the data; the pages and the plan say so in plain words. A
  requester can reject a good adapter without paying.
- **Verification:** `go vet` and `go test -race ./...` in the gateway, node and client modules (`HistoryTest/runs/2026-12-26_155349Z_go_53d5fe2`, pass);
  `scripts/real/train_board_e2e.sh` with the real programs, two providers and a stranger's key (`HistoryTest/runs/2026-12-26_154544Z_train-board_9b5c8eb`, pass);
  gosec for three systems, Bandit and Semgrep:
  no new high finding (`HistoryTest/runs/2026-12-26_155718Z_sast_1ae939f`, pass).


## 2026-12-26 — CI: the secret scan decides on the change under test and warns about the other branches
- **Type:** hardening of a gate, with one accepted change of what it blocks
- **CVE / CWE / advisory:** none; CWE-798 and CWE-312 (what the scan looks for); NIST SP 800-53 IA-5(7), SI-4;
  NIST SP 800-218 PW.7
- **Severity:** none. No credential was found.
- **Affected:** job `secret-scan` of `.github/workflows/ci-cd.yml`, `scripts/test_ci_concurrency.py`
- **What changed:** gitleaks reads every branch when it is not told otherwise, and the checkout of the job brings all of
  them. So a finding on somebody else's unfinished branch turned every pull request and `main` red, and `build-images` waits
  for this job. On 2026-12-26 there were 21 findings on three such branches (test files with 64-digit values in fields
  named like a key), none in the pull request that was red. A gate that is red for reasons outside the change teaches people
  to merge past it. The job now scans twice: the history of the commit under test decides, every other branch gives a
  warning.
- **Why it is secure now:** nothing that reaches `main` or an image goes unread: a pull request is judged on every commit it
  brings and on all of `main`, and `main` is judged on its whole history. The other branches are read as often as before.
  **Accepted:** a finding there no longer stops anything by itself. It is in the log and in a warning on the run, and that
  branch's own pull request stays red until it is reviewed. Whoever sees the warning revokes a real credential at once,
  because a branch of a public repository is public from the push on.
- **Verification:** both scans run with gitleaks 8.30.1 on this repository with every branch fetched: the history of this
  change 782 MB in 91 s, no leaks; the other branches 115 MB in 20 s, the 21 findings of the red job. The second step ends
  with exit 0 and prints the warning. `scripts/test_ci_concurrency.py`: 18 tests OK, among them six changed workflows
  that must be refused. Run
  [`2026-12-26_135543Z_ci-secret-scan_bced16d`](../HistoryTest/runs/2026-12-26_135543Z_ci-secret-scan_bced16d/RUN.md).

## 2026-12-26 — A machine of the fleet can run checks for the others (SHP-N14)
- **Type:** new feature with its controls, and an accepted risk
- **CVE / CWE / advisory:** none; CWE-78, CWE-306, CWE-863, CWE-613, CWE-294, CWE-347, CWE-400, CWE-404, CWE-526, CWE-532, CWE-693;
  NIST SP 800-53 AC-3, AC-6, AU-10, CM-7, IA-3, SC-4, SC-5
- **Severity:** no vulnerability. The feature runs code that another device sends, so a wrong setting has a high impact.
- **Affected:** new `P2P-AI-Nodes/Go/internal/fleetci`, `internal/sandbox/jobtree*.go`, `internal/teleport/ci.go`,
  `cmd/p2pnode/ci.go`; small changes in `internal/teleport/pack.go` and `source.go`. No new dependency.
- **What changed:** `p2pnode --ci-op offer` lets live members of the fleet have a commit checked. It is off unless the owner passes
  `--ci-accept on` and names a checks file, in which the sandbox has to be chosen.
- **Why it is secure now:** both devices prove their keys; membership is read when they connect, before each start and while a job
  runs; only named checks of the owner's file run; nothing of the runner's environment reaches a job; limits and one supervisor
  per step end every process, also when the runner is killed; results are signed for one ask.
  **Accepted:** the code of a commit runs as the runner's account. With `"none"` it can read, change and send away what that
  account can, with `"writes"` it can read it and use the network, and that includes the node's identity key. `offer` prints a
  warning for both. `"native"` (Linux) has neither. There is no container mode. Disk use is measured, not reserved.
- **Found while building it:** gosec G122: rights of a job's folders were given back by path, so a link put there at that moment
  could have led out of the folder. The walk goes through `os.Root` now.
- **Verification:** [`2026-12-26_163844Z_fleet-ci_e2d27f8`](../HistoryTest/runs/2026-12-26_163844Z_fleet-ci_e2d27f8/RUN.md): six packages with the race
  detector, gosec v2.31.0 for three systems with 0 new findings, the real `p2p-nativebox`, the real programs through a relay.
  gitleaks 8.30.1 over the commits: no leaks. Not run on Windows or macOS.

## 2026-12-26 — The dispatch client believes only its own fleet log (SHP-N6)
- **Type:** hardening (controls of a new client)
- **CVE / CWE / advisory:** none; CWE-345, CWE-150, CWE-319, CWE-400
- **Severity:** none
- **Affected:** `P2P-AI-Nodes/Go/internal/node/fleet_ask.go`, `internal/fleet/ask.go`, `cmd/p2pnode/dispatch.go`
- **What changed:** `p2pnode --fleet-op dispatch` signs an ask and prints the gateway's ranking.
- **Why it is secure now:** a device that is not in this machine's own verified log is not shown, labels come from that log, the
  answer has a size limit and only known words are printed, HTTPS except to loopback, and the API key comes from a file or the
  environment and is never printed.
- **Verification:** `TestDispatchClient` and `TestDispatchArguments` in the same run.

## 2026-12-26 — The gateway accounts for its last requests, slow clients cannot block the queue, and nobody is charged without a record (NBS-15, NSR-33)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** none; CWE-400 and CWE-667 (a slow client kept the lock of the benchmark queue), CWE-636 (a stopped
  queue accepted work into memory and lost it; a charge without a record), CWE-404 and CWE-772 (files left open, records cut
  off), CWE-362 and CWE-367 (two loaders of one queue; two gateways on one file; the log route opened the file after it had
  released the lock), CWE-755 (a paid job that ended with a program error had no refund record), CWE-489 and CWE-732 (test
  helpers in the shipped program), CWE-20 (a list that was checked only in part before it was used); NIST SP 800-53 AU-5,
  AU-9, AU-10, AU-11, SC-5, SI-11; NIST SP 800-218 PW.8 and RV.1
- **Severity:** our own assessment, no EPSS without a CVE, KEV no. Medium for gateways with `GATEWAY_BENCH=on`: anybody with a
  user key could stop the benchmark queue for everybody else (availability only). Medium for gateways that take payments: a
  person could be charged without a record in the ledger, when the client left or the gateway stopped at that moment, or
  while the disk was full; the log named the payment in most cases. Both are off by default. The rest only affects the
  records: use, credits, strikes and reputation of the last seconds before a stop were missing. No outsider gains access
  through any of these. **Please update** if you use one of the two.
- **Affected:** `P2P-AI-Gateways/Go`: `gatewayrun`, `cmd/federation-hub`, `internal/gateway` (`server.go`, `bench_*.go`,
  `pay_*.go`, new `line_log.go` and `in_flight.go`), new `internal/filelock`, new `internal/replacefile` and the places
  that replace a file. No new dependency (`golang.org/x/sys` was already in use).
- **What was wrong:**
  - `http.Server` returns from serving when a stop begins, and the program ended there. Requests in flight were cut off, and
    what they used was not saved. A shared store was closed before the last requests had recorded their use.
  - The queue file and the payment ledger are closed at a stop since 2026-12-23, also while a request was still going when
    the time for the stop was up. A queue without a file counts as "memory only", so a job from such a request was accepted
    and lost, and a payment could be charged without its receipt.
  - Two first requests at the same time could each load the queue, so two writers could continue one hash chain.
  - `GET /v1/bench/log` read the base line number under the lock and opened the file by name after it. A compaction in
    between gave lines a wrong number.
  - A write that failed halfway left half a line, and the next start refused the whole file.
  - The queue routes read the request and sent the answer while they held the lock of the queue. A client decides how fast it
    sends and reads: one that did not read its answer kept the lock for as long as it liked, one that did not finish its
    upload for up to 30 seconds. The stop waited for them too.
  - `/settle` ended with the request it belonged to. When the client went away, the facilitator may have charged while the
    gateway no longer listened. A record that did not fit on a full disk was cut off cleanly, and the next payment was
    charged as if nothing had happened.
  - The stop ended the node listener before the last requests, so the answers of attached nodes could not arrive.
  - A second gateway on the same files put its lines between those of the first. Neither could be started with that queue
    file afterwards, and a prepaid balance could be spent twice, once through each.
  - `bench_swarm_token_test_windows.go` and `bench_swarm_token_test_unix.go` (since 2026-12-23) are helpers of the tests, but
    Go takes a file for a test only when its name ends in `_test.go`. So the gateway program contained them, among them a
    function that opens a token file to everybody. Nothing in the program called it.
  - `POST /v1/agent/runs` asked the services of the first connectors for their tools before it had checked the whole list
    of ids. A request that is wrong in itself caused calls to a service with the caller's sign-in.
- **What changed:** one stop that every caller waits for: end the requests (at most five seconds, then their connections are
  closed and their records are awaited), save, close the shared store, close the signed files. State is saved before and
  after the wait. The queue and the ledger have an explicit "closed" state that refuses every record. Both files are written
  by one function: a line is on the disk completely, or it is taken back, or the file is not used any more; it first compares
  the length of the file with what this gateway wrote. A compaction closes the file before it is replaced, proves afterwards
  that it has the same file with the same length, and otherwise answers 503 until a restart. The queue routes read the
  request before the lock and answer after it. A charge has its own time limit of 20 seconds and ends neither with the
  client nor with the stop, which begins no new charge. The stop goes by the gateway's own counters, because `http.Server`
  does not count a request over HTTP/2 any more when its client has left. Right before each charge the gateway writes blank
  lines for the records of all open payments and removes them again. What counts is the ledger file: for every step a
  gateway locks it, reads and checks what another one has added, and only then looks at a balance or writes. The log says
  `pay settling` before each charge. The compose files give the gateway a minute to stop. The two helpers are test files
  now. The list of connectors is checked completely before the first service is asked, and when a service cannot be
  reached the reason goes to the gateway's log only, quoted and cut at 300 bytes (CWE-117, CWE-209).
- **Why it is secure now:** no record is accepted that is not on the disk (fail closed, CWE-636, NIST AU-5), nobody is charged
  when there is no room for the record or the ledger is not sound, a gateway removes only bytes that it has just written
  itself, and the archive of a compaction is never touched (NIST AU-9, AU-11).
  Every wait of the stop for a client or a payment service has a limit (NIST SC-5). Replacing a file keeps the owner-only
  rights of the temporary file on every system (CWE-732), and the wait for a file in use has a limit (CWE-400).
- **Residual risk:** requests that need longer than five seconds are still cut off at a stop. Another program can fill the
  disk between the test for room and the record, or while the job runs: then the log has the record and the ledger does
  not. A gateway that is killed during a charge leaves only the log line. A streamed answer that breaks off after its first
  words counts as answered and is not refunded (NSR-33g, open). On a drive without file locks two gateways do not see each
  other. When the listener of the nodes fails, the gateway stops itself in order but with exit code 0.
- **Verification:** the faults were shown first: 35 tests red on `windows-latest` (2026-12-22), and tests that fail with each
  old behaviour put back: lost use, credits and jobs, a queue that a slow client blocks, a charge without a receipt or
  refund record, charges on a full disk, foreign lines in the file, a balance spent twice, a copy with a gap
  (`HistoryTest/runs/2026-12-26_130500Z_gateway_271869e`). After the change: the whole gateway module on Linux with the race detector, 2,169 passed, 0 failed, 20 skipped, no data race
  (`HistoryTest/runs/2026-12-26_125917Z_gateway_271869e`). The Windows build under Wine
  (`HistoryTest/runs/2026-12-26_130214Z_gateway_271869e`): 33 of the 35 pass; the other two and twelve more need things that
  Wine does not have, and passed on GitHub's `windows-latest` with main of 2026-12-26 (CI run 51941691355). The scan gate
  with the workflow's own steps for Linux, Windows and macOS: no new finding
  (`HistoryTest/runs/2026-12-26_125300Z_sast_271869e`). `go vet` for Linux and Windows is clean. No new dependency, so no
  new CVE lookup was needed.

## 2026-12-22 — Teleport on Windows: private copies are removed at the end, also when a scanner has one open (SHP-N7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-459 (incomplete cleanup), CWE-212
- **Severity:** not scored. The folder lies where only this account works, and the next run removed it already
- **Affected:** `P2P-AI-Nodes/Go/internal/teleport` on Windows, on `main` since the same day; in no release
- **What changed:** while a workspace is packed or unpacked, copies of its files lie in a private folder. Windows does not remove
  a file that another program has open, and the end of a run tried only once, so the copies could stay until the next run. It now
  tries for up to three seconds. In the same change git's newer message about an object that is too large to count leads to the
  refusal `too_large` like its older one; before, such a pack was refused as damaged.
- **Why it is secure now:** the copies are gone when the command ends, unless a program keeps one open for longer; the feature
  page says so. The mark that tells the next run what to clean up still goes last.
- **Verification:** `TestEndOfARunWaitsForReaders`, `TestMemoryBombs` with git 2.34.1, 2.43.0 and 2.55.0. The first one shows
  something only on Windows, where it has not run yet.

## 2026-12-22 — Documentation site: pages may connect to the site only
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-693, CWE-200, CWE-1021, CWE-798
- **Severity:** not scored, no known way to use it. No new dependency; `npm audit` in `site/tools` on 2026-12-22: no known
  vulnerability.
- **Affected:** `site/vercel.json`, `site/tools/check.mjs`, `site/tools/lib/md.mjs`, `lib/apipages.mjs`, `lib/api.mjs`;
  `site/assets/live.js` removed.
- **What changed:** the policy of the public site allowed every page to connect to any port of the reader's own computer,
  and `/examples/apps/` could be framed by the site. Both served buttons that could never show an answer. The policy is now
  `connect-src 'self'` everywhere, the exception for the example apps is gone, and so is the script that sent the requests.
- **Why it is secure now:** if a mistake ever let foreign script text onto a page, it could not look for programs on a
  reader's computer (CWE-200, OWASP ASVS V14.4). Readers no longer type an admin key into a web page; the commands name a
  shell variable (CWE-798). `check.mjs` fails when `connect-src` is loosened or a sub-folder gets a looser rule.
- **Verification:** `HistoryTest/runs/2026-12-26_132601Z_site_5ab818c`; `site/tools/api-pages.test.mjs` tests the policy, the addresses against the
  Go source and the quoting of the commands. The header on the live site is checked after the next publication.

## 2026-12-22 — SAST gate: gosec reads the Go files for Windows and macOS as well
- **Type:** hardening of the CI gate; review of 20 findings
- **CVE / CWE / advisory:** none; CWE-754, CWE-636; NIST SA-11(1), RA-5, SSDF PW.7.2
- **Severity:** not scored; the gap was in our own checks.
- **Affected:** `.github/workflows/ci-cd.yml` (job `sast`), `scripts/sast_gate.py`, `.sast-baseline.json`
- **What was wrong:** gosec loads the files of one target system per run, and CI ran it for Linux only. 21 Go files that
  are built only for Windows and 3 only for macOS were read by Semgrep alone.
- **What changed:** one run per module and system (Linux, Windows, macOS), each with its own report. The gate gets every report
  by name, so a run that wrote none stops it, and so does an empty list of modules or systems. The same rule at the same
  line counts once.
- **Review:** Windows: 20 high findings, all false alarms; the baseline has 18 entries with the reason for each. macOS:
  none. Reading the code around them led to the faults of the next entry, which no scanner had reported.
- **Dependencies:** none added; gosec v2.31.0 as before.
- **Residual risk:** gosec reads for the processor type of the CI machine only; the code has no file for another one or for
  another system (checked 2026-12-22). Test files are not read.
- **Verification:** the scan step and the gate step of the workflow, run unchanged in a clean checkout: nine gosec reports
  without a package it could not read, 222 high findings, all in the baseline, PASS; the gate stopped on a missing report, on
  an empty list of systems and on a report with unread code
  ([run](../HistoryTest/runs/2026-12-22_184731Z_sast_be37089/RUN.md)). The job passed on GitHub too (added 2026-12-26: `main`
  at f66277201, 8 of the 30 minutes that it may take).

## 2026-12-22 — Windows job runner with a helper program: a job's variables stay with its command (please update)
- **Type:** patch
- **CVE / CWE / advisory:** none assigned. (1) CWE-15, CWE-454. (2) CWE-15, CWE-400, CWE-770. (3) CWE-209, CWE-532
- **Severity:** our own assessment; no EPSS without a CVE; KEV no.
  (1) 5.4 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:N/I:L/A:L`.
  (2) 6.5 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`.
  (3) 4.3 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`
- **Affected versions:** `p2psandbox.exe` and `p2p-winbox-codex.exe` built from `main` before this change, and only on a
  Windows computer that somebody set up to run jobs with a helper program (both choices are opt-in, the default is `vm`):
  `P2P_SANDBOX_BACKEND=codex-elevated` since 2026-11-30, all three; `windows-mxc` since 2026-12-07, (2) and (3). No
  release, pre-release or published image contains these programs. The Windows VM and the Linux runner had a weaker form of
  (2), which stays inside the limits of the job or of the container; it is fixed as well.
- **What was fixed:** (1) A job could change settings of the sandbox library. The worst result known to us is an
  administrator prompt on the screen of the computer that runs the job. We found no way to reach the network, to read other
  files or to leave the sandbox with it. (2) A job could change settings of the runner's own helper process, which then used
  more memory than the job may. (3) The helper's own error text, which can name folders and the account of the computer,
  was part of the job's result.
- **What to do:** build both programs again from this source and replace them together. Each of the two closes (1) by itself, so
  the order does not matter. Until then use `vm`, or take jobs only from people you trust, and decline an administrator
  prompt that you did not start.
- **Why it is secure now:** a job's variables reach its command and nothing else
  ([features/sandbox-runner.md](features/sandbox-runner.md#job-environment)). The runner's helper process gets them under a
  prefix; a helper program gets an allow-list of the runner's own variables and the job's only as data in the request
  (NIST CM-7, AC-6). The sandbox's settings are fixed in the program, and the library is asked before every run whether it
  would read anything else; if so, nothing is started (fail closed, CWE-636, NIST CM-6). A run starts only when everything
  that could make the library set itself up again is as the set-up left it (CWE-250). The helper's error text goes to the
  runner's own log, without the job's command.
- **Accepted risk:** a prompt can still appear when another program, such as an installed Codex CLI, changed the password of
  the sandbox accounts; a job cannot bring that about ([features/codex-windows-sandbox.md](features/codex-windows-sandbox.md), section 6).
- **Found by:** our own review of the scanner findings in files that are built for Windows only. No sign that anybody used
  this is known.
- **Dependencies:** none added or updated; one more feature of `windows-sys` 0.61 (names of account flags).
- **Verification:** 150 tests, 0 failed: Go and Rust, on Linux and as Windows programs under Wine, and both real Windows
  programs together; 36 deliberate changes in copies of the code, each noticed by a test; the whole Go node module with the
  race detector, 39 packages ([run](../HistoryTest/runs/2026-12-22_184220Z_sandbox-job-env_be37089/RUN.md)). Wine is not Windows: nine
  tests were left out, and nothing ran with administrator rights. The check on a Windows computer is still to come.

## 2026-12-22 — Teleport a workspace between my machines (SHP-N7)
- **Type:** hardening (security review of a new opt-in feature)
- **CVE / CWE / advisory:** none of our own; CWE-22, CWE-59, CWE-178, CWE-829, CWE-345, CWE-347, CWE-294, CWE-367, CWE-863,
  CWE-409, CWE-770, CWE-312, CWE-532; NIST AC-3, IA-3, SC-8, SI-7, AU-3
- **Severity:** not scored, no vulnerability. No new Go module. The feature runs the git program that is installed, so git was
  looked up on 2026-12-22 (OSV, CISA KEV): CVE-2024-32002 (CVSS 3.1 AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H) and CVE-2025-48384
  (AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H, listed in KEV since 2025-08-25) run code when a repository with a crafted submodule is
  checked out. Teleport refuses submodules and links before git writes a file, and never clones.
- **Affected:** new `P2P-AI-Nodes/Go/internal/teleport`, `cmd/p2pnode/teleport.go`, `internal/reach/devicetls.go` (TLS between two
  devices that prove their own keys; the port forward now takes its settings from there, unchanged),
  `internal/fleet/filestore.go`.
- **What changed:** a git checkout can be handed from one machine of a fleet to another. That is a new way for files to leave a
  machine and a new way for foreign files to get onto one, so both ends are closed by default.
- **Why it is secure now:**
  - Leaving: a person sees the list and says yes; a pack is made for one device key; keys and passwords that the scan knows stop
    it, with no way around (CWE-312, CWE-522).
  - Arriving: only from a member of this machine's own verified fleet log, asked again right before the folder appears
    (CWE-863, CWE-367); signature before parsing (CWE-347); each pack once (CWE-294).
  - Files: one rule for names on both ends, no links, no submodules, sizes known before anything is written, all writes confined to
    one new private folder, and the finished checkout compared with the signed list (CWE-22, CWE-59, CWE-409, SI-7). git's memory
    is bounded while it reads a pack: without that, 1.5 MB on the wire made it take 1.5 GiB (CWE-789).
  - git: no hooks, no filters, no settings of a repository or a person that name a program, no refs taken from a bundle
    (CWE-829, CWE-78).
  - On the wire: TLS 1.3 with both device keys and always the post-quantum key exchange, inside the port forward (SC-8).
- **Accepted risk:** a pack in a file is signed but not encrypted, and the program says so before it writes one. The scan knows
  known shapes only. A stolen machine is a member until it is removed, so it can fill the target folder of a running inbox, and
  a workspace may hold bad code that a person runs later. A relay learns who talks to whom, when and how much.
- **Verification:** full local replay of the workflow with this row's tests in `HistoryTest/runs/2026-12-22_175108Z_teleport_cd28461`
  (pass): hostile manifests, bundles and trees, replays, two processes on one log, cut and changed lines, fuzzing, and the real
  programs through a relay whose operator writes down every byte. What each test shows is in
  [the feature page](features/teleport-workspace.md#8-test-evidence). The tests also found a race before the first release: the cleaning up after killed runs
  could remove the private folder of a run in the moment it started (CWE-362; that run failed, nothing was lost). Fixed, with a
  test that failed before. Not run on Windows or macOS.

## 2026-12-22 — `--fleet-yes no` signed a fleet operation (SHP-N1, found with SHP-N7)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-20 (improper input validation), CWE-636 (not failing securely)
- **Severity:** not scored. No CVE; a fault of our own command since it was built earlier the same day. Only the person at the
  machine could trigger it, by writing a value behind a switch that takes none.
- **Affected:** `p2pnode --fleet-op genesis|add|remove|label` (`P2P-AI-Nodes/Go/cmd/p2pnode`).
- **What was wrong:** Go's `flag` package stops at the first word that belongs to no argument and ignores the rest of the line. So
  `--fleet-yes no` counted as yes, the operation was signed without a question, and arguments behind the `no` had no effect.
- **What changed:** both `--fleet-op` and the new `--teleport-op` refuse a line with such a word (exit code 2) before a key is read.
- **Why it is secure now:** the command does what the whole line says, or nothing (fail closed, CWE-636).
- **Verification:** `TestStrayWords` with both commands' arguments; the real program with `--fleet-yes no` ends with 2 and signs
  nothing. Run: `HistoryTest/runs/2026-12-22_175108Z_teleport_cd28461` (pass).

## 2026-12-22 — Decentralized gateway: one broken request no longer stops it (please update)
- **Type:** patch
- **CVE / CWE / advisory:** none assigned. CWE-248, CWE-400; CWE-436 for the second slash
- **Severity:** our own assessment: 7.5 high, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`; no EPSS without a CVE; KEV no
- **Affected versions:** the TypeScript gateways `decentralized/gateway` and `decentralized/gateway-core` in the pre-releases
  `v0.1.0-alpha.1`, `v0.1.0-alpha.2`, `v0.1.0-alpha.3` and `v0.1.0-alpha.5`, and in everything built from `main` before this
  change. The Go gateway is not concerned (checked: it answers such a request and goes on).
- **What was fixed:** two ways in which one request, without any key, ended the whole gateway process. (1) A request line
  whose path is not one, on the client API and on the loopback proxy of attached nodes. (2) With projects on
  (`DGW_PROJECTS_DIR`, which `decentralized/run.mjs start` and `deploy/Dockerfile.site` set), a client that broke off in the
  middle of a chat request; a phone that lost its connection could do that by accident.
- **What to do:** update the gateway. No setting prevents it in an older one; a supervisor that starts the gateway again only
  shortens the outage.
- **Why it is secure now:** the request target is read in one place without a throw
  (`decentralized/gateway-core/src/request_target.ts`) and refused with 400 after the lockout and the per-address limit;
  every listener answers for a handler that throws, so an error in one request stays in that request (NIST SC-5, SI-10,
  SI-11). A path that begins with two slashes is refused as well: a proxy in front of the gateway that filters by path sees
  another path than the gateway did.
- **Verification:** `gateway-core/tests/request_target.test.ts`, `gateway/tests/broken_requests.test.ts`; the started
  programs were stopped by either request before the change and go on serving after it. Runs: `HistoryTest/runs/2026-12-22_174813Z_gateway_c167669` (both suites, 164 passed) and `HistoryTest/runs/2026-12-22_174852Z_gateway_c167669` (started programs).

## 2026-12-22 — Gateways: calls to registered nodes and temporary copies of uploads (please update)
- **Type:** patch
- **CVE / CWE / advisory:** none assigned. (1) CWE-918, CWE-367, CWE-601. (2) CWE-459, CWE-400, CWE-770
- **Severity:** our own assessment; no EPSS without a CVE; KEV no.
  (1) 6.4 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`.
  (2) 6.5 medium, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`
- **Affected versions:** the pre-releases `v0.1.0-alpha.1`, `v0.1.0-alpha.2`, `v0.1.0-alpha.3` and `v0.1.0-alpha.5` (images
  and gateway programs); every gateway image published from `main` before this change; gateways built from older source.
  (1) concerns the Go gateway since 2026-10-30 and the TypeScript gateway (`decentralized/gateway-core`) since
  2026-11-17, and only nodes that register over HTTP with the enrollment token. Nodes attached through the node port are
  not concerned. (2) concerns the Go gateway since 2026-11-07 and needs a valid API key.
- **What was fixed:** (1) The gateway checked the address of a registered node only as text and only at registration, so
  it could be made to call services inside the operator's network. (2) Temporary copies of some uploads were not removed,
  so a client could fill the disk of the gateway's host or container.
- **What to do:** update the gateway: take an image published from `main` with this change, or build from this source.
  There is no pre-release with the fix yet. Until then give the enrollment token and API keys only to people you trust. After
  the update: where private nodes are off, as in the compose files, a node on a private address needs an entry in
  `GATEWAY_NODE_PRIVATE_HOSTS`, also when it is given by name
  ([features/node-endpoint-guard.md](features/node-endpoint-guard.md)); old copies are removed at start; the compose files
  now limit `/tmp`, so take the current files as well.
- **Why it is secure now:** (1) A node's address is a scheme, a host and a port. The gateway judges the address it really
  connects to, on every connection and for stored nodes too, follows no redirect and never reaches a cloud metadata
  address, whatever the settings say (OWASP API7:2023, NIST SC-7, AC-4). One list of address classes serves both gateways
  and the nodes ([files/address-rule.md](files/address-rule.md)). The same rule now guards the other places where a
  program calls an address that somebody else supplied: relays, rendezvous services, STUN servers and gateways that a node
  finds through a directory, the hub link in offer mode, and the web witness of remote hands. There TLS checks had
  already limited an attacker to an attempt to connect. (2) An upload goes straight into the gateway's own folder, with a
  limit on unfinished uploads per key and in all, and is removed on every way out and after a crash (NIST SC-5, SI-12).
- **Accepted risk:** a node may still name any public address. `GATEWAY_ALLOW_PRIVATE_NODES` stays `true` in a gateway that
  is started without the compose files, for home networks; set it to `false` when you do not trust every holder of the
  enrollment token.
- **Found by:** our own review of the scanner findings described in the next entry. No sign that anybody used either fault
  is known; the gateway did not log such calls in a way that would prove it.
- **Verification:** `node_dial_test.go`, `node_dial.test.ts`, `file_upload_test.go`, `netguard_test.go` and others; 52
  deliberate faults put into copies of the new code, each noticed by a test.
  Runs: [`2026-12-22_170548Z_node-address-guard_6726078`](../HistoryTest/runs/2026-12-22_170548Z_node-address-guard_6726078/RUN.md)
  (pass: both Go modules and the four TypeScript packages) and
  [`2026-12-22_170912Z_gateway-conformance_6726078`](../HistoryTest/runs/2026-12-22_170912Z_gateway-conformance_6726078/RUN.md)
  (the shared API cases: Go 129 of 129; TypeScript 127 of 129, the two others fail without this change as well). The check
  of the whole stack in containers runs on GitHub only; it passed on 2026-12-22 for 835c9a03e, the first commit on `main`
  with both fixes (added 2026-12-26).

## 2026-12-22 — SAST gate: a scan that skipped code no longer passes as "nothing found"
- **Type:** hardening of the CI gate; review of 47 findings
- **CVE / CWE / advisory:** none; CWE-754, CWE-636, CWE-1395; NIST SA-11(1), SI-17, SSDF PW.7.2
- **Severity:** not scored; the fault was in our own checks. Two of the hidden findings belonged to a real fault (entry above).
- **Affected:** `.github/workflows/ci-cd.yml` (job `sast`), `scripts/sast_gate.py`, `.sast-baseline.json`
- **What was wrong:** gosec v2.30.0 read `P2P-AI-Gateways/Go/internal/gateway`, the gateway's largest package, only in part
  and left out every rule that needs type information. Its report said so, the gate did not look, and the job was green.
  The cause is a length limit in the Go tools; no other package here was near it (the next one has 9,084 of 16,383
  characters).
- **What changed:** gosec v2.31.0, which reads a package as one unit. The gate stops when a report is missing, lacks a part
  it needs, names a file that is not in this repository, says that nothing was read, or lists code the scanner could not
  read. A place that Semgrep could not check needs a reviewed baseline entry like any other high finding. gosec runs
  without `-quiet`, which wrote no report for a module without findings.
- **Review:** the package had 47 more high findings. 45 are false alarms, each with its reason in the baseline; 2 were the
  first fault of the entry above. Reading a finding of lower severity led to the second one.
- **Dependencies:** gosec v2.31.0 (released 2026-12-21), built with Go 1.27.5: the difference to v2.30.0 was read, and OSV
  has no entry for it or the 49 modules in the program (checked 2026-12-22). Its hash is checked against sum.golang.org.
- **Residual risk:** gosec scans what is built for Linux; files only for Windows or macOS are read by Semgrep alone
  (closed later the same day, see the entry about Windows and macOS above). A scanner that skips code without saying so in
  its report is still not noticed.
- **Verification:** `python3 -I scripts/test_sast_gate.py` (14 tests); the report of v2.30.0 now stops the gate; the new
  reports of all three scanners pass: 212 high-severity findings, all with a review.
  Run: [`2026-12-22_170847Z_sast_6726078`](../HistoryTest/runs/2026-12-22_170847Z_sast_6726078/RUN.md). The
  job passed on GitHub on 2026-12-22 for 835c9a03e (added 2026-12-26).

## 2026-12-22 — Post-quantum key exchange named, reported and optionally required (SHP-N3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-757, CWE-326, CWE-319, CWE-636, CWE-20, CWE-400, CWE-770, CWE-532; FIPS 203, NIST
  SC-8, SC-12, SC-13, AU-3, CM-6
- **Severity:** not scored, no vulnerability. No new dependency: Go's `crypto/tls` (Go 1.27.5) and quic-go v0.65.0 as before.
- **Affected:** `P2P-AI-Nodes/Go/internal/reach` (new `keyexchange.go`, `tlshello.go`, `watchconn.go`), `cmd/p2preach`,
  `internal/node`, `internal/egress`, `cmd/p2pegress`; `P2P-AI-Gateways/Go/internal/gateway/reach_serve.go`;
  `P2P-AI-Nodes/Python/p2pnode/reach.py` (refuses the setting).
- **What was wrong:** Go offers the hybrid X25519MLKEM768 by default, but nothing here set it, showed it or noticed when it
  was missing. A program without it, a TLS 1.2 gateway or `GODEBUG=tlsmlkem=0` led to a classical session, or on a relayed
  path to no encryption at all, without a word. The design page claimed that the hybrid "covers long-lived confidentiality
  on every path"; corrected.
- **What changed:** one function sets TLS 1.3 and the groups of every session between two machines; each session is named;
  a switch (off by default) refuses one without the hybrid.
- **Why it is secure now:**
  - A relay cannot weaken the exchange: both TLS ends sign over the hellos each of them saw (CWE-757).
  - With the switch on, a relayed stream passes no byte before both hellos are checked, so plain text, TLS 1.2, a classical
    group and early data do not get through (fail closed, CWE-636, CWE-319). What is not recognised is `unknown`.
  - The hello parser reads untrusted bytes with exact lengths and fixed limits and was fuzzed (CWE-20, CWE-125, CWE-770).
  - Certificate, name and pin checks are untouched (CWE-295). Logs hold fixed words only (CWE-532, CWE-117).
- **Accepted risk:** the switch is off by default, so older machines keep working. The identity keys stay classical
  (Ed25519, ECDSA): this protects recorded traffic, not against an attacker with a quantum computer at the time of the
  connection. A relay still learns who talks to whom, when and how much. The refusal alert is not signed, so somebody on
  the path can forge a refusal (they can cut the connection anyway), never an acceptance.
- **Verification:** full local replay of the workflow in `HistoryTest/runs/2026-12-22_153801Z_reach_4b682df` (pass: Go
  with the race detector, Python, govulncheck, gitleaks, bandit, gosec, semgrep, 60 s of fuzzing). The first replay,
  `HistoryTest/runs/2026-12-22_151440Z_reach_ad10588`, failed on two gosec findings in the new hello parser, which were
  corrected in the code, and on a test of another area that depends on the PATH. Windows and macOS were cross-compiled
  only.

## 2026-12-22 — Body signals: strangers could block a machine, late signals were lost (ENW-9, found with ENW-26)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-459 (incomplete cleanup), CWE-770, CWE-400, CWE-203
- **Severity:** not scored. No CVE; faults of our own code since 2026-12-12, found while building ENW-26. They could stop
  signals from arriving. They could not forge, change or reveal one. Go standard library only, no dependency lookup needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_body.go`, `P2P-AI-Nodes/Go/embodiedhands/body.go`,
  `P2P-AI-Nodes/Go/embodiedbody`. Only gateways with `GATEWAY_EMBODIED_HANDS=on`.
- **What was wrong:** (1) the ten-minute life of a queued signal was applied only when its receiver fetched it. Queues for
  nodes that never fetch stayed until a restart. Anyone with an API key can sign a cert that names somebody else's node,
  so 16 made-up owners took all places of that node for good, and 4,096 such queues ended the relay for everyone.
  (2) The receiver refused signals older than 60 s, so a machine that looked less often lost them without a word.
  (3) `queued_for` told a sender whether a node had room.
- **What changed:** everything in the relay runs out after ten minutes, whether or not anybody fetches it. A node that
  pulls names the bodies it wants; for the next ten minutes only those get a place in its queues. One API key reaches at
  most 512 receivers in ten minutes and holds at most 512 of these reservations. An answer has at most 128 signals.
  The receiver takes a signal for as long as a gateway may keep it (12 minutes with clocks that differ) and remembers it
  for 14, so a repeat is still refused. `queued_for` counts the nodes the cert names.
- **Why it is secure now:** cleanup no longer depends on the victim (CWE-459); expiry alone would not have been enough,
  because a stranger can repeat, so the places belong to the bodies the listening node asked for with a proof of its key
  (NIST AC-3, SC-5); every table is bounded per key and in all (CWE-770).
- **Accepted risk:** a node that has not pulled for ten minutes has 16 places that strangers can take, because only the
  node can say which body is its own. 16 API keys together can fill the 8,192 queues for ten minutes at a time.
- **Verification:** `TestBodySignalOutlivesAMinute` and `TestBodyQueuesOfStrangersGoAway` fail on the code before the fix
  and pass now; `TestSignalAges`, `TestBodyStrangersCannotBlockAListeningNode`, `TestBodyKeyLimits`,
  `TestBodyRelayBounds`. Run: `HistoryTest/runs/2026-12-22_152241Z_embodied-signals_64f0ae1`.

## 2026-12-22 — Signals between the machines on one device list (ENW-26)
- **Type:** hardening (security review of a new opt-in feature)
- **CVE / CWE / advisory:** none; CWE-345, CWE-346, CWE-347, CWE-294, CWE-636, CWE-367, CWE-117, CWE-150, CWE-400
- **Severity:** not scored, no vulnerability. Go standard library only, so no dependency lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/embodiedhands/signals.go`, `cmd/p2phands/signals.go` (new), `embodiedbody`
  (`MemberCerts`, `NodePullProof`), gateway route `POST /v1/embodied/body/pull`.
- **What changed:** a machine signs a 15-minute cert itself that names the other machines of the person's signed device
  list, and any machine can fetch its signals without being a hands provider.
- **Why it is secure now:** the cert gives no right. The receiver takes a signal only from a machine on its own verified
  copy of the list (CWE-345, NIST AC-3), and only when the sender signed the cert itself, so a member cannot bring in a
  removed machine. The list is read again for every use and once more after the gateway's answer (CWE-367). No list, a
  damaged one, another fleet's, or one without this machine: nothing is sent or taken (CWE-636). The pull proof contains a
  hash of the API key of the call, so a gateway cannot use it at another gateway (CWE-346). `listen` prints words, hex,
  labels and times from fixed lists only and starts no program (CWE-117, CWE-150). A gateway that always says "more" is
  asked eight times (CWE-400).
- **Accepted risk:** a removed machine is heard by a machine whose own copy lacks the removal
  (`p2pnode --fleet-op keep` brings it). The memory against repeats ends with the program, so after a restart a dishonest
  gateway can repeat a signal for about 12 minutes; `listen` prints an id for rules that must not run twice. The gateway
  sees who signals whom, and the event words.
- **Verification:** `TestFleetSignalsE2E` (real device lists), `TestPullTakesOnlyTheListsOwnSignals`,
  `TestPullUsesTheListOfTheMoment`, `TestSignalsNeedAGoodList`, `TestNodePullProof` and others; 33 deliberate faults in the
  new code, each noticed by a test; the real programs with `scripts/embodied_signals_smoke.sh`. Runs:
  `HistoryTest/runs/2026-12-22_152241Z_embodied-signals_64f0ae1` and `HistoryTest/runs/2026-12-22_152502Z_embodied-signals-smoke_64f0ae1`.

## 2026-12-22 — Vite 8.3.5 in the web app's test tools (CISA KEV), and a check for development tools
- **Type:** CVE remediation and hardening
- **CVE / CWE / advisory:** CVE-2026-140097 / GHSA-p4f5-76q4-ffq7, CWE-116 (Vite). Raised in the same lock file: CVE-2026-137199, CVE-2026-137198, CVE-2026-137197 (cross-spawn, Windows only), CVE-2026-137201 (semver), CVE-2026-118764 and CVE-2026-140006 (minimatch). For the new check: CWE-1395, NIST RA-5, SI-2, SSDF RV.1.1. For the development server's address: CWE-668, NIST CM-7
- **Severity:** Vite: critical, CVSS 4.0 9.1 `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`, EPSS 0.595 (2026-12-21), **KEV listed yes** (added 2026-12-11, due 2026-12-14). cross-spawn: 9.2, 8.3 and 8.1, EPSS about 0.01, KEV no. Checked 2026-12-22 against OSV, the CISA catalog of 2026-12-18 and the EPSS service
- **Affected:** `P2P-AI-Web/TypeScript/package-lock.json` (development dependencies only). Not affected: `P2P-AI-Desktop/app` (8.3.8) and `decentralized/web` (8.3.7)
- **What changed:** vite 8.3.8 with rolldown 1.2.19 (the fix needs rolldown 1.2.17 or newer), cross-spawn 7.1.2, semver 6.3.2 and 7.8.6, typescript-eslint 8.74.0, minimatch 11.0.12. The newest package in the change was two weeks old. Every entry has a sha512 hash and comes from registry.npmjs.org; no new package has an install script. `npm run dev` now starts `next dev --hostname 127.0.0.1`. The CI job `security-scans` audits every lock file, development tools included, and fails on critical.
- **Was it reachable here?** Only a Vite development server that is open to the network can be attacked. No script, compose file or page in this repository starts one: `decentralized/web` and `P2P-AI-Desktop/app` set `127.0.0.1`, and the web app uses Vite only inside `vitest run`, which opened loopback ports only when watched here. No image contains Vite. So no sign of exposure was found; a person who ran `vitest --ui` or a Vite server with `--host` by hand between 2026-11-08 and 2026-12-22 should treat that computer as possibly reached (CISA asks for a triage).
- **Why it is secure now:** the fixed versions are locked by hash (NIST SI-2), and the same kind of fault in any development tool turns the check red as soon as the GitHub Advisory Database rates it critical (RA-5). The check reads the lock files only: nothing is installed and no install script runs (CWE-829). It fails when it finds no lock file at all (CWE-636).
- **Residual risk:** an exploited fault rated below critical in a development tool still needs a person to compare with the CISA catalog. Of all lock files here, that comparison found only Vite. Other open advisories, none of them in the catalog: `deploy/desktop-commander` (semver moderate, unzipper and zod high), `deploy/lab/rea` (minimatch moderate, not installed), Pillow 13.0.0 (moderate, published today, no fix yet), semgrep's mcp 1.29.0 and wcmatch 8.5.2 in the offline lab toolbox (accepted by the owner on 2026-12-12), and the Codex crates described in [features/codex-linux-sandbox.md](features/codex-linux-sandbox.md).
- **Verification:** the text of the new CI step on the old lock file: exit 1, names vite and cross-spawn; on the new one: 16 lock files, exit 0. Web app after `npm ci`: lint 0 errors, type check clean, 187 of 187 tests, production build ([`2026-12-22_143842Z_web_a80eedd`](../HistoryTest/runs/2026-12-22_143842Z_web_a80eedd/RUN.md)). Lock files against OSV and the CISA catalog: [`2026-12-22_143942Z_security-scan_a80eedd`](../HistoryTest/runs/2026-12-22_143942Z_security-scan_a80eedd/RUN.md). Development server: before, the computer's own network address answered 200; after, the connection is refused and `http://localhost:3000` still works.

## 2026-12-22 — Accessibility gap reports: the reachability median needs k reporters of its own (ENW-30)
- **Type:** hardening (security review of a small format change)
- **CVE / CWE / advisory:** none; CWE-359, CWE-20
- **Severity:** not scored, no vulnerability. Go standard library only, so no dependency lookup was needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_gaps.go`. Only gateways with
  `GATEWAY_EMBODIED_COMMONS=on`.
- **What changed:** an `a11y` gap report may leave `unreachable` out when it was not measured.
- **Why it is secure now:** a row is listed at k reporters, but now only some of them may have measured reachability. A
  median over one or two of them would be close to a single node's own number, so it is shown only with k measuring
  reporters, and below that the row does not say how many there are (k-anonymity, CWE-359). A field that is present
  must be a whole number within the count of controls; `null` is refused, never read as 0 or as "not measured"
  (CWE-20). A report that did not measure it is left out of the median instead of counting as 0.
- **Verification:** `TestA11yReportsWithoutReachability`; six deliberate faults in the new code, each of which makes it
  fail. Run: `HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874`.

## 2026-12-22 — Embodied commons: one key is one voice in a pack's score (ENW-36)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-294 (weight without identity cost), CWE-770, CWE-807
- **Severity:** not scored. No CVE; a vote-integrity fault of our own code, found while building ENW-29. It could mislead
  the order of packs and suppress a warning; it could not make a node import or run anything (a node imports only from
  publishers its owner listed and checks every step). Go standard library only, no dependency lookup needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_commons.go`, `embodied_consensus.go`, since 2026-12-12. Only
  gateways with `GATEWAY_EMBODIED_COMMONS=on`. NXDB's signed pack votes (nexus-database `serve_votes.rs`) follow the same
  old rule; its thread is told.
- **What changed:** the score counts reporting keys instead of (key, version) pairs; a 33rd app version replaces the
  weakest version instead of being refused; summaries show `reporters`.
- **Why it is secure now:** a key's weight no longer depends on how many labels it invents: before, 32 labels were 32
  votes (score 0.893 instead of 0.207). One key can no longer fill the version list: its weight is split over the
  versions it named, so 30 made-up versions weigh a thirtieth each and give way before a version that a single other
  key reported on, and the app-update warning for a real new version comes through. The stored votes and the index file
  keep their shape.
- **Accepted risk:** many keys of one person still weigh as many (key issuance is the cost), and together they can push
  out a version that only a single key reported on.
- **Verification:** `TestCommonsOneKeyOneVoice` fails on the code before the fix (0.893 against 0.207) and passes now.
  Run: `HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874`.

## 2026-12-22 — Gap board: signed intent tags and reports about one intent (ENW-29)
- **Type:** hardening (security review of a new opt-in feature)
- **CVE / CWE / advisory:** none; CWE-345, CWE-294, CWE-359, CWE-20, CWE-436, CWE-770, CWE-833
- **Severity:** not scored, no vulnerability. Go standard library only, so no dependency lookup was needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_gap_board.go` (new), `embodied_commons.go`,
  `embodied_gaps.go`, `P2P-AI-Nodes/Go/embodiedpack/skills.go` (new). Only gateways with `GATEWAY_EMBODIED_COMMONS=on`.
- **What changed:** the commons reads which intents a pack's skills carry, takes replay reports about one intent, and
  lists which "cannot do yet" gaps are closed by which pack.
- **Why it is secure now:**
  - A claim cannot be made up (CWE-345, NIST SI-7): a tag counts only inside the skill's own digest inside the
    publisher's signature, after the checks an importer makes (exact fields, no repeated keys, digest over the
    re-written content, a word of the fixed menu, an app of the signed head). A report can name only a pair the pack
    carries.
  - Votes (CWE-294): one report per key, pack, app version and pair, the newest replaces the older; one key is one voice
    in a pack's counts per intent however many version labels it names; keys that upload for the publisher do not
    count, also when they became uploaders afterwards; closing needs k distinct keys and a majority.
  - Privacy (CWE-359): only gaps with at least k reporters are listed; answers hold counts, never a key id; reports
    stay in memory.
  - Input (CWE-20, OWASP LLM01): app ids, version labels, menu words and whole numbers; no text field.
  - Limits (CWE-770): the 120 replay reports per key per hour are shared; 1,000 live intent reports per key, where a key
    over its limit loses its own oldest and cannot push out others; 20,000 per gateway; 90 days; bounded answers.
  - The gap store's lock is released before the commons lock is taken (CWE-833).
- **Accepted risk:** k keys held by one person can close a gap with a bad skill until those who asked report the failure.
  Nothing is paid for closing a gap, nodes still import only from listed publishers and check every step.
- **Verification:** `embodied_gap_board_test.go` (gateway) and `embodiedpack/skills_test.go` with the race detector, and
  22 deliberate faults in the new code, each of which makes a test fail. Run: `HistoryTest/runs/2026-12-22_143516Z_embodied-gap-board_90c3874`.

## 2026-12-22 — The name of a private repository no longer reaches the public site
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200 (exposure of internal information), CWE-1333 (the pattern has no nested repeats), CWE-532 (the check does not print the name); NIST AC-22 (publicly accessible content)
- **Severity:** not scored. No secret, code or data of the private repository was on the site; reference pages made from public documents showed its name and some paths inside it.
- **Affected:** `site/tools/ecosystem.mjs`, `site/tools/build.mjs`, the built pages and data files under `site/`
- **What changed:** `hidePrivate()` replaces the name, and a path written with it, by the words `master-service` in every file the builder writes. The site check has a fourth rule that fails when a published `.html` or `.json` file still holds the name.
- **Why it is secure now:** the rule sits in the one place where files are written, and a page written another way is caught by the check before it is published.
- **Residual risk:** the public repositories' own documents still mention the name; that text was already public and is not changed here. A new spelling has to be added to the pattern.
- **Verification:** `node --test site/tools/ecosystem.test.mjs` 8 passed; `node site/tools/check.mjs` and `node site/tools/check-ecosystem.mjs --site p2p` no problems. Run: `HistoryTest/runs/2026-12-22_141844Z_site_353749b`
## 2026-12-22 — Container images are published only after the secret scan and the SAST gate
- **Type:** hardening (publish gate and a test that keeps it) and one accepted false positive in the secret scan
- **CVE / CWE / advisory:** none; CWE-798; NIST SP 800-218 PS.3 and RV.1, NIST SP 800-53 SA-11 and CM-3
- **Severity:** not scored. No credential was published and no product code changed. The fault was in the order of the CI jobs.
- **Affected:** `.github/workflows/ci-cd.yml` (`needs` of job `build-images`, comment and name of one step in job `scripts`), `scripts/test_ci_concurrency.py`, `.gitleaksignore`
- **What changed:** `build-images` waits for `secret-scan` and `sast` as well as `component-stack` and `compose-smoke`. The workflow test fails if a job with `packages: write` misses one of the four, if its `if` holds a status function (GitHub then starts the job even after a red gate), or if a gate job has `continue-on-error`. `.gitleaksignore` has one more exact fingerprint: `keepTestKey` in `P2P-AI-Nodes/Go/internal/node/fleet_keep_test.go` (commit `4359934c7`), the words `p2p-keep-test-key-` plus the digits 0 to 9, which the test sends only to its own test server.
- **Review of what was already published:** 28 of the 57 finished runs on `main` published images; no cancelled run did. 13 had both gates green, 5 are from 2026-11-02, before the gates existed, and 10 had a red secret scan. These are the 10, with everything their scans flagged:

  | Run started (UTC) | Commit | Secret scan | SAST gate |
  |---|---|---|---|
  | 2026-12-21 11:44 | `6abb33e5e` | contract address (1) | 4 findings in `p2pbench` and `benchprov` (2) |
  | 2026-12-21 12:14 | `6722a2ca6` | contract address (1) | green |
  | 2026-12-21 12:37 | `ba533f173` | contract address (1) | green |
  | 2026-12-21 12:57 | `29aa53a60` | contract address (1) | green |
  | 2026-12-21 13:18 | `65b344b23` | contract address (1) | green |
  | 2026-12-21 19:36 | `b78b37433` | contract address (1) | 2 integer conversions in `internal/dht/server.go` (3) |
  | 2026-12-21 21:12 | `b52a7859f` | contract address (1) | 2 integer conversions in `internal/dht/server.go` (3) |
  | 2026-12-22 04:32 | `e19950e4b` | contract address (1) | green |
  | 2026-12-22 06:29 | `0d3b5305d` | contract address (1) | 10 findings in `p2pshare` and `sharestore` (2) |
  | 2026-12-22 08:49 | `d265f1ff8` | contract address (1), made-up test key (4) | green |

  (1) `testEVMToken` in `pay_quotes_test.go`: the public USDC contract address on Base, not a credential. (2) Reviewed entries with their reasons in `.sast-baseline.json`, except one conversion in `disk_unix.go` that was fixed. (3) Fixed in `441dd282f` with a bounds check on the port. (4) `fleetTestKey` in `fleet_test.go`: made-up words plus the digits 0 to 9. The four published images (gateway, web, runtime tests, ingress) hold no Go test file, and at these commits the gateway imported none of the flagged packages. A scan of the whole history of `main` with today's reviewed list finds nothing else, which also covers the 5 commits from before the gates. Nothing published was changed or removed.
- **Why it is secure now:** GitHub skips a job when a job in its `needs` did not succeed, so a red, cancelled or skipped scan stops the push to the registry (fail closed). Permissions, triggers, secrets and actions are unchanged (checked by loading both versions of the workflow: only `needs` of `build-images` differs, apart from comments and the name of one step).
- **Residual risk:** `security-scans` (dependency audits) and `test-all` are still not waited for; the images themselves are scanned by trivy just before the push. An ignore entry that hides a real secret would let it through, so each one names one exact finding and its reason.
- **Verification:** `python3 -I scripts/test_ci_concurrency.py`: 16 passed ([`2026-12-22_141150Z_ci_1d87e6a`](../HistoryTest/runs/2026-12-22_141150Z_ci_1d87e6a/RUN.md)); against the workflow file before the change the publish rule reports "build-images does not wait for sast, secret-scan". gitleaks over the whole history: no leaks; SAST gate: 166 high-severity findings, all in the reviewed baseline, 0 new ([`2026-12-22_141151Z_security_1d87e6a`](../HistoryTest/runs/2026-12-22_141151Z_security_1d87e6a/RUN.md)). The first publish under the new rule on GitHub is still to come; its result belongs in this entry.
- **Note, 2026-12-22 15:27 UTC: the code-scan part of this entry is being checked again.** The SAST gate has not run all of its checks on the largest gateway package, `P2P-AI-Gateways/Go/internal/gateway`. gosec could not load that package with its types, so it left out the checks that need them. It reports this as a load error, and the gate does not count load errors, so the job stayed green. The thread "Build embodied AI network in P2P-AI" found this; the gosec report behind run `2026-12-22_141151Z_security_1d87e6a` shows the same load errors. A scan that does run these checks reports findings that are not in the reviewed baseline; that thread is reviewing them and repairing the gate, and the result gets its own entry. Until then, "green" in the SAST column above and "0 new" under Verification do not cover those checks. The secret-scan part is not affected.
- **Result of that check, 2026-12-22:** 47 more high findings, all reviewed: 45 false alarms, and 2 that belonged to a real fault. The review found a second fault too. Both are in the gateway images listed above, whatever their columns say, and both are fixed: see "Gateways: calls to registered nodes and temporary copies of uploads (please update)" and "SAST gate: a scan that skipped code no longer passes".

## 2026-12-22 — CI results for `main` were lost to cancelled runs; runs on `main` now finish
- **Type:** patch (one CI setting, one missing time limit) and hardening (a test that keeps both)
- **CVE / CWE / advisory:** none; CWE-400 (the job without a time limit); NIST SP 800-218 PW.8, NIST SP 800-53 SA-11, SI-2, CM-3, SC-5
- **Severity:** not scored. No product code changed. The effect was a missing test signal: from 2026-12-20 11:09 UTC to 2026-12-22 13:15 UTC, 76 of 98 CI runs on `main` were cancelled and all 21 that finished were red, the last at 09:09 UTC.
- **Affected:** `.github/workflows/ci-cd.yml` (`concurrency.cancel-in-progress`, job `desktop`, one step in job `scripts`), `docs/features/ci-security-scanning.md`
- **What changed:** `cancel-in-progress` is `${{ github.ref != 'refs/heads/main' }}` instead of `true`. A run on `main` that has started is left to finish; one newer push waits behind it. Other branches and pull requests keep the old behaviour. `desktop` has `timeout-minutes: 30`. `scripts/test_ci_concurrency.py` fails if either is undone.
- **Why it is secure now:** a red secret scan, SAST gate or test on `main` is reported by a finished run instead of being hidden by the next push (NIST SA-11, SSDF PW.8), and a push can no longer stop `build-images` between two image pushes. The expression only compares `github.ref`, which GitHub sets, with a fixed text; it never reaches a shell (CWE-78). Permissions, secrets, triggers and actions are unchanged (checked by loading both versions: everything except these three places is equal).
- **Residual risk:** while a run on `main` is going, only the newest push waits, so one finished run covers several commits. `build-images` still publishes without waiting for `secret-scan`, `sast`, `security-scans` or `test-all`; that was so before this change and is recorded as an open question in the feature page.
- **Verification:** `python3 -I scripts/test_ci_concurrency.py`: 9 passed; against the old workflow file 2 of the 5 rule tests fail, as they should (cancelled runs on `main`, `desktop` without a limit). Run: [`2026-12-22_134957Z_ci_ff13c23`](../HistoryTest/runs/2026-12-22_134957Z_ci_ff13c23/RUN.md).

## 2026-12-22 — Remote hands: the lease and the registration follow the work, not the steps (ENW-PC-5)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-613, CWE-636, CWE-362, CWE-639, CWE-400
- **Severity:** not scored. No CVE; two availability faults of our own code found by the Windows PC check, and the
  security review of their fix. Go standard library only, so no dependency lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/embodiedhands/watch.go` (new), `embodiedhands.go` (`handle`, `Serve`, `Register`,
  `PollOnce`), `embodiedscope/embodiedscope.go` (`Session.Alive`), `cmd/p2phands/main.go` (`--offer-s`, `--dry-step-s`, stop signal),
  `P2P-AI-Gateways/Go/internal/gateway/embodied_hands.go` (`handsTaskGet`, `handsTaskForLocked`). Only gateways with
  `GATEWAY_EMBODIED_HANDS=on`.
- **What changed:** the provider reads its running task between the steps (a "watch"), which renews the lease from
  each new heartbeat and counts at the gateway as the provider's sign of life. A paused task ends at once when the
  requester cancels, goes silent or the scope ends. A provider the gateway dropped registers again for the rest of
  its offer. The session, the stop word and the step count sit behind one lock now that two goroutines use them.
- **Why it is secure now:**
  - Dead-man switch (CWE-613): the lease still follows the requester's heartbeats and nothing else. A heartbeat that
    comes after the lease lapsed does not revive it; a read without an answer renews nothing, so the lease lapses
    when the gateway cannot be reached (fail closed, CWE-636). No answer of the gateway can admit a step, widen a
    scope or move its end: the watch can only stop a task or renew a live lease by the length the requester signed.
  - A pause holds a lease only while heartbeats arrive, for at most `--yield-wait-s` (10 minutes) and never past
    the scope's `not_after`; before, a paused task held the body until the person left even when the requester
    had cancelled.
  - Sign of life (CWE-639): only the key that owns the provider counts, only for a task that provider is running.
    A requester cannot keep a dead body in the directory, a read of a finished task does not count, and the
    registration's own end (`ttl_s`) is never moved.
  - Consent with an end (CWE-613, NIST AC-12): registering again asks for exactly the time left of the offer the
    owner made (`--offer-s`, at most 8 hours), and with less than a minute left the provider stops instead. The
    provider also ends the offer by its own clock, between two tasks, so the end does not depend on a gateway that
    can be reached. `p2phands serve` removes its registration on a stop signal as on Ctrl-C, so a body its owner
    stopped leaves the directory at once.
  - A watch read waits for its answer for a bounded time (the time between two reads, 2 s to 10 s). A gateway that
    accepts the read and says nothing held a paused task for the HTTP client's 40 s before; now the lease check
    ends it within the bound (`TestWatchSilentGatewayCannotHoldAPause`: 2.1 s with the bound, 40 s without).
  - A provider that was refused a step is never reported as `done`, whatever its executor returns (CWE-636).
  - One lock for the session (CWE-362); one read per interval and task, never more often than every 100 ms, and at
    most one registration a second after a drop (CWE-400).
- **Not covered:** a step in flight is not interrupted by a cancel or a lapsed lease; the executor is told at its
  next gate call, as before. The lease compares the gateway's heartbeat times with the provider's clock, so clocks
  that differ shorten or lengthen a lease by that difference. The owner's key reading a running task from another
  program keeps a dead provider registered until the task's scope ends (30 minutes at most).
- **Verification:** `go test -count=1 ./internal/gateway` (whole gateway package) and
  `go test -race -count=1 ./embodiedhands ./embodiedscope ./embodiedpack ./embodiedwitness ./embodiedbody ./cmd/p2phands`.
  With the gateway's sign-of-life line switched off `TestHandsE2ELongStep` and `TestHandsE2ELongPause` fail with
  `provider_gone`; with the watch's renewal switched off they fail with `lease_lapsed` and `TestHandsE2EPauseEnds`
  waits out the whole pause budget: the two faults of the PC check, reproduced. `go vet` for Linux and Windows.
  `bash scripts/embodied_hands_long_smoke.sh` runs the real gateway and `p2phands`: a 100 s task with a 10 s lease
  ends `done`, a 25 s pause resumes, a silent requester ends a paused task after 18 s, the provider registers
  again after a gateway restart, a 60 s offer ends by itself, and every stopped provider is gone from the directory.
  Runs: [2026-12-22_133139Z_embodied-long-tasks_0ab6358](../HistoryTest/runs/2026-12-22_133139Z_embodied-long-tasks_0ab6358/RUN.md) and
  [2026-12-22_133536Z_embodied-long-smoke_0ab6358](../HistoryTest/runs/2026-12-22_133536Z_embodied-long-smoke_0ab6358/RUN.md), both pass. The PC recheck (ENW-PC-5) began on 2026-12-22 with
  276a52e08: a task of 120 s, a restart of the gateway and a stop passed; the steps with a long pause need a person at the
  mouse and are still to come (added 2026-12-26).

## 2026-12-22 — Benchmark swarm checks stop the runtime they start (NBS-35, NBS-36)
- **Type:** patch (two test scripts; no product code)
- **CVE / CWE / advisory:** none; CWE-404 (improper resource shutdown)
- **Severity:** low, not scored. Loopback only: the left-over runtime listened on 127.0.0.1 with a random management token that was deleted with its scratch folder, had no STUN or rendezvous server and LAN listening off
- **Affected:** `scripts/real/nbs_swarm_relay_e2e.sh`, `scripts/real/nbs_swarm_work_e2e.sh`
- **What changed:** the runtime is started as a plain background command with its settings in front, not through the helper function `run_rt`. A function sent to the background runs in a subshell, so `$!` was the subshell and `kill` never reached the runtime
- **Why it is secure now:** a check leaves no server behind, so nothing with sharing switched on keeps running on a developer's or the owner's computer after a test (CWE-404; NIST CM-7 least functionality). The scripts still give the runtime its own `HOME` and settings file
- **Residual risk:** runtimes left by earlier runs of these two scripts must be stopped by hand once (`pgrep -af "nexus-runtime serve"` shows them with a `--models-dir` under the temporary folder); a script killed with SIGKILL can't clean up
- **Verification:** both checks pass and the list of `nexus-runtime serve` processes is the same before and after: [2026-12-22_133119Z_bench_db2b6cc](../HistoryTest/runs/2026-12-22_133119Z_bench_db2b6cc/RUN.md) (relay) and [2026-12-22_133134Z_bench_db2b6cc](../HistoryTest/runs/2026-12-22_133134Z_bench_db2b6cc/RUN.md) (swarm-work, real model)

## 2026-12-22 — Visual Lab: numbers come from a checked model, reader input is cleaned, bad models fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none (no CVE). CWE-20, CWE-22, CWE-79, CWE-116, CWE-209, CWE-400, CWE-754, CWE-829
- **Severity:** not scored. No exploitable flaw was found. 54 lab pages carried a `verified` badge with no test evidence behind it, and the generic lab engines showed numbers that came from no measurement and no code, which misled readers
- **Affected:** `site/assets/lab/studio-model.js`, `site/assets/lab/scenes/_structure_studio.js`, `site/assets/lab/scenes-gemini/_chart_studio.js`, `site/assets/lab/specs/`, `site/tools/labs.mjs`, `site/tools/lab-pages.mjs`, `site/tools/check-labs.mjs`, `site/tools/check.mjs`, `site/tools/build.mjs`, `site/assets/lab/boot.js`, 54 pages under `site/content/lab/`. No package was added or changed, so no CVE lookup was needed
- **What changed:** a lab can now be one spec file with a model taken from the cited source code. Slider values are clamped to the slider's range and snapped to its step before the model sees them. Model output is type checked and cut to fixed limits. A model that throws or returns a wrong shape gives one fixed message with no error text. The checker refuses a spec that cites a path outside the repository, a file or name that does not exist, a wrong hand-worked example, a slider or case that changes nothing, or a spec that imports anything or names page, network, clock or random-number APIs. The command's `--only` value must be a plain lab id. The page file of such a lab is generated: a line break or control character in a title or summary is refused, the heading is escaped for Markdown, HTML and TeX, and the page body is built as escaped HTML. The unsupported `verified` badges were removed
- **Why it is secure now:** input validation at the one place reader input enters a model (CWE-20, NIST SI-10, ASVS V5.1); text-only output in the lab and escaped output on the page, under the site's same-origin script policy (CWE-79, CWE-116); confined, size-limited reads of cited files (CWE-22, CWE-400); fail closed without error detail (CWE-754, CWE-209); allow-listed lab ids and generated scene and page files compared byte for byte (CWE-829, SSDF PW.7). The purity check on specs is a lint, not a sandbox: specs stay reviewed repository code
- **Accepted risk:** 57 labs still run on the old engines until they are converted or removed; their pages no longer claim to be verified. A model is translated by hand, so a changed constant in the source is not detected automatically
- **Verification:** `node --test site/tools/labs.test.mjs site/tools/lab-pages.test.mjs site/tools/site-live.test.mjs` (29 pass, 0 fail), `node site/tools/check-labs.mjs` (1 lab with a spec, 57 on an old engine, 0 problems), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site p2p` (0 problems), `scripts/test_build_docs_bundle.py` (11 pass), gitleaks on the staged change and on the run folder (no leaks). Both views of the lab were opened in a headless browser at 1440 and 390 pixels wide: 4 steps each, no console errors, no overlapping labels, no sideways scrolling. Run folder: `HistoryTest/runs/2026-12-22_130850Z_site_13be9d2`
## 2026-12-22 — Fleet log keeper on the node: verify before store, no rollback, removals first (SHP-N1)
- **Type:** hardening (new commands `p2pnode --fleet-op devices|keep|serve`; `sync` changed) and patch (lost update in the log file)
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-294, CWE-362, CWE-367, CWE-732, CWE-59, CWE-636, CWE-668, CWE-350, CWE-306, CWE-208, CWE-20, CWE-400, CWE-770, CWE-117, CWE-532
- **Severity:** not scored. No new modules and both `go.mod` files unchanged (`golang.org/x/sys` was already a
  dependency of the node module), so no CVE lookup of new packages was needed; `govulncheck` v1.9.0 result is in the run below.
- **Affected:** `P2P-AI-Nodes/Go/internal/fleet/keeper.go`, `keeper_unix.go`, `keeper_windows.go`, `file.go`,
  `internal/node/fleet_keep.go`, `fleet_peer.go`, `fleet_sign.go`, `cmd/p2pnode/fleet.go`;
  `P2P-AI-Gateways/Go/internal/gateway/fleet_log.go`; `internal/fleet/fleet.go` in both modules (`RemovalOps`).
- **What changed:** a node now keeps its fleet's log itself. Every op a carrier offers is verified with the existing
  rules before it is stored; the file only gains ops, so an older, shorter, empty or swapped answer cannot roll it
  back; removals are fetched and stored first and are kept even when the rest of the same answer is refused; a
  forged, renumbered, cut, oversized or foreign answer is refused with one fixed word and an audit line; a refused
  carrier is sent removals only. The log file must be this user's own regular 0600 file and is changed only under an
  OS file lock (before this, two commands writing it at once could lose one command's ops, including a removal). A
  machine can carry its own copy for another machine on a loopback listener behind a shared token; a `POST` there
  passes the same verification, so the token gives no power over the log. The gateway's `GET /v1/fleet/log` now
  refuses unknown queries and answers `?removes=1`.
- **Why it is secure now:** a carrier (gateway, relay, another machine) can only delay: it holds no member key, so it
  cannot make an op that verifies (CWE-347), cannot reorder or splice (signed `seq` and `prev`, CWE-345), cannot make
  the device forget (add-only file, CWE-294) and cannot hide a removal it delivers behind forged data (removals
  first, NIST AC-2(3)). Unattended keepers never take a first fleet on trust (CWE-636). Audit lines are built from
  fixed words, ids and counts (NIST AU-2, AU-3, CWE-117).
- **Residual risk:** a carrier that withholds a removal cannot be told from one that has not heard of it (use more
  than one carrier); trust on first use remains for a `sync` by hand with no copy and no `--fleet-id` (it says so);
  whoever can delete the log file makes the machine forget until the next sync (keep `--fleet-id` in the service's
  command line); any member key can still remove any member and decide `add`/`label` with a longer branch (the
  library's rules, unchanged); the Windows file lock and file checks compile but were not run on Windows; `serve`
  through a real relay port forward was not run end to end.
- **Verification:** `HistoryTest/runs/2026-12-22_120832Z_fleet_995160a` (full replay: fail, one `internal/reach` test this change does not touch hit a port clash; node module 36 of 37 packages, gateway 23 of 23, `govulncheck` clean, SAST gate 0 new, real-binary check ok) and `HistoryTest/runs/2026-12-22_122608Z_fleet_995160a` (that test 20 times and the whole node module again: pass, 37 of 37); after the rebase onto main `HistoryTest/runs/2026-12-22_123639Z_fleet_60d51cc` (full replay: fail, one `internal/lab` test this change does not touch found a `gitleaks` binary on `PATH`; everything else passed) and `HistoryTest/runs/2026-12-22_125058Z_fleet_60d51cc` (node module again: pass, 37 of 37). No single full replay ended green. Windows not tested. Formal compliance needs an assessment.
## 2026-12-22 — Public site: deployments only for site changes (branch `site-live`), new workflow with a write token
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-400 (deployment allowance used up by unrelated pushes), CWE-829 and CWE-78 (what may run with a write token), CWE-20 and CWE-22 (shape of the two inputs), CWE-345 (no rewrite of the published branch).
- **Severity:** not scored. Availability only: on 2026-12-22 Vercel refused new deployments of the site ("Deployment rate limited"), so a fix could not have been published. Nothing was exposed.
- **Affected:** `site/vercel.json`, `.github/workflows/site-live.yml` (new), `site/tools/site-live.test.mjs` (new), `docs/configuration/site-vercel.md`, `docs/configuration/site-live-workflow.md` (new). No new third-party dependency and no action is used, so no CVE lookup was needed; the `gh` command comes with GitHub's runner image.
- **What changed:** Vercel no longer deploys `main`. A workflow moves the branch `site-live` forward to a commit of `main` only when that push changed a file under `site/`, and Vercel deploys that branch. `ignoreCommand` is removed.
- **Why it is secure now:** a deployment is created only for a site change, so other work cannot use up the allowance (NIST SC-5). The workflow grants nothing at the top level and `contents: write` to one job (NIST AC-6); it has no checkout and no third-party action, so no repository or outside code runs with the token (SLSA, NIST SP 800-161); its two inputs come from GitHub, are passed through `env` and are pattern-checked; the branch update is refused unless it is a fast-forward (NIST CM-3).
- **Correction:** the entry of the same day ("fewer deployments") listed as an accepted risk that it was not documented whether a skipped deployment counts toward the limit. It is documented by Vercel and it counts. That is why the first rule was not enough.
- **Accepted risk:** the workflow token can write repository contents for the length of one short job. The Vercel project's Production Branch is a dashboard setting outside the repository; until it is `site-live`, new deployments are previews.
- **Verification:** `node --test site/tools/site-live.test.mjs` (8 pass, 0 fail), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site p2p` (0 problems). The workflow itself first runs when this change reaches `main`. Run folder: `HistoryTest/runs/2026-12-22_121940Z_site_c0c3180`.
## 2026-12-22 — Remote hands: a receipt is taken at the report, not at the proof (ENW-27)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-294, CWE-345, CWE-770
- **Severity:** not scored. No CVE; a weakness in our own rule, listed until now as a known limit in
  `docs/features/embodied-trust.md`. Go standard library only, so no dependency lookup was needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_hands.go` (`handsReport`), `embodied_trust.go`
  (`handsLogged`, `forgetReceipts`), `P2P-AI-Nodes/Go/embodiedhands/embodiedhands.go` (`reportR`). Only gateways with
  `GATEWAY_EMBODIED_HANDS=on`.
- **What changed:** the first done report that names a receipt digest keeps it; a later done report with the same
  digest is refused with 409 `receipt_reused`. Before, a digest was only taken when it was proven in the receipt log,
  so a node that read a digest from the public log could report and prove it first and block the node that did the
  work. The provider helper closes a refused task as `stopped` / `receipt_reused` without the digest. A proof for a
  task whose outcome has left the bounded book no longer re-enters the receipt table (a slow, unbounded growth).
- **Why it is secure now:** a provider reports to the gateway before its receipt is public, so the digest is already
  taken when anyone else can read it (replay of another node's receipt, CWE-294). The rule and its moment are the
  same as in NXDB's reputation book, and one shared vector checks both (CWE-345: two readers that disagree could be
  played against each other). The receipt table stays bounded with the book (CWE-770).
- **Not covered:** a provider that publishes its receipt before it reports can still be blocked. A receipt is free
  again when its outcome leaves the newest 512 outcomes of its node. A provider with a running task can learn
  whether a digest is taken.
- **Verification:** `go test -count=1 ./internal/gateway` (whole gateway package, with `TestNXDBReputationVector`,
  `TestTrustReceiptCountsOnce`, `TestTrustLateProofAfterEviction`, `TestHandsE2EReceiptCountsOnce`) and
  `go test -race -count=1 ./embodiedhands ./embodiedpack ./cmd/p2phands`; with the report rule switched off the
  first, second and fourth of those tests fail. gosec 2.30.0 on both Go modules through `scripts/sast_gate.py`: no
  new high-severity finding. Run: [2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7](../HistoryTest/runs/2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7/RUN.md) (pass, 4 packages, gateway 181 s).

## 2026-12-22 — Secret scan: public test keys of the NXDB reputation vector (ENW-27)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none
- **Severity:** none. Scanner false positive.
- **Affected:** `.gitleaksignore`, `P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-reputation-vector.json`
- **What changed:** nineteen lines added to `.gitleaksignore`, one per flagged line of the vector. Each is a
  `node_key` or `log_key` value: a public Ed25519 key of a throwaway test identity. The file holds public keys,
  digests and signatures only.
- **Why it is secure now:** each entry names one file, one rule and one line, so anything else added to the file or
  the folder is still reported. Table row in `docs/files/gitleaks-config.md`.
- **Verification:** `gitleaks detect --no-git --source P2P-AI-Nodes/Go/embodiedpack/testdata` reported 19 findings
  before and none after (2026-12-22, gitleaks 8.30.1).

## 2026-12-22 — Public site: one validated list of sister sites, a public allow-list for repository links, fewer deployments
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-200 (links to non-public repositories), CWE-601 and CWE-918 (hosts on a fixed allow-list; the live check follows no redirect), CWE-183 (allow-list instead of deny-list), CWE-20 (strict manifest validation), CWE-79 (values escaped on output), CWE-400 (deployment allowance, request caps).
- **Severity:** not scored. No known exploit.
- **Affected:** `site/tools/{ecosystem.mjs,ecosystem.json,check-ecosystem.mjs,check.mjs,build.mjs,lib/shell.mjs}`, `site/vercel.json`, `site/assets/{site.css,lab/core.js}`, the generated pages. No new third-party dependencies, so no CVE lookup was needed.
- **What changed:** every link between the NEXUS sites is written from `site/tools/ecosystem.json`, which is validated before use (https only, host on a fixed list, repository on a public allow-list, relative paths without `..`, unknown keys refused, 64 KB cap). `check.mjs` now fails on a link to a page a sister site does not promise and on a link to any repository of the project account that is not on the allow-list. `vercel.json` deploys only `main` and `site-preview/...` branches and skips deployments that change nothing under `site/`.
- **Why it is secure now:** repository links are denied by default (NIST AC-3); the manifest is the single checked input for cross-site links (NIST SI-10); unfinished work branches no longer get a public preview copy and cannot use up the deployment allowance that a security fix would need (NIST SC-5). No control was removed: the Content-Security-Policy and the other headers are unchanged.
- **Accepted risk:** the three shared files are copies in four repositories and can drift; the command page gives the checksum comparison. Whether a deployment skipped by `ignoreCommand` counts toward Vercel's daily limit is not documented; the branch rule does not depend on it.
- **Verification:** `node site/tools/build.mjs` (656 pages), `node site/tools/check.mjs` (no problems), `node site/tools/check-ecosystem.mjs --site p2p` (0 problems); labs opened in headless Chromium at 1366 and 390 pixels wide.
## 2026-12-22 — Benchmark jobs taken from the peer network: only an admitted, deterministic winner runs (NBS-36)
- **Type:** hardening (new opt-in command `p2pbench swarm-work`; nothing changes unless it is started)
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-290, CWE-362, CWE-367, CWE-459, CWE-78, CWE-522, CWE-532, CWE-918, CWE-770, CWE-250
- **Severity:** not scored. No new modules and `go.mod` unchanged, so no CVE lookup of new packages was needed.
- **Affected:** `P2P-AI-Nodes/Go/internal/benchprov/swarmwork.go`, `cmd/p2pbench/swarm.go`, `sharepkg/benchqueue.go`, `sharepkg/sharepkg.go`, `sharepkg/benchhost.go`
- **What changed:** a provider can take benchmark jobs from the peer network without a gateway. Every job, witness, claim and result is verified again at the provider. A job is run only by the admitted provider with the lowest claim rank (SHA-256 over a fixed label, job, shard, role and key), decided after a settle time; the submitter's key can neither win nor witness its own job; a claim counts only when its signer is the provider it names. The result must carry the provider's key, the job's model content id and benchmark, and the model file is hashed before and after the run. The workspace is deleted on every path. The command refuses root, reads the token from an owner-only file and talks only to a literal loopback address.
- **Why it is secure now:** without a gateway there is no central party to assign work, so the rule itself must stop key minting (required admitted list, CWE-345), forged records (signature checks, CWE-347, NIST SC-13), double runs (one deterministic winner, run inside the claim, CWE-362) and a score for the wrong model (CWE-367). The Go rule and the Rust rule read the same 14 winner cases.
- **Residual risk:** results are only as trustworthy as their signers, so readers must choose whose keys they trust; the verification re-run role is not taken by this command yet; clocks more than 5 minutes apart make records unusable; not run on Windows, macOS or across two networks.
- **Verification:** `go test ./...` in the node module and `-race` on `sharepkg`, `internal/benchprov`, `cmd/p2pbench` (pass), `HistoryTest/runs/2026-12-22_112518Z_bench_34acd94`; `scripts/real/nbs_swarm_work_e2e.sh` with a real nexus-runtime, a real model and the real `nexus-bench` as the checker (pass), `HistoryTest/runs/2026-12-22_112642Z_bench_34acd94`. Formal compliance needs an assessment.
## 2026-12-22 — Main restored after a squash merge undid four commits (process fault, no vulnerability found)
- **Type:** patch (restore of removed code and records) and a process change
- **CVE / CWE / advisory:** none
- **Severity:** not scored. No secret was exposed. From `fdc456a85` until this change, main lacked the NBS-36 code (`p2pbench swarm-work` and its claim rules), its tests, its docs and its entry in this log; nothing else was weakened.
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2pbench/{main.go,swarm.go,swarm_test.go}`, `P2P-AI-Nodes/Go/internal/benchprov/swarmwork{,_test}.go`, `P2P-AI-Nodes/Go/sharepkg/{sharepkg.go,benchhost.go,benchqueue.go,benchqueue_test.go,testdata/bench-claim-vectors.json}`, `scripts/real/nbs_swarm_work_e2e.sh`, eight docs pages, two archived bench runs.
- **What changed:** the squash commit of #761 was made from a tree four commits behind main, so it reverted `c0a17345e`, `9e0590d26`, `4de818ee2` and `7a1f6fa22`. A forward commit puts 30 files back as exact copies of the tree before the squash and adds the removed entries back to `CHANGELOG.md` and this file. No history was rewritten.
- **Why it is secure now:** main again holds the NBS-36 controls exactly as they were reviewed and merged (see the NBS-36 entry below). The repaired tree was compared with the tree before the squash: it differs only by the 37 files #761 meant to change and by what was merged later, and no line was removed from a shared file (NIST SP 800-53 CM-3, SI-7).
- **Residual risk:** test runs recorded on main between the two commits were measured without NBS-36. The end-to-end check against a real runtime is re-run by the benchmark thread.
- **Verification:** Go 1.27.5: `go test` of `sharepkg`, `internal/benchprov`, `cmd/p2pbench` and `GOOS=windows go vet` pass ([run](../HistoryTest/runs/2026-12-22_115725Z_node-go_42c5c3b/RUN.md)); gofmt, vet, build and race tests of the whole node module: 36 of 37 packages, the last one passes in CI conditions ([run](../HistoryTest/runs/2026-12-22_115858Z_node-go_42c5c3b/RUN.md), [re-run](../HistoryTest/runs/2026-12-22_120141Z_node-go_42c5c3b/RUN.md)); `history_test.py verify` of both restored bench runs; SAST gate (Bandit 1.9.4, gosec 2.30.0, Semgrep 1.184.0) with no new finding (not archived); full-history `gitleaks git`: no leaks ([run](../HistoryTest/runs/2026-12-22_120623Z_security-scan_42c5c3b/RUN.md)).

## 2026-12-22 — Distillation gate: row-by-row answer counts are checked in whole numbers (DST-14, Go reader)
- **Type:** hardening (rule change in a library function that no shipped program calls yet)
- **CVE / CWE / advisory:** none; CWE-345, CWE-190, CWE-20
- **Severity:** n/a. Go standard library only (`math/big`), so no CVE lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/sharepkg/distilrecord.go`, `testdata/distil-result-paired.json`
- **What changed:** a result or check may carry `wins` and `losses`, the same held-out questions compared before and after a
  lesson. The gate then fails when the lost answers are more than chance explains, instead of on any lower total.
- **Why it is secure now:** the rule uses whole numbers only, so this reader and the Rust reader decide alike on every
  record; counts that do not add up to the totals, only one of the two counts, unknown fields and counts beyond 32 bits are
  refused (`bad_answers`); nobody can sign "kept" over clearly worse answers (`gate_not_passed`).
- **Not covered:** a small loss of accuracy that chance could explain passes the gate by design. With few checked answers
  that is a wide margin; the record shows the counts, so a reader can ask for more.
- **Verification:** `go test -race -count=1 ./sharepkg/` passes, with the seven records signed by the Rust writer, nine
  rule cases and thirteen cases of the whole-number rule (the exact tie 337 against 288, and the largest counts): [2026-12-22_112248Z_node_eb40b4d](../HistoryTest/runs/2026-12-22_112248Z_node_eb40b4d/RUN.md). Whole module: [2026-12-22_114239Z_node_26bb01c](../HistoryTest/runs/2026-12-22_114239Z_node_26bb01c/RUN.md)

## 2026-12-22 — Benchmark jobs taken from the peer network: only an admitted, deterministic winner runs (NBS-36)
- **Type:** hardening (new opt-in command `p2pbench swarm-work`; nothing changes unless it is started)
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-290, CWE-362, CWE-367, CWE-459, CWE-78, CWE-522, CWE-532, CWE-918, CWE-770, CWE-250
- **Severity:** not scored. No new modules and `go.mod` unchanged, so no CVE lookup of new packages was needed.
- **Affected:** `P2P-AI-Nodes/Go/internal/benchprov/swarmwork.go`, `cmd/p2pbench/swarm.go`, `sharepkg/benchqueue.go`, `sharepkg/sharepkg.go`, `sharepkg/benchhost.go`
- **What changed:** a provider can take benchmark jobs from the peer network without a gateway. Every job, witness, claim and result is verified again at the provider. A job is run only by the admitted provider with the lowest claim rank (SHA-256 over a fixed label, job, shard, role and key), decided after a settle time; the submitter's key can neither win nor witness its own job; a claim counts only when its signer is the provider it names. The result must carry the provider's key, the job's model content id and benchmark, and the model file is hashed before and after the run. The workspace is deleted on every path. The command refuses root, reads the token from an owner-only file and talks only to a literal loopback address.
- **Why it is secure now:** without a gateway there is no central party to assign work, so the rule itself must stop key minting (required admitted list, CWE-345), forged records (signature checks, CWE-347, NIST SC-13), double runs (one deterministic winner, run inside the claim, CWE-362) and a score for the wrong model (CWE-367). The Go rule and the Rust rule read the same 14 winner cases.
- **Residual risk:** results are only as trustworthy as their signers, so readers must choose whose keys they trust; the verification re-run role is not taken by this command yet; clocks more than 5 minutes apart make records unusable; not run on Windows, macOS or across two networks.
- **Verification:** `go test ./...` in the node module and `-race` on `sharepkg`, `internal/benchprov`, `cmd/p2pbench` (pass), `HistoryTest/runs/2026-12-22_112518Z_bench_34acd94`; `scripts/real/nbs_swarm_work_e2e.sh` with a real nexus-runtime, a real model and the real `nexus-bench` as the checker (pass), `HistoryTest/runs/2026-12-22_112642Z_bench_34acd94`. Formal compliance needs an assessment.
## 2026-12-22 — Port forward client: one pinned-TLS configuration, checked byte counters (SHP-N15 follow-up)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-295, CWE-190 (gosec G402 x1, G115 x2)
- **Severity:** not scored. The earlier code did verify the serving agent's key on every handshake, so no known
  exploitable flaw; the findings were new high-severity scanner findings that fail the `sast` gate.
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/portforward.go` as pushed with SHP-N15 earlier the same day.
- **What changed:** the forward client no longer has its own `InsecureSkipVerify` block. It uses `relayTLS` with a
  public-key pin computed from the serving agent's Ed25519 key (the package's existing, reviewed pinning code), raises
  the minimum to TLS 1.3, and then compares the raw key and the protocol name again. Byte counts from the copy loop go
  through `byteCount`, which turns a negative value into 0 instead of a huge number.
- **Why it is secure now:** one pinning implementation in the package instead of two (NIST SC-8, SC-23, CWE-295);
  integer conversion is range-checked (CWE-190). Nothing was added to `.sast-baseline.json`.
- **Process note:** the SHP-N15 replays did not include the `sast` job. The replay for this change does (Bandit 1.9.4,
  gosec v2.30.0, Semgrep 1.184.0, then `scripts/sast_gate.py`).
- **Verification:** [2026-12-22_110013Z_gateway_8f152d6](../HistoryTest/runs/2026-12-22_110013Z_gateway_8f152d6/RUN.md) (60 Go packages passed, 0 failed, 14 without tests; `govulncheck`: no vulnerabilities found; SAST gate: 0 new findings; 14 of 14 real-binary port forward checks). Windows not tested.

## 2026-12-22 — Fleet dispatch answers only a live member's signed ask (SHP-N6 slice)
- **Type:** hardening (new read-only route, off unless `GATEWAY_FLEET_LOG` is on)
- **CVE / CWE / advisory:** none; CWE-285, CWE-639, CWE-200, CWE-203, CWE-294, CWE-347, CWE-613, CWE-20, CWE-770,
  CWE-400, CWE-117
- **Severity:** not scored. No new modules and `go.mod` unchanged, so no CVE lookup of new packages was needed;
  `govulncheck` ran over the gateway module (see the run).
- **Affected:** `P2P-AI-Gateways/Go/internal/fleet/ask.go`, `internal/gateway/fleet_dispatch.go` (new);
  `internal/gateway/fleet_log.go` (route added).
- **What changed:** `POST /v1/fleet/dispatch` ranks the machines of the caller's fleet for a job. The API key selects
  the fleet log, and the ask must also be signed by a device that is a live member of that log and name its fleet id.
  Asks are valid for 2 minutes and once per nonce. Candidates are taken from the caller's member list only.
- **Why it is secure now:** a key alone or a device key alone gets nothing (NIST AC-3); removed devices and locked
  fleets are refused with the same answer as strangers (NIST AC-2(3), CWE-203); machines of other fleets and other
  nodes of the gateway are never read into the answer (NIST AC-4); input is allow-listed and size-capped and errors
  carry fixed codes (NIST SI-10); the route is rate limited and its nonce table is bounded and fails closed (NIST SC-5).
- **Not covered:** the nonce table is per process, so with several replicas one ask could be answered once per replica
  within its window (read-only data of the member's own fleet); hardware and fit values are the nodes' own claims;
  Ed25519 here is not a FIPS-validated module and not post-quantum; Windows is not tested. See
  [features/fleet-dispatch.md section 6](features/fleet-dispatch.md#6-limitations-and-known-risks).
- **Verification:** [2026-12-22_110013Z_gateway_8f152d6](../HistoryTest/runs/2026-12-22_110013Z_gateway_8f152d6/RUN.md) (60 Go packages passed, 0 failed, 14 without tests; `govulncheck`: no vulnerabilities found; SAST gate: 0 new findings; 14 of 14 real-binary port forward checks). Windows not tested.
- **Verification:** run linked in the following commit.
## 2026-12-22 — Remote hands pause keeps every check (ENW-31 yield and resume)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-636 (fail closed), CWE-400, CWE-20
- **Severity:** not scored (new opt-in feature, no known flaw fixed)
- **Affected:** `P2P-AI-Nodes/Go/embodiedhands/embodiedhands.go`, `P2P-AI-Nodes/Go/cmd/p2phands/main.go`
- **What changed:** a running task can pause while the machine's person is there (`YieldWait`, `--yield-wait-s`) and resume afterwards instead of stopping.
- **Why it is secure now:** nothing is done and no network call is made while paused; the step in hand is not admitted, the executor is told to re-read the screen (`resync`), and the next gate call runs every check again (task status, dead-man lease, revocation list, scope and step budget), so a pause cannot extend what the requester signed (NIST AC-3, AC-12). The pause is bounded (10 min library cap, 600 s flag cap) and the flag is range-checked. An executor that ignores `resync` stops. Residual risk: the provider cannot verify that an executor really re-read the screen.
- **Verification:** `go test -race ./cmd/p2phands ./embodiedhands` and `go test -run HandsE2E ./internal/gateway` pass, including cancel-during-pause; HistoryTest run `HistoryTest/runs/2026-12-22_111553Z_embodied-yield-resume_9e09de8`.

## 2026-12-22 — Scanner findings on main reviewed: one fixed-argument process call, two test values that are not secrets
- **Type:** accepted risk (three reviewed scanner entries; no code change)
- **CVE / CWE / advisory:** none. CWE-78 and CWE-426 (process call), CWE-798 (what the secret scan looks for).
- **Severity:** not scored. No credential was exposed.
- **Affected:** `.sast-baseline.json`, `.gitleaksignore`; findings in `P2P-AI-Nodes/Go/internal/benchprov/stop_windows.go:23`, `P2P-AI-Gateways/Go/internal/gateway/pay_quotes_test.go:25`, `P2P-AI-Nodes/Go/cmd/p2pnode/fleet_test.go:24`.
- **What changed:** one baseline entry for Semgrep `dangerous-exec-command`, and four exact gitleaks fingerprints (commit, file, rule, line). No path or value wildcard was added.
- **Why it is secure now:** the process call runs `taskkill.exe` by its full path in the Windows system folder with fixed flags and the numeric id of the process the code itself started, so no outside text reaches the command line and `PATH` is not searched. `testEVMToken` is the public USDC contract address on Base, already accepted for an earlier commit. `fleetTestKey` is a made-up literal sent only to the test's own local server. The two `key` values in `sharepkg/testdata/bench-queue-vectors.json` (four fingerprints in all) are the signers' public Ed25519 keys. All were read in the source before being listed; neither is a credential, so nothing needs revoking. An edit of any of the three lines makes the finding new again.
- **Residual risk:** the Windows process-stop path has not been run on Windows (noted in the file header and `docs/commands/p2pbench.md`).
- **Verification:** full-history `gitleaks git --config .gitleaks.toml` (2,906+ commits) and `scripts/sast_gate.py check` with Bandit 1.9.4, gosec 2.30.0 and Semgrep 1.184.0; secret scan clean, SAST gate left with the two `filecid.go` findings of other work; run `HistoryTest/runs/2026-12-22_102856Z_security-scan_8a2c70a`. Formal compliance needs an assessment.
## 2026-12-22 — Archived test runs: key ids flagged by the secret scan; recorder now stops them before a commit
- **Type:** hardening (recorder), plus accepted risk (sixteen reviewed scanner entries)
- **CVE / CWE / advisory:** none. CWE-532, CWE-200 (what the recorder guards), CWE-798 (what the scan looks for), CWE-1333 (bounded pattern).
- **Severity:** not scored. No credential was exposed: every flagged value is `reach.GatewayIDOf(pub)`, 20 bytes of SHA-256 of a public Ed25519 key that the test made for itself.
- **Affected:** `scripts/history_test.py`, `scripts/test_history_test.py`, `.gitleaksignore`; findings in `HistoryTest/runs/2026-12-22_100151Z_reach_11c69fb`, `2026-12-22_101544Z_reach_164e880` `2026-12-22_102502Z_reach_5f03266` and `2026-12-22_110013Z_gateway_8f152d6` (`logs/output.log`).
- **What changed:** sixteen exact fingerprints (commit, file, rule, line), no wildcard. The recorder blanks key-like `NAME=value` pairs with the same words, length and entropy threshold as gitleaks `generic-api-key`, and, when gitleaks is installed, scans each packed run with the repository settings and refuses it on any finding. No option skips the gate.
- **Why it is secure now:** a value the full-history scan would report can no longer enter the append-only archive through the recorder on a machine with gitleaks, and the common case is blanked even without it (NIST SP 800-53 AU-9, SI-12; SSDF PW.7). The refusal message names places, never values (CWE-209).
- **Residual risk:** on a machine without gitleaks only the built-in rules run, and they follow one gitleaks rule, not all of them. A run folder written by hand, without the recorder, is not checked until CI. The older, hand-reviewed findings stay in the history.
- **Verification:** `python3 -I scripts/test_history_test.py` 24 passed ([run](../HistoryTest/runs/2026-12-22_112812Z_history-test_34acd94/RUN.md)); `gitleaks git --config .gitleaks.toml` over the full history: 12 leaks before, none after; a fourth run with 4 more arrived with a merge of main and was added, see the second scan run ([run](../HistoryTest/runs/2026-12-22_112829Z_security-scan_34acd94/RUN.md)); two of the three old logs passed through the new redaction scan clean with gitleaks 8.30.1 (8 findings before; not archived).

## 2026-12-22 — Port forwarding that can only reach listed loopback ports (SHP-N15)
- **Type:** hardening (new opt-in feature, off unless `p2preach serve --port-forward-ports` lists a port)
- **CVE / CWE / advisory:** none; CWE-918, CWE-441, CWE-668, CWE-306, CWE-287, CWE-295, CWE-639, CWE-613, CWE-770, CWE-400,
  CWE-20, CWE-117, CWE-532, CWE-732, CWE-59
- **Severity:** not scored. No new modules and `go.mod` unchanged, so no CVE lookup of new packages was needed;
  `govulncheck` v1.9.0 ran over both Go modules (see the run).
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/portforward.go`, `portforwardadmin.go` (new); `cmd/p2preach/forwardcmds.go`
  (new), `relaycmds.go`, `main.go`.
- **What changed:** a device can ask a serving agent for a forward to a port. The request holds a port number only; the
  agent connects to its own loopback, and only for ports and device keys its operator listed. The two agents run TLS 1.3
  with both Ed25519 keys inside the tunnel. The device's listener accepts loopback addresses only. Forwards are listed
  with the opener's key id and time, can be closed, end when the key leaves the list, and are capped in number,
  connections and idle time. Every decision is logged in fixed words.
- **Why it is secure now:** a forward can't be pointed at another host (no host in the protocol, NIST AC-4), nothing is
  exposed that the operator did not list (NIST CM-7, AC-3), a relay sees ciphertext only (NIST SC-8), and the operator
  can see and end every forward (NIST AU-2, AC-2(3)).
- **Not covered:** caps are global, not per device; local processes on either machine can reach the loopback listeners;
  the admin socket's directory check is POSIX only and Windows is not tested; a listed port reaches whatever program
  listens there. See [features/reach-port-forward.md section 6](features/reach-port-forward.md#6-limitations-and-known-risks).
- **Verification:** [2026-12-22_100151Z_reach_11c69fb](../HistoryTest/runs/2026-12-22_100151Z_reach_11c69fb/RUN.md) (60 Go packages passed, 0 failed; 14 of 14 real-binary checks; `govulncheck`: no vulnerabilities found). Windows not tested.
## 2026-12-22 — Jobs from the peer network: deny by default, own clock, verified (NBS-35 job side)
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none; CWE-285, CWE-345, CWE-347, CWE-20, CWE-294, CWE-400
- **Severity:** not scored. No new third-party dependencies, so no CVE lookup was needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/bench_swarm_jobs.go` (new), `bench_swarm_relay.go`,
  `nexus_fabric_config.go`; `P2P-AI-Nodes/Go/sharepkg/benchqueue.go` (new), `sharepkg.go`
- **What changed:** a gateway can sign witness records for jobs that travel between peers and queue jobs of allowed
  submitter keys. A job is used only when it hashes to its listed id and passes every field rule and the signature
  check; `accept` needs a key list and a model listed on this hub; the order time is the gateway's own sighting; old
  and future-dated jobs are ignored; a lasting key is required.
- **Why it is secure now:** NIST AC-3 (deny by default), SI-7 (integrity before use), SC-5 (bounded work per round).
- **Accepted risk:** a witness says only when this gateway saw a job. An allowed key can use the providers up to the
  queue's cap per key.
- **Verification:** [2026-12-22_101735Z_bench_27170f2](../HistoryTest/runs/2026-12-22_101735Z_bench_27170f2/RUN.md), [2026-12-22_101743Z_bench_27170f2](../HistoryTest/runs/2026-12-22_101743Z_bench_27170f2/RUN.md)

## 2026-12-22 — Benchmark swarm relay stays on the machine and stores only verified records (NBS-35/36)
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none; CWE-918, CWE-347, CWE-345, CWE-400, CWE-522, CWE-117, CWE-59, CWE-250
- **Severity:** not scored. No new third-party dependencies, so no CVE lookup was needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/bench_swarm_relay.go` (new), `bench_federation.go`,
  `bench_queue.go`, `nexus_fabric_config.go`, `server.go`; `P2P-AI-Nodes/Go/internal/benchprov/swarm.go` (new),
  `cmd/p2pbench/swarm.go` (new)
- **What changed:** the gateway and `p2pbench` can exchange signed benchmark result records with a nexus-runtime on
  the same machine. The address must be a literal loopback address (no proxy, no redirects); the token comes from an
  owner-only file and is never logged; an imported record is stored only when it hashes to its listed id and its
  signature verifies; pages, fetches, sizes and time are bounded; only verified records are sent.
- **Why it is secure now:** NIST SC-7 (no path to another host), SI-7 (integrity before storage), SC-5 (bounded
  resources), IA-5 (token handling).
- **Accepted risk:** an imported record is a signer's claim, not this gateway's result. Exported records are public.
- **Verification:** [2026-12-22_095813Z_bench_1290ad8](../HistoryTest/runs/2026-12-22_095813Z_bench_1290ad8/RUN.md), [2026-12-22_095819Z_bench_1290ad8](../HistoryTest/runs/2026-12-22_095819Z_bench_1290ad8/RUN.md), [2026-12-22_095918Z_bench_1290ad8](../HistoryTest/runs/2026-12-22_095918Z_bench_1290ad8/RUN.md)

## 2026-12-22 — Remote hands yield to the person at the machine (ENW-20)
- **Type:** hardening
- **CVE / CWE / advisory:** none (safety control; fail-closed handling CWE-636)
- **Severity:** not scored
- **Affected:** `P2P-AI-Nodes/Go/embodiedhands`, `cmd/p2phands`, gateway `embodied_hands.go`
- **What changed:** optional presence check before every step (no network call) and before a task starts; gateway keeps a `person_present` flag per provider from the poll (`present` accepts only 0 or 1) and refuses new submits with 409. Windows idle time comes from `GetLastInputInfo` in a system-folder-only `user32.dll` load (CWE-427); it returns a tick count, no input content (CWE-359). An unreadable idle time counts as "person here".
- **Why it is secure now:** a person using their own machine can no longer have remote steps land under their hands; the owner's access wins (NIST AC-3), and failure of the check stops remote hands instead of letting them run.
- **Verification:** `TestHandsE2EPeopleFirst` (gateway + real provider helper), `TestPresenceFrom`, `GOOS=windows go vet`; HistoryTest run linked in CHANGELOG. Windows idle reading itself: PC check ENW-PC-4 (pending).

## 2026-12-22 — Distillation and LoRA job records are checked before anything relays them (DST-10a)
- **Type:** hardening (new library function, not called by a shipped program yet)
- **CVE / CWE / advisory:** none; CWE-347, CWE-757, CWE-200, CWE-345, CWE-20, CWE-400
- **Severity:** n/a. Go standard library only, so no CVE lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/sharepkg/distilrecord.go`
- **What changed:** signature, canonical text, exact fields, chain position, licence scope, training gate and data class are
  checked in Go with vectors signed by the Rust writer.
- **Why it is secure now:** a correctly signed job that keeps its data at home is still refused, so a relay cannot leak it by
  mistake (NIST AC-4); a record cannot claim a kept adapter over numbers that fail the gate (NIST SI-7).
- **Not covered:** the function does not prove that a teacher is better. `nexus-distil audit` does, from the cited records.
- **Verification:** `go test ./sharepkg/` in `P2P-AI-Nodes/Go`. Run: [2026-12-22_084418Z_node_1a7a5fb](../HistoryTest/runs/2026-12-22_084418Z_node_1a7a5fb/RUN.md), [2026-12-22_085245Z_node_a222748](../HistoryTest/runs/2026-12-22_085245Z_node_a222748/RUN.md)

## 2026-12-22 — Peer scores are signed, bound to one node, and never skipped (NBS-45/46)
- **Type:** hardening (opt-in feature, off unless `GATEWAY_BENCH_HOSTS=on`), and a fix for leftover runner processes
- **CVE / CWE / advisory:** none; CWE-347, CWE-345, CWE-294, CWE-613, CWE-636, CWE-770, CWE-367, CWE-918, CWE-526, CWE-404
- **Severity:** not scored. No new modules, so no CVE lookup was needed.
- **Affected:** gateway `bench_hosts.go`, `server.go`; node `bench_host_cards.go`; `sharepkg/hostbundle.go`, `benchhost.go`;
  `benchprov/own.go`, `stop_unix.go`, `stop_windows.go`, `provider.go`; `cmd/p2pbench`.
- **What changed:** score cards carry a proof for one node id and one model tag; the newest known result decides; public
  nodes need a second key that agrees; a route that can't check a floor refuses the request. Refusal reasons count only
  nodes of the trust level the caller asked for. A stopped benchmark run ends its whole process group.
- **Why it is secure now:** a node can't show another node's card, an edited record or only its best run (NIST SI-7), and
  every doubt refuses the node instead of ignoring the floor (NIST SC-24).
- **Not covered:** a signature doesn't prove an honest run, and the gateway can't see which weights are behind a tag.
- **Verification:** [2026-12-22_090624Z_bench_4a1bc9a](../HistoryTest/runs/2026-12-22_090624Z_bench_4a1bc9a/RUN.md), [2026-12-22_090414Z_bench_4a1bc9a](../HistoryTest/runs/2026-12-22_090414Z_bench_4a1bc9a/RUN.md)

## 2026-12-22 — Review of 15 static-analysis findings that were already on main
- **Type:** accepted risk (reviewed, no code change)
- **CVE / CWE / advisory:** none; gosec G703 (CWE-22) x6, gosec G115 (CWE-190) x9
- **Severity:** the review found none exploitable; not scored.
- **Affected:** `cmd/p2pbench/main.go`, `cmd/p2pshare/main.go`, `internal/reach/relayallow.go`, `sharestore/sharestore.go` in `P2P-AI-Nodes/Go`.
- **What changed:** each line was read and added to `.sast-baseline.json` with the control that makes it safe ([files/sast-baseline.md](files/sast-baseline.md)).
- **Why it is secure now:** the paths belong to the operator, not the network, and every converted length is bounded first. The gate again fails on anything new.
- **Verification:** Bandit 1.9.4, gosec 2.30.0 and Semgrep 1.184.0 on current main; run 2026-12-22_082222Z_sast_e6ec236.

## 2026-12-22 — A logged receipt counts for one task; consensus cannot be assembled from parts (ENW-3, ENW-13)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-294 (a valid receipt replayed for more tasks), CWE-345 (an "agreed" list that no publisher signed)
- **Severity:** not scored. Both parts are opt-in and off by default. Go standard library only; no new modules.
- **Affected:** `internal/gateway/embodied_trust.go`, `embodied_hands.go`, `embodied_consensus.go`.
- **What changed:** the gateway remembers which task used a proven receipt and refuses a second task with 409 `receipt_reused`; consensus compares whole lists before it calls anything agreed.
- **Why it is secure now:** one piece of logged evidence gives at most one unit of reputation, and k signatures must stand behind the exact list a client is told is agreed (NIST SI-10, AU-10). Limit: the record of used receipts lives as long as the task outcomes it belongs to and is per gateway.
- **Verification:** `TestTrustReceiptCountsOnce` fails on the old code (200 instead of 409) and passes now; `TestNXDBConsensusParity`; CI replay of both Go modules, run 2026-12-22_080824Z_gateway_a97f09d. Three gitleaks hits in the new vector are public Ed25519 test keys, ignored by exact line ([files/gitleaks-config.md](files/gitleaks-config.md)).

## 2026-12-22 — Agent guardrail summary read while it changed
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-362 (data race)
- **Severity:** not scored. Low: only the counts and chain head shown in the run view; the guardrail's decisions and the
  audit events have their own lock and were never affected. Opt-in feature, off by default.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/agent_guardrail.go`.
- **What changed:** each decision stores a new summary instead of changing the one that run copies share.
- **Why it is secure now:** a reader's copy never changes under it, so the shown count and audit head belong together (NIST AU-10).
- **Verification:** `TestAgentGuardSummarySnapshot` fails on the old code and passes now; race found in [2026-12-22_085331Z_reach_ba5f99f](../HistoryTest/runs/2026-12-22_085331Z_reach_ba5f99f/RUN.md), package passes in [2026-12-22_091010Z_gateway_548337d](../HistoryTest/runs/2026-12-22_091010Z_gateway_548337d/RUN.md).

## 2026-12-22 — Relays only from a signed list, only by pin (SHP-N4)
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none; CWE-347 / CWE-345 (Ed25519 with its own domain, configured publisher only), CWE-294 (rising version, highest one remembered per publisher, conflicting lists refused), CWE-295 (public-key pin on every connection, no unpinned or CA fallback), CWE-672 (expiry enforced while running), CWE-918 / CWE-367 (every resolved address must be public), CWE-613 (a removed device or relay loses its live sessions on every relay), CWE-20 (strict, canonical values), CWE-400 / CWE-770 (16 KiB, 16 relays, one stream budget), CWE-636, CWE-732 / CWE-214 / CWE-532 (publisher key in an owner-only file, never argv or output).
- **Severity:** not scored. Go standard library only; no new modules.
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/` (`relaylist.go`, `relayseen.go`, `relaymulti.go` new; `tunnel.go`, `dial.go`, `relayallow.go`), `cmd/p2preach/relaylistcmds.go` (new), `relaycmds.go`, `cmd/p2pegress/main.go`, `internal/node/reach_client.go`, `reach_mode.go`, `config.go`, `upstreams.go`.
- **What changed:** see the changelog entry of the same date. `relayTLS` still sets `InsecureSkipVerify` only together with a pin check in `VerifyConnection`; it now also knows public-key pins. An empty or malformed pin fails.
- **Why it is secure now:** a changed, old or expired list, or a server without the listed key, is never used, and there is no weaker path to fall back to (NIST SC-8, SC-13, AC-3, SI-7). Accepted risks: the first list on a new machine is trust on first use within its expiry time; whoever can delete the seen file while the agent is stopped can offer an older, unexpired list; an expired list makes the node unreachable through its relays.
- **Verification:** CI replay with Go 1.27.5 of both Go modules [2026-12-22_085331Z_reach_ba5f99f](../HistoryTest/runs/2026-12-22_085331Z_reach_ba5f99f/RUN.md) (58 of 59 packages ok under `-race`, govulncheck v1.9.0: no
  vulnerabilities found; the one failure was a data race in the gateway's agent guardrail that was already on main), fixed and
  passed in [2026-12-22_091010Z_gateway_548337d](../HistoryTest/runs/2026-12-22_091010Z_gateway_548337d/RUN.md); the whole replay on newest main: 59 of 59
  packages, no vulnerabilities found, [2026-12-22_091734Z_reach_dea5875](../HistoryTest/runs/2026-12-22_091734Z_reach_dea5875/RUN.md); real binaries [2026-12-22_091515Z_reach_548337d](../HistoryTest/runs/2026-12-22_091515Z_reach_548337d/RUN.md) (22 checks passed, 0 failed). gosec 2.30.0 on both modules and Semgrep 1.184.0 on the changed files: no new findings (2026-12-22).

## 2026-12-22 — Node signs fleet ops only on a log it verified; dial allow-list in the gateway (SHP-N1, SHP-N2)
- **Type:** hardening (new opt-in command and settings, off by default)
- **CVE / CWE / advisory:** none; CWE-345 / CWE-347 / CWE-294 (every op of a fetched or stored log re-verified, carrier's head and state ignored, pinned fleet id or own copy, ops only ever added so no rollback), NIST AU-10 (the person sees the exact signed text; no `yes`, no signature), CWE-214 / CWE-532 / CWE-732 / CWE-319 (API key from environment or owner-only file, never argv or output, only over verified TLS or loopback), CWE-117 / CWE-150 (the gateway's text is not repeated, only allow-listed codes), CWE-203 and NIST AC-3 (gateway relay and agent in dial allow-list mode), CWE-636 (a bad switch, a bad list, or any path around the relay stops the start; a bad reload changes nothing), CWE-613 (removed devices lose live sessions), CWE-770 (log size, op, batch, session and bandwidth caps).
- **Severity:** not scored. Go standard library only; no new modules.
- **Affected:** `P2P-AI-Nodes/Go/internal/fleet/` (new), `internal/node/fleet_sign.go` (new), `cmd/p2pnode/fleet.go` (new), `cmd/p2preach/fleetallow.go` (new), `cmd/p2preach/relaycmds.go`, `reachagent/reachagent.go`; `P2P-AI-Gateways/Go/internal/fleet/fleet.go`, `internal/gateway/reach_relay_offer.go`, `reach_serve.go`, `config.go`, `admin_ui.go`.
- **What changed:** see the changelog entry of the same date.
- **Why it is secure now:** a carrier cannot make a node sign on a forged, swapped or shortened log that the node has a copy or pin of, and the two copies of the rules cannot drift unnoticed. A gateway with a device list never registers where the list is not enforced. Accepted risks: without a copy or `--fleet-id` the first fetch is trust on first use (shown as NOT PINNED); a restarted `p2preach` trusts its file as it is, so an attacker who can write that file can hide a recent removal; `--fleet-yes` skips the person.
- **Verification:** CI replay with Go 1.27.5 (gofmt, vet, build, `go test -race ./...` of both modules: 59 packages ok, 0 failed), API-docs and DCO checks: run 2026-12-22_081849Z_fleet_fa66789; live gateway and node binaries over TLS: run 2026-12-22_082516Z_fleet_fa66789; govulncheck v1.9.0 on both modules: no vulnerabilities found (2026-12-22).

## 2026-12-22 — Hub package mirrors store only verified, complete, hostable content (CSH-14)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-285, CWE-400, CWE-409, CWE-770, CWE-732, CWE-117
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/hub_mirror.go`, `community_hub.go`, `server.go`,
  `nexus_fabric_config.go`; `P2P-AI-Nodes/Go/sharestore/sharestore.go` (`WriteCAR`)
- **What changed:** new admin-only mirror upload; the CAR is imported into a temporary store (each block hashed
  against its CID), its root must equal the listing's signed `root_cid` and the DAG must be complete before blocks
  enter the mirror store; pointer-only listings, revoked items/publishers and model/dataset licences flagged unknown or
  no-host are refused; body capped by the signed size, store capped in bytes, one upload at a time; mirrors are
  re-checked on start and dropped with their listing.
- **Why it is secure now:** integrity and access checks happen before storage (NIST SI-7, AC-3); resource limits
  (CWE-400/770); the licence rule from CSH-22 holds on the gateway too; readers still verify every block on install.
- **Verification:** `go test -race ./...` in P2P-AI-Gateways/Go and `go test ./sharestore/` in P2P-AI-Nodes/Go
  (tamper, truncation, non-admin, pointer-only, licence and restart cases). Run: [2026-12-22_073031Z_hub_b8d349b](../HistoryTest/runs/2026-12-22_073031Z_hub_b8d349b/RUN.md), [2026-12-22_073538Z_hub_f245ec6](../HistoryTest/runs/2026-12-22_073538Z_hub_f245ec6/RUN.md)

## 2026-12-22 — Scores shown to developers come only from verified records (NBS-39/41)
- **Type:** hardening (opt-in feature, off unless `GATEWAY_BENCH_HF=on`)
- **CVE / CWE / advisory:** none; CWE-347/CWE-345 (signature, model CID and benchmark checked on arrival and before a score is shown; manifest re-hashed against the digest inside the logged CID), CWE-22 (file names are digests), CWE-150 (provider text stripped of control characters), CWE-636 (missing manifest or licence = refused), CWE-770/CWE-400 (bounded caches; signature work for views outside the queue lock)
- **Severity:** not scored. No new modules, so no CVE lookup was needed.
- **Affected:** `bench_hf_store.go` (new), `bench_hf.go`, `bench_queue.go`, `bench_sched.go`, `nexus_fabric_config.go`, `sharepkg/benchrecord.go`, `benchprov/provider.go`, `benchprov/hf.go`.
- **What changed:** the answer carries scores; model details are stored by content address; providers can refuse a job for good.
- **Why it is secure now:** a provider cannot finish a shard with a forged, foreign or relabelled record, and nobody with write access to the results folder can swap the model behind a job (NIST SI-7, SI-10).
- **Not covered:** a signature does not prove an honest run; only the `verified` and `corrected` verdicts mean a second provider agreed.
- **Verification:** 
  [2026-12-22_081751Z_gateway_f769321](../HistoryTest/runs/2026-12-22_081751Z_gateway_f769321/RUN.md),
  [2026-12-22_081843Z_bench_f769321](../HistoryTest/runs/2026-12-22_081843Z_bench_f769321/RUN.md)

## 2026-12-22 — Serving downloaded models for benchmarks

- **Type:** hardening (new feature)
- **CVE / CWE / advisory:** none; CWE-345, CWE-22, CWE-290, CWE-459
- **Severity:** not applicable (no vulnerability)
- **Affected:** `scripts/bench/p2pbench-nexus-hf-runner.sh`, `scripts/bench/p2pbench-nexus-runner.sh`
- **What changed:** a runner serves exactly the verified folder on 127.0.0.1, takes the model name from a fixed pair, checks
  that its own server process is alive, uses no GPU, and stops that process by id. Both runners pass the shard number.
- **Why it is secure now:** the signed record is for the model behind the lease's CID (CWE-345); nothing outside the
  workspace is written (CWE-459). Remaining risk: the runtime parses a stranger's weights, so use a separate account.
- **Verification:** `scripts/real/nbs_hf_runner_e2e.sh`, passed twice, HistoryTest runs `2026-12-22_082624Z_bench_421d221` and `2026-12-22_083049Z_bench_421d221`.

## 2026-12-22 — Benchmark providers download only pinned, verified Hugging Face files (NBS-41)
- **Type:** hardening (new outbound download in `p2pbench`; happens only for leases with an `hf` object, off with `--hf=false`)
- **CVE / CWE / advisory:** none; CWE-345/CWE-494 (CID recomputed, weight list compared with Hugging Face, SHA-256 while streaming), CWE-918/CWE-601/CWE-319 (fixed base, https only, two exact hosts), CWE-502/CWE-829 (no pickle, no repo code), CWE-22/CWE-59 (path pattern, `os.Root`, new files only), CWE-400 (size caps, disk floor, stall limit, run timeout), CWE-459 (workspace deleted on every path), CWE-522/CWE-532 (no token sent, no URL logged), CWE-636 (unknown licence refused)
- **Severity:** not scored. Go standard library only; no new modules, so no CVE lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/internal/benchprov/hf.go` and `data/unx-license-flags.json` (new), `provider.go`, `cmd/p2pbench/main.go`, `scripts/bench/p2pbench-nexus-runner.sh`.
- **What changed:** the provider fetches the model itself instead of leaving it to the runner.
- **Why it is secure now:** neither the gateway nor the CDN can change the weights a provider benchmarks under a CID (NIST SI-7, SC-8, SI-10).
- **Not covered:** small files without an LFS digest (such as `config.json`) are pinned only by the commit in the URL and TLS to huggingface.co, and no small file is part of the CID; verified weights are still untrusted input for the runtime; the runner is not sandboxed; the licence is the publisher's own claim; the CDN host list was checked from the United States only; `kill -9` or a power loss leaves the workspace until the next start; a refused shard may be offered to the same provider again. See [what pins each file](files/hf-provider-lists.md#what-pins-each-file-and-what-does-not).
- **Verification:** `go test -race` 87 passed, 1 skipped, run 2026-12-22_075440Z_bench_948f2ae; live download run 2026-12-22_075451Z_bench_948f2ae; `gosec` reports nothing in `hf.go`; `go vet` clean for Linux, Windows and macOS (only Linux was run).

## 2026-12-22 — Fleet membership log: signed, chained, removals win (SHP-N1)
- **Type:** hardening (new opt-in feature; nothing changes unless GATEWAY_FLEET_LOG=on|bound)
- **CVE / CWE / advisory:** none; CWE-347 (Ed25519 check of every op, domain-separated message), CWE-345/CWE-924/CWE-294 (SHA-256 prev chain covering the signature: no reorder, splice, cross-fleet replay; identical op is a no-op), CWE-639 and NIST AC-3 (a key reaches only its own log; no id in routes), NIST AC-2/AC-2(3) (membership only by signed ops of members; removed keys never return; removals on any branch win and void the removed device's unseen ops), NIST IA-2(1) (`bound`: genesis device must be a node bound to the caller's MFA contributor account), CWE-20 (strict allow-lists, unknown JSON fields refused), CWE-400/CWE-770 (op, member, branch, batch, body, per-gateway caps), CWE-636/CWE-1188 (off by default, bad setting stops start-up, `bound` without contributor accounts answers 503), CWE-532 (logs hold ids and counts only).
- **Severity:** not scored. Go standard library only (crypto/ed25519, crypto/sha256); no new modules, so no CVE lookup was needed.
- **Affected:** `internal/fleet/fleet.go` (new), `internal/gateway/fleet_log.go` (new), `server.go`, `nexus_fabric_config.go`.
- **What changed:** a person's devices keep a signed membership log; the gateway carries a copy per key and serves label-filtered fleet views.
- **Why it is secure now:** a carrier can only delay ops, never forge, change or reorder them; one remove from any member cuts a stolen device off on every replica that has it. Accepted risk: any member key can remove other members (a thief can lock the fleet, fail closed); documented in the feature page.
- **Verification:** CI replay with Go 1.27.5 (gofmt clean, go vet, `go test -race -count=1 ./...` 23 packages ok / 0 failed, go build); run 2026-12-22_074002Z_gateway_e0d2c34, repeated after rebase with API-docs and DCO checks in run 2026-12-22_074911Z_gateway_e9812ab.

## 2026-12-22 — Relay dial allow-list: only listed devices reach a node, everyone else hears "offline" (SHP-N2)
- **Type:** hardening (new opt-in relay mode, off by default)
- **CVE / CWE / advisory:** none; CWE-203 / CWE-204 / CWE-208 (absent route and unlisted key give the same answer after the same steps; no node-side work for unlisted dials; anonymous DIAL and PUNCH refused as for an absent gateway), CWE-287 / CWE-294 / CWE-347 (Ed25519 proof over a fresh relay nonce, relay name, route and port), CWE-613 and NIST AC-2(3)/AC-12 (removal closes live sessions at once; a route that leaves closes all of them), CWE-400 / CWE-770 and NIST SC-5 (per-source dial and session caps, per-route session and bandwidth caps, idle timeout, 64-key lists, 4 KiB allow message), CWE-20 (strict lines, JSON and canonical keys), CWE-532 / CWE-200 (logs and counters without address, route, key or payload), CWE-636 and NIST AC-3 (a gateway with a list refuses a relay that does not enforce one, and refuses punch, rendezvous and TURN paths around it), memory-only state (no data at rest).
- **Severity:** not scored. Go standard library only (crypto/ed25519, crypto/sha256, crypto/rand); no new modules, so no CVE lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/relayallow.go` (new), `relayserver.go`, `relayproto.go`, `tunnel.go`, `dial.go`, `cmd/p2preach/relaycmds.go`.
- **What changed:** `p2preach relay --dial-allow-list on` / `P2P_REACH_RELAY_DIAL_ALLOWLIST=on`; `serve --dial-allow`; `dial --dialer-key-file --to-key`; `keygen --public-key`.
- **Why it is secure now:** a node in this mode is reachable through the relay only by keys it listed, a stranger cannot tell it from an absent node, and a revoked device loses its sessions immediately; the relay keeps nothing on disk and logs nothing that identifies who talks to whom.
- **Verification:** Nodes module CI replay (gofmt, vet, `go test -race ./...` 35 packages ok, build), `check_api_docs.py` 0 missing, `check_dco.py` 0 unsigned: run 2026-12-22_073928Z_reach_e2915ab; gateway module build, vet and relay/reach race tests 40 passed: run 2026-12-22_074141Z_gateway_e2915ab.

## 2026-12-22 — Developer benchmark API resolves Hugging Face models without SSRF or pickle (NBS-39)
- **Type:** hardening (new opt-in routes, off by default)
- **CVE / CWE / advisory:** none; CWE-918 and CWE-601 (fixed base `https://huggingface.co`, no URL or host from the request, path segments escaped, redirects refused), CWE-400/CWE-770 (20 s deadline, 4 MiB `io.LimitReader` cap refused not truncated, 4 lookups at once, 10,000 files, 4 KiB body), CWE-20/CWE-22 (strict body allow-list, repo and revision patterns with no `..`, weight path pattern, 40-hex commit and 64-hex digests checked), CWE-502 (pickle-only repos refused; pickle files never in the manifest), CWE-639/CWE-204 (owner-or-admin view, others 404), CWE-532 (no Hugging Face token is ever sent or logged; logs name key id, job id and the validated repo id)
- **Severity:** not scored. Go standard library only; no new modules, so no CVE lookup was needed.
- **Affected:** `bench_hf.go` (new), `bench_queue.go` (dispatch only), `nexus_fabric_config.go` (`GATEWAY_BENCH_HF`).
- **What changed:** a developer API over the benchmark queue for public Hugging Face models; gated (any value but `false`, fails closed), private and disabled repos refused.
- **Why it is secure now:** the gateway only ever talks to one fixed host with bounded calls, trusts nothing in the answer without checking it, and never queues weights that would run code when loaded (NIST SC-7, SI-10).
- **Verification:** `go test -race` 36 bench tests pass (fake Hugging Face server; 1 real-Redis test skipped without a server); run 2026-12-22_073514Z_gateway_7bddb2c.


## 2026-12-22 — Shared benchmark queue verifies every line from Redis (NBS-15)
- **Type:** hardening (new behaviour only when GATEWAY_REDIS_URL and GATEWAY_BENCH=on)
- **CVE / CWE / advisory:** none; CWE-345 and NIST AU-10 (each Redis line re-verified: chain, Ed25519, fields; stored adverts and records re-checked), CWE-362 (lock plus append-if-length script: the chain cannot fork), CWE-636 (unverifiable or shortened shared log -> 503 on every replica), CWE-400/CWE-770 (page, line, record and advert size caps; TTLs), CWE-74 (hashed key names).
- **Severity:** not scored. Uses the gateway's existing go-redis client; no new modules, so no CVE lookup was needed.
- **Affected:** `bench_shared.go` (new), `bench_queue.go`, `bench_verify.go`, `bench_sched.go`, `bench_compact.go`, `config.go`.
- **What changed:** one queue across replicas; `GATEWAY_BENCH_KEY_FILE` required with Redis.
- **Why it is secure now:** Redis is storage only; a replica applies nothing it cannot verify with the queue key, and a stale or tampered list stops the queue instead of diverging.
- **Verification:** `go test -race` 34 tests pass on miniredis and a local real redis-server; run 2026-12-22_071812Z_gateway_ee0d000.

## 2026-12-22 — Benchmark queue compaction keeps the signed chain and the old lines (NBS-15)
- **Type:** hardening (new admin route; nothing changes unless an admin calls it)
- **CVE / CWE / advisory:** none; CWE-345 and NIST AU-10 (checkpoint lines signed and chained to the old head; checkpoint ops accepted only as one block at the start of a file), NIST AU-11 (old file kept as an archive), CWE-367 (write, fsync, replay-check, link, atomic rename), CWE-20/CWE-502 (every snapshot value re-checked on replay), CWE-636 (a checkpoint without its end line refuses to load), NIST AC-6 (full admin only).
- **Severity:** not scored. Go standard library only; no new modules, so no CVE lookup was needed.
- **Affected:** `bench_compact.go` (new), `bench_queue.go`, `bench_log.go`.
- **What changed:** `POST /v1/bench/compact`; log pages before the compacted file answer 410.
- **Why it is secure now:** a restart replays a short signed checkpoint instead of every line, and the full history stays checkable across archive and new file.
- **Verification:** `go test -race` 31 bench and credits tests pass; run 2026-12-22_071110Z_gateway_14d11ca.

## 2026-12-22 — Benchmark credits only for checked work (NBS-18 follow-up)
- **Type:** hardening (new opt-in option, off by default)
- **CVE / CWE / advisory:** none; CWE-20 (amount is the operator's bounded setting, 0-1000000, never a provider's number; keys pass the ledger allow-list), CWE-362 (ledger lock or Redis transaction), CWE-636 (refused at start without credits and verification).
- **Severity:** not scored. Go standard library only; no new modules, so no CVE lookup was needed.
- **Affected:** `bench_credits.go` (new), `bench_verify.go`, `bench_queue.go`, `credits.go`, `config.go`, `nexus_fabric_config.go`.
- **What changed:** confirmed shards book pending credit per confirming provider key; strikes void it; replayed verdicts never book.
- **Why it is secure now:** follows the "no reward without a record" design rule: credit needs a second provider or reference record to agree, waits out the hold, and is voided by a strike.
- **Verification:** `go test -race` 12 tests pass; run 2026-12-22_070456Z_gateway_8367098.

## 2026-12-22 — Sealed benchmark items reach one provider, encrypted to its key (NBS-19)
- **Type:** hardening (new commands; nothing changes for providers who do not use them)
- **CVE / CWE / advisory:** none; CWE-200 / CWE-311 (items never in clear outside the job workspace), CWE-345 (pack and job bound into HKDF info and AES-GCM AAD; expected pack and job checked), CWE-330 (OS CSPRNG key), CWE-732 (key and output created new, owner-only), CWE-250 (refuses root), CWE-532 (keys and items never printed); NIST SP 800-56A/56C, SP 800-38D.
- **Severity:** not scored. Go standard library only (crypto/ecdh, crypto/hkdf, crypto/aes, crypto/cipher); no new modules, so no CVE lookup was needed.
- **Affected:** `P2P-AI-Nodes/Go/internal/benchprov/vault.go` (new), `cmd/p2pbench/main.go`.
- **What changed:** `p2pbench vault-key` and `vault-open`.
- **Why it is secure now:** only the provider holding the key the master released to can read the items, only for the named job, and a changed byte fails authentication.
- **Verification:** `go test -race ./internal/benchprov ./cmd/p2pbench` ok; CLI round trip as user nobody; run 2026-12-22_065902Z_bench_ef8b95f.

## 2026-12-22 — Queue log can be replicated off-site and checked line by line (NBS-19)
- **Type:** hardening (new admin route; the queue itself is unchanged)
- **CVE / CWE / advisory:** none; NIST AU-9 / AU-10 (an off-site replica that verifies every chain link and signature makes a rewritten history detectable), NIST AC-3 / AC-6 (full admin key only: the log names job ids, model CIDs and provider key ids), CWE-20 (allow-listed paging integers), CWE-400 (1,000 lines and 8 MiB a page; no lock held while reading the file).
- **Severity:** not scored.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/bench_log.go` (new), `bench_queue.go` (route before the lock).
- **What changed:** `GET /v1/bench/log`. A first version took the queue lock twice (the dispatcher already held it) and hung; caught by the new test before commit and fixed by dispatching the route before the lock.
- **Why it is secure now:** lines are handed out exactly as signed and the replica trusts only the pinned queue key, never this route.
- **Verification:** `go test -race -run TestBench ./internal/gateway` ok (2026-12-22_064942Z_gateway_d2a0f90); `scripts/check_api_docs.py` 536 routes, 0 missing.

## 2026-12-22 — Signed hub votes resist stuffing and replay (CSH-14, CSH-25)
- **Type:** hardening (new opt-in feature, part of `GATEWAY_HUB=on`)
- **CVE / CWE / advisory:** none; CWE-347, CWE-294, CWE-20, CWE-117, CWE-400, CWE-532, CWE-613, CWE-732, CWE-770; OWASP API6; NIST SI-7, SC-13.
- **Severity:** no CVSS (new feature). Go standard library only; no new dependencies, no CVE lookup needed.
- **Affected:** `P2P-AI-Nodes/Go/sharepkg/vote.go` (new), `sharepkg.go` (`SignRecord`), `P2P-AI-Gateways/Go/internal/gateway/hub_votes.go` (new), `community_hub.go`.
- **What changed:** signed votes verified on post and on load; one per voter key and target, newer-only; publisher and revoked keys refused; caps and a per-key hourly limit; tally by Wilson lower bound.
- **Why it is secure now:** a vote cannot be forged, replayed as another record type, replayed older-over-newer, or cast by the publisher on its own item (tests `sharepkg/vote_test.go`, `hub_votes_test.go`). Votes stay a hint; content is always checked by CID. Formal compliance needs an assessment.
- **Verification:** HistoryTest run for this change (area `hub`).
## 2026-12-22 — Benchmark federation relays only verified, signed records between trusted members (NBS-27)
- **Type:** hardening (new feature, off by default)
- **CVE / CWE / advisory:** none; CWE-347 / CWE-345 (records verified at sender, hub and receiver; NIST SI-7), CWE-757 (`NEXUS_REQUIRE_PQ` honoured), CWE-807 (origin label from the authenticated member session), CWE-400 / CWE-770 (8 records of 256 KiB a call, one call a minute, fan-out 64, 2,000 per origin, 10,000 and 128 MiB in total), CWE-22 (records read by 64-hex digest only), NIST AC-3 (trusted members only).
- **Severity:** not scored.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/bench_federation.go`, `federation_hub.go`, `federation_member.go`, `bench_queue.go`, `nexus_fabric_config.go`, `server.go`; `P2P-AI-Nodes/Go/sharepkg/benchrecord.go`.
- **What changed:** trusted federation members can exchange signed `nexus-bench-result-v1` records; disputed, pending and calibration results are never sent; learned records stay in memory and are never re-shared.
- **Why it is secure now:** the hub and the receiver never trust a record's content: each is checked with the same canonical-form and hybrid-signature rules as the Rust verifier, and scoring is still recomputed by readers from the signed text.
- **Verification:** [2026-12-22_060403Z_gateway_15563c1](../HistoryTest/runs/2026-12-22_060403Z_gateway_15563c1/RUN.md) (`go test -race ./...` on the gateway module plus `sharepkg`, all pass).

## 2026-12-22 — Benchmark queue auto-sharding is bounded (NBS-16)
- **Type:** hardening (new behaviour behind `GATEWAY_BENCH=on`)
- **CVE / CWE / advisory:** none; CWE-20 (`items` is a whole number 1-10,000,000, strict body keys), CWE-400 / CWE-190 (shard count capped at 256; arithmetic on capped values), NIST SC-5.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/bench_queue.go`, `bench_sched.go`, `nexus_fabric_config.go`.
- **What changed:** Standard/Full jobs without `shards` are split by stated `items` and `GATEWAY_BENCH_SHARD_ITEMS` (1-100000, checked at start).
- **Why it is secure now:** a submitter can only change how many shards its own job has, within the existing 256 cap and per-key job cap; what runs and who runs it are unchanged (random assignment, signed adverts, verification).
- **Verification:** [2026-12-22_055040Z_gateway_b36d731](../HistoryTest/runs/2026-12-22_055040Z_gateway_b36d731/RUN.md) (`go test -race ./...` pass).

## 2026-12-22 — Community hub obeys a pinned-key, newer-only master revocation list (CSH-18 reader)
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none; CWE-20, CWE-294, CWE-345, CWE-347, CWE-400, CWE-532, CWE-601, CWE-636, CWE-732, CWE-779, CWE-918; NIST SC-8, SC-13.
- **Severity:** no CVSS (new feature). Go standard library only; no new dependencies, no CVE lookup needed.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/hub_revocations.go` (new), `community_hub.go`, `hub_federation.go`, `server.go`, `nexus_fabric_config.go`.
- **What changed:** the hub can remove and refuse items and publishers the master revoked. Lists are used only when the Ed25519 signature over the domain-prefixed exact list bytes verifies with the operator-pinned key; newer-only; strict JSON; no redirects; TLS 1.2+; 8 MiB / 10 s caps; owner-only stored copy re-verified at start.
- **Why it is secure now:** a harmful package or a compromised publisher key can be taken off every hub that pins the master, and neither a forged nor a replayed older list can change that (CWE-347, CWE-294).
- **Accepted risk:** an unreachable master keeps the last good list (availability over a fail-closed hide-all); new revokes wait for the master.
- **Verification:** `go test -race ./...` in P2P-AI-Gateways/Go; run folder in `docs/CHANGELOG.md`.

## 2026-12-22 — Verified publisher badge needs an MFA account and a key-possession proof (CSH-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-287, CWE-294, CWE-347, CWE-639, CWE-203, CWE-770, CWE-636, CWE-732, CWE-359
- **Severity:** n/a (new feature, needs contributor accounts and the hub)
- **Affected:** `hub_publishers.go`, `community_hub.go`, `contributor_accounts.go`, `server.go`;
  `P2P-AI-Nodes/Go/cmd/p2pshare`
- **What changed:** a publisher key is marked verified only after an account with the MFA-only `contribute` scope
  proves possession of it over a single-use challenge naming this gateway; one account per key; own bindings only;
  capped; stored owner-only and checked at start.
- **Why it is secure now:** NIST IA-2(1) and SP 800-63B AAL2 for the account, NIST AC-3 for ownership, replay-safe
  proof (CWE-294). Accepted risk: bindings are per replica when several replicas share Redis (documented).
- **Verification:** `go test -race ./internal/gateway/ -run 'TestHubPublisher|TestContributor|TestHub'` and the full
  gateway suite; `go test ./cmd/p2pshare/`; run `HistoryTest/runs/2026-12-22_052434Z_hub_d7a838b`.

## 2026-12-22 — Go node seeding: verified blocks and capped leases (CSH-16)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-22, CWE-59, CWE-367, CWE-400, CWE-409, CWE-770, CWE-732, CWE-319, CWE-522
- **Severity:** n/a (new opt-in command)
- **Affected:** `P2P-AI-Nodes/Go/sharestore`, `P2P-AI-Nodes/Go/cmd/p2pshare`
- **What changed:** a Go node stores only blocks that hash to their CID (checked on write and read), names files by
  CID only, refuses a symlinked store, writes atomically, caps every size; leases only packages it fully holds,
  within `--max-packages` and 1-30 days; `serve` is loopback unless `--allow-remote`; key files must be owner-only;
  lease posts use https unless `--allow-http` (INSECURE, DEV ONLY) and never follow redirects.
- **Why it is secure now:** integrity (NIST SI-7), least functionality (NIST CM-7), bounded resources (CWE-400,
  CWE-770), protected credentials (NIST IA-5, CWE-522). Accepted risk: on Windows the store folder inherits the
  parent's ACL (TODO(security) in `sharestore.go`).
- **Verification:** `go test -race ./sharestore/ ./cmd/p2pshare/ ./sharepkg/` and the cross-language run
  (nexus-share pack -> p2pshare import/check/lease -> nexus-share availability and fetch); run
  `HistoryTest/runs/2026-12-22_051341Z_node-share_99ceb29`.

## 2026-12-22 — Community hub federation limited to trusted members, verified twice (CSH-15)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-757, CWE-807, CWE-400, CWE-770, CWE-613
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/hub_federation.go`, `community_hub.go`, `federation_hub.go`,
  `federation_member.go`, `nexus_fabric_config.go`, `server.go`
- **What changed:** listings travel between federation members only when all three sides opt in; the hub takes and
  relays them only for members approved as `trusted`, verifies every manifest and lease, and stamps the origin from
  the session; receivers verify again, refuse equivocation, never pass learned listings on, and cap them per origin
  (2,000) and in total (10,000), memory only.
- **Why it is secure now:** least privilege and deny by default (NIST AC-3, CM-7); integrity of relayed records
  (NIST SI-7); bounded resources (CWE-400, CWE-770).
- **Verification:** `go test -race ./internal/gateway/ -run TestHubFed` (5 tests) and the full `go test -race ./...`
  of P2P-AI-Gateways/Go; run `HistoryTest/runs/2026-12-22_050545Z_hub_98c8bb4`.

## 2026-12-22 — Community hub routes and nexus-share reader (CSH-14)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-347, CWE-345, CWE-757, CWE-636, CWE-613, CWE-294, CWE-20, CWE-22, CWE-400, CWE-770, CWE-200, CWE-117
- **Severity:** n/a (new opt-in feature, controls applied at build time)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/community_hub.go`, `nexus_fabric_config.go`, `server.go`;
  `P2P-AI-Nodes/Go/sharepkg`
- **What changed:** new opt-in hub routes; every manifest and lease is verified (canonical text only, Ed25519 or
  hybrid AND, partial post-quantum sets refused, `NEXUS_REQUIRE_PQ` fail-closed) before storage and again at
  start-up (a changed file stops the start); equivocation refused; one lease per provider and manifest, newer only;
  caps per key and gateway; uploader ids never shown to others; owner-only atomic storage; fixed-word audit lines.
  Cross-language vectors found a nexus-engine bug (hybrid leases over the 4 KiB cap were refused there); fixed in
  nexus-engine the same day (cap 16 KiB).
- **Why it is secure now:** NIST SC-13/SI-7 (signature and integrity), CM-7 (off by default), AC-3 (key on every
  route, uploader-only delete), AU-3 (audit lines without content); ASVS V5 input validation.
- **Verification:** `go test -race ./...` in P2P-AI-Gateways/Go (all packages ok) and `go test -race ./sharepkg/`;
  `scripts/check_api_docs.py` 0 missing; run `HistoryTest/runs/2026-12-22_045023Z_hub_3c2383d`.

## 2026-12-22 — Benchmark results checked by a second provider, tie-breaks, strikes and calibration jobs (NBS-18)
- **Type:** hardening (new integrity control on the opt-in benchmark queue; off by default)
- **CVE / CWE / advisory:** none (Go standard library only). CWE-345 (a provider's result is confirmed by another key or a reference before it earns credit; re-runs never go to a key that ran the slice, and are not offered to it under random assignment), CWE-330 (sampling with crypto/rand), CWE-285 (reinstatement, provider list and calibration need a full admin key), CWE-22/CWE-400 (records read only by the digest in the signed log, re-hashed, size-capped), CWE-532 (logs carry key ids, job ids and counts only). NIST AU-10 (every verdict, strike, credit and reinstatement is a signed, hash-chained log line), SI-7.
- **Severity:** not scored (no vulnerability remediated). Material property: with `GATEWAY_BENCH_VERIFY_PERMILLE` > 0 a provider that makes up results is caught with that probability per shard, struck after a tie-break, and quarantined after `GATEWAY_BENCH_MAX_STRIKES` strikes.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/bench_verify.go` (+ tests); `bench_queue.go`, `bench_sched.go`, `nexus_fabric_config.go`; `P2P-AI-Nodes/Go/internal/benchprov/provider.go`; `scripts/real/nbs_provider_e2e.sh`.
- **What changed:** sampled re-runs by a second provider, item-by-item tolerance comparison (default 95 %), tie-break by a third, `corrected` / `needs_attention` outcomes, admin calibration jobs against reference records, strikes and quarantine with admin reinstatement, one credit per verified shard; verified jobs require record uploads; p2pbench runs the lease's item slice and uploads when the lease requires it.
- **Why it is secure now:** a result is trusted only when an independent key (or a reference) agrees; disputes are decided by a third key; the gateway never trusts a stored file without re-hashing it; standing cannot be forged because only the gateway writes signed log lines.
- **Accepted / open risk:** one operator holding several provider keys could re-run its own work (adverts=required and MFA-bound contributor accounts raise the cost); exact item agreement suits greedy text, not sampled generators (their checks come with NBS-5..11); credits are not yet written to the shared contributor-credits ledger.
- **Verification:** `go test ./internal/gateway -run 'TestBenchVerify|TestBenchCalibration'` (5 tests; the random-offer test fails with the exclusion removed), `go test ./internal/benchprov` (re-run lease test), full gateway `-race`, and the real two-provider end to end `scripts/real/nbs_provider_e2e.sh`: `HistoryTest/runs/2026-12-22_040206Z_bench_1b2945e` (pass), `HistoryTest/runs/2026-12-22_040956Z_gateway_1b2945e` (race; one unrelated load-timing failure re-run clean), `HistoryTest/runs/2026-12-22_041019Z_sast_1b2945e` (gate pass).

## 2026-12-22 — DHT port conversions bounded at the conversion (gosec G115)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-190 (narrowing int to uint16).
- **Severity:** not scored; no exploitable path (both values were already bounded: kernel UDP source ports, and `ParseMessage` refuses announce ports outside 0-65535). The SAST gate on main flagged the two conversions as new high findings.
- **Affected:** `P2P-AI-Gateways/Go/internal/dht/server.go`.
- **What changed:** a `port16` helper range-checks before converting; an out-of-range announce port is dropped instead of stored.
- **Why it is secure now:** the bound is enforced where the narrowing happens, so a future caller cannot wrap a port.
- **Verification:** `go test -race ./internal/dht` pass; SAST gate `HistoryTest/runs/2026-12-22_041019Z_sast_1b2945e` (0 new).

## 2026-12-22 — Person-first machine leases on coordinator queues (SHP-N5)
- **Type:** hardening (new access rules for who drives a shared machine)
- **CVE / CWE / advisory:** none (first-party). NIST AC-6 / CWE-269 (the human class is granted only to admin-listed key ids; a key can only lower its own class), NIST AC-3 / CWE-639 (disconnect and resume only for admin or listed humans, others get 404), CWE-200 (watch views carry counts, classes, flags and a version, no key ids or notes), CWE-400/CWE-770 (watch waits <= 50 s and end with the client; human_keys capped at 16), CWE-20 (strict PATCH and join fields; human_keys allow-listed; persisted values re-checked on load).
- **Severity:** no CVSS (new feature, no known vulnerability).
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/coord_priority.go` (new), `coord_queues.go`, `coord_queues_file.go`.
- **What changed:** see `docs/features/coordinator-queues.md` (section "Person-first machine leases").
- **Why it is secure now:** the person's priority cannot be claimed by an agent key, and the emergency stop is limited to the person and admins. Take-over revokes foreman grants of preempted tickets so a run cannot continue without its turn. Formal compliance needs an assessment.
- **Verification:** `go vet`, coord tests (17, 4 new) and the full gateway suite; `HistoryTest/runs/2026-12-22_040243Z_gateway-coord-priority_a23c8d7/`.

## 2026-12-21 — Mainline DHT (BEP-5) UDP transport hardened against spoofing, flooding and amplification (P01/P06)
- **Type:** hardening (new transport on an untrusted network surface, designed fail-closed; no vulnerability being remediated)
- **CVE / CWE / advisory:** none (standard library only). CWE-290/CWE-345 (a response is accepted only from the exact address queried, matching a live transaction — off-path injection needs both the 2-byte txn and the source socket), CWE-400/CWE-770 (bounded in-flight transaction table; bounded iterative lookup — rounds/total-queries/candidate-set caps; bounded, TTL-expiring peer store refusing new keys when full; fixed receive buffer), CWE-208 (constant-time token compare, `hmac.Equal`), CWE-330 (crypto/rand node id and token secret), CWE-20/CWE-129 (every id/length validated by the foundation parser before use), CWE-209 (transport errors carry no peer bytes). NIST SC-5, SC-13, SC-23, CM-7; FIPS 198-1 (HMAC), FIPS 180-4 (SHA-256); CISA Secure-by-Design.
- **Severity:** not scored. Material property: the DHT node transacts over UDP with unauthenticated peers within strict bounds, cannot be driven to unbounded work or state, binds no interface by default, and accepts an `announce_peer` only with a token cryptographically bound to the announcing IP.
- **Affected:** new `P2P-AI-Gateways/Go/internal/dht/{server,lookup,token,peerstore}.go` and `{server,token_peerstore}_test.go`.
- **What changed:** adds the UDP socket, transaction-matched request/response layer, bootstrap, α-parallel iterative lookup and the bounded token-protected responder on top of the #754 codec/routing foundation.
- **Why it is secure now:** `BindAddr` is required so no broad bind happens by accident (CM-7, least exposure); a response must match a live txn **and** the queried source address (CWE-290/345); every outbound query is bounded by a per-query timeout and the in-flight table is capped (CWE-400/770); iterative lookups are bounded in rounds, total queries and candidate-set size and terminate on no-progress (CWE-400/770, no livelock); `announce_peer` requires a valid HMAC token bound to the peer IP, compared in constant time (CWE-345/208, FIPS 198-1/180-4), and stored peers are capped and expiring (CWE-400/770).
- **Accepted / open risk:** a public `get_peers`/`find_node` reply is larger than its query, so a public-bound node is a minor reflector/amplifier — `TODO(security)` per-source-IP response rate limiting before a production public bind; until then keep the bind opt-in (loopback/trusted LAN). This layer is discovery transport only and is **not** the trust anchor for dialing — the signed-advert path stays authoritative.
- **Verification:** `HistoryTest/runs/2026-12-21_104145Z_gateway_a4c1042/` — 29 unit + loopback end-to-end tests incl. ping round-trip, find_node bound (≤K), get_peers token issuance + valid/invalid announce, bootstrap seeding, iterative convergence (≤K, no hang), wrong-source/timeout handling, token IP-binding + rotation, and peer-store caps/expiry/anti-flush; `go test -race ./internal/dht/` ok; `go build ./...`/`go vet`/gofmt(go1.27.5) clean.
## 2026-12-21 — Real cached_tokens replaces a fabricated zero on the Responses dialect (NR-9)
- **Type:** hardening (truthful telemetry; bounds an untrusted node-reported count)
- **CVE / CWE / advisory:** none; CWE-20 (node's `prompt_cache_hit_tokens` is untrusted — range-checked [1,1e9] on
  intake and clamped to the prompt-token count before it reaches a client usage field), CWE-200 (only an integer
  count crosses to the client; no cached content). CISA Secure-by-Design (truthful telemetry); NIST SI-10.
- **Severity:** not scored; read-only usage telemetry, no new trust boundary.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/api_dialects_out.go` (`responsesObject`, `cachedPromptTokens`),
  `node_attach.go` (`chatChunk` reassembly).
- **What changed:** `usage.input_tokens_details.cached_tokens` is now the node's real prefix-cache hit count rather
  than a hard-coded `0`; absent/malformed/out-of-range/negative counts and a backend that sends no field all yield
  a clamped `0`.
- **Why it is secure now:** the untrusted count is validated and clamped (can never exceed the prompt tokens or go
  negative), only an integer is exposed, and `0` honestly means "none/not measured" — no fabricated figure.
- **Verification:** `TestCachedPromptTokensClamp` (negative/over-cap/non-number → clamped), end-to-end
  `TestResponsesCachedTokensEndToEnd`, full `go test -race ./internal/gateway/` green; 1.27.5 gofmt + vet clean.
  HistoryTest run below.
## 2026-12-21 — Co-signed federated paid jobs (NSR-33f)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-347, CWE-294, CWE-20
- **Severity:** n/a (new, off by default: `GATEWAY_PAY_FEDERATION_PAYOUT=operator`)
- **Affected:** gateway `pay_federation.go` (new), `pay_served.go`, `federation_hub.go`, `federation_member.go`,
  `server.go`, `config.go`, `admin_ui.go`
- **What changed:** in member mode a paid job answered by a federation member is credited to that member's operator
  only when the member signed the answer with the key it proved when it joined (its SHA-256 is the member id), over
  the request id, the hub's nonce, the model, the completion tokens the hub charged and the hash of the text the hub
  received. The nonce goes only to members that advertised the feature and is format-checked on the member.
- **Why it is secure now:** the hub credits only what it can verify (NIST SC-12, CWE-347); a member can not raise its
  share, claim another member's job or replay a signature (one nonce per paid job, CWE-294). The default keeps the
  old behaviour, so no hub owes other operators until its admin turns it on.
- **Verification:** `go test -race ./internal/gateway/` (pay_federation_test.go: signature round trip and 9 refusal
  cases, config switch, raw member co-signed and 5 not-co-signed cases, real member gateway end to end), 22 packages
  pass: `HistoryTest/runs/2026-12-21_130828Z_gateway_62a1258`. Python node signing (same change): 1085 pass, 8 skipped:
  `HistoryTest/runs/2026-12-21_131347Z_node-python_62a1258`.

## 2026-12-21 — Client budget cap on session draws (NSR-30)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-770, CWE-20
- **Severity:** n/a (new, only active with paid jobs on)
- **Affected:** gateway `pay_session.go` (`payBudgetMax`, `paySessionGate`)
- **What changed:** a session job can carry the client's per-request cap in `X-P2P-Budget`; the gateway prices the
  job first and refuses it (402 `budget_exceeded`) before drawing when the price is above the cap (`free`: any price). The header is
  parsed strictly: one header, at most 256 bytes, keys `max`/`day`/`chains` only, each once, whole numbers above 0,
  chain ids from the gateway's own list; anything else answers 400.
- **Why it is secure now:** a client's spending limit is enforced on the server side too, so a mis-priced job or a
  compromised relay can not draw more per job than the person allowed (NIST AC-6, CWE-770); strict parsing keeps
  odd header values from being read as "no limit" (CWE-20).
- **Verification:** `go test -race ./internal/gateway/` (TestPaySessionFlow covers over-budget, within-budget and
  malformed headers); full gateway module with `-race`, 22 packages pass:
  `HistoryTest/runs/2026-12-21_125032Z_gateway_d2f63db`.

## 2026-12-21 — Payouts marked paid, prepaid pay sessions, co-signing across replicas (NSR-33c/d/e)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-841, CWE-362, CWE-294, CWE-639, CWE-20, CWE-190, CWE-345, CWE-347, CWE-400
- **Severity:** n/a (new, only active with paid jobs on)
- **Affected:** gateway `pay_paid.go`, `pay_session.go` (new), `pay_settle.go`, `pay_quotes.go`, `pay_served.go`,
  `shared_relay.go`, `shared_node_failover.go`, `server.go`
- **What changed:** recording a payout is admin-only and can never exceed what is outstanding or count one
  transaction twice (checked under the ledger lock). Session draws are checked against the balance and written
  under the same lock, bound to the paying key, returned at most once, closed once; the ledger loader rebuilds
  every balance and refuses any line that does not fit. Relay adverts carry a node's co-signing key only when it
  hashes to the peer id; the replica writing a served record re-verifies the node signature, the key-to-peer
  binding and that the peer is the node the job went to.
- **Why it is secure now:** no overpayment or double counting (CWE-841, CWE-294), no race on balances (CWE-362),
  no cross-key access (CWE-639), signatures checked where money is recorded (CWE-347, CWE-345), tamper-evident
  append-only ledger (NIST AU-9, AU-10). The payout transaction id is the admin's statement and is not checked
  on chain (accepted; documented in paid-jobs.md).
- **Verification:** gateway `go test -race -count=1 ./...` all packages pass, including `pay_paid_test.go`, `pay_session_test.go`, `pay_replica_test.go` ([HistoryTest/runs/2026-12-21_122543Z_gateway_f5eba60](../HistoryTest/runs/2026-12-21_122543Z_gateway_f5eba60/RUN.md)).
## 2026-12-21 — Benchmark scheduler: random assignment and signed capability adverts (NBS-16)
- **Type:** hardening (new opt-in controls; no vulnerability remediated)
- **CVE / CWE / advisory:** none remediated. Controls: CWE-330, CWE-345, CWE-294, CWE-613, CWE-285, CWE-20, CWE-532; NIST SC-13, SI-10, AC-3, AU-10
- **Severity:** not scored; KEV n/a.
- **Affected:** gateway `bench_queue.go`, new `bench_sched.go`, `nexus_fabric_config.go`; `P2P-AI-Nodes/Go/internal/benchprov`, `cmd/p2pbench`
- **What changed:** who runs a shard is drawn with crypto/rand among active capable providers (the submitter excluded),
  so a publisher cannot steer its model to a friendly grader; providers can (or, with `GATEWAY_BENCH_ADVERTS=required`,
  must) sign a short-lived capability advert bound to their API key; the lease records the advert's node key in the
  signed queue log and an uploaded result record must carry that key and the job's model; back-dated automatic jobs
  need a full admin key and a posting time within the last year.
- **Why it is secure now:** unpredictable assignment (CWE-330), integrity binding of results to the advertised signer
  (CWE-345, AU-10), replay and staleness limits on adverts (CWE-294, CWE-613), least privilege for back-dating (AC-3).
- **Verification:** `go test -race ./...` in both modules
  (`HistoryTest/runs/2026-12-21_115607Z_gateway_6abb33e`: gateway all ok; one unrelated `internal/reach` timing test
  failed under load and passed 3/3 alone, see its note); real end to end with adverts required
  `HistoryTest/runs/2026-12-21_120243Z_bench_6abb33e` (pass). SAST replay (gosec v2.30.0 on the three Go modules,
  Semgrep 1.184.0 `p/default` on the changed files): one new high finding from NBS-17 fixed (gosec G115 free-disk
  arithmetic in `benchprov/disk_unix.go`, now bounded), five reviewed and baselined as **accepted risk**
  (operator-chosen key file paths, operator's own runner with fixed argv; see `docs/files/sast-baseline.md`); gate PASS.

## 2026-12-21 — Node co-signed served records for paid jobs (NSR-33b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-347, CWE-345, CWE-294, CWE-639, CWE-20, CWE-190, CWE-200
- **Severity:** n/a (new, only active with paid jobs on)
- **Affected:** gateway `pay_served.go`, `pay_settle.go`, `node_attach.go`, `server.go`; node `job_attest.go`, `executor.go`
- **What changed:** paid jobs get a gateway nonce inside the signed node command; the node signs what it produced
  with its identity key under its own domain prefix; the gateway verifies against the hello-proven key, deletes any
  node-sent "verified" field first, and writes one served record per nonce, signed under a separate prefix. Payouts
  go to a contributor only for co-signed records; totals are per key (CWE-639). The nonce is stripped for HTTP,
  federation and relayed nodes; internal fields never reach answers (tested).
- **Why it is secure now:** a payout needs both the node's and the gateway's signature (CWE-347); a node cannot
  claim another job's or another node's work (nonce + session key, CWE-294/CWE-345); the ledger refuses edited or
  unknown lines at start (NIST AU-9).
- **Verification:** gateway `go test -race ./...` 22 packages pass ([HistoryTest/runs/2026-12-21_115120Z_gateway_7197867](../HistoryTest/runs/2026-12-21_115120Z_gateway_7197867/RUN.md)); node suite
  ([HistoryTest/runs/2026-12-21_114758Z_node-go_7197867](../HistoryTest/runs/2026-12-21_114758Z_node-go_7197867/RUN.md): one feature-list assertion updated, re-run [HistoryTest/runs/2026-12-21_114943Z_node-go_7197867](../HistoryTest/runs/2026-12-21_114943Z_node-go_7197867/RUN.md) pass).
## 2026-12-21 — Benchmark provider keeps nothing and runs only what fits (NBS-17)
- **Type:** hardening (new opt-in program designed fail-closed; no vulnerability remediated)
- **CVE / CWE / advisory:** none remediated. Controls: CWE-250, CWE-319, CWE-522, CWE-526, CWE-532, CWE-78, CWE-59, CWE-22, CWE-377, CWE-459, CWE-20, CWE-345, CWE-400, CWE-732; NIST AC-6, SC-8, SC-28, SI-10, MP-6
- **Severity:** not scored; KEV n/a.
- **Affected:** new `P2P-AI-Nodes/Go/cmd/p2pbench`, `internal/benchprov`; `internal/node/mem.go`; gateway `bench_queue.go`, `nexus_fabric_config.go`
- **What changed:** the provider refuses root, reads its key from an owner-only file, talks https (http only to
  loopback), validates every lease field by pattern before it reaches a path, argument or variable, starts the runner
  without a shell and with a minimal environment (no API key), caps its log, accepts only a regular `result.json`
  (no links), and removes the random-named 0700 workspace on every exit path plus a start-up sweep that touches only its
  own name pattern and never follows links. Gateway result uploads are checked against the stated SHA-256 and size,
  capped at 1 MiB, stored under the digest (no request text in paths) and readable only by the job's owner or an admin.
- **Why it is secure now:** least privilege (AC-6), media sanitisation of job data after use (MP-6, owner rule),
  input validation (SI-10), integrity of uploaded results (CWE-345), transport confidentiality of the key (SC-8).
- **Verification:** `go test -race ./internal/benchprov` (5 tests) and `go test -race ./internal/gateway -run TestBench`
  (8 tests); end to end `HistoryTest/runs/2026-12-21_113729Z_bench_e074ef1` (pass).

## 2026-12-21 — Exchange price feeds for paid quotes (NSR-37)
- **Type:** hardening (new outbound reads, designed fail closed)
- **CVE / CWE / advisory:** none; controls for CWE-918, CWE-601, CWE-345, CWE-400, CWE-20, CWE-681, CWE-190, CWE-117, CWE-636
- **Severity:** n/a (new feature, off unless a price list names a `price_feed`)
- **Affected:** `internal/gateway/pay_prices.go` (new), `pay_quotes.go`, `pay_settle.go`, `server.go`
- **What changed:** quotes can be priced in non-pegged tokens from public exchange tickers. Hosts and paths are
  constants (operators choose only symbols matching `^[A-Z0-9]{2,10}$` and USD/USDT/USDC), redirects refused,
  TLS verification on, 5 s timeout, 64 KiB answers, numbers parsed with `math/big` and range-checked; median of
  >= `min_sources` fresh answers, option dropped when they disagree by more than `max_spread_bps` or are older than
  `max_age_s`; amount rounded up and bounded to u64 (Solana/Sui) or uint256 (EVM); answer bodies never logged.
- **Why it is secure now:** no configuration can reach a non-listed host (CWE-918), one bad exchange cannot set the
  price (CWE-345), and every failure removes the priced option instead of quoting a guess (CWE-636).
- **Accepted risk:** USDT/USDC-quoted tickers are counted as USD; mitigated by the spread check when USD-quoted
  sources are listed (documented in pay-quotes.md).
- **Verification:** `go test -race -count=1 ./...` 22 packages pass ([HistoryTest/runs/2026-12-21_112656Z_gateway_14c1e23](../HistoryTest/runs/2026-12-21_112656Z_gateway_14c1e23/RUN.md)); live read of the
  12 tickers ([HistoryTest/runs/2026-12-21_113202Z_gateway_14c1e23](../HistoryTest/runs/2026-12-21_113202Z_gateway_14c1e23/RUN.md)).
## 2026-12-21 — Benchmark queue with signed receipts and a tamper-evident log (NBS-15)
- **Type:** hardening (new opt-in feature designed fail-closed; no vulnerability remediated)
- **CVE / CWE / advisory:** none remediated. Controls: CWE-345, CWE-330, CWE-208, CWE-312, CWE-639, CWE-204, CWE-636, CWE-59, CWE-732, CWE-20, CWE-502, CWE-400, CWE-770, CWE-117, CWE-532; NIST AU-9, AU-10, AC-3, CM-7, SC-13
- **Severity:** not scored; KEV n/a.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/bench_queue.go`, `bench_queue_test.go`; `nexus_fabric_config.go`, `server.go`
- **What changed:** new `/v1/bench/...` routes, off unless `GATEWAY_BENCH=on`. Queue order comes only from the
  gateway's Ed25519-signed receipt (or the scheduler's catalog posting time); the log file is owner-only, refuses links,
  is fsynced per change and every line carries the previous line's SHA-256 and a signature with a dedicated queue key;
  any line that fails stops all routes with 503 and the file is never written over. Lease tokens are 32 CSPRNG bytes
  bound to the holder key, compared in constant time and stored only as SHA-256. Jobs are owner-only; a key never
  gets a shard of its own job; claims must cover the shard's disk, RAM, VRAM and modality. Caps per key, per provider,
  in total and on the file size refuse new work instead of dropping queued work.
- **Why it is secure now:** integrity and non-repudiation of queue order (NIST AU-10), durable audit trail (AU-9),
  least privilege on objects (AC-3, OWASP API1), fail-closed load (CWE-636), resource limits (CWE-770).
- **Verification:** `go test ./internal/gateway -run TestBench -race` (7 tests pass) and the full Go job;
  `HistoryTest/runs/2026-12-21_112027Z_gateway_a3b52ec`.

## 2026-12-21 — A2A push notifications with an SSRF guard (A2A-4b)
- **Type:** hardening (new opt-in outbound feature designed fail-closed; no vulnerability remediated)
- **CVE / CWE / advisory:** none remediated. Controls: CWE-918, CWE-350, CWE-601, CWE-319, CWE-295, CWE-113, CWE-522, CWE-532, CWE-639, CWE-400, CWE-770, CWE-183; NIST SC-7, SC-8, AC-3, IA-5, AU-3; OWASP API7
- **Severity:** not scored; KEV n/a. Material property: the gateway can now call a client-chosen address, only when the operator switches it on and lists the hosts.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/a2a_push.go`, `a2a_push_test.go`; `a2a.go`, `a2a_rest.go`, `config.go`, `admin_ui.go`, `server.go`
- **What changed:** A2A 1.0 push notification configs and deliveries behind `GATEWAY_A2A_PUSH` + `GATEWAY_A2A_PUSH_HOSTS`.
- **Why it is secure now:** operator host allow-list with no wildcard (CWE-183); https on 443 with normal TLS checks (CWE-319, CWE-295); the dialer's Control hook checks the address actually connected to, so DNS rebinding to internal ranges fails (CWE-918, CWE-350); no proxy and no redirects (CWE-601); token and credential header-safe (CWE-113), in memory only, never echoed or logged (CWE-522, CWE-532); only the task's own key manages its configs (CWE-639); bounded tables, concurrency, attempts and answer reads (CWE-400, CWE-770).
- **Accepted / open risk:** a listed host that the operator does not control can receive task status (including the approval request's arguments) for tasks whose owner points a webhook there; keep the list narrow. Deliveries need direct outbound https.
- **Verification:** Go job replay pass ([run](../HistoryTest/runs/2026-12-21_100905Z_gateway_af028fa/RUN.md)).

## 2026-12-21 — Mainline DHT (BEP-5) codec hardened against hostile datagrams (P01/P06)
- **Type:** hardening (new parser on an untrusted network surface, designed fail-closed; no vulnerability being remediated)
- **CVE / CWE / advisory:** none (standard library only). CWE-400/CWE-770 (size, depth and element caps on bencode; bounded routing table and contact counts), CWE-674 (bounded recursion depth), CWE-190/CWE-129 (lengths and integers range/overflow-checked before slicing or allocating), CWE-20 (strict canonical bencode and strict KRPC shape), CWE-330 (crypto/rand node ids), CWE-345/CWE-918 (a discovered contact is a hint — no DNS/socket/trust), CWE-362 (RWMutex routing table), CWE-209 (generic errors). NIST SC-5; CISA Secure-by-Design.
- **Severity:** not scored. Material property: the DHT codec parses arbitrary UDP from unauthenticated peers within strict bounds and never dials or trusts a parsed contact.
- **Affected:** new `P2P-AI-Gateways/Go/internal/dht/{bencode,node,routing_table,krpc}.go` and `dht_test.go`.
- **What changed:** adds the bencode/KRPC codec, Kademlia distance/compact-contact parsing and a bounded k-bucket routing table; no socket is opened (the transport is a follow-up).
- **Why it is secure now:** untrusted input is bounded before and during parsing (CWE-400/770/674) and every length/integer is validated before use (CWE-190/129); non-canonical or wrong-shape messages fail closed (CWE-20); the routing table is size-bounded and keeps proven contacts over unproven newcomers (eclipse-resistance); a contact is only a hint, so parsing cannot cause a dial or confer trust (CWE-345/918).
- **Accepted / open risk:** this is codec + routing table only; when a transport is wired it must reuse the hardened discovery socket (non-public-source checks, rate limiting) already in `nexus-swarm`/`discovery`, and the DHT must not be the sole trust anchor for dialing (signed-advert path stays authoritative).
- **Verification:** `HistoryTest/runs/2026-12-21_084608Z_gateway_f1ccb8e/` — 14 unit tests incl. hostile-bencode rejection (trailing bytes, leading-zero/`-0` ints, length overflow, past-end strings, unsorted/duplicate dict keys, over-depth, over-size), compact-contact length validation, bucket-bound (≤K), and malformed-KRPC rejection; `go test -race ./internal/dht/` ok; `go build ./...`/`go vet`/gofmt(go1.27.5) clean.

## 2026-12-21 — Measured diagnostics benchmark replaces a fabricated figure (P09)
- **Type:** hardening (published-data authenticity; honesty/truth fix)
- **CVE / CWE / advisory:** none. CWE-1390 (the published benchmark must reflect real hardware, not a fabricated sample), CWE-400/CWE-835 (the micro-benchmark is bounded and runs at most once per process so a public GET flood cannot trigger repeated benchmarking), CWE-78/CWE-22 (`/proc/meminfo` read with a fixed path, no command, 64 KiB-bounded), CWE-200/CWE-532 (only numeric hardware figures and flags are published). NIST SC-5, AU-9, AC-3; CISA Secure-by-Design.
- **Severity:** not scored. Material property: the public diagnostics feed no longer advertises an invented 800 GB/s throughput on every node; it publishes this node's measured bandwidth/size and marks every unmeasured field as such.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go`, `diag_benchmark_test.go`; one handler change in `fullstack_uacl_and_mesh_api.go` (the `benchmarks` block).
- **What changed:** the hard-coded `PeerBandwidthSpec{VramBwGBs: 800, …}` sample peer is gone; `predicted_colibri_moe_tok_per_sec` is computed from a measured spec and the feed carries measured/absent provenance flags and a `measurement_basis` string.
- **Why it is secure now:** no hardware is fabricated (VRAM/NVMe are reported absent unless a real probe fills them, CWE-1390); the measurement is bounded and cached at most once per process, so the public endpoint cannot be used to force repeated benchmarking (CWE-400/835); the kernel-file read is fixed-path and length-bounded (CWE-78/22/400); the output exposes no secrets or paths (CWE-200/532); the block stays deny-by-default behind the `diagnostics.benchmarks.public` scope with the existing per-field UACL filtering (NIST AC-3).
- **Accepted / open risk:** VRAM and NVMe are not probed on this gateway build (reported absent, not faked); a real GPU/disk probe is a follow-up. RAM size is measured only on Linux; elsewhere it is flagged unmeasured. The bandwidth figure is a short streaming-copy estimate (labelled in `measurement_basis`), sufficient for peer ranking.
- **Verification:** `HistoryTest/runs/2026-12-21_073936Z_gateway_7989aff/` — 6 unit tests (bandwidth positive/bounded, Linux `/proc/meminfo`, fabricates-nothing, cached-once, GPU-less avoids the fake VRAM floor, real-GPU uses real VRAM); full `go test -race ./internal/gateway/` = ok 237.480s; gofmt(go1.27.5)/vet/`go build ./...` clean.

## 2026-12-21 — A2A federation agent directory (opt-in, A2A-4a)
- **Type:** hardening (new opt-in interface designed fail-closed)
- **CVE / CWE / advisory:** none (standard library only). CWE-345, CWE-347 (member cards must verify with the published key; the directory is signed with the hub's card key), CWE-306 (directory needs a key), CWE-918, CWE-319 (https card addresses, JSON-RPC on the card's host), CWE-20 (strict body allow-list, 32 KiB cap), CWE-74/CWE-150 (printable names), CWE-770 (512 entries, one per member), CWE-294/CWE-613 (one-hour validity), CWE-117/CWE-779 (fixed-word refusal log, once per join), CWE-522 (only public material leaves a member); NIST AC-2, AC-3, AC-6, IA-2, SC-8, SC-13, AU-3; owner decision D6.
- **Severity:** not scored. Material property: a hub vouches, with its pinned key, that an approved trusted member published this card and key; nothing more.
- **Affected:** new `a2a_directory.go`, `a2a_directory_test.go`; `a2a.go` (route), `config.go`, `admin_ui.go`, `federation_hub.go`, `federation_member.go`.
- **What changed:** `GATEWAY_A2A_DIRECTORY` lets members publish their signed A2A card to their hub and lets the hub serve a signed directory of them.
- **Why it is secure now:** only admin-approved `trusted` members are accepted and listed, checked again at every directory request so revocation takes effect at once (NIST AC-2/AC-3, D6); each card is verified against the key sent with it and its RPC address must be on its own https host (CWE-347, CWE-918); clients verify the directory with the hub key they pinned and then each member card with the listed key before a person adds it.
- **Accepted / open risk:** a compromised but still trusted member can publish a misleading card name; clients show entries as suggestions with the member id. Entries are in memory and disappear on hub restart until members re-join.
- **Verification:** `HistoryTest/runs/2026-12-21_043013Z_gateway_ffdadd6/` (TestA2ADirectory* 3/3 incl. public/revoked members not listed, no-key 401, wrong key / foreign host / plain http / unknown field / bad op refused, switch off 404; full `go test -race ./...` ok; govulncheck: no vulnerabilities), `2026-12-21_043509Z_docs_ffdadd6/` (API docs 0 missing). gosec: no finding in the new file. gitleaks: clean.

## 2026-12-21 — Opt-in A2A 1.0 server on the gateway
- **Type:** hardening (new opt-in interface designed fail-closed; no vulnerability being remediated)
- **CVE / CWE / advisory:** CWE-306, CWE-639, CWE-918, CWE-345, CWE-644, CWE-74, CWE-20, CWE-400, CWE-770, CWE-1287, CWE-209, CWE-532, CWE-319; NIST AC-3, AC-4, AC-6, IA-2, SC-8, SC-13, CM-7, AU-3; OWASP API1, API7, API8. No CVE (standard library only, no dependency change).
- **Severity:** not scored. Material property: a second protocol door to agent runs that adds no capability a key lacks on `/v1/agents/runs`.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/a2a.go`, `a2a_rest.go`, `a2a_test.go`; `config.go`, `server.go`, `admin_ui.go` (settings and route).
- **What changed:** `GATEWAY_A2A` (off by default) serves a signed Agent Card and the A2A 1.0 JSON-RPC and HTTP+JSON bindings, translating tasks to agent runs.
- **Why it is secure now:** every operation needs a key (CWE-306); tasks are looked up per key, another key's task answers TaskNotFound (CWE-639); write approvals stay mandatory and digest-bound (NIST AC-3); no push notifications and no url/raw parts, so no client-chosen fetch (CWE-918); card URL from configuration, never the Host header (CWE-644), signed with its own Ed25519 key that must differ from every other gateway key (CWE-345, NIST SP 800-57); card name cleaned of control, zero-width and bidi characters (CWE-74); allow-listed, size-capped input (CWE-20, CWE-400); version pinned to 1.0 (CWE-1287); refused at start on public node pools (owner decision D6, NIST AC-4); https-only public URL (CWE-319); fixed error texts and id-only logs (CWE-209, CWE-532).
- **Accepted / open risk:** clients that skip card-signature checks can be fooled by a look-alike host (the NEXUS client pins the key); `ListTasks` pages by offset over in-memory run records.
- **Verification:** 9 `TestA2A*` tests with `-race` pass ([run](../HistoryTest/runs/2026-12-21_034330Z_gateway_8be47e1/RUN.md)); local replay of the CI go job (gofmt, vet, `go test -race ./...`, build) and govulncheck v1.9.0 pass ([run](../HistoryTest/runs/2026-12-21_034417Z_gateway_8be47e1/RUN.md)); gosec v2.30.0 on the new files: one low G104 fixed; semgrep p/default: warnings only (JSON bodies with nosniff), no high findings.
## 2026-12-20 — NR-7/NR-8 parity gate and GPU VRAM reporting
- **Type:** hardening + accuracy fix (dual-engine PC findings; no vulnerability being remediated)
- **CVE / CWE / advisory:** CWE-20 (input validation — bounded VRAM figure, validated `--think`), CWE-400 (resource bounds — 5 s probe timeout, capped size), CWE-78 (no shell/arg injection — fixed argv), CWE-636 (fail-closed unchanged), CWE-532/CWE-200 (no secret/PII in output, unchanged). No CVE (first-party logic, no dependency change). NIST SI-13, SC-5, CM-6.
- **Severity:** not scored (internal accuracy/robustness of a test gate and node hardware probe). Material properties: a reasoning model can now be graded instead of forced to 0; a node's reported VRAM and native-resident size reflect reality instead of a 4 GB/4 GiB placeholder.
- **Affected:** `scripts/nexus_parity_gate.py` (new `--think`, sent to both engines), `P2P-AI-Nodes/Go/internal/node/native_lane.go` (`vram_bytes` = container size), `P2P-AI-Nodes/Go/internal/node/gpu.go` (Windows registry 64-bit VRAM, bounded). Docs: dual-engine-slot-split, nexus-native-lane, nexus-parity-gate, node-hardware-claims.
- **What changed:** (1) `--think {auto,off,on}` disables/enables the reasoning phase identically on Ollama and the runtime so thinking models are graded on their answer within the greedy window; default `auto` = unchanged. Under `--think off` the gate also strips one leading `<think>…</think>` block from each answer (linear find, no regex, CWE-1333) so a runtime that ignores the flag but still emits an empty think prefix is still compared on its answer. (2) Native models report their container byte size as `vram_bytes` instead of 0 (the gateway's flat 4 GB by-name fallback oversized a 1.9 GB container). (3) The Windows WMI fallback reads `HardwareInformation.qwMemorySize` (64-bit) from the registry and prefers it over the 4 GiB-capped `AdapterRAM`; each controller is mapped via `Enum\<PNPDeviceID>\Driver` → `Control\Class\{…}\000N` (a `MatchingDeviceId` prefix match misses cards whose `PNPDeviceID` carries `SUBSYS`); the device list is still only `Win32_VideoController`, and any OS VRAM value is clamped to 2048 GiB.
- **Why it is secure now:** the registry read is read-only with a fixed argv (no interpolation, CWE-78) under a 5 s timeout (CWE-400); on any failure it degrades to today's WMI path, never worse; a corrupt/hostile OS VRAM value cannot inflate a claim (bounded, CWE-20) and the gateway clamps `vram_bytes` again to [0, 1<<50]; the parity gate stays fail-closed and never prints the token; `--think` is a trusted operator flag sent to both engines so it cannot bias the comparison.
- **Accepted / open risk:** `vram_bytes` is the container's weight bytes, an estimate, until the runtime reports live resident memory (`TODO(NR-8)`). The Windows registry correlation is verified only on a real Windows host — a PC-pass item, not cloud CI.
- **Verification:** `python3 -I scripts/test_nexus_parity_gate.py` → 31 pass (incl. `--think off` leading-think-block strip and `strip_leading_think` start-only); `GOTOOLCHAIN=go1.27.5 go test ./internal/node/` → pass (`TestNativeWireReportsContainerSizeAsVRAM`, `TestParseWMIRegistryVRAM` with the Enum→Driver→Class qwMemorySize map). Runs (recheck head d7acb37): [parity-gate](../HistoryTest/runs/2026-12-20_224839Z_toolkits_d7acb37/RUN.md), [node-go](../HistoryTest/runs/2026-12-20_224900Z_node-go_d7acb37/RUN.md).
## 2026-12-20 — Split-brain reconcile for discovery
- **Type:** hardening (new capability; both roadmap items were MISSING)
- **CVE / CWE / advisory:** CWE-345 (data authenticity across a partition), CWE-20 (input validation), CWE-400 / CWE-770 (resource bounds), CWE-190 (int handling), CWE-1333 (ReDoS — avoided, no regex), CWE-200 / CWE-532 (info exposure); NIST AC-3; CISA Secure-by-Design. No CVE (first-party logic, no dependency change).
- **Severity:** not scored (internal discovery recovery mechanism). Material property: after a split, the two views are merged deterministically, a newer advertisement heals an old one, and an identity change or an unresolvable same-version divergence is surfaced rather than silently merged.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/split_brain_reconcile.go` (pure function; nothing else changed).
- **What changed:** added `Reconcile(mesh, central []ReconcileRecord) ReconcileResult` with `ReconcileRecord` / `ReconcileConflict` / `ReconcileStats`, and a `SideOf` helper. Per id: union of disjoint; higher-seq-wins for both-sides same-key; agreed-kept-once; `same_seq_different_content` and `public_key_mismatch` are conflicts excluded from the merge.
- **Why it is secure now:** a key change for an id across the split is treated as a possible impersonation and never merged (CWE-345); a genuine same-version divergence is left to an operator rather than guessed (fail-closed, AC-3); malformed records are dropped not merged; views are capacity-bounded; output is deterministic (reproducible recovery) and leaks no content.
- **Accepted / open risk:** resolution layer only — records must already be signature-verified by the advert layer; collecting the views and acting on the result is a follow-up; conflicts are intentionally not auto-resolved.
- **Verification:** `go test -race` (go1.27.5), 11 tests pass (union, heal-by-seq, agreed-once, same-seq-different-content conflict, key-mismatch conflict, malformed-drop, within-view dedupe, deterministic order, oversized fail-closed, SideOf, keyless merge). Run: [HistoryTest](../HistoryTest/runs/2026-12-20_221627Z_gateway_39d85fe/RUN.md).
## 2026-12-20 — Mutual opt-in handshake for discovery
- **Type:** hardening (replaces a STUB that let one side declare a mutual relationship unilaterally)
- **CVE / CWE / advisory:** CWE-347 (signature verification), CWE-290 / CWE-345 (authenticity / key pin), CWE-294 (replay), CWE-324 / CWE-613 (expired credential), CWE-20 (input validation), CWE-1333 (ReDoS — avoided, no regex), CWE-400 / CWE-770 (resource bounds), CWE-330 (CSPRNG nonce), CWE-200 / CWE-209 / CWE-532 (info exposure); FIPS 186-5; NIST SC-13, IA-7, SC-12, AC-3. No CVE (first-party logic, no dependency change).
- **Severity:** not scored (internal gateway discovery mechanism). Material property: a cross-boundary discovery tier (mesh↔central) can no longer be enabled by one side alone — it requires a signed opt-in from **both** sides, bound to a key and a time window.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/mutual_optin_handshake.go`. The mesh-discovery API (`fullstack_uacl_and_mesh_api.go`) is unchanged by this commit; its local `MutualDiscoveryPolicy` construction is what this handshake is built to replace (wiring is a separate follow-up).
- **What changed:** added `OptInOffer` / `SignedOptInOffer`, `SignOptInOffer` / `VerifySignedOptInOffer` (Ed25519 over the domain-separated canonical `NEXUS-MESH-OPTIN-HANDSHAKE-v1\x00` pre-image, with optional constant-time key pin and a freshness window), `NegotiateMutualOptIn` (verifies the peer offer, requires opposite sides, returns the intersection policy or the zero policy fail-closed), `OptInReplayGuard` (bounded nonce set) and `GenerateOptInNonce` (CSPRNG).
- **Why it is secure now:** a peer offer becomes trusted only when its Ed25519 signature verifies over the canonical bytes (not when a signature field is merely present); an optional pin ties it to a known peer; a captured offer is rejected by nonce + a short validity window; every field is bounded and charset-checked with no regex engine; and the negotiated policy is the intersection of both offers (deny by default). The handshake makes no peer-trust decision beyond the policy — a selected tier is only *what discovery may do*; dialling a peer still needs the signed-advert + cert-pin step (CWE-345).
- **Accepted / open risk:** mechanism only — offers are not yet exchanged over a transport, and the live API still builds a local policy until the one-call wiring follow-up lands; the replay guard is per-process (not shared across replicas), mitigated by a short `expires_at`.
- **Verification:** `go test -race` (go1.27.5) on the gateway package, 12 handshake tests pass (sign/verify round-trip, tampered-payload, tampered-signature, wrong-key-pin, expired/not-yet-valid, malformed-shape, mutual-intersection, fail-closed-on-bad-peer, same-side rejection, negotiated-policy-feeds-failsafe-chain, replay, bounded-guard-fail-closed). Run: [HistoryTest](../HistoryTest/runs/2026-12-20_220057Z_gateway_37f7db5/RUN.md).

## 2026-12-20 — Failsafe discovery probe + escalation engine
- **Type:** hardening (replaces a STUB that reported unverified tier health)
- **CVE / CWE / advisory:** CWE-285 / CWE-862 (authorization), CWE-400 / CWE-770 / CWE-835 (resource/loop bounds), CWE-248 (uncaught exception), CWE-200 / CWE-532 (info exposure), CWE-20 (input validation); NIST AC-3, SI-13, SC-5. No CVE (first-party logic, no dependency change).
- **Severity:** not scored (internal gateway discovery mechanism). The material property: discovery can no longer claim a tier healthy without probing it, and can never escalate onto a policy-forbidden tier.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/decentralized_discovery_escalation.go`. The mesh-discovery API (`fullstack_uacl_and_mesh_api.go`) is unchanged by this commit; its hard-coded availability map is the thing this engine is built to replace (wiring is a separate follow-up).
- **What changed:** added `EscalateDiscovery(ctx, policy, probes, opts)`. It computes the permitted tier order via the existing `ResolveFailsafeDiscoveryChain` using a presence map (a tier with no probe = not available), then probes permitted tiers in decentralized-first order under a per-tier timeout and an overall deadline, recovering any probe panic as unavailable, and returns the first tier that answers (or an empty, fail-closed selection with a full trace). `StaticProbe` builds a known-liveness probe.
- **Why it is secure now:** selection is gated by the mutual-opt-in policy (a forbidden centralized tier can never be chosen, AC-3); unknown/failed/slow/panicking tiers are treated as down (fail-safe, SI-13); the walk is time- and work-bounded (no hang, no goroutine fan-out); traces carry only clamped, non-sensitive status. It makes no peer-trust decision — a selected tier is only *where to look*; peer authentication stays the signed-advert + cert-pin step (CWE-345).
- **Accepted / open risk:** concrete transport probes (DHT/mDNS/STUN) do not exist yet (P01), so in production every tier without a real probe is reported unavailable until one is supplied — safe, but discovery is only as live as its probes. Wiring the API to this engine is a tracked follow-up.
- **Verification:** `go test -race` (go1.27.5) on the gateway package, 11 escalation tests pass (first-tier-wins, escalate-past-unavailable, policy-forbidden-never-selected, mesh-central-needs-full-opt-in, no-probe-fail-closed, panic-contained, probe-timeout, overall-deadline, exhausted, option-clamping, reason-clamp). Run: [HistoryTest](../HistoryTest/runs/2026-12-20_210142Z_gateway_9f1de64/RUN.md).

## 2026-12-20 — Gateway data files and embodied commons owner-only on Windows
- **Type:** patch
- **CVE / CWE / advisory:** CWE-732 (incorrect permission assignment), CWE-276; no CVE
- **Severity:** not scored (local; on a shared Windows machine any signed-in user could read or change gateway state, keys' usage records and commons packs); KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/core.go` (`writeFileAtomic`), `embodied_commons.go`, Windows builds only, every version before this fix
- **What changed:** `writeFileAtomic` creates its temp file with `accounts.CreatePrivateTemp` (Windows: protected DACL for the current user and SYSTEM set by `CreateFile`, `CREATE_NEW`, so the renamed file never carries inherited entries); the commons folder and `packs` get `accounts.RestrictDir` (protected, inheritable owner-only DACL) at every start. POSIX behaviour unchanged (0600/0700).
- **Why it is secure now:** access limited to the owner (NIST AC-3, AC-6; ASVS V12.1), set at creation so there is no window with inherited access (CWE-367); same helper OpenSSH-style rule already used by the accounts service.
- **Verification:** found by PC check ENW-PC-1 (2026-12-20, adb7893f3); cloud: `GOOS=windows go vet ./internal/accounts ./internal/gateway`, `go vet` + full `go test ./internal/accounts ./internal/gateway` pass, new tests read real mode bits/DACL. Windows recheck of ENW-PC-1 PASSED 2026-12-20 on 6281009fe (loose folder repaired at first start; only the user and SYSTEM on commons, packs, index.json, pk_*.json, state.json). HistoryTest run linked in CHANGELOG.

## 2026-12-20 — Paid chat jobs settle through an x402 facilitator with signed receipts (NSR-33)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new opt-in feature); controls for CWE-347, CWE-294, CWE-639, CWE-918, CWE-117, CWE-532, CWE-20
- **Severity:** n/a; off by default
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/pay_settle.go`, `server.go`, `config.go`, `admin_ui.go`
- **What changed:** paid jobs need a payment that matches a gateway-signed, key- and job-bound quote (taken once), verified and settled by an operator-fixed https facilitator before the job runs; output limited to the paid amount; signed receipts kept in an owner-only, fsync'd ledger that must verify at start; facilitator reason codes allow-listed before echoing; bearer token from an owner-only file, never logged.
- **Why it is secure now:** money is only taken against an offer the gateway signed (CWE-347), once (CWE-294), for the right key (CWE-639); records are tamper-evident (NIST AU-9, AU-10); the gateway connects only to the configured facilitator (CWE-918). Accepted risk: the facilitator is trusted to report settlement truthfully; operators reconcile receipts against the chain.
- **Verification:** `pay_settle_test.go` with a fake facilitator, full `go vet` + `go test -race ./...`; HistoryTest run linked in `docs/CHANGELOG.md`.

## 2026-12-20 — Skip gate: protected-runner test required only on unelevated Windows runs
- **Type:** accepted risk
- **CVE / CWE / advisory:** none (CWE-754 control scope)
- **Severity:** n/a
- **Affected:** `scripts/check_required_tests.py`, `scripts/required-tests.txt`, `P2P-AI-Nodes/Go/cmd/p2psandbox/main_windows_test.go`
- **What changed:** `sandbox.TestJobCannotEndAProtectedRunner` checks that a low-integrity job cannot end the runner. An elevated token's Administrators group bypasses that DACL by design, and the runner refuses to run elevated (`CheckNotElevated`), so the test skips when elevated. GitHub's Windows runners are elevated, so the gate now requires this test only on unelevated Windows runs (`[windows-unelevated]`). `TestOpenLogFile` no longer skips on GitHub: it expands the 8.3 temp path first.
- **Why it is secure now:** the protection is still verified on every unelevated Windows run (the owner's PC batch), and the runner's own refusal to run elevated is unchanged. The gate drops the requirement only when Windows positively reports an elevated token; a failed check keeps it (fails closed, NIST SA-11, SI-10). Accepted gap: GitHub-hosted CI alone no longer catches a regression in this one protection. The PC batch must run before release.
- **Verification:** `python3 -I scripts/test_check_required_tests.py` (36 OK, including the new tag cases); the gate on the Linux replay reports passed 1061 patterns; `GOOS=windows go vet` and `go test -c` for `cmd/p2psandbox` and `internal/sandbox` build cleanly. The Windows run itself is pending GitHub and the PC.

## 2026-12-19 — Remove unpatched /usr/bin/pebble from Ubuntu-based images
- **Type:** hardening
- **CVE / CWE / advisory:** Go stdlib CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053 (as reported by trivy 0.76.1 for `usr/bin/pebble`, Go 1.27.3); CWE-1104
- **Severity:** HIGH per trivy; EPSS / KEV not checked here; the binary is never executed by these images
- **Affected:** `P2P-AI-Distributed/CPP/Dockerfile` (p2p-ai/runtime-tests), `deploy/Dockerfile.node.rust`, `deploy/Dockerfile.node.cpp`; base `ubuntu:26.04@sha256:a8417def…` (also the current `26.04` tag on 2026-12-19)
- **What changed:** `rm -f /usr/bin/pebble` in the final stage, before the unprivileged user is created.
- **Why it is secure now:** least functionality (NIST CM-7) and flaw remediation (SI-2): the vulnerable binary is not in the final filesystem, so trivy no longer reports it. Remove the line when the pinned base ships a rebuilt Pebble.
- **Verification:** trivy 0.76.1 image scan of the pinned base reports `usr/bin/pebble (gobinary)` 6 HIGH; the same base with the `rm` layer reports no gobinary target (remaining OS findings in that bare test image are fixed by the images' pinned apt step). The full runtime-tests image cannot be built in the cloud container (github.com archive downloads refused), so the GitHub `Gateway + node compose smoke` run is the final check.

## 2026-12-19 — Hybrid post-quantum signatures accepted on embodied packs (Go reader, NTI-106)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new opt-in capability); controls for CWE-347 (improper verification of cryptographic signature), CWE-20; NIST SC-13; FIPS 204 (ML-DSA)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `P2P-AI-Nodes/Go/embodiedpack/{hybrid.go, embodiedpack.go, hybrid_test.go}`
- **What changed:** the Go pack reader accepts v2 envelopes signed with Ed25519 **and** ML-DSA-65, verifying both over a domain-separated message; v1 (Ed25519 only) is still accepted unless `NEXUS_REQUIRE_PQ` forces PQ (fail-closed on unknown values). All signature/public-key hex fields are length- and charset-checked without regexp (Go RE2 repeat cap makes `{3904}`/`{6618}` invalid).
- **Why it is secure now:** post-quantum readiness (FIPS 204 ML-DSA-65) retained alongside classical Ed25519 as a hybrid AND, so breaking either algorithm alone cannot forge a pack (NIST SC-13); strict input validation on every signature field (CWE-20). The verify message is byte-identical to the Rust writer, proven by a Rust→Go interop vector.
- **Verification:** `go test ./embodiedpack` (6 hybrid tests) + Rust↔Go ML-DSA-65 interop; HistoryTest run `2026-12-19_200905Z_node-go_62922cb`.

## 2026-12-19 — Confine UACL policy persist path to the gateway state directory
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22 (path traversal), CWE-23 (relative path traversal); NIST AC-3, SC-28
- **Severity:** n/a (defense-in-depth on an authenticated, admin-gated, opt-in path)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go`
- **What changed:** a client-supplied `persist_file` on the UACL policy update route now passes through `confinePersistPath`, which resolves the candidate and requires it to stay within the gateway `StateFile` directory, rejecting absolute paths (`/etc/…`, `C:\…`) and any `..` segment and requiring a `.json` target — on top of the route's existing `..` rejection.
- **Why it is secure now:** an authenticated admin cannot pivot the endpoint into writing files outside the state directory (CWE-22); deny-by-default containment relative to a fixed base (NIST AC-3). Note this is distinct from the dual-ledger receipt-signature verification, which is provided by main's `verifyDualReceipt` (NSR-35), not this change.
- **Verification:** `go build ./...` and `go test -race ./internal/gateway` (UACL/Persist cases) pass; full `internal/gateway` package pass (173s); HistoryTest run `2026-12-19_212342Z_gateway_881113e`.
## 2026-12-19 — gitleaks false positive: public USDC contract address in a test (accepted risk)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none (scanner false positive; CWE-798 rule class)
- **Severity:** none: the value is a published on-chain token contract address, not a credential
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/pay_quotes_test.go:25` in commit 9a26ced3 (`testEVMToken`)
- **What changed:** one exact fingerprint (commit, file, rule, line) added to `.gitleaksignore`, row added to docs/files/gitleaks-config.md. No path or regex allowlist, so any other finding in the file or a later commit is still reported.
- **Why it is secure now:** the full-history secret scan stays on with upstream rules (NIST SA-11, IA-5(7)); the exception covers one known public identifier only.
- **Verification:** `gitleaks git --config .gitleaks.toml --redact --exit-code 1 .` (8.30.1) on a full clone: see the HistoryTest run for this change.

## 2026-12-19 — Skip gate: platform-tagged required tests fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-754
- **Severity:** none (CI correctness)
- **Affected:** `scripts/check_required_tests.py`, `scripts/required-tests.txt`, `.github/workflows/ci-cd.yml`
- **What changed:** required ids can be tagged `[windows]`/`[linux]`/`[macos]`; tagged ids are required only on that OS. An unknown or malformed tag, or a list left empty for the platform, exits 2. CI installs the hash-pinned GUI extras so required tray tests run instead of skipping.
- **Why it is secure now:** the gate still refuses skipped, missing or failed required tests on each platform, and a tag typo cannot silently drop a requirement (NIST SA-11, SI-10).
- **Verification:** `python3 -I scripts/test_check_required_tests.py` (31 tests OK) and the gate over local Go/pytest reports; see the HistoryTest run for this change.

## 2026-12-19 — Signed, key-bound, one-time price quotes for paid jobs (NSR-31)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new opt-in feature); controls for CWE-347, CWE-294, CWE-20, CWE-190, CWE-770, CWE-209
- **Severity:** n/a (no vulnerability fixed); off by default
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/pay_quotes.go`, `config.go`, `admin_ui.go`, `server.go`
- **What changed:** paid jobs can be priced by a gateway quote signed with its own Ed25519 key (separate from node, plan and federation keys by path and value), bound to the asking key and a job hash, valid 30-600 s, usable once; only USD-pegged assets are priced; strict input and overflow checks; open quotes capped at 10,000.
- **Why it is secure now:** a client can check that a price and pay-to address came from the gateway it pinned and were not changed (NIST SC-13, CWE-347); old or other people's quotes can't be replayed (CWE-294); key separation per NIST SP 800-57.
- **Verification:** `go test -race ./...` in `P2P-AI-Gateways/Go` and `pay_quotes_test.go`; HistoryTest run linked in `docs/CHANGELOG.md`.

## 2026-12-19 — Dual-ledger receipts: verify both Ed25519 signatures, refuse replays, hide list
- **Type:** patch
- **CVE / CWE / advisory:** none (in-house). CWE-347 (improper verification of cryptographic signature), CWE-294
  (replay), CWE-200 (receipts of all parties readable by any key).
- **Severity:** not scored. Impact: any API key could forge provider/consumer usage and earnings receipts and read
  every stored receipt; no money moved because settlement is not wired yet. KEV: no.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/dual_ledger.go` (`POST /v1/p2p/receipts`,
  `GET /v1/p2p/ledger/dual`), added 2026-12-18.
- **What changed:** `verifyDualReceipt` checks receipt id, mode, chain, exchange, tx-hash shape, two distinct 32-byte
  Ed25519 keys and BOTH signatures over `receiptCanonical` (prefix `NEXUS-DUAL-RECEIPT-v1\0`, fields one per line);
  a receipt id is stored once (409 on replay); the receipt list is shown to admin keys only.
- **Why it is secure now:** signatures are verified with Go's standard `crypto/ed25519` (NIST SC-13, IA-7); domain
  separation stops cross-protocol signature reuse; least privilege on the listing (NIST AC-6). Desktop core
  (`P2P-AI-Desktop/core/src/crypto_ledger.rs`) got the same check the same day (`DualReceipt::verify` with `ring`,
  replay refused) and both sides verify one shared signed vector
  (`P2P-AI-Gateways/Go/internal/gateway/testdata/dual-receipt-vector.json`). Also fixed: Rust wire names for zkSync Era
  and KuCoin were `zk_sync_era` / `ku_coin`, not the gateway's `zksync_era` / `kucoin`. Remaining: the gateway's
  replay memory holds the last 2000 ids, in memory.
- **Verification:** `go test -race ./internal/gateway/ -run 'Dual|VerifyDual'` (new `dual_ledger_verify_test.go`:
  tampered amount, fake/swapped signatures, same key both sides, bad id/mode/chain/hash refused; route 200/409/400;
  non-admin list hides receipts). Full `go test -race ./...`, `go vet`, `gofmt -l` in the commit message.

## 2026-12-19 — `--no-pull` follows Ollama 0.40 manifest links only into blobs/
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-59, CWE-22, CWE-345 considered)
- **Severity:** n/a (functional fix; no vulnerability)
- **Affected:** `scripts/p2p.py` (`model_manifest_files`), `docker-p2p --no-pull`
- **What changed:** a `manifests-v2/.../<tag>` symbolic link is followed only when it resolves to a regular,
  `sha256-<hex>`-named file directly inside the models folder's `blobs/`, and the manifest bytes must hash to that
  name; the copy reads the blob file, never the link. Every other link is still refused.
- **Why it is secure now:** the link cannot point outside the read-only-mounted folder's `blobs/` (CWE-59/22), and a
  manifest that was swapped or damaged fails the hash check (NIST SI-7). Blobs keep their existing in-container
  `sha256sum` check.
- **Verification:** `python3 -I scripts/test_p2p_runner.py` 86/86 (two new tests); local `docker-p2p --no-build
  --no-pull` with Ollama 0.40.13 models: 35/35 checks (HistoryTest run of 2026-12-19, compose replay).

## 2026-12-19 — Base images, Go toolchain and APT snapshot refreshed for trivy HIGH findings
- **Type:** CVE remediation (dependency refresh).
- **CVE / CWE / advisory:** the component-stack trivy job on `main` reported 13+ HIGH findings with fixed versions
  available in busybox, OpenSSL, glibc, shadow, the Go standard library and `golang.org/x/net` (per-CVE ids are in
  the Actions log of that job; they are not copied here unverified). CWE-1104 (unmaintained third-party components).
- **Severity:** HIGH per trivy (CVSS from the scanner's feed); EPSS/KEV not checked in this change.
- **Affected:** 45 Dockerfiles under `deploy/`, `P2P-AI-Distributed/CPP/`, `P2P-AI-Web/TypeScript/`; `go.mod`/`go.sum`
  of P2P-AI-Nodes/Gateways/Clients.
- **What changed:** digests re-pinned to the current upstream images; Go toolchain 1.27.5 and x/net v0.64.0; APT
  snapshot 20261218T000000Z; `apk upgrade --no-cache` in the three alpine:3.24 runtime stages and the web runtime stage (alpine 3.25,
  busybox CVE-2026-124747 fixed in 1.38.0-r12); pip uninstalled after install in `Dockerfile.node` and
  `Dockerfile.punch-python` (pip's vendored msgpack CVE-2026-114613/GHSA-6v7p-g79w-8964, urllib3
  CVE-2026-97687/CVE-2026-97689, setuptools CVE-2025-47273, as reported by trivy 0.76.1 on 2026-12-19).
- **Why it is secure now:** images still build from digest-pinned bases and a dated APT snapshot (reproducible,
  SLSA/NIST SP 800-161), now at versions that carry the fixes (NIST SI-2 flaw remediation).
- **Verification:** `python3 -I scripts/check-dockerfile-pins.py` 45 files, 0 violations; `go build ./... && go vet
  ./...` in the three modules. Cloud replay 2026-12-19 (images built with the session proxy CA injected into a
  temporary copy of each Dockerfile only): `p2p-ai/gateway:dev`, `p2p-ai/node:dev`, `p2p-ai/web:dev` ->
  `trivy image --severity HIGH,CRITICAL --ignore-unfixed` 0 findings each. **Not replayable here:**
  `p2p-ai/node:python` (apt over plain HTTP is refused by the proxy) and `p2p-ai/runtime-tests:dev` (github.com
  archive downloads refused); those two are verified by the next Actions run. Open: `node:22-bookworm-slim`, `rust:1.93-bookworm`, `ubi9-minimal` digests not refreshed.

## 2026-12-19 — DCO exemptions for owner-era unsigned commits
- **Type:** accepted risk.
- **CVE / CWE / advisory:** none. Provenance control (NIST SA-12/SR-4, SSDF PS.3).
- **Severity:** low (no code change; affects the contributor-certification record of 53 commits).
- **Affected:** `scripts/check_dco.py`, new `scripts/dco-exemptions.txt`, `scripts/test_check_dco.py`.
- **What changed:** the DCO gate skips commits listed by exact full SHA with a reason. The 53 listed commits
  (2026-12-13 to 2026-12-19) were made by the owner's account and by Claude sessions working for the owner before
  every session signed off. Rewriting published `main` to add sign-offs would break every clone.
- **Why it is secure now:** exemptions are an allow-list of exact SHAs (no prefixes, reason required, missing file =
  no exemptions), so the list cannot be widened by accident and every new commit is still checked.
- **Verification:** `python3 -I scripts/check_dco.py --since 2026-12-13` -> 56 checked, 0 unsigned;
  `python3 -I scripts/test_check_dco.py` -> 9/9 OK.
## 2026-12-19 — Hybrid federation heads keep their post-quantum fields (NXDB-58.40)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-347, CWE-757, CWE-20, CWE-400
- **Severity:** none (no vulnerability fixed)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_federation.go`
- **What changed:** a federated head may carry the three envelope-v2 fields; the key set is exact (three head keys,
  optional `source`, the post-quantum trio all or none), so a hybrid head cannot be relayed with its ML-DSA-65
  signature stripped; the head is verified with `embodiedpack.Parse` (both signatures) at the hub and at the receiver.
  The batch size cap grows by 11 KiB per head (32 heads), still far under the hub's 12 MiB command cap.
- **Why it is secure now:** integrity and no downgrade (NIST SI-7, SC-13; CWE-757), bounded input (CWE-400).
- **Verification:** `go test -race ./...` in P2P-AI-Gateways/Go and P2P-AI-Nodes/Go (HistoryTest runs of 2026-12-19,
  area `embodied-nxdb58-40-*`).

## 2026-12-16 — Direct-gateway DNS bound for dead-Ollama failover (PRC-F-05)
- **Type:** hardening (availability/failover latency; bounds a lookup so a dead backend cannot stall the node).
- **CVE / CWE / advisory:** none fixed. CWE-400 (unbounded resource use in a wait path: a single lookup of a dead
  container name held the failover for 4-8 s on Docker Desktop); NIST SC-5 (availability), SI-2 (configuration
  baseline), ASVS V4.1.2.
- **Severity:** not scored (no live vulnerability; the fix bounds an existing 4-8 s wait, it does not remove the
  wait on a healthy host).
- **Affected:** `deploy/peer-node/compose.direct-gateway.yml` and the three per-OS twins
  (`compose.direct-gateway.os.debian12.yml`, `.os.ubi9.yml`, `.os.ubuntu2604.yml`), `deploy/peer-node/compose.yml`
  (comment), `deploy/compose.yml` (comment), `scripts/test_node_dns_opt.py`,
  `docs/configuration/peer-node-compose.md`, `docs/configuration/deploy-compose.md`, `docs/MASTER-TODO.md`,
  `docs/CHANGELOG.md`, `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md`,
  `docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt` / `UNIVERSAL-ROADMAP-TOTALS.txt`.
- **What changed:** the direct-gateway overlays set `dns_opt: !override ["timeout:2", "attempts:1"]` instead of
  `!reset []` (system default). `!override` is required because Compose merges list-valued options across overlay
  layers — a plain list append would have produced `timeout:1, attempts:2, timeout:2, attempts:1` in the rendered
  config. The bound is looser than the Go-relay layout's `["timeout:1", "attempts:2"]`: one 2 s attempt lets a slow
  public resolver finish a lookup for the gateway name, while a dead `ollama` name fails in about 2 s instead of
  4-8 s. The relay layouts and the volunteer stack keep the tighter bound, which stays safe there because those
  nodes resolve only Compose names.
- **Why it is secure now:** the failover path is bounded by construction (max one 2 s lookup per attempt, one attempt),
  so a stopped container's name cannot delay the backend breaker or the failover; the public-resolver window is
  preserved (2 s vs 1 s for the relay layouts), so a slow public DNS answer is not turned into a failed lookup by
  the tighter value. The address policy (CWE-918) is untouched; no resolution control is disabled, only bounded.
  The test now fails if any layout resets or empties the resolver.
- **Verification:** `python -I -m unittest discover -s scripts -p "test_node_dns_opt.py" -v` — 5/5 OK, including
  `test_peer_node_direct_gateway_is_bound_with_the_looser_limit` (renders both single and second-OS direct layouts
  with `docker compose config` and asserts `["timeout:2","attempts:1"]`, and rejects an empty list). HistoryTest run
  `2026-12-16_055603Z_node-dns-opt_28ef77b` (verdict pass; index rebuilt).
- **Accepted-risk note:** a real Docker run measuring the 2 s failover is still PRC-F-03/F-04 (load/soak, PC/cloud);
  this PR asserts the configuration, not the end-to-end timing.
- **Type:** feature + hardening (consistent, allow-listed structured logging)
- **CVE / CWE / advisory:** none fixed. CWE-532 (sensitive information in log files: the gap was flat/no JSON lines, and the fix writes only ids/codes/integers, never secrets), CWE-117/CWE-113 (log forging: ids are allow-listed and the line is one object), CWE-400 (unbounded per-job context), CWE-1333/1361 (no regex engine, so no ReDoS); NIST AU-3/AU-12, ASVS V5.3, AC-6.
- **Severity:** not scored (no live vulnerability; a logging-consistency and hardening change).
- **Affected:** `P2P-AI-Nodes/TypeScript/src/{joblog.ts,cli.ts,node.ts}` and `test/joblog.test.ts`; `P2P-AI-Nodes/Rust/src/{joblog.rs,logjson.rs,main.rs,node.rs}` and `tests/joblog.rs`; `P2P-AI-Nodes/CPP/src/{joblog.cpp,logjson.cpp,node.cpp,p2p.hpp}` and `tests/logjson.cpp`; `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/features/node-job-log.md`, `docs/README.md`, `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md`.
- **What changed:** added the full structured job-log field set to the three nodes that lacked it (TypeScript had no JSON job lines; Rust and C++ emitted flat `msg`). Accepted line: `event_id`, `peer_id`, `job_id`, `stage_id`, `model_digest`, `gateway_request_id`; ended line adds `duration_ms`, `load_duration_ns`, `prompt_eval_duration_ns`, `eval_duration_ns`, `tokens`. Off by default (`--log-json` / `P2P_NODE_LOG_JSON=1`), matching Go/Python. Per-job context is mutex-guarded and bounded (TS 4096, C++ JOB_CTX_MAX); event ids are random 8-byte labels; ids and the digest are allow-listed before writing.
- **Why it is secure now:** only allow-listed id/digest strings and non-negative integer timings are written, so a peer-influenced id cannot add a JSON key, break the line, or leak a prompt/answer/key/token; no regular expression is used (no ReDoS); the plain-text lines and the shared vectors are untouched, and text mode is the default. The C++ and Rust ended lines read their recorded context from a mutex-guarded map and drop it, so one record per job.
- **Verification:** TypeScript 4/4 (`node --test dist/test/joblog.test.js`, incl. a real-run test asserting both lines are JSON objects with all fields and no prompt text); Rust `cargo test --test joblog` 3/3 (incl. `structured_job_log_fields_in_json_mode`); C++ `./p2pnode_tests.exe` 157/157 (incl. `joblog_structured_fields_in_json_mode` and the unchanged `job_log_vectors_and_lines`); `cargo build`, `ninja` and `npx tsc` clean (no new warnings). HistoryTest run `2026-12-15_192703Z_node-json-joblog_c287d86` (verdict pass).

## 2026-12-14 — Required-tests skip gate wired into the local runners (PRC-H-01)
- **Type:** hardening (a false green is closed at the local-run level)
- **CVE / CWE / advisory:** none fixed. CWE-754 (improper check for unusual conditions: a skipped or missing test is a failure), CWE-22 (path separator confusion in the lab's containment check), CWE-200 (absolute paths in a lab report); NIST SI-10, SA-11, SC-4, AC-6.
- **Severity:** not scored (no vulnerability fixed; the gate closes a false-green path, not a live exploit).
- **Affected:** `scripts/test-all.sh`, `scripts/test-all.ps1`, new `scripts/required-tests.txt`, `P2P-AI-Nodes/Go/internal/lab/{lab.go,external.go,catalog_test.go,b5_test.go}`, new `P2P-AI-Nodes/Go/internal/lab/testhelpers/main.go`.
- **What changed:** the local runners now capture a `go test -json` or JUnit XML report from the same invocation that produces the run and pass every report to `check_required_tests.py` with `required-tests.txt` (1102 ids) before declaring success; a required test that is skipped, missing or failed exits 1 and the run stops. The lab fixes close two Windows-only containment defects: `inside()` tested the raw `filepath.Rel` result (backslashes on Windows) against a forward-slash `../` prefix, so a sibling or escaping path could pass as inside the target; and `relToTarget()` split only on `/`, so a Windows path never matched the target and fell back to its base name instead of its in-target relative path. The test-only `P2P_LAB_TOOL_ARGS` hook hands a test's own fake the argv the runner passed, because the lab's minimal tool environment (NIST AC-6, CWE-526) cannot carry a value set in the driver.
- **Why it is secure now:** the gate fails closed (exit 2) on unreadable, empty or malformed input and on an empty required list; it merges reports with worst-status-wins so a retry cannot hide a failure; unknown status words are failures. The containment fixes make the target-relative logic separator-agnostic, so a path cannot be classified inside by using the other separator, and an outside path falls back to its base name so no absolute path leaks into a report.
- **Verification:** gate on real reports — clean: pass, 1102/1102, exit 0; one required Python test forced skipped: `SKIPPED: ...`, exit 1; required Go test renamed: exit 1; required Go test removed: exit 1; empty required list: exit 2. Gate unit tests: 24/24 OK. The 4 lab tests pass (`go test ./internal/lab/`), full node Go suite is green (933 pass, 0 fail, 27 skip), gateway Go 1970 pass, clients Go 27 pass, node Python 1037 passed / 53 skipped; `test-all.ps1` end-to-end run: see the HistoryTest run linked below.
- **Accepted-risk note:** the gate trusts the report it is given; it cannot tell a real pass from an edited report, which is why it is wired to the runner's own captured report rather than a file a test can write.

## 2026-12-14 — Traceability audit: a ✅ row must agree with its cited run verdict (PRC-H-13)
- **Type:** hardening (a false-green path in the audit)
- **CVE / CWE / advisory:** none fixed. CWE-693 (protection mechanism failure: the audit accepted a ✅ whose cited runs were all `partial`), CWE-754 (improper check for unusual conditions); NIST AV-2, SA-11, AC-6.
- **Severity:** not scored (no live vulnerability; an audit gap that let a stale or partial result read as done).
- **Affected:** `scripts/audit_traceability.py` (`status_mismatch`, `DONE_SYMBOL`, `run_verdict`), `docs/audits/traceability-audit-2026-12-14.md`.
- **What changed:** a row marked ✅ now requires at least one cited HistoryTest run whose manifest verdict is `pass`; if every cited run is `partial`, the audit reports `symbol-verdict` "a ✅ row cites only partial runs". No cited run, an unreadable manifest, or a mix including a `pass` is left alone, so the check cannot fail closed on a row that cites a test or a path instead of a run.
- **Why it is secure now:** the audit now compares the claimed status with the evidence rather than checking the evidence alone, so a row cannot be marked done while the only runs behind it were partial. A missing/unreadable run still reports the pre-existing missing-verdict problem, so nothing new fails closed on malformed input.
- **Verification:** negative control on the committed tree — synthetic matrix with R-999 (✅ citing only a partial run) is flagged `symbol-verdict` and `--check` exits 1; a ✅ row citing a pass run and a 🟡 row with mixed verdicts exit 0; the synthetic rows were removed. Real matrix re-run: 54 rows, 140 references, 0 broken, exit 0. Re-run from a clean `git archive` of HEAD: same result.

## 2026-12-14 — Tier prompt check: retry once, stronger content coverage (PRC-H-05)
- **Type:** hardening (false-positive reduction on the Jidoka check) + feature
- **CVE / CWE / advisory:** none fixed. CWE-693 (protection mechanism failure: the keyword heuristic alone could be passed by boilerplate), CWE-754 (a drifted note stopping the line without a retry), CWE-20 (bounded work); NIST SC-4, SA-11, ASVS V5.3.
- **Severity:** not scored (no live vulnerability; a check-quality improvement).
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/prompt_check.go` (`contentCoverage`, `stopWords`, `contentWordsFloor`, `contentWordRatio`), `P2P-AI-Gateways/Go/internal/gateway/server.go` (`preStages` retry), `P2P-AI-Gateways/Go/internal/gateway/gateway_test.go` (`mockNode.replies`), `scripts/required-tests.txt` (1107 ids).
- **What changed:** (1) a stronger check — when the prompt has at least 12 content words (after a small closed stop-word list), the note must carry at least 0.8 of them, so a keyword-boilerplate note that drops the actual ask is refused; short prompts keep the keyword rule alone. (2) a retry — a failed check re-sends the same lower tier once before the climb stops, so a transient first answer costs one extra call and only a second failure stops the climb. Both bounded; no prompt/note text logged (CWE-532).
- **Why it is secure now:** the check now has two independent signals (keyword set + content-word coverage), and the stop path is reachable after one retry instead of immediately, so a single transient answer no longer ends the climb. The check still only removes untrusted content and never logs text.
- **Verification:** new tests `TestContentCoverage`, `TestTierPromptCheckRetriesOnce`, `TestTierPromptCheckRetryStillStops`, `TestTierPromptCheckShortPromptStillPasses`, `TestTierPromptCheckBoilerplateIsRefused` all pass; full gateway suite 21/21 packages ok, `go vet` clean, gofmt clean; the 5 new ids pass `check_required_tests.py` (in `scripts/required-tests.txt`, now 1107).
- **Accepted-risk note:** the content-word check needs a prompt with >= 12 content words; shorter prompts keep the keyword rule alone, so a short-prompt drift is caught by the keyword heuristic only. The retry is one extra lower-tier call per rung (bounded), and it still stops on the second failure.

## 2026-12-13 — Offline lab ARTEX engine: idle grace tuned + CWE-name fallback
- **Type:** hardening (report accuracy) + tuning
- **CVE / CWE / advisory:** none (CWE-1078 accurate classification; CWE-400 bounded)
- **Severity:** n/a (opt-in engine, off by default)
- **Affected:** `P2P-AI-Nodes/Go/internal/labartex/convert.go`, `cmd/p2plab-artex/main.go`
- **What changed:** (1) the default idle grace is now mode-aware (120 s static, 300 s dynamic) so a
  finished static review settles inside the wall budget and reports `complete` instead of `partial`,
  without an operator having to tune `.env`; still overridable and still bounded by the budget. (2) the
  ARTEX converter fills the CWE column from a conservative vulnerability-class name→id map when the
  model emitted a class name without a `CWE-nnn` id; a name not in the map yields no id, never a
  guessed one, so the column stays accurate (CLAUDE.md: no fabricated CWE ids).
- **Why it is secure now:** both are additive and bounded; neither loosens a security control. The
  CWE map only labels findings more accurately (it is applied as a fallback after the explicit id).
- **Verification:** `go test ./internal/labartex/` incl. `TestCWENameFallbackFillsMissingId`; the
  confirming container e2e (gpt-oss:20b, all three flaws, `complete`) runs on the PC and is the gate.
- **Accepted-risk note:** a static review that stays busy right to the wall budget still ends `partial`
  (with all findings exported — a correct, non-failing outcome); reaching `complete` depends on the
  scan going quiet before the budget, which the 120 s grace makes reliable for a normal static run.

## 2026-12-13 — Offline lab ARTEX engine: idle-settle made activity-based (fixes a regression)
- **Type:** fix (correctness / fail-closed liveness)
- **CVE / CWE / advisory:** none (CWE-754 fail-closed; CWE-400 bounded wait)
- **Severity:** n/a (opt-in engine, off by default)
- **Affected:** `P2P-AI-Nodes/Go/internal/labartex/{artexclient.go,bridge.go}`,
  `cmd/p2plab-artex/main.go`, `internal/sandbox/lab.go`, `cmd/p2psandbox/main.go`,
  `deploy/volunteer/compose.lab.yml`
- **What changed:** the confirming PC run (gpt-oss:20b) showed the idle-settle added in the previous
  entry was **wrong**: `WaitForTask` reset its timer only when ARTEX's *status text* changed, but that
  text stays `running` the whole time agents work. So the 300 s grace acted as a fixed cut-off: the run
  was stopped mid-scan with only 1 of 3 planted flaws recorded and then wrongly reported `complete`.
  Fix: the timer now keys on **real work**. The in-lab bridge (`Bridge.Activity`) exposes a monotonic
  count of model calls it has forwarded plus a busy flag (any call in flight or queued). `WaitForTask`
  resets its grace on any new model-call activity and **never settles while the bridge is busy**, so a
  working scan runs until it is genuinely idle (or the wall budget). Idle-settle now runs **only** when
  this activity probe is wired (`SetActivityProbe`); without it the driver runs to the budget rather
  than trusting elapsed time. A settle therefore means no worker is running or waiting, so a settle
  with findings is legitimately complete and one with none stays incomplete (fail-closed). The idle
  grace is now configurable end-to-end (`P2P_LAB_ARTEX_IDLE_GRACE_S` →
  `P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S` → compose `${P2P_LAB_ARTEX_IDLE_GRACE_S}`), a runner-only
  operational knob (never a job field, not attested — it only trades an early export for running to
  budget, bounded by the wall budget either way).
- **Why it is secure now:** the change is additive and bounded (CWE-400); it loosens no security
  control (the no-network seal, canaries, attestation, Landlock, chat-only broker guard, and
  container-privilege hardening are all unchanged). It removes a *false-clean* path (CWE-754): a
  cut-off scan can no longer be presented as a complete assessment.
- **Verification:** `go test ./internal/labartex/ ./internal/sandbox/ ./internal/node/ ./internal/lab/
  ./cmd/p2psandbox/` (incl. new `TestActivityCountsBrokerCalls`,
  `TestWaitForTaskStaysAliveDuringActivityThenSettles`, `TestWaitForTaskNeverSettlesWhileBusy`,
  `TestWaitForTaskNoProbeNeverSettles`); `go vet ./...`; cross-build linux/windows/darwin;
  `compose-hardening-check.py --profile offline-lab-artex` 45/0. Cloud evidence
  HistoryTest `2026-12-13_<ts>Z_labartex-idle-activity_<sha>`. The full container e2e (gpt-oss:20b,
  all three flaws, clean completion) is the merge gate and runs on the PC.
- **Accepted-risk note:** a model that leaves gaps between calls longer than the idle grace could still
  settle early; the grace is configurable for that case, and the wall budget bounds the run regardless.
  (Separately observed on the PC: intermittent HTTP 500s from the local Ollama with no logged cause —
  tracked as an operational flake of the model server, not this engine; retries keep the run alive.)

## 2026-12-13 — Offline lab ARTEX engine: run-completion fixes (PC run 2)
- **Type:** fix (fail-closed cleanup + liveness)
- **CVE / CWE / advisory:** none (CWE-404 resource cleanup, CWE-400 bounded wait, CWE-754 fail-closed)
- **Severity:** n/a (opt-in engine, off by default)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go`, `internal/labartex/{artexclient.go,driver.go}`
- **What changed:** a second fair PC run (gpt-oss:20b, fixture hints stripped, no local patches) found
  all three planted flaws but still ended `partial` with exit −1. Two fixes:
  (1) **PostgreSQL left running (CWE-404).** `pg_ctl start` daemonizes the postmaster; it is not a
  child of the driver and survives context cancellation, keeping the job's output pipe open so the
  runner records a spurious exit code. (The PID-1 reaper added earlier does not catch it — PID 1 in the
  lab container is the runner `p2psandbox`, not this driver.) The driver now stops PostgreSQL with
  `pg_ctl … -m immediate stop` before exit, as the unprivileged pg user when root, on a fresh bounded
  context.
  (2) **Static run idled to the budget.** ARTEX refuses to close its goal for a source-only review
  (its goal-acceptance wants recorded network traffic, which an offline static review never has), so
  the task sat idle ~20 min until the wall budget and reported `partial`. `WaitForTask` now settles
  when the task status stops changing for an idle grace (`P2P_LAB_ARTEX_IDLE_GRACE_S`, default 300s, 0
  disables); the driver treats a settle **with** findings as a complete static review and a settle with
  **no** findings as incomplete (fail-closed, CWE-754) — never a false "clean".
- **Why it is secure now:** both are bounded, additive, and change no security control — the no-network
  netns, canaries, Landlock, attestation and no-real-root rule are untouched. The idle-settle is
  bounded by the wall budget regardless (CWE-400) and only ever yields a "complete" verdict when ARTEX
  actually recorded findings; absent findings it stays incomplete, so a stuck run cannot read as clean.
- **Verification:** `go test ./internal/labartex ./internal/node ./internal/sandbox ./internal/lab
  ./cmd/p2psandbox`; `go vet`; cross-build linux/windows/darwin. New tests
  `TestDriveSettleWithFindingsIsComplete`, `TestDriveSettleNoFindingsIncomplete`,
  `TestWaitForTaskIdleSettles`. HistoryTest run folder recorded with this change. The confirming clean
  PC run of the unmodified branch is the remaining step before PR 720 leaves draft.

## 2026-12-13 — Offline lab ARTEX engine: gate fixes from the gpt-oss:20b PC run
- **Type:** hardening + fix
- **CVE / CWE / advisory:** none (CWE-732 permissions, CWE-20 input validation / tool allow-list,
  CWE-250/CWE-269 privilege, CWE-400 resource exhaustion, CWE-404 resource cleanup considered)
- **Severity:** n/a (opt-in engine, off by default; sealed no-network container)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go` (+ `cleanup_linux.go`, `cleanup_other.go`),
  `internal/labartex/{bridge.go,convert.go,driver.go,artexclient.go}`,
  `internal/node/{lab_broker.go,lab_broker_unix.go,config.go}`, `deploy/node-native-entrypoint.sh`,
  `deploy/volunteer/compose.lab.yml`, `scripts/offline_lab_artex_e2e.py`
- **What changed:** a fair PC run (gpt-oss:20b) proved ARTEX can drive to real findings but surfaced
  six issues the branch did not yet fix:
  1. **Agent read access (CWE-732).** `grantAgentRead` added only OTHER read bits, but ARTEX's dropped
     agents share the group that owns the workspace, and the kernel applies GROUP bits (ignoring the
     more-permissive OTHER bits) when the process GID matches — so the agents still got "permission
     denied" and reviewed nothing. Now adds GROUP read/traverse as well (still under the target tree
     only; scratch and output stay 0700; never write/exec-on-file; no symlink follow).
  2. **Model context window (CWE-400 headroom).** ARTEX's ~48-tool system prompt (~16k tokens)
     overflowed a 16k context, truncating answers. The broker now requests `num_ctx` (new, bounded
     `lab_infer_num_ctx`; auto-defaults to 32768 only on the native-tools/ARTEX path). A host Ollama
     behind ollama-guard with a FORCED `GUARD_NUM_CTX` still overrides this downward — documented.
  3. **Leftover processes (CWE-404).** A worker-spawned background helper kept the job's output pipe
     open, so the runner recorded a spurious exit code after a clean finish. The driver now sweeps
     leftover processes before exit, GATED on being container PID 1 (`cleanup_linux.go`), so it can
     never signal a developer's unrelated processes in a local mode-B run (CWE-250 guard).
  4. **Native tool-name allow-list (CWE-20, NIST AC-4).** The native tool-calling path returned the
     model's tool calls without checking the names; it now drops any call naming a tool ARTEX did not
     offer, restoring the allow-list the prompted path already enforced (the guard Pheonix asked be
     kept).
  5. **Unattended operator tool.** The driver now disables ARTEX's `ask_operator` tool after login
     (`PUT /api/tools/ask_operator` enabled=false), since it would otherwise pause a worker until the
     wall budget waiting for a human who is not there. Best-effort, non-fatal.
  6. **Finding locations.** Static-review findings anchored at the source folder with line 0; the
     converter now extracts a `file:line` from the finding's evidence/report text (bounded RE2) when
     ARTEX cites one, falling back to the endpoint/folder otherwise.
  Also: `scripts/offline_lab_artex_e2e.py --strip-comments` uploads a comment- and docstring-free copy
  of the vulnerable fixture (the on-disk fixture, which NAMES each planted flaw per CLAUDE.md, is
  unchanged) so a run measures what ARTEX finds without the answers in the prose.
- **Why it is secure now:** every change is additive and bounded; the sealed no-network netns, egress
  canaries, Landlock confinement, runner-signed attestation and no-real-root rule are all unchanged.
  The permission widening stays confined to the person's own source inside the sealed container; the
  PID-1 reaper is gated so it cannot escape a dev machine; the tool allow-list re-closes a gap in the
  native path; disabling `ask_operator` removes a liveness trap, not a control.
- **Verification:** `go test ./internal/labartex ./internal/node ./internal/sandbox ./internal/lab
  ./cmd/p2psandbox`; `go vet ./...`; cross-build linux/windows/darwin; `bash -n` entrypoint; compose
  YAML load; `compose-hardening-check.py --profile offline-lab-artex` 45 passed / 0 failed. New tests:
  `TestBuildReportExtractsFileLine`, `TestNativeToolCallAllowListDropsUnknown`, ask_operator assertion
  in `TestDriveDynamicHappyPath`, `lab_infer_num_ctx` cases in `TestLabInferConfig`. HistoryTest run
  folder recorded with this change. The confirming clean run of the unmodified branch (gpt-oss:20b,
  `--strip-comments`) is the remaining PC step before PR 720 leaves draft.

## 2026-12-13 — Offline lab: native tool-calling on the chat-only inference broker (opt-in, off by default)
- **Type:** hardening (narrow, gated capability widening)
- **CVE / CWE / advisory:** none (CWE-20 input validation, CWE-74/CWE-502 injection/deserialization,
  CWE-400 resource exhaustion, CWE-269 privilege considered)
- **Severity:** n/a (opt-in, off by default; sealed no-network container; broker never executes a tool)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/lab_broker.go`, `.../lab_broker_unix.go`, `.../config.go`,
  `.../internal/labartex/bridge.go`, `.../cmd/p2plab-artex/main.go`, `.../cmd/p2psandbox/main.go`,
  `.../internal/sandbox/lab.go`, `deploy/node-native-entrypoint.sh`, `deploy/volunteer/compose.lab.yml`
- **What changed:** the lab inference broker was deliberately chat-only (it read `message.content` and dropped
  any model `tool_calls`), which starved tool-calling agent models (e.g. gpt-oss:20b) of the function-call
  channel ARTEX drives through, yielding empty answers. A new opt-in path carries model tool declarations and
  tool calls through the broker and the in-container `labartex` OpenAI bridge. It is **off by default**, enabled
  only when an operator sets `P2P_NODE_LAB_INFER_TOOLS=1` (node/broker) **and**
  `P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS=1` (runner), both wired to one compose var `P2P_LAB_ARTEX_NATIVE_TOOLS`
  (default `0`). The runner setting is rejected on an image that does not carry the artex engine; the node
  setting is rejected without a lab inference socket (fail closed). The widened payload is bounded: ≤64 tool
  declarations, ≤128 KiB of tool JSON, ≤32 tool calls per reply, tool names ≤128 bytes, conversation trimmed
  (head+tail) not rejected. Tool-call objects are relayed as opaque JSON — **the broker never parses, executes
  or dispatches a tool**; it only passes the model's structured output between ARTEX and Ollama. When native
  tools are off the broker's strict 2-key message guard is unchanged and a `tools` field is an `unknown_field`
  error. The flag is a runner/node capability only — **never a lab job field**, so a caller cannot request it —
  and it is surfaced in the lab `info` advert and the runner-signed attestation (`artex_native_tools`) so the
  gateway records whether a given lab ran with it.
- **Why it is secure now:** the capability is additive and gated three ways (compose default off, per-component
  env, artex-image + socket preconditions), bounded against resource exhaustion (CWE-400), and never turns the
  broker into a tool executor — the sandbox's no-network netns, egress canaries, Landlock confinement and
  runner-signed attestation (ADR-063 §8.3) are all unchanged. Widening the broker is itself documented as an
  accepted, reviewed change rather than a silent relaxation (NIST CM-7, CM-3).
- **Verification:** `go test ./internal/node ./internal/labartex ./internal/sandbox ./internal/lab`,
  `go vet ./...`, `go build ./...`, `bash -n deploy/node-native-entrypoint.sh`, compose YAML load — all pass.
  New unit tests: `TestLabBrokerToolsDisabledByDefault`, `TestLabBrokerToolsEnabled`, `TestLabInferConfig`
  (dangling-flag rejection), `TestNativeToolCallForwardedAndReturned`,
  `TestNativeFallsBackToPromptedWhenBrokerRefuses`, `TestNativeOffUsesPrompted`. HistoryTest run folder:
  recorded with this change (see docs/features/offline-security-lab.md test-evidence). A live fair-model run
  (gpt-oss:20b in the container) is pending on the owner's PC.

## 2026-12-13 — Offline lab ARTEX engine: read-widening of the target source for dropped agents
- **Type:** hardening (narrow, gated permission widening) + fix
- **CVE / CWE / advisory:** none (CWE-732 incorrect permission assignment, CWE-59 link following, CWE-250/CWE-269
  privilege considered; CWE-754 for the false-pass fix)
- **Severity:** n/a (opt-in engine, off by default; sealed no-network container)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go`, `P2P-AI-Gateways/Go/internal/gateway/labs.go`,
  `scripts/offline_lab_artex_e2e.py`, `deploy/volunteer/compose.lab.yml`
- **What changed:** in mode A (container-root) the driver now grants OTHERS read (regular files) / read+traverse
  (directories) on the **target source tree only** so ARTEX's dropped agents (uid 10001) can open the code they
  review; the lab's own scratch (Postgres socket/data, the temporary DB password file, ARTEX state/data) and the
  report-output directory are explicitly skipped and stay `0700`. Only read/search bits are ever added (never write),
  symlinks/sockets/pipes/devices are not followed or altered, and the widening is confined to the target tree. The
  temp dir's sticky bit is now set correctly (`os.ModeSticky`, not the dropped `0o1777`). The gateway sends the
  engine driver a wall budget under the runner's hard kill so the report is exported, not lost. The e2e check no
  longer reports a false pass: a run where ARTEX never started (an empty but well-formed, signed report) now FAILS.
- **Why it is secure now:** the only other local users in the container are ARTEX's own dropped agents and the
  Postgres role, all inside a netns with no network and bracketed by egress canaries (ADR-063 §8.3); read access to
  the person's *own* source is the whole point of a review, while the lab's secrets and the report stay owner-only.
  The false-pass fix restores fail-closed reporting (CWE-754): an incomplete/▸not-assessed run can no longer read as
  clean. No guard was disabled; the sealed-container and no-real-root controls are unchanged.
- **Verification:** `go test ./cmd/p2plab-artex ./internal/labartex ./internal/lab` and `./internal/gateway -run Lab`
  pass; cross-OS build clean; `py_compile -I` on the e2e script clean. Live container re-verification is running on
  the PC; PR 720 stays draft until a real report with findings returns.

## 2026-12-13 — Offline lab ARTEX engine: gated container-root for the lab runner
- **Type:** hardening (narrow, gated relaxation of a root guard) + fix
- **CVE / CWE / advisory:** none (CWE-250 improper privilege, CWE-269 improper privilege management, CWE-22/CWE-732
  for the workspace paths considered)
- **Severity:** n/a (opt-in engine, off by default; the container has no network and is userns-mapped)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2psandbox/main.go`, `cmd/p2plab-artex/main.go`,
  `deploy/volunteer/compose.lab.yml`, `P2P-AI-Gateways/Go/internal/gateway/labs.go`
- **What changed:** the sandbox runner still refuses to run as **real** root. For the ARTEX lab image it now permits
  **container-root** — but only when `P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1` (set by that image alone) **and**
  `/proc/self/uid_map` shows uid 0 is remapped by a user namespace to a non-zero host uid. If the map is absent,
  unparsable, or an identity map (real root), it still refuses (fails closed). The ARTEX runner runs as `0:10001`
  (the node's group) so the job socket is reachable; `p2plab-artex` writes only inside the Landlock-confined job
  workspace; the gateway collects the report from that workspace.
- **Why it is secure now:** this is the faithful implementation of the owner-approved mode A (ARTEX as container-root
  under a userns). Container-root here is **not** host root (verified against the kernel's uid_map, not merely
  assumed); `no-new-privileges` stays on, caps are the minimal setuid-drop set, the container has no network, and the
  egress canaries run before and after. The guard that matters — never real host root (CWE-250, CIS Docker 4.1) — is
  intact; only the userns-remapped case the engine needs is allowed, and only for the image that opts in.
- **Verification:** `go test ./cmd/p2psandbox` (new `TestUID0RemappedFrom` pins the userns detection incl. the
  fail-closed cases); node + gateway suites, cross-OS build, compose-hardening 45/0 pass in the cloud. The live
  container path is being re-verified on the PC (the prior run, PR 733, surfaced these faults); PR 720 stays draft
  until that passes.

## 2026-12-12 — Offline lab ARTEX engine, increment 6: finding quality + two accepted risks
- **Type:** hardening (finding accuracy) + accepted risk
- **CVE / CWE / advisory:** none (CWE-209 information-exposure-through-message considered for the location label)
- **Severity:** n/a (opt-in engine, off by default; no new attack surface — the lab remains network-sealed)
- **Affected:** `P2P-AI-Nodes/Go/internal/labartex/convert.go`, `internal/labartex/driver.go`
- **What changed:** a `static` ARTEX finding with no request asset is now anchored to the mounted source path, not a
  misleading `127.0.0.1`, and ARTEX's `summary` is preserved in the finding message. `BuildReport` takes an explicit
  fallback location.
- **Accepted risk 1 — model quality.** The chat-only broker + prompted-JSON bridge mean a weak local model can stall
  and report nothing. Mitigation: a run that reports nothing is not treated as clean (the empty report stands), and
  the docs tell operators to point `P2P_LAB_ARTEX_INFER_MODEL` at a stronger tool-calling model. Not a confidentiality
  or integrity risk; it only limits assessment depth.
- **Accepted risk 2 — verdict vs. exit code.** A budget hit with partial findings exits `0` (keeps the partial
  report) but is marked `incomplete`; the `incomplete` flag / banner, not the exit code, is the authoritative "not
  fully assessed" signal. Documented in the feature page and `report.md` banner so a partial run cannot be read as a
  clean pass (fail-closed intent preserved, CWE-754).
- **Verification:** `go test ./internal/labartex` (added `TestBuildReportStaticLocationAndSummary`); see the
  HistoryTest run of this commit (area `labartex`).

## 2026-12-12 — Offline lab ARTEX engine: temporary database password file
- **Type:** patch
- **CVE / CWE / advisory:** none (CWE-377, CWE-59, CWE-214 considered)
- **Severity:** n/a (opt-in engine, off by default; the fault stopped the lab, it exposed nothing)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go`
- **What changed:** the per-run PostgreSQL password file is created with `os.CreateTemp` in `/work`, not in the data
  folder, which `initdb` requires to be empty.
- **Why it is secure now:** the file is created exclusively (no planted file is followed or reused), mode 0600, owned by
  the `postgres` user, and removed as soon as `initdb` returns; the password is never on a command line.
- **Verification:** see the HistoryTest runs of this commit (area `labartex`, machine `pc`).

## 2026-12-12 — Offline lab ARTEX engine, increment 5: ARTEX runs end-to-end; three run faults fixed
- **Type:** fail-closed correctness + resource-bound hardening (opt-in engine, off by default)
- **CVE / CWE / advisory:** none (CWE-754 improper handling of unusual conditions, CWE-400 resource exhaustion
  addressed; NIST SI-11, SC-5)
- **Severity:** n/a (opt-in; off by default). A PC run confirmed ARTEX now starts in mode A on the password DB and
  drove a task that recorded a real SQL-injection in the sample app; these fixes stop that finding being dropped and
  stop a crashed run looking clean.
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go`, `internal/labartex/bridge.go`
- **What changed:** (1) ARTEX/PostgreSQL/bridge now run under a process context that outlives the task budget by a
  fixed 30 s grace, so a finding ARTEX records right up to the budget is still exported instead of being lost when
  the process is killed (CWE-754). (2) The bridge serializes broker calls onto one in-flight slot with a small
  bounded queue and sheds load with 429 past the cap, so ARTEX's concurrent planner/worker calls queue instead of
  being refused — the broker's 30/min rate limit is unchanged (CWE-400, SC-5). (3) A startup failure now writes an
  `incomplete` report before exiting non-zero, so a crashed run is never read as clean.
- **Why it is secure now:** no guard was loosened — the broker's allow-list, one-at-a-time answering and rate cap are
  untouched; the changes only bound waiting and preserve fail-closed reporting (SI-11). The grace window is small and
  fixed, so nothing runs unbounded.
- **Verification:** `go test ./internal/labartex ./internal/lab ./internal/sandbox` pass (new tests cover the gate
  serialize/shed path and fail-closed reporting); cross-OS build, dockerfile-pins and compose-hardening (45/0) pass in
  the cloud. The live end-to-end — ARTEX's finding reaching the report under the time limit — is PC-verified; see that
  HistoryTest run (a confirming run with these fixes is the next PC step).

## 2026-12-12 — Offline lab ARTEX engine, increment 4: mode A passes its isolation check; fail-closed reports
- **Type:** hardening + fail-closed correctness fix (opt-in engine, off by default)
- **CVE / CWE / advisory:** none (CWE-306 missing authentication, CWE-732/CWE-276 permissions, CWE-214 argv secret,
  CWE-754 improper check of unusual conditions addressed; NIST AC-6, IA-5, SI-11)
- **Severity:** n/a (artex engine opt-in; off by default). Fixes a correctness/safety fault where a failed scan could
  read as clean.
- **Affected:** `P2P-AI-Nodes/Go/internal/lab/lab.go`, `internal/lab/report.go`, `internal/labartex/driver.go`,
  `internal/labartex/supervise.go`, `cmd/p2plab-artex/main.go`, `deploy/Dockerfile.sandbox.lab-artex-debian12`
- **What changed:** (1) ARTEX's database is no longer trust-authed: PostgreSQL is initialised with scram-sha-256 and a
  per-run CSPRNG password (0600 pwfile, removed after initdb, never on the argv), and the socket/data dirs are forced
  to 0700 at runtime and shipped 0700 in the image. This is what lets ARTEX's own isolation self-test pass in mode A
  without the dev-only `ARTEX_ALLOW_UNISOLATED` opt-out. (2) Reports carry an `incomplete` flag; an errored, failed or
  timed-out run is marked incomplete in `report.md` (warning banner, no "clean" wording) and SARIF
  (`executionSuccessful=false`), and the driver always writes a report then exits non-zero — a failed scan can no
  longer look clean. (3) UTF-8 database so ARTEX can seed its tools.
- **Why it is secure now:** least privilege and authentication on the DB (AC-6, IA-5) replace trust auth; the no-network
  seal, egress canaries and `ARTEX_SANDBOX=off` trade are unchanged; fail-closed reporting (SI-11, CWE-754) means an
  incomplete security assessment is never presented as a pass. No guard was disabled; mode B stays dev-only and unset.
- **Verification:** `go test ./internal/labartex ./internal/lab ./internal/sandbox` pass (new tests cover fail-closed
  reports, the password DSN, the JSON tool-call history and the shell source goal); cross-OS build, dockerfile-pins and
  `compose-hardening-check --profile offline-lab-artex` (45/0) pass in the cloud. Live mode-A bring-up (ARTEX self-test
  passing, authenticating and driving a task) is verified separately on the PC — see that HistoryTest run; not claimed
  from cloud evidence.

## 2026-12-12 — Offline lab ARTEX engine: bring-up fixes; ARTEX's isolation check kept fail-closed
- **Type:** patch
- **CVE / CWE / advisory:** none (CWE-250, CWE-426, CWE-552 considered; NIST AC-4, CM-5)
- **Severity:** n/a (engine not runnable, off by default)
- **Affected:** `deploy/Dockerfile.sandbox.lab-artex-debian12`, `P2P-AI-Nodes/Go/internal/labartex`,
  `P2P-AI-Nodes/Go/cmd/p2plab-artex`
- **What changed:** bring-up faults fixed (see the changelog). ARTEX's scope call used a payload ARTEX refuses; it now
  sends the loopback entries in the shape ARTEX reads. ARTEX's signing keys are kept outside its browsable data folder.
- **Why it is secure now:** no guard was disabled. ARTEX refuses to start as a non-root server unless
  `ARTEX_ALLOW_UNISOLATED=1` is set; the driver does not set it and a unit test asserts that. Whether the lab seal may
  stand in for that check is an open decision, separate from the accepted `ARTEX_SANDBOX=off` trade.
- **Verification:** `go test ./internal/labartex` passes; image build passes; smoke with the real seal stops at ARTEX's
  isolation check: HistoryTest/runs/2026-12-12_182637Z_labartex_1bd8883.

## 2026-12-12 — Offline lab ARTEX engine, increment 3: isolation modes A/B, tool-calling, source path
- **Type:** hardening (opt-in capability code, off by default) + one documented accepted risk (mode B, dev-only)
- **CVE / CWE / advisory:** none (CWE-20, CWE-250, CWE-269, CWE-400, CWE-732, CWE-770, CWE-918 addressed by design;
  NIST SC-7, AC-6, CM-3/CM-5; CIS Docker 5.25 kept)
- **Severity:** n/a (ARTEX still PC-unverified end to end; artex engine opt-in behind `GATEWAY_OFFLINE_LAB_ENGINES`
  and a runner image that carries it)
- **Affected:** `P2P-AI-Nodes/Go/internal/labartex/{bridge.go,driver.go,supervise.go}` (+ tests),
  `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go`, `deploy/Dockerfile.sandbox.lab-artex-debian12`,
  `deploy/volunteer/compose.lab.yml`, `scripts/compose-hardening-check.py`
- **What changed:** made ARTEX able to run inside the sealed lab after the PC smoke showed it refuses to start unless
  it can isolate its own agents as root. (1) **Mode A (default):** the ARTEX lab container runs as container-root
  under a user namespace (so container-root is an unprivileged host UID), with `cap_drop: ALL` then only
  `SETUID/SETGID/CHOWN/DAC_OVERRIDE/FOWNER/SETPCAP/KILL` added back, `no-new-privileges` **kept on** (it blocks
  privilege gain via execve, not the setuid *drop* these do — CIS Docker 5.25), `network_mode: none` + egress canaries
  kept; the driver drops PostgreSQL to the non-root `postgres` user and ARTEX drops its own agents (NIST AC-6). This
  container holds no node identity key (separate container), so root here exposes none. (2) **Mode B
  (`P2P_LAB_ARTEX_ALLOW_UNISOLATED=1`):** turns ARTEX's own isolation off; dev-only, never a job field, never set by
  the public build. (3) bridge now carries tool calls by prompted tool-calling without widening the chat-only broker
  (CWE-20: model-named tools are allow-list-checked, never fabricated). (4) static-mode source path passed to ARTEX.
- **Why it is secure now:** the added capabilities are only those ARTEX's and Postgres's setuid *drops* need; no
  `NET_*`/`SYS_*`; the core no-network seal + canaries are untouched; `no-new-privileges` stays on; `read_only` root
  with a tmpfs `/work`. The one new allow-list entry in `compose-hardening-check.py` is a reviewed, documented
  accepted risk (NIST CM-3). Mode B is a clearly-labelled dev-only path contained by the sealed container.
- **Accepted risk (mode B, dev-only):** with `ARTEX_ALLOW_UNISOLATED=1` ARTEX's in-process agents can read ARTEX's own
  keys/DB inside the container. Accepted only for a developer's own local test run, because the container has no
  egress and the canaries fail the job on any attempt to leave (NIST SC-7, SI-4). Not shippable on the public network.
- **Verification:** `go vet` + `go test ./internal/labartex/ ./internal/lab/ ./internal/sandbox/`; `go build` GOOS
  linux/windows/darwin; `check-dockerfile-pins.py` clean; `compose-hardening-check.py` PASS for `lab-sandbox-artex`
  (all checks). HistoryTest folder linked from the PR. The ARTEX live end-to-end is **not** verified here (PC).

## 2026-12-12 — Offline lab ARTEX engine, increment 2: image + server orchestration (code)
- **Type:** hardening (opt-in capability code, off by default) — the degraded-mode accepted risk from increment 1
  is now implemented but not yet exercised
- **CVE / CWE / advisory:** none (CWE-20, CWE-78, CWE-79, CWE-88, CWE-200, CWE-250, CWE-400, CWE-494, CWE-532,
  CWE-668, CWE-770, CWE-918 addressed by design; AGPL-3.0 licence hygiene per design §8.3.1; NIST CM-2/CM-5, SLSA)
- **Severity:** n/a (ARTEX still not runnable — image build + e2e unverified; artex engine is opt-in behind
  `GATEWAY_OFFLINE_LAB_ENGINES` and a runner image that carries it)
- **Affected:** `P2P-AI-Nodes/Go/internal/labartex/{artexclient,convert,driver,supervise}.go` (+ tests),
  `P2P-AI-Nodes/Go/cmd/p2plab-artex/main.go`, `P2P-AI-Nodes/Go/internal/lab/report.go` (exported `WriteReport`),
  `deploy/Dockerfile.sandbox.lab-artex-debian12`
- **What changed:** implemented the ARTEX lab driver that brings ARTEX up inside the one no-network container and
  drives a single task. The driver talks to ARTEX only over loopback; no ARTEX code is linked into our Go
  (separate AGPL-3.0 program, design §8.3.1). Controls: ARTEX runs with `ARTEX_SANDBOX=off`, recording proxy /
  update check / DNS enrichment off, scope pinned to `127.0.0.1`/`localhost` and a goal the caller cannot influence
  (CWE-918, CWE-20); PostgreSQL listens on a Unix socket only (`-h ''` = no TCP, CWE-668); the per-run admin
  password and ARTEX setup token use a CSPRNG and are never logged (CWE-532); the API client bounds response bodies
  and the whole run is bounded by a wall-clock budget (CWE-400, CWE-770); ARTEX findings and any model answer are
  escaped/redacted in the report (CWE-79, CWE-532). The image clones the fork at a **pinned commit**, builds it
  unmodified, installs APT packages from a dated Debian snapshot (CWE-494, NIST CM-2), runs as UID 10002 with
  root-owned read-only binaries (NIST CM-5), and ships ARTEX `LICENSE` + a corresponding-source pointer (AGPL-3.0).
- **Why it is secure now:** every ARTEX network/socket behaviour the lab forbids is turned off in code, and the
  no-egress seal + pre/post canaries remain the backstop; the driver cannot be steered at a non-loopback target.
  Degraded mode is acceptable **only** inside that seal (NIST SC-7, IR-4, SI-4). `dynamic` mode executes the
  person's own app, contained by the seal (accepted risk carried from increment 1).
- **Verification:** `go vet` + `go test ./internal/labartex/ ./internal/lab/ ./internal/sandbox/`; `go build` for
  GOOS linux/windows/darwin; `scripts/check-dockerfile-pins.py` clean (0 violations). HistoryTest run folder linked
  from the PR. The ARTEX **image build and live end-to-end are NOT verified** here and are not claimed working —
  they are flagged for a real image build / the Windows PC.

## 2026-12-12 — Offline lab ARTEX engine, increment 1: run modes + broker bridge
- **Type:** hardening (new opt-in capability, off by default) + one documented accepted risk
- **CVE / CWE / advisory:** none (CWE-20, CWE-200, CWE-208, CWE-400, CWE-668, CWE-770, CWE-918 addressed by design;
  AGPL-3.0 licence hygiene per design §8.3.1)
- **Severity:** n/a (ARTEX not yet runnable; artex engine is opt-in behind `GATEWAY_OFFLINE_LAB_ENGINES` and a runner
  image that carries it)
- **Affected:** `P2P-AI-Nodes/Go/internal/sandbox/lab.go`, `cmd/p2psandbox/main.go`,
  `P2P-AI-Nodes/Go/internal/labartex/{bridge.go,serve.go}` (+ tests)
- **What changed:** added the ARTEX engine's run mode as an attested runner setting
  (`P2P_SANDBOX_LAB_ARTEX_MODE` → `P2P_LAB_ARTEX_MODE` in the job, `artex_mode` in the lab advert), and
  `internal/labartex`, a loopback-only HTTP bridge that lets an arm's-length ARTEX reach the chat-only model broker
  as an OpenAI-compatible endpoint. The bridge binds `127.0.0.1` only (CWE-668), opens no network socket — it only
  dials the broker's Unix socket (CWE-918) — bounds the body and clamps to the broker's message/content/token limits
  (CWE-400, CWE-770), coerces OpenAI roles to the broker's `system|user|assistant` allow-list (CWE-20), and gates on
  an optional constant-time-compared bearer token (CWE-208, NIST AC-3).
- **Why it is secure now:** the mode is chosen by the operator and attested, never by a caller; the bridge cannot be
  redirected to the network (its HTTP transport is pinned to the broker Unix socket) and is loopback-bound. ARTEX
  itself runs only inside the no-network lab envelope.
- **Accepted risk (to be exercised in increment 2):** ARTEX cannot run without the Docker socket except in its
  `ARTEX_SANDBOX=off` degraded mode (it runs agent tools in-process rather than in per-task worker containers). This
  is accepted **only because** the whole lab container has no egress and the pre/post egress canaries fail the job on
  any attempt to leave (NIST SC-7, IR-4, SI-4); the lab envelope replaces ARTEX's own worker/egress-proxy isolation.
  The `dynamic` mode also executes the person's own app inside the seal (the native engine never runs code). Recorded
  in design §8.3 / §8.3.3.
- **Verification:** `go test ./internal/labartex/ ./internal/sandbox/`; `go build` for GOOS linux/windows/darwin.
  HistoryTest run folder linked from the PR. ARTEX end-to-end is **not** verified here and is not claimed working.
## 2026-12-12 - Explicit private-range exception for the advert POST in test stacks; send errors logged
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-918, CWE-183, CWE-117, CWE-532, CWE-779
- **Severity:** low (functional regression in a test stack; no exposure)
- **Affected:** decentralized/gateway/src/advertiser.ts, allow.ts, config.ts; deploy/compose.hub-site.yml
- **What changed:** `DGW_DISCOVERY_PRIVATE_ALLOW` (off by default, labelled INSECURE — DEV ONLY) admits only listed private ranges at connect time for the advert POST; loopback is always refused and over-broad ranges are refused at config. Send failures are recorded as fixed reason words (no error message text) and logged once per change.
- **Why it is secure now:** SSRF protection (CWE-918, OWASP API7) stays deny-by-default in production; the exception is explicit, narrow and scoped to one request type; logs carry no attacker-controlled text (CWE-117) and do not flood (CWE-779); NIST AU-3 content.
- **Verification:** `npm test` in decentralized/gateway incl. tests/advert_send.test.ts; HistoryTest run in the follow-up commit.

## 2026-12-12 - --no-pull manifest lookup in the Ollama 0.40 layout
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-78
- **Severity:** low (functional fix; no exposure)
- **Affected:** scripts/p2p.py (`model_manifest_files`, `SEED_SCRIPT`, `seed_model`)
- **What changed:** two fixed manifest folders and hosts (constants, never input) are searched; the found relative path reaches the copy container as a separate argument, never through a shell string; all name parts stay allow-listed.
- **Why it is secure now:** path parts allow-listed (CWE-22), symlinked manifests/blobs refused (CWE-59), argv only (CWE-78), blob digests still checked inside the container (NIST SI-7).
- **Verification:** `python3 -I scripts/test_p2p_runner.py` 84 OK; HistoryTest run in the follow-up commit.
## 2026-12-12 — Shared uploads: short renewed writer lease
- **Type:** hardening (availability)
- **CVE / CWE / advisory:** none; CWE-367, CWE-636, CWE-770
- **Severity:** low (a dead replica could hold a finished upload as busy for 15 minutes)
- **Affected:** P2P-AI-Gateways/Go `internal/uploads/manager.go` (`PutPart`, new `renewWriter`), only with `GATEWAY_UPLOAD_SHARED=on`
- **What changed:** writer lease 15 min -> 90 s, renewed every 30 s while the part body streams; a renewal only extends a lease that still exists (an abort or sweep is never undone); the renewer stops before the write takes the lock again.
- **Why it is secure now:** a live write still makes the session busy on every replica (no abort, purge or completion under it, CWE-367); a dead writer frees the session within 90 s. Opening the session early never lets bad data through: the finishing write re-checks its lease under the shared lock and Complete verifies every part and the whole-file SHA-256 (NIST SI-7).
- **Verification:** `TestSharedUploadWriterLeaseRenewsAndLapsesSoon` (fails with the old 15-minute lease); [HistoryTest/runs/2026-12-12_203957Z_gateway_af32330](../HistoryTest/runs/2026-12-12_203957Z_gateway_af32330/RUN.md). Finding from the PC pass ([record](../HistoryTest/runs/2026-12-12_204307Z_gateway_ecb0cbf/RUN.md)); PC re-run 17/17, completion 89 s after the kill ([record](../HistoryTest/runs/2026-12-12_222929Z_gateway_089816a/RUN.md)).

## 2026-12-12 — Accepted risk: refused bodies above the body cap may reset on Windows
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-400, CWE-770
- **Severity:** low (the client loses the 413 text, not data; the request was refused either way)
- **Affected:** P2P-AI-Gateways/Go `server.go` (`drainRejected`)
- **What changed:** nothing; documented after the PC check at ecb0cbfe: 0 resets from 2 B to 3.9 MiB, 298/300 dropped connections at 4.1 MiB (over the default 4 MiB `GATEWAY_MAX_BODY_BYTES`).
- **Why it is accepted:** reading an over-cap body to the end would let any client make the gateway read unbounded data (CWE-400). The answer carries `Connection: close`; Windows drops unread received data with a reset. Clients should check the size before sending, or send `Expect: 100-continue`, which gets the refusal before the body.
- **Verification:** [HistoryTest/runs/2026-12-12_204307Z_gateway_ecb0cbf](../HistoryTest/runs/2026-12-12_204307Z_gateway_ecb0cbf/RUN.md).

## 2026-12-12 — Operator-required per-run approval for lab tools (REA default unchanged)
- **Type:** hardening (an optional, stricter setting)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-345, CWE-770; NIST SP 800-53 AC-3, AC-6, AU-10.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** gateway `internal/gateway/labs.go` (`labJobSpec`, `verifyLabAttestation`), `config.go`, `runs.go`,
  `admin_ui.go` (`GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL`); nodes `labattest/labattest.go` (`require_approval`),
  `internal/sandbox/lab.go` (`lab.require_approval`, `P2P_LAB_REQUIRE_APPROVAL`), `internal/lab/select.go`;
  `deploy/volunteer/compose.yml`.
- **What changed:** the owner chose to let REA's read-only `audit-release-exposure` run without a per-run approval
  by default (it reads built files only, like `checksec`), with an option to require one. A gateway operator can now
  list tools that need the owner's per-run approval on that gateway, on top of the catalogue's own `per-run` tools.
- **Why it is secure now:** the setting can only add approval gates: the selector treats a listed tool as `per-run`
  and never lifts a catalogue `per-run` gate (NIST AC-6). The list is validated at start-up (tool ids only, each
  once, at most 16, not `all`; a bad value stops the gateway, CWE-20, CWE-770), travels only in the signed job, and
  the runner overrides any `P2P_LAB_REQUIRE_APPROVAL` a job sets, so a job can neither add nor drop gates (AC-3). The
  runner signs the list into the attestation and the gateway refuses a report whose list differs from its setting,
  so a runner that ignored the gates cannot pass a report off as gated (AU-10, CWE-345). Older runners refuse the
  unknown key, so the setting fails closed on them.
- **Verification:** `go test -count=1 -v ./internal/lab/ ./internal/sandbox/ ./labattest/ ./internal/labreplica/`
  (nodes) and `go test -count=1 -v ./internal/gateway/` (gateway), plus builds for windows and darwin:
  `HistoryTest/runs/2026-12-12_195103Z_lab-require-approval_881746c` (pass, 96 passed, 5 real-tool skips) and
  `HistoryTest/runs/2026-12-12_195116Z_gateway_881746c` (pass, 1642). gitleaks on both run folders: no leaks.

## 2026-12-12 — Per-run lab tool approvals and HAR recordings in lab scans (B5, part 2)
- **Type:** hardening (a new capability built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-200, CWE-345, CWE-522, CWE-532, CWE-770, CWE-918;
  NIST SP 800-53 AC-6, AU-2, AU-10, CM-7, SC-7; OWASP LLM06 (excessive agency).
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** gateway `internal/gateway/labs.go`, `config.go`, `runs.go`, `admin_ui.go`
  (`GATEWAY_OFFLINE_LAB_APPROVABLE`); nodes `labattest/labattest.go` (`approved_tools`), `internal/sandbox/lab.go`
  (`lab.approve_tools`), `internal/lab/` (`select.go`, `lab.go`, `replica_run.go`, `webpassive.go`, `external.go`,
  `parsers_b5.go`, `catalog.go`, the catalogue JSON); `deploy/volunteer/compose.yml`.
- **What changed:** an owner can approve named approval-gated lab tools for one lab; lab scans read `.har`
  recordings (built-in passive checks) and serve the first one on loopback as the target of approved dynamic tools.
  WhatWeb is the first dynamic tool that can run.
- **Why it is secure now:** deny by default at three points: the operator's allow-list (empty by default), the
  runner (validates the list, sets `P2P_LAB_APPROVED_TOOLS` itself and overrides any job value) and the selector
  (an approval opens only the tool it names; every other gate still applies; planned tools never run) (NIST AC-6,
  CM-7). The approved list is signed into the runner's attestation and the gateway refuses a report whose list
  differs, and logs which key approved which tools before the job starts (AU-2, AU-10, CWE-345). Dynamic tools
  reach only `{url}`, which exists only while the replica listens on `127.0.0.1`; static tools may not use it; the
  lab has no network (SC-7, CWE-918). WhatWeb runs at aggression 1, one thread, no redirects. The passive checks and
  the WhatWeb reader keep names, versions, paths and flags, never query values, cookie values, page text or the
  recording's request credentials, which the loader never decodes (CWE-200, CWE-522, CWE-532). Lists and outputs
  are bounded (CWE-770).
- **Verification:** `go test ./internal/lab/ ./internal/labreplica/ ./internal/sandbox/ ./labattest/` with the real
  WhatWeb, Hadolint and REA on PATH, including an end-to-end `p2plab scan` of a HAR target with an approved tool that
  fetches the replica and a check that no recorded value reaches any report file:
  `HistoryTest/runs/2026-12-12_192358Z_lab-b5_4dcc5c6` and `2026-12-12_192734Z_lab-b5_b0ab465` (pass, 92/92 run,
  5 platform skips). Gateway package: `2026-12-12_192420Z_gateway_4dcc5c6` (pass, 1600 tests).

## 2026-12-12 — Lab toolbox additions: WhatWeb, Hadolint, REA 7.1.0 (B5, part 2)
- **Type:** hardening (supply chain of new image contents)
- **CVE / CWE / advisory:** REA 7.0.0 was rejected before it shipped: it bundles cross-spawn 7.0.x with
  GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh and GHSA-w3gc-668g-rf8f (npm audit: critical; Windows command and argument
  injection). 7.1.0 bundles cross-spawn 7.1.2. Its optional Frida tree carries minimatch GHSA-g3hv-75wg-m249 and
  GHSA-c859-jr93-m5j4 (npm audit: moderate) and is not installed. CWE-494, CWE-829.
- **Severity:** the rejected advisories are rated critical/moderate by npm audit; CVSS vectors, EPSS and the KEV
  catalogue were not looked up, because neither affected version ships (the cross-spawn issues also affect Windows
  only, and the image is Linux).
- **Affected:** `deploy/Dockerfile.sandbox.lab-toolbox-debian13`, `deploy/lab/rea/` (new), `deploy/lab/NOTICE.md`,
  `scripts/licence_review.py`, `docs/files/licence-exceptions.txt`.
- **What changed:** the toolbox image gains whatweb from the dated Debian snapshot, Hadolint v2.16.1 copied from the
  upstream image pinned by its multi-arch index digest (the release publishes no checksum file), and REA 7.1.0 on
  Node 22.23.5 installed by `npm ci --ignore-scripts --omit=dev --omit=optional` from a reviewed lock.
- **Why it is secure now:** every new byte is pinned by a digest or hash (CWE-494, SLSA): the apt snapshot, the
  Hadolint and Node image digests, and the lock's `sha512` (the `rea-agents` tarball hash covers its bundled
  packages). No install script runs at build time (CWE-829). Optional packages (Frida instrumentation with a native
  download) are left out (NIST CM-7). REA runs only its read-only release audit with no update check
  (`node-offline`). The licence review covers the new lock (0 need review).
- **Verification:** `HistoryTest/runs/2026-12-12_192807Z_lab-toolbox-scan_b0ab465` (pass): check-dockerfile-pins on
  the toolbox Dockerfile (0 violations), a clean `npm ci` of the lock as the image does it with `npm audit` (0) and
  `rea --version` (7.1.0, frida absent), the npm licence review (REA: 130 allowed, 1 conditional, 1 accepted), and
  vet/builds for linux, windows and darwin. OSV.dev queries for whatweb (Debian), hadolint (Hackage), rea-agents
  7.1.0 and openpgp 6.3.3 returned no advisories (2026-12-12). The image build itself is a PC step (Docker Hub rate
  limit in the cloud container).

## 2026-12-12 — Opt-in credits for NEXUS-saved prompt tokens (bounded)
- **Type:** hardening (a new opt-in option built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-345, CWE-400.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/credits.go`, `credits_shared.go`, `config.go`, `admin_ui.go`.
- **What changed:** with `GATEWAY_CREDITS_NEXUS_SAVED` on (default off, owner decision 2026-12-12), the `saved`
  number in a NEXUS node's token ledger is credited to the node's contributor. It is node input, so: only nodes with
  `model_engine` `nexus-proxy` or native `nexus/` models count (an ordinary node's field earns nothing); the number
  must be whole, in range and no larger than the reported original; it is capped at the gateway's own estimate of the
  request's prompt plus 64; and prompt plus saved credit stays under the prompt ceiling that already applied. Saved
  credit shares the served tokens' pending entry, holding period and voiding. A negative `nexus_saved` in the ledger
  file or a shared record is refused.
- **Why it is secure now:** the option cannot raise what one request can earn (proved by a property test over
  prompt sizes and claimed values), so it adds no new over-claim headroom beyond what `prompt_eval_count` already
  allowed; it is off unless set to a true word and refused without `GATEWAY_CREDITS` (NIST CM-7, fail closed).
- **Verification:** `go vet ./... && go test -count=1 ./...` in `P2P-AI-Gateways/Go`, 21 of 21 packages pass
  ([HistoryTest/runs/2026-12-12_181952Z_gateway_2f15e83](../HistoryTest/runs/2026-12-12_181952Z_gateway_2f15e83/RUN.md));
  credit tests under `-race`, 20 of 20 pass, no data race
  ([HistoryTest/runs/2026-12-12_182259Z_gateway-race_2f15e83](../HistoryTest/runs/2026-12-12_182259Z_gateway-race_2f15e83/RUN.md)).

## 2026-12-12 — Recorded-capture replica (B5, part 1)
- **Type:** hardening (a new feature built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-59, CWE-93, CWE-113, CWE-200, CWE-209, CWE-346,
  CWE-400, CWE-502, CWE-522, CWE-532, CWE-770, CWE-918, CWE-1327.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** `P2P-AI-Nodes/Go/internal/labreplica/` (new), `cmd/p2plab/replica.go` (new), `cmd/p2plab/main.go`
  (dispatch), `scripts/lab_replica_e2e.py` and `scripts/lab_replica_e2e_browser.mjs` (new, test only).
- **What changed:** a person's HAR recording can be served on loopback as a replica of their web app for lab tools.
- **Why it is secure now:** credentials in the recording never reach memory (request headers and cookies are not
  decoded) or the wire (`Set-Cookie` values redacted) (CWE-522, CWE-532). The listener is loopback-only, checked before
  the file is read (CWE-1327). Only the chosen origin is replayed and cross-origin redirects are dropped (CWE-346).
  Header names and values are validated against injection (CWE-113). Reads, entries, bodies and headers are capped,
  JSON is decoded into fixed structs, and base64 is strict (CWE-400, CWE-502, CWE-20). The HAR must be a regular file
  (CWE-59). The replica never forwards or fetches anything (CWE-918). Summaries carry parameter names only (CWE-200).
- **Verification:** `go test ./internal/labreplica/ ./cmd/p2plab/` (unit + fuzz) and `scripts/lab_replica_e2e.py`
  (a real browser records a live app, then the replay runs in a no-network namespace and the recorded random cookie
  value appears nowhere). Runs: `HistoryTest/runs/2026-12-12_160104Z_labreplica_5ca5db5`,
  `2026-12-12_160118Z_labreplica-fuzz_5ca5db5` and `2026-12-12_160220Z_labreplica-e2e_5ca5db5` (all pass).

## 2026-12-12 — Coding agents page: gateway key and agent config files (B4)
- **Type:** hardening (a new feature built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-73, CWE-78, CWE-88, CWE-79, CWE-287, CWE-295,
  CWE-367, CWE-522, CWE-532.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** `P2P-AI-Desktop/core/src/agents.rs` (new), `core/src/keys.rs` (`create_secret`, `secret_ok`),
  `app/src-tauri/src/main.rs` (`agents_*` commands), `app/src/pages/CodingAgents.tsx` (new).
- **What changed:** the desktop app writes Claude Code and Codex CLI config files and launchers that point at a
  P2P-AI gateway, plus an owner-only key file.
- **Why it is secure now:** the key is written once to `agents/network.key` (0600 in a 0700 folder), read by the
  agents through `apiKeyHelper` / the Codex `auth` command, and never returned to the webview or written into a
  config (CWE-522, CWE-532, NIST IA-5). Model ids, URLs (https; http only on loopback; no path, query or user info)
  and file paths in commands are allow-listed, and TOML/JSON values are escaped, so no typed value becomes shell
  syntax (CWE-78, CWE-88). The Codex profile must carry the app's marker line and be a plain file, or it is left alone
  (CWE-73). Files are replaced atomically from `create_new` temp files (CWE-367). The setup's private CA is trusted
  only for that setup's own gateway address, per agent, and TLS checks are never turned off (CWE-295). Save needs a
  saved key, so an agent cannot fall back to the person's own vendor login (CWE-287). Remove and Forget ask first.
- **Verification:** core `cargo test` (agents 11/11), app `npm test`, ui-smoke Coding agents check, and
  `TestAgentCLIsThroughGateway` with the real CLIs (the key is checked to be absent from their output). Runs:
  `HistoryTest/runs/2026-12-12_154552Z_desktop-core_64761af`, `2026-12-12_154643Z_desktop_64761af` and `2026-12-12_154630Z_gateway-agent-clis_64761af` (all pass).

## 2026-12-12 — Usage summary and tokens-saved ledger (B4)
- **Type:** hardening (a new admin read built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-200, CWE-359, CWE-400, CWE-532, CWE-639, CWE-770.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/usage_summary.go` (new), `admin_observe.go` (daily totals and
  the history file's `days`), `admin_ui.go` (route), `admin_scopes.go` (observe allow-list), `nexus_receipts.go`,
  `agent_runs_exec.go`; desktop `core/src/usage.rs`, `app/src/pages/Usage.tsx`.
- **What changed:** a year of gateway-wide daily totals, a month sum over every key, and a per-key ledger of tokens
  saved, readable by admin and observe keys; a key sees its own saved tool output on `/v1/usage`.
- **Why it is secure now:** counts only, no prompt, answer, tool or model text (CWE-200, CWE-532). The daily totals
  carry no key or model names, and the per-key ledger is this month's only (CWE-359). At most 366 days and ten keys
  (CWE-400, CWE-770). Day rows in the history file are range-checked on load (CWE-20). The route is admin or observe
  only (CWE-639, NIST AC-3). The desktop parser fails closed, bounds every list and string, and the page renders
  text only with no inline style (CWE-79, ASVS V14.4).
- **Verification:** gateway `TestUsageSummaryRoute`, `TestUsageDaysWindow`, `TestUsageDaysLoadRejectsOdd`,
  `TestUsageDaysPersist`, `TestToolSavedLedger`, `TestSavedTopKeysBounded`, `TestAgentRunReducesToolOutput`; core
  usage tests; app usage tests and the ui-smoke Usage check. Runs: `HistoryTest/runs/2026-12-12_154244Z_gateway_64761af`,
  `2026-12-12_154552Z_desktop-core_64761af` and `2026-12-12_154643Z_desktop_64761af` (all pass).

## 2026-12-12 — Tool-output reducers for agent runs (opt-in)
- **Type:** hardening (a new transformation of untrusted tool output, built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-345, CWE-400, CWE-532, CWE-693, CWE-1333; OWASP LLM01.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/tool_output_reducers.go` (new), `agent_runs_exec.go`
  (`agentToolCall` hook), `agent_runs.go` (`reduced_tool_bytes`), `config.go` (`GATEWAY_TOOL_OUTPUT_REDUCERS`),
  `admin_ui.go` (schema row).
- **What changed:** with the setting on, the model reads a shortened copy of exec tool output: passing tests,
  progress and repeated lines are dropped, untracked files are folded by folder, and long non-failure lines are clipped.
- **Why it is secure now:** a fail-safe sends the original stream whenever a failure line would be lost outside a
  proven-passing test or a folded file name (CWE-693); reducers only drop lines and add fixed markers, checked by
  `FuzzToolReducers` (CWE-345); output of programs not on the build/test allow-list, `run_python`, `rerun_failures`,
  diffs and read tools is never shortened beyond exact repeats, so data the model asked for arrives whole; work is
  bounded to 30 to 50,000 lines with RE2 patterns only (CWE-400, CWE-1333); the text stays `untrusted: true` (OWASP
  LLM01); events and the run carry byte counts only (CWE-532); off by default and a typo fails the start (NIST
  CM-6, CM-7).
- **Verification:** `go test ./...` in `P2P-AI-Gateways/Go` with the new unit, agent-run and corpus tests; the corpus gate
  counted with tiktoken 0.14.0 `o200k_base` (56.1% fewer tokens, 0 failure lines lost); `FuzzToolReducers` for
  45 s, all pass: [2026-12-12_145408Z_gateway_18edd1d](../HistoryTest/runs/2026-12-12_145408Z_gateway_18edd1d/RUN.md) (11 of 11
  packages), [2026-12-12_145658Z_gateway-reducers_18edd1d](../HistoryTest/runs/2026-12-12_145658Z_gateway-reducers_18edd1d/RUN.md)
  (9 of 9 tests), [2026-12-12_145707Z_gateway-reducers-tokens_18edd1d](../HistoryTest/runs/2026-12-12_145707Z_gateway-reducers-tokens_18edd1d/RUN.md)
  (gate met), [2026-12-12_145713Z_gateway-reducers-fuzz_18edd1d](../HistoryTest/runs/2026-12-12_145713Z_gateway-reducers-fuzz_18edd1d/RUN.md)
  (no crasher).
  tiktoken 0.14.0 and its dependencies (regex 2026.12.10, requests 2.34.2, urllib3 2.8.0, idna 3.22, certifi
  2026.11.20, charset-normalizer 3.5.3) were checked against OSV.dev on 2026-12-12: no advisories. They are dev
  tools only and never shipped.

## 2026-12-12 — Gateway API dialects: Anthropic Messages and OpenAI Responses
- **Type:** hardening (new input surface, built with its controls)
- **CVE / CWE / advisory:** none. Controls address CWE-20, CWE-74, CWE-117, CWE-200, CWE-209, CWE-285, CWE-639,
  CWE-770, CWE-918, CWE-94.
- **Severity:** not applicable (no vulnerability fixed); KEV listed: no.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/api_dialects.go`, `api_dialects_out.go` (new); `server.go`
  (formatFull, streamOut, sendErr hooks), `api_completions.go` (routing hook, `sse`), `config.go`
  (`GATEWAY_API_DIALECTS`), `admin_ui.go`, `accounts_accept.go` (`chat` scope), `metrics.go` (`inference` class).
- **What changed:** three new routes translate Anthropic Messages and OpenAI Responses requests onto the existing
  chat path and write answers back in those formats.
- **Why it is secure now:** the routes authenticate and rate-limit before reading the body and then use the chat
  route's own parser, validators, output cap and routing (NIST AC-3); every block, item, part and tool type is
  matched against an allow-list (CWE-20) and the tool list is bounded before translation (CWE-770); request fields
  that would make the gateway connect out or run code for a caller (`mcp_servers`, `container`) and all image, file
  and document content are refused, and server/built-in tool declarations are left out and never executed
  (CWE-918, CWE-94); no responses are stored and stored-state fields are refused (OWASP API1, CWE-639); error text
  echoes only `^[a-z0-9_.-]{1,48}$` type names (CWE-117, CWE-79); events are JSON-encoded (CWE-74); answers name the
  engine kind only (CWE-200); mid-stream errors carry fixed text (CWE-209); `GATEWAY_API_DIALECTS` is allow-listed
  at start-up (NIST CM-6) and `none` turns the routes off (CM-7).
- **Verification:** `go test ./...` in `P2P-AI-Gateways/Go` (11 new tests in `api_dialects_test.go`, all existing
  tests still pass): [HistoryTest/runs/2026-12-12_141416Z_gateway_8bb311c](../HistoryTest/runs/2026-12-12_141416Z_gateway_8bb311c/RUN.md)
  pass; `TestDialectsWithOfficialSDKs` with anthropic 2.20.0 and openai 3.68.0, 25 of 25 checks:
  [HistoryTest/runs/2026-12-12_141707Z_gateway-dialects_8bb311c](../HistoryTest/runs/2026-12-12_141707Z_gateway-dialects_8bb311c/RUN.md)
  pass.

## 2026-12-12 — Offline lab: secret values in findings.json, silent tool failures, offline semgrep
- **Type:** patch + hardening (offline lab, ADR-063; off by default)
- **CVE / CWE / advisory:** none for the project code (CWE-532, CWE-200, CWE-526, CWE-209, CWE-454, CWE-78, CWE-88,
  CWE-494 addressed). Dependencies: see the accepted-risk entry below.
- **Severity:** not scored. The leak affected only reports returned to the lab's owner about their own code.
- **Affected:** `P2P-AI-Nodes/Go/internal/lab/{lab.go,external.go,report.go,triage.go,redact.go,catalog.go,select.go,
  profile.go}`, `cmd/p2plab/main.go`, the embedded catalogue; `deploy/Dockerfile.sandbox.lab-toolbox-debian13` (new),
  `deploy/volunteer/compose.lab.yml`; lab versions since 2026-12-09 (PR 718).
- **What changed:**
  1. `findings.json` wrote every finding's evidence and message unredacted (`Secret` was `json:"-"`, so only
     `report.md` hid it): the built-in secret rules kept the matching line (`password = "..."`) and bandit B105 quotes
     the password in its message. New `redact.go` runs in `writeReport` (so every engine gets it) and before model
     triage: credential findings (secrets tools, CWE-798/259/321) keep their location only, token-shaped values
     (GitHub, AWS, Slack, Google, OpenAI-style, JWT, PEM keys) are removed everywhere, and the target's absolute path
     and the scratch path are cut from messages (gitleaks named files by absolute path).
  2. Tool failures read as "no findings": semgrep's `--config auto` cannot work offline, and gosec without `go` (the
     lab-debian12 image) or with `-quiet` printed an empty result. Every tool result is now checked (empty,
     unreadable, over the 16 MiB cap, timed out, or the tool's own "incomplete" signal) and reported as a tool error;
     tools missing a helper or offline data are skipped with a reason; semgrep uses the project's own rule pack.
  3. External tools inherited the driver's whole environment (including the model-broker socket path); they now get
     a fresh environment with only PATH inherited and a private 0700 HOME/TMPDIR removed afterwards.
  4. Tool choice is a validated, embedded catalogue: no network, loopback-only dynamic tools, per-run approval forced
     for dynamic/destructive/password-audit tools (and never granted yet), bare executable names, allow-listed
     placeholders and env profiles.
- **Why it is secure now:** NIST AU-9/SI-11 and CWE-532 (no secret values or machine paths in any report file),
  NIST SI-11/AU-3 (failures are visible), NIST AC-6/CM-7 and OWASP LLM06 (least privilege and deny-by-default for
  active tools), CWE-526 (no inherited environment), SLSA/CWE-494 (hash- and snapshot-pinned toolbox).
- **Verification:** `go test ./internal/lab/` (new: TestRedactFindings, TestRunWritesReport checks all three files,
  TestRunOnceReportsBrokenTools, TestToolEnvIsMinimal, TestOutputHealth, TestScratchDirOutsideTarget, 27 hostile
  catalogue entries, real tools offline); `scripts/offline_lab_e2e.py` — the same check FAILS on main b74b3d07
  ("findings.json leaked the planted secret") and passes on this branch, including `--offline` with semgrep, bandit,
  gosec, gitleaks, flawfinder and shellcheck and 0 tool errors.
  [HistoryTest/runs/2026-12-12_134812Z_lab-catalog_25eb672](../HistoryTest/runs/2026-12-12_134812Z_lab-catalog_25eb672/RUN.md)
  pass (21/21); [HistoryTest/runs/2026-12-12_134830Z_offline-lab_25eb672](../HistoryTest/runs/2026-12-12_134830Z_offline-lab_25eb672/RUN.md)
  pass; baseline on main [HistoryTest/runs/2026-12-12_134233Z_offline-lab-main_b74b3d0](../HistoryTest/runs/2026-12-12_134233Z_offline-lab-main_b74b3d0/RUN.md)
  fail (expected: shows the leak).

## 2026-12-12 — Offline lab toolbox: dependency advisories checked and accepted
- **Type:** accepted risk (+ CVE remediation for the Go tools)
- **CVE / CWE / advisory:** Python (pip-audit 2026-12-12, `deploy/requirements/sandbox-lab-toolbox.txt`): mcp 1.29.0
  CVE-2026-59951 / GHSA-84m7-p3x7-pcfv, CVE-2026-116685 / GHSA-5h93-6whr-6q8j, CVE-2026-116684 / GHSA-w4fh-qvv9-3v23,
  CVE-2026-116686 / GHSA-rwrf-2pqf-9j8j, CVE-2026-115563 / GHSA-qx49-fqc8-xw99 (fixed in mcp 1.30.0); wcmatch 8.5.2
  CVE-2026-132276 / GHSA-53pm-wgxf-c6qf (fixed in 11.2). Go (govulncheck -mode=binary): gitleaks v8.30.1 as released
  pins vulnerable brotli (GO-2026-6888), klauspost/compress (GO-2026-6865), ulikunitz/xz (GO-2025-3922),
  nwaples/rardecode (GO-2025-4020); gosec v2.30.0
  pins golang.org/x/net with GO-2026-7051; Go 1.27.4 builds had GO-2026-7037/7038/7039/7051/7052.
- **Severity:** CVSS and EPSS not looked up for these ids. CISA KEV catalogue version 2026.12.11 (1826 entries,
  fetched 2026-12-12): none of the six Python CVE ids is listed. The mcp advisories concern network transports and
  OAuth; wcmatch is CPU-only.
- **Affected:** the toolbox image only (`deploy/Dockerfile.sandbox.lab-toolbox-debian13`).
- **What changed:** Go: gosec and gitleaks are built from `deploy/lab/gotools` with raised dependencies (brotli
  v1.2.7, compress v1.20.2, xz v0.5.15, rardecode v2.2.0 with mholt/archives v0.1.5, x/net v0.64.0) on Go 1.27.5; govulncheck then reports no vulnerabilities for
  either binary. Python: semgrep 1.189.0 (latest) pins `mcp==1.29.0` exactly and imports it at start-up (removing it
  breaks the CLI, tested), and needs `wcmatch~=8.3`; both stay. Accepted because the mcp code paths (Streamable
  HTTP/SSE server and client transports, bearer-token audience, OAuth client, client outputSchema `$ref` fetching) run
  only under `semgrep mcp`, which the lab never starts, and the lab has no network; the wcmatch issue is polynomial
  CPU on crafted file names, bounded by the 10-minute tool timeout and the lab wall clock, and the file names are the
  person's own.
- **Why it is secure now:** NIST SI-2 (fixes taken where the tools allow), RA-3 (documented residual risk), CM-7
  (no `semgrep mcp`, no network).
- **Verification:** `pip-audit -r deploy/requirements/sandbox-lab-toolbox.txt --require-hashes --disable-pip`;
  `govulncheck -mode=binary` on gosec and gitleaks built as in the Dockerfile. The first scan
  ([HistoryTest/runs/2026-12-12_134251Z_lab-toolbox-scan_ca484ba](../HistoryTest/runs/2026-12-12_134251Z_lab-toolbox-scan_ca484ba/RUN.md))
  found GO-2025-4020 in rardecode/v2 v2.1.0 inside gitleaks; rardecode/v2 v2.2.0 (with mholt/archives v0.1.5) fixed
  it, and the re-scan
  ([HistoryTest/runs/2026-12-12_134850Z_lab-toolbox-scan_25eb672](../HistoryTest/runs/2026-12-12_134850Z_lab-toolbox-scan_25eb672/RUN.md))
  shows "No vulnerabilities found" for both Go tools; its exit code 1 is the six accepted Python advisories above.
  Re-check at every semgrep bump. Follow-up: the other images still build with Go 1.27.4 (golang:1.27.4 pins in 30+
  Dockerfiles); moving them to 1.27.5 is a separate change.
- **Owner acceptance:** the project owner accepted this residual risk (mcp 1.29.0, wcmatch 8.5.2) and the six licence
  exceptions of the same change (`docs/files/licence-exceptions.txt`) on 2026-12-12.
## 2026-12-12 — Refused-body drain bound raised to the listener's body cap
- **Type:** hardening (availability)
- **CVE / CWE / advisory:** none; CWE-400 / CWE-770 bounds kept
- **Severity:** low
- **Affected:** P2P-AI-Gateways/Go `server.go` (`drainRejected`, `withDrainCap`, `handle`), `node_attach.go` (`ServeHTTP`)
- **What changed:** an error answer reads the refused body up to the listener's own body cap (GATEWAY_MAX_BODY_BYTES; node listener max(cap, event bound); hard ceiling 16 MiB) instead of 64 KiB; read deadline 1 s + 1 s/MiB, at most 10 s; a larger declared body is not read and gets `Connection: close`.
- **Why it is secure now:** the bytes read are the same any client may send to an accepted route; time is bounded by the deadline; per-IP limits and the lockout still count each refused request (NIST SC-5). Nothing read is kept or logged (CWE-532).
- **Verification:** `reject_drain_test.go`; whole gateway module [HistoryTest/runs/2026-12-12_192638Z_gateway_d0a64ea](../HistoryTest/runs/2026-12-12_192638Z_gateway_d0a64ea/RUN.md). Windows re-check pending in the PC pass.

## 2026-12-12 - Pack v2 consent and value checks; private owner bodies (ENW-14, EMB-45, ENW-9)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-359, CWE-347, CWE-345, CWE-287, CWE-294, CWE-20, CWE-436, CWE-770
- **Severity:** new features under existing opt-in switches; no CVSS/EPSS; KEV: no
- **Affected:** nodes `embodiedpack/v2.go`, `embodiedbody`, `embodiedhands/body.go`; gateway `embodied_commons.go`, `embodied_consensus.go`, `embodied_body.go`
- **What changed:**
  - Voice-derived items need the speaker's Ed25519 consent with the use `share`. It is checked at publish and again at download.
  - Recipes refuse personal values (`@`, 6+ digit runs, malformed vault handles).
  - v2 segments are decoded strictly: no unknown, duplicate or wrong-case keys.
  - Consensus lists nothing under k distinct publishers and shows no identities.
  - Body signals reach only nodes in an owner-signed cert. Pulling needs proof of the node key. Receivers act only on their own owner's certs.
- **Why it is secure now:**
  - No voice is shared without the speaker's current signed yes.
  - Recipes cannot carry values.
  - A stranger cannot join or read a person's body.
  - This is not a compliance claim.
- **Verification:** `go test ./embodiedpack ./embodiedbody ./embodiedhands` and the gateway `-run 'Commons|Consensus|Body|Trust|Hands'` tests pass. See the plan's evidence section.

## 2026-12-12 — Bounded drain of unread request bodies on error answers
- **Type:** hardening (availability)
- **CVE / CWE / advisory:** none; CWE-400 / CWE-770 bounds kept
- **Severity:** low (clients saw a connection reset instead of a 401/429; no data exposure)
- **Affected:** P2P-AI-Gateways/Go `server.go` (`sendErr`, new `drainRejected`)
- **What changed:** before an error answer the gateway reads at most 64 KiB of a still-unread body, with a 1 s read deadline; 413 answers and bodies declared larger than 64 KiB are not read (net/http closes those connections, as before).
- **Why it is secure now:** a refused client gets its 401/429 reliably and the connection is reused; the extra work per rejected request is bounded in bytes and time, so a slow or large body cannot hold a handler (NIST SC-5). Nothing read is kept or logged (CWE-532).
- **Verification:** `reject_drain_test.go` (fails without the fix: the connection closed after a rejected `Expect: 100-continue` POST; drain bounds); whole gateway module [HistoryTest/runs/2026-12-12_190915Z_gateway_1a77907](../HistoryTest/runs/2026-12-12_190915Z_gateway_1a77907/RUN.md). Found in the PC pass ([record](../HistoryTest/runs/2026-12-12_191249Z_gateway_72e270e/RUN.md)); re-check on Windows in the next PC pass.

## 2026-12-12 - Remote-hands reputation only from checkable evidence (ENW-13, ENW-5, ENW-15)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-639, CWE-284, CWE-918, CWE-400, CWE-770
- **Severity:** new feature under the existing opt-in remote-hands switch; no CVSS/EPSS; KEV: no
- **Affected:** gateway `embodied_trust.go`, `embodied_hands.go`, `nexus_fabric_config.go`, `server.go`; nodes `embodiedwitness`, `embodiedhands/witness.go`, `embodiedhands.go`
- **What changed:** reputation counts only receipts proven in a log tree signed by a pinned key, minus disputes and rejecting witnesses. Witness verdicts are Ed25519-signed by the witness node and come from independent owners and nodes. The witness HTTPS checker refuses non-public addresses at connect time. A physical done needs a passing rehearsal, and the provider helper refuses physical tasks without a rehearser.
- **Why it is secure now:** self-reports can no longer raise a score, a single party cannot both do and witness work, and a robot never moves before a passing rehearsal. Not a compliance claim.
- **Verification:** gateway `go test ./internal/gateway -run 'Trust|Hands'` and nodes `go test ./embodiedwitness ./embodiedhands` pass. See the HistoryTest run in the plan.

## 2026-12-12 - Gap reports are k-anonymous counts (ENW-7, ENW-8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-359, CWE-294, CWE-770
- **Severity:** new feature under the existing opt-in commons switch; no CVSS/EPSS; KEV: no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_gaps.go`, `embodied_commons.go` (route), `server.go`
- **What changed:** reports hold menu words and bounded counts only; rows appear only at k distinct reporters; one entry per key per row; medians; daily and total caps.
- **Why it is secure now:** no single node's report is visible and no free text can travel. Not a compliance claim.
- **Verification:** `go test ./internal/gateway -run 'TestEmbodiedGaps|TestCommons'` pass.

## 2026-12-12 - Commons refuses skills that target irreversible actions (ENW-12)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-636; OWASP LLM06 (excessive agency)
- **Severity:** not a vulnerability fix; no CVSS/EPSS; KEV: no
- **Affected:** `P2P-AI-Nodes/Go/embodiedpack/irreversible.go`, `P2P-AI-Gateways/Go/internal/gateway/embodied_commons.go`
- **What changed:** publish checks the skills segment; a step whose target label holds an irreversible verb or phrase is refused; an unreadable segment fails closed.
- **Why it is secure now:** automatic replay of shared skills cannot press Send/Pay/Delete by design of the commons. English labels only (accepted risk, documented); executors and remote-hands gates remain the main control. Not a compliance claim.
- **Verification:** `go test ./embodiedpack/` and `go test ./internal/gateway/ -run TestCommons` pass.

## 2026-12-12 - Commons federation shares verified pack heads only (ENW-1)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-347, CWE-807, CWE-918, CWE-20, CWE-400, CWE-770, CWE-532; NIST CM-7, AC-4
- **Severity:** new opt-in feature, not a vulnerability fix; no CVSS/EPSS; KEV: no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_federation.go`, `federation_hub.go` (route), `federation_member.go` (heartbeat call, command case), `nexus_fabric_config.go`, `server.go`
- **What changed:** three off-by-default switches; heads verified with the shared `embodiedpack` verifier at the hub and again at the receiver; origin and trust stamped by the hub; learned heads kept apart, memory only and never re-shared; source URLs validated as plain https and never fetched by the gateway; per-call, per-minute, per-origin and total caps.
- **Why it is secure now:** a federation can only spread signed, verifiable structure, with provenance it cannot fake. Not a compliance claim.
- **Verification:** `go test ./internal/gateway/ -run 'TestEmbodiedFed|TestFederationMember|TestExperience'` pass; full suite in the plan's evidence run.

## 2026-12-12 - Token-cap pre-check counts template tokens; rootless Podman limits checked before build
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770; NIST SC-5, SC-6
- **Severity:** low (a tiny token cap could be exceeded by one request; no data exposure)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/caps.go, scripts/p2p.py, scripts/e2e_check.py
- **What changed:** the cap estimate adds per-message template tokens, a reply prime and a 1-token output minimum (saturating arithmetic); p2p.py refuses to start test stacks on a rootless Podman that cannot enforce memory/pids/cpu limits.
- **Why it is secure now:** quota admission is conservative (fail closed before dispatch, OWASP API4 resource consumption), and a stack never runs without its resource limits (fail closed, CWE-400).
- **Verification:** gateway `go test ./...` all ok; `python3 -I scripts/test_p2p_runner.py` 82 OK; HistoryTest runs listed in the CHANGELOG entry's commit.
## 2026-12-12 - Remote hands: deny-by-default relay and gated provider (EMB-43, ENW-6, EMB-47)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-347, CWE-294, CWE-636, CWE-639, CWE-359, CWE-20, CWE-117, CWE-400, CWE-770; NIST AC-3, AC-6, SC-8, AU-3; OWASP LLM06
- **Severity:** new opt-in feature, not a vulnerability fix; no CVSS/EPSS; KEV: no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/embodied_hands.go`, `nexus_fabric_config.go`, `server.go`; `P2P-AI-Nodes/Go/embodiedhands`, `P2P-AI-Nodes/Go/embodiedscope`
- **What changed:** remote-hands tasks relay only signed scopes naming the provider's node and offered capability/app/sandbox, once per scope id; the provider re-verifies, admits by the owner's local policy and revocation list, and reads task status before every step (no status = no step); leases renew only from newer requester heartbeats; reports are fixed words and digests; tasks visible only to requester and provider owner; all lists and queues bounded. The revocation list format was aligned with the master's canonical form.
- **Why it is secure now:** deny by default with per-task consent, dead-man stop and fail-closed reads. Not a compliance claim.
- **Verification:** `go test ./internal/gateway/ -run 'TestHands|TestCommons'` and `go test ./embodiedhands/ ./embodiedscope/` pass; run folder in the plan's evidence section.

## 2026-12-12 - Opt-in and bounded destructive chaos modes in load-soak.sh (PRC-E-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-250, CWE-400, CWE-20, CWE-78; NIST SC-5, CM-7
- **Severity:** not a vulnerability fix; no CVSS/EPSS; KEV: no
- **Affected:** `scripts/load-soak.sh`, `deploy/compose.chaos-disk.yml`
- **What changed:** daemon restart, disk-full and memory-exhaustion chaos each need `--chaos X` plus an `--allow-*` flag; sizes are bounded; the disk fill targets a size-bounded tmpfs, never the host root; destructive modes refuse a remote daemon, a stack that is not the `compose.load.yml` project, and (daemon) any foreign running container; a refused run runs no `compose down -v`.
- **Why it is secure now:** explicit double opt-in and a blast radius limited to the throwaway project. Not a compliance claim.
- **Verification:** `python3 -I scripts/test_load_soak_chaos.py` (11 tests, docker faked, OK). The first version of the test found that the EXIT trap would `down -v` a refused project; fixed with `stack_ok`. Live run not done (PRC-H-09).

## 2026-12-12 — Go node: audit log line for refused gateway certificates
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-778 insufficient logging; CWE-532 and CWE-117 controls in the fix)
- **Severity:** none scored (operability/audit gap found in the PC run of PRC-C-01/C-04)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/httpc.go`, new `tls_reject_log.go`
- **What changed:** a refused handshake to the gateway is classified (no CA file, unknown CA, host name, validity, issuer, key usage, pin mismatch) and logged once per gateway and reason per 5 minutes, with the served leaf's public SHA-256 and a fixed hint.
- **Why it is secure now:** security-relevant connection failures are recorded on the node (NIST AU-2, AU-3, AU-12); log fields are fixed strings or sanitized ASCII (CWE-117); no pins, CA paths, PEM or keys are logged (CWE-532); a bounded rate-limit map prevents log flooding (CWE-400).
- **Verification:** `go test ./internal/node -run 'TestTLSReject|TestSafeASCII'` and the full Go node suite; HistoryTest run linked in the changelog commit.

## 2026-12-12 - Import-boundary test for the gateway sub-packages (ADR-051 R-3)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-1057 (data access outside the intended layer); NIST AC-6, SC-3
- **Severity:** not a vulnerability fix; no CVSS/EPSS; KEV: no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/import_boundary_test.go`, `internal/sched`, `internal/federation`, `internal/master`
- **What changed:** a Go test parses the imports of every sub-package and fails if a leaf imports anything of the gateway, if `api`/`attach` import `master`/`federation`, or if any sub-package imports package `gateway`.
- **Why it is secure now:** the public binary cannot grow a path to master-only code unnoticed (least privilege by construction, ADR-051 item 3). Not a compliance claim.
- **Verification:** `cd P2P-AI-Gateways/Go && go test ./internal/gateway -run TestImportBoundaries|TestSubPackages` and the full suite (HistoryTest run linked in the CHANGELOG commit).

## 2026-12-12 — Running-job failover bounded by trust, digest and move cap (PRC-E-26, PRC-F-06)
- **Type:** hardening (availability), opt-in
- **CVE / CWE / advisory:** none; controls for CWE-284, CWE-494, CWE-400, CWE-754, CWE-345, CWE-200, CWE-636
- **Severity:** n/a (new opt-in feature; KEV not applicable)
- **Affected:** `internal/gateway` `job_failover.go`, `server.go` (`callNonStream`, `callStream`), `node_attach.go` (`answer`, `collect`), `metrics.go`, `config.go`
- **What changed:** a job lost on its node is moved only when `GATEWAY_JOB_FAILOVER=on`, at most 1-2 times, only to a node at the same or higher trust level holding the same model digest and attached to this replica; the lost-job mark is gateway-built; a stream that already sent text ends with `job_moved_restart_required` instead of being resumed or re-run (no mixed output).
- **Why it is secure now:** no prompt moves to a less trusted node (NIST AC-4), bounded retries (NIST SC-5), fail closed on unknown digest or target kind, a cut-off stream is never reported as complete.
- **Verification:** `go test ./internal/gateway -run 'JobFailover|JobMover'` (8 tests: non-streamed re-run, move cap, stream restart code NDJSON and SSE, off by default, stall, trust/digest eligibility, config, file-to-artifact across nodes); full `go test ./...` pass: [HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10](../HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10/RUN.md).

## 2026-12-12 — Desktop contributor binding; contributor routes on the node port
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-214, CWE-522, CWE-613, CWE-400 addressed by design)
- **Severity:** n/a (new opt-in feature)
- **Affected:** `P2P-AI-Desktop/core/src/contributor.rs`, `app/src-tauri/src/account_cmds.rs`, `app/src/pages/Account.tsx`,
  `P2P-AI-Nodes/Go/internal/node/contributor_bind.go`, `cmd/p2pnode/main.go`, gateway `node_attach.go`, `contributor_accounts.go`
- **What changed:** the desktop binds its built-in node through `p2pnode --contributor`; the account token goes over
  stdin only, the node signs with its existing key (the app never reads it, no key is ever created), and the
  `contribute` sign-in is kept in memory and signed out after each action. The node checks the challenge's gateway id
  against its `node.json`. The gateway node port passes only the contributor's own routes to the main API handler,
  which applies the same lock-out, per-IP limit and account-token checks; admin routes stay off that port.
- **Why it is secure now:** least privilege and short-lived scoped tokens (NIST AC-6, AC-12, IA-2(1)), no secrets on
  argv or in logs (CWE-214, CWE-532), bounded child output and time (CWE-400), deny-by-default routing (AC-3).
- **Verification:** `scripts/contributor_desktop_e2e.py` 23/23 (HistoryTest/runs/2026-12-12_141343Z_contributor-e2e_aa93421),
  gateway race tests (…_141400Z_gateway_aa93421), node tests (…_141454Z_node-go_aa93421), desktop core 5/5,
  UI smoke 80/80, Tauri cargo check (…_141504Z/_141511Z/_141551Z).

## 2026-12-12 — Gateway node session failover and home-less relayed jobs (PRC-B-01a)
- **Type:** hardening (availability) with new shared state
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-362, CWE-639, CWE-294, CWE-256, CWE-770, CWE-636
- **Severity:** n/a (new opt-in feature)
- **Affected:** P2P-AI-Gateways/Go `shared_node_failover.go`, `shared_node_sessions.go`, `node_attach.go`, `shared_relay.go`, `config.go`, `server.go`, `admin_ui.go`; P2P-AI-Nodes/Go `node.go`, `lifecycle.go`
- **What changed:** `GATEWAY_NODE_SESSIONS=failover` stores a sealed session record (public key, capabilities; never the token) and lets another replica claim a stopped holder's session by compare-and-set; relayed chat commands and their events travel through sealed Redis records. Nodes number job events when the gateway lists `event_seq_v1`.
- **Why it is secure now:** every value read back from Redis carries HMAC-SHA256 under the relay key bound to its purpose and key (CWE-345, NIST SC-8); a takeover is atomic, so one replica holds a session (CWE-362), and a replica back from silence drops taken sessions; events and command results are passed on only for jobs dispatched to that very peer (CWE-639); a takeover replays the capabilities through the same acceptance checks as a sign-in and honours the allow-list and session caps (CWE-20, CWE-284, CWE-770); tokens stay digests only (CWE-256); queued commands keep their Ed25519 envelope and expiry, and stale or orphaned entries are dropped (CWE-294); copies of numbered events are dropped, and nodes only resend to gateways that list the feature; Redis down means no takeover (401) and no home-less dispatch (fail over), never an unchecked path (CWE-636). Formal compliance needs an assessment.
- **Verification:** `go test -race` of the replica-scaling tests: [HistoryTest/runs/2026-12-12_135948Z_gateway_17b20d2](../HistoryTest/runs/2026-12-12_135948Z_gateway_17b20d2/RUN.md) (18 passed, 0 failed, 1 skipped real-Redis); gateway module [2026-12-12_140034Z_gateway_17b20d2](../HistoryTest/runs/2026-12-12_140034Z_gateway_17b20d2/RUN.md); Go node module [2026-12-12_140326Z_node-go_17b20d2](../HistoryTest/runs/2026-12-12_140326Z_node-go_17b20d2/RUN.md). Multi-host check PC-RS-4 pending.

## 2026-12-12 — Account service email verification (opt-in)
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none (addresses CWE-93, CWE-117, CWE-256, CWE-319, CWE-330, CWE-352, CWE-532, CWE-640,
  CWE-732, CWE-770, CWE-799 by design)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/{email,config,server,service,store}.go`, `cmd/p2p-accounts/main.go`
- **What changed:** confirmation links by mail (256-bit, single use, 24 h, SHA-256 only, bound to account and address),
  GET-safe confirm page with an Origin-checked POST, 3 mails per account per hour, SMTP over TLS 1.2+ (STARTTLS required
  off loopback) or an owner-only pickup folder; `require` mode gates the operate and contribute scopes on a confirmed
  address (public-network design 5).
- **Why it is secure now:** out-of-band address proof per NIST SP 800-63B 5.1.1.2 style links; transport protected per
  NIST SC-8; secrets in owner-only files (AC-3); no secret in logs (AU-9). This is not a compliance assessment.
- **Verification:** `go test -race ./internal/accounts` 39 tests pass (`HistoryTest/runs/2026-12-12_135611Z_accounts_d41c19c`);
  real binary smoke 35 of 35 (`HistoryTest/runs/2026-12-12_135703Z_accounts_94afe16`).

## 2026-12-12 — Session-end revocation at gateways; revocation feed for pinned homes (PRC-B-39)
- **Type:** hardening
- **CVE / CWE / advisory:** none (closes a design gap: CWE-613 insufficient session expiration at gateways; also
  CWE-208, CWE-256, CWE-307, CWE-345, CWE-359, CWE-636, CWE-770 by design)
- **Severity:** n/a (no published vulnerability; before this, a signed-out session's gateway tokens kept working for up
  to 5 minutes everywhere, and a disabled account's tokens kept working for up to 5 minutes at gateways without a hub)
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/{tokens,service,store,hub,feed,server,config}.go`,
  `cmd/p2p-accounts/main.go`; `P2P-AI-Gateways/Go/internal/gateway/{accounts_accept,accounts_feed,federation_hub,federation_hub_accounts,federation_member,config,admin_ui,server}.go`
- **What changed:** gateway tokens carry a pairwise session id; every session end becomes a session revocation; hubs pass
  it on (`fed_acct_sessions`); gateways that pin a home without a hub poll a per-gateway-key revocation feed and refuse
  that home's tokens when the feed is stale (default 600 s).
- **Why it is secure now:** session termination reaches relying parties (NIST AC-12, IA-11, ASVS V3.3); fail closed on a
  silent feed (CWE-636); feed keys are per gateway, stored as digests, compared in constant time and rate limited; pairwise
  ids keep sessions unlinkable across gateways (CWE-359). Accepted risk: `GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC=0` keeps
  accepting tokens while the home is down.
- **Verification:** `go vet ./... && go test ./... -count=1` in `P2P-AI-Gateways/Go`: first run 1 stale expectation
  failed (`HistoryTest/runs/2026-12-12_133847Z_gateway_c6873cf`), pass after the fix
  (`HistoryTest/runs/2026-12-12_134201Z_gateway_7497182`); race detector pass (`HistoryTest/runs/2026-12-12_134438Z_gateway-race_7497182`).
## 2026-12-12 - Opt-in request and project caps, pre-dispatch cap check, tier prompt check (PRC-F-35, F-38, G-08)
- **Type:** hardening (new opt-in caps; tier check on by default)
- **CVE / CWE / advisory:** none; CWE-770, CWE-190, CWE-20, CWE-636, CWE-117, CWE-532
- **Severity:** n/a (no vulnerability fixed); no new dependency
- **Affected:** P2P-AI-Gateways/Go `internal/gateway` (caps.go, prompt_check.go, eta.go, server.go, core.go, config.go, admin_ui.go)
- **What changed:** per-key monthly request cap and per-project token/request caps (admin-set, validated 0..1e15, saturating sums, fail closed on a negative stored value, at most 1024 projects per key per month, header validated and not echoed); token estimate checked before dispatch; lower-tier notes dropped when they drift from the original prompt (stop the climb).
- **Why it is secure now:** bounded resource use per key and project (NIST SC-5, OWASP API4); admin-only configuration (AC-6); no prompt text logged (AU-9, CWE-532). Limits: project counters are per replica with Redis; the prompt check is a keyword heuristic.
- **Verification:** `go test ./...` in P2P-AI-Gateways/Go, 11 packages passed, 0 failed; run [2026-12-12_141236Z_gateway-caps_9654735](../HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md).

## 2026-12-12 — UBSan finding: signed overflow in the C++ plan lifetime check (PRC-F-39)
- **Type:** patch + hardening (sanitizer build `P2PGPU_SANITIZE`)
- **CVE / CWE / advisory:** none assigned; CWE-190
- **Severity:** not scored (low; the plan is refused either way, the issue was undefined behaviour on attacker-influenced timestamps before the signature check)
- **Affected:** `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/execution_plan.hpp` `authorize_plan`
- **What changed:** overflow-checked subtraction, refused as `PlanTtlTooLong`; ASan + UBSan option added; the full C++ ctest suite runs under it.
- **Why it is secure now:** no undefined arithmetic on peer-supplied values (NIST SI-10, SSDF PW.8, CWE-190).
- **Verification:** ctest under sanitizers 21/21 after the fix ([run](../HistoryTest/runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000)); `runtime_unit` failed before it. C++ node check: refuses an out-of-range gateway protocol version (CWE-757), [run](../HistoryTest/runs/2026-12-12_141129Z_node-cpp_0000000).

## 2026-12-12 — Opt-in zstd with decompression-bomb limits (PRC-G-12)
- **Type:** hardening (new opt-in feature, default off; new dependency)
- **CVE / CWE / advisory:** none fixed; CWE-409, CWE-400, CWE-20, CWE-345
- **Severity:** n/a. Dependency `github.com/klauspost/compress` v1.20.5: OSV.dev 2026-12-12 lists GHSA-259r-337f-4rfw / GO-2026-5841 (fixed 1.18.7) and GHSA-fpmh-frq8-7rj8 / GO-2026-6865 (fixed 1.20.2), none open for 1.20.5; KEV and EPSS not looked up; `govulncheck` not available here
- **Affected:** `P2P-AI-Nodes/Go/zcodec`, `internal/node` (executor, compression, node), `P2P-AI-Gateways/Go/internal/gateway/compress_zstd.go`, `node_attach.go`
- **What changed:** zstd only when the operator enables it on both sides and the node lists it; decoded size capped (gateway `maxResultBytes`, node `max_decompressed_bytes`), zstd window 8 MiB, memory cap, single decoder goroutine; closed algorithm allow-list; SHA-256 still checked after decoding.
- **Why it is secure now:** bounded output defeats bombs (CWE-409); default off keeps the attack surface unchanged (NIST CM-7); integrity check unchanged (SI-7).
- **Verification:** `go test ./zcodec ./internal/node` (bomb, garbage, truncated frame, off-by-default) and gateway `TestDecodeResultZstd`; runs [node-go](../HistoryTest/runs/2026-12-12_140358Z_node-go_9654735), [gateway](../HistoryTest/runs/2026-12-12_140403Z_gateway_9654735)

## 2026-12-12 — Opt-in GPU backend for docker-p2p (PRC-A-14)
- **Type:** hardening (new opt-in feature; default unchanged)
- **CVE / CWE / advisory:** none; CWE-400, CWE-770, CWE-94
- **Severity:** n/a (no vulnerability fixed); no new dependency
- **Affected:** `scripts/p2p.py` (`--backend`, `--gpu-count`)
- **What changed:** `--backend gpu` reserves GPU devices for the provider Ollama only on explicit request, with a display warning and job bounds (one job, 4096-token context, 2 min load timeout, 5 min keep-alive, one request per node).
- **Why it is secure now:** follows the standing GPU rules (opt-in, bounded jobs and waits, one job at a time, honest warning); count is an int checked 1-8; override text built from constants only; NIST SC-5, CM-7.
- **Verification:** `python3 -m unittest scripts.test_p2p_runner` 62 passed, 0 failed (docker faked); run [2026-12-12_134635Z_p2p-runner_64d722e](../HistoryTest/runs/2026-12-12_134635Z_p2p-runner_64d722e/RUN.md). No live GPU run (PRC-E-01).

## 2026-12-12 — Gateway replica scaling: shared upload indexes, shared node sessions, shared attached-node VRAM, relayed trace join
- **Type:** hardening (new opt-in features; defaults unchanged)
- **CVE / CWE / advisory:** none; CWE-362, CWE-367, CWE-256, CWE-522, CWE-345, CWE-294, CWE-113, CWE-770, CWE-636, CWE-532
- **Severity:** n/a (no vulnerability fixed); no new dependency (go-redis already pinned)
- **Affected:** P2P-AI-Gateways/Go `internal/gateway` (shared_files.go, shared_node_sessions.go, attachments.go, node_attach.go,
  node_workspace*.go, scheduler.go, shared_relay.go, tracing.go, config.go, admin_ui.go), `internal/uploads/manager.go`,
  new `internal/sharedindex`
- **What changed:** (1) `GATEWAY_UPLOAD_SHARED`: index writes under a Redis lock with a check right before the rename and a
  version bump after it; writer/completion leases make sessions busy on other replicas; a failed write reloads the stored
  index; no lock, no write. (2) `GATEWAY_NODE_SESSIONS=shared`: node calls forwarded to the session's replica, HMAC-signed
  with the relay key (purpose "ncall", destination), run once (SET NX) and only within 30 s; session and grant tokens
  cross as SHA-256 digests only; path/method/IP/header allow-lists checked again on the holder; response headers a fixed
  allow-list without CR/LF; a stopped holder is not forwarded to (node gets 401 and signs in again). (3)
  `GATEWAY_RELAY_SHARED_VRAM`: deployment-wide GPU memory reservations for attached nodes. (4) `GATEWAY_RELAY_TRACE_JOIN`:
  trace parent only from the HMAC-checked forward request, never from a client header.
- **Why it is secure now:** NIST SC-5 / CWE-770 (shared reservations, caps), NIST SC-8 / CWE-345 (signed forwards),
  CWE-256 (digests only in Redis), CWE-636 (fail closed on Redis loss for writes and forwards), ASVS V1.14.
- **Verification:** `go vet ./...`; `go test -race` of the shared/relay/upload tests: 81 passed, 0 failed
  ([run](../HistoryTest/runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md)); whole module 10 of 10 packages ([run](../HistoryTest/runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md)). Not yet run: real Redis 7
  over TLS, a real NFS volume and two hosts behind a real load balancer (PC-RS-1..3, PC pass).
## 2026-12-12 — Contributor accounts with MFA bound to node keys; shared credits ledger
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none (addresses CWE-287, CWE-294, CWE-307, CWE-345, CWE-347, CWE-359, CWE-362, CWE-400,
  CWE-636, CWE-639, CWE-770, CWE-862 by design)
- **Severity:** n/a (no vulnerability fixed; `GATEWAY_CONTRIBUTOR_ACCOUNTS=off` by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/{tokens,service,server}.go`;
  `P2P-AI-Gateways/Go/internal/gateway/{contributor_accounts,credits_shared,credits,node_approval,accounts_accept,config,admin_ui,server,logging}.go`;
  `P2P-AI-Nodes/Go/{internal/node/contributor_proof.go,cmd/p2pnode/main.go}`
- **What changed:** Sybil defence of public-network design 5. A new account scope `contribute` is granted only to a
  multi-factor sign-in and only for a gateway audience. With it a person binds node keys to their account by an
  Ed25519 signature over a gateway-issued, single-use, account-bound challenge that names the gateway id; one node, one
  account; per-account cap; no new bindings and no self-unbind while an own node is quarantined. Approvals cannot book a
  bound node's credits to another key; `require` refuses unbound public nodes. The credits ledger, previously refused
  with replicas, now lives in Redis with optimistic per-record transactions, re-validates records read back, and fails
  closed (no credit, cap applies) on Redis errors.
- **Why it is secure now:** contribution identity needs AAL2 (NIST SP 800-63B, IA-2(1)) and proof of key possession
  (CWE-287/347); replay is bounded (CWE-294); authorization is per account (NIST AC-3, CWE-639); replica balances cannot
  be double-spent (CWE-362). Implemented controls, not a compliance assessment.
- **Verification:** `go vet ./...` and `go test ./...` in P2P-AI-Gateways/Go, `go test -race` of the new tests,
  `go test ./internal/node ./cmd/p2pnode` in P2P-AI-Nodes/Go. No new dependency (go.mod unchanged). HistoryTest run
  folders listed in [features/contributor-accounts.md](features/contributor-accounts.md) section 8.

## 2026-12-12 — Reach mode switch: one ceiling over NAT-traversal features (PRC-B-38)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-441, CWE-636, CWE-1188, CWE-200, CWE-532, CWE-79
- **Severity:** n/a (new opt-in control; no vulnerability fixed)
- **Affected:** Go gateway (`reach_mode.go`, `config.go`, `admin_ui.go`, `reach_stats.go`, `server.go`), Go node
  (`internal/node/reach_mode.go`, `config.go`, `discovery.go`, `upstreams.go`), reach dialer (`internal/reach/netscope.go`,
  `punch.go`, `cmd/p2preach/relaycmds.go`), desktop (`connectivity.rs`, `reach_ops.rs`, `Connectivity.tsx`)
- **What changed:** `GATEWAY_REACH_MODE` and node.json `reach_mode` (auto | public | off) turn the relay tunnel, punching,
  TURN, router mapping, advertised relays and (off) LAN discovery, the offered relay and the rendezvous off in one place.
  Unknown words fail closed. The mode never turns anything on; `auto` keeps the old behaviour. Turned-off settings are
  logged and reported by name only. Dialer log lines gain `net=lan|wan` (no addresses).
- **Why it is secure now:** least functionality with a single, auditable switch (NIST CM-7, SC-7), allow-listed
  configuration (NIST CM-6), audit of what the switch changed (NIST AU-12), no address disclosure (CWE-532).
- **Verification:** gateway `go test ./internal/gateway` (incl. `TestReachMode*`), node `go test ./internal/node
  ./internal/reach ./cmd/p2preach`, desktop `cargo test` and `ui-smoke.mjs`; HistoryTest runs listed in the PRC-B-38 row
  of `docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md`.
## 2026-12-12 — codex-linux: owner opt-in for an installed Codex CLI, checked every call
- **Type:** hardening (new opt-in, off by default)
- **CVE / CWE / advisory:** CVE-2026-87766 (bubblewrap, bundled copy refused); CWE-426, CWE-732, CWE-88, CWE-59, CWE-400
- **Severity:** n/a (off unless `P2P_SANDBOX_CODEX_CLI` is set)
- **Affected:** `P2P-AI-Nodes/codexbox-linux/src/{cli.rs,main.rs,linux.rs,probe.rs}`, `P2P-AI-Nodes/Go/cmd/p2psandbox/main.go`
- **What changed:** the helper can hand Codex's sandbox stage to an installed Codex CLI. The CLI path comes only from
  the runner's configuration as a leading owner option (CWE-88); it must be absolute, named `codex`, owned by root or
  the runner's user and not group/other-writable (CWE-426, CWE-732), outside the workspace, answer `codex --version`
  (empty environment, 10 s, 4 KiB) inside the tested range, and have no bundled bubblewrap beside it (npm ships one:
  CVE-2026-87766). Any failure uses the pinned stage; the probe and runner log say why. The helper still builds the
  restricted profile, limits and bubblewrap choice, so only the stage program changes.
- **Why it is secure now:** fail-safe default to the pinned, scanned stage (NIST SA-10, SI-7, CM-14); same end-to-end
  probe as the pinned stage before the runner serves (NIST CA-7). Accepted risk: the installed CLI is not built or
  scanned by us; its stage interface is internal to Codex, hence the narrow tested range.
- **Verification:** [2026-12-12_125014Z_codexbox-linux_0aac111](../HistoryTest/runs/2026-12-12_125014Z_codexbox-linux_0aac111/RUN.md),
  [2026-12-12_125015Z_codexbox-linux_0aac111](../HistoryTest/runs/2026-12-12_125015Z_codexbox-linux_0aac111/RUN.md) (e2e 7/7),
  [2026-12-12_125028Z_node-go_0aac111](../HistoryTest/runs/2026-12-12_125028Z_node-go_0aac111/RUN.md), all pass.
## 2026-12-12 - Supervised head driver and signed-plan routing (PRC-B-21, PRC-C-07)
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none (controls for CWE-78, CWE-59, CWE-294, CWE-347, CWE-367, CWE-400, CWE-526, CWE-117, CWE-284)
- **Severity:** n/a (off by default)
- **Affected:** `internal/gateway/{head_driver.go,config.go,server.go}`
- **What changed:** the gateway can run the head driver child (no shell, allow-listed binary, empty env, bounded restarts, deadline) and route a model with an approved signed plan to it; plans are verified at approval and at use; trust-level mismatch, unsigned, tampered and expired plans are refused.
- **Why it is secure now:** NIST CM-7, SC-13, AC-3, AC-4, AC-6. Accepted risk: the pool is in memory and plans must be pre-approved; head stderr is discarded. No third-party dependencies.
- **Verification:** `go test ./internal/gateway -run 'TestHeadDriver|TestHeadHelper'` and `go test ./...` in P2P-AI-Gateways/Go; results on the roadmap B page. No HistoryTest run archived.

## 2026-12-12 - Encrypted backups and hardened job outputs (PRC-B-11, PRC-B-57)
- **Type:** hardening (opt-in)
- **CVE / CWE / advisory:** none (CWE-22, CWE-73, CWE-312, CWE-327, CWE-329, CWE-345, CWE-639, CWE-770)
- **Severity:** n/a (new opt-in controls)
- **Affected:** `internal/backupcrypt`, `cmd/p2p-backupcrypt`, `internal/gateway/job_artifacts.go`
- **What changed:** backups can be sealed with AES-256-GCM (random nonce per chunk, authenticated header, key id, key never logged); job outputs are registered with strict names, caps and owner/project ACL.
- **Why it is secure now:** NIST SC-28, CP-9(8), SC-13, SI-7, AC-3; tampering and wrong keys are refused with one generic error. Residual: the plain backup exists until deleted; key loss is unrecoverable (accepted, documented). No third-party dependencies, so no CVE lookup applies.
- **Verification:** `go test ./internal/backupcrypt`, `go test ./internal/gateway -run JobOutputs`, `python3 -I scripts/test_backup_runbook.py`; see roadmap B page for results.

## 2026-12-12 — Embodied network: verified pack commons, deny-by-default remote-hands scopes, receipt log verifier
- **Type:** hardening (new opt-in features, off by default)
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-59, CWE-117, CWE-200, CWE-294, CWE-345, CWE-347, CWE-359, CWE-367, CWE-400, CWE-436, CWE-532, CWE-613, CWE-636, CWE-639, CWE-732, CWE-770; OWASP LLM06)
- **Severity:** n/a (off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{embodied_commons.go,nexus_fabric_config.go,server.go}`; `P2P-AI-Nodes/Go/{embodiedpack,embodiedscope,receiptlog}`
- **What changed:** packs are verified (signature before parse, canonical head, Merkle root, segment digests, caps) before a gateway stores or serves them, and again on load; votes are one per key per pack and version with no self-votes and k-anonymous warnings; remote hands need an owner offer, a per-task signed scope, a live lease and per-step checks, and cannot express irreversible intents; tree heads and proofs of the master's receipt log are checked against pinned keys.
- **Why it is secure now:** deny by default and least privilege for agents acting for others (NIST AC-3, AC-6, OWASP LLM06); integrity of shared skills and audit records (NIST SI-7, AU-9, AU-10); privacy by counts, hashes and handles (CWE-359).
- **Verification:** [HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae](../HistoryTest/runs/2026-12-12_120405Z_gateway_48189ae/RUN.md) pass; [HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae](../HistoryTest/runs/2026-12-12_120717Z_embodied-interop_48189ae/RUN.md) pass.

## 2026-12-09 — Offline security lab (ADR-063): no-network pentests of your own code
- **Type:** hardening (new opt-in feature, off by default)
- **CVE / CWE / advisory:** none (CWE-20, CWE-78/79/89/94/327/295/798, CWE-200, CWE-250, CWE-345, CWE-400,
  CWE-522, CWE-532, CWE-770, CWE-918, CWE-1333 addressed by design)
- **Severity:** n/a (off by default; `GATEWAY_OFFLINE_LAB=off`, needs `GATEWAY_EXEC`)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{labs.go,runs.go,config.go,server.go,admin_ui.go}`;
  `P2P-AI-Nodes/Go/{labattest/labattest.go, internal/sandbox/lab*.go, cmd/p2psandbox/main.go,
  internal/node/{lab_broker*.go,config.go,node.go,sandbox_client.go}, internal/lab/*, cmd/p2plab/main.go}`;
  `deploy/Dockerfile.sandbox.lab-debian12`, `deploy/volunteer/{compose.lab.yml,compose.yml,setup.sh,options.json}`,
  `deploy/node-native-entrypoint.sh`
- **What changed:** a new `lab` sandbox job kind runs offensive-security scanners against the caller's OWN code in
  a container with no network at all. The gateway intake takes targets only as a local upload or a held project
  version (no URL/host/IP field; CWE-918) behind a strict allow-list (CWE-20); the runner accepts only `lab` jobs,
  runs egress canaries before and after each job (TCP/DNS/raw-socket/netns-unshare/default-route negatives plus a
  positive loopback control; NIST SI-6), and signs an Ed25519 attestation the gateway verifies, rejecting any run
  where egress was possible (`lab_egress_detected`; CWE-345). The lab signing key is ephemeral and in-process by
  default so the node (shared group) cannot read it (CWE-250, CWE-522). The model broker the runner reaches is
  chat-only (no tools/URLs/files, rate-limited; OWASP LLM01/LLM05, CWE-770). Reports redact secrets (CWE-532) and
  escape markup (CWE-79); scanner rules are RE2 (no ReDoS, CWE-1333). Per-lab wall-clock and per-key-per-day caps
  (CWE-400, CWE-770). ARTEX (AGPL) is never vendored; the shared verify code is the small public `labattest`
  package.
- **Why it is secure now:** the no-network envelope is enforced by the container (network_mode none, cap_drop ALL,
  read-only root) AND verified every run by canaries + attestation, so a passed lab is evidence it could not reach
  any external host (NIST SC-7, AC-4, AU-10, SC-12; OWASP ASVS V1/V5/V13). Off by default (NIST CM-7).
- **Verification:** `go test ./internal/sandbox/ ./internal/node/ ./internal/lab/` (nodes) and
  `go test ./internal/gateway/` (gateway) pass; `go build` on linux/windows/darwin; gosec v2.30.0 OSV.dev check
  (2026-12-09) clean; `scripts/volunteer_options.py check` and `render --check` pass. HistoryTest run folder linked
  in features/offline-security-lab.md.

## 2026-12-08 — Tool shares, node state by peer_id and .nxm auto plans: access and input controls
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-639, CWE-203, CWE-613, CWE-20, CWE-400, CWE-770, CWE-532 addressed)
- **Severity:** n/a (new opt-in features, off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/tool_share.go`, `agent_runs*.go`, `agent_guardrail.go`,
  `tool_registry.go`, `run_tree.go`, `schedules.go`, `nxm_plans.go`, `server.go`, `node_approval.go`, `scheduler.go`,
  `nexus_fabric_config.go`; `P2P-AI-Nodes/Go/internal/node/nxm_slices.go`, `config.go`, `node.go`
- **What changed:** tool shares need the editor role to create and project access to call (checked at run start and
  every call; 404 for shares a key cannot see); a share ends when its owner loses project access, on Stop, ttl or 60 s
  without a poll; write/destructive shared tools need the run owner's approval and the sharer's app is told to ask
  too; results are fenced as untrusted and stop auto-approval in the run; all sizes and counts are capped; the audit
  log has ids and an argument hash only. Shared tools never start child runs or schedules. The node state route
  resolves `peer_id` with a strict 40-hex pattern. Auto plans are admin-only, read slice claims through allow-lists,
  skip drained/quarantined nodes, refuse disagreeing claims, and reuse the plan signer's self-verify and CSPRNG nonce.
- **Why it is secure now:** least privilege and server-side authorization on every call (NIST AC-3, AC-6, OWASP
  API1/API5), session-bound access (CWE-613), bounded resources (NIST SC-5), untrusted tool output (OWASP LLM01/LLM06),
  audit without secrets (NIST AU-2, AU-3, CWE-532), fail closed on bad config (NIST CM-6).
- **Verification:** `HistoryTest/runs/2026-12-08_201610Z_gateway_7fe9c03` (gateway, pass), `HistoryTest/runs/2026-12-08_201915Z_node_7fe9c03` (node, pass); gitleaks clean on both run folders.

## 2026-12-08 — served_model_engine and p2pai mission: disclosure and path checks
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-200, CWE-74, CWE-150 considered)
- **Severity:** n/a
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/served_engine.go`, `server.go`; `P2P-AI-Clients/Go/cmd/p2pai/mission.go`
- **What changed:** chat answers name the engine kind that served them, read from the gateway's own job record (never
  from the node's answer) and never a node name or address. The new CLI mission command checks mission ids against
  `^msn_[0-9a-f]{16}$` before building a path, caps the acceptance file at 64 KiB, bounds `--follow`, and strips
  terminal escapes from gateway text.
- **Why it is secure now:** least disclosure (CWE-200, NIST AC-4); no path injection (CWE-74); no terminal escape
  injection (CWE-150); bounded polling (CWE-400).
- **Verification:** `HistoryTest/runs/2026-12-08_105811Z_gateway_58df9f7` (pass), `HistoryTest/runs/2026-12-08_110041Z_clients_58df9f7` (pass).

## 2026-12-08 — Opt-in agent guardrail for gateway agent runs and node foreman loops (NR-20)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-770, CWE-918, CWE-345, CWE-532 addressed)
- **Severity:** n/a (new defensive control, off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/guardrail`, `internal/gateway/agent_guardrail.go`, `agent_runs*.go`,
  `connector_tools.go`, `nexus_fabric_config.go`; `P2P-AI-Nodes/Go/internal/guardrail`, `internal/node/foreman_guard.go`
- **What changed:** a per-run guardrail (port of nexus-engine `mcp_nx::guardrail`) decides every proposed tool call
  before cache, budget or execution: turn, token and side-effect budgets, an approval threshold by operator-owned
  level (extra approvals only, never fewer), optional deny-by-default host scope with per-host rate bucket for
  internet tools, and a SHA-256 chained decision trail (`tool.guard` events; node log lines). Foreman loops refuse
  calls that need approval. A read-only `GET /v1/projects/{id}/licence` view checks project access like every
  project route (404 for others).
- **Why it is secure now:** bounded agent behaviour (OWASP LLM06/LLM10, NIST SC-5), least privilege from the tool
  registry not the model (NIST AC-6), deny-by-default egress (NIST AC-3, SC-7), tamper-evident audit (NIST AU-9,
  AU-10), settings validated at start (CWE-20, NIST CM-6). Formal compliance still needs an assessment.
- **Verification:** `go vet ./... && go test -count=1 ./...` in both modules:
  `HistoryTest/runs/2026-12-08_081157Z_gateway_0e18d69` (pass), `HistoryTest/runs/2026-12-08_081437Z_node_0e18d69` (pass).

## 2026-12-08 — Lock-free routing snapshot and gateway extension points
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-362, CWE-367, CWE-770, CWE-284, CWE-862, CWE-248, CWE-829 addressed by design)
- **Severity:** n/a (new opt-in setting; new public packages that the public binary does not use)
- **Affected:** `internal/gateway/route_snapshot.go`, `scheduler.go`, `runtime_routing.go`, `registry_facade.go`,
  `ext_routes.go`, `node_attach.go`, `server.go`; new packages `ext`, `gatewayrun`.
- **What changed:** the routing snapshot holds deep copies (credential fields left out) and is never written while
  ranked; `AcquireKV` re-checks the live node, including that it is still registered. Extension routes exist only under
  fixed prefixes, always behind gateway authentication (admin routes need an admin key); hooks get value copies on a
  bounded queue with panic recovery; registration closes when the gateway starts; no run-time code loading.
- **Why it is secure now:** no shared mutable state between readers and writers (CWE-362), exact capacity despite a
  stale plan (CWE-367, CWE-770), deny-by-default extension routing (NIST AC-3, CWE-284, CWE-862), isolation of hook
  failures (CWE-248, CWE-400).
- **Verification:** `go test -race` on the snapshot, ext and ratchet tests; full gateway module tests; HistoryTest runs
  in the CHANGELOG entry of 2026-12-08 (registry restructure).

## 2026-12-08 — serde_json 1.0.157 in every P2P-AI Rust project (RUSTSEC-2026-0650, RUSTSEC-2026-0649)
- **Type:** CVE remediation (dependency update)
- **CVE / CWE / advisory:** RUSTSEC-2026-0650 (parsing `Value` from untrusted input can overflow the stack; affects 1.0.29 to before 1.0.157; CWE-674), RUSTSEC-2026-0649 (deserializing `RawValue` from a `Map` skips JSON validation; affects 1.0.131 to before 1.0.157; CWE-20). Both published 2026-12-06; no CVE alias listed in OSV on 2026-12-08.
- **Severity:** no CVSS score in the OSV records checked 2026-12-08; EPSS n/a; KEV not listed (no CVE id)
- **Affected:** Cargo.lock of `P2P-AI-Desktop/app/src-tauri`, `P2P-AI-Desktop/core`, `P2P-AI-Nodes/Rust`, `P2P-AI-Nodes/nativebox` (1.0.154) and `P2P-AI-Nodes/winbox-codex` (1.0.149); `P2P-AI-Nodes/codexbox-linux` was already on 1.0.157
- **What changed:** `cargo update -p serde_json --precise 1.0.157` in each; the exact pin in `nativebox/Cargo.toml` moved to `=1.0.157` and the minimum in `winbox-codex/Cargo.toml` to `1.0.157`. No other crate changed.
- **Why it is secure now:** the fixed version bounds nesting when parsing untrusted JSON into `Value` (CWE-674, NIST SI-10) and validates `RawValue` contents (CWE-20); the node and desktop parse gateway and peer JSON, which is untrusted input.
- **Verification:** advisories read in OSV 2026-12-08; `HistoryTest/runs/2026-12-08_073852Z_rust-deps_1301589` (all tests pass in core, Nodes/Rust, nativebox; winbox-codex `cargo check` passes; src-tauri needs GTK libraries and goes to the single PC pass).

## 2026-12-08 — Licence serving rule (no-host) and strict licence facts file
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-863, CWE-20, CWE-732, CWE-770 addressed by design)
- **Severity:** n/a (licence compliance control; new settings default to the safe value)
- **Affected:** `P2P-AI-Gateways/Go/internal/licence/licence.go`, `internal/gateway/licence_facts.go`, `server.go`,
  `config.go`; `deploy/model-licenses.json`; licence mirrors.
- **What changed:** a model whose every licence choice carries `no-host` (MNPL) is refused on a shared network
  (`GATEWAY_LICENCE_SHARED_NETWORK`, default on), whatever the request accepts; the setting is the gateway's, never
  the request's. The optional facts file is parsed strictly (unknown keys, version, model names and licence typos stop
  start-up), bounded to 1 MiB / 4096 models, refused when group- or world-writable, and only `verified` entries are
  used unless the operator opts in. Receipts expose only the SPDX id and obligation names.
- **Why it is secure now:** deny by default for a licence that forbids hosting (NIST AC-3, CWE-863); configuration
  integrity checks on the facts file (NIST CM-6, CWE-732, CWE-20); resource bounds (CWE-770).
- **Verification:** `HistoryTest/runs/2026-12-08_042346Z_gateway_64d7fc1` (pass: TestServingRuleNoHost,
  TestReceipts, TestParseLicenceFacts, TestLoadLicenceFactsFileChecks, TestLicenceFactsServingRule,
  TestShippedLicenceFactsFile, full gateway package); `HistoryTest/runs/2026-12-08_042621Z_licence_64d7fc1` (pass).

## 2026-12-08 — Scorecard admission gate for write and exec tools; bounded climb-best counters
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-636, CWE-732, CWE-20, CWE-770, CWE-209 addressed by design)
- **Severity:** n/a (new opt-in controls)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/tool_score_gate.go`, `agent_runs_api.go`, `climb_best.go`,
  `runtime_routing.go`, `scheduler.go`; `scripts/toolcall_scorecard.py`
- **What changed:** with `GATEWAY_TOOL_SCORE_MIN` > 0 an agent run whose model's measured tool-call score is below the
  minimum (or unscored) is refused write and exec tools; the scores file must be a regular file not writable by group
  or others, strict JSON, bounded, else start-up fails; the script writes it 0600 by atomic rename and refuses links.
  climb-best keeps per-(class, tier) counts on a closed class menu, at most 64 tiers per class, halved at one million
  (never cleared, ADR-053). B_eff samples that are NaN, infinite or above 100 TB/s are dropped.
- **Why it is secure now:** least functionality for models that fail the tool scorecard (NIST AC-6, CM-7; OWASP LLM06);
  fail closed on unscored models and bad files (CWE-636); file integrity (CWE-732, CWE-367, CWE-59); bounded state
  (CWE-770); every routing change orders only nodes that already passed trust, licence and origin filters (NIST AC-4).
- **Verification:** `go vet ./...` and `go test ./...` of the gateway module (9 packages pass) in
  [2026-12-08_030211Z_gateway_8fcbc6c](../HistoryTest/runs/2026-12-08_030211Z_gateway_8fcbc6c/RUN.md);
  `scripts/test_toolcall_scorecard.py` 12/12 in [2026-12-08_030207Z_scripts_8fcbc6c](../HistoryTest/runs/2026-12-08_030207Z_scripts_8fcbc6c/RUN.md).

## 2026-12-07 — Connectivity operator statistics: counts only, bounded, admin-only (ADR-026 5b)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-79, CWE-117, CWE-190, CWE-200, CWE-532, CWE-770)
- **Severity:** n/a (new read-only admin view)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/reach_stats.go (new), reach_rendezvous.go, reach_relay_offer.go,
  server.go, admin_scopes.go; P2P-AI-Desktop/core/src/reach_ops.rs (new), connectivity.rs; app main.rs, ipc.ts,
  pages/Connectivity.tsx
- **What changed:** the gateway counts its relay's and rendezvous's own log lines. Only allow-listed words, 40-hex
  gateway ids and byte counts are kept; anything else becomes `other` or is dropped. Per-gateway rows are bounded
  (4096, least recently seen evicted, never cleared, ADR-053), event keys bounded (64), counters saturate. The route is
  behind the admin guard and is read-only (`admin_observe` allowed). The desktop reads it through Rust only (admin key
  never in the webview), re-checks ids, keys and the pinned URL, and renders text only.
- **Why it is secure now:** no addresses or payload in the statistics (CWE-200, CWE-532), bounded state (CWE-770,
  NIST SC-5), input validation and output encoding (CWE-20, CWE-79, CWE-117), least privilege (NIST AC-6).
- **Verification:** [2026-12-07_203653Z_gateway_2b4d86a](../HistoryTest/runs/2026-12-07_203653Z_gateway_2b4d86a/RUN.md), [2026-12-07_203659Z_desktop_2b4d86a](../HistoryTest/runs/2026-12-07_203659Z_desktop_2b4d86a/RUN.md),
  [2026-12-07_203735Z_desktop-ui_0d317bb](../HistoryTest/runs/2026-12-07_203735Z_desktop-ui_0d317bb/RUN.md).

## 2026-12-07 — RS-5 refresh: full-history secret scan of P2P-AI, nexus-engine and P2P-AI-IDE
- **Type:** accepted risk (no new real secret)
- **CVE / CWE / advisory:** CWE-312, CWE-540, CWE-798 (none assigned)
- **Severity:** none found; KEV no
- **Affected:** git history of the three public repositories
- **What changed:** nothing in code; findings HS-07..HS-09 added to `docs/security/history-scan-2026-12-05.md`. nexus-engine was scanned for the first time.
- **Why it is secure now:** every finding is test data or a public value; the only private keys ever committed in nexus-engine were the throwaway P2PG test PKI, now generated at test time (NIST IA-5(7)).
- **Verification:** gitleaks 8.30.1 on full clones; `HistoryTest/runs/2026-12-07_231552Z_security-scan_b361c21`.

## 2026-12-07 — Signed fit cards bound to the model file (NR-15)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345
- **Severity:** n/a
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{fit_signed.go,fit_routing.go,nexus_fabric_config.go,node_attach.go}`
- **What changed:** a signed measured card names the model file it measured (`model_sha256`); the gateway now compares
  it with the node's reported digest and, with `GATEWAY_FIT_CARD_MODEL_MATCH=require`, applies only matching cards,
  so a card for a small fast model cannot speed up a node's big slow one.
- **Why it is secure now:** the claim is bound to the exact file (NIST SI-7); the default `report` keeps Ollama nodes
  working (their digest is a manifest hash) and shows the mismatch to the admin. Accepted risk: `report` trusts a
  mismatched card from a pinned signer until the gateway's own timing replaces it.
- **Verification:** `HistoryTest/runs/2026-12-07_230311Z_gateway_a68925e`.

## 2026-12-07 — Signed fit cards accepted only from pinned keys (NR-15)
- **Type:** hardening (new opt-in input)
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-347, CWE-20, CWE-400, CWE-1286, CWE-532
- **Severity:** n/a (off unless `GATEWAY_FIT_CARD_KEYS` is set)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{fit_signed.go,fit_routing.go,node_attach.go,nexus_fabric_config.go}`, `P2P-AI-Nodes/Go/internal/node/{fit_signed.go,config.go,node.go}`
- **What changed:** nodes can send signed measured fit cards; the gateway verifies Ed25519 signatures over the exact
  nexus-engine canonical bytes, only from pinned keys, with closed shapes and bounded sizes.
- **Why it is secure now:** a forged or edited card fails the signature (NIST SI-7, SC-13); only owner-pinned signers
  count (AC-3); integers only and an identifier charset keep the signed bytes unambiguous; caps bound memory; the card
  still only reorders inside a tier and is overruled by the gateway's own timing (AC-6).
- **Verification:** `HistoryTest/runs/2026-12-07_225556Z_gateway_0016d9b` (gateway and node suites pass; the nexus-engine sample card verifies).

## 2026-12-07 — Opt-in runtime routing: hashed prefix index, bounded node hints (ADR-048/049/050)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-190, CWE-200, CWE-330, CWE-770)
- **Severity:** n/a (new opt-in features, off by default)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/runtime_routing.go (new), scheduler.go, node_attach.go, server.go,
  config.go, core.go; P2P-AI-Nodes/Go/internal/node/runtime_hints.go (new), executor.go, model_class.go, ollama.go, config.go
- **What changed:** new routing inputs. The prefix index stores only salted chained SHA-256 hashes (per-start
  crypto/rand salt, model-bound), never prompt text, bounded by LRU eviction one entry at a time (ADR-053). Node-reported
  `context_tokens` and `kv_bytes_per_token` are whole numbers in fixed ranges on both sides; KV factors are bounded so
  the product cannot overflow. Context buckets never exceed `max_context_tokens`. All bonuses and the tier spill act
  after every trust, licence, origin and tools filter, so they only reorder eligible nodes. Malformed switches and
  `OLLAMA_NUM_PARALLEL` values stop start-up.
- **Why it is secure now:** least functionality and flow control (NIST AC-4, AC-6), no prompt disclosure through
  routing state (CWE-200), bounded state (CWE-770, NIST SC-5), input validation (CWE-20, CWE-190), fail closed.
- **Verification:** gateway and Go node suites pass with the new tests:
  [2026-12-07_202607Z_gateway_d266dc6](../HistoryTest/runs/2026-12-07_202607Z_gateway_d266dc6/RUN.md),
  [2026-12-07_202851Z_node-go_d266dc6](../HistoryTest/runs/2026-12-07_202851Z_node-go_d266dc6/RUN.md).

## 2026-12-07 — Chat channels bridge: signed webhooks, one-time link codes, Ask only (PRV-23m H3)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-294, CWE-307, CWE-345, CWE-347, CWE-208, CWE-522, CWE-532, CWE-639, CWE-770)
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/channels.go, channels_platforms.go (new), config.go, server.go, tool_bundles.go
- **What changed:** a new internet-facing integration. Slack requests must carry a valid HMAC-SHA256 signature and
  Discord requests a valid Ed25519 signature over the raw body, both within 5 minutes, checked before parsing. A
  chat-app account is bound to a key only with a 10-minute one-time code from the bot entered by the signed-in key
  holder; wrong codes count towards the lockout. Channels are Ask only; every message re-checks the key, model list
  and limits. Bot tokens stay in 0600 files and are never logged (Telegram request errors are not logged at all because
  the URL holds the token). Bounded tables refuse or evict, never clear (ADR-053). No message text is stored.
- **Why it is secure now:** authenticated webhooks (NIST SC-8, IA-3; CWE-345, CWE-347), two-factor linking (NIST IA-2),
  least privilege (NIST AC-6, OWASP LLM06), resource limits (NIST SC-5, CWE-770), secret protection (CWE-522, CWE-532).
- **Verification:** channels_test.go (signatures, replays, codes, caps, revoked key, Telegram/Slack/Discord end to end
  against fakes, race detector on); gateway suite (../HistoryTest/runs/2026-12-07_200413Z_gateway_1c5b78e/RUN.md).
- **Accepted risk:** answers sent to Telegram, Slack or Discord are stored by those platforms; documented in
  features/chat-channels.md section 6.

## 2026-12-07 — Open federation hub joins checked by operator identity, capped per person (NR-18 follow-up)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-287, CWE-294, CWE-347, CWE-367, CWE-639, CWE-770, CWE-532)
- **Severity:** n/a (new opt-in control, off by default)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/federation_hub_operator.go (new), federation_hub.go,
  federation_member.go, discovery_operator.go, discovery_operator_admin.go, discovery_advertise.go, config.go, server.go
- **What changed:** an open hub could be filled by one person (only a total cap). With the switch on, each open hello
  must carry an `operate` token for the hub's audience, verified against pinned Ed25519 keys before any claim is read;
  each token id is spent once in a bounded seen-list that refuses when full (ADR-053); members are counted per pairwise
  subject, re-checked under the lock at auth; a member key bound to one person cannot be signed in by another; bad or
  reused tokens count towards the address lockout. Tokens are never logged or stored.
- **Why it is secure now:** authentication and replay protection (NIST IA-2, IA-8; CWE-287, CWE-294, CWE-347), resource
  limits per person (NIST SC-5; CWE-770), race-free check (CWE-367), no cross-person takeover (CWE-639), pseudonymous
  records (NIST SP 800-63C pairwise ids).
- **Verification:** `federation_hub_operator_test.go` (settings, forged/foreign/wrong-scope/replayed tokens, cap,
  takeover, invited members unaffected, full seen-list, real member end to end over TLS); gateway suite
  (../HistoryTest/runs/2026-12-07_195052Z_gateway_ed37e02/RUN.md).

## 2026-12-07 — Operator sign-in handed to the gateway without a file copy (NR-18 follow-up)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-522, CWE-532, CWE-732, CWE-319, CWE-918)
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/discovery_operator_admin.go, server.go; deploy/volunteer/setup.sh,
  compose.yml, options.json; P2P-AI-Desktop/core/src/operator.rs, account.rs, admin.rs; app/src-tauri/src/account_cmds.rs,
  main.rs; app/src/pages/Account.tsx, ipc.ts
- **What changed:** before, the operator had to copy a refresh token into a 0600 file by hand. Now the desktop app signs
  in with scope `operate` only and hands the refresh token to the own gateway's admin API over TLS to the stack's CA;
  the gateway writes it atomically with mode 0600 into its own data volume. The app never keeps the token (not in the
  keychain), never shows or logs it. The route is admin-only, strict (one field, 4 KiB, token shape) and absent when
  the feature is off. Setup allow-lists the issuer (https, no user info/query) and audience.
- **Why it is secure now:** least privilege (NIST AC-6), protected secrets at rest and in transit (NIST SC-8, SC-28,
  CWE-522, CWE-732), input validation (CWE-20), no secrets in logs (CWE-532), admin changes audited (NIST AU-2).
- **Verification:** `discovery_operator_admin_test.go` (admin-only, refusals, 0600, sign-out, no token in answers or
  logs); desktop core unit tests and clippy (../HistoryTest/runs/2026-12-07_193223Z_desktop_6c644e1/RUN.md);
  setup tests (../HistoryTest/runs/2026-12-07_193303Z_volunteer_75e9657/RUN.md); gateway suite 8/8 packages (../HistoryTest/runs/2026-12-07_193222Z_gateway_6c644e1/RUN.md).

## 2026-12-07 — Go limiters and lockouts evict instead of clearing; IPv6 per /64 (ADR-053 step 4)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-770, CWE-307, CWE-400; Go side of Pass 7 findings P7-S1..S3)
- **Severity:** no CVSS (internal finding). Impact before the fix: a client able to send from many addresses (any
  IPv6 /64) could reset every client's rate limits and brute-force lockouts by filling the 50,000-entry maps.
  EPSS n/a, KEV no.
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/core.go, reach_rendezvous.go, licence_attest.go, server.go,
  federation_hub.go, node_attach.go, new bounded_state.go; internal/accounts/server.go;
  P2P-AI-Nodes/Go/internal/reach/rendezvous.go
- **What changed:** full maps drop ended or idle entries first and then the least recently used eighth (`evictOldest`);
  they are never cleared. Per-source counting keys an IPv6 address by its /64 (`rateKey`). A refused rendezvous source
  stays "recently used", so it cannot be the first to lose its budget.
- **Why it is secure now:** lockouts and limits survive floods (NIST AC-7, SC-5); memory stays bounded (CWE-770);
  eviction work is amortised (CWE-400). Rule recorded as ADR-053.
- **Verification:** `go test ./...` in P2P-AI-Gateways/Go, 8/8 packages pass
  (../HistoryTest/runs/2026-12-07_191536Z_gateway_739524a/RUN.md); `go test ./internal/reach` pass
  (../HistoryTest/runs/2026-12-07_191927Z_node-go_739524a/RUN.md). New flood tests for each map.

## 2026-12-07 — Media jobs with prompt gate and signed provenance checks (ADR-062 MJ1 + MJ2)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-176, CWE-345, CWE-347, CWE-359, CWE-400, CWE-434, CWE-532, CWE-770)
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** P2P-AI-Gateways/Go/internal/gateway/media_jobs.go, media_mark.go, media_gate.go, media_caps.go,
  artifacts_api.go, node_attach.go, config.go, admin_ui.go, server.go, core.go;
  P2P-AI-Nodes/Go/internal/node/media_job.go, media_mark.go, media_gate.go, native_lane.go, executor.go, node.go,
  config.go, role.go
- **What changed:** media jobs are off by default; prompts pass the locked child-safety rule on the gateway (unless
  the operator chose the node-only gate for trusted/private nodes) and always on the node, then NEXUS's own gate.
  Outputs are size-checked before decoding, must be PNG/WAV of the asked kind and size, and must carry a
  NEXUS mark whose payload digest matches and whose Ed25519 signature verifies with the key the node reported; this is
  checked on the node and again on the gateway. Trusted or private nodes by default; public nodes and likeness work
  need operator switches. Fixed error words; prompts never logged.
- **Why it is secure now:** input validation (NIST SI-10, CWE-20, CWE-176), provenance and integrity (NIST AU-10,
  SI-7, CWE-345, CWE-347), least privilege and data flow control (NIST AC-4, AC-6), resource limits (CWE-400,
  CWE-770), safe file serving (CWE-434), no prompts in logs (NIST AU-9, CWE-532).
- **Verification:** go vet + Go gateway 8/8 packages (../HistoryTest/runs/2026-12-07_130720Z_gateway_e71e673/RUN.md), go vet + Go node 16/16 (../HistoryTest/runs/2026-12-07_131014Z_node_e71e673/RUN.md).

## 2026-12-07 — NEXUS receipts and sealed chat memories (ADR-061 NI1, C1 B, C3 B)
- **Type:** hardening
- **CVE / CWE / advisory:** none (controls for CWE-20, CWE-345, CWE-639, CWE-311, CWE-22, CWE-636)
- **Severity:** n/a (new, mostly opt-in features)
- **Affected:** P2P-AI-Nodes/Go/internal/node/nexus_receipt.go, nexus_backend.go, native_lane.go, executor.go;
  P2P-AI-Gateways/Go/internal/gateway/nexus_receipts.go, chat_memory.go, node_attach.go, server.go, config.go, admin_ui.go
- **What changed:** NEXUS receipts pass an allow-list on the node and again on the gateway and are recorded only for
  NEXUS nodes, on owner-only job records, without node identity; the admin list is off by default and holds no text
  or owner key. Chat memories, when the operator turns the store on, are sealed with AES-256-GCM under their own key
  file with the key id as associated data, in one owner-only file per key named by a hash.
- **Why it is secure now:** input validation and provenance (CWE-20, CWE-345), owner-only access (NIST AC-3,
  CWE-639), encryption at rest (NIST SC-28, SC-13), fail closed on a key that does not open (CWE-636), no text in logs
  (NIST AU-2, CWE-532).
- **Verification:** go vet + Go gateway 8/8 packages (../HistoryTest/runs/2026-12-07_122257Z_gateway_59cb2b7/RUN.md), Go node 16/16 (../HistoryTest/runs/2026-12-07_122535Z_node_59cb2b7/RUN.md); API docs 0 missing

## 2026-12-07 — Head-only swarm runs are opt-in and limited to public trust (ADR-039 M6 option B)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-269, CWE-20
- **Severity:** n/a (new opt-in path, defensive design)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/nexus_swarm.go`, `orchestrator.go`, `config.go`, `node_attach.go`;
  `P2P-AI-Nodes/Go/internal/node/nexus_swarm.go`; `deploy/volunteer/compose.yml`
- **What changed:** grantless head-only runs need `GATEWAY_ORCH_SWARM_COUNT=head` (allow-listed, Dev-Orchestrator
  only, start-up warning), a request whose required trust is public, and a node whose runtime owner turned on
  `grants.own_peering` (which NEXUS checks again on every run). `own_peering` is read as a real boolean only.
- **Why it is secure now:** the stage peers of such runs are not hub nodes, so they never see prompts that need more
  than public trust (NIST AC-4); both the hub owner and the runtime owner must opt in (deny by default, NIST AC-3,
  CM-7).
- **Verification:** `TestOrchSwarmCountSetting`, `TestOrchSwarmHeadOnlyRun`, node `TestParseSwarmRecordFailsClosed`; `HistoryTest/runs/2026-12-07_121312Z_gateway_d5de86c` (gateway, pass; `2026-12-07_120818Z_gateway_ccde12a` failed only on the missing admin settings schema entry, fixed), `HistoryTest/runs/2026-12-07_121140Z_node-go_ccde12a` (Go node, pass), `HistoryTest/runs/2026-12-07_121550Z_volunteer_d5de86c` (12 setup suites + API docs pass; bundle list stale from main) and `HistoryTest/runs/2026-12-07_121634Z_volunteer_b29571b` (bundle check pass); NEXUS side nexus-engine `HistoryTest/runs/2026-12-07_115929Z_runtime-swarm-grants_1162f0c`

## 2026-12-07 — Approval window and helper agents (ADR-060 BW1 + BW2)
- **Type:** hardening (new features, off by default) and accepted risk (unreviewed changes during a window;
  any-command windows behind an operator switch)
- **CVE / CWE / advisory:** none; CWE-78, CWE-88, CWE-532, CWE-613, CWE-639, CWE-732, CWE-770, CWE-798
- **Severity:** n/a (new code, no known vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/approval_window.go`, `run_tree.go`, `agent_runs*.go`,
  `missions_autopilot.go`, `projects*.go`, `config.go`, `admin_ui.go`, `server.go`
- **What changed:** agent-run approvals can be decided by a time-boxed window of the run's own key; runs can be
  linked in trees and may start helper runs.
- **Why it is secure now:** windows are off by default, memory-only (a restart closes them), at most 60 minutes
  unless the operator allows 2-4 h (NIST CM-7, AC-12); they approve only by an allow-list: guarded workspace writes
  (protected paths and credential-looking content held, CWE-732, CWE-798) and argv-exact project checks (no shell,
  CWE-78, CWE-88), never internet, connector, compose or version-restore calls and nothing for runs holding web or
  connector content (OWASP LLM01, LLM06); key and role are re-checked at every approval and a loss closes the window
  (NIST AC-3, CWE-613); every window approval is audited with the digest, never the arguments (NIST AU-2, AU-3,
  CWE-532). `parent_run` and tree cancel are limited to the key's own runs (CWE-639). Helpers are bounded (4, one
  level, the parent's remaining steps, calls and time, CWE-770), get only a subset of the parent's workspace tools,
  and pass web or connector taint back to the parent (OWASP LLM01).
- **Accepted risk:** a window approves model-written changes for its length; `any_command` makes the sandbox the
  only barrier for commands. Both need a person's explicit action, and `any_command` an operator switch.
- **Verification:** `HistoryTest/runs/2026-12-07_115400Z_gateway_8f647b7` (go vet; 8/8 Go packages incl. hostile cases: viewer/outsider windows, disallowed lengths and modes, .env write held, internet/connector/version calls held, non-check commands held, role loss closes the window, other-key parent_run 404, spawn off 403, no helper without steps; API docs 0 missing)

## 2026-12-07 — Scheduled prompts and shared ratings (ADR-059 SF1 + SF2)
- **Type:** hardening (new feature, off by default) and accepted risk (plain storage option, unattended Auto runs)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-311, CWE-312, CWE-354, CWE-359, CWE-532, CWE-613, CWE-636,
  CWE-639, CWE-770, CWE-799, CWE-1333
- **Severity:** n/a (new code, no known vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/schedules*.go`, `schedule_rules.go`, `feedback.go`, `config.go`,
  `server.go`, `missions.go`
- **What changed:** prompts and answers are sealed with AES-256-GCM under a separate key file with additional data
  binding each value to key, schedule and field; every run re-checks the key, switch, model list, limits and project
  role; caps on count, size, frequency (one hour minimum, own cron parser), tokens and parallel runs; owner-only
  routes with 404 for foreign ids; ratings only for the key's own recent jobs, with HMAC-ed key ids, redacted
  comments and a guarded, public-only reputation feed.
- **Why it is secure now:** deny by default (NIST CM-7, AC-3), encryption at rest (SC-28, SP 800-38D, key
  separation SP 800-57), re-authorization (AC-2), resource limits (SC-6), privacy minimization (PT-2), audit lines
  without content (AU-2, AU-9).
- **Accepted risks (operator opt-ins, maintainer's S2/S1 answers):** `GATEWAY_SCHEDULE_PLAIN` keeps prompts and
  answers readable on disk (CWE-312, warned at every start); `GATEWAY_SCHEDULE_AUTO` lets scheduled runs write
  project files unattended where the owner opted in (OWASP LLM06), limited to file tools and the Autopilot guard.
- **Verification:** gateway unit, route and fuzz tests; see the `gateway-schedules` runs of 2026-12-07 in
  `HistoryTest/runs/`.

## 2026-12-07 — Swarm places in Dev-Orchestrator Nexus pools are bounded and need a checked record (ADR-039 M6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-20, CWE-770
- **Severity:** n/a (new feature, defensive design)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/orchestrator_slots.go`, `nexus_swarm.go`
- **What changed:** swarm places are given only to Nexus claims with a confirmed native lane and a strictly typed
  swarm record (64 lowercase hex key, boolean `inference: true`); Ollama claims never get one; at most `cap / 2`
  swarm places per pool, and each also holds a normal place, so the pool cap is never exceeded. E10 inference and
  training grants (`nexus_swarm.go`) take a tokenless slot node only while it holds a measured swarm place.
- **Why it is secure now:** forged or partial records cannot reserve swarm capacity (input validation, NIST SI-10),
  and swarms cannot crowd out single nodes (resource limits, NIST SC-5).
- **Verification:** `orchestrator_swarm_test.go` (hostile records, half-pool limit, re-placement, grant gate); runs `HistoryTest/runs/2026-12-07_111820Z_gateway_64f7e89` (pass) and `HistoryTest/runs/2026-12-07_112340Z_gateway_ad33bc2` (pass)

## 2026-12-07 — Volunteer join-file CA check works on Git Bash and musl again
- **Type:** patch
- **CVE / CWE / advisory:** CWE-20 (input validation), CWE-400; no CVE
- **Severity:** low (no CVSS); on Git Bash/musl the over-limit regex bound is an invalid pattern, so the CA check could
  not run as written; KEV no
- **Affected:** `deploy/volunteer/setup.sh` (`--also-join` join files), since 2026-12-02 (ADR-039 M1c)
- **What changed:** length checked with `${#u_ca} -le 22000`, characters with `^[A-Za-z0-9+/=]+$`.
- **Why it is secure now:** the same allow-list (base64 only, at most 22000 characters) is enforced on every shell the
  script supports (OWASP ASVS V5.1).
- **Verification:** `python3 -I scripts/test_shell_regex_bounds.py` OK, all `scripts/test_volunteer_*.py` pass;
  HistoryTest run of the main verification pass.

## 2026-12-07 — Gateway-signed NEXUS swarm grants (ADR-038 E10 + E9d)
- **Type:** hardening (new opt-in feature, off by default on gateway, node and runtime)
- **CVE / CWE / advisory:** none; CWE-20, CWE-294, CWE-347, CWE-400, CWE-639, CWE-863 addressed by design
- **Severity:** n/a (no dependency added, no CVSS, KEV not applicable)
- **Affected:** Go gateway `nexus_swarm.go`, `nexus_fabric_config.go`, `server.go`; Go node `nexus_swarm.go`,
  `native_lane.go`, `node.go`, `config.go`, `ollama.go`, `role.go`
- **What changed:** the gateway can sign swarm grants and the node relays them to its NEXUS runtime, which only lets
  grant members into a stage or training topic.
- **Why it is secure now:** three switches must all be on (gateway, node config, runtime pinned issuer; NIST AC-3,
  CM-7). Grants are Ed25519-signed over a domain-separated canonical form that both sides write byte for byte (shared
  test vector; CWE-347), name only the chosen members (CWE-863), are single use and expire in 10 min for inference
  (CWE-294, CWE-613) and are revoked after the run. Members must meet the request's trust level and training groups
  never mix trust levels (NIST AC-4). Requests use a strict field allow-list and size caps (CWE-20, CWE-400); models a
  key may not use read as missing (CWE-639). Node capabilities are untrusted and allow-listed. The gateway carries no
  activations and no `.nxu` bytes.
- **Verification:** [`2026-12-07_111213Z_gateway_a3f6ff4`](../HistoryTest/runs/2026-12-07_111213Z_gateway_a3f6ff4/RUN.md) (Go gateway, all packages pass, incl. 7 swarm tests and the shared NEXUS vector) and [`2026-12-07_111440Z_node-go_a3f6ff4`](../HistoryTest/runs/2026-12-07_111440Z_node-go_a3f6ff4/RUN.md) (Go node, all packages pass).
## 2026-12-07 — Sweep jobs make no node calls after cancellation
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-770 (allocation of resources without limits); no CVE
- **Severity:** low (no CVSS; wasted metered node calls inside the existing per-key limits); KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/nexus_sweep.go` (`runSweep`), `GATEWAY_NEXUS_SWEEP=on` only
- **What changed:** each sweep worker checks the sweep context before taking a slice to a node, so no call starts
  after an answer was found, a stop error happened or the wall-time limit passed.
- **Why it is secure now:** node work stops at the first grounded answer as documented, so a sweep cannot spend node
  time and quota past its own stop point (NIST SC-5, OWASP API4).
- **Verification:** `go test ./internal/gateway/ -run TestNexusSweep -count=15` pass; full gateway suite run archived
  in HistoryTest (see the CHANGELOG entry of the same date).

## 2026-12-07 — GitHub connector example: read-only server address, `repo` scope accepted risk (ADR-058 CN3)
- **Type:** accepted risk (new example configuration)
- **CVE / CWE / advisory:** none; CWE-250 (broader token rights than used), CWE-798 (secret kept in a file)
- **Severity:** n/a (example only; connectors off by default)
- **Affected:** `deploy/connectors/github.example.json`, `docs/files/connectors.md`
- **What changed:** the example points at GitHub's read-only MCP address and offers read tools only; the client
  secret lives in an owner-only file.
- **Why it is secure now:** three layers keep it read-only in use: the server's read-only mode, the gateway's
  `read_only` and per-call approvals (NIST AC-6, OWASP LLM06).
- **Accepted risk:** GitHub has no read-only scope for private repositories, so the token holds `repo` (write). A
  stolen token is not limited by the layers above. GitHub publishes no revocation endpoint, so Disconnect deletes the
  token in the gateway only; the person revokes it at GitHub. Later option: a GitHub App with read-only permissions.
- **Verification:** [`2026-12-07_100906Z_gateway-connectors_23c75ec`](../HistoryTest/runs/2026-12-07_100906Z_gateway-connectors_23c75ec/RUN.md) 14/14 pass.


## 2026-12-07 — Councils fail closed and report how independent they were (ADR-038 E9c)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-400, CWE-639, CWE-770 addressed by design
- **Severity:** n/a (new opt-in feature; no CVSS, no dependency added, KEV not applicable)
- **Affected:** Go gateway `nexus_council.go`, `nexus_sweep.go` (shared `nexusJobCall`), `nexus_fabric_config.go`
  (`GATEWAY_NEXUS_COUNCIL`), `server.go`
- **What changed:** new opt-in route `POST /v1/nexus/council` (404 by default). Every seat model must be allowed for
  the key; every call re-reads the key and checks rate limit and quota; no tools; at most 18 calls and 10 minutes.
  Failed and unparsed seats abstain but count (fail closed); a veto seat that failed vetoes. Node names never leave
  the gateway (only a count). A receipt digest binds inputs and outcome. The live run showed that seats sharing one
  model share a prompt injection, so the response reports `distinct_models` and the docs warn about correlated failures.
- **Why it is secure now:** least functionality (CM-7), access checks on every call (AC-3, AC-4, CWE-639), resource
  limits (SC-5, CWE-770), no information exposure (CWE-200), integrity of the record (AU-10), untrusted output marked
  (OWASP LLM05).
- **Verification:** `HistoryTest/runs/2026-12-07_100007Z_nexus-council-live_ca201f6`, `nexus_council_test.go`, gateway
  suite `HistoryTest/runs/2026-12-07_100142Z_gateway_ca201f6` (pass).
## 2026-12-07 — Native NEXUS embeddings keep the native lane's guarantees (ADR-038 E9b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-436, CWE-770 addressed by design
- **Severity:** n/a (new path; no CVSS, no dependency added, KEV not applicable)
- **Affected:** Go node `native_lane.go` (nativeEmbed, decodeNativeEmbeddings), `embed.go`, `node.go`
- **What changed:** `embed` for a native container digest is now allowed, but only for a model the lane serves (pass
  list proven, X1) and only on the runtime: no Ollama fallback (CWE-436). The profile's body and concurrency limits
  apply (CWE-770); the runtime's answer is read through the 64 MiB cap (CWE-400) and every input index must come back
  exactly once before the usual vector checks (CWE-20). A failing runtime takes the lane down as for chat.
- **Why it is secure now:** the same allow-list, policy check (Authorize with the native digest) and bounded parsing as
  native run_inference (NIST CM-7, SI-10, SC-5).
- **Verification:** `HistoryTest/runs/2026-12-07_095037Z_nexus-native-live_cf1debd` (pass), node suite
  `HistoryTest/runs/2026-12-07_095115Z_node-go_cf1debd` (pass), gateway suite `HistoryTest/runs/2026-12-07_095208Z_gateway_cf1debd` (pass).
## 2026-12-07 — Remote connectors CN2: approvals, trust floor and fenced results for connector tools (ADR-058)
- **Type:** hardening (new opt-in feature)
- **CVE / CWE / advisory:** none; CWE-20, CWE-150, CWE-400, CWE-532, CWE-639, CWE-770, CWE-918; OWASP LLM01, LLM06
- **Severity:** n/a (off by default, `GATEWAY_CONNECTORS`)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/connector_mcp.go`, `connector_tools.go`, `connector_store.go`, `connectors_api.go`, `agent_runs*.go`, `missions.go`, `tool_registry.go`
- **What changed:** agent runs can call tools of a connected service with the key holder's token. Every write waits
  for the owner; reads wait once per connector or every time; approvals show access `connector`, which no Auto mode
  approves. Results are fenced as untrusted data and mark the run as holding outside content; from then on every
  model and tool call needs nodes at the `connector_trust` level (trusted by default). The MCP client talks only to
  the listed address, bounds every answer, ignores server requests and refuses unknown protocol versions.
- **Why it is secure now:** human approval for actions on the person's account (OWASP LLM06, NIST AC-3); data-flow
  control for private data (NIST AC-4); prompt-injection containment (OWASP LLM01); SSRF and resource bounds
  (CWE-918, CWE-400).
- **Accepted risk:** `connector_trust: any` (chosen by the person after a warning in the app) lets service data reach
  public volunteer nodes.
- **Verification:** [`2026-12-07_095725Z_gateway-connectors_7e7595e`](../HistoryTest/runs/2026-12-07_095725Z_gateway-connectors_7e7595e/RUN.md) connector, approval, missions and schema tests, 33/33 pass; [`2026-12-07_095746Z_gateway-connectors_7e7595e`](../HistoryTest/runs/2026-12-07_095746Z_gateway-connectors_7e7595e/RUN.md) Go gateway module, 8/8 packages ok; [`2026-12-07_100029Z_gateway-connectors_7e7595e`](../HistoryTest/runs/2026-12-07_100029Z_gateway-connectors_7e7595e/RUN.md) check_api_docs, 0 missing. After merging main: [`2026-12-07_100307Z_gateway-connectors_1e80df7`](../HistoryTest/runs/2026-12-07_100307Z_gateway-connectors_1e80df7/RUN.md) 8/8 packages ok.

## 2026-12-07 — Extra upstreams behind NAT: one reach dialer per gateway

- **Type:** hardening (new capability with its controls)
- **CVE / CWE / advisory:** none; CWE-441, CWE-918, CWE-20, CWE-770, CWE-636
- **Severity:** no CVSS (feature; replaces a fail-closed refusal)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2pegress/main.go`, `P2P-AI-Nodes/Go/cmd/p2pnode/main.go`, `P2P-AI-Nodes/Go/internal/node/discovery.go`, `deploy/volunteer/{setup.sh,compose.remote-gateway.yml}`
- **What changed:** the gateway relay can carry several gateways behind NAT, each through its own relays and rendezvous services; setup and the Dev-Orchestrator pick accept such hubs.
- **Why it is secure now:** each relayed gateway gets its own dialer keyed by its 40-hex id, so one hub's relays never
  carry another's traffic and a relay name without an entry is refused (CWE-441); the exact target allow-list still
  applies; URLs are https, public unless private addresses are allowed, at most 4 each and at most 7 hubs (CWE-918,
  CWE-770); a malformed entry or repeated id stops the relay at start (fail closed, CWE-636). Setup re-checks every
  relay and rendezvous URL from the join file or the signed advert and refuses a relay that is itself a relay name
  (CWE-20). The node's own TLS, pin and node key still run end to end inside the relayed path.
- **Remaining risk:** a hub reached by hole punching only has no relay fallback; a symmetric NAT on either side means no connection.
- **Verification:** `HistoryTest/runs/2026-12-07_095909Z_node-go_347a3a9` (Go node and p2pegress: gofmt, vet, all tests pass), `HistoryTest/runs/2026-12-07_100004Z_volunteer_347a3a9` (setup upstreams 10/10 incl. `test_nat_upstreams`, options, API docs), `HistoryTest/runs/2026-12-07_100021Z_volunteer_347a3a9` (all 12 volunteer setup suites pass).

## 2026-12-07 — Verified Dev-Orchestrator list signed by the master (closes the M5 accepted risk)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-294, CWE-694, CWE-636
- **Severity:** no CVSS (closes the ADR-039 M5 `TODO(security)`: the `operator_verified` list was the directory's
  unsigned word, so a hostile directory or an intercepting middlebox could name an unverified hub)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/{master_list.go,discovery.go,config.go,upstreams.go}`,
  `deploy/volunteer/{setup.sh,options.json}`; registry side in the private master repository, `master/registry/src/{signed.ts,server.ts}`
- **What changed:** the master registry signs the verified ids (`GET /v1/adverts/verified`, kind
  `verified_adverts_list`); a Go node with `master_root_keys` trusts only that signed list.
- **Why it is secure now:** two Ed25519 signatures with domain prefixes over canonical JSON (root key → online key
  certificate of at most 120 days → list of at most one hour), the kind inside the signed bytes, strict parsing
  (duplicate keys, floats, extra fields, non-canonical base64 refused) and 40-hex ids only; any failure verifies nobody
  (fail closed, CWE-636; NIST SP 800-57 two-level keys, NIST SC-8/SC-13 integrity). A malformed `master_root_keys`
  stops the node at start. A shared test vector made by the registry's TypeScript signer is checked by the Go verifier.
- **Remaining risk:** nodes without `master_root_keys` (no release ships a root key until the master is live) keep
  the M5 behaviour; a verified mark can outlive its operator record by up to the list's one hour.
- **Verification:** `HistoryTest/runs/2026-12-07_094550Z_node-go_4c4af4f` (Go node vet + all packages pass, `master_list_test.go`), `HistoryTest/runs/2026-12-07_094654Z_volunteer_4c4af4f` and `HistoryTest/runs/2026-12-07_094714Z_volunteer_4096583` (fail: only the options catalogue rule, the root-keys regex was inline instead of `root_keys_re`), `HistoryTest/runs/2026-12-07_094735Z_volunteer_1ea7925` (setup upstreams 9/9, options 20/20 and the catalogue check pass), `HistoryTest/runs/2026-12-07_095024Z_api-docs_4e1c03c` (API docs 0 missing; `2026-12-07_094936Z_api-docs_1ea7925` is marked invalid, it ran before the checker change was committed); master registry in the private master repository, `HistoryTest/runs/2026-12-07_095002Z_registry_7d585a4` (85/85).

## 2026-12-07 — Sweep jobs only accept grounded answers (ADR-038 E9a)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-400, CWE-770, CWE-639, CWE-613, CWE-117, CWE-532, CWE-209 addressed by design
- **Severity:** n/a (new opt-in feature; no CVSS, no dependency added, KEV not applicable)
- **Affected:** Go gateway `nexus_sweep.go`, `nexus_fabric_config.go` (`GATEWAY_NEXUS_SWEEP`), `server.go` (route)
- **What changed:** new opt-in route `POST /v1/nexus/sweep`. Off by default (404). Body capped at 24 MiB, text at
  8 MiB, 4096 slices, 16 parallel calls, 512 answer tokens, 15 minutes. Every model call re-reads the key and checks
  its rate limit and quota; calls carry no tools; the key's allow-list and trust level decide which nodes see the text.
  An answer ends the sweep only when its evidence appears verbatim in the slice and contains the answer's words. The
  live run showed a 0.5B model inventing "Blue" with an unrelated real quote, which the verbatim rule alone accepted;
  the answer-in-evidence check closes that. Answers are returned marked untrusted.
- **Why it is secure now:** least functionality (NIST CM-7), resource limits (SC-5, CWE-770), access checks on every
  call (AC-3, AC-4, CWE-639, CWE-613), grounding of model output (CWE-345, OWASP LLM01/LLM05/LLM06), counts-only logs
  (AU-3, CWE-532).
- **Verification:** `HistoryTest/runs/2026-12-07_093601Z_nexus-sweep-live_4e8d90c` (pass), unit/route tests in
  `nexus_sweep_test.go`, gateway suite `HistoryTest/runs/2026-12-07_093906Z_gateway_4e8d90c` (pass).
## 2026-12-07 — Remote connectors CN1: OAuth tokens sealed in the gateway, PKCE, resource-bound tokens (ADR-058)
- **Type:** hardening (new opt-in feature)
- **CVE / CWE / advisory:** none; CWE-311, CWE-312, CWE-352, CWE-532, CWE-598, CWE-636, CWE-639, CWE-918
- **Severity:** n/a (off by default, `GATEWAY_CONNECTORS`)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/connectors.go`, `connector_oauth.go`, `connector_store.go`, `connectors_api.go`, `config.go`, `admin_ui.go`, `server.go`
- **What changed:** the gateway can hold third-party OAuth tokens for key holders. It seals them with AES-256-GCM
  (AAD binds key and connector), uses PKCE S256, single-use state, RFC 8707 resource and RFC 9207 issuer checks,
  refuses private addresses after DNS, and never returns or logs tokens.
- **Why it is secure now:** tokens are confidential at rest and in use (NIST SC-28, SC-13); the sign-in resists code
  interception, CSRF and mix-up (RFC 9700); outbound requests cannot reach the LAN (OWASP API7).
- **Accepted risk:** a gateway compromise exposes stored tokens. Mitigations: connectors off by default, a separate
  key file, revoke on disconnect.
- **Verification:** [`2026-12-07_093040Z_gateway-connectors_60fd358`](../HistoryTest/runs/2026-12-07_093040Z_gateway-connectors_60fd358/RUN.md) Go gateway module, 8/8 packages ok; [`2026-12-07_093650Z_gateway-connectors_60fd358`](../HistoryTest/runs/2026-12-07_093650Z_gateway-connectors_60fd358/RUN.md) the 6 connector tests and the config schema test, 7/7 pass; [`2026-12-07_093653Z_gateway-connectors_60fd358`](../HistoryTest/runs/2026-12-07_093653Z_gateway-connectors_60fd358/RUN.md) check_api_docs: connector routes documented (exit 1 only for 3 node routes already missing on main).
## 2026-12-07 — Dev-Orchestrator blocks kept across restarts; owner unblock and release

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-636, CWE-20, CWE-117, CWE-732, CWE-377, CWE-770
- **Severity:** no CVSS (closes the `TODO(security)` "blocks live in memory": a node that over-claimed its model size
  could rejoin after any restart)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{orchestrator_blocks.go,orchestrator_slots.go,server.go,config.go,admin_ui.go}`, `deploy/volunteer/compose.yml`, `P2P-AI-Desktop/core/src/orch.rs`, `P2P-AI-Desktop/app/src-tauri/src/main.rs`, `P2P-AI-Desktop/app/src/{ipc.ts,components/SlotBoard.tsx}`
- **What changed:** blocks are written to an owner-only file and read back at start; the owner can lift a block or free a slot node's place.
- **Why it is secure now:** the file is written with a 0600 temp file, fsync and rename (CWE-732, CWE-377) and re-checked
  on load (exact shape, 1 MiB, 4096 entries, peer id pattern, printable reasons); a bad file stops the start (fail
  closed, CWE-636). The two new routes need the full admin key, refuse scoped keys and malformed peer ids, and log
  each use (NIST AC-3, AC-6, AU-2). A released node is held back for the 10-minute cool-down. The desktop app sends
  only a listed peer id and one of two fixed action names, checked again in Rust (CWE-20).
- **Verification:** `HistoryTest/runs/2026-12-07_092629Z_gateway_781193c` (Go gateway vet + all 8 packages pass), `HistoryTest/runs/2026-12-07_092909Z_desktop_781193c` (desktop core, app and Tauri: fmt, clippy, 193 Rust tests and the app tests pass), `HistoryTest/runs/2026-12-07_093027Z_volunteer_781193c` (fail: only `test_volunteer_options.py`, 3 tests, from main PR 683's `--offer-relay`; red on main too; the other suites pass); after main (0f7a1131, with the `--offer-relay` options fix) was merged in, all pass: `HistoryTest/runs/2026-12-07_093237Z_volunteer_01ab6ed`, `HistoryTest/runs/2026-12-07_093302Z_gateway_01ab6ed`, `HistoryTest/runs/2026-12-07_093557Z_desktop_01ab6ed`.

## 2026-12-07 — Directory rendezvous: TURN candidates checked like the Go service

- **Type:** hardening (new optional input accepted under an allow-list)
- **CVE / CWE / advisory:** none; CWE-20, CWE-406, CWE-918
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `decentralized/directory/src/rendezvous.ts` (and the master registry's verbatim copy)
- **What changed:** connect takes `turn_cands` and `turn_lend` only; any other extra field is still refused.
  `turn_cands` is at most 2 canonical addresses, no duplicates, never private, loopback (outside tests), link-local,
  multicast or unspecified, matching `keepTurnCands` in the Go service (P2P-AI PR 688).
- **Why it is secure now:** a dialer cannot use the rendezvous to steer a gateway's TURN traffic at a private network
  (R4, CWE-918, CWE-406); strict shapes keep CWE-20.
- **Verification:** `decentralized/directory` `npm test` (35/35, 8 refusal cases plus pass-through), `HistoryTest/runs/2026-12-07_093203Z_directory_b66f953`.

## 2026-12-07 — Operator-run TURN with short-lived credentials and allow-lists (ADR-026 phase 7)

- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none fixed; controls for CWE-798, CWE-214, CWE-732, CWE-532, CWE-345, CWE-918, CWE-406,
  CWE-441, CWE-295, CWE-400, CWE-770. Dependency advisories avoided: GHSA-34rh-wp3j-6cxc (pion/stun v3.0.1) and
  GHSA-7c2r-jhm9-43vf (pion/dtls v3.0.7), by bumping to the fixed versions below.
- **Severity:** no CVSS (no vulnerability fixed). New dependency `github.com/pion/turn/v4` v4.1.4 with
  `pion/stun/v3` v3.1.7, `pion/dtls/v3` v3.1.16, `pion/transport/v4` v4.1.3, `pion/transport/v5` v5.0.0,
  `pion/logging` v0.2.4, `pion/randutil` v0.1.0, `wlynxg/anet` v0.0.5: OSV.dev queried on 2026-12-07, no advisory for
  any pinned version; KEV not applicable.
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/{turn,punch,tunnel,dial,relayproto,relayserver,rendezvous}.go`,
  `P2P-AI-Nodes/Go/cmd/p2preach/relaycmds.go`, `P2P-AI-Nodes/Go/reachagent/reachagent.go`,
  `P2P-AI-Nodes/Go/internal/node/{reach_client,discovery}.go`, `P2P-AI-Gateways/Go/internal/gateway/{reach_serve,config,admin_ui}.go`,
  `P2P-AI-Desktop/core/src/connectivity.rs`, `P2P-AI-Desktop/app/src/pages/Connectivity.tsx`, both `go.mod`/`go.sum`
- **What changed:** TURN allocations become signed punch candidates. Only TURN REST credentials with a lifetime of
  2 min to 1 h cross the network; the shared secret is read from a file that others cannot write and is never logged
  or sent. Lent credentials are covered by the gateway's Ed25519 answer signature, rate-limited (10/min) and
  CIDR-allow-listed. TURN hosts (configured or lent) must resolve to public IPv4 addresses; traffic through an
  allocation goes to public candidates only. Dialers' own TURN candidates are at most 2, canonical and public, checked
  by relays and rendezvous services, refused by gateways unless they run TURN or turned `TURNPeers` on, and narrowed by
  an operator CIDR allow-list. `turns:` is verified TLS 1.2+. Everything is off by default.
- **Why it is secure now:** no long-lived static credentials on the wire (NIST SP 800-53 IA-5(1), ASVS V2.10), secure
  defaults (NIST CM-7, CWE-1188), deny-by-default allow-lists (NIST AC-3, SC-7), integrity of signaling (CWE-345),
  SSRF and reflection guards (CWE-918, CWE-406, OWASP API7), the QUIC path stays TLS 1.3 pinned to the gateway key
  (NIST SC-8, SC-13) with the node's own TLS inside.
- **Verification:** `go test ./internal/reach ./internal/node ./cmd/p2preach` (node module, reach with `-race`), the
  gateway module's `go test ./...`, desktop core `cargo test --lib connectivity`; `HistoryTest/runs/2026-12-07_091427Z_turn_97fd410` (pass).

## 2026-12-07 — Accepted risk: HMAC-SHA-1 inside the TURN protocol

- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-328 (weak hash) considered
- **Severity:** low; no CVSS (no known attack on HMAC-SHA-1 as a MAC); KEV not applicable
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/turn.go` (`MintTURNCredentials`), pion/turn's MESSAGE-INTEGRITY
- **What changed:** TURN's message integrity (RFC 8489 section 14.5) and coturn's TURN REST password are HMAC-SHA-1 by
  protocol. CLAUDE.md bans SHA-1 for security; NIST SP 800-131A Rev. 2 still allows HMAC-SHA-1 for HMAC. This conflict
  is noted and the stricter control is applied around it.
- **Why it is acceptable:** HMAC-SHA-1 only guards a login to the TURN server that expires in minutes; the secret is not
  derivable from it; the recommended `turns:` URLs put the TURN leg inside TLS; all payload is TLS 1.3 end to end and
  pinned to the gateway key, so a forged TURN login cannot read or change traffic. Revisit when coturn and pion support
  MESSAGE-INTEGRITY-SHA256 end to end.
- **Verification:** `TestMintTURNCredentialsWorkWithServer`, `TestTURNLendSignature` in `internal/reach/turn_test.go`.

## 2026-12-07 — Dual-engine nodes never promise two memory budgets (NR-7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770, CWE-20, CWE-191 addressed by design
- **Severity:** n/a (new feature)
- **Affected:** Go node `slot_split.go`, `node.go`, `config.go`, `native_lane.go`, `nexus_backend.go`; Go gateway
  `engine_ledger.go`, `scheduler.go`, `core.go`, `node_attach.go`
- **What changed:** a node running Ollama and the native NEXUS runtime splits its parallel slots between them under
  one memory budget and enforces the split itself; the gateway caps per-engine in-flight requests by the node's claim
  (only narrowing) and sends back two rounded demand shares.
- **Why it is secure now:** resource limits on both sides (NIST SC-5, CWE-770), `max_concurrent_jobs` remains the hard
  cap (AC-6), strict parsing of the gateway's shares and of the config (CWE-20, CWE-1287), bounded enumeration
  (CWE-400), counters that cannot underflow (CWE-191).
- **Verification:** `HistoryTest/runs/2026-12-07_090852Z_gateway_9fc70df`, `HistoryTest/runs/2026-12-07_091125Z_node-go_9fc70df`
  (both pass).
## 2026-12-07 — Rendezvous-only gateways in the volunteer setup and desktop app (ADR-026, option C follow-up)

- **Type:** hardening (new opt-in path with its checks)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-93, CWE-918, CWE-1188, CWE-359
- **Severity:** no CVSS (no vulnerability fixed); no dependency added, KEV not applicable.
- **Affected:** `deploy/volunteer/{setup.sh,options.json,compose.reach-gateway.yml,compose.remote-gateway.yml}`,
  `P2P-AI-Nodes/Go/internal/node/discovery.go`, `P2P-AI-Nodes/Go/cmd/p2pnode/main.go`,
  `P2P-AI-Desktop/core/src/{join,issue,builtin}.rs`
- **What changed:** a gateway behind NAT may run without a relay, reached only by hole punching. Setup refuses that
  path with `--stun off` on either side (the agent and the sidecar would have no public address: fail closed), for a
  remote gateway's node, without `--serve-nodes`, and with `--open-enrollment`. Rendezvous URLs keep the relay URL
  allow-list (https host[:port], no relay names; CWE-918). The `--join auto` pick asks for punch-only gateways only
  when STUN is set, prints the new `rendezvous=` value only after an exact-shape check, and setup re-checks it with its
  own pattern (CWE-93, CWE-20). Join files may carry `reach_rendezvous` without relays only for a relay-name URL, and a
  relay-name URL with neither is refused. The Built-in engine uses the public STUN set (ADR-037 default; the STUN
  operators see the public address, CWE-359, as already accepted for `--stun public`).
- **Why it is secure now:** allow-listed inputs at each boundary (OWASP ASVS V5.1, NIST SI-10), fail-closed defaults
  (NIST CM-6, CWE-1188), and no change to TLS, pins or enrollment: the node still verifies the gateway end to end.
  **SECURITY-WARNING (accepted risk):** no relay fallback; a symmetric NAT on either side means no connection, and
  punching from a Docker bridge adds Docker's NAT. Documented in reach-rendezvous.md section 4.2.
- **Verification:** `HistoryTest/runs/2026-12-07_090844Z_reach-c-setup_0517f1a` (pass).

## 2026-12-07 — Native NEXUS lane serves only parity-pinned containers (NR-8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-436, CWE-807, CWE-918, CWE-798, CWE-20, CWE-863 addressed by design
- **Severity:** n/a (new feature, no vulnerability fixed)
- **Affected:** Go node `native_lane.go`, `nexus_backend.go`, `node.go`, `nexus_parity.go`, `licence_pool.go`; Go gateway
  `native_lane.go`, `node_attach.go`, `nexus_parity.go`, `api_models.go`; `scripts/nexus_parity_gate.py`
- **What changed:** the Go node can serve NEXUS runtime containers as `nexus/<name>` models. A container is served only
  when the pass list pins its name, its own digest and the runtime's engine version (ADR-038 X1); the gateway routes it
  only when its own list confirms the same (the node's claim alone counts for nothing). The handshake must name the
  `nexus-runtime` service exactly; Ollama models named `nexus/...` are ignored on the node and dropped by the gateway;
  native calls never fall back to Ollama; the runtime token is file-only and sent only to the runtime; a licence pool
  goes to the runtime only when the runtime itself lists `licence_pool_v1`.
- **Why it is secure now:** deny by default with a reviewed allow-list (NIST AC-6, CM-7, SI-7), separate namespaces
  (CWE-436), the NODE-SPEC 10.1 address policy on the runtime URL (CWE-918, SC-7), secrets from files only (IA-5).
- **Verification:** Go node and gateway suites, live run on a real nexus-runtime, parity script tests:
  `HistoryTest/runs/2026-12-07_085349Z_gateway_42967e2`, `HistoryTest/runs/2026-12-07_085610Z_node-go_42967e2`,
  `HistoryTest/runs/2026-12-07_085704Z_nexus-native-live_42967e2`, `HistoryTest/runs/2026-12-07_085713Z_nexus-parity_42967e2`.
## 2026-12-07 — Rendezvous-only adverts with STUN servers (ADR-026, option C)

- **Type:** hardening (protocol extension with its input checks)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-918, CWE-1188
- **Severity:** no CVSS (no vulnerability fixed); no dependency added, KEV not applicable.
- **Affected:** `decentralized/protocol/src/{advert,endpoint}.ts`, `decentralized/protocol/vectors/vectors.json`,
  `P2P-AI-Nodes/Go/internal/node/{discovery,reach_client}.go`, `P2P-AI-Nodes/Go/cmd/p2pnode/main.go`,
  `P2P-AI-Gateways/Go/internal/gateway/{discovery_advertise,public_offer,config,admin_ui}.go`
- **What changed:** the advert `reach` object may list no relay when it lists rendezvous services and STUN servers.
  Every reader (TypeScript library and directory, Go node, Go gateway offer parser) applies the same rules: exactly the
  keys `relays`, `rendezvous` and optional `stun`; at most 4 distinct entries each; https URLs and STUN hosts must be
  public (no localhost, `.local`, private, link-local, metadata or odd numeric hosts) so a signed advert cannot point
  nodes at LAN targets; STUN ports 1-65535; STUN alone, or rendezvous without STUN, is refused as `bad_shape`. The
  gateway refuses the same mistakes at start-up. Adverts without `stun` keep their exact bytes, so older readers are
  unaffected, and older readers refuse the new form instead of misreading it (fail closed).
- **Why it is secure now:** allow-list validation at the trust boundary (OWASP ASVS V5.1, NIST SP 800-53 SI-10), no
  server-side request to internal addresses (CWE-918, OWASP API7), secure default (a rendezvous-only gateway needs an
  explicit STUN list, CWE-1188). The signature and pin checks of the advert are unchanged.
- **Verification:** shared vectors in all three readers; `HistoryTest/runs/2026-12-07_083353Z_reach-rendezvous-only_838db46` (pass).

## 2026-12-07 — LAN discovery over multicast DNS, trusted by the signed advert and pin (ADR-026, option B)

- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-290, CWE-345, CWE-295, CWE-918, CWE-601, CWE-406, CWE-400, CWE-200,
  CWE-1188, CWE-20
- **Severity:** no CVSS (no vulnerability fixed). `golang.org/x/net` v0.62.0 becomes a direct node-module requirement
  (dns/dnsmessage); OSV.dev on 2026-12-07: no advisory; KEV not applicable.
- **Affected:** `P2P-AI-Nodes/Go/lanfind/`, `P2P-AI-Nodes/Go/internal/node/{discovery,discovery_lan,config}.go`,
  `P2P-AI-Nodes/Go/go.mod`, `P2P-AI-Gateways/Go/internal/gateway/{discovery_lan,discovery_advertise,node_attach,server,config,admin_ui}.go`
- **What changed:** an mDNS answer is treated as an untrusted hint. The node connects only to the answer's source
  address (private, link-local or loopback; never the metadata address), records the TLS leaf while fetching the
  advert without chain checks (SECURITY-WARNING in the code), and keeps the gateway only if the advert verifies, names
  the answer's id, and its signed `tls_pin_sha256` equals the recorded leaf (constant time); later probes and the join
  trust that pin alone. The gateway answers only local askers, by unicast, at most 20 answers per second, with only
  its public id and port; the advert route is 404 while off and signs at most once a minute.
- **Why it is secure now:** trust comes from the gateway's Ed25519 discovery key and its pinned certificate, not from
  the network (NIST SC-23, SC-8, CWE-345, CWE-295); the responder cannot be used as an amplifier off the LAN (NIST
  SC-5, CWE-406); off by default on both sides (NIST CM-7).
- **Verification:** `HistoryTest/runs/2026-12-07_081855Z_lan-discovery_c1fa68c` (pass: lanfind 6/6, node and gateway packages green, LAN tests 5/5)

## 2026-12-07 — Volunteer relays with pinned self-signed certificates (ADR-026, option A)

- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-295, CWE-441, CWE-400, CWE-770, CWE-732, CWE-338, CWE-20, CWE-918,
  CWE-117, CWE-532, CWE-79
- **Severity:** no CVSS (no vulnerability fixed). No new dependency (Go standard library only); the existing
  quic-go v0.65.0, x/crypto v0.59.0, x/net v0.62.0 had no OSV advisory on 2026-12-07; KEV not applicable.
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/{dial,tunnel,punch,relaycert}.go`, `P2P-AI-Nodes/Go/cmd/p2preach/relaycmds.go`,
  `P2P-AI-Nodes/Go/reachagent/`, `P2P-AI-Gateways/Go/internal/gateway/{reach_relay_offer,reach_serve,config,admin_ui,server}.go`,
  `deploy/volunteer/{setup.sh,compose.reach-relay.yml}`, `P2P-AI-Desktop/core/src/{join,connectivity}.rs`,
  `P2P-AI-Desktop/app/src/{ipc.ts,pages/Connectivity.tsx}`, `P2P-AI-Desktop/app/src-tauri/src/main.rs`
- **What changed:** a relay URL may carry `/pin/<64 lowercase hex>`; with it, TLS to the relay skips name and chain
  checks and instead requires the SHA-256 of the leaf certificate to equal the pin (`crypto/subtle`), TLS 1.2 minimum.
  The exact URL form is allow-listed in Go, setup.sh and the desktop (no other path, query, fragment or escape). The
  relay's own certificate key is made with crypto/rand, written 0600 with `O_EXCL` into a folder that must not be
  group/world-writable, and a stored certificate for another name is refused. Offering a relay is off by default and
  needs a public host; the container runs as UID 10008 with no capabilities, a read-only root, limits and its own
  bridge. setup.sh and the desktop only show a logged URL of the exact pinned form; the desktop renders every value as
  text.
- **Why it is secure now:** a pin binds the relay to one certificate as strongly as a CA would bind a name (NIST
  SC-8, SC-23, CWE-295), the relay still only joins signed-registered gateways and sees ciphertext only (CWE-441,
  CWE-319), and resources are capped (NIST SC-5, CWE-770). Default off (NIST CM-7).
- **Verification:** `HistoryTest/runs/2026-12-07_080815Z_reach-relay_3ec5974` (pass: Go reach and p2preach, gateway relay offer 5/5, desktop core 19/19, setup refusals 4/4, UI smoke 78/78)

## 2026-12-07 — Chat answer options: bounded client schema, reasoning outside the integrity check (PRV-23b)
- **Type:** hardening (and a recorded decision change)
- **CVE / CWE / advisory:** none (CWE-20, CWE-200, CWE-354, CWE-400, CWE-770)
- **Severity:** n/a (new request fields; a functional fix for dropped options)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/response_format.go`, `server.go`, `node_attach.go`;
  `P2P-AI-Nodes/Go/internal/node/ollama.go`, `executor.go`, `executor_sender.go`
- **What changed:** `Canon.Format` used to be gateway-only; a client's `response_format` may now set it, limited to
  an object schema of at most 16 KiB and 8 levels (400 otherwise; the node applies the same bounds again). `think`
  must be a boolean, `reasoning_effort` one of five words. Sampling options are re-checked by the node before Ollama.
  Reasoning travels in its own token events, is never hashed into or rebuilt as the answer, and is capped at 2 MiB per
  job. The job record adds only the engine kind.
- **Why it is secure now:** closed shapes and bounds on every new input (ASVS V5, CWE-20/400); answer integrity
  checking unchanged (NIST SI-7); no node identity disclosed (CWE-200).
- **Verification:** [gateway suite](../HistoryTest/runs/2026-12-07_082421Z_gateway-answer-options_9c14b6f/RUN.md), [node suite](../HistoryTest/runs/2026-12-07_082640Z_node-go-answer-options_9c14b6f/RUN.md).

## 2026-12-07 — Web tools on native nodes: brokered runner without socket rights (ADR-057 NB7)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-426, CWE-526, CWE-732, CWE-918
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Nodes/Go/internal/webbroker/*`, `P2P-AI-Nodes/Go/cmd/p2pweb/{main.go,native.go}`, `P2P-AI-Nodes/Go/internal/webrunner/{fetch.go,server.go}`, `P2P-AI-Nodes/Go/internal/node/{config.go,web_client.go}`, `P2P-AI-Gateways/Go/internal/gateway/{config.go,net_tools.go,node_attach.go}`, `P2P-AI-Desktop/{core/src/builtin.rs,app/src-tauri/src/main.rs,app/src/components/BuiltinSandbox.tsx}`, `scripts/native_bin.py`
- **What changed:** nodes using the built-in native sandbox can offer `web_fetch`/`web_search`. By default the web runner runs inside `p2p-nativebox` (seccomp forbids socket, connect, bind, accept; Landlock limits reads to itself, the gateway key, CA folders and loader libraries). A host process outside the sandbox owns the node socket (0600) and runs the egress proxy in-process; it passes the runner only accepted node connections and proxy socketpairs. The runner proves at start that it cannot create sockets before it reports `internal`. Channel messages are one-byte tags with at most one descriptor; anything else closes the channel; at most 32 proxy connections per runner. The child environment is built from scratch; the helper path must be a regular file not writable by group or others; the host refuses root.
- **Why it is secure now:** boundary protection equal to the container stack without a VM (NIST SC-7, AC-6, CWE-918); input validation on the broker channel (CWE-20); resource limits (CWE-400); no inherited secrets or proxy settings (CWE-526); trusted helper path (CWE-426, CWE-732).
- **Dependency check:** no new dependency (Go standard library `syscall`); `p2p-nativebox` crates unchanged since the 2026-12-06 check.
- **Verification:** `HistoryTest/runs/2026-12-07_080857Z_native-web_f4ea4a3` (Linux e2e brokered: runner `internal`, real fetch through the proxy, private address refused, 13/13 pass); `HistoryTest/runs/2026-12-07_081321Z_native-web_f21b8fc` (webbroker tests incl. two-descriptor message, wrong tag, descriptor on the dial channel, sockets blocked check; config refusals; node and gateway opt-in tests — pass). Windows not built.

## 2026-12-07 — Accepted risk: unsandboxed web runner on native nodes (ADR-057 NB7)

- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-918 (possible if the runner is compromised), CWE-1188 avoided by default off
- **Severity:** no CVSS (configuration choice)
- **Affected:** `P2P_WEB_NATIVE=unsandboxed` (`p2pweb --native-host`), node `web_allow_unconfined`, gateway `GATEWAY_NET_ACCEPT_UNCONFINED`, desktop choice "Without sandbox (not safe)"
- **What changed:** the maintainer chose (2026-12-07) to offer an unsandboxed web runner for machines where the brokered one cannot run. The runner still sends every page through the in-process egress proxy, but a compromised runner (for example through a parser bug triggered by a hostile page) could open its own connections to the LAN or the host. It reports network `unconfined`; nodes use it only with `web_allow_unconfined`, gateways only with `GATEWAY_NET_ACCEPT_UNCONFINED` (all default off), and the desktop app shows a red warning next to the choice.
- **Why it is acceptable:** three separate explicit opt-ins (CISA Secure by Design, NIST CM-7); signed commands still bind every fetch to the gateway (CWE-345); the default stays brokered. Use only on a machine with nothing private on it and no reachable private services.
- **Verification:** `HistoryTest/runs/2026-12-07_080912Z_native-web_f4ea4a3` (unsandboxed with both opt-ins, 13/13 pass); `TestWebUnconfinedRunnerNeedsOptIn`, `TestParseNetCapsUnconfined` in `HistoryTest/runs/2026-12-07_081321Z_native-web_f21b8fc` (refused without opt-ins — pass).

## 2026-12-07 — Split-session engine choice and split CA without URI constraint (ADR-038 E5)

- **Type:** hardening (new routing option) and a reviewed relaxation (CA name constraint)
- **CVE / CWE / advisory:** none; CWE-20, CWE-295, CWE-807, CWE-426
- **Severity:** no CVSS (no vulnerability fixed); no new dependency
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{sharded_pipelines,server,core,shared_registry,nexus_parity}.go`,
  `P2P-AI-Nodes/Go/internal/shard/*`, `P2P-AI-Nodes/Go/internal/splitlocal/{pki,run,state}.go`,
  `P2P-AI-Desktop/core/src/split.rs`, `P2P-AI-Desktop/app/src/pages/Split.tsx`
- **What changed:** pipelines may fix or auto-pick the head's stage engine. `stage_engines` is a node claim: closed
  allow-list, distributed nodes only, at most two values; it only narrows or orders the operator's configured heads,
  and auto prefers NEXUS only on the gateway's own parity list (NIST AC-6, CWE-807). A fixed engine never falls back
  to the other (fail closed). The engine is the head node's own setting, not a request field, so a client cannot pick
  it. p2pshard and p2psplit validate `--engine` against the same allow-list and build argv from fixed words plus
  config paths (CWE-78, CWE-88). The desktop shows only allow-listed engine words from `split/run.json` (CWE-79).
- **Accepted risk:** the p2psplit CA lost its URI name constraint, because rustls refuses CAs with URI constraints.
  The CA keeps critical DNS (`host.docker.internal`, `host.containers.internal`) and IP (127.0.0.0/8) constraints; its
  private key is discarded at the end of `init`, so it can issue nothing more; the stages accept only the two peer
  ids in their trust files. Net effect: no new certificate can ever claim another URI under this CA.
- **Why it is secure now:** NIST AC-3 (only configured heads get the model and its plans), AC-6, SC-23; CWE controls above.
- **Verification:** `HistoryTest/runs/2026-12-07_082119Z_gateway_6cf0685`, `2026-12-07_082358Z_node-go_6cf0685`, `2026-12-07_082454Z_desktop_6cf0685`, `2026-12-07_082510Z_split-nexus-interop_6cf0685` (pass); `2026-12-07_082511Z_desktop-ui-smoke_6cf0685` (UI smoke fails on main too).
## 2026-12-07 — Foreman test runs stay gateway-signed and owner-gated (NR-10 follow-ups)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-78, CWE-88, CWE-20, CWE-22, CWE-367, CWE-639, CWE-770, CWE-636
- **Severity:** none (new opt-in capability, default off)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/foreman_tests.go`, `foreman_pairing.go`, `foreman.go`,
  `federation_hub_shard_route.go` (member summaries only reorder members inside a tier: NIST AC-4, SC-5),
  `P2P-AI-Desktop/core/src/boards.rs` + `components/Boards.tsx` (read-only boards panel: board text from other
  gateways and models is cleaned in Rust and shown as text only, board names allow-listed before any path: CWE-79,
  CWE-22, OWASP LLM01),
  `node_attach.go`; `P2P-AI-Nodes/Go/internal/node/foreman.go`
- **What changed:** a foreman grant may include test runs. The tools node never builds or signs a job: it names one of
  six frameworks and a folder; the gateway re-checks exec, workspace tools, project role, owner key, the grant's peer,
  budget and copy identity on every run, then signs a normal `run_job` the runner verifies. Grant shard pairing only
  reorders inside a tier and never crosses trust classes. Routing state keyed by a grant is dropped when it ends.
- **Why it is secure now:** least privilege and deny by default (NIST AC-3, AC-6, CM-7), the gateway stays the only
  signer (ADR-001), bounded per-grant budgets (CWE-770), no command text from the node or model (CWE-78).
- **Verification:** `go test ./internal/gateway/ -run Foreman` and `go test ./internal/node/ -run Foreman`; full
  packages pass in `HistoryTest/runs/2026-12-07_072954Z_gateway_c4d139c`.

## 2026-12-07 — Federated coordinator queues stay in each member's namespace (CWF-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-400, CWE-522, CWE-639, CWE-770)
- **Severity:** n/a (new opt-in setting, off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/coord_federation.go`, `coord_queues.go`, `federation_hub.go`, `federation_member.go`
- **What changed:** the hub's `POST /v1/member/coord` takes a live session of an approved member at trust
  "trusted" only, builds the ticket owner `fm:<member_id>:<key_id>` from the session (key ids may not contain `:`),
  lists and joins only resources an admin marked `shared`, applies the local join checks plus per-member caps (64
  tickets, 32 concurrent waits), and ends a member's waiting ticket after 5 idle minutes. Member gateways forward
  only the caller's key id and accept only capped JSON answers. Accepted risk: a trusted member can act for any of
  its own keys inside its namespace.
- **Why it is secure now:** deny-by-default sharing and owner isolation across sites (NIST AC-3, AC-4, AC-6).
- **Verification:** `go test -run TestCoord ./internal/gateway` (13 pass) and `go test ./...` all ok:
  HistoryTest/runs/2026-12-07_080426Z_gateway-coord-federation_f8bce26.
## 2026-12-07 — Settings-share relay disk copy (GATEWAY_SETTINGS_SHARES_DIR)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-276, CWE-312, CWE-367, CWE-400
- **Severity:** none (new opt-in setting, off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/settings_shares.go`, `config.go`, `server.go`, `admin_ui.go`
- **What changed:** shares can be kept on disk. The folder must be an absolute path; file names are only the
  32-hex lookup id; files are owner-only (0600 in 0700) and written by temp file + rename; reads are size-capped;
  damaged or stray files are dropped on start; the use count is saved before a share is handed out and the share is
  deleted if that fails, so a crash cannot reset a use limit.
- **Why it is secure now:** only ciphertext and a revoke-token hash are stored (NIST SC-28); path and permission
  controls (CWE-22, CWE-276); fail closed on write errors (SI-10, SC-24).
- **Verification:** `go test ./...` in `P2P-AI-Gateways/Go` [`2026-12-07_080057Z_gateway-go_91b1e5e`](../HistoryTest/runs/2026-12-07_080057Z_gateway-go_91b1e5e/RUN.md);
  end to end restart check in nexus-engine (24/24), which also checks no plaintext is on disk.
## 2026-12-07 — Codex Linux sandbox backend: system bubblewrap only (ADR-039 M11)

- **Type:** hardening (new backend built to the controls below); accepted risk (see below)
- **CVE / CWE / advisory:** CVE-2026-87766 (bubblewrap ≤ 0.11.2, fixed in 0.12.0; CVSS 3.1 8.8 AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H per OSV, KEV listing not checked); CWE-59, CWE-88, CWE-250, CWE-400, CWE-426, CWE-732; RUSTSEC-2026-0596, RUSTSEC-2026-0514 and other hickory advisories, GHSA-w9wp-h8wv-79jx, RUSTSEC-2026-0574..0582 (transitive, see below)
- **Severity:** no vulnerability in P2P-AI code; the CVE is in a third-party program this backend avoids
- **Affected:** `P2P-AI-Nodes/codexbox-linux/**`, `P2P-AI-Nodes/Go/cmd/p2psandbox/main.go`, `P2P-AI-Nodes/Go/internal/sandbox/{codex_linux.go,native.go,runner.go,confine.go}`, `P2P-AI-Gateways/Go/internal/{flow/schema.go,gateway/flow_api.go,gateway/config.go,gateway/node_workspace.go,gateway/runs.go,gateway/admin_ui.go}`
- **What changed:** job steps can run in Codex's Linux sandbox. The helper refuses Codex's bundled bubblewrap (a file where Codex would look for it stops the run), requires the first `bwrap` on PATH to be root-owned in a root-owned folder and version 0.12.0 or later unless the operator opts in, hands over to Codex only with a restricted file-system and network profile, and the runner proves the sandbox with a 9-check probe at start-up.
- **Why it is secure now:** fail-closed start-up probe (NIST SI-6, CA-7); deny-by-default file system with one writable workspace and no network (NIST AC-6, SC-7); no_new_privs, seccomp, all capabilities dropped (CWE-250); untrusted search path closed (CWE-426); job argv only after `--` (CWE-88); rlimits soft = hard (CWE-400).
- **Accepted risk:** (1) all of `/etc` readable inside the sandbox (Codex platform defaults; world-readable files only). (2) With `P2P_SANDBOX_CODEX_BWRAP_UNFIXED=accept`, an older distribution bubblewrap is trusted on the operator's word. (3) Transitive crates with advisories that stay in the lock because Codex pins or pulls them on code paths the helper never runs: `etherparse =0.21.0` (transparent TCP, refused), `hickory-proto`/`hickory-resolver 0.25.2` (managed network proxy, refused), `heapless 0.7.17` (exec-policy parsing), `opentelemetry_sdk 0.31.0` (telemetry, never set up); unmaintained notices for `atomic-polyfill`, `chrono`, `derivative`, `fxhash`, `paste`, `pin-utils`. Semver-compatible fixes were applied for the rest. Re-check on every Codex tag bump.
- **Verification:** `HistoryTest/runs/2026-12-07_080852Z_codexbox-linux_47549fc`, `HistoryTest/runs/2026-12-07_081410Z_codexbox-linux_a98ce5c`, `HistoryTest/runs/2026-12-07_081415Z_codexbox-linux_a98ce5c`, `HistoryTest/runs/2026-12-07_081422Z_gateway_a98ce5c`, `HistoryTest/runs/2026-12-07_081658Z_node-go_a98ce5c` (unit, e2e as non-root and gateway/node suites pass; the OSV scan is partial as listed). Not yet run on a host with bubblewrap 0.12.0+ or on the PC.

## 2026-12-07 — Routing setup and NEXUS inject relay (ADR-039 M9/M10)

- **Type:** hardening (new routing and relay paths built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-204, CWE-330, CWE-400, CWE-532, CWE-639, CWE-732, CWE-770, CWE-863, CWE-918
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{routing_setup.go,routing_combos.go,routing_rtk.go,routing_decider.go,routing_inject.go,server.go,node_attach.go,failover_wait.go,core.go,nexus_fabric_config.go}`, `P2P-AI-Nodes/Go/internal/node/{nexus_inject.go,node.go,role.go,policy.go,ollama.go,executor.go}`
- **What changed:** combos, the pool picker, the local decision model and the injection relay were added (off unless `GATEWAY_ROUTING_SETUP_FILE` is set).
- **Why it is secure now:** combo pool and tier filters run after every trust, licence and model filter and only remove nodes (NIST AC-4, CWE-863); every combo model is checked against the key's model scope (CWE-639); budgets bound use (CWE-770); the setup is a closed, size-capped JSON shape written 0600 atomically, and a broken file stops start-up (CWE-20, CWE-732). The decision model is reachable only on loopback with no proxy or redirects (CWE-918). Inject sessions are 128-bit CSPRNG ids bound to the opening key, every miss gets the same 404 (CWE-330, CWE-639, CWE-204), injects travel only as signed commands to the bound node and job (NIST AC-4, SC-8), with capped content, extension and counts (CWE-400); content is never logged (CWE-532). Restart-mode injects need the owner's opt-in.
- **Verification:** `HistoryTest/runs/2026-12-07_072920Z_gateway_df0a588`, `HistoryTest/runs/2026-12-07_073135Z_node-go_df0a588`, after merging main: `HistoryTest/runs/2026-12-07_073537Z_gateway_58e4b06`, `HistoryTest/runs/2026-12-07_073811Z_node-go_58e4b06` (both pass, cloud). New tests: `routing_combos_test.go` (14), `routing_inject_test.go` (3), `nexus_inject_test.go` (4).

## 2026-12-07 — Coordinator queue file is owner-only, re-checked and fail closed (CWF-16)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-59, CWE-312, CWE-377, CWE-400, CWE-502, CWE-636, CWE-732)
- **Severity:** n/a (new opt-in setting)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/coord_queues_file.go`, `coord_queues.go`, `nexus_fabric_config.go`
- **What changed:** `GATEWAY_COORD_QUEUES_FILE` persists queues with `writeFileAtomic` (0600 temp, fsync, rename). It
  stores key ids, never secrets. Loading refuses links and non-regular files, reads at most 4 MiB, rejects unknown
  fields and re-checks every value against the route limits; any problem makes coordinator routes answer 503 and
  the file is never overwritten. Tickets whose key was deleted are dropped so they cannot hold or block a turn.
  The path must be absolute.
- **Why it is secure now:** integrity of stored state and fail-closed recovery (NIST SI-7, SC-24); no secret at rest (SC-28).
- **Verification:** `go test -run TestCoord ./internal/gateway` (10 pass) and `go test ./...` all ok:
  HistoryTest/runs/2026-12-07_075618Z_gateway-coord-file_aa6f947.
## 2026-12-07 — Master owner opt-in signer and released-profile verifier (NR-13 RS-6)

- **Type:** hardening (owner-side controls for the master admin route)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-347, CWE-400, CWE-863
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/master_owner.go`, `server.go`, docs
- **What changed:** the gateway owner signs the master opt-in on the gateway (discovery key never leaves it) and can
  verify a master-released profile before applying it. Both routes need the full admin key and
  `GATEWAY_MASTER_GRANTS=on`; bodies are closed and size-capped; the master key must already be pinned.
- **Why it is secure now:** the opt-in can only come from the owner (NIST AC-6, IA-2); released documents are
  checked with Ed25519 under a domain-separated message and a recomputed SHA-256 profile hash (NIST SC-13, CWE-347,
  CWE-345); approver must differ from applier (NIST AC-5); nothing is applied automatically.
- **Verification:** `go vet` and `go test` for the gateway package, including the cross-repository vector test;
  `check_api_docs.py --service gateway-go` shows the master routes documented. Run folder in
  [master-scope-grants.md](features/master-scope-grants.md) section 8.

## 2026-12-07 — Native sandbox toolchain packs: pinned downloads and safe unpacking (ADR-057 NB5)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-345, CWE-367, CWE-400, CWE-409, CWE-426, CWE-494, CWE-732
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Nodes/Go/internal/packs/{packs.go,manifest.json}`, `P2P-AI-Nodes/Go/cmd/p2psandbox/{packs.go,main.go,main_windows.go}`, `P2P-AI-Desktop/{core/src/builtin.rs,app/src-tauri/src/main.rs,app/src/components/BuiltinSandbox.tsx}`
- **What changed:** native runners can give jobs pinned toolchains (Node.js 26.14.0, Windows Python 3.15.2) instead of the person's own installed programs. Downloads go only to `nodejs.org` / `www.python.org` over HTTPS (redirects re-checked), are compared with SHA-256 pins compiled into `p2psandbox` before anything is unpacked, and are unpacked into a temporary folder that is renamed into place. Archive entries with absolute paths, `..`, backslashes or drive letters, symlinks that leave the pack, hard links and devices are refused; sizes and entry counts are capped. The runner uses only lock entries equal to the pins, from owner-only folders, as read-only roots.
- **Why it is secure now:** integrity of downloaded code (NIST SI-7, SSDF PW.4, CWE-494); transport protection and allow-listed hosts (NIST SC-8, CWE-319, CWE-918); path traversal and link defences (CWE-22, CWE-59); resource limits (CWE-400, CWE-409); untrusted search path prevented by pin-matched lock entries (CWE-426, CWE-345); jobs cannot change a toolchain (NIST AC-6).
- **Dependency check:** Node.js 26.14.0 and Python 3.15.2 looked up 2026-12-07 (live): each is the latest security release of its line; no new Go module.
- **Verification:** `HistoryTest/runs/2026-12-07_070851Z_native-sandbox_c20119e` (unit tests incl. zip slip, symlink escape, hard link, device, duplicate entry, digest mismatch, tampered lock, shared folder — pass), `HistoryTest/runs/2026-12-07_072851Z_native-sandbox_ab1732a` (Linux end to end, real pack, a job cannot write into the packs folder, 14/14 pass). Windows not run yet.


## 2026-12-07 — Native reach: the connectivity agent inside the Go node and gateway (ADR-026 phase 6)

- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-441, CWE-295, CWE-319, CWE-345, CWE-918, CWE-20, CWE-770, CWE-532
- **Severity:** no CVSS (no vulnerability fixed). New indirect gateway dependencies quic-go v0.65.0, x/crypto v0.59.0,
  x/net v0.62.0: OSV.dev queries 2026-12-07 returned no advisory; KEV not applicable (no CVE). govulncheck could not
  load the Go 1.27.4 standard library in the cloud session and must run on the PC.
- **Affected:** `P2P-AI-Nodes/Go/internal/node/{reach_client,discovery,httpc,config,upstreams,node}.go`,
  `P2P-AI-Nodes/Go/reachagent/`, `P2P-AI-Gateways/Go/internal/gateway/{reach_serve,config,admin_ui,server}.go`,
  `P2P-AI-Desktop/core/src/builtin.rs`
- **What changed:** the reach agent is linked in-process. Node: `reach` only for a relay-name `https` gateway URL,
  never with `gateway_proxy` or from the file in auto mode; discovery uses only an advert's signed relays and only to
  that advert's relay name. Gateway: off by default, needs TLS and a key file, forwards only its own node port (and API
  port when asked) on loopback; every `GATEWAY_REACH_SERVE_*` value checked at start (fail closed). Relay TLS verified
  with system roots or an operator CA file.
- **Why it is secure now:** a relay cannot be used as an open proxy (CWE-441, NIST SC-7); TLS end to end inside every
  path (CWE-295, CWE-319); relay lists are operator input or signed adverts (CWE-345); private relays only when
  allowed (CWE-918); bounded lists and connections (CWE-770). Accepted risk: the in-process agent shares the gateway
  process's privileges instead of the overlay container's own UID and network; operators who want that isolation keep
  the `p2preach serve` overlay.
- **Verification:** `HistoryTest/runs/2026-12-07_071715Z_reach-native_dc8f86f` and `HistoryTest/runs/2026-12-07_072303Z_reach-native_7a589f7` (after merging main; cloud: 22 Go packages ok incl. new relay end-to-end tests, 5/5 desktop builtin tests, 0
  failures). PC two-NAT run (`scripts/punch_nat_e2e.py`) pending the next full PC pass.

## 2026-12-07 — Dev-Orchestrator listing needs a signed-in operator (ADR-039 M5)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-770, CWE-359, CWE-522, CWE-20, CWE-345
- **Severity:** no CVSS (no vulnerability; new listing rules)
- **Affected:** `decentralized/directory/src/{store.ts,server.ts,main.ts}`, `P2P-AI-Nodes/Go/internal/node/{discovery.go,config.go,upstreams.go}`, `P2P-AI-Nodes/Go/cmd/p2pnode/main.go`, `deploy/volunteer/setup.sh`; the private master repository, `master/registry/src/*`
- **What changed:** directories and the master list a Dev-Orchestrator only when a signed-in person published it, and
  name those advert ids in `operator_verified`; a node can look for such a hub only when its owner chose `auto`.
- **Why it is secure now:** anonymous hubs cannot be listed, so the one-per-person cap (NR-17) always applies
  (NIST SC-5, IA-2, CWE-770); the verified list carries advert ids only, never the pairwise operator id (CWE-359); the
  node checks each id's shape and caps the list (CWE-20), still verifies each signed advert and probe (CWE-345), sends
  no token to a picked hub and joins as a public-trust slot node (CWE-522, NIST AC-6); setup accepts the pick's role
  line only for `auto-orch` and only the one value. Accepted risk: `operator_verified` is the directory's own
  statement and is not signed (`TODO(security):` master-signed list); `allow` is labelled INSECURE, DEV ONLY.
- **Verification:** `HistoryTest/runs/2026-12-07_071403Z_directory_ddb6f13` (34/34), `HistoryTest/runs/2026-12-07_071415Z_node-go_ddb6f13` (pass), `HistoryTest/runs/2026-12-07_071503Z_volunteer_ddb6f13` (117/117); after 669 merged in `HistoryTest/runs/2026-12-07_073551Z_directory_88ff6f9`, `HistoryTest/runs/2026-12-07_073556Z_node-go_88ff6f9`, `HistoryTest/runs/2026-12-07_073651Z_volunteer_88ff6f9` (all pass); registry in the private master repository, `HistoryTest/runs/2026-12-07_071535Z_registry_192f9d3` (65/65) and, after its main was merged in, `HistoryTest/runs/2026-12-07_071627Z_registry_2f57b0e` (79/79).

## 2026-12-07 — Phase routing hints are allow-listed and rank-only (P11-5, P11-7)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (input validation), CWE-400 (resource exhaustion)
- **Severity:** none (new opt-in feature, off by default)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/phase_hints.go`, `P2P-AI-Gateways/Go/internal/gateway/phase_routing.go`
- **What changed:** node `power_mode` and `draftless_spec` accept only fixed allow-listed values (at most 4, no
  repeats) or the node refuses to start. The gateway reads the capability hints with the same allow-list, drops
  anything else, and uses them only to reorder nodes inside one ranking tier. The per-run "last tool" memory is
  bounded and cleared with the run's route.
- **Why it is secure now:** a node cannot claim its way across trust or speed tiers (OWASP API4/API8, NIST SI-10);
  the hint grants no credits or capacity, and the app never writes GPU power settings.
- **Verification:** `go test ./internal/node/` and `go test ./internal/gateway/` (phase tests); HistoryTest run below.
## 2026-12-07 — Shadow trace file handle closed on shutdown; LF-pinned token vectors

- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-772 (missing release of resource), CWE-404
- **Severity:** low, no CVSS (opt-in feature, `GATEWAY_ENGINE_ROUTING=shadow` with `GATEWAY_ENGINE_SHADOW_FILE`); KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/engine_shadow.go`, `server.go`; `.gitattributes`;
  `internal/accounts/operate_test.go`
- **What changed:** `Gateway.Close` closes the NR-14 trace file. The shared operator token vector is checked out LF
  on every OS so the byte-for-byte cross-verifier check holds on Windows. The routing-presets test skips the POSIX mode
  check on Windows only (PR 665 did the shadow and boards tests); Linux and macOS still require `0600`.
- **Why it is secure now:** the OS handle is released deterministically (CWE-772); the vector stays pinned across the
  Go and TypeScript verifiers (NIST SI-7). Owner-only modes are unchanged in product code (CWE-732).
- **Verification:** `HistoryTest/runs/2026-12-07_061845Z_gateway_b2cb323` (PC before, 4 fail) and
  `HistoryTest/runs/2026-12-07_065633Z_gateway_a6696d6` (cloud after: vet linux+windows, Windows test build,
  accounts + gateway suites pass). PC re-run comes with the later full PC pass.

## 2026-12-07 — Licence routing: "unknown" never accepted, OR-expression accepted entries match
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-863, CWE-20
- **Severity:** no CVSS (internal finding by the private master's studio licence-parity run); KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/licence/licence.go` (`Evaluate`, `matchAccepted`, new `ValidAcceptedEntry`), `internal/gateway/licence_request.go`, `internal/flow/schema.go`
- **What changed:** (1) a model declaring `unknown`/`NOASSERTION` (alone or inside an expression) now always takes the unknown path (`licence_unknown`, routed only with the per-request `allow-this-request`), even when an accepted list names `unknown`; before, such a list routed every unidentified model. (2) The request and flow validators refuse `unknown`/`NOASSERTION` as an accepted or required entry, as their comments already said. (3) An accepted entry that is an expression (the CLI's `--licence-any "A OR B"`) now accepts each id it names; before it matched nothing (failed closed, a usability bug, not a widening).
- **Why it is secure now:** "not identified" can only be routed by the explicit per-request allow (NIST AC-3, CWE-863); untrusted list entries are validated against the registry at the trust boundary (CWE-20, ASVS V5.1.3). Expression entries add only ids they name, and a malformed entry adds nothing.
- **Verification:** `HistoryTest/runs/2026-12-07_073139Z_gateway_285df0e` (go vet + go test ./..., pass, incl. `or_accepted_test.go` and new flow/request validator cases) and `HistoryTest/runs/2026-12-07_073412Z_scripts_285df0e` (licence mirror sync check + CLI Go tests, pass).

## 2026-12-07 — Web app passkeys as a phishing-resistant second factor
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-308, CWE-346, CWE-294, CWE-327, CWE-400, CWE-1021; closes the `TODO(security)` "TOTP is phishable" in features/mfa.md
- **Severity:** no CVSS (new control); KEV no
- **Affected:** `P2P-AI-Web/TypeScript/src/lib/webauthn.ts`, `passkeys.ts`, `passkey-client.ts`, `mfa.ts`, `config.ts`, `db.ts`, `src/app/api/auth/mfa/passkey*`, `src/app/api/auth/{login,mfa/verify}`, Security and sign-in pages; compose files pass `WEB_WEBAUTHN_ORIGIN`
- **What changed:** web accounts can register passkeys (WebAuthn) and use them as the second sign-in step beside or instead of TOTP; on only when the operator sets `WEB_WEBAUTHN_ORIGIN`.
- **Why it is secure now:** the browser signs the page origin and the server accepts only the configured origin and RP ID hash, so a real-time phishing proxy cannot relay the second step (NIST SP 800-63B verifier-impersonation resistance, IA-2(1), IA-2(8)); single-use 32-byte challenges bound to their sign-in, sign-count clone check, user verification required, ES256/Ed25519/RS256-3072 only via node:crypto, bounded CBOR, closed request shapes; adding needs session + password, removing needs password + a code (ASVS V2.5, V2.7, V2.8).
- **Verification:** `HistoryTest/runs/2026-12-07_071844Z_web_482f1e0` (tsc, eslint, vitest 182/182 incl. 12 passkey tests) and `HistoryTest/runs/2026-12-07_071931Z_web_482f1e0` (Playwright 21/21 incl. passkey sign-in with a CTAP2 virtual authenticator). Not yet tried with Windows Hello or a phone on a real device.

## 2026-12-07 — winbox-codex: bounded memory for captured command output
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770; closes the `TODO(security)` in `P2P-AI-Nodes/winbox-codex/src/run_windows.rs`
- **Severity:** no CVSS (local resource exhaustion of the helper, bounded before by the callers' job objects); KEV no
- **Affected:** `P2P-AI-Nodes/winbox-codex/src/memguard.rs` (new), `run_windows.rs`, `contract.rs`, `Cargo.toml` (windows-sys `Win32_System_ProcessStatus`); `P2P-AI-Nodes/Go/internal/sandbox/codex.go`, `codex_windows.go`
- **What changed:** a cancellation predicate the Codex library polls every 50 ms ends the command when the helper's private bytes grew past 4 x `max_output_bytes` + 128 MiB; the result says `output_limited: true`, exit code 125.
- **Why it is secure now:** a job that floods stdout/stderr can no longer make the helper hold gigabytes until its wall time ends (NIST SC-6); the outcome is reported, not hidden (CWE-754). An unreadable counter does not cancel (availability), and the callers' job objects stay as the outer bound.
- **Verification:** `HistoryTest/runs/2026-12-07_071523Z_winbox-codex_482f1e0` (cargo test 19/19, clippy -D warnings) and `HistoryTest/runs/2026-12-07_071538Z_node-go_482f1e0`; the Windows API call was compile-checked for x86_64-pc-windows-msvc. **Pending:** a run on the owner's Windows PC (full helper build and a flooding job).

## 2026-12-07 — Stale TODO(security) markers closed, AUD-P2P-11 formatting
- **Type:** hardening (documentation of existing controls)
- **CVE / CWE / advisory:** none; AUD-P2P-11 (docs/security/audit-2026-12-05.md)
- **Severity:** informational; KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/routing_presets.go`, `licence_combine_test.go`, `plan_sign.go`, `plan_sign_test.go`; `P2P-AI-Clients/Go/cmd/p2pai/main.go`
- **What changed:** comments now name the controls that already enforce what the TODOs asked for: the routing profiles' propose/apply split (admin scopes, `admin_scopes.go`, tested in `admin_scopes_test.go`, NIST AC-6) and the CLI licence mirror sync (`scripts/licence_mirror_sync_check.py`, CWE-20); `gofmt` on three files.
- **Why it is secure now:** no behaviour change; reviewers are no longer pointed at open risks that are closed.
- **Verification:** `HistoryTest/runs/2026-12-07_071538Z_gateway_482f1e0` (gofmt -l empty, go vet, go test ./... pass), `HistoryTest/runs/2026-12-07_072005Z_scripts_482f1e0`.
## 2026-12-07 — Dev-Orchestrator setup and tokenless slot invitations (ADR-039 M4)

- **Type:** hardening (new setup role and join-file form built to the controls below); accepted risk (approval off)
- **CVE / CWE / advisory:** none; CWE-20, CWE-79, CWE-117, CWE-400, CWE-522, CWE-1188
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `deploy/volunteer/{setup.sh,compose.yml,options.json}`, `P2P-AI-Nodes/Go/internal/node/{joinfile.go,scheduler.go,upstreams.go,node.go}`, `P2P-AI-Desktop/core/src/{join.rs,issue.rs,current.rs,orch.rs,node_local.rs}`, `P2P-AI-Desktop/app/src-tauri/src/main.rs`, `P2P-AI-Desktop/app/src/{ipc.ts,components/SlotBoard.tsx,pages/Nodes.tsx,pages/Models.tsx}`
- **What changed:** setup can make a Dev-Orchestrator; join files may carry a role, and only a Dev-Orchestrator file may leave out the token (a slot invitation); the app shows the slot board and the node's upstreams.
- **Why it is secure now:** setup refuses everything that would open the hub to other people, as the gateway does at start (NIST AC-6, AC-3); caps can only be lowered and malformed `--slots` stop setup (CWE-1188, CWE-20, CWE-88). A slot invitation never reads the token file and is refused on a plain gateway, and a Dev-Orchestrator file can never become a node's main gateway, so a tokenless file cannot downgrade an ordinary join (CWE-522). The board and status answers are parsed into fixed types with allow-listed states and kinds, bounded lists and cleaned strings, and shown as React text only (CWE-20, CWE-79, CWE-117, CWE-400); the admin key stays in Rust.
- **Accepted risk:** node approval is off on a Dev-Orchestrator, because a slot node waiting for approval would hold a place without working; measurement, caps, leases, per-address limits, public trust for slot nodes and the key block list are the gate. A slot invitation is not a secret: anyone holding it can try for a slot under those rules.
- **Verification:** `HistoryTest/runs/2026-12-07_034812Z_node-go_25ad5a0`, `HistoryTest/runs/2026-12-07_034903Z_desktop_25ad5a0`, `HistoryTest/runs/2026-12-07_034918Z_desktop_25ad5a0`, `HistoryTest/runs/2026-12-07_034924Z_volunteer_25ad5a0` (all pass, cloud). PC local-ci run pending on the PR.

## 2026-12-06 — Native sandbox: Linux backend allow-list and checked program install

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-367, CWE-426, CWE-494
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/{flow/{schema,policy,presets}.go,gateway/{config,flow_api,node_workspace,admin_ui}.go}`; `P2P-AI-Desktop/{core/src/builtin.rs,app/src-tauri/src/main.rs}`; `scripts/{native_bin.py,release_app.py}`
- **What changed:** (1) Operators, owners and flow files can keep a project's Linux copy off native (host-os) runners: `GATEWAY_FLOW_LINUX_BACKENDS`, `linux_backends` and `linux.backends` are allow-lists that only narrow, and the copy never falls back to a backend outside the list. (2) Installers can ship the three native programs; the app copies them into `native-bin/` only after every file matches the shipped `SHA256SUMS`, writes each copy to a temporary file, hashes it again and renames it into place, owner-only (0700) on Unix; a program the person put there is never overwritten.
- **Why it is secure now:** least privilege on where project files go (NIST AC-6, AC-4); integrity of shipped code (NIST SI-7, SSDF PS.2, CWE-494); the list names only the three fixed programs, so nothing else can be written (CWE-22, CWE-426); the hash of the copy, not only the source, is checked before use (CWE-367); fail closed on any mismatch.
- **Verification:** `HistoryTest/runs/2026-12-06_201531Z_gateway_ab1f199` (Go gateway full suite), `HistoryTest/runs/2026-12-06_201737Z_desktop_ab1f199` (builtin tests incl. tampered program refused), `HistoryTest/runs/2026-12-06_201742Z_release_ab1f199` (native_bin verify refusals, staging), `HistoryTest/runs/2026-12-06_201746Z_desktop_ab1f199` (shell check, clippy, fmt).

## 2026-12-07 — Multi-factor sign-in required for the `operate` scope

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-308 (single-factor authentication)
- **Severity:** no CVSS (new control on a new scope)
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/server.go`
- **What changed:** `operate` (lists public gateways under a person's name) is granted only to a passkey sign-in or password + TOTP.
- **Why it is secure now:** a stolen password alone cannot list gateways under the victim's identity or use their caps (NIST SP 800-63B AAL2, IA-2(1)).
- **Verification:** `HistoryTest/runs/2026-12-07_065101Z_accounts_258de49` (accounts suite pass, incl. `TestOperateNeedsMultiFactor`).

## 2026-12-06 — Solved-run bonus credits and cost-aware ladder (P11-8, P11-4)
- **Type:** hardening (new opt-in features built fail closed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-190, CWE-345, CWE-369, CWE-682, CWE-770; NIST SP 800-53 AC-4, SI-4
- **Severity:** none (no known vulnerability; no new dependency).
- **Affected:** new `run_bonus.go`, `ladder_index.go`; `credits.go` (bonus, contributorOf), `config.go`, `admin_ui.go`,
  `agent_runs_exec.go`, `agent_runs.go`, `node_workspace_tools.go`, `server.go`, `run_route.go`.
- **What changed:** the bonus is off by default, needs credits (and so reputation and node approval), and is at most
  50 % of tokens the run already earned. A run counts as "solved" only when it ends completed and the gateway-validated
  `is_error` of its last test result is false; nothing a model or node writes decides it. Grants are pending credits
  that wait out the hold and are voided by a strike. Per-run tallies are bounded (64 parties, 4,096 runs, 48 h, dropped
  at run end) and sums saturate. The index ladder only reorders nodes (never adds or drops one), reads only the same
  validated booleans, and uses log-space maths with clamped probabilities, so no NaN or division by zero picks a route.
- **Why it is secure now:** CWE-345 (no untrusted text drives credit or routing), CWE-770/CWE-190 (bounded state and
  arithmetic), CWE-369/CWE-682 (numeric safety), NIST AC-4 (ordering only), SI-4 (credit still audited by checks).
- **Verification:** `go vet ./...` and `go test ./internal/gateway/` with `ladder_index_test.go` and `run_bonus_test.go`
  (hostile percentages, NaN, saturation, party cap, unsolved runs earn nothing); `HistoryTest/runs/2026-12-06_201839Z_gateway_c9c23a1`.
## 2026-12-07 — Coordinator queues: owner-only turns, bounded, off by default
- **Type:** hardening (new opt-in routes)
- **CVE / CWE / advisory:** none; CWE-639, CWE-862, CWE-20, CWE-117, CWE-400, CWE-770, CWE-200, CWE-532
- **Severity:** n/a; KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/coord_queues.go`, `foreman.go`, `nexus_fabric_config.go`, `server.go`
- **What changed:** new `/v1/admin/coord/resources` and `/v1/coord/...` routes, `off` unless `GATEWAY_COORD_QUEUES=on`;
  foreman grants may require a held ticket.
- **Why it is secure now:** least functionality (NIST CM-7); resources need a full admin key after `adminGuard`
  (NIST AC-3, AC-6); tickets are owner-only with crypto/rand ids, foreign ids look missing (CWE-639); strict
  allow-listed bodies and printable text (CWE-20, CWE-117); caps on resources, tickets per key and gateway, grants
  per ticket, 50 s waits ended with the client (CWE-400, CWE-770); foreman grants capped at the lease and revoked with
  the ticket (fail closed); public views show counts only, logs ids and counts only (CWE-200, CWE-532). In memory
  only: a restart drops every turn (accepted, documented).
- **Verification:** `HistoryTest/runs/2026-12-07_063440Z_coord-queues_b2cb323` (go vet + 7 coord tests + full gateway package pass).

## 2026-12-07 — Settings-share relay: ciphertext only, off by default
- **Type:** hardening (new opt-in route) and accepted risk
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-770, CWE-640, CWE-208, CWE-532
- **Severity:** n/a; KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/settings_shares.go`, `config.go`, `server.go`, `admin_ui.go`
- **What changed:** new `/v1/settings-shares/{id}` relay, `off` unless `GATEWAY_SETTINGS_SHARES` is `open` or `keys`. It stores only NEXUS `NXE` envelopes (AES-256-GCM, keyed from a code the gateway never sees) under a 128-bit id; strict id/hash/token formats; 256 KiB per share, 64 MiB and `SETTINGS_SHARES_MAX` in total; 30 PUTs per address per hour in `open` mode; expiry at most 30 days; revoke token checked against its stored SHA-256 in constant time; nothing logged. **Accepted risk:** in `open` mode anyone who can reach the gateway can store up to the caps, and 64-bit codes rely on rate limits, use limits and short expiry; recommend `open` only on home/LAN gateways and 128-bit codes for sensitive shares. Shares are lost on restart (in memory).
- **Why it is secure now:** least functionality (NIST CM-7), confidentiality at rest and in transit by end-to-end encryption (SC-8, SC-28), resource limits (SC-5), input validation (SI-10).
- **Verification:** `go test ./...` in `HistoryTest/runs/2026-12-07_053655Z_gateway_9aa43b0`; NEXUS e2e 20/20 (nexus-engine `HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4`).

## 2026-12-07 — Operator identity on adverts and per-person listing caps (NR-16, NR-17, NR-18)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-770, CWE-347, CWE-294, CWE-359, CWE-532, CWE-732, CWE-636
- **Severity:** no CVSS (no vulnerability; new controls against Sybil listing)
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/{tokens.go,service.go}`, `P2P-AI-Gateways/Go/internal/gateway/{discovery_operator.go,discovery_advertise.go,config.go}`, `decentralized/directory/src/{operator.ts,store.ts,server.ts,main.ts}`
- **What changed:** directories can require a universal-account identity (`operate` scope, pairwise subject) on every advert and cap gateways and Dev-Orchestrators per person; the per-source and per-person limits got an on/off switch (default on, warning when off); gateways fetch and send the identity token.
- **Why it is secure now:** EdDSA-only tokens with pinned keys, exact issuer/audience/scope, 10-minute lifetime and one use per token id (CWE-347, CWE-294); per-person and per-address caps bound one actor's share of the list (NIST SC-5, CWE-770); pairwise subjects keep the directory from linking people across services (CWE-359); tokens never stored, listed or logged, refresh token in a 0600 file rotated with fsync+rename before use (CWE-532, CWE-732, CWE-636). Accepted risk: many accounts per person still get many caps (open: passkey/TOTP before `operate`). `DIRECTORY_RATE_LIMITS=off` is INSECURE, DEV ONLY.
- **Dependencies:** none added.
- **Verification:** `HistoryTest/runs/2026-12-07_052239Z_directory_54e0327` (directory 33/33), `HistoryTest/runs/2026-12-07_052244Z_gateway_54e0327` (go vet, operate + discovery operator tests, full Go suite pass).

## 2026-12-06 — Desktop setup gated by minimum hardware

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-78, CWE-88, CWE-79, CWE-400
- **Severity:** no CVSS (no vulnerability; new controls)
- **Affected:** `P2P-AI-Desktop/core/src/{hardware.rs,options.rs,lib.rs}`, `P2P-AI-Desktop/app/src-tauri/src/main.rs`, `P2P-AI-Desktop/app/src/{model.ts,ipc.ts,state.tsx,pages/Setup.tsx,components/HardwareCheck.tsx}`, `deploy/volunteer/options.json`, `scripts/volunteer_options.py`
- **What changed:** the app probes hardware with fixed programs and greys out choices the computer cannot run; the shell re-checks the request before `setup.sh` runs.
- **Why it is secure now:** probes are fixed programs with argument lists; the only variable parts are the setup folder after `--` for `df` and one checked ASCII drive letter in the PowerShell script (CWE-78, CWE-88); probe output is bounded to 16 KB and reduced to digits or fixed vendor words (CWE-20, CWE-400); requirement texts are bounded plain text validated in Python and Rust and rendered as React text (CWE-79); `run_setup` refuses a request the computer cannot run, so a changed webview cannot bypass the gate (NIST SI-10). "Show anyway" (`hardware_override`, confirmed once, not saved) skips only the hardware check, never the allow-lists or `opens` confirmations (accepted: this is a usability gate). Unreadable facts are treated as met (fail-open by design: this is a usability gate, not access control; setup.sh keeps its own KVM and memory checks).
- **Dependencies:** none added.
- **Verification:** core `cargo test` (all pass, 9 new), `cargo clippy` on the core lib (new code clean) and the shell, `npm test` 39/39, `tsc`, `volunteer_options.py check`, `setup_bundle.py check`. HistoryTest runs: `HistoryTest/runs/2026-12-06_111351Z_desktop_ef0e716` (cloud, pass), `2026-12-06_111628Z_desktop_010dcc5` (PC probe, pass), `2026-12-06_114346Z_desktop_304fc6c` (PC click-through 6/6, pass).

## 2026-12-07 — Master scope grants (NR-13, RS-2b)
- **Type:** hardening (new opt-in remote admin read path with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-347, CWE-294, CWE-345, CWE-863, CWE-269, CWE-770, CWE-209
- **Severity:** n/a. This closes the Private threat model's residual risk that the opt-in must come from the
  gateway owner.
- **Affected:** gateway `master_grants.go`, `server.go` (auth, route), config; off by default
- **What changed:** Ed25519 grants from owner-pinned keys, with their own signing domain. Each grant is bound to one
  gateway id, limited to observe or propose, and lasts at most 30 days. Each request needs a proof by the grant's
  session key with a 60 s window and a one-time nonce. Failures count toward the auth lockout. Owners can revoke
  grants locally, and only a full local admin key can revoke.
- **Why it is secure now:** grants never include apply, and the route allow-list stays in `admin_scopes.go` (NIST
  AC-6). Authenticity and integrity come from the signatures (NIST IA-3, SC-13, SI-7). Replay is refused (CWE-294).
  **Accepted risk:** route revocation is lost on restart unless the owner also adds the id to the setting.
- **Verification:** `HistoryTest/runs/2026-12-07_045127Z_gateway_4067a45`.

## 2026-12-07 — Scoped admin keys (NR-13, RS-2a)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-269, CWE-862, CWE-22
- **Severity:** n/a. This reduces the blast radius of keys given to dashboards and the studio.
- **Affected:** gateway `admin_scopes.go`, `server.go` (auth), `key_issuer.go` (`validRole`); off by default
- **What changed:** two roles below full admin, checked in auth against an explicit method and path allow-list
  before any handler runs. They are refused everywhere while `GATEWAY_ADMIN_SCOPES` is off. This narrows the
  routing-presets accepted risk logged earlier today: with scopes on, a propose key can check presets but cannot
  store or delete them.
- **Why it is secure now:** least privilege (NIST AC-6) and deny by default (AC-3, CWE-862). Handlers that test for
  full admin still refuse scoped keys (CWE-269).
- **Verification:** `HistoryTest/runs/2026-12-07_044156Z_gateway_47026a9`.

## 2026-12-07 — Routing presets endpoint (NR-13, RS-2d)
- **Type:** hardening (new opt-in admin feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-78, CWE-93, CWE-113, CWE-209, CWE-732, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** gateway `routing_presets.go` and hooks; off by default
- **What changed:** admin routes check presets with the gateway's own parsers and store them. Each preset has a
  closed shape, allow-listed headers and setting keys, and no control characters. Errors use fixed text. The store
  holds at most 32 presets of 16 KiB each, in a 0600 atomic file, and an unreadable file fails closed.
- **Why it is secure now:** a stored preset grants and changes nothing (NIST AC-6, CM-3). Input is closed and
  bounded (CWE-20, CWE-770). Admin writes are audited (NIST AU-2). **Accepted risk until RS-2a:** there are no
  admin scopes, so any admin key may store or delete presets.
- **Verification:** `HistoryTest/runs/2026-12-07_043532Z_gateway_b9478a1`.

## 2026-12-07 — Project memory copy: redaction and integrity checks
- **Type:** hardening (new published content)
- **CVE / CWE / advisory:** none; controls for CWE-200, CWE-359, CWE-20, CWE-22, CWE-59, CWE-400
- **Severity:** n/a
- **Affected:** `docs/project-memory/`, `scripts/sync_project_memory.py`, `scripts/test_sync_project_memory.py`
- **What changed:** project memory and settings are now copied into the repo. Public copy: machine and display names (hashed deny list), Windows paths and drive letters, internal thread/session ids, e-mail addresses, UUID-shaped references and hosting deployment ids are replaced by placeholders. Inputs are allow-listed and size-capped, symlinks refused, writes kept inside the destination.
- **Why it is secure now:** `check` recomputes SHA-256 of every file and fails on any text still matching a redaction rule (NIST SI-7, AC-22); gitleaks runs on the folder before commit. Accepted risk: deny-list words are stored as SHA-256 and can be guessed by dictionary.
- **Verification:** `python3 -I scripts/test_sync_project_memory.py` (7 passed), `sync_project_memory.py check` ok, `gitleaks detect --no-git --source docs/project-memory` no leaks (HistoryTest run linked in the changelog).

## 2026-12-07 — Shared boards past the eighth never synced (NR-11)
- **Type:** patch
- **CVE / CWE / advisory:** none (availability defect: boards silently left out of sync)
- **Severity:** low. The feature is opt-in and no data is exposed. Stale boards could let two orchestrators claim
  the same task.
- **Affected:** gateway `federation_boards.go` (`GATEWAY_FABRIC_BOARDS=shared`), since NR-11 step 2 (2026-12-07)
- **What changed:** a rotating window of 8 replaces "first 8 by name", so every shared board syncs within ceil(n/8) calls.
- **Why it is secure now:** the per-call cap of 8 boards is unchanged (CWE-770). The answer check still accepts only
  boards that this call sent (CWE-345).
- **Verification:** the new test fails without the fix and passes with it. The full gateway suite passes:
  `HistoryTest/runs/2026-12-07_041736Z_gateway_fa54edc`.

## 2026-12-07 — Go node fit card (NR-15 follow-up)
- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-200, CWE-400
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** Go node `fit_card.go`, the config and the caps hook; off unless `fit_report` is set
- **What changed:** the node reads an operator-made nexus-fit report once at start. Reads are bounded (1 MiB,
  256 rows), names and tags are allow-listed, and speeds must be in (0, 100000]. Anything bad stops the start. Only
  served, installed tags and one number per model are sent, never paths or host details. A bare roofline (no
  `--eta`) is refused so the claim is not several times too high.
- **Why it is secure now:** NIST CM-6 (fail closed on bad configuration), CWE-200 (no private models disclosed),
  NIST AC-6 (the gateway still measures and discounts every claim).
- **Verification:** `go vet` and the full node suite: `HistoryTest/runs/2026-12-07_041341Z_node-go_4708935`.

## 2026-12-07 — Fit-card routing (NR-15)
- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-345, CWE-400, CWE-532
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** gateway `fit_routing.go` and hooks; off by default
- **What changed:** node fit cards are bounded claims that reorder nodes only inside a tier, after every trust and
  licence filter. The gateway's own timing replaces cards after three jobs and discounts an overstated card at once.
  The admin view never shows a predicted rate as measured.
- **Why it is secure now:** NIST AC-4 and AC-6 (a card grants nothing), and SI-10 / CWE-20 (strict parsing).
- **Verification:** `go vet`, plus the full gateway and syncfabric suites, pass: `HistoryTest/runs/2026-12-07_035950Z_gateway_2c54223`.

## 2026-12-07 — Engine routing shadow mode and replay (NR-14)
- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-532, CWE-359, CWE-400, CWE-20
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** gateway `engine_shadow.go`, `engine_replay.go`, `cmd/engine-replay`; off by default
- **What changed:**
  * Shadow mode never changes routing.
  * Its trace holds counts and labels only, is 0600 and append-only, and stops at 64 MiB.
  * Replay inputs are closed and bounded.
  * Threshold proposals must win on a held-out tail and are never applied automatically.
- **Why it is secure now:** NIST AC-4 (routing unchanged), AU-9 and data minimisation (no text or ids in the trace),
  and the EV-1 guardrail (ADR-022 review).
- **Verification:** `go vet`, plus the full gateway and syncfabric suites, pass: `HistoryTest/runs/2026-12-07_034819Z_gateway_5670c1a`.

## 2026-12-07 — Foreman grants on board tasks (NR-11 step 3)
- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for NIST AC-3/AC-4 and OWASP LLM01
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** gateway `foreman_boards.go`, `foreman.go` hooks; off unless both GATEWAY_FOREMAN and GATEWAY_FABRIC_BOARDS are on
- **What changed:** board tasks for grants need an admin key and an unclaimed task; only the node's fixed status word
  reaches the board (never the model-written summary, which would spread prompt injection to every gateway sharing it).
- **Why it is secure now:** deny by default and no takeover of other holders' work (AC-3, AC-4); untrusted model
  text kept off shared state (LLM01).
- **Verification:** `go vet` + full gateway and syncfabric suites pass: `HistoryTest/runs/2026-12-07_033759Z_gateway_cb67e5b`.

## 2026-12-07 — Shared task boards over the federation link (NR-11 step 2)
- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-347, CWE-294, CWE-20, CWE-400, CWE-770, CWE-359
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** gateway `fabric_boards.go`, `federation_boards.go`, `internal/syncfabric/board_checked.go`; off by default
- **What changed:** boards are admin-only and off by default; sharing is per board; only approved `trusted` members
  take part; every board crossing the link is an Ed25519-signed, sequenced envelope checked against the member file
  or the pinned hub keys; incoming boards pass `MergeChecked` (allow-lists, caps, no stamps over 60 s ahead); rate
  gate 5 s, 8 boards per call, 256 KiB per board, 64 boards; a corrupt boards file fails closed.
- **Why it is secure now:** NIST AC-3/AC-4/AC-6 (deny by default, per-board opt-in), SI-7/SC-8 (signed state),
  SC-5 (caps and rate gate).
- **Verification:** `go vet` + `go test -count=1 ./internal/gateway ./internal/syncfabric` pass: `HistoryTest/runs/2026-12-07_033202Z_gateway_11f298d`.

## 2026-12-06 — Dev-Orchestrator slot enrollment with measured classes and leases (ADR-039 M3b-M3d)

- **Type:** hardening (new admission path built to the controls below)
- **CVE / CWE / advisory:** none; CWE-345, CWE-770, CWE-400, CWE-269, CWE-200, CWE-117
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{orchestrator_slots.go,node_attach.go,scheduler.go,core.go,upstream_load.go,server.go,discovery_advertise.go}`, `P2P-AI-Nodes/Go/internal/node/{model_class.go,node.go}` (the node reports its own model sizes; bounded, strictly parsed by the gateway, CWE-20)
- **What changed:** a Dev-Orchestrator admits tokenless nodes only into free places of capped pools (or a bounded standby list), measures each node's class before its model place is used, and runs heartbeat and idle leases.
- **Why it is secure now:** claims only decide where a node waits; model work needs a measured class (`model_info` count, memory check for Ollama, timed check prompt), and an over-claim blocks the key (CWE-345, NIST SI-10). Tokenless sessions, standby lists, measurements in flight, the refusal log and the block list are all bounded, and the per-address enrollment limits still apply (CWE-770, NIST SC-5). Slot nodes stay at public trust and a standby node keeps no tool record (NIST AC-6, CWE-269). Leases free idle or silent places (CWE-400). The advert carries counts only and the board needs the admin key (CWE-200); refusal reasons are fixed texts (CWE-117). Accepted risk: the check proves size and speed, not model identity; blocks end at restart.
- **Verification:** `go vet ./...` and `go test -count=1 ./...` in `P2P-AI-Gateways/Go`, including `orchestrator_slots_test.go`. HistoryTest runs: `HistoryTest/runs/2026-12-06_103954Z_gateway_37132f6`, `HistoryTest/runs/2026-12-06_105418Z_gateway_c7e28cd`, `HistoryTest/runs/2026-12-06_105332Z_node-go_c7e28cd`.

## 2026-12-06 — Desktop per-project licence store re-validates every record (licence routing)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-116, CWE-200, CWE-770
- **Severity:** not applicable
- **Affected:** `P2P-AI-Desktop/app/src/licenceProfiles.ts` (new), `components/LicencePanel.tsx`
- **What changed:** the per-project licence store moved into a tested module; the detected project licence is kept
  with file-name evidence only; records are written only after the selected project loaded and something changed.
- **Why it is secure now:** stored values are untrusted on read and pass the registry allow-list (CWE-20); planted
  markup is never rendered as HTML and evidence is bounded and stripped of control characters (CWE-116); no paths or
  secrets are stored (CWE-200); list and record sizes are bounded (CWE-770). The gateway remains the enforcer.
- **Verification:** `HistoryTest/runs/2026-12-06_204505Z_licence_749f675` (38/38 + build) and
  `2026-12-06_204508Z_licence_749f675` (headless Chromium 13/13, incl. a planted hostile record), pass.

## 2026-12-06 — Node licence reports may route only from operator-listed nodes, bound to the pinned digest (LIC-7b)
- **Type:** hardening (new opt-in trust path, default off)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400, CWE-494, CWE-770, CWE-863
- **Severity:** not applicable
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/licence_attest.go` (new), `node_model_info.go`, `server.go`
  (`licenceReasonLocked`), `config.go`, `admin_ui.go`
- **What changed:** a node's licence report can fill a model's missing catalogue licence, but only from peers on
  `GATEWAY_LICENCE_ATTESTERS`, only as a fresh answer from that peer, only when the model is pinned and the node's
  digest equals the pin, only for one registry id without conflict; expires after 24 h; audited.
- **Why it is secure now:** off by default and deny by default (NIST AC-3, CWE-863); data integrity bound to the
  operator's digest pin (CWE-494) and to an explicit trust list rather than any contributor (CWE-345); a declared
  catalogue licence is never replaced; bounded store and collections (CWE-400, CWE-770); start-up validation of the
  list (CWE-20); every attestation recorded in the audit trail (NIST AU-2). Accepted risk: a listed node that is
  compromised can attest a wrong licence for models without a catalogue licence; list only nodes you run.
- **Verification:** `HistoryTest/runs/2026-12-06_203025Z_licence_400846d` (gateway vet + all packages + race), pass.

## 2026-12-06 — Licence pools on the Go node fail closed (LIC-10b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-209, CWE-367, CWE-400, CWE-863
- **Severity:** not applicable (opt-in gateway feature, default off)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/licence_pool.go` (new), `executor.go`, `ollama.go`, `node.go`
- **What changed:** the node runs a job that names model parts to leave out only when its engine is a forced NEXUS
  proxy (no Ollama fallback) that lists `licence_pool_v1`, checks the list against a fixed allow-list, forwards it,
  and re-checks readiness just before sending so a proxy that dropped the feature cannot run the excluded parts.
- **Why it is secure now:** a licence restriction the backend cannot honour is refused, never ignored (NIST AC-3,
  CWE-863); the time-of-check / time-of-use gap is closed at send time (CWE-367); input is bounded and allow-listed
  (CWE-20, CWE-400); fixed error texts (CWE-209).
- **Verification:** `go test -count=1 ./...` in `P2P-AI-Nodes/Go`, all packages pass:
  `HistoryTest/runs/2026-12-06_202011Z_licence_a640061`.

## 2026-12-06 — Foreman loops on tools nodes (NR-10 part 2)

- **Type:** hardening (new opt-in feature built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-78, CWE-209, CWE-400, CWE-532, CWE-639, CWE-770; OWASP LLM01
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/foreman.go` (+ hooks in `node.go`, `role.go`, `config.go`); `P2P-AI-Gateways/Go/internal/gateway/foreman.go` (+ hook in `node_attach.go`)
- **What changed:** a tools node whose operator opted in runs an agent loop for a user's grant, editing the grant's project copy with file tools.
- **Why it is secure now:** node opt-in, default off (NIST CM-7); five allow-listed file tools through the existing checked path, no shell or run tool (CWE-22, CWE-78, NIST AC-6); tool results marked untrusted (OWASP LLM01); loops, steps, history and summary bounded with the grant's expiry as deadline (CWE-400, CWE-770); fixed error codes to the model (CWE-209); the gateway binds a project grant to the node holding its copy, refuses viewers and outsiders (CWE-639, NIST AC-3), accepts one bounded report from the grant's node only (CWE-20); no goal, prompt or answer text is logged (CWE-532).
- **Verification:** `go vet ./...` and `go test ./... -count=1` in `P2P-AI-Nodes/Go` and `P2P-AI-Gateways/Go`, pass. HistoryTest runs: `HistoryTest/runs/2026-12-06_201122Z_node-go_b172e9c`, `HistoryTest/runs/2026-12-06_201217Z_gateway_b172e9c`.

## 2026-12-06 — Dev-Orchestrator mode with start-up lock-down (ADR-039 M3a)

- **Type:** hardening (new opt-in mode built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-209, CWE-284
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{orchestrator.go,config.go,admin_ui.go,discovery_advertise.go}`
- **What changed:** `GATEWAY_ROLE=dev-orchestrator` with lower-only slot caps and an advert carrying `role` and `open_slots`.
- **Why it is secure now:** the mode refuses at start every setting that would let others use it (federation member or hub, master gateway, offered hub, client access, open node or discovery enrollment) (NIST AC-3, AC-6, CWE-284); caps are whole numbers in [0, default] and anything else stops the start rather than being clamped (CWE-20, NIST CM-6); the advert holds counts only (CWE-200) in the exact shape the strict parsers check; errors name settings, never values (CWE-209).
- **Verification:** `go vet ./...` and `go test -count=1 ./...` in `P2P-AI-Gateways/Go` pass, including `orchestrator_test.go`. HistoryTest run: `HistoryTest/runs/2026-12-06_091524Z_gateway_05ee391`.

## 2026-12-06 — Built-in native sandbox: per-step confinement without a container (ADR-057)

- **Type:** hardening (new opt-in feature built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-269, CWE-284, CWE-400, CWE-403, CWE-426, CWE-636, CWE-732, CWE-770, CWE-918
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Nodes/nativebox/`; `P2P-AI-Nodes/Go/{cmd/p2psandbox,internal/sandbox}`; `P2P-AI-Gateways/Go/internal/{flow/schema.go,gateway/{runs.go,node_workspace.go}}`; `P2P-AI-Desktop/{core/src/builtin.rs,app}`
- **What changed:** job steps on desktops without Docker run through `p2p-nativebox`: Linux Landlock (writes only in the workspace, reads only in system roots), seccomp (no sockets, ptrace, namespaces, io_uring, bpf), namespaces when allowed, rlimits; Windows MXC ProcessContainer with deny-all network and file allow-lists.
- **Why it is secure now:** deny by default and fail closed: the helper exits 126 before running anything if any layer fails, and the runner refuses to serve until a start-up probe proves outside reads/writes and network are blocked (NIST AC-3, AC-6, SC-7, SI-6). The helper path is checked (absolute, fixed name, not group/other-writable; CWE-426, CWE-732). Runners report `isolation: host-os`, so gateways send code only when the operator opts in (`GATEWAY_ACCEPT_HOST_RUNNERS`, public code also `GATEWAY_PUBLIC_HOST_CODE`; NIST AC-4); the gateway accepts `linux-native` only with a Linux platform record (CWE-20). The desktop writes its node config owner-only, loopback-only Ollama, model pulls and public serving off.
- **Verification:** `HistoryTest/runs/2026-12-06_124852Z_native-sandbox_f082615` (Linux e2e 10/10), `..._124906Z_node-go_f082615`, `..._124906Z_nativebox_f082615` (21/21), `..._124921Z_gateway_f082615`, PC `2026-12-06_123416Z_nativebox_ab7ec5b` (cargo 21/21, Go MXC 8/8) and `2026-12-06_122702Z_nativebox_f082615` (MXC spike 6/6).

## 2026-12-06 — MXC telemetry component kept out of Windows builds

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-359
- **Severity:** no CVSS (privacy hardening)
- **Affected:** `P2P-AI-Nodes/nativebox/.cargo/config.toml`, Windows builds of `p2p-nativebox.exe`
- **What changed:** `mxc-sdk` release builds on Windows embed Microsoft's signed telemetry component and mark the build eligible for required collection unless `MXC_TELEMETRY_COMPONENT_PATH` is empty; the crate's Cargo config now sets it empty.
- **Why it is secure now:** volunteers' job activity is not sent to a third party by default (NIST SA-9, privacy by default).
- **Verification:** the PC build prints `MXC_BUILD_REQUIRED_COLLECTION_ELIGIBLE=0`; spike and NB3 runs above.

## 2026-12-06 — Accepted risks of the built-in native sandbox

- **Type:** accepted risk
- **CVE / CWE / advisory:** RUSTSEC-2026-0543 (chrono 0.4.45 unmaintained, no CVE); CWE-1104, CWE-200, CWE-400
- **Severity:** no CVSS; informational advisory
- **Affected:** `P2P-AI-Nodes/nativebox/Cargo.lock` (chrono via mxc-sdk 1.2.0, Windows only); Linux `linux-native` runners
- **What changed:** nothing; recorded as accepted. (0) Windows: Win32k system calls stay allowed inside the MXC container (`UiPolicy.disable=false`), because with them blocked PowerShell, git, node and whoami exit 0xC0000142 (PC test `2026-12-06_130500Z_nativebox_f193298`); the job can show a window on the desktop and reach the Win32k kernel surface, while clipboard, input injection, outside window handles, global atoms, desktop switching, logoff and system settings stay blocked by MXC's job-object UI limits. (1) chrono comes only through mxc-sdk and is used for MXC internals; replace when mxc-sdk moves. (2) Linux: `/proc` is readable (other processes' command lines are visible; ptrace is blocked); memory is limited per process (RLIMIT_AS), not per job tree (no cgroups); jobs share the desktop user's UID and kernel. (3) bubblewrap is not shipped (Codex's vendored 0.11.2 has CVE-2026-87766, CVSS 8.8, not KEV, EPSS 0.002).
- **Why it is acceptable:** the feature is opt-in per gateway (host runners refused by default), no secret is a read root, network and ptrace are blocked by seccomp, and the runner's wall-clock, output and process limits still apply. Operators who need stronger isolation keep the container backend.
- **Verification:** OSV scan of the nativebox lockfile 2026-12-06 (170 crates, 1 advisory, the one above).

## 2026-12-06 — Gateway reads node upstream load (ADR-039 M2)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-400, CWE-807
- **Severity:** no CVSS (no vulnerability; new controls)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{upstream_load.go,node_attach.go,scheduler.go,core.go,api_models.go,federation_member.go,discovery_advertise.go}`
- **What changed:** the Go gateway reads a node's `available_slots`, `queued` and `standby` heartbeat fields and stops sending new work to a node that is on standby or has no free slot for it.
- **Why it is secure now:** the fields are node claims, parsed strictly (integral 0-65535, `standby` only the JSON value true; a malformed `available_slots` makes the report unknown and routing falls back to the earlier behaviour) (CWE-20). They can only narrow routing: the node's own job limit, `GATEWAY_NODE_MAX_INFLIGHT`, trust, approval and model checks are unchanged, so a node cannot claim its way to more work or a higher level (CWE-807, NIST AC-6). Work is no longer piled onto nodes busy for another upstream (CWE-400). The status record is admin-only and holds counts only, naming no other upstream (CWE-200).
- **Verification:** `go vet ./...` and `go test -count=1 ./...` in `P2P-AI-Gateways/Go` (8 packages pass, 5 new tests in `upstream_load_test.go`). HistoryTest run: `HistoryTest/runs/2026-12-06_052955Z_gateway_0919e88`.

## 2026-12-05 — Licence advisory from nodes, opt-in gateway licence pools, 8 registry licences (LIC-7, LIC-10, LIC-11)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-116, CWE-200, CWE-209, CWE-345, CWE-770, CWE-863
- **Severity:** no vulnerability (new controls; pools off by default)
- **Affected:** `P2P-AI-Gateways/Go/internal/{licence/licence.go,gateway/{node_model_info.go,server.go,config.go,core.go,node_attach.go,admin_ui.go,api_models.go}}`; `P2P-AI-Nodes/Go/internal/node/{model_info.go,executor.go}`; CLI/desktop/web licence mirrors; `scripts/licence_mirror_sync_check.py`
- **What changed:** node licence reports are reduced to registry-shaped ids on the node and to registry ids on the gateway, and shown with `routes:false` only; optional manifest units can be excluded only when the operator turns pools on and the node promised the feature; nodes refuse a pool job they cannot honour.
- **Why it is secure now:** contributor-supplied licence data never widens routing (CWE-345, CWE-863, NIST AC-3); every value is allow-listed and bounded (CWE-20, CWE-116, CWE-770); no paths or licence text are passed on (CWE-200); pool exclusions are gateway-built inside the signed command, never client-supplied; unsupported pool jobs fail closed with a fixed message (CWE-209); required units still refuse (D31 unchanged when pools are off).
- **Dependencies:** none added.
- **Verification:** HistoryTest `2026-12-05_202248Z_licence_bc5e0b1` (gateway, pass), `2026-12-05_202123Z_licence_2c6ec26` (node, pass), `..._202215Z_...` (CLI), `..._202217Z_...` (sync-check), `2026-12-05_2025*Z_licence_bc5e0b1` (web 170/170, tsc, desktop 32/32); first gateway run `..._201848Z_...` failed on the config schema and was fixed.

## 2026-12-05 — Foreman run grants for tools nodes (NR-10 part 1)

- **Type:** hardening (new opt-in feature built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-532, CWE-636, CWE-639, CWE-770, CWE-862
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/foreman.go`, one-line hooks in `server.go`, `node_attach.go`, `nexus_fabric_config.go`
- **What changed:** a tools node can make model calls through the gateway under a user's scoped, revocable grant.
- **Why it is secure now:** grants are bound to one node session (CWE-639); the model is fixed and file/workspace/session ids are refused (CWE-200, CWE-862); bodies go through the chat validators before any budget is counted (CWE-20); calls, tokens, width and expiry are enforced per call and the owner's quota applies (NIST AC-6, CWE-770); the trust floor never drops below the owner key's (NIST AC-4); a deleted owner ends the grant (CWE-636); no prompt text is logged (CWE-532).
- **Verification:** `go vet ./...` and `go test ./... -count=1` in `P2P-AI-Gateways/Go`, pass. HistoryTest run: `HistoryTest/runs/2026-12-05_200400Z_gateway_717cc2f`.

## 2026-12-05 — Federation inventory digests (NR-11 wiring, step 1)

- **Type:** hardening (new opt-in feature built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-770
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/federation_inventory.go`, hooks in `federation_hub.go`, `federation_member.go`, `nexus_fabric_config.go`
- **What changed:** members may send a digest instead of an unchanged inventory to hubs that opt in.
- **Why it is secure now:** the hub recomputes every root from the data and reuses only data it validated itself in the same authenticated session (CWE-345, NIST SI-7); strict field formats, removed before the unchanged strict record parser (CWE-20); unknown roots fail closed with 409 and a full resend; one stored inventory per live link (CWE-770); off by default and never sent to a hub that did not announce it.
- **Verification:** `go vet ./...` and `go test ./... -count=1` in `P2P-AI-Gateways/Go`, pass, incl. 7 hostile-record cases. HistoryTest run: `HistoryTest/runs/2026-12-05_195324Z_gateway_35ec616`.

## 2026-12-05 — Private master gateway zip removed from public main (AUD-P2P-06, HS-03)
- **Type:** hardening (accepted risk for history)
- **CVE / CWE / advisory:** CWE-200, CWE-540 (none assigned)
- **Severity:** High for confidentiality of private code; no secrets inside. No CVSS. KEV no
- **Affected:** the uploaded zip of the private master repository (added bcbec64c)
- **What changed:** file deleted from `main` by the maintainer's choice; history kept (rewrite declined), so earlier clones still hold it.
- **Why it is secure now:** new checkouts and releases no longer ship private code (NIST AC-21, SC-28); residual exposure accepted.
- **Verification:** `git ls-files` for that file prints nothing on `main`.

## 2026-12-05 — RS-5 full-history secret scan of the public repositories
- **Type:** accepted risk (HS-01 rotated earlier) + open item (HS-02)
- **CVE / CWE / advisory:** CWE-312, CWE-540, CWE-798 (none assigned)
- **Severity:** HS-01 High when committed, now dead (rotated 2026-11-17); HS-02 Low (test-only hubs); HS-03 see AUD-P2P-06. No CVSS assigned. KEV no.
- **Affected:** git history of P2P-AI (`.env` at 3a6d2fd0; a 2026-11-10 federation test log at 23c84899) and P2P-AI-IDE (fixtures only)
- **What changed:** nothing in code; findings recorded in `docs/security/history-scan-2026-12-05.md`. No history rewrite (values are rotated or throwaway; a rewrite breaks every clone).
- **Why it is secure now:** every real secret ever committed is either rotated or a throwaway test value awaiting the maintainer's confirmation (NIST IA-5(7)).
- **Verification:** gitleaks 8.30.1 `git` mode on full clones; `HistoryTest/runs/2026-12-05_152441Z_security-scan_3a59857`.

## 2026-12-05 — gateway-core rate limiter no longer resets on a key flood (AUD-P2P-13)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-770, CWE-799 (none assigned)
- **Severity:** Low (no CVSS assigned; needs an attacker controlling very many source keys), EPSS n/a, KEV no
- **Affected:** `decentralized/gateway-core/src/core.ts` `RateLimiter`
- **What changed:** the bucket map is kept in least-recently-used order; when full it drops refilled buckets, then only the oldest entries, never the whole map.
- **Why it is secure now:** a throttled, still-active source keeps its bucket, so the limit cannot be reset by cycling fresh keys (OWASP API4:2023 unrestricted resource consumption; NIST SC-5).
- **Verification:** `npm test` in `decentralized/gateway-core`, 65 pass / 0 fail, `HistoryTest/runs/2026-12-05_150552Z_gateway-core_ee83d37`. Also: Python node requirements pinned exactly (AUD-P2P-09, CWE-1104).
## 2026-12-05 — Auto recommendation engine (gateway): UMD block, bounded admin route, licence-gated ranking
- **Type:** hardening (new capability built fail-closed; no vulnerability fix)
- **CVE / CWE / advisory:** none (no live CVE/SCA scan run this session); CWE-20, CWE-190, CWE-400, CWE-704, CWE-770, CWE-863, CWE-532, CWE-117; NIST SP 800-53 AC-3, AC-6, CM-7, SI-10, AU-12; SP 800-218 PW.4/PW.5; OWASP ASVS V5.1/V5.3; brainstorm 02 §4/§5, proposed ADR-040.
- **Severity:** none (no known vulnerability). Live SCA not run — see Verification.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/models_umd.go` (UMD struct, `validateCatalogUMD`, `Recommend`, `pickOne`, `recSentence`); new `internal/gateway/recommend_route.go` (`handleRecommend`, bounded query parsers, `parseRecommendLicence`, `safeShortToken`); new `internal/gateway/models_umd_test.go` (9 tests); modified `models_catalog.go` (`UMD *ModelUMD`, `validateCatalogUMD` call at load, `umd` echo in `List`); `server.go` (route registration); docs `CHANGELOG.md`, `brainstorm/15-auto-recommendation-implementation.md`, `README.md`, `files/model-catalog.md`, this log.
- **What changed:** catalog entries may carry one optional declared `umd` block; a malformed or out-of-range block is a load error (fail closed). A pure, deterministic `Recommend` ranks catalog entries against a caller-supplied memory budget, context, use class and licence policy; memory fit drops models that cannot hold one seat, shrinks slots otherwise; unmeasured speed/quality are labelled via `quality_known`/`speed_known`. `GET /v1/admin/recommend` exposes it behind the existing admin guard; every numeric/token input is bounds-checked and an unknown `use`/`require`/`accepted` value is a 400.
- **Why secure now:** the recommendation may never surface a model the licence policy would refuse — it delegates to `licence.EvaluateLaneOne` (D31 per-unit manifest conjunction, no lower-tier fallback) (CWE-863, NIST AC-3/AC-6). All UMD numbers are range- and finiteness-checked before arithmetic at load (CWE-20/CWE-190/CWE-704), and all query numbers are range-checked with an explicit `use` allow-list and bounded licence token lists (CWE-20, CWE-770, NIST SI-10). The response contains only catalog names, formula terms and bounded echoed policy tokens — no prompts, tokens, paths or node identities — and error text is scrubbed through `safeShortToken` (CWE-532/CWE-117, NIST AU-12). Work is bounded by the already-bounded catalog (≤1024 models) and is O(n log n) (CWE-400).
- **Verification:** `gofmt` clean on changed files; `go vet ./internal/gateway/` clean; `go test ./internal/gateway/ -run 'TestRecommend|TestValidateCatalogUMD' -count=1` pass (9 tests: determinism/order, memory fit, speed scaling, unknown-use normalisation, licence-gate skip/count, empty catalog, UMD boundaries, HTTP auth/bounds, HTTP catalogue+policy incl. 401/403/400). No new third-party dependency. Not run here: `govulncheck -scan symbol ./...`, `osv-scanner -r .`, `trivy fs --scanners vuln,secret,misconfig .` — run on the tooled host before release.
## 2026-12-05 — D31 runtime manifest ingest seam (gateway): fail-closed verify-response ingestion + golden conjunction test
- **Type:** hardening
- **CVE / CWE / advisory:** none (no live CVE scan run in this session); CWE-20, CWE-116, CWE-345, CWE-400, CWE-665, CWE-770, CWE-863, CWE-117, CWE-532; NIST SP 800-53 AC-3, AC-6, CM-7, SI-10, AU-2, AU-3, AU-12, SC-28; SP 800-218 PW.4/PW.5; OWASP ASVS V5.1/V5.3; ADR-046, ADR-047, brainstorm page 12 §2.5 D31.
- **Severity:** none (no known vulnerability). Live SCA not run — see Verification.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/models_catalog_nexus.go` (`IngestNexusLicenseManifest`, `IngestNexusLicenseManifestFromVerifyResponse`, bounded unit validation, NEXUS `aggregate` accepted-but-not-routed); new `internal/gateway/models_catalog_nexus_test.go` (3 golden/fail-closed tests); docs `CHANGELOG.md`, `docs/files/model-catalog.md`, `docs/features/licence-routing.md`, this log.
- **What changed:** A NEXUS runtime verify `license_manifest` payload (per-loadable-unit records: id/declared/source/scope, plus `complete` and `aggregate`) can now be ingested into gateway `licence.ManifestUnit` records through a pure, fail-closed constructor, and a full verify response body can be bridged via `IngestNexusLicenseManifestFromVerifyResponse` (extracts only `license_manifest`; outer envelope is not strict-decoded because report/composite are NEXUS-owned, but the manifest sub-object is strict). The ingested units round-trip through `parseModelCatalog` and are enforced by the existing `licence.EvaluateLaneOne` conjunction (base model + every manifest unit). Malformed/unknown-field manifest JSON is an error with an empty incomplete result; missing/null manifest in a verify response yields an empty incomplete result; NEXUS `complete=false` is preserved; per-unit scope/source/declaration/id violations drop the unit and mark incomplete; manifests >256 units collapse to one `__manifest__` unknown marker.
- **Why it is secure now:** no permissive default on missing/unknown/bad evidence (CWE-20/CWE-116/CWE-863, NIST CM-7/SI-10/AC-6); NEXUS-supplied `aggregate`/flags are never a routing input and the declared expression is resolved by the authoritative registry (CWE-345); fixed 256-unit/512-byte/id/scope/source bounds fail closed (CWE-400/CWE-770); the per-unit conjunction blocks laundering a restrictive/unknown component through a permissive base (CWE-665); errors/refusals carry no raw licence text beyond bounded ids/labels already used by the evaluator (CWE-117/CWE-532, NIST AU-12).
- **Verification:** `gofmt` clean; `go vet ./internal/gateway/ ./internal/licence/` clean; `go test ./internal/gateway/ -run 'TestNexusManifest|TestNexusVerifyResponseSeamD31' -count=1` pass (3 tests: ingest+conjunction, verify-response seam, fail-closed catalogue/oversize/malformed cases); `go test ./internal/gateway/ ./internal/licence/ -count=1` pass. No new third-party dependency. Not run: `govulncheck -scan symbol ./...`, `osv-scanner -r .`, `trivy fs --scanners vuln,secret,misconfig .`, `cargo audit` (nexus-engine). Wire-up of the call site into the live catalog-build path that consumes a real NEXUS verify result remains.

## 2026-12-05 — Tools-node pairing by shard and federation shard adverts (NR-6 part 2)

- **Type:** hardening (new opt-in feature built to the controls below)
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-770
- **Severity:** no CVSS (no vulnerability)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{tools_pairing.go,federation_shards.go}`, one-line hooks in `node_workspace.go`, `run_route.go`, `agent_runs_api.go`, `federation_member.go`, `federation_hub.go`
- **What changed:** workspace copies prefer peers in or paired with the run's home shard; members can advertise shard counts to hubs that opt in.
- **Why it is secure now:** pairing only orders peers that already passed every placement check (NIST AC-4); trust class is in every shard key; bounded run/project maps with TTL (CWE-770); adverts carry aggregates only (NIST AC-21, CWE-200), are negotiated so older hubs never see the field, and are parsed with a strict allow-list that refuses the whole record on any fault (CWE-20); the hub derives no trust, entries or quota from them (NIST AC-6).
- **Verification:** `go vet ./...` and `go test ./... -count=1` in `P2P-AI-Gateways/Go`, pass; hostile advert tests. HistoryTest run: `HistoryTest/runs/2026-12-05_145308Z_gateway_267c79b`.

## 2026-12-05 — Directory limiter: evict least recently used instead of clearing all (AUD-P2P-12)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-770, CWE-400
- **Severity:** low (no CVSS assigned; found by the 2026-12-05 audit); KEV no
- **Affected:** `decentralized/directory/src/server.ts` (`Limiter`), `decentralized/directory/src/rendezvous.ts` (`allowConnect`)
- **What changed:** when the per-source map was full (10,000 sources) it was cleared, so a flood of new source
  addresses reset every other source's limit. The maps are now kept in least-recently-used order and only the oldest
  entry is evicted; a clock step backwards no longer adds tokens.
- **Why it is secure now:** memory stays bounded (CWE-770) and an actively throttled source keeps its empty bucket
  (NIST SP 800-53 SC-5). Residual: an attacker controlling more than 10,000 addresses who refreshes them faster than
  the victim sends can still evict it; keying IPv6 by /64 would raise that bar (follow-up).
- **Verification:** `npm test` in `decentralized/directory`, 15 pass / 0 fail, [HistoryTest/runs/2026-12-05_145159Z_directory_f9cf0c5](../HistoryTest/runs/2026-12-05_145159Z_directory_f9cf0c5/RUN.md)

## 2026-12-05 — Project licence auto-detect and per-project licence blocks (LIC-8, LIC-9) + project PATCH reset fix

- **Type:** hardening (and a data-integrity patch)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-200, CWE-367, CWE-400, CWE-639, CWE-770, CWE-863; the PATCH fix is CWE-665 (improper initialization: unspecified fields reset to defaults)
- **Severity:** no CVSS (no vulnerability); the PATCH bug silently replaced a project's instructions/temperature/output length with defaults on a partial update
- **Affected:** `P2P-AI-Clients/Go/cmd/p2pai/{main.go,project_licence.go}`; `P2P-AI-Desktop/app/src/{licenceDetect.ts,components/LicencePanel.tsx}`; `P2P-AI-Web/TypeScript/src/{lib/licence-detect.ts,lib/projects.ts,lib/db.ts,lib/engine.ts,lib/gateway.ts,components/licence-panel.tsx,app/api/projects/**,app/app/projects/page.tsx}`; `scripts/licence_mirror_sync_check.py`
- **What changed:** project licence detection pre-fills (never enforces) the accepted set; a project's validated licence block is stored and sent with each of its runs to the gateway, which remains the fail-closed enforcer; fingerprint tables are CI-diffed across four implementations; PATCH uses a no-defaults schema.
- **Why it is secure now:** unknown/conflict suggest nothing (CWE-20); fixed names, links refused, bounded reads, client-side only (CWE-22/59/367/400, CWE-200); strict block schema with fixed keys and registry values (CWE-20/770); owner-scoped storage (CWE-639); narrow-only and enforced server-side by the gateway (CWE-863, NIST AC-3/AC-6); drift between detectors fails CI (SSDF PW.5, NIST CM-6).
- **Dependencies:** none added (Go stdlib; existing zod/react). `npm ci` from the existing lockfiles only.
- **Verification:** Go CLI `go test ./... -count=1` pass + `go vet`; web vitest 170/170, `tsc --noEmit` and `eslint .` clean; desktop `node --test` 32/32 and `tsc --noEmit` clean; sync-check tests 6/6. HistoryTest runs: area `licence`, 2026-12-05 (see `HistoryTest/INDEX.csv`). gitleaks not installed in this container; the recorder's built-in scan passed.

## 2026-12-05 — Agent-run routing (until-solved, ladder-bounce, engine policy)
- **Type:** hardening (new opt-in routing built fail closed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-117, CWE-345, CWE-532, CWE-770; NIST SP 800-53 AC-4, SI-10
- **Severity:** none (no known vulnerability; no new dependency).
- **Affected:** new `run_route.go`; hooks in `agent_runs_api.go`, `agent_runs_exec.go`.
- **What changed:** run-start headers are allow-listed and parsed once (400 on anything else); the route only reorders the node list that trust, licence and origin filters produced (never narrows below it, never widens it); the ladder rung moves only on the gateway-validated boolean `is_error` of test tool results, never on model or node text; per-run state is capped (4,096 runs) and pruned at run end or after 48 h; events carry a configured tier name and a fixed direction word.
- **Why it is secure now:** NIST AC-4 (no route crosses trust or licence boundaries), CWE-345/CWE-117/CWE-532 (no untrusted text drives or reaches logs), CWE-770 (bounded state).
- **Verification:** full gateway suite and the new tests (`TestParseRunRoute`, `TestOrderByRungNeverDrops`, `TestUntilSolvedClimbsAndBounces`); archived runs `HistoryTest/runs/2026-12-05_143207Z_gateway_f9408e9` (fail, fixed) and `HistoryTest/runs/2026-12-05_143453Z_gateway_3f67e96` (pass).

## 2026-12-05 — Security and source audit: Go client toolchain, Desktop Commander overrides, bidi stripping
- **Type:** patch + hardening (audit [security/audit-2026-12-05.md](security/audit-2026-12-05.md))
- **CVE / CWE / advisory:** GO-2026-6859, GO-2026-6809, GO-2026-6617, GO-2026-6613, GO-2026-6611, GO-2026-6610, GO-2026-6608, GO-2026-6607, GO-2026-6605, GO-2026-6603 (Go 1.27.0 standard library); GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f (cross-spawn), GHSA-37g9-w4hg-h9qr (ws), GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4, GHSA-hqmv-qgp3-jx75 (minimatch), GHSA-qxr8-q827-836c, GHSA-c6wh-w8c3-cv3g (glob); CWE-1395, CWE-78, CWE-400, CWE-1007, CWE-117.
- **Severity:** npm audit rated cross-spawn critical and ws/minimatch high (CVSS not re-scored here; the cross-spawn flaws are Windows-only and the image is Debian); Go advisories as published on vuln.go.dev. EPSS not checked. KEV: not checked against the catalogue in this run.
- **Affected:** `P2P-AI-Clients/Go/go.mod`; `deploy/desktop-commander/package.json` + lockfile; `P2P-AI-Gateways/Go/internal/gateway/missions_autopilot.go`; `P2P-AI-Web/TypeScript/src/lib/proposals-md.ts`; 7 test files (escaped characters).
- **What changed:** the Go client pins `toolchain go1.27.4` like the gateway and node; Desktop Commander overrides add `cross-spawn` 7.1.2 and `ws` 8.23.1 and raise `glob`/`minimatch` to 14.0.6/11.0.10 (server version unchanged); `cleanLog` and the proposals Markdown cleaner drop every bidi and zero-width format character, not only U+202E; literal invisible characters in tests are written as escapes.
- **Why it is secure now:** known-vulnerable standard library and npm versions are no longer built or installed (NIST SI-2, SSDF PW.4); untrusted text cannot be visually reordered in the UI, logs or exports (CWE-1007, CWE-117).
- **Accepted / open:** zod 3 (GHSA-mrhx-c7xc-m3w5) stays as before; hickory 0.25.2 in the Windows sandbox helper (17 RustSec advisories) waits for a Codex release; the uploaded zip of the private master repository in this public repository needs a maintainer decision (AUD-P2P-06). Full list in the audit page.
- **Verification:** scans `HistoryTest/runs/2026-12-05_143130Z_security-scan_7521cce` (partial: open items), fix tests `HistoryTest/runs/2026-12-05_143049Z_security-audit_7521cce` (pass); after the fix `govulncheck -mode binary` on the client is clean and `npm audit` on desktop-commander shows only the accepted zod and the archive-chain glob.

## 2026-12-05 — Sync fabric building blocks (signed, replay-checked CRDT exchange)
- **Type:** hardening (new library, not yet reachable from the network)
- **CVE / CWE / advisory:** none; CWE-20, CWE-117, CWE-294, CWE-345, CWE-347, CWE-400, CWE-770; NIST SP 800-53 AC-3, SC-8, SI-7; OWASP LLM01 (board text is untrusted)
- **Severity:** none (no known vulnerability; no new dependency).
- **Affected:** new `P2P-AI-Gateways/Go/internal/syncfabric/` (`hlc.go`, `crdt.go`, `board.go`, `merkle.go`, `envelope.go`, tests).
- **What changed:** remote sync state can only be merged after `Verifier.Accept` checks membership, an Ed25519 signature over a domain-separated, length-prefixed message (writer, topic, sequence, payload hash), a strictly increasing per-writer sequence and a 1 MiB cap; CRDT states have element, tag, tombstone, field and value caps; the HLC refuses remote times beyond the allowed drift.
- **Why it is secure now:** forged, altered, replayed or oversized deltas are refused before merge (CWE-345/347/294/400); ids are allow-listed (CWE-20/117); no secrets held or logged.
- **Verification:** `go test ./internal/syncfabric -count=1` pass (convergence fuzz, tamper/replay/membership cases); run archived in `HistoryTest/runs/2026-12-05_142901Z_gateway_7a50405`.

## 2026-12-05 — NEXUS-node restructure: engine lanes, engine routing, routing modes, automatic clusters
- **Type:** hardening (new opt-in routing features built fail closed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-117, CWE-345, CWE-400, CWE-770, CWE-79; NIST SP 800-53 AC-4, AC-6, SC-5, SI-10; SP 800-218 PW.1/PW.5/PW.8; OWASP ASVS V5.1; ADR-041, ADR-042
- **Severity:** none (no known vulnerability). `govulncheck -scan symbol ./...` (latest, Go 1.27.4) on `P2P-AI-Gateways/Go`: no vulnerabilities found, 2026-12-05. No new third-party dependency.
- **Affected:** gateway `engine_lanes.go`, `engine_routing.go`, `route_ladder.go`, `autocluster.go`, `nexus_fabric_config.go` (new), hooks in `core.go`, `node_attach.go`, `server.go`, `config.go`; Go node `engine_lanes.go` (new), `node.go`.
- **What changed:** node capabilities may carry an `engines` list; the gateway parses it with allow-listed kinds, an anchored feature-word pattern and caps (4 lanes, 16 features, 256 slots; floods fall back to the legacy derivation). Engine policies, routes and the heaviness classifier run after plan()'s trust, approval, requirement, licence and federation filters and can only reorder or narrow that set. Automatic clusters put trust class in the shard key, cap shards per key, merge with hysteresis and never move nodes with in-flight work. Header refusals never echo header text; no node-provided text is logged.
- **Why it is secure now:** lanes are claims that grant nothing (NIST AC-6, CWE-345); routing cannot cross trust levels or widen the planned set (AC-4); bounded input and state (CWE-20, CWE-400, CWE-770); no log or UI injection paths (CWE-117, CWE-79); everything off by default.
- **Verification:** `go test ./... -count=1` on `P2P-AI-Gateways/Go` and `P2P-AI-Nodes/Go` pass; new tests in `nexus_fabric_test.go` (hostile capability input, header injection strings, a 500-event shard trace) and `engine_lanes_test.go`. Archived HistoryTest runs are linked from the CHANGELOG entry of the same date.

## 2026-12-04 — Licence detection resolver: fail-closed ordered evidence, kept SPDX expression, additive catalog record
- **Type:** hardening
- **CVE / CWE / advisory:** none (no live CVE scan run in this session); CWE-20, CWE-116, CWE-170, CWE-200, CWE-400, CWE-770, CWE-863, CWE-345, CWE-532; NIST SP 800-53 CM-7, SI-10, AC-3, AC-6, AU-12, SP 800-218 PW.4/PW.5; OWASP ASVS V5.1/V5.3; ADR-046, brainstorm page 12 §2.2/§6.
- **Severity:** none (no known vulnerability; a fail-closed resolver plus additive operator-visible metadata). Live SCA not run (`govulncheck`, `osv-scanner`, `trivy` not executed here) — see Verification.
- **Affected:** new `P2P-AI-Gateways/Go/internal/licence/detect.go` (`Evidence`, `Detection`, `Detect`, `DetectOne`, `DetectSource`/`SourceUMD`/`SourceNexusComponent`/`SourceWeightMetadata`/`SourceNone`, `maxDetectInputBytes`=512, `maxDetectEvidence`=16); new `internal/licence/detect_test.go` (12 tests); `internal/gateway/models_catalog.go` (`CatalogModel.detectedLicence`, new `catalogueDetectionResolver`, additive `licence_detection` in `List`); `internal/gateway/models_catalog_test.go` (`TestModelCatalogDetectionRecord`); docs `CHANGELOG.md`, `features/licence-routing.md`, `MASTER-TODO.md`, this log.
- **What changed:** A model's declared licence is now resolved once, with the whole SPDX expression kept as evidence, to one of the 17 registry ids or `unknown` with the source (`umd` > `nexus-component` > `weight-metadata` > `none`) recorded. The resolver takes only typed evidence — it has no field for a raw `/api/show` "license" string, and `models_catalog.go` never reads one — and never maps an unrecognised, empty or oversized (>512 bytes) value to a permissive default. A multi-id expression (`Apache-2.0 OR MIT`) returns `ID: "unknown"` as the fail-closed single-id answer while `IDs` carries both resolved ids and `Declared` keeps the whole expression; routing still consumes the raw expression, so the record cannot widen or narrow a route. The catalog computes the record at load time and the admin view emits an additive `licence_detection` object next to the existing `licence` string; an empty declaration is `unknown`/`none` and an unrecognised one is already refused at load (`validateCatalogueLicence`).
- **Why it is secure now:** only the fixed 17-id registry can resolve; unknown-first-class (page 12 §2.2) and never permissive (CWE-20, CWE-116, NIST CM-7); typed-evidence-only input keeps unnormalised node text out of the routing trust boundary (CWE-200, page 12 §3.5, CWE-345); length/count bounds cap hostile input (CWE-770, CWE-400); source and evidence are recorded without secrets or prompt text (NIST AU-12, CWE-532); the detection record is additive and the routing gate is untouched, so there is no new bypass surface (CWE-863).
- **Verification:** `go vet ./internal/gateway ./internal/licence` clean; `go build ./...` clean; `go test ./internal/licence -count=1` pass (26 tests incl. the 12 `TestDetect*`); `go test ./internal/flow -count=1` pass; `go test ./internal/gateway -run 'TestModelCatalog|TestRoutingProfile|TestLicence|TestStepLicence' -count=1` pass (includes `TestModelCatalogDetectionRecord`, the new in-memory and admin-route record checks: single id, multi-id fail-closed id + full `IDs`, missing declaration → `unknown`/`none`, raw `licence` key untouched). No new third-party dependency added. Live SCA not run here: `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .` and `trivy fs --scanners vuln .` (repo root) on a tooled host before release.

## 2026-12-05 — D31: runtime licence manifest (gateway gate landed) + format-detection design retained
- **Type:** hardening (runtime routing gate code landed in Go gateway; format-detection / NEXUS per-component emission remains design work on the nexus-engine side)
- **CVE / CWE / advisory:** none (no live CVE scan run in this session); CWE-20, CWE-116, CWE-117, CWE-170, CWE-200, CWE-345, CWE-400, CWE-532, CWE-665, CWE-770, CWE-863, CWE-922; NIST SP 800-53 AC-3, AC-6, CM-7, SI-10, AU-2, AU-3, AU-12, SC-13, SC-28; SP 800-218 PW.4/PW.5, SP 800-57; OWASP ASVS V5.1/V5.3; ADR-046, ADR-047, brainstorm page 12 §2.5 D31 (P2P-AI) + nexus-engine `docs/ROADMAP_STATUS.md` item 7.
- **Severity:** none (no known vulnerability). No live SCA/CVE scan was run on this machine — see Verification.
- **Affected:** `P2P-AI-Gateways/Go/internal/licence/licence.go` (D31 runtime manifest gate), `P2P-AI-Gateways/Go/internal/licence/licence_test.go` (`TestRuntimeManifestConjunctionD31`), `docs/brainstorm/12-license-selection-and-routing.md` §2.5 (D31), web `P2P-AI-Web/TypeScript/src/lib/licence.ts` (mirror reconciled to the Go registry: 17 ids + sentinel), nexus-engine `docs/ROADMAP_STATUS.md` item 7.
- **What changed (code):** Added `LicencePoolDenied` outcome for the case where the base model/runtime artefact is acceptable but a required runtime manifest unit is not (distinct from model-level denial/conflict/unknown). `Candidate` gained `Manifest []ManifestUnit` (untrusted metadata, CWE-20). `ManifestUnit` carries bounded audit fields only (`ID`, `Declared`, `Source`, `Scope`; no prompt/secret content). `EvaluateLane` now applies a conjunction: when the base model routes, every manifest unit is evaluated against the same `Requirement`/`Accepted` set via `evaluateManifest`; the first non-routable unit fails closed as `licence_pool_denied`, and the refusal reason names only a scrubbed unit label/scope (CWE-532/CWE-117). Manifest evaluation is bounded by `maxLicenceEntries` (CWE-770). Refusal ranking is `licence_pool_denied > licence_conflict > licence_denied > licence_unknown` so an actionable policy refusal is not masked by an unknown. Empty manifest preserves pre-D31 behaviour.
- **What remains design (not landed here):** NEXUS-owned authoritative per-component licence emission across GGUF/safetensors/ONNX/PyTorch/Ollama manifests/blobs/`.nxm` composites/merged-adapter artefacts; aggregate AND-of-required-parts stamping for merges; end-to-end manifest population from NEXUS artefact records into gateway candidates; CI mirror sync-check.
- **Why it is secure now:** fail closed (unknown/contradictory/oversized/over-limit manifest ⇒ no route); no raw licence string trusted as an id (CWE-20/CWE-116); narrow-only + deny-by-default conjunction (CWE-269/CWE-863, NIST AC-3/AC-6); bounds prevent unbounded hostile-manifest work (CWE-400/CWE-770); audit/refusal labels scrubbed and content-free (CWE-117/CWE-532, NIST AU-2/AU-3/AU-12); the merge/component laundering path is blocked by the manifest conjunction (CWE-665). D29 evidence order/caller-narrow-only remains governing; D31 sits on top.
- **Verification:** `go build ./...` (P2P-AI-Gateways/Go) clean; `go vet ./internal/licence/ ./internal/gateway/ ./internal/flow/` clean; `go test ./internal/licence/ ./internal/gateway/ ./internal/flow/ -count=1` pass (includes `TestRuntimeManifestConjunctionD31`: routed empty/all-ok, unknown unit fail-closed, NC conflict, unaccepted known unit, merged restrictive component cannot be laundered, base refusal preserved, oversized manifest fails closed, pool-denial ranking). Not run: live gateway end-to-end with a real manifest producer (NEXUS side pending), frontend TS typecheck (no node_modules/tsc in this session; command: `npm run check` in `P2P-AI-Desktop/app` and `npx tsc --noEmit -p P2P-AI-Web/TypeScript/tsconfig.json`).
- **2026-12-05 follow-up (compile fix):** removed a duplicate `EvaluateLane` redeclaration that made `internal/licence` fail to build; restored the single-model base+manifest conjunction as `EvaluateLaneOne` (model evaluated first; manifest units only when the base routes; fail-closed on refusal, CWE-20/CWE-770/CWE-863, NIST AC-3/AC-6). `internal/gateway/server.go` now hard-refuses on `refused` and surfaces the scrubbed `licence_pool_denied` reason. Verification: `go vet ./internal/licence ./internal/gateway` clean; `go test ./... -count=1` (module `P2P-AI-Gateways/Go`) pass.
- **Not performed / outstanding:** no live CVE/SCA scan run (`govulncheck -scan symbol ./...`, `osv-scanner -r .`, `trivy fs --scanners vuln,secret,misconfig .` not executed here). The CI mirror sync-check `scripts/licence_mirror_sync_check.py` + `scripts/test_licence_mirror_sync_check.py` (wired into `.github/workflows/ci-cd.yml` `scripts` job) now diffs the three mirrors against the authoritative in-repo Go registry and fails closed on drift; the nexus JSON cross-check runs when the sibling repo is present and is mandatory only with `--require-nexus` (CI does not check out nexus-engine). **Exact commands for a tooled host:** `cd P2P-AI-Gateways/Go && govulncheck -scan symbol ./... && osv-scanner -r .` and `trivy fs --scanners vuln,secret,misconfig .` (repo root); `cd D:/Github/nexus-engine && cargo audit`; `npm audit --omit=dev` in the two frontends.

## 2026-12-04 — Routing profile: strict two-key schema with engine-lane ∩ licence-lane intersection
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-116, CWE-170, CWE-200, CWE-400, CWE-532, CWE-863; NIST SP 800-53 AC-3, AC-4, AC-6, CM-7, SI-10, AU-12, SP 800-218 PW.4/PW.5; OWASP ASVS V5.1, V5.3; ADR-045 decision 4, ADR-046, ADR-047, brainstorm page 12 §3.2/§4/§6
- **Severity:** none (no known vulnerability; new capability built fail-closed). No live SCA/CVE scan was run on this machine (`govulncheck`, `osv-scanner`, `trivy` not executed here); run the commands in §Security Notes below on a host with the toolchain to verify.
- **Affected:** new `P2P-AI-Gateways/Go/internal/gateway/routing_profile.go` (`RoutingProfile` strict two-key schema, `ParseRoutingProfile`, `ApplyProfileLane`, `errRoutingProfile`); `P2P-AI-Gateways/Go/internal/gateway/routing_profile_test.go` (5 tests); `P2P-AI-Gateways/Go/internal/flow/schema.go` (`ParseLicenceBlock` shared validator + `encoding/json` import); `P2P-AI-Gateways/Go/internal/gateway/agent_runs_exec.go` (`completeOnceEngine` intersects engine preference with the recorded licence outcome via `ApplyProfileLane`); docs `features/licence-routing.md`, `MASTER-TODO.md`, `CHANGELOG.md`, this log.
- **What changed:** A `routing_profile` document is now a strict JSON object with only `routing_profile` (version 0, omitted allowed) and `licence` (the five fixed keys `required`, `accepted`, `unknown`, `deny_use`, `on_unresolved`, all optional, page 12 §3.2). Control bytes are rejected before JSON decode; unknown top-level keys, a non-zero version, unknown licence keys/ids/flags/uses/enums, or a wrong type are hard errors (the studio UI is the only producer). The licence block is validated by `flow.ParseLicenceBlock`, the same validator the flow-file `licence` key uses, so the two producers cannot drift. At route time `completeOnceEngine` applies the engine lane (`p2p.model_engine` "nexus-proxy"/"ollama") through `ApplyProfileLane`: a node must pass the licence filter (already applied by `plan()`) AND the engine lane; when the intersection is empty and a licence refusal is recorded, the licence (policy) outcome is surfaced instead of a generic capacity miss. An empty lane / nil licence is a no-op (caller that does not set it behaves exactly as today).
- **Why it is secure now:** the fixed key set + registry allow-lists mean an unrecognised licence/flag/use is refused, never mapped to a permissive default (CWE-20, CWE-116). The engine+licence intersection is fail-closed and records the policy answer, not a node name or prompt text (CWE-863, NIST AC-3/AC-6, CWE-200, CWE-532, AU-12). The control-byte / key-count bounds cap hostile input before decode (CWE-170, CWE-400). The shared validator keeps schema drift from creating a second, weaker parse path (NIST CM-7, SSDF PW.4).
- **Verification:** `go test ./internal/flow ./internal/licence -count=1` pass; `go test ./internal/gateway -run TestRoutingProfile -count=1` pass (5 tests: strict keys, licence-block fixed keys, valid blocks, unknown-id refused, lane/licence intersection + refusal precedence, profile/flow validator agreement); `go vet ./internal/gateway ./internal/flow` clean; `go build ./...` clean (linux/amd64 dev host, Go per go.mod). No new third-party dependency added. Not run here: `govulncheck -scan symbol ./...`, `osv-scanner -r .`, `trivy fs --scanners vuln .` (tools not installed in this session) — operator must run these on a tooled host before release.

## 2026-12-04 — Flow file `licence` block: fixed-key, registry-validated schema with narrow-only policy
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-15, CWE-20, CWE-79, CWE-863, CWE-116; NIST SP 800-53 AC-3, AC-4, AC-6, CM-7, AU-12, SP 800-218 PS.3; OWASP ASVS V5.1, V5.3; MITRE CWE-15, CWE-20
- **Severity:** none (new capability; no live CVE scan was run on this machine — see `docs/commands/govulncheck.md` and the CHANGELOG entry for the exact commands to run a live scan on the host that has the toolchain available).
- **Affected:** `P2P-AI-Gateways/Go/internal/flow/schema.go` (new `Licence *LicenceSettings` field on `Flow`, `LicenceSettings` struct, `LicenceAsk`/`LicenceStop`/`LicenceAllowThisRequest` constants, `parseLicence` function, `"licence"` added to `topKeys`, wired into `fromTree` after the `windows` block), `P2P-AI-Gateways/Go/internal/flow/policy.go` (new `Licence *LicenceSettings` field on `Policy`, `"licence"` added to the `src` key list, `applyPolicy` narrow-only licence branch and default-fill, `Resolve` key-by-key licence merge), `P2P-AI-Gateways/Go/internal/flow/presets.go` (`Flow.CloneLicenceSettings()` added and wired into `Clone()`), `P2P-AI-Gateways/Go/internal/licence/licence.go` (new `Flags()` and `Uses()` accessors), `P2P-AI-Gateways/Go/internal/flow/licence_test.go` (new: parse matrix, narrow-only matrix, round-trip matrix).
- **What changed:** A flow file may now carry a `licence` mapping with the fixed keys `required`, `accepted`, `unknown`, `deny_use` and `on_unresolved`. `required` values must be one of the 11 registry flags; `accepted` entries must each resolve against the 17-id registry (or be a valid SPDX expression whose ids all resolve); `unknown` and `on_unresolved` are restricted to `ask`, `stop`, `allow-this-request`; `deny_use` entries must be one of `train`, `redistribute`, `copy-outputs`. Any other value or key is a `flow_invalid` at parse time, not a runtime surprise. `Policy.Licence` is the owner's ceiling: a flow's `required` and `accepted` lists must be subsets of the ceiling's; its `unknown`/`on_unresolved` value must not be more permissive than the ceiling's; its `deny_use` must be a superset of the ceiling's. A nil ceiling means the owner set no limit and the flow's block stands unchallenged. Fields the flow left empty are filled from the ceiling; the filled values are the ceiling's own, so the fill can never widen the flow.
- **Why it is secure now:** the key set is fixed and every value is enumerated or bounded, so a flow file cannot introduce a licence vocabulary it was not given (CWE-20, CWE-15). The accepted-set check uses the runtime resolver (`licence.ParseExpression`), so what validates at parse time is exactly what evaluates at route time; an unrecognised id cannot hide behind a recognised one in the same expression (CWE-863, CWE-116). The narrow-only rule means a flow file — which a project member can edit — can never widen the owner's accepted set or loosen the owner's unknown licence policy; it can only narrow or inherit, so the person's ceiling is the ceiling (NIST AC-3, AC-6, CWE-15). The default-fill step copies only the owner's own values, so a flow that names nothing cannot end up wider than the owner's setting.
- **Verification:** `go build ./...` clean; `go vet ./internal/flow/ ./internal/licence/` clean; `go test ./internal/flow/ -count=1` all pass (including `TestLicenceBlockParse`, `TestLicencePolicyNarrow`, `TestLicenceBlockRoundTrip`); `go test ./internal/licence/ -count=1` all pass (14 tests including `TestFlagHelpers`). No live SCA/CVE scan was run on this machine (`govulncheck`, `osv-scanner` and `trivy` are not installed); run `govulncheck -scan symbol ./...` on a host with Go 1.27.4 and the toolchain to verify the gateway module has no new CVEs. No new Go module dependency was introduced by this change.

## 2026-12-04 — Desktop app: install Ollama through its pinned release installers (hash before execution, fixed program, no shell)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-78, CWE-88, CWE-209, CWE-319, CWE-377, CWE-400, CWE-459, CWE-494, CWE-532, CWE-918; NIST SP 800-218 PS.3, SP 800-53 AC-4/AC-6/CM-7/SI-10/SC-8/SC-10/AU-12, SLSA, OWASP ASVS V5.1/V5.3, STIG APSC-DV-002540
- **Severity:** none (no known vulnerability; new capability built with fail-closed verification). The only attacker-visible path is a swapped or tampered installer, which the SHA-256 check refuses before the file is created.
- **Affected:** new `P2P-AI-Desktop/core/src/ollama.rs` (lock, download, verify, run, status), `core/src/lib.rs` (module), `core/tests/ollama.rs`, `P2P-AI-Desktop/app/src/pages/Setup.tsx` (Ollama panel, install behind a confirmation card), `P2P-AI-Desktop/app/src/ipc.ts` (`checkHost` wrapper), `P2P-AI-Desktop/app/src-tauri/src/main.rs` (`ollama_status`, `ollama_install` commands, registered in `generate_handler!`), `docs/features/desktop-ollama-install.md`, `docs/files/ollama-installer-lock.md`, `docs/CHANGELOG.md`, `docs/README.md`.
- **What changed:** The app gains a way to install Ollama on the volunteer's own computer through Ollama's own release installers (Windows `install.ps1`, Linux `install.sh`, pinned 0.40.21) instead of only checking for an existing one. The lock is compiled in; the Tauri commands take no input from the webview, so the webview cannot name a URL, path or argument. The download is HTTPS-only with no proxy and at most 3 redirects, the body is read through a 4 MiB cap and a 120 s timeout, and the SHA-256 of the exact bytes is compared with the pinned value **before** the file is created (`create_new`, `0600` in a unique temp folder). On a mismatch the folder is removed and nothing is kept. Execution is a fixed program with a fixed argument list and the installer's own temp path as the only value; stdin is closed so a prompt cannot hang the app. Windows is per-user Inno Setup (no elevation); Linux uses `pkexec` so the OS's own polkit prompt is the only place a credential can appear. After the installer returns the app polls the loopback `/api/version` for 15 s and reports a plain sentence. macOS and other systems get the fixed official download page as a link, not an install. The app reads Ollama's answer only on `127.0.0.1:11434` (via `host::ollama_version`, which is capped and loopback-only). Errors name what failed and the exit code; the installer's last three lines are control-character-filtered (no log injection) and capped. `checkHost` was added to the IPC surface so the Setup page shows the Docker/engine/Ollama line from the same source as the header.
- **Why it is secure now:** a person without access to the app's Rust code cannot redirect the download (no input reaches the URL), cannot run a different installer (fixed program and args, lock-compiled), and cannot get an unverified executable executed (hash checked before creation, temp folder removed on every path). A compromised mirror or a renamed asset fails closed. This satisfies ASVS V5.1/V5.3, NIST AC-4 (deny by default), AC-6 (least privilege, elevation only via the OS), SI-10 (input validation), SC-8 (encryption in transit), SC-10 (exclusion/limitation of harmful functions via the cap and timeout), AU-12 (safe, non-injectable diagnostics), and SSDF PS.3 (verified/attested dependencies via the pinned hash). It does not claim the Ollama release itself is verified beyond what the publisher signs: the app checks that the installer bytes are the published bytes.
- **Verification:** `cargo test` in `P2P-AI-Desktop/core`: 156 passed, 0 failed, 13 ignored (new `ollama` integration tests 7/7: lock shape, field constraints, duplicate/unknown names, bad hashes, http vs https, IP host refusal, CRLF, OS lookup, exact digest, and the real `LOCK` parsing); `cargo build --release` clean. `npm run check` (tsc --noEmit) clean; `npm run build` succeeds; `npm test` 25/25. Not performed: a real download/install on Windows or Linux (no Ollama installer is executed in this change, and the PC's Ollama is pre-existing); no live SCA/CVE scan was run on this machine (see the Security Notes in the CHANGELOG entry and the commands there). The `%LOCALAPPDATA%\Ollama\upgraded` marker that `install.ps1` writes is not read by the app (no behaviour depends on it); a follow-up could report it as "installed by P2P-AI" without re-hashing.

## 2026-12-04 — Go 1.27.4 toolchain pin for the Go node (GO-2026-6859 fixed)
- **Type:** patch
- **CVE / CWE / advisory:** GO-2026-6859 (net/http MaxBytesReader header race; standard library, fixed in go1.27.4). CWE-1104; NIST CM-6.0, PV.2.
- **Severity:** the advisory is rated high by its type (a crash reachable only if the caller feeds a hostile request into `MaxBytesReader`); it is closed here by pinning the toolchain, not by changing application code.
- **Affected:** `P2P-AI-Nodes/Go/go.mod` (adds `toolchain go1.27.4`), `P2P-AI-Nodes/Go/go.sum` (no change). The gateway already carried `toolchain go1.27.4` since the 2026-11-17 hardening; the node did not.
- **What changed:** the node's module now pins the 1.27.4 toolchain so `go test`, `go build`, `go vet` and `govulncheck` run on the fixed standard library. The build needed no source change and the toolchain is already in the module cache, so the pin is offline-reproducible on this machine. No dependency was added or removed.
- **Why it is secure now:** every scan and test of the node runs against net/http 1.27.4, so GO-2026-6859 can no longer be reported or triggered (CM-6.0); the pin is explicit in the build inputs rather than relying on the operator's installed Go (PV.2); and a future toolchain bump keeps the same explicit form (NIST CM-3).
- **Dependency check:** no new or removed dependency; `go.mod`/`go.sum` changed only by the toolchain line. `govulncheck -scan symbol ./...` on go1.27.4: `No vulnerabilities found` (was GO-2026-6859 on go1.27.3).
- **Verification:** `GOTOOLCHAIN=go1.27.4 go build ./...` and `go vet ./...` clean; `GOTOOLCHAIN=go1.27.4 go test ./internal/...` all 8 packages pass; `govulncheck -scan symbol ./...` clean (exit 0, no output). The 148 failures + 20 errors seen in `python3 -I -m unittest discover -s scripts` are identical on clean `main` (same 603 tests, same counts), so this change introduces no test regression.

## 2026-12-03 — Pass 4: Gateway tool loops on NEXUS nodes (`ADR-038 Phase E2`) bounds, trust invariance, and least disclosure

## 2026-12-04 — Pass 10: model licenses were invisible to routing (ADR-056, proposed)
- **Type:** design review (compliance and information-flow gap found in review; no code path changed in the gateway)
- **CVE / CWE / advisory:** none. CWE-494, CWE-807, CWE-639, CWE-636, CWE-20, CWE-674, CWE-400, CWE-1333, CWE-59; NIST AC-4, SC-24, PT-2
- **Severity:** low (compliance; KEV no).
  - The catalog and the routing plan carry no license information.
  - Requests can reach non-commercial models: the shipped candidates `qwen2.5:3b` and `qwen2.5-coder:3b` are under Qwen Research (finding L-F1).
  - Requests can reach models whose license forbids hosted serving (MNPL), and side models (summary, embedding, autopilot assist) that the user never picked.
- **Affected:** Go gateway `models_catalog.go`, `server.go` `plan()`, `config.go` side models; `deploy/ollama-models.json`; `P2P-AI-Web/TypeScript/src/lib/seed.ts`.
- **What changed:** design only, plus a reference script.
  - ADR-056 specifies license facts pinned to the catalog digest (CWE-494). A node's claim may only narrow them (CWE-807).
  - The request policy is narrow-only: key ∩ project ∩ request (CWE-639, NIST AC-4).
  - `UNKNOWN` is refused by default (CWE-636, SC-24). Every routing stage uses filtered lists.
  - SPDX parsing is bounded (CWE-20, CWE-674).
  - Error text is built only from allow-listed names (CWE-117).
  - `scripts/license_policy.py` detects project licenses from top-level files only. It refuses symlinks (CWE-59), caps each file at 256 KiB (CWE-400) and parses linearly (CWE-1333). Only the SPDX id is sent (NIST PT-2).
- **Why it is secure now:** it is not yet. The gateway still routes without license checks until ADR-056 P1/P2 are built. This entry records the gap and the reviewed design.
- **Verification:** `HistoryTest/runs/2026-12-04_032953Z_license-policy_3a0bcdd` (25 tests). The mutation check removed the `NO_HOST` floor, the symlink refusal, the ambiguity margin, the bigram term and the SPDX `OR` rule; each mutant failed the tests.

## 2026-12-04 — Pass 9: cancelled jobs held the GPU through prefill; node event size bound (ADR-055)
- **Type:** hardening (resource exhaustion found in review, audit finding A9; no exploit known)
- **CVE / CWE / advisory:** none. CWE-400, CWE-770, CWE-354; NIST SC-5, SI-7
- **Severity:** low.
  - A gateway (or a client that cancels) could keep a volunteer's GPU busy for a whole long prefill after the job was cancelled. The slot was already counted as free.
  - A lowered `GATEWAY_MAX_BODY_BYTES` could fail jobs.
  - KEV no.
- **Affected:** Go node `internal/node/{executor.go,executor_sender.go,ollama.go,nexus_backend.go}`; Go gateway `internal/gateway/node_attach.go`.
- **What changed:**
  - Each job owns a context. `cancel_job` and shutdown cancel it, which closes the backend HTTP request at once, also before the first chunk (CWE-400). Before, a cancelled 32k prompt kept an RTX 3060 busy for about 50 s.
  - Token events come from one sender per job. They are bounded at 512 tokens and 16 KiB of JSON-encoded text, using an upper bound that counts 6 bytes for any byte that might be escaped (CWE-770).
  - Ordering is kept: one event in flight per job, with ordered retries. The completed event's `result_sha256` and `token_events` still prove completeness (CWE-354, SI-7).
  - The sender goroutine ends on every path (`finish` or `abort`).
  - The gateway reads `/v1/node/events` with a fixed bound of `max(GATEWAY_MAX_BODY_BYTES, 64 KiB)`, and only after session authentication. An unauthenticated caller still gets 401 before any read.
- **Why it is secure now:** cancellation frees the backend in about one scheduler tick, and every new buffer and read has a fixed bound that an authenticated node cannot raise.
- **Verification:**
  - Archived runs: `HistoryTest/runs/2026-12-04_010415Z_node-go_fea64e6`, `2026-12-04_010511Z_gateway-go_fea64e6`.
  - Tests: `TestCancelReachesPrefill` (fails with `context.Background()`), `TestBatchBoundCountsEncodedBytes` (fails with a raw-byte bound), `TestNodeEventBodyFloor` (fails with a 1 KiB floor).
  - The race-detector subset is clean.

## 2026-12-04 — Pass 8: NEXUS Engine integration hardening (ADR-054)
- **Type:** hardening (no vulnerability found)
- **CVE / CWE / advisory:** none. CWE-20, CWE-345, CWE-400, CWE-636, CWE-770, CWE-117; NIST SC-5, AC-6, SA-11
- **Severity:** low (correctness and resource use); KEV no
- **Affected:** Go node `internal/node/{nexus_backend.go,httpc.go,config.go,executor.go,node.go}`; Go gateway `internal/gateway/{node_model_engine.go,node_attach.go,server.go,metrics.go,core.go}`; `deploy/node-native-entrypoint.sh`
- **What changed:**
  - The node admits a Nexus call only within the proxy's limits and its own in-flight count; the slot is released exactly once on every path, including a body closed twice (CWE-400, CWE-770).
  - The token ledger is read only from the proxy's response headers; any `nexus_tokens` field inside a backend chunk is deleted, so a model's output cannot forge it. Node and gateway both accept only whole numbers 0–10^9 with saved ≤ original (CWE-20, CWE-345). The gateway counts it under its own cluster label with the series cap of the latency metrics, and never forwards it to clients (CWE-770, least disclosure).
  - Handshake feature names are allow-listed again on the gateway (at most 32, `[a-z0-9][a-z0-9_.-]{0,63}`; one bad entry drops the whole list) before the admin page shows them (CWE-117, CWE-79).
  - The routing use of `features` can only remove a node from tool requests, never widen what a node may do (AC-6); an explicit `nexus-proxy` request with no tool-safe node fails closed (CWE-636).
  - `P2P_NODE_NEXUS_MAX_TOKENS` is checked as digits without a leading zero and then by range before it is written into the JSON config (CWE-20, CWE-116).
  - A drift check between the repositories reads source text only, never executes it, and keeps paths inside their root (CWE-94, CWE-22).
- **Why it is secure now:** every new input (headers, handshake fields, environment) has an allow-listed shape and a bound, and every new routing effect is subtractive.
- **Verification:** `HistoryTest/runs/2026-12-04_002149Z_node-go_87674d6`, `2026-12-04_002249Z_gateway-go_87674d6`, `2026-12-04_002529Z_nexus-contract_87674d6`, `2026-12-04_002543Z_entrypoint_3ec25b6`. The busy-handshake, forged-ledger, tool-routing, caps-refresh and 501 tests fail against the code without their fix (checked by reverting locally).

## 2026-12-03 — Pass 7: rendezvous connect budget flushed by a source flood; IPv6 counted per address (P7-S3)
- **Type:** security fix (hardening)
- **CVE / CWE / advisory:** none (found in review). CWE-770, CWE-799; NIST SC-5
- **Severity:** low. `/v1/reach/*` is opt-in, and every request still passes the per-source limiter first. KEV no
- **Affected:** `decentralized/directory/src/{rendezvous.ts,server.ts,client_ip.ts}` (the master registry copy too)
- **What changed:**
  - `allowConnect` cleared its whole map at 10,000 sources. One client with many addresses could reset every connect budget at once.
  - Every per-source count (limiter, per-source record cap, connect budget) treated each IPv6 address as its own source. One IPv6 /64, which is what one subscriber or VPS usually gets, has 2^64 addresses.
  - The connect map now drops idle sources first and then the least recently used one. It never clears.
  - New `rateKey()` counts an IPv6 /64 as one source. The rendezvous' own-address check still uses the full address.
- **Why it is secure now:** a flood can no longer reset other clients' budgets, and memory stays bounded at 10,000 sources (CWE-770). One IPv6 client gets one budget, not 2^64.
- **Verification:** `npm test` in `decentralized/directory`: 24/24. The new connect-budget test fails against the old `clear()` code (checked by reverting it locally) and passes now. Archived: [HistoryTest/runs/2026-12-03_233011Z_directory_df710fd](../HistoryTest/runs/2026-12-03_233011Z_directory_df710fd/RUN.md).

## 2026-12-03 — Pass 7: discovery directory believed a client-chosen X-Forwarded-For (P7-S1)
- **Type:** security fix
- **CVE / CWE / advisory:** none (found in review). CWE-348 (use of less trusted source), CWE-290, CWE-406, CWE-770
- **Severity:** medium when `DIRECTORY_TRUST_PROXY=1` (default 0, so default installs were not affected); KEV no
- **Affected:** `decentralized/directory/src/server.ts`, `src/main.ts`; the same code in the private master repository's master registry (copied from here)
- **What changed:**
  - With `DIRECTORY_TRUST_PROXY=1` the directory took the **leftmost** `X-Forwarded-For` entry from **any** peer. Cloudflare and most proxies append to a header the client already sent, so that entry is chosen by the client.
  - A client could then:
    - skip the per-source rate limit;
    - cycle 10,000 invented addresses to make the limiter's map clear itself, resetting everyone's limit;
    - dodge the per-source record cap;
    - name a victim as its own reach-rendezvous candidate (steering hole-punch packets, CWE-406).
  - New `src/client_ip.ts` ports the Go gateway's `client_ip.go`:
    - forwarded addresses are believed only from `DIRECTORY_TRUSTED_PROXIES` (no `/0`, at most 32);
    - `X-Forwarded-For` is read right to left, or `cf-connecting-ip` / `x-real-ip` are used via `DIRECTORY_CLIENT_IP_HEADER`;
    - malformed or oversized headers fall back to the peer.
  - `DIRECTORY_TRUST_PROXY=1` without trusted proxies now stops start-up.
  - The limiter drops its oldest key when full instead of clearing all keys.
- **Why it is secure now:** a client can no longer choose the address its limits are counted against (CWE-348, OWASP ASVS V14). The hub and the directory use one rule. Default-off behaviour is unchanged.
- **Verification:** `npm test` in `decentralized/directory`: 24/24 (after P7-S3), including the new `tests/client_ip.test.ts`. Master registry copy: 34/34. Archived: [HistoryTest/runs/2026-12-03_233011Z_directory_df710fd](../HistoryTest/runs/2026-12-03_233011Z_directory_df710fd/RUN.md).

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-400, CWE-522, CWE-532, CWE-636, CWE-798, CWE-918
- **Severity:** none (new Phase E2 capabilities built with fail-closed controls)
- **Affected:** `P2P-AI-Nodes/Go/internal/node/executor.go`, `P2P-AI-Gateways/Go/internal/gateway/{node_attach.go,server.go,agent_runs.go,agent_runs_api.go,agent_runs_exec.go,chat_tools.go,nexus_tool_loop_test.go}`, `scripts/measure_nexus_tool_savings.py`, `docs/features/nexus-tool-loop.md`
- **What changed:** Forwarded `prompt_eval_count` from nodes strictly validated as whole integers in `[0, 1e9]` (`executor.go`) and `[1, 1e9]` (`node_attach.go`, `CWE-20`); allow-listed `model_engine` (`"any"`, `"nexus-proxy"`, `"ollama"`, `400 invalid_request` on any other value); enforced `filterNodesByEngine` and `preferNexusInCluster` strictly **after** `g.plan(..., need)` (`NIST AC-4`) and origin checks so untrusted `nexus-proxy` nodes can never serve higher-trust runs (`CWE-636`); kept write-tool `pending_approval` confirmation invariant (`NIST AC-3`, `OWASP LLM06`); exposed only engine kind (`"nexus-proxy"`, `"ollama"`, `"mixed"`) as `served_model_engine`, never node names (`CWE-200`); and built `scripts/measure_nexus_tool_savings.py` with loopback-only URL validation (`CWE-918`), no redirects (`CWE-522`), 16 MiB cap (`CWE-400`), temp token cleanup, and zero printed secrets/paths (`CWE-532`/`CWE-798`).
- **Why it is secure now:** Tool-loop optimization cannot bypass trust boundaries, origin rules, or write-tool approvals, hostile backend token numbers fall back cleanly to gateway estimates, and node identity stays hidden from API callers.
- **Verification:** Archived Windows PC runs `2026-12-03_091854Z_gateway-go_960f50e` (`5/5` gateway packages PASS, incl. `TestChatChunkPromptEvalCountBounds` & `TestNexusToolLoop*`), `2026-12-03_092239Z_node-go_960f50e` (node E2 timings & nexus tests PASS), and `2026-12-03_092240Z_nexus-tool-savings_960f50e` (real Ollama + `nexus-proxy --profile p2p-ai` PASS).

## 2026-12-02 — Pass 3 Windows Go gateway/node archived verification and roadmap reconciliation
- **Type:** verification & documentation reconciliation
- **CVE / CWE / advisory:** none; CWE-200, CWE-532, CWE-693
- **Severity:** none (no production code or security boundary changes)
- **Affected:** `NEXT_TODO.md`, `docs/MASTER-TODO.md`, `P2P-AI-Distributed/CPP/docs/ROADMAP.md`, `site/content/roadmap/milestones-and-m-variants.page`, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`, `HistoryTest/runs/2026-12-02_204606Z_node-go_38466eb`
- **What changed:** Ran and archived Windows Go unit test suites with `--redact $env:COMPUTERNAME` and reconciled legacy `NEXT_TODO.md` / `MASTER-TODO.md` / `CPP/docs/ROADMAP.md` items against `ADR-025`, `ADR-027`, `ADR-031`, `ADR-034`, `ADR-038`, and `ADR-039`.
- **Why it is secure now:** Go gateway internal security, accounts, contextpool, flow, and upload controls passed `5/5` packages (`2026-12-02_204138Z_gateway_38466eb`). In `2026-12-02_204606Z_node-go_38466eb`, `6/8` Go node packages passed while 5 Windows AppContainer isolation tests (`TestToolHostAppContainerRequired`, `TestToolHostAutoRefusalNoFallback`, `TestGatewayProbeOSCommand`, `TestGatewayOSToolScripts`, `TestJobEnvironmentIsTheRunners/confined=true`) exited `0xC0000142` (`STATUS_DLL_INIT_FAILED`) because AppContainer child processes cannot initialize desktop/window-station DLLs from a non-interactive nested subshell; the isolation boundary failed closed rather than falling back silently, and interactive desktop verification remains archived at `2026-12-02_033436Z_node-go_3452118`. All newly archived runs passed `history_test.py verify --base origin/main` secret & hash-chain checks.
- **Verification:** `python scripts/history_test.py verify --base origin/main` (all `2026-12-02` runs `ok`; only pre-existing Nov 16–17 `ui-smoke-shots` missing-artifact notices), `node site/tools/build.mjs && node site/tools/check.mjs` (`0` problems).

## 2026-12-02 — Public site Pass 2 (`site/`) expandable TestHistory redaction, multi-service loopback example, and 8 new Three.js scenes
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-79, CWE-200, CWE-522, CWE-532, CWE-918, CWE-829, CWE-400
- **Severity:** none (preventive controls built into Pass-2 static site additions)
- **Affected:** `site/assets/lab/boot.js`, `site/assets/lab/scenes/*.js`, `site/assets/lab/scenes-gemini/*.js`, `site/assets/history-explorer.js`, `site/tools/lib/{test-history.mjs,roadmap.mjs}`, `site/examples/apps/accounts-and-federation/`
- **What changed:** extended `boot.js` allow-listed scene sets (`CLAUDE_SCENES` & `GEMINI_SCENES`) to 10 topics (20 scenes) with zero dynamic arbitrary module imports (`CWE-829`), added inline `<details class="fold">` run-detail cards in `history-explorer.js` built exclusively with `document.createElement` + `textContent` (zero `innerHTML`, zero inline styles — `CWE-79`) over strictly `scrubText()`-redacted `assets/history-runs.json` (`CWE-200`/`CWE-532`), and enforced strict loopback regex (`/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/`) plus memory-only admin/bearer keys across all three service inputs (`:8080`, `:8081`, `:8082`) in `site/examples/apps/accounts-and-federation/` (`CWE-918`/`CWE-522`).
- **Why it is secure now:** preserves strict CSP (`script-src 'self'; style-src 'self'`), eliminates DOM XSS and non-loopback SSRF in the expanded multi-service web example, and verifies zero leaked local paths/IPs/tokens across all 1,546 expanded `HistoryTest` run cards.
- **Verification:** `node site/tools/build.mjs` (436 pages, 210 diagrams), `node site/tools/check.mjs` (888 files, 439 pages, 63,296 internal links: 0 problems across CSP, DOM-sink, link, anchor, and privacy-scrubber checks), plus headless Chrome smoke testing across all new Lab scenes, expandable `TestHistory` cards, Benchmarks, Roadmap, and standalone web apps.

## 2026-12-02 — Public static documentation website (`site/`) CSP, loopback isolation, and publication redaction
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-79, CWE-200, CWE-522, CWE-532, CWE-918, CWE-22, CWE-400
- **Severity:** none (new public static documentation surface; security controls enforced at build and verification time)
- **Affected:** `site/vercel.json`, `site/tools/check.mjs`, `site/tools/lib/scrub.mjs`, `site/tools/lib/docs.mjs`, `site/tools/lib/envscan.mjs`, `site/assets/live.js`, `site/assets/lab/boot.js`, `site/assets/history-explorer.js`, `site/examples/apps/{p2p-web-chat,peer-mesh-console}/`
- **What changed:** published the static P2P-AI documentation website with strict `vercel.json` headers (`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`), vendored Three.js r187 (zero third-party origins), strict allow-list in `docs.mjs` explicitly denying `docs/SECURITY-LOG.md`, `P2P-AI-Distributed/CPP/docs/SECURITY-LOG.md`, `docs/history/`, and `DOCUMENTATION.md`, mandatory `scrubText()` redaction across all rendered docs/benchmarks/HistoryTest metadata, env-var name-only scanning, loopback-only origin allow-listing (`/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/`) with memory-only API keys in `live.js` and example apps, and zero `innerHTML`/inline scripts/inline styles enforced by `site/tools/check.mjs`.
- **Why it is secure now:** prevents stored/DOM XSS (OWASP ASVS V5.3, CWE-79), blocks browser SSRF against non-loopback targets (NIST SC-7, CWE-918), prevents leaking internal security logs, workstation paths, private IPs, or secrets into the public site (NIST AC-3/SI-12, CWE-200/CWE-532), and bounds client rendering (CWE-400).
- **Verification:** `node site/tools/build.mjs` (425 pages, 204 diagrams), `node site/tools/check.mjs` (854 files, 427 pages, 62,621 internal links: 0 problems across CSP, DOM-sink, link, anchor, and privacy-scrubber checks), plus 10-page headless Chrome smoke test against `site/tools/serve.mjs` verifying 0 JS/CSP/404 errors.

## 2026-12-02 — Join files and an exact relay list for extra gateways (ADR-039 M1c)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-93, CWE-522, CWE-532, CWE-918, CWE-770
- **Severity:** none (new EXPERIMENTAL feature; controls built in before release)
- **Affected:** `deploy/volunteer/setup.sh` (`--also-join`, `--upstream-mode`, `--help-dev-orchestrators`),
  `deploy/volunteer/compose.upstreams.yml`, `deploy/node-native-entrypoint.sh`, Go node `cmd/p2pnode` (`--join-check`),
  `internal/node/joinfile.go`, `internal/node/upstreams.go` (`upstreams_file`), `deploy/volunteer/options.json`
- **What changed:** a gateway's join file is untrusted: `p2pnode --join-check` reads it on stdin in a container with no
  network, no capabilities and a read-only root, with the same rules as the desktop app's join reader (64 KiB, unknown
  fields refused, https only, 1-4 pins, a CA must be one certificate, at most 30 days valid, not expired), and errors
  name the field, never its value. Setup re-checks every printed line with its own patterns and refuses an unexpected
  line. The token goes only into `secrets/upstream_token_N`. The gateway relay's list is exactly the main gateway plus
  the extra ones; loopback, link-local, NAT names and (without `--gateway-on-lan`) private addresses are refused, as is
  the same gateway twice. `upstreams_file` is parsed strictly (64 KiB, one array, unknown keys refused). Dev-Orchestrator
  help stays off unless chosen.
- **Why it is secure now:** input validation at both trust boundaries (OWASP ASVS V5.1, CWE-20, CWE-93); secrets in
  files, never in logs or `.env` (CWE-522, CWE-532, NIST IA-5); egress limited to listed gateways (NIST SC-7, AC-4,
  CWE-918); one job cap for all gateways (CWE-770); opt-in features off by default (NIST CM-7).
- **Verification:** `go test ./internal/node -run 'Join|UpstreamsFile'`, `scripts/test_volunteer_upstreams.py` (7, incl.
  14 refusals and a check that the token never reaches stdout, stderr, `.env` or `upstreams.json`),
  `scripts/test_node_entrypoint.py`, `docker compose config` of a generated stack:
  `HistoryTest/runs/2026-12-02_010720Z_node-go_f0550e1`, `HistoryTest/runs/2026-12-02_010831Z_volunteer_f0550e1`,
  `HistoryTest/runs/2026-12-02_010902Z_volunteer_f0550e1` (all pass).

## 2026-12-02 — Upstreams kept apart in a node serving several gateways (ADR-039 M1b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-22, CWE-20, CWE-359, CWE-636, CWE-770
- **Severity:** none (new feature; isolation built in before release)
- **Affected:** Go node `internal/node/upstreams.go`, `executor.go`, `node.go`, `embed.go`, `config.go`, `scheduler.go`
- **What changed:** each extra upstream verifies commands with its own gateway key, is pinned on its own and by default
  uses its own node key; executor keys carry the upstream name and job ids with control characters are refused, so one
  upstream cannot read events of, cancel or block another's job; events of an unknown upstream are dropped, never
  sent to the main gateway; work copies of extra upstreams live outside the main root (found in review: a folder
  inside it could be named as a workspace id or pruned by the main gateway); sandbox, web and compose runners are not
  offered to extra upstreams; Dev-Orchestrator entries need `help_dev_orchestrators`; a gateway listed twice is
  refused; the standby model-load guard also covers a running main job.
- **Why it is secure now:** information flow between upstreams is limited to the shared slot count (NIST AC-4, SC-4);
  secondary upstreams get least privilege (AC-6); configuration fails closed (SI-10).
- **Verification:** cloud `go test ./internal/node` M1b tests with `-race -count=3`, full `go test ./...`, `go vet`;
  HistoryTest runs linked in the PR.

## 2026-12-01 — Shared job cap and bounded queues for several upstreams (ADR-039 M1a)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770, CWE-20, CWE-362
- **Severity:** none (preventive; no upstream other than the main gateway exists yet)
- **Affected:** Go node `internal/node/scheduler.go`, `executor.go`, `node.go`, `config.go`
- **What changed:** every upstream shares one `max_concurrent_jobs` cap; queues are bounded (0-16 jobs, 1-300 s wait);
  main-first keeps `reserve_for_main` slots for the main gateway and refuses standby model loads while main is busy;
  unknown upstream names are refused; all new config keys are allow-listed and range-checked at start; queued jobs
  expire with `unavailable` on shutdown.
- **Why it is secure now:** adding upstreams cannot raise the node's load or let a secondary upstream starve or evict the
  main one (NIST SC-5, AC-6; CWE-400, CWE-770); bad config fails closed (NIST SI-10).
- **Verification:** `go test ./internal/node -run 'Sched|ValidateUpstream' -race -count=3` pass, full `go test ./...`
  and `go vet ./...` pass (cloud, 2026-12-01); HistoryTest run linked in the PR. PC local-ci 4/4 (test-all after one re-run; the first try hit a go vet toolchain panic).

## 2026-12-02 — NEXUS Engine parity gate and pass list (ADR-038 E3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-807, CWE-918, CWE-522, CWE-532, CWE-117, CWE-636
- **Severity:** none (preventive; no model on the list and no native backend yet)
- **Affected:** new `scripts/nexus_parity_gate.py`, `deploy/nexus/parity-pass-list.json`; Go node `nexus_parity.go`,
  `config.go`, `node.go`, `nexus_backend.go` (message only); Go gateway `nexus_parity.go`, `config.go`, `core.go`,
  `node_attach.go`, `server.go`
- **What changed:** a per-model parity gate against Ollama (greedy outputs, answers, a tool call; every check must
  pass, a missing baseline fails) and a reviewed pass list pinned to model, Ollama digest and engine version with at
  most 180 days validity. The node reports parity-passed models; the gateway believes them only when its own list
  confirms them. Lists are strictly parsed and a bad file stops the start. The script allows loopback URLs only
  (https with `--allow-remote`), follows no redirects, bounds reads and never writes the token.
- **Why it is secure now:** the native runtime can only ever be used for builds proven equal to Ollama (NIST SI-7,
  SA-11, ADR-038 X1); node claims never widen rights (NIST AC-6); malformed data fails closed (NIST CM-6, SI-10).
- **Verification:** `python3 -I scripts/test_nexus_parity_gate.py`, Go node and gateway suites; HistoryTest runs are
  listed in [features/nexus-parity-gate.md](features/nexus-parity-gate.md) and the pull request.

## 2026-12-01 — Strict `role`, `open_slots` and `offers.sandbox_os` advert fields; auto-join never picks a Dev-Orchestrator (ADR-039 M0)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400
- **Severity:** none (new optional fields, refused before this change)
- **Affected:** decentralized/protocol (reference + vectors), decentralized/gateway peer list, Go gateway hub choice
  (`advert_role.go`, `public_offer.go`), Go node discovery (`advert_role.go`, `discovery.go`), deprecated Python,
  TypeScript, Rust and C++ node parsers
- **What changed:** closed value sets for `role` and `offers.sandbox_os`; `open_slots` exactly 13 integer keys with
  caps (no node names), only with role `dev-orchestrator`; a dev-orchestrator record may not offer federation or
  client access (NIST AC-6). The Go gateway's hub choice and the decentralized gateway's peer list skip
  dev-orchestrators; the Go node's auto-join skips them (helping one becomes an explicit owner opt-in in a later phase);
  deprecated nodes refuse them.
- **Why it is secure now:** a stranger's record cannot make a node join a private hub by default, cannot pose as both a
  private hub and a public gateway, and cannot push unbounded slot numbers through the parsers (NIST SI-10, AC-6).
  All fields are inside the signed body (CWE-345).
- **Verification:** protocol tests 17/17; decentralized gateway 81/81, directory 13/13; Go gateway and Go node vector
  tests (`TestAdvertRoleVectors`, `TestAdvertRoleSharedVectors`, `TestDiscoverSkipsDevOrchestrators`); TypeScript node
  339 pass / 0 fail; Python node discovery 39/39; Rust node discovery tests pass. C++ not built (ADR-034). HistoryTest
  runs linked in the PR.

## 2026-12-01 — Go node model engine: NEXUS Engine proxy with token and handshake (ADR-038 E1a)
- **Type:** hardening (new opt-in backend with fail-closed checks)
- **CVE / CWE / advisory:** none; CWE-918, CWE-798, CWE-532, CWE-113, CWE-20, CWE-117, CWE-636
- **Severity:** n/a
- **Affected:** Go node `nexus_backend.go`, `config.go`, `ollama.go`, `embed.go`, `httpc.go`, `node.go`; Go gateway
  `node_model_engine.go`, `node_attach.go`, `core.go`, `server.go`; `deploy/node-native-entrypoint.sh`;
  `deploy/volunteer/compose.nexus.yml`, `setup.sh`, `options.json`.
- **What changed:** The node can send inference to a NEXUS Engine proxy. `nexus_url` gets the NODE-SPEC 10.1 address
  policy (config time and every resolved address); the bearer token is read only from a file (32-4096 visible ASCII),
  sent only to `nexus_url` with redirects off, and never logged, reported or echoed in errors. Nexus is used only after
  an exact profile handshake (`p2p-ai`, version 1, `nexus-proxy`, allow-listed strings); anything else falls back to
  Ollama. `nexus-runtime` is refused until the parity gate. The gateway parses the new capability fields with
  allow-lists and uses them for display only. The entrypoint accepts the token only as a file path. The volunteer
  overlay runs the proxy on the internal `backend` network only, unpublished, non-root, no capabilities, read-only
  root, resource limits, built from a full nexus-engine commit id; setup.sh writes the token as a Compose secret.
  **Accepted risk:** `NEXUS_ALLOW_REMOTE_OLLAMA=1` on the proxy, needed to reach the Ollama container by name; limited
  to the one Ollama on the internal network, URL from setup.sh's fixed list; follow-up in nexus-engine.
- **Why it is secure now:** SSRF policy reuse (CWE-918, NIST SC-7), secrets in files only (CWE-798, NIST IA-5), no
  secret in logs (CWE-532, NIST AU-9), header-safe token alphabet (CWE-113), strict input validation (CWE-20, ASVS V5),
  fail closed (CWE-636), least privilege for capability claims (NIST AC-6).
- **Verification:** `go test ./...` for the Go node and gateway (incl. `nexus_backend_test.go`,
  `node_model_engine_test.go`), `python3 -I scripts/test_node_entrypoint.py`, `python3 -I scripts/test_volunteer_roles.py`,
  `TestNexusLiveProxy` against a real nexus-proxy; HistoryTest runs listed in the PR.

## 2026-12-01 — Auto-join with a signed certificate pin, no tokens for discovered gateways (ADR-037 P4)
- **Type:** hardening (new opt-in features with fail-closed checks)
- **CVE / CWE / advisory:** none; CWE-295, CWE-345, CWE-522, CWE-93, CWE-918, CWE-636
- **Severity:** n/a
- **Affected:** decentralized/protocol `advert.ts` and vectors; Go gateway `discovery_advertise.go`, `public_offer.go`,
  `node_attach.go`, `config.go`; Go node `httpc.go`, `config.go`, `discovery.go`, `cmd/p2pnode`; node advert parsers
  (Python, TypeScript, Rust, C++: accept only); `deploy/node-native-entrypoint.sh`; `deploy/volunteer/setup.sh`,
  `compose.yml`, `options.json`; desktop app.
- **What changed:** (1) A gateway may sign the SHA-256 of its TLS leaf into its advert, computed from the served
  certificate (never typed) and re-read for every advert; an unreadable certificate stops the advert. (2) The Go node
  can trust a gateway by that pin alone (`pin_only`), only with a pin and never next to a CA file; auto mode takes the
  pin from the signed advert and refuses operator pins; probes use the same pin. (3) The volunteer setup's `--join auto`
  picks a gateway once in a container with no capabilities, a read-only root and no mounts, re-checks every value
  against exact patterns and the normal remote-gateway rules, and joins without a token: every token option is refused
  next to it, the token secret is an empty file, and the entrypoint refuses a non-empty one. (4) `--open-enrollment`
  is opt-in, needs a public host, keeps approval on and the open-node caps.
- **Why it is secure now:** the only trust anchor for a stranger's gateway is its Ed25519-signed advert, whose pin binds
  the TLS session to that key's owner (NIST SC-8, SC-23, IA-3); no credential ever reaches a discovered gateway (IA-5);
  inputs from the pick are allow-listed before use (SI-10); public-network work and open joins are off by default (CM-7).
- **Accepted risk:** a node joined with `--join auto` keeps the pin it joined with; after the gateway changes its
  certificate it cannot connect until it picks again (fail closed). The probe on the node port is unauthenticated by
  design (behind the pre-auth limits; 404 while discovery is off).
- **Verification:** see the HistoryTest run folders linked from docs/features/desktop-config-gateway-sandbox.md
  section 8 (cloud: protocol 16/16, Go node and gateway suites, entrypoint 26, join 11, desktop core and app):
  HistoryTest/runs/2026-12-01_031011Z_p4-cloud_69a4244.

## 2026-12-01 — Strict `offers` field in discovery adverts (ADR-037 P3c)
- **Type:** hardening (new optional advert field with a closed shape)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345
- **Severity:** n/a
- **Affected:** decentralized/protocol `advert.ts` and vectors; Go gateway `public_offer.go`, `discovery_advertise.go`;
  node advert parsers (Go, Python, TypeScript, Rust, C++)
- **What changed:** the field is signed with the rest of the advert and must be exactly `{"sandbox": <bool>}`; any other
  shape refuses the whole record. It is a hint for choosing a gateway and grants nothing.
- **Why it is secure now:** strict allow-listed shape at the trust boundary (NIST SI-10); integrity from the existing
  Ed25519 advert signature (SC-8).
- **Verification:** passed in HistoryTest/runs/2026-12-01_003428Z_p3c-offers-sandbox_535e8b4 (cloud). The C++ node
  could not be built in the cloud (its dependency downloads are blocked there); it is checked on the PC.

## 2026-12-01 — Built-in tools node in the gateway (ADR-037 P3b)
- **Type:** hardening (new, opt-in feature; off by default)
- **CVE / CWE / advisory:** none; CWE-20, CWE-295, CWE-319, CWE-345, CWE-798
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** Go gateway (`gateway_sandbox.go`, `config.go`, `server.go`, `admin_ui.go`, `go.mod`), Go node
  (`builtin/`, `config.go`, `node.go`), `deploy/Dockerfile.gateway{,.go}`, `deploy/volunteer/compose.gateway-sandbox*.yml`,
  `setup.sh`, `options.json`
- **What changed:** with `GATEWAY_SANDBOX=local` the gateway runs the normal Go node code with role `tools` in its own
  process. It attaches through the same signed, token-checked handshake and TLS as any node; the token and the
  gateway's public key are passed in memory; the node's key is created 0600 in a 0700 folder; no status listener. Every
  setting is allow-listed (absolute clean paths, socket at most 99 bytes, https:// or loopback http://, no user/path
  in the URL); a changed key between start-up steps refuses to start. The runner stays a separate container with no
  network that checks every job's signature.
- **Why it is secure now:** least functionality and privilege (NIST CM-7, AC-6), integrity of commands (SC-8, CWE-345),
  boundary protection for code execution (SC-7). The gateway's memory limit rises to 1 GiB in the overlay only.
  **Accepted risk:** a fault in the node code now shares the gateway's process (crash or memory use); the
  container-based `tools-node` choice remains for operators who prefer full separation.
- **Verification:** all checks passed in HistoryTest/runs/2026-12-01_002633Z_p3b-gateway-sandbox_3de32af (cloud); gateway image build and PC run pending.

## 2026-12-01 — Node roles, where tools run, and the gateway's own tools node (ADR-037 P3a)
- **Type:** hardening (new, opt-in routing controls)
- **CVE / CWE / advisory:** none; CWE-20, CWE-290, CWE-345, CWE-636, CWE-732
- **Severity:** n/a (no vulnerability fixed; defaults unchanged: role `both`, tool host `any`, no gateway sandbox)
- **Affected:** Go gateway (`tool_host.go`, `node_attach.go`, `node_approval.go`, `config.go`), Go node (`role.go`,
  `node.go`, `cmd/p2pnode`), `deploy/node-native-entrypoint.sh`, `deploy/volunteer/{setup.sh,compose.yml,
  compose.gateway-sandbox.yml,options.json}`, desktop core `current.rs`
- **What changed:** a node refuses work outside its role before any handler; the gateway drops runners and the
  workspace from nodes that may not host tools under `GATEWAY_TOOL_HOST` and never sends tools to a models node; the
  gateway's own tools nodes are listed by peer id, get trust `private` and skip manual approval (they still need the
  enrollment token and the signed handshake). The tools node and its runner sit on `gw_internal` / no network with
  the usual hardening; its key is made inside the image with no network or capabilities.
- **Why it is secure now:** least privilege and least functionality per node and per gateway (NIST AC-3, AC-4, AC-6,
  CM-7); boundary protection for the gateway's sandbox (SC-7); key generation kept inside the image (SC-12).
  **Accepted risk:** listing a peer in `GATEWAY_LOCAL_TOOL_PEERS` trusts it as private and skips approval; only setup
  writes it, from a key it made on this computer.
- **Verification:** all P3a checks passed in HistoryTest/runs/2026-12-01_000517Z_p3a-node-roles_5f6fe4c (cloud); PC run pending.

## 2026-11-30 — Windows jobs runner gets the own gateway's public key
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-345 (the runner checks every job's gateway signature with this key)
- **Severity:** none (a start failure, no exposure)
- **Affected:** `deploy/volunteer/setup.sh`, `P2P-AI-Desktop/core/src/winjobs.rs`, the app's `winjobs_start`
- **What changed:** with role Both the key is copied from the running gateway container to `gateway/` (setup at start;
  the app at Start runner when missing, with fixed `docker compose cp` arguments). `winjobs::key_ok` accepts only one
  64-hex key, read with a 256-byte limit.
- **Why it is secure now:** the key is public data from our own gateway container, not an operator input (CWE-345);
  fixed command arguments (CWE-88); a strict format check before the runner gets the path (CWE-20).
- **Verification:** core winjobs tests 7/7, setup tests 9/9, UI 23/23 (HistoryTest
  `2026-11-30_231433Z_p2-runner-key_b023622`); PC click-through 7/7 with a job running as the Codex sandbox account
  (`2026-11-30_231532Z_p2-click-through_b023622`).

## 2026-11-30 — Own gateway accepts host-OS runners only with Windows jobs on this computer
- **Type:** hardening (scoped relaxation of a default)
- **CVE / CWE / advisory:** none; NIST AC-4, CM-7
- **Severity:** none
- **Affected:** `deploy/volunteer/compose.windows-host-local.yml` (new), `setup.sh`
- **What changed:** with `--windows-jobs codex-elevated` and the own gateway, the gateway gets
  `GATEWAY_ACCEPT_HOST_RUNNERS=true` so it accepts the Codex runner (isolation `host-os`, ADR-036). Without that choice
  nothing changes and the default stays false (the Gateway settings page still controls it).
- **Why it is secure now:** only `host-os` runners (an OS sandbox: Codex's offline account with the WFP block), never
  `policy-only`; public-network and master code never reach host runners (`GATEWAY_PUBLIC_HOST_CODE` false);
  `codex-restricted` is refused by the gateway whatever the setting. Accepted risk: with `--serve-nodes`, other
  approved nodes' host-OS runners are accepted too; every node needs the operator's approval first.
- **Verification:** `scripts/test_volunteer_windows_jobs.py` 9/9; PC click-through run (HistoryTest).

## 2026-11-30 — Windows jobs on this computer from the desktop app (ADR-037 P2)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-78, CWE-88, CWE-426, CWE-526, CWE-250, CWE-404
- **Severity:** none (new opt-in feature, built with its controls)
- **Affected:** `deploy/volunteer/setup.sh` (`--windows-jobs`), `options.json`, `P2P-AI-Desktop/core/src/winjobs.rs`,
  `P2P-AI-Desktop/app/src-tauri/src/main.rs` (`winjobs_*`), `app/src/components/WinJobs.tsx`
- **What changed:** setup can add the Codex host runner node (ADR-036 overlay) with an allow-listed
  `--windows-jobs vm|codex-elevated`; `codex-restricted` and `appcontainer` are refused (no runner serves them, and
  `codex-restricted` never runs gateway work). The desktop app runs `p2p-winbox-codex.exe --check|--setup|--uninstall
  --yes` and starts `p2psandbox.exe` only from `<setup>/winbox-bin/`, with fixed arguments and a fixed settings list
  (backend always `codex-elevated`, listen always `127.0.0.1:<port 1024-65535>`, the setup's own gateway id and key),
  after removing every inherited `P2P_SANDBOX_*` variable; the runner is stopped on exit and before Remove. Set up and
  Remove are confirmed in the app and elevate only through Windows' UAC prompt.
- **Why it is secure now:** allow-lists and fixed argument lists (NIST SI-10, CWE-20/78/88), fixed program paths
  (CWE-426), least privilege and no stored credentials (NIST AC-6, CWE-250), loopback only (NIST SC-7), no orphan
  runner (CWE-404). The VM and the host runner cannot both be chosen (fail closed). Podman is refused because it
  does not forward to the host's loopback.
- **Verification:** `scripts/test_volunteer_windows_jobs.py` 8/8, `core/tests/winjobs.rs` 6/6, current_setup 9/9,
  app model tests 23/23; HistoryTest run `*_p2-pickers_*` (cloud) and the PC local-ci run for the PR.

## 2026-11-30 — Master gateway sharing opt in; public STUN servers by default (ADR-037)
- **Type:** hardening (master link off by default) and accepted risk (public STUN by default)
- **CVE / CWE / advisory:** none. CWE-1188 (insecure default), CWE-359 (exposure of private information), CWE-20.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `deploy/volunteer/setup.sh`, `options.json`, `compose*.yml`; Go gateway `master.go`, `admin_ui.go`;
  Go node `config.go`; `deploy/node-native-entrypoint.sh`; desktop core `current.rs`, `master_list.rs`,
  `connectivity.rs`; desktop app Connectivity page.
- **What changed:** (1) Sharing with the master gateway is off unless the person opts in, on the gateway and on the
  node, in setup, Compose fallbacks and the binaries' own defaults; the app asks for a second confirmation to turn it
  on and fetches the master's list only with `P2P_MASTER=on` (any other value, including a damaged one, fetches
  nothing). (2) Setup asks the public STUN servers (Google, Cloudflare, Nextcloud) by default; `--stun off` asks none.
- **Accepted risk:** the public STUN operators see the computer's public address (CWE-359). Accepted by the maintainer
  on 2026-11-30 (ADR-037 D3) so connectivity works without the master; replaces ADR-026 Q2 for the volunteer setup.
  Mitigation: named in the option hint, the setup output and the Connectivity page; one-click Off.
- **Why it is secure now:** least functionality by default for the master link (NIST CM-7, CWE-1188), node-side
  refusal independent of the gateway (NIST AC-3), allow-listed `--stun` and server values with contradictions refused
  (CWE-20, CWE-88, NIST CM-6).
- **Verification:** cloud tests (`test_volunteer_options.py`, `test_volunteer_reach.py`, `test_node_entrypoint.py`,
  Go gateway and node `go test`, desktop core `cargo test`, app `npm test`); HistoryTest run folder listed in the PR.

## 2026-11-30 — Codex sandbox account could reach loopback services; P2P-AI's own WFP block
- **Type:** patch (found in PC testing before release; the backend is opt-in and unreleased)
- **CVE / CWE / advisory:** none published. CWE-284 (improper access control), CWE-693 (protection mechanism failure); relates to OpenAI Codex `codex-windows-sandbox` at tag `rust-v0.172.0`, whose firewall rules `codex_sandbox_offline_block_loopback_tcp/udp` did not stop loopback connects on the test PC.
- **Severity:** not scored. Impact had it shipped: a model-driven job in `codex-elevated` could send requests to any service listening on 127.0.0.1 (Ollama, a local gateway's admin API, desktop apps). Internet and LAN were blocked. KEV no.
- **Affected:** `P2P-AI-Nodes/winbox-codex/` (`src/netblock.rs` new, `src/main.rs`, `src/run_windows.rs`, `src/contract.rs`, `Cargo.toml`), PR 638 before this change.
- **What changed:** (1) `--setup` now also starts `p2p-winbox-codex --install-netblock` elevated (one UAC prompt), which adds persistent WFP filters in P2P-AI's own provider and sublayer (weight 0xFFFF): BLOCK at ALE_AUTH_CONNECT v4/v6 and ALE_AUTH_RECV_ACCEPT v4/v6 for sockets owned by `CodexSandboxOffline` (matched by SID through ALE_USER_ID), with `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` so a lower sublayer's permit (the firewall's loopback exemption) cannot override them; `--uninstall --yes` removes them. (2) The helper sets `SystemRoot` and the other system variables for every job. Before that, Winsock failed to load inside the sandbox, so the PC probe of 2026-11-30 08:24Z reported loopback and outbound as blocked when nothing could connect at all; a job could have set `SystemRoot` itself and connected. That probe result is marked invalid in its run's NOTES.md.
- **Why it is secure now:** the offline account has no network path at all, loopback included (NIST SC-7, AC-4); the runner's start-up proof (a job must fail to reach a loopback listener) keeps `codex-elevated` off on any machine where the block is missing or ineffective (fail closed, NIST SI-6).
- **Verification:** PC 2026-11-30: e2e run refused at the runner's start-up proof and `wb8_net.py` (old helper: Winsock error; new helper: outbound "Bad access", loopback reached) in [HistoryTest/runs/2026-11-30_103605Z_winbox-codex_5c0a7ee](../HistoryTest/runs/2026-11-30_103605Z_winbox-codex_5c0a7ee/RUN.md); helper `cargo test` 15/15 on the PC. After the maintainer re-ran `--setup`: loopback and outbound both refused ("Bad access", no listener hit) and the native end-to-end run 9/9 in [HistoryTest/runs/2026-11-30_111852Z_winbox-codex_de98a60](../HistoryTest/runs/2026-11-30_111852Z_winbox-codex_de98a60/RUN.md); Docker Desktop bridge 6/6 in [HistoryTest/runs/2026-11-30_111853Z_winbox-codex_de98a60](../HistoryTest/runs/2026-11-30_111853Z_winbox-codex_de98a60/RUN.md).

## 2026-11-30 — Codex Windows sandbox backend: helper program and Windows runner mode (ADR-036)
- **Type:** hardening (new isolation option with controls built in)
- **CVE / CWE / advisory:** none fixed. Controls for CWE-20, CWE-22, CWE-41, CWE-73, CWE-78, CWE-88, CWE-117, CWE-200, CWE-209, CWE-250, CWE-400, CWE-426, CWE-427, CWE-454, CWE-532, CWE-732, CWE-770, CWE-918.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `P2P-AI-Nodes/winbox-codex/` (new), `P2P-AI-Nodes/Go/internal/sandbox/` (`codex.go`, `codex_windows.go`, `codex_other.go`, `confine.go`, `confine_windows.go`, `runner.go`, `server.go`), `P2P-AI-Nodes/Go/cmd/p2psandbox/main_windows.go`.
- **What changed:** model and job commands on a Windows desktop can run as Codex's offline sandbox account (`codex-elevated`) instead of the user: the account's network is blocked by Windows Firewall and WFP filters, reads are limited to Windows' folders and the named roots, writes to the job's workspace. The helper validates every request field with allow-lists before the library is called (absolute `X:\` paths only, no UNC/device/`..`/ADS forms, `.exe` only, environment-name allow-list and denied loader variables, size and count limits, `network: true` refused, `codex-restricted` refused for model work), never shows an elevation prompt from a job (`setup_required`), and keeps library error text out of its JSON. The runner proves the backend at start-up (setup complete, a probe runs as another account, a write into a sibling folder of the work root fails, a loopback connection fails) and refuses `P2P_SANDBOX_KILL_ALL` with it; the runner never offers `codex-restricted`.
- **Accepted risk (dependencies):** the Codex crates pull in telemetry, network-proxy and exec-policy crates the helper never calls. OSV.dev scan of the helper's Windows dependency graph on 2026-11-30 (512 crates.io packages after raising `cookie` 0.18.3, `event-listener` 5.4.2, `serde_with` 3.22.0, `url` 2.5.9, `zstd` 0.13.6, `zstd-safe` 7.4.2): open advisories only in hickory-proto/hickory-resolver 0.25.2 (CVE-2026-123607, CVE-2026-123608, CVE-2026-123572, CVE-2026-123580, CVE-2026-123596, CVE-2026-123599, CVE-2026-93657, CVE-2026-123585 and others; DNS/DNSSEC handling in the network proxy's resolver, fixed in 0.26.x), heapless 0.7.17 (RUSTSEC-2026-0574 to -0582, fixed in 0.9.4), opentelemetry_sdk 0.31.0 (CVE-2026-48504, CVSS 3.1 A:L, fixed in 0.32.1), and "unmaintained" notices for chrono, derivative, fxhash, paste, pin-utils. All fixes need a semver-major bump that only a Codex release can take; the helper is offline, sets no proxy and sends no telemetry, so the affected code paths are not reached. No KEV listing per OSV; EPSS not looked up. Re-check at every Codex tag bump.
- **Accepted risk (Everyone-writable folders, found in the PC probes 2026-11-30):** Codex's write-restricted tokens (both levels) list `Everyone` and the logon SID as restricting SIDs, so a folder whose ACL lets Everyone write stays writable inside the sandbox (CWE-732). User-profile folders are not affected (the probes confirm writes there are blocked). Mitigation: the Windows runner refuses `codex-elevated` at start-up when a sandboxed write into a sibling folder under its work root succeeds, so jobs cannot change each other's workspaces; anything valuable must not live in Everyone-writable folders.
- **Accepted risk (machine changes):** `--setup` creates local accounts and firewall/WFP rules shared with an installed OpenAI Codex CLI; `--uninstall --yes` removes them for both.
- **Why it is secure now:** least privilege and network isolation for untrusted code (NIST AC-6, SC-7, SC-39), input validation at the trust boundary (OWASP ASVS V5.1, NIST SI-10), fail-closed start-up proof (NIST SI-6), pinned and scanned supply chain (NIST SSDF PS.3, SP 800-161).
- **Verification:** `cargo test` 13/13 contract tests and `go test ./internal/sandbox ./cmd/p2psandbox` in the cloud; PC: build and probes without setup 11/11 (HistoryTest/runs/2026-11-30_081947Z_winbox-codex_a903e98), elevated escape probes 19/19 and the runner's start-up proof (HistoryTest/runs/2026-11-30_082425Z_winbox-codex_84f1947).

## 2026-11-30 — Windows sandbox backends (Codex modes within the existing trust gates), OS-named tools and the universal copy
- **Type:** hardening (new code with controls built in)
- **CVE / CWE / advisory:** none fixed. Controls for CWE-20, CWE-269, CWE-15, CWE-636.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/runs.go`, `node_workspace.go`, `flow_api.go`, `config.go`, `admin_ui.go`, `internal/flow/schema.go`, `policy.go`, `presets.go`.
- **What changed:** the sandbox record's new `backend`/`backends` fields are allow-lists that must match `isolation` (vm only in a container, AppContainer and Codex modes only as host-os), otherwise the record is invalid; a Codex restricted-token runner (no read or network limits) is never sent code of any origin; Windows copies go only to backends allowed by the gateway ceiling AND the owner AND the flow file of main, with no fall back to a weaker backend; `codex-restricted` is refused in `GATEWAY_FLOW_WINDOWS_BACKENDS` (start-up error), owner settings (400) and flow files (`flow_invalid`).
- **OS-named tools (U1):** `linux.`/`windows.` tool names pick the copy strictly with no fall back (`copy_os_unavailable`), so a call meant for one OS never runs on the other; a plain call on a project with both copies is refused (`os_prefix_required`) instead of guessing; names match a fixed grammar and the gateway's table only (CWE-20, NIST AC-4).
- **Universal copy (U2a):** placement is exclusive both ways (a universal copy only on a runner that reports `copy_kind: universal`, no other copy there), so two kinds never share a node folder (CWE-362); `copy_kind` is an allow-list valid only on a Linux container runner; the gateway and owner copy kinds decide whether a project may use it (NIST AC-6); `P2P_SANDBOX_COPY_KIND` is allow-listed at runner start (fail closed).
- **Universal container (U2b):** the runner keeps every control of the Linux `sandbox` service (no network, read-only root, no capabilities, UID 10002 apart from the node, signed jobs only; NIST SC-7, CWE-250, CWE-345); git in the image runs no hooks or fsmonitor programs from a project copy and speaks no remote protocol (CWE-94, CWE-829); every new tool is pinned: npm packages by lock-file integrity with install scripts off, Go programs built from source with module hashes checked against sum.golang.org (CWE-494, SLSA). Live check 2026-11-30: OSV.dev no advisories for pyright 1.1.414, typescript 5.9.3, typescript-language-server 5.3.0, gopls v0.24.0, gitleaks v8.30.1, osv-scanner v2.7.1; `npm audit` 0; `govulncheck -mode=binary`: none reachable (gitleaks 3 and osv-scanner 1 in imported, uncalled code). The second node joins only `gw_internal` (and the relay network with a remote gateway).
- **Why it is secure now:** deny by default and least privilege for the new Windows backends (NIST AC-6, AC-4, CM-7); the existing host-runner switches still gate AppContainer and Codex elevated (ADR-028); fail closed on invalid input (OWASP ASVS V5.1).
- **Verification:** `go test ./internal/flow/ ./internal/gateway/` (TestWindowsBackends, TestSandboxBackendParse, TestFlowConfigWindowsBackends, TestWindowsCopyBackends); cloud run [2026-11-30_071307Z_gateway-windows-backends_58938d1](../HistoryTest/runs/2026-11-30_071307Z_gateway-windows-backends_58938d1/RUN.md).

## 2026-11-24 — Flow file parser, flow routes, project drafts, one copy per kind and sync through drafts (ADR-035 U5a, U5b, U1a, U1b, U4a)
- **Type:** hardening (new code with controls built in)
- **CVE / CWE / advisory:** none fixed. Controls for CWE-15, CWE-22, CWE-269, CWE-362, CWE-400, CWE-532, CWE-770, CWE-776, CWE-798, CWE-209.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `P2P-AI-Gateways/Go/internal/flow/`, `internal/gateway/flow_api.go`, `config.go`, `server.go`, `internal/gateway/drafts.go`, `projects.go`, `projects_api.go`, `go.mod`.
- **What changed:** the flow parser refuses YAML anchors, aliases, merge keys, tags and multiple documents, duplicate keys in every form, TOML dates and JSON trailing data; caps file, header, body, depth, keys, lists and strings; refuses unknown keys and secret-looking values without echoing them; the policy merge can only narrow owner and gateway settings. Drafts keep main untouched until promote; promote refuses when main moved (`version_conflict`) and a draft that changes `P2P-AI.md`, `AGENTS.md` or `.p2p-ai/` needs the owner plus `confirm_flow_change`; draft manifests are re-validated on every load; 16 drafts per project; file references are counted with snapshots so nothing in use is freed.
- **Flow routes and ceiling (U5b):** the flow is read from the main version only (a draft that edits `P2P-AI.md` changes nothing until the owner promotes it); effective rights are gateway `GATEWAY_FLOW_*` AND owner settings AND the file, each list an intersection, so a tampered settings record can only narrow; `GATEWAY_FLOW_*` values are allow-listed at start-up (fail closed); owner settings are owner-only, allow-listed against the gateway's lists and logged; auto exec also needs `GATEWAY_EXEC`; a public-trust gateway refuses `shared-volume` for every project; every file read is size-capped before parsing; notes and `AGENTS.md` that look like credentials are refused or skipped without echo; notes are returned marked untrusted (OWASP LLM01).
- **One copy per kind (U1b):** the default and the Windows copy each have their own slot, delta and tool lock, so a copy request, a collection or a tool call on one kind never replaces or races the folder of the other (CWE-362); the routing rules that keep Windows copies on confirmed Windows runners and others off them are unchanged (NIST AC-4); `os` is an allow-list everywhere it is read (CWE-20); deleting a project drops every kind's copy on every node (NIST SI-12, CWE-459).
- **Sync through drafts (U4a):** a copy made from a draft commits only into that draft, so a run's edits on a node reach main only through promote and its owner rules for flow files (CWE-15, NIST CM-3); `draft_id` is allow-listed (32 lower-case hex, CWE-20); naming another draft is refused, never a silent switch; a collection whose draft is gone is refused before the node uploads, and the commit checks the draft again under the project lock (CWE-362); draft commits write a new manifest and free the old one only after the record is saved.
- **New dependency:** `github.com/pelletier/go-toml/v2` v2.4.3. OSV.dev query 2026-11-24: no advisories. `go.yaml.in/yaml/v3` v3.0.6 re-checked the same day: none.
- **Why it is secure now:** deny-by-default allow-list validation at the trust boundary (OWASP ASVS V5.1, NIST SI-10), least privilege for flow changes (NIST AC-6, CM-5), bounded resources (NIST SC-5).
- **Verification:** `go test ./internal/flow/ ./internal/gateway/` on the maintainer's PC; HistoryTest runs under areas `gateway-flow` and `gateway-drafts`.

## 2026-11-23 — Design only: security plan for the universal sandbox and flow files (ADR-035, proposed)
- **Type:** hardening (design; no code changed)
- **CVE / CWE / advisory:** none. Planned controls for CWE-15, CWE-269, CWE-776, CWE-400, CWE-20, CWE-345, CWE-494, CWE-59, CWE-78, CWE-829, CWE-22, CWE-706, CWE-798, OWASP LLM01.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** docs/features/universal-sandbox-and-flows-design.md, docs/features/network-capabilities-brainstorm.md, docs/DECISIONS.md (ADR-035).
- **What changed:** recorded the rules before any build: the flow file is read from the project's main version only and can only narrow gateway and owner policy; its YAML header uses a strict subset with size limits; copies sync only through signed, digest-checked draft lines, never a shared writable folder; sync back refuses symlinks and hook files and needs approval for flow-file changes; the universal container keeps the sandbox runner's hardening (no network, no capabilities, non-root, read-only root); git runs without hooks, filters or remotes; package installs are opt-in behind the egress allow-list.
- **Why it is secure now:** nothing is exposed yet; deny-by-default rules are set before building (NIST SSDF PW.1, NIST AC-3, AC-6, SI-7).
- **Update same day (maintainer chose "support all"):** two opt-in sync methods added. `shared-volume` mounts other copies read-only with a writable overlay per copy and is refused for `public` projects (accepted residual risk: copies read each other's live files on one host); `git` moves only verified, size-capped bundles through drafts with the hardened git config. Package installs and kept universal copies stay off by default.
- **Verification:** docs checks and an OSV lookup of `go.yaml.in/yaml/v3` v3.0.6, [HistoryTest run](../HistoryTest/runs/2026-11-23_215032Z_docs_bab6845/RUN.md).

## 2026-11-23 — Windows podman machines do not enforce file modes on shared folders
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-732 (incorrect permission assignment) considered
- **Severity:** not scored (no vulnerability in our code); KEV no
- **Affected:** volunteer setups on a Windows podman machine (Hyper-V or WSL); `scripts/volunteer_stack_e2e.sh`
- **What changed:** a PC check showed that files under `C:\Users\<you>` appear in containers as mode 0666, owner
  `nobody`, so POSIX modes cannot stop a container from reading a file it mounts. The e2e test now checks only the
  read half of its `tls/` mode test there and says `SKIP` for the CA-key half.
- **Why it is secure now:** no stack container mounts `tls/ca` (the CA key) or the `secrets/` folder; the gateway
  mounts only `tls/server` read-only (NIST SC-12, CWE-522). On the Windows side the user folder keeps its NTFS
  permissions. Docker Desktop and Linux Podman still get the full test.
- **Verification:** `volunteer_stack_e2e.sh --replace --no-canary` on the PC: mode probe and first runs in
  `HistoryTest/runs/2026-11-23_163343Z_container-engine_6e67f74`; Hyper-V pass in
  `HistoryTest/runs/2026-11-23_165600Z_container-engine_579217d`; Docker Desktop pass (full test) in
  `HistoryTest/runs/2026-11-23_170023Z_container-engine_579217d`.

## 2026-11-23 — Desktop app: cookie 0.18.2 → 0.18.3 (RUSTSEC-2026-0594)
- **Type:** CVE remediation (RustSec advisory)
- **CVE / CWE / advisory:** RUSTSEC-2026-0594 ("Private cookie nonces can repeat in processes that fork"), published 2026-11-23; CWE-323. No CVE id was shown by `cargo audit`.
- **Severity:** no CVSS score was shown by `cargo audit`; not checked against KEV (no CVE id). Exposure was low: cookie comes in through tauri, and the desktop app neither forks nor uses private cookies.
- **Affected:** `P2P-AI-Desktop/app/src-tauri/Cargo.lock`.
- **What changed:** `cargo update -p cookie --precise 0.18.3`. Cargo also corrected `cssparser-macros`' syn entry from 3.0.10 to 2.0.119, which is the version its manifest asks for. Only the lockfile changes.
- **Why it is secure now:** the patched version is used (NIST SI-2, SSDF RV.2).
- **Verification:** `cargo audit` on the lockfile reports no vulnerabilities, and `cargo check` passes. The same advisory was found and fixed in the IDE (P2P-AI-IDE PR #30).

## 2026-11-23 — Sharded inference session slots (rank 10)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-226, CWE-294, CWE-362, CWE-400, CWE-770; NIST SC-5, SC-4
- **Severity:** n/a (new feature, default off: `--sessions` defaults to 1)
- **Affected:** `P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp` and `ggml_stage.hpp`, `stage_protocol.cpp` and `stage_protocol.hpp` (StageServer), `stage_worker.cpp` and `stage_worker.hpp`, `stage_worker_main.cpp`
- **What changed:** a tail worker can serve up to 16 sessions at once on one copy of the weights, each with its own KV cache.
- **Why it is secure now:** every slot has its own KV buffer, zeroed before and after each session, so a session cannot read another's cached keys and values (CWE-226, CWE-200, NIST SC-4); a slot cannot be listed twice (CWE-362). Graph runs on the shared ggml scheduler are serialized (CWE-362). The replay check, plan authorization and ledger record are atomic, so one plan opened by two heads at once yields one session (CWE-294, CWE-362). The slot count is bounded to 16, the device memory check counts every slot's KV cache before allocating (CWE-770), and no connection is accepted while all slots are busy (CWE-400, NIST SC-5). The audit log is written under a lock so lines cannot interleave.
- **Verification:** cloud sanity under ThreadSanitizer: HistoryTest/runs/2026-11-23_110230Z_sharded_c685296 (test_mtls 383/0, test_sharded 99/0); PC (Windows, RX 7900 XT, qwen2.5:3b): HistoryTest/runs/2026-11-23_110642Z_sharded_c685296 (test_sharded 156/0 with 2 interleaved slots matching lone runs, test_mtls 378/0)

## 2026-11-23 — Gateway enrollment limits and contributor credits (rank 9c)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-359, CWE-362, CWE-367, CWE-400, CWE-476, CWE-636, CWE-732, CWE-770; NIST AC-3, AC-6, AU-2, SC-5
- **Severity:** n/a (new controls and an opt-in feature)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/enroll_limits.go`, `credits.go`, `node_attach.go` (hello, sync), `node_approval.go` (contributor key, terms version), `reputation.go` (strike hook), `server.go` (cap check, usage reports, hooks), `config.go`, `admin_ui.go`
- **What changed:** daily limits on new open-enrolled node keys per address and per range; a contribution ledger whose credits (no money) mature after a holding period and are voided by strikes; a contributor terms version that approvals must match (design docs/public-network.md sections 5 and 6).
- **Why it is secure now:** fake identities cost addresses (design 5, NIST SC-5, CWE-770); the limiter is bounded and fails closed when full (CWE-400), and an unparsable address is refused (CWE-20). Credits reward only audited work after a holding period, and a failed check voids them (design 5). Node token counts are capped by the request's own bounds (CWE-20). Contributors must be existing non-admin keys (NIST AC-6). Credits are refused with replicas so one balance cannot be spent per replica (CWE-362). The ledger is bounded (CWE-770), its file fails closed and is written atomically, owner-only (CWE-636, CWE-367, CWE-732); a null record in it is refused before use (CWE-476, found by the new test). A key sees only its own credits (CWE-359). An approval under outdated terms gives no work (NIST AC-3). Approvals log the contributor key id and terms version (NIST AU-2). Accepted risk: within the bounds, a node's token counts are claims, not proof.
- **Verification:** cloud sanity: `go test ./internal/gateway/` (new `credits_test.go`, `TestOpenEnrollmentPerAddressLimit`, `TestEnrollLimiterRanges`), `-race` on the credit, approval and enrollment tests; PC: HistoryTest/runs/2026-11-23_080511Z_reach-gateway_4a6d41d (gateway package and the 23 selected tests pass).

## 2026-11-23 — Gateway output checks of public nodes (rank 9b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-330, CWE-400, CWE-532, CWE-636, CWE-770; NIST SI-7, SI-10
- **Severity:** n/a (new control)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/output_checks.go`, `server.go` (hooks after a completed request), `config.go`, `admin_ui.go`, `scheduler.go` (metrics)
- **What changed:** known-answer canaries and duplicate checks of public nodes' output, with strikes into the reputation record (design docs/public-network.md section 3).
- **Why it is secure now:** wrong output costs a public node its record and then its traffic (NIST SI-7, SI-10). Duplicates run only on trusted or private nodes and never for requests with files, a workspace, tools or a format, so no prompt reaches a party it was not already allowed to reach (CWE-200). crypto/rand picks what is checked (CWE-330). Bounded concurrency and time (CWE-400, CWE-770). An invalid canary pool stops start-up (CWE-636). Logs carry no prompt or answer (CWE-532). Accepted risk: no proof of correct inference (design 3.4).
- **Verification:** cloud sanity: `go test ./internal/gateway/` (new `output_checks_test.go`); PC: HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d (gateway package passed).

## 2026-11-23 — Gateway reputation of public nodes (rank 9a)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-117, CWE-359, CWE-367, CWE-400, CWE-636, CWE-732, CWE-770, CWE-807; NIST SI-4, SI-17
- **Severity:** n/a (new control)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/reputation.go`, `scheduler.go`, `shared_sched.go`, `config.go`, `server.go`, `admin_ui.go`
- **What changed:** an opt-in record per public node with slow start and quarantine of a bad record (design docs/public-network.md section 4).
- **Why it is secure now:** a public node with a bad record gets no prompts until an admin clears it, and the quarantine uses the shared admin override (NIST SI-17). A new identity starts low (design 5). Only the gateway's own view of requests counts (CWE-807). Records are bounded (CWE-770); the state file fails closed and is written atomically and owner-only (CWE-636, CWE-367, CWE-732); scores are admin-only (CWE-359); strike reasons and weights are allow-listed (CWE-20, CWE-117). Trusted and private nodes are untouched.
- **Verification:** cloud sanity: `go test ./internal/gateway/` (new `reputation_test.go`); PC: HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d (gateway package passed).

## 2026-11-23 — Reach 5b: per-link stats name gateways by id only, bounded
- **Type:** hardening (new log fields and page data, with their controls)
- **CVE / CWE / advisory:** none; CWE-20, CWE-79, CWE-117, CWE-400, CWE-532
- **Severity:** n/a (new feature)
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2preach/relaycmds.go`, `P2P-AI-Nodes/Go/internal/reach/punch.go` (`RTT()`), `P2P-AI-Nodes/Python/p2pnode/reach.py`, `P2P-AI-Desktop/core/src/connectivity.rs`, `P2P-AI-Desktop/app/src/pages/Connectivity.tsx`
- **What changed:** the dialer's connection lines carry the gateway id and the direct path's round trip; the desktop sums them per gateway.
- **Why it is secure now:** the new fields are a number and the gateway id that `--to` already validated as 40 hex (a public-key hash, never an address), so logs still hold no address (CWE-532) and no free text (CWE-117). The desktop makes a link only from an exact 40-lowercase-hex id (CWE-20), lists at most 32 links and saturates byte counts (CWE-400), caps a round trip at 10 minutes, and the page renders every value as React text (CWE-79; the UI smoke test puts `<img src=x onerror=...>` in an upgrade detail).
- **Verification:** cloud sanity: `go test ./internal/reach/ ./cmd/p2preach/`, `cargo test --lib connectivity` (new `per_link_stats`, `link_ids_are_checked_and_bounded`), `npm run ui-smoke` 72/72, Python reach tests; PC: HistoryTest/runs/2026-11-23_075205Z_reach-gateway_d22563d (desktop 9/9, e2e 131/131 with the 5b check; Go `TestPunchTCPPathWhenUDPBlocked` failed on Windows because a loopback connect measured 0 on the coarse clock: fixed with a 1 microsecond floor in `dialTCPPath`; PC re-run HistoryTest/runs/2026-11-23_081225Z_reach_4cbc3cc passes 65/65 after the test harnesses also stopped tripping over Windows reserved port ranges, r8e to r8g).

## 2026-11-23 — Reach: IPv6 direct path keeps the reflection rules (R4)
- **Type:** hardening (new candidates, with the rules that bound them)
- **CVE / CWE / advisory:** none; CWE-406, CWE-918, CWE-200, CWE-532; design risks R4, R8
- **Severity:** n/a (new path)
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/punch.go` (`interfaceCands`, `socketTakesIPv6`, `publicPerFamily`, `punchTargets`, `punchServer.answer`); test files `deploy/compose.punch-ipv6.yml`, `scripts/punch_nat_e2e.py`
- **What changed:** a host's global IPv6 addresses (at most 2) are punch candidates; the gateway accepts one public address per family; the same-NAT rule looks at IPv4 only.
- **Why it is secure now:** the relay and rendezvous rule is unchanged: a dialer's public candidate is passed on only when the dialer's own connection came from it, so the dialer cannot make a gateway probe a third party over IPv6 either (R4, CWE-406). Only global unicast IPv6 is offered (never link-local, unique-local, multicast or loopback, CWE-918), an IPv4-only socket offers none, and at most one public address per family is accepted. IPv6 candidates never unlock LAN candidates. Like other candidates they go only into the offer or the signed answer, never into adverts or logs (R8, CWE-200, CWE-532).
- **Verification:** cloud sanity: `go vet`, `go test ./internal/reach/` (new `punch_ipv6_test.go`); PC: `scripts/punch_nat_e2e.py --scenario ipv6` (HistoryTest run linked in docs/commands/punch-nat-e2e.md).

## 2026-11-23 — Reach phase 4b: TLS-over-TCP direct path and TCP router mapping
- **Type:** hardening (new opt-in path, with its controls)
- **CVE / CWE / advisory:** none; CWE-295, CWE-400, CWE-770, CWE-441, CWE-918, CWE-20, CWE-532; design risks R1, R4, R9 of docs/features/nat-traversal-design.md
- **Severity:** n/a (new feature, off by default)
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/punch.go`, `portmap.go`, `tunnel.go`, `dial.go`; `cmd/p2preach/relaycmds.go`; `P2P-AI-Desktop/core/src/connectivity.rs`, `app/src/pages/Connectivity.tsx`; test files `scripts/punch_nat_e2e.py`, `deploy/compose.punch-portmap-tcp.yml`
- **What changed:** `p2preach serve --punch-tcp` opens a TLS 1.3 listener on the punch port number and, with `--portmap`, maps that TCP port on the router; the dialer races TLS over TCP against QUIC to the gateway's signed candidates.
- **Why it is secure now:** the listener is off by default (NIST CM-7) and exposes nothing new beyond the QUIC listener: the same self-signed certificate holding the gateway key, verified by the dialer with that certificate as the only root before any node byte is sent (R1, CWE-295); a distinct ALPN so a QUIC or other client is refused; a 5 s handshake deadline, a 10 s port-header deadline and at most 64 TCP connections at once (CWE-400, CWE-770, NIST SC-5); only the operator's `--forward` ports (CWE-441). Risk R9 is kept: only the agent's own ports are ever mapped (UDP punch socket, its own TCP listener on the same number), never a gateway port or a range, with short leases deleted on stop (NIST SC-7, AC-6). The router's answers must match the requested protocol (PCP protocol number, NAT-PMP opcode, CWE-20). The dialer connects only to candidates the gateway signed and `punchTargets` allows (R4, CWE-918). The desktop page shows only known path names (CWE-20). Logs hold ports and protocols, never addresses (CWE-532).
- **Verification:** cloud: `go vet`, `go test ./...` and `go test -race ./internal/reach/` in P2P-AI-Nodes/Go pass, desktop core `cargo test --lib connectivity` 7/7 and `tsc --noEmit` clean (sanity only); the PC run with `scripts/punch_nat_e2e.py --scenario all` is the recorded evidence (HistoryTest run linked in docs/features/reach-portmap.md section 8).

## 2026-11-23 — C++ node: TLS to the gateway on Windows (static OpenSSL)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-319, CWE-295, CWE-297, CWE-427; closes the open MASTER-TODO item "C++ node: TLS on Windows/MinGW"
- **Severity:** n/a (a Windows C++ node could only talk plain HTTP to its gateway; commands were still Ed25519-signed)
- **Affected:** `P2P-AI-Nodes/CPP/CMakeLists.txt`; docs `features/node-gateway-tls.md`, `P2P-AI-Nodes/CPP/README.md`
- **What changed:** on Windows, CMake looks for OpenSSL >= 3.0's static libraries (MSYS2 `mingw-w64-x86_64-openssl`, `OPENSSL_USE_STATIC_LIBS`) and turns `P2PNODE_TLS` on when found; `crypt32` and `ws2_32` are linked for httplib's Windows certificate store and Schannel check. The node code is unchanged: the same chain, host-name, pin and mTLS checks as on Linux.
- **Why it is secure now:** a Windows C++ node can use https with chain and host-name verification, pins and client certificates (CWE-319, CWE-295, CWE-297; NIST SC-8). OpenSSL is linked into the binary, so no libssl DLL can be picked up from `PATH` or the working folder (CWE-427). Accepted consequence: an OpenSSL security update needs a rebuild of the node (documented).
- **Verification:** PC run HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0: 158 of 158 C++ tests on Windows including the 8 TLS tests; `objdump -p` shows only Windows system DLLs.

## 2026-11-23 — CI scanner downloads: trivy's Sigstore signature checked; gitleaks hash-only accepted
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-494, CWE-345; closes the `TODO(security)` in features/ci-security-scanning.md (REQUIREMENTS R-056)
- **Severity:** n/a (supply-chain hardening; no known compromise of either release)
- **Affected:** `scripts/ci-install-scanners.sh`; docs `commands/ci-install-scanners.md`, `features/ci-security-scanning.md`
- **What changed:** after the pinned SHA-256 matches, the trivy 0.76.1 archive must verify with `cosign verify-blob --bundle` (its published `.sigstore.json`) against the exact identity `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.1` and issuer `https://token.actions.githubusercontent.com`. cosign 3.1.3 is downloaded and checked by a pinned SHA-256 (from `cosign_checksums.txt`, the same release as the cosign image in `scripts/release.py`). Accepted risk: gitleaks 8.30.1 publishes no signature, certificate or Sigstore bundle, so it stays hash-pinned only.
- **Why it is secure now:** the hash proves the trivy archive has not changed since it was pinned; the signature now also proves it was built by trivy's own release workflow for that tag and logged in Rekor (SLSA build provenance, NIST SP 800-218 PS.2 and PW.4.4, SP 800-161). The identity is an exact string, so no other repository, workflow or tag can satisfy it. Live checks 2026-11-23: OSV has no advisories for `github.com/aquasecurity/trivy` 0.76.1 or `github.com/sigstore/cosign/v3` 3.1.3.
- **Verification:** the script run in a Linux container on the PC (no GitHub Actions run, by the maintainer's rule), including a run with a wrong signer identity that must fail. Run: HistoryTest/runs/2026-11-23_050728Z_security_2f057d8 (scanner step passed: good install, wrong signer refused with exit 1).

## 2026-11-23 — Tracing follow-ups: federation trace links, website trace context, bounded trace viewer
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-400, CWE-770, CWE-20, CWE-113, CWE-330, CWE-215; closes the `TODO(security)` on the viewer's `max_traces` (features/request-tracing.md)
- **Severity:** n/a (opt-in tracing, default off; the viewer bound fixes a possible out-of-memory restart of the local viewer, no data exposure)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{tracing.go,federation_member.go,federation_hub.go,federation_nested.go}`; `P2P-AI-Web/TypeScript/src/lib/{tracecontext.ts (new),gateway.ts,config.ts}`; `deploy/volunteer/{compose.tracing.yml,tracing/jaeger.yaml (new)}`; `scripts/tracing_e2e.py`
- **What changed:** (1) A federation member records its own `federation.request` trace for a hub's `fed_infer`, with the hub's `node.attempt` only as an OTLP span link; the hub sends `traceparent` only to members that announced `trace_context` after the hub's `trace_v1`. (2) The web app sends a fresh `traceparent` with each chat completion. (3) The volunteer Jaeger runs with its own cut-down configuration: `max_traces` from `TRACES_MAX_TRACES` (default 20000) and only OTLP/HTTP and the viewer listening.
- **Why it is secure now:** a hub cannot pick a member's trace ids, force it to sample or write spans into its traces, because the member never continues the hub's context (CWE-345, CWE-400); `traceparent` in `fed_infer` and `trace_context` in a record are checked strictly and refuse the command or record otherwise (CWE-20); the web app's header is built only from CSPRNG ids, never from browser input (CWE-330, CWE-113); the viewer drops its oldest traces instead of growing past its memory limit (CWE-770, NIST SC-5) and no longer opens zPages, expvar, self-metrics, remote sampling, AI/MCP or the unused receivers (CWE-215, NIST CM-7). The gateway still ignores a client's `traceparent` unless `GATEWAY_TRACING_TRUST_PARENT=true` (unchanged).
- **Verification:** `federation_trace_test.go` (hub and member both tracing: separate traces, the link, the member's attempts under its root, no prompt or answer in either collector; traceparent only to members that take it; malformed traceparent and trace_context refused; a sampled hub context does not make a ratio-0 member record), `tests/unit/tracecontext.test.ts`, and `scripts/tracing_e2e.py` (listeners and bound). PC runs HistoryTest/runs/2026-11-23_050728Z_security_2f057d8 (fail, test-harness faults) and HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0 (pass: 28 Go tests, tracing_e2e.py 16/16).

## 2026-11-23 — Gateway replicas phase 2: jobs relayed between replicas through Redis, signed
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-294, CWE-20, CWE-770, CWE-636, CWE-532
- **Severity:** n/a (new opt-in feature, `GATEWAY_REPLICA_RELAY`, default off)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/shared_relay.go` (new), `server.go`, `config.go`, `core.go`, `scheduler.go`, `models_catalog.go`, `api_embeddings.go`, `tracing.go`
- **What changed:** replicas publish signed adverts of their routed attached nodes and exchange jobs and answers through Redis lists and streams. Every record carries an HMAC-SHA256 with a key derived from the shared node signing seed (fixed label, the seed itself is never a MAC key), bound to its purpose, destination replica, peer or job id and sequence number. Forward requests run once (`SET NX`) and only within 30 s; answer records must arrive in order without gaps. Adverts are size-capped, strictly decoded and range-checked. The home replica runs a relayed job with its normal checks (approval, digest pinning, origin). Queues, streams, index, request size and jobs in flight are capped, every key expires, and without Redis relayed nodes leave routing after 10 s. An API-only replica never creates a node key.
- **Why it is secure now:** a party that can write to Redis but does not hold the node key file cannot add a node, command a node or change an answer (CWE-345, NIST SC-8, SI-7); replay is refused (CWE-294); authorization stays with the home replica on every job (NIST AC-3); bounded resources (CWE-770, NIST SC-5); fail closed (CWE-636). Accepted risk: a party holding the node key file can do all of this, as it already could sign node commands; keep the file owner-only and from a secrets manager.
- **Verification:** `shared_relay_test.go` (tampered, copied and expired adverts; forged, misdirected, stale and replayed forward requests; forged answer record; stopped home replica; key checks); HistoryTest/runs/2026-11-23_043900Z_gateway_53fa5d8 (fail, settings list; fixed) and HistoryTest/runs/2026-11-23_044400Z_gateway_9a5fc47 (pass, PC full module and real Redis).

## 2026-11-23 — Desktop app writes its embedded setup files; Windows VM preselected; deprecated nodes refused
- **Type:** hardening, accepted risk
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-73, CWE-200, CWE-494, CWE-538, CWE-732, CWE-78, CWE-250
- **Severity:** no vulnerability fixed; OSV query for the new crates rfd 0.15.4 and windows-sys 0.59.0 returned no advisories (2026-11-23); KEV not applicable
- **Affected:** `P2P-AI-Desktop/core/{build.rs,setup-bundle.list,src/bundle.rs,src/virt.rs}`, `P2P-AI-Desktop/app/src-tauri/src/main.rs`, `deploy/volunteer/{setup.sh,options.json,images.lock}`, `deploy/peer-node/setup.{sh,ps1}`
- **What changed:** the app embeds only git-tracked setup files (secret-shaped names refused twice) and writes them under `%APPDATA%\P2P-AI` / `~/.p2p-ai` (0700) or an empty chosen folder, refusing links and never touching files it did not write; images come from digest-pinned `images.lock` entries or local builds; four allow-listed virtualization fixes run fixed commands, elevating only through UAC or polkit; the deprecated node languages are refused by default (ADR-034).
- **Accepted risk:** the Windows VM (3 extra rights, SECURITY-LOG 2026-11-12) is now preselected for new setups. It is still confirmed twice before Set up, and setup leaves it out where it cannot run. The "Do it for me" Windows feature step runs `dism` elevated after the UAC prompt; the WSL restart stops every WSL distribution (the app warns first).
- **Why it is secure now:** least functionality and deny by default (NIST CM-7, AC-6), integrity of shipped and pulled content (NIST SI-7, SLSA), no path traversal or link following (CWE-22, CWE-59), owner-only storage of keys (CWE-732).
- **Verification:** [../HistoryTest/runs/2026-11-23_095909Z_desktop-bundle_14259fc](../HistoryTest/runs/2026-11-23_095909Z_desktop-bundle_14259fc/RUN.md) (bundle tests incl. links, foreign folders, edited files), [../HistoryTest/runs/2026-11-23_095932Z_volunteer-options_14259fc](../HistoryTest/runs/2026-11-23_095932Z_volunteer-options_14259fc/RUN.md) (deprecated-node refusal, options checks), [../HistoryTest/runs/2026-11-23_095951Z_dependency-scan_14259fc](../HistoryTest/runs/2026-11-23_095951Z_dependency-scan_14259fc/RUN.md).

## 2026-11-23 — Image builds keep working with SELinux enforcing (Podman machines)
- **Type:** hardening
- **CVE / CWE / advisory:** none
- **Severity:** none
- **Affected:** 20 Dockerfiles under `deploy/` and `P2P-AI-Distributed/CPP/Dockerfile`; the socket-volume mounts in `deploy/volunteer/compose.yml`, `compose.windows.yml`, `compose.docker-tests.yml`
- **What changed:** the APT snapshot installer is mounted from a one-file `scratch` build stage instead of from the build context. On a Podman machine with SELinux enforcing the old mount was refused, and the only other way round it would have been to disable SELinux labelling. The socket volumes get `z` (shared label) on every mount: the tmpfs otherwise took the private MCS label of the first container, and the runner could not create its socket. `z` only opens the volume to the containers that mount it.
- **Why it is secure now:** SELinux stays enforcing on Podman machines (Red Hat guidance, CLAUDE.md section 3); the installer is still not left in any image layer, and the pinned snapshot, signature and hash checks are unchanged (CWE-494, NIST CM-2).
- **Verification:** [stage mount on Docker and Podman](../HistoryTest/runs/2026-11-23_072916Z_container-engine_e8e3aa2/RUN.md); `scripts/check-dockerfile-pins.py`: 39 Dockerfiles, 0 violations. PC runs 1-2 found the problems ([run](../HistoryTest/runs/2026-11-23_072914Z_container-engine_671afd5/RUN.md)); run 4 on the Hyper-V machine passes with SELinux enforcing: both isolation probes 26/26, limits in force ([run](../HistoryTest/runs/2026-11-23_111502Z_container-engine_8450e14/RUN.md)).

## 2026-11-23 — Test scripts: engine choice allow-listed; internal-network check fails closed on Podman
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-78, CWE-88, CWE-117
- **Severity:** none (test tooling, not shipped)
- **Affected:** `scripts/container-engine.sh` (new), `scripts/container_engine.py` (`tmpfs_owner`), 13 Python and 10 shell test scripts
- **What changed:** the test scripts take the engine from `P2P_CONTAINER_ENGINE` through an allow-list (`auto`, `docker`, `podman`); any other value stops them with exit 2 and is not echoed. On Podman `docker` is a function that runs the fixed name `podman` with `"$@"`. The peer-node relay check counts a Podman network as isolated only when it is internal and Podman is rootless (rootful Podman fails, as in `setup.sh`). tmpfs owner options are built from integers only. `site-image-smoke.sh` allows only the engine's own bridge range for the admin routes.
- **Why it is secure now:** no environment text can become a program or an option (CWE-78, CWE-88); the isolation check fails closed (NIST SC-7); runner mounts stay owned by the non-root runner user on both engines (NIST AC-6).
- **Verification:** [unit tests](../HistoryTest/runs/2026-11-23_031605Z_container-engine_82ee42d/RUN.md) (bad values refused, not echoed); [scripts on both engines](../HistoryTest/runs/2026-11-23_031636Z_container-engine_82ee42d/RUN.md).

## 2026-11-23 — Design only: security plan for Nexus Engine models and shared tools (ADR-033, proposed)
- **Type:** hardening (design; no code changed)
- **CVE / CWE / advisory:** none. Planned controls for CWE-306, CWE-639, CWE-359, CWE-862, CWE-441, CWE-706, CWE-250, CWE-400, CWE-494, OWASP LLM01.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** docs/features/nexus-engine-integration-design.md, docs/DECISIONS.md (ADR-033).
- **What changed:** recorded that Nexus Engine's proxy and runtime have no authentication and keep caller-keyed memories and artifacts, so P2P-AI may only use them through a token-protected, stateless "P2P-AI profile"; control routes never pass the gateway; the gateway (not the model host) runs tool loops; OS-prefixed tools route strictly; shared coding-agent tools are read-only by default with owner approvals.
- **Why it is secure now:** nothing is exposed yet; the plan sets deny-by-default rules before any build (NIST SSDF PW.1, NIST AC-3, AC-6, IA-3).
- **Verification:** docs checks, [HistoryTest run](../HistoryTest/runs/2026-11-23_093802Z_docs_1b683da/RUN.md).
## 2026-11-23 — Resident split head: per-request authorization kept, bounded stdin protocol
- **Type:** hardening (new mode with its controls)
- **CVE / CWE / advisory:** none. Controls for CWE-345, CWE-294, CWE-20, CWE-400, CWE-770, CWE-117, CWE-214, CWE-532, CWE-78, CWE-88, CWE-404.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:**
  - `P2P-AI-Distributed/CPP/runtime/src/stage_head.cpp`, `stage_head_main.cpp`, `include/p2pgpu/stage_head.hpp`
  - `P2P-AI-Nodes/Go/internal/shard/resident.go`, `config.go`, `runner.go`, `prepare_*.go`, `cmd/p2pshard`
  - `internal/splitlocal/run.go`
- **What changed:**
  - `p2p_stage_head --mode serve` keeps its layers loaded. Each request still has its plan verified on its own (pinned gateway key, lifetime, model digest, this node as stage 0). The plan must also assign exactly the loaded layer range, and the tail still enforces single use.
  - Every protocol length is checked against the existing caps (plan 32 KiB, prompt 1 MiB, 4096 tokens) before a byte is read. Lines are capped at 128 bytes. A malformed line ends the head (fail closed). Error details are printable ASCII and at most 300 bytes. stdin and stdout are in binary mode on Windows.
  - The KV cache is reset at the start of every session (StageHead::open), so no request's context reaches the next.
  - p2pshard sends the plan and prompt only through a private pipe to its own child, never argv or a file. It bounds every answer length (output cap, 4 KiB details) before reading.
  - On the run deadline p2pshard kills the head and starts a fresh one for the next request. On Linux the head gets Pdeathsig, so it never outlives p2pshard.
- **Why it is secure now:** keeping the process alive changes no authorization (NIST AC-3, IA-3; CWE-345, CWE-294). Every input stays bounded (CWE-400, CWE-770). A stuck head cannot hold the node (NIST SC-5).
- **Accepted risk:** the head's GPU memory and its identity seed stay in memory while p2pshard runs (before, only for one request). `head.mode` `per_request` restores the old lifetime.
- **Verification:** HistoryTest/runs/2026-11-23_082354Z_sharded_4e1fb82 (serve protocol malformed-input tests; Go deadline, crash and oversize-answer tests with the race detector), `2026-11-23_082354Z_split-sessions_4e1fb82` (forged plan refused through a resident head), `2026-11-23_082354Z_split-helper_4e1fb82`. gitleaks: no leaks.
## 2026-11-23 — git_commit: checkpoints and patches made by an agent
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-77, CWE-93, CWE-150, CWE-362, CWE-367, CWE-400, CWE-639
- **Severity:** n/a (new code)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/commit_tools.go`, `commit_patch.go`, `projects_api.go` (`saveSnapshotIf`, the patch route), `node_workspace_delta.go`
- **What changed:** `git_commit` is write class: the editor role, and a per-call approval in agent runs and MCP exec sessions. Unknown arguments and modes are refused. The message is checked (UTF-8, at most 4,000 bytes), carriage returns become line feeds and other control characters are removed; it is stored as text and never reaches a command line. What becomes the version is decided by the existing delta checks (hashes, scan, conflicts). The checkpoint is saved only at the version the delta made; if the project moved on, no checkpoint is made. The starting point is added under the project lock, so two first calls cannot both add one. The patch is built from validated manifests only (relative paths, no `..`); body lines git would read as the end of the message or a diff start are indented; binary, oversized or too-different files are listed instead of inlined; the patch stops at 8 MiB; it is served as `text/plain` attachment with `nosniff` and `no-store`, to viewers of the project only.
- **Why it is secure now:** no model text becomes a command or a header (CWE-77, CWE-93; ASVS V5.3); changes need a person's approval (NIST AC-3, OWASP LLM06); integrity of the version comes from the existing delta checks (NIST SI-7); bounded work (CWE-400).
- **Verification:** `commit_tools_test.go` (viewer 403, bad arguments 400, control characters removed, one starting point, a real `git am` of the patch with a hostile message body, 150 random edits applied by real `git apply`, a deleted previous checkpoint gives 409); PC run linked from docs/features/git-commit-tool.md section 8.

## 2026-11-23 — Gateway replicas: node approvals and the node signing key shared through Redis
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-362, CWE-400, CWE-636
- **Severity:** n/a (before, an approval or revocation on one replica was unknown to the others: a revoked node could still be used through another replica)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/shared_nodes.go`, `node_approval.go`, `server.go`
- **What changed:** with `GATEWAY_REDIS_URL`, approvals are a Redis hash changed only by Lua scripts (cap check and version bump in one step); each replica reloads within 2 s; every record is validated before use, and a replica refuses to start on a damaged table. When Redis cannot be read the last good copy is used for at most 30 s, then dispatch fails closed and approving answers 503. A replica whose node signing key differs from the stored one refuses to start.
- **Why it is secure now:** one source of truth for which nodes may work (NIST AC-3, AC-2(3) for revocation), failing closed when it is unreachable (CWE-636, NIST SC-24); bounded table (CWE-400).
- **Verification:** `shared_nodes_test.go` incl. `TestSharedApprovalsRealRedis`; HistoryTest/runs/2026-11-23_034334Z_gateway_11b3f9b (pass, real Redis, `-race`).

## 2026-11-23 — Agent tools rerun_failures and format_check; option-like file names in the checker programs
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-88, CWE-20, CWE-22, CWE-117, CWE-400, CWE-94
- **Severity:** n/a (the option-like file name issue was found while building `format_check`; no report or known use. A project file named `-w.go` could have been read by `gofmt -l` in `diagnostics` as a flag; in the sandbox, on a throw-away snapshot)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/rerun_failures_tool.go`, `format_tools.go`, `quality_tools.go` (shared head), `node_workspace_sandbox.go`
- **What changed:** `rerun_failures` takes the failed test names back from the caller and checks each against a per-framework allow-list; none may start with `-`; pytest names go after `--`, cargo names after `--exact`, go names are quoted into one anchored `-run` pattern; exec class with per-call approval. `format_check` runs fixed, read-only programs (`gofmt -d`, `rustfmt --check`, `clang-format --dry-run`, a whitespace scan), chosen from an allow-list, each under the runner's 4096-byte argument limit. The shared file walk now passes names starting with `-` as `./name`.
- **Why it is secure now:** no caller text becomes an option or program text (CWE-88, CWE-94; ASVS V5.3.8); project code only runs with an approval (NIST AC-3, OWASP LLM06); bounded input and output (CWE-400).
- **Verification:** hostile-name tests for every framework, a real `gofmt` run on a file named `-w.go` (left unchanged), a test that no format program holds a write flag; HistoryTest/runs/2026-11-23_033343Z_gateway_06b9c7f (pass), 2026-11-23_033522Z_toolkits_06b9c7f (pass); the earlier full run 2026-11-23_032941Z_gateway_856530f failed one bundle count test, fixed.

## 2026-11-23 — Desktop app sign-in with universal accounts (ADR-030 A3)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new feature); controls for CWE-352, CWE-208, CWE-330, CWE-522, CWE-532, CWE-362, CWE-613, CWE-295, CWE-319, CWE-78, CWE-88, CWE-400
- **Severity:** n/a
- **Affected:** `P2P-AI-Desktop/core/src/account.rs`, `core/src/admin.rs`, `app/src-tauri/src/account_cmds.rs`, `app/src/pages/Account.tsx`
- **What changed:** native sign-in per RFC 8252: a listener on 127.0.0.1 with a random port, one matching callback, loopback peers only, 5 s reads, 8 KiB, closed after 5 minutes or Cancel. PKCE S256 and a 256-bit state from the OS CSPRNG, compared in constant time. The home must be `https://` (Mozilla roots, no redirects, no proxy, 15 s, 64 KiB); `http://` is allowed only on 127.0.0.1 or [::1] with a port (DEV ONLY). The refresh token lives only in the OS keychain and never crosses the IPC. Refreshes run under one lock, and the rotated token is stored first. A refused refresh forgets the sign-in; 429 keeps it. The browser starts without a shell (rundll32 on Windows). The gateway check sends the token only to this setup's gateway over TLS to the stack CA, and refuses the shared `volunteer-gw` id.
- **Why it is secure now:** RFC 8252, RFC 7636, RFC 6749 10.12; NIST IA-2, IA-5, SC-8, AC-2; OWASP ASVS V3 and its OAuth and OIDC chapter.
- **Verification:** core unit tests, live test against the real account service (7 steps incl. forged callback and revoke of the latest token), UI smoke 72/72: HistoryTest/runs/2026-11-23_031537Z_desktop_32f7a22, 2026-11-23_031721Z_desktop_32f7a22, 2026-11-23_031734Z_desktop_32f7a22.

## 2026-11-23 — Accepted risk: keyring's Linux Secret Service crates are unmaintained (desktop app)
- **Type:** accepted risk
- **CVE / CWE / advisory:** RUSTSEC-2026-0370 (zvariant 5.15.1), RUSTSEC-2026-0371 (zbus_names 4.3.5), RUSTSEC-2026-0372 (zvariant_derive 5.15.1); informational "unmaintained", no vulnerability, no CVE
- **Severity:** none scored (informational)
- **Affected:** `P2P-AI-Desktop/app/src-tauri` Linux builds, through keyring 4.2.0 -> zbus-secret-service-keyring-store 1.0.1 -> zbus 5.19.0
- **What changed:** nothing to fix: the crates moved into zbus 6, and keyring's store still uses zbus 5. The IDE carries the same accepted risk (its SECURITY-LOG). `cargo audit` reports these as warnings only, so CI is unaffected. `chrono` (RUSTSEC-2026-0543, unmaintained) was already in the lock.
- **Why it is acceptable:** no known vulnerability; the crates only encode D-Bus messages to the local Secret Service. Revisit when keyring moves to zbus 6.
- **Verification:** OSV.dev querybatch of all 512 locked crates on 2026-11-23: HistoryTest/runs/2026-11-23_031200Z_desktop_32f7a22.

## 2026-11-23 — Split helper p2psplit: name-constrained local CA, owner-only state, Windows OWNER RIGHTS, model size cap
- **Type:** hardening (new feature with its controls), plus two accepted risks
- **CVE / CWE / advisory:** none. Controls for CWE-295, CWE-732, CWE-426, CWE-78, CWE-88, CWE-20, CWE-400, CWE-117, CWE-250.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:**
  - `P2P-AI-Nodes/Go/internal/splitlocal/*`, `cmd/p2psplit`, `internal/shard/perms_windows.go`, `internal/shard/runner.go`
  - `P2P-AI-Distributed/CPP/runtime/src/secure_file.cpp`, `stage_worker.cpp`, `stage_head.cpp`
  - `deploy/volunteer/compose.split.yml`, `setup.sh`, `options.json`
  - `P2P-AI-Desktop/core/src/split.rs`, `app/src-tauri/src/main.rs`, `app/src/pages/Split.tsx`
- **What changed:**
  - The helper's CA is name-constrained (critical) to host.docker.internal, host.containers.internal, 127.0.0.0/8 and the stages' SPIFFE trust domain. Its private key is used once in memory and never stored. The gateway trusts it through `SSL_CERT_DIR`, so trusting it cannot let anyone impersonate another site (RFC 5280 4.2.1.10).
  - `split/` is owner-only (0700/0600 on POSIX; a protected DACL for this account, SYSTEM and Administrators on Windows). It holds the stage keys, seeds and 0600 copies of the volunteer secrets. Only `split-gateway/` (pipelines file and CA certificate) is mounted, read-only.
  - `p2psplit run` fetches the gateway's plan key over TLS pinned to the stack's own CA and refuses a gateway whose id differs from `.env`.
  - The desktop app starts only `<setup>/split-bin/p2psplit[.exe]` with a fixed argument list (no PATH lookup, no webview-supplied values), hidden and at below-normal priority. It stops it on exit. Log and state text is bounded and stripped of control characters before the view shows it. The view renders text only.
  - The helper refuses to run as root. The children die with it: Pdeathsig on Linux, a kill-on-close job object on Windows.
  - Windows: OWNER RIGHTS (S-1-3-4) on a secret file is accepted only when the owner is this account, SYSTEM or Administrators, the same set already allowed access.
  - `--max-model-bytes` replaces the fixed 8 GiB model cap with a bounded option (1 MiB to 4 TiB). p2pshard sets it to the actual file size.
- **Why it is secure now:** trust is scoped by name constraints (CWE-295, NIST SC-8, IA-3). Secrets stay owner-only and are never mounted (CWE-732, NIST AC-6). Program and arguments are fixed (CWE-426, CWE-78, CWE-88). Untrusted file text is bounded and cleaned (CWE-20, CWE-117, CWE-400).
- **Accepted risks:**
  - On Windows the helper is stopped with TerminateProcess when the app exits, so p2pshard does not deregister. The gateway marks it offline after missed heartbeats.
  - On Linux the head listens on the docker0 address, which other containers on the default bridge can also reach. Every request still needs a valid HMAC signature and a fresh signed plan.
- **Verification:** HistoryTest/runs/2026-11-23_065859Z_split-helper_73f55e5 (helper e2e 9/9, including folder modes, no private key in the gateway folder and the CA constraints), `2026-11-23_065901Z_split-helper_73f55e5` (Go 24/24), `2026-11-23_065901Z_sharded_73f55e5` (C++ 326/0, ctest 19/19, Windows build). The maintainer PC run at d6d61cd2 (`2026-11-23_065913Z_split-sessions_d6d61cd`) found the OWNER RIGHTS and model-cap faults. PC re-runs passed: `2026-11-23_070000Z_split-sessions_1a085e5` (0.5B and 32B 11/11 each, no workaround) and `2026-11-23_073500Z_split-helper_ad50b30` (Docker Desktop path 6/6 for both models).

## 2026-11-23 — Split sessions: signed per-request plans, p2pshard request authentication, Windows file permission checks
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none. Controls for CWE-294, CWE-345, CWE-208, CWE-74, CWE-78, CWE-214, CWE-532, CWE-377, CWE-400, CWE-770, CWE-732, CWE-601, CWE-605, CWE-787.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:**
  - `P2P-AI-Gateways/Go/internal/gateway/sharded_pipelines.go`, `server.go`, `config.go`
  - `P2P-AI-Nodes/Go/internal/shard/*` and `cmd/p2pshard`
  - `P2P-AI-Distributed/CPP/runtime/src/secure_file.cpp`, `mtls_transport.cpp`, `stage_worker.cpp`, `stage_head.cpp`, `ggml_stage.cpp`
- **What changed:**
  - The gateway signs plans only from the admin's pipelines file, and sends them only to the configured head node. Each attempt gets a fresh plan, and each plan is audit-logged (NIST AC-3, AU-2).
  - p2pshard accepts a request only with a valid HMAC-SHA256 signature from the gateway (constant-time compare), a timestamp within ±300 s and an unused nonce. The nonce cache is bounded and refuses new nonces when full. The body is bounded and validated before anything runs.
  - The head runs with a fixed argument vector and no shell. The prompt and plan go to 0600 O_EXCL files in a 0700 directory that is removed after the run. Output and run time are bounded, and only one run happens at a time (others get 429).
  - Chat content cannot forge ChatML turns: it travels as base64, and the markers are inserted by token id.
  - On Windows, the stage seed, the trust file and p2pshard's secrets are checked against their DACLs: only this account, SYSTEM and Administrators may hold access to a secret, and nobody else may write a trust file. Sockets are not inheritable. The listener uses `SO_EXCLUSIVEADDRUSE`, because Windows' `SO_REUSEADDR` would allow port hijacking (CWE-605).
  - `connect` waits with `poll` instead of `select`: `FD_SET` is out of bounds for descriptors at or above `FD_SETSIZE` (CWE-787).
- **Why it is secure now:** deny by default at every hop (NIST AC-3, IA-3). Replay protection works at two layers: the request nonce and the tail's plan ledger (CWE-294). Secrets are owner-only on both platforms (CWE-732, NIST AC-6). Bounds apply to every input (CWE-400, CWE-770).
- **Accepted risks:**
  - p2pshard on Windows checks the secret file's DACL by path, then reads it by path (a narrow TOCTOU window on operator-owned files).
  - The plan header is public by design: it is an authorization bound to its peers and digest.
  - The plain-HTTP gateway-to-p2pshard link is for loopback and tests only; use `tls_cert`/`tls_key` across machines.
- **Verification:** HistoryTest/runs/2026-11-23_044252Z_split-sessions_d6d61cd (e2e 11/11), `..._d6d61cd-2` (unit tests, including replay, forged signature, malicious bodies and redirect refusal), `2026-11-23_044252Z_sharded_d6d61cd` (C++ 317/0, 141/0, ctest 19/19), `..._d6d61cd-2` (Windows build). gitleaks: no leaks in the new runs.

## 2026-11-23 — Desktop app verifies the master's P2P-AI-Stuns list (ADR-032 phase 5)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-345, CWE-347, CWE-294, CWE-694, CWE-20, CWE-400, CWE-79, CWE-209
- **Severity:** not scored; new feature, dormant until the master address and root key ship, KEV no
- **Affected:** `P2P-AI-Desktop/core/src/master_list.rs`, `core/Cargo.toml` (ring 0.17.14, already locked through ureq/rustls), `app/src-tauri/src/main.rs`, `app/src/ipc.ts`, `pages/Connectivity.tsx`, `pages/Setup.tsx`
- **What changed:** the app shows STUN servers from the master only after verifying the master's two-level Ed25519 signatures under pinned root keys (the online key certificate lasts at most 120 days, a list at most one hour). The parse refuses duplicate keys, floats and unsafe integers. Every entry is shape-checked, and the page renders hosts as text. Nothing is fetched when the setup opted out or no master is configured. The fetch is https with verified TLS, no redirects and a 1 MiB cap; plain http is allowed only to loopback (INSECURE, DEV ONLY). Error texts are fixed sentences. A list from the Setup page's button still passes the STUN field's pattern and the Rust option checks.
- **Why it is secure now:** origin authentication of distributed data (NIST SC-8, SI-7; SP 800-57 key levels), replay limits (CWE-294), opt-out honoured (NIST CM-7, ADR-032 M1), fail closed (CWE-636). Dependency check: osv.dev has no advisory for crates.io ring 0.17.14 (queried 2026-11-23). cargo audit is not installed in this cloud; run it on the PC.
- **Verification:** registry-signed vectors (tampered, other root, wrong kind, expired, future, duplicate keys), a live test against the running registry with a self-registered `p2preach stuns`, and UI smoke 72/72: [run](../HistoryTest/runs/2026-11-23_031548Z_desktop-stuns_fb48f8e/RUN.md).

## 2026-11-22 — Podman: no stack without its resource limits; correction to the 2026-11-21 rootless result
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-400 (uncontrolled resource consumption), CWE-732 (modes on a shared drive)
- **Severity:** not scored; Podman support is new and experimental, no release affected. KEV no.
- **Affected:** `deploy/volunteer/setup.sh` (Podman preflight, certificate helpers on podman machine)
- **What changed:** rootless Podman must report the `memory`, `pids` and `cpu` cgroup controllers in `podman info`, or setup stops with exit 3 before building. On a podman machine the certificate helpers run as the image's non-root user (the host uid cannot be mapped), and the gateway-key modes step accepts a key that the shared drive already makes readable; setup says that `tls/` is then protected by the folder's host permissions. The CA key is still never mounted.
- **Why it is secure now:** the memory, CPU and process limits are never silently dropped (fail closed, NIST SC-6, CWE-400); helpers never run as root (NIST AC-6).
- **Correction:** the 2026-11-21 entry said rootless Podman passed. Its isolation probes did pass, but that run was on cgroup v1 without controllers, so the containers had no resource limits. That configuration is refused now.
- **Verification:** [HistoryTest/runs/2026-11-22_195800Z_container-engine_78d5d2e](../HistoryTest/runs/2026-11-22_195800Z_container-engine_78d5d2e/RUN.md) (PC, Podman 5.8.10 WSL machine); volunteer suites pass (92 passed, 6 skipped).

## 2026-11-22 — One status read in flight per path (Go node); separate in-flight pool for status reads (ollama-guard)
- **Type:** hardening (availability)
- **CVE / CWE / advisory:** none. CWE-770 (requests that were given up on still held the guard's in-flight slots), CWE-400; NIST SC-5.
- **Severity:** no CVSS (not a vulnerability). Behind a shared guard, status reads and chats refused each other, so most requests got "no capacity".
- **Affected:** `P2P-AI-Nodes/Go/internal/node/ollama.go`; `deploy/ollama_guard.py`.
- **What changed:** a Go node keeps at most one read per status path in flight and never starts a second while one runs; a `429` or `503` on a status read uses the last good reading. The guard gives status GETs a second pool the size of `GUARD_MAX_CONCURRENT`.
- **Why it is secure now:** both guard pools stay bounded; the in-flight total is at most twice the setting, and only the read-only status GETs use the second pool. Inference calls keep their own limit unchanged (CWE-770). Every node read is still bounded by `StatusColdTimeout` (CWE-400). A stand-in reading is the node's own, at most 60 s old, and the policy still checks every job against it (NIST AC-3). A refused connection, an open breaker or any other status still fails at once. Writing to these rules does not by itself make the system compliant; formal compliance needs an assessment.
- **Verification:** see the CHANGELOG entry of the same date. gitleaks is not installed in this environment; the recorder's built-in secret scan ran instead. PC confirmation 2026-11-23: 150/150 answered, 0 guard refusals ([run](../HistoryTest/runs/2026-11-23_015839Z_load_f873d32/RUN.md)).

## 2026-11-22 — PC CI: npm audit gate for the IDE's VS Code extension
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-1395 (dependency on a vulnerable third-party component)
- **Severity:** n/a
- **Affected:** `scripts/local-ci.json` (P2P-AI-IDE checks)
- **What changed:** the PC runner now runs `scripts/npm_audit_gate.py vscode-extension` and the extension's type check and unit tests on every IDE commit that has `vscode-extension/package.json`. `npm ci --ignore-scripts` keeps install scripts from running.
- **Why it is secure now:** new npm dependencies in the extension are scanned the same way as the app's (SSDF RV.1, NIST RA-5, SI-2).
- **Verification:** HistoryTest/runs/2026-11-22_112639Z_local-ci_5f9558f (14/14, gate passed).

## 2026-11-22 — url crate 2.5.9 (RUSTSEC-2026-0592)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** RUSTSEC-2026-0592 (`url` < 2.5.9). It was found by `cargo audit` on the PC run of P2P-AI-IDE PR #23 on 2026-11-22. Its CVE alias, CVSS, EPSS and KEV status were not looked up here; check them with `cargo audit`.
- **Severity:** not recorded (see above)
- **Affected:** `P2P-AI-Nodes/Rust/Cargo.lock`, `P2P-AI-Desktop/app/src-tauri/Cargo.lock` (`url` 2.5.8)
- **What changed:** `cargo update -p url --precise 2.5.9` in both, which also moves `form_urlencoded` 1.2.2 -> 1.2.3. No source changes.
- **Why it is secure now:** the fixed upstream release is in use (NIST SI-2, SSDF RV.2).
- **Verification:** Rust node `cargo test --locked` passes: HistoryTest/runs/2026-11-22_103459Z_node-rust_69136f1. The desktop shell can't be built in the cloud (no gtk), so the PC local-ci desktop check covers it.

## 2026-11-22 — Website sign-in with universal accounts (ADR-030 A3)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new feature); controls for CWE-352, CWE-294, CWE-287, CWE-269, CWE-312, CWE-362, CWE-613, CWE-918, CWE-601, CWE-319
- **Severity:** n/a
- **Affected:** `P2P-AI-Web/TypeScript/src/lib/universal-accounts.ts`, `src/app/api/auth/account/*`, `src/lib/gateway.ts`, `src/app/api/auth/logout/route.ts`; `P2P-AI-Gateways/Go/internal/accounts/config.go`
- **What changed:** OAuth code flow with PKCE S256 and a 256-bit state bound to an HttpOnly cookie, single use, 10 minutes. The website talks only to the configured home (no redirects, 10 s, 64 KiB). The profile must match the token's account. A home account never joins a local password user with the same e-mail (409). New users are role `user` with no usable password. Refresh tokens are sealed with `WEB_DATA_KEY` (AAD = user id). One refresh at a time per user, so rotation never reuses a token. A refused refresh ends that person's website sessions; a 429 does not. Sign-out revokes at the home. The account service now accepts loopback http web-client redirects with an explicit port (SECURITY-WARNING, DEV ONLY); `localhost` names and other addresses stay refused.
- **Why it is secure now:** RFC 6749 10.12 and RFC 7636; OWASP ASVS V3 (session management) and its OAuth and OIDC chapter; NIST IA-2, SC-8, SC-28, AC-6, AU-2.
- **Verification:** 26 unit tests with a fake home, plus the real end-to-end `scripts/web_accounts_e2e.py` (21 checks pass): HistoryTest/runs/2026-11-22_015622Z_web_c4c9408, 2026-11-22_015640Z_accounts_c4c9408, 2026-11-22_015651Z_web_c4c9408.

## 2026-11-22 — Volunteer gateway: account tokens only with a unique gateway id
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-1188 (insecure default), CWE-798
- **Severity:** n/a
- **Affected:** `deploy/volunteer/setup.sh`, `deploy/volunteer/compose.accounts.yml`, `deploy/volunteer/options.json`
- **What changed:** `--accounts-homes` is allow-listed (1-8 `https://host[/path]|<43-char key>` entries), works only in local mode, and refuses the shared default `GATEWAY_ID` `volunteer-gw`, because a token for that audience would work at every volunteer gateway with that id. The accounts key is a generated 0600 secret file, kept across `--force`. The option is opt-in through an overlay, so older setups without the secret file keep starting.
- **Why it is secure now:** audience separation of bearer tokens (RFC 8707, NIST IA-2); secrets in files, not the environment (CWE-214).
- **Verification:** `scripts/test_volunteer_roles.py` 22/22 incl. 8 refusals: HistoryTest/runs/2026-11-22_014353Z_volunteer_fe64748.

## 2026-11-21 — Podman support: internal networks only on rootless Podman, fully qualified images
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-78 / CWE-88 (engine name from the environment), CWE-1357 (image source), CWE-668 (internal network reaching the host)
- **Severity:** not scored; new code path, no release affected. KEV no.
- **Affected:** `deploy/volunteer/setup.sh` (`--engine`, `check_networks_podman`), `deploy/volunteer/compose.podman.yml`, `scripts/container_engine.py`, `scripts/p2p.py`, `scripts/release.py`, `scripts/release_app.py`, `scripts/check-dockerfile-pins.py` (D9), `P2P-AI-Desktop/core/src/engine.rs` and the app shell (W3), image references in about 50 files
- **What changed:** the container engine is one of two fixed command names (`docker`, `podman`); any other value of `P2P_CONTAINER_ENGINE` or `--engine` is refused and not echoed (CWE-117). Docker keeps internal networks without a host address through `inhibit_ipv4`; Podman has no such option, so the internal-network check on Podman allows only rootless Podman and stops the stack (exit 5) otherwise. Unknown output from `podman info` counts as rootful. All images name their registry, and rule D9 fails a short name. `--docker-tests` (the broker that holds the engine socket) is refused on Podman. Rootless helpers that write into the user's folders run with `--userns=keep-id` as the user, never as root.
- **Why it is secure now:** fail closed on the network boundary (NIST SC-7, CM-6); allow-listed command names (CWE-78, CWE-88); least privilege for build helpers (NIST AC-6); image sources fixed in the reference (SLSA, CWE-1357).
- **Evidence for the rootless rule (2026-11-21, Podman 5.6):** rootful: a container on an `--internal` network reached a listener on the host through the bridge gateway. Rootless (pasta): from an internal network the gateway, the host's address, `169.254.1.2` and `host.containers.internal` were unreachable, while the same listener was reachable with host loopback mapped on purpose (positive control). Not yet tested on `podman machine` (Windows, macOS); its default is rootless.
- **Verification:** [HistoryTest/runs/2026-11-21_165000Z_container-engine_003c9ed](../HistoryTest/runs/2026-11-21_165000Z_container-engine_003c9ed/RUN.md) (Podman 5.6 rootful and rootless, network test), [HistoryTest/runs/2026-11-21_173627Z_container-engine_003c9ed](../HistoryTest/runs/2026-11-21_173627Z_container-engine_003c9ed/RUN.md) (unit tests), [HistoryTest/runs/2026-11-21_174859Z_desktop_7548d96](../HistoryTest/runs/2026-11-21_174859Z_desktop_7548d96/RUN.md) (desktop app).

## 2026-11-21 — P2P-AI-Stuns sign-up (ADR-032 phase 4)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-345, CWE-294, CWE-319, CWE-601, CWE-117, CWE-732, CWE-798, CWE-20, CWE-406
- **Severity:** not scored; new opt-in server, dormant until a registry address is set, KEV no
- **Affected:** `P2P-AI-Nodes/Go/cmd/p2preach/stunscmds.go`, `main.go`; `deploy/Dockerfile.stuns`; `deploy/stuns/compose.yml`; `scripts/release.py`
- **What changed:** a STUN server can now sign its own registration and send it to the master registry. The seed stays in a 0600 file (created with a CSPRNG and never logged). The registry URL must be https with verified TLS 1.2+, and redirects are not followed. Plain http is allowed only with `--allow-http` (INSECURE, DEV ONLY), which is logged. Only the status and a `[a-z_]` code from the registry's answer are printed. Every setting is allow-list checked, and the register loop stops when the responder stops. The container runs from `scratch` as UID 10008 with a read-only root, no capabilities, no-new-privileges and limits, and publishes only 3478/udp.
- **Why it is secure now:** signed, short-lived, replay-checked sign-ups (NIST SC-8, SC-12); encrypted, verified transport (NIST SC-8, SP 800-52r2); least functionality (NIST CM-7, CIS Docker 4.1, 4.3, 5.3, 5.12, 5.25); fail closed on bad input (NIST CM-6, SI-10).
- **Verification:** `stunscmds_test.go` (format and signature, refusals, unverified TLS refused, redirect not followed, injected answer reduced to `unknown`, retry loop), the Compose hardening check (14/14), and the private master runs against the real registry: [run](../HistoryTest/runs/2026-11-21_182017Z_stuns_e365c82/RUN.md).

## 2026-11-21 — Bounded backend status reads in the TypeScript, Rust and C++ nodes
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400 addressed
- **Severity:** n/a (availability hardening, no known exploit)
- **Affected:** `P2P-AI-Nodes/TypeScript/src/{http,ollama}.ts`, `P2P-AI-Nodes/Rust/src/{http,ollama}.rs`, `P2P-AI-Nodes/CPP/src/{http,ollama}.cpp`, `src/p2p.hpp`
- **What changed:** status reads of the node's own Ollama wait at most 2 s (30 s with nothing cached), then fall back to the node's last good reading, at most 60 s old; a read time-out no longer opens the backend breaker.
- **Why it is secure now:** a busy or slow backend can no longer hold up the heartbeat or a job acknowledgement (CWE-400, NIST SC-5). The fallback is only the node's own earlier reading and expires, the policy still checks every job against it (NIST AC-3), and a backend that cannot be reached still fails fast: lookup and connect failures still open the breaker, and an open breaker is never answered from the cache (fail closed, NIST SI-17). Rust limitation: ureq checks its deadline before the connect, so a name lookup that alone outlasts the bound is reported as a read time-out; the read still fails and the cached reading still expires.
- **Verification:** new `status_timeout` tests in each node; full suites [TypeScript](../HistoryTest/runs/2026-11-21_194750Z_node-ts_ee0c5fd/RUN.md), [Rust](../HistoryTest/runs/2026-11-21_194750Z_node-rust_ee0c5fd/RUN.md), [C++](../HistoryTest/runs/2026-11-21_194827Z_node-cpp_ee0c5fd/RUN.md), all pass.

## 2026-11-21 — Browser cannot reach Ollama: tested; model copy without a download
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-78, CWE-214, CWE-367, CWE-494, CWE-532 addressed by design
- **Severity:** n/a (test tooling)
- **Affected:** `scripts/p2p.py` (`docker-p2p` `--no-pull`, `--e2e-check`, `--browser`), `P2P-AI-Web/TypeScript/tests/compose/p2p-route.spec.ts`, `playwright.config.ts`, `deploy/smoke.py`
- **What changed:** a real-browser test proves on the Compose stack that the browser talks only to the web origin, the app's CSP has `connect-src 'self'`, and every Ollama address (service names and host port 11434) is unreachable from the browser, with a control that loads (NIST SC-7, AC-4; MASTER-TODO "Real browser test ... cannot reach Ollama"). `--no-pull` copies a model from a local folder into the run's volume.
- **Why it is secure now:** the copy runs in a container with no network, no capabilities, no new privileges, a read-only root and the source mounted read-only; model name parts are allow-listed (CWE-22), symbolic links refused (CWE-59), paths passed as arguments to a fixed script (CWE-78), and every blob checked with `sha256sum` after the copy and before use (CWE-367, CWE-494, NIST SI-7). Secrets reach e2e_check and Playwright through the environment only (CWE-214), the run's other secrets are removed from Playwright's environment, and the probes print only net:: error names (CWE-532). The web URL for Playwright must be loopback (CWE-918).
- **Verification:** cloud run [pass](../HistoryTest/runs/2026-11-21_182844Z_docker-p2p_d372a09/RUN.md); runner unit tests [run](../HistoryTest/runs/2026-11-21_181540Z_p2p-runner_ecf8cbd/RUN.md).

## 2026-11-21 — Exact package versions in the two TEST ONLY Alpine images
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-1357 (reliance on insufficiently trustworthy component), CWE-494
- **Severity:** not scored; test-only images, never shipped, KEV no
- **Affected:** `deploy/Dockerfile.punch-test`, `deploy/Dockerfile.netem`, `scripts/check-dockerfile-pins.py`
- **What changed:** both test images install exact Alpine 3.24 package versions from a digest-pinned base; netem moved from an unpinned Ubuntu `apt-get` to Alpine `iproute2-tc=7.0.0-r0`. The pin check no longer reads `HistoryTest/`, which holds archived inputs that are never built.
- **Why it is secure now:** every Dockerfile the repository builds is pinned again (SLSA, NIST SP 800-218 PS.3, NIST CM-2, CIS Docker 4.2/4.7); a replaced Alpine package makes the build fail instead of silently floating. Package versions were read from the Alpine v3.24 APKINDEX on 2026-11-21; the miniupnpd advisory check from 2026-11-17 (`docs/features/reach-portmap.md`) still applies to 2.3.10-r0.
- **Verification:** pin check 0 violations and 12 unit tests passed ([run](../HistoryTest/runs/2026-11-21_182414Z_dockerfile-pins_fdd0b28/RUN.md)); both images built on the PC ([run](../HistoryTest/runs/2026-11-21_182428Z_dockerfile-pins_fdd0b28/RUN.md)).

## 2026-11-21 — Notices script: the app's own stand-in packages are project code
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-22 kept closed)
- **Severity:** none; tooling only
- **Affected:** `scripts/third_party_notices.py`
- **What changed:** lockfile keys outside `node_modules/` that are plain relative folders inside the app (the IDE's `app/stubs/jschardet`) are skipped as project code. This lets the IDE replace the LGPL-2.1+ `jschardet` with a stand-in instead of shipping it or widening the licence allow-list.
- **Why it is secure now:** only keys without `..`, a leading `/` or a `node_modules` segment, whose resolved path stays inside the app folder, are skipped; every other key still meets the package-name allow-list and fails with exit 2 (CWE-22). The allow-list itself is unchanged.
- **Verification:** `python3 -m pytest -q scripts/test_third_party_notices.py` (5 passed), `scripts/test_release_app.py` (15 passed); `HistoryTest/runs/2026-11-21_172952Z_licence-notices_46e91a7`.

## 2026-11-21 — Request ids in node logs (NODE-SPEC 12)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-117, CWE-113, CWE-532 addressed by design
- **Severity:** n/a (new audit lines)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/node_attach.go`; the five nodes' `joblog` files and their event and `run_inference` paths
- **What changed:** the gateway sends its own request id inside the signed `run_inference` command; every node logs one line when it accepts a job and one per terminal event, so a request can be followed from the client through the gateway's access log to the node (NIST AU-3, AU-12; MASTER-TODO "request attribution").
- **Why it is secure now:** the gateway sends only its own generated id, never the client's header (CWE-113). Nodes keep the id only when it matches `^[A-Za-z0-9._:-](1, 64)$` (checked without a regex engine in Rust and C++), and clean and cut the job id and error code, so a forged newline cannot start a fake log line (CWE-117). Lines hold ids and codes only, never prompts, answers, files, arguments, keys or tokens (CWE-532). C++ prints the line with `"%s"`, never as a format string (CWE-134). The same vectors drive all five nodes.
- **Verification:** gateway [run](../HistoryTest/runs/2026-11-21_170017Z_gateway_ed416b1/RUN.md), Python [run](../HistoryTest/runs/2026-11-21_170017Z_node-python_ed416b1/RUN.md), Go [run](../HistoryTest/runs/2026-11-21_170501Z_node-go_ed416b1/RUN.md), TypeScript [run](../HistoryTest/runs/2026-11-21_170327Z_node-ts_ed416b1/RUN.md), Rust [run](../HistoryTest/runs/2026-11-21_170343Z_node-rust_ed416b1/RUN.md), C++ [run](../HistoryTest/runs/2026-11-21_170402Z_node-cpp_ed416b1/RUN.md).

## 2026-11-21 — File history of project copies in the Python node
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-22, CWE-59, CWE-367, CWE-117, CWE-400, CWE-732 addressed by design
- **Severity:** n/a (new loopback-only, read-only endpoint)
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/file_history.py`, `toolhost.py` (`run_workspace_tool`), `workspace.py` (materialize, drop, prune), `node.py` (status server)
- **What changed:** the Python node records what write tools and copy refreshes changed in each project copy and serves it on `GET /changes`. Contents are read only to count lines (text files up to 1 MiB without NUL bytes) and never stored. Files are opened with `O_NOFOLLOW` after `lstat` and checked to be the same file; the history file is created 0600, never written through a link, cut to its newest half past 1 MiB, read back from at most 2 MiB, and removed with its copy. The `workspace` query value must match the copy id pattern before any file is opened. Paths are cleaned of control and format characters and cut to 512 characters.
- **Why it is secure now:** least data (NIST SI-12, AC-6; CWE-200), path and link safety (CWE-22, CWE-59, CWE-367), log-injection safe output (CWE-117, ASVS V7.3), bounded storage and reads (CWE-400), owner-only file (CWE-732). The status server stays loopback only. Writing the history never fails the work it records (availability over completeness for an operator view).
- **Verification:** [Python run](../HistoryTest/runs/2026-11-21_164700Z_node-python_c9fdcb1/RUN.md) (1056 passed, includes link, bound and id refusal tests and the real toolkit end to end), [Go run](../HistoryTest/runs/2026-11-21_165008Z_node-go_c9fdcb1/RUN.md) (shared vectors).

## 2026-11-21 — Activity list in the Python, TypeScript, Rust and C++ nodes
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-532, CWE-117, CWE-400, CWE-770, CWE-345 addressed by design
- **Severity:** n/a (new loopback-only, read-only endpoint)
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/activity.py`, `TypeScript/src/activity.ts`, `Rust/src/activity.rs`, `CPP/src/activity.cpp` and each node's status server
- **What changed:** each node records the commands it gets in a bounded ring and serves them on `GET /activity` on the loopback status server. Entries keep an allow-listed set of metadata (command type, workspace id, tool name and its `path` argument, model name, outcome, error code, time, ms) and never prompts, file contents, keys or other arguments. Every string has control and format characters removed and is cut by code points. Envelopes that fail verification are recorded only as `unverified` with the wire code, and never take a waiting slot. Writes to the status server answer 405.
- **Why it is secure now:** least data (NIST AC-6, SI-12; CWE-200, CWE-532), log-injection safe output (CWE-117, ASVS V7.3), bounded memory (CWE-400, CWE-770), untrusted fields from unverified envelopes not stored (CWE-345). The status server stays loopback only (start refuses a non-loopback address). The same shared vectors drive all five languages, so no node keeps more than the others.
- **Verification:** Python [run](../HistoryTest/runs/2026-11-21_163623Z_node-python_bbc3b5c/RUN.md), TypeScript [run](../HistoryTest/runs/2026-11-21_164016Z_node-ts_bbc3b5c/RUN.md), Rust [run](../HistoryTest/runs/2026-11-21_164031Z_node-rust_bbc3b5c/RUN.md), C++ [run](../HistoryTest/runs/2026-11-21_164051Z_node-cpp_bbc3b5c/RUN.md), Go [run](../HistoryTest/runs/2026-11-21_163931Z_node-go_bbc3b5c/RUN.md).

## 2026-11-21 — Go node shares status reads; auto-load does not act on a failed read; guard logs refusal reasons
- **Type:** hardening (availability)
- **CVE / CWE / advisory:** none. CWE-770 (requests multiplied against a shared, rate-limited backend), CWE-117 (the new log text is fixed strings only); NIST SC-5, AU-3.
- **Severity:** no CVSS (not a vulnerability). On a shared host Ollama behind ollama-guard, two Go nodes used up the guard's limits and chat calls failed.
- **Affected:** `P2P-AI-Nodes/Go/internal/node/ollama.go`, `node.go`; `deploy/ollama_guard.py`.
- **What changed:** concurrent status reads share one backend request, and an answer is reused for 500 ms. Auto-load skips a round when `/api/ps` fails instead of loading. The guard's refusal log names its fixed reason.
- **Why it is secure now:** the guard's limits are unchanged. The node simply sends fewer requests, and no error makes it send more (CWE-770). A reused answer is never older than 500 ms, and the node reads again after it changes a model itself. The policy still checks every job. The log reason is one of the guard's own constant messages, never client or backend text (CWE-117). Writing to these rules does not by itself make the system compliant; formal compliance needs an assessment.
- **Verification:** see the CHANGELOG entry of the same date. gitleaks is not installed in this environment; the recorder's built-in secret scan ran instead.

## 2026-11-21 — Status reads with nothing cached get a 30 s bound (fix of the busy keep-alive bound)
- **Type:** patch (availability)
- **CVE / CWE / advisory:** none. CWE-400 (bounded waits stay), CWE-636 (the 2 s bound failed a healthy but slow backend closed for good); NIST SC-5, SI-17.
- **Severity:** no CVSS (not a vulnerability). On a host where Ollama takes more than 2 s to list its models, no node could serve at all.
- **Affected:** `P2P-AI-Nodes/Go/internal/node/ollama.go`, `P2P-AI-Nodes/Python/p2pnode/ollama.py`, `scripts/load-soak.sh`; main since 7d1c3e0 (2026-11-17).
- **What changed:** a status read without a usable cached reading gets 30 s instead of 2 s. Real-model load runs need at least 0.01 answered requests a second to pass.
- **Why it is secure now:** every status read is still bounded (CWE-400). The longer bound only applies while the node has nothing to advertise, so it cannot hold up a node that is serving. A dead backend still fails at once through the breaker. Writing to these rules does not by itself make the system compliant; formal compliance needs an assessment.
- **Verification:** see the CHANGELOG entry of the same date. gitleaks is not installed in this environment; the recorder's built-in secret scan ran instead.

## 2026-11-21 — Go gateway: client address from trusted proxies only
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-348 (use of less trusted source), CWE-290, CWE-20, CWE-400
- **Severity:** not scored; new opt-in setting, KEV no
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/client_ip.go`, `config.go`, `server.go`, `federation_hub.go`, `node_attach.go`, `logging.go`, `admin_ui.go`
- **What changed:** before, every request behind a tunnel shared the tunnel's address, so one client could use up the per-IP limit for everyone (and logs showed no client). Now the operator can list the proxies (`GATEWAY_TRUSTED_PROXIES`); only a connection from one of them may name the client, X-Forwarded-For is read right to left past trusted hops, and malformed, oversized or multi-valued headers fall back to the proxy address. `/0` is refused. The admin allow-list still checks the TCP peer.
- **Why it is secure now:** deny by default (CWE-636), forwarded data believed only from named sources (OWASP ASVS V14, NIST SC-5 per-client limits), bounded parsing (CWE-400).
- **Verification:** `client_ip_test.go` (spoofing from untrusted peers, rightmost-untrusted, ports, zones, too many entries, two values, strict settings); [run](../HistoryTest/runs/2026-11-21_161120Z_gateway_119c002/RUN.md), plus the live check behind the Compose master in the private master repository (spoofed CF-Connecting-IP from a non-tunnel address ignored).

## 2026-11-21 — Master gateway opt-out and the `master` origin (ADR-032 phase 2)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-636 (fail closed), CWE-862 (missing authorization), CWE-20, CWE-319, CWE-347
- **Severity:** not scored; new feature, dormant until a master address ships, KEV no
- **Affected:** Go gateway `master.go`, `config.go`, `node_attach.go`, `agent_runs_exec.go`, `runs.go`, `server.go`, `admin_ui.go`; the five nodes' config and command gate; `deploy/volunteer/setup.sh`, `compose.yml`, `compose.windows.yml`, `deploy/node-native-entrypoint.sh`, `options.json`; desktop core `options.rs`, `current.rs`, app `Setup.tsx`, `model.ts`
- **What changed:** Work from the master gateway carries its own signed origin `master`. The gateway sends it only to nodes that reported `serve_master: true` (a node that reports nothing counts as false; an unknown origin is refused), and every node refuses it itself when the setting is false. `GATEWAY_MASTER=off` leaves every federation setting untouched, so nothing reaches the master. The master URL passes the fixed-hub checks (https, no user info) and its keys must be one or two 32-byte Ed25519 keys. "Unrestricted" (M2) lifts only the gateway's monthly token cap and trust floor; the node's sandbox, isolation, offered work types and the concurrency limit stay, and master code reaches a host runner only with `GATEWAY_PUBLIC_HOST_CODE`. The node entrypoint takes only `1` or `0`; the warning text is validated plain text.
- **Why it is secure now:** deny by default per origin, enforced twice (NIST AC-3, AC-6), opt-out honoured completely (NIST CM-7), pinned signing keys (CWE-347, NIST SC-12), strict input checks (NIST SI-10). Accepted risk (M1, maintainer's choice): sharing is on by default; the setup page and setup.sh say what opting out costs.
- **Verification:** [run](../HistoryTest/runs/2026-11-21_151330Z_master_9ef70b0/RUN.md): gateway tests that master work skips nodes without `serve_master`, that `off` leaves federation untouched and that master code is a stranger for host runners; refusal tests in all five nodes; setup/entrypoint refusal tests; ui-smoke 70/70.

## 2026-11-21 — Setup STUN servers and option presets (ADR-032 phase 1)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-20, CWE-88 (input reaching arguments), CWE-79 (preset labels), CWE-359 (STUN servers see the public address)
- **Severity:** not scored; new opt-in setting, KEV no
- **Affected:** `deploy/volunteer/setup.sh`, `options.json`, `compose.reach-gateway.yml`, `compose.remote-gateway.yml`, `scripts/volunteer_options.py`, `P2P-AI-Desktop/core/src/options.rs`, `connectivity.rs`, app `model.ts`, `Setup.tsx`, `Connectivity.tsx`
- **What changed:** STUN servers are a new allow-listed `host:port` list (max 4, port 1-65535, never starting with `-`), checked identically by setup.sh (`stun_list_re`), the options checker, the Rust core and again by the agents. Presets may only fill a value that passes the option's own pattern; a bad preset fails the whole options list closed. The list is empty by default; choosing it (typed or with the TandemForge template) is an `opens` choice that needs a second confirmation, and the hint names who sees the address.
- **Why it is secure now:** allow-list input validation at every boundary (NIST SI-10, ASVS V5.1), no public STUN server is asked without the person's choice (ADR-026 Q2, CWE-359), labels are plain text rendered as React text (CWE-79).
- **Verification:** [run](../HistoryTest/runs/2026-11-21_121500Z_stun_e2b05f6/RUN.md) — option and setup refusal tests, Rust preset fail-closed tests, ui-smoke 68/68.

## 2026-11-21 — Linux installer build: build tree and crate cache in Docker volumes
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-400 (resource exhaustion through very slow cross-filesystem I/O on Windows hosts); per-build isolation NIST SC-4
- **Severity:** not scored; performance and isolation, no vulnerability. KEV no.
- **Affected:** `scripts/release_app.py` (`build_linux`, `--cache-dir`), `deploy/Dockerfile.build.tauri-linux`, `scripts/release.py` (`binaries` Go cache on Windows, `tool_run` volumes)
- **What changed:** the source copy and Cargo's `target/` live in a fresh, randomly named Docker volume (CSPRNG name, removed in a `finally` block); downloaded crates live in the named volume `p2p-ai-tauri-cargo`. The only host bind mount is a temporary folder with the source tarball and the output packages. The container hardening is unchanged: UID 10001, `--cap-drop ALL`, `no-new-privileges`, pids and memory limits.
- **Why it is secure now:** no build tree or `target/` survives between builds (NIST SC-4, SLSA build isolation); the container still cannot write anywhere on the host except the per-build output folder (CIS Docker 5.3, 5.25). Crates from the cache are checked against `Cargo.lock` checksums on every build (CWE-494).
- **Verification:** [HistoryTest/runs/2026-11-21_121135Z_release-app_15441e7](../HistoryTest/runs/2026-11-21_121135Z_release-app_15441e7/RUN.md): 15 unit tests passed (docker and git mocked); [HistoryTest/runs/2026-11-21_154302Z_release_e5d8da1](../HistoryTest/runs/2026-11-21_154302Z_release_e5d8da1/RUN.md): 60 passed with the Go cache change. A real Linux build on the PC is still to run. gitleaks is not installed in the cloud machine, so the run folder was not scanned there.

## 2026-11-18 — v0.1.0 app releases: unsigned tags, builder image findings
- **Type:** accepted risk
- **CVE / CWE / advisory:** builder image (Debian 12.15) trivy 0.76.1: 166 CRITICAL (1 fixable), 1,803 HIGH (196 fixable), mostly libwebkit2gtk-4.1 / libjavascriptcoregtk-4.1, linux-libc-dev, libpq, libopenexr (e.g. CVE-2023-45853, CVE-2024-1283, CVE-2025-7458); CWE-345 for the unsigned tags
- **Severity:** per-CVE scores in the PC report (logs/trivy-builder.json); KEV not cross-checked in this pass
- **Affected:** `deploy/Dockerfile.build.tauri-linux` (build-only, never shipped); tags `desktop-v0.1.0`, IDE `v0.1.0`
- **What changed:** nothing yet. The tags are annotated but not GPG/SSH-signed because the release PC has no git signing key; integrity of the shipped files rests on the cosign-signed `SHA256SUMS`. The Linux .deb/.rpm link the target system's WebKitGTK, which the user's distribution patches, so the builder's copies are not shipped.
- **Why it is acceptable for now:** build-only image with no network service, non-root, `--cap-drop ALL`; release files are verified before upload. Follow-ups: add an upgrade layer or move the builder to Debian 13, re-scan; set up a git signing key and sign future tags (SSDF PS.2, NIST CM-3).
- **Verification:** [build and sign run](../HistoryTest/runs/2026-11-18_011537Z_installers_14b630b/RUN.md), [upload run](../HistoryTest/runs/2026-11-18_041200Z_installers_14b630b/RUN.md).

## 2026-11-18 — Python node: an unreachable Ollama is no longer hidden by the status cache on Windows
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-636 (not failing securely); toolkit pins NIST SI-7, CWE-494
- **Severity:** low, not scored. On Windows the node could advertise models from a stopped local backend for up to 60 s. The gateway's jobs then failed instead of going to another node. No data was exposed. KEV no.
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/ollama.py` (`_status_read`), `.gitattributes`
- **What changed:** a status read whose connect timed out (the breaker is open) is raised, not answered from the cache, and the retry window does not serve the cache while the breaker is open. Toolkit files are checked out without line-ending conversion, so the strict SHA-256 pins match on Windows. The pins themselves are unchanged.
- **Why it is secure now:** the node reports only what a reachable backend said (fail closed, NIST SI-17). Toolkits still start only when every byte matches its pin (NIST SI-7).
- **Verification:** [HistoryTest/runs/2026-11-18_011600Z_node-python_14b630b](../HistoryTest/runs/2026-11-18_011600Z_node-python_14b630b/RUN.md). The new regression test fails without the fix and passes with it.

## 2026-11-17 — Release signing key rotated
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-521: the 2026-11-09 key's passphrase was under the 16-character minimum and could not be used)
- **Severity:** not scored; no signature was ever made with the old key in a public release
- **Affected:** `docs/files/release-signing-key.pub`, the cosign key pair on the release PC
- **What changed:** `release-pc.ps1 -Stage rotate-key -FromEnv` made a new ECDSA P-256 key pair with a 16+ character passphrase. The old key folder was renamed (kept, not deleted), the new pair was copied to the offline backup folder, and the new public key was committed (SHA-256 of the file `7fd02cac5cf4d3a9fc62666a44807aabf39942650248e21ab662082d47b6845d`). The test GHCR packages pushed while the key was broken (one unsigned, one signed by an interim key) were deleted.
- **Why it is secure now:** the key's passphrase meets NIST SP 800-63B length, and `publish` refuses to push until the passphrase decrypts the key (`check_key`). Key lifecycle per NIST SP 800-57 (retire, back up, publish the new public key through a reviewed commit).
- **Verification:** PC run [2026-11-17_192805Z_installers_728f134](../HistoryTest/runs/2026-11-17_192805Z_installers_728f134/RUN.md): rotate-key exit 0, delete-test-images exit 0.

## 2026-11-17 — Release secrets in persistent user environment variables (unattended PC runs)
- **Type:** accepted risk
- **CVE / CWE / advisory:** CWE-526 (exposure of sensitive information through environment variables), CWE-522
- **Severity:** not scored (local exposure to programs running as the operator's Windows user)
- **Affected:** `scripts/release-pc.ps1` (`-FromEnv`, new `delete-test-images` stage), the operator's PC
- **What changed:** at the owner's request, `GHCR_TOKEN` and `COSIGN_PASSWORD` are stored as user environment variables on the release PC so releases can run while the owner is away. `-FromEnv` reads them (process first, then user scope); without it the script still prompts. Secrets are never printed, never put on a command line (cosign reads `COSIGN_PASSWORD` by name, `docker login` and the GitHub API get the token through stdin or an `Authorization` header), and the process copies are removed in the `finally` block. `delete-test-images` only deletes packages named `p2p-ai-test*` under a `ghcr.io` prefix whose last segment starts with `p2p-ai-test`.
- **Why it is acceptable:** the PC is already the trusted builder and holds the encrypted key; anything running as that user could already read the key file and a typed passphrase. Mitigations: scope the token to `write:packages`/`delete:packages` only with an expiry (NIST IA-5(1), AC-6), remove the variables when unattended runs are not needed (`[Environment]::SetEnvironmentVariable('GHCR_TOKEN', $null, 'User')`), the 16-character passphrase minimum stays (NIST SP 800-63B), and `publish` checks the passphrase decrypts the key before it pushes anything.
- **Verification:** No PowerShell in the cloud machine, so the script was reviewed but not run there; the first real run on the PC is archived in HistoryTest when it happens.

## 2026-11-17 — Windows: workspace toolkit in an AppContainer (no network)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-250, CWE-732, CWE-403, CWE-404, CWE-636; NIST SC-7, AC-6, SC-39.
- **Severity:** not scored. Before, a changed or exploited toolkit on a Windows node could open network connections
  and read anything the node's user can read; the Node.js permission model was the only file boundary.
- **Affected:** `P2P-AI-Nodes/Go/internal/node/{toolhost.go,toolhost_windows.go,toolhost_linux.go,toolhost_other.go}`, Go node on Windows.
- **What changed:** the toolkit child starts suspended in a per-user AppContainer (`P2PAI.Node.Toolkit`) with zero
  capabilities, inherits only its three pipes, and runs in a job object (kill on close, one active process). The
  profile's SID gets read and execute on the toolkit folder and modify on `workspace_root` only. Under `auto`, a
  toolkit refused at the handshake is no longer retried without isolation (fail closed). Resolves the
  `TODO(security)` for Windows in `toolhost_other.go`.
- **Why it is secure now:** Windows denies app containers without network capabilities every connection, loopback
  included, and every object whose ACL does not name them, so the node's key and token files and the user's profile
  are out of reach even if the Node.js permission model were bypassed (defence in depth). Implemented controls, not
  an assessment.
- **Accepted risk:** an administrator loopback exemption for the profile would undo the loopback block; the granted
  ACEs stay on the two folders after the node stops; the Python node on Windows and macOS still have no OS isolation.
- **Verification:** [Linux and Windows vet](../HistoryTest/runs/2026-11-17_201651Z_node-go_787ab81/RUN.md), Windows PC rounds [1](../HistoryTest/runs/2026-11-17_195600Z_node-go_ed5ecfe/RUN.md) (fail), [2](../HistoryTest/runs/2026-11-17_200500Z_node-go_c45565d/RUN.md) (fail), [3](../HistoryTest/runs/2026-11-17_201348Z_node-go_93d41c3/RUN.md) (partial) and [4](../HistoryTest/runs/2026-11-17_201658Z_node-go_787ab81/RUN.md) (pass). The raw contained child could not reach a
  loopback listener or 1.1.1.1, read a file outside its folders or start whoami.exe; the same child outside the
  AppContainer could (control).

## 2026-11-17 — Passkey sign-in for universal accounts; sign-in page Origin fix
- **Type:** hardening (new phishing-resistant authenticator) and patch (sign-in form refused by real browsers)
- **CVE / CWE / advisory:** none. CWE-294, CWE-347, CWE-327, CWE-326, CWE-400, CWE-20, CWE-352, CWE-287, CWE-1021; NIST IA-2(1), IA-2(8), IA-5, AC-7; SP 800-63B AAL2/AAL3 verifier-impersonation resistance.
- **Severity:** not scored. The Origin issue made sign-in fail closed in browsers (no exposure, the form was refused).
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/{webauthn.go,passkeys.go,server.go,service.go,store.go}` (new and changed).
- **What changed:** passkeys can be added after a password (and TOTP) sign-in and then used alone to sign in. The
  service checks the origin and RP ID (phishing resistance), a 32-byte single-use challenge, user presence and
  verification, the signature (Go standard library), a growing sign counter, the user handle, and allows only ES256,
  EdDSA and RSA 3072+. CBOR is read by a bounded reader that was fuzzed. Only public keys are stored. The sign-in
  pages now send `Referrer-Policy: same-origin`, so browsers include the real Origin on the form POST.
- **Why it is secure now:** a look-alike site cannot use a passkey made for the real host (WebAuthn origin binding),
  and a passkey with user verification is multi-factor (SP 800-63B 5.1.9). Implemented controls, not an assessment.
- **Accepted risk:** passwords stay usable on accounts with passkeys (phishable); synced passkeys have no counter, so
  clone detection covers device-bound passkeys only; attestation is not checked by design (no vendor trust).
- **Verification:** [unit, attack and fuzz](../HistoryTest/runs/2026-11-17_194116Z_accounts_76ed3dd/RUN.md), [browser 12/12](../HistoryTest/runs/2026-11-17_194219Z_accounts_76ed3dd/RUN.md), [smoke 25/25](../HistoryTest/runs/2026-11-17_194223Z_accounts_76ed3dd/RUN.md).

## 2026-11-17 — Busy keep-alive: busy nodes are no longer taken for gone; bounded Ollama status reads
- **Type:** patch (availability)
- **CVE / CWE / advisory:** none. CWE-400 (a slow backend held the heartbeat loop), CWE-636 (fail-closed rule fired on a healthy node); NIST SC-5, SI-17.
- **Severity:** not scored (no CVE; availability defect found by our own real-model load runs: 9 of 103 and 2 of 50 requests answered).
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/node_attach.go`; `P2P-AI-Nodes/Go/internal/node/ollama.go`; `P2P-AI-Nodes/Python/p2pnode/ollama.py`; TEST ONLY `deploy/mock_ollama.py` (`MOCK_OLLAMA_BUSY_S`), `scripts/busy_heartbeat_e2e.py`.
- **What changed:** the gateway counts any authenticated node request as contact (`lastContact`, set only after the session token is checked, CWE-306) and gives a node running a job it acknowledged the heartbeat timeout before taking it for gone; only the gateway's own record of acknowledged jobs counts, never the node's `active_jobs` claim. The nodes bound `/api/tags` and `/api/ps` to 2 s and fall back to their own last good reading (at most 60 s old) on a timeout only.
- **Why it is secure now:** liveness is still decided by the gateway's clock and configuration (NIST SC-5); a node cannot stretch a grace beyond the heartbeat timeout; an idle silent node still leaves routing after about 6 s and a busy one after the heartbeat timeout. The node's fallback is its own earlier reading and the policy still checks every job against it (NIST AC-3); a dead backend still fails fast. Writing to these rules does not by itself make the system compliant; formal compliance needs an assessment.
- **Verification:** see the CHANGELOG entry of the same date (busy-model mock before 0/12 and 0/12, after 12/12 and 12/12; real Ollama qwen2.5:0.5b on the cloud machine 10/10 for Python and Go nodes; gateway, Go node, Python node and mock unit suites pass). gitleaks is not installed in this environment; the recorder's built-in secret scan ran instead.

## 2026-11-17 — Account service on Windows: secret files created with their DACL (fix of the DACL change)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-732, CWE-367, CWE-377, CWE-59.
- **Severity:** not scored. It was an availability defect: every write failed closed with "Access is denied.", so no file was ever left with loose access.
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/{perms_windows.go,perms_unix.go,store.go,perms_windows_test.go}` from the DACL change until this fix, on Windows only.
- **What changed:** `writeFileAtomic` gets its temporary file from `createPrivateTemp`. On Windows that calls `CreateFileW(CREATE_NEW)` with a protected DACL granting only the current user and SYSTEM, and no sharing. On POSIX it calls `os.CreateTemp` plus `Chmod 0600`. The old code set the DACL afterwards through a handle without `WRITE_DAC`.
- **Why it is secure now:** the file is never visible with the folder's inherited access. `CREATE_NEW` never reuses a planted file, and the name has 64 random bits (CWE-367, CWE-377, CWE-59). Least privilege is unchanged (NIST AC-3, AC-6).
- **Verification:** [Linux race run](../HistoryTest/runs/2026-11-17_135504Z_accounts_a5688df/RUN.md); [Windows vet and test build](../HistoryTest/runs/2026-11-17_135512Z_accounts_a5688df/RUN.md). Windows test execution is pending the next local-ci run on the PC (no Windows host in the cloud session).

## 2026-11-17 — Sharded runtime: Qwen3 MoE stages, bounded expert metadata
- **Type:** hardening (new compute path with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-125, CWE-129, CWE-190, CWE-617, CWE-770; NIST SI-10, SC-6.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp`; test fixture tool `P2P-AI-Distributed/CPP/tools/make_tiny_qwen3moe.py` (never shipped).
- **What changed:**
  - The stage executor's architecture allow-list grows to qwen2, qwen3 and qwen3moe. Everything else, including other MoE architectures such as mixtral, is still refused before a tensor is read.
  - `expert_count` (1 to 512), `expert_used_count` (1 to min(count, 32)) and `expert_feed_forward_length` (1 to 262144) are bounded before any shape is derived from them; a negative or non-finite `expert_weights_scale` is refused. Each expert tensor must have exactly the 3D shape the metadata implies.
  - Expert indices are produced by the router's top-k inside the graph and are never read from a peer, so `mul_mat_id` reads only inside the expert stacks.
  - The graph node limit grows with the active-expert count, so a large `expert_used_count` cannot overflow the graph.
  - On a GPU, each expert stack is probed with a `mul_mat_id` op before it is placed on the device; if the device cannot run it, it stays in host memory.
- **Why it is secure now:** allow-listed architecture and bounded metadata (CWE-20, CWE-190, CWE-770, NIST SI-10), no peer-controlled indices (CWE-125, CWE-129), no reachable graph overflow abort (CWE-617), bounded resources (NIST SC-6).
- **Dependencies:** no new runtime dependency and no version change (llama.cpp/ggml 8642541b). The fixture tool uses gguf-py from the same llama.cpp checkout and numpy; it is a test tool only. No live CVE lookup was run because no version moved.
- **Verification:** `test_sharded` metadata refusal cases (10 refused, 1 accepted) in [run](../HistoryTest/runs/2026-11-17_131828Z_sharded_8bd0142/RUN.md); MoE split against llama.cpp in [run](../HistoryTest/runs/2026-11-17_131828Z_sharded_8bd0142/RUN.md), [run](../HistoryTest/runs/2026-11-17_132313Z_sharded_8bd0142/RUN.md) and [run](../HistoryTest/runs/2026-11-17_132529Z_sharded_8bd0142/RUN.md).

## 2026-11-17 — Go is the only gateway: Python, TypeScript and Rust gateways and NodeBridge removed (ADR-031)
- **Type:** hardening
- **CVE / CWE / advisory:** none. Attack-surface reduction: NIST SP 800-53 CM-7, SA-8, SI-2; CWE-287, CWE-306 (one implementation of each authentication boundary).
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Gateways/{Python,Rust,NodeBridge}` (removed), `P2P-AI-Gateways/TypeScript` (moved to `decentralized/gateway-core`), `deploy/Dockerfile.{gateway.python,gateway.rust,gateway.typescript,bridge,site}`, `deploy/requirements/{bridge,gateway}.*`, `scripts/e2e-matrix.*`, `.gitleaks.toml`, CI.
- **What changed:** three gateway implementations, NodeBridge and their images and Python dependency locks are gone, so no unmaintained copy of the gateway's authentication, quota and node-attach code is left to drift or ship with unpatched dependencies. NodeBridge had no TLS, no per-IP hello limit and no node approval (ADR-017). The host node matrix now attaches nodes to the Go node port with the enrollment token in an owner-only file (0600, `O_EXCL`), never argv or the node's environment (CWE-214, CWE-526), and reads only the gateway's public key. The gitleaks allow-list follows the test-only TLS key to its new path; it allows that one file only.
- **Why it is secure now:** one gateway carries every control and gets every fix (NIST CM-7 least functionality, SA-8). Fewer images and locks to scan (NIST SP 800-161). Compliance still needs a formal assessment.
- **Verification:** conformance Go 129/129 and decentralized 129/129 ([run](../HistoryTest/runs/2026-11-17_084851Z_gateway-conformance_8120fba/RUN.md)); gateway-core 64/64 and decentralized gateway 80/80 ([run](../HistoryTest/runs/2026-11-17_084928Z_decentralized-gateway_8120fba/RUN.md)); node matrix on the Go node port, 17/18 per node with a mock Ollama ([run](../HistoryTest/runs/2026-11-17_085018Z_e2e-matrix_8120fba/RUN.md)); script tests with 3 failures that also fail on main ([run](../HistoryTest/runs/2026-11-17_085151Z_scripts_5110a8c/RUN.md)). gitleaks is not installed in this environment; the recorder's built-in secret scan ran instead.

## 2026-11-17 — Python node: direct QUIC path through both NATs (ADR-026 phase 2b, part 2)
- **Type:** hardening (new opt-out feature with its controls), new optional dependency
- **CVE / CWE / advisory:** none fixed. CWE-125, CWE-290, CWE-295, CWE-330, CWE-345, CWE-347, CWE-400, CWE-406, CWE-441, CWE-532, CWE-770, CWE-918; NIST SC-7, SC-8, SC-24.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/{reach_quic.py,reach.py,config.py}`; TEST ONLY: `P2P-AI-Nodes/Go/internal/reach/pyinterop_test.go`, `P2P-AI-Nodes/Python/tests/{reach_interop_helper.py,reach_dial_cli.py}`, `deploy/{Dockerfile.punch-python,compose.punch-python.yml}`, `scripts/punch_nat_e2e.py`.
- **What changed:** the Python node punches a direct QUIC path with the Go agent's protocol. The gateway's answer is accepted only when signed by the key whose hash is the gateway id over the node's fresh nonce, both candidate lists and the QUIC certificate's hash, and the certificate holds that key; QUIC verifies that certificate as the only root with the relay name, and the node checks the exact certificate after the handshake. Candidate, probe, STUN and size limits mirror the Go agent. A failure or a missing aioquic leaves the relay path in use.
- **Why it is secure now:** the direct path cannot be hijacked by a relay, rendezvous or on-path attacker (CWE-290, CWE-295, NIST SC-8); the node's own TLS still runs end to end inside; the punch cannot be aimed at third parties' LANs or metadata (CWE-406, CWE-918); every wait and buffer is bounded (CWE-400, CWE-770).
- **Accepted risk:** the per-stream queue limit reads an aioquic internal; if it disappears the limit stops working (never blocking), so it is re-checked on every aioquic update (`TODO(security)` in the feature page). `P2P_REACH_NO_QUIC=1` and the loopback candidates are TEST ONLY switches, never set from `node.json`.
- **Dependency check:** aioquic 1.8.0 and its tree (pylsqpack 1.1.1, pyOpenSSL 26.4.0, service-identity 26.1.0, certifi 2026.10.23, attrs 26.1.0, cryptography 50.0.2, cffi 2.1.1, pycparser 3.12): OSV.dev querybatch 2026-11-17, no advisory for any (aioquic has never had one); CISA KEV 2026.11.13, none. Hash-pinned in `deploy/requirements/node-punch.txt`.
- **Verification:** cloud interop and suites ([run](../HistoryTest/runs/2026-11-17_130817Z_reach_dc65c3c/RUN.md)); PC two-NAT test 93 of 93, including the check that no test address appears in any log ([run](../HistoryTest/runs/2026-11-17_131246Z_reach_dc65c3c/RUN.md)).

## 2026-11-17 — Account service: owner-only file checks on Windows (DACL)
- **Type:** patch
- **CVE / CWE / advisory:** CWE-732, CWE-276, CWE-367 (none assigned)
- **Severity:** no CVSS; availability defect (start-up refused) rather than an exposure, since the old check failed closed
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts` (`perms.go`, `perms_unix.go`, `perms_windows.go`, `store.go`, `tokens.go`, `server.go`); `go.mod` (`golang.org/x/sys` v0.48.0 now direct)
- **What changed:** on Windows the checks of the data folder, `accounts.json`, `signing.key`, `pairwise.key`, the admin key and the hub key read the DACL: access may be allowed only to the running account, SYSTEM and Administrators (OpenSSH for Windows' rule for private keys); a NULL DACL is refused. Files are checked through the open handle. Files the service writes get a protected DACL (running account and SYSTEM) before any secret is written; a folder it creates gets the same, inherited by its files. POSIX keeps 0600/0700.
- **Why it is secure now:** least privilege on secret files on both platforms (NIST AC-3, AC-6; CWE-732); protected DACLs cannot be widened by the parent folder's inherited entries; handle-based checks avoid a check/use race (CWE-367).
- **Verification:** `go test -race ./internal/accounts`, `GOOS=windows go vet` and test build ([run](../HistoryTest/runs/2026-11-17_131158Z_accounts_2cf072d/RUN.md)); the Windows run is local-ci on the PC. `golang.org/x/sys` v0.48.0: OSV query 2026-11-17 returned no advisories (latest is v0.50.0; kept at the version already in go.sum).

## 2026-11-17 — Desktop Files and history page: copy id pattern-checked, answers allow-listed
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-20, CWE-88, CWE-78, CWE-117, CWE-400, CWE-79, CWE-1333; NIST AC-6.
- **Severity:** not scored (new read-only view).
- **Affected:** `P2P-AI-Desktop/core/src/file_history.rs` (new), `app/src-tauri/src/main.rs` (`file_history`), `app/src/pages/Files.tsx` (new).
- **What changed:** the operator can see what models and copies changed in each project copy on their node.
- **Why it is secure now:** the only variable part of the command is a copy id that must match `prj-<32 hex>` before it reaches the URL (CWE-20, CWE-88); argument arrays, our project's node service only, read-only GETs (CWE-78, AC-6); kinds and sources allow-listed, strings cleaned and cut, numbers clamped, lists capped (CWE-117, CWE-400); paths render as text and the filter is a substring test (CWE-79, CWE-1333); the node serves no contents (CWE-200).
- **Verification:** unit tests and UI smoke 66 of 66 ([run](../HistoryTest/runs/2026-11-17_130550Z_desktop_ac6eb53/RUN.md)).

## 2026-11-17 — Federation hub carries universal accounts: announced home, hub-listed audiences, pushed revocation (ADR-030 A2b)
- **Type:** hardening (new opt-in path with its controls; closes the A2a accepted risk "no push revocation" inside a hub)
- **CVE / CWE / advisory:** none. CWE-20, CWE-208, CWE-307, CWE-319, CWE-321, CWE-345, CWE-359, CWE-400, CWE-532, CWE-601, CWE-613, CWE-636, CWE-770; NIST AC-2(3), AC-3, AC-4, AC-6, SC-8, SC-13.
- **Severity:** not scored (no vulnerability).
- **Affected:** `internal/accounts/{hub.go,config.go,server.go,service.go}`, `cmd/p2p-accounts`; `internal/gateway/{federation_hub_accounts.go,federation_hub.go,federation_member.go,accounts_accept.go,config.go,admin_ui.go,server.go}`.
- **What changed:**
  - The hub sends the account service's URL and Ed25519 key to approved members only inside its signed command envelope. Members verify it against the pinned hub key, check it like a pinned home, and let an operator pin for the same issuer win.
  - Each member's account id is bound to that member, unique, never the hub's id, and fixed until the operator approves the member again.
  - The service issues gateway tokens only for the ids the hub lists (`ACCOUNTS_AUDIENCES=hub`), and none before the first list after a restart (fail closed).
  - Revocations reach members as pairwise subjects for their own id only. Members refuse tokens issued at or before the revocation and remember it for 11 minutes, longer than any token they accept.
  - The hub key is a separate 32+ character secret that can only list ids and read revocations. It is compared in constant time, failures are rate limited, and it is never logged or shown.
  - Hub-to-service traffic is https with TLS 1.2 minimum and no redirects. Every list and table is bounded.
- **Accepted risk:**
  - Revocation is pushed only through a hub. Gateways with only pinned homes still rely on the 5-minute token lifetime.
  - Ending a single app session does not revoke tokens already issued from it.
  - A hub you join can sign people in at your gateway through the home it announces, as any trusted home can, so join only hubs you trust.
- **Why it is secure now:** deny by default (NIST CM-7, AC-3), signed distribution of trust anchors (SC-13, CWE-345), least privilege for the new key (AC-6), and timely account disablement (AC-2(3)). These are implemented controls, not a compliance assessment.
- **Verification:** [full module pass](../HistoryTest/runs/2026-11-17_125700Z_gateway_d17b0e0/RUN.md), [hub e2e 13 of 13](../HistoryTest/runs/2026-11-17_125905Z_accounts_d17b0e0/RUN.md), [A2a e2e 14 of 14](../HistoryTest/runs/2026-11-17_125924Z_accounts_d17b0e0/RUN.md), [smoke 25 of 25](../HistoryTest/runs/2026-11-17_125927Z_accounts_d17b0e0/RUN.md), [vet and govulncheck clean](../HistoryTest/runs/2026-11-17_125936Z_gateway_d17b0e0/RUN.md). gitleaks is not installed in the cloud session; only the recorder's built-in scan ran.

## 2026-11-17 — Sharded runtime stages on a GPU, fail closed
- **Type:** hardening (new compute path with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-117, CWE-400, CWE-617, CWE-636, CWE-770; NIST SC-6, SI-10.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp`, `gguf_inference.cpp`, `stage_worker.cpp`, `stage_head.cpp`, both stage binaries.
- **What changed:**
  - A stage runs on exactly the backend and device named. Not compiled in, no such device, or an index past the last device fails the load with `DeviceInvalid`; there is no CPU fallback and `--backend auto` or lists are refused, so a node never reports GPU capacity it is not using.
  - The stage checks the device's free memory before allocating weights and KV cache, and fails with `ResourceExhausted` and the numbers.
  - The graph's node limit grows with the stage's layer count. Before, a stage of about 200 layers or more could overflow the fixed 8192-node graph and abort.
  - The driver's device name is cut to printable ASCII before it is logged.
  - Plans, signatures, replay checks and mTLS are unchanged for GPU stages.
  - The stage executor's architecture allow-list grows from qwen2 to qwen2 and qwen3. Qwen3's head size is bounded (even, at most 1024, heads × size at most 65536), and K and V must have the same size. Everything else, including `qwen3moe`, is still refused before a tensor is read.
- **Why it is secure now:** fail closed on device choice (CWE-636), bounded resources (CWE-400, CWE-770, NIST SC-6), no reachable abort from a long layer range (CWE-617), sanitized logs (CWE-117), allow-listed CLI values (CWE-20, NIST SI-10).
- **Dependencies:** no new runtime dependency and the pins are unchanged (llama.cpp/ggml 8642541b, zstd 1.5.7, lz4 1.10.0, libsodium 1.0.20). Vulkan builds need the Vulkan headers, loader and `glslc` at build time and the GPU driver's Vulkan loader at run time. No live CVE lookup was run for this change because no version moved.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_091006Z_sharded_8639108/RUN.md) (CPU, 19 of 19) and [run](../HistoryTest/runs/2026-11-17_091053Z_sharded_8639108/RUN.md) (Vulkan on Mesa llvmpipe, 19 of 19, split output equal to the CPU baseline). The refusal of an absent backend (Metal) and of a device index past the last device are checked in `test_sharded`; `--backend`/`--gpu-device` parsing in `test_mtls`.

## 2026-11-17 — Go node file history: metadata only, owner-only, bounded, removed with the copy
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-200, CWE-532, CWE-59, CWE-367, CWE-22, CWE-117, CWE-400; NIST SI-12, AU-9, AC-6.
- **Severity:** not scored (new feature; no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Go/internal/node/file_history.go` (new), `workspace_tool.go`, `workspace_sync.go`, `workspace_prune.go`, `node.go` (`/changes`); NODE-SPEC 9.2.
- **What changed:** the node records what changed in each project copy, for the volunteer's Files and history view.
- **Why it is secure now:** contents are read only to count lines and never stored or served (CWE-200, CWE-532); files are lstat'ed, opened and checked to be the same file, and the history file is never written or read through a link (CWE-59, CWE-367); the query id must match the copy pattern before any file is opened (CWE-22); strings are cleaned and cut, the file is cut to its newest half above 1 MiB and reads are capped (CWE-117, CWE-400); the file is 0600 and goes with the copy on drop and prune (AU-9, SI-12); the route is loopback only and read-only (AC-6).
- **Verification:** `file_history_test.go` (links, bounds, hostile paths, contents never served, drop) and every Go package ([run](../HistoryTest/runs/2026-11-17_130005Z_node-go_b21c1a0/RUN.md)).

## 2026-11-17 — Signed installers, licence gate and signed SLSA provenance for images
- **Type:** hardening (supply chain)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-78, CWE-88, CWE-116, CWE-214, CWE-400, CWE-494, CWE-540, CWE-1357; NIST SI-7, SR-3, SR-4, CM-2, CM-3, AC-6; SSDF PS.2, PS.3, PO.1.3; SLSA build integrity.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `scripts/release_app.py`, `scripts/third_party_notices.py`, `scripts/release.py` (`publish --platforms`, `sign --dir`), `deploy/Dockerfile.build.tauri-linux`, `P2P-AI-Desktop/app/src-tauri/tauri.conf.json`.
- **What changed:**
  - Installers are built only from a clean tree at the release tag; Linux builds use a `git archive` copy in a digest-pinned, APT-snapshot builder as UID 10001 with all capabilities dropped.
  - Every app release folder gets a cosign-signed `SHA256SUMS`; `upload` verifies it first and only creates a draft release, never replacing an asset.
  - A deny-by-default licence allow-list runs before every installer build, and the licence texts ship inside the installers.
  - Multi-arch images carry BuildKit SLSA provenance and SBOMs, re-attached as attestations signed with the project key, and the index plus every manifest is signed.
  - `sign --dir` refuses folders outside `dist/`.
  - `publish` refuses to start unless the passphrase unlocks the key and the key matches `cosign.pub`, so a wrong passphrase can no longer leave an unsigned image in the registry (fail closed, NIST SI-7). Found on the first PC run: test image `ghcr.io/shatoshinakamoto/p2p-ai-test-gateway:v0.1.0-rc.1` was pushed unsigned and must not be used.
- **Accepted risk (Pheonix, 2026-11-17):** Windows installers are not Authenticode-signed for now. Users see a SmartScreen warning and must check `SHA256SUMS` with the published key. Review when a certificate (Azure Artifact Signing or OV/EV) is bought.
- **Accepted risk:** the PC is the trusted builder for apps and images (same as the Docker release); provenance `mode=max` records build arguments, and none of ours are secret.
- **Why it is secure now:** integrity and origin of each download can be checked with the project key (NIST SI-7, SLSA); builds trace to a tagged commit (CM-2); licences are gated (SR-3).
- **Dependency check:** no new library. Builder bases reuse the existing pins (`rust:1.88-bookworm`, `node:22-bookworm-slim`), already scanned with their images. A live CVE scan of the builder image is pending the PC run (`trivy image p2p-ai-tauri-linux-builder:local`).
- **Verification:** [unit tests](../HistoryTest/runs/2026-11-17_085240Z_release_13b1bc5/RUN.md), [release.py tests](../HistoryTest/runs/2026-11-17_085241Z_release_13b1bc5/RUN.md), [licence gate](../HistoryTest/runs/2026-11-17_085241Z_release_13b1bc5-2/RUN.md), [Linux bundle](../HistoryTest/runs/2026-11-17_085431Z_installers_13b1bc5/RUN.md). gitleaks 8.30.1 on the new files and run folders: no leaks.

## 2026-11-17 — Python node: built-in relay dial (ADR-026 phase 2b, part 1)
- **Type:** hardening (new opt-in feature with its controls)
- **CVE / CWE / advisory:** none fixed. CWE-20, CWE-117, CWE-295, CWE-319, CWE-400, CWE-441, CWE-532, CWE-770, CWE-918, CWE-1287; NIST SC-7, SC-8.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/{reach.py,config.py,node.py}`.
- **What changed:** the node runs the relay dial in-process when `reach.relays` is set: a loopback-only forwarder with a fixed gateway id and port, verified TLS 1.2+ to allow-listed https relays (public hosts unless `allow_private_relay`), a bounded answer line, a deadline, 64 connections at once, a 5-minute idle limit, allow-listed error codes in logs, fail closed.
- **Why it is secure now:** the node's own TLS (CA, relay name, pins) is unchanged and end to end, so the relay sees ciphertext only (NIST SC-8, CWE-319); the forwarder cannot be used for other destinations or from the LAN (CWE-441, SC-7); relay URLs cannot reach internal services (CWE-918).
- **Dependency check:** no new package (Python standard library only).
- **Verification:** 27 of 27 reach tests including interop with the Go relay and gateway agent; whole suite 952 passed ([run](../HistoryTest/runs/2026-11-17_124717Z_node-python_8703dd3/RUN.md)).

## 2026-11-17 — Nodes do not check CRL/OCSP for the gateway certificate
- **Type:** accepted risk
- **CVE / CWE / advisory:** CWE-299 (improper check for certificate revocation); NIST SP 800-52 Rev. 2 section 4.5 recommends revocation checking.
- **Severity:** not scored. A stolen gateway key with a still-valid certificate could impersonate the gateway to nodes that do not pin it, until the certificate expires.
- **Affected:** the gateway TLS client in all five nodes (Go, Rust, Python, TypeScript, C++).
- **What changed:** nothing in code. The MASTER-TODO item ("CRL/OCSP or short-lived certificates") is closed by its short-lived-certificate branch (done 2026-11-14) plus the up-to-four pins (2026-11-12). CRL/OCSP is not added: Let's Encrypt ended OCSP on 2025-08-06, and CRL fetching would put a third-party server on each node's start path with a fail-open or fail-closed choice.
- **Why it is acceptable:** pinned nodes revoke by removing a pin, at once and without a network lookup (stricter than soft-fail CRL checks); unpinned nodes are limited by certificate lifetime, so 7 days or less is the documented recommendation. This departs from SP 800-52's recommendation, which is why it is logged here; review it if long-lived certificates are ever used.
- **Verification:** documentation review only; no test run (no code changed).

## 2026-11-17 — Desktop Network page: node gateway link shown through shape allow-lists
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-20, CWE-200, CWE-79, CWE-117; NIST AC-6, SC-8 (visibility of the certificate check).
- **Severity:** not scored (new read-only view).
- **Affected:** `P2P-AI-Desktop/core/src/network.rs` (new), `app/src-tauri/src/main.rs` (`node_link`), `app/src/pages/Network.tsx` (new).
- **What changed:** the operator can see which gateway the node trusts, how its certificate is checked (plain http shown as a warning) and whether the node is joined, plus a map of the gateway's federation and nodes.
- **Why it is secure now:** `.env` values pass shape allow-lists before display and the address is cut to scheme, host and port so credentials or paths in a malformed value never reach the screen (CWE-20, CWE-200); the only command is the fixed node status probe (AC-6); names from other gateways and nodes render as text (CWE-79).
- **Verification:** unit tests, UI smoke 62 of 62 ([run](../HistoryTest/runs/2026-11-17_125123Z_desktop_f6b2b81/RUN.md)); a real `.env` ([run](../HistoryTest/runs/2026-11-17_125247Z_desktop_f6b2b81/RUN.md)).

## 2026-11-17 — Development secrets of commit 3a6d2fd rotated; scanner ignores the dead values
- **Type:** accepted risk (after remediation)
- **CVE / CWE / advisory:** none. CWE-798, CWE-540; NIST IA-5(1), SC-12.
- **Severity:** not scored. The values were development secrets of a private repository; nothing was released with them.
- **Affected:** the root `.env` added in `3a6d2fd` and still in git history (see the 2026-11-09 entry); the owner's local deployment `.env` that still used those values.
- **What changed:**
  - On the owner's PC (audit thread, 2026-11-17) every `.env` on drive D: was compared by SHA-256; only the main project folder's `.env` held the leaked values. `GATEWAY_ADMIN_KEY` (and `WEB_GATEWAY_API_KEY`, the same value), `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY` and `WEB_ADMIN_PASSWORD` were replaced with CSPRNG values; `WEB_ADMIN_EMAIL` is not a secret and was kept. The old file is kept owner-only as `.env.pre-rotation-20261117`; `docker compose config` passes. No running container used that file.
  - `.gitleaksignore` lists exactly the five findings of that commit (commit, file, rule and line), so secret scans of the full history stop reporting dead values while any new secret is still reported.
- **Why it is secure now:** the leaked values no longer authenticate anything (NIST IA-5(1) rotation after exposure); the ignore entries are exact fingerprints, not a path or commit wildcard (docs/files/gitleaks-config.md).
- **Open:** the web app's database volume (`p2p-ai_web_data`) still holds the old admin password hash, because the admin bootstrap only runs when no admin exists. Pheonix must change the admin password in the web app (or drop that volume) before that stack is used again.
- **Verification:** gitleaks 8.30.1 (release checksum verified against `docs/commands/ci-install-scanners.md`) on the full history with the ignore file; see the HistoryTest run linked from the 2026-11-17 CHANGELOG entry.

## 2026-11-17 — Gateway key_issuer role: the web app no longer needs the admin key
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-269, CWE-639, CWE-770; NIST AC-3, AC-6.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{key_issuer.go,core.go,shared.go,server.go}`, `P2P-AI-Web/TypeScript/src/lib/{config.ts,gateway-credentials.ts}`, `docker-compose.yml`, `deploy/gateway/compose.yml`.
- **What changed:** per-user gateway keys needed the gateway admin key on the web server, so a web server compromise handed over the whole gateway. A new `key_issuer` role can only create `user` keys and delete the keys it created; the gateway checks the role on every request (deny by default, 403 for other routes, 404 for other keys' ids so ids of other keys are not confirmed). Issuance is rate limited per issuer key. The web app prefers this key over the admin key.
- **Why it is secure now:** the web server holds the least privilege its job needs (NIST AC-6); the gateway enforces it server-side (AC-3). Implemented controls, not an assessment.
- **Verification:** [Go suite 5/5 packages](../HistoryTest/runs/2026-11-17_091317Z_gateway_36a3944/RUN.md) (the command pipes `go test` through `grep`, so the exit code is grep's; every package line reads `ok` and no `FAIL` line appears), [web unit 126/126](../HistoryTest/runs/2026-11-17_091321Z_web_36a3944/RUN.md).

## 2026-11-17 — Go gateway: universal account tokens (ADR-030 A2a) and Go 1.27.4 toolchain pin
- **Type:** hardening (new opt-in sign-in path with its controls) and CVE remediation (toolchain)
- **CVE / CWE / advisory:** Go standard library advisories reachable with Go 1.26.0, among them GO-2026-6859 (net/http, fixed in 1.26.11) and GO-2026-6809 (crypto/x509, fixed in 1.26.10); 31 in all per govulncheck. CWE-269, CWE-294, CWE-307, CWE-319, CWE-321, CWE-347, CWE-359, CWE-636, CWE-862.
- **Severity:** CVSS not looked up for each advisory; KEV not checked. The pin removes the whole set, and the images already built with Go 1.27.4.
- **Affected:** `P2P-AI-Gateways/Go/go.mod`; `internal/gateway/{accounts_accept.go,server.go,core.go,config.go,admin_ui.go,assets/admin.js}`.
- **What changed:** `toolchain go1.27.4` in `go.mod`, so the go command fetches a patched toolchain when the local one is older. Account tokens are accepted only with `GATEWAY_ACCOUNTS_ACCEPT=on`, only from homes pinned with their Ed25519 key, and only with the audience set to this gateway's unique, non-default `GATEWAY_ID`. Scopes are checked per route on an allow-list, and account keys are always role user. The key secret is derived with HMAC-SHA-256 from a separate 32+ character secret. Failures count toward the IP lockout, and the gateway fails closed when shared state is down.
- **Accepted risk:** until A2b there is no push revocation: a disabled account keeps working at gateways for at most the 5-minute token life. The operator can delete the `acct u_…` key at once.
- **Why it is secure now:** least privilege and deny by default (NIST AC-3, AC-6, CM-7); signed, audience-bound, short-lived tokens (RFC 9068, NIST IA-5, SC-13); a patched toolchain (NIST SI-2). Implemented controls, not a compliance assessment.
- **Verification:** [full module, first run failed 2 schema tests](../HistoryTest/runs/2026-11-17_091233Z_gateway_7435590/RUN.md), [full module pass](../HistoryTest/runs/2026-11-17_091524Z_gateway_babbfc1/RUN.md), [e2e 14 of 14](../HistoryTest/runs/2026-11-17_091705Z_accounts_babbfc1/RUN.md), [smoke 25 of 25](../HistoryTest/runs/2026-11-17_091714Z_accounts_babbfc1/RUN.md), [govulncheck clean](../HistoryTest/runs/2026-11-17_091716Z_gateway_babbfc1/RUN.md).

## 2026-11-17 — Python node workspace tools: pinned toolkit under Node's permission model (tools_v1)
- **Type:** hardening (new capability, off by default, with its controls)
- **CVE / CWE / advisory:** none. CWE-22, CWE-41, CWE-59, CWE-94, CWE-117, CWE-209, CWE-362, CWE-400, CWE-426, CWE-494, CWE-526, CWE-532, CWE-732; NIST AC-3, AC-6, CM-7, SC-7, SI-7; OWASP LLM01.
- **Severity:** not scored (no vulnerability; a new, opt-in way for a gateway to read and change project copies).
- **Affected:** Python node `toolhost.py`, `toolkit.py`, `toolkits/fs_workspace/` (new), `node.py`, `config.py`, `__main__.py`; `packaging/windows/p2p-node.spec`; `scripts/python_node_delta_e2e.py`.
- **What changed:** with `mcp_host.enabled` and `workspace_root`, the node runs the Go node's fs-workspace toolkit as a Node.js 22.13+ child and answers signed `workspace_tool` commands.
- **Why it is secure now:** off by default (CM-7); absolute `node_path`, never a PATH lookup (CWE-426); every toolkit file checked against a pinned SHA-256 and the checked bytes written into a fresh 0700 folder as 0400 files, plus the pinned manifest digest (SI-7, CWE-494, CWE-732); Node's permission model limits reads to the toolkit and the copies folder and writes to the copies folder, with no child processes, workers, add-ons, code from strings or `__proto__` (AC-6, CWE-94); an empty network namespace on Linux (SC-7); a fixed minimal environment (CWE-526); the node checks tools, read-only rule, snapshot scope, paths, sizes, deadline and the copy's lock before a call (CWE-22, CWE-59, CWE-362, CWE-400); bounded messages, refused child requests, sanitized and rate-limited stderr (CWE-117, CWE-400); results marked untrusted (LLM01). Accepted risk, as on the Go node: the toolkit runs as the node's user, and without a namespace (non-Linux, or containers that forbid it) only the toolkit's own code keeps it off the network.
- **Verification:** `tests/test_toolhost.py` and the whole suite ([run](../HistoryTest/runs/2026-11-17_091310Z_node-python_5bb4573/RUN.md)); real Go gateway with tools ([run](../HistoryTest/runs/2026-11-17_091608Z_node-python_5bb4573/RUN.md)); bandit and semgrep ([run](../HistoryTest/runs/2026-11-17_091621Z_node-python_5bb4573/RUN.md)). gitleaks is not installed in the cloud session; only the recorder's built-in scan ran.

## 2026-11-17 — Desktop Connectivity page (ADR-026 phase 5)
- **Type:** hardening (new read-only feature with its controls)
- **CVE / CWE / advisory:** none fixed. CWE-20, CWE-79, CWE-88, CWE-117, CWE-250, CWE-359, CWE-400, CWE-532; NIST AC-6, AC-21, CM-7.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Desktop/core/src/connectivity.rs`, `app/src-tauri/src/main.rs` (`reach_status`, `nat_check`), `app/src/pages/Connectivity.tsx`.
- **What changed:**
  - The NAT check runs only on a click, in a throw-away container: `--pull never`, read-only, all capabilities dropped, no new privileges, user 10008, 64 MiB, 32 pids, 5 s STUN timeout. Image and relay URLs come from `.env` through allow-lists; at most 4 servers; the answer is read up to 64 KiB.
  - Public STUN servers are asked only when the operator ticks a box that names who then sees the address (decision Q2). The public address is hidden until Show.
  - Agent logs are read with a fixed Compose project and container names, the last 2000 lines; every IPv4 and bracketed IPv6 address is masked in Rust; fields are cut and cleaned; the page renders text only.
  - Automatic refresh is opt-in, 10 s apart, and stops with the page.
- **Why it is secure now:** the page reads and never changes the setup (NIST AC-6); the check container has least privilege (CWE-250, CM-7); the public address is shared only on an informed choice (CWE-359, AC-21) and never logged (CWE-532); hostile text stays text (CWE-79, CWE-117).
- **Dependency check:** no new crate or npm package (regex, serde and serde_json were already locked; checked on OSV.dev 2026-11-15/16, see [desktop-app-core.md](features/desktop-app-core.md#5-dependencies)).
- **Verification:** cloud tests and UI smoke 54 of 54 ([run](../HistoryTest/runs/2026-11-17_090655Z_desktop_dc53265/RUN.md)), 58 of 58 after merging main ([run](../HistoryTest/runs/2026-11-17_091232Z_desktop_e58ac0e/RUN.md)); PC live NAT check 1 of 1 ([run](../HistoryTest/runs/2026-11-17_090736Z_desktop_dc53265/RUN.md)).

## 2026-11-17 — Desktop Security page: isolation check on request, egress and refused requests visible
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-78, CWE-88, CWE-117, CWE-400, CWE-79; NIST SC-7, AU-6, AC-6, SI-4.
- **Severity:** not scored (new visibility; no vulnerability fixed).
- **Affected:** `P2P-AI-Desktop/core/src/security.rs` (new); `app/src-tauri/src/main.rs` (`isolation_check`, `egress_log`); `app/src/pages/Security.tsx` (new).
- **What changed:** the volunteer can rerun the setup's isolation probes at any time and see every check, and can review every outgoing request from web tools and every refused one, plus the node's refused commands.
- **Why it is secure now:** the probes are the fixed `probe-*` services (no capabilities, read-only root, own network), run with fixed arguments chosen from a fixed list (CWE-78, CWE-88, AC-6); a probe is shown as isolated only with its summary, exit 0 and no failed check (fail closed, SC-7); probe and proxy text is cut, cleaned and capped before the page renders it as text (CWE-117, CWE-400, CWE-79). The egress proxy keeps no bodies or headers, so the list shows none. Reviewing these is the audit review the controls call for (AU-6, SI-4).
- **Verification:** core unit tests for each rule and UI smoke 56 of 56 ([run](../HistoryTest/runs/2026-11-17_090854Z_desktop_412d9d9/RUN.md)); live check pending.

## 2026-11-17 — Web app: style-src-attr 'none'; Next.js 16.4.6
- **Type:** hardening, CVE remediation (dependency)
- **CVE / CWE / advisory:** GHSA-mfr8-8qww-v76h (Next.js, information disclosure across root params through `unstable_cache` with `'use cache'`). CWE-79 family (CSS injection), ASVS V14.4.3.
- **Severity:** advisory rated moderate by GitHub (score not copied here; see the advisory). Not exploitable here: the app uses neither `'use cache'` nor `unstable_cache`. KEV: not listed as of 2026-11-17 to our knowledge (not looked up live).
- **Affected:** `P2P-AI-Web/TypeScript` `src/lib/csp.ts`, `src/components/ui.tsx`, `src/app/app/{page,usage/page,welcome/page}.tsx`, `package.json`, `package-lock.json`.
- **What changed:** the accepted risk from 2026-11-08 ("`style-src-attr 'unsafe-inline'` for three progress bars") is closed: the bars are SVG geometry attributes, and the policy refuses every inline style attribute. Next.js and eslint-config-next 16.4.3 to 16.4.6.
- **Why it is secure now:** injected markup can neither run script (nonce policy) nor restyle the page through attributes (ASVS V14.4.3, NIST SI-10). The framework is on a patched release (NIST SI-2, SSDF PW.4).
- **Verification:** unit 125/125 ([run](../HistoryTest/runs/2026-11-17_090302Z_web_db23e15/RUN.md)), browser 20/20 ([run](../HistoryTest/runs/2026-11-17_090328Z_web_db23e15/RUN.md)), `npm audit --omit=dev` 0 ([run](../HistoryTest/runs/2026-11-17_090400Z_web_db23e15/RUN.md)).

## 2026-11-17 — Universal account service (ADR-030 phase A1)
- **Type:** hardening (new component with its controls) and accepted risk
- **CVE / CWE / advisory:** none fixed. CWE-79, CWE-200, CWE-204, CWE-208, CWE-256, CWE-269, CWE-294, CWE-307, CWE-319, CWE-347, CWE-352, CWE-359, CWE-367, CWE-400, CWE-532, CWE-601, CWE-613, CWE-636, CWE-732, CWE-916, CWE-1021; NIST AC-3, AC-6, AC-7, AU-2, AU-3, IA-2(1), IA-5, SC-8, SC-12, SC-13, SC-28.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Gateways/Go/internal/accounts/*`, `P2P-AI-Gateways/Go/cmd/p2p-accounts/main.go` (new).
- **What changed:** a new service holds universal accounts and issues tokens. Controls: PKCE S256 required; loopback-only redirects for native apps and exact https redirects for web apps, with no redirect on error; single-use 60 s codes; rotating refresh tokens, where a replay ends the session; tokens with one audience, a 5-minute life, a strict header and claims, Ed25519 signatures and pairwise subjects; PBKDF2-SHA-256 at 600,000 iterations (FIPS-approved, which also answers the scrypt TODO in the TypeScript gateway); lockout and per-IP limits; a CSRF cookie plus an Origin check; a strict CSP and no framing; TLS 1.2 minimum; an owner-only data folder checked on open; an admin key read from a 0600 file; audit records without personal data or secrets.
- **Accepted risk:** sign-up answers 409 for an email that already exists, which tells a stranger the email has an account (CWE-204). Accepted because sign-up is closed by default and limited to 5 per IP per hour; sign-in never reveals it. TOTP secrets are stored unencrypted in the 0600 state file.
- **Toolchain note:** with the cloud container's Go 1.26.0, `govulncheck` reports 31 reachable standard library vulnerabilities (for example GO-2026-6859 in net/http, fixed in 1.26.11; GO-2026-6809 in crypto/x509, fixed in 1.26.10). The project images build with Go 1.27.4, where the scan is clean. Build `p2p-accounts` with Go 1.27.4 or newer. Adding a `toolchain` line to the Go gateway's `go.mod` would enforce this for the whole module. That is proposed, not done here, because it changes every Go gateway build.
- **Why it is secure now:** OAuth 2.0 Security BCP (RFC 9700), RFC 8252, RFC 7636, RFC 9068 and RFC 9207 are followed for the sign-in flow; NIST SP 800-63B for passwords and TOTP; NIST SP 800-52 for TLS. These are implemented controls, not a compliance assessment.
- **Verification:** [unit and attack tests](../HistoryTest/runs/2026-11-17_090141Z_accounts_b09f584/RUN.md), [smoke test 25 of 25](../HistoryTest/runs/2026-11-17_090202Z_accounts_b09f584/RUN.md), [govulncheck Go 1.27.4 clean](../HistoryTest/runs/2026-11-17_090215Z_accounts_b09f584/RUN.md), [govulncheck Go 1.26.0 findings](../HistoryTest/runs/2026-11-17_090229Z_accounts_b09f584/RUN.md).

## 2026-11-17 — PBKDF2 for FIPS accounts, connect-time DNS-rebinding check, TandemForge desktop CSP
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-916, CWE-918, CWE-367, CWE-79, CWE-1021; NIST SC-13, SC-7, SI-10; SP 800-132.
- **Severity:** not scored (closes three `TODO(security)` items; no released vulnerability).
- **Affected:** `decentralized/gateway/src/accounts.ts`, `config.ts`, `advertiser.ts`; `decentralized/protocol/src/endpoint.ts` and `P2P-AI-Nodes/TypeScript/src/protocol/endpoint.ts`; TandemForge `server.py` and `apps/desktop/src-tauri/tauri.conf.json`.
- **What changed:**
  - Accounts can hash with PBKDF2-HMAC-SHA-256 (600000 iterations, 16-byte salt) instead of scrypt, which is not an approved KDF under FIPS 140-3. Stored PBKDF2 counts outside 1000-10000000 stop start-up, so a damaged file cannot make sign-in cheap or very slow. Successful sign-ins re-hash to the configured kind and cost.
  - `connectLookup()` checks every resolved address at connect time and refuses the whole answer if one is blocked, so a directory name that resolves, or later rebinds, to an internal address cannot be reached. The gateway's directory POSTs use it with `agent: false`; the peer reader and the node's discovery client already had an equivalent check.
  - TandemForge's desktop UI no longer allows inline script or style (both UI sources), and the bundled page has a policy at all.
- **Why it is secure now:** an approved KDF is available where FIPS is required (SC-13, SP 800-132); the address that is checked is the address used (CWE-367, SC-7); injected markup cannot run script (CWE-79, ASVS V14.4.3). Choosing PBKDF2 is not FIPS compliance by itself: that needs a validated OpenSSL provider and an assessment.
- **Verification:** protocol 14/14 ([run](../HistoryTest/runs/2026-11-17_085404Z_decentralized-protocol_dbacfaa/RUN.md)), gateway 81/81 ([run](../HistoryTest/runs/2026-11-17_085406Z_decentralized-gateway_dbacfaa/RUN.md)), TypeScript node 327/327 ([run](../HistoryTest/runs/2026-11-17_085440Z_node-typescript_dbacfaa/RUN.md)); TandemForge CSP browser walk 0 violations ([run](../HistoryTest/runs/2026-11-17_084030Z_tandemforge_45b0c36/RUN.md)) and suite 911 passed ([run](../HistoryTest/runs/2026-11-17_084329Z_tandemforge_45b0c36/RUN.md)).

## 2026-11-17 — MCP exec sessions: sandbox tools for MCP clients behind per-call approvals (T4)
- **Type:** hardening (new capability, off by default, with its access policy)
- **CVE / CWE / advisory:** none. CWE-345, CWE-294, CWE-362, CWE-639, CWE-613, CWE-770; NIST AC-3, AC-6, AU-2, AU-3, CM-7; OWASP LLM06.
- **Severity:** not scored (no vulnerability; a new, opt-in path for code execution).
- **Affected:** Go gateway `mcp_exec_approvals.go` (new), `mcp_endpoint.go`, `config.go`, `admin_ui.go`, `projects_api.go`, `tool_registry.go`; compose files and `.env.example`.
- **What changed:** MCP sessions can call sandbox tools only when opened with `?access=exec`, which needs `GATEWAY_MCP_EXEC` (start-up refuses it without `GATEWAY_MCP_ENDPOINT` and `GATEWAY_EXEC`), the editor role and the exec policy for the key. Every call that runs caller-chosen code (`run_command`, `run_tests`, `test_matrix`, `run_python`, `process_start`, `process_write`) waits for an approval of the session's key, bound to the tool and the SHA-256 of the checked arguments, used once, expiring after 10 minutes, at most 8 per session. Fixed read-only sandbox tools run at once. Read and write sessions are unchanged.
- **Why it is secure now:** deny by default (NIST CM-7); role and exec policy re-checked at `initialize`, every call and every decision (NIST AC-3, CWE-613); no code runs without an approve of that exact call (OWASP LLM06, CWE-345), which cannot be spent twice (CWE-294) or decided twice (CWE-362); only the session's own key and session find its approvals (CWE-639); bounded in-memory state (CWE-770); decisions logged without arguments (NIST AU-2, AU-3, CWE-532). Accepted risk: the approver is the session's own key, as for agent runs, so the gateway proves the client asked for each call, not that a person pressed approve; documented in the feature page, and the switch stays off unless the client shows approvals to a person.
- **Verification:** `TestMCPExecConfigAndAccess`, `TestMCPExecApprovalFlow`, `TestMCPExecApprovalLimitsAndReauth` and the whole gateway suite with `-race` ([run](../HistoryTest/runs/2026-11-17_084346Z_gateway_6e68237/RUN.md)). No SAST scanner was available in the cloud session; run `semgrep --config p/golang P2P-AI-Gateways/Go/internal/gateway/mcp_exec_approvals.go` and `gosec ./internal/gateway/...` in the next PC batch.

## 2026-11-17 — Local checker that runs PR code on the owner's PC (local-ci)
- **Type:** hardening (new component with its controls) and accepted risk
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-78, CWE-88, CWE-117, CWE-200, CWE-319, CWE-362, CWE-400, CWE-427, CWE-526, CWE-532; NIST AC-3, AC-6, AU-3, AU-8, SI-10.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `scripts/local_ci.py`, `scripts/local-ci.json` (new).
- **What changed:** checks that used to run on GitHub-hosted runners can now run on the owner's PC. Only same-repository PRs from `allowed_authors` run; the config comes from the runner's own checkout, never from the commit under test; children get an allow-listed environment without `GH_TOKEN`/`GITHUB_TOKEN`; no shell; programs are resolved on PATH, never from the worktree; worktree paths cannot escape; a timeout kills the whole process tree; git runs with hooks disabled and https/file transports only; statuses carry no command output; audit lines are sanitized and UTC-stamped.
- **Accepted risk:** checks run as the owner's Windows user, so code in a PR could use the user's `gh` sign-in or files. Accepted because all three repositories are private and only the owner's own sessions push to them. TODO(security): run checks in a container or a separate low-privilege account before adding any other author or a public repository.
- **Why it is secure now:** deny-by-default selection of what runs (NIST AC-3), least privilege with no elevation or stored password for the scheduled task (AC-6), input validation at every boundary (SI-10).
- **Verification:** unit and end-to-end tests 23 of 23 ([run](../HistoryTest/runs/2026-11-17_084148Z_local-ci_2a606ae/RUN.md)); dry run on the real P2P-AI-IDE repository, main and PR #4, 3 of 4 checks pass per commit, shell needs WebKitGTK which the cloud lacks ([run](../HistoryTest/runs/2026-11-17_084533Z_local-ci_c32d57f/RUN.md)); 23 of 23 after the CA/proxy fix ([run](../HistoryTest/runs/2026-11-17_084518Z_local-ci_c32d57f/RUN.md)).

## 2026-11-17 — Router port mapping with PCP and NAT-PMP (ADR-026 phase 4)
- **Type:** hardening (new opt-in feature with its controls), plus one test race fix
- **CVE / CWE / advisory:** none fixed. CWE-20, CWE-345, CWE-362 (test race), CWE-400, CWE-441, CWE-532, CWE-918; NIST SC-7, CM-7, AC-6.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Go/internal/reach/{portmap.go,punch.go,tunnel.go}`, `cmd/p2preach/relaycmds.go`, `internal/node/backend_breaker.go`; TEST ONLY: `deploy/{compose.punch-test.yml,compose.punch-portmap.yml,Dockerfile.punch-test}`, `scripts/punch_nat_e2e.py`.
- **What changed:**
  - `p2preach serve --portmap` (off by default) maps only the punch socket's own UDP port, with a 600 s lease (a longer grant is clamped, under 60 s refused), renewed at half-life and deleted on stop (risk R9).
  - Requests go only to a private or CGNAT IPv4 router, on a connected UDP socket; replies are checked for size, version, opcode, result, the random PCP nonce, protocol and port. The mapped address must pass the candidate rules; a private answer (double NAT) is dropped.
  - UPnP-IGD is not implemented (decision Q4a).
  - Test router: miniupnpd with UPnP off, `secure_mode`, ports 1024-65535 for the test LAN only; the firewall still drops unsolicited packets except those a mapping translated.
- **Why it is secure now:** the opening is one UDP port that only speaks QUIC with TLS 1.3 pinned to the gateway key and forwards only the operator's ports, it lasts minutes and disappears on stop (NIST SC-7, CM-7). Router replies cannot be injected off-path or point a candidate somewhere unsafe (CWE-345, CWE-918).
- **Dependency check:** no new Go module. TEST ONLY image: `miniupnpd-nftables` 2.3.10-r0 (Alpine 3.24), checked 2026-11-17 on OSV.dev (six Alpine advisories, all fixed at or before 2.3.10-r0, newest CVE-2026-5720, CVSS 4.0 `AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:H/SC:N/SI:N/SA:N`, in the UPnP HTTP part, which the test keeps off) and CISA KEV (catalog 2026.11.13, no entry). govulncheck on the Nodes Go module: no vulnerabilities.
- **Verification:** [PC two-NAT e2e, 66 of 66](../HistoryTest/runs/2026-11-17_084400Z_reach_b73cc5f/RUN.md); [first PC try, fail, test network cause](../HistoryTest/runs/2026-11-17_082900Z_reach_8691cfd/RUN.md); [cloud Go suite](../HistoryTest/runs/2026-11-17_084755Z_reach_26eb878/RUN.md).

## 2026-11-17 — Python node: delta_v1 with the Go node's controls; workspace results fixed
- **Type:** hardening (new feature with its controls) and a patch (wrong result shape)
- **CVE / CWE / advisory:** none. CWE-22, CWE-59, CWE-178, CWE-345, CWE-362, CWE-367, CWE-400, CWE-532, CWE-770; NIST SI-7, AC-3.
- **Severity:** not scored. The result-shape bug failed closed: every copy was refused, and no data was exposed.
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/{workspace.py,node.py,httpx.py}` and, through the vendored copy, TandemForge's embedded node.
- **What changed:**
  - `workspace_delta` only runs on a copy whose saved manifest names exactly the signed version and digest.
  - The walk never follows links. It refuses special files, names that are not portable, names that differ only in case, and a file that is also a folder.
  - Limits apply: the node's own for the walk, and the command's, capped by the node's, for what is sent.
  - Each changed file is re-read as the same regular file and re-hashed before upload, and the gateway hashes it again.
  - The copy's lock is held, so no other command changes it meanwhile.
  - The session token and grant go in headers only. Logs carry ids and counts.
  - Separately, workspace results are now sent at the top level, as the gateway expects.
- **Why it is secure now:** the delta's integrity is bound to the signed version (CWE-345, NIST SI-7). File access is confined to regular files inside the copy (CWE-22, CWE-59, CWE-367). Resources are bounded (CWE-400, CWE-770), and secrets stay out of logs (CWE-532).
- **Verification:** real Go gateway, 14 of 14 ([run](../HistoryTest/runs/2026-11-17_084353Z_node-python_24eb9fd/RUN.md)); 9 new unit tests in a suite of 923 passed ([run](../HistoryTest/runs/2026-11-17_084400Z_node-python_24eb9fd/RUN.md)); Bandit and Semgrep, triaged ([run](../HistoryTest/runs/2026-11-17_084638Z_node-python_24eb9fd/RUN.md)).

## 2026-11-17 — Desktop app shows setup's secrets on request
- **Type:** hardening (a new way to read secrets, with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-73, CWE-79, CWE-117, CWE-200, CWE-209, CWE-400, CWE-532; ASVS V8.3.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Desktop/core/src/setup_info.rs` (new), `core/src/current.rs`, `core/src/options.rs` (`overlays`); `app/src-tauri/src/main.rs` (`setup_details`, `reveal_secret`); `app/src/components/SetupDetails.tsx` (new), `pages/Setup.tsx`, `ipc.ts`.
- **What changed:** the app lists what setup made and can show or copy four secrets (website admin password, gateway admin key, enrollment token, Windows VM password) from the setup's own `secrets/` folder. The signing key and the website data key are never handed to the page.
- **Why it is secure now:** the page names a secret by a fixed id, never a path (CWE-22, CWE-73); links, files over 4 KiB and non-printable files are refused (CWE-59, CWE-400, CWE-20); the listing carries no value, a value crosses to the page only on Show or Copy and leaves it after 30 s or on Hide (CWE-200); errors never hold a value (CWE-209, CWE-532); text from `.env` is cleaned and rendered as text (CWE-117, CWE-79). The person reading them is the operator on their own computer, who can already open the folder; the app adds no new reader.
- **Dependency check:** no new dependency.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_084109Z_desktop_63c480c/RUN.md) (unit tests incl. path, link, damaged-file and hidden-key refusals; UI smoke checks nothing is read before Show).


## 2026-11-17 — TandemForge gateway missions: Stop cancels the gateway run; e2e key out of argv
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-214, CWE-400, CWE-532; NIST AC-12, SC-5.
- **Severity:** not scored (no released vulnerability; the argv case was a loopback throw-away key in a developer script).
- **Affected:** TandemForge `p2pai_missions.py`, `api/gateway_mission_routes.py`, `MissionGatewayPanel.tsx` (client side of ADR-028); P2P-AI `scripts/tandemforge_gateway_mission_e2e.py`, `scripts/tandemforge_gateway_mission_ui.mjs`.
- **What changed:**
  - TandemForge's Stop for a running gateway step cancels the task and also cancels the agent run on the gateway, so the volunteer node stops working on the copy and no further tool call is approved. A Stop that lands while the run is being started still learns the run's id and cancels it, so no run is left working unattended. The cancel waits at most 10 s, and nothing from a stopped run is proposed.
  - The e2e script no longer puts the gateway key in a child's argv, where other local users could read it through the process list. The key goes through an owner-only file; the browser script gets the TandemForge token the same way.
- **Why it is secure now:** a stopped step ends on both sides (fail closed, NIST AC-12 style). The cancel is time-bounded (CWE-400). Secrets stay out of argv (CWE-214) and out of output (CWE-532).
- **Verification:** browser click-through on the real stack, 36 of 36, including "the run is cancelled on the gateway too" ([run](../HistoryTest/runs/2026-11-17_082444Z_tandemforge_2a94c32/RUN.md), [after the argv change](../HistoryTest/runs/2026-11-17_082847Z_tandemforge_2a94c32/RUN.md)). TandemForge unit tests cover Stop before the run, during the start, during the run and with a dead gateway; the suite passed with 911 tests ([run](../HistoryTest/runs/2026-11-17_082521Z_tandemforge_2a94c32/RUN.md)). Semgrep found the argv key ([run](../HistoryTest/runs/2026-11-17_082735Z_tandemforge_2a94c32/RUN.md)); after the fix, one accepted false positive remains ([run](../HistoryTest/runs/2026-11-17_082913Z_tandemforge_2a94c32/RUN.md)).

## 2026-11-17 — Opt-in request tracing without prompts or secrets in spans
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-113, CWE-200, CWE-319, CWE-330, CWE-359, CWE-400, CWE-522, CWE-532, CWE-601, CWE-918; NIST AU-9, AU-11, SC-7, SC-8, CM-7.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/{tracing.go,config.go,server.go,node_attach.go,api_embeddings.go,logging.go,metrics.go,admin_ui.go}`; `deploy/volunteer/{compose.tracing.yml,setup.sh,options.json}`; `docker-compose.yml`, `deploy/gateway/compose.yml`.
- **What changed:**
  - Tracing is off by default; `GATEWAY_TRACING=otlp` turns it on.
  - Span attributes come only from a fixed allow-list of keys whose values the access log already writes (route class, status, error code, key id, model, job id, node name and tier). No bodies, headers, query strings, raw paths, client IPs or status messages.
  - The client's `traceparent` is ignored unless `GATEWAY_TRACING_TRUST_PARENT=true`, and then parsed strictly. Nodes get only the gateway's own trace context.
  - Node-reported durations are validated and clamped inside the window the gateway measured.
  - The export buffer is bounded (4,096 spans, drops counted). Export runs in the background with a 10 s timeout, follows no redirect and reads at most 64 KiB back.
  - The endpoint must be https, except loopback, private or link-local addresses and single-label names. User info, a query or a fragment are refused.
  - The collector credential (`GATEWAY_TRACING_HEADERS`, `_FILE`) is a secret setting, never logged or echoed, and cannot override `Host`, `Content-Type`, `Content-Length`, `Transfer-Encoding` or `traceparent`.
  - The volunteer viewer (Jaeger) is published on 127.0.0.1 only, its OTLP port is on an internal network shared with the gateway only, and it runs non-root with no capabilities, a read-only root and limits.
- **Why it is secure now:** a trace backend, often run by a third party, receives operational metadata only (CWE-532, NIST AU-9), over TLS when it leaves the host (CWE-319, NIST SC-8). Clients cannot steer tracing (CWE-20), and a slow collector cannot exhaust the gateway (CWE-400).
- **Dependency check (2026-11-17):** no new Go dependency; `govulncheck ./...` on the gateway module found no vulnerabilities. `jaegertracing/jaeger:2.23.0` (released 2026-11-05), pinned by index digest `sha256:3823829974ccfc2485d2e48b165579091f32295022ae80ca49704e2f4834116e`. OSV has no advisory for `github.com/jaegertracing/jaeger` or `/v2` at 2.23.0. NVD keyword `jaegertracing` lists only CVE-2020-10750 and CVE-2023-36656, both fixed in 1.x releases. Not in the CISA KEV catalog (version 2026.11.13). No image scanner (trivy, grype) was available in this session: run `trivy image jaegertracing/jaeger:2.23.0@sha256:3823829974ccfc2485d2e48b165579091f32295022ae80ca49704e2f4834116e` on the PC.
- **Verification:** [unit and full suite](../HistoryTest/runs/2026-11-17_085503Z_tracing_25c2313/RUN.md), [govulncheck](../HistoryTest/runs/2026-11-17_085725Z_tracing_25c2313/RUN.md), [real Jaeger, 14 of 14, no leak](../HistoryTest/runs/2026-11-17_085728Z_tracing_25c2313/RUN.md), [volunteer option and hardening](../HistoryTest/runs/2026-11-17_085734Z_tracing_25c2313/RUN.md).

## 2026-11-17 — Rendezvous options in the volunteer setup and join files (ADR-026 phase 3b)
- **Type:** hardening (new options with their controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-295, CWE-319, CWE-345, CWE-918.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `deploy/volunteer/{setup.sh,options.json,compose.reach-gateway.yml,compose.remote-gateway.yml}`, `P2P-AI-Desktop/core/src/{join.rs,issue.rs}`, `scripts/remote_gateway_e2e.py`.
- **What changed:**
  - `--rendezvous` and `--gateway-rendezvous` take 1 to 4 `https://host[:port]` URLs, none a relay name, the same rules as relays.
  - Both are refused without relays, so a setup always keeps the relay path, and a rendezvous stays a fallback for signaling only.
  - Join files accept `reach_rendezvous` only beside `reach_relays`, and refuse an empty list, http URLs, relay names and more than 4 entries.
- **Why it is secure now:** the agents verify TLS to each rendezvous, and a rendezvous cannot forge a path, because answers are signed by the gateway key and checked by the dialer (CWE-345). URLs are allow-listed at setup, at import and again in the agents (CWE-20, CWE-918).
- **Dependency check:** no new dependency.
- **Verification:** [PC e2e, 24 of 24](../HistoryTest/runs/2026-11-17_081823Z_reach_705d292/RUN.md); [cloud unit suites](../HistoryTest/runs/2026-11-17_081831Z_reach_705d292/RUN.md).

## 2026-11-17 — HTTPS rendezvous for hole-punch signaling (ADR-026 phase 3b)
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-208, CWE-290, CWE-294, CWE-295, CWE-319, CWE-345, CWE-347, CWE-400, CWE-406, CWE-532, CWE-639, CWE-770, CWE-918; NIST IA-3, SC-5, SC-8, SC-13, CM-6.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:**
  - `P2P-AI-Nodes/Go/internal/reach/{rendezvous.go,tunnel.go,dial.go,punch.go}`, `cmd/p2preach/{main.go,relaycmds.go}`, `cmd/p2pegress/main.go`;
  - `P2P-AI-Gateways/Go/internal/gateway/{reach_rendezvous.go,config.go,server.go,federation_hub.go,metrics.go,admin_ui.go}`;
  - `decentralized/directory/src/{rendezvous.ts,server.ts,main.ts}`;
  - `deploy/compose.punch-rendezvous.yml`, `scripts/punch_nat_e2e.py`.
- **What changed:**
  - A new unauthenticated HTTPS endpoint set, `/v1/reach/*`, off by default on the gateway, hub and directory.
  - Registrations are signed by the gateway key over its id, a fresh nonce, an expiry at most 120 s ahead and the rendezvous host. Seen nonces are refused until they expire.
  - Tokens are 256 random bits, live 10 minutes and are compared in constant time. A gateway can answer only offers made to it.
  - A dialer's candidates are kept only when their address is the request's own source, or private and not loopback.
  - Limits: 4 KiB bodies, unknown fields refused, at most 1024 registrations (configurable), 8 offers per gateway, one long poll per gateway, 30 connects per minute per source, fixed waits. The gateway's and directory's per-IP limiters run first.
  - The gateway and directory refuse to switch it on without TLS. `p2preach rendezvous` serves TLS 1.2+ only, with header, read, write and idle timeouts.
  - The agents' client verifies TLS, follows no redirects, uses no proxy and reads at most 8 KiB.
  - Logs carry gateway ids and outcomes, never addresses or tokens. The agent numbers rendezvous services instead of naming them, and `p2preach rendezvous` discards TLS handshake error lines, which hold client addresses.
- **Why it is secure now:** the rendezvous is not a trust anchor. It can drop or delay signaling (a relay or another rendezvous covers that), but it cannot forge a path: the answer is signed by the gateway key, the dialer checks it against the id it was asked to reach, and QUIC then proves the same key (CWE-345, NIST SC-8). Its use for reflection is limited to the requester's own address (CWE-406).
- **Accepted risk:** with no relay set, a symmetric NAT means no connection at all, so `serve` logs a SECURITY-WARNING. Behind a TLS proxy the directory trusts `X-Forwarded-For` for its candidate filter, so it must run only behind a proxy that overwrites that header.
- **Dependency check:** no new dependency (Go and Node standard libraries; the existing quic-go pin is unchanged).
- **Verification:** [cloud unit suites](../HistoryTest/runs/2026-11-17_080329Z_reach_d220965/RUN.md) (pass); [PC, two NATs with no relay, 50 of 50](../HistoryTest/runs/2026-11-17_080321Z_reach_a773b6e/RUN.md) (pass).

## 2026-11-17 — Node activity list and the desktop Node pages
- **Type:** hardening (new read-only views with their controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-78, CWE-79, CWE-88, CWE-117, CWE-200, CWE-400, CWE-532, CWE-668, CWE-918; NIST AC-6, SC-7, AU-9.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Go/internal/node/activity.go` (new), `node.go` (`/activity`, hooks in `HandleEnvelope` and `result`); `P2P-AI-Desktop/core/src/node_local.rs` (new); `app/src-tauri/src/main.rs` (`local_node`, `node_activity`); `app/src/pages/Models.tsx`, `Activity.tsx` (new).
- **What changed:** the node records metadata of each command (type, workspace tool and its path argument, model name, outcome, error code, ms) in a 500-entry ring, at most 256 waiting for a result, and serves it read-only on the loopback status server. An unverified envelope is recorded only as `unverified` with its code; its payload is not read. The desktop app reads the node and Ollama through `docker compose exec` with four fixed URLs; the Ollama address must be one of the two setup writes.
- **Why it is secure now:** no prompt, answer, file contents, key or other argument is ever kept (CWE-200, CWE-532); strings are cut and stripped of control and format characters on the node and again in the app (CWE-117); bounded ring, waiting set, limit and rows (CWE-400); loopback only, no port published (CWE-668, SC-7); argument arrays and fixed URLs, no shell (CWE-78, CWE-88, CWE-918); outcome allow-listed and everything rendered as text (CWE-20, CWE-79); only this setup's node service (AC-6).
- **Dependency check:** no new dependency in the node or the app.
- **Verification:** [Go node run](../HistoryTest/runs/2026-11-17_071021Z_node-go_b9edb73/RUN.md) (activity tests: metadata only, hostile strings, bounds, unverified envelopes, POST refused; all Go packages pass), [desktop run](../HistoryTest/runs/2026-11-17_071131Z_desktop_b9edb73/RUN.md) (core, shell, UI smoke 50 of 50 with hostile names and paths).

## 2026-11-17 — Hub link through a CONNECT proxy (hubs behind NAT, ADR-026 phase 3a)
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-93, CWE-295, CWE-319, CWE-522, CWE-532, CWE-918; NIST SC-7, SC-8, SC-23, AC-4, AU-3.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:**
  - `P2P-AI-Gateways/Go/internal/gateway/{config.go,federation_member.go,admin_ui.go}`;
  - `decentralized/gateway/src/{connect_proxy.ts,config.ts,federation.ts,hub_view.ts}`;
  - `deploy/fed_init.py`, `deploy/compose.federation-reach.yml`, `scripts/p2p.py`.
- **What changed:**
  - A member gateway, or the hub site, can send its hub link through a CONNECT proxy, the reach sidecar for a hub behind NAT.
  - The proxy setting accepts `http://host:port` only, with no user info, path or query.
  - TLS to the hub runs inside the tunnel with the same CA, pin, client certificate and server name (the hub URL's host), so the proxy and relay see ciphertext only.
  - The TypeScript agent reads at most 8 KiB and 10 s of the proxy's answer and opens the tunnel only on a 200.
  - `DGW_HUB_PROXY` needs an https hub URL, so the monitor key never crosses the proxy in clear.
  - In the test, the hub's agent forwards the member port only, never the admin API.
  - The sidecar's only target is the hub's relay name.
  - The runner accepts the reach id only as exactly 40 lowercase hex before it goes into the env file.
- **Why it is secure now:**
  - Verification is unchanged end to end (CWE-295, NIST SC-8, SC-23).
  - No credentials in settings (CWE-522).
  - Strict parsing and fail-closed errors (CWE-20); no injected lines in the env file or the CONNECT line (CWE-93).
  - A sidecar that can reach only one target (CWE-918, SC-7) and an admin API kept on the hub's LAN (AC-4).
  - The relay path logs no addresses (CWE-532). The hub's request log keeps client addresses on purpose (AU-3).
- **Dependency check:** no new dependency (Go and Node standard libraries).
- **Verification:**
  - [PC two-NAT run, pass 56/56](../HistoryTest/runs/2026-11-17_071337Z_federation_ea821d2/RUN.md), after a [first run](../HistoryTest/runs/2026-11-17_071139Z_federation_f38719f/RUN.md) whose only failure was an over-broad log check.
  - [Cloud unit suites](../HistoryTest/runs/2026-11-17_071343Z_federation_ea821d2/RUN.md).

## 2026-11-17 — TandemForge gateway missions: offered tools only, bounded retries (client side C4c)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-250 (none)
- **Severity:** none known; reliability faults found by the real-stack check
- **Affected:** TandemForge `p2pai_missions.py` (commit 86330e2); new test script `scripts/tandemforge_gateway_mission_e2e.py` here
- **What changed:** a mission asks the copy's tool list and requests only tools offered to the key (never `run_command`), so it needs no more privilege than the operator gave; 429/503 answers are retried at most 5 times, at most 15 s each.
- **Why it is secure now:** least privilege in what is asked for (NIST AC-6); bounded waits (CWE-400).
- **Verification:** [real stack 14/14](../HistoryTest/runs/2026-11-17_065559Z_tandemforge_86330e2/RUN.md): only tracked files without secrets sent, the `.env` value in no stored file, tests run in the no-network sandbox, nothing written to the project; [suite](../HistoryTest/runs/2026-11-17_065625Z_tandemforge_86330e2/RUN.md), [Bandit](../HistoryTest/runs/2026-11-17_065827Z_tandemforge_86330e2/RUN.md), [Semgrep](../HistoryTest/runs/2026-11-17_065828Z_tandemforge_86330e2/RUN.md), [Bandit on the script with triage](../HistoryTest/runs/2026-11-17_065831Z_tandemforge_cb5d6b7/RUN.md).

## 2026-11-17 — Desktop app: mission and experimental controls
- **Type:** hardening (new admin write paths in the app; the gateway routes already existed)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-79, CWE-117, CWE-209, CWE-400, CWE-451, CWE-522; NIST AC-3, AC-6, AU-2.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Desktop/core/src/experimental_control.rs` (new), `core/src/insight.rs` (`has_dossier`), `core/tests/experimental_live.rs` (new, ignored); `app/src-tauri/src/main.rs` (three commands); `app/src/pages/Insight.tsx`, `ipc.ts`.
- **What changed:** the app can pause, resume and stop any mission, read a completion dossier, switch every mission off or on, and pause or resume idle evaluations. Actions come from a fixed list and mission ids must match the gateway's pattern before anything is sent, so no path piece reaches a route. Dossier output is bounded (16 checks, 128 tasks, the last 4000 characters per output) and stripped of control and text-direction characters.
- **Why it is secure now:** the admin key stays in Rust (CWE-522); input allow-listed (CWE-20, CWE-22); other people's text is cleaned and bounded (CWE-117, CWE-400, CWE-451) and rendered as text only (CWE-79); the operator confirms every change and Stop and the kill switch are marked as dangerous (AC-3); the app does not ask for what the gateway reserves to project owners and run keys (AC-6); the gateway logs each change (AU-2).
- **Dependency check:** no new dependency.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_063744Z_desktop_31077f5/RUN.md) (unit tests, shell clippy, UI smoke 42 of 42), [run](../HistoryTest/runs/2026-11-17_063801Z_desktop_31077f5/RUN.md) (live gateway over TLS, passes; the gateway's mission lines recorded).

## 2026-11-17 — App icons built from the logo; Node Manager serves the logo
- **Type:** hardening (new served file and build-time image handling, with their controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-427; NIST SSDF PS.3, PW.6.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `branding/make_icons.py`, `branding/verify_icons.py`, `P2P-AI-Nodes/Python/p2pmanager/{tray.py,server.py,static/}`, the node packaging scripts and spec, desktop and website icon files.
- **What changed:** every icon is built from one committed logo by a script instead of hand-made binaries; `--check` catches drift. The tray and packaging load only the PNGs shipped in the package by fixed module paths, never a user file, and fall back to the drawn icon on any error. The Node Manager allow-list gains `logo-node.png` (image/png, behind the session check like the other static files); `logo-tray.png` is not served. The generator refuses outputs outside the repositories it was given.
- **Why it is secure now:** reproducible, reviewable artifacts (NIST SSDF PS.3, SLSA); no untrusted image parsing (CWE-20); static serving stays allow-listed with no path joins from input (CWE-22, NIST AC-3); scripts run with `python3 -I` (CWE-427). No new dependency (Pillow is already pinned with hashes). Unrelated finding while testing: `npm audit` reports GHSA-mfr8-8qww-v76h (moderate) for the website's Next.js 16.4.3; it predates this change and is left for a Next.js bump.
- **Verification:** [icons, 29 of 29](../HistoryTest/runs/2026-11-17_061910Z_branding_2901128/RUN.md), [website build](../HistoryTest/runs/2026-11-17_062013Z_web_2901128/RUN.md), node suite ([run, 912 passed, 6 skipped](../HistoryTest/runs/2026-11-17_061922Z_node-manager_2901128/RUN.md)).

## 2026-11-17 — TandemForge: gateway mission results reviewed as normal proposals (client side C4b)
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** CWE-359, CWE-862, CWE-22, CWE-79 (none)
- **Severity:** none known
- **Affected:** TandemForge `api/gateway_mission_routes.py`, `api/projects_routes.py`, `MissionGatewayPanel.tsx` (PR #158)
- **What changed:** gateway changes become proposals checked against the files on disk and still need the owner's grant; deletions and binary files are never applied; a new per-project switch for whole missions on public gateways, off by default and fail closed; a public run marks the mission so nothing is auto-applied.
- **Why it is secure now:** deny-by-default flow (NIST AC-4); human approval before any write from a gateway (CWE-862, OWASP LLM01); project path checks (CWE-22).
- **Verification:** [suite](../HistoryTest/runs/2026-11-17_064320Z_tandemforge_9cea02c/RUN.md) (an earlier [failed run](../HistoryTest/runs/2026-11-17_064115Z_tandemforge_4b2fab9/RUN.md) is kept with its analysis), [Bandit with triage](../HistoryTest/runs/2026-11-17_064238Z_tandemforge_4b2fab9/RUN.md), [Semgrep](../HistoryTest/runs/2026-11-17_064238Z_tandemforge_4b2fab9-2/RUN.md).

## 2026-11-17 — TandemForge: whole missions on a gateway (client side C4a)
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** CWE-359, CWE-200, CWE-312, CWE-59, CWE-22, CWE-862, CWE-770, CWE-522 (none)
- **Severity:** none known
- **Affected:** TandemForge `p2pai_missions.py` (PR #157); no change in this repository
- **What changed:** a mission sends the project's tracked files to a gateway (secret names, links, special and unsupported files left out), the gateway runs it on a node copy, and TandemForge approves only writes to that copy and `run_tests` on clean paths. Changed files come back digest-checked as a change set for review, never applied directly. Public gateways need the project's network setting and a separate switch, both off by default.
- **Why it is secure now:** deny-by-default information flow (NIST AC-4), secrets never sent (CWE-200), path checks both ways (CWE-22), integrity of downloads (NIST SI-7), caps (CWE-770).
- **Verification:** [suite](../HistoryTest/runs/2026-11-17_063308Z_tandemforge_7367a1f/RUN.md), [Bandit](../HistoryTest/runs/2026-11-17_063434Z_tandemforge_7367a1f/RUN.md), [Semgrep](../HistoryTest/runs/2026-11-17_063434Z_tandemforge_7367a1f-2/RUN.md).

## 2026-11-17 — Desktop app: federation controls
- **Type:** hardening (new admin write paths in the app; the gateway routes already existed)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-117, CWE-209, CWE-400, CWE-522, CWE-532, CWE-732; NIST AC-2(3), AC-3, AU-2, SC-8.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Desktop/core/src/federation.rs` (new), `core/tests/federation_live.rs` (new, ignored); `app/src-tauri/src/main.rs` (three commands); `app/src/pages/Insight.tsx`, `ipc.ts`.
- **What changed:** the app can approve, re-level, revoke and move member gateways, make and delete clusters, make and revoke join tokens, and leave a hub. Ids, levels, cluster names and labels are checked against the gateway's own patterns before sending; a cluster name or id can never carry a path piece into a route (CWE-22). The shell accepts only seven fixed actions. A new join token is checked for its shape and written once to a new owner-only file the operator names (never an existing file or a link), and is never returned to the webview or put in an error; if the file cannot be written the token is revoked again.
- **Why it is secure now:** the admin key and join tokens stay in Rust (CWE-522, CWE-532); input allow-listed (CWE-20); owner-only, create-new file (CWE-59, CWE-732), which the member gateway also requires; the operator confirms every change and revoking or leaving is marked as dangerous (AC-3); a revoke takes effect at once (AC-2(3)); the gateway audits each change (AU-2); labels from other operators are cleaned and bounded (CWE-117, CWE-400); errors carry no internals (CWE-209).
- **Dependency check:** no new dependency.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_051606Z_desktop_6511d9c/RUN.md) (unit tests, shell clippy, UI smoke 40 of 40), [run](../HistoryTest/runs/2026-11-17_051719Z_desktop_6511d9c/RUN.md) (live hub and member over TLS, both phases pass, the hub's audit lines recorded).

## 2026-11-17 — TandemForge: gateway caps no longer reset on restart
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-770, CWE-400, CWE-732, CWE-20, CWE-59 (none)
- **Severity:** none known; before this change a restart lifted the per-connection spend caps (a limitation documented in C3)
- **Affected:** TandemForge `p2pai_connections.py`, `api/p2pai_connections_routes.py`, Gateways page (PR #155)
- **What changed:** usage counters are written owner-only and atomically to `usage.json` before each call is sent; an unsaved count refuses the call; stored counters are checked again on load and a malformed file fails closed; the `env` connection's caps can be saved (its address, trust and consent stay read-only).
- **Why it is secure now:** caps bound spend across restarts (CWE-770); the file cannot be planted or followed through a link (CWE-59, CWE-732); edited values are refused (CWE-20).
- **Verification:** [suite 889 passed](../HistoryTest/runs/2026-11-17_061113Z_tandemforge_a8ff0d3/RUN.md) (an earlier [failed run](../HistoryTest/runs/2026-11-17_060858Z_tandemforge_8415fcf/RUN.md) is kept with its analysis), [Bandit](../HistoryTest/runs/2026-11-17_061235Z_tandemforge_a8ff0d3/RUN.md), [Semgrep](../HistoryTest/runs/2026-11-17_061235Z_tandemforge_a8ff0d3-2/RUN.md).

## 2026-11-17 — Hole punching (ADR-026 phase 2): new QUIC path and dependency
- **Type:** hardening (new feature with its controls) and a patch (relay deadline)
- **CVE / CWE / advisory:** CWE-290, CWE-295, CWE-345, CWE-406, CWE-441, CWE-770, CWE-918 (none for the dependency: OSV.dev and govulncheck report no advisory for quic-go v0.65.0, x/crypto v0.59.0, x/net v0.62.0, x/sys v0.50.0; not in CISA KEV 2026.11.13)
- **Severity:** none known; the relay deadline bug was a reliability fault (a clean error answer became a TLS error), no exposure
- **Affected:** P2P-AI-Nodes/Go internal/reach (punch.go, relayserver.go, tunnel.go, dial.go, relayproto.go), cmd/p2preach 0.3.0, cmd/p2pegress, go.mod/go.sum
- **What changed:** a direct QUIC path through both NATs. The gateway's answer is signed by its key over the dialer's nonce, the gateway id, both candidate lists and the QUIC certificate's hash; the dialer checks key = id, signature and certificate key, then verifies QUIC TLS 1.3 with that certificate as the only root (verification never off). Candidates: at most 8, canonical, never unspecified, multicast, link-local or loopback; private ones only behind the same NAT. Anti-reflection: the relay passes on only the dialer's public candidates from the address its TLS connection came from; the gateway answers only one public address and at most 30 requests a minute; probes are 1 byte, 12 per candidate over 3 s. Caps on QUIC connections (64), streams (64 per connection, shared forward cap), stream header deadline (10 s), no 0-RTT. Every stream is checked against the forward map. govulncheck listed 11 advisories in the x/ module versions quic-go asks for (none reachable); they were raised to fixed versions anyway. Relay: the handshake deadline no longer cuts the wait for a gateway.
- **Why it is secure now:** the node's own TLS, pin and enrollment run unchanged inside both paths (NIST SC-8, SC-23, IA-3); signaling cannot redirect or impersonate (CWE-290, CWE-345); punching cannot be aimed at a third party beyond a few bytes (CWE-406, NIST SC-5); dependencies pinned with go.sum hashes (SLSA, NIST SP 800-161). FIPS note: TLS 1.3 inside QUIC, Ed25519 per FIPS 186-5.
- **Verification:** cloud `go test -race` and govulncheck ([run](../HistoryTest/runs/2026-11-17_054636Z_reach_404c2cc/RUN.md)); two NATs in containers on the Windows PC, 22 of 22 ([run](../HistoryTest/runs/2026-11-17_054517Z_reach_404c2cc/RUN.md)); OSV.dev and CISA KEV lookups 2026-11-17.

## 2026-11-17 — p2preach serve --connect, and a full node join through a relay tested
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-295, CWE-918 (none)
- **Severity:** none (new option; no vulnerability fixed)
- **Affected:** P2P-AI-Nodes/Go/cmd/p2preach (0.2.2), scripts/remote_gateway_e2e.py
- **What changed:** `serve --connect HOST:PORT` changes only the address the agent connects to; the relay's certificate is still verified for the URL's name and the signed registration still names it, so a wrong or hostile address fails closed. The address passes the same private-address rule as `--relay`. The e2e test gains `--via-reach`, which checks a real node join through a relay, including that the gateway relay opens only the relay name's own port.
- **Why it is secure now:** TLS verification is never relaxed (NIST SC-8, SC-23); SSRF rule unchanged (CWE-918).
- **Verification:** `go test ./cmd/p2preach/` (cloud) and `remote_gateway_e2e.py --via-reach` on the Windows PC, 21 of 21 ([run](../HistoryTest/runs/2026-11-17_051849Z_reach_2441246/RUN.md)).

## 2026-11-17 — Routing to gateway connections on TandemForge
- **Type:** hardening (new capability with its controls)
- **CVE / CWE / advisory:** none. CWE-94, CWE-359, CWE-400, CWE-522, CWE-770; OWASP LLM01; NIST AC-4.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** TandemForge `model_router.py`, `p2pai_connections.py`, the chat, Auto Pilot, Auto Improve, projects, models and connection routes, `mission_runner.py`, the project settings panel and the Gateways page; commit `3f41b98` (separate repository, PR #154).
- **What changed:** model calls can go to a chosen gateway connection. The router checks, before sending, the project's network setting (default this computer only; unreadable settings count as that), the connection's consent, key, block and caps, and uses that connection's own key and TLS settings per call. Auto Pilot refuses auto-apply for a mission once a public gateway has answered it.
- **Why it is secure now:** a project's code leaves the computer only when its owner chose a network level that allows the connection (NIST AC-4, CWE-359); a key cannot reach another gateway, even through fallbacks (CWE-522); public model output never changes files unreviewed (CWE-94, OWASP LLM01); caps bound spend (CWE-770). Accepted risk: caps are kept in memory and reset on restart.
- **Verification:** [suite, 885 passed, 6 skipped](../HistoryTest/runs/2026-11-17_055556Z_tandemforge_3f41b98/RUN.md), [Bandit, one triaged finding in an unchanged line](../HistoryTest/runs/2026-11-17_055719Z_tandemforge_3f41b98/RUN.md), [Semgrep, 0 findings](../HistoryTest/runs/2026-11-17_055720Z_tandemforge_3f41b98/RUN.md), [type check, i18n, lint](../HistoryTest/runs/2026-11-17_055726Z_tandemforge_3f41b98/RUN.md).

## 2026-11-17 — Gateway connections on TandemForge
- **Type:** hardening (new capability with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-295, CWE-319, CWE-345, CWE-359, CWE-400, CWE-522, CWE-532, CWE-601, CWE-602, CWE-918; NIST AC-4.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** TandemForge `p2pai_connections.py`, `api/p2pai_connections_routes.py`, `p2pai_node.py` (`private_dir`), the Gateways page; commit `1df3340` (separate repository, PR #153).
- **What changed:** TandemForge keeps several gateway connections instead of one. Each has its own key in an owner-only file (write-only through the API), a trust label and its own consent, off by default; consent on a public gateway needs an acknowledgement that it sees prompts. Discovered gateways are taken only from fresh, verified adverts and pinned to their key; a changed key blocks the connection. Public addresses are refused when they are, or resolve to, internal addresses. The model router is unchanged until C3.
- **Why it is secure now:** nothing is sent without per-connection consent (NIST AC-4, CWE-359); a key goes only to its own gateway, with no redirects (CWE-522, CWE-601); no internal targets for public connections (CWE-918); a swapped gateway is not accepted silently (CWE-345, CWE-602). Accepted risk: DNS rebinding between the address check and the connect is not caught; TLS still checks the name (documented in TandemForge `docs/p2p-ai-interop.md`).
- **Verification:** [suite, 873 passed, 6 skipped](../HistoryTest/runs/2026-11-17_054042Z_tandemforge_1df3340/RUN.md); [Bandit, nothing at medium or higher](../HistoryTest/runs/2026-11-17_054204Z_tandemforge_1df3340/RUN.md); [Semgrep](../HistoryTest/runs/2026-11-17_054204Z_tandemforge_1df3340-2/RUN.md): one finding in an unchanged phase 4 line, a false positive triaged in its notes, none in the new files; [type check, i18n, lint](../HistoryTest/runs/2026-11-17_054208Z_tandemforge_1df3340/RUN.md); [browser check](../HistoryTest/runs/2026-11-17_054254Z_tandemforge_1df3340/RUN.md).

## 2026-11-17 — Python node: listing gateways open to users
- **Type:** hardening (new read-only capability with its controls)
- **CVE / CWE / advisory:** none. CWE-345, CWE-400, CWE-451, CWE-918; NIST SC-7.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Python/p2pnode/discovery.py` (`discover_clients`, `_fetch_best`) at commit `702a080`.
- **What changed:** client apps get a list of gateways whose signed advert carries `client_access`. The directory fetch and record verification are shared with `discover`; the new function refuses anything but 1-4 public https directories and 1-5 probes, and measures latency itself with fresh-nonce probes.
- **Why it is secure now:** only verified records are listed (CWE-345) and their block passed the closed rules (CWE-451); no private or plain-http directory is contacted (CWE-918); lists and probes are bounded (CWE-400); a directory cannot reorder the list, since ranking comes from the client's own probes (NIST SC-7). Nothing is sent to a gateway but a probe nonce.
- **Verification:** [Python node suite, 909 passed, 7 skipped](../HistoryTest/runs/2026-11-17_052759Z_node-python_702a080/RUN.md), [Bandit, nothing at medium or higher](../HistoryTest/runs/2026-11-17_053046Z_node-python_702a080/RUN.md), [Semgrep p/python, no findings](../HistoryTest/runs/2026-11-17_053047Z_node-python_702a080/RUN.md).

## 2026-11-17 — Client access statements in discovery adverts
- **Type:** hardening (new capability with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-345, CWE-347, CWE-400, CWE-451, CWE-636, CWE-918; NIST CM-6, SI-10.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `decentralized/protocol/src/advert.ts` and its copy in the TypeScript node, the Python, Go, Rust and C++ node discovery parsers, Go gateway `config.go`, `discovery_advertise.go`, `public_offer.go`, `admin_ui.go`; commit `bfb5d13`.
- **What changed:** adverts may carry a signed `client_access` block that lists a gateway for users. Every parser checks it with the same closed rules: exactly seven keys, `mode` `key` or `signup` (a sign-up URL only for `signup`), 1 to 3 distinct features in a fixed order, public https URLs with no relay names, `retention_days` 0-3650 and 0 when prompts are not logged. The Go gateway emits it only when `GATEWAY_DISCOVERY_CLIENT_ACCESS` is not `off`; start-up refuses client settings while it is off, client access without advertising, an unset prompt-logging statement and `agent_runs` without `GATEWAY_AGENT_RUNS=true`.
- **Why it is secure now:** a record cannot point users at an internal address or an undialable relay (CWE-918); the statement is inside the Ed25519-signed advert, so it cannot be changed in transit (CWE-345, CWE-347); a gateway cannot advertise a feature it has off or leave its logging statement implicit (CWE-451); bad settings stop start-up (CWE-636, NIST CM-6); all seven parsers run the same 14 refusal vectors, so they cannot disagree (CWE-20, NIST SI-10). The logging statement is the operator's claim and is not verifiable; clients must show it as such.
- **Verification:** All pass: [protocol library 13/13](../HistoryTest/runs/2026-11-17_051615Z_protocol_bfb5d13/RUN.md), [Go gateway package ok](../HistoryTest/runs/2026-11-17_051616Z_gateway_bfb5d13/RUN.md), [Go node package ok](../HistoryTest/runs/2026-11-17_051749Z_node-go_bfb5d13/RUN.md), [Python node 908 passed, 7 skipped](../HistoryTest/runs/2026-11-17_051820Z_node-python_bfb5d13/RUN.md), [TypeScript node 327/327](../HistoryTest/runs/2026-11-17_052058Z_node-ts_bfb5d13/RUN.md), [Rust node 188/188](../HistoryTest/runs/2026-11-17_052113Z_node-rust_bfb5d13/RUN.md), [C++ node 164/164](../HistoryTest/runs/2026-11-17_052133Z_node-cpp_bfb5d13/RUN.md). No new dependencies.

## 2026-11-17 — Desktop app: load a model on nodes
- **Type:** hardening (a new admin write path in the app; the gateway route already existed)
- **CVE / CWE / advisory:** none. CWE-20, CWE-117, CWE-209, CWE-400, CWE-494, CWE-522; NIST AC-3, AU-2, SC-8; ADR-005.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Desktop/core/src/control.rs` (`pull_model`), `admin.rs` (`post_long`), `core/tests/pull_live.rs` (new, ignored); `app/src-tauri/src/main.rs` (command `pull_model`); `app/src/pages/Nodes.tsx`, `ipc.ts`.
- **What changed:** the operator can ask chosen attached nodes, and the gateway's own Ollama, to download and load a model. The model name, digest and peer ids are checked against the gateway's own patterns before sending, at most 64 nodes, at least one target. The call has its own bounded timeout (62 minutes) on the same TLS agent; the gateway's 502 answer is read for its per-target results, and every string in it is cut and cleaned.
- **Why it is secure now:** the admin key stays in Rust (CWE-522) and TLS is still pinned to the stack's CA (SC-8); input allow-listed (CWE-20); the operator confirms first (AC-3) and the gateway logs every target (AU-2); the gateway signs the digest and each node refuses other content and pulls only what its own operator allows (ADR-005, CWE-494); bounded wait and answer (CWE-400); node error codes cannot inject text (CWE-117, CWE-79 in the view); other error statuses carry no body (CWE-209).
- **Dependency check:** no new dependency (ureq 3.5.2's per-request config is used).
- **Verification:** [run](../HistoryTest/runs/2026-11-17_033148Z_desktop_3cf6514/RUN.md) (unit tests and UI smoke 38 of 38), [run](../HistoryTest/runs/2026-11-17_033252Z_desktop_3cf6514/RUN.md) (live gateway over TLS: 14 s pull, 502 results, 409 message; 3 of 3). Not yet run on the PC or with a real attached node.

## 2026-11-17 — Gateway: per-model token totals in the admin usage history
- **Type:** hardening (new data in an admin-only answer)
- **CVE / CWE / advisory:** none. CWE-20, CWE-117, CWE-400; NIST AU-2.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/admin_observe.go`, `shared_admin.go`, `core.go` (`RecordModel`), the four places that record usage; `P2P-AI-Desktop/core/src/observe.rs`, `app/src/pages/Gateway.tsx`.
- **What changed:** each hourly bucket also counts tokens per model. The model name comes from the request, so only a name matching the gateway's model pattern is kept; anything else counts as `other`, as do models past 32 per hour. Redis gets a separate capped hash per hour (`<usage key>:m`, same script and expiry); the history file a `by_model` map. Names read back from Redis or the file are checked again. The answer stays admin-only.
- **Why it is secure now:** no odd text reaches the admin view, logs or storage (CWE-20, CWE-117); memory and Redis fields are bounded (CWE-400); no new route, and the existing one stays behind the admin key.
- **Dependency check:** no new dependency.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_032041Z_gateway_5c6ee41/RUN.md) (Go suite incl. `TestUsageHistoryTopModels` and the Redis round trip in `TestSharedAdminHistory`, with a planted `<script>` field never read back).

## 2026-11-17 — Desktop app: rebalance and node drain, quarantine and ready
- **Type:** hardening (two new admin write paths in the app; the gateway routes already existed)
- **CVE / CWE / advisory:** none. CWE-20, CWE-117, CWE-209, CWE-400, CWE-522; NIST AC-3, AU-2, SC-8.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Desktop/core/src/control.rs` (new), `observe.rs` (state and cluster fields); `app/src-tauri/src/main.rs` (two commands); `app/src/pages/Gateway.tsx`, `ipc.ts`.
- **What changed:** the app can rebalance the gateway's clusters and drain, quarantine or ready one node. The node name is checked against the gateway's own name pattern and the state against its three values before anything is sent; the answer is bounded and cleaned; each action needs a confirmation in the view.
- **Why it is secure now:** the admin key never leaves Rust (CWE-522); input allow-listed (CWE-20); operator confirms every change (AC-3), which the gateway logs and audits (AU-2); errors carry no internals (CWE-209).
- **Dependency check:** no new dependency.
- **Verification:** core tests incl. `control` (hostile names, three states only, bounded answer) and UI smoke 36 of 36 with Cancel-then-confirm for both actions; [run](../HistoryTest/runs/2026-11-17_031305Z_desktop_5273a22/RUN.md).

## 2026-11-17 — Windows VM toolkits from pinned, hash-checked installers
- **Type:** hardening (a new supply-chain input, opt-in)
- **CVE / CWE / advisory:** none. CWE-20, CWE-78, CWE-319, CWE-426, CWE-494; NIST SP 800-218 PS.3, SI-7, SC-7; SLSA.
- **Severity:** not scored.
- **Affected:** `deploy/volunteer/windows/toolkits.lock`, `fetch-toolkits.sh`, `oem/p2p/install-toolkits.ps1` (new); `oem/install.bat`, `oem/p2p/config.ps1`, `deploy/Dockerfile.windows-vm`, `setup.sh`, `options.json`; the desktop app's Setup page (Select all).
- **What changed:** four opt-in toolkits for the Windows VM. Their installers are pinned by version and SHA-256 (publisher digests for Git for Windows, PowerShell and Node.js; for Python the hash of the python.org file over TLS). The image build downloads only the chosen ones over https, refuses a mismatch and keeps nothing on failure; the VM checks every hash again before it runs an installer with a fixed argument list; the runner's PATH gets only a fixed list of Program Files folders that exist. "Select all" exists only for groups the options list marks, and does not skip the confirmation of options that open something.
- **Why it is secure now:** no unpinned download, and none inside the VM, which keeps no network after prepare (CWE-494, SC-7); allow-listed inputs end to end (CWE-20, CWE-78); no PATH entry from a writable or external source (CWE-426). Accepted risk: the toolkits get no updates in run mode, like Windows itself; bump the lock when a publisher ships a fix. No advisory database lookup was made for these exact versions in this session (each is the publisher's newest release).
- **Dependency check:** versions and hashes taken 2026-11-17 from nodejs.org, python.org and the official GitHub releases (read from the PC, since GitHub is blocked in the cloud session). The Node.js file was downloaded in the cloud and matched its SHASUMS256 line.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_030419Z_volunteer_16e1629/RUN.md) (16 setup tests, options check, pins), [run](../HistoryTest/runs/2026-11-17_030423Z_volunteer_16e1629/RUN.md) (real Node.js download matched its pin; a wrong pin exits 4 and keeps nothing), [run](../HistoryTest/runs/2026-11-17_030424Z_desktop_16e1629/RUN.md) (16 model tests, UI smoke 34 of 34 incl. Select all). PC: [dk18](../HistoryTest/runs/2026-11-17_031400Z_volunteer_e6f6814/RUN.md) downloaded all four from the publishers and matched every pin. Not yet: a real VM install with the toolkits (hours; PC with KVM).

## 2026-11-17 — Website container in the volunteer setup, live log stream, combined toolkit image
- **Type:** hardening (a new opt-in container and a new local read stream); accepted risk carried over (Desktop Commander, chromium `--no-sandbox`)
- **CVE / CWE / advisory:** none. CWE-295, CWE-400, CWE-522, CWE-526, CWE-532, CWE-494; CIS Docker 5.3, 5.10, 5.12, 5.13, 5.25, 5.28; NIST AC-6, CM-7.
- **Severity:** not scored.
- **Affected:** `deploy/volunteer/compose.website.yml` (new), `setup.sh`, `options.json`; `P2P-AI-Web/TypeScript/src/lib/config.ts`; `P2P-AI-Desktop/app/src-tauri/src/main.rs`, `src/pages/Containers.tsx`; `deploy/Dockerfile.sandbox.dev-all-debian12` (new).
- **What changed:** the website is off by default; when on, it is published on 127.0.0.1 only, reaches the gateway over an internal network with only the two containers, verifies the gateway's TLS certificate against the setup's CA (public certificate only, read-only), and gets the gateway admin key, its data key and the admin password as Compose secret files made from the CSPRNG and never printed; the container is non-root with no capabilities, no-new-privileges, a read-only root and limits. The web app reads secrets from `*_FILE` with a 4 KiB cap and refuses value and file together; its errors never contain the value. The live log stream runs one `docker compose logs --follow` at a time for a service name the app already validates, masks every line in Rust, cuts lines at 4 KB, keeps 4000 lines and stops after 30 minutes or on exit. The combined image repeats the five Debian 12 toolkit Dockerfiles' pinned, hash-checked steps unchanged.
- **Why it is secure now:** no new listening address beyond localhost (CIS 5.13); TLS stays verified (CWE-295); secrets never in `.env`, the environment or logs (CWE-522, CWE-526, CWE-532); bounded stream (CWE-400); no new unpinned input (CWE-494). Accepted risk: anyone on this computer can open the website's login page; the combined image is larger and carries the Desktop Commander and chromium risks of its parts.
- **Dependency check:** no new dependency; the combined image's pins are the existing ones (every SHA-256 also appears in the source Dockerfiles, checked 2026-11-17).
- **Verification:** [run](../HistoryTest/runs/2026-11-17_024149Z_volunteer_a9dd70e/RUN.md) (setup tests incl. website secrets kept across `--force` and refusals; pins), [run](../HistoryTest/runs/2026-11-17_024201Z_web_a9dd70e/RUN.md) (secret files), [run](../HistoryTest/runs/2026-11-17_024151Z_desktop_a9dd70e/RUN.md) (UI smoke incl. a hostile streamed line shown as text).

## 2026-11-17 — Admin-wide agent run list; desktop app saves checked gateway settings to the setup
- **Type:** hardening (a new admin read route and a new local write path)
- **CVE / CWE / advisory:** none. CWE-20, CWE-74, CWE-200, CWE-367, CWE-522, CWE-59, CWE-693, CWE-732; NIST AC-6, CM-3, CM-6.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/admin_ui.go`, `agent_runs.go`; `P2P-AI-Desktop/core/src/gwsettings.rs` (new), `insight.rs`; `P2P-AI-Desktop/app` (three commands, Insight pages); `deploy/volunteer/compose.yml`; `.gitignore`, `.dockerignore`.
- **What changed:** `GET /v1/admin/agents/runs` gives an admin key every key's runs with public fields and `key_id` only (no result, no tool arguments), `limit` 1 to 1000 or 400, 404 when agent runs are off. The desktop app saves settings to `gateway-settings.env` only after the gateway validates the whole merged set; it refuses names `compose.yml` sets for the gateway, secret-type names (from the gateway's schema) and values with quotes, backslash, backtick, `#`, `$` or control characters; it writes through a create-new temp file and a rename, `0600` on Unix. `compose.yml` loads the file as an optional `env_file`, below its own `environment:` entries. The validate route gained an opt-in overlay mode: the base is the gateway process's own environment with its `*_FILE` secrets read as at start-up (paths from the operator's deployment, never from the request); a base that cannot be read fails closed; no secret or path is returned.
- **Why it is secure now:** run contents stay private to their key while operators see state (CWE-200, NIST AC-6); the saved file cannot switch off TLS, secret files, P2P-only or the private-node block, because those names are refused and Compose's own values win anyway (CWE-693, CM-6); every saved value was checked by the gateway and is read by Compose exactly as checked (CM-3, CWE-74); secrets stay in `secrets/` (CWE-522); no partial file or write through a planted link (CWE-367, CWE-59). Accepted risk: a newer gateway image may reject a saved value at start; the page lists the file even while the gateway is stopped so it can be removed.
- **Dependency check:** no new dependency; `npm audit --omit=dev` 2026-11-17: 0 vulnerabilities.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_020203Z_desktop_c226d6f/RUN.md) (54 Rust tests), [run](../HistoryTest/runs/2026-11-17_020224Z_desktop_c226d6f/RUN.md) (UI smoke 32 of 32), [run](../HistoryTest/runs/2026-11-17_020245Z_gateway_c226d6f/RUN.md) (Go suite incl. `TestAdminAgentRunsList`: no leaked argument, 401, 403, four bad limits, 404 when off), [run](../HistoryTest/runs/2026-11-17_020446Z_volunteer_c226d6f/RUN.md) (Compose keeps `GATEWAY_P2P_ONLY=true` over a saved `false`). Overlay: [run](../HistoryTest/runs/2026-11-17_021606Z_gateway_d7f1d7f/RUN.md) (`TestConfigValidateOverlay`: no secret or path in any answer, unreadable base fails closed).

## 2026-11-17 — Desktop app read-only views of the scheduler, missions, federation, experimental features and settings (redesign R2 slice 3)
- **Type:** hardening (new read paths and two dry-run POSTs)
- **CVE / CWE / advisory:** none. CWE-20, CWE-79, CWE-117, CWE-400, CWE-522, CWE-602, CWE-1333; NIST AC-6.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Desktop/core/src/insight.rs` (new), `observe.rs` (helpers shared within the crate), `P2P-AI-Desktop/app/src-tauri/src/main.rs` (six new commands), `P2P-AI-Desktop/app/src/pages/Insight.tsx` (new).
- **What changed:** the app reads the gateway's missions, experimental state, federation state and settings schema, and sends two dry runs: the scheduler explain (reserves nothing) and the config validate (saves nothing). Model names, trust levels and setting names are allow-listed in Rust with the gateway's own rules before sending; at most 128 one-line settings up to 4096 characters. Settings that the gateway's schema marks `secret` are refused in Rust, so no secret is typed into or sent from this page. Every answer string is cut and stripped of control characters, lists capped at 1000; features that are off come back as off. The settings filter is a substring test.
- **Why it is secure now:** typed values cannot carry anything the gateway would not accept (CWE-20); secrets stay with Setup's owner-only files, and the refusal does not trust the webview's list (CWE-522, CWE-602); hostile labels and goals render as text (CWE-79, CWE-117); the pages change nothing on the gateway (NIST AC-6).
- **Dependency check:** no new dependency; `npm audit --omit=dev` 2026-11-17: 0 vulnerabilities.
- **Verification:** [run](../HistoryTest/runs/2026-11-17_004444Z_desktop_32443b5/RUN.md) (47 Rust tests incl. 8 new allow-list and parser tests, clippy -D warnings); [run](../HistoryTest/runs/2026-11-17_004454Z_desktop_32443b5/RUN.md) (UI smoke 32 of 32 with hostile text in a node name, a mission goal and a member label).

## 2026-11-17 — Gateway route to edit a key's limits; desktop app Edit limits
- **Type:** hardening (new admin write path)
- **CVE / CWE / advisory:** none. CWE-20, CWE-915, CWE-284; NIST AC-3, AC-6, AU-2.
- **Severity:** not scored.
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/server.go`, `core.go` (`KeyStore.UpdateLimits`); `P2P-AI-Desktop/core/src/keys.rs`, `admin.rs` (PATCH); `P2P-AI-Desktop/app` (`update_key`, Keys page).
- **What changed:** `PATCH /v1/admin/keys/{id}` (admin key only) changes a user key's monthly token cap and lowest node trust level. Any other field is refused rather than ignored, so the route cannot change a role or model scope. Admin, monitor and `admin-root` keys are refused. With shared state, Redis is written first and the local copy only after that. Like every admin change it lands in the audit log. In the app, the core sends only those two allow-listed fields for ids of the form `k` + 10 hex, and widening a key to public nodes needs a confirmation that defaults to Cancel.
- **Why it is secure now:** mass assignment is impossible (CWE-915); the trust level is allow-listed (CWE-20); privilege cannot be raised through it (NIST AC-6); widening who sees a person's prompts needs an explicit second click (NIST AC-3); changes are audited (AU-2). Accepted risk: two admins editing the same key at the same moment on different replicas keep the later write.
- **Dependency check:** no new dependency.
- **Verification:** Go: [run](../HistoryTest/runs/2026-11-17_002559Z_gateway_6c76892/RUN.md) (775 tests incl. the new route's refusals and the two-replica case); app: [run](../HistoryTest/runs/2026-11-17_002559Z_desktop_6c76892/RUN.md) (core allow-list test, UI smoke 30 of 30).

## 2026-11-17 — Project copies on TandemForge: opt-in, size cap, checked snapshots
- **Type:** hardening (new capability with its controls)
- **CVE / CWE / advisory:** none. CWE-20, CWE-22, CWE-59, CWE-345, CWE-400, CWE-459, CWE-770; NIST CM-7, SC-4, SI-7, AU-10.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** TandemForge `tandemforge.hostrun` (`spec.py`, `server.py`, `runner.py`, `session.py`), `p2pai_node.py`, the node API and page, vendored `p2pnode` at `d16876d`; commit `686cee9` (separate repository).
- **What changed:** the runner accepts `workspace_v1` snapshots: `supply_workspace` checks the count and each size before decoding, canonical paths, no repeat of an inline file or input, no file used as a folder, and records the recomputed manifest as `evidence.workspace`; a signed workspace without files, or files without one, is refused. The user setting "Keep copies of gateway projects on this computer" (off by default) turns copies on only while code execution is on, with a cap on all copies (default 2 GB, 1-1024). Copies are deleted, without following a link, when the node starts with the setting off. The runner's JSON parser refuses `NaN`/`Infinity`.
- **Why it is secure now:** nothing is kept without the user's opt-in (NIST CM-7); disk use is bounded (CWE-400, CWE-770); every copied byte matches the gateway's signed digest (CWE-345, SI-7); a job runs on a snapshot in its own folder and never writes the copy (SC-4); what ran is on record (AU-10).
- **Verification:** [end to end, 17 of 17](../HistoryTest/runs/2026-11-17_044132Z_tandemforge_686cee9/RUN.md); [suite, 838 passed, 6 skipped](../HistoryTest/runs/2026-11-17_044136Z_tandemforge_686cee9/RUN.md); [Bandit](../HistoryTest/runs/2026-11-17_044308Z_tandemforge_686cee9/RUN.md) and [Semgrep](../HistoryTest/runs/2026-11-17_044309Z_tandemforge_686cee9/RUN.md), findings only in unchanged lines, triaged in their notes; [desktop type check](../HistoryTest/runs/2026-11-17_044313Z_tandemforge_686cee9/RUN.md).

## 2026-11-17 — Project copies and snapshots on the Python node (opt-in)
- **Type:** hardening (new capability with its controls)
- **CVE / CWE / advisory:** none. CWE-22, CWE-59, CWE-61, CWE-345, CWE-367, CWE-400, CWE-770, CWE-598, CWE-209; NIST CM-7, AC-3, SI-7.
- **Severity:** not scored (no vulnerability fixed).
- **Affected:** `P2P-AI-Nodes/Python/p2pnode` (`workspace.py` new; `node.py`, `sandbox.py`, `config.py`) at commit `9465a2d`.
- **What changed:** the Python node can hold copies of gateway projects and pass them to its sandbox runner. Off unless the operator sets `workspace_root` (NIST CM-7); `workspace_max_bytes` caps all copies together (default 2 GiB; CWE-400, CWE-770). Every command goes through the `WORKSPACE` policy (mode and origin, NIST AC-3).
- **Why it is secure now:** file paths must be canonical and portable, with no traversal, drive, stream, device name or file-as-folder (CWE-22); the signed totals must match the list and every downloaded byte its signed size and SHA-256, else the old copy stays untouched (CWE-345, NIST SI-7); files are created exclusively with mode 0600 and without following links; the grant and token travel in headers to the configured gateway only (CWE-598); snapshots never follow links, refuse special files and files that changed while read (CWE-59, CWE-61, CWE-367), and check the signed bounds before reading content; errors carry fixed codes and texts (CWE-209).
- **Verification:** [Python node suite, pass, 907 passed, 7 skipped](../HistoryTest/runs/2026-11-17_042949Z_node-python_9465a2d/RUN.md). [Bandit, nothing at medium or higher](../HistoryTest/runs/2026-11-17_043344Z_node-python_9465a2d/RUN.md) (one low B105 on an empty default string in `config.py`, existing code, not a secret); [Semgrep p/python, 0 findings](../HistoryTest/runs/2026-11-17_043345Z_node-python_9465a2d/RUN.md). No new dependencies (standard library only).

## 2026-11-17 — TandemForge Windows sandbox: start fixes and a shared temp folder, found on Windows 11
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-459 (incomplete cleanup: data left between jobs), CWE-59; NIST SC-4, AC-6.
- **Severity:** not scored. Before the fix the sandbox could not start any program, so `host-os` was never offered on Windows (fail closed held); the shared-folder issue would have let one job leave files for a later job of the same runner once jobs could start.
- **Affected:** TandemForge `tandemforge.hostrun` (`winsandbox.py`, `runner.py`) up to `cc3073a` (separate repository).
- **What changed:** found by the first run on a Windows 11 PC. (1) The job environment carries `LOCALAPPDATA`, without which `CreateProcessW` refuses an AppContainer process (error 203). (2) Jobs start with `DETACHED_PROCESS` instead of `CREATE_NO_WINDOW`: a hidden console needs a `conhost.exe` child, which the no-child-process policy refuses (exit `0xC0000142`); the policy stays on. (3) Windows points a contained job's `TEMP`, `TMP` and `LOCALAPPDATA` at the profile's own `AC` folder, which every job of the runner shares; the runner now empties it after each job and session and when it starts, removing links without following them.
- **Why it is secure now:** the child-process policy and every other control are unchanged (NIST AC-6); nothing a job writes outside its own folder survives it (CWE-459, NIST SC-4); the cleanup cannot be pointed elsewhere by a link (CWE-59).
- **Verification:** [first run, fail: probe could not start](../HistoryTest/runs/2026-11-17_035729Z_tandemforge-windows_cc3073a/RUN.md); [after the fixes, pass: self-test 11/11, 182 Windows and policy tests passed, 5 POSIX-only skipped, container folder empty after a job](../HistoryTest/runs/2026-11-17_041235Z_tandemforge-windows_c8e6cf2/RUN.md). TandemForge suite on Linux 801 passed, 6 skipped (recorded with the next TandemForge evidence run).


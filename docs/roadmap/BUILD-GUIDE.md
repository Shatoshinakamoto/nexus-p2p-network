# P2P-AI Network: how to build the open roadmap goals

Written 2027-01-02 for Google Antigravity (which builds) and Claude (which audits). It contains no checkboxes on purpose,
so the roadmap totals do not change.

- **Every open row, one line each:** [BUILD-GUIDE-ROWS.md](BUILD-GUIDE-ROWS.md) (327 table rows, with the source line).
  Checkbox items are in [UNIVERSAL-ROADMAP-CHECKLIST.txt](UNIVERSAL-ROADMAP-CHECKLIST.txt).
- **Newer code** is in open wave pull request 884 (its `docs/` roadmaps equal `main` today). Build on top of it
  (shared folder: `projects/nexus-p2p-network`).
- **Shared folder rules:** `docs/WORKING-GUIDE.md` at the top of the monolithic repository.

## 0. Rules before any work

1. Read the row's status cell first. Many rows are built and wait only for hardware, the owner's PC or the owner's yes.
2. "Needs owner", "needs machine" and "measure first" rows stay open.
3. A row is built only when a person or a running program uses it, with a test through that way. A package that only its
   own tests import is not done.
4. New or unstable code goes in opt-in files (a flag, a module or a build tag), off by default.
5. Every commit is signed off (`git commit -s`). GPU work never disturbs the screen and needs consent.
6. Releases are paused, and publishing needs the owner's yes. Strangers join only after section 12 of
   [MASTER-TODO](../MASTER-TODO.md) is done.

## 1. How completion is checked

A goal is done when its acceptance text is met, a test fails without the change and passes with it, the run is archived in
`HistoryTest/` as `HistoryTest/README.md` says, and the status cell names the caller, the test and the commit. Claude's audit
confirms or reopens it. Use the test labels of [NEXT_TODO](../../NEXT_TODO.md) section 7: a UNIT result never proves a
Docker, two-machine or hardware claim.

```bash
python3 -m pip install --require-hashes -r P2P-AI-Nodes/Python/requirements-gui.txt   # once, or the skip gate refuses the run
scripts/test-all.sh                                   # every maintained component; Go 1.27.5
python3 scripts/check_dco.py
python3 scripts/universal_roadmap_inventory.py        # after editing a roadmap row, then --check
python3 scripts/history_test.py verify
```

## 2. Work packages, in the order to build them

### A. Give the unused Go packages a caller

On `main` on 2027-01-02, these 70 packages under `P2P-AI-Gateways/Go/internal` are imported by no file outside tests and
themselves (`grep` for the import path):

`acctcopy`, `barebone`, `benchdelta`, `chaosplan`, `clusterfleet`, `compneg`, `compressneg`, `contractfixtures`, 
`cppctl`, `cpuroute`, `ctxbucket`, `dht`, `dircaps`, `directroute`, `egressguard`, `egresspolicy`, `embedrank`, 
`embodiedpack`, `etacheck`, `etaquality`, `evalcache`, `fairqueue`, `fairsched`, `gatewayexec`, `gitcommitguard`, 
`kvacct`, `licroute`, `loopcouncil`, `loopguard`, `mapred`, `monorepo`, `mtlspin`, `mtlsplan`, `netbalance`, `opcap`, 
`paritycheck`, `peeradvcap`, `peerdrift`, `peerhello`, `pipeline3`, `pipelinestage`, `planverify`, `poolgroup`, 
`pooltier`, `protohello`, `protoneg`, `quantmatrix`, `quorumsync`, `redisqueue`, `replayfilter`, `runtrace`, 
`secscan`, `sharddrift`, `shellsession`, `sjfqueue`, `slsaprov`, `spdxagg`, `squaregate`, `stageckpt`, `stagegate`, 
`stagelease`, `stageshard`, `streamschema`, `toolrank`, `tpcollect`, `trustfilter`, `trustslice`, `wanaware`, 
`wanbench`, `wanplace`

Several have rows ticked elsewhere. Do not add more of these. For each one you keep:

1. Read its doc comment and the row it came from.
2. Pick the caller (gateway handler, scheduler, node loop, command). Wire it behind a setting that is off by default.
3. Add a test that goes through the HTTP route or the command, not through the package.
4. Check that it now has a caller: `grep -r 'internal/<name>"' --include=*.go . | grep -v _test`.
5. If no caller needs it, say so in the row and propose removal. Removing is better than keeping dead code.

Suggested order: safety (`egressguard`, `replayfilter`, `secscan`, `shellsession`, `trustfilter`, `mtlspin`), then
scheduling (`fairsched`, `sjfqueue`, `cpuroute`, `wanplace`), then sharded stages (`stagelease`, `stagegate`, `stageckpt`).
`paritycheck`, `contractfixtures` and other test helpers may stay test-only; say so in their doc comment.

The C++ side is the same: the contracts in `P2P-AI-Distributed/CPP/runtime/include/p2pgpu/protocol_contracts.hpp` are
checked alone. Open: live gateway control channel, Ed25519 signatures with mutual TLS on live links, two-machine run.

### B. Test gates that block a release (`NEXT_TODO.md` gates G6 to G9)

1. G6: three or more nodes with overload and memory limits (`PRC-A-05`). Check: the load accounting matches, and a killed
   node's work moves once.
2. G7 and G8: two computers on a LAN, then WAN (`PRC-A-07`, `PRC-A-12`, `PRC-A-13`). Check: same output as one computer, the
   gateway carries no tensor data, TLS is verified.
3. G9: 24 hour soak (`PRC-A-18`), chaos, backups and restore. Check: archived run on a named machine.
4. CUDA, ROCm and Metal builds (`PRC-A-08`, `PRC-A-10`) need that hardware. Without it the row stays open.

### C. Owner goals (`G-01`, `02`, `04`, `18`, `19`, `20`, `22`)

`G-01`, `G-02` and `G-04` have designs; what is left are the experiments (D1, D2, D6, D9 in
[Brainstormed](../brainstorm/Brainstormed.md)). Run each experiment, record the numbers, build only on a gain.
`G-18` to `G-22` are screens and the command line of NEXUS Desktop and are built in `nexus-engine`, not here.

### D. Web and desktop screens

The picking-instead-of-typing rules (`UIX-30`, and the network part of `UIX-27`, screen reader) are owned by the
"Redesign NEXUS apps" work: `UIX-30` was built in draft pull request 818; check whether it merged before you start.
For any screen change: keep the layout below, offer choices for known values, work with a keyboard, and add a Playwright or
desktop test. Take a new picture with the same script that made the old one and replace it.

![Existing screenshot with demo data: the gateway overview in the desktop app](../images/desktop/gateway-gateway-overview.png)
![Existing screenshot with demo data: nodes and join files](../images/desktop/gateway-nodes-and-join-files.png)
![Existing screenshot with demo data: node models](../images/desktop/node-models.png)
![Existing screenshot with demo data: node security](../images/desktop/node-security.png)

These pictures are from the repository and may be older than the current code. Web pictures are in `docs/images/web/`.

### E. Closure rows (`PRC-A` to `PRC-H`) and embodied network (`ENW`)

Each `PRC` row starts with what it needs: `(BUILD)` code it, `(PC)` run it on the owner's Windows PC, `(HW)` needs hardware,
`(OWNER)` ask. Do all `(BUILD)` rows first, one pull request per letter. `ENW-PC-*` are PC or server runs;
`ENW-23`, `24`, `25`, `32`, `35` are deferred. Do not build them.

### F. Models, operations and supply chain (`MASTER-TODO.md` sections 6, 8, 9, 12, 14)

Take the open checkbox lines section by section. For each: write the failing test first, then the code. Supply chain rows
are checked by a clean build with pinned hashes, an SBOM and a scan (`govulncheck ./...`, `gitleaks`, `trivy`).
Documentation rows (section 14) are checked by `python3 scripts/check_api_docs.py`.

### G. Brainstorm rows

`Brainstormed.md` and `docs/brainstorm/*` are ideas. Turn one into a row with an acceptance line and a measurement
before building it.

### H. Two goals from the whitepaper audit (M2, M3; not yet roadmap rows)

Written by the audit thread, checked at `main` `bc8642147`. Codec: `nexus-database` `3193ea9`. Background: the
monolithic repository, `docs/research/WHITEPAPER-AND-STANDARDS-AUDIT-2027-01-02.md`. Done only when a person can use it
and a test goes through that way. Do M2 first.

#### M2. Peer heartbeat log (measure real churn)

Why: every loss and repair figure assumes peer lifetimes nobody has measured.
Start from: `Registry.Heartbeat` in `P2P-AI-Gateways/Go/internal/gateway/core.go` (look there first; no second heartbeat).

1. Off by default; one setting turns it on (`admin_ui.go`, type `bool`).
2. On join, heartbeat gap, return and clean leave, append one JSON line:
   `{"ts":<unix s>,"peer":<HMAC-SHA-256 of the node id with a local random key>,"event":"join|lost|return|leave"}`.
   No IP address, host name, account or model name. Owner-only file mode, size cap with rotation.
3. "lost" = no heartbeat for 3 intervals.
4. A command summarises the log: peers, online fraction per peer, offline spell lengths, permanent departures
   (gone 7 days or more), and how often several peers drop within the same minute (correlated outages).
5. A page in the gateway admin UI shows the same numbers and an on/off switch.
6. Tests: fake clock for each event; restart keeps the key; disk full does not stop the gateway; no address
   ever appears in the file.
7. Docs: feature, setting and command pages; say what is recorded, and tell contributors before it is on.
Then run at least two weeks with volunteer peers. Feed lifetimes and offline fraction into
`tools/audit/churn_sim.py` (monolithic repository).

#### M3. Place, check and repair erasure shards between machines

Why: the codec (`nxdb` `rs84_encode` / `rs84_reconstruct`, `square_gate_and_v71.rs`) has no caller.
The gateway and nodes are Go, the codec is Rust: decide first whether to call it as a helper program or to port it
with shared test vectors. Read `internal/syncfabric` (Merkle) and `internal/wanplace` before adding anything.

1. Manifest per file: stripe and shard SHA-256, sizes, codec id; signed. Reject on any mismatch.
2. `put`: encode, place the 12 shards of a stripe on 12 different peers, spread across networks where known.
   Each peer sets a byte cap and opts in.
3. `get`: fetch any 8, verify each hash before decoding, rebuild, verify the file hash.
4. Repair: a scanner counts live shards per stripe and rebuilds below a threshold after a wait time
   (offline is not gone). Several rebuilds run at once; bandwidth is capped.
5. Security: mutual TLS, deny by default, bounded sizes, no path from a peer's input, private files encrypted
   before encoding.
6. Use it from a page and a command: put, get, status of each stripe.
7. Tests: 12 local peer processes; kill 4 and read; kill 5 and get a clear refusal; corrupt a shard and see it
   rejected; repair restores 12; peer over its cap is not chosen.
8. Measure: encode and rebuild MB/s, repair bytes sent, time to repair, on two or more machines.
Do not claim the whitepaper's durability until M2 numbers and correlated outages are in the model.

## 3. Decisions only the owner can make

Certificates for the WAN (`PRC-A-11`), sharded production sign-off (`PRC-A-09`), release and publishing, credits and money,
licence changes, and every row marked deferred. Ask once, with a recommendation.

# Build steps: gateway packages that nothing calls

Written 2027-01-02 from `main` (`bc8642147`). 69 packages under `P2P-AI-Gateways/Go/internal` are imported by no file
outside tests and themselves. Several have rows ticked; a package that only its own tests use is not done. The list was
made from import paths, so check each one again before you start (pull request 823 or a later wave may change it).
Rules: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1.

## Steps for each package

1. Read its code and the row or document it names. Search `internal/gateway` for a second implementation of the same
   thing; if one exists, keep the better one and remove the other.
2. Write a failing test through the route, command or running node, not through the package.
3. Call it from there, behind a setting that is off by default (a new safety refusal may only be off by default if the
   path it protects is also off).
4. Treat every value from a peer or caller as hostile: size caps, allow lists, no paths or addresses passed through.
5. Check it has a caller: `git grep 'internal/<name>"' -- '*.go' ':!*_test.go'`.
6. Update the row's status with the caller, test and commit. If no caller needs it, say so and propose removing it.

## 1. Safety checks (do these first)

Call from the request, node join and tool paths in `internal/gateway`. Check for the group: a hostile request through the real HTTP route is refused, and the refusal is logged.

| Package | Entry points | Its own description |
|---|---|---|
| `egressguard` | `CheckPostQuantum`, `CheckTLSState`, `ClassifyAddr` | no package comment: read the code and write one first |
| `egresspolicy` | `Evaluate` | no package comment: read the code and write one first |
| `replayfilter` | `Evaluate` | no package comment: read the code and write one first |
| `secscan` | `DefaultLimits`, `NormalizeFindings`, `MarshalReportBounded` | no package comment: read the code and write one first |
| `shellsession` | `NewManager` | provides a sandboxed, bounded process session manager (CCR-6) with argv-only execution, strict output ring-buffer caps, concurrent session limits, idl |
| `trustfilter` | `ParseLevel`, `PoolTrust`, `FilterEligible` | no package comment: read the code and write one first |
| `trustslice` | `AllDomains`, `ValidDomain`, `CheckCall` | no package comment: read the code and write one first |
| `mtlspin` | `BuildServerTLSConfig`, `CertPeerID`, `VerifyPeerCert` | no package comment: read the code and write one first |
| `mtlsplan` | `BuildTLSConfig`, `VerifyPeerCertificate`, `CanonicalPlanBytes` | no package comment: read the code and write one first |
| `gitcommitguard` | `DefaultPolicy`, `ValidatePolicy`, `ValidatePath` | no package comment: read the code and write one first |
| `opcap` | `DefaultConfig`, `Check` | no package comment: read the code and write one first |
| `compneg` | `DefaultPolicy`, `DefaultBombGuard`, `Intersect` | no package comment: read the code and write one first |

## 2. Queueing and admission

Call from the gateway queue and node selection. Check for the group: two tenants under load get a fair share; over the limit is refused with a retry time.

| Package | Entry points | Its own description |
|---|---|---|
| `fairqueue` | `DefaultConfig`, `New`, `DefaultMigrationLimits` | no package comment: read the code and write one first |
| `fairsched` | `DefaultLimits`, `NewQueue` | implements deterministic multi-session fair queueing with tenant isolation and interactive-first priority (`NEXT_TODO.md:398`, `CCR-1`). |
| `sjfqueue` | `NextIndex` | no package comment: read the code and write one first |
| `redisqueue` | `DefaultQueuePolicy`, `ValidatePolicy`, `KindAllowed` | no package comment: read the code and write one first |
| `cpuroute` | `DefaultAdmissionPolicy`, `ValidatePolicy`, `ValidateNode` | no package comment: read the code and write one first |
| `dircaps` | `DefaultConfig`, `ParseRateLimitsSwitch`, `New` | no package comment: read the code and write one first |
| `acctcopy` | `DefaultQuotaPolicy`, `CheckQuota`, `DefaultCopyPolicy` | no package comment: read the code and write one first |
| `kvacct` | `Account` | no package comment: read the code and write one first |
| `gatewayexec` | `DefaultExecutorPolicy`, `ValidateJobSpec`, `CheckTenantIsolation` | no package comment: read the code and write one first |
| `ctxbucket` | `Select` | no package comment: read the code and write one first |
| `loopguard` | `NewBudgetGuard`, `SummarizeTransportLadder` | provides: - P2P-NEXT-LOOP-02: bounded Ralph-Loop iteration budget guard - P2P-NEXT-NET-03: transport-ladder health summary helper  Capability contract |

## 3. Peer placement and sharded stages

Call from node join, placement and the stage control channel. Check for the group: two node processes complete a request through this path; a bad signature, old plan or killed node fails closed.

| Package | Entry points | Its own description |
|---|---|---|
| `wanaware` | `DefaultBudget`, `Evaluate`, `SelectPlacement` | no package comment: read the code and write one first |
| `wanplace` | `DefaultLimits`, `Evaluate`, `RankViable` | evaluates measured peer-to-peer link telemetry (bandwidth, RTT, jitter, packet loss) before permitting multi-stage shard placement across links (`NEXT |
| `wanbench` | `Validate` | no package comment: read the code and write one first |
| `netbalance` | `ClassifyNetworkTier`, `EstimateTransferSeconds`, `UpdateEWMA` | no package comment: read the code and write one first |
| `peerdrift` | `DefaultPeeringPolicy`, `CanonicalAdvertBytes`, `SignPeerAdvert` | no package comment: read the code and write one first |
| `peerhello` | `DerivePeerID`, `Transcript`, `SignResponse` | no package comment: read the code and write one first |
| `protohello` | `NegotiateVersionRange`, `DerivePeerID`, `CanonicalChallengeBytes` | no package comment: read the code and write one first |
| `protoneg` | `Negotiate` | implements mutual protocol version-range and feature negotiation (`P2P-AI-Distributed/CPP/docs/TODO.md:5`, `PRC-G-13`). |
| `compressneg` | `DefaultPolicy`, `ParseAdvertised`, `IsIncompressibleMIME` | implements adaptive per-peer compression negotiation across none, gzip, zstd, and lz4 (`R-042`, `NEXT_TODO.md:399`). |
| `cppctl` | `Encode`, `Decode`, `NewSeqTracker` | defines the bounded, replay-checked gateway control-channel envelope contract between the Go gateway and C++ stage workers (P2P-AI-Distributed/CPP/doc |
| `planverify` | `CanonicalBytes`, `NewVerifier` | verifies Ed25519-signed distributed execution plans, enforcing expiry, clock-skew bounds, peer authorization, and fail-closed replay-nonce caching (`N |
| `stageckpt` | `Validate`, `VerifyBytes`, `AuthorizeMigration` | implements checkpoint/restart envelopes, stage replacement fencing, and session migration validation (`NEXT_TODO.md:397`). |
| `stagegate` | `DispatchIfAllowed` | no package comment: read the code and write one first |
| `stagelease` | `New` | no package comment: read the code and write one first |
| `stageshard` | `VerifyPair` | no package comment: read the code and write one first |
| `streamschema` | `ValidateEvent`, `ValidatePolicy` | defines and validates bounded token-streaming events and worker resource-policy records (`P2P-AI-Distributed/CPP/docs/TODO.md:14`). |
| `pipeline3` | `DefaultPlanPolicy`, `ValidatePlan`, `ComputePlanDigest` | no package comment: read the code and write one first |
| `pipelinestage` | `Validate` | no package comment: read the code and write one first |
| `sharddrift` | `ShouldSample`, `CompareStageOutputs` | implements prompt/response drift checks and deterministic redundant-sampling verification for distributed shard stage outputs (`PRC-F-37`). |
| `tpcollect` | `Evaluate` | evaluates tensor-parallel ring collectives (all-reduce, all-gather, reduce-scatter) against a measured pipeline-parallel baseline (`NEXT_TODO.md:402`) |
| `quorumsync` | `ValidateHLC`, `CompareHLC`, `AdvanceHLC` | no package comment: read the code and write one first |
| `directroute` | `AuditHandoff` | no package comment: read the code and write one first |
| `clusterfleet` | `DefaultPolicy`, `ValidatePolicy`, `EvaluateFleet` | no package comment: read the code and write one first |
| `poolgroup` | `Build`, `PlaceTier`, `SplitCredits` | no package comment: read the code and write one first |
| `pooltier` | `DefaultConfig`, `ParseConfig`, `ShouldRoutePrivate` | implements the opt-in pooled small-device tier contract (`NSR-20..26`, docs/features/network-selection-and-9router-plan.md §5). |
| `dht` | `Decode`, `Encode`, `ParseMessage` | — bencode.go  Purpose: a bounded, fail-closed bencode (BitTorrent encoding) codec for the Mainline DHT (BEP-5) KRPC layer. |

## 4. Models, tools and answers

Call from the chat and agent routes. Check for the group: the route gives the same bytes with the setting off; with it on, the test shows the difference.

| Package | Entry points | Its own description |
|---|---|---|
| `embedrank` | `DefaultConfig`, `ValidateConfig`, `Cosine` | no package comment: read the code and write one first |
| `embodiedpack` | `DefaultAllowedLicenses`, `ValidateDescriptor`, `CanonicalReplayDigest` | no package comment: read the code and write one first |
| `evalcache` | `New`, `ContentKey` | no package comment: read the code and write one first |
| `etacheck` | `DefaultPolicy`, `NewTracker`, `DefaultComparePolicy` | no package comment: read the code and write one first |
| `etaquality` | `EvaluateETA`, `CheckTierOutput` | no package comment: read the code and write one first |
| `toolrank` | `Shortlist`, `KeepEmbeddingRanker` | no package comment: read the code and write one first |
| `mapred` | `DefaultPlanConfig`, `ValidatePlanConfig`, `EstimateTokens` | no package comment: read the code and write one first |
| `loopcouncil` | `VerifyMakerChecker`, `DefaultCouncilPolicy`, `TallyCouncilVotes` | no package comment: read the code and write one first |
| `licroute` | `Evaluate` | no package comment: read the code and write one first |
| `quantmatrix` | `Expand` | no package comment: read the code and write one first |
| `barebone` | `DefaultPolicy`, `ValidatePolicy`, `ValidateRequest` | no package comment: read the code and write one first |
| `runtrace` | `DefaultConfig`, `ValidateConfig`, `ValidStage` | no package comment: read the code and write one first |

## 5. Repository and release tools

Call from a command under `Go/cmd` or a CI step, not the gateway. Check for the group: the command or CI step fails on a planted fault.

| Package | Entry points | Its own description |
|---|---|---|
| `benchdelta` | `ValidateThresholds`, `ValidateReport`, `AverageSinglePhase` | no package comment: read the code and write one first |
| `chaosplan` | `RequiredKinds`, `DefaultDryRunMatrix`, `VerifyScenario` | no package comment: read the code and write one first |
| `contractfixtures` | `VerifyDualLedgerInvariants`, `VerifyApprovalNTI69Envelope`, `VerifyApprovalNTI69WithRawHash` | no package comment: read the code and write one first |
| `monorepo` | `ValidateManifest`, `PlanUnityTargets` | no package comment: read the code and write one first |
| `paritycheck` | `Compare` | no package comment: read the code and write one first |
| `slsaprov` | `RequiredMultiArches`, `ParseMultiArchManifestJSON`, `ValidateDefaultMultiArchManifest` | no package comment: read the code and write one first |
| `spdxagg` | `RegistrySize`, `Lookup`, `AggregateAND` | no package comment: read the code and write one first |
| `waven10verify` | `VerifyWaitBoardContracts`, `VerifySquareGatePeerContracts`, `VerifyPhysicsKVStrideContracts` | no package comment: read the code and write one first |

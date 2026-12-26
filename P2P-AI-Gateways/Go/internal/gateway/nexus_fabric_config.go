package gateway

// nexus_fabric_config.go — settings for engine-aware routing (engine_routing.go, route_ladder.go) and automatic
// clusters (autocluster.go). Docs: docs/configuration/nexus-fabric.md.
//
// Purpose: keep every new knob of the NEXUS-node restructure in one place, parsed and validated separately from
// config.go, so the feature stays opt-in (every default reproduces today's behaviour exactly) and easy to review.
// Inputs: GATEWAY_ENGINE_ROUTING, GATEWAY_AUTO_CLUSTERS, GATEWAY_CLUSTER_* environment variables (operator-owned).
// Outputs: FabricConfig on Config.Fabric.
// Security controls: allow-listed words and bounded numbers only; an invalid value stops start-up (fail closed,
// CWE-20, CWE-1188 insecure default avoided by "off"); shard counts are capped so automatic creation cannot grow
// without bound (CWE-770).
// Dependencies: standard library only.

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// FabricConfig holds the NEXUS-node restructure settings. The zero value is "everything off".
type FabricConfig struct {
	// EngineRouting (GATEWAY_ENGINE_ROUTING: off | auto, default off). auto turns on the heavy/light classifier and
	// the X-P2P-Engine-Policy and X-P2P-Route request headers.
	EngineRouting string
	// AutoClusters (GATEWAY_AUTO_CLUSTERS: off | engine | total, default off).
	AutoClusters string
	// Shard sizes per pool (1..256, default 8). SizeMixed defaults to SizeNexus.
	SizeOllama, SizeNexus, SizeMixed, SizeTools, SizeTotal int
	// MergeBelow (0.1..0.9, default 0.5): a shard under MergeBelow x size for MergeAfterSec merges into a sibling.
	MergeBelow    float64
	MergeAfterSec float64
	// MaxShards caps shards per (tier, pool, trust class) (1..1024, default 64).
	MaxShards int
	// RebalanceSec (60..86400, default 900): how often uneven shards of one pool are evened out.
	RebalanceSec float64
	// InventorySync (off|on, default off; GATEWAY_FABRIC_INVENTORY_SYNC): NR-11 L1 inventory digests on the
	// federation link (federation_inventory.go). Both the hub and the member must turn it on.
	InventorySync string
	// Foreman (off|on, default off; GATEWAY_FOREMAN): NR-10 run grants for tools nodes that run agent loops
	// themselves and make model calls through the gateway (foreman.go).
	Foreman string
	// CoordQueues (off|on, default off; GATEWAY_COORD_QUEUES): CWF-11 shared-resource queues with long-poll waits
	// and leases (coord_queues.go); a foreman grant may be tied to a held ticket.
	CoordQueues string
	// CoordQueuesFile (GATEWAY_COORD_QUEUES_FILE, optional): CWF-16, where resources and live tickets are kept across
	// restarts (coord_queues_file.go; owner-only, atomic). Empty = in memory only.
	CoordQueuesFile string
	// FleetLog (off|on|bound, default off; GATEWAY_FLEET_LOG): SHP-N1 signed fleet membership log carrier
	// (fleet_log.go, internal/fleet). bound: the fleet's first device must be a node bound to the caller's
	// contributor account (needs GATEWAY_CONTRIBUTOR_ACCOUNTS=on|require).
	FleetLog string
	// Bench (off|on, default off; GATEWAY_BENCH): NBS-15 durable FIFO benchmark queue (bench_queue.go).
	Bench string
	// BenchQueueFile (GATEWAY_BENCH_QUEUE_FILE, optional absolute path): append-only, hash-chained, signed queue log
	// replayed at start. Empty = in memory only (development).
	BenchQueueFile string
	// BenchKeyFile (GATEWAY_BENCH_KEY_FILE, optional absolute path): Ed25519 seed (64 hex, mode 0600) that signs
	// submission receipts and queue log lines; created when missing. Required with BenchQueueFile.
	BenchKeyFile string
	// BenchResultsDir (GATEWAY_BENCH_RESULTS_DIR, optional absolute path): NBS-17, where submitted result records
	// (at most 1 MiB each) are kept by SHA-256 for the job's owner. Empty = digests only.
	BenchResultsDir string
	// BenchMaxJobsPerKey (1..10000, default 50; GATEWAY_BENCH_MAX_JOBS_PER_KEY): unfinished jobs one key may have.
	BenchMaxJobsPerKey int
	// BenchLeaseSec (60..86400, default 600; GATEWAY_BENCH_LEASE_SEC): how long a provider holds a shard between
	// heartbeats before it returns to its place in the queue.
	BenchLeaseSec int
	// BenchAssign (random|fifo, default random; GATEWAY_BENCH_ASSIGN): NBS-16. random = each queued shard, in queue
	// order, is offered to one capable provider drawn with crypto/rand, so a submitter cannot steer its job to a
	// friendly provider; fifo = whoever asks first gets the oldest shard it fits (tests, single-provider set-ups).
	BenchAssign string
	// BenchAdverts (optional|required, default optional; GATEWAY_BENCH_ADVERTS): NBS-16. required = a provider must
	// post a signed capability advert (POST /v1/bench/adverts) before it may claim; its claims are bounded by it.
	BenchAdverts string
	// BenchVerifyPermille (0..1000, default 0 = off; GATEWAY_BENCH_VERIFY_PERMILLE): NBS-18, the share of primary
	// shards re-run by a second provider and compared item by item (150 = 15 %, the plan's 10-20 %). Needs
	// GATEWAY_BENCH_RESULTS_DIR: verified jobs must upload their result records.
	BenchVerifyPermille int
	// BenchVerifyTolerance (500..1000, default 950; GATEWAY_BENCH_VERIFY_TOLERANCE): per-item agreement (permille)
	// two runs of a shard need to count as the same result.
	BenchVerifyTolerance int
	// BenchMaxStrikes (1..100, default 3; GATEWAY_BENCH_MAX_STRIKES): failed verifications or calibrations that
	// quarantine a provider key until an admin reinstates it.
	BenchMaxStrikes int
	// BenchShardItems (1..100000, default 100; GATEWAY_BENCH_SHARD_ITEMS): NBS-16 auto-sharding. A Standard or Full
	// job submitted with "items" and no "shards" is split into ceil(items / this) shards (at most 256), so a large
	// suite is spread over several providers and no single lease runs for hours.
	BenchShardItems int
	// BenchCreditTokens (0..1000000, default 0 = off; GATEWAY_BENCH_CREDIT_TOKENS): NBS-18 follow-up
	// (bench_credits.go). Tokens of pending contributor credit booked to each provider key whose run of a shard was
	// confirmed (verified, corrected or calibration_ok). Needs GATEWAY_CREDITS=on and GATEWAY_BENCH_VERIFY_PERMILLE > 0
	// (only checked work earns, design 5); the credit waits out GATEWAY_CREDITS_HOLD_DAYS and a strike voids it.
	BenchCreditTokens int
	// TrainBoard (off|on, default off; GATEWAY_TRAIN_BOARD): the training board of rows DST-10b and LTS-6,
	// /v1/training/* (train_board.go). Off: the routes answer 404. TrainBoardDir (GATEWAY_TRAIN_BOARD_DIR, required
	// when on) keeps records, sealed data and adapters, owner-only. TrainBoardFileMB (GATEWAY_TRAIN_BOARD_FILE_MB,
	// default 256, 1-65536) is the largest file; TrainBoardQuotaMB (GATEWAY_TRAIN_BOARD_QUOTA_MB, default 4096) all
	// files together.
	TrainBoard        string
	TrainBoardDir     string
	TrainBoardFileMB  int
	TrainBoardQuotaMB int
	// BenchHF (off|on, default off; GATEWAY_BENCH_HF): NBS-39 developer benchmark API for public Hugging Face models,
	// POST /v1/bench/hf and GET /v1/bench/hf/{job} (bench_hf.go). Needs GATEWAY_BENCH=on. The gateway then makes
	// outbound HTTPS calls to the fixed host huggingface.co only.
	BenchHF string
	// BenchHosts (off|on, default off; GATEWAY_BENCH_HOSTS): NBS-45 choose nodes by a minimum benchmark score measured on
	// their own hardware (bench_hosts.go). BenchHostKeys (GATEWAY_BENCH_HOST_KEYS): 0-64 admitted Ed25519 benchmark keys
	// whose results confirm a node's claim. BenchTierFloors (GATEWAY_BENCH_TIER_FLOORS): tier=benchmark:limit[:items],...
	BenchHosts, BenchHostKeys, BenchTierFloors string
	// CoordQueuesFederation (off|on, default off; GATEWAY_COORD_QUEUES_FEDERATION): CWF-17. On a hub: trusted members
	// may join resources created with "shared": true. On a member: /v1/coord/hub/... reaches the hub's queues.
	CoordQueuesFederation string
	// Boards (off|local|shared, default off; GATEWAY_FABRIC_BOARDS): NR-11 task boards (fabric_boards.go). local
	// gives this gateway's admins CRDT boards; shared also syncs boards marked shared over the federation link
	// (federation_boards.go), and on a hub relays them between trusted members. Both sides must say shared.
	Boards string
	// BoardsFile (GATEWAY_FABRIC_BOARDS_FILE, optional): where boards are kept across restarts (mode 0600).
	BoardsFile string
	// ShadowFile (GATEWAY_ENGINE_SHADOW_FILE, optional): with GATEWAY_ENGINE_ROUTING=shadow, a JSONL trace of
	// request features and the engine pool auto would pick (engine_shadow.go; counts only, mode 0600, 64 MiB cap).
	ShadowFile string
	// FitRouting (off|on, default off; GATEWAY_FIT_ROUTING): NR-15 order each tier by predicted completion time
	// from fit cards and the gateway's own per-model measurements (fit_routing.go).
	FitRouting string
	// FitCardKeys (GATEWAY_FIT_CARD_KEYS, optional): 1-32 pinned 64-hex Ed25519 public keys whose signed measured fit
	// cards (nexus-fit-card-v1) replace a node's own claim (fit_signed.go). Empty = signed cards ignored.
	FitCardKeys string
	// FitCardModelMatch (GATEWAY_FIT_CARD_MODEL_MATCH, off|report|require, default report): compare a signed card's
	// model_sha256 with the node's reported digest; require applies only matching cards (fit_signed.go).
	FitCardModelMatch string
	// PeerPick (off|trusted|all, default off; GATEWAY_PEER_PICK): NSR-12 lets a client keep a chat request on one
	// peer with X-P2P-Peer. trusted = peers at the trusted level, all = public ones too (client_selection.go).
	PeerPick string
	// LongTextMaxParts (0..128, default 32; GATEWAY_LONG_TEXT_MAX_PARTS): how many parts of a long text one chat request
	// with p2p.mode "map_reduce" may have (long_text.go). Each part is at least one model call. 0 turns the mode off.
	LongTextMaxParts int
	// PhaseRouting (off|on, default off; GATEWAY_PHASE_ROUTING): P11-5 / P11-7 order each tier by the nodes'
	// owner-declared decode hints, power_mode eco and draftless_spec (phase_routing.go).
	PhaseRouting string
	// RoutingProfiles (off|on, default off; GATEWAY_ROUTING_PROFILES): NR-13 RS-2d admin routes that check and store
	// routing studio presets (routing_presets.go). RoutingProfilesFile (GATEWAY_ROUTING_PROFILES_FILE, optional)
	// keeps them across restarts (mode 0600).
	RoutingProfiles     string
	RoutingProfilesFile string
	// RoutingSetupFile (GATEWAY_ROUTING_SETUP_FILE, optional): ADR-039 M9/M10 owner routing setup (two routing
	// setups, combos, pool picker, local decision model; routing_setup.go). Unset = no combos. A file that exists but
	// does not parse stops the gateway at start (fail closed).
	RoutingSetupFile string
	// AdminScopes (off|on, default off; GATEWAY_ADMIN_SCOPES): NR-13 RS-2a lets keys with role admin_observe or
	// admin_propose use their read-only / dry-run admin routes (admin_scopes.go). Off: such keys are refused.
	AdminScopes string
	// MasterGrants (off|on; GATEWAY_MASTER_GRANTS), MasterGrantKeys (GATEWAY_MASTER_GRANT_KEYS, 1-2 pinned 64-hex
	// Ed25519 keys) and MasterGrantsRevoked (GATEWAY_MASTER_GRANTS_REVOKED, grant ids): NR-13 RS-2b, the owner's
	// opt-in to master-signed observe/propose grants (master_grants.go). Needs GATEWAY_ADMIN_SCOPES=on.
	MasterGrants        string
	MasterGrantKeys     string
	MasterGrantsRevoked string
	// NexusSweep (off|on, default off; GATEWAY_NEXUS_SWEEP): ADR-038 E9a network sweep jobs, POST /v1/nexus/sweep
	// (nexus_sweep.go). Off: the route answers 404.
	NexusSweep string
	// ToolShares (off|on, default off; GATEWAY_TOOL_SHARES): N6 desktop tool shares, /v1/tool-shares and the
	// "peer" run tool kind (tool_share.go). Off: the routes answer 404 and runs refuse tool_shares.
	ToolShares string
	// NxmPlans (off|on, default off; GATEWAY_NXM_PLANS): POST /v1/admin/plans/auto builds and signs a
	// P2PGPU-PLAN-V1 plan from the .nxm slices attached nodes advertise (nxm_plans.go). Off: 404.
	NxmPlans string
	// EmbodiedCommons (off|on, default off; GATEWAY_EMBODIED_COMMONS): EMB-40..42 skill and atlas commons,
	// /v1/embodied/* (embodied_commons.go). Off: the routes answer 404. EmbodiedCommonsDir
	// (GATEWAY_EMBODIED_COMMONS_DIR, optional): keep packs and votes on disk, owner-only; empty = memory only.
	// EmbodiedWarnK (GATEWAY_EMBODIED_WARN_K, default 5, 3-1000): distinct reporters before a warning is listed.
	EmbodiedCommons    string
	EmbodiedCommonsDir string
	EmbodiedWarnK      int
	// Hub (off|on, default off; GATEWAY_HUB): CSH-14 community sharing hub, /v1/hub/* (community_hub.go): signed
	// nexus-share manifests and provider leases. Off: the routes answer 404. HubDir (GATEWAY_HUB_DIR, optional):
	// keep manifests and leases on disk, owner-only; empty = memory only.
	Hub    string
	HubDir string
	// HubMirror (off|on, default off; GATEWAY_HUB_MIRROR): CSH-14 operator mirrors of package bytes (hub_mirror.go):
	// an admin uploads a listing's CAR, the gateway verifies it and serves it at GET /v1/hub/listings/{cid}/car.
	// Needs GATEWAY_HUB=on and GATEWAY_HUB_DIR. HubMirrorMaxGB (GATEWAY_HUB_MIRROR_MAX_GB, 1-100000, default 20):
	// the mirror store cap.
	HubMirror      string
	HubMirrorMaxGB int
	// HubFederation (off|share|accept|both, default off; GATEWAY_HUB_FEDERATION): CSH-15 member side of hub
	// federation: share sends this gateway's own listings and their leases to the federation hub, accept stores
	// listings other trusted members shared (shown in GET /v1/hub/listings with "from"). Needs GATEWAY_HUB=on.
	// HubFederationHub (off|on; GATEWAY_HUB_FEDERATION_HUB): the federation hub relays them between trusted members
	// (POST /v1/member/hub, hello feature hub_v1). hub_federation.go.
	HubFederation    string
	HubFederationHub string
	// BenchFederation (off|share|accept|both, default off; GATEWAY_BENCH_FEDERATION): NBS-27 member side of benchmark
	// federation: share sends this gateway's own signed result records (needs GATEWAY_BENCH_RESULTS_DIR), accept keeps
	// records other trusted members shared (GET /v1/bench/federated). Needs GATEWAY_BENCH=on.
	// BenchFederationHub (off|on|queue; GATEWAY_BENCH_FEDERATION_HUB): the federation hub relays them between trusted
	// members (POST /v1/member/bench, hello feature bench_v1). bench_federation.go. queue: it also keeps one benchmark
	// queue for them (POST /v1/member/bench/sync, hello feature bench_queue_v1). bench_fed_queue.go.
	BenchFederation    string
	BenchFederationHub string
	// BenchSwarm (off|export|import|both, default off; GATEWAY_BENCH_SWARM): NBS-35 optional relay between the benchmark
	// queue and the peer network of benchmark records, through a nexus-runtime on this machine (bench_swarm_relay.go).
	// BenchSwarmURL (GATEWAY_BENCH_SWARM_URL) is that runtime's loopback address, or the word federation: then the relay
	// works with the queue that the gateways of a federation share (bench_fed_queue.go). BenchSwarmTokenFile
	// (GATEWAY_BENCH_SWARM_TOKEN_FILE) an owner-only file with its management token, BenchSwarmPollSec
	// (GATEWAY_BENCH_SWARM_POLL_SEC, 10..3600, default 60) the time between rounds.
	BenchSwarm, BenchSwarmURL, BenchSwarmTokenFile string
	// BenchSwarmJobs (off|witness|accept, default off; GATEWAY_BENCH_SWARM_JOBS) and BenchSwarmJobKeys
	// (GATEWAY_BENCH_SWARM_JOB_KEYS, 64-hex submitter keys): job side of the relay (bench_swarm_jobs.go).
	BenchSwarmJobs, BenchSwarmJobKeys string
	BenchSwarmPollSec                 int
	// BenchSwarmOfferMin (GATEWAY_BENCH_SWARM_OFFER_MIN, 0..43200 minutes, default 0 = off): this gateway's own jobs that
	// have waited that long are also offered to providers without a server (bench_swarm_offer.go). BenchSwarmProviders
	// (GATEWAY_BENCH_SWARM_PROVIDERS, 64-hex keys) names the providers whose runs it takes over, BenchSwarmPacks
	// (GATEWAY_BENCH_SWARM_PACKS, suite=CID,...) the benchmarks that may be offered, each with its item pack.
	BenchSwarmOfferMin                   int
	BenchSwarmProviders, BenchSwarmPacks string
	// HubRevocationsURL (GATEWAY_HUB_REVOCATIONS_URL, https or loopback http, default empty = off) and
	// HubRevocationsKey (GATEWAY_HUB_REVOCATIONS_KEY, the master's 64-hex hub authority public key): CSH-18 reader;
	// polls <url>/v1/hub/revocations every HubRevocationsPollSec (GATEWAY_HUB_REVOCATIONS_POLL_SEC, 30-86400,
	// default 300), removes and refuses revoked items and publishers (hub_revocations.go). Needs GATEWAY_HUB=on.
	HubRevocationsURL     string
	HubRevocationsKey     string
	HubRevocationsPollSec int
	// EmbodiedHands (off|on, default off; GATEWAY_EMBODIED_HANDS): EMB-43/ENW-2 remote hands relay and body
	// directory, /v1/embodied/hands*, /v1/embodied/bodies (embodied_hands.go). Off: the routes answer 404.
	EmbodiedHands string
	// EmbodiedReceiptLogKeys (GATEWAY_EMBODIED_RECEIPT_LOG_KEYS, optional): 1-8 pinned 64-hex Ed25519 keys of the
	// receipt transparency log (EMB-46). Remote-hands reputation counts a task only after its receipt is proven to be
	// in a tree signed by one of them (ENW-13, embodied_trust.go). Empty: no proof can be attached, scores stay 0.
	EmbodiedReceiptLogKeys string
	// EmbodiedFederation (off|share|accept|both, default off; GATEWAY_EMBODIED_FEDERATION): ENW-1 member side of commons
	// federation: share sends this gateway's own pack heads to the hub, accept stores heads other members shared
	// (GET /v1/embodied/federated). Needs GATEWAY_EMBODIED_COMMONS=on. EmbodiedFederationHub (off|on;
	// GATEWAY_EMBODIED_FEDERATION_HUB): the hub relays heads (POST /v1/member/embodied). embodied_federation.go.
	EmbodiedFederation    string
	EmbodiedFederationHub string
	// NexusCouncil (off|on, default off; GATEWAY_NEXUS_COUNCIL): ADR-038 E9c network councils, POST /v1/nexus/council
	// (nexus_council.go). Off: the route answers 404.
	NexusCouncil string
	// NexusSwarm (off|on, default off; GATEWAY_NEXUS_SWARM): ADR-038 E10 gateway-signed NEXUS swarm grants,
	// POST /v1/nexus/swarm (nexus_swarm.go). Off: the route answers 404 and no grant is ever signed.
	NexusSwarm string
	// NexusTrainingGrants (off|on, default off; GATEWAY_NEXUS_TRAINING_GRANTS): ADR-038 E9d signed .nxu training
	// groups (nexus_swarm.go trainingGrantTick). Off: no training grant is ever signed.
	NexusTrainingGrants string
	// AgentGuardrail (off|on, default off; GATEWAY_AGENT_GUARDRAIL): run-level agent guardrail for agent runs
	// (agent_guardrail.go, internal/guardrail). The other AgentGuardrail* settings are read only when it is on:
	// GATEWAY_AGENT_GUARDRAIL_MAX_TURNS / _MAX_TOKENS / _MAX_SIDE_EFFECTS (0 = default 100 / 1,000,000 / 20;
	// side effects -1 = none), _APPROVAL_AT (readonly|write|destructive, default destructive) and _HOSTS (comma
	// list of host names or *.suffix; set = internet tools may reach only these hosts).
	AgentGuardrail               string
	AgentGuardrailMaxTurns       int
	AgentGuardrailMaxTokens      int
	AgentGuardrailMaxSideEffects int
	AgentGuardrailApprovalAt     string
	AgentGuardrailHosts          string
	// WorkflowDispatch (off|on, default off; GATEWAY_WORKFLOW_DISPATCH): WFR-8 opt-in gateway routes
	// (/v1/workflows/dispatch) that bind tenant identity and dispatch signed workflow-v1 leases to workflow_v1 nodes.
	WorkflowDispatch string
}

// defaultFabric returns the documented defaults (all features off). SizeMixed equals SizeNexus, as when read from the
// environment, so a config built in code with a mode switched on validates (it was 0 before NR-6 part 2).
func defaultFabric() FabricConfig {
	return FabricConfig{EngineRouting: "off", AutoClusters: "off", SizeOllama: 8, SizeNexus: 8, SizeMixed: 8, SizeTools: 8,
		SizeTotal: 8, MergeBelow: 0.5, MergeAfterSec: 900, MaxShards: 64, RebalanceSec: 900, LongTextMaxParts: longTextPartsDef,
		Bench: "off", BenchHF: "off", BenchMaxJobsPerKey: 50, BenchLeaseSec: 600, BenchAssign: "random", BenchAdverts: "optional",
		BenchVerifyPermille: 0, BenchVerifyTolerance: 950, BenchMaxStrikes: 3, BenchShardItems: 100, HubRevocationsPollSec: 300}
}

// fabricConfigFromEnv reads the settings with g (the GATEWAY_-prefixed getter of parseEnv). It returns the first
// number that does not parse as an error; range checks are in validate.
func fabricConfigFromEnv(g func(k, d string) string) (FabricConfig, error) {
	f := defaultFabric()
	var firstErr error
	intv := func(k string, d int) int {
		v := strings.TrimSpace(g(k, strconv.Itoa(d)))
		n, err := strconv.Atoi(v)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("GATEWAY_%s must be a whole number", k)
		}
		return n
	}
	numv := func(k string, d float64) float64 {
		v := strings.TrimSpace(g(k, strconv.FormatFloat(d, 'f', -1, 64)))
		n, err := strconv.ParseFloat(v, 64)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("GATEWAY_%s must be a number", k)
		}
		return n
	}
	f.EngineRouting = strings.ToLower(strings.TrimSpace(g("ENGINE_ROUTING", f.EngineRouting)))
	f.AutoClusters = strings.ToLower(strings.TrimSpace(g("AUTO_CLUSTERS", f.AutoClusters)))
	f.SizeOllama = intv("CLUSTER_SIZE_OLLAMA", f.SizeOllama)
	f.SizeNexus = intv("CLUSTER_SIZE_NEXUS", f.SizeNexus)
	f.SizeMixed = intv("CLUSTER_SIZE_MIXED", f.SizeNexus)
	f.SizeTools = intv("CLUSTER_SIZE_TOOLS", f.SizeTools)
	f.SizeTotal = intv("CLUSTER_SIZE_TOTAL", f.SizeTotal)
	f.MergeBelow = numv("CLUSTER_MERGE_BELOW", f.MergeBelow)
	f.MergeAfterSec = numv("CLUSTER_MERGE_AFTER", f.MergeAfterSec)
	f.MaxShards = intv("CLUSTER_MAX_SHARDS", f.MaxShards)
	f.RebalanceSec = numv("CLUSTER_REBALANCE_SEC", f.RebalanceSec)
	f.InventorySync = strings.ToLower(strings.TrimSpace(g("FABRIC_INVENTORY_SYNC", "off")))
	f.Foreman = strings.ToLower(strings.TrimSpace(g("FOREMAN", "off")))
	f.CoordQueues = strings.ToLower(strings.TrimSpace(g("COORD_QUEUES", "off")))
	f.CoordQueuesFile = strings.TrimSpace(g("COORD_QUEUES_FILE", ""))
	f.FleetLog = strings.ToLower(strings.TrimSpace(g("FLEET_LOG", "off")))
	f.CoordQueuesFederation = strings.ToLower(strings.TrimSpace(g("COORD_QUEUES_FEDERATION", "off")))
	f.Bench = strings.ToLower(strings.TrimSpace(g("BENCH", "off")))
	f.BenchQueueFile = strings.TrimSpace(g("BENCH_QUEUE_FILE", ""))
	f.BenchKeyFile = strings.TrimSpace(g("BENCH_KEY_FILE", ""))
	f.BenchResultsDir = strings.TrimSpace(g("BENCH_RESULTS_DIR", ""))
	f.BenchMaxJobsPerKey = intv("BENCH_MAX_JOBS_PER_KEY", f.BenchMaxJobsPerKey)
	f.BenchLeaseSec = intv("BENCH_LEASE_SEC", f.BenchLeaseSec)
	f.BenchAssign = strings.ToLower(strings.TrimSpace(g("BENCH_ASSIGN", f.BenchAssign)))
	f.BenchAdverts = strings.ToLower(strings.TrimSpace(g("BENCH_ADVERTS", f.BenchAdverts)))
	f.BenchVerifyPermille = intv("BENCH_VERIFY_PERMILLE", f.BenchVerifyPermille)
	f.BenchVerifyTolerance = intv("BENCH_VERIFY_TOLERANCE", f.BenchVerifyTolerance)
	f.BenchMaxStrikes = intv("BENCH_MAX_STRIKES", f.BenchMaxStrikes)
	f.BenchShardItems = intv("BENCH_SHARD_ITEMS", f.BenchShardItems)
	f.BenchCreditTokens = intv("BENCH_CREDIT_TOKENS", f.BenchCreditTokens)
	f.TrainBoard = strings.ToLower(strings.TrimSpace(g("TRAIN_BOARD", "off")))
	f.TrainBoardDir = strings.TrimSpace(g("TRAIN_BOARD_DIR", ""))
	f.TrainBoardFileMB = intv("TRAIN_BOARD_FILE_MB", 256)
	f.TrainBoardQuotaMB = intv("TRAIN_BOARD_QUOTA_MB", 4096)
	f.BenchHF = strings.ToLower(strings.TrimSpace(g("BENCH_HF", "off")))
	f.BenchHosts = strings.ToLower(strings.TrimSpace(g("BENCH_HOSTS", "off")))
	f.BenchHostKeys = strings.TrimSpace(g("BENCH_HOST_KEYS", ""))
	f.BenchTierFloors = strings.TrimSpace(g("BENCH_TIER_FLOORS", ""))
	f.Boards = strings.ToLower(strings.TrimSpace(g("FABRIC_BOARDS", "off")))
	f.BoardsFile = strings.TrimSpace(g("FABRIC_BOARDS_FILE", ""))
	f.ShadowFile = strings.TrimSpace(g("ENGINE_SHADOW_FILE", ""))
	f.FitRouting = strings.ToLower(strings.TrimSpace(g("FIT_ROUTING", "off")))
	f.FitCardKeys = strings.TrimSpace(g("FIT_CARD_KEYS", ""))
	f.FitCardModelMatch = strings.ToLower(strings.TrimSpace(g("FIT_CARD_MODEL_MATCH", "report")))
	f.PeerPick = strings.ToLower(strings.TrimSpace(g("PEER_PICK", peerPickOff)))
	f.LongTextMaxParts = intv("LONG_TEXT_MAX_PARTS", f.LongTextMaxParts)
	f.PhaseRouting = strings.ToLower(strings.TrimSpace(g("PHASE_ROUTING", "off")))
	f.RoutingProfiles = strings.ToLower(strings.TrimSpace(g("ROUTING_PROFILES", "off")))
	f.RoutingProfilesFile = strings.TrimSpace(g("ROUTING_PROFILES_FILE", ""))
	f.RoutingSetupFile = strings.TrimSpace(g("ROUTING_SETUP_FILE", ""))
	f.AdminScopes = strings.ToLower(strings.TrimSpace(g("ADMIN_SCOPES", "off")))
	f.MasterGrants = strings.ToLower(strings.TrimSpace(g("MASTER_GRANTS", "off")))
	f.MasterGrantKeys = strings.TrimSpace(g("MASTER_GRANT_KEYS", ""))
	f.MasterGrantsRevoked = strings.TrimSpace(g("MASTER_GRANTS_REVOKED", ""))
	f.NexusSweep = strings.ToLower(strings.TrimSpace(g("NEXUS_SWEEP", "off")))
	f.ToolShares = strings.ToLower(strings.TrimSpace(g("TOOL_SHARES", "off")))
	f.NxmPlans = strings.ToLower(strings.TrimSpace(g("NXM_PLANS", "off")))
	f.EmbodiedCommons = strings.ToLower(strings.TrimSpace(g("EMBODIED_COMMONS", "off")))
	f.EmbodiedCommonsDir = strings.TrimSpace(g("EMBODIED_COMMONS_DIR", ""))
	f.Hub = strings.ToLower(strings.TrimSpace(g("HUB", "off")))
	f.HubDir = strings.TrimSpace(g("HUB_DIR", ""))
	f.HubMirror = strings.ToLower(strings.TrimSpace(g("HUB_MIRROR", "off")))
	f.HubMirrorMaxGB = intv("HUB_MIRROR_MAX_GB", 20)
	f.HubFederation = strings.ToLower(strings.TrimSpace(g("HUB_FEDERATION", "off")))
	f.HubFederationHub = strings.ToLower(strings.TrimSpace(g("HUB_FEDERATION_HUB", "off")))
	f.BenchFederation = strings.ToLower(strings.TrimSpace(g("BENCH_FEDERATION", "off")))
	f.BenchFederationHub = strings.ToLower(strings.TrimSpace(g("BENCH_FEDERATION_HUB", "off")))
	f.BenchSwarm = strings.ToLower(strings.TrimSpace(g("BENCH_SWARM", "off")))
	f.BenchSwarmURL = strings.TrimSpace(g("BENCH_SWARM_URL", ""))
	f.BenchSwarmTokenFile = strings.TrimSpace(g("BENCH_SWARM_TOKEN_FILE", ""))
	f.BenchSwarmPollSec = intv("BENCH_SWARM_POLL_SEC", 60)
	f.BenchSwarmJobs = strings.ToLower(strings.TrimSpace(g("BENCH_SWARM_JOBS", "off")))
	f.BenchSwarmJobKeys = strings.TrimSpace(g("BENCH_SWARM_JOB_KEYS", ""))
	f.BenchSwarmOfferMin = intv("BENCH_SWARM_OFFER_MIN", 0)
	f.BenchSwarmProviders = strings.TrimSpace(g("BENCH_SWARM_PROVIDERS", ""))
	f.BenchSwarmPacks = strings.TrimSpace(g("BENCH_SWARM_PACKS", ""))
	f.HubRevocationsURL = strings.TrimSpace(g("HUB_REVOCATIONS_URL", ""))
	f.HubRevocationsKey = strings.ToLower(strings.TrimSpace(g("HUB_REVOCATIONS_KEY", "")))
	f.HubRevocationsPollSec = intv("HUB_REVOCATIONS_POLL_SEC", 300)
	f.EmbodiedWarnK = intv("EMBODIED_WARN_K", 5)
	f.EmbodiedHands = strings.ToLower(strings.TrimSpace(g("EMBODIED_HANDS", "off")))
	f.EmbodiedReceiptLogKeys = strings.TrimSpace(g("EMBODIED_RECEIPT_LOG_KEYS", ""))
	f.EmbodiedFederation = strings.ToLower(strings.TrimSpace(g("EMBODIED_FEDERATION", "off")))
	f.EmbodiedFederationHub = strings.ToLower(strings.TrimSpace(g("EMBODIED_FEDERATION_HUB", "off")))
	f.NexusCouncil = strings.ToLower(strings.TrimSpace(g("NEXUS_COUNCIL", "off")))
	f.NexusSwarm = strings.ToLower(strings.TrimSpace(g("NEXUS_SWARM", "off")))
	f.NexusTrainingGrants = strings.ToLower(strings.TrimSpace(g("NEXUS_TRAINING_GRANTS", "off")))
	f.AgentGuardrail = strings.ToLower(strings.TrimSpace(g("AGENT_GUARDRAIL", "off")))
	f.AgentGuardrailMaxTurns = intv("AGENT_GUARDRAIL_MAX_TURNS", 0)
	f.AgentGuardrailMaxTokens = intv("AGENT_GUARDRAIL_MAX_TOKENS", 0)
	f.AgentGuardrailMaxSideEffects = intv("AGENT_GUARDRAIL_MAX_SIDE_EFFECTS", 0)
	f.AgentGuardrailApprovalAt = strings.ToLower(strings.TrimSpace(g("AGENT_GUARDRAIL_APPROVAL_AT", "")))
	f.AgentGuardrailHosts = strings.ToLower(strings.TrimSpace(g("AGENT_GUARDRAIL_HOSTS", "")))
	f.WorkflowDispatch = strings.ToLower(strings.TrimSpace(g("WORKFLOW_DISPATCH", "off")))
	return f, firstErr
}

// validate checks every setting. The zero value (a Config built without fabricConfigFromEnv, as tests and
// DefaultConfig do) is valid and means off.
func (f FabricConfig) validate() error {
	switch f.EngineRouting {
	case "", "off", "auto", "shadow": // shadow: NR-14, route as off and record what auto would do
	default:
		return errors.New("GATEWAY_ENGINE_ROUTING must be off, auto or shadow")
	}
	switch f.InventorySync {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_FABRIC_INVENTORY_SYNC must be off or on")
	}
	switch f.Foreman {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_FOREMAN must be off or on")
	}
	switch f.WorkflowDispatch {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_WORKFLOW_DISPATCH must be off or on")
	}
	switch f.CoordQueues {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_COORD_QUEUES must be off or on")
	}
	switch f.FleetLog {
	case "", "off", "on", "bound":
	default:
		return errors.New("GATEWAY_FLEET_LOG must be off, on or bound") // SECURITY: unknown value fails start-up (CWE-1188)
	}
	switch f.CoordQueuesFederation {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_COORD_QUEUES_FEDERATION must be off or on")
	}
	switch f.Bench {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_BENCH must be off or on")
	}
	switch f.BenchHF {
	case "", "off":
	case "on":
		if f.Bench != "on" {
			// The API is a layer over the queue; on without the queue would be a silent no-op.
			return errors.New("GATEWAY_BENCH_HF=on needs GATEWAY_BENCH=on")
		}
		if f.BenchResultsDir == "" {
			// Model details and result records live there; without it a restart would strand queued jobs and the
			// answer could show no score.
			return errors.New("GATEWAY_BENCH_HF=on needs GATEWAY_BENCH_RESULTS_DIR")
		}
	default:
		return errors.New("GATEWAY_BENCH_HF must be off or on")
	}
	switch f.BenchAssign {
	case "", "random", "fifo":
	default:
		return errors.New("GATEWAY_BENCH_ASSIGN must be random or fifo")
	}
	switch f.BenchAdverts {
	case "", "optional", "required":
	default:
		return errors.New("GATEWAY_BENCH_ADVERTS must be optional or required")
	}
	if f.Bench == "on" && (f.BenchVerifyPermille < 0 || f.BenchVerifyPermille > 1000 || f.BenchVerifyTolerance < 500 ||
		f.BenchVerifyTolerance > 1000 || f.BenchMaxStrikes < 1 || f.BenchMaxStrikes > 100) {
		return errors.New("GATEWAY_BENCH_VERIFY_PERMILLE must be 0-1000, GATEWAY_BENCH_VERIFY_TOLERANCE 500-1000 and GATEWAY_BENCH_MAX_STRIKES 1-100")
	}
	if f.BenchVerifyPermille > 0 && f.BenchResultsDir == "" {
		// Verification compares records item by item, so the gateway must keep them (NBS-18).
		return errors.New("GATEWAY_BENCH_VERIFY_PERMILLE needs GATEWAY_BENCH_RESULTS_DIR")
	}
	if (f.BenchQueueFile != "" && !filepath.IsAbs(f.BenchQueueFile)) || (f.BenchKeyFile != "" && !filepath.IsAbs(f.BenchKeyFile)) ||
		(f.BenchResultsDir != "" && !filepath.IsAbs(f.BenchResultsDir)) {
		return errors.New("GATEWAY_BENCH_QUEUE_FILE, GATEWAY_BENCH_KEY_FILE and GATEWAY_BENCH_RESULTS_DIR must be absolute paths")
	}
	if f.BenchQueueFile != "" && f.BenchKeyFile == "" {
		// SECURITY: a durable log needs a durable signing key, or the next start could not verify it (NIST AU-10).
		return errors.New("GATEWAY_BENCH_QUEUE_FILE needs GATEWAY_BENCH_KEY_FILE")
	}
	if f.Bench == "on" && (f.BenchMaxJobsPerKey < 1 || f.BenchMaxJobsPerKey > 10000 || f.BenchLeaseSec < 60 || f.BenchLeaseSec > 86400) {
		return errors.New("GATEWAY_BENCH_MAX_JOBS_PER_KEY must be 1-10000 and GATEWAY_BENCH_LEASE_SEC 60-86400")
	}
	if f.Bench == "on" && (f.BenchShardItems < 1 || f.BenchShardItems > 100000) {
		return errors.New("GATEWAY_BENCH_SHARD_ITEMS must be 1-100000")
	}
	if f.CoordQueuesFile != "" && !filepath.IsAbs(f.CoordQueuesFile) {
		return errors.New("GATEWAY_COORD_QUEUES_FILE must be an absolute path")
	}
	switch f.FitRouting {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_FIT_ROUTING must be off or on")
	}
	if f.LongTextMaxParts < 0 || f.LongTextMaxParts > longTextPartsMax {
		return fmt.Errorf("GATEWAY_LONG_TEXT_MAX_PARTS must be a whole number from 0 to %d", longTextPartsMax)
	}
	switch f.PeerPick {
	case "", peerPickOff, peerPickTrusted, peerPickAll:
	default:
		return errors.New("GATEWAY_PEER_PICK must be off, trusted or all")
	}
	switch f.PhaseRouting {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_PHASE_ROUTING must be off or on")
	}
	switch f.RoutingProfiles {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_ROUTING_PROFILES must be off or on")
	}
	if f.RoutingSetupFile != "" {
		// SECURITY: fail closed at start on a routing setup that exists but does not parse (routing_setup.go).
		if _, err := loadRoutingStore(f.RoutingSetupFile); err != nil {
			return err
		}
	}
	switch f.NexusCouncil {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_NEXUS_COUNCIL must be off or on")
	}
	switch f.NexusSwarm {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_NEXUS_SWARM must be off or on")
	}
	switch f.NexusTrainingGrants {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_NEXUS_TRAINING_GRANTS must be off or on")
	}
	switch f.NexusSweep {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_NEXUS_SWEEP must be off or on")
	}
	switch f.AdminScopes {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_ADMIN_SCOPES must be off or on")
	}
	switch f.ToolShares {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_TOOL_SHARES must be off or on")
	}
	if err := f.validateTrainBoard(); err != nil {
		return err
	}
	switch f.EmbodiedCommons {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_EMBODIED_COMMONS must be off or on")
	}
	switch f.Hub {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_HUB must be off or on")
	}
	switch f.HubMirror {
	case "", "off":
	case "on":
		// SECURITY: mirrors need the hub and a disk folder; the store is capped (CWE-400, NIST CM-7).
		if f.Hub != "on" || f.HubDir == "" {
			return errors.New("GATEWAY_HUB_MIRROR=on needs GATEWAY_HUB=on and GATEWAY_HUB_DIR")
		}
		if f.HubMirrorMaxGB < 1 || f.HubMirrorMaxGB > 100000 {
			return errors.New("GATEWAY_HUB_MIRROR_MAX_GB must be 1-100000")
		}
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_HUB_MIRROR must be off or on")
	}
	// SECURITY: a warning below 3 reporters could single one out (k-anonymity, CWE-359).
	if f.EmbodiedCommons == "on" && (f.EmbodiedWarnK < 3 || f.EmbodiedWarnK > 1000) {
		return errors.New("GATEWAY_EMBODIED_WARN_K must be 3-1000")
	}
	switch f.EmbodiedHands {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_EMBODIED_HANDS must be off or on")
	}
	switch f.NxmPlans {
	case "", "off", "on":
	default:
		// SECURITY: fail closed at start on an unknown word (CWE-20).
		return errors.New("GATEWAY_NXM_PLANS must be off or on")
	}
	if err := f.validateEmbodiedFed(); err != nil {
		return err
	}
	if err := f.validateHubFed(); err != nil {
		return err
	}
	if err := f.validateBenchHosts(); err != nil {
		return err
	}
	if err := f.validateBenchFed(); err != nil {
		return err
	}
	if err := f.validateBenchSwarm(); err != nil {
		return err
	}
	if err := f.validateHubRevocations(); err != nil {
		return err
	}
	if err := f.validateEmbodiedTrust(); err != nil {
		return err
	}
	if err := f.validateFitCardKeys(); err != nil {
		return err
	}
	if err := f.validateMasterGrants(); err != nil {
		return err
	}
	if err := f.validateAgentGuardrail(); err != nil {
		return err
	}
	switch f.Boards {
	case "", "off", "local", "shared":
	default:
		return errors.New("GATEWAY_FABRIC_BOARDS must be off, local or shared")
	}
	switch f.AutoClusters {
	case "", "off":
		return nil // the size settings are not used, so they are not checked
	case "engine", "total":
	default:
		return errors.New("GATEWAY_AUTO_CLUSTERS must be off, engine or total")
	}
	for name, v := range map[string]int{"CLUSTER_SIZE_OLLAMA": f.SizeOllama, "CLUSTER_SIZE_NEXUS": f.SizeNexus,
		"CLUSTER_SIZE_MIXED": f.SizeMixed, "CLUSTER_SIZE_TOOLS": f.SizeTools, "CLUSTER_SIZE_TOTAL": f.SizeTotal} {
		if v < 1 || v > 256 {
			return fmt.Errorf("GATEWAY_%s must be 1..256", name)
		}
	}
	switch {
	case !(f.MergeBelow >= 0.1 && f.MergeBelow <= 0.9):
		return errors.New("GATEWAY_CLUSTER_MERGE_BELOW must be 0.1..0.9")
	case !(f.MergeAfterSec >= 0 && f.MergeAfterSec <= 86400):
		return errors.New("GATEWAY_CLUSTER_MERGE_AFTER must be 0..86400 seconds")
	case f.MaxShards < 1 || f.MaxShards > 1024:
		return errors.New("GATEWAY_CLUSTER_MAX_SHARDS must be 1..1024")
	case !(f.RebalanceSec >= 60 && f.RebalanceSec <= 86400):
		return errors.New("GATEWAY_CLUSTER_REBALANCE_SEC must be 60..86400")
	}
	return nil
}

// inventorySyncOn reports whether GATEWAY_FABRIC_INVENTORY_SYNC=on.
func (f FabricConfig) inventorySyncOn() bool { return f.InventorySync == "on" }

// engineRoutingOn reports whether GATEWAY_ENGINE_ROUTING=auto.
func (f FabricConfig) engineRoutingOn() bool { return f.EngineRouting == "auto" }

// autoClustersOn reports whether automatic clusters are on.
func (f FabricConfig) autoClustersOn() bool {
	return f.AutoClusters == "engine" || f.AutoClusters == "total"
}

// shardSize returns the shard size for pool under the configured mode.
func (f FabricConfig) shardSize(pool string) int {
	if f.AutoClusters == "total" {
		return f.SizeTotal
	}
	switch pool {
	case poolNexus:
		return f.SizeNexus
	case poolMixed:
		return f.SizeMixed
	case poolTools:
		return f.SizeTools
	}
	return f.SizeOllama
}

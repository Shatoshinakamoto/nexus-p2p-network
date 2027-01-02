// server.go: HTTP server. OpenAI + Ollama compatible agentic API, node enrollment, tiered routing, admin.
// Trust boundaries: clients (API key), nodes (enrolled contributors), operator (admin key).
// The gateway never executes tools (CWE-78/94); client credentials are never forwarded to nodes (CWE-200).
// With GATEWAY_REDIS_URL, node registrations, heartbeats and job status are shared by every
// replica (shared_registry.go); a Redis failure on a node write answers 503 (fail closed).
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"encoding/json"
	"errors"
	"fmt"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/toolexec"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/waitboard"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/wave4gov"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The admin page assets are embedded in admin_ui.go.

const Version = "1.0.0"

type apiErr struct {
	status int
	msg    string
	code   string
	retry  float64
}

func (e *apiErr) Error() string { return e.msg }

func newErr(status int, msg, code string) *apiErr {
	return &apiErr{status: status, msg: msg, code: code}
}

type job struct {
	ID, Owner, Model, State, Stage, Tier string
	Progress, EtaS                       float64
	BytesRaw, BytesSent                  int
	Started                              time.Time // for the admin job list (admin_ui.go)
	// Schedule explains why the serving node was chosen (scheduler.go score breakdown).
	// SECURITY: shown to admins only; it names nodes, which job owners do not need (CWE-200).
	Schedule Map
	// Trust is the level the request required (trust.go). The owner sees the level, never
	// which node served it (CWE-200).
	Trust string
	// ModelEngine is the serving node's validated model_engine ("nexus-proxy", "ollama", or ""),
	// recorded on serve for ADR-038 E2 metering. Only the engine kind, never node identity (CWE-200).
	ModelEngine string
	// Origin is "" for an ordinary request and originPublicNetwork for one that came from the
	// public network (federation_member.go in open mode); it picks the node filter and the signed
	// command origin (node_attach.go dispatchOrigin).
	Origin string
	// node is the serving node's name, kept in memory only for the opt-in rating feed (feedback.go). Never
	// shown to the job's owner (CWE-200).
	node string
	// planStages replaces the pipeline's stages for a redundant sample (shard_checks.go). Set by the gateway only.
	planStages []PlanStage
	// Nexus is what a NEXUS node reported about the answer (nexus_receipts.go, ADR-061 NI1): {original, packed,
	// saved, receipt}, validated; nil for other nodes. Shown to the job's own key only.
	Nexus Map
	// Moves counts how often a running job was moved to another node (job_failover.go); a count only, never node
	// identity (CWE-200).
	Moves int
	// fileBytes is the unpacked size of the attachments sent with the request; nodes write their text into the
	// prompt, so it counts towards the limit of a node's prompt token count (node_counts.go).
	fileBytes int
}

func (j *job) pub() Map {
	m := Map{"id": j.ID, "state": j.State, "stage": j.Stage, "progress": math.Round(j.Progress*1000) / 1000,
		"eta_s": math.Round(j.EtaS*100) / 100, "tier": j.Tier, "model": j.Model, "bytes_raw": j.BytesRaw, "bytes_sent": j.BytesSent,
		"trust": j.Trust, "engine": j.ModelEngine} // engine: the kind only ("nexus-proxy", "ollama" or ""), never a node (CWE-200)
	if j.Nexus != nil {
		m["nexus"] = copyNexusMap(j.Nexus) // ADR-061 NI1: the answer's NEXUS receipt (no node identity)
	}
	if j.Moves > 0 {
		m["moves"] = j.Moves // job_failover.go: how often the running job was moved to another node
	}
	return m
}

// Gateway is the server.
type Gateway struct {
	Cfg            Config
	acctHomes      []acctHome       // trusted account services (accounts_accept.go); empty unless GATEWAY_ACCOUNTS_ACCEPT=on
	acctFeed       *acctFeed        // PRC-B-39 revocation feed of pinned homes (accounts_feed.go); nil = off
	acct           acctLive         // the hub-announced home and revocations (accounts_accept.go, phase A2b)
	rv             *reachRendezvous // /v1/reach/* (reach_rendezvous.go); nil unless GATEWAY_REACH_RENDEZVOUS=on
	commons        *embodiedCommons // /v1/embodied/* (embodied_commons.go); nil unless GATEWAY_EMBODIED_COMMONS=on
	share          *communityHub    // /v1/hub/* (community_hub.go, CSH-14); nil unless GATEWAY_HUB=on
	pubs           *hubPublishers   // CSH-17 publisher keys bound to MFA contributor accounts (hub_publishers.go)
	hubRev         *hubRevocations  // CSH-18 master hub revocation list reader (hub_revocations.go); nil = off
	hubFed         *hubFederation   // CSH-15 hub federation state (hub_federation.go); nil unless a switch is on
	benchSwarm     *benchSwarmRelay // NBS-35 relay to the benchmark peer network (bench_swarm_relay.go); nil when off
	benchFed       *benchFederation // NBS-27 benchmark federation state (bench_federation.go); nil unless a switch is on
	benchQ         *benchFedQueue   // NBS-27 the queue that a federation shares, on its hub (bench_fed_queue.go); else nil
	benchHostOnce  sync.Once        // NBS-45 parsed settings (bench_hosts.go hostRules)
	benchHostRules *benchHostRules
	hands          *embodiedHands  // /v1/embodied/hands*, /bodies (embodied_hands.go); nil unless GATEWAY_EMBODIED_HANDS=on
	train          *trainBoard     // /v1/training/* (train_board.go); nil unless GATEWAY_TRAIN_BOARD=on
	gaps           *embodiedGaps   // ENW-7/ENW-8 gap reports (embodied_gaps.go); with the commons
	embFed         *embodiedFed    // ENW-1 commons federation state (embodied_federation.go); nil unless a switch is on
	toolShares     *shareStore     // /v1/tool-shares/* (tool_share.go); nil unless GATEWAY_TOOL_SHARES=on
	shares         *settingsShares // /v1/settings-shares/* (settings_shares.go); nil unless GATEWAY_SETTINGS_SHARES is open or keys
	audit          auditLog        // admin changes and refused admin requests (admin_observe.go)
	adminLogAt     atomic.Int64    // last Redis admin-history log line (shared_admin.go)
	usageHist      *usageHistory   // hourly token totals for the admin charts (admin_observe.go)
	Keys           *KeyStore
	Reg            *Registry
	ipLimit        Limiter // *RateLimiter, or *SharedLimiter when GATEWAY_REDIS_URL is set
	keyLimit       Limiter
	shared         *SharedState
	initErr        error // set when the state file or the configured shared state could not be loaded
	fails          *AuthFailTracker
	// nodeFails counts failed node sign-ins (enrollment token, node signature, node or session token) per address,
	// apart from fails, which counts API keys and the other client credentials.
	// SECURITY: with one counter, ten wrong API keys locked out every node behind the same address (CWE-645), and a
	// node that signed in cleared the count of wrong API keys (CWE-307). Both counters use GATEWAY_AUTH_FAIL_LIMIT.
	nodeFails       *AuthFailTracker
	AttachmentStore *AttachmentStore
	Workspaces      *WorkspaceStore
	uploads         *uploadState       // resumable upload sessions and scan queue (uploads_api.go)
	projects        *ProjectStore      // projects, workspace manifests and snapshots (projects.go)
	manifest        *ToolchainManifest // verified toolchain manifest of the official images; nil = off (toolchain_manifest.go)
	signKey         []byte
	mu              sync.Mutex
	jobs            map[string]*job
	scheds          *scheduleStore         // scheduled prompts (schedules.go); nil unless GATEWAY_SCHEDULES
	feedback        *feedbackStore         // shared ratings (feedback.go); nil unless GATEWAY_FEEDBACK
	nexusSaved      map[string]*nexusMonth // per-key NEXUS tokens saved this month (nexus_receipts.go), under mu
	memory          *chatMemoryStore       // sealed per-key chat memories (chat_memory.go); nil unless GATEWAY_CHAT_MEMORY
	media           *mediaJobs             // media generation jobs (media_jobs.go, ADR-062); routes answer media_off unless GATEWAY_MEDIA
	labs            *labStore              // offline security labs (labs.go, ADR-063); nil unless GATEWAY_OFFLINE_LAB=on
	jobOrder        []string
	// jobPauseUntil (unix nanoseconds) skips shared job-status writes for a few seconds
	// after one fails, so a Redis outage costs one timeout per window, not three per request.
	jobPauseUntil atomic.Int64
	keyIn         map[string]int
	globalIn      int
	runsIn        int          // POST /v1/runs in flight (runs.go), at most Cfg.RunMaxConcurrent
	metrics       *Metrics     // GET /metrics counters (metrics.go)
	log           *slog.Logger // access log (logging.go); slog.Default() unless a test sets it
	// tracer exports request traces (tracing.go); nil unless GATEWAY_TRACING=otlp (opt-in).
	tracer    *tracer
	avgStageS float64
	started   time.Time
	client    *http.Client // the operator's own backend (GATEWAY_OLLAMA_URL)
	// nodeRule and nodeClient guard calls to nodes that registered themselves with an address (node_dial.go).
	nodeRule      nodeAddrRule
	nodeClient    *http.Client
	nodeRefusedAt atomic.Int64 // when the last refused node address was logged (UnixNano)
	srv           *http.Server
	// pulling is set while POST /api/pull runs (api_pull.go): one pull at a time.
	pulling atomic.Bool
	// rejectedLocal maps a local Ollama model name to the digest that failed the /api/pull digest
	// check (api_pull.go). RefreshLocal keeps that name out of routing while Ollama still reports
	// that digest, so a failed delete cannot leave unverified content in service (CWE-494).
	rejMu         sync.Mutex
	rejectedLocal map[string]string
	// certs is the reloading TLS certificate shared by every TLS listener (certreload.go).
	certOnce sync.Once
	certs    *certReloader
	certErr  error
	// attach is the node attachment listener (GATEWAY_NODE_LISTEN); nil when it is off.
	attach *nodeAttach
	// spaces are the workspaces on providers' machines (spaces.go); nil unless GATEWAY_SPACES.
	spaces *spaceStore
	// licenceAttest holds LIC-7b licence attestations from GATEWAY_LICENCE_ATTESTERS nodes (licence_attest.go).
	licenceAttest licenceAttestStore
	// localLicences caches ADR-056 P4 classified Ollama /api/show licences below catalog & facts.
	localLicences localLicenceCache
	// sandbox is the built-in tools node (GATEWAY_SANDBOX=local, gateway_sandbox.go); nil when off.
	sandbox *builtinSandbox
	// relay is the replica relay (shared_relay.go), nil unless GATEWAY_REPLICA_RELAY is on with Redis.
	relay *replicaRelay
	// provisioner tracks signed load_model commands sent for auto-provisioning (models_catalog.go).
	provisioner *provisioner
	// checks runs the canary and duplicate checks of public nodes' output (output_checks.go, rank 9b); nil = off.
	checks *outputChecks
	// shardChecks holds the checks of split models' answers (shard_checks.go, PRC-F-37); nil without pipelines.
	shardChecks *shardChecks
	// toolExec starts the confined tool process (tool_executor.go, R-023); nil when GATEWAY_EXEC_GATEWAY is off.
	toolExec *toolexec.Runner
	// credits is the contribution ledger (GATEWAY_CREDITS, credits.go, rank 9c); nil = off.
	credits *creditLedger
	// contrib holds contributor bindings node key -> account (GATEWAY_CONTRIBUTOR_ACCOUNTS, contributor_accounts.go,
	// PRC-B-31); nil = off.
	contrib *contribStore
	// conns are the remote MCP connectors (GATEWAY_CONNECTORS, connectors.go, ADR-058); nil = off.
	conns *connectorService
	// plans signs execution plans (GATEWAY_PLAN_KEY_FILE, plan_sign.go); nil when it is off.
	plans *planSigner
	// payQuotes signs x402 price quotes (GATEWAY_PAY_QUOTES, pay_quotes.go, NSR-31); nil when it is off.
	payQuotes *payQuoter
	// a10* hold opt-in A-10 marketplace registries (GATEWAY_A10_MARKETPLACE, a10_http.go); nil when off.
	a10Cap      *ProviderCapacityRegistry
	a10Deploys  *DeployPreviewRegistry
	a10Receipts *UsageReceiptLedger
	directory   *providerDirectory // measured reach of providers (provider_directory.go); nil when off
	web         *webJobs           // web research (web_jobs.go); nil when off
	buckets     *bucketService     // file buckets (buckets_http.go); nil when off
	// a2a serves the opt-in Agent2Agent 1.0 facade (GATEWAY_A2A, a2a.go); nil when it is off.
	a2a *a2aServer
	// a2aPush keeps A2A push notification webhooks (GATEWAY_A2A_PUSH, a2a_push.go); nil when push is off.
	a2aPush *a2aPusher
	// pay is the facilitator + receipt ledger for paid chat jobs (GATEWAY_PAY_FACILITATOR_URL, pay_settle.go,
	// NSR-33); nil when paid jobs are off.
	pay *payment
	// heads supervises the head driver child process and its approved plans (head_driver.go); nil when off.
	heads *headDriver
	// pipelines are the split models (GATEWAY_SHARDED_PIPELINES_FILE, sharded_pipelines.go); nil when off.
	pipelines map[string]*shardedPipeline
	// parity is the NEXUS Engine parity pass list (GATEWAY_NEXUS_PARITY_LIST_FILE, nexus_parity.go); nil when off.
	parity *parityList
	// agents keeps the agent runs (GATEWAY_AGENT_RUNS, agent_runs.go); nil when it is off.
	agents *agentStore
	// remote (GATEWAY_REMOTE_CONTROL) holds paired phones (remote_control.go).
	remote *remoteStore
	// windows holds the open approval windows in memory (approval_window.go, ADR-060); nil unless GATEWAY_APPROVAL_WINDOW.
	windows *windowStore
	// missions holds experimental missions and proposals when GATEWAY_AUTO_IMPROVE or GATEWAY_AUTOPILOT is on (missions.go).
	missions *missionStore
	// experience is the ADR-023 experience store (experience.go); nil unless GATEWAY_EXPERIENCE is on.
	experience *experienceStore
	// selftrain is the idle evaluation coordinator and score store (selftrain.go, ADR-023 slice S2c); nil unless
	// GATEWAY_SELF_TRAINING is on.
	selftrain *selfTrainStore
	pool      *poolState // context pool (context_pool.go); nil unless GATEWAY_CONTEXT_POOL
	tstats    toolStats  // tool-call counters (tool_stats.go)
	mcp       *mcpStore  // remote MCP sessions (mcp_endpoint.go); nil unless GATEWAY_MCP_ENDPOINT
	// fed is the federation member client (GATEWAY_FEDERATION=on, federation_member.go); nil when off.
	fed *fedMember
	// disc advertises this gateway to discovery directories (discovery_advertise.go); nil when off.
	disc *discovery
	// opSigner is the one operator signer (NR-18), made by sharedOperatorSigner; nil when no feature uses it.
	opSigner *operatorSigner
	opOnce   sync.Once
	// channels is the chat channel bridge (channels.go); nil unless GATEWAY_CHANNELS=on.
	channels *channelBridge
	// hub is the federation hub (federation_hub.go), nil unless GATEWAY_FEDERATION_HUB=on.
	hub       *fedHub
	stop      chan struct{}
	stopGrace time.Duration // what requests in flight may still take when the stop begins (stopRequests; tests less)
	closeOnce sync.Once
	benchMu   sync.Mutex // one loader of the benchmark queue at a time (bench_queue.go benchBook)
	requests  inFlight   // every request that handle has not finished; the stop waits for the last ones
	paying    inFlight   // payments between the charge and their receipt; the stop waits for them (pay_settle.go)
	saveMu    sync.Mutex // one saveState at a time, so that an older record never replaces a newer one
	ext       *extState  // ADR-051 RS-1 extensions a private build registered (ext_routes.go); nil in the public build
	// relayOfferURL is the pinned URL of this gateway's volunteer relay ("" when off; reach_relay_offer.go).
	relayOfferURL string
	// reachStats counts the relay's and rendezvous's own log lines for GET /v1/admin/reach/stats (reach_stats.go);
	// nil when neither service is on.
	reachStats *reachStats
	// lanCache holds the signed advert served on the node port for LAN discovery (discovery_lan.go).
	lanCache lanAdvertCache
	handler  http.Handler
	// boards: NR-11 task boards (fabric_boards.go), created on first use; nil unless GATEWAY_FABRIC_BOARDS is on.
	boards     *fabricBoardStore
	boardsOnce sync.Once
	// shadow: NR-14 engine routing shadow counters and trace (engine_shadow.go); nil unless used.
	shadow     *engineShadowState
	shadowOnce sync.Once
	// presets: NR-13 RS-2d stored routing studio presets (routing_presets.go); nil unless GATEWAY_ROUTING_PROFILES=on.
	presets     *presetStore
	presetsOnce sync.Once
	// grants: NR-13 RS-2b master scope grants (master_grants.go); nil unless GATEWAY_MASTER_GRANTS=on.
	grants     *masterGrantState
	grantsOnce sync.Once
	// routing: ADR-039 M9/M10 owner routing setup (routing_setup.go); nil unless GATEWAY_ROUTING_SETUP_FILE is set.
	routing *routingStore
	// relayTab: ADR-039 M9 mid-prompt injection relay sessions (routing_inject.go), created on first use.
	relayTab  *injectRelay
	relayOnce sync.Once
	// uaclMesh: UACL Master Gateway granular opt-in, decentralized diagnostics feed & polyglot mesh discovery state.
	uaclMesh     *uaclMeshState
	uaclMeshOnce sync.Once
	// waitBoard: U40 bounded non-interrupting parallel wait timers, allocated lazily on first use (CCR-5).
	waitBoard     *waitboard.Board
	waitBoardOnce sync.Once
	// wave4Canary: Wave N4 tenant-isolated canary governors, allocated lazily on first use (CCR-5).
	wave4Canary     *wave4gov.CanaryRegistry
	wave4CanaryOnce sync.Once
}

func New(cfg Config) *Gateway {
	g := &Gateway{Cfg: cfg, jobs: map[string]*job{}, keyIn: map[string]int{}, avgStageS: 2, started: time.Now(), stop: make(chan struct{}), stopGrace: stopRequests, metrics: newMetrics(), log: slog.Default()}
	g.tracer = newTracer(cfg, g.log)
	g.initExt(extRegistered()) // ADR-051 RS-1: freeze package ext and mount a private build's extensions
	g.Cfg.flowDefaults()       // flow ceilings (flow_api.go); once here so handlers only read g.Cfg
	if p := cfg.Fabric.RoutingSetupFile; p != "" {
		// Validate already loaded it once; a file changed since then is refused here too (fail closed).
		st, err := loadRoutingStore(p)
		if err != nil {
			panic("routing setup: " + err.Error())
		}
		g.routing = st
	}
	if cfg.AccountsAccept == "on" {
		// Validate already parsed these; parse again so New never trusts an unchecked Config.
		homes, err := parseAccountHomes(cfg.AccountsHomes)
		if err == nil && cfg.FederationHubAccountsHome != "" {
			// A hub accepts sign-ins from the account service beside it, too (phase A2b).
			var own []acctHome
			if own, err = parseAccountHomes([]string{cfg.FederationHubAccountsHome}); err == nil &&
				!slices.ContainsFunc(homes, func(h acctHome) bool { return h.issuer == own[0].issuer }) {
				homes = append(homes, own[0])
			}
		}
		if err != nil {
			defer func() {
				if g.initErr == nil {
					g.initErr = err
				}
			}()
		} else {
			g.acctHomes = homes
			if cfg.AccountsFeedKey != "" {
				g.acctFeed = newAcctFeed(homes) // PRC-B-39 (accounts_feed.go)
			}
		}
	}
	if store, err := NewAttachmentStore(cfg.AttachmentDir, 100000); err != nil {
		g.initErr = fmt.Errorf("attachment store: %w", err)
	} else {
		g.AttachmentStore = store
		if err := g.initUploads(); err != nil {
			// SECURITY: fail closed; a corrupt upload index or bad limits must not start a
			// gateway that silently loses quota reservations (CWE-636).
			g.initErr = fmt.Errorf("upload sessions: %w", err)
		} else if err := g.initAgentRuns(); err != nil {
			// SECURITY: fail closed on an unreadable run store (CWE-636).
			g.initErr = fmt.Errorf("agent runs: %w", err)
		} else if err := g.initMissions(); err != nil {
			// SECURITY: fail closed on an unreadable missions file (CWE-636).
			g.initErr = fmt.Errorf("missions: %w", err)
		} else if err := g.initExperience(); err != nil {
			// SECURITY: fail closed on an unreadable experience file (CWE-636).
			g.initErr = fmt.Errorf("experience: %w", err)
		} else if err := g.initSelfTraining(); err != nil {
			// SECURITY: fail closed on an unreadable score file; it also holds the admin's pause switch (CWE-636).
			g.initErr = fmt.Errorf("self-training: %w", err)
		} else if err := g.initContextPool(); err != nil {
			// SECURITY: fail closed on an unusable pool folder (CWE-636).
			g.initErr = fmt.Errorf("context pool: %w", err)
		} else if err := g.initSchedules(); err != nil {
			// SECURITY: fail closed on a damaged schedule file or a key that does not open it (CWE-636).
			g.initErr = fmt.Errorf("schedules: %w", err)
		} else if err := g.initChatMemory(); err != nil {
			// SECURITY: fail closed on a chat-memory key that cannot be read (CWE-636).
			g.initErr = fmt.Errorf("chat memory: %w", err)
		} else if err := g.initChannels(); err != nil {
			// SECURITY: fail closed on a damaged links file or an unreadable bot token (CWE-636).
			g.initErr = fmt.Errorf("channels: %w", err)
		}
		g.media = newMediaJobs() // ADR-062: the table exists always; the routes answer media_off unless GATEWAY_MEDIA
		if cfg.OfflineLab == "on" {
			g.labs = newLabStore() // ADR-063 offline security labs (labs.go)
		}
		if cfg.MCPEndpoint {
			g.mcp = newMCPStore() // sessions live in memory only (mcp_endpoint.go)
		}
		if ws, err := NewWorkspaceStore(cfg.WorkspaceDir, 30*24*time.Hour); err != nil {
			g.initErr = fmt.Errorf("workspace store: %w", err)
		} else {
			g.Workspaces = ws
		}
	}
	g.Keys = NewKeyStore(cfg.AdminKey, cfg.DefaultMonthlyTokens, cfg.StateFile)
	g.usageHist = newUsageHistory()
	g.Keys.hist = g.usageHist
	g.loadAdminHistory()
	g.Keys.SetDefaultMinTrust(cfg.defaultMinTrustLevel()) // GATEWAY_DEFAULT_MIN_TRUST (trust.go)
	if err := g.Keys.loadErr; err != nil {
		// SECURITY: fail closed. Starting without the stored keys would lock their owners out
		// and the next save would overwrite the file (CWE-636).
		g.initErr = fmt.Errorf("state file (GATEWAY_STATE_FILE): %w", err)
	}
	// SECURITY: a toolchain manifest that is configured but fails its signature or syntax checks
	// stops start-up (fail closed, CWE-636): running without it would show "probed" where the
	// operator expects "manifest".
	if man, err := LoadToolchainManifest(cfg.ToolchainManifestFile, cfg.ToolchainManifestBundleFile, cfg.ToolchainManifestKeyFile); err != nil {
		if g.initErr == nil {
			g.initErr = fmt.Errorf("toolchain manifest (GATEWAY_TOOLCHAIN_MANIFEST_FILE): %w", err)
		}
	} else {
		g.manifest = man
	}
	g.Reg = NewRegistry(cfg.Clusters, cfg.HeartbeatTimeoutSec, MonoClock)
	g.Reg.sched = SchedulerConfig{IdleTTLSec: cfg.ModelIdleTTLSec, QuarantineSec: cfg.NodeQuarantineSec, MaxInflight: cfg.NodeMaxInflight,
		KVRatio: cfg.KVCacheRatio, DefaultCtx: cfg.DefaultContextTokens}
	g.Reg.nodeTrust = cfg.nodeTrustLevel() // level of Redis node records written before trust levels
	g.Reg.EnableAutoClusters(cfg.Fabric)   // GATEWAY_AUTO_CLUSTERS (autocluster.go); no-op when off
	// ADR-048 / 049 / 050 opt-in runtime routing (runtime_routing.go); all off by default.
	g.Reg.rt = cfg.Runtime
	if cfg.Runtime.PrefixAffinity {
		if g.Reg.prefix = newPrefixIndex(cfg.Runtime.PrefixEntries); g.Reg.prefix == nil && g.initErr == nil {
			g.initErr = fmt.Errorf("prefix affinity: no random salt available")
		}
	}
	g.Reg.repCfg = ReputationConfig{On: cfg.Reputation, HalfLifeSec: cfg.ReputationHalfLifeDays * 86400,
		Threshold: cfg.ReputationQuarantine, File: cfg.ReputationFile}
	// SECURITY: an unreadable or invalid reputation file stops start-up (CWE-636), like the approvals file.
	if err := g.Reg.LoadReputation(); err != nil && g.initErr == nil {
		g.initErr = fmt.Errorf("reputation (GATEWAY_REPUTATION_FILE): %w", err)
	}
	// Output checks of public nodes (rank 9b). Config.Validate made sure reputation is on when they are.
	if cfg.CanaryFile != "" || cfg.DuplicateShare > 0 {
		oc := &outputChecks{every: cfg.CanaryEvery, dupShare: cfg.DuplicateShare, minSimilarity: cfg.DuplicateMinSimilarity,
			slots: make(chan struct{}, checkConcurrency)}
		if cfg.CanaryFile != "" {
			pool, err := loadCanaries(cfg.CanaryFile)
			if err != nil && g.initErr == nil {
				g.initErr = fmt.Errorf("canaries (GATEWAY_CANARY_FILE): %w", err)
			}
			oc.pool = pool
		}
		g.checks = oc
	}
	// Contributor credits (rank 9c). Config.Validate made sure reputation and approval are on; with Redis the ledger
	// moves there in UseSharedState (credits_shared.go, PRC-B-32).
	if cfg.Credits {
		g.credits = newCreditLedger(cfg.CreditsHoldDays, cfg.CreditsFile)
		// SECURITY: an unreadable or invalid ledger stops start-up (CWE-636).
		if err := g.credits.load(); err != nil && g.initErr == nil {
			g.initErr = fmt.Errorf("credits (GATEWAY_CREDITS_FILE): %w", err)
		}
		g.Reg.onStrike = g.credits.void // a strike or quarantine voids the node's pending credits
	}
	// Contributor accounts (PRC-B-31). SECURITY: an invalid bindings file stops start-up (CWE-636).
	if cfg.ContributorAccounts != "off" {
		g.contrib = newContribStore(cfg.ContributorAccountsFile)
		if err := g.contrib.load(); err != nil && g.initErr == nil {
			g.initErr = fmt.Errorf("contributor accounts (GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE): %w", err)
		}
	}
	// Approval windows (ADR-060 BW1): memory only, so a restart closes every window (fail closed).
	if g.Cfg.ApprovalWindow {
		g.windows = newWindowStore()
	}
	// Shared ratings (ADR-059 SF2). SECURITY: a damaged ratings file stops start-up (CWE-636).
	if err := g.initSpaces(); err != nil && g.initErr == nil {
		g.initErr = err
	}
	if err := g.initFeedback(); err != nil && g.initErr == nil {
		g.initErr = fmt.Errorf("feedback: %w", err)
	}
	// Remote MCP connectors (ADR-058). SECURITY: a bad catalog, key or store stops start-up (CWE-636).
	if err := g.initConnectors(cfg); err != nil && g.initErr == nil {
		g.initErr = fmt.Errorf("connectors: %w", err)
	}
	// Models the scheduler releases (idle TTL or eviction) are unloaded on attached nodes with a
	// signed unload_model command; HTTP nodes' Ollama evicts idle models by itself.
	g.provisioner = newProvisioner()
	// SECURITY: a catalog file that fails its integrity or syntax checks stops start-up (fail
	// closed, CWE-636): silently running without the allow-list would serve unpinned models.
	if cat, err := LoadModelCatalog(cfg.ModelCatalogFile); err != nil {
		if g.initErr == nil {
			g.initErr = fmt.Errorf("model catalog (GATEWAY_MODEL_CATALOG_FILE): %w", err)
		}
	} else if cat != nil {
		g.Reg.catalog = cat
		// Operator sizes from the catalog fill in models GATEWAY_MODEL_VRAM_GB does not size.
		if g.Cfg.ModelVRAMGB == nil {
			g.Cfg.ModelVRAMGB = map[string]float64{}
		}
		for _, m := range cat.Entries() {
			if _, set := g.Cfg.ModelVRAMGB[m.Name]; !set && m.VRAMGB > 0 {
				g.Cfg.ModelVRAMGB[m.Name] = m.VRAMGB
			}
		}
	}
	g.Reg.onUnload = func(n *Node, m resident) {
		if g.attach != nil && n.Attached && n.relayHome == "" { // a relayed node's home replica unloads it
			g.attach.unloadModel(n.attachPeer, m.Name, m.Digest)
		}
	}
	g.ipLimit = NewRateLimiter(cfg.IPRateRPS, cfg.IPRateBurst, MonoClock, 50000)
	g.keyLimit = NewRateLimiter(cfg.KeyRateRPS, cfg.KeyRateBurst, MonoClock, 50000)
	g.fails = NewAuthFailTracker(cfg.AuthFailLimit, 60, 60, MonoClock)
	g.nodeFails = NewAuthFailTracker(cfg.AuthFailLimit, 60, 60, MonoClock)
	if cfg.SigningKey != "" {
		g.signKey = []byte(cfg.SigningKey)
	} else {
		g.signKey = []byte(randHex(32))
	}
	g.client = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: time.Duration(cfg.NodeTimeoutSec * float64(time.Second))}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	g.nodeRule = cfg.nodeRule()
	g.nodeClient = newNodeClient(g.nodeRule, time.Duration(cfg.NodeTimeoutSec*float64(time.Second)))
	if cfg.OllamaURL != "" {
		// Static nodes are replica-local and never written to Redis, so this cannot fail.
		local := &Node{Name: "local-ollama", Kind: "gpu", VRAMGB: cfg.LocalVRAMGB, Endpoint: cfg.OllamaURL, IsStatic: true}
		// The operator's own GATEWAY_OLLAMA_URL node is the private level (trust.go).
		local.SetTrust(TrustPrivate)
		_, _ = g.Reg.Register(local)
	}
	g.handler = http.HandlerFunc(g.handle)
	if cfg.NodeListen != "" {
		// SECURITY: the private key stays in GATEWAY_NODE_KEY_FILE (owner-only); only the
		// public key is published for nodes (CWE-321).
		ident, err := LoadOrCreateNodeIdentity(cfg.NodeKeyFile)
		if err == nil && cfg.NodePQKeyFile != "" {
			pqPriv, pqErr := LoadOrCreateNodePQKey(cfg.NodePQKeyFile)
			if pqErr != nil {
				err = pqErr
			} else {
				ident.SetPQKey(pqPriv)
			}
		}
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("node attachment key: %w", err)
			}
		} else {
			g.attach = newNodeAttach(g, ident)
			if g.attach.slots != nil {
				// ADR-039: the Dev-Orchestrator's key blocks from before the restart (orchestrator_blocks.go).
				// SECURITY: a bad blocks file stops start-up rather than forgetting blocks (fail closed, CWE-636).
				blocked, err := loadOrchBlocks(cfg.OrchBlocksFile, time.Now())
				if err != nil {
					if g.initErr == nil {
						g.initErr = fmt.Errorf("Dev-Orchestrator blocks (GATEWAY_ORCH_BLOCKS_FILE): %w", err)
					}
				} else {
					g.attach.slots.blocked, g.attach.slots.file = blocked, cfg.OrchBlocksFile
				}
			}
			if cfg.NodeRequireApproval {
				// SECURITY: a bad approvals file stops start-up (fail closed, CWE-636).
				st, err := loadNodeApprovals(cfg.NodeApprovalsFile)
				if err != nil {
					if g.initErr == nil {
						g.initErr = fmt.Errorf("node approvals (GATEWAY_NODE_APPROVALS_FILE): %w", err)
					}
				} else {
					g.attach.approvals = st
					// SECURITY: servers that register over HTTP wait for approval too (node_approval_http.go, CWE-862).
					g.Reg.HoldUnapproved()
				}
			}
			if cfg.NodePubKeyFile != "" {
				if err := writePublicKeyFile(cfg.NodePubKeyFile, ident.PublicHex()); err != nil && g.initErr == nil {
					g.initErr = fmt.Errorf("publishing node public key: %w", err)
				}
			}
			// ADR-037 P3b: the built-in tools node's peer id is known before any node attaches (gateway_sandbox.go).
			if err := g.prepareBuiltinSandbox(); err != nil && g.initErr == nil {
				g.initErr = fmt.Errorf("built-in sandbox (GATEWAY_SANDBOX=local): %w", err)
			}
		}
	}
	if cfg.PlanKeyFile != "" {
		// SECURITY: a separate key from the node-command key (NIST SP 800-57); the private key
		// never leaves GATEWAY_PLAN_KEY_FILE (owner-only), only the public key is shown.
		// The node key is only compared when node attachment is on (otherwise it is not in use
		// and is not created here).
		var nodePub ed25519.PublicKey
		if g.attach != nil {
			nodePub = g.attach.ident.Pub
		}
		ps, err := newPlanSigner(cfg, nodePub)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("plan signing key (GATEWAY_PLAN_KEY_FILE): %w", err)
			}
		} else {
			g.plans = ps
			if cfg.HeadDriver.on() {
				g.heads = newHeadDriver(cfg.HeadDriver, ps, g.log)
			}
			log.Printf("plan signing on (gateway_id=%s plan_public_key_hex=%s)", cfg.GatewayID, ps.publicHex())
		}
	}
	if cfg.A10Marketplace {
		g.a10Cap = NewProviderCapacityRegistry()
		g.a10Deploys = NewDeployPreviewRegistry()
		g.a10Receipts = NewUsageReceiptLedger()
	}
	if cfg.DirectoryFile != "" && validDirectoryConfig(&cfg) == nil {
		if err := g.initDirectory(); err != nil && g.initErr == nil {
			g.initErr = fmt.Errorf("provider directory (GATEWAY_DIRECTORY_FILE): %w", err)
		}
	}
	if cfg.WebJobs && validWebJobsConfig(&cfg) == nil { // Validate reports wrong settings before the gateway serves
		if err := g.initWebJobs(); err != nil && g.initErr == nil {
			g.initErr = fmt.Errorf("web jobs (GATEWAY_WEB_JOBS_DIR): %w", err)
		}
	}
	if cfg.Buckets && validBucketsConfig(&cfg) == nil { // Validate reports wrong settings before the gateway serves
		if err := g.initBuckets(); err != nil && g.initErr == nil {
			g.initErr = fmt.Errorf("buckets (GATEWAY_BUCKETS_DIR): %w", err)
		}
	}
	if cfg.PayQuotes {
		// SECURITY: its own key (NIST SP 800-57); the plan and node public keys in use are compared by value.
		var others []ed25519.PublicKey
		if g.plans != nil {
			others = append(others, g.plans.pub)
		}
		if g.attach != nil {
			others = append(others, g.attach.ident.Pub)
		}
		pq, err := newPayQuoter(cfg, others...)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("pay quotes: %w", err)
			}
		} else {
			g.payQuotes = pq
			log.Printf("pay quotes on (gateway_id=%s quote_public_key_hex=%x)", cfg.GatewayID, []byte(pq.pub))
			if pq.book != nil {
				pq.book.start() // NSR-37: exchange tickers for non-pegged assets, read in the background
			}
			if cfg.PayFacilitatorURL != "" {
				// SECURITY: fail closed on a bad facilitator URL, token file or damaged ledger (CWE-636, NIST AU-9).
				fac, err := newPayFacilitator(cfg)
				var led *payLedger
				if err == nil {
					led, err = openPayLedger(cfg.PayLedgerFile, pq.pub)
				}
				if err != nil {
					if g.initErr == nil {
						g.initErr = fmt.Errorf("paid jobs: %w", err)
					}
				} else {
					g.pay = &payment{fac: fac, ledger: led}
					log.Printf("paid jobs on (facilitator=%s)", fac.base)
				}
			}
		}
	}
	if cfg.A2A {
		// A2A server facade (a2a.go). SECURITY: the card key is its own key (NIST SP 800-57), compared by value
		// with the other signing keys in use; any error stops the start (fail closed, CWE-636).
		var others []ed25519.PublicKey
		if g.plans != nil {
			others = append(others, g.plans.pub)
		}
		if g.attach != nil {
			others = append(others, g.attach.ident.Pub)
		}
		if g.payQuotes != nil {
			others = append(others, g.payQuotes.pub)
		}
		a, err := newA2AServer(cfg, others...)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("a2a: %w", err)
			}
		} else {
			g.a2a = a
			if cfg.A2APush {
				g.a2aPush = newA2APusher(cfg.A2APushHosts)
			}
			log.Printf("a2a on (card_key_id=%s card_public_key_hex=%x)", a.kid, []byte(a.pub))
		}
	}
	if cfg.ShardedPipelinesFile != "" {
		// SECURITY: operator-written pipelines, validated as plans; a bad file stops the start (fail closed, CM-6).
		pl, err := loadPipelines(cfg.ShardedPipelinesFile)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("sharded pipelines (GATEWAY_SHARDED_PIPELINES_FILE): %w", err)
			}
		} else {
			g.pipelines = pl
			g.shardChecks = newShardChecks(&cfg)
			names := make([]string, 0, len(pl))
			for m, p := range pl {
				names = append(names, m+"@"+p.HeadNode+" engine="+p.Engine)
			}
			sort.Strings(names)
			log.Printf("sharded pipelines on: %s", strings.Join(names, ", "))
		}
	}
	if cfg.NexusParityListFile != "" {
		// ADR-038 E3. SECURITY: operator-reviewed list, strictly parsed; a bad file stops the start (fail closed, CM-6).
		pl, err := loadParityList(cfg.NexusParityListFile)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("nexus parity pass list (GATEWAY_NEXUS_PARITY_LIST_FILE): %w", err)
			}
		} else {
			g.parity = pl
			log.Printf("nexus parity pass list on: %d entries", len(pl.entries))
		}
	}
	// ADR-032: say at start which master mode runs, so an operator can see the opt-out holds (NIST AU-2, CM-7).
	switch {
	case cfg.Master == "off":
		log.Printf("master gateway sharing off (GATEWAY_MASTER=off): nothing is sent to the master")
	case cfg.MasterActive:
		log.Printf("master gateway sharing on: joining the master as an open member; its work runs only on nodes with serve_master")
	case cfg.MasterURL == "":
		log.Printf("master gateway sharing on but dormant: no master address is published yet")
	default:
		log.Printf("master gateway sharing on but dormant: %s", cfg.MasterNote)
	}
	if cfg.Federation == "on" {
		// After the node and plan keys: the federation key must differ from both (key separation).
		// SECURITY: a missing or unsafe token or key file stops start-up (fail closed, CWE-636).
		fm, err := newFedMember(g)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("federation (GATEWAY_FEDERATION_*): %w", err)
			}
		} else {
			g.fed = fm
			log.Printf("federation member on (hub %s, member_id=%s)", fm.hubBase(), fm.memberID)
		}
	}
	if cfg.FederationHub == "on" {
		// After the node and plan keys: the hub key must differ from both (key separation).
		// SECURITY: an unsafe key or members file stops start-up (fail closed, CWE-636).
		h, err := newFedHub(g)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("federation hub (GATEWAY_FEDERATION_HUB_*): %w", err)
			}
		} else {
			g.hub = h
			log.Printf("federation hub on (hub_id=%s hub_public_key_hex=%s)", h.hubID, hex.EncodeToString(h.pub))
		}
	}
	if cfg.Fabric.hubOn() {
		// CSH-14 community sharing hub (community_hub.go).
		// SECURITY: a changed or unreadable stored manifest stops start-up (fail closed, CWE-636).
		h, err := newCommunityHub(cfg.Fabric.HubDir, time.Now())
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("community hub (GATEWAY_HUB_DIR): %w", err)
			}
		} else {
			g.share = h
			log.Printf("community hub on (GATEWAY_HUB=on)")
			if cfg.Fabric.HubMirror == "on" {
				// CSH-14 package mirrors (hub_mirror.go).
				// SECURITY: an unreadable mirror index stops start-up (CWE-636).
				if m, err := newHubMirror(cfg.Fabric.HubDir, cfg.Fabric.HubMirrorMaxGB); err != nil {
					if g.initErr == nil {
						g.initErr = fmt.Errorf("community hub mirrors: %w", err)
					}
				} else {
					h.mirror = m
				}
			}
			if g.contrib != nil {
				// CSH-17 verified publisher badge: needs contributor accounts (MFA) and the hub.
				// SECURITY: an unreadable bindings file stops start-up (CWE-636).
				if p, err := newHubPublishers(cfg.Fabric.HubDir); err != nil {
					if g.initErr == nil {
						g.initErr = fmt.Errorf("community hub publisher bindings: %w", err)
					}
				} else {
					g.pubs, h.pubs = p, p
				}
			}
			if cfg.Fabric.HubRevocationsURL != "" && cfg.Fabric.validateHubRevocations() == nil {
				// CSH-18: obey the master's signed hub revocation list (hub_revocations.go).
				// SECURITY: a stored list that no longer verifies stops start-up (CWE-636).
				g.hubRev = newHubRevocations(cfg.Fabric)
				if err := g.hubRevLoadStored(time.Now()); err != nil && g.initErr == nil {
					g.initErr = fmt.Errorf("community hub: %w", err)
				}
			}
		}
	}
	if cfg.Fabric.hubFedShare() || cfg.Fabric.hubFedAccept() || cfg.Fabric.hubFedHubOn() {
		// CSH-15 hub federation between trusted members (hub_federation.go). Memory only.
		g.hubFed = newHubFederation()
		log.Printf("community hub federation on (GATEWAY_HUB_FEDERATION=%s, hub=%s)", cfg.Fabric.HubFederation, cfg.Fabric.HubFederationHub)
	}
	if cfg.Fabric.benchFedShare() || cfg.Fabric.benchFedAccept() || cfg.Fabric.benchFedHubOn() || cfg.Fabric.benchSwarmImport() {
		// NBS-27 benchmark federation between trusted members (bench_federation.go). Memory only.
		g.benchFed = newBenchFederation()
		log.Printf("benchmark federation on (GATEWAY_BENCH_FEDERATION=%s, hub=%s)", cfg.Fabric.BenchFederation, cfg.Fabric.BenchFederationHub)
	}
	if cfg.Fabric.benchFedQueueHub() && g.hub != nil {
		// NBS-27 one benchmark queue for the members of this hub (bench_fed_queue.go). Memory only.
		g.benchQ = newBenchFedQueue()
	}
	if cfg.Fabric.benchSwarmExport() || cfg.Fabric.benchSwarmImport() {
		// NBS-35 optional relay to the benchmark peer network (bench_swarm_relay.go). Started with the other loops.
		g.benchSwarm = newBenchSwarmRelay(g.benchRelayStore())
		log.Print(benchSwarmStartLog(cfg.Fabric))
	}
	if cfg.Fabric.trainBoardOn() {
		// DST-10b, LTS-6: signed training records and sealed files between machines (train_board.go).
		b, err := newTrainBoard(cfg.Fabric.TrainBoardDir, cfg.Fabric.TrainBoardFileMB, cfg.Fabric.TrainBoardQuotaMB, g.credits)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("training board (GATEWAY_TRAIN_BOARD_DIR): %w", err)
			}
		} else {
			g.train = b
			log.Printf("training board on (GATEWAY_TRAIN_BOARD=on)")
		}
	}
	if cfg.Fabric.embodiedCommonsOn() {
		// EMB-40..42 skill and atlas commons of the embodied network (embodied_commons.go).
		c, err := newEmbodiedCommons(cfg.Fabric.EmbodiedCommonsDir, cfg.Fabric.EmbodiedWarnK)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("embodied commons (GATEWAY_EMBODIED_COMMONS_DIR): %w", err)
			}
		} else {
			g.commons = c
			g.gaps = newEmbodiedGaps(cfg.Fabric.EmbodiedWarnK)
			log.Printf("embodied commons on (GATEWAY_EMBODIED_COMMONS=on)")
		}
	}
	if cfg.Fabric.embodiedFedShare() || cfg.Fabric.embodiedFedAccept() || cfg.Fabric.embodiedFedHubOn() {
		// ENW-1 commons federation: pack heads through the hub (embodied_federation.go). Memory only.
		g.embFed = newEmbodiedFed()
		log.Printf("embodied commons federation on (GATEWAY_EMBODIED_FEDERATION=%s, hub=%s)", cfg.Fabric.EmbodiedFederation, cfg.Fabric.EmbodiedFederationHub)
	}
	if cfg.Fabric.embodiedHandsOn() {
		// EMB-43/ENW-2 remote hands relay + body directory (embodied_hands.go). Memory only, by design.
		g.hands = newEmbodiedHands()
		g.hands.logKeys, _ = parseReceiptLogKeys(cfg.Fabric.EmbodiedReceiptLogKeys) // validated at start
		log.Printf("embodied remote hands on (GATEWAY_EMBODIED_HANDS=on)")
	}
	if cfg.Fabric.toolSharesOn() {
		// N6 tool shares: a signed-in desktop lends its own MCP tools to agent runs in its projects (tool_share.go).
		g.toolShares = newShareStore()
		log.Printf("tool shares on (GATEWAY_TOOL_SHARES=on)")
	}
	if cfg.SettingsShares == "open" || cfg.SettingsShares == "keys" {
		// NEXUS settings share codes: end-to-end encrypted blobs only, capped (settings_shares.go); kept on disk
		// across restarts when GATEWAY_SETTINGS_SHARES_DIR is set.
		g.shares = newSettingsShares(cfg.SettingsSharesMax)
		if cfg.SettingsSharesDir != "" {
			n, err := g.shares.openDir(cfg.SettingsSharesDir)
			if err != nil {
				// SECURITY: a folder that cannot be used stops start-up instead of silently losing shares (CWE-636).
				if g.initErr == nil {
					g.initErr = fmt.Errorf("settings shares folder: %w", err)
				}
			} else {
				log.Printf("settings shares relay on (mode %s, %d kept shares loaded)", cfg.SettingsShares, n)
			}
		} else {
			log.Printf("settings shares relay on (mode %s, memory only)", cfg.SettingsShares)
		}
	}
	if cfg.ReachRendezvous == "on" || cfg.ReachRelayOffer == "on" {
		g.reachStats = newReachStats() // operator statistics (reach_stats.go): counts of the services' own log lines
	}
	// SECURITY: a confinement that does not work stops start-up (fail closed, CWE-636).
	if err := g.startToolExecutor(); err != nil && g.initErr == nil {
		g.initErr = fmt.Errorf("tool executor (GATEWAY_EXEC_GATEWAY): %w", err)
	}
	if cfg.ReachRendezvous == "on" {
		// ADR-026 phase 3b: hole-punch signaling for gateways behind NAT; logs carry ids, never addresses (CWE-532).
		g.rv = newReachRendezvous(rendezvousConfig{MaxGateways: cfg.ReachRendezvousMax, Host: cfg.ReachRendezvousHost, Logf: g.reachStats.logf})
		log.Printf("reach rendezvous on (/v1/reach/*)")
	}
	if cfg.DiscoveryAdvertise == "on" || cfg.DiscoveryLAN == "on" {
		// LAN discovery alone (ADR-026 option B) uses the same key and advert but publishes to no directory.
		// SECURITY: an unsafe or shared key file stops start-up (fail closed, CWE-636).
		d, err := newDiscovery(g)
		if err != nil {
			if g.initErr == nil {
				g.initErr = fmt.Errorf("discovery (GATEWAY_DISCOVERY_*): %w", err)
			}
		} else {
			g.disc = d
			log.Printf("discovery advertising on (gateway_id=%s)", d.id)
		}
	}
	if cfg.RedisURL != "" {
		s, err := NewSharedState(cfg.RedisURL, cfg.RedisMode, cfg.RedisPrefix)
		if err == nil {
			err = g.UseSharedState(s)
		}
		if err != nil && g.initErr == nil {
			// SECURITY: never silently run with per-replica limits when shared ones were asked for (fail closed).
			g.initErr = fmt.Errorf("shared state (GATEWAY_REDIS_URL): %w", err)
		}
	}
	return g
}

// UseSharedState moves keys, usage, rate limits, the node registry and job status to s
// (also used by tests with miniredis). With node attachment on it also checks the node signing key against the
// deployment's and moves node approvals to s (replicas phase 1, shared_nodes.go).
func (g *Gateway) UseSharedState(s *SharedState) error {
	if err := g.Keys.AttachShared(s); err != nil {
		return err
	}
	if g.Cfg.UploadShared {
		// PRC-A-02 / PRC-B-09 (shared_files.go): upload sessions and files served by any replica.
		if err := g.useSharedFiles(s); err != nil {
			return fmt.Errorf("shared upload storage: %v", sanitizeRedisErr(err))
		}
	}
	// SECURITY: start only with a loaded shared registry; a replica that cannot read it
	// would route to a partial node set and reject valid node tokens (fail closed).
	if err := g.Reg.AttachShared(s, g.nodeRule); err != nil {
		return fmt.Errorf("loading shared node registry: %v", sanitizeRedisErr(err))
	}
	if g.attach != nil {
		// Replicas phase 1 (shared_nodes.go): every replica with the node listener must sign with the same key...
		if err := s.ClaimNodeKey(g.attach.ident.PublicHex()); err != nil {
			if errors.Is(err, errNodeKeyMismatch) {
				return err
			}
			return fmt.Errorf("checking the shared node signing key: %v", sanitizeRedisErr(err))
		}
		// ...and route the same approved nodes. SECURITY: a replica that cannot load them does not start (CWE-636).
		if g.attach.approvals != nil {
			n, err := g.attach.approvals.useShared(s)
			if err != nil {
				return fmt.Errorf("loading the shared node approvals: %v", sanitizeRedisErr(err))
			}
			if n > 0 {
				log.Printf("node approval: %d approval(s) from GATEWAY_NODE_APPROVALS_FILE added to the shared approvals", n)
			}
			g.syncHTTPApprovals() // the servers read from Redis above start held (node_approval_http.go)
		}
	}
	if g.Cfg.ReplicaRelay {
		// Replicas phase 2 (shared_relay.go). A replica without the node listener still needs the deployment's
		// node key: the relay's HMAC key comes from it, and it is checked against the shared public key.
		ident := (*NodeIdentity)(nil)
		if g.attach != nil {
			ident = g.attach.ident
		} else {
			// SECURITY: never create a key here (a new key would not match the deployment's, NIST SP 800-57).
			if _, err := os.Stat(g.Cfg.NodeKeyFile); err != nil {
				return errors.New("GATEWAY_REPLICA_RELAY: GATEWAY_NODE_KEY_FILE must be the deployment's existing node key file")
			}
			id, err := LoadOrCreateNodeIdentity(g.Cfg.NodeKeyFile)
			if err != nil {
				return fmt.Errorf("GATEWAY_REPLICA_RELAY: node key: %w", err)
			}
			if g.Cfg.NodePQKeyFile != "" {
				if _, err := os.Stat(g.Cfg.NodePQKeyFile); err != nil {
					return errors.New("GATEWAY_REPLICA_RELAY: GATEWAY_NODE_PQ_KEY_FILE must be the deployment's existing PQ node key file")
				}
				pqPriv, pqErr := LoadOrCreateNodePQKey(g.Cfg.NodePQKeyFile)
				if pqErr != nil {
					return fmt.Errorf("GATEWAY_REPLICA_RELAY: node PQ key: %w", pqErr)
				}
				id.SetPQKey(pqPriv)
			}
			if err := s.ClaimNodeKey(id.PublicHex()); err != nil {
				if errors.Is(err, errNodeKeyMismatch) {
					return err
				}
				return fmt.Errorf("checking the shared node signing key: %v", sanitizeRedisErr(err))
			}
			ident = id
		}
		g.relay = newReplicaRelay(g, s, ident)
		if g.Cfg.RelaySharedVRAM {
			g.Reg.SetAttachedVRAM(true) // PRC-B-16 (scheduler.go AcquireKV)
		}
		if (g.Cfg.NodeSessions == "shared" || g.Cfg.NodeSessions == "failover") && g.attach != nil {
			// PRC-A-06 / PRC-B-01 (shared_node_sessions.go): any replica answers any node call.
			g.attach.ns = newNodeSessions(g.relay, g.attach)
			// PRC-B-01a (shared_node_failover.go): sessions and relayed jobs outlive their replica.
			g.attach.ns.failover = g.Cfg.NodeSessions == "failover"
		}
	}
	// PRC-B-32: one contribution ledger for every replica (credits_shared.go). SECURITY: fail closed (CWE-636).
	if g.credits != nil {
		if err := g.credits.useShared(s); err != nil {
			return err
		}
	}
	// PRC-B-31: contributor bindings shared by every replica (contributor_accounts.go).
	if g.contrib != nil {
		g.contrib.useShared(s)
	}
	g.ipLimit = NewSharedLimiter(s, "ip", NewRateLimiter(g.Cfg.IPRateRPS, g.Cfg.IPRateBurst, MonoClock, 50000), g.Cfg.IPRateRPS, g.Cfg.IPRateBurst)
	g.keyLimit = NewSharedLimiter(s, "key", NewRateLimiter(g.Cfg.KeyRateRPS, g.Cfg.KeyRateBurst, MonoClock, 50000), g.Cfg.KeyRateRPS, g.Cfg.KeyRateBurst)
	g.shared = s
	g.usageHist.collect.Store(true) // flush usage deltas to Redis (shared_admin.go)
	return nil
}

// InitErr reports a start-up failure (e.g. Redis unreachable); Serve refuses to run while set.
func (g *Gateway) InitErr() error { return g.initErr }

// Handler exposes the router (used by tests via httptest).
func (g *Gateway) Handler() http.Handler { return g.handler }

// ListenAndServe blocks until Close.
func (g *Gateway) ListenAndServe() error {
	if g.initErr != nil {
		return g.initErr // do not even bind the port when start-up already failed
	}
	if err := g.Cfg.Validate(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", g.Cfg.Listen)
	if err != nil {
		return err
	}
	if g.attach != nil {
		nln, err := net.Listen("tcp", g.Cfg.NodeListen)
		if err != nil {
			_ = ln.Close()
			return err
		}
		go func() {
			if err := g.ServeNodeAttach(nln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("node attachment listener stopped: %v", err)
				g.Close() // fail closed: never keep serving users without the node listener
			}
		}()
		// ADR-037 P3b: the built-in tools node attaches to the listener just opened (it retries with backoff).
		if err := g.startBuiltinSandbox(); err != nil {
			_ = ln.Close()
			g.Close()
			return fmt.Errorf("built-in sandbox (GATEWAY_SANDBOX=local): %w", err)
		}
	}
	if g.hub != nil && g.hub.acct != nil {
		go g.hub.acctLoop() // phase A2b: list members at the account service, pass on revocations
	}
	if g.hub != nil {
		hln, err := net.Listen("tcp", g.Cfg.FederationHubListen)
		if err != nil {
			_ = ln.Close()
			return err
		}
		go func() {
			if err := g.ServeFederationHub(hln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("federation hub listener stopped: %v", err)
				g.Close() // fail closed, as for the node listener
			}
		}()
	}
	if g.spaces != nil && g.Cfg.SpacesPreviewListen != "" {
		pln, err := net.Listen("tcp", g.Cfg.SpacesPreviewListen)
		if err != nil {
			_ = ln.Close()
			g.Close()
			return err
		}
		go func() {
			if err := g.ServeSpacePreviews(pln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("space preview listener stopped: %v", err)
				g.Close() // fail closed, as for the node listener
			}
		}()
	}
	return g.Serve(ln)
}

// ServeNodeAttach runs the node attachment protocol (node_attach.go) on ln.
//
// Security: same transport rule as the API listener: TLS when configured, and plaintext only
// on loopback or with GATEWAY_ALLOW_INSECURE_HTTP=true (INSECURE - DEV ONLY) (CWE-319).
func (g *Gateway) ServeNodeAttach(ln net.Listener) error {
	if g.attach == nil {
		_ = ln.Close()
		return errors.New("node attachment is not configured (GATEWAY_NODE_LISTEN)")
	}
	if g.Cfg.TLSCert == "" && !g.Cfg.AllowInsecureHTTP && !isLoopbackListen(ln.Addr().String()) {
		_ = ln.Close()
		return errors.New("refusing public non-loopback node listener without TLS or GATEWAY_ALLOW_INSECURE_HTTP")
	}
	srv := &http.Server{Handler: g.attach, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	g.mu.Lock()
	g.attach.srv = srv
	g.mu.Unlock()
	log.Printf("node attachment listening on %s (gateway_id=%s gateway_public_key_hex=%s)", ln.Addr(), g.Cfg.GatewayID, g.attach.ident.PublicHex())
	if g.Cfg.TLSCert != "" {
		// SECURITY: TLS 1.2+ with the certificate reloaded on renewal (certreload.go).
		tc, err := g.serverTLSConfig()
		if err != nil {
			_ = ln.Close()
			return err
		}
		srv.TLSConfig = tc
		return srv.ServeTLS(ln, "", "")
	}
	return srv.Serve(ln)
}

// Serve runs the gateway on ln. On a start-up error it closes ln before returning, so a
// refused start never leaves the port bound.
func (g *Gateway) Serve(ln net.Listener) error {
	refuse := func(err error) error { _ = ln.Close(); return err }
	if g.initErr != nil {
		return refuse(g.initErr)
	}
	if err := g.Cfg.Validate(); err != nil {
		return refuse(err)
	}
	if g.Cfg.TLSCert == "" && !g.Cfg.AllowInsecureHTTP && !isLoopbackListen(ln.Addr().String()) {
		return refuse(errors.New("refusing public non-loopback HTTP listener without GATEWAY_ALLOW_INSECURE_HTTP"))
	}
	srv := &http.Server{Handler: g.handler, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
	// SECURITY: stored under the lock, like the gateway's two other servers: Close runs in another goroutine, and a server
	// that it does not see would go on answering (CWE-362).
	g.mu.Lock()
	g.srv = srv
	g.mu.Unlock()
	select {
	case <-g.stop:
		return refuse(http.ErrServerClosed) // stopped during the start, when there was no server to shut down yet
	default:
	}
	go g.maintainLoop()
	go g.cleanOldUploadCopies(os.TempDir()) // what earlier versions left there (file_upload.go); ends by itself
	if g.benchSwarm != nil {
		go g.benchSwarmLoop() // NBS-35: optional relay to the benchmark peer network (bench_swarm_relay.go)
	}
	if g.acctFeed != nil {
		go g.acctFeedLoop() // PRC-B-39: revocations from pinned homes (accounts_feed.go)
	}
	if g.hubRev != nil {
		go g.hubRevLoop() // CSH-18: master hub revocation list (hub_revocations.go)
	}
	if g.shared != nil {
		go g.syncLoop()
	}
	if g.relay != nil {
		g.relay.start() // replicas phase 2: adverts, forward queue and answer stream (shared_relay.go)
	}
	if g.disc != nil && g.Cfg.DiscoveryAdvertise == "on" {
		g.disc.start() // outbound HTTPS POSTs to the listed directories only
	}
	if g.fed != nil {
		g.fed.start() // outbound link to the hub (federation_member.go); no listener is opened
	}
	// PRC-B-38: say once which reach settings GATEWAY_REACH_MODE turned off (reach_mode.go).
	logReachMode(&g.Cfg)
	// ADR-026 phase 6: the connectivity agent in-process (outbound relay tunnel, punch socket); off by default.
	if err := g.startReachServe(); err != nil {
		return refuse(err)
	}
	// Volunteer relay for other gateways behind NAT, on its own port; off by default (reach_relay_offer.go).
	if _, err := g.startRelayOffer(); err != nil {
		return refuse(err)
	}
	// LAN discovery answers (multicast DNS, UDP 5353); off by default (discovery_lan.go).
	if err := g.startLANDiscovery(); err != nil {
		return refuse(err)
	}
	if g.Cfg.TLSCert != "" {
		// SECURITY: TLS 1.2+ with the certificate reloaded on renewal (certreload.go).
		tc, err := g.serverTLSConfig()
		if err != nil {
			return refuse(err)
		}
		srv.TLSConfig = tc
		return srv.ServeTLS(ln, "", "")
	}
	return srv.Serve(ln)
}

// Close stops the gateway and returns when the stop is complete: requests in flight have ended or run out of time,
// state is saved and the signed files are closed. Every further call waits for the first one and does nothing itself, so
// a signal and a failing listener may both ask for the stop. A program must call Close and wait for it after Serve has
// returned, because Serve returns as soon as the stop begins (gatewayrun/run.go).
func (g *Gateway) Close() { g.closeOnce.Do(g.shutdown) }

// shutdown is the one stop behind Close.
func (g *Gateway) shutdown() {
	close(g.stop)
	g.paying.refuse()      // nobody is charged any more; a charge that has begun is waited for below
	defer g.heads.Close()  // stops the head driver child (nil-safe)
	defer g.tracer.close() // last: spans of requests ended by the shutdown below are still sent
	g.closePreviews()      // no more previewed pages (spaces_preview.go); nil-safe
	g.stopBuiltinSandbox() // the built-in tools node drains its jobs before the listeners close
	if g.mcp != nil {
		g.mcp.closeAll() // ends every MCP session and cancels its calls in flight
	}
	if g.scheds != nil {
		g.scheds.close() // stops the schedule clock and cancels scheduled runs in flight (schedules.go)
	}
	if g.waitBoard != nil {
		g.waitBoard.Close() // releases any active OS wait timers cleanly (U40 / WAIT-04)
	}
	if g.channels != nil {
		g.channels.close() // stops the Telegram poll and waits for channel answers in flight (channels.go)
	}
	if g.directory != nil {
		g.directory.close()
	}
	if g.web != nil {
		g.web.close() // stops web jobs; before the listeners, over which nodes send pages (web_jobs.go)
	}
	if g.missions != nil {
		g.missions.close() // stops the clock and any cycle in flight, then saves
	}
	if g.experience != nil {
		g.experience.close() // saves the records
	}
	if g.selftrain != nil {
		g.selftrain.close() // stops waiting for idle evaluations, then saves the scores
	}
	if g.agents != nil {
		// Active runs fail with gateway_stopping; their token use is recorded before the save.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		g.agents.close(ctx)
		cancel()
	}
	if g.fed != nil {
		// Federated requests stop with the link; their token use is recorded before the save.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		g.fed.close(ctx)
		cancel()
	}
	if g.disc != nil {
		g.disc.close()
	}
	if g.payQuotes != nil && g.payQuotes.book != nil {
		g.payQuotes.book.close() // stops the exchange price refresher (pay_prices.go)
	}
	g.closeShadowFile() // NR-14 trace file: release the handle (engine_shadow.go)
	// State is saved twice: now, in case the system ends the program during the wait below, and again after it, with the
	// use that the last requests are billed for.
	g.saveState()
	ctx, cancel := context.WithTimeout(context.Background(), g.stopGrace)
	defer cancel()
	g.mu.Lock()
	srv := g.srv
	var asrv, hsrv *http.Server
	if g.attach != nil {
		asrv = g.attach.srv
	}
	if g.hub != nil {
		hsrv = g.hub.srv
	}
	g.mu.Unlock()
	if g.hub != nil {
		g.hub.closeAll() // federated requests fail over now, not after the node timeout
	}
	g.endRequests(ctx, srv) // before the node listener, over which attached nodes still send the last answers
	endServer(ctx, asrv)
	endServer(ctx, hsrv)
	g.saveState()
	if g.shared != nil {
		_ = g.shared.Close() // after the last request, which still records its use and gives its lease back there
	}
	if g.buckets != nil {
		g.buckets.close() // after the last request, so that nothing uses the folder any more (buckets_http.go)
	}
	// Wait (bounded by ctx) for the upload sweep and scan workers, so nothing writes to the
	// data directories after Close returns.
	if g.uploads != nil {
		done := make(chan struct{})
		go func() {
			g.uploads.workers.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	// The signed files go last, after every request that could still add a line. Whoever comes later is refused. An error
	// here loses no record, because each one was synced when it was written.
	if err := g.closeBenchBook(); err != nil {
		log.Printf("gateway: closing the benchmark queue file: %v", err)
	}
	if g.pay != nil {
		if err := g.pay.ledger.close(); err != nil {
			log.Printf("gateway: closing the payment ledger: %v", err)
		}
	}
}

// Time limits of the stop. Each part ends as soon as there is nothing left to wait for.
const (
	stopRequests = 5 * time.Second                  // the requests in flight
	stopPaying   = payFacilitatorTO + 2*time.Second // after that, charges that have begun, until the receipt is in the ledger
	stopAnswers  = 2 * time.Second                  // the answers to those payments
	stopRecords  = 5 * time.Second                  // what requests that were cut off still have to record
)

// endServer stops srv (nil is allowed): no new connections, and time until ctx is over for the requests in flight.
//
// SECURITY: Shutdown alone leaves the connections open that did not end in time. A client that does not read its
// answer would keep its request, and every lock that this holds, for as long as it likes (CWE-400, CWE-404).
func endServer(ctx context.Context, srv *http.Server) {
	if srv != nil && srv.Shutdown(ctx) != nil {
		_ = srv.Close()
	}
}

// endRequests is endServer for the listener of the API, whose requests charge people and write the signed files. It
// returns when the last request has ended, or after the time limits above. srv is nil when another program serves
// Handler.
//
// SECURITY: a Shutdown without an error does not mean that nothing runs any more. A request over HTTP/2 stops counting
// there as soon as its client has left. So the gateway's own counters decide (CWE-404).
func (g *Gateway) endRequests(ctx context.Context, srv *http.Server) {
	if srv == nil {
		srv = &http.Server{}
	}
	_ = srv.Shutdown(ctx)
	if g.paying.running() > 0 {
		// SECURITY: a payment service that is slow to answer must not leave a charge without a receipt (CWE-636,
		// NIST AU-10).
		if n := g.paying.wait(stopPaying); n > 0 {
			log.Printf("stopping: %d payment(s) without an answer; look for \"pay settling\" without a result in this log", n)
		}
		last, cancel := context.WithTimeout(context.Background(), stopAnswers)
		_ = srv.Shutdown(last) // a second Shutdown only waits again
		cancel()
	}
	_ = srv.Close() // SECURITY: see endServer
	// The requests that were cut off end now. Some still have a refund, a returned session draw or their use to record.
	if n := g.requests.wait(stopRecords); n > 0 {
		log.Printf("stopping: %d request(s) did not end in time", n)
	}
}

// saveState writes the records that changed since the last save: on every maintenance tick, and when the gateway stops.
func (g *Gateway) saveState() {
	g.saveMu.Lock() // the last tick may still be writing when the stop begins (CWE-362)
	defer g.saveMu.Unlock()
	g.Reg.SaveReputation() // reputation.go
	if g.credits != nil {
		g.credits.save() // credits ledger (credits.go)
	}
	g.Keys.Save()
	g.saveAdminHistory()
	g.flushUsageHistory()
}

func (g *Gateway) maintainLoop() {
	g.RefreshLocal()
	t := time.NewTicker(time.Duration(g.Cfg.RebalanceIntervalSec * float64(time.Second)))
	defer t.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-t.C:
			g.RefreshLocal()
			g.Reg.Rebalance()
			g.Reg.SweepIdle()                        // idle-TTL unload policy (scheduler.go)
			g.attach.slotSweep()                     // Dev-Orchestrator slot leases and promotions (orchestrator_slots.go); no-op otherwise
			g.trainingGrantTick(time.Now())          // ADR-038 E9d training groups (nexus_swarm.go); no-op unless switched on
			g.replaceExpiredPlans(time.Now().Unix()) // PRC-A-22: re-place auto plans whose lease expired (plan_place.go); no-op without a journal
			g.train.sweep()                          // training board: old files, overdue verdicts (train_files.go); before the ledger is saved
			g.saveState()
			// NSR-33d: close expired pay sessions, refund_due the rest (pay_session.go). SECURITY: these are two records per
			// session, so the stop waits for this like for a payment before it closes the ledger (NIST AU-10).
			if g.paying.enter() {
				g.paySessionSweep(time.Now())
				g.paying.leave()
			}
			g.maintainSpaces() // workspaces whose time or key is gone (spaces.go); no-op when off
		}
	}
}

// syncLoop refreshes the shared node registry cache (shared mode only). The interval is
// nodeSyncInterval, shortened to a third of the heartbeat timeout when that is smaller, so
// a node registered through another replica is routable here well before it could be
// considered offline.
func (g *Gateway) syncLoop() {
	every := nodeSyncInterval
	if third := time.Duration(g.Cfg.HeartbeatTimeoutSec / 3 * float64(time.Second)); third < every {
		every = max(third, 200*time.Millisecond)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-g.stop:
			return
		case <-t.C:
			err := g.Reg.Sync()
			// Log on state changes only, so an outage does not flood the log.
			if err != nil && !failing {
				log.Printf("gateway: shared node registry sync failed (%s); routing on the last good view", sanitizeRedisErr(err))
			} else if err == nil && failing {
				log.Printf("gateway: shared node registry sync recovered")
			}
			failing = err != nil
			// Approvals and revocations made on another replica, and servers registered there (node_approval_http.go).
			g.syncHTTPApprovals()
		}
	}
}

// RefreshLocal updates the static local-Ollama node's model list.
func (g *Gateway) RefreshLocal() {
	statics := g.Reg.StaticNodes()
	for _, n := range statics {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", n.Endpoint+"/api/tags", nil)
		resp, err := g.client.Do(req)
		if err == nil {
			var d struct {
				Models []struct{ Name, Digest string }
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&d) == nil {
				names := []string{}
				digests := map[string]string{}
				for _, m := range d.Models {
					// SECURITY: content that failed a pull's digest check is never routed (CWE-494).
					if m.Name != "" && len(names) < 1024 && !g.isRejectedLocal(m.Name, m.Digest) {
						names = append(names, m.Name)
						// SECURITY: only well-formed digests are kept for pinning (CWE-20).
						if catalogDigestRe.MatchString(strings.ToLower(m.Digest)) {
							digests[modelKey(m.Name)] = normDigest(m.Digest)
						}
					}
				}
				_ = g.Reg.Heartbeat(n, names) // static node: local only, cannot fail
				g.Reg.SetDigests(n, digests)
				g.localLicences.invalidateExcept(digests)
			}
			resp.Body.Close()
		}
		cancel()
	}
}

// ---------------------------------------------------------------- plumbing

func send(w http.ResponseWriter, status int, body any, extra map[string]string) {
	var data []byte
	switch b := body.(type) {
	case []byte:
		data = b
	default:
		data, _ = json.Marshal(b)
	}
	h := w.Header()
	if h.Get("Content-Type") == "" {
		h.Set("Content-Type", "application/json")
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	for k, v := range extra {
		h.Set(k, v)
	}
	w.WriteHeader(status)
	w.Write(data)
}

// rejectDrainBytes is the drain bound when the listener set none (drainCapKey); rejectDrainMax is the hard ceiling;
// rejectDrainBase and rejectDrainRate give the drain's time bound: rejectDrainBase plus one second per
// rejectDrainRate bytes, at most rejectDrainMaxWait.
const (
	rejectDrainBytes   = 64 << 10
	rejectDrainMax     = 16 << 20
	rejectDrainBase    = time.Second
	rejectDrainRate    = 1 << 20
	rejectDrainMaxWait = 10 * time.Second
)

// drainCapKey carries the listener's body cap (GATEWAY_MAX_BODY_BYTES) to drainRejected, as a drainState. Set by
// g.handle and the node listener.
type drainCapKey struct{}

// drainState is what drainRejected must know about a request: the drain bound, and the body as the listener gave it
// (nil when there is none). It is kept in the context because handlers put their own reader into r.Body.
type drainState struct {
	limit int64
	body  *endBody
}

// endBody is a request body that remembers that it was read to its end. A handler may read on another goroutine.
type endBody struct {
	io.ReadCloser
	end atomic.Bool
}

// Read passes the bytes on unchanged and notes the end (io.EOF).
func (b *endBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.end.Store(true)
	}
	return n, err
}

// withDrainCap returns r with the drain bound n set, and with a body whose end drainRejected can see.
func withDrainCap(r *http.Request, n int64) *http.Request {
	st := drainState{limit: n}
	if r.Body != nil && r.Body != http.NoBody {
		st.body = &endBody{ReadCloser: r.Body}
	}
	r = r.WithContext(context.WithValue(r.Context(), drainCapKey{}, st)) // a copy: the server's own request keeps its body
	if st.body != nil {
		r.Body = st.body
	}
	return r
}

// drainRejected reads what is left of the request body before an error answer is written. A request refused before
// its body was read (a bad key, a lockout, a rate limit) otherwise leaves unread bytes on the socket; net/http then
// closes the connection (it discards at most 256 KiB itself, and nothing after "Expect: 100-continue"), and Windows
// turns a close with unread data into a TCP reset: the client sees "connection reset" instead of the 401/429 (PC
// runs 2026-12-12: 23 of 1,200 rejected POSTs; with a first 64 KiB bound still 25/900 at 64 KB and 63/300 at 300 KB).
// The whole body is read when its declared length is within the listener's own body cap: a long-context chat is
// rejected cleanly too.
//
// SECURITY: bounded in bytes by the listener's body cap (GATEWAY_MAX_BODY_BYTES, the same bytes any client may send
// to an accepted route; at most 16 MiB) and in time by a read deadline (1 s plus 1 s per MiB, at most 10 s), so a slow
// or large body cannot hold the handler (CWE-400, CWE-770, NIST SC-5); the per-IP limits and the lockout still count
// every rejected request. A body declared larger than the cap is not read: the answer says "Connection: close" and
// net/http closes, as for any oversized body. A 413 is never drained. Nothing read is kept or logged (CWE-532).
//
// A body the handler already read to its end is left alone, its deadline too. From that moment net/http itself reads
// on the connection to notice a client that leaves, and a deadline set now belongs to that read. On Windows runners the
// NEXT request on the connection then came a second late and was cancelled at its start: a well-formed call after a
// refused one failed with "the call was abandoned" or a 502 (CI 2026-12-26, CWE-362).
func drainRejected(w http.ResponseWriter, r *http.Request, status int) {
	if r == nil || r.Body == nil || r.Body == http.NoBody || status == http.StatusRequestEntityTooLarge || r.ContentLength == 0 {
		return
	}
	st, _ := r.Context().Value(drainCapKey{}).(drainState)
	if st.body != nil && st.body.end.Load() {
		return // nothing is left, and the connection's read now belongs to net/http
	}
	limit := int64(rejectDrainBytes)
	if st.limit > limit {
		limit = min(st.limit, rejectDrainMax)
	}
	if r.ContentLength > limit {
		w.Header().Set("Connection", "close") // not read: tell the client the connection ends with this answer
		return
	}
	n := limit
	if r.ContentLength > 0 {
		n = r.ContentLength
	}
	wait := min(rejectDrainBase+time.Duration(n/rejectDrainRate)*time.Second, rejectDrainMaxWait)
	// Not every writer supports deadlines (tests, the relay's writer): their bodies are in memory and bounded already.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(wait))
	_, _ = io.CopyN(io.Discard, r.Body, n)
}

func sendErr(w http.ResponseWriter, r *http.Request, e *apiErr) {
	drainRejected(w, r, e.status)
	var body any = Map{"error": Map{"message": e.msg, "type": e.code, "code": e.code}}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		body = Map{"error": e.msg}
	}
	if r.URL.Path == "/v1/messages" || r.URL.Path == "/v1/messages/count_tokens" {
		// Anthropic Messages error shape (api_dialects.go); the message is the same fixed gateway text.
		body = Map{"type": "error", "error": Map{"type": anthropicErrorType(e.status), "message": e.msg}}
	}
	extra := map[string]string{}
	if e.retry > 0 {
		extra["Retry-After"] = strconv.Itoa(int(math.Max(1, math.Ceil(e.retry))))
	}
	send(w, e.status, body, extra)
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) >= 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return strings.TrimSpace(r.Header.Get("x-api-key"))
}

func (g *Gateway) handle(rw http.ResponseWriter, r *http.Request) {
	g.requests.enter() // first, so that everything below has ended when the stop sees it leave
	defer g.requests.leave()
	// Request metrics: route class (fixed set, never the raw path) and status class.
	start, route := time.Now(), classifyRoute(r.URL.Path)
	w := &statusWriter{ResponseWriter: rw}
	// Request id (logging.go): generated here, returned to the client and sent to HTTP nodes.
	r, ri := withReqInfo(r)
	r = withDrainCap(r, g.Cfg.MaxBodyBytes) // an error answer reads a refused body up to the API's own cap (drainRejected)
	w.Header().Set("X-Request-Id", ri.id)
	// Request trace (tracing.go): nil span unless GATEWAY_TRACING=otlp and this request is sampled.
	r, sp := g.tracer.startRequest(r, route)
	ri.traceID = sp.traceIDString()
	defer func() {
		d := time.Since(start)
		g.metrics.observeRequest(route, w.status, d)
		g.logAccess(r, ri, route, w.status, d)
		g.endRequestSpan(sp, ri, w.status)
	}()
	fail := func(e *apiErr) {
		g.metrics.observeError(e.code)
		ri.update(func(x *reqInfo) { x.errCode = e.code })
		sendErr(w, r, e)
	}
	defer func() {
		if rec := recover(); rec != nil {
			// Details go to the log only, never to the client (CWE-209).
			g.log.Error("unhandled panic", "request_id", ri.id, "panic", fmt.Sprint(rec))
			fail(newErr(500, "internal error", "internal"))
		}
	}()
	ip := g.clientIP(r)
	if l := g.failsFor(r.URL.Path).LockedFor(ip); l > 0 {
		e := newErr(429, "too many failed authentication attempts", "locked_out")
		e.retry = l
		fail(e)
		return
	}
	if ok, ra := g.ipLimit.Allow(rateKey(ip), 0, 0); !ok { // pre-auth flood protection (NIST SC-5); SECURITY: an IPv6 /64 is one source (ADR-053)
		e := newErr(429, "rate limit exceeded", "rate_limit_exceeded")
		e.retry = ra
		fail(e)
		return
	}
	if g.rv != nil && strings.HasPrefix(r.URL.Path, "/v1/reach/") {
		// SECURITY: unauthenticated by design (the gateway signatures inside carry the trust), after the lockout and
		// per-IP limiter above (NIST SC-5); see reach_rendezvous.go for its own limits.
		g.rv.ServeHTTP(w, r)
		return
	}
	var e *apiErr
	if strings.HasPrefix(r.URL.Path, settingsSharePath) {
		// After the lock-out and per-IP limiter above (NIST SC-5); off = 404.
		e = g.settingsShareRoute(w, r, ip)
	} else {
		e = g.route(w, r, ip)
	}
	if e != nil {
		fail(e)
	}
	// Audit trail of admin changes and refusals (admin_observe.go); status 200 stands for any success.
	status := 200
	if e != nil {
		status = e.status
	}
	ri.mu.Lock()
	keyID := ri.keyID
	ri.mu.Unlock()
	g.recordAdmin(r.Method, r.URL.Path, ip, keyID, status)
}

// failsFor is the failure counter that decides whether a request for path from a locked address is refused: node
// sign-ins for the two routes that take only an enrollment or node token, client credentials for everything else.
//
// SECURITY: DELETE /v1/nodes/{id} also takes an admin key, so it stays with the client counter; otherwise it would be
// a second budget for guessing keys (CWE-307, NIST AC-7).
func (g *Gateway) failsFor(path string) *AuthFailTracker {
	if path == "/v1/nodes/register" || path == "/v1/nodes/heartbeat" {
		return g.nodeFails
	}
	return g.fails
}

func (g *Gateway) auth(ip string, r *http.Request, admin bool) (*APIKey, *apiErr) {
	// NR-13 RS-2b: a master-signed scope grant instead of a key (master_grants.go); scoped like admin_scopes.go.
	if gk, ge, handled := g.masterGrantAuth(r, time.Now()); handled {
		if ge != nil {
			g.fails.Failure(ip)
			g.metrics.observeAuthFailure()
			return nil, ge
		}
		infoOf(r.Context()).update(func(x *reqInfo) { x.keyID = gk.ID })
		if e := g.adminScopeCheck(gk, r); e != nil {
			return nil, e
		}
		return gk, nil
	}
	tok := bearer(r)
	k, storeErr := g.Keys.authenticate(tok)
	if k == nil {
		// Universal account tokens (accounts_accept.go), only when GATEWAY_ACCOUNTS_ACCEPT=on.
		// SECURITY: an account never passes an admin check: its key is role user (CWE-269).
		ak, ae, handled := g.accountAuth(tok, r)
		if handled && ae == nil {
			k = ak
		} else if handled && ae.status != 401 {
			if ae.status == 403 {
				g.fails.Success(ip) // a valid token on the wrong route is not a guess
			}
			return nil, ae
		}
	}
	if k == nil && storeErr != nil {
		// The shared key store did not answer: nobody knows whether this key is good. SECURITY: still refused (fail
		// closed), but not counted as a guess, or a short outage would lock out every address with a good key (CWE-645).
		e := newErr(503, "the shared state of this gateway is not reachable; retry shortly", "unavailable")
		e.retry = 2
		return nil, e
	}
	if k == nil {
		g.fails.Failure(ip)
		g.metrics.observeAuthFailure()
		return nil, newErr(401, "invalid or missing API key", "unauthenticated")
	}
	g.fails.Success(ip)
	// Key id (not the key) for the access log, also when the role check below refuses it.
	infoOf(r.Context()).update(func(x *reqInfo) { x.keyID = k.ID })
	// SECURITY: a monitor key reads four hub routes and nothing else, checked here before any
	// handler so no route can forget it (federation_hub_clusters.go monitorRoute; NIST AC-6, CWE-269).
	if k.Role == "monitor" {
		if !monitorRoute(r.Method, r.URL.Path) {
			return nil, newErr(403, "a monitor key may only read the hub status, members, clusters and placement", "forbidden")
		}
		return k, nil
	}
	// SECURITY: a key_issuer key may only create user keys and delete the ones it issued; every other
	// route is refused here, before any handler (key_issuer.go; NIST AC-6, CWE-269).
	if k.Role == roleKeyIssuer {
		if !keyIssuerRoute(r.Method, r.URL.Path) {
			return nil, newErr(403, "a key_issuer key may only create user keys, delete the keys it created and read the model list", "forbidden")
		}
		return k, nil
	}
	// SECURITY: RS-2a scoped admin keys pass only their method + path allow-list (admin_scopes.go; NIST AC-6).
	if scopedAdminRole(k.Role) {
		if e := g.adminScopeCheck(k, r); e != nil {
			return nil, e
		}
		return k, nil
	}
	if admin && k.Role != "admin" {
		return nil, newErr(403, "admin key required", "forbidden")
	}
	return k, nil
}

func (g *Gateway) enforce(k *APIKey) *apiErr {
	if k.Role == "admin" {
		return nil
	}
	rps, burst := 0.0, 0.0
	if k.RPS != nil && *k.RPS > 0 {
		rps, burst = *k.RPS, math.Max(1, math.Floor(*k.RPS*2))
	}
	if ok, ra := g.keyLimit.Allow(k.ID, rps, burst); !ok {
		e := newErr(429, "rate limit exceeded", "rate_limit_exceeded")
		e.retry = ra
		return e
	}
	return g.enforceQuota(k)
}

// enforceQuota is the monthly half of enforce. Work that makes many model calls for one request asks it before each call
// (long_text.go), without spending the key's request rate.
func (g *Gateway) enforceQuota(k *APIKey) *apiErr {
	if k.Role == "admin" {
		return nil
	}
	if k.MonthlyCap != nil {
		p, c, req, err := g.Keys.UsedChecked(k.ID)
		if err != nil {
			// SECURITY: cannot prove the key is under quota, so deny (fail closed, CWE-636).
			e := newErr(503, "usage service unavailable", "usage_unavailable")
			e.retry = 5
			return e
		}
		// Credits (rank 9c) may carry a contributor's key past its cap: the overage is taken from its balance.
		if p+c >= *k.MonthlyCap && !(g.credits != nil && g.credits.cover(k.ID, p+c-*k.MonthlyCap)) {
			e := newErr(429, "monthly token quota exceeded", "quota_exceeded")
			e.retry = 3600
			return e
		}
		if e := requestCapErr(k, req); e != nil { // opt-in monthly request cap (caps.go, PRC-F-35)
			return e
		}
	}
	return nil
}

func (g *Gateway) readBody(w http.ResponseWriter, r *http.Request) (Map, *apiErr) {
	return g.readBodyLimit(w, r, g.Cfg.MaxBodyBytes)
}

// readBodyLimit reads a JSON object body of at most limit bytes (413 above it).
func (g *Gateway) readBodyLimit(w http.ResponseWriter, r *http.Request, limit int64) (Map, *apiErr) {
	b, e := readRawBody(w, r, limit)
	if e != nil {
		return nil, e
	}
	var m Map
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, newErr(400, "invalid JSON object body", "invalid_request")
	}
	return m, nil
}

// readRawBody reads a body of at most limit bytes (413 above it).
func readRawBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, *apiErr) {
	r.Body = http.MaxBytesReader(w, r.Body, limit) // streaming cap (CWE-770)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, newErr(413, "request too large", "too_large")
		}
		return nil, newErr(400, "unreadable body", "invalid_request")
	}
	return b, nil
}

var (
	nodeIDRe = regexp.MustCompile(`^/v1/nodes/([\w-]+)$`)
	keyIDRe  = regexp.MustCompile(`^/v1/admin/keys/([\w-]+)$`)
	// nodeTrustRe is POST /v1/admin/nodes/{id}/trust; node ids are 16 hex (randHex(8)).
	nodeTrustRe = regexp.MustCompile(`^/v1/admin/nodes/([0-9a-f]{16})/trust$`)
	// approvedPeerRe is DELETE /v1/admin/nodes/approved/{peer_id}; the id is a NODE-SPEC peer id.
	approvedPeerRe    = regexp.MustCompile(`^/v1/admin/nodes/approved/([0-9a-f]{40})$`)
	jobIDRe           = regexp.MustCompile(`^/v1/jobs/([\w-]+)$`)
	fileIDPathRe      = regexp.MustCompile(`^/v1/files/[0-9a-f]{32}$`)
	fileContentPathRe = regexp.MustCompile(`^/v1/files/[0-9a-f]{32}/content$`)
)

func ok(w http.ResponseWriter, body any) *apiErr { send(w, 200, body, nil); return nil }

func (g *Gateway) route(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	m, p := r.Method, r.URL.Path
	// SECURITY: deny by default for every admin path before any route runs (admin_ui.go,
	// CWE-862, NIST AC-3). Each admin route still checks again below.
	if e := g.adminGuard(r, ip); e != nil {
		return e
	}
	if handled, e := g.adminUIRoute(w, r, ip); handled {
		return e
	}
	// ADR-051 RS-1: /v1/ext/ and /v1/admin/ext/ routes of a private build (ext_routes.go); 404 in the public build.
	if handled, e := g.extRoute(w, r, ip); handled {
		return e
	}
	// Catalog, model metadata, completions, embeddings and pull live in their own files
	// (api_models.go, api_completions.go, api_embeddings.go, api_pull.go).
	if e, handled := g.routeAPI(w, r, ip); handled {
		return e
	}
	// Remote MCP connectors (connectors_api.go, ADR-058): keyed routes plus the OAuth callback.
	if handled, e := g.connectorRoute(w, r, ip); handled {
		return e
	}
	// Scheduled prompts and shared ratings (schedules_api.go, feedback.go, ADR-059).
	if handled, e := g.scheduleRoute(w, r, ip); handled {
		return e
	}
	// Chat channels (channels.go, PRV-23m H3): keyed link routes plus the signed Slack and Discord webhooks.
	if handled, e := g.channelRoute(w, r, ip); handled {
		return e
	}
	if handled, e := g.feedbackRoute(w, r, ip); handled {
		return e
	}
	// Optional sealed chat memories (chat_memory.go, ADR-061 C3 B) and the admin NEXUS receipts list (C1 B).
	if handled, e := g.memoryRoute(w, r, ip); handled {
		return e
	}
	// ADR-062 media generation jobs (media_jobs.go); 404 media_off unless GATEWAY_MEDIA=on.
	if handled, e := g.mediaRoute(w, r, ip); handled {
		return e
	}
	// UACL Master Gateway granular opt-in, decentralized public diagnostics feed, and polyglot discovery chain.
	if handled, e := g.uaclAndMeshRoute(w, r, ip); handled {
		return e
	}
	// Dual-Ledger (Internal Credits + Multi-Chain Crypto Receipts).
	if handled, e := g.dualLedgerRoute(w, r, ip); handled {
		return e
	}
	// NSR-31 gateway-signed x402 price quotes (pay_quotes.go); 404 pay_quotes_off unless GATEWAY_PAY_QUOTES.
	if handled, e := g.payQuotesRoute(w, r, ip); handled {
		return e
	}
	if handled, e := g.payUnitsRoute(w, r, ip); handled { // DSV-80 prices of units (pay_units.go)
		return e
	}
	// A-10 opt-in marketplace, capacity adverts/reservations, deploy previews & usage receipts (a10_http.go).
	if handled, e := g.a10MarketplaceRoute(w, r, ip); handled {
		return e
	}
	// DSV-91 list of providers with measured reach (provider_directory.go).
	if handled, e := g.directoryRoute(w, r, ip); handled {
		return e
	}
	// DSV-22 to DSV-26 web research (web_jobs.go).
	if handled, e := g.webRoute(w, r, ip); handled {
		return e
	}
	// DSV-04 and DSV-06 file buckets, signed links and resumable uploads (buckets_http.go).
	if handled, e := g.bucketRoute(w, r, ip); handled {
		return e
	}
	// A-2 workspaces on providers' machines (spaces.go); 404 spaces_off unless GATEWAY_SPACES.
	if handled, e := g.spaceRoute(w, r, ip); handled {
		return e
	}
	// U40/U41/U42: parallel wait timers, 10-domain starter packs, SPEC2PROJ DAG check & benchmeta badges.
	if handled, e := g.waitPackBenchRoute(w, r, ip); handled {
		return e
	}
	// Batch 46: OWASP LLM06 MCP tool-poisoning canary scan, MPA k-of-n export gate & off-hours anomaly audit.
	if handled, e := g.securityAuditRoute(w, r, ip); handled {
		return e
	}
	// Batch 47: offline llms.txt sheets, capability contracts, format allow-list, affected tests & GPU TEE profiles.
	if handled, e := g.batch47Route(w, r, ip); handled {
		return e
	}
	// Batch 48: Phase 1 opt-in Blood/FTLC toolchains, Anti-Goodhart promotion gate & Rattle contracts.
	if handled, e := g.batch48Route(w, r, ip); handled {
		return e
	}
	// Batch 49: OpenLife safety invariants, StrideKV scheduler, 4-bucket HorizonKV receipts & SmolSwarm board.
	if handled, e := g.batch49Route(w, r, ip); handled {
		return e
	}
	// Batch 50: NEXUS-UMFS-v1 validator, 3-axis hardware/k-pool/Möbius placement & Heretic CLI descriptor.
	if handled, e := g.batch50Route(w, r, ip); handled {
		return e
	}
	// Batch 51: Octopus-SI-OS recomputed grant/proofs, BloodV2/nexus-polycc toolchains & clean-room LittleBit math.
	if handled, e := g.batch51Route(w, r, ip); handled {
		return e
	}
	// Wave N4: WaitDAG v2 routes, physics telemetry (M/G/1 429 shed), and enterprise governance endpoints.
	if handled, e := g.wave4Route(w, r, ip); handled {
		return e
	}
	// Wave N11: opt-in admin-gated diagnostics callers (NEXUS_ENABLE_DIAGNOSTICS_CALLERS, default off).
	if handled, e := g.waveN11DiagnosticsRoute(w, r, ip); handled {
		return e
	}
	// NSR-33 paid job receipts (pay_settle.go); 404 pay_off unless GATEWAY_PAY_FACILITATOR_URL.
	if handled, e := g.payoutsRoute(w, r, ip); handled { // NSR-33b payout totals (pay_served.go)
		return e
	}
	if handled, e := g.payPaidRoute(w, r, ip); handled { // NSR-33c payouts marked paid (pay_paid.go)
		return e
	}
	if handled, e := g.paySessionsRoute(w, r, ip); handled { // NSR-33d prepaid pay sessions (pay_session.go)
		return e
	}
	if handled, e := g.payReceiptsRoute(w, r, ip); handled {
		return e
	}
	if r.URL.Path == "/v1/admin/nexus/receipts" {
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.nexusReceiptsAdmin(w)
	}
	switch {
	case m == "GET" && p == "/metrics":
		return g.serveMetrics(w, r, ip)
	case isA2ARoute(p):
		return g.handleA2A(w, r, ip) // opt-in A2A 1.0 facade (a2a.go); 404 when GATEWAY_A2A is off
	case m == "GET" && p == "/health":
		n, _ := g.Reg.NodeCounts()
		return ok(w, Map{"status": "ok", "nodes_online": n})
	case m == "GET" && p == "/v1/sign-in":
		// Unauthenticated by design: an app asks before it has any credential (accounts_accept.go signInInfo).
		return g.signInInfo(w)
	case m == "GET" && p == "/v1/probe":
		// Unauthenticated by design (a node probes before it has any credential); the pre-auth IP
		// limit above applies. 404 when discovery is off so a gateway that did not opt in reveals nothing.
		if g.disc == nil {
			return newErr(404, "discovery is off", "not_found")
		}
		out, e := g.disc.probe(r.URL.Query().Get("nonce"))
		if e != nil {
			return e
		}
		return ok(w, out)
	case (m == "PUT" || m == "DELETE") && p == "/v1/admin/discovery/operator":
		// NR-18 follow-up: the desktop's "Sign this gateway in" stores the operator refresh token here (admin only).
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		return g.discoveryOperatorAdmin(w, r)
	case m == "GET" && p == "/v1/admin/discovery":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if g.disc == nil {
			return newErr(404, "discovery is off", "not_found")
		}
		return ok(w, g.disc.status())
	case m == "POST" && p == "/v1/nodes/register":
		return g.nodeRegister(w, r, ip)
	case m == "POST" && p == "/v1/nodes/heartbeat":
		n, err := g.Reg.ByToken(bearer(r))
		if err != nil {
			return sharedUnavailable(err)
		}
		if n == nil {
			g.nodeFails.Failure(ip)
			return newErr(401, "invalid node token", "unauthenticated")
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		var models []string
		if v, has := b["models"]; has {
			var ok2 bool
			if models, ok2 = strList(v, 256); !ok2 {
				return newErr(400, "invalid models", "invalid_request")
			}
		}
		jobs, rate, okL := nodeOwnLimits(b) // PRC-B-52, node_enrol.go
		if !okL {
			return newErr(400, "invalid max_concurrent_jobs or rate_limit_per_min", "invalid_request")
		}
		g.Reg.SetOwnLimits(n, jobs, rate)
		if err := g.Reg.Heartbeat(n, models); err != nil {
			if errors.Is(err, ErrNodeGone) {
				// Removed or re-registered through another replica: the node must register again.
				return newErr(401, "invalid node token", "unauthenticated")
			}
			return sharedUnavailable(err)
		}
		if g.Reg.Held(n) {
			g.syncHTTPApprovals() // a record this replica has only just read from Redis starts held
			if g.Reg.Held(n) {
				return ok(w, Map{"ok": true, "cluster": n.Cluster, "state": StateAwaiting, "approval_id": httpPeerID(n.Name, n.Endpoint)})
			}
		}
		return ok(w, Map{"ok": true, "cluster": n.Cluster})
	case m == "DELETE" && nodeIDRe.MatchString(p):
		id := nodeIDRe.FindStringSubmatch(p)[1]
		tok := bearer(r)
		k := g.Keys.Authenticate(tok)
		if !(k != nil && k.Role == "admin") {
			// SECURITY: otherwise only the node itself may delete its registration. IDs are
			// compared (not cache pointers) so this also works for a node registered
			// through another replica (NIST AC-3).
			n, err := g.Reg.ByToken(tok)
			if err != nil {
				return sharedUnavailable(err)
			}
			if n == nil || n.ID != id {
				g.fails.Failure(ip)
				return newErr(401, "not authorised", "unauthenticated")
			}
		}
		if err := g.Reg.Remove(id); err != nil {
			return sharedUnavailable(err)
		}
		return ok(w, Map{"deleted": true})
	case m == "GET" && p == "/v1/files":
		return g.files(w, r, ip)
	case m == "GET" && fileIDPathRe.MatchString(p):
		return g.files(w, r, ip)
	case (m == "GET" || m == "HEAD") && fileContentPathRe.MatchString(p):
		return g.files(w, r, ip)
	case p == "/v1/uploads" || strings.HasPrefix(p, "/v1/uploads/"):
		return g.handleUploads(w, r, ip)
	case p == "/v1/artifacts" || strings.HasPrefix(p, "/v1/artifacts/") || jobFilesPathRe.MatchString(p):
		return g.handleArtifacts(w, r, ip)
	case p == "/v1/exports":
		return g.handleExports(w, r, ip)
	case isExperienceRoute(p):
		return g.handleExperience(w, r, ip)
	case isSelfTrainRoute(p):
		return g.handleSelfTrain(w, r, ip)
	case isTrainRoute(p):
		return g.handleTraining(w, r, ip)
	case isEmbodiedRoute(p):
		return g.handleEmbodied(w, r, ip)
	case isCommunityHubRoute(p):
		return g.handleCommunityHub(w, r, ip)
	case isEmbodiedFedRoute(p):
		return g.handleEmbodiedFed(w, r, ip) // ENW-1 heads learned from other members (embodied_federation.go)
	case isEmbodiedHandsRoute(p):
		return g.handleEmbodiedHands(w, r, ip) // EMB-43/ENW-2 remote hands (embodied_hands.go)
	case isToolShareRoute(p):
		return g.handleToolShares(w, r, ip)
	case isContributorRoute(p):
		return g.handleContributor(w, r, ip) // PRC-B-31 contributor accounts (contributor_accounts.go)
	case isMissionRoute(p):
		return g.handleMissions(w, r, ip)
	case p == "/v1/projects" || strings.HasPrefix(p, "/v1/projects/") || strings.HasPrefix(p, "/v1/sessions/"):
		return g.handleProjects(w, r, ip)
	case strings.HasPrefix(p, injectRoutePrefix):
		return g.handleInject(w, r, ip) // ADR-039 M9 injection relay (routing_inject.go); own key check inside
	case isRemotePath(p):
		return g.handleRemote(w, r, ip) // SHP-N9 phone remote control (remote_control.go); GATEWAY_REMOTE_CONTROL only
	case p == "/v1/agents/runs" || strings.HasPrefix(p, "/v1/agents/runs/") || p == "/v1/agents/bundles":
		return g.handleAgentRuns(w, r, ip)
	case p == "/v1/admin/reach/stats":
		return g.handleReachStats(w, r) // ADR-026 5b operator statistics (reach_stats.go); adminGuard checked the key
	case p == "/v1/admin/accounts/feed":
		return g.handleAcctFeedView(w, r) // PRC-B-39 (accounts_feed.go); adminGuard already checked the key
	case p == "/v1/admin/fit":
		return g.handleFitView(w, r) // NR-15 (fit_routing.go); adminGuard already checked the key
	case p == masterGrantsRoute || p == masterGrantsRoute+"/revoke":
		k, e := g.auth(ip, r, true) // NR-13 RS-2b (master_grants.go); second check, revoke needs full admin
		if e != nil {
			return e
		}
		return g.handleMasterGrants(w, r, k)
	case p == routingSetupRoute || p == routingSetupRoute+"/check":
		return g.handleRoutingSetup(w, r) // ADR-039 M9 (routing_setup.go); adminGuard already checked the key
	case p == routingDryRunRoute:
		return g.handleRoutingDryRun(w, r) // ADR-039 M9 (routing_combos.go); adminGuard already checked the key
	case p == masterOptinRoute || p == masterReleasedRoute:
		k, e := g.auth(ip, r, true) // NR-13 RS-6 (master_owner.go); owner routes, full admin key only
		if e != nil {
			return e
		}
		return g.handleMasterOwner(w, r, k)
	case p == presetsRoute || strings.HasPrefix(p, presetsRoute+"/"):
		return g.handleRoutingPresets(w, r) // NR-13 RS-2d (routing_presets.go); adminGuard already checked the key
	case p == "/v1/admin/engine/shadow":
		return g.handleEngineShadow(w, r) // NR-14 (engine_shadow.go); adminGuard already checked the key
	case p == "/v1/admin/fabric/boards" || strings.HasPrefix(p, "/v1/admin/fabric/boards/"):
		return g.handleFabricBoards(w, r) // NR-11 boards (fabric_boards.go); adminGuard already checked the key
	case isBenchRoute(p):
		return g.handleBench(w, r, ip) // NBS-15 durable FIFO benchmark queue (bench_queue.go); GATEWAY_BENCH=on only
	case isFleetRoute(p):
		return g.handleFleet(w, r, ip) // SHP-N1 signed fleet membership log carrier (fleet_log.go); GATEWAY_FLEET_LOG=on|bound only
	case isCoordRoute(p):
		return g.handleCoord(w, r, ip) // CWF-11 shared-resource queues (coord_queues.go); GATEWAY_COORD_QUEUES=on only
	case p == "/v1/foreman/grants" || strings.HasPrefix(p, "/v1/foreman/grants/"):
		return g.handleForeman(w, r, ip) // NR-10 run grants for tools nodes (foreman.go); GATEWAY_FOREMAN=on only
	case p == "/v1/workflows/dispatch" || strings.HasPrefix(p, "/v1/workflows/dispatch/"):
		return g.handleWorkflowDispatch(w, r, ip) // WFR-8 signed workflow-v1 task dispatch; GATEWAY_WORKFLOW_DISPATCH=on only
	case isAdminDataRoute(p):
		return g.handleAdminData(w, r, ip)
	case m == "POST" && p == "/v1/files":
		return g.files(w, r, ip)
	case m == "DELETE" && fileIDPathRe.MatchString(p):
		return g.files(w, r, ip)

	case m == "POST" && p == "/v1/workspaces":
		return g.handleWorkspaces(w, r, ip)
	case m == "GET" && p == "/v1/workspaces":
		return g.handleWorkspaces(w, r, ip)
	case m == "GET" && workspaceIDRe.MatchString(strings.TrimPrefix(p, "/v1/workspaces/")):
		return g.handleWorkspaces(w, r, ip)
	case m == "DELETE" && workspaceIDRe.MatchString(strings.TrimPrefix(p, "/v1/workspaces/")):
		return g.handleWorkspaces(w, r, ip)

	case m == "POST" && p == "/v1/runs":
		return g.runs(w, r, ip)
	case m == "POST" && p == "/v1/labs":
		return g.handleLabs(w, r, ip) // ADR-063 offline security labs (labs.go); 404 unless GATEWAY_OFFLINE_LAB=on
	case m == "POST" && p == "/v1/audits/plan":
		return g.handleAuditPlan(w, r, ip) // AUDIT-SEC-11 how to audit a project (audits.go); 404 unless GATEWAY_OFFLINE_LAB=on
	case m == "POST" && p == "/v1/nexus/sweep":
		return g.nexusSweep(w, r, ip) // ADR-038 E9a sweep jobs (nexus_sweep.go); 404 unless GATEWAY_NEXUS_SWEEP=on
	case m == "POST" && p == "/v1/nexus/council":
		return g.nexusCouncil(w, r, ip) // ADR-038 E9c councils (nexus_council.go); 404 unless GATEWAY_NEXUS_COUNCIL=on
	case m == "POST" && p == "/v1/nexus/swarm":
		return g.nexusSwarm(w, r, ip) // ADR-038 E10 signed swarm grants (nexus_swarm.go); 404 unless GATEWAY_NEXUS_SWARM=on
	case m == "POST" && p == "/v1/nexus/swarm/moe-plan":
		return g.nexusSwarmMoEPlan(w, r, ip) // ADR-038 E10 MoE expert slice planner (nexus_moe_slices.go); 404 unless GATEWAY_NEXUS_SWARM=on

	case m == "GET" && p == "/v1/status":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		return ok(w, g.Status())
	case m == "GET" && p == "/v1/admin/recommend":
		// Auto mode's "which model should this machine run?" answer (brainstorm 02 §4, 15):
		// a pure function of the catalog, the machine's usable memory and the licence policy.
		// It never loads, downloads or changes state; admin-only like every other admin route.
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		return g.handleRecommend(w, r, ip)
	case m == "POST" && p == "/v1/admin/scheduler/explain":
		// Dry run of a placement: every candidate's score breakdown and every excluded node
		// with the reason. Reserves nothing.
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		model, _ := b["model"].(string)
		// SECURITY: allow-list the model name like a chat request does (CWE-20).
		if !explainModelRe.MatchString(model) {
			return newErr(400, "invalid model", "invalid_request")
		}
		// Optional context_tokens explains a long-context request; same range as num_ctx (CWE-20).
		ctx := 0
		if v, has := b["context_tokens"]; has {
			f, isNum := v.(float64)
			if !isNum || f < 1 || f > maxNumCtx || f != math.Trunc(f) {
				return newErr(400, "context_tokens must be an integer from 1 to 131072", "invalid_request")
			}
			ctx = int(f)
		}
		// Optional "trust": explain the decision for a request that needs this level (default
		// public, so every node is shown; nodes below the level are listed with the reason).
		lvl := TrustPublic
		if v, has := b["trust"]; has && v != nil {
			str, _ := v.(string)
			var known bool
			if lvl, known = ParseTrust(str); !known {
				return newErr(400, "trust must be private, trusted or public", "invalid_request")
			}
		}
		// Optional "min_score" (NBS-45): explain the decision for a request with this minimum benchmark score.
		var req *Requirements
		if v, has := b["min_score"]; has {
			f, err := parseScoreFloor(v)
			if err != nil {
				return newErr(400, err.Error(), "invalid_request")
			}
			req = &Requirements{MinScore: f}
			if e := g.scoreRequirementOK(req); e != nil {
				return e
			}
		}
		need := ModelVRAMGB(model, g.Cfg.ModelVRAMGB)
		return ok(w, g.explainScores(g.Reg.ExplainKV(model, need, g.Reg.KVExtraGB(need, ctx), lvl), model, req))
	case m == "POST" && nodeTrustRe.MatchString(p):
		// Admin: set one node's trust level (trust.go). Applies to the next request.
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		return g.setNodeTrust(w, nodeTrustRe.FindStringSubmatch(p)[1], b, k.ID)
	case m == "GET" && p == "/v1/admin/models/catalog":
		// The operator's model allow-list and the provisioning in progress (models_catalog.go).
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		cat := g.Reg.catalog
		out := Map{"enabled": cat != nil, "auto_provision": g.Cfg.ModelAutoProvision, "models": cat.List(), "allowed_sources": []string{}}
		if cat != nil {
			out["allowed_sources"] = cat.Sources()
		}
		g.provisioner.mu.Lock()
		prov := []Map{}
		for peer, model := range g.provisioner.pending {
			prov = append(prov, Map{"peer_id": peer, "model": model})
		}
		g.provisioner.mu.Unlock()
		out["provisioning"] = prov
		return ok(w, out)
	case m == "POST" && p == "/v1/admin/nodes/state":
		// Operator override: drain (no new work), quarantine (no work), or ready (clear both).
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		name, _ := b["node"].(string)
		state, _ := b["state"].(string)
		// An attached (NEXUS / Go) node may be named by its peer_id instead (desktop redesign, 2026-12-08): the
		// gateway resolves it to the registry name it routes under. Exactly one of node and peer_id.
		if pid, has := b["peer_id"]; has {
			ps, _ := pid.(string)
			// SECURITY: strict 40-hex pattern before any lookup (CWE-20).
			if name != "" || !peerIDRe.MatchString(ps) {
				return newErr(400, "give either node or peer_id (40 lowercase hex characters)", "invalid_request")
			}
			if g.attach == nil {
				return newErr(404, "node not found", "not_found")
			}
			rn, known := g.attach.nameOfPeer(ps)
			if !known {
				return newErr(404, "node not found", "not_found")
			}
			name = rn
		}
		// SECURITY: closed set of states and the node-name allow-list (CWE-20).
		if !nameRe.MatchString(name) || (state != StateDraining && state != StateQuarantined && state != StateReady) {
			return newErr(400, "node must be a node name and state one of draining, quarantined, ready", "invalid_request")
		}
		found, serr := g.Reg.SetAdminState(name, state)
		if serr != nil {
			// SECURITY: fail closed; the change reached no replica (shared_sched.go, CWE-636).
			return sharedUnavailable(serr)
		}
		if !found {
			return newErr(404, "node not found", "not_found")
		}
		// NIST AU-2: operator state changes are security-relevant events. The name passed nameRe.
		log.Printf("gateway: admin set node %s to %s", name, state)
		return ok(w, Map{"node": name, "state": state})
	case m == "POST" && p == "/v1/admin/rebalance":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		return ok(w, Map{"moved": g.Reg.Rebalance()})
	case m == "POST" && p == "/v1/admin/keys":
		caller, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		for f := range b {
			// SECURITY: a field that this route does not know is refused, as PATCH does. Ignoring it would leave the
			// operator with a key that is wider than they asked for (CWE-636, CWE-915).
			if !keyCreateFields[f] && !capFieldNames[f] {
				return newErr(400, "unknown field "+safeField(f), "invalid_request")
			}
		}
		extra, xe := parseExtraCaps(b) // the request and project caps PATCH takes (caps.go)
		if xe != nil {
			return newErr(400, xe.Error(), "invalid_request")
		}
		var cap *int64
		var rps *float64
		if v, has := b["monthly_token_cap"]; has && v != nil {
			f, isNum := v.(float64)
			if !isNum || f < 0 || f != math.Trunc(f) {
				return newErr(400, "invalid cap or rps", "invalid_request")
			}
			c := int64(f)
			cap = &c
		}
		if v, has := b["rps"]; has && v != nil {
			f, isNum := v.(float64)
			if !isNum || f < 0 {
				return newErr(400, "invalid cap or rps", "invalid_request")
			}
			rps = &f
		}
		name, _ := b["name"].(string)
		role, _ := b["role"].(string)
		var models []string
		if v, has := b["models"]; has && v != nil {
			var okList bool
			// SECURITY: the allow-list is validated in KeyStore.Create (model_scope, CWE-20).
			if models, okList = strList(v, maxKeyModels); !okList {
				return newErr(400, "invalid models", "invalid_request")
			}
		}
		// min_trust (optional): the lowest node level the key's requests may use (trust.go).
		// SECURITY: only a string is accepted; CreateWithTrust allow-lists it (CWE-20).
		minTrust := ""
		if v, has := b["min_trust"]; has && v != nil {
			str, isStr := v.(string)
			if !isStr || str == "" {
				return newErr(400, "min_trust must be private, trusted or public", "invalid_request")
			}
			minTrust = str
		}
		licSet, keyLic, licE := parseKeyLicence(b)
		if licE != nil {
			return licE
		}
		var key *APIKey
		var secret string
		var err error
		if caller.Role == roleKeyIssuer {
			// Applied here, once per request (auth also runs in adminGuard before routing).
			if e := g.issuerLimit(caller); e != nil {
				return e
			}
			// SECURITY: an issuer may ask only for a user key; any other role is refused, not
			// downgraded, so a mistake is visible (CWE-269).
			if role != "" && role != "user" {
				return newErr(403, "a key_issuer key may only create user keys", "forbidden")
			}
			key, secret, err = g.Keys.CreateIssued(caller.ID, name, cap, rps, minTrust, models...)
		} else {
			key, secret, err = g.Keys.CreateWithTrust(name, role, cap, rps, minTrust, models...)
		}
		if err != nil {
			return newErr(400, err.Error(), "invalid_request")
		}
		if extra.any() {
			updated, cerr := g.Keys.SetExtraCaps(key.ID, extra)
			if cerr != nil {
				g.Keys.Delete(key.ID) // SECURITY: never leave a key behind without the caps it was asked with (CWE-636)
				return newErr(400, cerr.Error(), "invalid_request")
			}
			key = updated
		}
		if licSet && keyLic != nil {
			updated, lerr := g.Keys.SetKeyLicence(key.ID, keyLic)
			if lerr != nil {
				g.Keys.Delete(key.ID)
				return newErr(400, lerr.Error(), "invalid_request")
			}
			key = updated
		}
		out := g.Keys.Public(key)
		out["key"] = secret
		send(w, 201, out, nil)
		return nil
	case m == "GET" && p == "/v1/admin/keys":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		return ok(w, Map{"keys": g.Keys.List()})
	case m == "PATCH" && keyIDRe.MatchString(p):
		// Edit a user key's limits in place (desktop app redesign R2): monthly_token_cap (a whole number >= 0, or
		// null for the gateway default) and min_trust (private, trusted, public, or "" for the default). Fields that
		// are absent stay as they are. The key's id, secret and usage do not change.
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		for f := range b {
			// SECURITY: only these fields; a role or models change is refused, not ignored (CWE-915).
			if f != "monthly_token_cap" && f != "min_trust" && f != "licence" && !capFieldNames[f] {
				return newErr(400, "only monthly_token_cap, min_trust, licence and the request/project caps can be changed", "invalid_request")
			}
		}
		setCap, cap := false, (*int64)(nil)
		if v, has := b["monthly_token_cap"]; has {
			setCap = true
			if v != nil {
				f, isNum := v.(float64)
				if !isNum || f < 0 || f != math.Trunc(f) || f > 1e15 {
					return newErr(400, "monthly_token_cap must be a whole number from 0 up, or null", "invalid_request")
				}
				c := int64(f)
				cap = &c
			}
		}
		var minTrust *string
		if v, has := b["min_trust"]; has {
			str, isStr := v.(string)
			if !isStr {
				return newErr(400, "min_trust must be private, trusted, public or empty", "invalid_request")
			}
			minTrust = &str
		}
		extra, xe := parseExtraCaps(b) // opt-in request and project caps (caps.go, PRC-F-35)
		if xe != nil {
			return newErr(400, xe.Error(), "invalid_request")
		}
		licSet, keyLic, licE := parseKeyLicence(b)
		if licE != nil {
			return licE
		}
		if !setCap && minTrust == nil && !extra.any() && !licSet {
			return newErr(400, "nothing to change", "invalid_request")
		}
		keyID := keyIDRe.FindStringSubmatch(p)[1]
		var key *APIKey
		var err error
		if setCap || minTrust != nil {
			key, err = g.Keys.UpdateLimits(keyID, setCap, cap, minTrust)
		}
		if err == nil && extra.any() {
			key, err = g.Keys.SetExtraCaps(keyID, extra)
		}
		if err == nil && licSet {
			key, err = g.Keys.SetKeyLicence(keyID, keyLic)
		}
		switch {
		case errors.Is(err, errKeyNotFound):
			return newErr(404, "key not found", "not_found")
		case err != nil:
			return newErr(400, err.Error(), "invalid_request")
		}
		return ok(w, g.Keys.Public(key))
	case m == "DELETE" && keyIDRe.MatchString(p):
		caller, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		id := keyIDRe.FindStringSubmatch(p)[1]
		if caller.Role == roleKeyIssuer {
			if e := g.issuerLimit(caller); e != nil {
				return e
			}
		}
		if caller.Role == roleKeyIssuer && !g.issuedBy(caller, id) {
			// SECURITY: 404, the same answer as an unknown id, so an issuer cannot probe for other
			// keys (CWE-204); it may delete only user keys it created (CWE-639, NIST AC-3).
			return newErr(404, "key not found", "not_found")
		}
		if !g.Keys.Delete(id) {
			return newErr(404, "key not found", "not_found")
		}
		resp := Map{"deleted": true}
		if g.AttachmentStore != nil && g.projects != nil {
			// Deleting a key revokes access but keeps its data; show what is left so the
			// operator can transfer projects or purge it (DELETE /v1/admin/keys/{id}/data).
			resp["data_kept"] = g.keyDataSummary(id)
		}
		return ok(w, resp)
	case m == "GET" && p == "/v1/admin/orchestrator/slots":
		// ADR-039 M3b-M3d: the Dev-Orchestrator slot board (orchestrator_slots.go). SECURITY: admin key (NIST AC-3).
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if g.attach == nil || !g.attach.slotMode() {
			return newErr(404, "this gateway is not a Dev-Orchestrator with node attachment", "not_found")
		}
		return ok(w, g.attach.slotBoard())
	case m == "POST" && (p == "/v1/admin/orchestrator/slots/unblock" || p == "/v1/admin/orchestrator/slots/release"):
		// ADR-039 follow-up (orchestrator_blocks.go): lift a key block, or free a slot node's place.
		// SECURITY: full admin key only; scoped keys never reach a write (admin_scopes.go, NIST AC-3, AC-6).
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if g.attach == nil || !g.attach.slotMode() {
			return newErr(404, "this gateway is not a Dev-Orchestrator with node attachment", "not_found")
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		id, _ := b["peer_id"].(string)
		// SECURITY: the NODE-SPEC peer id shape only (CWE-20); it is then safe to log (CWE-117).
		if !peerIDRe.MatchString(id) {
			return newErr(400, "peer_id must be 40 lowercase hex characters", "invalid_request")
		}
		if p == "/v1/admin/orchestrator/slots/unblock" {
			if !g.attach.slotUnblock(id) {
				return newErr(404, "this key is not blocked", "not_found")
			}
			return ok(w, Map{"peer_id": id, "unblocked": true})
		}
		if !g.attach.slotRelease(id) {
			return newErr(404, "no slot node with this peer_id", "not_found")
		}
		return ok(w, Map{"peer_id": id, "released": true, "cooldown_s": int(orchCooldown / time.Second)})
	case m == "GET" && p == "/v1/admin/nodes/attached":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if g.attach == nil {
			return newErr(404, "node attachment is off", "not_found")
		}
		out := g.attach.adminNodes()
		// The operator's drain/quarantine override per routed node ("" = none; POST /v1/admin/nodes/state).
		for _, n := range out["nodes"].([]Map) {
			if st := g.Reg.AdminStateOf(n["node_name"].(string)); st != "" {
				n["admin_state"] = st
			}
		}
		return ok(w, out)
	case m == "POST" && p == "/v1/admin/nodes/approve":
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		if g.attach == nil {
			return newErr(404, "node attachment is off", "not_found")
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		out, e := g.attach.approve(b, k.ID)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "DELETE" && approvedPeerRe.MatchString(p):
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		if g.attach == nil {
			return newErr(404, "node attachment is off", "not_found")
		}
		out, e := g.attach.revoke(approvedPeerRe.FindStringSubmatch(p)[1], k.ID)
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "POST" && p == "/v1/admin/plans":
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		if g.plans == nil {
			return newErr(404, "plan signing is off", "not_found")
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		out, e := g.adminSignPlan(b, k.ID, requestID(r.Context()))
		if e != nil {
			return e
		}
		return ok(w, out)
	case m == "POST" && p == "/v1/admin/head-driver/plans":
		return g.adminHeadPlan(w, r, ip) // PRC-C-07: approve a signed plan for the distributed head (head_driver.go)
	case m == "POST" && p == nxmPlansRoute:
		// NR-21: a signed plan from the .nxm slices attached nodes advertise (nxm_plans.go; GATEWAY_NXM_PLANS).
		return g.adminAutoPlan(w, r, ip)
	case m == "GET" && p == "/v1/admin/plans/key":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if g.plans == nil {
			return newErr(404, "plan signing is off", "not_found")
		}
		return ok(w, g.plans.keyView())
	case m == "GET" && p == "/v1/admin/federation":
		// Federation link state, last capacity record and the federation key's usage.
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		if g.fed == nil {
			return newErr(404, "federation is off", "not_found")
		}
		return ok(w, g.fed.status())
	case m == "POST" && p == "/v1/admin/federation/leave":
		// SECURITY: admin only (adminGuard and auth); effective at once and kept across restarts
		// (NIST AC-2(3)).
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		if g.fed == nil {
			return newErr(404, "federation is off", "not_found")
		}
		out, e := g.fed.leave(k.ID)
		if e != nil {
			return e
		}
		return ok(w, out)
	case strings.HasPrefix(p, "/v1/admin/federation/hub") || strings.HasPrefix(p, "/v1/admin/federation/members") ||
		strings.HasPrefix(p, "/v1/admin/federation/tokens") || strings.HasPrefix(p, "/v1/admin/federation/clusters") ||
		p == "/v1/admin/federation/placement":
		// Federation hub administration (federation_hub.go). SECURITY: admin only (adminGuard
		// and auth, NIST AC-3); every change is audit-logged with the admin key id (AU-2).
		k, e := g.auth(ip, r, true)
		if e != nil {
			return e
		}
		if g.hub == nil {
			return newErr(404, "the federation hub is off", "not_found")
		}
		return g.hubAdmin(w, r, m, p, k.ID)
	case m == "GET" && p == "/v1/admin/usage":
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		rep := []Map{}
		for _, id := range g.Keys.IDs() {
			r := g.Keys.Report(id)
			if c := g.creditsView(id); c != nil {
				r["credits"] = c
			}
			rep = append(rep, r)
		}
		return ok(w, Map{"usage": rep})
	case m == "GET" && p == "/v1/usage":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e
		}
		r := g.Keys.Report(k.ID)
		g.nexusUsage(k.ID, r) // ADR-061 NI1: this key's NEXUS savings this month
		// SECURITY: a key sees only its own credits (CWE-359).
		if c := g.creditsView(k.ID); c != nil {
			r["credits"] = c
		}
		return ok(w, r)
	case m == "GET" && p == "/v1/toolkits/stats":
		// Tool-call counters since start (tool_stats.go): counts and timings only, admin keys only.
		if _, e := g.auth(ip, r, true); e != nil {
			return e
		}
		return g.toolStatsRoute(w)
	case m == "GET" && p == "/v1/toolkits":
		// The toolkit registry as the gateway sees it (ADR-019, tool_registry.go): static tool
		// names, access classes and argument schemas. Any API key may read it, like
		// /v1/peers/capabilities; it carries no node data and no secrets.
		if _, e := g.auth(ip, r, false); e != nil {
			return e
		}
		return g.listToolkits(w)
	case m == "GET" && p == "/v1/peers/capabilities":
		// Capability record v1 listing (docs/platform-roadmap.md section 3). Any API key may
		// read it: it shows what a request can ask for, like /v1/models. Peer ids, endpoints and
		// hardware stay admin-only (/v1/admin/nodes/attached).
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e
		}
		// SECURITY: a peer's sandbox record and probe state are shown only to a key that may
		// start runs (GATEWAY_EXEC), so the listing tells no one more than they can use (NIST AC-6).
		return ok(w, g.peerCapabilities(k, g.Cfg.Exec == "all" || (g.Cfg.Exec == "admin" && k.Role == "admin")))
	case m == "GET" && p == "/api/version":
		if _, e := g.auth(ip, r, false); e != nil {
			return e
		}
		return ok(w, Map{"version": "0.5.0-p2p-gateway-" + Version})
	case m == "GET" && jobIDRe.MatchString(p):
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e
		}
		id := jobIDRe.FindStringSubmatch(p)[1]
		g.mu.Lock()
		j := g.jobs[id]
		var pub Map
		owner := ""
		if j != nil {
			pub, owner = j.pub(), j.Owner
		}
		g.mu.Unlock()
		if j == nil && g.shared != nil {
			// Started on another replica: read the shared copy.
			var err error
			if owner, pub, err = g.shared.GetJob(id); err != nil {
				return sharedUnavailable(err)
			}
		}
		// SECURITY: owner check on every read; another key's job is reported as absent
		// so job IDs cannot be probed (OWASP API1 BOLA, CWE-639).
		if pub == nil || !(k.Role == "admin" || owner == k.ID) {
			return newErr(404, "job not found", "not_found")
		}
		if k.Role == "admin" && j != nil {
			// SECURITY: the scheduling explanation names nodes; admins only (CWE-200).
			g.mu.Lock()
			if j.Schedule != nil {
				pub["schedule"] = j.Schedule
			}
			g.mu.Unlock()
		}
		return ok(w, pub)
	case m == "POST" && (p == "/v1/chat/completions" || p == "/api/chat" || p == "/api/generate"):
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e
		}
		if e := g.enforce(k); e != nil {
			return e
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e
		}
		// Inline tool use (chat_tools.go): extract p2p.license first so requests sending only
		// `p2p.license` use normal chat/streaming routing rather than tool execution.
		p2pPol, le := extractP2PLicense(b)
		if le != nil {
			return le
		}
		if isLongText(b) { // p2p.mode "map_reduce" (long_text.go)
			return g.chatLongText(w, r, k, p, b, p2pPol)
		}
		if _, withTools := b["p2p"]; withTools {
			// SECURITY: tool runs do not carry requirements, so a minimum score must not be dropped unseen (CWE-636).
			if minScoreAsked(b) {
				return newErr(400, "requirements.min_score is not available for tool runs", "invalid_request")
			}
			// SECURITY: paid capacity is priced per chat job only; a paid agent run would be unpriced (NSR-33).
			if len(r.Header.Values(payHeaderOptIn)) > 0 {
				return newErr(400, "paid capacity is not available for tool runs yet", "invalid_request")
			}
			return g.chatWithTools(w, r, k, p, b, p2pPol)
		}
		var c *Canon
		if p == "/v1/chat/completions" {
			c, e = parseOpenAI(b)
		} else {
			c, e = parseOllama(b, p == "/api/generate")
		}
		if e != nil {
			return e
		}
		// SECURITY: strict, bounded schema (CWE-20); routing hint only, never a permission.
		if c.Requirements, e = ParseRequirements(b["requirements"]); e != nil {
			return e
		}
		if e := g.scoreRequirementOK(c.Requirements); e != nil { // NBS-45
			return e
		}
		// SECURITY: licence is an authorization constraint (CWE-863, NIST AC-3). Key ceiling,
		// headers, body `licence`, and `p2p.license` intersect narrow-only before node selection.
		if e := g.applyRequestLicence(r, k, b, p2pPol, c); e != nil {
			return e
		}
		if e := g.resolveAuto(r, k, c); e != nil { // model "auto" (client_selection.go)
			return e
		}
		// ADR-039 M9: only a boolean true counts; it is used only by a nexus combo with the relay on.
		c.nexusInject, _ = b["nexus_inject"].(bool)
		// NSR-33 paid jobs (pay_settle.go): only with "X-P2P-Pay: paid"; the free path is unchanged.
		handled, pe, afterPay := g.payGate(w, r, k, c)
		if handled {
			return pe
		}
		jobErr := newErr(500, "internal error", "internal") // what a panic leaves behind
		if afterPay != nil {
			// SECURITY: deferred, so that a paid job that panics is recorded as failed as well: without this it had no refund,
			// and its session stayed busy until a restart (CWE-755, NIST AU-10).
			defer func() { afterPay(jobErr) }()
		}
		jobErr = g.infer(w, r, k, c)
		return jobErr
	}
	return newErr(404, "not found", "not_found")
}

func strList(v any, max int) ([]string, bool) {
	l, ok := v.([]any)
	if !ok || len(l) > max {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, ok := x.(string)
		if !ok || len(s) >= 200 {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// peerCapabilities lists the online, routable nodes with their capability record v1.
// Nodes without a record are listed with "platform": null so clients can see they exist. With
// withSandbox, each entry also has "sandbox": the runner's record and its toolchain probe state
// (probe.go), or null when the node has no runner.
//
// Security: the same node and model rules as the model lists (api_models.go catalog), so
// this listing never shows what routing would refuse. Offline, quarantined and drained
// nodes are left out (scheduler.go inServiceLocked; NIST SI-17), and under
// GATEWAY_MODEL_CATALOG_FILE a node lists only catalog models it holds with the pinned
// digest (models_catalog.go catalogReasonLocked; CWE-345, ADR-005). A key limited to some
// models sees only those, as in GET /v1/models (MayUse; CWE-639, CWE-204).
//
// With GATEWAY_PEER_PICK on, a peer that this key may pick also has "peer_id" for X-P2P-Peer (client_selection.go).
func (g *Gateway) peerCapabilities(k *APIKey, withSandbox bool) Map {
	pickMode, need := g.Cfg.Fabric.peerPick(), g.Keys.TrustOf(k) // TrustOf locks the key store: before Reg.mu
	var sandboxes map[string]Map
	if withSandbox && g.attach != nil {
		sandboxes = g.attach.sandboxListings() // taken before Reg.mu: the two locks are never held together
	}
	data := []Map{}
	g.Reg.View(func(v RegView) { // ADR-051 R-1: one locked, consistent read
		for _, n := range v.Nodes() {
			// SECURITY: scheduler node state, not the old "fewer than three failures" rule,
			// which no longer quarantines a node.
			if !v.InService(n) {
				continue
			}
			models := []string{}
			for _, m := range n.Models {
				// SECURITY: under the catalog, unlisted models and other digests are not offered;
				// a model-limited key sees only the models it may use.
				if k.MayUse(m) && v.CatalogReason(n, m) == "" {
					models = append(models, m)
				}
			}
			var plat any
			if n.Platform != nil {
				plat = n.Platform
			}
			entry := Map{"name": n.Name, "kind": n.Kind, "cluster": n.Cluster, "models": models, "platform": plat}
			// SECURITY: no id for a peer that routing would refuse to this key (CWE-200).
			if peerPickable(n, pickMode) && n.Trust().Meets(need) {
				entry["peer_id"] = publicPeerID(n)
			}
			if withSandbox {
				var sb any
				if l := sandboxes[n.Name]; l != nil {
					sb = l
				}
				entry["sandbox"] = sb
			}
			data = append(data, entry)
		}
	})
	sort.Slice(data, func(i, j int) bool { return data[i]["name"].(string) < data[j]["name"].(string) })
	return Map{"object": "list", "capabilities_version": platformVersion, "data": data}
}

// Status is the admin status document.
func (g *Gateway) Status() Map {
	nodes := []Map{}
	g.Reg.View(func(v RegView) { // ADR-051 R-1: one locked, consistent read
		for _, n := range v.Nodes() {
			// ram_gb and cpu_cores are the values routing uses: for an attached node under approval
			// (node_approval.go) they are already capped at the approved limits.
			e := Map{"id": n.ID, "name": n.Name, "kind": n.Kind, "cluster": n.Cluster, "trust": n.Trust().String(), "vram_gb": n.VRAMGB,
				"ram_gb": n.RAMGB, "cpu_cores": n.CPUCores, "online": v.Online(n), "inflight": n.Inflight, "last_seen_s": math.Round((MonoClock()-n.LastSeen)*10) / 10, "models": nonNil(n.Models)}
			if len(n.StageEngines) > 0 {
				e["stage_engines"] = n.StageEngines // ADR-038 E5 (sharded_pipelines.go)
			}
			if n.ModelEngine != "" {
				e["model_engine"] = n.ModelEngine // ADR-038 E1 (node_model_engine.go)
				if n.NexusVersion != "" {
					e["nexus_version"] = n.NexusVersion
				}
				if len(n.NexusParity) > 0 {
					e["nexus_parity_models"] = n.NexusParity // ADR-038 E3, confirmed by the gateway's list (nexus_parity.go)
				}
				if len(n.NexusFeatures) > 0 {
					e["nexus_features"] = n.NexusFeatures // ADR-054 C3, allow-listed (node_model_engine.go)
				}
			}
			// engine lanes, pool and automatic cluster (engine_lanes.go, autocluster.go)
			e["engine_lanes"], e["engine_pool"] = laneKinds(n.lanesOrLegacy()), n.EnginePool()
			if n.Shard != "" {
				e["shard"] = n.Shard
			}
			// state, per-device reserved/free memory, resident models, measured speed (scheduler.go)
			for k, v := range v.SchedStatus(n) {
				e[k] = v
			}
			nodes = append(nodes, e)
		}
	})
	c := g.Cfg
	return Map{
		"gateway": Map{"version": Version, "routing_mode": c.RoutingMode, "uptime_s": int(time.Since(g.started).Seconds()),
			"node_trust": c.nodeTrustLevel().String(), "default_min_trust": c.defaultMinTrustLevel().String(),
			"build": buildInfo}, // release info for operators (admin_ui.go readBuildInfo)
		"clusters":    g.Reg.TiersStatus(),
		"distributed": g.Reg.DistributedStatus(),
		"shards":      g.Reg.ShardsStatus(), // automatic clusters; null when GATEWAY_AUTO_CLUSTERS=off
		"nodes":       nodes,
		"limits": Map{"max_body_bytes": c.MaxBodyBytes, "max_output_tokens": c.MaxOutputTokens, "key_rate_rps": c.KeyRateRPS, "ip_rate_rps": c.IPRateRPS,
			"default_monthly_tokens": c.DefaultMonthlyTokens, "max_concurrent_per_key": c.MaxConcurrentPerKey},
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func num(m Map, k string, d float64) (float64, bool) {
	v, has := m[k]
	if !has || v == nil {
		return d, true
	}
	f, ok := v.(float64)
	return f, ok && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func (g *Gateway) nodeRegister(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.Cfg.EnrollToken == "" || !SafeEqual(bearer(r), g.Cfg.EnrollToken) {
		g.nodeFails.Failure(ip)
		return newErr(401, "invalid enrollment token", "unauthenticated")
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	name, _ := b["name"].(string)
	kind := "gpu"
	if v, has := b["kind"]; has {
		kind, _ = v.(string)
	}
	if !nameRe.MatchString(name) || (kind != "gpu" && kind != "cpu" && kind != "distributed") {
		return newErr(400, "invalid name or kind", "invalid_request")
	}
	vram, o1 := num(b, "vram_gb", 0)
	ram, o2 := num(b, "ram_gb", 0)
	cores, o3 := num(b, "cpu_cores", 0)
	if !o1 || !o2 || !o3 || vram < 0 || vram > 4096 || ram < 0 || ram > 65536 || cores < 0 || cores > 4096 {
		return newErr(400, "hardware values out of range", "invalid_request")
	}
	models := []string{}
	if v, has := b["models"]; has && v != nil {
		var ok2 bool
		if models, ok2 = strList(v, 256); !ok2 {
			return newErr(400, "invalid models", "invalid_request")
		}
	}
	ep, _ := b["endpoint"].(string)
	if ep == "" {
		return newErr(400, "endpoint required", "invalid_request")
	}
	// SECURITY: the text of the address; where it leads is checked again on every connection (node_dial.go, CWE-918).
	ep, msg := g.nodeRule.check(ep)
	if msg != "" {
		return newErr(400, msg, "invalid_request")
	}
	// PRC-B-54: version negotiation (node_enrol.go); a node that sends no range is v1.
	proto, perr := negotiateNodeProtocol(b)
	if perr != nil {
		return perr
	}
	// PRC-B-52: the node's own limits; bounded, and only ever narrow what the scheduler sends (node_enrol.go).
	jobs, rate, okL := nodeOwnLimits(b)
	if !okL {
		return newErr(400, "invalid max_concurrent_jobs or rate_limit_per_min", "invalid_request")
	}
	gz, _ := b["accepts_gzip"].(bool)
	ml, mlErr := parseNodeModelLicences(b["model_licences"])
	if mlErr != nil {
		return newErr(400, mlErr.Error(), "invalid_request")
	}
	n := &Node{Name: name, JobLimit: jobs, RatePerMin: rate, Kind: kind, VRAMGB: vram, RAMGB: ram, CPUCores: int(cores), Endpoint: ep, Models: models, AcceptsGzip: gz, ModelLicences: ml}
	if v, has := b["stage_engines"]; has && v != nil {
		// ADR-038 E5: split-session engines of a head node. SECURITY: distributed nodes only, closed allow-list,
		// at most two entries (CWE-20); a claim that only narrows or orders configured pipeline heads.
		se, ok := parseStageEngines(v)
		if !ok || kind != "distributed" {
			return newErr(400, "invalid stage_engines (distributed nodes only; cpp and/or nexus)", "invalid_request")
		}
		n.StageEngines = se
	}
	// SECURITY: the level comes from GATEWAY_NODE_TRUST only; a "trust" field in the body is
	// never read (CWE-807, CWE-639). Registering again under the same name replaces the node,
	// so an admin's earlier change does not carry over to the new registration.
	// With approval on, the level is the one the operator approved this name and address with.
	lvl, aerr := g.admitHTTP(name, ep)
	if aerr != nil {
		return aerr
	}
	n.SetTrust(lvl)
	token, err := g.Reg.Register(n)
	if errors.Is(err, ErrRegistryFull) {
		e := newErr(503, "node registry is full", "registry_full")
		e.retry = 60
		return e
	}
	if err != nil {
		return sharedUnavailable(err)
	}
	out := g.noteHTTPRegistration(n) // state and approval_id while the server waits for approval
	out["node_id"], out["node_token"], out["protocol_version"], out["cluster"] = n.ID, token, proto, n.Cluster
	out["heartbeat_interval_sec"] = int(math.Max(1, math.Floor(g.Cfg.HeartbeatTimeoutSec/3)))
	send(w, 201, out, nil)
	return nil
}

// ---------------------------------------------------------------- canonical requests

// Canon is the API-neutral chat request.
type Canon struct {
	Model        string
	Messages     []Map
	Tools        []Map
	Stream       bool
	Options      Map
	API          string // openai | ollama | generate
	IncludeUsage bool
	Attachments  []string
	WorkspaceID  string
	SessionID    string
	Files        []Map
	// Format is an optional JSON Schema for the answer (Ollama structured outputs). Set by the gateway (the repair
	// step of agent runs, agent_repair.go) or, since PRV-23b (2026-12-07), from an OpenAI request's response_format
	// after parseResponseFormat bounded it (object root, at most 16 KiB and 8 levels, the node's own limits; CWE-20,
	// CWE-400). It only constrains the answer's shape; it grants nothing.
	Format Map
	// Think (PRV-23b) asks a thinking model to show or skip its reasoning; nil = the backend's default.
	Think *bool
	// Requirements limits routing to peers whose capability record v1 meets it
	// (platform_caps.go); nil when the request has none.
	Requirements *Requirements
	// scoreWhy counts why nodes failed a minimum score in the last plan (bench_hosts.go), for the refusal text.
	scoreWhy map[string]int
	// Licence, when set, limits routing to models whose declared licence meets this request's
	// requirement (internal/licence.go). The gateway sets it after resolving the effective
	// requirement from gateway policy, the owner's ceiling and the request; a client's body
	// never reaches it (page 12 §3.2: strict keys, studio UI only). nil = no licence filter.
	Licence *licence.Requirement
	// LicenceAccepted is the accepted-set side of the decision (licences the person agreed to,
	// plus per-request unknown handling). Required when Licence is set.
	LicenceAccepted licence.Accepted
	// LicencePoolExclude (LIC-10) is the list of optional runtime manifest units the licence filter left out
	// for this request; set only when GATEWAY_LICENCE_POOLS is on and the node promised licence_pool_v1.
	LicencePoolExclude []string
	// LicenceOutcome is the refusal text recorded when no node survived the licence filter
	// (empty when a model was chosen or no licence filter was applied). It is why-line text
	// from internal/licence.go, never prompt text and never node names.
	LicenceOutcome string
	// LicenceForbidNC and LicenceConflictEmpty enforce commercial-use conflicts and empty
	// narrow-only intersections as 403 licence_conflict (ADR-056 P2).
	LicenceForbidNC      bool
	LicenceConflictEmpty bool
	// routeFilter and onUsage are set only by routing_combos.go (ADR-039 M9) for one try of a combo: routeFilter
	// narrows the planned nodes to the combo's pool and tiers, onUsage counts tokens against its budget. SECURITY:
	// gateway-built, never read from a client body; the filter can only drop or reorder nodes (NIST AC-4).
	routeFilter func([]*Node) []*Node
	// rtHints caches the request's runtime routing hints (runtime_routing.go routeHintsFor): prefix hashes are
	// computed once per request even when plan runs again after a node fault.
	rtHints *routeHints
	onUsage func(prompt, completion int)
	// nexusInject is the client's "nexus_inject": true; it does nothing unless a combo of the nexus setup with
	// inject_relay on takes the request (routing_combos.go). injectSID is the gateway's relay session for one try
	// (routing_inject.go); gateway-built only, sent to the node inside the signed command.
	nexusInject bool
	injectSID   string
	// payAttest is the NSR-33b attestation nonce of a paid job (pay_served.go), "" for free jobs. Gateway-built.
	payAttest string
	// paidMicro is what this request was charged in micro-USD (price plus fee), 0 for a free one. Set by the payment
	// gates (pay_settle.go, pay_session.go) and only shown to the client (servedInfo). Gateway-built.
	paidMicro uint64
}

func toMaps(v any) []Map {
	out := []Map{}
	l, _ := v.([]any)
	for _, x := range l {
		if m, ok := x.(Map); ok {
			out = append(out, m)
		}
	}
	return out
}

func collectFileIDs(c any) ([]string, *apiErr) {
	ids := []string{}
	switch v := c.(type) {
	case nil:
	case string:
	case []any:
		for _, p := range v {
			if pm, ok := p.(Map); ok && (pm["type"] == "file" || pm["type"] == "input_file") {
				id := strings.TrimSpace(fmt.Sprint(pm["file_id"]))
				if id != "" {
					ids = append(ids, id)
				}
			}
		}
	default:
		return nil, newErr(400, "unsupported message content", "invalid_request")
	}
	return ids, nil
}

func textAndFileIDs(c any) (string, []string, *apiErr) {
	fileIDs, e := collectFileIDs(c)
	if e != nil {
		return "", nil, e
	}
	switch v := c.(type) {
	case nil:
		return "", fileIDs, nil
	case string:
		return v, fileIDs, nil
	case []any:
		var sb strings.Builder
		for _, p := range v {
			if pm, ok := p.(Map); ok && pm["type"] == "text" {
				s, _ := pm["text"].(string)
				sb.WriteString(s)
			}
		}
		return sb.String(), fileIDs, nil
	}
	return "", nil, newErr(400, "message content must be a string", "invalid_request")
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func textOf(c any) (string, *apiErr) {
	switch v := c.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case []any:
		var sb strings.Builder
		for _, p := range v {
			if pm, ok := p.(Map); ok && pm["type"] == "text" {
				s, _ := pm["text"].(string)
				sb.WriteString(s)
			}
		}
		return sb.String(), nil
	}
	return "", newErr(400, "message content must be a string", "invalid_request")
}

func parseArgs(v any) (any, *apiErr) {
	if v == nil {
		return Map{}, nil
	}
	if s, ok := v.(string); ok {
		if strings.TrimSpace(s) == "" {
			return Map{}, nil
		}
		var out any
		if json.Unmarshal([]byte(s), &out) != nil {
			return nil, newErr(400, "tool call arguments must be JSON", "invalid_request")
		}
		return out, nil
	}
	return v, nil
}

func parseOpenAI(b Map) (*Canon, *apiErr) {
	model, _ := b["model"].(string)
	if model == "" || len(model) > 200 {
		return nil, newErr(400, "model is required", "invalid_request")
	}
	raw, isList := b["messages"].([]any)
	if !isList {
		return nil, newErr(400, "messages must be a list", "invalid_request")
	}
	idToName := map[string]string{}
	msgs := []any{}
	requestAttachments, _ := strList(b["attachments"], 16)
	attachments := append([]string{}, requestAttachments...)
	for _, x := range raw {
		m, ok := x.(Map)
		if !ok {
			return nil, newErr(400, "invalid message", "invalid_request")
		}
		txt, fileAttachments, e := textAndFileIDs(m["content"])
		if e != nil {
			return nil, e
		}
		attachments = append(attachments, fileAttachments...)
		out := Map{"role": m["role"], "content": txt}
		calls := []any{}
		for _, cx := range toMaps(m["tool_calls"]) {
			fn, _ := cx["function"].(Map)
			args, e := parseArgs(fn["arguments"])
			if e != nil {
				return nil, e
			}
			nm, _ := fn["name"].(string)
			if id, _ := cx["id"].(string); id != "" {
				idToName[id] = nm
			}
			calls = append(calls, Map{"function": Map{"name": nm, "arguments": args}})
		}
		if len(calls) > 0 {
			out["tool_calls"] = calls
		}
		if m["role"] == "tool" {
			name, _ := m["name"].(string)
			if name == "" {
				id, _ := m["tool_call_id"].(string)
				name = idToName[id]
			}
			out["tool_name"] = name
		}
		msgs = append(msgs, out)
	}
	if s := ValidateMessages(msgs); s != "" {
		return nil, newErr(400, s, "invalid_request")
	}
	if s := ValidateTools(b["tools"]); s != "" {
		return nil, newErr(400, s, "invalid_request")
	}
	// SECURITY: generation options are type- and range-checked (checkOptions, options.go) and the
	// output length is capped in infer (capOutput); invalid values get 400 (CWE-20, CWE-770).
	opts := Map{}
	for _, f := range []string{"temperature", "top_p", "seed"} {
		if v, has := b[f]; has && v != nil {
			opts[f] = v
		}
	}
	mt := b["max_tokens"]
	if mt == nil {
		mt = b["max_completion_tokens"]
	}
	if mt != nil {
		if f, isNum := isInt(mt); !isNum || f < 1 {
			return nil, newErr(400, "max_tokens must be a positive integer", "invalid_request")
		}
		opts["num_predict"] = mt
	}
	if st, has := b["stop"]; has && st != nil {
		if l, isList := st.([]any); isList && len(l) > 4 { // OpenAI's own limit
			return nil, newErr(400, "invalid stop", "invalid_request")
		}
		opts["stop"] = st
	}
	if s := checkOptions(opts); s != "" {
		return nil, newErr(400, s, "invalid_request")
	}
	c := &Canon{Model: model, Messages: toMaps(msgs), Tools: toMaps(b["tools"]), Attachments: dedupStrings(attachments), WorkspaceID: str(b, "workspace_id"), SessionID: str(b, "session_id"), Options: opts, API: "openai"}
	// PRV-23b: structured output and Think, both strictly checked (response_format.go).
	var fe *apiErr
	if c.Format, fe = parseResponseFormat(b["response_format"]); fe != nil {
		return nil, fe
	}
	if c.Think, fe = parseThink(b["think"], b["reasoning_effort"]); fe != nil {
		return nil, fe
	}
	c.Stream, _ = b["stream"].(bool)
	if so, ok := b["stream_options"].(Map); ok {
		c.IncludeUsage, _ = so["include_usage"].(bool)
	}
	return c, nil
}

func parseOllama(b Map, generate bool) (*Canon, *apiErr) {
	model, _ := b["model"].(string)
	if model == "" || len(model) > 200 {
		return nil, newErr(400, "model is required", "invalid_request")
	}
	var msgs []Map
	attachments, _ := strList(b["attachments"], 16)
	if generate {
		prompt, ok := b["prompt"].(string)
		if !ok {
			return nil, newErr(400, "prompt is required", "invalid_request")
		}
		if sys, ok := b["system"].(string); ok {
			msgs = append(msgs, Map{"role": "system", "content": sys})
		}
		msgs = append(msgs, Map{"role": "user", "content": prompt})
	} else {
		if s := ValidateMessages(b["messages"]); s != "" {
			return nil, newErr(400, s, "invalid_request")
		}
		msgs = toMaps(b["messages"])
		for _, m := range msgs {
			_, ids, _ := textAndFileIDs(m["content"])
			attachments = append(attachments, ids...)
			for _, c := range toMaps(m["tool_calls"]) {
				if fn, ok := c["function"].(Map); ok {
					a, e := parseArgs(fn["arguments"])
					if e != nil {
						return nil, e
					}
					fn["arguments"] = a
				}
			}
		}
	}
	if s := ValidateTools(b["tools"]); s != "" {
		return nil, newErr(400, s, "invalid_request")
	}
	opts := Map{}
	if o, ok := b["options"].(Map); ok {
		// SECURITY: only allow-listed option keys are copied, then type- and range-checked
		// (options.go); the output length is capped in infer (CWE-20, CWE-770).
		for _, k := range optionKeys {
			if v, has := o[k]; has {
				opts[k] = v
			}
		}
	}
	if s := checkOptions(opts); s != "" {
		return nil, newErr(400, s, "invalid_request")
	}
	c := &Canon{Model: model, Messages: msgs, Tools: toMaps(b["tools"]), Attachments: dedupStrings(attachments), WorkspaceID: str(b, "workspace_id"), SessionID: str(b, "session_id"), Options: opts, API: "ollama", Stream: true}
	// PRV-23b: Ollama's own "think" switch (a boolean only).
	var te *apiErr
	if c.Think, te = parseThink(b["think"], nil); te != nil {
		return nil, te
	}
	if generate {
		c.API = "generate"
	}
	if s, ok := b["stream"].(bool); ok {
		c.Stream = s
	}
	return c, nil
}

func (c *Canon) nodeBody(msgs []Map, stream bool, tools []Map, opts Map) Map {
	b := Map{"model": c.Model, "messages": msgs, "stream": stream, "options": opts}
	if len(c.Files) > 0 {
		b["files"] = c.Files
	}
	if c.WorkspaceID != "" {
		b["workspace_id"] = c.WorkspaceID
	}
	if len(tools) > 0 {
		b["tools"] = tools
	}
	if len(c.Format) > 0 {
		b["format"] = c.Format
	}
	if c.Think != nil {
		b["think"] = *c.Think
	}
	if c.payAttest != "" {
		// NSR-33b: gateway-built nonce (never from the client); only in-process attached nodes receive it.
		b[payAttestBodyKey] = c.payAttest
	}
	if c.injectSID != "" {
		// ADR-039 M9: gateway-built relay session (routing_inject.go); only inject-capable attached nodes get it.
		b["nexus_inject"], b["p2p_inject_sid"] = true, c.injectSID
	}
	if len(c.LicencePoolExclude) > 0 {
		// SECURITY (LIC-10): gateway-built, never copied from the client; only licence_pool_v1 nodes pass
		// the licence filter when this is set, so every node that receives it promised to honour it.
		b["licence_pool"] = Map{"exclude": append([]string(nil), c.LicencePoolExclude...)}
	}
	return b
}

func toOpenAICalls(calls []Map) []Map {
	out := []Map{}
	for i, c := range calls {
		fn, _ := c["function"].(Map)
		args, _ := json.Marshal(fn["arguments"])
		if fn["arguments"] == nil {
			args = []byte("{}")
		}
		out = append(out, Map{"index": i, "id": "call_" + randHex(6), "type": "function", "function": Map{"name": fn["name"], "arguments": string(args)}})
	}
	return out
}

func msgText(msgs []Map) string {
	parts := make([]string, 0, len(msgs))
	for _, m := range msgs {
		parts = append(parts, contentOf(m))
	}
	return strings.Join(parts, " ")
}

func iround(f float64) int { return int(math.Round(f)) }

func asInt(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return 0
}

// ---------------------------------------------------------------- routing

// meetsAll keeps the nodes of ns whose platform record meets req (all of them when req is nil).
func meetsAll(ns []*Node, req *Requirements) []*Node {
	if req == nil {
		return ns
	}
	out := ns[:0:0]
	for _, n := range ns {
		if req.Meets(n.Platform) {
			out = append(out, n)
		}
	}
	return out
}

// plan picks the final nodes (in failover order) and, in tiered mode, the lower-tier draft
// nodes for one request that needs trust.
//
// SECURITY: every list is built from Registry.Candidates / Distributed with the required level,
// so the drafts, every failover target and the distributed cluster are all at or above it
// (NIST AC-4). The caller fails closed when the result is empty (no lower-level fallback).
// A Canon with c.Licence set additionally excludes nodes whose declared model licence
// does not meet the requirement (internal/licence.go Evaluate); the exclusion is recorded
// per node in the registry's catalogue so the admin's Explain view shows the reason.
func (g *Gateway) plan(c *Canon, mode, clusterHdr string, trust Trust) (finals, pre []*Node) {
	need := ModelVRAMGB(c.Model, g.Cfg.ModelVRAMGB)
	// SECURITY: a request for a long context needs room for its KV cache too, so planning
	// skips nodes it would overcommit (CWE-400, CWE-770; scheduler.go KVExtraGB).
	kv := g.Reg.KVExtraGB(need, contextTokens(c.Options))
	// Requirements filter before tier planning, so every stage of a tiered request (pre and
	// final) runs on a peer that meets them.
	// ADR-048 / 049 / 050 (runtime_routing.go): opt-in hints only reorder; nil when every switch is off.
	cands := g.eligible(g.Reg.CandidatesHint(c.Model, need, kv, trust, g.routeHintsFor(c)), c)
	// Licence filter: when the gateway resolved a requirement for this request, keep only
	// nodes whose declared model licence meets it (page 12 §3.2, internal/licence.go
	// Evaluate). The decision is per model, not per node, so the filter is idempotent.
	// The refusal text is recorded on c.LicenceOutcome for the 503 path below.
	if c.Licence != nil {
		kept, refused := g.licenceFilterLocked(c, cands)
		cands = kept
		if len(cands) == 0 {
			c.LicenceOutcome = refused
			if c.LicenceOutcome != "" {
				return nil, nil // no node meets the licence requirement: fail closed, no lower-level fallback
			}
		} else {
			c.LicenceOutcome = ""
		}
	} else {
		if r := g.licenceServingReason(c.Model); r != "" {
			// ADR-056 L0 for requests without a licence constraint: a no-host model is never served on a shared network.
			c.LicenceOutcome = r
			return nil, nil
		}
		kept, refused := g.licenceFilterLocked(c, cands)
		cands = kept
		if len(cands) == 0 && refused != "" {
			c.LicenceOutcome = refused
			return nil, nil
		}
	}
	if len(c.Tools) > 0 {
		// SECURITY: a request with tools goes to a NEXUS Engine node only when its proxy declared tool-calls-out, so
		// tool calls always come back here and run under the gateway's approvals (ADR-054 C3, NIST AC-4, OWASP LLM06).
		cands = toolSafeNodes(cands)
	}
	if !fedPlain(c) {
		// Federation members take plain chat only: tools, files and workspaces stay on this
		// network's own nodes (federation_hub.go, NIST AC-4).
		cands = withoutMembers(cands)
	}
	useDist := clusterHdr == "distributed" || g.pipelineFor(c.Model) != nil
	for _, m := range g.Cfg.DistributedModels {
		useDist = useDist || m == c.Model
	}
	if !useDist && len(cands) == 0 && len(g.eligible(g.Reg.Distributed(c.Model, trust), c)) > 0 {
		useDist = true
	}
	if useDist {
		// A split model goes only to its pipeline's head node (sharded_pipelines.go).
		dist := g.eligible(g.Reg.Distributed(c.Model, trust), c)
		if c.Licence != nil {
			kept, refused := g.licenceFilterLocked(c, dist)
			if len(kept) == 0 {
				c.LicenceOutcome = refused
			}
			dist = kept
		} else {
			kept, refused := g.licenceFilterLocked(c, dist)
			if len(kept) == 0 && refused != "" {
				c.LicenceOutcome = refused
			}
			dist = kept
		}
		return g.pipelineHeads(c.Model, dist), nil
	}
	finals = cands
	if mode == "tiered" && len(cands) > 0 {
		order := g.Reg.TierIndex()
		top := 0
		for _, n := range cands {
			if order[n.Cluster] > top {
				top = order[n.Cluster]
			}
		}
		seen := map[string]bool{}
		for _, n := range cands {
			if order[n.Cluster] < top && !seen[n.Cluster] {
				seen[n.Cluster] = true
				pre = append(pre, n)
			}
		}
		finals = append([]*Node{}, cands...)
		sortNodes(finals, order)
	}
	return
}

// sortNodes puts the highest tier first (tiered mode's final stage). The sort is stable, so
// inside a tier the scheduler's score order (scheduler.go) is kept.
func sortNodes(ns []*Node, order map[string]int) {
	sort.SliceStable(ns, func(i, j int) bool { return order[ns[i].Cluster] > order[ns[j].Cluster] })
}

// licenceFilterLocked keeps the nodes of ns whose declared licence for c.Model meets c.Licence
// (internal/licence.go Evaluate). Returns the kept nodes and the strongest refusal reason when
// nothing was kept. The decision is per model (catalogue-declared), not per node, so the filter
// is idempotent; it runs per node so the call shape fits plan()'s candidate list.
// SECURITY: a model that declares no licence resolves to "unknown", which is routed per the
// requirement's unknown/on_unresolved policy, never defaulted to a permissive id (CWE-863).
func (g *Gateway) licenceFilterLocked(c *Canon, ns []*Node) ([]*Node, string) {
	kept := ns[:0:0]
	var strongest string
	for _, n := range ns {
		// SECURITY: one decision per node. The catalogue declaration and the request's
		// requirement do not change between the two passes in plan(), so the outcome is
		// stable; recording it once keeps the filter's refusal text the strongest, not an
		// arbitrary one (CWE-670 / audit consistency).
		reason := g.licenceReasonLocked(c, n)
		if reason == "" {
			kept = append(kept, n)
		} else if strongest == "" || rankLicenceReason(reason) > rankLicenceReason(strongest) {
			strongest = reason
		}
	}
	if len(kept) > 0 {
		strongest = ""
	}
	return kept, strongest
}

// licenceReasonLocked says why n may not serve c.Model under c.Licence ("" = it may).
// The catalogue entry is the source of the model's declared licence; a missing or empty
// declaration means "unknown". SECURITY: unknown is never defaulted to permissive (CWE-863).
func (g *Gateway) licenceReasonLocked(c *Canon, n *Node) string {
	if c.Licence == nil {
		if r := g.licenceServingReason(c.Model); r != "" {
			return r // ADR-056 L0 only (licence_facts.go)
		}
		return g.licenceNodeServingReason(c.Model, n)
	}
	// ADR-056 P1: catalogue first, then the reviewed facts file (licence_facts.go); the manifest is catalogue-only.
	declared := g.declaredLicence(c.Model)
	if c.LicenceConflictEmpty {
		return "node's model licence conflicts with the request's requirements"
	}
	var manifest []licence.ManifestUnit
	if m, ok := g.Reg.catalog.Lookup(c.Model); ok {
		manifest = m.Manifest
	}
	// LIC-7b: with no catalogue licence, an operator-trusted node's attestation bound to the pinned digest may fill
	// it (licence_attest.go). None on record yet: start a bounded collection and decide this request as unknown.
	// SECURITY: a catalogue declaration always wins; unknown stays fail closed (CWE-863, CWE-345).
	if declared == "" {
		if declared = g.attestedLicence(c.Model); declared == "" {
			g.startLicenceAttestation(c.Model)
		}
	}
	if c.LicenceForbidNC && (hasNonCommercialFlag(declared) || hasNonCommercialFlag(nodeModelAdvert(n, c.Model))) {
		return "node's model licence conflicts with the request's requirements"
	}
	// D31: evaluate the base model AND every runtime manifest unit as a
	// conjunction. The manifest is catalogue/operator metadata bound to the
	// model entry (not node-supplied /api/show, CWE-863). Empty manifest keeps
	// pre-D31 model-only behaviour. A manifest that cannot be read or is
	// malformed (unknown unit ids, oversized) fails closed rather than
	// silently dropping units (CWE-20/CWE-863).
	// LIC-10: optional units may be left out only on a node that promised to load without them.
	allowPartial := g.Cfg.LicencePools && n.LicencePools
	// ADR-056 L0: the gateway, not the request, says whether this is a shared network (no request field reaches it).
	req := *c.Licence
	req.SharedNetwork = g.Cfg.LicenceFacts.SharedNetwork
	d, refused := evalWithNodeAdvert(c.Model, declared, nodeModelAdvert(n, c.Model), manifest, req, c.LicenceAccepted, allowPartial)
	if !refused && d.Outcome == licence.Routed && len(d.ExcludedUnits) > 0 {
		// The list depends only on the catalogue and the request, so every pool node gets the same one.
		c.LicencePoolExclude = d.ExcludedUnits
	}
	// SECURITY (D31, page 12 section 2.5 / CWE-269 / NIST AC-6): when the base model
	// or any manifest unit is not acceptable, refuse with no lower-tier fallback.
	// The pool-denied reason names the failing unit (scrubbed/bounded, CWE-532).
	if refused {
		if d.Outcome == licence.LicencePoolDenied && d.Reason != "" {
			return d.Reason
		}
		// fall through to stable outcome mapping below
	}
	switch d.Outcome {
	case licence.Routed:
		return ""
	case licence.OutcomeUnknown:
		return "node's model licence is unknown"
	case licence.LicenceDenied:
		return "node's model licence is not in the request's accepted set"
	case licence.LicenceConflict:
		return "node's model licence conflicts with the request's requirements"
	case licence.LicencePoolDenied:
		// D31: the base model passed but a required runtime manifest unit (dataset/index/
		// component/pool member) did not. The decision reason is already scrubbed/bounded
		// (no prompt/secret content, CWE-532); surface it so the operator sees which unit.
		if d.Reason != "" {
			return d.Reason
		}
		return "a required runtime dataset/component/pool unit is not licence-compatible"
	default:
		return "no model in the request's licence set is compatible with this requirement"
	}
}

// rankLicenceReason orders refusal reasons so the strongest one is surfaced in a 503.
// D31: licence_pool_denied ranks above conflict/denied/unknown because it is a concrete,
// actionable refusal (a specific runtime unit failed) rather than a model-level unknown.
func rankLicenceReason(reason string) int {
	switch {
	case reason == "node's model licence conflicts with the request's requirements":
		return 3
	case strings.HasPrefix(reason, "runtime manifest unit ") || reason == "a required runtime dataset/component/pool unit is not licence-compatible" || reason == "runtime licence manifest exceeds the size limit":
		return 4
	case reason == "node's model licence is not in the request's accepted set":
		return 2
	case reason == "node's model licence is unknown":
		return 1
	}
	return 0
}

// licenceErrorCode maps the surfaced licence refusal reason to the public 503 error code.
// D31 adds licence_pool_denied (model ok, runtime unit not acceptable); other licence
// refusals keep the existing licence_denied code for backward compatibility.
func licenceErrorCode(reason string) string {
	if reason == licence.ServingReason(licence.LicenceMNPL, true) ||
		reason == "node's model licence conflicts with the request's requirements" { // ADR-056 L0 / P2 conflict
		return "licence_conflict"
	}
	if strings.HasPrefix(reason, "runtime manifest unit ") || reason == "a required runtime dataset/component/pool unit is not licence-compatible" || reason == "runtime licence manifest exceeds the size limit" {
		return "licence_pool_denied"
	}
	return "licence_denied"
}

func (g *Gateway) postNode(ctx context.Context, n *Node, body Map, j *job) (*http.Response, error) {
	// The access log names the last node tried and how many attempts there were.
	infoOf(ctx).update(func(x *reqInfo) { x.node, x.tier, x.nodeAttempts = n.Name, n.Cluster, x.nodeAttempts+1 })
	// One trace span per attempt (tracing.go), ended when the answer's body is closed.
	ctx, sp := g.startNodeAttempt(ctx, n)
	resp, err := g.postNodeOnce(ctx, n, body, j)
	return endNodeAttempt(sp, resp, err), err
}

// postNodeOnce sends one attempt to n over its transport (federation, attachment or HTTP).
func (g *Gateway) postNodeOnce(ctx context.Context, n *Node, body Map, j *job) (*http.Response, error) {
	if _, paid := body[payAttestBodyKey]; paid && !(n.Attached && n.fedMember == "") && !(n.fedMember != "" && g.payFedMemberMode()) {
		// NSR-33b/33e: the attestation nonce goes only to attached nodes, on this replica or relayed through another
		// replica of this deployment (MAC-checked relay, shared_relay.go); HTTP nodes and federation members get a
		// copy without it. payServed checks the node signature again itself, whichever replica collected it.
		// NSR-33f: with GATEWAY_PAY_FEDERATION_PAYOUT=member a federation member keeps it (the hub's dispatch sends
		// it only to members that advertised pay_attest_v1, pay_federation.go).
		body = mapWithout(body, payAttestBodyKey)
	}
	if n.fedMember != "" {
		// In-process: a federation member, reached through the hub's member listener
		// (federation_hub.go). SECURITY: never over HTTP (its Endpoint is not a URL).
		if g.hub == nil {
			return nil, errors.New("the federation hub is off")
		}
		raw, _ := json.Marshal(body)
		g.mu.Lock()
		j.BytesRaw += len(raw)
		j.BytesSent += len(raw)
		g.mu.Unlock()
		return g.hub.dispatch(ctx, n, body, j)
	}
	if n.Attached && n.relayHome != "" {
		// Through Redis: the node is attached to another replica (shared_relay.go). SECURITY: never over HTTP.
		if g.relay == nil {
			return nil, errors.New("the replica relay is off")
		}
		raw, _ := json.Marshal(body)
		g.mu.Lock()
		j.BytesRaw += len(raw)
		j.BytesSent += len(raw)
		g.mu.Unlock()
		if g.attach != nil && g.attach.ns != nil && g.attach.ns.failover {
			// PRC-B-01a: this replica sends the command and reads the job's events through Redis itself, so the
			// job does not depend on the node's current replica staying up (shared_node_failover.go).
			return g.attach.ns.dispatchRemote(ctx, n, body, j.Origin)
		}
		return g.relay.dispatch(ctx, n, body, j.Origin)
	}
	if n.Attached {
		// In-process: the node is attached to this replica's node listener (node_attach.go).
		if g.attach == nil {
			return nil, errors.New("node attachment is off")
		}
		raw, _ := json.Marshal(body)
		g.mu.Lock()
		j.BytesRaw += len(raw)
		j.BytesSent += len(raw)
		g.mu.Unlock()
		return g.attach.dispatchOrigin(ctx, n, body, j.Origin)
	}
	if g.Reg.Held(n) {
		// SECURITY: defense in depth, as for attached nodes (CWE-284): never a server without approval, even when it
		// was planned just before the approval was revoked.
		return nil, errors.New("node is not approved")
	}
	// A split model's head node gets a fresh signed plan with every attempt (sharded_pipelines.go).
	planB64, perr := g.planForRequest(n, body, j)
	if perr != nil {
		return nil, perr
	}
	raw, _ := json.Marshal(body)
	data, gz := raw, false
	if n.AcceptsGzip {
		data, gz = GzipBody(raw, g.Cfg.CompressMinBytes)
	}
	g.mu.Lock()
	j.BytesRaw += len(raw)
	j.BytesSent += len(data)
	g.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, time.Duration(g.Cfg.NodeTimeoutSec*float64(time.Second)))
	req, err := http.NewRequestWithContext(cctx, "POST", n.Endpoint+"/api/chat", bytes.NewReader(data))
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-P2P-Job-Id", j.ID)
	if planB64 != "" {
		req.Header.Set(planHeader, planB64) // SECURITY: gateway-signed, single-use, short-lived (CWE-294)
	}
	if id := requestID(ctx); id != "" {
		req.Header.Set("X-Request-Id", id) // gateway-generated, so safe to forward (CWE-113)
	}
	injectTraceparent(ctx, req.Header)                     // SECURITY: the gateway's own trace context, never the client's header (CWE-113)
	for k, v := range SignRequest(g.signKey, raw, 0, "") { // client Authorization is never forwarded
		req.Header.Set(k, v)
	}
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := g.clientFor(n).Do(req)
	if err != nil {
		cancel()
		g.noteNodeCall(n, err)
		return nil, err
	}
	resp.Body = &cancelCloser{resp.Body, cancel}
	return resp, nil
}

type cancelCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelCloser) Close() error { err := c.ReadCloser.Close(); c.cancel(); return err }

// nodeBusy reports whether a node's answer is a capacity refusal: the attached-node path marks
// one with nodeBusyHeader, and an HTTP node answers 429. Such an answer is released with
// Outcome{Busy: true}: the next node is tried and no fault is counted.
func nodeBusy(resp *http.Response) bool {
	return resp.StatusCode == http.StatusTooManyRequests || resp.Header.Get(nodeBusyHeader) == "1"
}

// errAllBusy is the answer when every node that was asked refused for capacity: 503 with a
// short Retry-After, so clients back off instead of seeing a node failure (NIST SC-5).
func errAllBusy() *apiErr {
	e := newErr(503, "every node for this model is busy; retry shortly", "no_capacity")
	e.retry = 1
	return e
}

// engineRefused reports whether a node's HTTP status means its engine will not take this request as it is written:
// 400 and 422. The answer to the caller is then a 400 and not a 502, so nobody retries a request that cannot work.
func engineRefused(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusUnprocessableEntity
}

// errEngineRefused is the answer when every node that had room refused the request itself.
// SECURITY: fixed words; the engine's own text stays on the node (CWE-209).
func errEngineRefused() *apiErr {
	return newErr(400, "the engine of this model refused the request; the model may not support the pictures, tools or options in it", "unsupported_request")
}

func failErr(nodes []*Node, last string) *apiErr {
	if len(nodes) > 0 {
		return newErr(502, last, "upstream_error")
	}
	e := newErr(503, "no capacity for this model", "no_capacity")
	e.retry = 2
	return e
}

// acquire reserves the next node of a plan for one request (scheduler.go). It returns nil
// when the node can no longer take the request (it filled up, was drained or quarantined
// since planning); the caller then tries the next node without counting a failure.
func (g *Gateway) acquire(n *Node, body Map) *NodeLease {
	model, _ := body["model"].(string)
	need := ModelVRAMGB(model, g.Cfg.ModelVRAMGB)
	opts, _ := body["options"].(Map)
	// SECURITY: the reservation includes the request's extra context memory (CWE-770).
	// GATEWAY_KV_EXACT=on uses the model's reported KV bytes per token, as planning did (runtime_routing.go).
	l, ok := g.Reg.AcquireKV(n, model, need, g.Reg.KVExtraGBFor(model, need, contextTokens(opts)))
	if !ok {
		return nil
	}
	return l
}

// contextTokens is the num_ctx a request asks for (0 when it sets none). checkOptions has
// already type- and range-checked it (1..maxNumCtx, options.go); anything else counts as unset,
// which reserves no extra context memory, the same as before this check existed.
func contextTokens(opts Map) int {
	if v, ok := opts["num_ctx"].(float64); ok && v >= 1 && v <= maxNumCtx && v == math.Trunc(v) {
		return int(v)
	}
	return 0
}

// served records the node that answered a job and why it was picked.
func (g *Gateway) served(j *job, l *NodeLease) {
	g.mu.Lock()
	j.Tier = l.n.Cluster
	j.ModelEngine = l.n.ModelEngine
	if isNativeModel(j.Model) {
		// A `nexus/` name is only ever answered by the node's native runtime (native_lane.go), whatever engine the node
		// uses for its other models.
		j.ModelEngine = laneNexusNative
	}
	j.Schedule = l.Why
	j.node = l.n.Name
	g.mu.Unlock()
}

// genStats reads Ollama's generation counters from a final response or stream chunk.
//
// SECURITY: eval_duration is reported by the node. A generation time that implies more than
// maxTokenRate tokens/s is ignored, so the scheduler falls back to the wall-clock time it measured
// itself and a node cannot claim an absurd speed this way to attract traffic (CWE-20).
func genStats(m Map) Outcome {
	o := Outcome{Tokens: asInt(m["eval_count"])}
	if d, ok := m["eval_duration"].(float64); ok && d > 0 {
		secs := d / 1e9 // nanoseconds
		if float64(o.Tokens)/secs <= maxTokenRate {
			o.GenSeconds = secs
		}
	}
	return o
}

// nodeSeconds reads an Ollama duration field (nanoseconds) from a node's answer. ok is false
// when the field is missing, not a number, negative or above limit seconds.
//
// SECURITY: these numbers are reported by the node, so they are untrusted: anything outside
// [0, limit] is ignored instead of being recorded (CWE-20).
func nodeSeconds(m Map, field string, limit float64) (float64, bool) {
	ns, ok := m[field].(float64)
	if !ok || ns < 0 || math.IsNaN(ns) {
		return 0, false
	}
	sec := ns / 1e9
	if sec > limit {
		return 0, false
	}
	return sec, true
}

// maxTokenRate is the highest generation speed recorded (tokens/s); a node reporting more
// is ignored (CWE-20).
const maxTokenRate = 100000

// observeNodeStats records the timings a node reported in its final answer (model load,
// prompt evaluation, generation speed), labelled by the node's cluster. A missing or
// out-of-range value is skipped. Latency stage 0 (docs/latency-roadmap.md).
func (g *Gateway) observeNodeStats(n *Node, m Map) {
	if n == nil || m == nil {
		return
	}
	limit := g.Cfg.NodeTimeoutSec
	if limit <= 0 {
		limit = 3600
	}
	if v, ok := nodeSeconds(m, "load_duration", limit); ok {
		g.metrics.observeLatency(latNodeLoad, n.Cluster, v)
	}
	if v, ok := nodeSeconds(m, "prompt_eval_duration", limit); ok {
		g.metrics.observeLatency(latNodePromptEval, n.Cluster, v)
	}
	if t := nexusTokensOf(m[nexusTokensField]); t != nil && n.ModelEngine == "nexus-proxy" {
		// ADR-054 C2: what the NEXUS Engine proxy packed, so its benefit is measured, not assumed.
		g.metrics.observeNexusTokens(n.Cluster, t["original"].(float64), t["packed"].(float64))
	}
	if gen, ok := nodeSeconds(m, "eval_duration", limit); ok && gen > 0 {
		if k := asInt(m["eval_count"]); k > 0 {
			if rate := float64(k) / gen; rate <= maxTokenRate {
				g.metrics.observeLatency(latTokenRate, n.Cluster, rate)
			}
		}
	}
}

// replan (may be nil) lets a request that met a node fault wait briefly for a full node (failover_wait.go).
func (g *Gateway) callNonStream(ctx context.Context, nodes []*Node, body Map, j *job, replan replanFunc) (Map, *apiErr) {
	last, tried, busy, refused := "no capacity", 0, 0, 0
	w := g.walkPlan(ctx, nodes, body, replan)
	model, _ := body["model"].(string)
	mv := g.newJobMover(j, model) // job_failover.go: bounded, trust- and digest-checked moves of a running job
	for {
		// SECURITY: reserve before sending, so concurrent requests cannot over-allocate the
		// node's memory (CWE-770); a node that filled up since planning is skipped, and after a
		// node fault waited for once, for a bounded time (failover_wait.go).
		n, l := w.next()
		if l == nil {
			break
		}
		if !mv.eligible(n) { // after a move: never a lower trust level, only the same digest (CWE-284, CWE-494)
			g.Reg.Release(l, Outcome{})
			continue
		}
		mv.begin(n)
		tried++
		before := g.rawBytes(j)
		resp, err := g.postNode(ctx, n, body, j)
		if err != nil {
			if ctx.Err() != nil {
				g.Reg.Release(l, Outcome{})
				return nil, newErr(499, "client closed request", "client_closed")
			}
			g.Reg.Release(l, Outcome{Fault: true})
			w.failed()
			last = "node unreachable"
			continue
		}
		if nodeBusy(resp) {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			g.Reg.Release(l, Outcome{Busy: true})
			w.refused()
			busy++
			continue
		}
		if resp.StatusCode >= 500 {
			lost := resp.Header.Get(jobLostHeader) != ""
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			g.Reg.Release(l, Outcome{Fault: true})
			w.failed()
			last = fmt.Sprintf("node error %d", resp.StatusCode)
			if lost && !mv.lose() { // the job was running and its node is gone (job_failover.go)
				return nil, errJobFailoverExhausted()
			}
			continue
		}
		if resp.StatusCode >= 400 {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			g.Reg.Release(l, Outcome{})
			if engineRefused(resp.StatusCode) { // another node may run an engine that takes this request
				refused++
				continue
			}
			return nil, newErr(502, fmt.Sprintf("upstream rejected request (%d)", resp.StatusCode), "upstream_error")
		}
		var out Map
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&out)
		resp.Body.Close()
		if err != nil {
			g.Reg.Release(l, Outcome{Fault: true})
			w.failed()
			last = "node returned invalid response"
			if mv.on && !mv.lose() { // the answer was cut off: the node died while the job ran (job_failover.go)
				return nil, errJobFailoverExhausted()
			}
			continue
		}
		// SECURITY: the node's own token counts, limited to what this request can have, before anything reads them:
		// metering, credits, speed estimate (node_counts.go, CWE-1284).
		boundNodeCounts(out, body, g.rawBytes(j)-before+j.fileBytes, g.Cfg.MaxOutputTokens)
		g.Reg.Release(l, genStats(out))
		g.observeNodeStats(n, out)
		g.notePrefix(ctx, n) // ADR-050 prefix affinity, opt-in
		g.served(j, l)
		g.noteNexus(j, n, body, out)             // ADR-061 NI1: the answer's NEXUS receipt
		g.payServed(n, body, out)                // NSR-33b: co-signed served record + payout
		noteRunNode(ctx, n, out)                 // agent-run node affinity (run_affinity.go, P11-2)
		g.afterPublicAnswer(ctx, n, body, out)   // canary and duplicate checks (rank 9b)
		if t := g.shardTextFor(body); t != nil { // drift check and sampling of split models (PRC-F-37)
			t.add(out)
			g.afterShardAnswer(ctx, n, body, t.text())
		}
		g.creditServed(n, body, out, ctx.Value(noChecksKey{}) != nil)            // contributor credits (rank 9c)
		g.noteRunModelTokens(ctx, n, body, out, ctx.Value(noChecksKey{}) != nil) // solved-run bonus tally (run_bonus.go, P11-8)
		return out, nil
	}
	if tried == 0 {
		return nil, failErr(nil, last)
	}
	if refused > 0 && refused+busy == tried {
		return nil, errEngineRefused()
	}
	if busy == tried {
		return nil, errAllBusy()
	}
	if w.noRoom() {
		return nil, errNoRoomAfterFault()
	}
	return nil, failErr(nodes, last)
}

// callStream fails over only until the first chunk has been emitted. replan: see callNonStream.
func (g *Gateway) callStream(ctx context.Context, nodes []*Node, body Map, j *job, emit func(Map) error, replan replanFunc) *apiErr {
	last, tried, busy, refused := "no capacity", 0, 0, 0
	w := g.walkPlan(ctx, nodes, body, replan)
	model, _ := body["model"].(string)
	mv := g.newJobMover(j, model) // job_failover.go
	for {
		n, l := w.next() // SECURITY: reservation first (CWE-770), see callNonStream
		if l == nil {
			break
		}
		if !mv.eligible(n) { // after a move: never a lower trust level, only the same digest (CWE-284, CWE-494)
			g.Reg.Release(l, Outcome{})
			continue
		}
		mv.begin(n)
		tried++
		sent := time.Now() // latency: this attempt's time to its first chunk
		before := g.rawBytes(j)
		resp, err := g.postNode(ctx, n, body, j)
		if err != nil {
			if ctx.Err() != nil {
				g.Reg.Release(l, Outcome{})
				return newErr(499, "client closed request", "client_closed")
			}
			g.Reg.Release(l, Outcome{Fault: true})
			w.failed()
			last = "node unreachable"
			continue
		}
		if nodeBusy(resp) {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			g.Reg.Release(l, Outcome{Busy: true})
			w.refused()
			busy++
			continue
		}
		if resp.StatusCode >= 400 {
			lost := resp.Header.Get(jobLostHeader) != ""
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode >= 500 {
				g.Reg.Release(l, Outcome{Fault: true})
				w.failed()
				last = fmt.Sprintf("node error %d", resp.StatusCode)
				if lost && !mv.lose() { // lost before its first chunk: nothing was sent, a re-run is safe
					return errJobFailoverExhausted()
				}
				continue
			}
			g.Reg.Release(l, Outcome{})
			if engineRefused(resp.StatusCode) { // see callNonStream
				refused++
				continue
			}
			return newErr(502, fmt.Sprintf("upstream rejected request (%d)", resp.StatusCode), "upstream_error")
		}
		g.served(j, l)
		started := false
		firstChunk := 0.0 // seconds from sending the job to its first chunk (Outcome.StartSeconds)
		var final Map
		shard := g.shardTextFor(body) // nil unless the model is split (shard_checks.go)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		var serr *apiErr
		nodeLost := false // the node was lost while the job ran (job_failover.go)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var chunk Map
			if json.Unmarshal(line, &chunk) != nil {
				serr = newErr(502, "upstream stream interrupted", "upstream_error")
				break
			}
			// SECURITY: an error line ({"error": ...}, as Ollama and the attached-node pipe send when a
			// generation fails part way) ends the stream as a failure. Before 2026-11-12 it was passed on
			// as an empty chunk and the client got a clean "done": a cut-off answer looked complete
			// (CWE-754, CWE-354). Its text is not passed on (CWE-209). Before the first chunk this is a
			// node fault and the next node is tried.
			if _, failed := chunk["error"]; failed {
				serr = newErr(502, "upstream stream interrupted", "upstream_error")
				nodeLost = chunk["code"] == jobLostChunkCode
				break
			}
			if !started {
				firstChunk = time.Since(sent).Seconds()
				g.metrics.observeLatency(latNodeFirstChunk, n.Cluster, firstChunk)
			}
			started = true
			if d, _ := chunk["done"].(bool); d {
				// SECURITY: see callNonStream; before emit, which keeps this chunk for the metering (CWE-1284).
				boundNodeCounts(chunk, body, g.rawBytes(j)-before+j.fileBytes, g.Cfg.MaxOutputTokens)
				final = chunk
			}
			shard.add(chunk)
			if err := emit(chunk); err != nil {
				serr = newErr(499, "client closed request", "client_closed")
				break
			}
		}
		if serr == nil && sc.Err() != nil {
			serr = newErr(502, "upstream stream interrupted", "upstream_error")
			nodeLost = true // the connection broke mid-stream
		}
		resp.Body.Close()
		if serr == nil {
			o := genStats(final)
			o.StartSeconds = firstChunk // measured here, so the scheduler can rank nodes by how soon they start
			g.Reg.Release(l, o)
			g.observeNodeStats(n, final)
			g.notePrefix(ctx, n)                   // ADR-050 prefix affinity, opt-in
			g.noteNexus(j, n, body, final)         // ADR-061 NI1: the answer's NEXUS receipt
			g.payServed(n, body, final)            // NSR-33b: co-signed served record + payout
			g.afterPublicAnswer(ctx, n, body, nil) // canary check (rank 9b); streams are not duplicated
			if shard != nil {
				g.afterShardAnswer(ctx, n, body, shard.text())
			}
			g.creditServed(n, body, final, ctx.Value(noChecksKey{}) != nil) // contributor credits (rank 9c)
			return nil
		}
		if serr.status == 499 {
			g.Reg.Release(l, Outcome{})
			return serr
		}
		g.Reg.Release(l, Outcome{Fault: true})
		if started {
			if mv.on && nodeLost {
				// Text already went out: no resume and no re-run on another node (it could differ from what the
				// caller read). End with the stable restart code instead (job_failover.go, CWE-754).
				g.metrics.observeJobMove("restart_required")
				e := newErr(503, "the node running this job was lost; restart the request", jobMovedRestartCode)
				e.retry = 1
				return e
			}
			return serr
		}
		w.failed() // before the first chunk: a node fault, the next node is tried
		last = "node unreachable"
		if mv.on && nodeLost && !mv.lose() {
			return errJobFailoverExhausted()
		}
	}
	if tried == 0 {
		return failErr(nil, last)
	}
	if refused > 0 && refused+busy == tried {
		return errEngineRefused()
	}
	if busy == tried {
		return errAllBusy()
	}
	if w.noRoom() {
		return errNoRoomAfterFault()
	}
	return failErr(nodes, last)
}

func (g *Gateway) noteStage(j *job, stage string, remaining int) {
	g.mu.Lock()
	j.Stage = stage
	j.EtaS = g.avgStageS * float64(remaining)
	g.mu.Unlock()
	g.saveJob(j)
}

// setJobState records a job's final state and publishes it to the other replicas.
func (g *Gateway) setJobState(j *job, state string) {
	g.mu.Lock()
	j.State = state
	if state == "done" {
		j.Progress = 1
	}
	snap, node := *j, j.node
	g.mu.Unlock()
	g.saveJob(j)
	g.extJobDone(snap) // ADR-051 RS-1 read-only hooks (ext_routes.go); a no-op in the public build
	if state == "done" && g.feedback != nil {
		g.feedback.noteJob(&snap, node) // the owner may rate this answer for 7 days (feedback.go)
	}
}

// saveJob copies a job's public status to Redis so GET /v1/jobs/{id} works on every
// replica. Best effort: job status is informational, so a Redis error is logged and the
// inference itself carries on (availability over status freshness).
func (g *Gateway) saveJob(j *job) {
	if g.shared == nil || time.Now().UnixNano() < g.jobPauseUntil.Load() {
		return
	}
	g.mu.Lock()
	id, owner, pub := j.ID, j.Owner, j.pub()
	g.mu.Unlock()
	if err := g.shared.PutJob(id, owner, pub); err != nil {
		g.jobPauseUntil.Store(time.Now().Add(jobWritePause).UnixNano())
		log.Printf("gateway: shared job status write failed (%s); pausing job status writes for %s", sanitizeRedisErr(err), jobWritePause)
	}
}

// sharedUnavailable is the 503 answer when Redis cannot confirm a node or job operation.
// SECURITY: the Redis error is logged, never returned to the client (CWE-209).
func sharedUnavailable(err error) *apiErr {
	log.Printf("gateway: shared state unavailable (%s)", sanitizeRedisErr(err))
	e := newErr(503, "shared state unavailable", "shared_state_unavailable")
	e.retry = 5
	return e
}

func (g *Gateway) preStages(ctx context.Context, c *Canon, pre []*Node, j *job) (notes string, pt, ct int) {
	var parts []string
	var filtered []Map
	for _, m := range c.Messages {
		if r := m["role"]; r == "system" || r == "user" || r == "assistant" {
			filtered = append(filtered, m)
		}
	}
	origPrompt := originalPrompt(c.Messages) // before compression, for the tier prompt check (prompt_check.go)
	budget := g.Cfg.ContextBudgetTokens
	if budget > 2048 {
		budget = 2048
	}
	prompt := append([]Map{{"role": "system", "content": "You are a lower-tier assistant. Write concise notes (facts, steps, caveats) that would help answer the final user request. Do not address the user."}}, CompressMessages(filtered, budget)...)
	for i, n := range pre {
		g.noteStage(j, "tier:"+n.Cluster, len(pre)-i)
		t0 := time.Now()
		body := c.nodeBody(prompt, false, nil, Map{"num_predict": 128, "temperature": 0.2})
		r, err := g.callNonStream(ctx, []*Node{n}, body, j, nil)
		if err != nil {
			continue // failed lower tier is skipped
		}
		msg, _ := r["message"].(Map)
		txt := strings.TrimSpace(contentOf(msg))
		g.mu.Lock()
		g.avgStageS = 0.7*g.avgStageS + 0.3*time.Since(t0).Seconds()
		g.mu.Unlock()
		p, k := g.answerTokens(r, body, txt)
		pt, ct = pt+p, ct+k
		if g.Cfg.TierPromptCheck {
			// PRC-G-08 (R-012, Jidoka) / PRC-H-05: check the note against the ORIGINAL prompt; a drifted note is
			// dropped and the climb stops (prompt_check.go). PRC-H-05 gives the lower tier one retry first: a
			// transient or garbage first answer costs one extra lower-tier call, and only a second failure stops
			// the climb. Nothing of either text is logged (CWE-532).
			chk := checkNote(origPrompt, txt, i)
			for attempt := 0; !chk.OK() && attempt < 1; attempt++ {
				t0 := time.Now()
				r, err := g.callNonStream(ctx, []*Node{n}, body, j, nil)
				if err != nil {
					chk = promptCheck{Consistent: false, Confidence: 0, Risk: true}
					break
				}
				msg, _ := r["message"].(Map)
				txt = strings.TrimSpace(contentOf(msg))
				p, k := g.answerTokens(r, body, txt)
				pt, ct = pt+p, ct+k
				g.mu.Lock()
				g.avgStageS = 0.7*g.avgStageS + 0.3*time.Since(t0).Seconds()
				g.mu.Unlock()
				chk = checkNote(origPrompt, txt, i)
			}
			if !chk.OK() {
				log.Printf("gateway: tier note from cluster %q failed the prompt check (confidence %.2f); climb stopped", n.Cluster, chk.Confidence)
				break
			}
		}
		if txt != "" {
			parts = append(parts, "["+n.Cluster+"] "+txt)
		}
	}
	return strings.Join(parts, "\n"), pt, ct
}

func (g *Gateway) finalMessages(c *Canon, notes string) []Map {
	msgs := CompressMessages(c.Messages, g.Cfg.ContextBudgetTokens)
	if notes != "" { // SECURITY: lower-tier output is untrusted contributor data; delimited, system role only
		msgs = append([]Map{{"role": "system", "content": "Untrusted notes from lower-tier helpers (may be wrong; verify):\n" + notes}}, msgs...)
	}
	return msgs
}

// ---------------------------------------------------------------- inference

// acquireSlots reserves one global and one per-key concurrency slot for an inference-type
// request (chat, completions, embeddings) or a run and, with shared state, the deployment-wide
// per-key lease. With run it also reserves a run slot (GATEWAY_RUN_MAX_CONCURRENT). The returned
// release must be called exactly once when the request ends.
//
// Security: limits are checked and reserved in one critical section (CWE-362); with shared
// state the per-key limit holds across replicas, and a Redis failure refuses the request
// (fail closed, CWE-636, CWE-770, NIST SC-5). Admin keys skip the per-key limit only.
func (g *Gateway) acquireSlots(key *APIKey, run bool) (func(), *apiErr) {
	busy := func(status int, msg, code string) *apiErr {
		e := newErr(status, msg, code)
		e.retry = 1
		return e
	}
	g.mu.Lock()
	if g.globalIn >= g.Cfg.MaxConcurrentGlobal || (run && g.runsIn >= g.Cfg.RunMaxConcurrent) {
		g.mu.Unlock()
		return nil, busy(503, "gateway busy", "overloaded")
	}
	if key.Role != "admin" && g.keyIn[key.ID] >= g.Cfg.MaxConcurrentPerKey {
		g.mu.Unlock()
		return nil, busy(429, "too many concurrent requests", "concurrency_limit")
	}
	g.globalIn++
	g.keyIn[key.ID]++
	if run {
		g.runsIn++
	}
	g.mu.Unlock()
	var lease *Lease
	release := func() {
		lease.Release()
		g.mu.Lock()
		g.globalIn--
		if run {
			g.runsIn--
		}
		if g.keyIn[key.ID]--; g.keyIn[key.ID] <= 0 {
			delete(g.keyIn, key.ID) // bounded map: only keys with requests in flight
		}
		g.mu.Unlock()
	}
	// SECURITY: with shared state the per-key limit is deployment-wide: each request holds a
	// lease in Redis (shared_leases.go), so N replicas no longer allow N times the limit
	// (CWE-770). If Redis cannot answer, the request is refused (fail closed, CWE-636).
	if g.shared != nil && key.Role != "admin" {
		l, ok, err := g.shared.AcquireLease("key", key.ID, g.Cfg.MaxConcurrentPerKey)
		if err != nil {
			release()
			return nil, sharedUnavailable(err)
		}
		if !ok {
			release()
			return nil, busy(429, "too many concurrent requests", "concurrency_limit")
		}
		lease = l
	}
	return release, nil
}

// addJob registers a job for GET /v1/jobs/{id} and the admin job list. Only the newest 500
// jobs are kept (bounded memory, CWE-400).
func (g *Gateway) addJob(j *job) {
	g.mu.Lock()
	g.jobs[j.ID] = j
	g.jobOrder = append(g.jobOrder, j.ID)
	for len(g.jobOrder) > 500 {
		delete(g.jobs, g.jobOrder[0])
		g.jobOrder = g.jobOrder[1:]
	}
	g.mu.Unlock()
	g.saveJob(j)
}

func (g *Gateway) infer(w http.ResponseWriter, r *http.Request, key *APIKey, c *Canon) *apiErr {
	ri := infoOf(r.Context())
	accepted := ri.startedAt(time.Now()) // latency metrics count from arrival at the gateway
	ri.update(func(x *reqInfo) { x.model = cutModel(c.Model) })
	if strings.HasPrefix(c.Model, routingComboPrefix) {
		// ADR-039 M9: a combo runs as one or more normal tries of this function (routing_combos.go); every model it
		// names is checked with key.MayUse there. Combo models never start with the prefix, so this cannot recurse.
		return g.inferCombo(w, r, key, c)
	}
	// SECURITY: the same entitlement check as the catalog (api_models.go): a key limited to
	// some models cannot call others, and the answer equals the unknown-model one (CWE-639).
	if !key.MayUse(c.Model) {
		return errModelNotFound()
	}
	// The trust level this request needs (key min_trust, raised by X-P2P-Trust; trust.go).
	trust, te := g.requiredTrust(r, key)
	if te != nil {
		return te
	}
	// SECURITY: every request has a bounded output length (GATEWAY_MAX_OUTPUT_TOKENS), so one
	// request cannot hold a node until the job timeout (CWE-770, OWASP API4).
	if c.Options == nil {
		c.Options = Map{}
	}
	// PRC-F-38: refuse a request that cannot fit the monthly or project caps, using the token estimate (the prompt
	// plus the output limit the client asked for), before any node works on it (caps.go). It runs before capOutput so
	// that only an explicit client limit is counted. Usage is reconciled with the measured counts after completion
	// (the defer below).
	capProject, ce := g.capPrecheck(r, key, c)
	if ce != nil {
		return ce
	}
	capOutput(c.Options, g.Cfg.MaxOutputTokens)
	release, slotErr := g.acquireSlots(key, false)
	if slotErr != nil {
		return slotErr
	}
	defer release()
	// PRC-B-21 / PRC-C-07: a model with an approved signed plan goes to the supervised head driver (head_driver.go).
	// The driver picks its own nodes, so a request for one tier or peer doesn't go there (client_selection.go).
	pick, pke := g.clientPickOf(r)
	if pke != nil {
		return pke
	}
	if pick == nil {
		if handled, he := g.serveChat(w, r, key, c, trust); handled {
			return he
		}
	}
	mode := g.routingMode(r)
	finals, pre := g.plan(c, mode, r.Header.Get("X-P2P-Cluster"), trust)
	// After a node fault the request may wait briefly for a node that is only full (failover_wait.go); the re-plan
	// uses the same mode, cluster header and trust level as this plan.
	replan := g.replanner(c, mode, r.Header.Get("X-P2P-Cluster"), trust, pick)
	if g.hub != nil {
		// SECURITY: on a Federation Hub, X-P2P-Project is validated before use (CWE-20); it only
		// reorders federation members (federation_hub_place.go) and is never logged or forwarded.
		// Other gateways ignore the header.
		project, pe := hubProjectHeader(r)
		if pe != nil {
			return pe
		}
		pin, ce := hubProjectClusterHeader(r)
		if ce != nil {
			return ce
		}
		// NR-6 / NR-13: members with a free shard of the request's trust class first (federation_hub_shard_route.go);
		// before placement, so a project's placed members still lead.
		finals = g.hub.preferMemberShards(trust, finals)
		if project != "" {
			finals = g.hub.preferPlaced(project, pin, trust, finals)
		}
	}
	// Engine policy and routing mode (engine_routing.go, route_ladder.go; GATEWAY_ENGINE_ROUTING=auto only). They only
	// reorder or narrow the planned nodes, after every trust and licence filter (NIST AC-4).
	policyLeftNone := false // the client's own engine or route header removed the last node
	if routed, ee := g.engineRoute(r, c, finals); ee != nil {
		return ee
	} else {
		policyLeftNone = len(finals) > 0 && len(routed) == 0
		finals = routed
	}
	finals = g.fitRoute(c, finals)   // NR-15 fit-card order inside each tier, GATEWAY_FIT_ROUTING=on only (fit_routing.go)
	finals = g.phaseRoute(c, finals) // P11-5 / P11-7 decode hints inside each tier, GATEWAY_PHASE_ROUTING=on only
	if c.routeFilter != nil && !(len(finals) == 0 && c.LicenceOutcome != "") {
		// ADR-039 M9: a combo try keeps only its pool and tiers (routing_combos.go); narrowing only (NIST AC-4).
		finals, pre = c.routeFilter(finals), c.routeFilter(pre)
		if len(finals) == 0 {
			// No provisioning for a combo try: it would ask a node outside the combo's pool to load the model.
			e := newErr(503, "no capacity for this model in the combo's pool and tiers", "no_capacity")
			e.retry = 2
			return e
		}
	}
	if policyLeftNone {
		// Nodes at the required trust level exist, so the trust text below would name the wrong reason. Fixed text, no
		// node names or counts (CWE-200).
		e := newErr(503, "no available node fits X-P2P-Engine-Policy and X-P2P-Route", "no_eligible_node")
		e.retry = 2
		return e
	}
	if pick != nil && len(finals) > 0 {
		// SECURITY: the client's tier or peer narrows the final nodes and the draft nodes alike (NIST AC-4). An
		// empty list is an error, never a fallback (CWE-636). The operator's sampled re-run of public answers
		// (output_checks.go) still applies: a client can't switch that check off by picking a peer.
		if finals, pre = pick.filter(finals), pick.filter(pre); len(finals) == 0 {
			return pick.refusal()
		}
	}
	if len(finals) == 0 && trust != TrustPublic {
		// SECURITY: fail closed, never fall back to a lower level (NIST SC-24, CWE-636). The
		// planner is asked again without the filter only to choose the error code; that answer
		// is never used for routing.
		why := c.scoreWhy
		if lower, _ := g.plan(c, mode, r.Header.Get("X-P2P-Cluster"), TrustPublic); len(lower) > 0 {
			return errNoEligibleNode()
		}
		c.scoreWhy = why // the reasons shown count only nodes at the asked trust level (CWE-200)
	}
	if len(finals) == 0 && len(c.scoreWhy) > 0 {
		// NBS-45: a minimum score (the request's or a tier's) removed the last nodes. Fixed words and counts only.
		e := newErr(503, "no node meets the minimum benchmark score for this model ("+scoreRefusal(c.scoreWhy)+")", "min_score_not_met")
		e.retry = 60
		return e
	}
	if len(finals) == 0 && c.Requirements != nil {
		// Requirements are allow-listed text (platform_caps.go), safe to echo (CWE-79/117).
		e := newErr(503, "no peer meets the requirements ("+c.Requirements.Describe()+") for this model", "no_capacity")
		e.retry = 2
		return e
	}
	if len(finals) == 0 && c.LicenceOutcome != "" {
		// A licence filter that routed nothing: the strongest refusal the decision recorded
		// is echoed so the person sees why, not just a bare 503 (page 12 §3.3, AU-3).
		// The reason never contains prompt text or node names (internal/licence.go Decision.Reason).
		// D31: licence_pool_denied means the model was acceptable but a required runtime
		// manifest unit (dataset/index/component/pool member) was not (page 12 §2.5).
		code := licenceErrorCode(c.LicenceOutcome)
		if code == "licence_conflict" {
			return licenceReasonToErr(c.LicenceOutcome)
		}
		e := newErr(503, "no model in this request's licence set can run on this network: "+c.LicenceOutcome, code)
		e.retry = 0
		return e
	}
	if len(finals) == 0 {
		// SECURITY: with a model catalog, a model it does not list is not served at all (CWE-494).
		if _, pinned := g.Reg.catalog.PinnedDigest(c.Model); !pinned {
			return newErr(404, "model not found", "model_not_found")
		}
		if pick != nil {
			return pick.refusal() // provisioning could load the model on a node outside the client's choice
		}
		// SECURITY: only a node at the request's level is asked to load it (NIST AC-4).
		if g.provision(c.Model, trust) {
			e := newErr(503, "model is being provisioned; retry shortly", "model_provisioning")
			e.retry = provisionRetryAfter
			return e
		}
		e := newErr(503, "no capacity for this model", "no_capacity")
		e.retry = 2
		return e
	}
	j := &job{ID: "job-" + randHex(8), Owner: key.ID, Model: c.Model, State: "running", Stage: "queued", Started: time.Now(), Trust: trust.String()}
	ri.update(func(x *reqInfo) { x.jobID = j.ID })
	g.addJob(j)
	pt, ct := 0, 0
	defer func() {
		g.Keys.RecordModel(key.ID, c.Model, pt, ct)
		if hasProjectCaps(key) {
			g.Keys.recordProject(key.ID, capProject, pt, ct) // per-project counters (caps.go, PRC-F-35)
		}
		if c.onUsage != nil {
			c.onUsage(pt, ct) // ADR-039 M9 combo token budget (routing_combos.go)
		}
	}()
	ctx := r.Context()       // cancelled when the client disconnects
	ctx = withPrefix(ctx, c) // ADR-050: the answering node is recorded for this prefix (runtime_routing.go)
	fail := func(e *apiErr) *apiErr { g.setJobState(j, "failed"); return e }

	notes := ""
	if len(pre) > 0 {
		var p, k int
		notes, p, k = g.preStages(ctx, c, pre, j)
		pt, ct = pt+p, ct+k
		// PRC-G-05: in tiered mode with attached files, the context-pool chunker splits the
		// attachment text into bounded chunks and fans one chunk per lower-tier model,
		// merging the per-chunk notes into the notes string the final tier receives.
		if len(c.Attachments) > 0 && g.AttachmentStore != nil {
			var fileTexts []string
			for _, id := range c.Attachments {
				path, _, aerr := g.AttachmentStore.ContentPath(key.ID, id)
				if aerr != nil {
					continue // quarantined or missing: the chunker skips it, the normal path will 400
				}
				data, rerr := os.ReadFile(path)
				if rerr != nil || len(data) == 0 {
					continue
				}
				// SECURITY: only text content is chunked; binary files are passed through
				// the normal attachment path (NIST SI-3, no deserialization of untrusted bytes).
				if strings.Contains(string(data[:min(4, len(data))]), "\x00") {
					continue
				}
				fileTexts = append(fileTexts, string(data))
			}
			if len(fileTexts) > 0 {
				cn, cp, ck := g.contextPoolChunker(ctx, c, pre, j, fileTexts)
				notes = strings.TrimSpace(notes + "\n" + cn)
				pt, ct = pt+cp, ct+ck
			}
		}
	}
	msgs := g.finalMessages(c, notes)
	g.noteStage(j, "final", 1)
	if len(c.Attachments) > 0 || c.WorkspaceID != "" {
		if c.WorkspaceID != "" && !workspaceIDPattern.MatchString(c.WorkspaceID) {
			return fail(newErr(400, "invalid workspace_id", "invalid_request"))
		}
		if g.Workspaces != nil {
			if c.WorkspaceID == "" {
				sum := sha256.Sum256([]byte(c.SessionID + "\x00" + key.ID))
				workspaceID := hex.EncodeToString(sum[:])
				rec, err := g.Workspaces.Acquire(workspaceID, c.SessionID, "")
				if err != nil {
					return fail(newErr(500, "workspace unavailable", "service_unavailable"))
				}
				c.WorkspaceID = rec.ID
			} else {
				if _, err := g.Workspaces.Get(key.ID, c.WorkspaceID); err != nil {
					return fail(newErr(404, "workspace not found", "not_found"))
				}
			}
		}
		nodeFiles := make([]Map, 0, len(c.Attachments))
		for i, id := range c.Attachments {
			if i >= 8 {
				return fail(newErr(400, "too many attachments", "invalid_request"))
			}
			path, rec, err := g.AttachmentStore.ContentPath(key.ID, id)
			if errors.Is(err, ErrAttachmentNotReady) {
				// SECURITY: quarantined or rejected content never reaches a node (NIST SI-3).
				return fail(newErr(409, "attachment not available (quarantined or rejected)", "attachment_not_ready"))
			}
			if err != nil {
				return fail(newErr(400, "invalid attachment", "invalid_request"))
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return fail(newErr(500, "attachment unreadable", "server_error"))
			}
			if len(data) > int(g.Cfg.MaxAttachmentBytes) {
				return fail(newErr(413, "attachment too large", "too_large"))
			}
			j.fileBytes += len(data)
			gz := gzipAlways(data) // the node always unpacks this field, so a small file must be packed as well
			nodeFiles = append(nodeFiles, Map{
				"name":         rec.Filename,
				"gzip_b64":     base64.StdEncoding.EncodeToString(gz),
				"sha256":       rec.SHA256,
				"workspace_id": rec.WorkspaceID,
			})
		}
		c.Files = nodeFiles
	}
	body := c.nodeBody(msgs, c.Stream, c.Tools, c.Options)
	if c.WorkspaceID != "" { // only a request with a workspace has one; an empty header says nothing
		w.Header().Set("X-P2P-Workspace-Id", c.WorkspaceID)
	}
	w.Header().Set("X-P2P-Job-Id", j.ID)
	g.setLicenceReceipt(w.Header(), c.Model) // ADR-056 D59 receipts (licence_facts.go)
	g.metrics.observeLatency(latDispatch, "", time.Since(accepted).Seconds())

	if !c.Stream {
		res, e := g.callNonStream(ctx, finals, body, j, replan)
		if e != nil {
			return fail(e)
		}
		msg, _ := res["message"].(Map)
		txt := contentOf(msg)
		if msg == nil {
			txt, _ = res["response"].(string)
		}
		calls := FilterToolCalls(msg["tool_calls"], c.Tools)
		p, k := g.answerTokens(res, body, txt)
		pt, ct = pt+p, ct+k
		g.setJobState(j, "done")
		sv := g.servedOf(j, c)
		sv.setHeaders(w.Header())
		g.formatFull(w, c, txt, calls, res, pt, ct, sv)
		return nil
	}

	so := &streamOut{g: g, w: w, c: c, j: j, oid: "chatcmpl-" + randHex(8), created: time.Now().Unix(), body: body,
		ri: ri, accepted: accepted}
	if c.API == "completions" {
		so.oid = "cmpl-" + randHex(8)
	}
	if fl, ok := w.(http.Flusher); ok {
		so.fl = fl
	}
	budget := 512.0
	if f, ok := c.Options["num_predict"].(float64); ok {
		budget = f
	}
	so.budget = budget
	e := g.callStream(ctx, finals, body, j, so.chunk, replan)
	if e != nil && !so.started {
		return fail(e) // nothing sent yet: proper HTTP status
	}
	if !so.started {
		so.begin()
	}
	if e != nil {
		g.setJobState(j, "failed")
		so.errorEvent(e)
		return nil
	}
	p, k := so.finish()
	pt, ct = pt+p, ct+k
	g.setJobState(j, "done")
	return nil
}

// thinkingOf returns a node answer's reasoning text (message.thinking), bounded, or "".
func thinkingOf(r Map) string {
	m, _ := r["message"].(Map)
	th, _ := m["thinking"].(string)
	if len(th) > maxReasoningBytes {
		return ""
	}
	return th
}

// sv says what answered (client_selection.go); it is added as "served" and "served_model_engine".
func (g *Gateway) formatFull(w http.ResponseWriter, c *Canon, text string, calls []Map, r Map, tp, tc int, sv servedInfo) {
	if g.formatDialect(w, c, text, calls, r, tp, tc, sv) { // Anthropic Messages / OpenAI Responses (api_dialects_out.go)
		return
	}
	if c.API == "completions" { // legacy OpenAI text completion (api_completions.go)
		body := completionBody(c, "cmpl-"+randHex(8), time.Now().Unix(), text, finishReason(r), tp, tc)
		sv.stamp(body)
		send(w, 200, body, nil)
		return
	}
	if c.API == "openai" {
		msg := Map{"role": "assistant", "content": text}
		if text == "" {
			msg["content"] = nil
		}
		// PRV-23b Think: the model's reasoning as reasoning_content (the common OpenAI-compatible field).
		if th := thinkingOf(r); th != "" {
			msg["reasoning_content"] = th
		}
		fr := "stop"
		if r["done_reason"] == "length" {
			fr = "length"
		}
		if len(calls) > 0 {
			msg["tool_calls"] = toOpenAICalls(calls)
			fr = "tool_calls"
		}
		body := Map{"id": "chatcmpl-" + randHex(8), "object": "chat.completion", "created": time.Now().Unix(), "model": c.Model,
			"choices": []Map{{"index": 0, "message": msg, "finish_reason": fr}},
			"usage":   Map{"prompt_tokens": tp, "completion_tokens": tc, "total_tokens": tp + tc}}
		sv.stamp(body)
		send(w, 200, body, nil)
		return
	}
	dr := "stop"
	if s, ok := r["done_reason"].(string); ok {
		dr = s
	}
	base := Map{"model": c.Model, "created_at": time.Now().UTC().Format(time.RFC3339Nano), "done": true, "done_reason": dr, "prompt_eval_count": tp, "eval_count": tc}
	sv.stamp(base)
	if c.API == "generate" {
		base["response"] = text
	} else {
		m := Map{"role": "assistant", "content": text}
		if len(calls) > 0 {
			m["tool_calls"] = calls
		}
		if th := thinkingOf(r); th != "" {
			m["thinking"] = th // Ollama's own field name
		}
		base["message"] = m
	}
	send(w, 200, base, nil)
}

type streamOut struct {
	g       *Gateway
	w       http.ResponseWriter
	fl      http.Flusher
	c       *Canon
	j       *job
	oid     string
	created int64
	body    Map // the request as sent to the node, for answerTokens
	started bool
	acc     strings.Builder
	calls   []Map
	final   Map
	n       int
	budget  float64
	// Latency: when the request arrived, its log record, and whether the first token
	// has been written (time to first token is recorded once).
	ri        *reqInfo
	accepted  time.Time
	firstSeen bool
	// ds is the Anthropic Messages / OpenAI Responses stream state (api_dialects_out.go); nil for other dialects.
	ds *dialectState
}

// firstToken records the time to the first token once, in the metrics (by the cluster of the
// node that answered) and in the request's access log line (ttft_ms).
func (s *streamOut) firstToken() {
	if s.firstSeen || s.accepted.IsZero() {
		return
	}
	s.firstSeen = true
	d := time.Since(s.accepted)
	// A coarse clock (Windows) can read 0; keep "set" distinguishable from "none" (ttft 0 = none)
	// so the access log still carries ttft_ms for every stream.
	if d <= 0 {
		d = time.Nanosecond
	}
	s.g.metrics.observeLatency(latFirstToken, s.ri.cluster(), d.Seconds())
	s.ri.update(func(x *reqInfo) { x.ttft = d })
}

func (s *streamOut) write(str string) error {
	if _, err := io.WriteString(s.w, str); err != nil {
		return err
	}
	if s.fl != nil {
		s.fl.Flush()
	}
	return nil
}

func (s *streamOut) oai(delta Map, fr any) string {
	b, _ := json.Marshal(Map{"id": s.oid, "object": "chat.completion.chunk", "created": s.created, "model": s.c.Model, "choices": []Map{{"index": 0, "delta": delta, "finish_reason": fr}}})
	return "data: " + string(b) + "\n\n"
}

func (s *streamOut) status() string {
	eta, tps, haveETA := s.measuredETA() // PRC-G-06 (eta.go); before s.g.mu so the two locks are never nested
	s.g.mu.Lock()
	st := Map{"job": s.j.ID, "stage": s.j.Stage, "progress": math.Round(s.j.Progress*1000) / 1000, "eta_s": math.Round(s.j.EtaS*100) / 100}
	if haveETA {
		st["eta_s"], st["eta_basis"], st["tokens_per_s"] = math.Round(eta*100)/100, "tokens_per_s", math.Round(tps*100)/100
	}
	if s.j.Nexus != nil {
		st["nexus"] = copyNexusMap(s.j.Nexus) // ADR-061 NI1; the stream belongs to the job's own key
	}
	b, _ := json.Marshal(st)
	s.g.mu.Unlock()
	return ": p2p " + string(b) + "\n\n"
}

func (s *streamOut) begin() {
	s.started = true
	h := s.w.Header()
	if s.c.sse() {
		h.Set("Content-Type", "text/event-stream")
	} else {
		h.Set("Content-Type", "application/x-ndjson")
	}
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	s.g.servedOf(s.j, s.c).setHeaders(h)
	s.w.WriteHeader(200)
	if s.c.isDialect() {
		s.dialectBegin() // named events only; no ": p2p" status comments in these dialects (api_dialects_out.go)
		return
	}
	if s.c.API == "openai" {
		s.write(s.status())
		s.write(s.oai(Map{"role": "assistant", "content": ""}, nil))
	} else if s.c.API == "completions" {
		s.write(s.status())
	}
}

func (s *streamOut) chunk(ch Map) error {
	if !s.started {
		s.begin()
	}
	msg, _ := ch["message"].(Map)
	piece := contentOf(msg)
	if msg == nil {
		piece, _ = ch["response"].(string)
	}
	tc := FilterToolCalls(msg["tool_calls"], s.c.Tools)
	// PRV-23b Think: reasoning goes out on its own (reasoning_content / thinking), never into the answer text, its
	// token budget or the usage count of the answer.
	if th, _ := msg["thinking"].(string); th != "" && len(th) <= maxReasoningBytes {
		s.firstToken()
		switch s.c.API {
		case "openai":
			if err := s.write(s.oai(Map{"reasoning_content": th}, nil)); err != nil {
				return err
			}
		case "ollama":
			b, _ := json.Marshal(Map{"model": s.c.Model, "created_at": time.Now().UTC().Format(time.RFC3339Nano),
				"message": Map{"role": "assistant", "content": "", "thinking": th}, "done": false})
			if err := s.write(string(b) + "\n"); err != nil {
				return err
			}
		case apiAnthropic, apiResponses:
			if err := s.dialectThinking(th); err != nil {
				return err
			}
		}
	}
	if piece != "" || len(tc) > 0 {
		s.firstToken() // the first text or tool call is about to be written
	}
	if piece != "" {
		s.acc.WriteString(piece)
	}
	s.calls = append(s.calls, tc...)
	s.n++
	s.g.mu.Lock()
	s.j.Progress = math.Min(0.95, float64(s.n)/s.budget)
	s.g.mu.Unlock()
	if done, _ := ch["done"].(bool); done {
		s.final = ch
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	switch s.c.API {
	case apiAnthropic, apiResponses:
		// Tool calls are sent whole at the end (dialectFinish), as for the OpenAI dialect.
		if piece != "" {
			return s.dialectText(piece)
		}
	case "completions":
		if piece != "" {
			if err := s.write(s.cmplChunk(piece, nil)); err != nil {
				return err
			}
		}
		if s.n%16 == 0 {
			return s.write(s.status())
		}
	case "openai":
		if piece != "" {
			if err := s.write(s.oai(Map{"content": piece}, nil)); err != nil {
				return err
			}
		}
		if s.n%16 == 0 {
			return s.write(s.status())
		}
	case "ollama":
		m := Map{"role": "assistant", "content": piece}
		if len(tc) > 0 {
			m["tool_calls"] = tc
		}
		b, _ := json.Marshal(Map{"model": s.c.Model, "created_at": now, "message": m, "done": false})
		return s.write(string(b) + "\n")
	default:
		b, _ := json.Marshal(Map{"model": s.c.Model, "created_at": now, "response": piece, "done": false})
		return s.write(string(b) + "\n")
	}
	return nil
}

func (s *streamOut) errorEvent(e *apiErr) {
	if s.c.isDialect() {
		s.dialectError(e)
		return
	}
	if s.c.sse() {
		b, _ := json.Marshal(Map{"error": Map{"message": e.msg, "type": e.code}})
		s.write("data: " + string(b) + "\n\n")
		return
	}
	m := Map{"error": e.msg}
	if e.code == jobMovedRestartCode {
		m["code"] = e.code // stable code a client keys on to restart the request (job_failover.go)
	}
	b, _ := json.Marshal(m)
	s.write(string(b) + "\n")
}

func (s *streamOut) finish() (int, int) {
	txt := s.acc.String()
	p, k := s.g.answerTokens(s.final, s.body, txt)
	if s.c.isDialect() {
		s.dialectFinish(p, k)
		return p, k
	}
	if s.c.API == "completions" {
		s.write(s.withEngine(s.cmplChunk("", finishReason(s.final))))
		if s.c.IncludeUsage {
			b, _ := json.Marshal(Map{"id": s.oid, "object": "text_completion", "created": s.created, "model": s.c.Model, "choices": []Map{},
				"usage": Map{"prompt_tokens": p, "completion_tokens": k, "total_tokens": p + k}})
			s.write("data: " + string(b) + "\n\n")
		}
		s.write("data: [DONE]\n\n")
		return p, k
	}
	if s.c.API == "openai" {
		fr := "stop"
		if s.final["done_reason"] == "length" {
			fr = "length"
		}
		if len(s.calls) > 0 {
			s.write(s.oai(Map{"tool_calls": toOpenAICalls(s.calls)}, nil))
			fr = "tool_calls"
		}
		s.write(s.withEngine(s.oai(Map{}, fr))) // the last chunk says what answered (served_engine.go)
		if s.c.IncludeUsage {
			b, _ := json.Marshal(Map{"id": s.oid, "object": "chat.completion.chunk", "created": s.created, "model": s.c.Model, "choices": []Map{},
				"usage": Map{"prompt_tokens": p, "completion_tokens": k, "total_tokens": p + k}})
			s.write("data: " + string(b) + "\n\n")
		}
		s.write("data: [DONE]\n\n")
		return p, k
	}

	dr := "stop"
	if d, ok := s.final["done_reason"].(string); ok {
		dr = d
	}
	last := Map{"model": s.c.Model, "created_at": time.Now().UTC().Format(time.RFC3339Nano), "done": true, "done_reason": dr, "prompt_eval_count": p, "eval_count": k}
	s.g.servedOf(s.j, s.c).stamp(last)
	if s.c.API == "generate" {
		last["response"] = ""
	} else {
		last["message"] = Map{"role": "assistant", "content": ""}
	}
	b, _ := json.Marshal(last)
	s.write(string(b) + "\n")
	return p, k
}

// Package gateway implements the gated gateway peer (SPEC.md).
// config.go: environment configuration. SECURITY: fail closed on weak/missing secrets (CWE-798).
package gateway

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/uploads"
)

// Cluster is one routing tier, aliased from internal/registry (ADR-051 R-3).
type Cluster = registry.Cluster

// Config holds all gateway settings (GATEWAY_* env vars).
type Config struct {
	Listen, GatewayID, AdminKey, EnrollToken, OllamaURL, SigningKey, StateFile, TLSCert, TLSKey string
	LocalVRAMGB                                                                                 float64
	Clusters                                                                                    []Cluster
	DistributedModels                                                                           []string
	RoutingMode                                                                                 string
	MaxBodyBytes                                                                                int64
	IPRateRPS, IPRateBurst, KeyRateRPS, KeyRateBurst                                            float64
	MaxConcurrentPerKey, MaxConcurrentGlobal, AuthFailLimit                                     int
	DefaultMonthlyTokens                                                                        int64
	HeartbeatTimeoutSec, RebalanceIntervalSec, NodeTimeoutSec                                   float64
	CompressMinBytes, ContextBudgetTokens                                                       int
	// MaxOutputTokens (GATEWAY_MAX_OUTPUT_TOKENS) is the default and the cap for the tokens one
	// request may generate (options.go capOutput; CWE-770).
	MaxOutputTokens   int
	AllowPrivateNodes bool
	// NodePrivateHosts (GATEWAY_NODE_PRIVATE_HOSTS, comma-separated host:port, default empty) are the nodes that may sit
	// on a private address while GATEWAY_ALLOW_PRIVATE_NODES is off (node_dial.go). Never a cloud metadata address.
	NodePrivateHosts []string
	// TierPromptCheck (GATEWAY_TIER_PROMPT_CHECK, on|off, default on): each lower-tier note is checked against the
	// original prompt; a drifted note is dropped and the climb stops (prompt_check.go, PRC-G-08).
	TierPromptCheck   bool
	AllowInsecureHTTP bool
	// TrustedProxies (GATEWAY_TRUSTED_PROXIES) and ClientIPHeader (GATEWAY_CLIENT_IP_HEADER): whose forwarded client
	// address is believed, and in which header (client_ip.go). Empty = the connection's own address, always.
	TrustedProxies []netip.Prefix
	ClientIPHeader string

	P2POnly bool
	// NodeListen (GATEWAY_NODE_LISTEN, e.g. 0.0.0.0:8090) turns on the node attachment
	// listener (node_attach.go): NODE-SPEC nodes connect to it directly. Empty = off.
	// NodeKeyFile (GATEWAY_NODE_KEY_FILE) holds the private Ed25519 seed that signs node
	// commands (created 0600 if missing). NodePQKeyFile (GATEWAY_NODE_PQ_KEY_FILE, optional)
	// holds the private ML-DSA-65 seed (64 hex chars, created 0600 if missing) so NEXUS swarm
	// grants are signed as v2 hybrid Ed25519 + ML-DSA-65 envelopes (PRC-F-20, NTI-106).
	// NodePubKeyFile (GATEWAY_NODE_PUBKEY_FILE, optional) receives the public key for nodes.
	// NodeAllowedPeers (GATEWAY_NODE_ALLOWED_PEERS, optional, comma-separated 40-hex peer ids)
	// restricts which node identities may attach.
	NodeListen, NodeKeyFile, NodePubKeyFile string
	// NodePQKeyFile (GATEWAY_NODE_PQ_KEY_FILE, optional) holds a 32-byte ML-DSA-65 seed
	// (64 lowercase hex chars, created 0600 if missing) so gateway-issued NEXUS swarm grants
	// use v2 hybrid Ed25519 + ML-DSA-65 envelopes (PRC-F-20, FIPS 204). Empty = v1 Ed25519 only.
	NodePQKeyFile    string
	NodeAllowedPeers []string
	// AdminAllowCIDRs (GATEWAY_ADMIN_ALLOW_CIDRS, optional, comma-separated CIDR blocks or addresses) limits
	// the admin API paths to those client addresses (admin_observe.go). The address is the TCP peer.
	AdminAllowCIDRs []string
	// AdminHistoryFile (GATEWAY_ADMIN_HISTORY_FILE, optional) keeps the admin usage history and audit trail
	// across restarts (owner-only JSON, admin_observe.go); AdminHistoryDays (default 30, 1..90) is how long
	// audit events are kept.
	AdminHistoryFile string
	AdminHistoryDays int
	// NodeRequireApproval (GATEWAY_NODE_REQUIRE_APPROVAL, default false) keeps every newly
	// attached node out of routing until an admin approves its peer id; the approval caps the
	// hardware the gateway believes (node_approval.go). NodeApprovalsFile
	// (GATEWAY_NODE_APPROVALS_FILE, optional) stores approvals owner-only across restarts.
	NodeRequireApproval bool
	// NodeOpenEnrollment (GATEWAY_NODE_OPEN_ENROLLMENT, default false) lets a node attach WITHOUT the
	// enrollment token (docs/features/open-enrollment.md). Such nodes are always routed at the
	// public trust level, at most NodeOpenMax (GATEWAY_NODE_OPEN_MAX, default 20) at a time.
	NodeOpenEnrollment bool
	NodeOpenMax        int
	// NodeOpenPerAddressDay (GATEWAY_NODE_OPEN_PER_ADDRESS_DAY, default 3, 1..1000) and NodeOpenPerRangeDay
	// (GATEWAY_NODE_OPEN_PER_RANGE_DAY, default 10, 1..10000) bound the NEW open-enrolled node keys a day from one
	// address (IPv4 /32, IPv6 /64) and one range (IPv4 /24, IPv6 /56) (enroll_limits.go, rank 9c).
	NodeOpenPerAddressDay, NodeOpenPerRangeDay int
	// Reputation (reputation.go, rank 9a; docs/features/node-reputation.md): Reputation (GATEWAY_REPUTATION,
	// default false) scores public nodes, gives new ones little traffic and quarantines a bad record;
	// ReputationHalfLifeDays (GATEWAY_REPUTATION_HALF_LIFE_DAYS, default 7, 0.01..365) is how fast old behaviour
	// fades; ReputationQuarantine (GATEWAY_REPUTATION_QUARANTINE, default 0.25, 0.01..0.9) the score below which a
	// node with enough record is quarantined; ReputationFile (GATEWAY_REPUTATION_FILE, optional) keeps the records
	// owner-only across restarts.
	Reputation             bool
	ReputationHalfLifeDays float64
	ReputationQuarantine   float64
	ReputationFile         string
	// Output checks of public nodes (output_checks.go, rank 9b; docs/features/node-output-checks.md), all need
	// Reputation: CanaryFile (GATEWAY_CANARY_FILE, optional) is the operator's pool of known-answer prompts;
	// CanaryEvery (GATEWAY_CANARY_EVERY, default 50, 2..10000) the chance 1 in N of a canary after a completed public
	// request; DuplicateShare (GATEWAY_DUPLICATE_SHARE, default 0 = off, 0..0.5) the share of temperature-0 requests
	// re-run on a trusted node; DuplicateMinSimilarity (GATEWAY_DUPLICATE_MIN_SIMILARITY, default 0.5, 0.05..1) the
	// word overlap below which a duplicate is a mismatch.
	CanaryFile             string
	CanaryEvery            int
	DuplicateShare         float64
	DuplicateMinSimilarity float64
	// Contributor credits (credits.go, rank 9c; docs/features/contributor-credits.md), no money: Credits
	// (GATEWAY_CREDITS, default false) books tokens that approved nodes serve to the contributor key named in their
	// approval; CreditsHoldDays (GATEWAY_CREDITS_HOLD_DAYS, default 7, 0.01..90) is how long they wait before they can
	// be spent (a strike voids them); CreditsFile (GATEWAY_CREDITS_FILE, optional) keeps the ledger owner-only across
	// restarts. Needs GATEWAY_REPUTATION and GATEWAY_NODE_REQUIRE_APPROVAL; with GATEWAY_REDIS_URL the ledger is shared
	// in Redis (credits_shared.go, PRC-B-32) and CreditsFile is refused.
	Credits         bool
	CreditsHoldDays float64
	CreditsFile     string
	// CreditsSolvedBonusPct (GATEWAY_CREDITS_SOLVED_BONUS_PCT, default 0 = off, 0..50) is P11-8 (run_bonus.go): an
	// agent run that ends completed with its last test result passing adds a bonus of this percent of the model
	// tokens it used, split over the small-model, top-tier and tools-node contributors that worked on it.
	CreditsSolvedBonusPct float64
	// CreditsNexusSaved (GATEWAY_CREDITS_NEXUS_SAVED, default false; owner decision 2026-12-12, opt-in) also credits
	// prompt tokens a NEXUS node reports it saved by packing the prompt, like served tokens, capped by the request's
	// own size so the most one request can earn does not rise (credits.go nexusSavedCredit). Needs GATEWAY_CREDITS.
	CreditsNexusSaved bool
	// Contributor accounts (contributor_accounts.go, PRC-B-31; docs/features/contributor-accounts.md):
	// ContributorAccounts (GATEWAY_CONTRIBUTOR_ACCOUNTS, default "off") is off|on|require: "on" lets people who signed
	// in with an account (MFA-only scope "contribute") bind node keys to it, and a bound node's credits go to that
	// account; "require" also refuses to approve a public-level node that is not bound. Needs GATEWAY_ACCOUNTS_ACCEPT=on
	// and GATEWAY_NODE_REQUIRE_APPROVAL=true. ContributorAccountsFile (GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE, optional)
	// keeps bindings owner-only across restarts (not with GATEWAY_REDIS_URL: then they live in Redis).
	// ContributorMaxNodes (GATEWAY_CONTRIBUTOR_MAX_NODES, default 8, 1..1000) caps nodes per account.
	ContributorAccounts     string
	ContributorAccountsFile string
	ContributorMaxNodes     int
	// ContributorTermsVersion (GATEWAY_CONTRIBUTOR_TERMS_VERSION, optional, 1..32 of A-Z a-z 0-9 . _ -) is the
	// version of the contributor terms in force: an approval must record it, and an approval that records another
	// version no longer counts (the node gets no work until it is approved again). Needs node approval.
	ContributorTermsVersion string
	// ReplicaRelay (GATEWAY_REPLICA_RELAY, default false) is gateway replicas phase 2 (shared_relay.go): every
	// replica sharing GATEWAY_REDIS_URL routes the nodes attached to the other replicas, relaying the jobs through
	// Redis. Needs GATEWAY_REDIS_URL and GATEWAY_NODE_KEY_FILE (the deployment's shared node key, also on
	// replicas without GATEWAY_NODE_LISTEN, where the file must already exist).
	ReplicaRelay bool
	// UploadShared (GATEWAY_UPLOAD_SHARED, default false; PRC-A-02 / PRC-B-09, shared_files.go): the upload
	// staging directory and the attachment store live on a volume every replica mounts (ReadWriteMany), and
	// their indexes are kept consistent with a lock and a version in Redis, so any replica serves any upload
	// session and any file. Needs GATEWAY_REDIS_URL.
	UploadShared bool
	// NodeSessions (GATEWAY_NODE_SESSIONS, "local" default | "shared"; PRC-A-06 / PRC-B-01,
	// shared_node_sessions.go): with "shared", pending hellos and session tokens (digests only) are recorded in
	// Redis, and a node call that lands on another replica than the node's home is forwarded there through
	// Redis, so node traffic needs no source-IP affinity. "failover" (PRC-B-01a, shared_node_failover.go) is
	// "shared" plus option C step 2: a sealed session record lets another replica take over a stopped holder's
	// sessions without a new sign-in, and relayed chat jobs go through a command queue and job event stream in
	// Redis, so they survive the holder's crash. Needs GATEWAY_REPLICA_RELAY.
	NodeSessions string
	// RelaySharedVRAM (GATEWAY_RELAY_SHARED_VRAM, default false; PRC-B-16): attached nodes, local and relayed,
	// also take GPU memory reservations in Redis keyed by peer id, so replicas cannot together over-commit an
	// attached node. Needs GATEWAY_REPLICA_RELAY.
	RelaySharedVRAM bool
	// RelayTraceJoin (GATEWAY_RELAY_TRACE_JOIN, default false; PRC-B-41): a relayed job carries the caller's
	// trace context inside the signed forward request, and the home replica records its spans in the same
	// trace. Needs GATEWAY_REPLICA_RELAY; it records nothing unless GATEWAY_TRACING=otlp.
	RelayTraceJoin bool
	// Host runners (ADR-028, docs/features/tandemforge-interop.md section 2.2). A sandbox record's
	// "isolation" says where a peer runs code: "container" (p2psandbox, the default when the field
	// is absent), "host-os" (on the host inside an OS sandbox) or "policy-only" (on the host with
	// command lists only, INSECURE). AcceptHostRunners (GATEWAY_ACCEPT_HOST_RUNNERS, default
	// false) lets code go to "host-os" peers; AcceptPolicyOnlyRunners
	// (GATEWAY_ACCEPT_POLICY_ONLY_RUNNERS, default false, needs the first) to "policy-only" peers
	// too; PublicHostCode (GATEWAY_PUBLIC_HOST_CODE, default false, needs the first) lets code
	// with origin public_network reach either kind.
	// SECURITY: deny by default (NIST AC-4, CM-7); a peer this gateway does not accept is treated
	// as having no runner at all, so no code path can send it code.
	AcceptHostRunners bool
	// NetAcceptUnconfined (GATEWAY_NET_ACCEPT_UNCONFINED, default false) lets web tools go to a node whose web
	// runner reports network "unconfined": the built-in (native) web runner started without its sandbox
	// (P2P_WEB_NATIVE=unsandboxed, ADR-057 NB7). SECURITY-WARNING: such a runner still sends pages through its
	// egress proxy, but nothing stops a compromised runner from reaching the volunteer's LAN; opt-in only
	// (maintainer decision 2026-12-07). The node must opt in too (web_allow_unconfined).
	NetAcceptUnconfined bool
	// ToolHost (GATEWAY_TOOL_HOST: any | gateway | tools-node, default any) chooses which nodes may host tools
	// (copies, runs, web, compose; ADR-037 P3, tool_host.go). LocalToolPeers (GATEWAY_LOCAL_TOOL_PEERS, comma-separated
	// 40-hex peer ids) names the gateway's own tools nodes; they are routed at trust "private".
	// SECURITY: "gateway" needs at least one local peer, so it cannot silently mean "no tools anywhere" (CWE-636).
	ToolHost       string
	LocalToolPeers []string
	// Sandbox (GATEWAY_SANDBOX: off | local, default off; ADR-037 P3b, EXPERIMENTAL) runs a built-in tools node in
	// this process (gateway_sandbox.go): it attaches to this gateway's node listener at SandboxNodeURL
	// (GATEWAY_SANDBOX_NODE_URL, with the optional CA bundle GATEWAY_SANDBOX_NODE_CA_FILE), keeps its key and project
	// copies in SandboxDataDir (GATEWAY_SANDBOX_DATA_DIR) and sends signed jobs to the p2psandbox runner at
	// SandboxSocket (GATEWAY_SANDBOX_SOCKET). Its peer id is added to LocalToolPeers at start-up.
	// SECURITY: off by default (NIST CM-7); every path must be absolute and the URL https:// (http:// only to a
	// loopback address), checked in Validate (CWE-20, CWE-319).
	Sandbox, SandboxSocket, SandboxDataDir, SandboxNodeURL, SandboxNodeCAFile string
	AcceptPolicyOnlyRunners                                                   bool
	PublicHostCode                                                            bool
	NodeApprovalsFile                                                         string
	MaxAttachmentBytes                                                        int64
	AttachmentDir                                                             string
	// Trust levels (trust.go, docs/features/gateway-trust-levels.md). NodeTrust
	// (GATEWAY_NODE_TRUST, "trusted" or "public", default "trusted") is the level of every node
	// that enrolls or attaches without an approval level; "private" is refused because every
	// holder of the shared enrollment token would get it. DefaultMinTrust
	// (GATEWAY_DEFAULT_MIN_TRUST, "private", "trusted" or "public", default "trusted") is the
	// level of keys without their own min_trust.
	NodeTrust       string
	DefaultMinTrust string
	// Upload sessions (uploads_api.go, docs/features/upload-sessions.md). UploadDir
	// (GATEWAY_UPLOAD_DIR, default <AttachmentDir>/staging) must be on the same filesystem as
	// AttachmentDir. Byte sizes and counts are bounded in Validate (CWE-770).
	UploadDir               string
	UploadMaxFileBytes      int64   // GATEWAY_UPLOAD_MAX_FILE_BYTES, default 1 GiB
	UploadPartBytes         int64   // GATEWAY_UPLOAD_PART_BYTES, default 8 MiB (64 KiB..64 MiB)
	UploadSessionTTLSec     float64 // GATEWAY_UPLOAD_SESSION_TTL_SEC, default 86400
	UploadOwnerQuotaBytes   int64   // GATEWAY_UPLOAD_OWNER_QUOTA_BYTES, default 10 GiB (stored + staged)
	UploadStagingQuotaBytes int64   // GATEWAY_UPLOAD_STAGING_QUOTA_BYTES, default 20 GiB (all open sessions)
	UploadMaxOpenSessions   int     // GATEWAY_UPLOAD_MAX_OPEN_SESSIONS, default 8 per key
	// UploadAllowedExtensions (GATEWAY_UPLOAD_ALLOWED_EXTENSIONS, comma list) narrows the
	// built-in type allow-list (internal/uploads/policy.go); empty = every built-in type.
	UploadAllowedExtensions []string
	// ScanClamdAddr (GATEWAY_SCAN_CLAMD_ADDR, "unix:/path" or "tcp:host:port") turns on
	// malware scanning: new files stay quarantined until clamd reports them clean.
	ScanClamdAddr string

	// Retention (admin_data_api.go, docs/features/retention-and-data-deletion.md).
	// FileRetentionSec (GATEWAY_FILE_RETENTION_SEC) is how long an uploaded file is kept;
	// ArtifactRetentionSec (GATEWAY_ARTIFACT_RETENTION_SEC) the same for a job output
	// registered without its own lifetime. 0 keeps them until deleted. Workspace records
	// follow their project and exports follow ExportTTLSec.
	FileRetentionSec     float64
	ArtifactRetentionSec float64

	// WorkspaceSync (GATEWAY_WORKSPACE_SYNC, default false; node_workspace.go,
	// docs/features/node-workspace-sync.md) lets project editors copy a workspace onto an
	// attached node. Off by default because the files then leave the gateway.
	WorkspaceSync bool
	// LicencePools (GATEWAY_LICENCE_POOLS, default false; LIC-10, docs/features/licence-routing.md §9.4)
	// lets a request route to a model whose OPTIONAL runtime manifest units do not fit its licence set,
	// with those units left out, but only on nodes that list the `licence_pool_v1` feature (a NEXUS
	// backend that loads without them). Off: every manifest unit is required (stricter, the D31 rule).
	LicencePools bool
	// LicenceAttesters (GATEWAY_LICENCE_ATTESTERS, default empty = off; LIC-7b, licence_attest.go) lists up to 16
	// attached node peer ids (40 hex) whose licence report, bound to the catalogue's pinned digest, may fill a
	// model's MISSING catalogue licence for routing. List only nodes the operator runs: their report is trusted.
	LicenceAttesters []string
	// WorkspaceTools (GATEWAY_WORKSPACE_TOOLS, default false; node_workspace_tools.go,
	// docs/features/node-workspace-tools.md) lets project members run workspace tools on a
	// project's node copy (viewers read tools, editors write tools). Needs WorkspaceSync.
	WorkspaceTools bool
	// AgentRuns (GATEWAY_AGENT_RUNS, default false; agent_runs.go, docs/features/agent-runs.md)
	// turns on durable agent runs (/v1/agents/runs). Tools in a run also need WorkspaceTools.
	AgentRuns bool
	// RemoteControl (GATEWAY_REMOTE_CONTROL, default false; remote_control.go, SHP-N9): a phone paired with a key
	// follows that key's agent runs and answers their approvals on /remote. Needs AgentRuns.
	RemoteControl bool
	// AutoImprove (GATEWAY_AUTO_IMPROVE, default false; missions.go,
	// docs/features/autopilot-and-auto-improve.md) turns on experimental Auto Improve missions:
	// background model requests that only write proposals. It also needs the owner's per-project
	// toggle and an explicit mission start (ADR-022).
	AutoImprove bool
	// AutoImproveFormat (GATEWAY_AUTO_IMPROVE_FORMAT, default true): the Auto Improve model call carries the JSON Schema of
	// its answer so nodes that support it constrain the output to valid proposal JSON (missions_improve_quality.go). The
	// schema is fixed gateway data; false sends the plain call.
	AutoImproveFormat bool
	// Experience (GATEWAY_EXPERIENCE, default false; experience.go, ADR-023 slice S1) keeps signed-later records of
	// what worked in Autopilot runs (tool sequences, task-type outcomes per model and environment, admin-written facts)
	// without project text. ExperienceMaxRecords (GATEWAY_EXPERIENCE_MAX_RECORDS, default 5000, 100..100000) caps
	// the store; the lowest-evidence records drop first.
	Experience           bool
	ExperienceMaxRecords int
	// ExperienceHints (GATEWAY_EXPERIENCE_HINTS, default false; experience_hints.go, ADR-023 slice S1b) adds one
	// fixed-text line to each Autopilot work run's task: the tool order of this gateway's own best-supported recipe
	// (and antipattern) for the same task type, environment and model. Needs Experience. Off keeps prompts unchanged.
	ExperienceHints bool
	// ExperienceShare (GATEWAY_EXPERIENCE_SHARE, default false; experience_share.go, ADR-023 slice S3) sends this
	// gateway's own route, recipe and antipattern records to its federation hub for the other members.
	// ExperienceAcceptTrust (GATEWAY_EXPERIENCE_ACCEPT_TRUST, default none) is the lowest origin level of records
	// from other members that this gateway stores: none, trusted or public. Both need Experience.
	ExperienceShare       bool
	ExperienceAcceptTrust string
	// FederationHubExperience (GATEWAY_FEDERATION_HUB_EXPERIENCE, default false) lets a hub relay experience
	// records between its approved members. The hub checks and stamps them; it stores none.
	FederationHubExperience bool
	// SelfTraining (GATEWAY_SELF_TRAINING, default false; selftrain.go, ADR-023 slice S2c) lets the gateway send idle
	// evaluation jobs (`eval_job`: short questions with known answers) to attached nodes that opted in and report
	// idle, and keep pass counts per model digest and environment. SelfTrainingScoreTrust
	// (GATEWAY_SELF_TRAINING_SCORE_TRUST, default trusted) is the lowest node trust level that is measured;
	// SelfTrainingEvalHours (GATEWAY_SELF_TRAINING_EVAL_HOURS, default 24, 1..720) is the least time between two
	// measurements of the same model in the same environment.
	SelfTraining           bool
	SelfTrainingScoreTrust string
	SelfTrainingEvalHours  int
	// Autopilot (GATEWAY_AUTOPILOT, default false; missions_autopilot.go) turns on experimental
	// Autopilot missions: they run the owner's acceptance checks in the sandbox and start agent
	// runs whose writes wait for approval. Needs AgentRuns, WorkspaceTools and Exec != off.
	Autopilot bool
	// AutopilotModelSizes (GATEWAY_AUTOPILOT_MODEL_SIZES, "name=billions,..."): operator override of the parameter size
	// used to size a mission's attempt budget (missions_autopilot.go attemptPolicy). A hint only: it grants no access.
	AutopilotModelSizes map[string]float64
	// AutopilotAssistModels (GATEWAY_AUTOPILOT_ASSIST_MODELS, comma list, default empty = off): EXPERIMENTAL models an owner
	// may name as a mission's assist model, for example an Ollama cloud model. The assist model plans every cycle and takes
	// over the agent runs after the first escalation. SECURITY: it is an allow-list (deny by default, NIST AC-3); a cloud
	// model sends file names, failing output and read file contents off the machine, so only list models you accept that for.
	AutopilotAssistModels []string
	// AutopilotAssistByScore (GATEWAY_AUTOPILOT_ASSIST_BY_SCORE, default off; PRC-B-60, tool-capability plan item 9): when a
	// new Autopilot mission names no assist_model, pick the allow-listed assist model with the best stored scorecard score
	// (scripts/toolcall_scorecard.py --save-score, GATEWAY_TOOL_SCORES_FILE) that the key may use and that scores above the
	// mission model. No stored score for any candidate = no assist model. It never widens the allow-list (NIST AC-3).
	AutopilotAssistByScore bool
	// AgentToolShortlist (GATEWAY_AGENT_TOOL_SHORTLIST, default 8, 0-32; 0 = off): most tools an agent run advertises
	// per step to a model below 8 billion parameters (agent_shortlist.go). The run's tool policy is not changed by it.
	AgentToolShortlist int
	// EditLint (GATEWAY_EDIT_LINT, default true): after replace_in_file or apply_patch wrote a file, the read-only
	// checker for its type (`diagnostics`) runs and its findings come back in the edit's result (edit_lint.go).
	// SECURITY: it runs only where the caller's key may run code (GATEWAY_EXEC); false switches it off (NIST CM-7).
	EditLint bool
	// RunAffinity (GATEWAY_RUN_AFFINITY, default true): an agent run's next model call prefers, inside its tier, the
	// node that served its previous call while that node is free, so the run's prompt prefix stays in one KV cache
	// (run_affinity.go, P11-2). Ordering only: it never adds a node a filter removed. false turns it off.
	RunAffinity bool
	// AgentWriteGuard (GATEWAY_AGENT_WRITE_GUARD, default true): for write_file calls of agent runs, line breaks that
	// arrived as backslash-n are written as line breaks when the file type proves it, a Python or Go file that
	// cannot parse is answered instead of written, and the result carries the lint gate's findings
	// (agent_write_guard.go). SECURITY: it acts before the approval prompt, never after; false switches it off.
	AgentWriteGuard bool
	// AutopilotPlanFormat (GATEWAY_AUTOPILOT_PLAN_FORMAT, default true): the Autopilot planning call carries the JSON Schema
	// of a plan so nodes that support it constrain the answer to valid JSON (missions_plan_format.go). The schema is fixed
	// gateway data; false sends the plain call.
	AutopilotPlanFormat bool
	// AutopilotRepoMap (GATEWAY_AUTOPILOT_REPO_MAP, default true): the Autopilot plan prompt lists what the files named in
	// the failing output define (kind, name, line; missions_repo_map.go). Names only, bounded; false leaves it out.
	AutopilotRepoMap bool
	// AutopilotTerse (GATEWAY_AUTOPILOT_TERSE, default false): the Autopilot work prompt asks for short output (no
	// explanations or repeated code in replies; the plan prompt stays the default, see workSystemTerse). On CPU a 7B model writes
	// about 5 tokens a second and writing was about 85% of model time in eval round 8, so fewer written tokens is the
	// largest time saving. Off keeps the prompts byte-for-byte unchanged, so earlier eval rounds stay comparable.
	AutopilotTerse bool
	// AutopilotAutoTest (GATEWAY_AUTOPILOT_AUTO_TEST, default false): in an Autopilot work run, after a step that changed
	// a file, the gateway runs the mission's tests itself (run_tests with the mission's tests check) and shows the result
	// to the model with that step's tool results. This saves the model's own run_tests call and the "done" reply the
	// finish guard sends back. The call is budgeted and approved like a model call. Needs a tests check and run_tests.
	AutopilotAutoTest bool
	// AutopilotProtectTests (GATEWAY_AUTOPILOT_PROTECT_TESTS, default false): Autopilot work runs may not write test
	// files (test_*.py, *_test.go, *.test.js and the like; testFileName). For goals of the kind "make the tests pass"
	// the tests are the judge: a write to them is refused at once (test_file_protected) instead of costing a cycle.
	// Leave it off when the goal is to write or fix tests.
	AutopilotProtectTests bool
	// AutopilotRollback (GATEWAY_AUTOPILOT_ROLLBACK, default true): Autopilot saves a snapshot of the project copy at each
	// new best check score and restores it when an attempt makes the score worse (missions_rollback.go). Needs a node with
	// the workspace snapshot tools; elsewhere it is skipped.
	AutopilotRollback bool
	// AutopilotBestOfN (GATEWAY_AUTOPILOT_BEST_OF_N, default 3, 1-4; 1 = off): most agent runs one task gets when the model
	// is under 8B parameters, each from the best state (needs rollback; missions_best_of_n.go). SECURITY: bounded compute
	// (SC-5); every run keeps its approvals and caps.
	AutopilotBestOfN int
	// AutopilotAssistMaxCalls (GATEWAY_AUTOPILOT_ASSIST_MAX_CALLS, default 40, 1-1000): most plans plus agent runs one mission
	// gives its assist model; then the mission goes on with its own model. SECURITY: bounds cloud cost and data sent (SC-5).
	AutopilotAssistMaxCalls int
	// AutopilotAutoApprove (GATEWAY_AUTOPILOT_AUTO_APPROVE, default false): EXPERIMENTAL. Lets an owner start an Autopilot
	// mission with Auto-approve, where every write and exec call of its agent runs is approved by the gateway instead of a
	// person. SECURITY-WARNING: removes the human review step (OWASP LLM06 excessive agency); for throw-away or trusted
	// projects only. Every auto-approved call is logged and shown in the mission's events.
	AutopilotAutoApprove bool
	// AutopilotAutoApproveGuard (GATEWAY_AUTOPILOT_AUTO_APPROVE_GUARD, default true): with Auto-approve, writes to protected
	// paths (CI configuration, VCS internals, credential and key files, .env) and content that looks like a credential are
	// left to a person. SECURITY-WARNING: false removes that last check (INSECURE, throw-away stacks only).
	AutopilotAutoApproveGuard bool
	// Mission caps (GATEWAY_MISSION_*): the defaults are the limits; a mission can only lower them.
	MissionMaxActive, MissionMaxPerKey, MissionMaxCycles, MissionMaxHours, MissionMinCycleS int
	MissionTokensPerDay                                                                     int64
	// MCPEndpoint (GATEWAY_MCP_ENDPOINT, default false; mcp_endpoint.go,
	// docs/features/remote-mcp-endpoint.md) turns on the remote MCP endpoint
	// /v1/projects/{id}/mcp for MCP clients such as Hermes. Needs WorkspaceTools.
	MCPEndpoint bool
	// MCPExec (GATEWAY_MCP_EXEC, default false; mcp_exec_approvals.go) lets MCP sessions opened with
	// ?access=exec call sandbox tools (run_command, run_tests, ...), each call that runs caller-chosen
	// code behind an approval of the session's key. Needs MCPEndpoint and Exec (admin or all).
	MCPExec bool
	// Flow files (flow_api.go, docs/files/flow-file.md, ADR-035). These are the gateway's ceiling;
	// a project owner's flow settings and a project's P2P-AI.md can only narrow them.
	// FlowCopyKinds (GATEWAY_FLOW_COPY_KINDS, default "universal,linux"): copy kinds this gateway
	// offers runs; add windows and macos only where those sandbox runners exist.
	// FlowSyncMethods (GATEWAY_FLOW_SYNC_METHODS, default "drafts"): drafts, shared-volume, git.
	// FlowDefaultPreset (GATEWAY_FLOW_DEFAULT_PRESET, default universal-first): the preset for
	// projects without a flow file and without an owner choice.
	// FlowAllowRegistries (GATEWAY_FLOW_ALLOW_REGISTRIES, default false): flows may ask for
	// network "registries" (still needs the owner and the egress proxy).
	// FlowMaxSteps / FlowWallMinutes (GATEWAY_FLOW_MAX_STEPS 200, GATEWAY_FLOW_WALL_MINUTES 120):
	// the most any flow may set.
	// FlowImages (GATEWAY_FLOW_IMAGES, default empty): signed image names a flow may pick, as
	// "kind=name,kind=name"; empty means flows keep the setup default image.
	FlowCopyKinds       []string
	FlowSyncMethods     []string
	FlowDefaultPreset   string
	FlowAllowRegistries bool
	FlowMaxSteps        int
	FlowWallMinutes     int
	FlowImages          map[string][]string
	// FlowWindowsBackends (GATEWAY_FLOW_WINDOWS_BACKENDS, default "vm,appcontainer,codex-elevated,windows-mxc"):
	// the Windows sandbox backends a project's Windows copies may use, in preference order.
	// SECURITY: codex-restricted is refused here (it limits neither reads nor network), so no
	// configuration can send model work to it (validateFlowConfig, NIST AC-6).
	FlowWindowsBackends []string
	// FlowLinuxBackends (GATEWAY_FLOW_LINUX_BACKENDS, default "container,linux-native,codex-linux"):
	// the Linux sandbox backends a project's Linux copies may use, in preference order (ADR-057).
	// container is the container runner (or an older host runner GATEWAY_ACCEPT_HOST_RUNNERS let in);
	// linux-native is the built-in native sandbox; codex-linux is the Codex sandbox (ADR-039 M11). SECURITY: an allow-list (validateFlowConfig);
	// the owner and the flow file can only narrow it (NIST AC-6).
	FlowLinuxBackends []string
	// ContextPool (GATEWAY_CONTEXT_POOL, default false; context_pool.go,
	// docs/features/context-pool.md) turns on the per-project context pool: builds, search and
	// outline over a project's text files (/v1/projects/{id}/context) and the context-pool
	// toolkit. Derived data is stored under GATEWAY_WORKSPACE_DIR/context-pool.
	ContextPool bool
	// OrchestrationTools (GATEWAY_ORCHESTRATION_TOOLS, default false; orchestration_tools.go) offers the experimental
	// `orchestration` toolkit (the environments tool) to runs and MCP sessions.
	OrchestrationTools bool
	// ShellSessions (GATEWAY_SHELL_SESSIONS, default false; shell_session_tools.go) offers the shell-session
	// toolkit: long-running processes in the sandbox runner of the node holding a project's copy. Needs
	// WORKSPACE_TOOLS and an EXEC that covers the key; a session holds that node's runner while it is open.
	ShellSessions bool
	// ContextPoolSummaryModel (GATEWAY_CONTEXT_POOL_SUMMARY_MODEL) is the model that builds summaries when a
	// build request names none.
	ContextPoolSummaryModel string
	// ContextPoolEmbedModel (GATEWAY_CONTEXT_POOL_EMBED_MODEL) is the embedding model for chunk vectors when a
	// build asks for embeddings without naming one.
	ContextPoolEmbedModel string
	// ContextPoolSize (GATEWAY_CONTEXT_POOL_SIZE, default "standard"; contextpool/sizes.go) picks the pool's
	// size preset: "standard" (today's limits) or "large" (100 to 500 MB codebases, for machines with
	// 64 GB+ unified memory; also raises the per-project file limit to 50,000). Needs ContextPool for "large".
	ContextPoolSize string

	// ZIP exports (artifacts_api.go, docs/features/artifacts-and-exports.md).
	// ExportTTLSec (GATEWAY_EXPORT_TTL_SEC, default 604800 = 7 days) is how long an export
	// ZIP is kept; ExportMaxFiles (GATEWAY_EXPORT_MAX_FILES, default 1000) caps its entries.
	ExportTTLSec   float64
	ExportMaxFiles int
	WorkspaceDir   string
	ModelVRAMGB    map[string]float64
	// RedisURL (GATEWAY_REDIS_URL, secret: may embed a password) enables shared rate limits,
	// usage and API keys across replicas; empty = single-replica, in-process state.
	// RedisPrefix (GATEWAY_REDIS_PREFIX, default "p2pgw") namespaces this deployment's keys.
	// RedisMode (GATEWAY_REDIS_MODE, default "single") is how the URL is read: "single" (one
	// server), "sentinel" (the URL names Sentinels, ?master_name= is required) or "cluster"
	// (the URL names Redis Cluster seed nodes). More hosts go in repeated ?addr=host:port.
	RedisURL, RedisPrefix, RedisMode string
	// MetricsToken (GATEWAY_METRICS_TOKEN, secret) is the bearer token for GET /metrics.
	// Empty = the endpoint does not exist (404).
	MetricsToken string
	// LogFormat (GATEWAY_LOG_FORMAT, "text" default or "json") and AccessLog
	// (GATEWAY_ACCESS_LOG, default true: one line per request with its request id) are
	// described in logging.go. Neither ever logs prompts, keys or tokens.
	LogFormat string
	AccessLog bool
	// Tracing (GATEWAY_TRACING: "off" default or "otlp") turns on OpenTelemetry request traces
	// sent as OTLP/HTTP JSON to TracingEndpoint (GATEWAY_TRACING_ENDPOINT, base URL such as
	// http://jaeger:4318; /v1/traces is appended). TracingSample (GATEWAY_TRACING_SAMPLE,
	// 0..1, default 1) is the share of requests traced. TracingTrustParent
	// (GATEWAY_TRACING_TRUST_PARENT, default false) honours a client's traceparent header.
	// TracingServiceName (GATEWAY_TRACING_SERVICE_NAME, default p2p-ai-gateway).
	// TracingHeaders (GATEWAY_TRACING_HEADERS or _FILE, secret: a hosted collector's
	// credential) are sent with every export. Spans never hold prompts, keys or tokens
	// (tracing.go).
	Tracing            string
	TracingEndpoint    string
	TracingSample      float64
	TracingTrustParent bool
	TracingServiceName string
	TracingHeaders     map[string]string
	// PlanKeyFile (GATEWAY_PLAN_KEY_FILE, optional) turns on signing of execution plans for
	// the distributed runtime (plan_sign.go). It holds a dedicated Ed25519 seed, created 0600
	// if missing, that must differ from GATEWAY_NODE_KEY_FILE (key separation). The plans'
	// gateway_id is GatewayID. Empty = plan signing is off and its endpoints answer 404.
	PlanKeyFile string
	// PlanJournalFile (GATEWAY_PLAN_JOURNAL_FILE, optional) is an append-only record of every
	// plan this gateway signs, so after a restart it still knows what was issued, to which
	// peers, and when each lease expires (the gateway-side half of the worker's PlanLedger;
	// avoids duplicate stage assignments and stale plans). Created 0600 if missing; a
	// corrupted file stops the start (fail closed). Needs PlanKeyFile. Empty = no journal.
	PlanJournalFile string
	// ShardedPipelinesFile (GATEWAY_SHARDED_PIPELINES_FILE, optional) lists the split models: for each, the
	// registered "distributed" head node and the plan template (sharded_pipelines.go). The gateway then signs a
	// fresh single-use plan for every request it sends to that head. Needs PlanKeyFile. Empty = off.
	ShardedPipelinesFile string
	// ShardDrift (GATEWAY_SHARD_DRIFT, default true) checks every split answer for broken output; ShardSampleShare
	// (GATEWAY_SHARD_SAMPLE_SHARE, default 0 = off, 0..0.5) repeats that share on the pipeline's check_stages and
	// compares with DuplicateMinSimilarity (shard_checks.go, PRC-F-37).
	ShardDrift       bool
	ShardSampleShare float64
	// HeadDriver (GATEWAY_HEAD_DRIVER*, default off) starts and supervises the C++ head driver and routes chats of models
	// with an approved signed plan to it (head_driver.go, PRC-B-21 / PRC-C-07).
	HeadDriver HeadDriverConfig
	// NexusParityListFile (GATEWAY_NEXUS_PARITY_LIST_FILE, optional) is the NEXUS Engine parity pass list
	// (nexus_parity.go, ADR-038 E3; the repository's copy is deploy/nexus/parity-pass-list.json). The gateway
	// believes a node's parity-passed models only when this list confirms them. Empty = no list: no model counts as
	// parity-passed. A bad file stops the start (fail closed). Read once at start.
	NexusParityListFile string
	// Exec (GATEWAY_EXEC: "off" default, "admin" or "all") turns on POST /v1/runs (runs.go):
	// a job runs in the sandbox runner of an attached peer. "off" answers 404. Needs
	// GATEWAY_NODE_LISTEN. RunMaxRequestBytes (GATEWAY_RUN_MAX_REQUEST_BYTES, 12 MiB) bounds the
	// request, RunMaxResultBytes (GATEWAY_RUN_MAX_RESULT_BYTES, 24 MiB) bounds a peer's result
	// for a run it was sent, and RunMaxConcurrent (GATEWAY_RUN_MAX_CONCURRENT, 4) caps runs in
	// flight, which bounds the memory runs can use.
	Exec string
	// ExecGateway (GATEWAY_EXEC_GATEWAY, off or readonly, default off) runs the gateway tools' third-party parsers in a
	// confined process (tool_executor.go, R-023, ADR-064).
	ExecGateway        string
	RunMaxRequestBytes int64
	RunMaxResultBytes  int64
	RunMaxConcurrent   int
	// OfflineLab (GATEWAY_OFFLINE_LAB: "off" default, "on") turns on POST /v1/labs (labs.go, ADR-063):
	// sandbox-only pentests of the caller's own code in a no-network lab runner. Needs Exec on.
	// OfflineLabEngines (GATEWAY_OFFLINE_LAB_ENGINES, default "native") is the allow-list of engines
	// a lab may use (native, artex). OfflineLabPublic (GATEWAY_OFFLINE_LAB_PUBLIC) lets labs run on or
	// for public-network peers (still container-only). OfflineLabMaxWallS caps a lab's wall clock and
	// OfflineLabPerKeyDay caps labs per key per day (CWE-770).
	OfflineLab          string
	OfflineLabEngines   []string
	OfflineLabPublic    bool
	OfflineLabMaxWallS  int
	OfflineLabPerKeyDay int
	// OfflineLabApprovable (GATEWAY_OFFLINE_LAB_APPROVABLE, default empty = none; "all" or tool ids, B5 part 2
	// 2026-12-12) is which lab catalogue tools that need a per-run approval (dynamic tools, password audit) a caller
	// may approve in POST /v1/labs `approve_tools`. Empty refuses every approval (deny by default, NIST AC-6).
	OfflineLabApprovable []string
	// OfflineLabRequireApproval (GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL, default empty; tool ids, 2026-12-12) makes
	// lab catalogue tools that normally run without approval (rea, checksec, the scanners) need a per-run approval
	// on this gateway. It only adds gates: a catalogue per-run tool stays per-run whatever this says. A tool listed
	// here also has to be in OfflineLabApprovable, or no caller can approve it and it never runs.
	OfflineLabRequireApproval []string
	// APIDialects (GATEWAY_API_DIALECTS, default "anthropic,responses"; "none" = off) lists the extra client dialects
	// served on the chat path (api_dialects.go): anthropic = POST /v1/messages (+ /count_tokens), responses =
	// POST /v1/responses. Same auth, rate limits and caps as /v1/chat/completions; a dialect not listed is 404.
	APIDialects []string
	// ToolOutputReducers (GATEWAY_TOOL_OUTPUT_REDUCERS, default off; "all" or a list of go_test, pytest,
	// git_status, build_log, dedup) shortens what run_tests, run_command, run_python and git_status hand back to the
	// model in agent runs (tool_output_reducers.go): passing-test, progress and repeated lines go, every error and
	// failure line stays (a fail-safe sends the original when one would be lost). Changes only what the model reads.
	ToolOutputReducers []string
	// NetTools (GATEWAY_NET_TOOLS: "off" default, "admin" or "all") turns on the internet tools
	// (net_tools.go, docs/features/web-fetch.md): web_fetch asks an approved node's web runner for
	// one public page. "admin" = admin keys only, "all" = every key. Needs GATEWAY_NODE_LISTEN and
	// GATEWAY_WORKSPACE_TOOLS. SECURITY: off by default (NIST CM-7); page text is untrusted data.
	NetTools string
	// NetAllowedHosts (GATEWAY_NET_ALLOWED_HOSTS, default empty): hosts an agent run may fetch from
	// without asking its owner: exact names, or ".domain" for a domain with its subdomains. Every
	// other host waits for the owner's approval once per run. SECURITY: an empty list is the safe
	// value (every new host asks); there is no wildcard for all hosts.
	NetAllowedHosts []string
	// NetMaxTextBytes (GATEWAY_NET_MAX_TEXT_BYTES, default 65536, 4096-1048576) is the most page
	// text one web_fetch returns; a caller's max_chars above it is lowered (CWE-770).
	NetMaxTextBytes int
	// NetSearchURL (GATEWAY_NET_SEARCH_URL, default empty) is the search provider of web_search
	// (net_lookup.go): an https address with {query} as a query parameter, for example
	// https://searx.example.org/search?q={query} or https://html.duckduckgo.com/html/?q={query}.
	// Empty = web_search is not offered. SECURITY: the query leaves for that host; in agent runs
	// the first call per run waits for the owner unless the host is on GATEWAY_NET_ALLOWED_HOSTS.
	NetSearchURL string
	// NetDocsURL (GATEWAY_NET_DOCS_URL, default empty) is the documentation service of docs_lookup:
	// an https address with {library} (path or query) and optionally {topic} (query), for example
	// https://context7.com/api/v1/{library}?type=txt&topic={topic}. Empty = docs_lookup is not
	// offered. SECURITY: the library and topic leave for that host (same approval rule).
	NetDocsURL string
	// Connectors (GATEWAY_CONNECTORS: "off" default, "admin" or "all") turns on remote MCP connectors
	// (connectors.go, ADR-058, docs/features/chat-connectors-design.md): a key holder signs in to an
	// operator-listed service with OAuth 2.1 and the gateway keeps the tokens. SECURITY: off by
	// default (NIST CM-7); tokens never leave the gateway.
	Connectors string
	// ConnectorsFile (GATEWAY_CONNECTORS_FILE) is the operator's allow-list of connectors (JSON,
	// docs/files/connectors.md). Required when Connectors is on; only listed connectors exist.
	ConnectorsFile string
	// ConnectorKeyFile (GATEWAY_CONNECTOR_KEY_FILE) holds the 32-byte AES-256-GCM key that seals
	// stored tokens (raw 32 bytes or 64 hex characters). Required when Connectors is on.
	// SECURITY: a file, never an environment value; keep it owner-only (NIST SC-12, SC-28).
	ConnectorKeyFile string
	// ConnectorStoreFile (GATEWAY_CONNECTOR_STORE_FILE, optional) keeps the sealed tokens across
	// restarts (owner-only, written atomically). Empty = memory only: people sign in again after a restart.
	ConnectorStoreFile string
	// ConnectorCallbackURL (GATEWAY_CONNECTOR_CALLBACK_URL) is this gateway's public address of
	// /v1/connectors/oauth/callback, registered as the redirect URI with each service. Required when
	// Connectors is on; https, or http on a loopback address for local tests (OAuth 2.1 section 8.4.2).
	ConnectorCallbackURL string
	// Schedules (GATEWAY_SCHEDULES: "off" default, "admin", or "on"/"all") turns on scheduled prompts
	// (schedules.go, ADR-059, docs/features/chat-schedules-feedback.md): the gateway keeps a key holder's
	// prompt and runs it at the set times, keeping the answers until the chat app collects them.
	// SECURITY: off by default (NIST CM-7); prompts and answers are sealed unless SchedulePlain.
	Schedules string
	// ScheduleKeyFile (GATEWAY_SCHEDULE_KEY_FILE) holds the 32-byte AES-256-GCM key that seals stored
	// prompts and answers (raw 32 bytes or 64 hex characters). Required with Schedules on unless
	// SchedulePlain. SECURITY: its own key, not the connector or node key (NIST SP 800-57 key separation).
	ScheduleKeyFile string
	// SchedulePlain (GATEWAY_SCHEDULE_PLAIN, default false; ADR-059 S2 option B) stores prompts and answers
	// unsealed. SECURITY-WARNING: readable on disk and in backups (CWE-312); a warning is logged at every start.
	SchedulePlain bool
	// ScheduleAuto (GATEWAY_SCHEDULE_AUTO, default false; ADR-059 S1 option C) allows scheduled agent runs
	// that change project files unattended, on projects whose owner opted in. SECURITY-WARNING (OWASP LLM06):
	// every write passes the Autopilot guard and web, connector and command calls are never approved unattended.
	ScheduleAuto bool
	// ScheduleMaxPerKey (GATEWAY_SCHEDULE_MAX_PER_KEY, default 20, 1-200) caps one key's schedules (CWE-770).
	ScheduleMaxPerKey int
	// ScheduleTokensPerDay (GATEWAY_SCHEDULE_TOKENS_PER_DAY, default 200000) caps the tokens one key's
	// scheduled runs may use per UTC day, on top of the key's monthly cap (CWE-770).
	ScheduleTokensPerDay int64
	// Feedback (GATEWAY_FEEDBACK, default false; feedback.go, ADR-059 SF2) accepts thumbs ratings of a key's
	// own finished answers (POST /v1/feedback) and shows admins totals per model. SECURITY: no prompt, answer,
	// key id or node id is stored (CWE-359).
	Feedback bool
	// FeedbackComments (GATEWAY_FEEDBACK_COMMENTS, default false; S5 option B) also keeps an optional comment
	// of at most 280 characters, redacted before storing (CWE-532, CWE-359).
	FeedbackComments bool
	// FeedbackReputation (GATEWAY_FEEDBACK_REPUTATION, default false; S5 option C) lets "down" ratings with
	// reason wrong or unsafe from 3 different keys within 7 days add a small bad mark to a public node's
	// reputation. Needs Reputation. SECURITY: public nodes only, never raises a level (CWE-799).
	FeedbackReputation bool
	// ApprovalWindow (GATEWAY_APPROVAL_WINDOW, default false; approval_window.go, ADR-060 BW1) lets a project's owner
	// or editors open a 15/30/60-minute window in which the gateway approves their own runs' workspace writes and
	// check commands. SECURITY-WARNING (OWASP LLM06): unreviewed changes for the window's length; the Autopilot guard
	// still holds sensitive paths and web, connector and person-only calls always ask. Needs AgentRuns.
	ApprovalWindow bool
	// ApprovalWindowAnyCommand (GATEWAY_APPROVAL_WINDOW_ANY_COMMAND, default false; B1 option C) offers windows that
	// approve any sandbox command, not only the project's checks. SECURITY-WARNING: model-chosen commands run unreviewed
	// in the sandbox (CWE-78 contained by the sandbox only); the app warns before opening one.
	ApprovalWindowAnyCommand bool
	// ApprovalWindowLong (GATEWAY_APPROVAL_WINDOW_LONG, default false; B2 option B) offers 2- and 4-hour windows.
	ApprovalWindowLong bool
	// SpawnAgent (GATEWAY_SPAWN_AGENT, default false; run_tree.go, ADR-060 B4 option B) offers the spawn_agent tool:
	// a run may start up to 4 helper runs, one level deep, sharing its limits.
	SpawnAgent bool
	// NexusReceiptsAdmin (GATEWAY_NEXUS_RECEIPTS_ADMIN, default false; nexus_receipts.go, ADR-061 C1 option B) lists
	// recent NEXUS answer receipts to admin keys (allow-listed fields; never prompt or answer text or the owner key).
	NexusReceiptsAdmin bool
	// ChatMemory (GATEWAY_CHAT_MEMORY, default false; chat_memory.go, ADR-061 C3 option B) keeps each key's chat-app
	// memories on the gateway, sealed with ChatMemoryKeyFile (GATEWAY_CHAT_MEMORY_KEY_FILE, 32-byte AES-256-GCM key,
	// its own file), so they follow the person to other browsers. Off: memories stay in the browser vault only.
	ChatMemory        bool
	ChatMemoryKeyFile string
	// Media (GATEWAY_MEDIA, default false; media_jobs.go, ADR-062) turns on media generation jobs on nodes whose local
	// NEXUS runtime makes them. MediaKinds (GATEWAY_MEDIA_KINDS, default "image,speech"; D1) are the kinds offered
	// (image, speech, music). MediaPublic (GATEWAY_MEDIA_PUBLIC, default false; D2 option B) allows trust "any".
	// MediaGate (GATEWAY_MEDIA_GATE, "gateway" default or "node"; D3) can skip the gateway's prompt check for trusted
	// and private nodes only. MediaLikeness (GATEWAY_MEDIA_LIKENESS, "off" default or "own"; D4) allows consent ids on
	// the operator's private nodes. MediaPerDay (GATEWAY_MEDIA_PER_DAY, default 50, 1-10000) jobs per key per UTC day.
	// MediaIntimateRule (GATEWAY_MEDIA_INTIMATE_RULE, default true) keeps the switchable intimate-content rule on.
	Media             bool
	MediaKinds        []string
	MediaPublic       bool
	MediaGate         string
	MediaLikeness     string
	MediaPerDay       int
	MediaIntimateRule bool
	// PayQuotes (GATEWAY_PAY_QUOTES, default false; pay_quotes.go, NSR-31) offers gateway-signed x402 v2 price
	// quotes for paid jobs. PayQuoteKeyFile (GATEWAY_PAY_QUOTE_KEY_FILE) is the quote Ed25519 seed file (0600,
	// its own key). PayQuotesFile (GATEWAY_PAY_QUOTES_FILE) is the operator price list (rate card, gateway fee,
	// accepted chains/assets/pay-to addresses). PayQuoteTTL (GATEWAY_PAY_QUOTE_TTL, default 120, 30-600 s).
	PayQuotes       bool
	PayQuoteKeyFile string
	PayQuotesFile   string
	PayQuoteTTL     int
	// A10Marketplace (GATEWAY_A10_MARKETPLACE, default false; a10_http.go) turns on the opt-in A-10
	// marketplace catalog, signed provider capacity registry, immutable deploy previews, and usage receipts.
	A10Marketplace bool
	// Buckets (GATEWAY_BUCKETS, default false; buckets_http.go, DSV-04) offers file buckets to API keys. BucketsDir
	// (GATEWAY_BUCKETS_DIR, required) is their folder and also a p2phost home folder with the list of providers. BucketsPublic
	// (GATEWAY_BUCKETS_PUBLIC, default false) allows buckets that everybody can read. The limits are per file, per key and in total.
	Buckets          bool
	BucketsDir       string
	BucketsPublic    bool
	BucketsFileMaxMB int
	BucketsKeyMaxGB  int
	BucketsMaxGB     int
	// DirectoryFile (GATEWAY_DIRECTORY_FILE, empty = off; provider_directory.go, DSV-91) keeps how often nodes were reachable
	// and turns on GET /v1/p2p/directory.
	DirectoryFile string
	// WebJobs (GATEWAY_WEB_JOBS, default false; web_jobs.go, DSV-22 to DSV-26) offers reading, extracting, crawling, watching and
	// researching web pages through the web runners of nodes; it needs NetTools. WebJobsDir (GATEWAY_WEB_JOBS_DIR, required)
	// keeps the jobs. WebJobsMaxPages is the most pages of one job, WebPagesPerDay of one key and day, and WebSitePaceMS
	// the shortest time between two requests to one site over all jobs and nodes.
	WebJobs         bool
	WebJobsDir      string
	WebJobsMaxPages int
	WebPagesPerDay  int
	WebSitePaceMS   int
	// PayFacilitatorURL (GATEWAY_PAY_FACILITATOR_URL; pay_settle.go, NSR-33) turns on paid chat jobs: the x402
	// facilitator that verifies and settles payments (https). PayFacilitatorTokenFile (optional, 0600) holds its
	// bearer token. PayLedgerFile (GATEWAY_PAY_LEDGER_FILE, required with the URL) keeps signed payment receipts.
	PayFacilitatorURL       string
	PayFacilitatorTokenFile string
	PayLedgerFile           string
	// PayFederationPayout (GATEWAY_PAY_FEDERATION_PAYOUT, default "operator"; pay_federation.go, NSR-33f) is the
	// cross-operator rule for paid jobs a federation member answers: "operator" keeps price and fee with this hub;
	// "member" has the member co-sign and owes the price to payout key "fed-<member id>".
	PayFederationPayout string
	// A2A (GATEWAY_A2A, default false; a2a.go, docs/features/a2a-server.md) serves the Agent2Agent (A2A) 1.0
	// protocol as an opt-in door to agent runs: a signed Agent Card at /.well-known/agent-card.json, JSON-RPC at
	// /a2a/v1 and HTTP+JSON at /a2a/rest. Needs AgentRuns, A2APublicURL (the https base URL the card names) and
	// A2AKeyFile (the card's Ed25519 seed file, 0600, created if missing, its own key). Refused at start-up when
	// GATEWAY_NODE_TRUST=public (owner decision D6). A2AName is the card's name; A2ADefaultModel and
	// A2ADefaultProject fill a task that names no model or project; A2ABlockS (default 60, 1-600) bounds how long a
	// blocking SendMessage waits before it answers with the task still working.
	A2A               bool
	A2APublicURL      string
	A2AKeyFile        string
	A2AName           string
	A2ADefaultModel   string
	A2ADefaultProject string
	A2ABlockS         int
	// A2ADirectory (GATEWAY_A2A_DIRECTORY, default false; a2a_directory.go) with A2A: a hub keeps a signed directory
	// of its trusted members' A2A cards at /a2a/directory, and a member publishes its own card to its hub.
	A2ADirectory bool
	// A2APush (GATEWAY_A2A_PUSH, default false; a2a_push.go) with A2A: clients may register A2A push notification
	// webhooks, but only at hosts on A2APushHosts (GATEWAY_A2A_PUSH_HOSTS, comma-separated names or ".domain";
	// required when A2APush is on). Deliveries go direct (no proxy) and only to public addresses on port 443.
	A2APush      bool
	A2APushHosts []string
	// ComposeTests (GATEWAY_COMPOSE_TESTS, default false; compose_test_tools.go,
	// docs/features/compose-broker.md) offers the tool compose_up_test: a workspace compose file,
	// sanitized here, is signed and sent to an attached node whose compose broker starts the stack
	// on the volunteer's own Docker without any network, runs one check and removes everything.
	// Needs GATEWAY_NODE_LISTEN, GATEWAY_WORKSPACE_TOOLS and GATEWAY_EXEC (admin or all): the tool
	// is an exec tool, so GATEWAY_EXEC decides which keys may call it and agent runs ask the run's
	// owner first. SECURITY: off by default (NIST CM-7); the node and its broker each check the
	// signed file again (NIST AC-4), so this switch only lets the gateway ask.
	ComposeTests bool
	// Spaces (GATEWAY_SPACES: "off" default, "admin", "all"; spaces.go, docs/features/peer-spaces.md) lets admin keys,
	// or every key, ask attached nodes for workspaces: containers, compose stacks and virtual machines that a person or a
	// model works in. SpacesPerKey (GATEWAY_SPACES_PER_KEY, default 2) bounds the open ones of a key. SpacesFile
	// (GATEWAY_SPACES_FILE, optional) keeps who owns which space across a restart. SpacesPreviewListen and
	// SpacesPreviewOrigin (GATEWAY_SPACES_PREVIEW_LISTEN, _ORIGIN) open the listener for web previews and name the
	// address browsers use. SECURITY: off by default (NIST CM-7); a provider decides for itself what it offers.
	Spaces       string
	SpacesPerKey int
	// SpacesAgents (GATEWAY_SPACES_AGENTS, default off) lets models in agent runs use workspaces (space_tools.go).
	SpacesAgents                                         bool
	SpacesFile, SpacesPreviewListen, SpacesPreviewOrigin string
	// RunProbe (GATEWAY_RUN_PROBE: "on" default, "off") runs a toolchain probe job on each new
	// sandbox record (probe.go). While on, runs with requirements go only to runners whose probe
	// confirmed them; "off" matches the self-reported record instead.
	RunProbe string
	// ToolchainManifestFile, ToolchainManifestBundleFile and ToolchainManifestKeyFile
	// (GATEWAY_TOOLCHAIN_MANIFEST_FILE, _BUNDLE_FILE, _KEY_FILE; optional) name the signed
	// toolchain manifest of the official sandbox images, its cosign bundle and the release
	// public key (toolchain_manifest.go). The manifest and the key go together; the bundle
	// defaults to <manifest>.sigstore.json. Empty = off.
	ToolchainManifestFile, ToolchainManifestBundleFile, ToolchainManifestKeyFile string
	// Scheduler knobs (scheduler.go). ModelIdleTTLSec (GATEWAY_MODEL_IDLE_TTL_SEC, default 900,
	// 0 = never) unloads models idle that long; NodeQuarantineSec (GATEWAY_NODE_QUARANTINE_SEC,
	// default 30) is how long a node is skipped after 3 failures in a row; NodeMaxInflight
	// (GATEWAY_NODE_MAX_INFLIGHT, default 0 = no cap) caps concurrent requests per node.
	ModelIdleTTLSec, NodeQuarantineSec float64
	NodeMaxInflight                    int
	// NodeAckTimeoutSec (GATEWAY_NODE_ACK_TIMEOUT_SEC, default 5, 1..3600): how long an attached node may take to
	// acknowledge a job after a heartbeat answer carried it. A node that does not is treated as gone (out of
	// routing until its next heartbeat) and the job fails over (node_attach.go, dispatchOrigin). Found by the
	// network-partition chaos runs of 2026-11-15: before, such a job waited the whole heartbeat timeout (30 s).
	NodeAckTimeoutSec float64
	// Running-job failover (PRC-E-26 / PRC-F-06, job_failover.go). JobFailover (GATEWAY_JOB_FAILOVER, "off" default,
	// "on") moves a job whose node was lost while it ran (heartbeat expiry, session drop, stalled stream) to another
	// eligible node, at most JobFailoverMaxMoves times (GATEWAY_JOB_FAILOVER_MAX_MOVES, default 1, 0..2). A stream that
	// already sent text ends with the stable code job_moved_restart_required instead. JobFailoverStallSec
	// (GATEWAY_JOB_FAILOVER_STALL_SEC, default 0 = off, else 1..3600) treats a job that sent no event for that long
	// as lost.
	JobFailover         bool
	JobFailoverMaxMoves int
	JobFailoverStallSec float64
	// Context memory (KV cache) a long-context request needs on top of the model estimate
	// (scheduler.go KVExtraGB). DefaultContextTokens (GATEWAY_DEFAULT_CONTEXT_TOKENS, default
	// 4096, 256..131072) is the context the model estimates already cover; a request asking for
	// more num_ctx reserves KVCacheRatio (GATEWAY_KV_CACHE_RATIO, default 0.025, 0..1, 0 = off)
	// GB per 1,000 extra tokens per GB of model estimate while it runs.
	KVCacheRatio         float64
	DefaultContextTokens int
	// ModelCatalogFile (GATEWAY_MODEL_CATALOG_FILE, optional) is the operator's model allow-list
	// with pinned sha256 digests and allowed registry hosts (models_catalog.go). Empty = off.
	// ModelAutoProvision (GATEWAY_MODEL_AUTO_PROVISION, default false, needs the catalog and
	// GATEWAY_NODE_LISTEN) lets the gateway send a signed load_model for an auto_provision model
	// no node holds.
	ModelCatalogFile   string
	ModelAutoProvision bool
	// Federation member (federation_member.go, docs/features/federation-member.md). Federation
	// (GATEWAY_FEDERATION: "off" default or "on") lets a hub send this gateway inference
	// requests over an outbound HTTPS link the gateway opens itself. FederationURL
	// (GATEWAY_FEDERATION_URL) is the hub's member address, https:// only. FederationHubKeys
	// (GATEWAY_FEDERATION_HUB_KEYS) are the hub's command public keys (64 hex each, one or two
	// during a rotation). FederationTokenFile (GATEWAY_FEDERATION_TOKEN_FILE) holds the hub's
	// member enrollment token; FederationKeyFile (GATEWAY_FEDERATION_KEY_FILE) the member's own
	// Ed25519 seed, created 0600 on first start. FederationCAFile, FederationTLSPin
	// (GATEWAY_FEDERATION_CA_FILE, GATEWAY_FEDERATION_TLS_PIN_SHA256) and FederationClientCert/Key
	// (GATEWAY_FEDERATION_CLIENT_CERT, GATEWAY_FEDERATION_CLIENT_KEY) are a private CA, a leaf
	// certificate pin and mutual TLS for the hub link. Federated requests run as the internal key
	// "federation": at most FederationMaxConcurrent (GATEWAY_FEDERATION_MAX_CONCURRENT, 2) at a
	// time, FederationMonthlyTokens (GATEWAY_FEDERATION_MONTHLY_TOKENS, 1000000) tokens a month,
	// only on nodes at FederationMinNodeTrust (GATEWAY_FEDERATION_MIN_NODE_TRUST, trusted) or
	// higher, and only for FederationModels (GATEWAY_FEDERATION_MODELS, empty = every model).
	// Master gateway (master.go, ADR-032): Master (GATEWAY_MASTER, "off" default since ADR-037 = opt in, "on") shares this gateway with the
	// P2P-AI master gateway at MasterURL (GATEWAY_MASTER_URL) with command keys MasterHubKeys
	// (GATEWAY_MASTER_HUB_KEYS). MasterActive is set by applyMaster when the federation member link goes to the
	// master; MasterNote says why sharing is on but dormant. Neither is read from the environment.
	Master              string
	MasterURL           string
	MasterHubKeys       []string
	MasterActive        bool
	MasterNote          string
	Federation          string
	FederationURL       string
	FederationHubKeys   []string
	FederationTokenFile string
	// FederationOpen (GATEWAY_FEDERATION_OPEN, default false) joins an OPEN hub (one with
	// GATEWAY_FEDERATION_HUB_OPEN) without a token. Its work is public-network work: it runs only on
	// nodes that opted in (serve_public_network) and carries origin public_network
	// (docs/features/public-offer.md). No token file is used in this mode.
	FederationOpen bool
	// PublicOffer (GATEWAY_PUBLIC_OFFER, default false) picks the open hub itself from discovery
	// (docs/features/public-offer-auto.md): it reads PublicOfferDirectories, keeps adverts that offer a
	// hub, ranks them by latency it measures, and joins one of the best PublicOfferTop at random.
	// It needs FederationOpen and no fixed hub address, hub keys, CA file or TLS pin.
	PublicOffer            bool
	PublicOfferDirectories []string
	PublicOfferProbes      int
	PublicOfferTop         int
	PublicOfferDenylist    []string
	FederationKeyFile      string
	FederationCAFile       string
	FederationTLSPin       string
	// FederationProxy (GATEWAY_FEDERATION_PROXY, ADR-026 phase 3): an http://host:port CONNECT proxy for the hub
	// link only, usually the reach sidecar (p2pegress in gateway mode with relays) so a hub behind NAT with the URL
	// https://<hub reach id>.reach.p2p-ai.invalid:<port>/ is reached through a relay. Empty: direct (or the
	// standard HTTPS_PROXY environment). TLS to the hub is still verified end to end inside the tunnel.
	FederationProxy         string
	FederationClientCert    string
	FederationClientKey     string
	FederationMaxConcurrent int
	FederationMonthlyTokens int64
	FederationMinNodeTrust  string
	FederationModels        []string
	// Federation hub (federation_hub.go, docs/features/federation-hub.md). FederationHub
	// (GATEWAY_FEDERATION_HUB: "off" default, "on") opens a member listener on
	// FederationHubListen (GATEWAY_FEDERATION_HUB_LISTEN, host:port, HTTPS only with TLS_CERT/
	// TLS_KEY). FederationHubKeyFile (GATEWAY_FEDERATION_HUB_KEY_FILE) holds the Ed25519 seed
	// that signs member commands, created 0600 on first start; FederationHubPubKeyFile
	// (GATEWAY_FEDERATION_HUB_PUBKEY_FILE, optional) receives its public key for member
	// operators. FederationHubMembersFile (GATEWAY_FEDERATION_HUB_MEMBERS_FILE) keeps the
	// enrollment token digests, member approvals and the pseudonym key, owner-only.
	FederationHub            string
	FederationHubListen      string
	FederationHubKeyFile     string
	FederationHubPubKeyFile  string
	FederationHubMembersFile string
	// FederationHubOpen (GATEWAY_FEDERATION_HUB_OPEN, default false) lets member gateways join without
	// an enrollment token: auto-approved at trust public, at most FederationHubOpenMax
	// (GATEWAY_FEDERATION_HUB_OPEN_MAX, default 20) at a time (docs/features/public-consume.md).
	FederationHubOpen    bool
	FederationHubOpenMax int
	// FederationHubOpenCluster (GATEWAY_FEDERATION_HUB_OPEN_CLUSTER, default "volunteers") is the cluster
	// open-joined members go into, created on first use; "none" leaves them outside any cluster
	// (federation_hub_clusters.go).
	FederationHubOpenCluster string
	// NR-18 follow-up (federation_hub_operator.go): open hellos carry a signed-in operator; per-person member cap.
	// FederationHubOperator* are the hub side, FederationOperator* the member side.
	FederationHubOperator, FederationHubOperatorIssuer, FederationHubOperatorAudience string
	FederationHubOperatorKeys                                                         []string
	FederationHubOperatorMax                                                          int
	FederationOperator, FederationOperatorAudience                                    string
	// Chat channels (channels.go, PRV-23m H3): GATEWAY_CHANNELS* settings.
	Channels, ChannelsFile, ChannelsTelegramTokenFile, ChannelsSlackTokenFile, ChannelsSlackSecretFile string
	ChannelsDiscordAppID, ChannelsDiscordPublicKey                                                     string
	ChannelsPerHour                                                                                    int
	// Runtime holds the opt-in runtime routing switches (runtime_routing.go): GATEWAY_CTX_AFFINITY, GATEWAY_KV_EXACT,
	// GATEWAY_PREFIX_AFFINITY(_ENTRIES) and GATEWAY_TIER_SPILL_SEC. All off by default.
	Runtime RuntimeRouting
	// ToolScore is the scorecard admission gate for write and exec tools (tool_score_gate.go, tool-capability item 12):
	// GATEWAY_TOOL_SCORE_MIN, GATEWAY_TOOL_SCORES_FILE, GATEWAY_TOOL_SCORE_ALLOW. Off by default.
	ToolScore ToolScoreGate
	// LicenceFacts is ADR-056 P1 (licence_facts.go): GATEWAY_MODEL_LICENCES_FILE / _UNVERIFIED,
	// GATEWAY_LICENCE_SHARED_NETWORK (default on) and GATEWAY_LICENCE_RECEIPTS (default on).
	LicenceFacts LicenceFacts
	// Discovery advertising (discovery_advertise.go, docs/features/discovery-advertise.md). Off by
	// default. DiscoveryAdvertise (GATEWAY_DISCOVERY_ADVERTISE) publishes a signed advertisement to
	// DiscoveryDirectories (GATEWAY_DISCOVERY_DIRECTORIES, https only) every DiscoveryIntervalSec
	// seconds and answers GET /v1/probe. DiscoveryKeyFile is its own Ed25519 seed (0600, created on
	// first start). DiscoveryPublicURL and DiscoveryAttachURL are this gateway's public https URLs for
	// the API and the node port. DiscoveryEnrollment is closed or approval (open is phase 3a, see open-enrollment.md; the public
	// network phase). Region, TermsURL and Contact are optional public text.
	DiscoveryAdvertise   string
	DiscoveryDirectories []string
	DiscoveryKeyFile     string
	DiscoveryPublicURL   string
	DiscoveryAttachURL   string
	DiscoveryHubURL      string // GATEWAY_DISCOVERY_HUB_URL: member address of the open federation hub ("" = not offered)
	DiscoveryEnrollment  string
	DiscoveryIntervalSec int
	DiscoveryRegion      string
	DiscoveryTermsURL    string
	DiscoveryContact     string
	// DiscoveryTLSPin (GATEWAY_DISCOVERY_TLS_PIN, ADR-037 P4): off (default) or auto. Auto puts the SHA-256 of the
	// leaf certificate in GATEWAY_TLS_CERT into the signed advert (tls_pin_sha256), read again for every advert, so a
	// node that auto-joins can check a gateway that uses its own private CA. Needs GATEWAY_TLS_CERT.
	DiscoveryTLSPin string
	// DiscoveryLAN (GATEWAY_DISCOVERY_LAN, ADR-026 option B, 2026-12-07, discovery_lan.go): off (default) or on.
	// On answers LAN discovery questions over multicast DNS and serves the signed advert on the node port
	// (/v1/discovery/advert), so nodes on the same network find and join this gateway directly. Works with
	// GATEWAY_DISCOVERY_ADVERTISE=on, or alone for a LAN-only gateway (then no directory is used and the public and
	// attach URLs may be LAN addresses). Needs GATEWAY_DISCOVERY_TLS_PIN=auto. DiscoveryLANIface
	// (GATEWAY_DISCOVERY_LAN_IFACE) names the network interface to listen on; empty = the system's default.
	DiscoveryLAN, DiscoveryLANIface string
	// NR-18 operator identity on adverts (discovery_operator.go): GATEWAY_DISCOVERY_OPERATOR off|on and its settings.
	DiscoveryOperator, DiscoveryOperatorIssuer, DiscoveryOperatorClient, DiscoveryOperatorAudience, DiscoveryOperatorRefreshFile string
	// ADR-026 (2026-11-16, docs/features/nat-traversal-design.md): a gateway behind NAT lists the relays that hold
	// its outbound tunnel (GATEWAY_DISCOVERY_REACH_RELAYS, 1-4 public https URLs) and optional rendezvous services
	// (GATEWAY_DISCOVERY_REACH_RENDEZVOUS, 0-4). With relays set, GATEWAY_DISCOVERY_PUBLIC_URL and _ATTACH_URL may be
	// empty: the advert then names the relay host <gateway_id>.reach.p2p-ai.invalid. Off (empty) by default, because
	// nodes older than 2026-11-16 refuse an advert with reach.
	DiscoveryReachRelays     []string
	DiscoveryReachRendezvous []string
	// DiscoveryReachSTUN (GATEWAY_DISCOVERY_REACH_STUN, 2026-12-07): 0-4 public host:port STUN servers put in the
	// advert's reach.stun. A rendezvous-only advert (no relays, 1-4 rendezvous) needs at least one: nodes then punch
	// a direct path and use these servers to learn their own public address.
	DiscoveryReachSTUN []string
	// ADR-026 phase 3b (2026-11-17, docs/features/reach-rendezvous.md): serve the HTTPS reach rendezvous
	// (/v1/reach/*) on the API listener and, on a hub, on the member listener, so gateways behind NAT can use this
	// public gateway or hub for hole-punch signaling. GATEWAY_REACH_RENDEZVOUS off (default) | on; needs TLS.
	// GATEWAY_REACH_RENDEZVOUS_HOST (optional host[:port]) is the name registrations must sign; empty = the
	// request's Host header. GATEWAY_REACH_RENDEZVOUS_MAX: registrations at once, 1-100000 (default 1024).
	ReachRendezvous     string
	ReachRendezvousHost string
	ReachRendezvousMax  int
	// ADR-026 phase 6 (2026-12-07, reach_serve.go, docs/features/native-reach.md): the connectivity agent's
	// gateway side in-process, instead of a `p2preach serve` container. GATEWAY_REACH_SERVE off (default) | on;
	// _RELAY one https relay URL; _RENDEZVOUS 0-4 https URLs; _KEY_FILE (default GATEWAY_DISCOVERY_KEY_FILE, so the
	// relay name matches the advert); _PUNCH on (default) | off; _PUNCH_BIND (default :0); _PUNCH_TCP off | on;
	// _PORTMAP off (default) | auto | router IPv4; _STUN 0-4 host:port; _CA_FILE relay CA bundle; _API off | on
	// (also forward the API port); _MAX_CONNS 1-1024 (default 64); _ALLOW_PRIVATE off | on (LAN or test relays).
	ReachServe, ReachServeRelay, ReachServeKeyFile, ReachServePunch, ReachServePunchBind, ReachServePunchTCP string
	ReachServePortMap, ReachServeCAFile, ReachServeAPI, ReachServeAllowPrivate                               string
	ReachServeRendezvous, ReachServeSTUN                                                                     []string
	ReachServeMaxConns                                                                                       int
	// ReachServeDialAllowFile (GATEWAY_REACH_SERVE_DIAL_ALLOW_FILE, SHP-N2, 2026-12-22): file of device public keys; when
	// set, only those devices reach this gateway through its relay, and the paths around the relay are refused.
	ReachServeDialAllowFile string
	// ReachServeRequirePQ (GATEWAY_REACH_SERVE_REQUIRE_POST_QUANTUM off (default) | on, SHP-N3, 2026-12-22): refuse every
	// session through the agent that has no post-quantum key exchange (docs/features/reach-post-quantum.md).
	ReachServeRequirePQ string
	// Operator-run TURN (2026-12-07, phase 7, docs/features/turn-relay.md), off by default:
	// GATEWAY_REACH_SERVE_TURN 0-4 turn:/turns: URLs; _TURN_SECRET_FILE the servers' shared secret (file only);
	// _TURN_TTL credential lifetime 2m-1h (Go duration, default 10m); _TURN_CA_FILE CA for turns:; _TURN_LEND off | on
	// (lend short-lived credentials to dialers); _TURN_LEND_ALLOW CIDR allow-list for lending; _TURN_PEERS off | on
	// (accept dialers' own TURN candidates without TURN here); _TURN_PEER_ALLOW CIDR allow-list for those.
	ReachServeTURN, ReachServeTURNSecretFile, ReachServeTURNTTL, ReachServeTURNCAFile, ReachServeTURNLend string
	ReachServeTURNLendAllow, ReachServeTURNPeers, ReachServeTURNPeerAllow                                 string
	// Volunteer relay (2026-12-07, reach_relay_offer.go, docs/features/volunteer-relay.md): GATEWAY_REACH_RELAY_OFFER
	// off (default) | on; _LISTEN (default :8444, TCP relay + UDP STUN); _NAME public host or IP (the certificate
	// names it); _PUBLIC_PORT (the forwarded port, 0 = listen port); _STATE_DIR (self-signed certificate, owner-only);
	// _STUN on | off; _MAX_GATEWAYS 1-10000 (64); _DIALS_PER_MIN 1-6000 (120); _ALLOW_IDS_FILE (gateway id allow-list).
	ReachRelayOffer, ReachRelayListen, ReachRelayName, ReachRelayStateDir, ReachRelaySTUN, ReachRelayAllowIDsFile string
	ReachRelayPublicPort, ReachRelayMaxGateways, ReachRelayDialsPerMin                                            int
	// SHP-N2 (2026-12-22, docs/features/relay-dial-allow-list.md): _DIAL_ALLOWLIST off (default) | on makes registered
	// nodes reachable only by the device keys they list; _MAX_PER_SOURCE 1-1000 (16) and _ROUTE_BYTES_PER_SEC
	// 65536-1073741824 (8388608) bound its sessions.
	ReachRelayDialAllowList                            string
	ReachRelayMaxPerSource, ReachRelayRouteBytesPerSec int
	// ReachMode (GATEWAY_REACH_MODE, PRC-B-38, 2026-12-12, reach_mode.go): auto (default, settings as configured) |
	// public (no agent, no relays in the advert) | off (also no LAN discovery, relay offer or rendezvous). A ceiling:
	// it only turns settings off. ReachModeOff lists the GATEWAY_* names it turned off (filled by applyReachMode).
	ReachMode    string
	ReachModeOff []string
	// NEXUS settings share codes relay (settings_shares.go): off | open | keys, and the share cap.
	SettingsShares    string
	SettingsSharesMax int
	// SettingsSharesDir keeps settings shares on disk so they survive a restart (empty = memory only).
	SettingsSharesDir string
	// ADR-030 phase A2 (2026-11-17, docs/features/gateway-universal-accounts.md): accept universal account
	// tokens from the account services (homes) listed in GATEWAY_ACCOUNTS_HOMES. GATEWAY_ACCOUNTS_ACCEPT off
	// (default) | on. GATEWAY_ACCOUNTS_KEY (secret, 32+ characters, or GATEWAY_ACCOUNTS_KEY_FILE) derives each
	// account's own user key here, so caps, usage and projects work as for any key.
	AccountsAccept string
	AccountsHomes  []string
	AccountsKey    string
	// PRC-B-39 (accounts_feed.go): AccountsFeedKey (GATEWAY_ACCOUNTS_FEED_KEY, secret, or _FILE; 32+ characters)
	// turns on polling GET /v1/revocations at each pinned home; AccountsFeedPollSec (GATEWAY_ACCOUNTS_FEED_POLL_SEC,
	// default 30, 5..600) is how often; AccountsFeedMaxStaleSec (GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC, default 600,
	// 0 = never, else 60..86400) refuses a home's tokens when its feed has not answered for that long (fail closed).
	AccountsFeedKey         string
	AccountsFeedPollSec     int
	AccountsFeedMaxStaleSec int
	// ADR-030 phase A2b (federation_hub_accounts.go): a federation hub announces the account service that
	// runs beside it. GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME is that service as "https://host|<Ed25519 key>";
	// GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY (secret, or _FILE) is the service's ACCOUNTS_HUB_KEY, used to
	// list the hub's gateways there and read revocations. Both empty = off.
	FederationHubAccountsHome string
	FederationHubAccountsKey  string
	// ADR-028 client side (2026-11-17, docs/features/discovery-client-access.md): list this gateway for users.
	// GATEWAY_DISCOVERY_CLIENT_ACCESS off (default) | key (people ask the operator for a key) | signup (an open
	// sign-up page). With key or signup the advert carries a signed client_access block: the API address, the sign-up
	// page, the features offered, the terms, and the operator's statement on prompt logging, which must be set
	// explicitly (GATEWAY_DISCOVERY_CLIENT_LOGS_PROMPTS true|false). Off by default because parsers older than
	// 2026-11-17 refuse an advert with client_access.
	DiscoveryClientAccess        string
	DiscoveryClientAPIURL        string
	DiscoveryClientSignupURL     string
	DiscoveryClientFeatures      []string
	DiscoveryClientTermsURL      string
	DiscoveryClientLogsPrompts   string // "true" | "false"; "" = not stated (refused when client access is on)
	DiscoveryClientRetentionDays int
	// Role (GATEWAY_ROLE, "gateway" default or "dev-orchestrator") switches on the Dev-Orchestrator mode (ADR-039
	// M3, orchestrator.go): owner-only, locked down at start. OrchSlots are its slot caps (GATEWAY_ORCH_SLOTS_*,
	// lower-only); a plain gateway ignores them.
	Role      string
	OrchSlots OrchSlots
	// OrchBlocksFile (GATEWAY_ORCH_BLOCKS_FILE, "" = memory only) keeps a Dev-Orchestrator's key blocks across
	// restarts (orchestrator_blocks.go). Owner-only file, rewritten atomically; a malformed file stops the start.
	OrchBlocksFile string
	// OrchSwarmCount (GATEWAY_ORCH_SWARM_COUNT, "members" default or "head"): how NEXUS swarms count in a
	// Dev-Orchestrator's Nexus places (ADR-039 M6). "members": every member is a slot node holding a swarm place and
	// named in a signed grant. "head" adds head-only runs: when too few members hold places, one slot node holding a
	// swarm place runs as head without a grant and its runtime finds the stages by NEXUS's own peering (only for
	// public-trust requests and only where that runtime's owner turned on grants.own_peering).
	OrchSwarmCount string
	// Fabric holds the NEXUS-node restructure settings: engine routing and automatic clusters
	// (nexus_fabric_config.go). The zero value is "all off".
	Fabric FabricConfig
}

// DefaultConfig returns spec defaults (secrets empty: must be supplied).
func DefaultConfig() Config {
	return Config{
		Listen: "127.0.0.1:8080", GatewayID: "gw-1", LocalVRAMGB: 24,
		Clusters:    []Cluster{{Name: "edge", MinGB: 0}, {Name: "mid", MinGB: 16}, {Name: "apex", MinGB: 64}},
		RoutingMode: "climb", MaxBodyBytes: 4194304, IPRateRPS: 20, IPRateBurst: 40, KeyRateRPS: 5, KeyRateBurst: 10,
		MaxConcurrentPerKey: 4, MaxConcurrentGlobal: 256, AuthFailLimit: 10, DefaultMonthlyTokens: 1000000,
		HeartbeatTimeoutSec: 30, RebalanceIntervalSec: 15, NodeTimeoutSec: 300, CompressMinBytes: 1024,
		ContextBudgetTokens: 32768, MaxOutputTokens: 4096, AllowPrivateNodes: true, TierPromptCheck: true, ModelVRAMGB: map[string]float64{},
		AttachmentDir: "/data/attachments", WorkspaceDir: "/data/workspaces", MaxAttachmentBytes: 8 << 20,
		LogFormat: "text", AccessLog: true,
		Tracing: "off", TracingSample: 1, TracingServiceName: "p2p-ai-gateway",
		AgentToolShortlist:      8,
		EditLint:                true,
		RunAffinity:             true,
		AgentWriteGuard:         true,
		AutopilotAssistMaxCalls: 40, AutopilotAutoApproveGuard: true, AutopilotPlanFormat: true, AutopilotRepoMap: true, AutopilotRollback: true, AutopilotBestOfN: 3, AutoImproveFormat: true, ExperienceMaxRecords: 5000, ExperienceAcceptTrust: "none", SelfTrainingScoreTrust: "trusted", SelfTrainingEvalHours: 24, MissionMaxActive: 2, MissionMaxPerKey: 1, MissionMaxCycles: 20, MissionMaxHours: 12, MissionMinCycleS: 900,
		MissionTokensPerDay: 200000, ScheduleMaxPerKey: 20, ScheduleTokensPerDay: 200000,
		MediaKinds: []string{"image", "speech"}, MediaGate: "gateway", MediaLikeness: "off", MediaPerDay: 50, MediaIntimateRule: true, PayQuoteTTL: payQuoteDefaultTTL,
		A2AName: "NEXUS P2P gateway", A2ABlockS: 60,
		UploadMaxFileBytes: 1 << 30, UploadPartBytes: 8 << 20, UploadSessionTTLSec: 86400,
		UploadOwnerQuotaBytes: 10 << 30, UploadStagingQuotaBytes: 20 << 30, UploadMaxOpenSessions: 8,
		ExportTTLSec: 604800, ExportMaxFiles: 1000,
		Exec: "off", RunMaxRequestBytes: 12 << 20, RunMaxResultBytes: 24 << 20, RunMaxConcurrent: 4, RunProbe: "on",
		OfflineLab: "off", OfflineLabEngines: []string{"native"}, APIDialects: []string{apiAnthropic, apiResponses}, OfflineLabMaxWallS: 1800, OfflineLabPerKeyDay: 10,
		NetTools: "off", NetMaxTextBytes: 64 << 10,
		ModelIdleTTLSec: 900, NodeQuarantineSec: 30, NodeAckTimeoutSec: 5, JobFailoverMaxMoves: 1, KVCacheRatio: 0.025, DefaultContextTokens: 4096,
		NodeTrust: "trusted", DefaultMinTrust: "trusted",
		Federation: "off", FederationMaxConcurrent: 2, FederationMonthlyTokens: 1000000, FederationMinNodeTrust: "trusted",
		FederationHub: "off", DiscoveryAdvertise: "off", ReachRendezvous: "off", ReachRendezvousMax: 1024, ReachServe: "off", ReachServeMaxConns: 64, ReachRelayOffer: "off", ReachMode: "auto", ReachRelayMaxGateways: 64, ReachRelayDialsPerMin: 120, ReachRelayDialAllowList: "off", ReachRelayMaxPerSource: 16, ReachRelayRouteBytesPerSec: 8 << 20, SettingsShares: "off", SettingsSharesMax: 2048, AccountsAccept: "off", DiscoveryEnrollment: "closed", DiscoveryIntervalSec: 600, NodeOpenMax: 20, NodeOpenPerAddressDay: 3, NodeOpenPerRangeDay: 10, ReputationHalfLifeDays: 7, ReputationQuarantine: 0.25, CanaryEvery: 50, DuplicateMinSimilarity: 0.5, CreditsHoldDays: 7, ContributorAccounts: "off", ContributorMaxNodes: 8, AccountsFeedPollSec: 30, AccountsFeedMaxStaleSec: 600, AdminHistoryDays: 30, FederationHubOpenMax: 20, FederationHubOpenCluster: "volunteers", PublicOfferProbes: 3, PublicOfferTop: 3,
		Role: roleGateway, OrchSlots: defaultOrchSlots(),
	}
}

// ParseClusters forwards to registry.ParseClusters (ADR-051 R-3).
func ParseClusters(spec string, apex float64) ([]Cluster, error) {
	return registry.ParseClusters(spec, apex)
}

// ConfigFromEnv reads and validates configuration from a lookup function.
func ConfigFromEnv(get func(string) string) (Config, error) {
	// SECURITY: secrets may come from files (Compose/Kubernetes secrets) instead of environment
	// values, which `docker inspect` and /proc/<pid>/environ expose (CWE-526, ASVS V2.10.4).
	get, err := withSecretFiles(get)
	if err != nil {
		return Config{}, err
	}
	c, err := parseEnv(get)
	if err != nil {
		return c, err
	}
	return c, c.Validate()
}

// secretFileVars are the secret settings that also accept GATEWAY_<NAME>_FILE.
var secretFileVars = []string{"ADMIN_KEY", "ENROLL_TOKEN", "SIGNING_KEY", "METRICS_TOKEN", "REDIS_URL", "TRACING_HEADERS", "ACCOUNTS_KEY", "FEDERATION_HUB_ACCOUNTS_KEY", "ACCOUNTS_FEED_KEY"}

// maxSecretFileBytes bounds a secret file so a wrong path (a log, a device) cannot exhaust memory.
const maxSecretFileBytes = 4096

// withSecretFiles wraps get so GATEWAY_<NAME>_FILE supplies GATEWAY_<NAME> for the secret
// settings. Setting both the variable and the file is an error (no silent precedence). The file
// must be a regular file of at most 4 KiB; one trailing newline is removed. Errors never
// include the file's content. Compose secrets mount files 0444, so no mode check is made.
func withSecretFiles(get func(string) string) (func(string) string, error) {
	vals := map[string]string{}
	for _, n := range secretFileVars {
		path := strings.TrimSpace(get("GATEWAY_" + n + "_FILE"))
		if path == "" {
			continue
		}
		if get("GATEWAY_"+n) != "" {
			return nil, fmt.Errorf("set only one of GATEWAY_%s and GATEWAY_%s_FILE", n, n)
		}
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("GATEWAY_%s_FILE must name a readable regular file", n)
		}
		if st.Size() > maxSecretFileBytes {
			return nil, fmt.Errorf("GATEWAY_%s_FILE is larger than %d bytes", n, maxSecretFileBytes)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("GATEWAY_%s_FILE cannot be read", n)
		}
		v := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if v == "" {
			return nil, fmt.Errorf("GATEWAY_%s_FILE is empty", n)
		}
		vals["GATEWAY_"+n] = v
	}
	return func(k string) string {
		if v, ok := vals[k]; ok {
			return v
		}
		return get(k)
	}, nil
}

// parseEnv reads configuration from a lookup function without running Validate. It does no
// file or network I/O, so the admin config wizard (admin_ui.go) can reuse it on untrusted
// proposed settings.
func parseEnv(get func(string) string) (Config, error) {
	c := DefaultConfig()
	g := func(k, d string) string {
		if v := get("GATEWAY_" + k); v != "" {
			return v
		}
		return d
	}
	var firstErr error
	num := func(k string, d float64) float64 {
		f, err := strconv.ParseFloat(g(k, strconv.FormatFloat(d, 'f', -1, 64)), 64)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("GATEWAY_%s must be a number", k)
		}
		return f
	}
	c.Listen = g("LISTEN", c.Listen)
	c.GatewayID = g("ID", c.GatewayID)
	c.AdminKey, c.EnrollToken, c.SigningKey = g("ADMIN_KEY", ""), g("ENROLL_TOKEN", ""), g("SIGNING_KEY", "")
	c.OllamaURL = strings.TrimRight(g("OLLAMA_URL", ""), "/")
	c.LocalVRAMGB = num("LOCAL_VRAM_GB", c.LocalVRAMGB)
	apex := -1.0
	if g("APEX_MIN_VRAM_GB", "") != "" {
		apex = num("APEX_MIN_VRAM_GB", 0)
	}
	cl, err := ParseClusters(g("CLUSTERS", "edge:0,mid:16,apex:64"), apex)
	if err != nil {
		return c, err
	}
	c.Clusters = cl
	for _, m := range strings.Split(g("DISTRIBUTED_MODELS", ""), ",") {
		if m = strings.TrimSpace(m); m != "" {
			c.DistributedModels = append(c.DistributedModels, m)
		}
	}
	c.RoutingMode = g("ROUTING_MODE", "climb")
	if fab, ferr := fabricConfigFromEnv(g); ferr != nil && firstErr == nil {
		firstErr = ferr
	} else {
		c.Fabric = fab
	}
	c.MaxBodyBytes = int64(num("MAX_BODY_BYTES", float64(c.MaxBodyBytes)))
	c_Attach := strings.TrimSpace(g("ATTACHMENT_DIR", ""))
	if c_Attach != "" {
		c.AttachmentDir = c_Attach
	}
	cWorkspace := strings.TrimSpace(g("WORKSPACE_DIR", ""))
	if cWorkspace != "" {
		c.WorkspaceDir = cWorkspace
	}
	ma := int64(num("MAX_ATTACHMENT_BYTES", float64(c.MaxAttachmentBytes)))
	if ma > 0 {
		c.MaxAttachmentBytes = ma
	}
	c.UploadDir = strings.TrimSpace(g("UPLOAD_DIR", ""))
	c.UploadMaxFileBytes = int64(num("UPLOAD_MAX_FILE_BYTES", float64(c.UploadMaxFileBytes)))
	c.UploadPartBytes = int64(num("UPLOAD_PART_BYTES", float64(c.UploadPartBytes)))
	c.UploadSessionTTLSec = num("UPLOAD_SESSION_TTL_SEC", c.UploadSessionTTLSec)
	c.UploadOwnerQuotaBytes = int64(num("UPLOAD_OWNER_QUOTA_BYTES", float64(c.UploadOwnerQuotaBytes)))
	c.UploadStagingQuotaBytes = int64(num("UPLOAD_STAGING_QUOTA_BYTES", float64(c.UploadStagingQuotaBytes)))
	c.UploadMaxOpenSessions = int(num("UPLOAD_MAX_OPEN_SESSIONS", float64(c.UploadMaxOpenSessions)))
	for _, e := range strings.Split(g("UPLOAD_ALLOWED_EXTENSIONS", ""), ",") {
		if e = strings.TrimSpace(e); e != "" {
			c.UploadAllowedExtensions = append(c.UploadAllowedExtensions, e)
		}
	}
	c.ScanClamdAddr = strings.TrimSpace(g("SCAN_CLAMD_ADDR", ""))
	c.ExportTTLSec = num("EXPORT_TTL_SEC", c.ExportTTLSec)
	c.ExportMaxFiles = int(num("EXPORT_MAX_FILES", float64(c.ExportMaxFiles)))
	c.FileRetentionSec = num("FILE_RETENTION_SEC", c.FileRetentionSec)
	c.ArtifactRetentionSec = num("ARTIFACT_RETENTION_SEC", c.ArtifactRetentionSec)
	c.IPRateRPS, c.IPRateBurst = num("IP_RATE_RPS", c.IPRateRPS), num("IP_RATE_BURST", c.IPRateBurst)
	// Client address behind a reverse proxy or tunnel (client_ip.go). SECURITY: off unless the operator names the
	// proxies; the header is read only from them (CWE-348).
	tp, err := parseTrustedProxies(g("TRUSTED_PROXIES", ""))
	if err != nil {
		return c, err
	}
	c.TrustedProxies = tp
	c.ClientIPHeader = strings.ToLower(strings.TrimSpace(g("CLIENT_IP_HEADER", "x-forwarded-for")))
	switch c.ClientIPHeader {
	case "x-forwarded-for", "cf-connecting-ip", "x-real-ip":
	default:
		return c, errors.New("GATEWAY_CLIENT_IP_HEADER must be x-forwarded-for, cf-connecting-ip or x-real-ip")
	}
	c.KeyRateRPS, c.KeyRateBurst = num("KEY_RATE_RPS", c.KeyRateRPS), num("KEY_RATE_BURST", c.KeyRateBurst)
	c.MaxConcurrentPerKey = int(num("MAX_CONCURRENT_PER_KEY", float64(c.MaxConcurrentPerKey)))
	c.MaxOutputTokens = int(num("MAX_OUTPUT_TOKENS", float64(c.MaxOutputTokens)))
	c.MaxConcurrentGlobal = int(num("MAX_CONCURRENT_GLOBAL", float64(c.MaxConcurrentGlobal)))
	c.AuthFailLimit = int(num("AUTH_FAIL_LIMIT", float64(c.AuthFailLimit)))
	c.DefaultMonthlyTokens = int64(num("DEFAULT_MONTHLY_TOKENS", float64(c.DefaultMonthlyTokens)))
	c.HeartbeatTimeoutSec = num("HEARTBEAT_TIMEOUT_SEC", c.HeartbeatTimeoutSec)
	c.RebalanceIntervalSec = num("REBALANCE_INTERVAL_SEC", c.RebalanceIntervalSec)
	c.NodeTimeoutSec = num("NODE_TIMEOUT_SEC", c.NodeTimeoutSec)
	c.CompressMinBytes = int(num("COMPRESS_MIN_BYTES", float64(c.CompressMinBytes)))
	c.ContextBudgetTokens = int(num("CONTEXT_BUDGET_TOKENS", float64(c.ContextBudgetTokens)))
	switch strings.ToLower(g("ALLOW_PRIVATE_NODES", "true")) {
	case "0", "false", "no", "off":
		c.AllowPrivateNodes = false
	}
	c.NodePrivateHosts = splitList(g("NODE_PRIVATE_HOSTS", ""))
	switch strings.ToLower(g("TIER_PROMPT_CHECK", "on")) {
	case "0", "false", "no", "off":
		c.TierPromptCheck = false
	}
	switch strings.ToLower(g("ALLOW_INSECURE_HTTP", "false")) {
	case "1", "true", "yes", "on":
		c.AllowInsecureHTTP = true
	}
	switch strings.ToLower(g("P2P_ONLY", "false")) {
	case "1", "true", "yes", "on":
		c.P2POnly = true
	}
	c.NodeListen, c.NodeKeyFile, c.NodePubKeyFile = g("NODE_LISTEN", ""), g("NODE_KEY_FILE", ""), g("NODE_PUBKEY_FILE", "")
	c.NodePQKeyFile = strings.TrimSpace(g("NODE_PQ_KEY_FILE", ""))
	switch strings.ToLower(g("NODE_REQUIRE_APPROVAL", "false")) {
	case "1", "true", "yes", "on":
		c.NodeRequireApproval = true
	}
	c.NodeApprovalsFile = g("NODE_APPROVALS_FILE", "")
	switch strings.ToLower(g("REPLICA_RELAY", "false")) {
	case "1", "true", "yes", "on":
		c.ReplicaRelay = true
	}
	switch strings.ToLower(g("UPLOAD_SHARED", "false")) {
	case "1", "true", "yes", "on":
		c.UploadShared = true
	}
	c.NodeSessions = strings.ToLower(strings.TrimSpace(g("NODE_SESSIONS", "local")))
	switch strings.ToLower(g("RELAY_SHARED_VRAM", "false")) {
	case "1", "true", "yes", "on":
		c.RelaySharedVRAM = true
	}
	switch strings.ToLower(g("RELAY_TRACE_JOIN", "false")) {
	case "1", "true", "yes", "on":
		c.RelayTraceJoin = true
	}
	switch strings.ToLower(g("NODE_OPEN_ENROLLMENT", "false")) {
	case "1", "true", "yes", "on":
		c.NodeOpenEnrollment = true
	}
	switch strings.ToLower(g("REPUTATION", "false")) {
	case "1", "true", "yes", "on":
		c.Reputation = true
	}
	c.ReputationHalfLifeDays = num("REPUTATION_HALF_LIFE_DAYS", c.ReputationHalfLifeDays)
	c.ReputationQuarantine = num("REPUTATION_QUARANTINE", c.ReputationQuarantine)
	c.ReputationFile = g("REPUTATION_FILE", "")
	c.CanaryFile = g("CANARY_FILE", "")
	c.CanaryEvery = int(num("CANARY_EVERY", float64(c.CanaryEvery)))
	c.DuplicateShare = num("DUPLICATE_SHARE", c.DuplicateShare)
	c.DuplicateMinSimilarity = num("DUPLICATE_MIN_SIMILARITY", c.DuplicateMinSimilarity)
	// SECURITY: credits are off unless set to a true word (fail closed).
	switch strings.ToLower(g("CREDITS", "false")) {
	case "1", "true", "yes", "on":
		c.Credits = true
	}
	c.CreditsHoldDays = num("CREDITS_HOLD_DAYS", c.CreditsHoldDays)
	c.CreditsFile = g("CREDITS_FILE", "")
	c.CreditsSolvedBonusPct = num("CREDITS_SOLVED_BONUS_PCT", c.CreditsSolvedBonusPct)
	// SECURITY: NEXUS-saved tokens earn nothing unless set to a true word (fail closed; owner decision 2026-12-12).
	switch strings.ToLower(g("CREDITS_NEXUS_SAVED", "false")) {
	case "1", "true", "yes", "on":
		c.CreditsNexusSaved = true
	}
	// SECURITY: read verbatim and allow-listed in Validate (CWE-20).
	c.ContributorTermsVersion = g("CONTRIBUTOR_TERMS_VERSION", "")
	// SECURITY: exact allow-list in Validate; anything else is an error, never "on" (CWE-20).
	c.ContributorAccounts = strings.ToLower(strings.TrimSpace(g("CONTRIBUTOR_ACCOUNTS", "off")))
	c.ContributorAccountsFile = g("CONTRIBUTOR_ACCOUNTS_FILE", "")
	c.ContributorMaxNodes = int(num("CONTRIBUTOR_MAX_NODES", float64(c.ContributorMaxNodes)))
	// SECURITY: the three host runner switches are off unless set to a true word (fail closed).
	switch strings.ToLower(g("ACCEPT_HOST_RUNNERS", "false")) {
	case "1", "true", "yes", "on":
		c.AcceptHostRunners = true
	}
	switch strings.ToLower(g("NET_ACCEPT_UNCONFINED", "false")) {
	case "1", "true", "yes", "on":
		c.NetAcceptUnconfined = true
	}
	switch strings.ToLower(g("ACCEPT_POLICY_ONLY_RUNNERS", "false")) {
	case "1", "true", "yes", "on":
		c.AcceptPolicyOnlyRunners = true
	}
	switch strings.ToLower(g("PUBLIC_HOST_CODE", "false")) {
	case "1", "true", "yes", "on":
		c.PublicHostCode = true
	}
	c.NodeOpenMax = int(num("NODE_OPEN_MAX", float64(c.NodeOpenMax)))
	c.NodeOpenPerAddressDay = int(num("NODE_OPEN_PER_ADDRESS_DAY", float64(c.NodeOpenPerAddressDay)))
	c.NodeOpenPerRangeDay = int(num("NODE_OPEN_PER_RANGE_DAY", float64(c.NodeOpenPerRangeDay)))
	// SECURITY: read verbatim (no trimming or case folding) and allow-listed in validateRules,
	// so "Public " is a start-up error rather than some level (CWE-20).
	c.NodeTrust, c.DefaultMinTrust = g("NODE_TRUST", "trusted"), g("DEFAULT_MIN_TRUST", "trusted")
	switch strings.ToLower(g("LICENCE_POOLS", "false")) {
	case "1", "true", "yes", "on":
		c.LicencePools = true
	}
	switch strings.ToLower(g("WORKSPACE_SYNC", "false")) {
	case "1", "true", "yes", "on":
		c.WorkspaceSync = true
	}
	switch strings.ToLower(g("WORKSPACE_TOOLS", "false")) {
	case "1", "true", "yes", "on":
		c.WorkspaceTools = true
	}
	c.ContextPoolSummaryModel = strings.TrimSpace(g("CONTEXT_POOL_SUMMARY_MODEL", ""))
	c.ContextPoolEmbedModel = strings.TrimSpace(g("CONTEXT_POOL_EMBED_MODEL", ""))
	c.ContextPoolSize = strings.ToLower(strings.TrimSpace(g("CONTEXT_POOL_SIZE", "standard")))
	switch strings.ToLower(g("CONTEXT_POOL", "false")) {
	case "1", "true", "yes", "on":
		c.ContextPool = true
	}
	switch strings.ToLower(g("ORCHESTRATION_TOOLS", "false")) {
	case "1", "true", "yes", "on":
		c.OrchestrationTools = true
	}
	switch strings.ToLower(g("SHELL_SESSIONS", "false")) {
	case "1", "true", "yes", "on":
		c.ShellSessions = true
	}
	switch strings.ToLower(g("AGENT_RUNS", "false")) {
	case "1", "true", "yes", "on":
		c.AgentRuns = true
	}
	switch strings.ToLower(g("REMOTE_CONTROL", "false")) {
	case "1", "true", "yes", "on":
		c.RemoteControl = true
	}
	switch strings.ToLower(g("AUTO_IMPROVE", "false")) {
	case "1", "true", "yes", "on":
		c.AutoImprove = true
	}
	switch strings.ToLower(g("EXPERIENCE", "false")) {
	case "1", "true", "yes", "on":
		c.Experience = true
	}
	c.ExperienceMaxRecords = int(num("EXPERIENCE_MAX_RECORDS", float64(c.ExperienceMaxRecords)))
	switch strings.ToLower(g("EXPERIENCE_HINTS", "false")) {
	case "1", "true", "yes", "on":
		c.ExperienceHints = true
	}
	switch strings.ToLower(g("EXPERIENCE_SHARE", "false")) {
	case "1", "true", "yes", "on":
		c.ExperienceShare = true
	}
	c.ExperienceAcceptTrust = strings.ToLower(strings.TrimSpace(g("EXPERIENCE_ACCEPT_TRUST", c.ExperienceAcceptTrust)))
	switch strings.ToLower(g("FEDERATION_HUB_EXPERIENCE", "false")) {
	case "1", "true", "yes", "on":
		c.FederationHubExperience = true
	}
	switch strings.ToLower(g("SELF_TRAINING", "false")) {
	case "1", "true", "yes", "on":
		c.SelfTraining = true
	}
	c.SelfTrainingScoreTrust = g("SELF_TRAINING_SCORE_TRUST", c.SelfTrainingScoreTrust)
	c.SelfTrainingEvalHours = int(num("SELF_TRAINING_EVAL_HOURS", float64(c.SelfTrainingEvalHours)))
	c.AutopilotModelSizes = parseModelSizes(g("AUTOPILOT_MODEL_SIZES", ""))
	for _, n := range strings.Split(g("AUTOPILOT_ASSIST_MODELS", ""), ",") {
		// SECURITY: only well-formed model names enter the allow-list (CWE-20).
		if n = strings.TrimSpace(n); n != "" && modelNameRe.MatchString(n) && len(c.AutopilotAssistModels) < 16 {
			c.AutopilotAssistModels = append(c.AutopilotAssistModels, n)
		}
	}
	switch strings.ToLower(g("AUTOPILOT_ASSIST_BY_SCORE", "")) {
	case "1", "true", "yes", "on":
		c.AutopilotAssistByScore = true
	}
	c.AgentToolShortlist = int(num("AGENT_TOOL_SHORTLIST", float64(c.AgentToolShortlist)))
	switch strings.ToLower(g("RUN_AFFINITY", "true")) {
	case "0", "false", "no", "off":
		c.RunAffinity = false
	}
	switch strings.ToLower(g("EDIT_LINT", "true")) {
	case "0", "false", "no", "off":
		c.EditLint = false
	}
	switch strings.ToLower(g("AGENT_WRITE_GUARD", "true")) {
	case "0", "false", "no", "off":
		c.AgentWriteGuard = false
	}
	switch strings.ToLower(g("AUTOPILOT_AUTO_APPROVE_GUARD", "true")) {
	case "0", "false", "no", "off":
		c.AutopilotAutoApproveGuard = false
	}
	switch strings.ToLower(g("AUTO_IMPROVE_FORMAT", "true")) {
	case "0", "false", "no", "off":
		c.AutoImproveFormat = false
	}
	switch strings.ToLower(g("AUTOPILOT_ROLLBACK", "true")) {
	case "0", "false", "no", "off":
		c.AutopilotRollback = false
	}
	switch strings.ToLower(g("AUTOPILOT_TERSE", "false")) {
	case "1", "true", "yes", "on":
		c.AutopilotTerse = true
	}
	switch strings.ToLower(g("AUTOPILOT_AUTO_TEST", "false")) {
	case "1", "true", "yes", "on":
		c.AutopilotAutoTest = true
	}
	switch strings.ToLower(g("AUTOPILOT_PROTECT_TESTS", "false")) {
	case "1", "true", "yes", "on":
		c.AutopilotProtectTests = true
	}
	switch strings.ToLower(g("AUTOPILOT_REPO_MAP", "true")) {
	case "0", "false", "no", "off":
		c.AutopilotRepoMap = false
	}
	switch strings.ToLower(g("AUTOPILOT_PLAN_FORMAT", "true")) {
	case "0", "false", "no", "off":
		c.AutopilotPlanFormat = false
	}
	c.AutopilotBestOfN = int(num("AUTOPILOT_BEST_OF_N", float64(c.AutopilotBestOfN)))
	c.AutopilotAssistMaxCalls = int(num("AUTOPILOT_ASSIST_MAX_CALLS", float64(c.AutopilotAssistMaxCalls)))
	switch strings.ToLower(g("AUTOPILOT_AUTO_APPROVE", "false")) {
	case "1", "true", "yes", "on":
		c.AutopilotAutoApprove = true
	}
	switch strings.ToLower(g("AUTOPILOT", "false")) {
	case "1", "true", "yes", "on":
		c.Autopilot = true
	}
	c.MissionMaxActive = int(num("MISSION_MAX_ACTIVE", float64(c.MissionMaxActive)))
	c.MissionMaxPerKey = int(num("MISSION_MAX_PER_KEY", float64(c.MissionMaxPerKey)))
	c.MissionMaxCycles = int(num("MISSION_MAX_CYCLES", float64(c.MissionMaxCycles)))
	c.MissionMaxHours = int(num("MISSION_MAX_HOURS", float64(c.MissionMaxHours)))
	c.MissionMinCycleS = int(num("MISSION_MIN_CYCLE_S", float64(c.MissionMinCycleS)))
	c.MissionTokensPerDay = int64(num("MISSION_TOKENS_PER_DAY", float64(c.MissionTokensPerDay)))
	switch strings.ToLower(g("MCP_ENDPOINT", "false")) {
	case "1", "true", "yes", "on":
		c.MCPEndpoint = true
	}
	switch strings.ToLower(g("MCP_EXEC", "false")) {
	case "1", "true", "yes", "on":
		c.MCPExec = true
	}
	// SECURITY: flow ceilings are read verbatim and allow-listed in validateFlowConfig, so a typo
	// is a start-up error, never a wider policy (CWE-20, NIST CM-6).
	c.FlowCopyKinds = splitList(g("FLOW_COPY_KINDS", "universal,linux"))
	c.FlowSyncMethods = splitList(g("FLOW_SYNC_METHODS", "drafts"))
	c.FlowDefaultPreset = strings.TrimSpace(g("FLOW_DEFAULT_PRESET", flow.DefaultPreset))
	switch strings.ToLower(g("FLOW_ALLOW_REGISTRIES", "false")) {
	case "1", "true", "yes", "on":
		c.FlowAllowRegistries = true
	}
	c.FlowMaxSteps = int(num("FLOW_MAX_STEPS", 200))
	c.FlowWallMinutes = int(num("FLOW_WALL_MINUTES", 120))
	c.FlowImages = map[string][]string{}
	for _, kv := range splitList(g("FLOW_IMAGES", "")) {
		kind, name, _ := strings.Cut(kv, "=")
		c.FlowImages[kind] = append(c.FlowImages[kind], name)
	}
	c.FlowWindowsBackends = splitList(g("FLOW_WINDOWS_BACKENDS", "vm,appcontainer,codex-elevated,windows-mxc"))
	c.FlowLinuxBackends = splitList(g("FLOW_LINUX_BACKENDS", "container,linux-native,codex-linux"))
	c.PlanKeyFile = strings.TrimSpace(g("PLAN_KEY_FILE", ""))
	c.PlanJournalFile = strings.TrimSpace(g("PLAN_JOURNAL_FILE", ""))
	switch strings.ToLower(strings.TrimSpace(g("SHARD_DRIFT", "true"))) {
	case "true", "on", "1", "yes":
		c.ShardDrift = true
	case "false", "off", "0", "no":
		c.ShardDrift = false
	default: // SECURITY: a typo in a check's switch stops the start instead of turning the check off (CWE-636)
		if firstErr == nil {
			firstErr = errors.New("GATEWAY_SHARD_DRIFT must be true or false")
		}
	}
	c.ShardSampleShare = num("SHARD_SAMPLE_SHARE", c.ShardSampleShare)
	c.ShardedPipelinesFile = strings.TrimSpace(g("SHARDED_PIPELINES_FILE", ""))
	if hd, err := loadHeadDriverConfig(g); err != nil && firstErr == nil {
		firstErr = err
	} else {
		c.HeadDriver = hd
	}
	c.NexusParityListFile = strings.TrimSpace(g("NEXUS_PARITY_LIST_FILE", ""))
	c.ExecGateway = strings.ToLower(strings.TrimSpace(g("EXEC_GATEWAY", "off")))
	c.Exec = strings.ToLower(strings.TrimSpace(g("EXEC", c.Exec)))
	c.RunMaxRequestBytes = int64(num("RUN_MAX_REQUEST_BYTES", float64(c.RunMaxRequestBytes)))
	c.RunMaxResultBytes = int64(num("RUN_MAX_RESULT_BYTES", float64(c.RunMaxResultBytes)))
	c.RunMaxConcurrent = int(num("RUN_MAX_CONCURRENT", float64(c.RunMaxConcurrent)))
	c.RunProbe = strings.ToLower(strings.TrimSpace(g("RUN_PROBE", c.RunProbe)))
	c.OfflineLab = strings.ToLower(strings.TrimSpace(g("OFFLINE_LAB", c.OfflineLab)))
	if v := splitList(g("OFFLINE_LAB_ENGINES", "")); len(v) > 0 {
		c.OfflineLabEngines = v
	}
	if v := splitList(strings.ToLower(g("API_DIALECTS", ""))); len(v) > 0 {
		c.APIDialects = v
	}
	c.ToolOutputReducers = parseToolReducers(g("TOOL_OUTPUT_REDUCERS", "off"))
	switch strings.ToLower(g("OFFLINE_LAB_PUBLIC", "false")) {
	case "1", "true", "yes", "on":
		c.OfflineLabPublic = true
	}
	c.OfflineLabMaxWallS = int(num("OFFLINE_LAB_MAX_WALL_S", float64(c.OfflineLabMaxWallS)))
	c.OfflineLabPerKeyDay = int(num("OFFLINE_LAB_PER_KEY_DAY", float64(c.OfflineLabPerKeyDay)))
	// SECURITY: read as a list, allow-listed in Validate (labToolIDRe or "all"); empty approves nothing (CWE-20).
	c.OfflineLabApprovable = splitList(strings.ToLower(g("OFFLINE_LAB_APPROVABLE", "")))
	// SECURITY: tool ids only (no "all"), allow-listed in Validate; sorted so the signed job and the attestation
	// compare exactly (CWE-20, NIST AU-10).
	c.OfflineLabRequireApproval = splitList(strings.ToLower(g("OFFLINE_LAB_REQUIRE_APPROVAL", "")))
	sort.Strings(c.OfflineLabRequireApproval)
	c.NetTools = strings.ToLower(strings.TrimSpace(g("NET_TOOLS", c.NetTools)))
	c.NetAllowedHosts = splitList(g("NET_ALLOWED_HOSTS", ""))
	c.NetMaxTextBytes = int(num("NET_MAX_TEXT_BYTES", float64(c.NetMaxTextBytes)))
	c.NetSearchURL = strings.TrimSpace(g("NET_SEARCH_URL", ""))
	c.NetDocsURL = strings.TrimSpace(g("NET_DOCS_URL", ""))
	c.Connectors = strings.ToLower(strings.TrimSpace(g("CONNECTORS", "off")))
	c.ConnectorsFile = strings.TrimSpace(g("CONNECTORS_FILE", ""))
	c.ConnectorKeyFile = strings.TrimSpace(g("CONNECTOR_KEY_FILE", ""))
	c.ConnectorStoreFile = strings.TrimSpace(g("CONNECTOR_STORE_FILE", ""))
	c.ConnectorCallbackURL = strings.TrimSpace(g("CONNECTOR_CALLBACK_URL", ""))
	// Scheduled prompts and ratings (ADR-059). SECURITY: only an explicit yes turns a switch on (fail closed).
	c.Schedules = strings.ToLower(strings.TrimSpace(g("SCHEDULES", "off")))
	c.ScheduleKeyFile = strings.TrimSpace(g("SCHEDULE_KEY_FILE", ""))
	yes := func(v string) bool {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			return true
		}
		return false
	}
	c.SchedulePlain = yes(g("SCHEDULE_PLAIN", "false"))
	c.ScheduleAuto = yes(g("SCHEDULE_AUTO", "false"))
	c.ScheduleMaxPerKey = int(num("SCHEDULE_MAX_PER_KEY", float64(c.ScheduleMaxPerKey)))
	c.ScheduleTokensPerDay = int64(num("SCHEDULE_TOKENS_PER_DAY", float64(c.ScheduleTokensPerDay)))
	c.Feedback = yes(g("FEEDBACK", "false"))
	c.FeedbackComments = yes(g("FEEDBACK_COMMENTS", "false"))
	c.FeedbackReputation = yes(g("FEEDBACK_REPUTATION", "false"))
	c.ApprovalWindow = yes(g("APPROVAL_WINDOW", "false"))
	c.ApprovalWindowAnyCommand = yes(g("APPROVAL_WINDOW_ANY_COMMAND", "false"))
	c.ApprovalWindowLong = yes(g("APPROVAL_WINDOW_LONG", "false"))
	c.SpawnAgent = yes(g("SPAWN_AGENT", "false"))
	c.NexusReceiptsAdmin = yes(g("NEXUS_RECEIPTS_ADMIN", "false"))
	c.ChatMemory = yes(g("CHAT_MEMORY", "false"))
	c.ChatMemoryKeyFile = strings.TrimSpace(g("CHAT_MEMORY_KEY_FILE", ""))
	// ADR-062 media jobs (media_jobs.go validMediaConfig checks the values).
	c.Media = yes(g("MEDIA", "false"))
	c.MediaKinds = splitList(g("MEDIA_KINDS", strings.Join(c.MediaKinds, ",")))
	c.MediaPublic = yes(g("MEDIA_PUBLIC", "false"))
	c.MediaGate = strings.TrimSpace(g("MEDIA_GATE", "gateway"))
	c.MediaLikeness = strings.TrimSpace(g("MEDIA_LIKENESS", "off"))
	c.MediaPerDay = int(num("MEDIA_PER_DAY", float64(c.MediaPerDay)))
	// NSR-31 paid quotes (pay_quotes.go validPayQuotesConfig checks the values).
	c.PayQuotes = yes(g("PAY_QUOTES", "false"))
	c.A10Marketplace = yes(g("A10_MARKETPLACE", "false"))
	// DSV-04 file buckets (buckets_http.go validBucketsConfig checks the values).
	c.Buckets = yes(g("BUCKETS", "false"))
	c.BucketsDir = strings.TrimSpace(g("BUCKETS_DIR", ""))
	c.BucketsPublic = yes(g("BUCKETS_PUBLIC", "false"))
	c.BucketsFileMaxMB = int(num("BUCKETS_FILE_MAX_MB", 1024))
	c.BucketsKeyMaxGB = int(num("BUCKETS_KEY_MAX_GB", 5))
	c.BucketsMaxGB = int(num("BUCKETS_MAX_GB", 50))
	// DSV-22 to DSV-26 web research (web_jobs.go validWebJobsConfig checks the values).
	c.DirectoryFile = strings.TrimSpace(g("DIRECTORY_FILE", "")) // DSV-91 (provider_directory.go)
	c.WebJobs = yes(g("WEB_JOBS", "false"))
	c.WebJobsDir = strings.TrimSpace(g("WEB_JOBS_DIR", ""))
	c.WebJobsMaxPages = int(num("WEB_JOBS_MAX_PAGES", 200))
	c.WebPagesPerDay = int(num("WEB_PAGES_PER_DAY", 2000))
	c.WebSitePaceMS = int(num("WEB_SITE_PACE_MS", 1000))
	c.PayQuoteKeyFile = strings.TrimSpace(g("PAY_QUOTE_KEY_FILE", ""))
	c.PayQuotesFile = strings.TrimSpace(g("PAY_QUOTES_FILE", ""))
	c.PayQuoteTTL = int(num("PAY_QUOTE_TTL", float64(c.PayQuoteTTL)))
	c.PayFacilitatorURL = strings.TrimSpace(g("PAY_FACILITATOR_URL", ""))
	c.PayFacilitatorTokenFile = strings.TrimSpace(g("PAY_FACILITATOR_TOKEN_FILE", ""))
	c.PayLedgerFile = strings.TrimSpace(g("PAY_LEDGER_FILE", ""))
	c.PayFederationPayout = strings.ToLower(strings.TrimSpace(g("PAY_FEDERATION_PAYOUT", "operator")))
	// A2A server facade (a2a.go validA2AConfig checks the values).
	c.A2A = yes(g("A2A", "false"))
	c.A2APublicURL = strings.TrimSpace(g("A2A_PUBLIC_URL", ""))
	c.A2AKeyFile = strings.TrimSpace(g("A2A_KEY_FILE", ""))
	c.A2AName = strings.TrimSpace(g("A2A_NAME", c.A2AName))
	c.A2ADefaultModel = strings.TrimSpace(g("A2A_DEFAULT_MODEL", ""))
	c.A2ADefaultProject = strings.TrimSpace(g("A2A_DEFAULT_PROJECT", ""))
	c.A2ABlockS = int(num("A2A_BLOCK_S", float64(c.A2ABlockS)))
	c.A2ADirectory = yes(g("A2A_DIRECTORY", "false"))
	c.A2APush = yes(g("A2A_PUSH", "false"))
	c.A2APushHosts = splitList(g("A2A_PUSH_HOSTS", ""))
	// SECURITY: only an explicit "off" switches the intimate rule off; the child-safety rule has no switch.
	c.MediaIntimateRule = strings.TrimSpace(strings.ToLower(g("MEDIA_INTIMATE_RULE", "on"))) != "off"
	// SECURITY: only an explicit yes turns compose tests on; anything else leaves them off (fail closed).
	switch strings.ToLower(strings.TrimSpace(g("COMPOSE_TESTS", "false"))) {
	case "1", "true", "yes", "on":
		c.ComposeTests = true
	}
	// SECURITY: only an explicit yes turns workspaces on (fail closed).
	c.Spaces = strings.ToLower(strings.TrimSpace(g("SPACES", "off")))
	c.SpacesPerKey = int(num("SPACES_PER_KEY", 2))
	// SECURITY: only an explicit yes lends workspaces to models too (space_tools.go; fail closed).
	switch strings.ToLower(strings.TrimSpace(g("SPACES_AGENTS", "false"))) {
	case "1", "true", "yes", "on":
		c.SpacesAgents = true
	}
	c.SpacesFile = strings.TrimSpace(g("SPACES_FILE", ""))
	c.SpacesPreviewListen = strings.TrimSpace(g("SPACES_PREVIEW_LISTEN", ""))
	c.SpacesPreviewOrigin = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(g("SPACES_PREVIEW_ORIGIN", ""))), "/")
	c.ToolchainManifestFile = strings.TrimSpace(g("TOOLCHAIN_MANIFEST_FILE", ""))
	c.ToolchainManifestBundleFile = strings.TrimSpace(g("TOOLCHAIN_MANIFEST_BUNDLE_FILE", ""))
	c.ToolchainManifestKeyFile = strings.TrimSpace(g("TOOLCHAIN_MANIFEST_KEY_FILE", ""))
	// SECURITY: read verbatim and allow-listed in Validate (CWE-20).
	c.ToolHost = strings.TrimSpace(g("TOOL_HOST", toolHostAny))
	c.Sandbox = strings.TrimSpace(g("SANDBOX", sandboxOff))
	c.SandboxSocket = strings.TrimSpace(g("SANDBOX_SOCKET", ""))
	c.SandboxDataDir = strings.TrimSpace(g("SANDBOX_DATA_DIR", ""))
	c.SandboxNodeURL = strings.TrimSpace(g("SANDBOX_NODE_URL", ""))
	c.SandboxNodeCAFile = strings.TrimSpace(g("SANDBOX_NODE_CA_FILE", ""))
	for _, p := range strings.Split(g("LOCAL_TOOL_PEERS", ""), ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			c.LocalToolPeers = append(c.LocalToolPeers, p)
		}
	}
	for _, p := range strings.Split(g("LICENCE_ATTESTERS", ""), ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			c.LicenceAttesters = append(c.LicenceAttesters, p)
		}
	}
	for _, p := range strings.Split(g("NODE_ALLOWED_PEERS", ""), ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			c.NodeAllowedPeers = append(c.NodeAllowedPeers, p)
		}
	}
	c.AdminAllowCIDRs = splitList(g("ADMIN_ALLOW_CIDRS", ""))
	c.AdminHistoryFile = g("ADMIN_HISTORY_FILE", "")
	c.AdminHistoryDays = int(num("ADMIN_HISTORY_DAYS", float64(c.AdminHistoryDays)))
	if mv := g("MODEL_VRAM_GB", ""); mv != "" {
		if err := json.Unmarshal([]byte(mv), &c.ModelVRAMGB); err != nil {
			return c, errors.New("GATEWAY_MODEL_VRAM_GB must be JSON")
		}
	}
	c.StateFile, c.TLSCert, c.TLSKey = g("STATE_FILE", ""), g("TLS_CERT", ""), g("TLS_KEY", "")
	c.RedisURL, c.RedisPrefix = g("REDIS_URL", ""), g("REDIS_PREFIX", "p2pgw")
	c.RedisMode = strings.ToLower(g("REDIS_MODE", redisModeSingle))
	c.MetricsToken = g("METRICS_TOKEN", "")
	c.LogFormat = strings.ToLower(strings.TrimSpace(g("LOG_FORMAT", "text")))
	// SECURITY: the access log is an audit record (NIST AU-2), so only an explicit "off" value
	// disables it; anything unrecognised is a configuration error rather than a silent default.
	switch strings.ToLower(strings.TrimSpace(g("ACCESS_LOG", "true"))) {
	case "1", "true", "yes", "on":
		c.AccessLog = true
	case "0", "false", "no", "off":
		c.AccessLog = false
	default:
		return c, errors.New("GATEWAY_ACCESS_LOG must be true or false")
	}
	// Request tracing (tracing.go). Off unless GATEWAY_TRACING=otlp: opt-in.
	c.Tracing = strings.ToLower(strings.TrimSpace(g("TRACING", "off")))
	c.TracingEndpoint = strings.TrimSpace(g("TRACING_ENDPOINT", ""))
	c.TracingSample = num("TRACING_SAMPLE", c.TracingSample)
	c.TracingServiceName = strings.TrimSpace(g("TRACING_SERVICE_NAME", c.TracingServiceName))
	switch strings.ToLower(strings.TrimSpace(g("TRACING_TRUST_PARENT", "false"))) {
	case "1", "true", "yes", "on":
		c.TracingTrustParent = true
	case "0", "false", "no", "off":
	default:
		return c, errors.New("GATEWAY_TRACING_TRUST_PARENT must be true or false")
	}
	if h := g("TRACING_HEADERS", ""); h != "" {
		hs, err := parseTracingHeaders(h)
		if err != nil {
			return c, err // SECURITY: the message never echoes the value (it may be a credential, CWE-532)
		}
		c.TracingHeaders = hs
	}
	c.ModelIdleTTLSec = num("MODEL_IDLE_TTL_SEC", c.ModelIdleTTLSec)
	c.NodeQuarantineSec = num("NODE_QUARANTINE_SEC", c.NodeQuarantineSec)
	c.NodeAckTimeoutSec = num("NODE_ACK_TIMEOUT_SEC", c.NodeAckTimeoutSec)
	switch strings.ToLower(strings.TrimSpace(g("JOB_FAILOVER", "off"))) {
	case "1", "true", "yes", "on":
		c.JobFailover = true
	case "0", "false", "no", "off", "":
	default:
		return c, errors.New("GATEWAY_JOB_FAILOVER must be on or off")
	}
	c.JobFailoverMaxMoves = int(num("JOB_FAILOVER_MAX_MOVES", float64(c.JobFailoverMaxMoves)))
	c.JobFailoverStallSec = num("JOB_FAILOVER_STALL_SEC", c.JobFailoverStallSec)
	c.NodeMaxInflight = int(num("NODE_MAX_INFLIGHT", float64(c.NodeMaxInflight)))
	c.KVCacheRatio = num("KV_CACHE_RATIO", c.KVCacheRatio)
	c.DefaultContextTokens = int(num("DEFAULT_CONTEXT_TOKENS", float64(c.DefaultContextTokens)))
	c.ModelCatalogFile = strings.TrimSpace(g("MODEL_CATALOG_FILE", ""))
	switch strings.ToLower(strings.TrimSpace(g("MODEL_AUTO_PROVISION", "false"))) {
	case "1", "true", "yes", "on":
		c.ModelAutoProvision = true
	case "0", "false", "no", "off":
	default:
		return c, errors.New("GATEWAY_MODEL_AUTO_PROVISION must be true or false")
	}
	// Federation member settings (federation_member.go). SECURITY: the enrollment token is read
	// from a file only (GATEWAY_FEDERATION_TOKEN_FILE), never from an environment value that
	// process listings and container inspection show (CWE-526). The level is read verbatim and
	// allow-listed in validFederationConfig (CWE-20).
	c.Federation = strings.ToLower(strings.TrimSpace(g("FEDERATION", c.Federation)))
	c.FederationURL = strings.TrimSpace(g("FEDERATION_URL", ""))
	for _, k := range strings.Split(g("FEDERATION_HUB_KEYS", ""), ",") {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			c.FederationHubKeys = append(c.FederationHubKeys, k)
		}
	}
	c.FederationTokenFile = strings.TrimSpace(g("FEDERATION_TOKEN_FILE", ""))
	switch strings.ToLower(g("FEDERATION_OPEN", "false")) {
	case "1", "true", "yes", "on":
		c.FederationOpen = true
	}
	switch strings.ToLower(g("PUBLIC_OFFER", "false")) {
	case "1", "true", "yes", "on":
		c.PublicOffer = true
	}
	c.PublicOfferDirectories = splitList(g("PUBLIC_OFFER_DIRECTORIES", ""))
	c.PublicOfferDenylist = splitList(g("PUBLIC_OFFER_DENYLIST", ""))
	c.PublicOfferProbes = int(num("PUBLIC_OFFER_PROBES", 3))
	c.PublicOfferTop = int(num("PUBLIC_OFFER_TOP", 3))
	c.FederationKeyFile = strings.TrimSpace(g("FEDERATION_KEY_FILE", ""))
	c.FederationCAFile = strings.TrimSpace(g("FEDERATION_CA_FILE", ""))
	c.FederationProxy = strings.TrimSpace(g("FEDERATION_PROXY", ""))
	c.FederationTLSPin = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(g("FEDERATION_TLS_PIN_SHA256", "")), ":", ""))
	c.FederationClientCert = strings.TrimSpace(g("FEDERATION_CLIENT_CERT", ""))
	c.FederationClientKey = strings.TrimSpace(g("FEDERATION_CLIENT_KEY", ""))
	c.FederationMaxConcurrent = int(num("FEDERATION_MAX_CONCURRENT", float64(c.FederationMaxConcurrent)))
	c.FederationMonthlyTokens = int64(num("FEDERATION_MONTHLY_TOKENS", float64(c.FederationMonthlyTokens)))
	c.FederationMinNodeTrust = g("FEDERATION_MIN_NODE_TRUST", c.FederationMinNodeTrust)
	for _, m := range strings.Split(g("FEDERATION_MODELS", ""), ",") {
		if m = strings.TrimSpace(m); m != "" {
			c.FederationModels = append(c.FederationModels, m)
		}
	}
	// Master gateway sharing (master.go, ADR-032): after the federation settings, which it may fill in.
	if err := applyMaster(&c, g, func(k string) bool { return get("GATEWAY_"+k) != "" }); err != nil {
		return c, err
	}
	// Federation hub settings (federation_hub.go), checked in validFederationHubConfig (CWE-20).
	c.FederationHub = strings.ToLower(strings.TrimSpace(g("FEDERATION_HUB", c.FederationHub)))
	c.FederationHubListen = strings.TrimSpace(g("FEDERATION_HUB_LISTEN", ""))
	c.FederationHubKeyFile = strings.TrimSpace(g("FEDERATION_HUB_KEY_FILE", ""))
	c.FederationHubPubKeyFile = strings.TrimSpace(g("FEDERATION_HUB_PUBKEY_FILE", ""))
	c.FederationHubMembersFile = strings.TrimSpace(g("FEDERATION_HUB_MEMBERS_FILE", ""))
	switch strings.ToLower(g("FEDERATION_HUB_OPEN", "false")) {
	case "1", "true", "yes", "on":
		c.FederationHubOpen = true
	}
	c.FederationHubOpenMax = int(num("FEDERATION_HUB_OPEN_MAX", float64(c.FederationHubOpenMax)))
	c.FederationHubOpenCluster = strings.ToLower(strings.TrimSpace(g("FEDERATION_HUB_OPEN_CLUSTER", c.FederationHubOpenCluster)))
	// Discovery advertising (discovery_advertise.go); checked in validDiscoveryConfig (CWE-20).
	c.DiscoveryAdvertise = strings.ToLower(strings.TrimSpace(g("DISCOVERY_ADVERTISE", c.DiscoveryAdvertise)))
	for _, d := range strings.Split(g("DISCOVERY_DIRECTORIES", ""), ",") {
		if d = strings.TrimSpace(d); d != "" {
			c.DiscoveryDirectories = append(c.DiscoveryDirectories, d)
		}
	}
	c.DiscoveryKeyFile = strings.TrimSpace(g("DISCOVERY_KEY_FILE", ""))
	c.DiscoveryPublicURL = strings.TrimSpace(g("DISCOVERY_PUBLIC_URL", ""))
	c.DiscoveryAttachURL = strings.TrimSpace(g("DISCOVERY_ATTACH_URL", ""))
	c.DiscoveryHubURL = strings.TrimSpace(g("DISCOVERY_HUB_URL", ""))
	c.DiscoveryEnrollment = strings.ToLower(strings.TrimSpace(g("DISCOVERY_ENROLLMENT", c.DiscoveryEnrollment)))
	c.DiscoveryIntervalSec = int(num("DISCOVERY_INTERVAL_SEC", float64(c.DiscoveryIntervalSec)))
	c.DiscoveryRegion = strings.TrimSpace(g("DISCOVERY_REGION", ""))
	c.DiscoveryTermsURL = strings.TrimSpace(g("DISCOVERY_TERMS_URL", ""))
	c.DiscoveryContact = strings.TrimSpace(g("DISCOVERY_CONTACT", ""))
	c.DiscoveryTLSPin = strings.ToLower(strings.TrimSpace(g("DISCOVERY_TLS_PIN", "off")))
	c.DiscoveryLAN = strings.ToLower(strings.TrimSpace(g("DISCOVERY_LAN", "off")))
	c.DiscoveryLANIface = strings.TrimSpace(g("DISCOVERY_LAN_IFACE", ""))
	operatorConfigFromEnv(&c, g)         // NR-18
	hubOperatorConfigFromEnv(&c, g, num) // NR-18 follow-up: operator identity on open hub joins
	channelsConfigFromEnv(&c, g, num)    // PRV-23m H3: chat channels
	runtimeRoutingFromEnv(&c, g, num)    // ADR-048/049/050 opt-in runtime routing (runtime_routing.go)
	toolScoreGateFromEnv(&c, g, num)     // tool-capability item 12 (tool_score_gate.go)
	licenceFactsFromEnv(&c, g)           // ADR-056 P1 (licence_facts.go)
	c.DiscoveryReachRelays = splitList(g("DISCOVERY_REACH_RELAYS", ""))
	c.DiscoveryReachRendezvous = splitList(g("DISCOVERY_REACH_RENDEZVOUS", ""))
	c.DiscoveryReachSTUN = splitList(g("DISCOVERY_REACH_STUN", ""))
	c.ReachRendezvous = strings.ToLower(strings.TrimSpace(g("REACH_RENDEZVOUS", "off")))
	c.ReachRendezvousHost = strings.ToLower(strings.TrimSpace(g("REACH_RENDEZVOUS_HOST", "")))
	c.ReachRendezvousMax = int(num("REACH_RENDEZVOUS_MAX", float64(c.ReachRendezvousMax)))
	c.ReachServe = strings.ToLower(strings.TrimSpace(g("REACH_SERVE", "off")))
	c.ReachServeRelay = strings.TrimSpace(g("REACH_SERVE_RELAY", ""))
	c.ReachServeRendezvous = splitList(g("REACH_SERVE_RENDEZVOUS", ""))
	c.ReachServeKeyFile = strings.TrimSpace(g("REACH_SERVE_KEY_FILE", ""))
	c.ReachServePunch = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_PUNCH", "")))
	c.ReachServePunchBind = strings.TrimSpace(g("REACH_SERVE_PUNCH_BIND", ""))
	c.ReachServePunchTCP = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_PUNCH_TCP", "")))
	c.ReachServePortMap = strings.TrimSpace(g("REACH_SERVE_PORTMAP", ""))
	c.ReachServeSTUN = splitList(g("REACH_SERVE_STUN", ""))
	c.ReachServeCAFile = strings.TrimSpace(g("REACH_SERVE_CA_FILE", ""))
	c.ReachServeAPI = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_API", "")))
	c.ReachServeAllowPrivate = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_ALLOW_PRIVATE", "")))
	c.ReachServeMaxConns = int(num("REACH_SERVE_MAX_CONNS", float64(c.ReachServeMaxConns)))
	c.ReachServeDialAllowFile = strings.TrimSpace(g("REACH_SERVE_DIAL_ALLOW_FILE", ""))
	c.ReachServeRequirePQ = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_REQUIRE_POST_QUANTUM", "")))
	c.ReachServeTURN = strings.TrimSpace(g("REACH_SERVE_TURN", ""))
	c.ReachServeTURNSecretFile = strings.TrimSpace(g("REACH_SERVE_TURN_SECRET_FILE", ""))
	c.ReachServeTURNTTL = strings.TrimSpace(g("REACH_SERVE_TURN_TTL", ""))
	c.ReachServeTURNCAFile = strings.TrimSpace(g("REACH_SERVE_TURN_CA_FILE", ""))
	c.ReachServeTURNLend = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_TURN_LEND", "")))
	c.ReachServeTURNLendAllow = strings.TrimSpace(g("REACH_SERVE_TURN_LEND_ALLOW", ""))
	c.ReachServeTURNPeers = strings.ToLower(strings.TrimSpace(g("REACH_SERVE_TURN_PEERS", "")))
	c.ReachServeTURNPeerAllow = strings.TrimSpace(g("REACH_SERVE_TURN_PEER_ALLOW", ""))
	c.ReachRelayOffer = strings.ToLower(strings.TrimSpace(g("REACH_RELAY_OFFER", "off")))
	c.ReachRelayListen = strings.TrimSpace(g("REACH_RELAY_LISTEN", ""))
	c.ReachRelayName = strings.TrimSpace(g("REACH_RELAY_NAME", ""))
	c.ReachRelayPublicPort = int(num("REACH_RELAY_PUBLIC_PORT", 0))
	c.ReachRelayStateDir = strings.TrimSpace(g("REACH_RELAY_STATE_DIR", ""))
	c.ReachRelaySTUN = strings.ToLower(strings.TrimSpace(g("REACH_RELAY_STUN", "")))
	c.ReachRelayMaxGateways = int(num("REACH_RELAY_MAX_GATEWAYS", float64(c.ReachRelayMaxGateways)))
	c.ReachRelayDialsPerMin = int(num("REACH_RELAY_DIALS_PER_MIN", float64(c.ReachRelayDialsPerMin)))
	c.ReachRelayAllowIDsFile = strings.TrimSpace(g("REACH_RELAY_ALLOW_IDS_FILE", ""))
	c.ReachRelayDialAllowList = strings.ToLower(strings.TrimSpace(g("REACH_RELAY_DIAL_ALLOWLIST", "off")))
	c.ReachRelayMaxPerSource = int(num("REACH_RELAY_MAX_PER_SOURCE", float64(c.ReachRelayMaxPerSource)))
	c.ReachRelayRouteBytesPerSec = int(num("REACH_RELAY_ROUTE_BYTES_PER_SEC", float64(c.ReachRelayRouteBytesPerSec)))
	// SECURITY: allow-listed reach mode, then applied as a ceiling over the settings above (reach_mode.go, NIST CM-7).
	if m, err := parseReachMode(g("REACH_MODE", "")); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else {
		c.ReachMode = m
		applyReachMode(&c)
	}
	c.SettingsShares = strings.ToLower(strings.TrimSpace(g("SETTINGS_SHARES", "off")))
	c.SettingsSharesMax = int(num("SETTINGS_SHARES_MAX", float64(c.SettingsSharesMax)))
	c.SettingsSharesDir = strings.TrimSpace(g("SETTINGS_SHARES_DIR", ""))
	c.AccountsAccept = strings.ToLower(strings.TrimSpace(g("ACCOUNTS_ACCEPT", "off")))
	c.AccountsHomes = splitList(g("ACCOUNTS_HOMES", ""))
	c.AccountsKey = g("ACCOUNTS_KEY", "")
	c.AccountsFeedKey = g("ACCOUNTS_FEED_KEY", "")
	c.AccountsFeedPollSec = int(num("ACCOUNTS_FEED_POLL_SEC", float64(c.AccountsFeedPollSec)))
	c.AccountsFeedMaxStaleSec = int(num("ACCOUNTS_FEED_MAX_STALE_SEC", float64(c.AccountsFeedMaxStaleSec)))
	c.FederationHubAccountsHome = strings.TrimSpace(g("FEDERATION_HUB_ACCOUNTS_HOME", ""))
	c.FederationHubAccountsKey = g("FEDERATION_HUB_ACCOUNTS_KEY", "")
	c.DiscoveryClientAccess = strings.ToLower(strings.TrimSpace(g("DISCOVERY_CLIENT_ACCESS", "off")))
	c.DiscoveryClientAPIURL = strings.TrimSpace(g("DISCOVERY_CLIENT_API_URL", ""))
	c.DiscoveryClientSignupURL = strings.TrimSpace(g("DISCOVERY_CLIENT_SIGNUP_URL", ""))
	c.DiscoveryClientFeatures = splitList(strings.ToLower(g("DISCOVERY_CLIENT_FEATURES", "chat,openai_api")))
	c.DiscoveryClientTermsURL = strings.TrimSpace(g("DISCOVERY_CLIENT_TERMS_URL", ""))
	c.DiscoveryClientLogsPrompts = strings.ToLower(strings.TrimSpace(g("DISCOVERY_CLIENT_LOGS_PROMPTS", "")))
	c.DiscoveryClientRetentionDays = int(num("DISCOVERY_CLIENT_RETENTION_DAYS", 0))
	// ADR-039 M3a (orchestrator.go): the role is checked in validateOrchestrator; the slot caps are parsed here so a
	// bad cap stops the start (CWE-20).
	c.Role = strings.ToLower(strings.TrimSpace(g("ROLE", roleGateway)))
	c.OrchBlocksFile = strings.TrimSpace(g("ORCH_BLOCKS_FILE", ""))
	c.OrchSwarmCount = strings.ToLower(strings.TrimSpace(g("ORCH_SWARM_COUNT", orchSwarmMembers)))
	orchRaw := map[string]string{
		"ORCH_SLOTS_BIG_NEXUS": g("ORCH_SLOTS_BIG_NEXUS", ""), "ORCH_SLOTS_BIG_OLLAMA": g("ORCH_SLOTS_BIG_OLLAMA", ""),
		"ORCH_SLOTS_MEDIUM_NEXUS": g("ORCH_SLOTS_MEDIUM_NEXUS", ""), "ORCH_SLOTS_MEDIUM_OLLAMA": g("ORCH_SLOTS_MEDIUM_OLLAMA", ""),
		"ORCH_SLOTS_SMALL_NEXUS": g("ORCH_SLOTS_SMALL_NEXUS", ""), "ORCH_SLOTS_SMALL_OLLAMA": g("ORCH_SLOTS_SMALL_OLLAMA", ""),
		"ORCH_SLOTS_TOOLS": g("ORCH_SLOTS_TOOLS", ""), "ORCH_SLOTS_TOOLS_PER_OS": g("ORCH_SLOTS_TOOLS_PER_OS", ""),
	}
	if slots, err := parseOrchSlots(orchRaw); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else {
		c.OrchSlots = slots
	}
	return c, firstErr
}

// ConfigFromOS reads os.Getenv, and names every GATEWAY_* variable that is set but that nothing reads, such as a
// misspelled one: it used to be ignored without a word, so an operator could believe that a limit was in force.
func ConfigFromOS() (Config, error) {
	asked := map[string]bool{}
	c, err := ConfigFromEnv(func(k string) string { asked[k] = true; return os.Getenv(k) })
	if err == nil { // after an error some names were never asked for
		for _, k := range unreadSettings(os.Environ(), asked) {
			log.Printf("gateway: %s is set but is not a setting this gateway reads; check its spelling", k)
		}
	}
	return c, err
}

// envReadElsewhere are the settings read outside parseEnv.
var envReadElsewhere = map[string]bool{"GATEWAY_COMPRESS_ZSTD": true, "GATEWAY_UACL_POLICY_FILE": true, "GATEWAY_FEDERATION_HUB": true}

// unreadSettings returns the GATEWAY_* names of environ that are not in asked, known elsewhere or in the settings
// schema, sorted, at most 32. SECURITY: names only, never a value, because a misspelled name may hold a secret
// (CWE-532); a name must match the settings' own pattern, so it cannot forge a log line (CWE-117).
func unreadSettings(environ []string, asked map[string]bool) []string {
	var out []string
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if v == "" || !envKeyRe.MatchString(k) || asked[k] || envReadElsewhere[k] {
			continue
		}
		if _, known := configSchemaByKey[strings.TrimPrefix(k, "GATEWAY_")]; !known {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out[:min(len(out), 32)]
}

// Validate enforces secure minimums, then checks that the TLS certificate and key load.
func (c *Config) Validate() error {
	if err := c.validateRules(); err != nil {
		return err
	}
	// SECURITY: checked after the rules so that enabling TLS never skips them (a passing TLS
	// case used to end the switch early).
	if c.TLSCert != "" {
		if _, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey); err != nil {
			return fmt.Errorf("cannot load TLS certificate/key pair: %w", err)
		}
	}
	return nil
}

// validateRules is every Validate rule except loading the TLS files. It does no I/O, so the
// admin config wizard can run it on proposed settings without letting an admin probe the
// gateway host's file system (CWE-22, CWE-200).
func (c *Config) validateRules() error {
	// ADR-039 M3a: GATEWAY_ROLE and the Dev-Orchestrator lock-down (orchestrator.go).
	if err := c.validateOrchestrator(); err != nil {
		return err
	}
	switch {
	case len(c.AdminKey) < 16:
		return errors.New("GATEWAY_ADMIN_KEY is required and must be at least 16 characters")
	case c.EnrollToken != "" && len(c.EnrollToken) < 16:
		return errors.New("GATEWAY_ENROLL_TOKEN must be at least 16 characters")
	case c.MetricsToken != "" && len(c.MetricsToken) < 16:
		return errors.New("GATEWAY_METRICS_TOKEN must be at least 16 characters")
	// SECURITY: a scraper's credential must not double as the admin or enrollment secret
	// (least privilege, NIST AC-6).
	case c.MetricsToken != "" && (SafeEqual(c.MetricsToken, c.AdminKey) || SafeEqual(c.MetricsToken, c.EnrollToken)):
		return errors.New("GATEWAY_METRICS_TOKEN must differ from GATEWAY_ADMIN_KEY and GATEWAY_ENROLL_TOKEN")
	case c.P2POnly && c.OllamaURL != "":
		return errors.New("GATEWAY_P2P_ONLY forbids GATEWAY_OLLAMA_URL; direct Ollama fallback is disabled")
	case c.RoutingMode != "climb" && c.RoutingMode != "tiered":
		return errors.New("GATEWAY_ROUTING_MODE must be climb or tiered")
	// SECURITY: "private" is the operator's own node only; giving it to every holder of the
	// shared enrollment token would defeat the level (NIST AC-6). Raise single nodes instead.
	case c.NodeTrust != "" && c.NodeTrust != "trusted" && c.NodeTrust != "public":
		return errors.New("GATEWAY_NODE_TRUST must be trusted or public")
	case c.DefaultMinTrust != "" && !validTrustName(c.DefaultMinTrust):
		return errors.New("GATEWAY_DEFAULT_MIN_TRUST must be private, trusted or public")
	case c.LogFormat != "" && validLogFormat(c.LogFormat) != nil:
		return validLogFormat(c.LogFormat)
	case c.validTracingConfig() != nil:
		return c.validTracingConfig()
	case len(c.Clusters) < 1 || len(c.Clusters) > 16:
		return errors.New("cluster count must be 1..16")
	case c.MaxBodyBytes < 1024:
		return errors.New("GATEWAY_MAX_BODY_BYTES too small")
	case c.MaxOutputTokens < 1 || c.MaxOutputTokens > 1000000:
		return errors.New("GATEWAY_MAX_OUTPUT_TOKENS must be 1..1000000")
	case (c.TLSCert == "") != (c.TLSKey == ""):
		return errors.New("TLS_CERT and TLS_KEY must be set together")
	case validNodePrivateHosts(c.NodePrivateHosts) != nil:
		return validNodePrivateHosts(c.NodePrivateHosts)
	case c.MaxAttachmentBytes < 1024:
		return errors.New("GATEWAY_MAX_ATTACHMENT_BYTES too small")
	case c.WorkspaceDir == "":
		return errors.New("GATEWAY_WORKSPACE_DIR required")
	case c.uploadLimitsErr() != nil:
		return c.uploadLimitsErr()
	// SECURITY: bounded scheduler knobs (CWE-20); a negative or huge value is a typo, not a policy.
	case c.ModelIdleTTLSec < 0 || c.ModelIdleTTLSec > 7*86400:
		return errors.New("GATEWAY_MODEL_IDLE_TTL_SEC must be 0..604800")
	case c.NodeQuarantineSec < 1 || c.NodeQuarantineSec > 86400:
		return errors.New("GATEWAY_NODE_QUARANTINE_SEC must be 1..86400")
	// SECURITY: bounded knobs (CWE-20); the comparisons also refuse NaN.
	case !(c.ReputationHalfLifeDays >= 0.01 && c.ReputationHalfLifeDays <= 365):
		return errors.New("GATEWAY_REPUTATION_HALF_LIFE_DAYS must be 0.01..365")
	case !(c.ReputationQuarantine >= 0.01 && c.ReputationQuarantine <= 0.9):
		return errors.New("GATEWAY_REPUTATION_QUARANTINE must be 0.01..0.9")
	case c.CanaryEvery < 2 || c.CanaryEvery > 10000:
		return errors.New("GATEWAY_CANARY_EVERY must be 2..10000")
	case !(c.DuplicateShare >= 0 && c.DuplicateShare <= 0.5):
		return errors.New("GATEWAY_DUPLICATE_SHARE must be 0..0.5")
	case !(c.DuplicateMinSimilarity >= 0.05 && c.DuplicateMinSimilarity <= 1):
		return errors.New("GATEWAY_DUPLICATE_MIN_SIMILARITY must be 0.05..1")
	// The checks only act through reputation: without it a failed check would change nothing.
	case (c.CanaryFile != "" || c.DuplicateShare > 0) && !c.Reputation:
		return errors.New("GATEWAY_CANARY_FILE and GATEWAY_DUPLICATE_SHARE need GATEWAY_REPUTATION=on")
	case !(c.CreditsHoldDays >= 0.01 && c.CreditsHoldDays <= 90):
		return errors.New("GATEWAY_CREDITS_HOLD_DAYS must be 0.01..90")
	case !(c.CreditsSolvedBonusPct >= 0 && c.CreditsSolvedBonusPct <= 50): // also refuses NaN (CWE-20)
		return errors.New("GATEWAY_CREDITS_SOLVED_BONUS_PCT must be 0..50")
	case c.CreditsSolvedBonusPct > 0 && !c.Credits:
		return errors.New("GATEWAY_CREDITS_SOLVED_BONUS_PCT needs GATEWAY_CREDITS=on")
	case c.CreditsNexusSaved && !c.Credits:
		return errors.New("GATEWAY_CREDITS_NEXUS_SAVED needs GATEWAY_CREDITS=on")
	// SECURITY: replicas of a shared benchmark queue verify each other's lines, so they need one queue key (NBS-15).
	case c.RedisURL != "" && c.Fabric.Bench == "on" && c.Fabric.BenchKeyFile == "":
		return errors.New("GATEWAY_BENCH=on with GATEWAY_REDIS_URL needs GATEWAY_BENCH_KEY_FILE (the same key on every replica)")
	// SECURITY: benchmark credits are for checked work only (NBS-18, bench_credits.go; CWE-20 range check).
	case c.Fabric.BenchCreditTokens < 0 || c.Fabric.BenchCreditTokens > maxBenchCreditTokens:
		return errors.New("GATEWAY_BENCH_CREDIT_TOKENS must be 0..1000000")
	case c.Fabric.BenchCreditTokens > 0 && (!c.Credits || c.Fabric.Bench != "on" || c.Fabric.BenchVerifyPermille <= 0):
		return errors.New("GATEWAY_BENCH_CREDIT_TOKENS needs GATEWAY_CREDITS=on, GATEWAY_BENCH=on and GATEWAY_BENCH_VERIFY_PERMILLE > 0")
	// SECURITY: credits reward only audited work from nodes an admin approved for a named contributor (design 5).
	case c.Credits && (!c.Reputation || !c.NodeRequireApproval):
		return errors.New("GATEWAY_CREDITS needs GATEWAY_REPUTATION=on and GATEWAY_NODE_REQUIRE_APPROVAL=true")
	// SECURITY (PRC-B-32): with replicas the ledger lives in Redis (credits_shared.go), so a file ledger would be a
	// second source of balances; the two are never combined (CWE-362).
	case c.Credits && c.RedisURL != "" && c.CreditsFile != "":
		return errors.New("GATEWAY_CREDITS_FILE cannot be combined with GATEWAY_REDIS_URL (the shared ledger lives in Redis)")
	case c.CreditsFile != "" && !c.Credits:
		return errors.New("GATEWAY_CREDITS_FILE needs GATEWAY_CREDITS=on")
	case c.ContributorAccounts != "off" && c.ContributorAccounts != "on" && c.ContributorAccounts != "require":
		return errors.New("GATEWAY_CONTRIBUTOR_ACCOUNTS must be off, on or require")
	// SECURITY (PRC-B-31): binding needs verified account sign-ins and approvals to act on (NIST IA-2, AC-3).
	case c.ContributorAccounts != "off" && (c.AccountsAccept != "on" || !c.NodeRequireApproval):
		return errors.New("GATEWAY_CONTRIBUTOR_ACCOUNTS needs GATEWAY_ACCOUNTS_ACCEPT=on and GATEWAY_NODE_REQUIRE_APPROVAL=true")
	case c.ContributorAccountsFile != "" && c.ContributorAccounts == "off":
		return errors.New("GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE needs GATEWAY_CONTRIBUTOR_ACCOUNTS=on or require")
	case c.ContributorAccountsFile != "" && c.RedisURL != "":
		return errors.New("GATEWAY_CONTRIBUTOR_ACCOUNTS_FILE cannot be combined with GATEWAY_REDIS_URL (bindings live in Redis)")
	case c.ContributorMaxNodes < 1 || c.ContributorMaxNodes > 1000:
		return errors.New("GATEWAY_CONTRIBUTOR_MAX_NODES must be 1..1000")
	case c.ContributorTermsVersion != "" && !termsVersionRe.MatchString(c.ContributorTermsVersion):
		return errors.New("GATEWAY_CONTRIBUTOR_TERMS_VERSION must be 1..32 of A-Z a-z 0-9 . _ -")
	case c.ContributorTermsVersion != "" && !c.NodeRequireApproval:
		return errors.New("GATEWAY_CONTRIBUTOR_TERMS_VERSION needs GATEWAY_NODE_REQUIRE_APPROVAL=true")
	case !(c.NodeAckTimeoutSec >= 1 && c.NodeAckTimeoutSec <= 3600): // also refuses NaN
		return errors.New("GATEWAY_NODE_ACK_TIMEOUT_SEC must be 1..3600")
	case c.JobFailoverMaxMoves < 0 || c.JobFailoverMaxMoves > 2:
		return errors.New("GATEWAY_JOB_FAILOVER_MAX_MOVES must be 0..2")
	case !(c.JobFailoverStallSec == 0 || (c.JobFailoverStallSec >= 1 && c.JobFailoverStallSec <= 3600)): // also refuses NaN
		return errors.New("GATEWAY_JOB_FAILOVER_STALL_SEC must be 0 or 1..3600")
	case c.NodeMaxInflight < 0 || c.NodeMaxInflight > 100000:
		return errors.New("GATEWAY_NODE_MAX_INFLIGHT must be 0..100000")
	case !(c.KVCacheRatio >= 0 && c.KVCacheRatio <= 1): // also refuses NaN
		return errors.New("GATEWAY_KV_CACHE_RATIO must be 0..1")
	case c.DefaultContextTokens < 256 || c.DefaultContextTokens > maxNumCtx:
		return errors.New("GATEWAY_DEFAULT_CONTEXT_TOKENS must be 256..131072")
	// SECURITY: provisioning without an allow-list would let any tag be loaded (CWE-494).
	case c.ModelAutoProvision && c.ModelCatalogFile == "":
		return errors.New("GATEWAY_MODEL_AUTO_PROVISION requires GATEWAY_MODEL_CATALOG_FILE")
	case c.ModelAutoProvision && c.NodeListen == "":
		return errors.New("GATEWAY_MODEL_AUTO_PROVISION requires GATEWAY_NODE_LISTEN (it provisions attached nodes)")
	case c.TLSCert == "" && !c.AllowInsecureHTTP && !isLoopbackListen(c.Listen):
		return errors.New("public non-loopback HTTP is disabled; configure TLS_CERT/TLS_KEY or explicitly set GATEWAY_ALLOW_INSECURE_HTTP=true for development")
	case c.NodeListen != "" && c.EnrollToken == "" && !c.NodeOpenEnrollment:
		// SECURITY: node attachment is authenticated by the enrollment token (CWE-306).
		return errors.New("GATEWAY_NODE_LISTEN requires GATEWAY_ENROLL_TOKEN (or GATEWAY_NODE_OPEN_ENROLLMENT=true for a gateway that anyone may join)")
	case c.NodeListen != "" && c.NodeKeyFile == "":
		// A random per-start key would break every node's pinned gateway_public_key_hex.
		return errors.New("GATEWAY_NODE_LISTEN requires GATEWAY_NODE_KEY_FILE")
	case c.NodeListen != "" && c.TLSCert == "" && !c.AllowInsecureHTTP && !isLoopbackListen(c.NodeListen):
		return errors.New("a non-loopback GATEWAY_NODE_LISTEN needs TLS_CERT/TLS_KEY or GATEWAY_ALLOW_INSECURE_HTTP=true for development")
	}
	if c.NodePQKeyFile != "" && c.NodeKeyFile != "" && filepath.Clean(c.NodePQKeyFile) == filepath.Clean(c.NodeKeyFile) {
		return errors.New("GATEWAY_NODE_PQ_KEY_FILE must differ from GATEWAY_NODE_KEY_FILE")
	}
	if c.NodeListen != "" {
		if _, _, err := net.SplitHostPort(c.NodeListen); err != nil {
			return errors.New("GATEWAY_NODE_LISTEN must be host:port")
		}
		if c.NodeListen == c.Listen {
			return errors.New("GATEWAY_NODE_LISTEN must differ from GATEWAY_LISTEN")
		}
	}
	// SECURITY: refuse approval settings that would not do what the operator expects, rather
	// than run with approval silently off (fail closed, CWE-636).
	if c.NodeRequireApproval && c.NodeListen == "" {
		return errors.New("GATEWAY_NODE_REQUIRE_APPROVAL needs GATEWAY_NODE_LISTEN")
	}
	// SECURITY: open enrollment is explicit, bounded and never combined with a peer allow-list
	// (an allow-list means "only these", open means "anyone"): fail closed (CWE-636).
	if c.NodeOpenEnrollment {
		switch {
		case c.NodeListen == "":
			return errors.New("GATEWAY_NODE_OPEN_ENROLLMENT needs GATEWAY_NODE_LISTEN")
		case len(c.NodeAllowedPeers) > 0:
			return errors.New("GATEWAY_NODE_OPEN_ENROLLMENT cannot be combined with GATEWAY_NODE_ALLOWED_PEERS")
		case c.NodeOpenMax < 1 || c.NodeOpenMax > 1000:
			return errors.New("GATEWAY_NODE_OPEN_MAX must be 1..1000")
		case c.NodeOpenPerAddressDay < 1 || c.NodeOpenPerAddressDay > 1000:
			return errors.New("GATEWAY_NODE_OPEN_PER_ADDRESS_DAY must be 1..1000")
		case c.NodeOpenPerRangeDay < c.NodeOpenPerAddressDay || c.NodeOpenPerRangeDay > 10000:
			return errors.New("GATEWAY_NODE_OPEN_PER_RANGE_DAY must be GATEWAY_NODE_OPEN_PER_ADDRESS_DAY..10000")
		}
	}
	// SECURITY: the narrower host runner switches only widen the first one; set alone they would
	// look on while doing nothing, so they are refused (fail closed, CWE-636).
	if c.AcceptPolicyOnlyRunners && !c.AcceptHostRunners {
		return errors.New("GATEWAY_ACCEPT_POLICY_ONLY_RUNNERS needs GATEWAY_ACCEPT_HOST_RUNNERS")
	}
	if c.PublicHostCode && !c.AcceptHostRunners {
		return errors.New("GATEWAY_PUBLIC_HOST_CODE needs GATEWAY_ACCEPT_HOST_RUNNERS")
	}
	// SECURITY: the relay authenticates every record with a key derived from the shared node key, and runs only
	// through the shared Redis: refuse it without either rather than relay unauthenticated (fail closed, CWE-636).
	if c.ReplicaRelay && c.RedisURL == "" {
		return errors.New("GATEWAY_REPLICA_RELAY needs GATEWAY_REDIS_URL")
	}
	if c.ReplicaRelay && c.NodeKeyFile == "" {
		return errors.New("GATEWAY_REPLICA_RELAY needs GATEWAY_NODE_KEY_FILE (the deployment's shared node key)")
	}
	// SECURITY: the replica-scaling switches below are refused without what keeps them consistent and
	// authenticated (fail closed, CWE-636): Redis for the shared upload indexes, the signed relay for node
	// sessions, shared reservations and trace joining.
	if c.UploadShared && c.RedisURL == "" {
		return errors.New("GATEWAY_UPLOAD_SHARED needs GATEWAY_REDIS_URL")
	}
	switch c.NodeSessions {
	case "", "local":
		c.NodeSessions = "local"
	case "shared", "failover":
		if !c.ReplicaRelay {
			return errors.New("GATEWAY_NODE_SESSIONS=" + c.NodeSessions + " needs GATEWAY_REPLICA_RELAY")
		}
	default:
		return errors.New("GATEWAY_NODE_SESSIONS must be local, shared or failover")
	}
	if c.RelaySharedVRAM && !c.ReplicaRelay {
		return errors.New("GATEWAY_RELAY_SHARED_VRAM needs GATEWAY_REPLICA_RELAY")
	}
	if c.RelayTraceJoin && !c.ReplicaRelay {
		return errors.New("GATEWAY_RELAY_TRACE_JOIN needs GATEWAY_REPLICA_RELAY")
	}
	if c.NodeApprovalsFile != "" && !c.NodeRequireApproval {
		return errors.New("GATEWAY_NODE_APPROVALS_FILE is set but GATEWAY_NODE_REQUIRE_APPROVAL is not true")
	}
	if c.WorkspaceSync && c.NodeListen == "" {
		return errors.New("GATEWAY_WORKSPACE_SYNC needs GATEWAY_NODE_LISTEN")
	}
	if c.WorkspaceTools && !c.WorkspaceSync {
		return errors.New("GATEWAY_WORKSPACE_TOOLS needs GATEWAY_WORKSPACE_SYNC")
	}
	if c.ContextPoolSummaryModel != "" && (!c.ContextPool || len(c.ContextPoolSummaryModel) > 128 || !modelNameRe.MatchString(c.ContextPoolSummaryModel)) {
		return errors.New("GATEWAY_CONTEXT_POOL_SUMMARY_MODEL needs GATEWAY_CONTEXT_POOL and must be a model name")
	}
	if c.ContextPoolEmbedModel != "" && (!c.ContextPool || len(c.ContextPoolEmbedModel) > 128 || !modelNameRe.MatchString(c.ContextPoolEmbedModel)) {
		return errors.New("GATEWAY_CONTEXT_POOL_EMBED_MODEL needs GATEWAY_CONTEXT_POOL and must be a model name")
	}
	// SECURITY: allow-listed preset names only; "large" raises memory, disk and time limits, so it
	// must be asked for together with the pool, never reached by a typo (fail closed, CWE-20).
	switch c.ContextPoolSize {
	case "", "standard":
	case "large":
		if !c.ContextPool {
			return errors.New("GATEWAY_CONTEXT_POOL_SIZE=large needs GATEWAY_CONTEXT_POOL")
		}
	default:
		return errors.New("GATEWAY_CONTEXT_POOL_SIZE must be standard or large")
	}
	// SECURITY: mission caps are limits, so a zero, negative or absurd value is a start-up error
	// rather than "unlimited" (fail closed, CWE-770, CWE-20).
	// SECURITY: an out-of-range value stops start-up instead of being silently replaced (fail closed, CM-6).
	if c.AgentToolShortlist < 0 || c.AgentToolShortlist > 32 {
		return errors.New("GATEWAY_AGENT_TOOL_SHORTLIST must be 0 (off) to 32")
	}
	switch {
	case c.ExperienceMaxRecords < 100 || c.ExperienceMaxRecords > 100000:
		return errors.New("GATEWAY_EXPERIENCE_MAX_RECORDS must be 100 to 100000")
	case c.ExperienceAcceptTrust != "none" && c.ExperienceAcceptTrust != "trusted" && c.ExperienceAcceptTrust != "public":
		// SECURITY: an unknown value is refused at start-up rather than read as "accept" (CWE-20, fail closed).
		return errors.New("GATEWAY_EXPERIENCE_ACCEPT_TRUST must be none, trusted or public")
	case c.ExperienceHints && !c.Experience:
		// SECURITY: refused at start-up instead of silently doing nothing, so an operator is never misled (fail closed).
		return errors.New("GATEWAY_EXPERIENCE_HINTS needs GATEWAY_EXPERIENCE=true")
	case (c.ExperienceShare || c.ExperienceAcceptTrust != "none") && !c.Experience:
		return errors.New("GATEWAY_EXPERIENCE_SHARE and GATEWAY_EXPERIENCE_ACCEPT_TRUST need GATEWAY_EXPERIENCE=true")
	case c.FederationHubExperience && c.FederationHub != "on":
		return errors.New("GATEWAY_FEDERATION_HUB_EXPERIENCE needs GATEWAY_FEDERATION_HUB=on")
	case c.SelfTrainingEvalHours < 1 || c.SelfTrainingEvalHours > 720:
		return errors.New("GATEWAY_SELF_TRAINING_EVAL_HOURS must be 1 to 720")
	case !validTrustName(c.SelfTrainingScoreTrust):
		// SECURITY: an unknown level is refused at start-up rather than read as "everyone" (CWE-20, fail closed).
		return errors.New("GATEWAY_SELF_TRAINING_SCORE_TRUST must be private, trusted or public")
	case c.MissionMaxActive < 1 || c.MissionMaxActive > 32,
		c.MissionMaxPerKey < 1 || c.MissionMaxPerKey > 8,
		c.MissionMaxCycles < 1 || c.MissionMaxCycles > 1000,
		c.AutopilotAssistMaxCalls < 1 || c.AutopilotAssistMaxCalls > 1000,
		c.AutopilotBestOfN < 1 || c.AutopilotBestOfN > 4,
		c.MissionMaxHours < 1 || c.MissionMaxHours > 720,
		c.MissionMinCycleS < 60 || c.MissionMinCycleS > 86400,
		c.MissionTokensPerDay < 1000 || c.MissionTokensPerDay > 1e9:
		return errors.New("GATEWAY_MISSION_* caps are out of range (active 1-32, per key 1-8, cycles 1-1000, hours 1-720, min cycle 60-86400 s, tokens per day 1000-1e9)")
	}
	if c.RemoteControl && !c.AgentRuns {
		return errors.New("GATEWAY_REMOTE_CONTROL needs GATEWAY_AGENT_RUNS")
	}
	if c.Autopilot && (!c.AgentRuns || !c.WorkspaceTools || c.Exec == "" || c.Exec == "off") {
		// SECURITY: Autopilot runs code and starts agent runs; refuse to start without the policies
		// that govern both (fail closed, NIST CM-7, CWE-1188).
		return errors.New("GATEWAY_AUTOPILOT needs GATEWAY_AGENT_RUNS, GATEWAY_WORKSPACE_TOOLS and GATEWAY_EXEC (admin or all)")
	}
	if c.MCPEndpoint && !c.WorkspaceTools {
		// SECURITY: fail closed at start-up rather than offering an endpoint with no tools.
		return errors.New("GATEWAY_MCP_ENDPOINT needs GATEWAY_WORKSPACE_TOOLS")
	}
	if err := validateFlowConfig(c); err != nil {
		return err
	}
	if err := validA2AConfig(c); err != nil {
		return err
	}
	if err := validA2ADirectoryConfig(c); err != nil {
		return err
	}
	if err := validA2APushConfig(c); err != nil {
		return err
	}
	if c.MCPExec && (!c.MCPEndpoint || c.Exec == "" || c.Exec == "off") {
		// SECURITY: sandbox tools in MCP sessions only where the endpoint and the exec policy that
		// governs them are on; fail closed at start-up (NIST CM-7, CWE-1188).
		return errors.New("GATEWAY_MCP_EXEC needs GATEWAY_MCP_ENDPOINT and GATEWAY_EXEC (admin or all)")
	}
	if _, err := parseAdminAllow(c.AdminAllowCIDRs); err != nil {
		return err
	}
	if c.AdminHistoryDays < 1 || c.AdminHistoryDays > 90 {
		return errors.New("GATEWAY_ADMIN_HISTORY_DAYS must be 1..90")
	}
	// SECURITY (LIC-7b): attesters are trusted for routing, so the list is short and every entry exact (CWE-20).
	if len(c.LicenceAttesters) > licenceAttestMaxPeers {
		return errors.New("GATEWAY_LICENCE_ATTESTERS lists at most 16 peer ids")
	}
	for _, p := range c.LicenceAttesters {
		if !peerIDRe.MatchString(p) {
			return errors.New("GATEWAY_LICENCE_ATTESTERS must list 40-hex-character peer ids")
		}
	}
	for _, p := range c.NodeAllowedPeers {
		if !peerIDRe.MatchString(p) {
			return errors.New("GATEWAY_NODE_ALLOWED_PEERS must list 40-hex-character peer ids")
		}
	}
	if err := c.Fabric.validate(); err != nil {
		return err
	}
	if err := validateBenchFedQueue(c); err != nil {
		return err
	}
	switch c.ToolHost {
	case "", toolHostAny, toolHostToolsNode:
	case toolHostGateway:
		if len(c.LocalToolPeers) == 0 && c.Sandbox != sandboxLocal {
			return errors.New("GATEWAY_TOOL_HOST=gateway needs GATEWAY_LOCAL_TOOL_PEERS or GATEWAY_SANDBOX=local (the gateway's own tools nodes)")
		}
	default:
		return errors.New("GATEWAY_TOOL_HOST must be any, gateway or tools-node")
	}
	if err := validSandboxConfig(c); err != nil {
		return err
	}
	if len(c.LocalToolPeers) > 16 {
		return errors.New("GATEWAY_LOCAL_TOOL_PEERS lists at most 16 peer ids")
	}
	for _, p := range c.LocalToolPeers {
		if !peerIDRe.MatchString(p) {
			return errors.New("GATEWAY_LOCAL_TOOL_PEERS must list 40-hex-character peer ids")
		}
	}
	if err := c.HeadDriver.validate(c.PlanKeyFile); err != nil {
		return err
	}
	if err := validPlanConfig(c); err != nil {
		return err
	}
	if err := validExecGatewayConfig(c); err != nil {
		return err
	}
	if err := validShardChecksConfig(c); err != nil {
		return err
	}
	if err := validPipelinesConfig(c); err != nil {
		return err
	}
	if err := validRunConfig(c); err != nil {
		return err
	}
	if err := validDialectConfig(c); err != nil {
		return err
	}
	if err := validToolReducerConfig(c); err != nil {
		return err
	}
	if err := validNetConfig(c); err != nil {
		return err
	}
	if err := validNetLookupConfig(c); err != nil {
		return err
	}
	if err := validConnectorConfig(c); err != nil {
		return err
	}
	if err := validScheduleConfig(c); err != nil {
		return err
	}
	if err := validWindowConfig(c); err != nil {
		return err
	}
	if err := validChatMemoryConfig(c); err != nil {
		return err
	}
	if err := validMediaConfig(c); err != nil {
		return err
	}
	if err := validPayQuotesConfig(c); err != nil {
		return err
	}
	if err := validPaySettleConfig(c); err != nil {
		return err
	}
	if err := validPayFederationConfig(c); err != nil {
		return err
	}
	if err := validComposeConfig(c); err != nil {
		return err
	}
	if err := validSpacesConfig(c); err != nil {
		return err
	}
	if err := validFederationConfig(c); err != nil {
		return err
	}
	if err := validFederationHubConfig(c); err != nil {
		return err
	}
	if err := validDiscoveryOperator(c); err != nil { // NR-18
		return err
	}
	if err := validHubOperatorConfig(c); err != nil { // NR-18 follow-up
		return err
	}
	if err := validChannelsConfig(c); err != nil { // PRV-23m H3
		return err
	}
	if err := validRuntimeRouting(c); err != nil { // ADR-048/049/050
		return err
	}
	if err := validToolScoreGate(c); err != nil { // tool-capability item 12
		return err
	}
	if err := validLicenceFacts(c); err != nil { // ADR-056 P1
		return err
	}
	if err := validDiscoveryConfig(c); err != nil {
		return err
	}
	// SECURITY: unknown modes and out-of-range caps stop start-up (fail closed, CWE-636).
	switch c.SettingsShares {
	case "off", "open", "keys":
	default:
		return errors.New("GATEWAY_SETTINGS_SHARES must be off, open or keys")
	}
	if c.SettingsSharesMax < 1 || c.SettingsSharesMax > 100000 {
		return errors.New("GATEWAY_SETTINGS_SHARES_MAX must be 1-100000")
	}
	// SECURITY: an absolute folder only, so a relative path cannot land somewhere surprising (CWE-73).
	if c.SettingsSharesDir != "" && !filepath.IsAbs(c.SettingsSharesDir) {
		return errors.New("GATEWAY_SETTINGS_SHARES_DIR must be an absolute path")
	}
	if err := validReachRendezvousConfig(c); err != nil {
		return err
	}
	// SECURITY: ADR-026 phase 6 in-process agent settings, fail closed (reach_serve.go).
	if _, err := validReachServeConfig(c); err != nil {
		return err
	}
	// SECURITY: volunteer relay settings, fail closed (reach_relay_offer.go).
	if _, err := validRelayOfferConfig(c); err != nil {
		return err
	}
	if err := validDirectoryConfig(c); err != nil {
		return err
	}
	if err := validWebJobsConfig(c); err != nil {
		return err
	}
	if err := validBucketsConfig(c); err != nil {
		return err
	}
	if err := validHubAccountsConfig(c); err != nil {
		return err
	}
	if err := validAccountsConfig(c); err != nil {
		return err
	}
	return c.validateRedis()
}

var redisPrefixRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// Redis modes (GATEWAY_REDIS_MODE).
const (
	redisModeSingle   = "single"
	redisModeSentinel = "sentinel"
	redisModeCluster  = "cluster"
)

// validateRedis checks GATEWAY_REDIS_URL / GATEWAY_REDIS_PREFIX / GATEWAY_REDIS_MODE.
// SECURITY: rediss:// (TLS) is required unless EVERY host (the URL host and each ?addr=) is
// loopback, or GATEWAY_ALLOW_INSECURE_HTTP is set for development (CWE-319, NIST SC-8). The
// client library's skip_verify option is refused in every mode, so certificate checks cannot
// be turned off from the URL (CWE-295). Error messages never include the URL, which may
// carry a password (CWE-532).
func (c *Config) validateRedis() error {
	if c.RedisURL == "" {
		return nil
	}
	if !redisPrefixRe.MatchString(c.RedisPrefix) {
		return errors.New("GATEWAY_REDIS_PREFIX must be 1-32 characters of [A-Za-z0-9_-]")
	}
	mode := c.RedisMode
	if mode == "" {
		mode = redisModeSingle
	}
	if mode != redisModeSingle && mode != redisModeSentinel && mode != redisModeCluster {
		return errors.New("GATEWAY_REDIS_MODE must be single, sentinel or cluster")
	}
	u, err := url.Parse(c.RedisURL)
	if err != nil || u.Host == "" || (u.Scheme != "redis" && u.Scheme != "rediss") {
		return errors.New("GATEWAY_REDIS_URL must be a redis:// or rediss:// URL with a host")
	}
	q := u.Query()
	// SECURITY: never let the URL disable TLS certificate verification (CWE-295).
	if q.Has("skip_verify") {
		return errors.New("GATEWAY_REDIS_URL must not set skip_verify; TLS certificates are always verified")
	}
	hosts := []string{u.Hostname()}
	for _, a := range q["addr"] {
		h, _, err := net.SplitHostPort(a)
		if err != nil || h == "" {
			return errors.New("GATEWAY_REDIS_URL has an addr= value that is not host:port")
		}
		hosts = append(hosts, h)
	}
	switch {
	case mode == redisModeSingle && len(hosts) > 1:
		return errors.New("GATEWAY_REDIS_URL lists several hosts (addr=); set GATEWAY_REDIS_MODE to sentinel or cluster")
	case mode == redisModeSentinel && q.Get("master_name") == "":
		return errors.New("GATEWAY_REDIS_MODE=sentinel needs ?master_name= in GATEWAY_REDIS_URL")
	case mode == redisModeCluster && strings.Trim(u.Path, "/") != "" && strings.Trim(u.Path, "/") != "0":
		return errors.New("GATEWAY_REDIS_MODE=cluster has only database 0; remove the path from GATEWAY_REDIS_URL")
	}
	if u.Scheme == "redis" && !c.AllowInsecureHTTP {
		for _, h := range hosts {
			ip := net.ParseIP(h)
			if !strings.EqualFold(h, "localhost") && (ip == nil || !ip.IsLoopback()) {
				return errors.New("GATEWAY_REDIS_URL must use rediss:// (TLS) for a non-loopback Redis; redis:// needs GATEWAY_ALLOW_INSECURE_HTTP=true (development only)")
			}
		}
	}
	return nil
}

func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// UploadLimits converts the GATEWAY_UPLOAD_* settings into upload manager limits.
func (c *Config) UploadLimits() uploads.Limits {
	l := uploads.DefaultLimits()
	l.MaxFileBytes, l.PartBytes = c.UploadMaxFileBytes, c.UploadPartBytes
	l.SessionTTL = time.Duration(c.UploadSessionTTLSec * float64(time.Second))
	l.OwnerQuotaBytes, l.StagingQuotaBytes = c.UploadOwnerQuotaBytes, c.UploadStagingQuotaBytes
	l.MaxOpenPerOwner = c.UploadMaxOpenSessions
	return l
}

// uploadLimitsErr validates the upload settings so a bad value stops start-up instead of
// silently disabling uploads (fail closed). It also checks the extension list and clamd
// address syntax.
func (c *Config) uploadLimitsErr() error {
	if err := c.UploadLimits().Validate(); err != nil {
		return fmt.Errorf("GATEWAY_UPLOAD_*: %w", err)
	}
	if _, err := uploads.NewPolicy(c.UploadAllowedExtensions); err != nil {
		return fmt.Errorf("GATEWAY_UPLOAD_ALLOWED_EXTENSIONS: %w", err)
	}
	if c.ScanClamdAddr != "" {
		if _, err := uploads.NewClamd(c.ScanClamdAddr, 0); err != nil {
			return fmt.Errorf("GATEWAY_SCAN_CLAMD_ADDR: %w", err)
		}
	}
	// SECURITY: exports are derived copies that consume storage; they must expire (CWE-770).
	if c.ExportTTLSec < 60 || c.ExportTTLSec > 30*86400 {
		return errors.New("GATEWAY_EXPORT_TTL_SEC must be 60..2592000")
	}
	if c.ExportMaxFiles < 1 || c.ExportMaxFiles > 10000 {
		return errors.New("GATEWAY_EXPORT_MAX_FILES must be 1..10000")
	}
	// Retention is either off (0) or at least an hour, so a typo such as "60" cannot make
	// every new upload vanish a minute later; ten years at most.
	for name, v := range map[string]float64{"GATEWAY_FILE_RETENTION_SEC": c.FileRetentionSec, "GATEWAY_ARTIFACT_RETENTION_SEC": c.ArtifactRetentionSec} {
		if v != 0 && (v < 3600 || v > 315360000 || v != math.Trunc(v)) {
			return fmt.Errorf("%s must be 0 (keep) or 3600..315360000 whole seconds", name)
		}
	}
	return nil
}

// validTrustName reports whether s is exactly one of the trust level names (trust.go).
func validTrustName(s string) bool { _, ok := ParseTrust(s); return ok }

// nodeTrustLevel is GATEWAY_NODE_TRUST as a level. An empty value (a Config built in code
// without DefaultConfig) is the documented default, trusted; Validate refuses anything else
// that is not trusted or public, and a private value that skipped Validate is still never
// handed to enrolled nodes (it maps to trusted).
func (c Config) nodeTrustLevel() Trust {
	if t, ok := ParseTrust(c.NodeTrust); ok && t != TrustPrivate {
		return t
	}
	return TrustTrusted
}

// defaultMinTrustLevel is GATEWAY_DEFAULT_MIN_TRUST as a level (empty: trusted, the
// documented default). A value that skipped Validate and is not a level maps to private, the
// strictest level (fail closed).
func (c Config) defaultMinTrustLevel() Trust {
	if c.DefaultMinTrust == "" {
		return TrustTrusted
	}
	if t, ok := ParseTrust(c.DefaultMinTrust); ok {
		return t
	}
	return TrustPrivate
}

// splitList splits a comma-separated setting into trimmed, non-empty entries.
func splitList(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

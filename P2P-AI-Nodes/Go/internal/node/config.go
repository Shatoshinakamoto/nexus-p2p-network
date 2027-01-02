// Package node implements the P2P-AI node spec (spec/NODE-SPEC.md) using only the Go standard library.
// Config: same keys/defaults/validation as every other implementation (NODE-SPEC section 10).
package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

const (
	Version      = "0.1.0"
	HardMaxModel = 2 // SECURITY/SPEC: a peer never loads more than 2 models
)

var modes = map[string]bool{"PUBLIC": true, "PRIVATE": true, "TRUSTED": true, "ADMIN_ONLY": true, "DISABLED": true}

type TLSConfig struct {
	CAFile         string `json:"ca_file"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	PinSHA256      string `json:"pin_sha256"`
	// PinOnly (ADR-037 P4) trusts the gateway by its pinned leaf alone, with no certificate chain: for a volunteer
	// gateway with its own private CA, whose pin came from its signed advert. Needs pin_sha256; refuses ca_file.
	// Auto mode sets it itself from the advert; an operator may set it only together with a pin they checked.
	PinOnly bool `json:"pin_only"`
}

type GPUConfig struct {
	Vendor string  `json:"vendor"`
	Model  string  `json:"model"`
	VRAMGB float64 `json:"vram_gb"`
}

type HardwareConfig struct {
	CPUCores int         `json:"cpu_cores"`
	RAMGB    float64     `json:"ram_gb"`
	GPUs     []GPUConfig `json:"gpus"`
}

// MCPHostConfig configures the workspace tool host (mcp_host, Go node extension; guide
// docs/features/node-workspace-tools.md). Off by default.
//
// SECURITY: the toolkit runs only when an operator turns it on and names an absolute
// Node.js binary (never a PATH lookup, CWE-427); every limit has a hard range.
type MCPHostConfig struct {
	// Enabled starts the fs-workspace toolkit with the node. Default false.
	Enabled bool `json:"enabled"`
	// NodePath is the absolute path of the Node.js 22.13+ binary. Required when enabled.
	NodePath string `json:"node_path"`
	// ReadOnly refuses every tool that changes a workspace. Default false.
	ReadOnly bool `json:"read_only"`
	// CallTimeoutS is the longest a call may run (1-300 s). Default 30.
	CallTimeoutS int `json:"call_timeout_s"`
	// MaxConcurrent is the most calls running at once (1-16). Default 4.
	MaxConcurrent int `json:"max_concurrent"`
	// MaxOutputBytes caps one result message (65536-8388608). Default 1048576.
	MaxOutputBytes int `json:"max_output_bytes"`
	// NetworkIsolation: "auto" (default; an empty network namespace on Linux when the
	// kernel allows it), "required" (refuse to start without one) or "off".
	NetworkIsolation string `json:"network_isolation"`
}

type Config struct {
	NodeName   string `json:"node_name"`
	GatewayURL string `json:"gateway_url"`
	// GatewayProxy, when set, is the http://host:port of a CONNECT relay the gateway connection goes through
	// (the all-in-one stack's gateway relay, p2pegress mode gateway). TLS stays end to end. Added 2026-11-12.
	GatewayProxy string `json:"gateway_proxy"`
	// Reach (ADR-026 phase 6, reach_client.go, 2026-12-07): the node's own relay and hole-punch dialer for a
	// gateway_url that is a relay name (https://<gateway id>.reach.p2p-ai.invalid:PORT), so no `p2preach dial`
	// process or gateway_proxy is needed. Empty = off. Not together with gateway_proxy; empty in discovery auto mode
	// (filled from the picked advert there).
	Reach               ReachConfig `json:"reach"`
	GatewayID           string      `json:"gateway_id"`
	GatewayPublicKeyHex string      `json:"gateway_public_key_hex"`
	IdentityKeyFile     string      `json:"identity_key_file"`
	// EnrollTokenFile names a file holding the gateway enrollment token, sent on hello.
	EnrollTokenFile string `json:"enroll_token_file"`
	// EnrollTokenValue is the enrollment token handed over in memory by a program that embeds the node (the
	// gateway's built-in tools node, package builtin, ADR-037 P3b). Never read from JSON (`json:"-"`), so a config
	// file cannot carry the secret (CWE-798); checked like a file's token in NewNode. Used only when
	// EnrollTokenFile is empty.
	EnrollTokenValue string `json:"-"`
	// PlatformFile names a JSON file holding the capability record v1 (NODE-SPEC section 10,
	// docs/platform-roadmap.md section 3). Sent as "platform" in capabilities. Optional.
	PlatformFile string `json:"platform_file"`
	OllamaURL    string `json:"ollama_url"`
	// OllamaAllowRemote permits a public (non-local) Ollama, https only (NODE-SPEC 10.1). Default false.
	OllamaAllowRemote bool     `json:"ollama_allow_remote"`
	Mode              string   `json:"mode"`
	MaxLoadedModels   int      `json:"max_loaded_models"`
	AllowedModels     []string `json:"allowed_models"`
	AllowPull         bool     `json:"allow_pull"`
	// PullOnAssign (PRC-G-02, opt-in, default false; needs allow_pull and max_model_disk_gb): a run_inference that
	// names a missing model_name/model_digest makes the node pull it itself and refuse a digest mismatch (assign_pull.go).
	PullOnAssign bool `json:"pull_on_assign"`
	// MaxModelDiskGB bounds the disk the installed models may use when allow_pull downloads one (NODE-SPEC 4.1).
	// 0 (default) = no quota, so every pull is refused.
	MaxModelDiskGB float64 `json:"max_model_disk_gb"`
	// AutoLoad re-loads one allowed, already-installed model when Ollama has none loaded
	// (e.g. after the provider Ollama restarts). Never pulls. Default false.
	AutoLoad         bool    `json:"auto_load"`
	MaxContextTokens int     `json:"max_context_tokens"`
	MaxGPUUtilPct    float64 `json:"max_gpu_util_pct"`
	MaxCPUUtilPct    float64 `json:"max_cpu_util_pct"`
	MaxTempC         float64 `json:"max_temp_c"`
	// Notes are plain sentences about values ParseConfig had to change; the program prints them at start.
	Notes              []string `json:"-"`
	MaxRAMUtilPct      float64  `json:"max_ram_util_pct"` // NODE-SPEC 4 resource admission, 1..100, default 95
	HeartbeatIntervalS float64  `json:"heartbeat_interval_s"`
	RateLimitPerMin    int      `json:"rate_limit_per_min"`
	MaxConcurrentJobs  int      `json:"max_concurrent_jobs"`
	CompressMinBytes   int      `json:"compress_min_bytes"`
	CompressResults    bool     `json:"compress_results"`
	// CompressZstd (PRC-G-12, default false): advertise zstd in capabilities, accept zstd prompts/files and send zstd
	// result copies to a gateway whose command lists it. gzip is unchanged.
	CompressZstd bool `json:"compress_zstd"`
	// ResultCopy (ADR-048 A6): "always" (default) sends the gzip copy of every answer of at least compress_min_bytes;
	// "on_request" only when the gateway's command sets result_copy true (it does for non-streamed jobs).
	ResultCopy string `json:"result_copy"`
	// CtxBuckets (ADR-048 D32, opt-in, default false): round a job's context up to 2048..131072 buckets (capped by
	// max_context_tokens) and reuse a loaded runner whose context is at least the request (runtime_hints.go).
	CtxBuckets bool `json:"ctx_buckets"`
	// ConcurrencyFromOllama (ADR-048 A7, opt-in, default false): take max_concurrent_jobs from the OLLAMA_NUM_PARALLEL
	// environment variable (1..64) when it is set, so the node takes as many jobs as its backend runs at once.
	ConcurrencyFromOllama bool   `json:"concurrency_from_ollama"`
	MaxDecompressedBytes  int    `json:"max_decompressed_bytes"`
	MaxPromptBytes        int    `json:"max_prompt_bytes"`
	MaxOutputTokens       int    `json:"max_output_tokens"` // NODE-SPEC 7 output cap, 1..MaxOutputTokensCap, default 4096
	WorkspaceRoot         string `json:"workspace_root"`
	// SandboxSocket is the Unix socket of a p2psandbox runner (docs/features/sandbox-runner.md).
	// Empty (default) = run_job is refused: the node never runs code itself.
	SandboxSocket string `json:"sandbox_socket"`
	// LabInferSocket is the Unix socket of the offline-lab model broker (ADR-063, lab_broker.go), shared with a
	// lab runner only. Empty (default) = no broker: lab engines then run without a model.
	LabInferSocket string `json:"lab_infer_socket"`
	// LabInferModel is the local model the broker answers with (required with lab_infer_socket).
	LabInferModel string `json:"lab_infer_model"`
	// LabInferTools, off by default, lets the broker carry native tool-calling for a tool-using lab
	// engine (ARTEX): the request may offer bounded tool definitions and the answer may carry the
	// model's tool_calls. SECURITY: the broker only RELAYS these as data to/from the node's own model
	// server; it never executes a tool, opens no new socket, and keeps all size/count bounds (ADR-063
	// §8.3; CWE-20, CWE-770). When false the broker is strictly chat-only (a "tools" field is refused).
	// Meaningful only with lab_infer_socket set.
	LabInferTools bool `json:"lab_infer_tools"`
	// LabInferNumCtx, when > 0, is the model context window (num_ctx) the broker requests on every
	// lab inference call. 0 means "use the default": the broker still asks for labArtexDefaultNumCtx
	// on the native-tool-calling (ARTEX) path, because ARTEX's multi-tool system prompt overflows a
	// small context and the model then answers empty/truncated; the plain chat-only lab leaves it at
	// the model's own default. Bounded to 2048..262144. SECURITY: this only sizes the local model's
	// KV cache (CWE-400 headroom); it opens no socket and reaches only the node's own model server.
	// NOTE: a host Ollama behind ollama-guard with a FORCED GUARD_NUM_CTX overrides this downward —
	// raise P2P_HOST_OLLAMA_NUM_CTX for an ARTEX lab. Meaningful only with lab_infer_socket set.
	LabInferNumCtx int `json:"lab_infer_num_ctx"`
	// SandboxAddr is the loopback TCP address of a p2psandbox runner on the same computer, for a node
	// that runs natively on Windows next to a Windows runner (ADR-036: the Windows runner listens on
	// TCP, default 127.0.0.1:7400). Only 127.0.0.1:<1024-65535>; cannot be combined with
	// sandbox_socket. A node in a container uses sandbox_socket and a bridge instead.
	SandboxAddr string `json:"sandbox_addr"`
	// WebSocket is the Unix socket of a p2pweb runner (docs/features/web-fetch.md). Empty
	// (default) = web_fetch is refused: the node never fetches a page itself.
	WebSocket string `json:"web_socket"`
	// WebAllowUnconfined lets the node use a web runner that reports network "unconfined": the built-in
	// (native) web runner started with P2P_WEB_NATIVE=unsandboxed (ADR-057 NB7). Default false.
	// SECURITY-WARNING: such a runner could open connections of its own (LAN, host); only for an operator
	// who accepted that explicitly (maintainer decision 2026-12-07, opt-in with a warning).
	WebAllowUnconfined bool `json:"web_allow_unconfined"`
	// ComposeSocket is the Unix socket of a p2pcompose broker (docs/features/compose-broker.md). Empty (default)
	// = compose_up_test is refused: the node never talks to a Docker engine itself.
	ComposeSocket string    `json:"compose_socket"`
	TLS           TLSConfig `json:"tls"`
	OllamaTLS     TLSConfig `json:"ollama_tls"`
	// ModelEngine picks where inference goes (nexus_backend.go, ADR-038 E1): "auto" (default) uses a NEXUS Engine
	// proxy when its P2P-AI profile handshake answers and Ollama otherwise; "ollama" never uses Nexus; "nexus-proxy"
	// sends inference only to Nexus (no fallback). "nexus-runtime" is reserved until the ADR-038 parity gate (E3) and
	// refused. Model management (tags, load, pull, delete) always stays on ollama_url.
	ModelEngine string `json:"model_engine"`
	// NexusURL is the NEXUS Engine proxy in its P2P-AI profile (default http://127.0.0.1:11435). Same address policy
	// as ollama_url, including ollama_allow_remote (NODE-SPEC 10.1, CWE-918).
	NexusURL string `json:"nexus_url"`
	// NexusTokenFile holds the profile's bearer token (32-4096 visible ASCII characters). Without it "auto" stays on
	// Ollama, because the Nexus profile answers nothing without the token. Never in the JSON itself (CWE-798).
	NexusTokenFile string    `json:"nexus_token_file"`
	NexusTLS       TLSConfig `json:"nexus_tls"`
	// NexusMaxTokens, NexusMaxBodyBytes and NexusMaxConcurrent mirror the proxy's --p2p-max-tokens,
	// --p2p-max-body-bytes and --p2p-max-concurrent (defaults 4096, 4194304, 8; same ranges). In "auto" a call over
	// them goes straight to Ollama; a handshake that reports the proxy's own limits replaces them (ADR-054 C1).
	NexusMaxTokens     int `json:"nexus_max_tokens"`
	NexusMaxBodyBytes  int `json:"nexus_max_body_bytes"`
	NexusMaxConcurrent int `json:"nexus_max_concurrent"`
	// NexusParityList is the NEXUS Engine parity pass list (nexus_parity.go, ADR-038 E3; the repository's copy is
	// deploy/nexus/parity-pass-list.json). Empty (default) = no list: no model counts as parity-passed. A bad file
	// stops the node at start (fail closed). Read once; changes take effect on restart.
	NexusParityList string `json:"nexus_parity_list"`
	// NexusRuntimeURL is the NEXUS Engine native runtime (`nexus-runtime serve --profile p2p-ai`) for the native lane
	// (native_lane.go, NR-8). Empty (default) = no native lane. Same address policy as ollama_url (CWE-918). The lane
	// serves only `nexus/` models that the parity pass list (nexus_parity_list) confirms for the runtime's build.
	NexusRuntimeURL string `json:"nexus_runtime_url"`
	// NexusRuntimeTokenFile holds the runtime profile's bearer token (32-4096 visible ASCII); required with
	// nexus_runtime_url. Never in the JSON itself (CWE-798).
	// SlotSplit tunes the NR-7 slot split between Ollama and the native lane (slot_split.go). Used only while both
	// engines serve models.
	SlotSplit             SlotSplitConfig `json:"slot_split"`
	NexusRuntimeTokenFile string          `json:"nexus_runtime_token_file"`
	NexusRuntimeTLS       TLSConfig       `json:"nexus_runtime_tls"`
	// NexusSwarmGrants (default false) lets the gateway place grant-covered NEXUS swarm work on this node (ADR-038
	// E10 / E9d, nexus_swarm.go): the node reports the runtime's swarm record and relays signed grants to it. Needs
	// nexus_runtime_url; the runtime's owner must also pin the gateway key in NEXUS (swarm grants add / on).
	NexusSwarmGrants bool `json:"nexus_swarm_grants"`
	// MediaKinds (ADR-062 MJ1, media_job.go; default empty = off) lists the media kinds this node's local NEXUS
	// runtime makes for the network: "image", "speech", "music". NEXUS has no route that says which media backends
	// are installed, so the owner lists them. Needs nexus_runtime_url. Every output must carry NEXUS's signed mark.
	MediaKinds []string `json:"media_kinds"`
	// MediaVoice is the NEXUS voice used for speech jobs (default "default"; 1-64 of A-Z a-z 0-9 . _ -).
	MediaVoice   string         `json:"media_voice"`
	StatusListen string         `json:"status_listen"`
	Hardware     HardwareConfig `json:"hardware"`
	// LinkBandwidth and LinkLatency (OMS-N2, optional, default empty = not stated): this node's line speed and its round
	// trip to the gateway, as numbers with a unit ("12.5MB/s", "20ms"). Sent as capabilities `quantities`; the gateway
	// shows them to its operator and never uses them to give a node more work.
	LinkBandwidth string `json:"link_bandwidth"`
	LinkLatency   string `json:"link_latency"`
	// MCPHost configures the workspace tool host (toolhost.go). Go node extension.
	MCPHost MCPHostConfig `json:"mcp_host"`
	// ServePublicNetwork (default false) lets this node run requests that came from the public network
	// (command origin "public_network", docs/features/decentralized-network-design.md section 4.1). With false
	// such a command is refused with origin_denied, even when the gateway is opted in. Opt-in, off by default.
	ServePublicNetwork bool `json:"serve_public_network"`
	// ServeMaster (default false since ADR-037, 2026-11-30: opt in; was opt-out under ADR-032 M5) lets this node run
	// work sent by the P2P-AI master gateway
	// (command origin "master"). With false such a command is refused with origin_denied, whatever the gateway says.
	// The node's mode, sandbox and limits still apply to master work.
	ServeMaster bool `json:"serve_master"`
	// Foreman (NR-10, default false: opt in) lets this tools node run agent loops under the gateway's signed run_grant
	// commands: model calls go through the gateway, file tools run on the grant's project copy (foreman.go). With
	// false every run_grant is refused with foreman_disabled.
	Foreman bool `json:"foreman"`
	// ForemanGuardrail (optional, default off) bounds foreman loops with the shared agent guardrail: turn, token and
	// side-effect budgets, an approval threshold (refused: nobody approves an unattended loop) and a hash-chained
	// decision log (foreman_guard.go, internal/guardrail).
	ForemanGuardrail *ForemanGuardrailConfig `json:"foreman_guardrail"`
	// Role (ADR-037 P3) says which work this node takes: "models" (inference only; no runner, web or compose
	// records are reported and their commands are refused), "tools" (sandbox, project copies, web and compose; no
	// models are reported or loaded and Ollama is never asked) or "both" (default, as before P3). Reported to the
	// gateway as capabilities "role"; the node enforces it itself too (node.go roleAllows).
	Role string `json:"role"`
	// Discovery (discovery.go, NODE-SPEC 3.5): "off" (default) or "suggest" (lists gateways, never connects).
	Discovery             string   `json:"discovery"`
	DiscoveryDirectories  []string `json:"discovery_directories"`
	DiscoveryDenylist     []string `json:"discovery_denylist"`
	DiscoveryRegions      []string `json:"discovery_allow_regions"`
	DiscoveryRequireTerms bool     `json:"discovery_require_terms"`
	// DiscoveryWantSandbox (ADR-037 P4, default false) keeps only gateways whose signed advert says
	// offers.sandbox, so a models-only node joins a gateway that runs tools itself. Needs suggest or auto.
	DiscoveryWantSandbox bool `json:"discovery_want_sandbox"`
	DiscoveryProbes      int  `json:"discovery_probes"`
	// DiscoveryLAN (ADR-026 option B, default false) also asks the local network over multicast DNS which gateways
	// are here and adds those whose signed advert and certificate pin check out (discovery_lan.go). With it,
	// discovery_directories may be empty.
	DiscoveryLAN bool `json:"discovery_lan"`
	// ReachMode (PRC-B-38, 2026-12-12, reach_mode.go): auto (default) | public | off. A ceiling over the reach blocks
	// and discovery_lan: public drops relayed and punched paths, off also LAN discovery. ReachModeOff is filled with
	// the key names it turned off (never read from JSON).
	ReachMode    string   `json:"reach_mode"`
	ReachModeOff []string `json:"-"`
	// SelfTraining (selftrain.go, ADR-023 slice S2a): the operator's opt-in to idle-time self-training with its
	// caps. Default off; see docs/features/network-self-training.md section 4.1.
	SelfTraining SelfTrainingConfig `json:"self_training"`
	// Upstream scheduler (scheduler.go, ADR-039 M1): how jobs from several upstreams share max_concurrent_jobs.
	// With one upstream (today's only case until M1b adds sessions) the queue is off and nothing changes.
	// UpstreamMode: "main-first" (default, choice O3) or "parallel".
	UpstreamMode string `json:"upstream_mode"`
	// MaxUpstreams: 1-8, default 4. Caps how many upstreams the node will serve.
	MaxUpstreams int `json:"max_upstreams"`
	// QueueDepth: jobs one upstream may have waiting, 0-16, default 2 (only with two or more upstreams).
	QueueDepth int `json:"queue_depth"`
	// QueueWaitS: longest a queued job waits before it is refused, 1-300 s, default 20.
	QueueWaitS int `json:"queue_wait_s"`
	// MainIdleS: main-first only; standby jobs and model loads start after main sent nothing for this long,
	// 0-3600 s, default 30.
	MainIdleS int `json:"main_idle_s"`
	// ReserveForMain: main-first only; slots kept free for main, 0 to max_concurrent_jobs-1, default 1.
	ReserveForMain int `json:"reserve_for_main"`
	// ADR-039 M1b (Go node only; upstreams.go). Upstreams: extra gateways or Dev-Orchestrators, each with its own
	// session, pin, node key and work folder; at most max_upstreams-1 entries; default none.
	Upstreams []UpstreamConfig `json:"upstreams"`
	// UpstreamsFile (ADR-039 M1c): a JSON file holding the `upstreams` list instead of the config (the volunteer
	// setup writes it); relative paths inside are relative to that file. Not together with `upstreams`.
	UpstreamsFile string `json:"upstreams_file"`
	// MainWeight: the main upstream's weight in parallel mode, 1-100, default 1.
	MainWeight int `json:"main_weight"`
	// HelpDevOrchestrators: "off" (default; dev-orchestrator upstreams refused), "ask" or "auto" (owner opt-in).
	HelpDevOrchestrators string `json:"help_dev_orchestrators"`
	// HelpDevAllowUnverified (ADR-039 M5, default false): with help_dev_orchestrators "auto", also pick hubs no
	// directory names as published by a signed-in person. SECURITY-WARNING: for a private network or a test.
	HelpDevAllowUnverified bool `json:"help_dev_allow_unverified"`
	// MasterRootKeys (ADR-039 follow-up, default none): the master registry's root public keys (base64, 32 bytes,
	// one or two during a rotation). With them, a hub counts as account-verified only when a directory serves a
	// master-signed list naming it (GET /v1/adverts/verified, master_list.go); the directory's unsigned
	// operator_verified field is then ignored. A public key, not a secret: take it only from the project.
	MasterRootKeys []string `json:"master_root_keys"`
	// SeparateNodeKeys: each extra upstream gets its own node key (identity_key_file + "." + name) so upstreams
	// cannot link the node; default true (nil = true). false shares the main key.
	SeparateNodeKeys *bool `json:"separate_node_keys"`
	// NR-15 (fit_card.go, default off): FitReport is a `nexus-fit --eta X --json` report; FitModels maps its model
	// names (GGUF base names) to the tags this node serves. Together they send capabilities `fit_card`; a bad
	// report stops the node at start (fail closed). Read once; changes take effect on restart.
	FitReport string            `json:"fit_report"`
	FitModels map[string]string `json:"fit_models"`
	// FitHost (NR-15 host bandwidth budget, fit_card.go FitHostID): "" (default, not sent), "auto" (a hash of this
	// machine's name and id, the same for every node on the machine) or 16-64 lower-case hex chosen by the owner.
	// It lets the gateway count jobs of all nodes on this machine against one memory bus. Only a hash is sent.
	FitHost string `json:"fit_host"`
	// FitSignedCards (NR-15 / RTM-19, fit_signed.go, default none): served model tag -> signed measured fit card file
	// (`nexus-fit --card measured --sign`). Sent as capabilities `fit_signed`; the gateway trusts a card only if
	// its signer is pinned there (GATEWAY_FIT_CARD_KEYS). At most 8 files, 64 KiB each; a bad file stops the start.
	FitSignedCards map[string]string `json:"fit_signed_cards"`
	// BenchHostCards (NBS-45, bench_host_cards.go, default none): served model tag -> bundle file with the owner's own
	// benchmark scores on this machine (`p2pbench host-card`). Sent as capabilities `bench_hosts`, so a gateway can
	// route by a minimum score. At most 8 files; a file may appear later and is read again when it changes.
	BenchHostCards map[string]string `json:"bench_host_cards"`
	// NxmSlices (NR-21, nxm_slices.go, default none): NEXUS model slices this machine's stage worker serves, sent as
	// capabilities `nxm_slices` so a gateway can build signed layer-split plans (POST /v1/admin/plans/auto).
	NxmSlices []NxmSlice `json:"nxm_slices"`
	// P11-7 / P11-5 (phase_hints.go, owner-declared, default off): PowerMode "eco" says the owner capped this GPU's
	// power outside P2P-AI; DraftlessSpec lists exact model-free decode speed-ups the owner turned on and measured
	// (ngram, prompt_lookup, mtp, grammar_jump). Sent as capabilities; a gateway only reorders inside a tier on them.
	PowerMode     string   `json:"power_mode"`
	DraftlessSpec []string `json:"draftless_spec"`
	// WorkflowWorker (WFR-8, default nil/off): opt-in configuration allowing this node to accept signed
	// workflow-v1 leased task commands (`run_workflow_task`, `cancel_workflow_task`) with local policy ceilings.
	WorkflowWorker *WorkflowWorkerConfig `json:"workflow_worker,omitempty"`
	// Lend is the computer's own limits file (lend.go, DSV-72). Never read from this config; the program that starts sets it.
	Lend *lendlimits.Guard `json:"-"`
	// FleetUsageFile (SHP-N11, fleet_usage.go, default "" = off): the file in which this node counts its model jobs,
	// tokens and agent loops per day and model, for the owner's own machines (`p2pnode --view-op usage-show`).
	// SECURITY: numbers and model names only, never a prompt, answer, goal or file name (CWE-532).
	FleetUsageFile string `json:"fleet_usage_file"`
}

var ErrConfig = errors.New("config error")

// sandboxAddrRe is the shape of sandbox_addr: loopback IPv4 and a decimal port (range checked separately).
var sandboxAddrRe = regexp.MustCompile(`^127\.0\.0\.1:[1-9][0-9]{3,4}$`)

func Defaults() Config {
	return Config{
		IdentityKeyFile: "node.key", OllamaURL: "http://127.0.0.1:11434", ModelEngine: ModelEngineAuto, NexusURL: "http://127.0.0.1:11435",
		NexusMaxTokens: NexusDefaultMaxTokens, NexusMaxBodyBytes: NexusDefaultMaxBodyBytes, NexusMaxConcurrent: NexusDefaultMaxConcurrent, Mode: "PUBLIC", MaxLoadedModels: 2,
		AllowedModels: []string{}, MaxContextTokens: 8192, MaxGPUUtilPct: 95, MaxCPUUtilPct: 95, MaxTempC: 85, MaxRAMUtilPct: 95,
		HeartbeatIntervalS: 5, RateLimitPerMin: 60, MaxConcurrentJobs: 2, CompressMinBytes: 1024, CompressResults: true, ResultCopy: ResultCopyAlways,
		MaxDecompressedBytes: 16 * 1024 * 1024, MaxPromptBytes: 1024 * 1024, MaxOutputTokens: 4096, WorkspaceRoot: os.TempDir() + string(os.PathSeparator) + "p2pnode-workspaces", StatusListen: "127.0.0.1:8081",
		ServeMaster: false, Discovery: "off", DiscoveryProbes: 5, SelfTraining: defaultSelfTraining(),
		UpstreamMode: UpstreamMainFirst, MaxUpstreams: 4, QueueDepth: 2, QueueWaitS: 20, MainIdleS: 30, ReserveForMain: 1, MainWeight: 1, HelpDevOrchestrators: HelpDevOff, MCPHost: MCPHostConfig{CallTimeoutS: 30, MaxConcurrent: 4, MaxOutputBytes: 1 << 20, NetworkIsolation: "auto"},
	}
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func cfgErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrConfig, fmt.Sprintf(format, a...))
}

// validateTLSConfig rejects silently ignored TLS settings and malformed certificate pins.
func validateTLSConfig(base string, t TLSConfig) error {
	configured := t.CAFile != "" || t.ClientCertFile != "" || t.ClientKeyFile != "" || t.PinSHA256 != ""
	if configured && !strings.HasPrefix(base, "https://") {
		return errors.New("TLS options require an https URL")
	}
	if t.ClientKeyFile != "" && t.ClientCertFile == "" {
		return errors.New("client_key_file requires client_cert_file")
	}
	pins, err := parsePins(t.PinSHA256)
	if err != nil {
		return err
	}
	// SECURITY: pin-only replaces the chain check, so it is refused without a pin (it would trust any certificate,
	// CWE-295) and refused with ca_file (two contradictory trust rules; refuse rather than guess, CWE-636).
	if t.PinOnly && len(pins) == 0 {
		return errors.New("pin_only needs pin_sha256")
	}
	if t.PinOnly && t.CAFile != "" {
		return errors.New("pin_only trusts the pin alone: unset ca_file")
	}
	return nil
}

// maxPins bounds pin_sha256: the current certificate plus up to three backups (NODE-SPEC 10).
const maxPins = 4

// parsePins reads pin_sha256: empty (no pin), or 1 to maxPins SHA-256 digests of leaf
// certificates (64 hex characters, colons allowed) separated by commas. A second pin is a
// backup: the next certificate can be pinned before the gateway switches to it, so a
// rotation needs no change on the node at the same moment.
// SECURITY: strict format, bounded count; a malformed entry stops start-up (fail closed,
// CWE-295, CWE-20). It returns lowercase hex digests.
func parsePins(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxPins {
		return nil, fmt.Errorf("pin_sha256 holds at most %d pins (comma-separated)", maxPins)
	}
	pins := make([]string, 0, len(parts))
	for _, p := range parts {
		pin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), ":", ""))
		if !hex64.MatchString(pin) {
			return nil, errors.New("pin_sha256 must be a 32-byte SHA-256 hex digest, or several separated by commas")
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

// jsonProblem says what is wrong with a config that cannot be decoded: the setting and the type it needs, or the line
// where the JSON breaks. SECURITY: never the value, which may be a secret on the wrong line (CWE-532).
func jsonProblem(data []byte, err error) string {
	var wrong *json.UnmarshalTypeError
	if errors.As(err, &wrong) && wrong.Field != "" {
		want := "another type"
		switch wrong.Type.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			want = "a whole number without quotes"
		case reflect.Float32, reflect.Float64:
			want = "a number without quotes"
		case reflect.Bool:
			want = "true or false without quotes"
		case reflect.String:
			want = "text in quotes"
		case reflect.Slice:
			want = "a list in [ ]"
		case reflect.Struct, reflect.Map:
			want = "an object in { }"
		}
		return wrong.Field + " must be " + want
	}
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {
		at := min(max(int(syntax.Offset), 0), len(data))
		return fmt.Sprintf("invalid json near line %d", 1+bytes.Count(data[:at], []byte("\n")))
	}
	return "invalid json"
}

// labModelRe is the allow-list for lab_infer_model (ADR-063). RE2, anchored (CWE-1333).
var labModelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// ParseConfig decodes and validates a JSON config. Unknown keys are ignored.
func ParseConfig(data []byte) (Config, error) {
	c := Defaults()
	if err := json.Unmarshal(data, &c); err != nil {
		return c, cfgErr("%s", jsonProblem(data, err))
	}
	if err := validateLink(&c); err != nil { // OMS-N2: numbers with units, fail closed (CWE-1284)
		return c, err
	}
	c.GatewayPublicKeyHex = strings.ToLower(c.GatewayPublicKeyHex)
	// SECURITY: reach mode first, so every later check sees only the reach settings it allows (reach_mode.go, CM-7).
	if err := applyReachMode(&c); err != nil {
		return c, err
	}
	auto := c.Discovery == "auto"
	if auto {
		// SECURITY: auto mode chooses the gateway from verified adverts, so a fixed gateway or a token would
		// contradict it; refuse the mix instead of guessing which one wins (CWE-636).
		if c.NodeName == "" {
			return c, cfgErr("node_name is required")
		}
		if c.GatewayURL != "" || c.GatewayID != "" || c.GatewayPublicKeyHex != "" || c.EnrollTokenFile != "" {
			return c, cfgErr("discovery auto picks the gateway: unset gateway_url, gateway_id, gateway_public_key_hex and enroll_token_file")
		}
		// SECURITY: auto mode takes the pin from each chosen gateway's signed advert (ADR-037 P4); a fixed pin would
		// belong to one gateway only, so it is refused rather than applied to another (CWE-636).
		if c.TLS.PinSHA256 != "" || c.TLS.PinOnly {
			return c, cfgErr("discovery auto takes the certificate pin from the advert: unset tls.pin_sha256 and tls.pin_only")
		}
	} else if c.NodeName == "" || c.GatewayURL == "" || c.GatewayID == "" {
		return c, cfgErr("node_name, gateway_url and gateway_id are required")
	} else if !strings.HasPrefix(c.GatewayURL, "http://") && !strings.HasPrefix(c.GatewayURL, "https://") {
		return c, cfgErr("gateway_url must be http(s)")
	} else if plainToOtherComputer(c.GatewayURL) {
		// SECURITY-WARNING: kept working for networks that rely on it, but said at every start (CWE-319, NIST SC-8).
		c.Notes = append(c.Notes, "gateway_url is plain http to another computer: the node's session and the prompts can be read on the way. Use https.")
	}
	if c.OllamaURL == "" {
		return c, cfgErr("ollama_url must not be empty")
	}
	if !strings.HasPrefix(c.OllamaURL, "http://") && !strings.HasPrefix(c.OllamaURL, "https://") {
		return c, cfgErr("ollama_url must be http(s)")
	}
	// SECURITY: NODE-SPEC 10.1 ollama_url policy; refuse metadata/remote endpoints at startup (CWE-918).
	if _, err := CheckOllamaURL(c.OllamaURL, c.OllamaAllowRemote); err != nil {
		return c, cfgErr("%v", err)
	}
	if !auto {
		if err := validateTLSConfig(c.GatewayURL, c.TLS); err != nil {
			return c, cfgErr("tls: %v", err)
		}
	}
	if c.GatewayProxy != "" {
		// SECURITY: a relay sees only TLS bytes when the gateway URL is https; a plain-http gateway would hand
		// it the session token, so the relay is allowed only with https (CWE-319). Discovery picks gateways
		// from adverts and has no fixed target for a relay, so the two do not mix (CWE-636).
		if auto {
			return c, cfgErr("gateway_proxy needs a fixed gateway_url; discovery auto cannot use it")
		}
		if !strings.HasPrefix(c.GatewayURL, "https://") {
			return c, cfgErr("gateway_proxy needs an https gateway_url")
		}
		if _, err := ParseGatewayProxy(c.GatewayProxy); err != nil {
			return c, cfgErr("%v", err)
		}
	}
	// SECURITY: ADR-026 phase 6 reach block: relays only for a relay-name gateway_url, never with gateway_proxy or
	// in auto mode (reach_client.go validateReach; CWE-441, CWE-636).
	if err := validateReach(c.Reach, "reach", c.GatewayURL, c.GatewayProxy, auto); err != nil {
		return c, err
	}
	if err := validateTLSConfig(c.OllamaURL, c.OllamaTLS); err != nil {
		return c, cfgErr("ollama_tls: %v", err)
	}
	if err := validateModelEngine(c); err != nil {
		return c, err
	}
	if err := validateNativeLane(c); err != nil {
		return c, err
	}
	if err := validateMediaConfig(&c); err != nil { // ADR-062 MJ1 (media_job.go)
		return c, err
	}
	if err := validateSlotSplit(c.SlotSplit); err != nil {
		return c, err
	}
	// ADR-048 A6 / A7 (runtime_hints.go): result_copy is one of two words; concurrency_from_ollama may set
	// max_concurrent_jobs before the range checks below run on it.
	if err := validateRuntimeHints(&c); err != nil {
		return c, err
	}
	if err := validateUpstreamPolicy(c); err != nil {
		return c, err
	}
	if err := validatePhaseHints(&c); err != nil { // P11-5 / P11-7 (phase_hints.go)
		return c, err
	}
	if err := validateUpstreams(&c); err != nil {
		return c, err
	}
	if !auto && !hex64.MatchString(c.GatewayPublicKeyHex) {
		return c, cfgErr("gateway_public_key_hex must be 64 hex chars")
	}
	if !modes[c.Mode] {
		return c, cfgErr("mode invalid")
	}
	if c.MaxLoadedModels < 0 {
		return c, cfgErr("max_loaded_models must be >= 0")
	}
	pos := map[string]float64{"max_context_tokens": float64(c.MaxContextTokens), "rate_limit_per_min": float64(c.RateLimitPerMin),
		"max_concurrent_jobs": float64(c.MaxConcurrentJobs), "compress_min_bytes": float64(c.CompressMinBytes),
		"max_decompressed_bytes": float64(c.MaxDecompressedBytes), "max_prompt_bytes": float64(c.MaxPromptBytes),
		"heartbeat_interval_s": c.HeartbeatIntervalS}
	for k, v := range pos {
		if v <= 0 {
			return c, cfgErr("%s must be > 0", k)
		}
	}
	// SECURITY: the output cap must stay in range so a typo cannot lift or disable it (CWE-770). encoding/json
	// already refuses strings, booleans and fractions for an int field.
	// SECURITY: 1..100 only; 0 or a negative value would refuse every load and job, and a value above 100 would silently
	// disable the RAM check that refuses gateway overcommit (NODE-SPEC section 4; CWE-1287, CWE-770). 100 turns it off.
	if !(c.MaxRAMUtilPct >= 1 && c.MaxRAMUtilPct <= 100) {
		return c, cfgErr("max_ram_util_pct must be a number from 1 to 100")
	}
	if err := c.boundLoadLimits(); err != nil {
		return c, err
	}
	// SECURITY: the model disk quota bounds what a gateway can make the node download (NODE-SPEC section 4.1;
	// CWE-400, CWE-770). encoding/json already refuses strings and booleans for a float64 field; the range check
	// refuses negatives and typos far above any disk. 0 = no quota, so pulls are refused (deny by default).
	if !(c.MaxModelDiskGB >= 0 && c.MaxModelDiskGB <= MaxModelDiskGB) {
		return c, cfgErr("max_model_disk_gb must be a number from 0 to %d", MaxModelDiskGB)
	}
	if c.PullOnAssign && !c.AllowPull {
		return c, cfgErr("pull_on_assign needs allow_pull") // SECURITY: opt-in chain, never an implicit download (CWE-1188)
	}
	// SECURITY: one of three fixed words (CWE-20); empty means both, as before P3.
	switch c.Role {
	case "":
		c.Role = RoleBoth
	case RoleBoth, RoleModels, RoleTools:
	default:
		return c, cfgErr("role must be models, tools or both")
	}
	// SECURITY: foreman guardrail numbers and level checked at load (CWE-20, foreman_guard.go).
	if _, err := c.ForemanGuardrail.profile(); err != nil {
		return c, err
	}
	if c.MaxOutputTokens < 1 || c.MaxOutputTokens > MaxOutputTokensCap {
		return c, cfgErr("max_output_tokens must be a whole number from 1 to %d", MaxOutputTokensCap)
	}
	if c.WorkspaceRoot != "" {
		if !filepath.IsAbs(c.WorkspaceRoot) {
			return c, cfgErr("workspace_root must be absolute")
		}
		c.WorkspaceRoot = filepath.Clean(c.WorkspaceRoot)
	}
	if c.SandboxAddr != "" {
		// SECURITY: loopback only (NIST SC-7, CWE-923): jobs never travel over a network link from
		// here, and an address on another host or interface is refused. The runner verifies the
		// gateway's signature on every envelope, so the port carries no secret.
		if c.SandboxSocket != "" {
			return c, cfgErr("set sandbox_socket or sandbox_addr, not both")
		}
		if !sandboxAddrRe.MatchString(c.SandboxAddr) {
			return c, cfgErr("sandbox_addr must be 127.0.0.1:<port> with a port from 1024 to 65535")
		}
		if p, _ := strconv.Atoi(c.SandboxAddr[len("127.0.0.1:"):]); p < 1024 || p > 65535 {
			return c, cfgErr("sandbox_addr must be 127.0.0.1:<port> with a port from 1024 to 65535")
		}
	}
	if c.LabInferSocket != "" {
		// SECURITY: an absolute path the operator chose, and a plain model name (CWE-20).
		if !strings.HasPrefix(c.LabInferSocket, "/") || len(c.LabInferSocket) > 100 {
			return c, cfgErr("lab_infer_socket must be an absolute path of at most 100 bytes")
		}
		if !labModelRe.MatchString(c.LabInferModel) || strings.Contains(c.LabInferModel, "//") {
			return c, cfgErr("lab_infer_model must be a model name (letters, digits, . _ : / -, at most 128)")
		}
		// SECURITY: a 0 means "use the default"; any other value must be a sane context size so an
		// operator typo cannot ask for a 2-billion-token KV cache (CWE-20, CWE-400).
		if c.LabInferNumCtx != 0 && (c.LabInferNumCtx < 2048 || c.LabInferNumCtx > 262144) {
			return c, cfgErr("lab_infer_num_ctx must be 0 (default) or between 2048 and 262144")
		}
	} else if c.LabInferTools {
		// Tools only make sense with a broker; refuse a dangling flag so the setting is never silently
		// ignored (fail-closed configuration, CWE-665).
		return c, cfgErr("lab_infer_tools needs lab_infer_socket (and lab_infer_model)")
	} else if c.LabInferNumCtx != 0 {
		return c, cfgErr("lab_infer_num_ctx needs lab_infer_socket")
	}
	if c.SandboxSocket != "" {
		// SECURITY: an absolute path the operator chose; a Unix socket path is at most ~108 bytes.
		if !strings.HasPrefix(c.SandboxSocket, "/") || len(c.SandboxSocket) > 100 {
			return c, cfgErr("sandbox_socket must be an absolute path of at most 100 bytes")
		}
		c.SandboxSocket = filepath.Clean(c.SandboxSocket)
	}
	if c.WebSocket != "" {
		// SECURITY: the same rule as sandbox_socket: an absolute path the operator chose.
		if !strings.HasPrefix(c.WebSocket, "/") || len(c.WebSocket) > 100 {
			return c, cfgErr("web_socket must be an absolute path of at most 100 bytes")
		}
		c.WebSocket = filepath.Clean(c.WebSocket)
	}
	if c.WebAllowUnconfined && c.WebSocket == "" {
		return c, cfgErr("web_allow_unconfined needs web_socket")
	}
	if c.ComposeSocket != "" {
		// SECURITY: the same rule as sandbox_socket: an absolute path the operator chose.
		if !strings.HasPrefix(c.ComposeSocket, "/") || len(c.ComposeSocket) > 100 {
			return c, cfgErr("compose_socket must be an absolute path of at most 100 bytes")
		}
		c.ComposeSocket = filepath.Clean(c.ComposeSocket)
	}
	if err := validateMCPHost(c.MCPHost); err != nil {
		return c, err
	}
	if err := checkNxmSlices(c.NxmSlices); err != nil { // NR-21: fail closed on a bad slice (CM-6)
		return c, err
	}
	if err := validateDiscoveryConfig(c); err != nil {
		return c, err
	}
	if err := validateSelfTraining(c.SelfTraining); err != nil {
		return c, err
	}
	if err := validateWorkflowWorkerConfig(c.WorkflowWorker); err != nil {
		return c, err
	}
	return c, nil
}

// validateMCPHost checks the mcp_host block (ranges apply whether or not it is enabled, so
// turning it on later never meets a surprise).
func validateMCPHost(m MCPHostConfig) error {
	switch {
	case m.CallTimeoutS < 1 || m.CallTimeoutS > 300:
		return cfgErr("mcp_host.call_timeout_s must be 1-300")
	case m.MaxConcurrent < 1 || m.MaxConcurrent > 16:
		return cfgErr("mcp_host.max_concurrent must be 1-16")
	case m.MaxOutputBytes < 64<<10 || m.MaxOutputBytes > 8<<20:
		return cfgErr("mcp_host.max_output_bytes must be 65536-8388608")
	case m.NetworkIsolation != "auto" && m.NetworkIsolation != "required" && m.NetworkIsolation != "off":
		return cfgErr("mcp_host.network_isolation must be auto, required or off")
	case m.Enabled && (m.NodePath == "" || !filepath.IsAbs(m.NodePath)):
		return cfgErr("mcp_host.node_path must be an absolute path when mcp_host is enabled")
	}
	return nil
}

var enrollTokenRe = regexp.MustCompile(`^[\x21-\x7e]{16,512}$`)

// ReadEnrollToken reads the gateway enrollment token from path (config enroll_token_file).
// It returns "" for an empty path (the gateway needs none, e.g. a local NodeBridge).
//
// Security: the token is a secret, so it lives in its own file (e.g. a Docker secret), never
// in the JSON config (CWE-798). It must be 16-512 visible ASCII characters, which also keeps
// it out of header injection (CWE-113). Fails closed.
func ReadEnrollToken(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", cfgErr("cannot read enroll_token_file")
	}
	tok := strings.TrimSpace(string(data))
	if !enrollTokenRe.MatchString(tok) {
		return "", cfgErr("enroll_token_file must contain a 16-512 character token")
	}
	return tok, nil
}

// MaxPlatformBytes bounds the platform_file (NODE-SPEC section 10).
const MaxPlatformBytes = 16384

// ReadPlatform reads the capability record v1 from path (config platform_file). It returns nil
// for an empty path.
//
// Security: the record is a routing hint the gateway re-validates field by field; the node
// only checks its shape. The size bound stops a huge file from being read into memory and sent
// on every capabilities call (CWE-770). Fails closed: a missing, oversized or malformed file is
// a config error, so the operator sees the mistake at start-up.
func ReadPlatform(path string) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, cfgErr("cannot read platform_file")
	}
	defer f.Close()
	// SECURITY: read at most one byte more than allowed, so an oversized file is detected
	// without reading all of it (CWE-770).
	data, err := io.ReadAll(io.LimitReader(f, MaxPlatformBytes+1))
	if err != nil {
		return nil, cfgErr("cannot read platform_file")
	}
	if len(data) > MaxPlatformBytes {
		return nil, cfgErr("platform_file is larger than 16384 bytes")
	}
	var rec map[string]any
	if json.Unmarshal(data, &rec) != nil || rec == nil {
		return nil, cfgErr("platform_file must hold a JSON object")
	}
	if v, ok := rec["capabilities_version"].(float64); !ok || v != 1 {
		return nil, cfgErr("platform_file capabilities_version must be 1")
	}
	return rec, nil
}

// LoadConfig reads the file (or $P2P_NODE_CONFIG) and resolves a relative key path next to the config.
func LoadConfig(file string) (Config, error) {
	if file == "" {
		file = os.Getenv("P2P_NODE_CONFIG")
	}
	if file == "" {
		return Config{}, cfgErr("--config or P2P_NODE_CONFIG required")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return Config{}, cfgErr("cannot read config")
	}
	c, err := ParseConfig(data)
	if err != nil {
		return c, err
	}
	abs, _ := filepath.Abs(file)
	defer func() { logReachMode(c) }() // PRC-B-38: name the reach keys reach_mode turned off, once
	baseDir := filepath.Dir(abs)
	if !filepath.IsAbs(c.IdentityKeyFile) {
		c.IdentityKeyFile = filepath.Join(baseDir, c.IdentityKeyFile)
	}
	if c.EnrollTokenFile != "" && !filepath.IsAbs(c.EnrollTokenFile) {
		c.EnrollTokenFile = filepath.Join(baseDir, c.EnrollTokenFile)
	}
	if c.PlatformFile != "" && !filepath.IsAbs(c.PlatformFile) {
		c.PlatformFile = filepath.Join(baseDir, c.PlatformFile)
	}
	if c.NexusTokenFile != "" && !filepath.IsAbs(c.NexusTokenFile) {
		c.NexusTokenFile = filepath.Join(baseDir, c.NexusTokenFile)
	}
	if c.FitReport != "" && !filepath.IsAbs(c.FitReport) {
		c.FitReport = filepath.Join(baseDir, c.FitReport) // NR-15 fit_card.go
	}
	for tag, p := range c.FitSignedCards {
		if p != "" && !filepath.IsAbs(p) {
			c.FitSignedCards[tag] = filepath.Join(baseDir, p) // NR-15 fit_signed.go
		}
	}
	for tag, p := range c.BenchHostCards {
		if p != "" && !filepath.IsAbs(p) {
			c.BenchHostCards[tag] = filepath.Join(baseDir, p) // NBS-45 bench_host_cards.go
		}
	}
	if c.NexusRuntimeTokenFile != "" && !filepath.IsAbs(c.NexusRuntimeTokenFile) {
		c.NexusRuntimeTokenFile = filepath.Join(baseDir, c.NexusRuntimeTokenFile) // NR-8 native_lane.go
	}
	if c.FleetUsageFile != "" && !filepath.IsAbs(c.FleetUsageFile) {
		c.FleetUsageFile = filepath.Join(baseDir, c.FleetUsageFile) // SHP-N11 fleet_usage.go
	}
	if c.NexusParityList != "" && !filepath.IsAbs(c.NexusParityList) {
		c.NexusParityList = filepath.Join(baseDir, c.NexusParityList)
	}
	resolveTLSPaths := func(t *TLSConfig) {
		for _, p := range []*string{&t.CAFile, &t.ClientCertFile, &t.ClientKeyFile} {
			if *p != "" && !filepath.IsAbs(*p) {
				*p = filepath.Join(baseDir, *p)
			}
		}
	}
	resolveTLSPaths(&c.TLS)
	resolveTLSPaths(&c.OllamaTLS)
	resolveTLSPaths(&c.NexusTLS)
	resolveTLSPaths(&c.NexusRuntimeTLS)
	if p := &c.Reach.DialerKeyFile; *p != "" && !filepath.IsAbs(*p) {
		*p = filepath.Join(baseDir, *p) // SHP-N4 reach_client.go
	}
	resolveUpstreamPaths(&c, baseDir)
	if err := loadUpstreamsFile(&c, baseDir); err != nil {
		return c, err
	}
	return c, nil
}

// maxTempLimitC is the highest useful max_temp_c: processors protect themselves around this temperature, so a higher
// limit would never refuse anything. The Manager's settings page has the same bound (config_edit.py).
const maxTempLimitC = 110

// boundLoadLimits checks max_cpu_util_pct, max_gpu_util_pct and max_temp_c (NODE-SPEC section 4 resource admission).
// A negative value is an error. A value above the highest reading (100 %, 110 °C) becomes that bound and adds a line to
// c.Notes.
//
// SECURITY: a typo such as 950 used to switch the check off without a word, so a gateway could overload the machine
// (CWE-1284, CWE-770). It is corrected and reported instead of refused, so a node with such a file still starts after
// an update; 100 % stays the documented way to switch a check off.
func (c *Config) boundLoadLimits() error {
	for _, l := range []struct {
		name string
		v    *float64
		max  float64
	}{{"max_cpu_util_pct", &c.MaxCPUUtilPct, 100}, {"max_gpu_util_pct", &c.MaxGPUUtilPct, 100}, {"max_temp_c", &c.MaxTempC, maxTempLimitC}} {
		if !(*l.v >= 0) {
			return cfgErr("%s must be a number from 0 to %g", l.name, l.max)
		}
		if *l.v > l.max {
			c.Notes = append(c.Notes, fmt.Sprintf("%s is above %g, which no reading reaches; using %g. Please correct the config file.", l.name, l.max, l.max))
			*l.v = l.max
		}
	}
	return nil
}

// plainToOtherComputer reports whether raw is a plain http address of another computer. Not reported: this computer,
// names without a dot and host.docker.internal (a container network of one computer), and reach names, which travel
// inside the reach tunnel. It only chooses a note; it does not decide what is allowed.
func plainToOtherComputer(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || isReachHost(raw) {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsLoopback()
	}
	return strings.Contains(h, ".") && h != "host.docker.internal" && !strings.HasSuffix(h, ".localhost")
}

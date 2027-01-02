package node

// Node orchestrator: registration, heartbeat/command loop, model manager, policy enforcement, status server.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/zcodec"
)

const gb = float64(1 << 30)

// embed and model_info are authorised exactly as run_inference (NODE-SPEC 3.2 "Embeddings", "Model metadata"): both
// are about a loaded model a chat could use, so neither is a way around a rule that blocks one.
var opNames = map[string]string{"load_model": "LOAD_MODEL", "unload_model": "UNLOAD_MODEL", "run_inference": "RUN_INFERENCE", "embed": "RUN_INFERENCE",
	"model_info": "RUN_INFERENCE",
	"cancel_job": "CANCEL_JOB", "health_check": "HEALTH_CHECK", "inject_job": "INJECT_JOB"}

type Node struct {
	Cfg        Config
	Ident      *Identity
	Ol         *Ollama
	gw         *Client
	verifier   *EnvelopeVerifier
	HW         Hardware
	Exec       *Executor
	Workspaces *WorkspaceManager
	// Tools runs the built-in workspace toolkit when mcp_host is enabled (toolhost.go).
	Tools    *ToolHost
	token    string
	enroll   string         // gateway enrollment token, sent only on hello (never logged)
	platform map[string]any // capability record v1 from platform_file, or nil
	// sandboxBusy is set while a run_job is forwarded to the sandbox runner (one at a time).
	sandboxBusy atomic.Bool
	// slotUpdates (under mu): the gateway reads slot updates; slotTelling: one is on its way (slot_update.go).
	slotUpdates bool
	slotTelling atomic.Bool
	// sandboxUp is whether the last capabilities sent carried a sandbox record;
	// sandboxCheck is when Cycle last asked the runner (unix nanoseconds). See refreshSandbox.
	sandboxUp    atomic.Bool
	sandboxCheck atomic.Int64
	// webBusy counts the web_fetch commands being forwarded to the web runner (web_client.go);
	// webUp and webCheck are for the runner's record in capabilities, like sandboxUp and sandboxCheck.
	webBusy  atomic.Int32
	webUp    atomic.Bool
	webCheck atomic.Int64
	// composeBusy is set while a compose_up_test is forwarded to the compose broker (compose_client.go, one at a
	// time); composeUp and composeCheck are for the broker's record in capabilities, like webUp and webCheck.
	composeBusy  atomic.Bool
	composeUp    atomic.Bool
	composeCheck atomic.Int64
	// spacesUp says whether the last capabilities offered spaces; spaceOps counts the space commands being forwarded
	// (space_client.go).
	spacesUp atomic.Bool
	spaceOps atomic.Int64
	// nexusCheck is when the heartbeat loop last ran the NEXUS Engine handshake (unix nanoseconds); nexusSent is the
	// engine fingerprint (nexusCapsFingerprint) of the last capabilities sent. See refreshNexus (nexus_backend.go).
	nexusCheck atomic.Int64
	nexusSent  atomic.Value
	// parity is the NEXUS Engine parity pass list from nexus_parity_list (nexus_parity.go, ADR-038 E3), or nil.
	parity     *ParityList
	mu         sync.Mutex // guards token/registered/eventSeq/seqs
	registered bool
	// eventSeq is set when the gateway's auth answer listed the feature "event_seq_v1" (PRC-B-01a): it drops a job
	// event whose "seq" it already saw, so an event may be sent again after a lost answer. seqs is each running
	// job's last event number. Guarded by mu.
	eventSeq bool
	seqs     map[string]int64
	// modelMu serializes model loads and unloads; shared by every upstream session of one node (ADR-039 M1b).
	modelMu *sync.Mutex
	// up is this session's scheduler name ("" = main); parent is the main session of an extra one; subs are the
	// main session's extra upstream sessions and subWG waits for their loops (upstreams.go).
	up     string
	parent *Node
	subs   []*Node
	subWG  sync.WaitGroup
	// modelQ holds verified load_model/unload_model commands waiting for the model worker (modelwork.go);
	// modelBusy is true while that worker runs. Both are guarded by modelQMu.
	modelQMu  sync.Mutex
	modelQ    []map[string]any
	modelBusy atomic.Bool
	// autoLoadBusy is set while a background auto-load runs, so each cycle starts at most one.
	autoLoadBusy atomic.Bool
	stop         chan struct{}
	once         sync.Once
	srv          *http.Server
	wg           sync.WaitGroup
	drained      atomic.Bool // false after a shutdown that had to abandon jobs (NODE-SPEC 11)
	// lastHousekeeping is when cycle last ran Reconcile and AutoLoad; only Run's goroutine uses it.
	lastHousekeeping time.Time
	// idle judges the node's own readings for idle-time self-training (selftrain.go); it never starts work.
	idle idleTracker
	// evalBusy is set while an idle eval_job runs (selftrain_eval.go); one at a time.
	evalBusy atomic.Bool
	// probeHook is a test seam: when set it may overwrite host readings of an idle probe (the load average and the
	// power source of a CI runner are not under a test's control). It is unexported, never set by production code
	// and not reachable from the config file or any command.
	probeHook func(*IdleProbe)
	// act is the activity list for the volunteer's desktop app (activity.go, NODE-SPEC 9.1): metadata of the last
	// commands and how each ended, never their contents. Read through the loopback status server only.
	act *Activity
	// fit is the NR-15 fit card from fit_report + fit_models (fit_card.go), or nil.
	fit *FitCard
	// fitHost is the NR-15 machine id hash sent with the fit card ("" = not sent).
	fitHost string
	// fitSigned are the signed measured fit cards from fit_signed_cards (fit_signed.go), or nil.
	fitSigned *FitSignedCards
	// benchCards are the owner's own benchmark scores from bench_host_cards (bench_host_cards.go), or nil.
	benchCards *BenchHostCards
	// slots is the NR-7 slot split between Ollama and the native lane, and its enforcement (slot_split.go).
	slots slotGate
	// wf tracks active and recently completed WFR-8 workflow-v1 leases for cancellation and replay defence.
	wf *workflowTracker
}

func NewNode(cfg Config) (*Node, error) {
	platform, err := ReadPlatform(cfg.PlatformFile)
	if err != nil {
		return nil, err
	}
	ol, err := NewOllamaWithPolicy(cfg.OllamaURL, cfg.OllamaTLS, cfg.OllamaAllowRemote)
	if err != nil {
		return nil, err
	}
	// ADR-038 E1: a NEXUS Engine proxy takes inference when model_engine allows it and a token is configured; the
	// profile answers nothing without the token, so "auto" without one simply stays on Ollama.
	if cfg.ModelEngine != ModelEngineOllama && cfg.NexusTokenFile != "" {
		tok, err := ReadNexusToken(cfg.NexusTokenFile)
		if err != nil {
			return nil, err
		}
		nx, err := newNexusBackend(cfg.NexusURL, cfg.NexusTLS, cfg.OllamaAllowRemote, tok, cfg.ModelEngine == ModelEngineNexusProxy,
			NexusLimits{MaxTokens: cfg.NexusMaxTokens, MaxBodyBytes: cfg.NexusMaxBodyBytes, MaxConcurrent: cfg.NexusMaxConcurrent})
		if err != nil {
			return nil, err
		}
		ol.SetNexus(nx)
	}
	n, err := newSession(cfg, ol, platform)
	if err != nil {
		return nil, err
	}
	n.modelMu, n.act = &sync.Mutex{}, NewActivity()
	n.slots.vNexus = -1 // NR-7: no gateway demand share yet
	// ADR-038 E3: SECURITY: a malformed pass list stops the start instead of being half-read (fail closed, CM-6).
	if n.parity, err = LoadParityList(cfg.NexusParityList); err != nil {
		return nil, err
	}
	// NR-8: the native NEXUS lane (native_lane.go). It serves only `nexus/` models the pass list confirms.
	if cfg.NexusRuntimeURL != "" {
		tok, err := ReadNexusToken(cfg.NexusRuntimeTokenFile)
		if err != nil {
			return nil, err
		}
		lane, err := newNativeLane(cfg.NexusRuntimeURL, cfg.NexusRuntimeTLS, cfg.OllamaAllowRemote, tok,
			NexusLimits{MaxTokens: cfg.NexusMaxTokens, MaxBodyBytes: cfg.NexusMaxBodyBytes, MaxConcurrent: cfg.NexusMaxConcurrent},
			n.parity, cfg.AllowedModels)
		if err != nil {
			return nil, err
		}
		lane.swarmOn = cfg.NexusSwarmGrants                        // ADR-038 E10 / E9d (nexus_swarm.go)
		lane.mediaKinds = append([]string(nil), cfg.MediaKinds...) // ADR-062 MJ1 (media_job.go)
		ol.SetNative(lane)
		if n.parity == nil || n.parity.Len() == 0 {
			// Say once why the lane serves nothing, instead of failing silently (ADR-038 X1).
			fmt.Fprintln(os.Stderr, "warning: nexus_runtime_url is set but nexus_parity_list has no entries: the native NEXUS lane serves no models until a parity pass lists them")
		}
	}
	// NR-15: SECURITY: a bad fit report stops the start too (fail closed, CM-6; fit_card.go).
	if n.fitHost, err = FitHostID(cfg.FitHost); err != nil { // NR-15 host budget; bad value stops the start (CM-6)
		return nil, err
	}
	if n.fit, err = LoadFitCard(cfg.FitReport, cfg.FitModels); err != nil {
		return nil, err
	}
	if n.fitSigned, err = LoadFitSignedCards(cfg.FitSignedCards); err != nil { // fail closed (CM-6)
		return nil, err
	}
	if n.benchCards, err = NewBenchHostCards(cfg.BenchHostCards, n.Ident.PeerID); err != nil { // NBS-45, fail closed (CM-6)
		return nil, err
	}
	// One executor (and scheduler) for the main session and every extra upstream: max_concurrent_jobs is the cap for
	// all of them together (ADR-039 M1, CWE-770).
	n.Exec = NewExecutor(cfg, ol, n.postEvent)
	n.Exec.Attest = n.Ident // NSR-33b: co-sign paid jobs with the identity key proven at hello (job_attest.go)
	if cfg.AllowPull && QuotaBytes(cfg.MaxModelDiskGB) == 0 {
		// NODE-SPEC section 4.1: without a quota every pull is refused; say so once instead of failing silently.
		fmt.Fprintln(os.Stderr, "warning: allow_pull is on but max_model_disk_gb is 0: every model pull is refused until a quota is set")
	}
	if err := newUpstreamSessions(n, cfg.WorkspaceRoot); err != nil {
		return nil, err
	}
	n.watchSlots()
	return n, nil
}

// newSession builds the parts of one upstream session: node key, enrollment token, gateway client and pin, command
// verifier, work copies and tool host. The backend (ol) and the platform record are shared; the caller sets Exec,
// modelMu and act.
//
// SECURITY: each session verifies commands with its own gateway id and key (CWE-345) and keeps its work copies in
// its own folder (CWE-200); an enabled but broken tool host stops the node from starting (fail closed).
func newSession(cfg Config, ol *Ollama, platform map[string]any) (*Node, error) {
	id, err := LoadOrCreateIdentity(cfg.IdentityKeyFile)
	if err != nil {
		return nil, err
	}
	enrollTok, err := ReadEnrollToken(cfg.EnrollTokenFile)
	if err != nil {
		return nil, err
	}
	if cfg.EnrollTokenFile == "" && cfg.EnrollTokenValue != "" {
		// SECURITY: an embedder's in-memory token gets the same allow-list as a token file (16-512 visible ASCII,
		// CWE-113); it is never written anywhere.
		if !enrollTokenRe.MatchString(cfg.EnrollTokenValue) {
			return nil, cfgErr("enroll token must be 16-512 visible ASCII characters")
		}
		enrollTok = cfg.EnrollTokenValue
	}
	pub, err := hex.DecodeString(cfg.GatewayPublicKeyHex)
	if err != nil {
		return nil, err
	}
	gw, err := NewGatewayClientReach(cfg.GatewayURL, cfg.TLS, 30*time.Second, cfg.GatewayProxy, cfg.Reach)
	if err != nil {
		return nil, err
	}
	var wm *WorkspaceManager // nil: this node keeps no project copies and lists no workspace feature
	if cfg.WorkspaceRoot != "" {
		if wm, err = NewWorkspaceManager(cfg.WorkspaceRoot, DefaultWorkspaceLimits()); err != nil {
			return nil, err
		}
	}
	n := &Node{Cfg: cfg, Ident: id, enroll: enrollTok, platform: platform, Ol: ol, gw: gw, Workspaces: wm, verifier: NewEnvelopeVerifier(cfg.GatewayID, pub), HW: DetectHardware(cfg.Hardware), stop: make(chan struct{}), wf: newWorkflowTracker()}
	if cfg.MCPHost.Enabled {
		if wm == nil {
			return nil, cfgErr("mcp_host needs workspace_root: its tools work in project copies") // fail closed (CM-6)
		}
		th, err := NewToolHost(cfg.MCPHost, wm, fsWorkspaceKit())
		if err != nil {
			return nil, err
		}
		n.Tools = th
	}
	return n, nil
}

func (n *Node) authHdr() map[string]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return map[string]string{"Authorization": "Bearer " + n.token}
}

// helloHdr carries the enrollment token on hello when one is configured.
func (n *Node) helloHdr() map[string]string {
	if n.enroll == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + n.enroll}
}

func (n *Node) Registered() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.registered }

func (n *Node) Register() error {
	cn := make([]byte, 32)
	if _, err := rand.Read(cn); err != nil {
		return err
	}
	hello, err := n.gw.JSON("POST", "/v1/node/hello", map[string]any{"protocol_version": 1, "protocol_min": 1, "protocol_max": 1, "client_nonce_hex": hex.EncodeToString(cn),
		"identity": map[string]any{"peer_id": n.Ident.PeerID, "public_key_hex": hex.EncodeToString(n.Ident.Pub), "key_algorithm": "ed25519"}}, n.helloHdr())
	if err != nil {
		return err
	}
	if str(hello, "gateway_id") != n.Cfg.GatewayID {
		return errors.New("gateway identity mismatch") // SECURITY: CWE-345
	}
	// PRC-B-54: a gateway that negotiates answers the version it chose; this node speaks only v1. An older gateway
	// sends none (treated as v1). SECURITY: any other answer is refused (CWE-20), never guessed at.
	if v, has := hello["protocol_version"]; has {
		if f, isNum := v.(float64); !isNum || f != 1 {
			return errors.New("gateway chose an unsupported protocol version")
		}
	}
	sn, err := hex.DecodeString(str(hello, "server_nonce_hex"))
	if err != nil {
		return err
	}
	sig := n.Ident.Sign(AuthBytes(cn, sn, n.Cfg.GatewayID))
	auth, err := n.gw.JSON("POST", "/v1/node/auth", map[string]any{"peer_id": n.Ident.PeerID, "signature_hex": hex.EncodeToString(sig)}, nil)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.token = str(auth, "session_token")
	n.eventSeq, n.slotUpdates = false, false
	if fs, ok := auth["features"].([]any); ok {
		for _, f := range fs {
			if f == "event_seq_v1" {
				n.eventSeq = true
			}
			if f == slotUpdateFeature {
				n.slotUpdates = true
			}
		}
	}
	n.mu.Unlock()
	n.handshakeNexusNow() // so the first capabilities already name the engine in use (nexus_backend.go)
	if _, err := n.authed("/v1/node/capabilities", n.Capabilities()); err != nil {
		return err
	}
	n.mu.Lock()
	n.registered = true
	n.mu.Unlock()
	return nil
}

func (n *Node) authed(path string, body any) (map[string]any, error) {
	return n.authedCtx(context.Background(), path, body)
}

// authedCtx is authed with a context (the held heartbeat, see cycle).
func (n *Node) authedCtx(ctx context.Context, path string, body any) (map[string]any, error) {
	r, err := n.gw.JSONCtx(ctx, "POST", path, body, n.authHdr())
	var he *HTTPError
	if errors.As(err, &he) && he.Status == 401 {
		n.mu.Lock()
		n.registered = false
		n.mu.Unlock()
	}
	return r, err
}

// postEvent sends a job event. Terminal events are retried: a lost "completed" would leave the user waiting for
// the job timeout (NODE-SPEC 11). Other events are sent again only when the gateway answered 429 (it is up and
// asked for a slower pace), with the same bounded delays: a lost token event now fails the job at the gateway
// (token_events, NODE-SPEC 3.3), so it is worth a short wait. Events of one job are sent in order, one at a
// time, so a retry never reorders them.
//
// PRC-B-01a (event_seq_v1): when the gateway said it drops copies by number, every event of a job carries "seq"
// (1, 2, ...) and a token event is also sent again after a network error or a 5xx answer: a gateway replica that
// stopped mid-job is replaced by another one that takes the session over, and the copy of an event the stopped one
// did receive is dropped there. Without the feature nothing changes (an older gateway would count a copy twice).
func (n *Node) postEvent(jobID string, ev map[string]any) {
	body := map[string]any{"job_id": jobID, "event": ev}
	n.mu.Lock()
	numbered := n.eventSeq
	if numbered {
		if n.seqs == nil {
			n.seqs = map[string]int64{}
		}
		n.seqs[jobID]++
		body["seq"] = n.seqs[jobID]
	}
	if isTerminal(ev) {
		delete(n.seqs, jobID) // the job ends with this event; the map stays bounded by the running jobs
	}
	n.mu.Unlock()
	send := func() error { _, err := n.authed("/v1/node/events", body); return err }
	if isTerminal(ev) {
		logJobEnded(jobID, ev) // NODE-SPEC 12: ids and the outcome only (joblog.go)
		if numbered {
			_ = sendWithDelays(send, n.stopping, Retryable, SeqRetryDelaysS) // covers a replica takeover too
			return
		}
		_ = n.send("/v1/node/events", body, true)
		return
	}
	if numbered {
		// 0 (no answer), 429, 5xx: a copy is harmless now, and the longer schedule covers a replica takeover.
		_ = sendWithDelays(send, n.stopping, Retryable, SeqRetryDelaysS)
		return
	}
	_ = sendWithRetryIf(send, n.stopping, func(status int) bool { return status == 429 })
}

// loaded returns the backend's loaded models that this node may serve: allowed_models, or the built-in
// catalog when that list is empty (NODE-SPEC section 10).
//
// SECURITY: with a shared backend (the host Ollama behind ollama-guard, docs/features/host-ollama.md) the
// backend also holds models the PC owner loaded for themselves. Before 2026-11-12 every one of them was
// advertised to the gateway, which then routed requests for them that the job policy refused; the owner's
// model list leaked to the gateway (CWE-200); auto_load never loaded the configured model because "something"
// was loaded; and Reconcile could unload the owner's own models to stay under max_loaded_models. Found by the
// PC setup.ps1 check (scripts/setup-ps1-pc-check.sh). Only allowed models are seen now, by every caller.
func (n *Node) loaded() []Running {
	if !n.servesModels() {
		return nil // a tools node never asks Ollama (role.go)
	}
	l, err := n.Ol.Ps()
	if err != nil {
		return nil
	}
	names := n.servableNames()
	out := l[:0:0]
	for _, m := range l {
		// NR-8: SECURITY: an Ollama model named `nexus/...` is never served, so it cannot pose as a native one (CWE-436).
		if contains(names, m.Name) && !IsNativeModel(m.Name) {
			out = append(out, m)
		}
	}
	return out
}

// servableNames is allowed_models, or every model name of the built-in catalog when it is empty.
func (n *Node) servableNames() []string {
	if len(n.Cfg.AllowedModels) > 0 {
		return n.Cfg.AllowedModels
	}
	names := make([]string, 0, len(DefaultCatalog))
	for _, m := range DefaultCatalog {
		names = append(names, m.Name)
	}
	return names
}

func loadedWire(l []Running) []map[string]any {
	out := []map[string]any{}
	for _, m := range l {
		out = append(out, map[string]any{"digest": m.Digest, "name": m.Name, "vram_bytes": m.VRAMBytes})
	}
	return out
}

func (n *Node) Recommended() []string {
	return SelectModels(n.HW, DefaultCatalog, n.Cfg.MaxLoadedModels)
}

func (n *Node) Capabilities() map[string]any {
	devices := []map[string]any{}
	recommended := []string{}
	var tags []Tag
	if n.servesModels() {
		// A tools node reports no models and never asks Ollama (role.go, ADR-037 P3).
		recommended = n.Recommended()
		tags, _ = n.Ol.Tags()
	}
	modelNames := make([]string, 0, len(tags))
	// SECURITY: only installed models this node may serve are listed, so the owner's own models on a shared
	// backend are not disclosed to the gateway (CWE-200), as for loaded() (NODE-SPEC section 10).
	servable := n.servableNames()
	for _, t := range tags {
		if contains(servable, t.Name) && !IsNativeModel(t.Name) { // NR-8: the `nexus/` namespace is the runtime's
			modelNames = append(modelNames, t.Name)
		}
	}
	// NR-8: the native lane's servable models (parity-confirmed, native_lane.go); empty while the lane is not in use.
	var native []NativeModel
	if n.servesModels() {
		native = n.Ol.NativeModels()
	}
	for _, m := range native {
		modelNames = append(modelNames, m.Name)
	}
	for i, g := range n.HW.GPUs {
		free := g.FreeGB
		if free == 0 {
			free = g.VRAMGB
		}
		devices = append(devices, map[string]any{"index": i, "vendor": g.Vendor, "model": g.Model, "vram_total_bytes": int64(g.VRAMGB * gb),
			"vram_free_bytes": int64(free * gb), "backend": g.Backend, "driver": g.Driver})
	}
	if len(devices) == 0 {
		devices = append(devices, map[string]any{"index": 0, "vendor": "", "model": "cpu", "vram_total_bytes": 0, "vram_free_bytes": 0, "backend": "cpu", "driver": ""})
	}
	// ADR-039 M3: each loaded model's size, read from the backend, so the node's class needs no setting (model_class.go).
	running := n.loaded()
	sizes := n.sizesOf(running, true)
	loaded := append(loadedWireSized(running, sizes), nativeWire(native)...)
	// PRC-H-06 (R-067): the attestation level of the hardware claims. Today every value in
	// the hardware block is self-reported by the node's operator: the node probes the OS for
	// CPU cores, total RAM and GPU VRAM and sends those numbers without a TPM quote or GPU
	// attestation. The gateway exposes this in GET /v1/admin/nodes/attached so operators can
	// see the level without reading source. PRC-B-54 (HW) will add "tpm-attested" /
	// "gpu-attested" once TPM 2.0 and NVIDIA DMI/ROCm attestation are built.
	// SECURITY: the value is a fixed string, not operator input (CWE-20, NIST AC-6).
	attestationStatus := "self-reported"
	caps := map[string]any{"peer_id": n.Ident.PeerID, "node_name": n.Cfg.NodeName, "cpu_cores": n.HW.CPUCores, "system_ram_bytes": int64(n.HW.RAMGB * gb),
		"devices": devices, "max_loaded_models": min(n.Cfg.MaxLoadedModels, HardMaxModel), "serve_public_network": n.Cfg.ServePublicNetwork, "serve_master": n.Cfg.ServeMaster, "loaded": loaded, "mode": n.Cfg.Mode,
		"recommended_models": recommended, "models": modelNames, "compression": zcodec.Offered(n.Cfg.CompressZstd), "version": Version,
		"workspace": n.workspaceCaps(), "self_training": n.selfTrainingCaps(),
		// NODE-SPEC 7: the node's own job limits, so a gateway sends no more work than it would accept.
		"limits": map[string]any{"max_concurrent_jobs": n.Cfg.MaxConcurrentJobs, "rate_limit_per_min": n.Cfg.RateLimitPerMin},
		// Node-side commands beyond the base set; the gateway sends `embed` / `model_info` only to a node that lists
		// embed_v1 / model_info_v1.
		"features": n.featuresWire(),
		// ADR-037 P3: which work this node takes (role.go); the gateway routes by it and the node enforces it.
		"role": n.Cfg.Role,
		// PRC-H-06: attestation level of the hardware claims.
		"attestation_status": attestationStatus,
		// OMS-N2: the same sizes with their units, plus the optional line speed and latency (quantities.go).
		"quantities": n.quantitiesWire()}
	if n.servesModels() {
		// ADR-038 E1: the engine inference goes to now, and the NEXUS Engine handshake record while Nexus is in use.
		// Informational for the gateway; it never widens what the node may do.
		engine := n.Ol.Engine()
		caps["model_engine"] = engine
		if engine == "nexus-proxy" {
			// ADR-039 M9: this node relays mid-prompt injections to its NEXUS proxy (nexus_inject.go).
			caps["inject_relay_v1"] = true
		}
		if mc := modelClassWire(running, sizes); mc != nil {
			caps["model_class"] = mc // ADR-039 M3: the node's own class, for Dev-Orchestrator slots
		}
		info := n.Ol.NexusInfo()
		// NX-1: the engine lanes this node offers (engine_lanes.go); a gateway that predates them ignores the field.
		caps["engines"] = enginesWire(engine, info)
		if ni := n.Ol.NativeInfo(); ni != nil {
			// NR-8: the native lane and its runtime's handshake record (allow-listed values only).
			lanes := append(caps["engines"].([]map[string]any), nativeLaneWire(ni))
			// NR-7: while both engines serve models, each lane carries the node's slot split (slot_split.go).
			sn, so := n.recomputeSlots()
			withSlots(lanes, sn, so)
			caps["engines"] = lanes
			nn := ni.wire()
			if sw := n.Ol.NativeSwarm(); sw != nil {
				nn["swarm"] = sw.wire() // ADR-038 E10 / E9d: only with nexus_swarm_grants and grants on in NEXUS
			}
			caps["nexus_native"] = nn
			if mw := n.Ol.mediaWire(); mw != nil {
				caps["media"] = mw // ADR-062 MJ1: kinds + the runtime's signing key (media_job.go)
			}
		}
		// NR-15: expected decode speeds for served models (fit_card.go); a claim the gateway checks by measuring.
		if fc := n.fit.wire(modelNames); fc != nil {
			if n.fitHost != "" {
				fc["host"] = n.fitHost // NR-15 host budget: an opaque machine hash, never a name (fit_card.go)
			}
			caps["fit_card"] = fc
		}
		// NR-15 / RTM-19: signed measured cards; the gateway decides whether it trusts the signer (fit_signed.go).
		if fs := n.fitSigned.wire(modelNames); fs != nil {
			caps["fit_signed"] = fs
		}
		// NBS-45: the owner's own benchmark scores, only for tags reported above (bench_host_cards.go).
		if bh := n.benchCards.wire(modelNames, time.Now()); bh != nil {
			caps["bench_hosts"] = bh
		}
		// NR-21: declared NEXUS model slices for gateway-built layer-split plans (nxm_slices.go).
		if sl := nxmSlicesWire(n.Cfg.NxmSlices); sl != nil {
			caps["nxm_slices"] = sl
		}
		phaseHintsWire(&n.Cfg, caps) // P11-5 / P11-7 owner-declared decode hints (phase_hints.go)
		if info != nil {
			rec := info.wire()
			if n.parity != nil {
				// ADR-038 E3: which installed models passed the parity gate with this engine version. The gateway
				// checks each claim against its own pass list; the claim alone grants nothing (NIST AC-6).
				rec["parity_models"] = parityModelsWire(n.parity, tags, servable, info.EngineVersion, time.Now())
			}
			caps["nexus"] = rec
		}
		n.nexusSent.Store(n.engineFingerprint())
	}
	if !n.servesTools() {
		// A models node reports no copies, runner, web runner or compose broker (and refuses their commands).
		caps["workspace"] = map[string]any{"features": []string{}}
		n.sandboxUp.Store(false)
		n.webUp.Store(false)
		n.composeUp.Store(false)
		n.spacesUp.Store(false)
		return caps
	}
	if n.platform != nil {
		// Routing hint only; the gateway validates every field (NODE-SPEC section 10).
		caps["platform"] = n.platform
	}
	if n.Cfg.Foreman {
		// NR-10 (foreman.go): the operator opted in to foreman loops; the gateway sends run_grant only to such nodes.
		caps["features"] = append(caps["features"].([]string), foremanFeature)
	}
	sb := n.sandboxInfo()
	if sb != nil {
		// The runner's own limits and platform record: the gateway routes run_job by these.
		// node_features is what this node adds on its side: inputs by reference, and snapshots
		// of project copies when workspace sync is on (sandbox_workspace.go), and forwarding of
		// process sessions (sandbox_session.go).
		nf := []string{runInputsFeature}
		if n.Workspaces != nil {
			nf = append(nf, runWorkspaceFeature)
		}
		nf = append(nf, sessionsFeature)
		sb["node_features"] = nf
		caps["sandbox"] = sb
	}
	n.sandboxUp.Store(sb != nil)
	// The web runner's record (web_client.go): present only while the runner answers and reports
	// that it is confined to the egress proxy. The gateway routes web_fetch by it.
	web := n.webInfo()
	if web != nil {
		caps["net"] = web
	}
	n.webUp.Store(web != nil)
	// The compose broker's record (compose_client.go): present only while the broker answers, has no network and
	// has an engine that can run tests. The gateway routes compose_up_test by it.
	comp := n.composeInfo()
	if comp != nil {
		caps["compose"] = comp
	}
	n.composeUp.Store(comp != nil)
	n.spacesUp.Store(spacesOffered(comp))
	return caps
}

func (n *Node) liveGPU() (util, temp, free float64) {
	util, temp, free, _ = n.liveGPUs()
	return
}

// liveGPUs is liveGPU plus the probed devices (for the free-memory total of the LOAD_MODEL fit check).
func (n *Node) liveGPUs() (util, temp, free float64, gpus []GPU) {
	if len(n.HW.GPUs) == 0 {
		return
	}
	gpus = QueryGPUs()
	for _, g := range gpus {
		util, temp, free = max(util, g.UtilPct), max(temp, g.TempC), free+g.FreeGB
	}
	return
}

func (n *Node) workerStatus() map[string]any {
	u, t, f := n.liveGPU()
	st := map[string]any{"cpu_util_pct": cpuUtilPct(), "gpu_util_pct": u, "temperature_c": t, "vram_free_bytes": int64(f * gb),
		"loaded": nil, "active_jobs": n.Exec.ActiveJobs()}
	// ADR-039 M3: sizes from the cache only; a missing one is read in the background (model_class.go).
	running := n.loaded()
	st["loaded"] = loadedWireSized(running, n.sizesOf(running, false))
	if n.servesModels() {
		st["loaded"] = append(st["loaded"].([]map[string]any), nativeWire(n.Ol.NativeModels())...) // NR-8
	}
	// ADR-039 M1 (NODE-SPEC 3.4): what this upstream can send now. A gateway that understands these fields does not
	// count a node that is busy or on standby for someone else; older gateways ignore unknown status keys.
	n.lendCap()
	ld := n.Exec.Sched.Load(n.Upstream())
	if n.lendRefuses("run_inference") != "" {
		ld.Available = 0 // the owner does not lend now (lend.go), so the gateway should not send jobs here
	}
	st["available_slots"], st["queued"], st["standby"] = ld.Available, ld.Queued, ld.Standby
	if n.Cfg.SelfTraining.Enabled {
		// Idle-time self-training (ADR-023): the node, not the gateway, decides when it is idle; the gateway may
		// send idle work only after idle_ready and only of a kind the capabilities listed.
		ready, blocked := n.idle.observe(n.Cfg, n.idleProbe(time.Now()))
		st["idle_ready"], st["idle_blocked_by"] = ready, blocked
	}
	return st
}

func (n *Node) policy(extra []string) (Policy, []Tag) {
	names := n.servableNames()
	tags, _ := n.Ol.Tags()
	digests := append([]string{}, extra...)
	for _, t := range tags {
		if contains(names, t.Name) && !IsNativeModel(t.Name) { // NR-8: native digests are added per command
			digests = append(digests, t.Digest)
		}
	}
	c, l := n.Cfg, n.Cfg.Lend.Now()
	return Policy{Enabled: true, Mode: c.Mode, TrustedGateways: []string{c.GatewayID}, AllowedDigests: digests, MaxLoadedModels: c.MaxLoadedModels,
		MaxContextTokens: float64(c.MaxContextTokens), MaxGPUUtilPct: lendPercent(c.MaxGPUUtilPct, l.MaxGPUPercent),
		MaxCPUUtilPct: lendPercent(c.MaxCPUUtilPct, l.MaxCPUPercent), MaxTempC: c.MaxTempC,
		MaxRAMUtilPct: lendPercent(c.MaxRAMUtilPct, l.MaxRAMPercent)}, tags
}

func (n *Node) result(id string, ok bool, code, msg string, extra map[string]any) {
	body := map[string]any{"command_id": id, "ok": ok}
	for k, v := range extra {
		body[k] = v
	}
	if !ok {
		body["error"] = map[string]any{"code": code, "message": msg}
	}
	n.act.End(id, ok, code)                           // SECURITY: only ok and the code are kept, never msg or extra (CWE-200)
	_ = n.send("/v1/node/command_result", body, true) // best effort, retried per NODE-SPEC 11
}

// send POSTs an authenticated request; with retry it follows the NODE-SPEC 11 retry rule (bounded, never during
// shutdown).
func (n *Node) send(path string, body any, retry bool) error {
	once := func() error { _, err := n.authed(path, body); return err }
	if !retry {
		return once()
	}
	return sendWithRetry(once, n.stopping)
}

// stopping reports whether shutdown has begun.
func (n *Node) stopping() bool {
	select {
	case <-n.stop:
		return true
	default:
		return false
	}
}

func (n *Node) HandleEnvelope(e *Envelope) {
	cmd, err := n.verifier.Verify(e, time.Now().Unix())
	if err != nil {
		code := "invalid_argument"
		var ee *EnvelopeError
		if errors.As(err, &ee) {
			code = ee.Code
		}
		wire := map[string]string{"untrusted_gateway": "permission_denied", "expired": "expired", "replay": "replay"}[code]
		if wire == "" {
			wire = "unauthenticated"
		}
		// SECURITY: an unverified envelope's payload is not trusted, so only "unverified" and the code are kept.
		n.act.Refused("unverified", wire)
		n.result(e.CommandID, false, wire, code, nil)
		return
	}
	// The activity list keys a command by the id its result will carry (the payload's, else the envelope's).
	actID := str(cmd, "command_id")
	if actID == "" {
		actID = e.CommandID
	}
	n.act.Begin(actID, str(cmd, "type"), sub(cmd, str(cmd, "type")))
	// SECURITY: a node that did not opt in never runs public-network work (serve_public_network, default
	// false). One gate for every command type, before any handler, so no path can forget it. The gateway
	// filters too; this is the node's own enforcement and stays even if the gateway mislabels or ignores the
	// setting (CWE-636, NIST AC-6). Health checks and cancels carry no user data and stay allowed.
	// ADR-032: the same gate for the master gateway's origin "master" and serve_master (default false since ADR-037, opt in).
	if typ := str(cmd, "type"); n.originRefused(str(sub(cmd, typ), "origin")) &&
		typ != "health_check" && typ != "cancel_job" && typ != "cancel_run" && typ != "cancel_workflow_task" {
		if typ == "run_inference" {
			n.Exec.count("jobs_rejected")
			n.postEvent(str(sub(cmd, typ), "job_id"), map[string]any{"type": "error", "error": map[string]any{"code": "permission_denied", "message": "origin_denied"}})
		}
		n.result(e.CommandID, false, "permission_denied", "origin_denied", nil)
		return
	}
	// SECURITY: idle-work commands (eval_job, train_job; ADR-023) run only on a node whose operator enabled
	// self_training and listed the kind; refused here before any handler, so the opt-in cannot be bypassed by a
	// gateway that ignores the capabilities report (CWE-636, NIST AC-6). No handler exists yet; an allowed command
	// still ends as unknown_op below until the worker slices land.
	// SECURITY: ADR-037 P3 role gate (role.go): a models node never runs tool work and a tools node never runs
	// inference, whatever the gateway sends (CWE-636, NIST AC-6).
	if typ := str(cmd, "type"); !n.roleAllows(typ) {
		if typ == "run_inference" {
			n.postEvent(str(sub(cmd, typ), "job_id"), map[string]any{"type": "error", "error": map[string]any{"code": "permission_denied", "message": "role_denied"}})
		}
		n.result(e.CommandID, false, "permission_denied", "role_denied", nil)
		return
	}
	// SECURITY: the owner's limits for the whole computer (pause, hours, switched off), before any handler (lend.go).
	if why := n.lendRefuses(str(cmd, "type")); why != "" {
		typ := str(cmd, "type")
		if typ == "run_inference" {
			n.Exec.count("jobs_rejected")
			n.postEvent(str(sub(cmd, typ), "job_id"), map[string]any{"type": "error", "error": map[string]any{"code": "resource_exhausted", "message": why}})
		}
		n.result(e.CommandID, false, "resource_exhausted", why, nil)
		return
	}
	if isIdle, ok := n.idleWorkAllowed(str(cmd, "type")); isIdle && !ok {
		n.result(e.CommandID, false, "permission_denied", "self_training_disabled", nil)
		return
	}
	switch str(cmd, "type") {
	case "run_job":
		// Forwarded with the original signed envelope so the runner can verify it itself.
		n.handleRunJob(e, cmd)
		n.act.Settle(actID) // the runner sends the result: recorded as forwarded unless refused here
		return
	case "eval_job":
		// Passed the idle-work gate above (self_training enabled, kind listed); see selftrain_eval.go.
		n.handleEvalJob(e.CommandID, cmd)
		return
	case "cancel_run":
		// Also forwarded unchanged: the runner checks the gateway's signature and the job id.
		n.handleCancelRun(e, cmd)
		n.act.Settle(actID) // the runner sends the result: recorded as forwarded unless refused here
		return
	case "session_open", "session_op":
		// Process sessions (sandbox_session.go): forwarded unchanged; the runner verifies them.
		n.handleSession(e, cmd)
		n.act.Settle(actID) // the runner sends the result: recorded as forwarded unless refused here
		return
	case "web_fetch", "web_browse":
		// Forwarded with the original signed envelope so the web runner can verify it itself.
		n.handleWebFetch(e, cmd)
		n.act.Settle(actID) // the runner sends the result: recorded as forwarded unless refused here
		return
	case "nexus_swarm_grant", "nexus_swarm_revoke":
		// ADR-038 E10 / E9d (nexus_swarm.go): relayed to the local NEXUS runtime, which verifies the grant itself.
		go n.handleNexusSwarm(str(cmd, "command_id"), str(cmd, "type"), sub(cmd, str(cmd, "type")))
		return
	case "media_job":
		// ADR-062 MJ1 (media_job.go): admitted here, made by the local NEXUS runtime in a goroutine.
		n.handleMediaJob(str(cmd, "command_id"), sub(cmd, "media_job"))
		return
	case "run_workflow_task":
		// WFR-8: opt-in leased workflow-v1 task dispatch with local policy enforcement (workflow_task.go).
		n.handleRunWorkflowTask(str(cmd, "command_id"), sub(cmd, "run_workflow_task"))
		return
	case "cancel_workflow_task":
		n.handleCancelWorkflowTask(str(cmd, "command_id"), sub(cmd, "cancel_workflow_task"))
		return
	case "run_grant", "run_grant_revoke":
		// NR-10 (foreman.go): an agent loop under the gateway's grant; opt-in with "foreman": true.
		n.handleForeman(str(cmd, "command_id"), str(cmd, "type"), sub(cmd, str(cmd, "type")))
		return
	case "compose_up_test":
		// Forwarded unchanged to the compose broker, which verifies it and alone holds the engine (compose_client.go).
		n.handleComposeTest(e, cmd)
		n.act.Settle(actID) // the runner sends the result: recorded as forwarded unless refused here
		return
	case "space_open", "space_op":
		// Container workspaces: forwarded unchanged to the compose broker, which verifies them (space_client.go).
		n.handleSpace(e, cmd)
		n.act.Settle(actID) // the runner sends the result: recorded as forwarded unless refused here
		return
	case "run_inference":
		// PRC-G-02: a job for a model this node lacks pulls it first, on the model worker (heartbeats go on).
		if n.wantsAssignPull(sub(cmd, "run_inference")) {
			n.enqueueModel(cmd)
			return
		}
	case "load_model", "unload_model":
		// ADR-039 M1: a standby upstream may not load a model while the main upstream is busy, or the two could make
		// the backend swap big models back and forth (CWE-400). An unload has the same guard: it would take away the
		// model the main upstream is using. HandleCommand checks an unload again when its turn comes.
		if !n.Exec.Sched.AllowLoad(n.Upstream()) {
			n.result(str(cmd, "command_id"), false, "resource_exhausted", "main upstream busy", nil)
			n.act.Settle(actID)
			return
		}
		// A pull or a large load can take minutes: run it on the model worker so heartbeats go on (modelwork.go).
		n.enqueueModel(cmd)
		return
	}
	n.HandleCommand(cmd)
}

func (n *Node) HandleCommand(cmd map[string]any) {
	cid, typ := str(cmd, "command_id"), str(cmd, "type")
	body := sub(cmd, typ)
	if strings.HasPrefix(typ, "workspace_") || strings.HasPrefix(typ, "archive_") {
		// SECURITY: policy-checked like every other command (workspace_sync.go).
		n.handleWorkspaceFamily(cid, typ, body)
		return
	}
	op := opNames[typ]
	digest := ""
	switch typ {
	case "load_model":
		digest = str(sub(body, "model"), "digest")
	case "unload_model":
		digest = str(body, "digest")
	default:
		digest = str(body, "model_digest")
	}
	if typ == "run_inference" && n.wantsAssignPull(body) && !n.assignPull(cid, body) {
		return // PRC-G-02: refused and answered (digest mismatch, quota, policy)
	}
	var extra []string
	if typ == "load_model" && n.Cfg.AllowPull && digest != "" {
		allowed := n.Cfg.AllowedModels
		if len(allowed) == 0 {
			for _, m := range DefaultCatalog {
				allowed = append(allowed, m.Name)
			}
		}
		if contains(allowed, str(sub(body, "model"), "name")) {
			extra = append(extra, digest)
		}
	}
	if typ == "load_model" && IsNativeModel(str(sub(body, "model"), "name")) {
		// NR-8: native models are managed by the runtime; Ollama never pulls or loads a `nexus/` name (CWE-436).
		n.result(cid, false, "invalid_argument", "native models are not loaded through Ollama", nil)
		return
	}
	pol, tags := n.policy(extra)
	loaded := n.loaded()
	var ld []string
	for _, m := range loaded {
		ld = append(ld, m.Digest)
	}
	nativeName := ""
	if (typ == "run_inference" || typ == "embed") && n.servesModels() {
		// NR-8: a native model is allowed and "loaded" exactly while the lane serves it (parity-confirmed). Only
		// run_inference and (ADR-038 E9b) embed may use it: model_info, load and unload stay Ollama-only.
		if nativeName = n.Ol.nativeByDigest(digest); nativeName != "" {
			pol.AllowedDigests = append(pol.AllowedDigests, digest)
			ld = append(ld, digest)
		}
		// ADR-038 E10: a grant-covered swarm run names a model this node is in the NEXUS swarm of (nexus_swarm.go).
		// SECURITY: only with nexus_swarm_grants on and the runtime's own record; the runtime still needs a live grant.
		if nativeName == "" && typ == "run_inference" && wantsSwarm(body) {
			if nativeName = n.Ol.swarmByDigest(digest, str(sub(body, "nexus_swarm"), "model")); nativeName != "" {
				pol.AllowedDigests = append(pol.AllowedDigests, digest)
				ld = append(ld, digest)
			}
		}
	}
	u, t, _, live := n.liveGPUs()
	origin := str(body, "origin")
	// SECURITY: resource readings and the model size are the node's own, never the gateway's (NODE-SPEC section 4).
	ramPct, ramAvail := ramStatus(int64(n.HW.RAMGB * gb))
	var size int64
	if typ == "load_model" {
		for _, tg := range tags {
			if tg.Digest == digest && tg.Size > 0 {
				size = tg.Size
				break
			}
		}
	}
	verdict := Authorize(pol, PRequest{GatewayID: n.Cfg.GatewayID, Op: op, ModelDigest: digest, ContextTokens: num(sub(body, "options"), "context_tokens"), Origin: origin, ModelSizeBytes: size},
		PState{Loaded: ld, GPUUtilPct: u, CPUUtilPct: cpuUtilPct(), TempC: t, RAMUtilPct: ramPct, MemFreeBytes: memFreeBytes(ramAvail, int64(n.HW.RAMGB*gb), live)})
	if verdict != "ok" {
		code := "permission_denied"
		switch verdict {
		case "too_many_models", "overloaded", "insufficient_memory":
			code = "resource_exhausted"
		case "bad_digest", "unknown_op", "context_too_large":
			code = "invalid_argument"
		}
		if typ == "run_inference" {
			n.Exec.count("jobs_rejected")
			n.postEvent(str(body, "job_id"), map[string]any{"type": "error", "error": map[string]any{"code": code, "message": verdict}})
		}
		n.result(cid, false, code, verdict, nil)
		return
	}
	switch typ {
	case "health_check":
		n.result(cid, true, "", "", map[string]any{"capabilities": n.Capabilities()})
	case "inject_job":
		// ADR-039 M9: add content to a running injectable stream (nexus_inject.go); off the command loop because it
		// waits on the local proxy.
		go n.handleInjectJob(cid, body)
	case "cancel_job":
		// SECURITY: the key carries this session's upstream, so one upstream can never cancel another's job (AC-4).
		if key, ok := execKey(n.Upstream(), str(body, "job_id")); ok {
			n.Exec.Cancel(key)
		}
		if id := str(body, "job_id"); mediaJobIDRe.MatchString(id) {
			// ADR-062 MJ1: a media job's executor key has its own prefix (media_job.go).
			if key, ok := execKey(n.Upstream(), mediaJobPrefix+id); ok {
				n.Exec.Cancel(key)
			}
		}
		n.result(cid, true, "", "", nil)
	case "load_model":
		n.load(cid, sub(body, "model"), tags)
	case "unload_model":
		// SECURITY: a standby upstream may not unload while main has work (CWE-400, CWE-863). Checked here too, because
		// main may have become busy while this command waited behind a long load on the model worker (CWE-367).
		if !n.Exec.Sched.AllowLoad(n.Upstream()) {
			n.result(cid, false, "resource_exhausted", "main upstream busy", nil)
			return
		}
		for _, m := range loaded {
			if m.Digest == digest {
				n.modelMu.Lock()
				err := n.Ol.Unload(m.Name)
				n.modelMu.Unlock()
				if err != nil {
					n.result(cid, false, "internal", "command failed", nil)
					return
				}
			}
		}
		n.result(cid, true, "", "", nil)
	case "embed":
		name := ""
		for _, m := range loaded {
			if m.Digest == digest {
				name = m.Name
			}
		}
		if name == "" {
			// ADR-038 E9b: a served native model (pass-list proven, nativeByDigest above) embeds through the runtime.
			name = nativeName
		}
		if name == "" {
			n.result(cid, false, "invalid_argument", "model not loaded", nil)
			return
		}
		n.handleEmbed(cid, body, name)
	case "model_info":
		name := ""
		for _, m := range loaded {
			if m.Digest == digest {
				name = m.Name
			}
		}
		if name == "" {
			n.result(cid, false, "invalid_argument", "model not loaded", nil)
			return
		}
		n.handleModelInfo(cid, body, name)
	case "run_inference":
		jobID := str(body, "job_id")
		name := nativeName
		for _, m := range loaded {
			if name == "" && m.Digest == digest {
				name = m.Name
			}
		}
		if name == "" && n.Ol.Down() {
			// The backend is unreachable (backend_breaker.go): say so at once, so the gateway fails over now.
			n.result(cid, false, "unavailable", "backend unreachable", nil)
			return
		}
		// SECURITY: the executor key carries this session's upstream; an id with control characters is refused so
		// it cannot forge another upstream's key (ADR-039 M1b, CWE-20).
		key, okID := execKey(n.Upstream(), jobID)
		if !okID || name == "" {
			n.result(cid, false, "invalid_argument", "bad job", nil)
			return
		}
		// NR-7: SECURITY: the node's own slot split per engine (slot_split.go); it only lowers what is accepted.
		if !n.slots.acquire(name) {
			n.postEvent(jobID, map[string]any{"type": "error", "error": map[string]any{"code": "resource_exhausted", "message": "busy"}})
			n.result(cid, false, "resource_exhausted", "busy", nil)
			return
		}
		model := name
		// NODE-SPEC 11: once shutdown has begun no job starts, even from the last heartbeat's commands.
		code := "unavailable"
		// The wait group covers a queued job from now until it has run or expired, so drain never misses it.
		n.wg.Add(1)
		if !n.stopping() {
			// ADR-039 M1: the scheduler shares the slots between upstreams. With one upstream (today) it never
			// queues, so this is the pre-M1 admit-or-refuse. A queued job starts or expires later on its own.
			code = n.Exec.Submit(n.Upstream(), key,
				func() { defer n.wg.Done(); defer n.slots.release(model); n.Exec.Run(key, name, body) },
				func(c string) {
					defer n.wg.Done()
					defer n.slots.release(model)
					n.postEvent(jobID, map[string]any{"type": "error", "error": map[string]any{"code": c, "message": "busy"}})
				})
		}
		if code == "queued" {
			logJobAccepted(jobID, body)
			n.postEvent(jobID, map[string]any{"type": "queued"})
			n.result(cid, true, "", "", nil)
			return
		}
		if code != "" {
			n.wg.Done()
			n.slots.release(model)
			n.postEvent(jobID, map[string]any{"type": "error", "error": map[string]any{"code": code, "message": "busy"}})
			n.result(cid, false, code, "busy", nil)
			return
		}
		logJobAccepted(jobID, body) // NODE-SPEC 12: ties this job to the gateway's request id (joblog.go)
		n.postEvent(jobID, map[string]any{"type": "queued"})
		go func() { defer n.wg.Done(); defer n.slots.release(model); n.Exec.Run(key, name, body) }()
		n.result(cid, true, "", "", nil)
	}
}

func (n *Node) load(cid string, model map[string]any, tags []Tag) {
	digest, name := str(model, "digest"), str(model, "name")
	n.modelMu.Lock()
	defer n.modelMu.Unlock()
	local := ""
	for _, t := range tags {
		if t.Digest == digest {
			local = t.Name
		}
	}
	if local == "" {
		if !n.Cfg.AllowPull || name == "" {
			n.result(cid, false, "invalid_argument", "model not installed", nil)
			return
		}
		verdict, nt := n.pull(name, tags)
		if verdict == pullStopped {
			n.result(cid, false, "unavailable", "shutting down", nil)
			return
		}
		if verdict != "" {
			code, msg := PullResult(verdict)
			n.result(cid, false, code, msg, nil)
			return
		}
		for _, t := range nt {
			if t.Name == name && t.Digest == digest {
				local = name
			}
		}
		if local == "" {
			n.result(cid, false, "invalid_argument", "digest mismatch", nil) // SECURITY: CWE-494
			return
		}
	}
	if err := n.Ol.Load(local); err != nil {
		n.result(cid, false, "internal", "command failed", nil)
		return
	}
	n.result(cid, true, "", "", map[string]any{"capabilities": n.Capabilities()})
}

// pullStopped is pull's verdict when shutdown began during the download (not a quota verdict).
const pullStopped = "shutting_down"

// pull downloads name within the model disk quota (NODE-SPEC section 4.1). The caller holds modelMu.
//
// tags is /api/tags before the pull. It returns the verdict ("" = the pull finished inside the quota) and /api/tags
// after the pull. Security: refuses without a quota, stops reading (which cancels the download) as soon as the
// announced layer sizes would cross the quota, and deletes a finished model that still leaves the installed models
// above it (CWE-400, CWE-770).
func (n *Node) pull(name string, tags []Tag) (string, []Tag) {
	q := NewPullQuota(QuotaBytes(n.Cfg.MaxModelDiskGB), UsedBytes(tags))
	if v := q.Start(); v != "" {
		return v, tags
	}
	verdict := ""
	err := n.Ol.PullStream(name, func(ev map[string]any) bool {
		if n.stopping() {
			// NODE-SPEC 11: shutdown stops the download at its next progress line.
			verdict = pullStopped
			return false
		}
		verdict = q.Feed(ev)
		return verdict == "" // false closes the stream, which cancels the download
	})
	if verdict != "" {
		return verdict, tags
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "model pull failed")
		return PullFailed, tags
	}
	after, err := n.Ol.Tags()
	if err != nil {
		return PullFailed, tags
	}
	verdict = q.Finish(UsedBytes(after))
	if verdict == QuotaExceeded {
		if n.Ol.Delete(name) != nil {
			fmt.Fprintln(os.Stderr, "could not delete a pulled model that exceeds the disk quota")
		}
	}
	return verdict, after
}

func (n *Node) Reconcile() {
	capN := min(n.Cfg.MaxLoadedModels, HardMaxModel)
	l := n.loaded()
	if len(l) <= capN {
		return
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Size > l[j].Size })
	// Reconcile runs on the heartbeat loop: while a model command holds the lock (a pull can take minutes) skip this
	// round instead of waiting, and enforce the cap on a later cycle (NODE-SPEC 3.2, model commands).
	if !n.modelMu.TryLock() {
		return
	}
	defer n.modelMu.Unlock()
	for _, m := range l[:len(l)-capN] {
		_ = n.Ol.Unload(m.Name)
	}
}

// AutoLoad loads installed, allowed models when Ollama reports fewer loaded than the node may hold (config
// auto_load).
//
// The bridge only routes to models a node reports as loaded (/api/ps). After the provider's
// Ollama restarts nothing is loaded, so without this the node stays online but unusable until
// someone warms a model by hand. With an allowed_models list every allowed model present in
// /api/tags is loaded, in list order, until min(max_loaded_models, HardMaxModel) are loaded: the
// volunteer setup lists a coding model and, for its own gateway's context pool, an embedding model,
// and both must be loaded to be advertised (PC run rs3, 2026-11-15: embeddinggemma stayed unloaded
// and the gateway answered no_capacity). With an empty list only the first installed recommended
// model is loaded, and only when none is loaded, as before: the operator chose no models, so the
// node does not fill memory with a second one. The loads run in a background goroutine (they can
// take minutes on CPU) so heartbeats are never delayed, and at most one such goroutine runs at a
// time.
//
// Security: never pulls (allow_pull is not consulted) and only loads a model the operator has
// both allowed and installed, so a gateway cannot use it to make the node download or run
// anything new (deny by default, NIST SP 800-53 CM-7). It never loads more than the cap Reconcile
// enforces, so the two never fight, and it is skipped when max_loaded_models is 0.
func (n *Node) AutoLoad() {
	capN := min(n.Cfg.MaxLoadedModels, HardMaxModel)
	if !n.Cfg.AutoLoad || capN < 1 || !n.servesModels() {
		return
	}
	// SECURITY: single-flight guard bounds the work one slow Ollama can cause (CWE-400).
	if !n.autoLoadBusy.CompareAndSwap(false, true) {
		return
	}
	release := func() { n.autoLoadBusy.Store(false) }
	// A failed /api/ps says nothing about what is loaded. Before 2026-11-21 it read as "nothing loaded" (loaded()
	// returns nil on an error), so each refused read sent a load of a model that was already loaded: on the PC 40
	// such loads went to a rate-limited ollama-guard and were refused too. Skip this round instead.
	// SECURITY: no extra backend work from an error (CWE-770); a later cycle tries again.
	if _, err := n.Ol.Ps(); err != nil {
		release()
		return
	}
	loaded := map[string]bool{}
	for _, m := range n.loaded() {
		loaded[m.Name] = true
	}
	candidates, want := n.Cfg.AllowedModels, capN
	if len(candidates) == 0 {
		candidates, want = n.Recommended(), 1
	}
	free := want - len(loaded)
	if free < 1 {
		release()
		return
	}
	tags, err := n.Ol.Tags()
	if err != nil {
		release()
		return
	}
	installed := map[string]bool{}
	for _, t := range tags {
		installed[t.Name] = true
	}
	var names []string
	for _, c := range candidates {
		if len(names) == free {
			break
		}
		if installed[c] && !loaded[c] && !slices.Contains(names, c) {
			names = append(names, c)
		}
	}
	if len(names) == 0 {
		release()
		return
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer release()
		n.modelMu.Lock()
		defer n.modelMu.Unlock()
		for _, name := range names {
			// A failure is retried on a later cycle; the model name comes from the operator's own
			// config, so logging it does not echo untrusted input (CWE-117).
			if err := n.Ol.Load(name); err != nil {
				// The reason is the node's own error text (a status code or a network error), not backend body text.
				fmt.Fprintln(os.Stderr, "auto-load failed:", name, "("+loadErrReason(err)+")")
				continue
			}
			fmt.Fprintln(os.Stderr, "auto-loaded", name)
		}
	}()
}

// loadErrReason names why a load failed, for the log: the HTTP status, a timeout, or "network error". It never
// includes the backend's answer body.
// SECURITY: fixed words and a number only, so nothing the backend sent reaches the log (CWE-117).
func loadErrReason(err error) string {
	var he *HTTPError
	switch {
	case errors.As(err, &he):
		return fmt.Sprintf("status %d", he.Status)
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return "timeout"
	default:
		return "network error"
	}
}

// Cycle performs one registration-if-needed + reconcile + heartbeat + command-processing round. It does not ask
// the gateway to hold the heartbeat (single-cycle mode and tests); Run does, through cycle.
func (n *Node) Cycle() error {
	_, _, err := n.cycle(0)
	return err
}

// maxWaitMs caps the wait_ms a node asks for; the Go gateway caps it at the same value and at a third of its
// heartbeat timeout.
const maxWaitMs = 10000

// waitMs is the hold Run asks the gateway for: the heartbeat interval, as whole milliseconds, at most maxWaitMs.
func waitMs(intervalS float64) int {
	return int(min(math.Round(intervalS*1000), maxWaitMs))
}

// cycle is one round. With wait > 0 the heartbeat carries wait_ms (instant pickup, NODE-SPEC 4, added
// 2026-11-12): a gateway that supports it answers as soon as a command is queued, or after wait_ms, and says so
// with held: true. Model housekeeping (Reconcile, AutoLoad) then runs at most once per heartbeat interval, as it
// did when every cycle was one interval apart. It returns whether the gateway held the request and how many
// commands came back.
//
// Security: the held request is cut short when shutdown begins (it has the stop context), so a gateway cannot
// keep the node from stopping; the client's own 30 s timeout still applies (CWE-400).
func (n *Node) cycle(wait int) (bool, int, error) {
	if !n.Registered() {
		if err := n.Register(); err != nil {
			return false, 0, err
		}
	}
	// Model housekeeping is the main session's job; extra upstream sessions share its backend (ADR-039 M1b), so
	// running it once per session would only repeat the same loads and unloads.
	if n.parent == nil && (wait <= 0 || time.Since(n.lastHousekeeping) >= time.Duration(n.Cfg.HeartbeatIntervalS*float64(time.Second))) {
		n.Reconcile()
		n.AutoLoad()
		n.lastHousekeeping = time.Now()
	}
	body := map[string]any{"status": n.workerStatus()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if wait > 0 {
		body["wait_ms"] = wait
		go func() {
			select {
			case <-n.stop:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	resp, err := n.authedCtx(ctx, "/v1/node/heartbeat", body)
	if err != nil {
		return false, 0, err
	}
	held, _ := resp["held"].(bool)
	if n.slots.noteDemand(resp["engine_demand"]) {
		n.resendEngineCaps() // NR-7: the network's demand moved; re-split and tell the gateway when it changed
	}
	n.refreshSandbox()
	n.refreshWeb()
	n.refreshCompose()
	n.refreshNexus()
	n.refreshBenchCards()
	cmds, _ := resp["commands"].([]any)
	if len(cmds) > 32 {
		cmds = cmds[:32]
	}
	for _, c := range cmds {
		raw, _ := json.Marshal(c)
		var e Envelope
		if json.Unmarshal(raw, &e) != nil {
			// Label the refusal with the command_id when it is a string, as the Python node does; it is only echoed
			// back to the gateway that sent it.
			m, _ := c.(map[string]any)
			cid, _ := m["command_id"].(string)
			n.result(cid, false, "unauthenticated", "invalid_argument", nil)
			continue
		}
		n.HandleEnvelope(&e)
	}
	return held, len(cmds), nil
}

// sleep waits s seconds; it returns false at once when shutdown begins.
func (n *Node) sleep(s float64) bool { return nodeSleep(n, s) }

// nodeSleep is the wait used by Run; tests replace it to record the backoff.
var nodeSleep = func(n *Node, s float64) bool {
	select {
	case <-n.stop:
		return false
	case <-time.After(time.Duration(s * float64(time.Second))):
		return true
	}
}

// Run loops until Shutdown. With once it returns 0 on a successful cycle, 1 otherwise.
func (n *Node) Run(once bool) int {
	if err := n.startLabBroker(); err != nil {
		// ADR-063: a configured lab model broker that cannot start is a configuration error (fail closed).
		fmt.Fprintln(os.Stderr, "lab broker:", err)
		return 1
	}
	if n.Cfg.StatusListen != "" {
		if err := n.startStatus(); err != nil {
			// The operator's own setting and the system's reason (such as "address already in use"), on their own terminal.
			fmt.Fprintf(os.Stderr, "status page: status_listen %q: %v\n", n.Cfg.StatusListen, err)
			return 1
		}
	}
	if !once && n.parent == nil {
		n.runUpstreams() // ADR-039 M1b: one loop per extra upstream (upstreams.go)
	}
	backoff := 1.0
	wait := waitMs(n.Cfg.HeartbeatIntervalS)
	if once {
		wait = 0 // --once is one quick round: no hold
	}
	for !n.stopping() {
		start := time.Now()
		held, got, err := n.cycle(wait)
		// The scheduler lets standby upstreams work while the main one is offline (main-first, ADR-039 M1).
		n.Exec.Sched.SetOnline(n.Upstream(), err == nil)
		if err != nil {
			if once {
				return 1
			}
			if n.stopping() {
				break // shutdown cut a held heartbeat short: not a failure to back off from
			}
			// NODE-SPEC 11: jittered exponential backoff, 1 s doubling to 60 s.
			if !n.sleep(jittered(backoff)) {
				break
			}
			backoff = NextBackoff(backoff)
			continue
		}
		backoff = 1
		if once {
			n.wg.Wait()
			return 0
		}
		// The gateway held the heartbeat (it did the waiting), so the next one goes out at once. A gateway that
		// claims a hold but answers early with no command is treated as not holding: the node sleeps the rest of
		// the interval, so a faulty or hostile gateway cannot make it spin (CWE-400, CWE-835).
		interval := time.Duration(n.Cfg.HeartbeatIntervalS * float64(time.Second))
		if held && (got > 0 || time.Since(start) >= interval/2) {
			continue
		}
		if !n.sleep((interval - min(time.Since(start), interval)).Seconds()) {
			break
		}
	}
	if n.parent != nil {
		// An extra upstream session shares the main session's executor: the main session drains it once for all.
		return 0
	}
	n.drained.Store(n.drain())
	n.subWG.Wait()
	return 0
}

// Shutdown asks the node to stop: no further heartbeat, and the status server closes. Run then drains the jobs.
// Safe to call more than once and from a signal goroutine.
func (n *Node) Shutdown() {
	n.once.Do(func() {
		close(n.stop)
		for _, s := range n.subs {
			s.Shutdown()
		}
		if n.srv != nil {
			_ = n.srv.Close()
		}
		if n.Tools != nil {
			n.Tools.Close()
		}
	})
}

// drain is NODE-SPEC 11 shutdown steps 2-3: stop every job with "unavailable" and wait at most ShutdownGraceS for
// them to end. It reports whether no job is left running.
func (n *Node) drain() bool {
	n.Exec.Shutdown()
	idle := n.Exec.WaitIdle(time.Duration(shutdownGrace * float64(time.Second)))
	// A running pull stops at its next progress line and answers unavailable; give the model worker the same bound.
	if !n.waitModelIdle(time.Duration(shutdownGrace * float64(time.Second))) {
		fmt.Fprintln(os.Stderr, "shutdown: a model load is still running, abandoning it")
	}
	if !idle {
		fmt.Fprintf(os.Stderr, "shutdown: %d job(s) still waiting for Ollama, abandoning them\n", n.Exec.ActiveJobs())
	}
	return idle
}

// Drained reports whether the last shutdown ended every job within the grace period.
func (n *Node) Drained() bool { return n.drained.Load() }

// shutdownGrace is ShutdownGraceS; tests shorten it.
var shutdownGrace = ShutdownGraceS

func (n *Node) Status() map[string]any {
	names := []string{}
	for _, m := range n.loaded() {
		names = append(names, m.Name)
	}
	n.Exec.mu.Lock()
	cs := map[string]int{}
	for k, v := range n.Exec.Counters {
		cs[k] = v
	}
	n.Exec.mu.Unlock()
	ready, blocked, minutes := n.idle.snapshot()
	return map[string]any{"peer_id": n.Ident.PeerID, "mode": n.Cfg.Mode, "registered": n.Registered(), "version": Version, "hardware": n.HW,
		"loaded": names, "counters": cs, "active_jobs": n.Exec.ActiveJobs(),
		"gateway_key_exchange": n.gw.KeyExchange(),  // SHP-N3: a fixed word, "" before the first TLS connection
		"readings":             n.currentReadings(), // G3: live CPU, GPU, RAM, temperature and the limits (readings.go)
		// ADR-039 M4: each upstream's state for the desktop app's Upstreams list (loopback only, counts only).
		"upstream_mode": n.Cfg.UpstreamMode, "upstreams": n.upstreamStates(),
		// Operator view of the idle detector (loopback only): why the node is or is not idle right now.
		"self_training": map[string]any{"enabled": n.Cfg.SelfTraining.Enabled, "idle_ready": ready, "idle_blocked_by": blocked, "minutes_used_today": minutes}}
}

func (n *Node) startStatus() error {
	host, _, err := net.SplitHostPort(n.Cfg.StatusListen)
	if err != nil || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
		return errors.New("status_listen must be loopback") // SECURITY: CWE-668
	}
	ln, err := net.Listen("tcp", n.Cfg.StatusListen)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	wj := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { wj(w, map[string]any{"ok": true}) })
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) { wj(w, n.Status()) })
	// GET /activity?limit=N: the last commands, newest first (activity.go). SECURITY: loopback only (above), read-only,
	// metadata only, and limit is parsed as a bounded integer; anything else falls back to 100 (CWE-20, CWE-400).
	mux.HandleFunc("/activity", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			limit = 100
		}
		data, total := n.act.List(limit)
		wj(w, map[string]any{"object": "list", "data": data, "total": total})
	})
	// GET /changes and GET /changes?workspace=<copy id>&limit=N: the file history of the project copies
	// (file_history.go, NODE-SPEC 9.2). SECURITY: loopback only, read-only, metadata only; the id must match the
	// copy pattern before any file is opened (CWE-22) and limit is a bounded integer (CWE-20, CWE-400).
	mux.HandleFunc("/changes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if n.Workspaces == nil {
			wj(w, map[string]any{"object": "list", "data": []any{}})
			return
		}
		ws := r.URL.Query().Get("workspace")
		if ws == "" {
			wj(w, map[string]any{"object": "list", "data": histWorkspaces(n.Workspaces.rootPath)})
			return
		}
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			limit = histListDef
		}
		data, err := histList(n.Workspaces.rootPath, ws, limit)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			wj(w, map[string]any{"error": "invalid workspace id or unreadable history"})
			return
		}
		wj(w, map[string]any{"object": "list", "workspace": ws, "data": data})
	})
	n.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = n.srv.Serve(ln) }()
	return nil
}

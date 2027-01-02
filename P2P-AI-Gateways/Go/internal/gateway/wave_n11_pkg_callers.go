// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/wave_n11_pkg_callers.go
// Purpose: Opt-in, admin-gated diagnostic HTTP routes wiring real non-test
//          callers for 15 internal Go packages (Wave N11 / BUILD-GUIDE §2.A):
//            - Safety (6):     egressguard, replayfilter, secscan,
//                              shellsession, trustfilter, mtlspin
//            - Scheduling (4): fairsched, sjfqueue, cpuroute, wanplace
//            - Stage/Cap (5):  stagelease, stagegate, stageckpt,
//                              squaregate, peeradvcap
//
//          Routes (all default OFF unless NEXUS_ENABLE_DIAGNOSTICS_CALLERS=1|true|on):
//            - GET  /v1/admin/diagnostics/packages
//            - POST /v1/admin/diagnostics/safety
//            - POST /v1/admin/diagnostics/schedule
//            - POST /v1/admin/diagnostics/stage
//
// Security controls:
//   - CWE-306 / CWE-862 / NIST AC-3: mounted under /v1/admin/ so adminGuard
//     runs first (including ADMIN_ALLOW_CIDRS), AND re-verified with
//     g.auth(ip, r, true) before revealing whether the opt-in flag is enabled
//     (CWE-200).
//   - Opt-in / deny-by-default: returns 404 diagnostics_callers_off unless
//     NEXUS_ENABLE_DIAGNOSTICS_CALLERS is explicitly enabled.
//   - CWE-20 / CWE-400: decodeStrictJSON caps bodies at 64 KiB, rejects unknown
//     fields and trailing tokens, and every slice length is bounded.
//   - CWE-78 / CWE-88: shellsession is inspected non-spawning only (NewManager,
//     List, ReapIdle); secscan builds argv-only offline command plans locked to
//     net.none and never spawns a subprocess.
//   - CWE-295 / CWE-319: mtlspin verifies plaintext fallback and skip-verify
//     are unconditionally refused; no secrets or certificates are accepted over HTTP.
//   - Zero network sockets, zero filesystem writes, zero background goroutines (CCR-5).
// =============================================================================

package gateway

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/cpuroute"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/egressguard"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/fairsched"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/mtlspin"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/peeradvcap"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replayfilter"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/secscan"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/shellsession"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sjfqueue"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/squaregate"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/stageckpt"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/stagegate"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/stagelease"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/trustfilter"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/wanplace"
)

const (
	waveN11EnvFlag         = "NEXUS_ENABLE_DIAGNOSTICS_CALLERS"
	waveN11MaxSliceItems   = 64
	waveN11MaxPayloadBytes = 4096
)

var waveN11PackageCatalog = []Map{
	{"package": "egressguard", "group": "safety", "mode": "pure_policy"},
	{"package": "replayfilter", "group": "safety", "mode": "pure_policy"},
	{"package": "secscan", "group": "safety", "mode": "offline_argv_and_sarif"},
	{"package": "shellsession", "group": "safety", "mode": "non_spawning_manager_check"},
	{"package": "trustfilter", "group": "safety", "mode": "pure_policy"},
	{"package": "mtlspin", "group": "safety", "mode": "fail_closed_policy_check"},
	{"package": "fairsched", "group": "scheduling", "mode": "pure_drr_queue"},
	{"package": "sjfqueue", "group": "scheduling", "mode": "pure_sjf_anti_starvation"},
	{"package": "cpuroute", "group": "scheduling", "mode": "pure_admission_planner"},
	{"package": "wanplace", "group": "scheduling", "mode": "pure_link_evaluator"},
	{"package": "stagelease", "group": "stage", "mode": "in_memory_fenced_lease"},
	{"package": "stagegate", "group": "stage", "mode": "pure_precontact_gate"},
	{"package": "stageckpt", "group": "stage", "mode": "pure_checkpoint_verifier"},
	{"package": "squaregate", "group": "stage", "mode": "pure_4corner_evaluator"},
	{"package": "peeradvcap", "group": "stage", "mode": "pure_advert_and_umfs_validator"},
}

func diagCallersEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(waveN11EnvFlag))) {
	case "1", "true", "on":
		return true
	default:
		return false
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (g *Gateway) waveN11DiagnosticsRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/admin/diagnostics/packages",
		"/v1/admin/diagnostics/safety",
		"/v1/admin/diagnostics/schedule",
		"/v1/admin/diagnostics/stage":
	default:
		return false, nil
	}

	// SECURITY: authenticate as admin BEFORE revealing opt-in feature state (CWE-200, CWE-862).
	if _, e := g.auth(ip, r, true); e != nil {
		return true, e
	}
	if !diagCallersEnabled() {
		return true, newErr(404, "diagnostics callers are off on this gateway (NEXUS_ENABLE_DIAGNOSTICS_CALLERS)", "diagnostics_callers_off")
	}

	switch p {
	case "/v1/admin/diagnostics/packages":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, g.handleWaveN11Packages(w)
	case "/v1/admin/diagnostics/safety":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, g.handleWaveN11Safety(w, r)
	case "/v1/admin/diagnostics/schedule":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, g.handleWaveN11Schedule(w, r)
	default: // /v1/admin/diagnostics/stage
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		return true, g.handleWaveN11Stage(w, r)
	}
}

func (g *Gateway) handleWaveN11Packages(w http.ResponseWriter) *apiErr {
	now := time.Now().UTC()
	mgr := shellsession.NewManager(shellsession.Config{Now: func() time.Time { return now }})
	active := mgr.List("diag")
	reaped := mgr.ReapIdle(now)

	_, plaintextErr := mtlspin.BuildServerTLSConfig(mtlspin.Policy{AllowPlaintext: true})
	_, skipVerifyErr := mtlspin.BuildServerTLSConfig(mtlspin.Policy{SkipVerifyDebug: true})
	_, nilCertErr := mtlspin.CertPeerID(nil)

	return ok(w, Map{
		"ok":                    true,
		"default_enabled":       false,
		"env_flag":              waveN11EnvFlag,
		"enabled":               true,
		"package_count":         len(waveN11PackageCatalog),
		"packages":              waveN11PackageCatalog,
		"active_shell_sessions": len(active),
		"reaped_shell_sessions": reaped,
		"mtls_checks": Map{
			"plaintext_refused":   errors.Is(plaintextErr, mtlspin.ErrPlaintextForbidden),
			"skip_verify_refused": errors.Is(skipVerifyErr, mtlspin.ErrInvalidConfig),
			"empty_cert_refused":  errors.Is(nilCertErr, mtlspin.ErrCertRejected),
		},
	})
}

type waveN11SafetyRequest struct {
	IP           string   `json:"ip"`
	CIDR         string   `json:"cidr"`
	RequirePQ    bool     `json:"require_pq"`
	PQHybrid     bool     `json:"pq_hybrid"`
	PrincipalID  string   `json:"principal_id"`
	Role         string   `json:"role"`
	Action       string   `json:"action"`
	MFAVerified  bool     `json:"mfa_verified"`
	MFAMethod    string   `json:"mfa_method"`
	MFAAgeSecs   int      `json:"mfa_age_secs"`
	RunID        string   `json:"run_id"`
	Succeeded    bool     `json:"succeeded"`
	Consented    bool     `json:"consented"`
	Witnessed    bool     `json:"witnessed"`
	Stripped     bool     `json:"value_stripped"`
	ReplaySteps  []string `json:"replay_steps"`
	ScanTool     string   `json:"scan_tool"`
	ScanTarget   string   `json:"scan_target"`
	RequiredTier string   `json:"required_trust"`
	TrustPools   []struct {
		ID      string   `json:"id"`
		Members []string `json:"members"`
	} `json:"trust_pools"`
}

func (g *Gateway) handleWaveN11Safety(w http.ResponseWriter, r *http.Request) *apiErr {
	var req waveN11SafetyRequest
	if e := decodeStrictJSON(w, r, &req); e != nil {
		return e
	}
	if len(req.ReplaySteps) > waveN11MaxSliceItems || len(req.TrustPools) > waveN11MaxSliceItems {
		return newErr(400, "diagnostic input slice exceeds bound", "bad_request")
	}
	now := time.Now().UTC()

	// 1. egressguard: IP/CIDR SSRF check, PQ key exchange check, and MFA step-up authorization.
	ipAddr := req.IP
	if strings.TrimSpace(ipAddr) == "" {
		ipAddr = "169.254.169.254"
	}
	cidrStr := req.CIDR
	if strings.TrimSpace(cidrStr) == "" {
		cidrStr = "127.0.0.0/8"
	}
	curve := tls.X25519
	if req.PQHybrid {
		curve = tls.X25519MLKEM768
	}
	principalID := req.PrincipalID
	if strings.TrimSpace(principalID) == "" {
		principalID = "diag-admin"
	}
	role := req.Role
	if strings.TrimSpace(role) == "" {
		role = egressguard.RoleAdmin
	}
	action := req.Action
	if strings.TrimSpace(action) == "" {
		action = egressguard.ActionRead
	}
	mfaAge := time.Duration(req.MFAAgeSecs) * time.Second
	if req.MFAAgeSecs < 0 || req.MFAAgeSecs > 86400 {
		return newErr(400, "mfa_age_secs out of bounds", "bad_request")
	}
	ipDec := egressguard.ClassifyIP(ipAddr)
	cidrDec := egressguard.ClassifyCIDR(cidrStr)
	pqDec := egressguard.CheckPostQuantum(egressguard.HandshakeInfo{
		Version: tls.VersionTLS13,
		CurveID: curve,
	}, req.RequirePQ)
	stepDec, stepErr := egressguard.AuthorizeAction(
		egressguard.DefaultStepUpPolicy(),
		egressguard.Principal{
			ID:                 principalID,
			Role:               role,
			MFAVerified:        req.MFAVerified,
			MFAMethod:          req.MFAMethod,
			MFAAuthenticatedAt: now.Add(-mfaAge),
			MFAActionScope:     action,
		},
		action,
		now,
	)

	// 2. replayfilter: ENW-28 distillation trace admission gate.
	runID := req.RunID
	steps := req.ReplaySteps
	if strings.TrimSpace(runID) == "" {
		runID = "diag-run-1"
	}
	if len(steps) == 0 {
		steps = []string{"step:compile", "step:test"}
	}
	replayDec := replayfilter.Evaluate(replayfilter.ReplayRecord{
		RunID:         runID,
		Succeeded:     req.Succeeded,
		Consented:     req.Consented,
		Witnessed:     req.Witnessed,
		ValueStripped: req.Stripped,
		Steps:         steps,
	})

	// 3. secscan: bounded SARIF normalization and argv-only offline command plan (net.none).
	zeroDigest := strings.Repeat("0", 64)
	scanTool := req.ScanTool
	if strings.TrimSpace(scanTool) == "" {
		scanTool = "ruff"
	}
	scanTarget := req.ScanTarget
	if strings.TrimSpace(scanTarget) == "" {
		scanTarget = "src/app.py"
	}
	sarifReport, sarifErr := secscan.NormalizeFindings(
		secscan.Driver{Name: scanTool, Version: "1.0.0", OfflineOnly: true, RuleBundleSHA256: zeroDigest},
		[]secscan.Finding{{
			RuleID:   "DIAG-001",
			Category: secscan.CategorySAST,
			Severity: "low",
			Message:  "offline diagnostics check",
			FilePath: scanTarget,
			Line:     1,
			Column:   1,
		}},
		secscan.DefaultLimits(),
	)
	sarifBytes := 0
	sarifMarshalErr := ""
	if sarifErr == nil {
		if raw, mErr := secscan.MarshalReportBounded(sarifReport, secscan.DefaultMaxReportBytes); mErr == nil {
			sarifBytes = len(raw)
		} else {
			sarifMarshalErr = mErr.Error()
		}
	}
	cmdPlan, cmdErr := secscan.BuildOfflineCommand(secscan.CommandSpec{
		Tool:             scanTool,
		Version:          "1.0.0",
		RuleBundleSHA256: zeroDigest,
		NetworkMode:      secscan.NetworkModeNone,
		Targets:          []string{scanTarget},
	})

	// 4. shellsession: non-spawning manager lifecycle check only (never calls Start).
	mgr := shellsession.NewManager(shellsession.Config{Now: func() time.Time { return now }})
	sessList := mgr.List("diag")
	sessReaped := mgr.ReapIdle(now.Add(10 * time.Minute))

	// 5. trustfilter: fail-closed minimum-member trust pool filtering.
	reqTier := req.RequiredTier
	if strings.TrimSpace(reqTier) == "" {
		reqTier = "private"
	}
	parsedReqTier, tierErr := trustfilter.ParseLevel(reqTier)
	candidates := make([]trustfilter.Candidate, 0, len(req.TrustPools))
	if len(req.TrustPools) == 0 {
		candidates = []trustfilter.Candidate{
			{ID: "pool-private", Members: []trustfilter.Level{trustfilter.LevelPrivate}},
			{ID: "pool-mixed", Members: []trustfilter.Level{trustfilter.LevelPrivate, trustfilter.LevelPublic}},
		}
	} else {
		for _, pool := range req.TrustPools {
			if len(pool.Members) > waveN11MaxSliceItems {
				return newErr(400, "trust pool members exceed bound", "bad_request")
			}
			members := make([]trustfilter.Level, 0, len(pool.Members))
			for _, m := range pool.Members {
				lvl, err := trustfilter.ParseLevel(m)
				if err != nil {
					lvl = trustfilter.LevelUnknown
				}
				members = append(members, lvl)
			}
			candidates = append(candidates, trustfilter.Candidate{ID: pool.ID, Members: members})
		}
	}
	eligible := trustfilter.FilterEligible(parsedReqTier, candidates)
	eligibleIDs := make([]string, 0, len(eligible))
	for _, c := range eligible {
		eligibleIDs = append(eligibleIDs, c.ID)
	}
	firstPoolTrust := trustfilter.LevelUnknown
	if len(candidates) > 0 {
		firstPoolTrust = trustfilter.PoolTrust(candidates[0].Members)
	}

	// 6. mtlspin: verify plaintext fallback and skip-verify are unconditionally refused.
	_, plaintextErr := mtlspin.BuildServerTLSConfig(mtlspin.Policy{AllowPlaintext: true})
	_, skipVerifyErr := mtlspin.BuildServerTLSConfig(mtlspin.Policy{SkipVerifyDebug: true})
	_, nilCertErr := mtlspin.CertPeerID(nil)

	return ok(w, Map{
		"ok": true,
		"egressguard": Map{
			"ip":            ipDec,
			"cidr":          cidrDec,
			"post_quantum":  pqDec,
			"step_up":       stepDec,
			"step_up_error": errText(stepErr),
		},
		"replayfilter": replayDec,
		"secscan": Map{
			"sarif_ok":      sarifErr == nil && sarifMarshalErr == "",
			"sarif_bytes":   sarifBytes,
			"sarif_error":   errText(sarifErr) + sarifMarshalErr,
			"command_ok":    cmdErr == nil,
			"command_error": errText(cmdErr),
			"executable":    cmdPlan.Executable,
			"argv":          cmdPlan.Argv,
			"network_mode":  cmdPlan.NetworkMode,
			"offline_only":  cmdPlan.OfflineOnly,
		},
		"shellsession": Map{
			"spawning_allowed_on_diag": false,
			"listed":                   len(sessList),
			"reaped":                   sessReaped,
		},
		"trustfilter": Map{
			"tier_error":       errText(tierErr),
			"eligible_ids":     eligibleIDs,
			"first_pool_trust": int(firstPoolTrust),
		},
		"mtlspin": Map{
			"plaintext_refused":   errors.Is(plaintextErr, mtlspin.ErrPlaintextForbidden),
			"skip_verify_refused": errors.Is(skipVerifyErr, mtlspin.ErrInvalidConfig),
			"empty_cert_refused":  errors.Is(nilCertErr, mtlspin.ErrCertRejected),
		},
	})
}

type waveN11ScheduleRequest struct {
	FairItems []struct {
		ID          string `json:"id"`
		TenantID    string `json:"tenant_id"`
		Interactive bool   `json:"interactive"`
		Cost        int    `json:"cost"`
	} `json:"fair_items"`
	SJFJobs   []sjfqueue.Job              `json:"sjf_jobs"`
	MaxWaitMs int64                       `json:"max_wait_ms"`
	CPUNodes  []cpuroute.NodeCapabilities `json:"cpu_nodes"`
	CPUReq    *cpuroute.JobRequest        `json:"cpu_request"`
	WANLinks  []wanplace.LinkMetrics      `json:"wan_links"`
}

func (g *Gateway) handleWaveN11Schedule(w http.ResponseWriter, r *http.Request) *apiErr {
	var req waveN11ScheduleRequest
	if e := decodeStrictJSON(w, r, &req); e != nil {
		return e
	}
	if len(req.FairItems) > waveN11MaxSliceItems ||
		len(req.SJFJobs) > waveN11MaxSliceItems ||
		len(req.CPUNodes) > waveN11MaxSliceItems ||
		len(req.WANLinks) > waveN11MaxSliceItems {
		return newErr(400, "diagnostic input slice exceeds bound", "bad_request")
	}

	// 1. fairsched: interactive-first tenant-isolated DRR queue.
	fq := fairsched.NewQueue(fairsched.DefaultLimits())
	fairErrors := 0
	if len(req.FairItems) == 0 {
		_ = fq.Enqueue(fairsched.Item{ID: "bg-1", TenantID: "t-batch", Priority: fairsched.PriorityBackground, Cost: 50})
		_ = fq.Enqueue(fairsched.Item{ID: "fg-1", TenantID: "t-ui", Priority: fairsched.PriorityInteractive, Cost: 10})
	} else {
		for _, it := range req.FairItems {
			prio := fairsched.PriorityBackground
			if it.Interactive {
				prio = fairsched.PriorityInteractive
			}
			if err := fq.Enqueue(fairsched.Item{ID: it.ID, TenantID: it.TenantID, Priority: prio, Cost: it.Cost}); err != nil {
				fairErrors++
			}
		}
	}
	order := make([]string, 0, fq.Len())
	for {
		it, okItem := fq.Dequeue()
		if !okItem {
			break
		}
		order = append(order, it.ID)
	}

	// 2. sjfqueue: shortest-job-first with anti-starvation ceiling.
	sjfJobs := req.SJFJobs
	if len(sjfJobs) == 0 {
		sjfJobs = []sjfqueue.Job{
			{ID: "small-chat", EstimatedCost: 10, WaitedMs: 50},
			{ID: "long-batch", EstimatedCost: 500, WaitedMs: 5000},
		}
	}
	maxWaitMs := req.MaxWaitMs
	if maxWaitMs <= 0 {
		maxWaitMs = 3000
	}
	sjfIdx := sjfqueue.NextIndex(sjfJobs, maxWaitMs)
	sjfPicked := ""
	if sjfIdx >= 0 && sjfIdx < len(sjfJobs) {
		sjfPicked = sjfJobs[sjfIdx].ID
	}

	// 3. cpuroute: CCR-1 (>=1 core) and FLM-05 (>=1 GiB free RAM) admission planner.
	cpuPolicy := cpuroute.DefaultAdmissionPolicy()
	cpuPolicyErr := cpuroute.ValidatePolicy(cpuPolicy)
	cpuNodes := req.CPUNodes
	if len(cpuNodes) == 0 {
		cpuNodes = []cpuroute.NodeCapabilities{{
			NodeID:               "cpu-node-1",
			TotalCores:           8,
			BusyCores:            2,
			TotalRAMMiB:          16384,
			FreeRAMMiB:           8192,
			CPUUtilPercent:       25,
			ActiveJobs:           0,
			MaxConcurrent:        4,
			Healthy:              true,
			OllamaCPUReady:       true,
			NativeCPUReady:       true,
			NativeParityVerified: true,
			Models:               []string{"llama3.2:3b"},
		}}
	}
	cpuJob := cpuroute.JobRequest{
		Model:          "llama3.2:3b",
		RequiredCores:  2,
		RequiredRAMMiB: 2048,
		PreferredLane:  cpuroute.LaneNativeCPU,
		AllowFallback:  true,
	}
	if req.CPUReq != nil {
		cpuJob = *req.CPUReq
	}
	cpuDec, cpuErr := cpuroute.PlanAdmission(cpuPolicy, cpuNodes, cpuJob)

	// 4. wanplace: fail-closed link telemetry evaluator and ranker.
	wanLim := wanplace.DefaultLimits()
	wanLinks := req.WANLinks
	if len(wanLinks) == 0 {
		wanLinks = []wanplace.LinkMetrics{
			{PeerID: "peer-unmeasured", BandwidthMbps: 500, RTTMS: 5, JitterMS: 1, PacketLossPct: 0, Measured: false},
			{PeerID: "peer-fast-lan", BandwidthMbps: 200, RTTMS: 12, JitterMS: 2, PacketLossPct: 0, Measured: true},
		}
	}
	wanEval := make([]wanplace.Decision, 0, len(wanLinks))
	for _, l := range wanLinks {
		wanEval = append(wanEval, wanplace.Evaluate(l, wanLim))
	}
	wanRanked := wanplace.RankViable(wanLinks, wanLim)

	return ok(w, Map{
		"ok": true,
		"fairsched": Map{
			"dequeue_order": order,
			"enqueued_errs": fairErrors,
			"remaining":     fq.Len(),
		},
		"sjfqueue": Map{
			"selected_index": sjfIdx,
			"selected_id":    sjfPicked,
			"max_wait_ms":    maxWaitMs,
		},
		"cpuroute": Map{
			"policy_error": errText(cpuPolicyErr),
			"decision":     cpuDec,
			"error":        errText(cpuErr),
		},
		"wanplace": Map{
			"evaluations": wanEval,
			"viable":      wanRanked,
		},
	})
}

type waveN11StageRequest struct {
	StageKind     string                             `json:"stage_kind"`
	LicenceOK     bool                               `json:"licence_ok"`
	TrustOK       bool                               `json:"trust_ok"`
	CheckpointB64 string                             `json:"checkpoint_payload"`
	PrevEpoch     uint64                             `json:"prev_epoch"`
	NextEpoch     uint64                             `json:"next_epoch"`
	PrevSeq       uint64                             `json:"prev_seq"`
	NextSeq       uint64                             `json:"next_seq"`
	Thresholds    *squaregate.Thresholds             `json:"thresholds"`
	Sample        *squaregate.Sample                 `json:"sample"`
	Adverts       []peeradvcap.PeerCapabilityAdvert  `json:"adverts"`
	Workload      *peeradvcap.WorkloadRequirement    `json:"workload"`
	Receipt       *peeradvcap.UmfsLoopedModelReceipt `json:"umfs_receipt"`
}

func (g *Gateway) handleWaveN11Stage(w http.ResponseWriter, r *http.Request) *apiErr {
	var req waveN11StageRequest
	if e := decodeStrictJSON(w, r, &req); e != nil {
		return e
	}
	if len(req.CheckpointB64) > waveN11MaxPayloadBytes || len(req.Adverts) > waveN11MaxSliceItems {
		return newErr(400, "diagnostic input exceeds bound", "bad_request")
	}
	now := time.Now().UTC()

	// 1. stagelease: grant, verify, stale-epoch check, complete, cancel, and fail-peer recovery.
	lm := stagelease.New(stagelease.DefaultMaxRetries)
	lease, grantErr := lm.Grant("diag-tenant", "stage-0", "peer-a", time.Minute, now)
	verifyErr := lm.Verify("diag-tenant", "stage-0", "peer-a", lease.Epoch, lease.Nonce, now)
	staleErr := lm.Verify("diag-tenant", "stage-0", "peer-a", lease.Epoch+1, lease.Nonce, now)
	completed, completeErr := lm.Complete("diag-tenant", "stage-0", "peer-a", lease.Epoch, lease.Nonce, now)
	lease2, grant2Err := lm.Grant("diag-tenant", "stage-1", "peer-b", time.Minute, now)
	cancelled, cancelErr := lm.Cancel("diag-tenant", "stage-1")
	_, grant3Err := lm.Grant("diag-tenant", "stage-2", "peer-down", time.Minute, now)
	failedLeases := lm.FailPeer("peer-down")
	_ = lease2

	// 2. stagegate: zero-contact refusal check with local counter closure.
	stageKind := req.StageKind
	if strings.TrimSpace(stageKind) == "" {
		stageKind = "draft"
	}
	contactCalls := 0
	contacted, gateErr := stagegate.DispatchIfAllowed(
		stagegate.StagePolicy{
			StageKind: stageKind,
			LicenceOK: req.LicenceOK,
			TrustOK:   req.TrustOK,
		},
		func() error {
			contactCalls++
			return nil
		},
	)

	// 3. stageckpt: structural check, SHA-256 byte verification, and migration fencing.
	payload := []byte(req.CheckpointB64)
	if len(payload) == 0 {
		payload = []byte("diag-checkpoint-v1")
	}
	digest := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(digest[:])
	prevEpoch := req.PrevEpoch
	if prevEpoch == 0 {
		prevEpoch = 1
	}
	nextEpoch := req.NextEpoch
	if nextEpoch == 0 {
		nextEpoch = 2
	}
	prevCP := stageckpt.StageCheckpoint{
		SessionID:     "diag-sess",
		Epoch:         prevEpoch,
		Seq:           req.PrevSeq,
		StageIndex:    0,
		LayerStart:    0,
		LayerEnd:      8,
		TotalLayers:   16,
		PeerID:        "peer-a",
		SnapshotBytes: int64(len(payload)),
		SnapshotSHA:   shaHex,
	}
	nextCP := prevCP
	nextCP.Epoch = nextEpoch
	nextCP.Seq = req.NextSeq
	nextCP.PeerID = "peer-b"
	ckptValidateErr := stageckpt.Validate(prevCP)
	ckptVerifyErr := stageckpt.VerifyBytes(prevCP, payload)
	ckptMigrateErr := stageckpt.AuthorizeMigration(prevCP, nextCP)

	// 4. squaregate: 4-corner speed/accuracy/usage/hardware-floor admission check.
	th := squaregate.Thresholds{
		MaxLatencyMs:  500,
		MinAccuracy:   0.85,
		MaxUsageRatio: 0.80,
		MinVRAMMB:     4096,
		MinRAMMB:      8192,
	}
	if req.Thresholds != nil {
		th = *req.Thresholds
	}
	samp := squaregate.Sample{
		LatencyMs:  120,
		Accuracy:   0.92,
		UsageRatio: 0.45,
		VRAMMB:     8192,
		RAMMB:      16384,
	}
	if req.Sample != nil {
		samp = *req.Sample
	}
	thErr := squaregate.ValidateThresholds(th)
	sqDec, sqErr := squaregate.Evaluate(samp, th)

	// 5. peeradvcap: advert validation, UMFS looped receipt check (CWE-94), and k-pool selection.
	adverts := req.Adverts
	if len(adverts) == 0 {
		adverts = []peeradvcap.PeerCapabilityAdvert{
			{
				PeerID:            "peer-q8",
				SharedPrefixGQA:   true,
				LastKVOptIn:       false,
				LoopKPools:        []int{1, 4},
				MaxSafeKVQuant:    "Q8_0",
				UsesLossyKVHelper: false,
			},
			{
				PeerID:            "peer-q4-lossy",
				SharedPrefixGQA:   false,
				LastKVOptIn:       false,
				LoopKPools:        []int{1},
				MaxSafeKVQuant:    "Q4_0",
				UsesLossyKVHelper: true,
			},
		}
	}
	advertErr := peeradvcap.ValidatePeerAdvert(adverts[0])
	workload := peeradvcap.WorkloadRequirement{
		Workload:           peeradvcap.WorkloadExactQuoteRAG,
		RequestedLoopK:     4,
		RequireExactQuotes: true,
	}
	if req.Workload != nil {
		workload = *req.Workload
	}
	selectedPeers, selectErr := peeradvcap.SelectPeersForWorkload(adverts, workload)
	rcpt := peeradvcap.UmfsLoopedModelReceipt{
		UnrolledLoopPasses:             4,
		MakerRunBenchmarkOnly:          true,
		ConditionalFactualPrecisionBps: 9100,
		ClosedRuntimeLicense:           false,
		CustomPythonPluginRequired:     false,
		WeightsLicense:                 "Apache-2.0",
	}
	if req.Receipt != nil {
		rcpt = *req.Receipt
	}
	rcptReport, rcptErr := peeradvcap.ValidateUmfsLoopedReceipt(rcpt)

	return ok(w, Map{
		"ok": true,
		"stagelease": Map{
			"grant_error":     errText(grantErr),
			"verify_ok":       verifyErr == nil,
			"stale_rejected":  errors.Is(staleErr, stagelease.ErrStaleFence),
			"completed_state": completed.State,
			"complete_error":  errText(completeErr),
			"grant2_error":    errText(grant2Err),
			"cancelled_state": cancelled.State,
			"cancel_error":    errText(cancelErr),
			"grant3_error":    errText(grant3Err),
			"failed_count":    len(failedLeases),
		},
		"stagegate": Map{
			"contacted":     contacted,
			"contact_calls": contactCalls,
			"error":         errText(gateErr),
		},
		"stageckpt": Map{
			"validate_ok":     ckptValidateErr == nil,
			"verify_bytes_ok": ckptVerifyErr == nil,
			"migrate_ok":      ckptMigrateErr == nil,
			"migrate_error":   errText(ckptMigrateErr),
			"snapshot_sha256": shaHex,
		},
		"squaregate": Map{
			"thresholds_error": errText(thErr),
			"decision":         sqDec,
			"error":            errText(sqErr),
		},
		"peeradvcap": Map{
			"first_advert_error": errText(advertErr),
			"selected_peers":     selectedPeers,
			"select_error":       errText(selectErr),
			"umfs_receipt":       rcptReport,
			"umfs_error":         errText(rcptErr),
		},
	})
}

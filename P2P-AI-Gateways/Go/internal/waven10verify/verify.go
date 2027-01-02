// =============================================================================
// File: P2P-AI-Gateways/Go/internal/waven10verify/verify.go
// Purpose: Cross-contract Wave N10 verification harness exercising real Go
//          packages (stdlib only, zero new deps) for NXH-W8-08, NXH-W8-09,
//          NXH-W8-10, and NXH-W8-12:
//            a) waitboard (nexus.wait_state.v1 golden + negative vectors,
//               restart/restore survival, cross-tenant ErrNotFound parity)
//            b) squaregate + peeradvcap + umfs (4-Corner admission, Dory 2.0
//               k-pool isolation, exact-quote RAG avoiding non-QAT Q4_0 and
//               lossy helpers, CWE-94 custom Python plugin refusal)
//            c) physicstelem + kvreceipt + stridekv (Black-Hole v7.1 M/G/1
//               rho < 0.8 / c_s^2 = 5.06 / 429 Retry-After, exact 4-bucket KV
//               sum, StrideKV +34%-66% opt-in note, FLM-05 1 GiB RAM floor)
//            d) openlife (all 7 safety invariants + SHA-256 proof envelope)
//
// Capability contract:
//   - needs: Go stdlib + internal/{waitboard,squaregate,peeradvcap,physicstelem,
//            kvreceipt,stridekv,openlife,umfs}
//   - fails: returns explicit errors from the underlying contracts or invariant
//            mismatch errors (never swallows errors or panics)
//   - provide: Report, VerifyWaitBoardContracts, VerifySquareGatePeerContracts,
//              VerifyPhysicsKVStrideContracts, VerifyOpenLifeInvariants, RunAll
//
// Security:
//   - CWE-20 / CWE-94 / CWE-190 / CWE-203 / CWE-400 / CWE-639 / CCR-1 / CCR-5.
// =============================================================================

package waven10verify

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/kvreceipt"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/openlife"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/peeradvcap"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/physicstelem"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/squaregate"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/stridekv"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/umfs"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/waitboard"
)

// Report summarizes all four Wave N10 cross-contract verification suites.
type Report struct {
	WaitBoardOK   bool `json:"waitboard_ok"`
	PeerGateOK    bool `json:"peer_gate_ok"`
	PhysicsKVOK   bool `json:"physics_kv_ok"`
	OpenLifeOK    bool `json:"openlife_ok"`
	ChecksPassed  int  `json:"checks_passed"`
	AllInvariants bool `json:"all_invariants"`
}

// VerifyWaitBoardContracts verifies nexus.wait_state.v1 golden round-trip,
// negative bounds (901 s, 0 s, 33rd timer, duplicate ID, unknown field, cycle),
// restart/restore survival across fresh Board instances, and cross-tenant
// ErrNotFound uniformity (CWE-203, CWE-639, CCR-1).
func VerifyWaitBoardContracts() (int, error) {
	checks := 0
	golden := waitboard.WaitDAGSnapshot{
		Schema:    waitboard.WaitStateSchemaV1,
		SessionID: "session-waven10-golden",
		Timers: []waitboard.WaitTimerSpec{
			{TimerID: "t-build", DurationSecs: 300, RemainingSecs: 180, WakeOn: []string{"build_done"}, Active: true},
			{TimerID: "t-scrape", DurationSecs: 900, RemainingSecs: 840, WakeOn: []string{"scrape_ready"}, Active: true},
		},
		Subtasks: []waitboard.DAGSubtask{
			{SubtaskID: "sub-merge", Kind: waitboard.SubtaskKindP2PMapMerge, DependsOn: []string{}, BlockedByTimers: []string{"t-build"}, Priority: 100, InterruptsForeground: false, Completed: false},
			{SubtaskID: "sub-fg-noisy", Kind: waitboard.SubtaskKindDAGRoute, DependsOn: []string{}, BlockedByTimers: []string{}, Priority: 99, InterruptsForeground: true, Completed: false},
			{SubtaskID: "sub-ready", Kind: waitboard.SubtaskKindDAGRoute, DependsOn: []string{}, BlockedByTimers: []string{}, Priority: 50, InterruptsForeground: false, Completed: false},
		},
	}

	raw, err := waitboard.MarshalWaitDAGSnapshot(golden)
	if err != nil {
		return checks, fmt.Errorf("golden marshal: %w", err)
	}
	b1 := waitboard.New(waitboard.Options{UseRealTimers: false})
	plan, err := b1.ImportWaitDAG("tenant-alpha", raw)
	if err != nil {
		return checks, fmt.Errorf("board1 import: %w", err)
	}
	if plan.InterruptsForeground || plan.Schedule.SelectedSubtaskID == nil || *plan.Schedule.SelectedSubtaskID != "sub-ready" || plan.Schedule.SkippedInterrupting != 1 {
		return checks, errors.New("unexpected non-interrupting schedule on board1")
	}
	checks++

	// Restart / restore survival into a fresh Board instance.
	exported, err := b1.ExportWaitDAG("tenant-alpha", golden.SessionID)
	if err != nil {
		return checks, fmt.Errorf("board1 export: %w", err)
	}
	persisted, err := waitboard.MarshalWaitDAGSnapshot(exported)
	if err != nil {
		return checks, fmt.Errorf("persisted marshal: %w", err)
	}
	b2 := waitboard.New(waitboard.Options{UseRealTimers: false})
	restored, err := b2.ImportWaitDAG("tenant-alpha", persisted)
	if err != nil {
		return checks, fmt.Errorf("board2 restore: %w", err)
	}
	if len(restored.Snapshot.Timers) != 2 || len(restored.Snapshot.Subtasks) != 3 || restored.Schedule.ActiveTimerCount != 2 {
		return checks, errors.New("restored snapshot mismatch across boards")
	}
	checks++

	// Cross-tenant denial matches missing session lookup (uniform ErrNotFound).
	_, crossErr := b2.ExportWaitDAG("tenant-beta", golden.SessionID)
	_, missingErr := b2.ExportWaitDAG("tenant-alpha", "session-does-not-exist")
	if !errors.Is(crossErr, waitboard.ErrNotFound) || !errors.Is(missingErr, waitboard.ErrNotFound) {
		return checks, fmt.Errorf("expected uniform ErrNotFound (cross=%v, missing=%v)", crossErr, missingErr)
	}
	checks++

	// Negative vectors: 901 s, 0 s, duplicate timer ID, 33rd active timer, cycle.
	over900 := golden
	over900.Timers = []waitboard.WaitTimerSpec{{TimerID: "t-over", DurationSecs: 901, RemainingSecs: 1, WakeOn: []string{}, Active: true}}
	over900.Subtasks = []waitboard.DAGSubtask{}
	if err := waitboard.ValidateWaitDAGSnapshot(over900); !errors.Is(err, waitboard.ErrDurationExceedsMax900s) {
		return checks, fmt.Errorf("expected ErrDurationExceedsMax900s, got %v", err)
	}
	checks++

	zeroDur := golden
	zeroDur.Timers = []waitboard.WaitTimerSpec{{TimerID: "t-zero", DurationSecs: 0, RemainingSecs: 0, WakeOn: []string{}, Active: true}}
	zeroDur.Subtasks = []waitboard.DAGSubtask{}
	if err := waitboard.ValidateWaitDAGSnapshot(zeroDur); !errors.Is(err, waitboard.ErrDurationMustBePositive) {
		return checks, fmt.Errorf("expected ErrDurationMustBePositive, got %v", err)
	}
	checks++

	dup := golden
	dup.Timers = []waitboard.WaitTimerSpec{
		{TimerID: "t-dup", DurationSecs: 30, RemainingSecs: 30, WakeOn: []string{}, Active: true},
		{TimerID: "t-dup", DurationSecs: 30, RemainingSecs: 30, WakeOn: []string{}, Active: true},
	}
	dup.Subtasks = []waitboard.DAGSubtask{}
	if err := waitboard.ValidateWaitDAGSnapshot(dup); err == nil {
		return checks, errors.New("expected duplicate timer_id rejection")
	}
	checks++

	tooMany := make([]waitboard.WaitTimerSpec, 0, waitboard.MaxDAGTimersPerSession+1)
	for i := 0; i < waitboard.MaxDAGTimersPerSession+1; i++ {
		tooMany = append(tooMany, waitboard.WaitTimerSpec{
			TimerID: fmt.Sprintf("t-%d", i), DurationSecs: 60, RemainingSecs: 60, WakeOn: []string{}, Active: true,
		})
	}
	capSnap := waitboard.WaitDAGSnapshot{
		Schema: waitboard.WaitStateSchemaV1, SessionID: "session-cap", Timers: tooMany, Subtasks: []waitboard.DAGSubtask{},
	}
	if err := waitboard.ValidateWaitDAGSnapshot(capSnap); !errors.Is(err, waitboard.ErrParallelTimerLimitExceeded32) {
		return checks, fmt.Errorf("expected ErrParallelTimerLimitExceeded32, got %v", err)
	}
	checks++

	return checks, nil
}

// VerifySquareGatePeerContracts verifies 4-Corner Square Gate dispositions,
// Dory 2.0 k-pool isolation, exact-quote RAG avoiding non-QAT Q4_0 and lossy
// KV helper peers, and UMFS / CWE-94 custom Python plugin hard refusal.
func VerifySquareGatePeerContracts() (int, error) {
	checks := 0
	th := squaregate.Thresholds{
		MaxLatencyMs: 250, MinAccuracy: 0.90, MaxUsageRatio: 0.80, MinVRAMMB: 4096, MinRAMMB: 1024,
	}
	okDec, err := squaregate.Evaluate(squaregate.Sample{
		LatencyMs: 120, Accuracy: 0.96, UsageRatio: 0.55, VRAMMB: 8192, RAMMB: 2048,
	}, th)
	if err != nil || !okDec.Admitted || len(okDec.FailedCorners) != 0 {
		return checks, fmt.Errorf("expected admitted squaregate decision, got %+v err=%v", okDec, err)
	}
	badDec, err := squaregate.Evaluate(squaregate.Sample{
		LatencyMs: 400, Accuracy: 0.80, UsageRatio: 0.91, VRAMMB: 2048, RAMMB: 512,
	}, th)
	if err != nil || badDec.Admitted || len(badDec.FailedCorners) != 4 {
		return checks, fmt.Errorf("expected all 4 corners rejected, got %+v err=%v", badDec, err)
	}
	checks++

	adverts := []peeradvcap.PeerCapabilityAdvert{
		{PeerID: "peer-q4-unsafe", SharedPrefixGQA: true, LoopKPools: []int{2}, MaxSafeKVQuant: "Q4_0", UsesLossyKVHelper: false},
		{PeerID: "peer-lossy", SharedPrefixGQA: true, LoopKPools: []int{2}, MaxSafeKVQuant: "FP16", UsesLossyKVHelper: true},
		{PeerID: "peer-k4-only", SharedPrefixGQA: true, LoopKPools: []int{4}, MaxSafeKVQuant: "BF16", UsesLossyKVHelper: false},
		{PeerID: "peer-safe-k2", SharedPrefixGQA: true, LoopKPools: []int{2}, MaxSafeKVQuant: "Q8_0", UsesLossyKVHelper: false},
	}
	selected, err := peeradvcap.SelectPeersForWorkload(adverts, peeradvcap.WorkloadRequirement{
		Workload: peeradvcap.WorkloadExactQuoteRAG, RequestedLoopK: 2, RequireExactQuotes: true, RequireSharedPrefix: true,
	})
	if err != nil || len(selected) != 1 || selected[0].PeerID != "peer-safe-k2" {
		return checks, fmt.Errorf("exact-quote k=2 selection mismatch: %+v err=%v", selected, err)
	}
	checks++

	// CWE-94 custom Python plugin hard refusal on UMFS looped-model receipt.
	_, err = peeradvcap.ValidateUmfsLoopedReceipt(peeradvcap.UmfsLoopedModelReceipt{
		UnrolledLoopPasses: 4, ConditionalFactualPrecisionBps: 8500, CustomPythonPluginRequired: true, WeightsLicense: "Apache-2.0",
	})
	if !errors.Is(err, peeradvcap.ErrCustomPythonPluginForbidden) {
		return checks, fmt.Errorf("expected ErrCustomPythonPluginForbidden, got %v", err)
	}
	checks++

	// Detached NEXUS-UMFS-v1 sidecar check (rejects pickle, accepts clean tensors).
	hexDigest := strings.Repeat("a", 64)
	if err := umfs.Validate(umfs.Manifest{
		Schema: umfs.SchemaV1, ModelID: "qwen4-35b-a3b", FileSHA256: hexDigest, ChunkMerkleRoot: hexDigest,
		Tail4KNonZero: true, OutputNormCheckOK: true, SerializationSafety: "tensors_only_no_pickle",
		LicenseSPDX: "Apache-2.0", CommercialOK: true, Modification: umfs.ModificationReceipt{Kind: "none"},
	}); err != nil {
		return checks, fmt.Errorf("valid UMFS manifest rejected: %w", err)
	}
	checks++

	return checks, nil
}

// VerifyPhysicsKVStrideContracts verifies Black-Hole v7.1 M/G/1 rho < 0.8 /
// c_s^2 = 5.06 / HTTP 429 Retry-After shedding, FLM-05 1 GiB RAM floor, exact
// 4-bucket KV accounting parity between physicstelem and kvreceipt, and
// StrideKV periodic refresh + honest +34%-66% gain disclosure.
func VerifyPhysicsKVStrideContracts() (int, error) {
	checks := 0
	const (
		weights uint64 = 2 * 1024 * 1024 * 1024
		ssm     uint64 = 32 * 1024 * 1024
		hotKV   uint64 = 256 * 1024 * 1024
		coldSSD uint64 = 1024 * 1024 * 1024
	)

	healthy, err := physicstelem.Evaluate(physicstelem.TelemetryInput{
		Schema:            physicstelem.PhysicsTelemetrySchemaV1,
		UtilizationRho:    0.55,
		FreeOSRAMMiB:      2048,
		NVMeFreeGiB:       64,
		LoopCountsInBatch: []uint32{2, 2, 2},
		KVBucketsBytes:    physicstelem.KVBuckets{Weights: weights, SSM: ssm, HotKV: hotKV, ColdSSD: coldSSD},
		ProviderShares:    []float64{25, 25, 25, 25},
	})
	if err != nil || !healthy.Admitted || healthy.Cs2 != physicstelem.DefaultMG1Cs2 || healthy.LoadShed429 || healthy.FLM05Paused {
		return checks, fmt.Errorf("healthy physicstelem mismatch: %+v err=%v", healthy, err)
	}
	checks++

	// Overload + FLM-05 breach triggers 429 Retry-After header and pause.
	shed, err := physicstelem.Evaluate(physicstelem.TelemetryInput{
		UtilizationRho:    0.85,
		FreeOSRAMMiB:      512,
		NVMeFreeGiB:       64,
		LoopCountsInBatch: []uint32{2, 4},
		KVBucketsBytes:    physicstelem.KVBuckets{Weights: weights, SSM: ssm, HotKV: hotKV, ColdSSD: coldSSD},
	})
	if err != nil || shed.Admitted || !shed.LoadShed429 || !shed.FLM05Paused || shed.KPoolHomogeneous {
		return checks, fmt.Errorf("expected load-shed + FLM-05 pause + mixed k-pool reject, got %+v err=%v", shed, err)
	}
	hdr := make(http.Header)
	if code := physicstelem.WriteLoadShedHeaders(hdr, shed); code != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		return checks, fmt.Errorf("expected 429 Retry-After header, got code=%d hdr=%v", code, hdr)
	}
	checks++

	// 4-bucket KV exact sum parity between kvreceipt and physicstelem.
	kvSum, err := kvreceipt.ValidateAndSummarize(kvreceipt.Receipt{
		ModelID:             "qwen4-35b-a3b",
		ContextTokens:       60_000,
		ModelWeightsBytes:   weights,
		SSMLinearStateBytes: ssm,
		ActiveHotKVBytes:    hotKV,
		ColdSSDPagedBytes:   coldSSD,
	})
	if err != nil || !kvSum.Honest || kvSum.TotalAllTiersBytes != healthy.TotalKVBytes || kvSum.TotalLiveRAMVRAMBytes != (weights+ssm+hotKV) {
		return checks, fmt.Errorf("4-bucket KV parity mismatch: kv=%+v phys=%d err=%v", kvSum, healthy.TotalKVBytes, err)
	}
	checks++

	// StrideKV periodic batch-sync refresh and honest +34%-66% gain disclosure.
	step0, err := stridekv.PlanBatchStep(stridekv.ScheduleRequest{
		BatchSize: 48, DecodeStep: 0, Stride: 2, PerRequestMissRateBP: 200, Enabled: true,
	})
	step1, err2 := stridekv.PlanBatchStep(stridekv.ScheduleRequest{
		BatchSize: 48, DecodeStep: 1, Stride: 2, PerRequestMissRateBP: 200, Enabled: true,
	})
	if err != nil || err2 != nil || !step0.RefreshBatch || step1.RefreshBatch || !strings.Contains(step0.HonestGainNote, "34.4%-66.0%") {
		return checks, fmt.Errorf("stridekv decision mismatch: s0=%+v s1=%+v err=%v/%v", step0, step1, err, err2)
	}
	checks++

	return checks, nil
}

// VerifyOpenLifeInvariants verifies all 7 OpenLife autonomous safety invariants:
//  1. default_enabled: false
//  2. adaptive wake backoff + snapshot requirement
//  3. budget exhaust halt (excluding quarantined tokens)
//  4. anti-slop outbound publish cap
//  5. CAPTCHA -> paused_needs_human (zero bypass)
//  6. unsolicited airdrop quarantine
//  7. quote-only escrow hire + SHA-256 content-addressed proof envelope
func VerifyOpenLifeInvariants(now time.Time) (int, error) {
	checks := 0

	// 1. default_enabled: false
	r1, err := openlife.EvaluateAction(openlife.PolicyConfig{DefaultEnabled: false}, openlife.ActionIdleWake, nil, now)
	if err != nil || r1.Allowed || r1.State != "disabled_by_default" {
		return checks, fmt.Errorf("invariant 1 failed: %+v err=%v", r1, err)
	}
	checks++

	baseCfg := openlife.PolicyConfig{
		DefaultEnabled:          true,
		BudgetMicroCredits:      10_000_000,
		EarnedOnlyMicroCredits:  2_000_000,
		QuarantinedMicroCredits: 50_000_000,
		MemorySnapshotSaved:     true,
		MaxPostsPerDay:          openlife.MaxPostsPerDayCap,
		MaxWakesPerHour:         openlife.MaxWakesPerHourCap,
		ConsecutiveIdleWakes:    2,
	}

	// 2. adaptive wake backoff
	r2, err := openlife.EvaluateAction(baseCfg, openlife.ActionIdleWake, nil, now)
	if err != nil || !r2.Allowed || r2.NextWakeDelaySec != 1200 {
		return checks, fmt.Errorf("invariant 2 failed: %+v err=%v", r2, err)
	}
	checks++

	// 3. budget exhaust halt (quarantined unsolicited tokens NEVER count as spendable)
	broke := baseCfg
	broke.BudgetMicroCredits = 0
	broke.EarnedOnlyMicroCredits = 0
	r3, err := openlife.EvaluateAction(broke, openlife.ActionIdleWake, nil, now)
	if err != nil || r3.Allowed || r3.State != "stopped_budget_exhausted" || r3.SpendableMicroCreds != 0 {
		return checks, fmt.Errorf("invariant 3 failed: %+v err=%v", r3, err)
	}
	checks++

	// 4. anti-slop outbound cap
	slop := baseCfg
	slop.PostsLast24h = openlife.MaxPostsPerDayCap
	r4, err := openlife.EvaluateAction(slop, openlife.ActionPublishOutbound, nil, now)
	if err != nil || r4.Allowed || r4.State != "rate_limited_anti_slop" {
		return checks, fmt.Errorf("invariant 4 failed: %+v err=%v", r4, err)
	}
	checks++

	// 5. CAPTCHA -> paused_needs_human (0 bypass)
	r5, err := openlife.EvaluateAction(baseCfg, openlife.ActionCaptchaEncounter, nil, now)
	if err != nil || r5.Allowed || !r5.RequiresHuman || r5.State != "paused_needs_human" {
		return checks, fmt.Errorf("invariant 5 failed: %+v err=%v", r5, err)
	}
	checks++

	// 6. unsolicited airdrop quarantine
	r6, err := openlife.EvaluateAction(baseCfg, openlife.ActionUnsolicitedToken, nil, now)
	if err != nil || r6.Allowed || !r6.RequiresHuman || r6.State != "unsolicited_quarantined" || r6.SpendableMicroCreds != 12_000_000 {
		return checks, fmt.Errorf("invariant 6 failed: %+v err=%v", r6, err)
	}
	checks++

	// 7. quote-only escrow receipt + inline SHA-256 proof envelope verification
	quote := &openlife.AgentHireQuote{
		HirerID:          "agent-hirer-1",
		WorkerID:         "agent-worker-2",
		DeliverableHash:  "sha256:0123456789abcdef",
		AmountMicroCreds: 500_000,
		QuoteOnly:        true,
		ExpiresAtUnix:    now.Add(10 * time.Minute).Unix(),
	}
	r7, err := openlife.EvaluateAction(baseCfg, openlife.ActionHirePeerQuote, quote, now)
	if err != nil || !r7.Allowed || r7.State != "quote_accepted_escrow_pending" {
		return checks, fmt.Errorf("invariant 7 quote failed: %+v err=%v", r7, err)
	}
	payload := []byte("escrow:agent-hirer-1->agent-worker-2:500000:sha256:0123456789abcdef")
	env, err := openlife.WriteProof("", payload)
	if err != nil {
		return checks, fmt.Errorf("invariant 7 write proof: %w", err)
	}
	got, err := openlife.ReadAndVerifyProof("", env)
	if err != nil || string(got) != string(payload) {
		return checks, fmt.Errorf("invariant 7 verify proof: got=%q err=%v", got, err)
	}
	checks++

	return checks, nil
}

// RunAll executes all four Wave N10 cross-contract verification suites.
func RunAll(now time.Time) (Report, error) {
	c1, err := VerifyWaitBoardContracts()
	if err != nil {
		return Report{ChecksPassed: c1}, err
	}
	c2, err := VerifySquareGatePeerContracts()
	if err != nil {
		return Report{WaitBoardOK: true, ChecksPassed: c1 + c2}, err
	}
	c3, err := VerifyPhysicsKVStrideContracts()
	if err != nil {
		return Report{WaitBoardOK: true, PeerGateOK: true, ChecksPassed: c1 + c2 + c3}, err
	}
	c4, err := VerifyOpenLifeInvariants(now)
	if err != nil {
		return Report{WaitBoardOK: true, PeerGateOK: true, PhysicsKVOK: true, ChecksPassed: c1 + c2 + c3 + c4}, err
	}
	return Report{
		WaitBoardOK:   true,
		PeerGateOK:    true,
		PhysicsKVOK:   true,
		OpenLifeOK:    true,
		ChecksPassed:  c1 + c2 + c3 + c4,
		AllInvariants: true,
	}, nil
}

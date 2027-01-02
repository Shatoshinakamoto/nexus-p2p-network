package waven10verify

import (
	"errors"
	"net/http"
	"strings"
	"testing"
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

func TestRunAllWaveN10Contracts(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	rep, err := RunAll(now)
	if err != nil {
		t.Fatalf("RunAll failed: %v (report=%+v)", err, rep)
	}
	if !rep.AllInvariants || !rep.WaitBoardOK || !rep.PeerGateOK || !rep.PhysicsKVOK || !rep.OpenLifeOK {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.ChecksPassed != 22 {
		t.Fatalf("expected 22 cross-contract checks, got %d", rep.ChecksPassed)
	}
}

func TestWaitBoardNegativeVectorsAndCrossTenantDenial(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"unknown_field", `{"schema":"nexus.wait_state.v1","session_id":"s1","timers":[],"subtasks":[],"extra":1}`},
		{"trailing_json", `{"schema":"nexus.wait_state.v1","session_id":"s1","timers":[],"subtasks":[]}{}`},
		{"cycle", `{"schema":"nexus.wait_state.v1","session_id":"s1","timers":[],"subtasks":[{"subtask_id":"a","kind":"dag_route","depends_on":["b"],"blocked_by_timers":[],"priority":1,"interrupts_foreground":false,"completed":false},{"subtask_id":"b","kind":"dag_route","depends_on":["a"],"blocked_by_timers":[],"priority":1,"interrupts_foreground":false,"completed":false}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := waitboard.UnmarshalWaitDAGSnapshot([]byte(tc.raw)); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	b := waitboard.New(waitboard.Options{UseRealTimers: false})
	snap := waitboard.WaitDAGSnapshot{
		Schema:    waitboard.WaitStateSchemaV1,
		SessionID: "tenant-iso-check",
		Timers:    []waitboard.WaitTimerSpec{{TimerID: "t1", DurationSecs: 60, RemainingSecs: 60, WakeOn: []string{"ev"}, Active: true}},
		Subtasks:  []waitboard.DAGSubtask{},
	}
	raw, err := waitboard.MarshalWaitDAGSnapshot(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := b.ImportWaitDAG("owner-tenant", raw); err != nil {
		t.Fatalf("import: %v", err)
	}
	_, errCross := b.ExportWaitDAG("other-tenant", snap.SessionID)
	_, errMissing := b.ExportWaitDAG("owner-tenant", "missing-id")
	if !errors.Is(errCross, waitboard.ErrNotFound) || !errors.Is(errMissing, waitboard.ErrNotFound) {
		t.Fatalf("cross-tenant denial mismatch: cross=%v missing=%v", errCross, errMissing)
	}
}

func TestSquareGatePeerAdvCapAndUMFS(t *testing.T) {
	th := squaregate.Thresholds{MaxLatencyMs: 200, MinAccuracy: 0.9, MaxUsageRatio: 0.8, MinVRAMMB: 4096, MinRAMMB: 1024}
	dec, err := squaregate.Evaluate(squaregate.Sample{LatencyMs: 250, Accuracy: 0.95, UsageRatio: 0.5, VRAMMB: 8192, RAMMB: 2048}, th)
	if err != nil || dec.Admitted || len(dec.FailedCorners) != 1 || dec.FailedCorners[0] != squaregate.CornerSpeed {
		t.Fatalf("expected speed-only rejection, got %+v err=%v", dec, err)
	}

	adverts := []peeradvcap.PeerCapabilityAdvert{
		{PeerID: "peer-non-shared", SharedPrefixGQA: false, LoopKPools: []int{2}, MaxSafeKVQuant: "FP16"},
		{PeerID: "peer-shared", SharedPrefixGQA: true, LoopKPools: []int{2}, MaxSafeKVQuant: "FP16"},
	}
	got, err := peeradvcap.SelectPeersForWorkload(adverts, peeradvcap.WorkloadRequirement{
		Workload: peeradvcap.WorkloadMultiAgent, RequestedLoopK: 2,
	})
	if err != nil || len(got) != 2 || got[0].PeerID != "peer-shared" {
		t.Fatalf("expected SharedPrefixGQA peer ranked first, got %+v err=%v", got, err)
	}

	hexDigest := strings.Repeat("b", 64)
	if err := umfs.Validate(umfs.Manifest{
		Schema: umfs.SchemaV1, ModelID: "unsafe-pickle", FileSHA256: hexDigest, ChunkMerkleRoot: hexDigest,
		Tail4KNonZero: true, OutputNormCheckOK: true, SerializationSafety: "pickle",
		LicenseSPDX: "Apache-2.0", Modification: umfs.ModificationReceipt{Kind: "none"},
	}); err == nil {
		t.Fatalf("expected pickle serialization rejection (CWE-502)")
	}
}

func TestPhysicsKVReceiptAndStrideKVEdgeCases(t *testing.T) {
	if _, err := kvreceipt.ValidateAndSummarize(kvreceipt.Receipt{
		ModelID: "m1", ContextTokens: 1000, ModelWeightsBytes: 1024, ActiveHotKVBytes: 0, ColdSSDPagedBytes: 2048,
	}); err == nil {
		t.Fatalf("expected refusal when cold SSD > 0 and hot KV == 0")
	}

	eval, err := physicstelem.Evaluate(physicstelem.TelemetryInput{
		UtilizationRho: 1.05, FreeOSRAMMiB: 2048, NVMeFreeGiB: 64,
		KVBucketsBytes: physicstelem.KVBuckets{Weights: 1024, HotKV: 512},
	})
	if err != nil || !eval.Saturated || !eval.LoadShed429 || eval.QueueWaitFactor != nil {
		t.Fatalf("expected saturated nil queue wait factor, got %+v err=%v", eval, err)
	}
	hdr := make(http.Header)
	if code := physicstelem.WriteLoadShedHeaders(hdr, eval); code != http.StatusTooManyRequests || hdr.Get("Retry-After") != "60" {
		t.Fatalf("expected 429 Retry-After=60, got code=%d ra=%q", code, hdr.Get("Retry-After"))
	}

	off, err := stridekv.PlanBatchStep(stridekv.ScheduleRequest{BatchSize: 16, DecodeStep: 1, Stride: 2, Enabled: false})
	if err != nil || !off.RefreshBatch || off.Mode != "disabled_default_always_refresh" {
		t.Fatalf("expected disabled default always-refresh, got %+v err=%v", off, err)
	}
}

func TestOpenLifeEscrowRejectsAutoSettlementAndTamperedProof(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := openlife.PolicyConfig{
		DefaultEnabled: true, BudgetMicroCredits: 5_000_000, MemorySnapshotSaved: true,
		MaxPostsPerDay: 5, MaxWakesPerHour: 12,
	}
	q := &openlife.AgentHireQuote{
		HirerID: "hirer", WorkerID: "worker", DeliverableHash: "sha256:0123456789abcdef",
		AmountMicroCreds: 1000, QuoteOnly: false, ExpiresAtUnix: now.Add(time.Minute).Unix(),
	}
	res, err := openlife.EvaluateAction(cfg, openlife.ActionHirePeerQuote, q, now)
	if err != nil || res.Allowed || res.State != "blocked_auto_settlement" {
		t.Fatalf("expected auto-settlement block, got %+v err=%v", res, err)
	}

	env, err := openlife.WriteProof("", []byte("valid-escrow-receipt"))
	if err != nil {
		t.Fatalf("WriteProof: %v", err)
	}
	env.Inline[0] ^= 0xff
	if _, err := openlife.ReadAndVerifyProof("", env); err == nil {
		t.Fatalf("expected tampered proof digest rejection")
	}
}

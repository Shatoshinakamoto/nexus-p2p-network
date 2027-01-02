package peeradvcap

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestValidatePeerAdvert(t *testing.T) {
	valid := PeerCapabilityAdvert{
		PeerID:            "peer-alpha:1",
		SharedPrefixGQA:   true,
		LastKVOptIn:       true,
		LoopKPools:        []int{1, 2, 4},
		MaxSafeKVQuant:    "Q4_0_QAT",
		UsesLossyKVHelper: false,
	}
	if err := ValidatePeerAdvert(valid); err != nil {
		t.Fatalf("expected valid advert, got %v", err)
	}

	emptyPools := valid
	emptyPools.LoopKPools = nil
	if err := ValidatePeerAdvert(emptyPools); err != nil {
		t.Fatalf("expected empty loop_k_pools to be allowed, got %v", err)
	}

	for _, q := range []string{"FP32", "FP16", "BF16", "FP8", "Q8_0", "Q4_0_QAT", "Q4_0"} {
		a := valid
		a.MaxSafeKVQuant = q
		if err := ValidatePeerAdvert(a); err != nil {
			t.Errorf("quant %q should be valid, got %v", q, err)
		}
	}

	cases := []struct {
		name string
		edit func(*PeerCapabilityAdvert)
		want error
	}{
		{"empty_peer_id", func(a *PeerCapabilityAdvert) { a.PeerID = "" }, ErrInvalidPeerID},
		{"oversized_peer_id", func(a *PeerCapabilityAdvert) { a.PeerID = strings.Repeat("a", MaxPeerIDBytes+1) }, ErrInvalidPeerID},
		{"control_char_peer_id", func(a *PeerCapabilityAdvert) { a.PeerID = "peer\n1" }, ErrInvalidPeerID},
		{"space_in_peer_id", func(a *PeerCapabilityAdvert) { a.PeerID = "peer 1" }, ErrInvalidPeerID},
		{"empty_quant", func(a *PeerCapabilityAdvert) { a.MaxSafeKVQuant = "" }, ErrInvalidKVQuant},
		{"lowercase_quant", func(a *PeerCapabilityAdvert) { a.MaxSafeKVQuant = "q4_0" }, ErrInvalidKVQuant},
		{"padded_quant", func(a *PeerCapabilityAdvert) { a.MaxSafeKVQuant = " Q8_0 " }, ErrInvalidKVQuant},
		{"unknown_quant", func(a *PeerCapabilityAdvert) { a.MaxSafeKVQuant = "Q2_K" }, ErrInvalidKVQuant},
		{"loop_k_zero", func(a *PeerCapabilityAdvert) { a.LoopKPools = []int{0} }, ErrInvalidLoopKPool},
		{"loop_k_negative", func(a *PeerCapabilityAdvert) { a.LoopKPools = []int{-1} }, ErrInvalidLoopKPool},
		{"loop_k_above_max", func(a *PeerCapabilityAdvert) { a.LoopKPools = []int{MaxLoopK + 1} }, ErrInvalidLoopKPool},
		{"loop_k_too_many", func(a *PeerCapabilityAdvert) { a.LoopKPools = []int{1, 2, 3, 4, 5, 6, 7, 8, 9} }, ErrInvalidLoopKPool},
		{"loop_k_duplicate", func(a *PeerCapabilityAdvert) { a.LoopKPools = []int{1, 4, 1} }, ErrDuplicateLoopK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := valid
			tc.edit(&a)
			err := ValidatePeerAdvert(a)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got err=%v, want %v", err, tc.want)
			}
		})
	}
}

func TestValidateUmfsLoopedReceipt(t *testing.T) {
	base := UmfsLoopedModelReceipt{
		UnrolledLoopPasses:             4,
		MakerRunBenchmarkOnly:          false,
		ConditionalFactualPrecisionBps: 9420,
		ClosedRuntimeLicense:           false,
		CustomPythonPluginRequired:     false,
		WeightsLicense:                 "Apache-2.0",
	}

	report, err := ValidateUmfsLoopedReceipt(base)
	if err != nil {
		t.Fatalf("expected valid receipt, got %v", err)
	}
	if !report.Allowed || len(report.Warnings) != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Boundary precision values 0 and 10000 are valid.
	for _, bps := range []int{0, MaxBasisPoints} {
		r := base
		r.ConditionalFactualPrecisionBps = bps
		if _, err := ValidateUmfsLoopedReceipt(r); err != nil {
			t.Errorf("precision %d should be valid, got %v", bps, err)
		}
	}

	// Maker-run benchmark and closed runtime license are clearly flagged, not silently dropped.
	flagged := base
	flagged.MakerRunBenchmarkOnly = true
	flagged.ClosedRuntimeLicense = true
	report, err = ValidateUmfsLoopedReceipt(flagged)
	if err != nil {
		t.Fatalf("expected flagged receipt to validate with warnings, got %v", err)
	}
	if !report.Allowed || len(report.Warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %+v", report)
	}
	joined := strings.Join(report.Warnings, " | ")
	if !strings.Contains(joined, "maker_run_benchmark_only") || !strings.Contains(joined, "closed_runtime_license") {
		t.Fatalf("warnings missing expected flags: %q", joined)
	}

	// Hard rejections (including CWE-94 custom Python plugin refusal).
	cases := []struct {
		name string
		edit func(*UmfsLoopedModelReceipt)
		want error
	}{
		{"custom_python_plugin_cwe94", func(r *UmfsLoopedModelReceipt) { r.CustomPythonPluginRequired = true }, ErrCustomPythonPluginForbidden},
		{"passes_zero", func(r *UmfsLoopedModelReceipt) { r.UnrolledLoopPasses = 0 }, ErrInvalidUnrolledPasses},
		{"passes_negative", func(r *UmfsLoopedModelReceipt) { r.UnrolledLoopPasses = -2 }, ErrInvalidUnrolledPasses},
		{"passes_above_max", func(r *UmfsLoopedModelReceipt) { r.UnrolledLoopPasses = MaxUnrolledLoopPasses + 1 }, ErrInvalidUnrolledPasses},
		{"precision_negative", func(r *UmfsLoopedModelReceipt) { r.ConditionalFactualPrecisionBps = -1 }, ErrInvalidPrecisionBps},
		{"precision_above_10000", func(r *UmfsLoopedModelReceipt) { r.ConditionalFactualPrecisionBps = 10001 }, ErrInvalidPrecisionBps},
		{"empty_license", func(r *UmfsLoopedModelReceipt) { r.WeightsLicense = "" }, ErrInvalidWeightsLicense},
		{"whitespace_license", func(r *UmfsLoopedModelReceipt) { r.WeightsLicense = "   " }, ErrInvalidWeightsLicense},
		{"padded_license", func(r *UmfsLoopedModelReceipt) { r.WeightsLicense = " Apache-2.0" }, ErrInvalidWeightsLicense},
		{"control_char_license", func(r *UmfsLoopedModelReceipt) { r.WeightsLicense = "MIT\x1b[2J" }, ErrInvalidWeightsLicense},
		{"oversized_license", func(r *UmfsLoopedModelReceipt) { r.WeightsLicense = strings.Repeat("L", MaxLicenseBytes+1) }, ErrInvalidWeightsLicense},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.edit(&r)
			_, err := ValidateUmfsLoopedReceipt(r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got err=%v, want %v", err, tc.want)
			}
		})
	}
}

func TestSelectPeersForWorkload(t *testing.T) {
	adverts := []PeerCapabilityAdvert{
		{PeerID: "peer-q4-raw", SharedPrefixGQA: true, LoopKPools: []int{1, 4}, MaxSafeKVQuant: "Q4_0", UsesLossyKVHelper: false},
		{PeerID: "peer-lossy", SharedPrefixGQA: true, LoopKPools: []int{1, 4}, MaxSafeKVQuant: "FP16", UsesLossyKVHelper: true},
		{PeerID: "peer-k1-only", SharedPrefixGQA: false, LoopKPools: []int{1}, MaxSafeKVQuant: "Q8_0", UsesLossyKVHelper: false},
		{PeerID: "peer-k4-shared", SharedPrefixGQA: true, LastKVOptIn: true, LoopKPools: []int{4}, MaxSafeKVQuant: "Q4_0_QAT", UsesLossyKVHelper: false},
		{PeerID: "peer-k4-plain", SharedPrefixGQA: false, LoopKPools: []int{4}, MaxSafeKVQuant: "FP16", UsesLossyKVHelper: false},
		{PeerID: "peer-both-k", SharedPrefixGQA: false, LoopKPools: []int{1, 4}, MaxSafeKVQuant: "BF16", UsesLossyKVHelper: false},
	}

	// Exact-quote RAG rejects non-QAT Q4_0 and lossy KV helpers, and keeps homogeneous k=4 pool.
	got, err := SelectPeersForWorkload(adverts, WorkloadRequirement{
		Workload:       WorkloadExactQuoteRAG,
		RequestedLoopK: 4,
	})
	if err != nil {
		t.Fatalf("exact_quote_rag failed: %v", err)
	}
	wantIDs := []string{"peer-both-k", "peer-k4-plain", "peer-k4-shared"}
	assertPeerIDs(t, got, wantIDs)

	// RequireExactQuotes on general workload applies the same safety gate and isolates k=1.
	got, err = SelectPeersForWorkload(adverts, WorkloadRequirement{
		Workload:           WorkloadGeneral,
		RequestedLoopK:     1,
		RequireExactQuotes: true,
	})
	if err != nil {
		t.Fatalf("general exact quotes failed: %v", err)
	}
	assertPeerIDs(t, got, []string{"peer-both-k", "peer-k1-only"})

	// Multi-agent prefers SharedPrefixGQA peers before non-shared peers without mixing k=1 and k=4.
	got, err = SelectPeersForWorkload(adverts, WorkloadRequirement{
		Workload:       WorkloadMultiAgent,
		RequestedLoopK: 4,
	})
	if err != nil {
		t.Fatalf("multi_agent failed: %v", err)
	}
	assertPeerIDs(t, got, []string{"peer-k4-shared", "peer-lossy", "peer-q4-raw", "peer-both-k", "peer-k4-plain"})

	// RequireSharedPrefix hard-filters out non-GQA peers.
	got, err = SelectPeersForWorkload(adverts, WorkloadRequirement{
		Workload:            WorkloadMultiAgent,
		RequestedLoopK:      4,
		RequireExactQuotes:  true,
		RequireSharedPrefix: true,
	})
	if err != nil {
		t.Fatalf("multi_agent strict shared prefix failed: %v", err)
	}
	assertPeerIDs(t, got, []string{"peer-k4-shared"})

	// Defensive copy: mutating returned LoopKPools does not affect input adverts.
	got[0].LoopKPools[0] = 99
	if adverts[3].LoopKPools[0] != 4 {
		t.Fatalf("caller slice mutated: got %d, want 4", adverts[3].LoopKPools[0])
	}

	// No matching peers returns empty non-nil slice with nil error.
	got, err = SelectPeersForWorkload(adverts, WorkloadRequirement{
		Workload:       WorkloadGeneral,
		RequestedLoopK: 8,
	})
	if err != nil {
		t.Fatalf("unmatched k=8 failed: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("expected empty non-nil slice, got %#v", got)
	}
}

func TestSelectPeersForWorkloadErrors(t *testing.T) {
	valid := PeerCapabilityAdvert{PeerID: "peer-1", LoopKPools: []int{1}, MaxSafeKVQuant: "FP16"}

	if _, err := SelectPeersForWorkload([]PeerCapabilityAdvert{valid}, WorkloadRequirement{Workload: "unknown"}); !errors.Is(err, ErrInvalidWorkload) {
		t.Fatalf("expected ErrInvalidWorkload, got %v", err)
	}
	if _, err := SelectPeersForWorkload([]PeerCapabilityAdvert{valid}, WorkloadRequirement{Workload: WorkloadGeneral, RequestedLoopK: -1}); !errors.Is(err, ErrInvalidLoopKPool) {
		t.Fatalf("expected ErrInvalidLoopKPool for negative k, got %v", err)
	}
	if _, err := SelectPeersForWorkload([]PeerCapabilityAdvert{valid}, WorkloadRequirement{Workload: WorkloadGeneral, RequestedLoopK: MaxLoopK + 1}); !errors.Is(err, ErrInvalidLoopKPool) {
		t.Fatalf("expected ErrInvalidLoopKPool for oversized k, got %v", err)
	}
	if _, err := SelectPeersForWorkload([]PeerCapabilityAdvert{valid, valid}, WorkloadRequirement{Workload: WorkloadGeneral}); !errors.Is(err, ErrDuplicatePeerID) {
		t.Fatalf("expected ErrDuplicatePeerID, got %v", err)
	}

	bad := valid
	bad.PeerID = "bad\nid"
	if _, err := SelectPeersForWorkload([]PeerCapabilityAdvert{bad}, WorkloadRequirement{Workload: WorkloadGeneral}); !errors.Is(err, ErrInvalidPeerID) {
		t.Fatalf("expected ErrInvalidPeerID, got %v", err)
	}

	many := make([]PeerCapabilityAdvert, MaxCandidateAdverts+1)
	for i := range many {
		many[i] = PeerCapabilityAdvert{PeerID: fmt.Sprintf("peer-%d", i), MaxSafeKVQuant: "FP16"}
	}
	if _, err := SelectPeersForWorkload(many, WorkloadRequirement{Workload: WorkloadGeneral}); !errors.Is(err, ErrTooManyAdverts) {
		t.Fatalf("expected ErrTooManyAdverts, got %v", err)
	}
}

func assertPeerIDs(t *testing.T, got []PeerCapabilityAdvert, want []string) {
	t.Helper()
	gotIDs := make([]string, len(got))
	for i, a := range got {
		gotIDs[i] = a.PeerID
	}
	if len(gotIDs) != len(want) {
		t.Fatalf("got %v, want %v", gotIDs, want)
	}
	for i := range want {
		if gotIDs[i] != want[i] {
			t.Fatalf("index %d: got %v, want %v", i, gotIDs, want)
		}
	}
}

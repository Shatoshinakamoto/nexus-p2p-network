package registry

import "testing"

func TestAttestationStatusAndLimit(t *testing.T) {
	for _, tc := range []struct {
		in   map[string]any
		want string
	}{
		{nil, "self-reported"},
		{map[string]any{}, "self-reported"},
		{map[string]any{"attestation_status": "bogus"}, "self-reported"},
		{map[string]any{"attestation_status": "self-reported"}, "self-reported"},
		{map[string]any{"attestation_status": "tpm-attested"}, "tpm-attested"},
		{map[string]any{"attestation_status": "gpu-attested"}, "gpu-attested"},
	} {
		if got := AttestationStatusOf(tc.in); got != tc.want {
			t.Fatalf("AttestationStatusOf(%v)=%q, want %q", tc.in, got, tc.want)
		}
	}
	got, over := (ClaimedHardware{VRAMGB: 24, RAMGB: 64, CPUCores: 16, AttestationStatus: "self-reported"}).Limit(16, 64, 8)
	if !over || got.VRAMGB != 16 || got.RAMGB != 64 || got.CPUCores != 8 {
		t.Fatalf("Limit unexpected: %+v over=%v", got, over)
	}
	got, over = (ClaimedHardware{VRAMGB: 8, RAMGB: 32, CPUCores: 4}).Limit(16, 64, 8)
	if over || got.VRAMGB != 8 || got.RAMGB != 32 || got.CPUCores != 4 {
		t.Fatalf("Limit within bounds unexpected: %+v over=%v", got, over)
	}
}

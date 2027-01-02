package wanbench

import (
	"errors"
	"testing"
)

func TestValidateBlocksUnmeasuredWANClaim(t *testing.T) {
	localOnly := Report{
		Environment:    "loopback-lab",
		Limitations:    []string{"Same-host Docker bridge only; no real WAN jitter"},
		ClaimWANViable: true,
		Samples: []Sample{
			{CrossHost: false, RTTMicros: 500, TokensPerSecMi: 12000, BytesSent: 4096},
		},
	}
	if _, err := Validate(localOnly); !errors.Is(err, ErrUnmeasuredClaim) {
		t.Fatalf("expected ErrUnmeasuredClaim, got %v", err)
	}

	samples := make([]Sample, 5)
	for i := range samples {
		samples[i] = Sample{CrossHost: true, RTTMicros: 45_000, TokensPerSecMi: 3200, BytesSent: 65536}
	}
	okRep, err := Validate(Report{
		Environment:    "two-region-wan",
		Limitations:    []string{"Single model size tested"},
		ClaimWANViable: true,
		Samples:        samples,
	})
	if err != nil || okRep.CrossHostSamples != 5 || okRep.MinThroughputMilli != 3200 {
		t.Fatalf("unexpected validated report: %+v err=%v", okRep, err)
	}
}

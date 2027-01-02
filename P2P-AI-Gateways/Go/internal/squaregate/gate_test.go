package squaregate

import (
	"errors"
	"testing"
)

func TestValidateThresholds(t *testing.T) {
	valid := Thresholds{
		MaxLatencyMs:  250,
		MinAccuracy:   0.85,
		MaxUsageRatio: 0.90,
		MinVRAMMB:     4096,
		MinRAMMB:      8192,
	}
	if err := ValidateThresholds(valid); err != nil {
		t.Fatalf("expected valid thresholds, got %v", err)
	}

	bad := valid
	bad.MaxLatencyMs = 0
	if err := ValidateThresholds(bad); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("expected ErrInvalidThresholds for MaxLatencyMs=0, got %v", err)
	}

	bad = valid
	bad.MinAccuracy = 1.5
	if err := ValidateThresholds(bad); !errors.Is(err, ErrInvalidThresholds) {
		t.Fatalf("expected ErrInvalidThresholds for MinAccuracy=1.5, got %v", err)
	}
}

func TestEvaluateAllCorners(t *testing.T) {
	th := Thresholds{
		MaxLatencyMs:  200,
		MinAccuracy:   0.90,
		MaxUsageRatio: 0.80,
		MinVRAMMB:     8192,
		MinRAMMB:      16384,
	}

	pass := Sample{
		LatencyMs:  200,
		Accuracy:   0.90,
		UsageRatio: 0.80,
		VRAMMB:     8192,
		RAMMB:      16384,
	}
	dec, err := Evaluate(pass, th)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if !dec.Admitted || len(dec.FailedCorners) != 0 {
		t.Fatalf("expected admission on boundary values, got %+v", dec)
	}

	failAll := Sample{
		LatencyMs:  250,
		Accuracy:   0.70,
		UsageRatio: 0.95,
		VRAMMB:     4096,
		RAMMB:      8192,
	}
	dec, err = Evaluate(failAll, th)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if dec.Admitted || len(dec.FailedCorners) != 4 {
		t.Fatalf("expected 4 failed corners, got %+v", dec)
	}
}

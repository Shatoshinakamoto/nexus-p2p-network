package agent

import (
	"errors"
	"testing"
)

func TestEvaluateAntiGoodhartGate(t *testing.T) {
	// Classic Anthropic example: 98% synthetic tests vs 6.5% real traffic parity.
	bad, err := EvaluateAntiGoodhartGate(AntiGoodhartRequest{
		SyntheticPassBPS:    9800,
		ShadowParityBPS:     650,
		ShadowSamples:       100,
		IndependentReviewOK: true,
	})
	if err != nil || bad.Approved || len(bad.Reasons) < 2 {
		t.Fatalf("expected Goodhart divergence refusal, got err=%v dec=%+v", err, bad)
	}

	ok, err := EvaluateAntiGoodhartGate(AntiGoodhartRequest{
		SyntheticPassBPS:    9900,
		ShadowParityBPS:     9850,
		ShadowSamples:       50,
		IndependentReviewOK: true,
	})
	if err != nil || !ok.Approved || len(ok.Reasons) != 0 {
		t.Fatalf("expected approved parity, got err=%v dec=%+v", err, ok)
	}

	if _, err := EvaluateAntiGoodhartGate(AntiGoodhartRequest{SyntheticPassBPS: 12000}); !errors.Is(err, ErrInvalidParityInput) {
		t.Fatalf("expected ErrInvalidParityInput, got %v", err)
	}
}

package benchmeta

import "testing"

func TestComputeUniversalScoreUAndDistillGate(t *testing.T) {
	uFull, err := ComputeUniversalScoreU(MicroScale, MicroScale)
	if err != nil || uFull != 1000 {
		t.Fatalf("expected 1000, got %d (%v)", uFull, err)
	}
	uMix, err := ComputeUniversalScoreU(900_000, 500_000)
	if err != nil || uMix < 775 || uMix > 780 {
		t.Fatalf("expected ~777, got %d (%v)", uMix, err)
	}

	uncal, err := EvaluateDistillSample(DistillGateRequest{
		RubricID:       "code-patch-security-v2",
		RawScore:       10,
		CalItems:       50,
		JudgeMAEMicro:  100_000,
		AgreementMicro: 300_000,
	})
	if err != nil || uncal.Accepted || uncal.WJudgeMicro != 0 {
		t.Fatalf("expected uncalibrated refusal, got %+v (%v)", uncal, err)
	}

	noBanner, err := EvaluateDistillSample(DistillGateRequest{
		RubricID:       "spatial-cad-blueprint-v2",
		RawScore:       9,
		HasDraftBanner: false,
		CalItems:       50,
		JudgeMAEMicro:  100_000,
		AgreementMicro: 850_000,
	})
	if err != nil || noBanner.Accepted || noBanner.EffectiveScore != 3 {
		t.Fatalf("expected cap at 3, got %+v (%v)", noBanner, err)
	}

	okDec, err := EvaluateDistillSample(DistillGateRequest{
		RubricID:       "spatial-cad-blueprint-v2",
		RawScore:       9,
		HasDraftBanner: true,
		CalItems:       50,
		JudgeMAEMicro:  100_000,
		AgreementMicro: 850_000,
	})
	if err != nil || !okDec.Accepted || okDec.WJudgeMicro <= 0 {
		t.Fatalf("expected accept, got %+v (%v)", okDec, err)
	}
}

package benchmeta

import (
	"errors"
	"strings"
	"testing"
)

func TestAliasWarnings(t *testing.T) {
	if !strings.Contains(AliasWarning("mea"), "MAE") {
		t.Fatal("expected MEA warning to reference MAE")
	}
	if !strings.Contains(AliasWarning("MRA"), "retrieval_mrr") {
		t.Fatal("expected MRA warning to mention retrieval_mrr")
	}
	if AliasWarning("MRR") != "" {
		t.Fatal("expected no warning for canonical MRR")
	}
}

func TestComputeJudgeWeight(t *testing.T) {
	cases := []struct {
		name    string
		in      CalibrationInput
		want    int64
		wantErr bool
	}{
		{"perfect", CalibrationInput{Items: 20, MAEMicro: 0, AgreementMicro: 900_000}, 1_000_000, false},
		{"half-threshold", CalibrationInput{Items: 10, MAEMicro: 75_000, AgreementMicro: 700_000}, 500_000, false},
		{"at-threshold", CalibrationInput{Items: 10, MAEMicro: 150_000, AgreementMicro: 600_000}, 0, false},
		{"over-mae-refused", CalibrationInput{Items: 50, MAEMicro: 150_001, AgreementMicro: 950_000}, 0, false},
		{"too-few-items", CalibrationInput{Items: 9, MAEMicro: 0, AgreementMicro: 990_000}, 0, false},
		{"low-agreement", CalibrationInput{Items: 25, MAEMicro: 20_000, AgreementMicro: 599_999}, 0, false},
		{"negative-error", CalibrationInput{Items: 10, MAEMicro: -1, AgreementMicro: 700_000}, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ComputeJudgeWeight(tc.in)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidMetric) {
					t.Fatalf("expected ErrInvalidMetric, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

func TestBuildDisplayBadgesKeepRolesSeparate(t *testing.T) {
	badges, err := BuildDisplayBadges(ScoreSummary{
		TaskScoreMicro:        812_000,
		HasTaskScore:          true,
		JudgeMAEMicro:         60_000,
		HasJudgeMAE:           true,
		JudgeWeightMicro:      600_000,
		AgreementMicro:        840_000,
		HasAgreement:          true,
		MultiRaterSampleCount: 18,
		RetrievalMRRMicro:     735_000,
		HasRetrievalMRR:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(badges) != 4 {
		t.Fatalf("expected 4 distinct badges, got %d: %+v", len(badges), badges)
	}
	if badges[0].Role != "candidate" || badges[0].ValueText != "0.812" {
		t.Fatalf("candidate task score badge mutated: %+v", badges[0])
	}
	for _, b := range badges[1:] {
		if b.Role == "candidate" {
			t.Fatalf("meta/retrieval badge mislabeled as candidate: %+v", b)
		}
	}
	if _, err := BuildDisplayBadges(ScoreSummary{TaskScoreMicro: 1_000_001, HasTaskScore: true}); !errors.Is(err, ErrInvalidMetric) {
		t.Fatalf("expected ErrInvalidMetric for >1.0 score, got %v", err)
	}
}

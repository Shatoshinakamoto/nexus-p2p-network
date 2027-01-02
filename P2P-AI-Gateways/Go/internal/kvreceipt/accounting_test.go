package kvreceipt

import "testing"

func TestValidateAndSummarizeHonest(t *testing.T) {
	if _, err := ValidateAndSummarize(Receipt{ModelID: "qwen", ContextTokens: 1024, ColdSSDPagedBytes: 100}); err == nil {
		t.Fatal("expected zero-weights refusal")
	}
	if _, err := ValidateAndSummarize(Receipt{ModelID: "qwen", ContextTokens: 1024, ModelWeightsBytes: 1000, ColdSSDPagedBytes: 100}); err == nil {
		t.Fatal("expected missing active_hot_kv_bytes refusal (HKV/issues/1)")
	}
	s, err := ValidateAndSummarize(Receipt{
		ModelID:             "qwen4-35b-a3b",
		ContextTokens:       1_048_576,
		ModelWeightsBytes:   20_000_000_000,
		SSMLinearStateBytes: 1_500_000_000,
		ActiveHotKVBytes:    54_347_000,
		ColdSSDPagedBytes:   11_000_000_000,
	})
	if err != nil || !s.Honest || s.TotalLiveRAMVRAMBytes != 21_554_347_000 || s.TotalAllTiersBytes != 32_554_347_000 {
		t.Fatalf("unexpected summary %+v err=%v", s, err)
	}
}

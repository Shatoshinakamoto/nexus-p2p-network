package api

import (
	"encoding/json"
	"testing"
)

func TestAPIKeyAndUsageJSON(t *testing.T) {
	capTokens := int64(500)
	k := APIKey{ID: "k1", Name: "dev", Role: "user", Hash: "abc", MonthlyCap: &capTokens, MinTrust: "trusted"}
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatalf("marshal APIKey: %v", err)
	}
	var got APIKey
	if err := json.Unmarshal(b, &got); err != nil || got.ID != "k1" || got.MonthlyCap == nil || *got.MonthlyCap != 500 {
		t.Fatalf("round-trip APIKey failed: err=%v got=%+v", err, got)
	}
	u := Usage{Prompt: 10, Compl: 20, Requests: 3}
	ub, _ := json.Marshal(u)
	var ugot Usage
	if err := json.Unmarshal(ub, &ugot); err != nil || ugot != u {
		t.Fatalf("round-trip Usage failed: err=%v got=%+v", err, ugot)
	}
}

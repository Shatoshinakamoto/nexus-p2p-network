package gateway

import (
	"encoding/json"
	"os"
	"testing"
)

type providerCapacityVectorFile struct {
	Schema        string                `json:"schema"`
	NowUnix       int64                 `json:"now_unix"`
	ValidOffer    json.RawMessage       `json:"valid_offer"`
	ExpectedReach ProviderReachDecision `json:"expected_reach"`
	RejectedURLs  []string              `json:"rejected_urls"`
}

func TestProviderCapacitySharedVectorParity(t *testing.T) {
	raw, err := os.ReadFile("testdata/provider-capacity-vector.json")
	if err != nil {
		t.Fatalf("read shared vector: %v", err)
	}
	var vec providerCapacityVectorFile
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("parse shared vector: %v", err)
	}
	offer, err := ParseProviderCapacityOfferJSON(vec.ValidOffer, vec.NowUnix)
	if err != nil {
		t.Fatalf("shared valid_offer refused by Go parser: %v", err)
	}
	dec, ok := ChooseReachabilityPath(offer.Reachability)
	if !ok || dec != vec.ExpectedReach {
		t.Fatalf("reach mismatch: got %+v ok=%v want %+v", dec, ok, vec.ExpectedReach)
	}
	for _, bad := range vec.RejectedURLs {
		cand := offer
		cand.Reachability = ProviderReachability{RelayURLs: []string{bad}}
		if err := ValidateAndNormalizeProviderCapacityOffer(&cand, vec.NowUnix); err == nil {
			t.Fatalf("expected Go validator to reject shared bad URL %q", bad)
		}
	}
}

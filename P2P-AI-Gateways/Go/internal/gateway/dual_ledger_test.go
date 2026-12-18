package gateway

import "testing"

func TestSupportedCryptoChainsHasAtLeast12(t *testing.T) {
	if len(supportedCryptoChains) < 12 {
		t.Fatalf("expected >= 12 chains, got %d", len(supportedCryptoChains))
	}
	if !isSupportedChain("kite_l1") || !isSupportedChain("base") {
		t.Fatalf("expected kite_l1 and base to be supported")
	}
	if isSupportedChain("unknown_chain") {
		t.Fatalf("unexpectedly accepted unknown_chain")
	}
}

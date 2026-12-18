package gateway

import "testing"

func TestSupportedCryptoChainsAndExchanges(t *testing.T) {
	if len(supportedCryptoChains) < 12 {
		t.Fatalf("expected >= 12 chains, got %d", len(supportedCryptoChains))
	}
	if len(publicCryptoExchanges) != 12 {
		t.Fatalf("expected 12 public exchanges, got %d", len(publicCryptoExchanges))
	}
	if !isSupportedChain("kite_l1") || !isSupportedChain("base") {
		t.Fatalf("expected kite_l1 and base to be supported")
	}
	if !isSupportedExchange("coinbase") || !isSupportedExchange("kraken") {
		t.Fatalf("expected coinbase and kraken to be supported")
	}
	if isSupportedChain("unknown_chain") || isSupportedExchange("unknown_exchange") {
		t.Fatalf("unexpectedly accepted unknown chain or exchange")
	}
}

func TestPaymentMatchingFreeWithoutWalletAndAutoPay(t *testing.T) {
	consumer := PaymentPreferences{
		WalletConnected:   false,
		AllowFreeNoWallet: true,
		AcceptedTypes:     []string{"free", "crypto_wallet"},
		AcceptedChains:    []string{"base"},
	}
	provider := PaymentPreferences{
		WalletConnected:   true,
		AcceptedTypes:     []string{"free", "crypto_wallet"},
		AcceptedChains:    []string{"base"},
	}
	res := matchPaymentPreferences(consumer, provider)
	if !res.Compatible || res.SelectedType != "free" {
		t.Fatalf("expected free tier match without wallet, got %+v", res)
	}

	autoConsumer := PaymentPreferences{
		WalletConnected:   true,
		AutoPayEnabled:    true,
		SettleAfterEnd:    true,
		AcceptedTypes:     []string{"auto_pay_session_batch"},
		AcceptedExchanges: []string{"coinbase"},
	}
	autoProvider := PaymentPreferences{
		WalletConnected:   true,
		AcceptedTypes:     []string{"auto_pay_session_batch"},
		AcceptedExchanges: []string{"coinbase", "kraken"},
	}
	res2 := matchPaymentPreferences(autoConsumer, autoProvider)
	if !res2.Compatible || res2.SelectedExchange != "coinbase" {
		t.Fatalf("expected auto_pay_session_batch match on coinbase, got %+v", res2)
	}
}

func TestProviderRateCardAndConsumerFilter(t *testing.T) {
	block := ProviderRateCard{
		Strategy:               "per_token_block",
		TokenBlockSize:         1000,
		InputPerBlockMicroUSD:  500,
		OutputPerBlockMicroUSD: 1000,
	}
	if got := block.ComputeChargeMicroUSD(1500, 500, 0, 0); got != 2000 {
		t.Fatalf("expected 2000 micro_usd, got %d", got)
	}
	toolOnly := ProviderRateCard{
		Strategy:            "per_tool_call",
		PerToolCallMicroUSD: 250,
	}
	if got := toolOnly.ComputeChargeMicroUSD(0, 0, 4, 0); got != 1000 {
		t.Fatalf("expected 1000 micro_usd for 4 tool calls, got %d", got)
	}
	maxTool := uint64(300)
	filter := &ConsumerRateFilter{
		AllowedStrategies:      []string{"free", "per_tool_call"},
		MaxPerToolCallMicroUSD: &maxTool,
	}
	if !matchesRateFilter(filter, &toolOnly) {
		t.Fatalf("expected toolOnly to match filter")
	}
	if matchesRateFilter(filter, &block) {
		t.Fatalf("expected block card to be rejected by filter")
	}
}

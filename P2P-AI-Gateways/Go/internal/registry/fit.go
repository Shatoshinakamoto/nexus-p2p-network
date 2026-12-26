package registry

// fit.go -- fit-card value types and strict parser (moved from package gateway fit_routing.go by ADR-051 R-3,
// PRC-F-28a, 2026-12-25; no behaviour change; package gateway keeps forwarders).
//
// Security controls: bounded closed schema (at most 64 models, strict key allow-list, finite positive rate caps);
// a single malformed entry drops the entire card (fail closed, CWE-20, CWE-400).
// Dependencies: standard library only.

const (
	FitMaxModels   = 64
	FitMinSamples  = 3
	FitDiscountAt  = 0.8
	FitDefaultOut  = 256
	FitMaxDecode   = 1e5
	FitMaxPrefill  = 1e7
	FitMaxObserved = 1024
)

// FitClaim is one model's claimed rates from a node's fit card.
type FitClaim struct {
	DecodeTPS  float64
	PrefillTPS float64
	SignedBy   string
	ModelMatch string
}

// FitCard is a parsed fit card mapping model name to claim.
type FitCard struct {
	Models map[string]FitClaim
}

// FitObs is the gateway's own measurement of one (node, model) pair.
type FitObs struct {
	DecodeTPS float64
	Samples   int
}

// ParseFitCard reads caps["fit_card"]. Returns nil on any malformed input (fail closed).
func ParseFitCard(v any) *FitCard {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	list, ok := m["models"].([]any)
	if !ok || len(list) == 0 || len(list) > FitMaxModels {
		return nil
	}
	c := &FitCard{Models: map[string]FitClaim{}}
	for _, x := range list {
		e, ok := x.(map[string]any)
		if !ok {
			return nil
		}
		name, _ := e["model"].(string)
		dec, okD := e["decode_tps"].(float64)
		pre, hasP := e["prefill_tps"].(float64)
		if name == "" || len(name) > 200 || !okD || !(dec > 0 && dec <= FitMaxDecode) ||
			(hasP && !(pre > 0 && pre <= FitMaxPrefill)) {
			return nil
		}
		for k := range e {
			if k != "model" && k != "decode_tps" && k != "prefill_tps" {
				return nil
			}
		}
		c.Models[name] = FitClaim{DecodeTPS: dec, PrefillTPS: pre}
	}
	return c
}

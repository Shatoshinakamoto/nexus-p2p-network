package registry

import "testing"

func TestEngineLanesAndFitCardLeaves(t *testing.T) {
	lanes := ParseEngineLanes([]any{
		map[string]any{"kind": "nexus-proxy", "slots": float64(2), "features": []any{"toolcards", "BAD!!"}},
		map[string]any{"kind": "bogus"},
		map[string]any{"kind": "nexus-proxy"}, // duplicate dropped
	})
	if len(lanes) != 2 || lanes[0].Kind != LaneNexusProxy || lanes[0].FrontOf != LaneOllama || lanes[1].Kind != LaneOllama {
		t.Fatalf("unexpected lanes: %+v", lanes)
	}
	if len(lanes[0].Features) != 1 || lanes[0].Features[0] != "toolcards" {
		t.Fatalf("unexpected features: %+v", lanes[0].Features)
	}
	if kinds := LaneKinds(lanes); len(kinds) != 2 || kinds[0] != LaneNexusProxy {
		t.Fatalf("unexpected kinds: %v", kinds)
	}

	card := ParseFitCard(map[string]any{
		"models": []any{
			map[string]any{"model": "qwen2.5:7b", "decode_tps": float64(42), "prefill_tps": float64(900)},
		},
	})
	if card == nil || card.Models["qwen2.5:7b"].DecodeTPS != 42 {
		t.Fatalf("valid fit card rejected: %+v", card)
	}
	if ParseFitCard(map[string]any{"models": []any{map[string]any{"model": "m", "decode_tps": float64(1), "extra": 1}}}) != nil {
		t.Fatalf("unknown fit card key must fail closed")
	}
}

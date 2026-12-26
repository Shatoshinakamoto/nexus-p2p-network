package registry

import "testing"

func TestNodeSchedCloneAndLookup(t *testing.T) {
	orig := NodeSched{
		Residents: []*Resident{
			{Name: "llama3:latest", GB: 4.5, Refs: 1, UnloadingUntil: 0},
			{Name: "old:7b", GB: 5.0, Refs: 0, UnloadingUntil: 200},
		},
		LaneInflight: map[string]int{"ollama": 1},
		TPS:          42.5,
	}

	if got := orig.FindResident("llama3", 100); got == nil || got.Name != "llama3:latest" {
		t.Fatalf("FindResident(llama3) = %+v", got)
	}
	if got := orig.FindResident("old:7b", 100); got != nil {
		t.Fatalf("expected unloading model not routable, got %+v", got)
	}
	if !orig.IsUnloading("old:7b", 100) || orig.IsUnloading("old:7b", 200) {
		t.Fatalf("IsUnloading boundary failed")
	}
	if orig.IsUnloading("llama3", 100) {
		t.Fatalf("routable model reported unloading")
	}

	cp := orig.Clone()
	orig.Residents[0].Refs = 9
	orig.LaneInflight["ollama"] = 99
	if cp.Residents[0].Refs != 1 || cp.LaneInflight["ollama"] != 1 || cp.TPS != 42.5 {
		t.Fatalf("Clone aliased live state: %+v", cp)
	}

	// Nil resident entry is skipped safely on Clone and lookups.
	withNil := NodeSched{Residents: []*Resident{nil, {Name: "qwen:4b"}}}
	cpNil := withNil.Clone()
	if len(cpNil.Residents) != 1 || cpNil.FindResident("qwen:4b", 0) == nil || cpNil.IsUnloading("qwen:4b", 0) {
		t.Fatalf("nil resident handling failed: %+v", cpNil.Residents)
	}
}

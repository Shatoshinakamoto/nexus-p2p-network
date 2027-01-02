package spdxagg

import "testing"

func TestRegistryAndConservativeAND(t *testing.T) {
	if RegistrySize() != 17 {
		t.Fatalf("expected 17 SPDX entries, got %d", RegistrySize())
	}
	mit := Lookup("MIT")
	agpl := Lookup("AGPL-3.0-only")
	if mit.ID != "MIT" || agpl.Flags.NetworkCopyleft != Restrict {
		t.Fatalf("unexpected lookup results: %+v %+v", mit, agpl)
	}
	combo := AggregateAND(mit.Flags, agpl.Flags)
	if combo.NetworkCopyleft != Restrict || combo.DiscloseSource != Restrict {
		t.Fatalf("AND must take strictest flag, got %+v", combo)
	}
	unk := Lookup("Custom-Mystery-License")
	if unk.ID != "unknown" || unk.Flags.Commercial != Unknown {
		t.Fatalf("unmapped license must resolve to unknown, got %+v", unk)
	}
	withUnk := AggregateAND(mit.Flags, unk.Flags)
	if withUnk.Commercial != Unknown {
		t.Fatalf("AND with unknown must stay unknown, got %+v", withUnk)
	}
}

package protoneg

import (
	"errors"
	"reflect"
	"testing"
)

func TestNegotiateVersionAndFeatures(t *testing.T) {
	allowed := map[string]bool{"zstd": true, "trace_v1": true, "shards_v1": true}
	local := Range{Min: 1, Max: 3, Features: []string{"trace_v1", "zstd", "unlisted"}}
	peer := Range{Min: 2, Max: 4, Features: []string{"ZSTD", "shards_v1", "evil_flag"}}

	got, err := Negotiate(local, peer, 2, allowed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Version != 3 {
		t.Fatalf("expected highest mutual version 3, got %d", got.Version)
	}
	if !reflect.DeepEqual(got.Features, []string{"zstd"}) {
		t.Fatalf("expected mutual allow-listed [zstd], got %v", got.Features)
	}

	// Downgrade floor rejects older mutual version.
	if _, err := Negotiate(Range{Min: 1, Max: 1}, Range{Min: 1, Max: 2}, 2, allowed); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("downgrade below floor expected ErrIncompatible, got %v", err)
	}
	// Disjoint ranges fail closed.
	if _, err := Negotiate(Range{Min: 1, Max: 2}, Range{Min: 3, Max: 4}, 1, allowed); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("disjoint range expected ErrIncompatible, got %v", err)
	}
	// Inverted range rejected.
	if _, err := Negotiate(Range{Min: 3, Max: 2}, Range{Min: 1, Max: 4}, 1, allowed); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("inverted range expected ErrInvalidRange, got %v", err)
	}
	// Oversized feature list rejected.
	many := make([]string, MaxFeatures+1)
	if _, err := Negotiate(Range{Min: 1, Max: 2, Features: many}, Range{Min: 1, Max: 2}, 1, allowed); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("oversized features expected ErrInvalidRange, got %v", err)
	}
}

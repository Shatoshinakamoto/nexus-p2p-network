package federation

// nested_test.go -- ADR-051 R-3: tests that live with the moved nested-hub rules (CWE-20 allow-list, CWE-835 loops).
// The end-to-end hub tests stay in package gateway (federation_nested_test.go).

import (
	"context"
	"testing"
)

func TestParseHubPath(t *testing.T) {
	if p, ok := ParseHubPath(nil, false); !ok || p != nil {
		t.Fatalf("absent path must be nil,true: %v %v", p, ok)
	}
	if p, ok := ParseHubPath([]any{"hub-a", "hub-b"}, true); !ok || len(p) != 2 {
		t.Fatalf("good path refused: %v %v", p, ok)
	}
	for name, v := range map[string]any{
		"not a list": "hub-a",
		"empty":      []any{},
		"too long":   []any{"a", "b", "c", "d", "e"},
		"duplicate":  []any{"a", "a"},
		"bad id":     []any{"a b"},
		"not string": []any{1},
	} {
		if _, ok := ParseHubPath(v, true); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLoops(t *testing.T) {
	if !Loops([]string{"a", "b"}, "a") || Loops([]string{"a"}, "b") || !Loops([]string{"a", "b", "c", "d"}, "z") {
		t.Fatal("loop rule wrong")
	}
}

func TestChainContext(t *testing.T) {
	if c := ChainFrom(context.Background()); c.User != "" || c.Path != nil {
		t.Fatalf("empty ctx must give an empty chain: %+v", c)
	}
	c := ChainFrom(WithChain(context.Background(), Chain{Path: []string{"h"}, User: "u"}))
	if len(c.Path) != 1 || c.User != "u" {
		t.Fatalf("chain lost: %+v", c)
	}
}

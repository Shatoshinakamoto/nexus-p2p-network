package federation

import "testing"

func TestInventoryRoot(t *testing.T) {
	m1 := []any{map[string]any{"name": "qwen:7b", "nodes": map[string]any{"public": float64(1)}}}
	m2 := []any{map[string]any{"name": "qwen:7b", "nodes": map[string]any{"public": float64(2)}}}
	r1, ok1 := InventoryRoot(m1, nil)
	r2, ok2 := InventoryRoot(m1, nil)
	r3, ok3 := InventoryRoot(m2, nil)
	if !ok1 || !ok2 || !ok3 || !InvRootRe.MatchString(r1) || r1 != r2 || r1 == r3 {
		t.Fatalf("unexpected roots: r1=%q r2=%q r3=%q ok=%v/%v/%v", r1, r2, r3, ok1, ok2, ok3)
	}
	dup := []any{map[string]any{"name": "dup"}, map[string]any{"name": "dup"}}
	if _, ok := InventoryRoot(dup, nil); ok {
		t.Fatal("expected duplicate model key to fail closed")
	}
	if _, ok := InventoryRoot("bad", nil); ok {
		t.Fatal("expected non-list models to fail closed")
	}
}

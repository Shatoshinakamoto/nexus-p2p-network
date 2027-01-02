package waitboard

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestDispatchMCPToolIsolationAndWake(t *testing.T) {
	if len(MCPTools()) != 8 {
		t.Fatalf("expected 8 wait MCP tools (5 WaitBoard + 3 WaitDAG v2), got %d", len(MCPTools()))
	}
	b := New(Options{})
	defer b.Close()

	res, err := b.DispatchMCPTool("tenant-a", "nexus_wait_register", json.RawMessage(`{"label":"build","duration_secs":60,"wake_on":["done"]}`))
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	snap := res["wait"].(Snapshot)

	// Cross-tenant cancel fails uniformly with ErrNotFound (CWE-639).
	if _, err := b.DispatchMCPTool("tenant-b", "nexus_wait_cancel", json.RawMessage(`{"wait_id":"`+snap.ID+`"}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound cross-tenant, got %v", err)
	}

	// Reject injected tenant field inside untrusted tool args.
	if _, err := b.DispatchMCPTool("tenant-a", "nexus_wait_list", json.RawMessage(`{"tenant":"tenant-b"}`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for injected tenant, got %v", err)
	}

	ready, err := b.DispatchMCPTool("tenant-a", "nexus_wait_ready", json.RawMessage(`{"tasks":[{"ID":"deploy","BlockedBy":["`+snap.ID+`"]},{"ID":"docs","BlockedBy":[]}]}`))
	if err != nil {
		t.Fatalf("ready failed: %v", err)
	}
	ids := ready["ready_ids"].([]string)
	if len(ids) != 1 || ids[0] != "docs" {
		t.Fatalf("unexpected ready_ids: %v", ids)
	}

	ev, err := b.DispatchMCPTool("tenant-a", "nexus_wait_event", json.RawMessage(`{"event_id":"done"}`))
	if err != nil || ev["woken_count"].(int) != 1 {
		t.Fatalf("event wake failed: %v %v", ev, err)
	}
}

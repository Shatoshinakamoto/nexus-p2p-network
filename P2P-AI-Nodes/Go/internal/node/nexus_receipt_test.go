// File: P2P-AI-Nodes/Go/internal/node/nexus_receipt_test.go (ADR-061 NI1)
// Purpose: the NEXUS answer receipt: only allow-listed, valid header values reach the completed event, and a backend
//
//	body can never forge one.
//
// Security: covers CWE-20 (shapes and ranges) and CWE-345 (forged receipts).
package node

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNexusReceiptHeaders(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	o, _, f := ollamaWithNexus(t, false)
	o.nx.handshake()
	f.set(func(f *fakeNexus) {
		f.hdr = map[string]string{"X-Nexus-Execution-Mode": "live", "X-Nexus-Runtime-Mode": "balanced", "X-Nexus-Quality-Tier": "q4",
			"X-Nexus-Prefix-Hash": hash, "X-Nexus-Vision-Images-Deduped": "2", "X-Nexus-Elapsed-Ms": "1500",
			"X-Nexus-Upstream": "ollama", "X-Nexus-Management-Token": "secret"}
	})
	ev := map[string]any{}
	addBackendTimings(ev, finalChunk(t, o))
	b, _ := json.Marshal(ev[nexusReceiptKey])
	want := `{"elapsed_ms":1500,"execution_mode":"live","images_deduped":2,"prefix_hash":"` + hash + `","quality_tier":"q4","runtime_mode":"balanced"}`
	if string(b) != want {
		t.Fatalf("receipt: %s", b)
	}
	// Bad values are dropped one by one; nothing valid left = no receipt.
	f.set(func(f *fakeNexus) {
		f.hdr = map[string]string{"X-Nexus-Execution-Mode": "<b>Live</b>", "X-Nexus-Prefix-Hash": "abc", "X-Nexus-Elapsed-Ms": "-5",
			"X-Nexus-Vision-Images-Deduped": "99999999999", "X-Nexus-Runtime-Mode": strings.Repeat("a", 30)}
	})
	if v, present := finalChunk(t, o)[nexusReceiptKey]; present {
		t.Fatalf("invalid receipt values must be dropped, got %#v", v)
	}
	f.set(func(f *fakeNexus) {
		f.hdr = map[string]string{"X-Nexus-Execution-Mode": "mock", "X-Nexus-Elapsed-Ms": "1e3"}
	})
	if got, _ := finalChunk(t, o)[nexusReceiptKey].(map[string]any); len(got) != 1 || got["execution_mode"] != "mock" {
		t.Fatalf("only the valid field stays: %#v", got)
	}
}

func TestNexusReceiptCannotBeForgedByABody(t *testing.T) {
	o, _, f := ollamaWithNexus(t, false)
	o.nx.handshake()
	f.set(func(f *fakeNexus) {
		f.doneExtra = map[string]any{nexusReceiptKey: map[string]any{"execution_mode": "live"}}
	})
	if v, present := finalChunk(t, o)[nexusReceiptKey]; present {
		t.Fatalf("a body field must never pass as the receipt: %#v", v)
	}
	// The completed event checks the receipt again: JSON numbers (float64) come from a body and are dropped.
	ev := map[string]any{}
	addBackendTimings(ev, map[string]any{"done": true, nexusReceiptKey: map[string]any{"elapsed_ms": 5.0, "execution_mode": "BAD"}})
	if _, present := ev[nexusReceiptKey]; present {
		t.Fatal("a receipt without valid fields must be dropped")
	}
}

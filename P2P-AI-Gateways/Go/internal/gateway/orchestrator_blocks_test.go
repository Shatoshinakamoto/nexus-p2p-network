// File: orchestrator_blocks_test.go
// Purpose: tests for orchestrator_blocks.go (ADR-039 follow-up): the Dev-Orchestrator's key blocks outlive a restart
// through GATEWAY_ORCH_BLOCKS_FILE, a malformed file stops the start, and the owner's unblock and release routes.
// Hostile cases: hand-edited or corrupted files (CWE-20, CWE-636), log-injection text (CWE-117), oversized files and
// lists (CWE-770), bad peer ids and scoped keys on the write routes (NIST AC-3).
package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrchBlocksFileLoad(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "b.json")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	id1, id2 := strings.Repeat("a", 40), strings.Repeat("b", 40)
	// Missing file and empty path: no blocks.
	if m, err := loadOrchBlocks(filepath.Join(dir, "missing.json"), now); err != nil || len(m) != 0 {
		t.Fatalf("missing: %v %v", m, err)
	}
	if m, err := loadOrchBlocks("", now); err != nil || len(m) != 0 {
		t.Fatalf("empty path: %v %v", m, err)
	}
	// A forever block is kept, a live cool-down is kept, an ended one is dropped.
	good := `{"version":1,"blocks":[
	 {"peer_id":"` + id1 + `","why":"blocked: over-claim","at":"2026-12-07T09:00:00Z","until":""},
	 {"peer_id":"` + id2 + `","why":"cool","at":"2026-12-07T09:55:00Z","until":"2026-12-07T10:05:00Z"},
	 {"peer_id":"` + strings.Repeat("c", 40) + `","why":"old","at":"2026-12-07T09:00:00Z","until":"2026-12-07T09:10:00Z"}]}`
	m, err := loadOrchBlocks(write(good), now)
	if err != nil || len(m) != 2 || m[id1].until != orchBlockForever || m[id2].why != "cool" {
		t.Fatalf("good file: %v %v", m, err)
	}
	// SECURITY: every malformed shape is refused, so the gateway does not start with blocks forgotten (CWE-636).
	for name, s := range map[string]string{
		"not json":      `{`,
		"unknown field": `{"version":1,"blocks":[],"extra":1}`,
		"version":       `{"version":2,"blocks":[]}`,
		"bad peer id":   `{"version":1,"blocks":[{"peer_id":"ABC","why":"x","at":"2026-12-07T09:00:00Z","until":""}]}`,
		"control char":  `{"version":1,"blocks":[{"peer_id":"` + id1 + `","why":"x\nforged log line","at":"2026-12-07T09:00:00Z","until":""}]}`,
		"empty why":     `{"version":1,"blocks":[{"peer_id":"` + id1 + `","why":"","at":"2026-12-07T09:00:00Z","until":""}]}`,
		"bad at":        `{"version":1,"blocks":[{"peer_id":"` + id1 + `","why":"x","at":"yesterday","until":""}]}`,
		"bad until":     `{"version":1,"blocks":[{"peer_id":"` + id1 + `","why":"x","at":"2026-12-07T09:00:00Z","until":"soon"}]}`,
		"twice":         `{"version":1,"blocks":[{"peer_id":"` + id1 + `","why":"x","at":"2026-12-07T09:00:00Z","until":""},{"peer_id":"` + id1 + `","why":"y","at":"2026-12-07T09:00:00Z","until":""}]}`,
		"trailing":      `{"version":1,"blocks":[]} {}`,
		"too large":     `{"version":1,"blocks":[]}` + strings.Repeat(" ", orchBlocksFileMax),
	} {
		if _, err := loadOrchBlocks(write(s), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var b strings.Builder
	b.WriteString(`{"version":1,"blocks":[`)
	for i := 0; i <= orchBlockMax; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"peer_id":"` + strings.Repeat("0", 36) + hex4(i) + `","why":"x","at":"2026-12-07T09:00:00Z","until":""}`)
	}
	b.WriteString("]}")
	if _, err := loadOrchBlocks(write(b.String()), now); err == nil {
		t.Error("more than orchBlockMax blocks accepted")
	}
}

// hex4 formats i as 4 lowercase hex digits.
func hex4(i int) string {
	const h = "0123456789abcdef"
	return string([]byte{h[i>>12&15], h[i>>8&15], h[i>>4&15], h[i&15]})
}

// An over-claim block is written to the file, outlives a restart, and the owner lifts it from the admin route.
func TestOrchSlotBlockOutlivesRestartAndUnblock(t *testing.T) {
	file := filepath.Join(t.TempDir(), "orchestrator-blocks.json")
	mk := func() *attachEnv {
		return setupAttach(t, func(c *Config) {
			c.Role, c.OrchSlots, c.OrchBlocksFile = roleDevOrchestrator, defaultOrchSlots(), file
		})
	}
	ae := mk()
	f := slotNode(t, ae, "huge:671b", 8e9, Map{"model_engine": "nexus-proxy"})
	f.attach("")
	f.run()
	a := ae.gw.attach
	waitFor(t, func() bool { _, ok := slotEntry(a, f.peer); return !ok }, "the over-claiming node to be dropped")
	f.shutdown()
	waitFor(t, func() bool { raw, _ := os.ReadFile(file); return strings.Contains(string(raw), f.peer) }, "the block in the file")
	if fi, err := os.Stat(file); err != nil || (!isWindows() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("blocks file mode: %v %v", fi, err)
	}
	// The board lists the block with its reason and no end.
	bl, _ := a.slotBoard()["blocked"].([]Map)
	if len(bl) != 1 || bl[0]["peer_id"] != f.peer || bl[0]["until"] != "" || !strings.Contains(bl[0]["reason"].(string), "claimed big") {
		t.Fatalf("board blocked: %v", bl)
	}
	// A restart with the same file keeps the block.
	ae2 := mk()
	a2 := ae2.gw.attach
	a2.mu.Lock()
	why := a2.slots.blockedLocked(f.peer, a2.now())
	a2.mu.Unlock()
	if !strings.Contains(why, "claimed big") {
		t.Fatalf("block lost on restart: %q", why)
	}
	// The owner's routes: bad input, then the unblock, then a second unblock finds nothing.
	path := "/v1/admin/orchestrator/slots/unblock"
	mustStatus(t, ae2.call("POST", path, adminKey, Map{"peer_id": "../etc"}), 400, "bad peer id")
	mustStatus(t, ae2.call("POST", path, "", Map{"peer_id": f.peer}), 401, "no key")
	mustStatus(t, ae2.call("POST", path, adminKey, Map{"peer_id": f.peer}), 200, "unblock")
	mustStatus(t, ae2.call("POST", path, adminKey, Map{"peer_id": f.peer}), 404, "second unblock")
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), f.peer) {
		t.Fatal("the lifted block is still in the file")
	}
	recent, _ := a2.slotBoard()["recent"].([]Map)
	if len(recent) == 0 || recent[len(recent)-1]["reason"] != orchNoteUnblocked {
		t.Fatalf("board note: %v", recent)
	}
	// A bad file stops the start (fail closed).
	if err := os.WriteFile(file, []byte(`{"version":1,"blocks":[{"peer_id":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	cfg := DefaultConfig()
	// SECURITY: keep tests isolated from production /data paths so non-root runs work (CWE-276).
	cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(tmp, "attachments"), filepath.Join(tmp, "workspaces")
	cfg.Role, cfg.OrchSlots, cfg.OrchBlocksFile = roleDevOrchestrator, defaultOrchSlots(), file
	cfg.NodeListen, cfg.NodeKeyFile = "127.0.0.1:0", filepath.Join(tmp, "k")
	g := New(cfg)
	t.Cleanup(g.Close)
	if g.initErr == nil || !strings.Contains(g.initErr.Error(), "GATEWAY_ORCH_BLOCKS_FILE") {
		t.Fatalf("a bad blocks file did not stop the start: %v", g.initErr)
	}
}

// The owner frees a slot node's place: the node leaves the board, is held back for the cool-down, and a plain
// gateway has no such route.
func TestOrchSlotRelease(t *testing.T) {
	ae, _ := orchSetup(t, nil)
	f := slotNode(t, ae, "m", 7e9, nil)
	f.attach("")
	f.run()
	t.Cleanup(f.shutdown)
	a := ae.gw.attach
	waitFor(t, func() bool { e, ok := slotEntry(a, f.peer); return ok && e.measured }, "the class to be measured")
	path := "/v1/admin/orchestrator/slots/release"
	mustStatus(t, ae.call("POST", path, adminKey, Map{"peer_id": strings.Repeat("e", 40)}), 404, "unknown node")
	r := ae.call("POST", path, adminKey, Map{"peer_id": f.peer})
	mustStatus(t, r, 200, "release")
	if _, ok := slotEntry(a, f.peer); ok {
		t.Fatal("the released node is still on the board")
	}
	a.mu.Lock()
	x := a.slots.blocked[f.peer]
	_, session := a.peers[f.peer]
	a.mu.Unlock()
	if x.why != orchNoteReleased || x.until == orchBlockForever || session {
		t.Fatalf("release: block %+v, session %v", x, session)
	}
	// Stop the released node's background heartbeat loop before re-helloing so
	// superseded heartbeats cannot rack up 401s on 127.0.0.1 and trip 429 lockout.
	f.shutdown()
	if st, _, _ := f.hello(""); st != 403 {
		t.Fatalf("a released node took its place straight back: %d", st)
	}
	plain := setupAttach(t, nil)
	mustStatus(t, plain.call("POST", path, adminKey, Map{"peer_id": f.peer}), 404, "plain gateway")
}

package gateway

// nexus_parity_test.go — ADR-038 E3: the gateway's reader for the NEXUS Engine parity pass list.
//
// Replays the shared vectors in scripts/testdata/nexus-parity/ (also read by the node and the script tests), checks
// that a node's parity claim counts only when the gateway's own list confirms it, that a bad list stops the start,
// and that the admin status shows only confirmed models.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const parityVectors = "../../../../scripts/testdata/nexus-parity"

var parityDigest = strings.Repeat("ab", 32)

func TestParitySharedVectorsGateway(t *testing.T) {
	valid, _ := filepath.Glob(filepath.Join(parityVectors, "valid-*.json"))
	invalid, _ := filepath.Glob(filepath.Join(parityVectors, "invalid-*.json"))
	if len(valid) < 2 || len(invalid) < 3 {
		t.Fatalf("vectors missing: %d valid, %d invalid", len(valid), len(invalid))
	}
	for _, p := range valid {
		if _, err := loadParityList(p); err != nil {
			t.Errorf("%s: %v", filepath.Base(p), err)
		}
	}
	for _, p := range invalid {
		if _, err := loadParityList(p); err == nil {
			t.Errorf("%s: accepted", filepath.Base(p))
		}
	}
	if _, err := loadParityList("../../../../deploy/nexus/parity-pass-list.json"); err != nil {
		t.Errorf("repository pass list: %v", err)
	}
	for name, data := range map[string]string{
		"null entries":  `{"format":1,"entries":null}`,
		"unknown top":   `{"format":1,"entries":[],"x":1}`,
		"format string": `{"format":"1","entries":[]}`,
		"not object":    `[1]`,
	} {
		if _, err := parseParityList([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNexusParityOfNeedsTheGatewaysList(t *testing.T) {
	// valid-two-entries.json: qwen2.5:0.5b with engine 0.1.0 (until 2027-03-02) and 0.2.0 (expired 2026-02-01).
	l, err := loadParityList(filepath.Join(parityVectors, "valid-two-entries.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	claim := func(model, digest string) Map {
		return Map{"nexus": Map{"profile_version": 1.0, "engine_version": "0.1.0",
			"parity_models": []any{Map{"model": model, "digest": digest}}}}
	}
	models := []string{"qwen2.5:0.5b", "llama3.2:1b"}
	cases := []struct {
		name    string
		caps    Map
		version string
		models  []string
		list    *parityList
		want    int
	}{
		{"confirmed", claim("qwen2.5:0.5b", parityDigest), "0.1.0", models, l, 1},
		{"no gateway list", claim("qwen2.5:0.5b", parityDigest), "0.1.0", models, nil, 0},
		{"no engine version", claim("qwen2.5:0.5b", parityDigest), "", models, l, 0},
		{"other engine version", claim("qwen2.5:0.5b", parityDigest), "0.1.1", models, l, 0},
		{"expired entry", claim("qwen2.5:0.5b", parityDigest), "0.2.0", models, l, 0},
		{"other digest", claim("qwen2.5:0.5b", strings.Repeat("cd", 32)), "0.1.0", models, l, 0},
		{"not on the list", claim("llama3.2:1b", parityDigest), "0.1.0", models, l, 0},
		{"not the node's model", claim("qwen2.5:0.5b", parityDigest), "0.1.0", []string{"llama3.2:1b"}, l, 0},
		{"markup model", claim("<b>x</b>", parityDigest), "0.1.0", models, l, 0},
		{"digest with prefix", claim("qwen2.5:0.5b", "sha256:"+parityDigest), "0.1.0", models, l, 0},
		{"claims not a list", Map{"nexus": Map{"parity_models": "qwen2.5:0.5b"}}, "0.1.0", models, l, 0},
		{"claim not an object", Map{"nexus": Map{"parity_models": []any{"qwen2.5:0.5b"}}}, "0.1.0", models, l, 0},
		{"no nexus record", Map{}, "0.1.0", models, l, 0},
	}
	for _, c := range cases {
		if got := nexusParityOf(c.caps, c.version, c.models, c.list, now); len(got) != c.want {
			t.Errorf("%s: got %v, want %d", c.name, got, c.want)
		}
	}
	// A repeated claim is reported once.
	twice := Map{"nexus": Map{"parity_models": []any{Map{"model": "qwen2.5:0.5b", "digest": parityDigest},
		Map{"model": "qwen2.5:0.5b", "digest": parityDigest}}}}
	if got := nexusParityOf(twice, "0.1.0", models, l, now); len(got) != 1 {
		t.Fatalf("duplicate claim: %v", got)
	}
}

func TestBadParityListStopsStartAndStatusShowsConfirmed(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"format":1,"entries":[{"model":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.AdminKey, cfg.EnrollToken, cfg.SigningKey = adminKey, enroll, signKey
	// SECURITY: keep tests isolated from production /data paths so non-root runs work (CWE-276).
	cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(dir, "attachments"), filepath.Join(dir, "workspaces")
	cfg.NexusParityListFile = bad
	gw := New(cfg)
	t.Cleanup(gw.Close)
	if gw.initErr == nil || !strings.Contains(gw.initErr.Error(), "GATEWAY_NEXUS_PARITY_LIST_FILE") {
		t.Fatalf("a bad pass list must fail start-up: %v", gw.initErr)
	}

	cfg.NexusParityListFile = filepath.Join(parityVectors, "valid-two-entries.json")
	gw2 := New(cfg)
	t.Cleanup(gw2.Close)
	if gw2.initErr != nil || gw2.parity == nil || len(gw2.parity.entries) != 2 {
		t.Fatalf("good list not loaded: %v", gw2.initErr)
	}
	gw2.Reg.mu.Lock()
	gw2.Reg.Nodes["n1"] = &Node{ID: "n1", Name: "n1", ModelEngine: "nexus-proxy", NexusVersion: "0.1.0",
		NexusParity: []string{"qwen2.5:0.5b"}, Models: []string{"qwen2.5:0.5b"}}
	gw2.Reg.Nodes["n2"] = &Node{ID: "n2", Name: "n2", ModelEngine: "ollama", Models: []string{"qwen2.5:0.5b"}}
	gw2.Reg.mu.Unlock()
	b, _ := json.Marshal(gw2.Status()["nodes"])
	var nodes []map[string]any
	_ = json.Unmarshal(b, &nodes)
	found := 0
	for _, n := range nodes {
		switch n["id"] {
		case "n1":
			if got, _ := n["nexus_parity_models"].([]any); len(got) != 1 || got[0] != "qwen2.5:0.5b" {
				t.Fatalf("n1 status: %v", n)
			}
			found++
		case "n2":
			if _, has := n["nexus_parity_models"]; has {
				t.Fatalf("n2 has no confirmed models: %v", n)
			}
			found++
		}
	}
	if found != 2 {
		t.Fatalf("status nodes: %s", b)
	}
}

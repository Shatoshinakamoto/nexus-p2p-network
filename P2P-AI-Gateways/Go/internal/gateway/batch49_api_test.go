package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestBatch49RoutesAuthAndGates(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-batch49-test-0123456789abcdef"
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	_, userKey, err := gw.Keys.Create("b49-user", "user", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(func() {
		srv.Close()
		gw.Close()
	})

	do := func(key, path string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, &buf)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if st, _ := do("", "/v1/openlife/evaluate", Map{}); st != 401 {
		t.Fatalf("expected 401 unauth, got %d", st)
	}
	st, res := do(userKey, "/v1/openlife/evaluate", Map{
		"config": Map{"default_enabled": true, "budget_micro_credits": 1000, "max_posts_per_day": 3, "max_wakes_per_hour": 6},
		"action": "captcha_encounter",
	})
	if st != 200 || res["evaluation"].(map[string]any)["state"] != "paused_needs_human" {
		t.Fatalf("expected paused_needs_human, got %d %v", st, res)
	}
	st, res = do(userKey, "/v1/kv/stride-plan", Map{"batch_size": 32, "decode_step": 1, "stride": 2, "per_request_miss_rate_bps": 550, "enabled": true})
	if st != 200 || res["decision"].(map[string]any)["refresh_batch"] != false {
		t.Fatalf("expected skip refresh on odd step, got %d %v", st, res)
	}
	if st, _ := do(userKey, "/v1/kv/validate-receipt", Map{"model_id": "m", "context_tokens": 1024, "model_weights_bytes": 1000, "cold_ssd_paged_bytes": 100}); st != 422 {
		t.Fatalf("expected 422 dishonest receipt, got %d", st)
	}
	if st, _ := do(userKey, "/v1/swarm/validate-board", Map{
		"messages": []Map{
			{"id": "c1", "actor_id": "a1", "model_family": "qwen", "kind": "CLAIM"},
			{"id": "v1", "parent_id": "c1", "actor_id": "a1", "model_family": "qwen", "kind": "VERIFY", "evidence_hash": "deadbeef1234"},
		},
	}); st != 422 {
		t.Fatalf("expected 422 self-verify, got %d", st)
	}
}

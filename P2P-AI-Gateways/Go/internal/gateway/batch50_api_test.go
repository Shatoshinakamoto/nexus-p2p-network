package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestBatch50Routes(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-batch50-test-0123456789abcdef"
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
	_, userKey, err := gw.Keys.Create("b50-user", "user", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(func() {
		srv.Close()
		gw.Close()
	})

	do := func(key, method, path string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, srv.URL+path, &buf)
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

	if st, _ := do("", http.MethodGet, "/v1/heretic/descriptor", nil); st != 401 {
		t.Fatalf("expected 401, got %d", st)
	}
	if st, res := do(userKey, http.MethodGet, "/v1/heretic/descriptor", nil); st != 200 || res["descriptor"].(map[string]any)["arms_length_cli_only"] != true {
		t.Fatalf("unexpected heretic descriptor: %d %v", st, res)
	}
	h := strings.Repeat("b", 64)
	if st, _ := do(userKey, http.MethodPost, "/v1/umfs/validate", Map{
		"schema": "nexus.umfs.v1", "model_id": "m", "file_sha256": h, "chunk_merkle_root": h,
		"tail_4k_nonzero": true, "output_norm_check_ok": true, "serialization_safety": "pickle",
		"license_spdx": "MIT", "modification_receipt": Map{"kind": "none"},
	}); st != 422 {
		t.Fatalf("expected 422 pickle refusal, got %d", st)
	}
	if st, res := do(userKey, http.MethodPost, "/v1/hw/evaluate-placement", Map{
		"pu_class": "gpu", "ram_tier": "hbm3e", "storage_tier": "nvme_gen4",
		"stream_moe_from_disk": true, "loop_k": 2, "unload_after_tick": true, "fetch_ms": 10, "compute_ms": 10,
	}); st != 200 || res["decision"].(map[string]any)["pool_tag"] != "loop-k-2" {
		t.Fatalf("unexpected placement: %d %v", st, res)
	}
}

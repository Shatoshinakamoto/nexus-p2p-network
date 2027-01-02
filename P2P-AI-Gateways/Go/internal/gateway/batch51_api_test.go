package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestBatch51Routes(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-batch51-test-0123456789abcdef"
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
	_, userKey, err := gw.Keys.Create("b51-user", "user", nil, nil)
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

	if st, _ := do("", http.MethodPost, "/v1/openlife/recompute-grant", Map{}); st != 401 {
		t.Fatalf("expected 401, got %d", st)
	}
	if st, res := do(userKey, http.MethodPost, "/v1/openlife/recompute-grant", Map{
		"worker_ceiling": []string{"fs.read", "fs.write"},
		"ee_chain":       [][]string{{"fs.read"}},
		"run_bindings":   []string{"fs.read", "fs.write"},
		"requested":      []string{"fs.read", "fs.write"},
	}); st != 200 || len(res["effective_grant"].(map[string]any)["refusals"].([]any)) != 1 {
		t.Fatalf("unexpected grant response: %d %v", st, res)
	}
	if st, _ := do(userKey, http.MethodPost, "/v1/littlebit/estimate-budget", Map{
		"params_billions": 70, "target_bpw": 0.1, "for_production": true,
	}); st != 422 {
		t.Fatalf("expected 422 research_only_blocked, got %d", st)
	}
	if st, res := do(userKey, http.MethodPost, "/v1/littlebit/estimate-budget", Map{
		"params_billions": 70, "target_bpw": 0.1, "overhead_pct": 10, "for_production": false,
	}); st != 200 || res["estimate"].(map[string]any)["research_only_sub_1bit"] != true {
		t.Fatalf("unexpected estimate response: %d %v", st, res)
	}
}

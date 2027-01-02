package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestBatch48Routes(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-batch48-test-0123456789abcdef"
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
	_, userKey, err := gw.Keys.Create("b48-user", "user", nil, nil)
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

	if st, _ := do("", http.MethodGet, "/v1/toolchains", nil); st != 401 {
		t.Fatalf("expected 401, got %d", st)
	}
	if st, res := do(userKey, http.MethodGet, "/v1/toolchains", nil); st != 200 || res["count"].(float64) != 9 {
		t.Fatalf("expected 9 toolchains, got %d (%v)", st, res)
	}
	if st, _ := do(userKey, http.MethodPost, "/v1/toolchains/check-release", map[string]any{"toolchain_id": "ftlc-dev-check"}); st != 422 {
		t.Fatalf("expected 422 ftlc release blocked, got %d", st)
	}
	if st, _ := do(userKey, http.MethodPost, "/v1/toolchains/check-release", map[string]any{"toolchain_id": "clang-gcc-msvc"}); st != 200 {
		t.Fatalf("expected 200 clang-gcc-msvc allowed, got %d", st)
	}
	if st, res := do(userKey, http.MethodPost, "/v1/bench/anti-goodhart-gate", map[string]any{
		"synthetic_pass_bps": 9800, "shadow_parity_bps": 650, "shadow_samples": 100, "independent_review_ok": true,
	}); st != 200 || res["decision"].(map[string]any)["approved"] != false {
		t.Fatalf("expected anti-goodhart refusal, got %d (%v)", st, res)
	}
	if st, _ := do(userKey, http.MethodPost, "/v1/rattle/validate-contract", map[string]any{
		"module_path": "internal/mpagate/approval.go",
		"function":    "Verify",
		"requires":    []string{"required_count >= 2"},
		"ensures":     []string{"valid_signers >= required_count"},
		"proof_kind":  "unit_vector",
		"witness_ref": "internal/mpagate/approval_test.go::TestVerifyQuorumAndReplayDefenses",
	}); st != 200 {
		t.Fatalf("expected 200 valid rattle contract, got %d", st)
	}
}

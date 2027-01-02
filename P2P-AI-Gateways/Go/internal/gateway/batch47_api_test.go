package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/domainpacks"
)

func TestBatch47Routes(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-batch47-test-0123456789abcdef"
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
	_, userKey, err := gw.Keys.Create("b47-user", "user", nil, nil)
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

	if st, _ := do("", http.MethodGet, "/v1/packs/llms-txt", nil); st != 401 {
		t.Fatalf("expected 401, got %d", st)
	}
	if st, res := do(userKey, http.MethodGet, "/v1/packs/llms-txt", nil); st != 200 || res["count"].(float64) != 10 {
		t.Fatalf("expected 10 llms.txt sheets, got %d (%v)", st, res)
	}
	if st, _ := do(userKey, http.MethodGet, "/v1/packs/llms-txt?pack_id=pack-missing", nil); st != 404 {
		t.Fatalf("expected 404 unknown pack_id, got %d", st)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := `{"schema":"nexus.custom-domain-packs.v1","packs":[]}`
	sig := hex.EncodeToString(ed25519.Sign(priv, append([]byte(domainpacks.PackSignatureDomain), raw...)))
	if st, res := do(userKey, http.MethodPost, "/v1/packs/validate-contract", map[string]any{
		"contract": map[string]any{
			"tool_id": "core-fs.read", "needs": []string{"fs.workspace.ro", "net.none"},
			"fails": []string{"not_found"}, "has_dry_run": true, "provide_mock": "mock-fs",
		},
		"manifest_raw": raw, "public_key_hex": hex.EncodeToString(pub), "signature_hex": sig,
	}); st != 200 || res["signature_verified"] != true {
		t.Fatalf("expected verified contract 200, got %d (%v)", st, res)
	}

	if st, _ := do(userKey, http.MethodPost, "/v1/security/format-check", map[string]any{"filename": "model.pkl"}); st != 422 {
		t.Fatalf("expected 422 pickle blocked, got %d", st)
	}
	if st, _ := do(userKey, http.MethodPost, "/v1/security/format-check", map[string]any{"filename": "model.safetensors"}); st != 200 {
		t.Fatalf("expected 200 safetensors allowed, got %d", st)
	}

	if st, res := do(userKey, http.MethodPost, "/v1/spec2proj/affected-tests", map[string]any{
		"paths": []string{"P2P-AI-Gateways/Go/internal/teecfg/profile.go"},
	}); st != 200 || len(res["plan"].(map[string]any)["go_packages"].([]any)) != 1 {
		t.Fatalf("expected 1 go package, got %d (%v)", st, res)
	}

	if st, res := do(userKey, http.MethodPost, "/v1/tee/validate-profile", map[string]any{
		"enabled": true, "gpu_class": "h100-cc", "async_staging": false, "sync_bounce_buffers": true, "attestation_required": true,
	}); st != 200 || res["verdict"].(map[string]any)["accepted"] != false {
		t.Fatalf("expected bounce-buffer trap rejected, got %d (%v)", st, res)
	}
}

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFullstackUACLDiagnosticsAndPolyglotMeshHTTP(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-uacl-test-key-0123456789"
	cfg.GatewayID = "gw-uacl-e2e-01"
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")

	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatalf("gateway init err: %v", err)
	}
	defer gw.Close()

	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// 1. Deny-by-default: unauthenticated public diagnostics MUST return 404 before UACL opt-in!
	resp0, err := http.Get(srv.URL + "/v1/p2p/diagnostics/public")
	if err != nil {
		t.Fatalf("GET public diagnostics: %v", err)
	}
	resp0.Body.Close()
	if resp0.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 before opt-in, got %d", resp0.StatusCode)
	}

	// 2. Unauthenticated access to /v1/admin/uacl/policy MUST return 401!
	respUnauth, err := http.Get(srv.URL + "/v1/admin/uacl/policy")
	if err != nil {
		t.Fatalf("GET uacl unauth: %v", err)
	}
	respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated UACL policy read, got %d", respUnauth.StatusCode)
	}

	// 3. Operator grants fine-grained diagnostics_benchmarks_public + diagnostics_debug_redacted_public
	// and persists atomically to disk.
	persistFile := filepath.Join(dir, "uacl_policy.json")
	grantBody, _ := json.Marshal(map[string]any{
		"grant_scopes": []string{
			string(UaclDiagnosticsBenchmarksPublic),
			string(UaclDiagnosticsDebugRedacted),
		},
		"fine_grained": map[string][]string{
			string(UaclDiagnosticsBenchmarksPublic): {
				"nexus-p2p-network:predicted_colibri_moe_tok_per_sec",
			},
		},
		"persist_file": persistFile,
	})
	reqGrant, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/uacl/policy", bytes.NewReader(grantBody))
	reqGrant.Header.Set("Authorization", "Bearer "+cfg.AdminKey)
	reqGrant.Header.Set("Content-Type", "application/json")
	respGrant, err := http.DefaultClient.Do(reqGrant)
	if err != nil {
		t.Fatalf("POST uacl policy: %v", err)
	}
	defer respGrant.Body.Close()
	if respGrant.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on UACL grant, got %d", respGrant.StatusCode)
	}

	// Verify persisted file reloads cleanly from disk.
	reloaded, err := LoadUACLPolicyFromFile(persistFile)
	if err != nil {
		t.Fatalf("LoadUACLPolicyFromFile: %v", err)
	}
	if !reloaded.IsResourceAllowed(UaclDiagnosticsBenchmarksPublic, "nexus-p2p-network", "predicted_colibri_moe_tok_per_sec") {
		t.Fatalf("expected fine-grained benchmark resource allowed after reload")
	}
	if reloaded.IsResourceAllowed(UaclDiagnosticsBenchmarksPublic, "nexus-p2p-network", "avg_stage_sec") {
		t.Fatalf("expected non-granted avg_stage_sec resource to remain filtered out")
	}

	// Inject a synthetic secret into debugRing to verify CWE-200 redaction over HTTP.
	fakeTok := "ghp_" + strings.Repeat("A", 24)
	st := gw.getUACLMeshState()
	st.mu.Lock()
	st.debugRing = append(st.debugRing, "peer trace token="+fakeTok+" mail=ops@example.org")
	st.mu.Unlock()

	// 4. Public decentralized diagnostics scrape now returns 200 with ONLY opted-in fine-grained fields and redacted logs!
	respDiag, err := http.Get(srv.URL + "/v1/p2p/diagnostics/public")
	if err != nil {
		t.Fatalf("GET public diagnostics after opt-in: %v", err)
	}
	defer respDiag.Body.Close()
	if respDiag.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after diagnostics opt-in, got %d", respDiag.StatusCode)
	}
	var diag map[string]any
	if err := json.NewDecoder(respDiag.Body).Decode(&diag); err != nil {
		t.Fatalf("decode diag: %v", err)
	}
	if diag["opt_in_diagnostics"] != true {
		t.Fatalf("expected opt_in_diagnostics=true")
	}
	if _, hasTelem := diag["telemetry"]; hasTelem {
		t.Fatalf("telemetry should not be present when telemetry scope was not granted")
	}
	benches, _ := diag["benchmarks"].(map[string]any)
	if _, ok := benches["predicted_colibri_moe_tok_per_sec"]; !ok {
		t.Fatalf("expected opted-in predicted_colibri_moe_tok_per_sec benchmark")
	}
	if _, leaked := benches["avg_stage_sec"]; leaked {
		t.Fatalf("avg_stage_sec should be filtered out by fine-grained UACL rule")
	}
	logsAny, _ := diag["debug_logs"].([]any)
	joinedLogs := ""
	for _, l := range logsAny {
		if s, ok := l.(string); ok {
			joinedLogs += s + "\n"
		}
	}
	if strings.Contains(joinedLogs, fakeTok) || strings.Contains(joinedLogs, "ops@example.org") {
		t.Fatalf("secret or email leaked in public debug_logs: %s", joinedLogs)
	}
	shaHex, _ := diag["bundle_sha256"].(string)
	if len(shaHex) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %q", shaHex)
	}

	// 5. Opt-In All records mandatory NOT RECOMMENDED warning.
	optAllBody, _ := json.Marshal(map[string]any{"opt_in_all": true})
	reqAll, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/uacl/policy", bytes.NewReader(optAllBody))
	reqAll.Header.Set("Authorization", "Bearer "+cfg.AdminKey)
	respAll, err := http.DefaultClient.Do(reqAll)
	if err != nil {
		t.Fatalf("POST opt_in_all: %v", err)
	}
	defer respAll.Body.Close()
	var allDoc map[string]any
	_ = json.NewDecoder(respAll.Body).Decode(&allDoc)
	warns, _ := allDoc["warnings"].([]any)
	if len(warns) == 0 {
		t.Fatalf("expected NOT RECOMMENDED warning on opt_in_all")
	}

	// 6. Polyglot 5-tier failsafe + 8-transport zero-port-forward discovery endpoint.
	meshBody, _ := json.Marshal(map[string]any{
		"allow_decentralized":        true,
		"allow_centralized":          true,
		"central_advertises_to_mesh": true,
		"mesh_discovers_central":     true,
	})
	reqMesh, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/mesh/discovery", bytes.NewReader(meshBody))
	reqMesh.Header.Set("Authorization", "Bearer "+cfg.AdminKey)
	respMesh, err := http.DefaultClient.Do(reqMesh)
	if err != nil {
		t.Fatalf("POST mesh discovery: %v", err)
	}
	defer respMesh.Body.Close()
	if respMesh.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on mesh discovery, got %d", respMesh.StatusCode)
	}
	var meshDoc map[string]any
	_ = json.NewDecoder(respMesh.Body).Decode(&meshDoc)
	tiers, _ := meshDoc["failsafe_discovery_tiers"].([]any)
	transports, _ := meshDoc["zero_port_forward_chain"].([]any)
	if len(tiers) != 5 || len(transports) != 8 {
		t.Fatalf("expected 5 failsafe tiers and 8 transports on full mutual opt-in, got %d and %d", len(tiers), len(transports))
	}
	if first, _ := meshDoc["first_discovery_tier"].(string); first != tiers[0] {
		t.Fatalf("first_discovery_tier %q, want %v", first, tiers[0])
	}
	ladder, _ := meshDoc["transport_ladder"].([]any)
	if len(ladder) != 8 {
		t.Fatalf("expected 8 transport_ladder entries, got %d", len(ladder))
	}
	// Nothing probes the transports, so the answer must not claim that they are healthy.
	for _, e := range ladder {
		if m, _ := e.(map[string]any); m["opted_in"] != true || m["healthy"] != nil {
			t.Fatalf("unexpected ladder entry: %v", e)
		}
	}
}

// TestUACLPersistFileNeverReplacesAnotherFile proves that the policy endpoint's persist_file cannot overwrite the
// gateway's state file or any other file in the state directory (CWE-73), and that a policy file can be saved again.
func TestUACLPersistFileNeverReplacesAnotherFile(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	policy := filepath.Join(dir, "policy.json")

	// The state file is refused before it exists, also in another spelling.
	for _, name := range []string{state, filepath.Join(dir, "sub", "..", "state.json"), filepath.Join(dir, "STATE.JSON")} {
		if checkPersistTarget(state, name) == nil {
			t.Fatalf("%s must be refused: it is the state file", name)
		}
	}
	// A new name is fine, and so is the policy that was saved there, empty or not.
	pol := NewUACLPolicy("gateway-local")
	for i := 0; i < 2; i++ {
		if err := checkPersistTarget(state, policy); err != nil {
			t.Fatalf("save %d refused: %v", i+1, err)
		}
		if err := SaveUACLPolicyAtomic(policy, pol); err != nil {
			t.Fatal(err)
		}
		if err := pol.Grant(UaclDiagnosticsDebugRedacted); err != nil {
			t.Fatal(err)
		}
	}
	// Files that hold something else stay as they are.
	for name, body := range map[string]string{
		"node_approvals.json": `{"nodes":{}}`,
		"empty.json":          ``,
		"list.json":           `[]`,
		"almost.json":         `{"subject_id":"x","granted":[],"fine_grained":{},"warnings":[],"updated_unix":1,"keys":{}}`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if checkPersistTarget(state, path) == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if checkPersistTarget(state, dir) == nil {
		t.Error("a folder must be refused")
	}
	// A link is refused even when it leads to a policy file. Windows needs a right for links, so it may be skipped there.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(policy, link); err == nil && checkPersistTarget(state, link) == nil {
		t.Error("a link must be refused")
	}
	// A folder in the path that is a link out of the state directory is refused too, for a file that does not exist yet.
	outside := filepath.Join(dir, "outside")
	if err := os.Symlink(t.TempDir(), outside); err == nil && checkPersistTarget(state, filepath.Join(outside, "new.json")) == nil {
		t.Error("a folder that leads out of the state directory must be refused")
	}
}

// TestUACLPersistFileRefusedOverHTTP proves that the refusal reaches the caller and changes neither file nor policy.
func TestUACLPersistFileRefusedOverHTTP(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-" + strings.Repeat("test-key-", 4)
	cfg.GatewayID = "gw-uacl-persist-01"
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")
	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	other := filepath.Join(dir, "missions.json")
	if err := os.WriteFile(other, []byte(`{"missions":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{cfg.StateFile, other} {
		body, _ := json.Marshal(map[string]any{"grant_scopes": []string{string(UaclDiagnosticsDebugRedacted)}, "persist_file": target})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/admin/uacl/policy", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.AdminKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || strings.Contains(string(answer), dir) {
			t.Fatalf("want 400 without a path, got %d %s", resp.StatusCode, answer)
		}
	}
	if raw, _ := os.ReadFile(other); string(raw) != `{"missions":[]}` {
		t.Fatalf("the other file was changed: %s", raw)
	}
	st := gw.getUACLMeshState()
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.policy.Granted[UaclDiagnosticsDebugRedacted] || st.policyFile != "" {
		t.Fatal("a refused request must not change the policy")
	}
}

package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func newWaveN11TestGateway(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	var keyBytes [24]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	adminKey := "adm-" + hex.EncodeToString(keyBytes[:])

	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = adminKey
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatalf("init: %v", err)
	}
	_, userKey, err := gw.Keys.Create("u-wave-n11", "user", nil, nil)
	if err != nil {
		t.Fatalf("create user key: %v", err)
	}
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(func() {
		srv.Close()
		gw.Close()
	})
	return srv, adminKey, userKey
}

func doWaveN11Req(t *testing.T, srv *httptest.Server, key, method, path string, rawBody []byte) (int, []byte) {
	t.Helper()
	var rdr *bytes.Reader
	if rawBody == nil {
		rdr = bytes.NewReader(nil)
	} else {
		rdr = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req: %v", err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

func TestWaveN11DiagnosticsDefaultOffAndAuthGated(t *testing.T) {
	t.Setenv(waveN11EnvFlag, "")
	srv, adminKey, userKey := newWaveN11TestGateway(t)

	routes := []struct{ method, path string }{
		{http.MethodGet, "/v1/admin/diagnostics/packages"},
		{http.MethodPost, "/v1/admin/diagnostics/safety"},
		{http.MethodPost, "/v1/admin/diagnostics/schedule"},
		{http.MethodPost, "/v1/admin/diagnostics/stage"},
	}

	for _, rt := range routes {
		if code, _ := doWaveN11Req(t, srv, "", rt.method, rt.path, []byte(`{}`)); code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauth: got %d want 401", rt.method, rt.path, code)
		}
		if code, _ := doWaveN11Req(t, srv, userKey, rt.method, rt.path, []byte(`{}`)); code != http.StatusForbidden {
			t.Fatalf("%s %s user: got %d want 403", rt.method, rt.path, code)
		}
		code, body := doWaveN11Req(t, srv, adminKey, rt.method, rt.path, []byte(`{}`))
		if code != http.StatusNotFound || !strings.Contains(string(body), "diagnostics_callers_off") {
			t.Fatalf("%s %s admin off: got %d body=%s", rt.method, rt.path, code, body)
		}
	}
}

func TestWaveN11DiagnosticsEnabledAllPackages(t *testing.T) {
	t.Setenv(waveN11EnvFlag, "1")
	srv, adminKey, userKey := newWaveN11TestGateway(t)

	// Auth and strict request checks while enabled.
	if code, _ := doWaveN11Req(t, srv, "", http.MethodGet, "/v1/admin/diagnostics/packages", nil); code != http.StatusUnauthorized {
		t.Fatalf("unauth enabled: got %d", code)
	}
	if code, _ := doWaveN11Req(t, srv, userKey, http.MethodGet, "/v1/admin/diagnostics/packages", nil); code != http.StatusForbidden {
		t.Fatalf("user enabled: got %d", code)
	}
	if code, _ := doWaveN11Req(t, srv, adminKey, http.MethodPost, "/v1/admin/diagnostics/packages", []byte(`{}`)); code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method: got %d", code)
	}
	if code, _ := doWaveN11Req(t, srv, adminKey, http.MethodPost, "/v1/admin/diagnostics/safety", []byte(`{"unknown":true}`)); code != http.StatusBadRequest {
		t.Fatalf("unknown field: got %d", code)
	}
	if code, _ := doWaveN11Req(t, srv, adminKey, http.MethodPost, "/v1/admin/diagnostics/safety", []byte(`{}{} `)); code != http.StatusBadRequest {
		t.Fatalf("trailing json: got %d", code)
	}

	// GET /v1/admin/diagnostics/packages
	code, body := doWaveN11Req(t, srv, adminKey, http.MethodGet, "/v1/admin/diagnostics/packages", nil)
	if code != http.StatusOK {
		t.Fatalf("packages: got %d body=%s", code, body)
	}
	var pkgResp struct {
		OK           bool `json:"ok"`
		PackageCount int  `json:"package_count"`
		ActiveShells int  `json:"active_shell_sessions"`
		MTLSChecks   struct {
			PlaintextRefused  bool `json:"plaintext_refused"`
			SkipVerifyRefused bool `json:"skip_verify_refused"`
			EmptyCertRefused  bool `json:"empty_cert_refused"`
		} `json:"mtls_checks"`
	}
	if err := json.Unmarshal(body, &pkgResp); err != nil {
		t.Fatalf("unmarshal packages: %v", err)
	}
	if !pkgResp.OK || pkgResp.PackageCount != 15 || pkgResp.ActiveShells != 0 ||
		!pkgResp.MTLSChecks.PlaintextRefused || !pkgResp.MTLSChecks.SkipVerifyRefused || !pkgResp.MTLSChecks.EmptyCertRefused {
		t.Fatalf("unexpected packages payload: %+v", pkgResp)
	}

	// POST /v1/admin/diagnostics/safety
	safetyReq, _ := json.Marshal(map[string]any{
		"ip":             "169.254.169.254",
		"cidr":           "127.0.0.0/8",
		"require_pq":     true,
		"pq_hybrid":      false,
		"role":           "admin",
		"action":         "admin",
		"mfa_verified":   false,
		"succeeded":      true,
		"consented":      true,
		"witnessed":      true,
		"value_stripped": true,
		"replay_steps":   []string{"step:alpha", "step:password=redacted"},
		"scan_tool":      "ruff",
		"scan_target":    "pkg/demo.py",
		"required_trust": "private",
	})
	code, body = doWaveN11Req(t, srv, adminKey, http.MethodPost, "/v1/admin/diagnostics/safety", safetyReq)
	if code != http.StatusOK {
		t.Fatalf("safety: got %d body=%s", code, body)
	}
	var safetyResp struct {
		Egressguard struct {
			IP struct {
				Allowed bool   `json:"Allowed"`
				Code    string `json:"Code"`
			} `json:"ip"`
			PostQuantum struct {
				Allowed bool   `json:"Allowed"`
				Code    string `json:"Code"`
			} `json:"post_quantum"`
			StepUp struct {
				Allowed bool   `json:"Allowed"`
				Code    string `json:"Code"`
			} `json:"step_up"`
		} `json:"egressguard"`
		Replayfilter struct {
			Accepted bool   `json:"Accepted"`
			Reason   string `json:"Reason"`
		} `json:"replayfilter"`
		Secscan struct {
			SARIFOk     bool   `json:"sarif_ok"`
			CommandOk   bool   `json:"command_ok"`
			NetworkMode string `json:"network_mode"`
			OfflineOnly bool   `json:"offline_only"`
		} `json:"secscan"`
		Shellsession struct {
			SpawningAllowed bool `json:"spawning_allowed_on_diag"`
			Listed          int  `json:"listed"`
		} `json:"shellsession"`
		Trustfilter struct {
			EligibleIDs []string `json:"eligible_ids"`
		} `json:"trustfilter"`
		MTLSPin struct {
			PlaintextRefused  bool `json:"plaintext_refused"`
			SkipVerifyRefused bool `json:"skip_verify_refused"`
		} `json:"mtlspin"`
	}
	if err := json.Unmarshal(body, &safetyResp); err != nil {
		t.Fatalf("unmarshal safety: %v", err)
	}
	if safetyResp.Egressguard.IP.Allowed || safetyResp.Egressguard.IP.Code != "address_not_allowed" {
		t.Fatalf("egressguard ip mismatch: %+v", safetyResp.Egressguard.IP)
	}
	if safetyResp.Egressguard.PostQuantum.Allowed || safetyResp.Egressguard.PostQuantum.Code != "post_quantum_required" {
		t.Fatalf("egressguard pq mismatch: %+v", safetyResp.Egressguard.PostQuantum)
	}
	if safetyResp.Egressguard.StepUp.Allowed || safetyResp.Egressguard.StepUp.Code != "mfa_required" {
		t.Fatalf("egressguard step_up mismatch: %+v", safetyResp.Egressguard.StepUp)
	}
	if safetyResp.Replayfilter.Accepted || safetyResp.Replayfilter.Reason != "residual_secret_pattern" {
		t.Fatalf("replayfilter mismatch: %+v", safetyResp.Replayfilter)
	}
	if !safetyResp.Secscan.SARIFOk || !safetyResp.Secscan.CommandOk || safetyResp.Secscan.NetworkMode != "net.none" || !safetyResp.Secscan.OfflineOnly {
		t.Fatalf("secscan mismatch: %+v", safetyResp.Secscan)
	}
	if safetyResp.Shellsession.SpawningAllowed || safetyResp.Shellsession.Listed != 0 {
		t.Fatalf("shellsession mismatch: %+v", safetyResp.Shellsession)
	}
	if len(safetyResp.Trustfilter.EligibleIDs) != 1 || safetyResp.Trustfilter.EligibleIDs[0] != "pool-private" {
		t.Fatalf("trustfilter mismatch: %+v", safetyResp.Trustfilter.EligibleIDs)
	}
	if !safetyResp.MTLSPin.PlaintextRefused || !safetyResp.MTLSPin.SkipVerifyRefused {
		t.Fatalf("mtlspin mismatch: %+v", safetyResp.MTLSPin)
	}

	// POST /v1/admin/diagnostics/schedule
	code, body = doWaveN11Req(t, srv, adminKey, http.MethodPost, "/v1/admin/diagnostics/schedule", []byte(`{}`))
	if code != http.StatusOK {
		t.Fatalf("schedule: got %d body=%s", code, body)
	}
	var schedResp struct {
		Fairsched struct {
			Order []string `json:"dequeue_order"`
		} `json:"fairsched"`
		SJFQueue struct {
			SelectedID string `json:"selected_id"`
		} `json:"sjfqueue"`
		CPURoute struct {
			Decision struct {
				Admitted bool   `json:"Admitted"`
				Lane     string `json:"Lane"`
			} `json:"decision"`
		} `json:"cpuroute"`
		WANPlace struct {
			Viable []struct {
				PeerID string `json:"PeerID"`
			} `json:"viable"`
		} `json:"wanplace"`
	}
	if err := json.Unmarshal(body, &schedResp); err != nil {
		t.Fatalf("unmarshal schedule: %v", err)
	}
	if len(schedResp.Fairsched.Order) != 2 || schedResp.Fairsched.Order[0] != "fg-1" {
		t.Fatalf("fairsched order mismatch: %+v", schedResp.Fairsched.Order)
	}
	if schedResp.SJFQueue.SelectedID != "long-batch" {
		t.Fatalf("sjfqueue anti-starvation mismatch: %+v", schedResp.SJFQueue)
	}
	if !schedResp.CPURoute.Decision.Admitted || schedResp.CPURoute.Decision.Lane != "native-cpu" {
		t.Fatalf("cpuroute mismatch: %+v", schedResp.CPURoute.Decision)
	}
	if len(schedResp.WANPlace.Viable) != 1 || schedResp.WANPlace.Viable[0].PeerID != "peer-fast-lan" {
		t.Fatalf("wanplace mismatch: %+v", schedResp.WANPlace.Viable)
	}

	// POST /v1/admin/diagnostics/stage (blocked stagegate + stale stageckpt + CWE-94 peeradvcap)
	stageReq, _ := json.Marshal(map[string]any{
		"stage_kind": "draft",
		"licence_ok": false,
		"trust_ok":   true,
		"prev_epoch": 3,
		"next_epoch": 2,
		"umfs_receipt": map[string]any{
			"unrolled_loop_passes":              2,
			"conditional_factual_precision_bps": 9000,
			"custom_python_plugin_required":     true,
			"weights_license":                   "Apache-2.0",
		},
	})
	code, body = doWaveN11Req(t, srv, adminKey, http.MethodPost, "/v1/admin/diagnostics/stage", stageReq)
	if code != http.StatusOK {
		t.Fatalf("stage: got %d body=%s", code, body)
	}
	var stageResp struct {
		Stagelease struct {
			VerifyOK      bool `json:"verify_ok"`
			StaleRejected bool `json:"stale_rejected"`
			FailedCount   int  `json:"failed_count"`
		} `json:"stagelease"`
		Stagegate struct {
			Contacted    bool `json:"contacted"`
			ContactCalls int  `json:"contact_calls"`
		} `json:"stagegate"`
		Stageckpt struct {
			VerifyBytesOk bool   `json:"verify_bytes_ok"`
			MigrateOk     bool   `json:"migrate_ok"`
			MigrateError  string `json:"migrate_error"`
		} `json:"stageckpt"`
		Squaregate struct {
			Decision struct {
				Admitted bool `json:"Admitted"`
			} `json:"decision"`
		} `json:"squaregate"`
		Peeradvcap struct {
			SelectedPeers []struct {
				PeerID string `json:"peer_id"`
			} `json:"selected_peers"`
			UMFSError string `json:"umfs_error"`
		} `json:"peeradvcap"`
	}
	if err := json.Unmarshal(body, &stageResp); err != nil {
		t.Fatalf("unmarshal stage: %v", err)
	}
	if !stageResp.Stagelease.VerifyOK || !stageResp.Stagelease.StaleRejected || stageResp.Stagelease.FailedCount != 1 {
		t.Fatalf("stagelease mismatch: %+v", stageResp.Stagelease)
	}
	if stageResp.Stagegate.Contacted || stageResp.Stagegate.ContactCalls != 0 {
		t.Fatalf("stagegate mismatch: %+v", stageResp.Stagegate)
	}
	if !stageResp.Stageckpt.VerifyBytesOk || stageResp.Stageckpt.MigrateOk || stageResp.Stageckpt.MigrateError == "" {
		t.Fatalf("stageckpt mismatch: %+v", stageResp.Stageckpt)
	}
	if !stageResp.Squaregate.Decision.Admitted {
		t.Fatalf("squaregate mismatch: %+v", stageResp.Squaregate)
	}
	if len(stageResp.Peeradvcap.SelectedPeers) != 1 || stageResp.Peeradvcap.SelectedPeers[0].PeerID != "peer-q8" {
		t.Fatalf("peeradvcap selected mismatch: %+v", stageResp.Peeradvcap.SelectedPeers)
	}
	if !strings.Contains(stageResp.Peeradvcap.UMFSError, "CWE-94") {
		t.Fatalf("peeradvcap cwe-94 mismatch: %+v", stageResp.Peeradvcap)
	}
}

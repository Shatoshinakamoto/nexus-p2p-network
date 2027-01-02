package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave4RoutesAuthValidationPhysicsAndGovernance(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-wave4-" + strings.Repeat("9a", 16)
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
	_, userA, err := gw.Keys.Create("tenant-a", "user", nil, nil)
	if err != nil {
		t.Fatalf("key A: %v", err)
	}
	_, userB, err := gw.Keys.Create("tenant-b", "user", nil, nil)
	if err != nil {
		t.Fatalf("key B: %v", err)
	}
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(func() {
		srv.Close()
		gw.Close()
	})

	do := func(key, method, path string, body any) (int, http.Header, map[string]any) {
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
		return resp.StatusCode, resp.Header, out
	}

	routes := []string{
		"/v1/agent/waits/dag/plan",
		"/v1/agent/waits/dag/step",
		"/v1/agent/waits/dag/wake",
		"/v1/telemetry/physics",
		"/v1/governance/repro-capsule",
		"/v1/governance/canary-probe",
		"/v1/governance/openlife-eval",
		"/v1/governance/residency-hhi",
	}

	// 1. All 8 routes reject unauthenticated callers with 401 and GET with 405.
	for _, path := range routes {
		if st, _, _ := do("", http.MethodPost, path, map[string]any{}); st != 401 {
			t.Fatalf("expected 401 unauth on %s, got %d", path, st)
		}
		if st, _, _ := do(userA, http.MethodGet, path, nil); st != 405 {
			t.Fatalf("expected 405 GET on %s, got %d", path, st)
		}
		if st, _, _ := do(userA, http.MethodPost, path, map[string]any{"unexpected_field": 1}); st != 400 {
			t.Fatalf("expected 400 unknown field on %s, got %d", path, st)
		}
	}

	// 2. WaitDAG v2 plan / step / wake + cross-tenant 404.
	st, _, plan := do(userA, http.MethodPost, "/v1/agent/waits/dag/plan", map[string]any{
		"session_id": "sess-w4",
		"timers": []map[string]any{
			{"timer_id": "t-build", "duration_secs": 120, "remaining_secs": 120, "wake_on": []string{"build_ok"}, "active": true},
		},
		"subtasks": []map[string]any{
			{"subtask_id": "sub-merge", "kind": "p2p_map_merge", "depends_on": []string{}, "blocked_by_timers": []string{"t-build"}, "priority": 100, "interrupts_foreground": false, "completed": false},
			{"subtask_id": "sub-fg", "kind": "dag_route", "depends_on": []string{}, "blocked_by_timers": []string{}, "priority": 90, "interrupts_foreground": true, "completed": false},
			{"subtask_id": "sub-docs", "kind": "dag_route", "depends_on": []string{}, "blocked_by_timers": []string{}, "priority": 10, "interrupts_foreground": false, "completed": false},
		},
	})
	if st != 200 || plan["interrupts_foreground"] != false {
		t.Fatalf("dag plan failed: %d %v", st, plan)
	}
	if sched := plan["schedule"].(map[string]any); sched["selected_subtask_id"] != "sub-docs" {
		t.Fatalf("expected sub-docs selected, got %v", sched)
	}

	if st, _, _ := do(userB, http.MethodPost, "/v1/agent/waits/dag/step", map[string]any{"session_id": "sess-w4", "elapsed_secs": 10}); st != 404 {
		t.Fatalf("expected 404 cross-tenant dag step, got %d", st)
	}

	st, _, step := do(userA, http.MethodPost, "/v1/agent/waits/dag/step", map[string]any{"session_id": "sess-w4", "elapsed_secs": 20})
	if st != 200 || step["interrupts_foreground"] != false {
		t.Fatalf("dag step failed: %d %v", st, step)
	}

	st, _, wake := do(userA, http.MethodPost, "/v1/agent/waits/dag/wake", map[string]any{"session_id": "sess-w4", "event_id": "build_ok"})
	if st != 200 || wake["schedule"].(map[string]any)["selected_subtask_id"] != "sub-merge" {
		t.Fatalf("expected sub-merge after wake, got %d %v", st, wake)
	}

	// 3. Telemetry physics: 200 healthy, 429 Retry-After at rho >= 0.8, FLM-05 RAM floor.
	st, _, physOK := do(userA, http.MethodPost, "/v1/telemetry/physics", map[string]any{
		"utilization_rho":      0.5,
		"free_os_ram_mib":      4096,
		"nvme_free_gib":        64,
		"loop_counts_in_batch": []int{2, 2},
		"kv_buckets_bytes": map[string]int64{
			"weights":  1024,
			"ssm":      256,
			"hot_kv":   512,
			"cold_ssd": 2048,
		},
	})
	if st != 200 || physOK["ok"] != true {
		t.Fatalf("expected 200 healthy physics, got %d %v", st, physOK)
	}
	evalOK := physOK["evaluation"].(map[string]any)
	if evalOK["total_kv_bytes"].(float64) != 3840 || evalOK["admitted"] != true {
		t.Fatalf("unexpected physics eval: %v", evalOK)
	}

	st, hdr, physShed := do(userA, http.MethodPost, "/v1/telemetry/physics", map[string]any{
		"utilization_rho":      0.85,
		"free_os_ram_mib":      512,
		"nvme_free_gib":        32,
		"loop_counts_in_batch": []int{2, 2},
		"kv_buckets_bytes": map[string]int64{
			"weights": 100, "ssm": 100, "hot_kv": 100, "cold_ssd": 100,
		},
	})
	if st != 429 || hdr.Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After at rho=0.85, got %d hdr=%q body=%v", st, hdr.Get("Retry-After"), physShed)
	}
	evalShed := physShed["evaluation"].(map[string]any)
	if evalShed["flm05_paused"] != true || evalShed["admitted"] != false {
		t.Fatalf("expected flm05_paused=true admitted=false, got %v", evalShed)
	}

	// 4. Repro capsule redaction + SHA-256.
	fakeToken := "sk" + "-" + strings.Repeat("Z1", 12)
	st, _, capResp := do(userA, http.MethodPost, "/v1/governance/repro-capsule", map[string]any{
		"incident_id":     "inc-w4-1",
		"component":       "gateway",
		"summary":         "failed auth " + fakeToken,
		"logs":            []string{"tok=" + fakeToken},
		"env":             map[string]string{"API_TOKEN": "dyn" + strings.Repeat("q", 18)},
		"created_at_unix": 1735689600,
	})
	if st != 200 {
		t.Fatalf("repro-capsule failed: %d %v", st, capResp)
	}
	capObj := capResp["capsule"].(map[string]any)
	if capObj["format"] != "nxcapsule" || len(capObj["digest_sha256"].(string)) != 64 {
		t.Fatalf("unexpected capsule: %v", capObj)
	}
	rawCap, _ := json.Marshal(capObj)
	if strings.Contains(string(rawCap), fakeToken) {
		t.Fatalf("capsule leaked raw token")
	}

	// 5. Canary probe 2-probe demotion.
	st, _, c1 := do(userA, http.MethodPost, "/v1/governance/canary-probe", map[string]any{
		"service_id":      "svc-model",
		"last_known_good": "v1.0.0",
		"probe":           map[string]any{"candidate_version": "v1.1.0", "status_code": 502, "drift_score": 0.02},
	})
	if st != 200 || c1["decision"].(map[string]any)["demoted"] != false {
		t.Fatalf("expected probe 1 warning, got %d %v", st, c1)
	}
	st, _, c2 := do(userA, http.MethodPost, "/v1/governance/canary-probe", map[string]any{
		"service_id":      "svc-model",
		"last_known_good": "v1.0.0",
		"probe":           map[string]any{"candidate_version": "v1.1.0", "status_code": 200, "drift_score": 0.0, "has_nan": true},
	})
	dec2 := c2["decision"].(map[string]any)
	if st != 200 || dec2["demoted"] != true || dec2["active_version"] != "v1.0.0" || len(dec2["receipt_sha256"].(string)) != 64 {
		t.Fatalf("expected probe 2 demotion to v1.0.0, got %d %v", st, c2)
	}

	// 6. OpenLife safety evaluation.
	st, _, ol := do(userA, http.MethodPost, "/v1/governance/openlife-eval", map[string]any{
		"default_enabled":                true,
		"wake_interval_secs":             120,
		"daily_spend_cap_micro_credits":  5000,
		"captcha_encountered":            true,
		"unsolicited_tokens":             []string{"meme-drop-1"},
		"attempt_auto_claim_unsolicited": true,
	})
	olEval := ol["evaluation"].(map[string]any)
	if st != 200 || olEval["state"] != "PAUSED_NEEDS_HUMAN" || olEval["auto_claimed"] != false {
		t.Fatalf("expected PAUSED_NEEDS_HUMAN & auto_claimed=false, got %d %v", st, ol)
	}

	// 7. Residency & HHI alert.
	st, _, rh := do(userA, http.MethodPost, "/v1/governance/residency-hhi", map[string]any{
		"data_residency":   "private",
		"target_residency": "public",
		"provider_shares":  []float64{70, 20, 10},
	})
	rhEval := rh["evaluation"].(map[string]any)
	if st != 200 || rhEval["allowed"] != false || rhEval["hhi_alert"] != true {
		t.Fatalf("expected residency blocked & hhi_alert=true, got %d %v", st, rh)
	}
}

func TestWaitDagImportExportRoutes(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-dagio-" + strings.Repeat("4b", 16)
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
	_, userA, err := gw.Keys.Create("tenant-a", "user", nil, nil)
	if err != nil {
		t.Fatalf("key A: %v", err)
	}
	_, userB, err := gw.Keys.Create("tenant-b", "user", nil, nil)
	if err != nil {
		t.Fatalf("key B: %v", err)
	}
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(func() {
		srv.Close()
		gw.Close()
	})

	doRaw := func(key, method, path string, raw string) (int, http.Header, []byte) {
		var body io.Reader
		if raw != "" {
			body = strings.NewReader(raw)
		}
		req, _ := http.NewRequest(method, srv.URL+path, body)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		if raw != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, data
	}

	// 1. Auth and method enforcement.
	if st, _, _ := doRaw("", http.MethodPost, "/v1/agent/waits/dag/import", `{}`); st != 401 {
		t.Fatalf("expected 401 unauth import, got %d", st)
	}
	if st, _, _ := doRaw("", http.MethodGet, "/v1/agent/waits/dag/export?session_id=s1", ""); st != 401 {
		t.Fatalf("expected 401 unauth export, got %d", st)
	}
	if st, _, _ := doRaw(userA, http.MethodGet, "/v1/agent/waits/dag/import", ""); st != 405 {
		t.Fatalf("expected 405 GET import, got %d", st)
	}
	if st, _, _ := doRaw(userA, http.MethodPost, "/v1/agent/waits/dag/export?session_id=s1", `{}`); st != 405 {
		t.Fatalf("expected 405 POST export, got %d", st)
	}

	// 2. Strict query validation on export.
	for _, badPath := range []string{
		"/v1/agent/waits/dag/export",
		"/v1/agent/waits/dag/export?session_id=",
		"/v1/agent/waits/dag/export?session_id=a&session_id=b",
		"/v1/agent/waits/dag/export?session_id=a&extra=1",
		"/v1/agent/waits/dag/export?session_id=bad/id",
	} {
		if st, _, body := doRaw(userA, http.MethodGet, badPath, ""); st != 400 {
			t.Fatalf("expected 400 on %s, got %d (%s)", badPath, st, body)
		}
	}

	// 3. Valid import -> export -> re-import round-trip.
	validSnap := `{"schema":"nexus.wait_state.v1","session_id":"sess-io-01","timers":[{"timer_id":"t-build","duration_secs":300,"remaining_secs":180,"wake_on":["ci_done"],"active":true}],"subtasks":[{"subtask_id":"sub-merge","kind":"p2p_map_merge","depends_on":[],"blocked_by_timers":["t-build"],"priority":100,"interrupts_foreground":false,"completed":false},{"subtask_id":"sub-docs","kind":"dag_route","depends_on":[],"blocked_by_timers":[],"priority":50,"interrupts_foreground":false,"completed":false}]}`
	st, _, impBody := doRaw(userA, http.MethodPost, "/v1/agent/waits/dag/import", validSnap)
	if st != 200 {
		t.Fatalf("import failed: %d %s", st, impBody)
	}
	var impResp map[string]any
	if err := json.Unmarshal(impBody, &impResp); err != nil {
		t.Fatalf("decode import response: %v", err)
	}
	if impResp["schema"] != "nexus.wait_state.v1" || impResp["interrupts_foreground"] != false {
		t.Fatalf("unexpected import response: %v", impResp)
	}
	if impResp["schedule"].(map[string]any)["selected_subtask_id"] != "sub-docs" {
		t.Fatalf("expected sub-docs selected, got %v", impResp["schedule"])
	}

	st, hdr, expBody := doRaw(userA, http.MethodGet, "/v1/agent/waits/dag/export?session_id=sess-io-01", "")
	if st != 200 {
		t.Fatalf("export failed: %d %s", st, expBody)
	}
	if hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected export headers: %v", hdr)
	}
	if bytes.Contains(expBody, []byte("null")) {
		t.Fatalf("export contained null slice: %s", expBody)
	}
	// Re-importing exported canonical JSON must succeed cleanly.
	if st, _, body := doRaw(userA, http.MethodPost, "/v1/agent/waits/dag/import", string(expBody)); st != 200 {
		t.Fatalf("re-import of exported snapshot failed: %d %s", st, body)
	}

	// 4. Strict tenant isolation: cross-tenant export returns identical 404 to missing session (CWE-639 / CWE-203).
	stCross, _, bodyCross := doRaw(userB, http.MethodGet, "/v1/agent/waits/dag/export?session_id=sess-io-01", "")
	stMiss, _, bodyMiss := doRaw(userB, http.MethodGet, "/v1/agent/waits/dag/export?session_id=sess-missing-99", "")
	if stCross != 404 || stMiss != 404 || !bytes.Equal(bodyCross, bodyMiss) {
		t.Fatalf("expected identical 404 cross=%d(%s) miss=%d(%s)", stCross, bodyCross, stMiss, bodyMiss)
	}
	// Tenant B importing same session_id must not overwrite tenant A's snapshot.
	tenantBSnap := `{"schema":"nexus.wait_state.v1","session_id":"sess-io-01","timers":[],"subtasks":[]}`
	if st, _, body := doRaw(userB, http.MethodPost, "/v1/agent/waits/dag/import", tenantBSnap); st != 200 {
		t.Fatalf("tenant B import failed: %d %s", st, body)
	}
	st, _, expAfterB := doRaw(userA, http.MethodGet, "/v1/agent/waits/dag/export?session_id=sess-io-01", "")
	if st != 200 || !bytes.Contains(expAfterB, []byte("t-build")) {
		t.Fatalf("tenant A snapshot altered by tenant B: %d %s", st, expAfterB)
	}

	// 5. Validation rejections: cycle, duration 0/901, unknown field, trailing JSON, invalid session_id, oversized, >32 active timers.
	badInputs := []struct {
		name string
		body string
		want int
	}{
		{"cycle", `{"schema":"nexus.wait_state.v1","session_id":"s-cyc","timers":[],"subtasks":[{"subtask_id":"a","kind":"dag_route","depends_on":["b"],"blocked_by_timers":[],"priority":1,"interrupts_foreground":false,"completed":false},{"subtask_id":"b","kind":"dag_route","depends_on":["a"],"blocked_by_timers":[],"priority":1,"interrupts_foreground":false,"completed":false}]}`, 400},
		{"duration_zero", `{"schema":"nexus.wait_state.v1","session_id":"s-dur0","timers":[{"timer_id":"t1","duration_secs":0,"remaining_secs":0,"wake_on":[],"active":true}],"subtasks":[]}`, 400},
		{"duration_901", `{"schema":"nexus.wait_state.v1","session_id":"s-dur901","timers":[{"timer_id":"t1","duration_secs":901,"remaining_secs":901,"wake_on":[],"active":true}],"subtasks":[]}`, 400},
		{"invalid_session_id", `{"schema":"nexus.wait_state.v1","session_id":"bad/id","timers":[],"subtasks":[]}`, 400},
		{"unknown_field", `{"schema":"nexus.wait_state.v1","session_id":"s-unk","timers":[],"subtasks":[],"extra":true}`, 400},
		{"trailing_json", `{"schema":"nexus.wait_state.v1","session_id":"s-trl","timers":[],"subtasks":[]} 1`, 400},
		{"oversized", strings.Repeat(" ", (64<<10)+1), 413},
	}
	for _, tc := range badInputs {
		if st, _, body := doRaw(userA, http.MethodPost, "/v1/agent/waits/dag/import", tc.body); st != tc.want {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.want, st, body)
		}
	}

	var manyTimers strings.Builder
	manyTimers.WriteString(`{"schema":"nexus.wait_state.v1","session_id":"s-33","timers":[`)
	for i := 0; i < 33; i++ {
		if i > 0 {
			manyTimers.WriteByte(',')
		}
		fmt.Fprintf(&manyTimers, `{"timer_id":"t-%02d","duration_secs":60,"remaining_secs":60,"wake_on":[],"active":true}`, i)
	}
	manyTimers.WriteString(`],"subtasks":[]}`)
	if st, _, body := doRaw(userA, http.MethodPost, "/v1/agent/waits/dag/import", manyTimers.String()); st != 429 {
		t.Fatalf("33 active timers: expected 429, got %d (%s)", st, body)
	}
}

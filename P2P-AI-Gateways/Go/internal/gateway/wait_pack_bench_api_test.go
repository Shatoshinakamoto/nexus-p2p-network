package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestWaitPackBenchRoutesAuthIsolationAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-wait-pack-bench-test-0123456789"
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

	// Unauthenticated callers rejected before dispatch.
	if st, _ := do("", http.MethodGet, "/v1/packs", nil); st != 401 {
		t.Fatalf("expected 401 unauthenticated /v1/packs, got %d", st)
	}
	if st, _ := do("", http.MethodGet, "/v1/agent/waits", nil); st != 401 {
		t.Fatalf("expected 401 unauthenticated /v1/agent/waits, got %d", st)
	}

	// Register wait timer as tenant A and verify tenant B cannot cancel it (CWE-639).
	st, created := do(userA, http.MethodPost, "/v1/agent/waits", map[string]any{
		"label":         "compile",
		"duration_secs": 120,
		"wake_on":       []string{"build-done"},
	})
	if st != 201 {
		t.Fatalf("expected 201 registering wait, got %d (%v)", st, created)
	}
	waitObj := created["wait"].(map[string]any)
	waitID := waitObj["ID"].(string)

	if st, _ := do(userB, http.MethodDelete, "/v1/agent/waits/"+waitID, nil); st != 404 {
		t.Fatalf("expected 404 cross-tenant cancel, got %d", st)
	}

	// Duration ceiling enforced (CWE-400).
	if st, _ := do(userA, http.MethodPost, "/v1/agent/waits", map[string]any{
		"label":         "too-long",
		"duration_secs": 901,
	}); st != 400 {
		t.Fatalf("expected 400 duration > 900s, got %d", st)
	}

	// Ready tasks unblocks after event wake.
	st, rdy := do(userA, http.MethodPost, "/v1/agent/waits/ready", map[string]any{
		"tasks": []map[string]any{
			{"ID": "doc", "BlockedBy": []string{}},
			{"ID": "test", "BlockedBy": []string{waitID}},
		},
	})
	if st != 200 || len(rdy["ready_ids"].([]any)) != 1 {
		t.Fatalf("expected only doc ready before event, got %d (%v)", st, rdy)
	}
	if st, woken := do(userA, http.MethodPost, "/v1/agent/waits/event", map[string]any{"event_id": "build-done"}); st != 200 || woken["woken_count"].(float64) != 1 {
		t.Fatalf("expected 1 woken wait, got %d (%v)", st, woken)
	}
	if st, rdy := do(userA, http.MethodPost, "/v1/agent/waits/ready", map[string]any{
		"tasks": []map[string]any{
			{"ID": "doc", "BlockedBy": []string{}},
			{"ID": "test", "BlockedBy": []string{waitID}},
		},
	}); st != 200 || len(rdy["ready_ids"].([]any)) != 2 {
		t.Fatalf("expected 2 ready tasks after event, got %d (%v)", st, rdy)
	}

	// Packs endpoint returns 10 deny-by-default packs.
	if st, packs := do(userA, http.MethodGet, "/v1/packs", nil); st != 200 || packs["count"].(float64) != 10 {
		t.Fatalf("expected 10 packs, got %d (%v)", st, packs)
	}

	// SPEC2PROJ validation accepts acyclic DAG and rejects cycle / traversal.
	if st, res := do(userA, http.MethodPost, "/v1/spec2proj/validate", map[string]any{
		"tasks": []map[string]any{
			{"ID": "a", "OwnedFiles": []string{"src/a.go"}},
			{"ID": "b", "DependsOn": []string{"a"}, "OwnedFiles": []string{"src/b.go"}},
		},
	}); st != 200 || res["task_count"].(float64) != 2 {
		t.Fatalf("expected valid DAG 200, got %d (%v)", st, res)
	}
	if st, _ := do(userA, http.MethodPost, "/v1/spec2proj/validate", map[string]any{
		"tasks": []map[string]any{
			{"ID": "a", "OwnedFiles": []string{"../secret"}},
		},
	}); st != 422 {
		t.Fatalf("expected 422 for traversal path, got %d", st)
	}

	// Bench badges keep task score and judge MAE strictly separated.
	st, badges := do(userA, http.MethodPost, "/v1/bench/badges", map[string]any{
		"alias_check": "MEA",
		"summary": map[string]any{
			"TaskScoreMicro": 820000,
			"HasTaskScore":   true,
			"JudgeMAEMicro":  90000,
			"HasJudgeMAE":    true,
		},
		"calibration": map[string]any{
			"Items":          20,
			"MAEMicro":       90000,
			"AgreementMicro": 800000,
		},
	})
	if st != 200 || badges["alias_warning"].(string) == "" || badges["judge_weight_micro"].(float64) <= 0 {
		t.Fatalf("unexpected bench badges response: %d (%v)", st, badges)
	}
	if len(badges["badges"].([]any)) != 2 {
		t.Fatalf("expected 2 separated badges, got %v", badges["badges"])
	}

	// WaitBoard MCP tool listing (5 WaitBoard + 3 WaitDAG v2) and tenant-bound dispatch.
	if st, tools := do(userA, http.MethodGet, "/v1/agent/waits/mcp-tools", nil); st != 200 || tools["count"].(float64) != 8 {
		t.Fatalf("expected 8 wait MCP tools, got %d (%v)", st, tools)
	}
	if st, res := do(userA, http.MethodPost, "/v1/agent/waits/mcp-call", map[string]any{
		"tool":      "nexus_wait_list",
		"arguments": map[string]any{},
	}); st != 200 || res["ok"] != true {
		t.Fatalf("expected mcp-call list 200, got %d (%v)", st, res)
	}

	// Dynamic custom domain pack manifest validator.
	validPack := `{"schema":"nexus.custom-domain-packs.v1","packs":[{"id":"pack-robotics-ros2","title":"Robotics","default_enabled":false,"silent_download_allowed":false,"requires_draft_banner":true,"opt_in_mcp_ids":["core-fs"],"model_role_slots":["coder"],"supported_hardware":["nvidia-cuda"]}]}`
	if st, res := do(userA, http.MethodPost, "/v1/packs/validate-custom", map[string]any{"json": validPack}); st != 200 || res["count"].(float64) != 1 {
		t.Fatalf("expected valid custom pack 200, got %d (%v)", st, res)
	}
	badPack := `{"schema":"nexus.custom-domain-packs.v1","packs":[{"id":"pack-robotics-ros2","title":"Robotics","default_enabled":false,"silent_download_allowed":true,"requires_draft_banner":true,"opt_in_mcp_ids":["core-fs"],"model_role_slots":["coder"],"supported_hardware":["nvidia-cuda"]}]}`
	if st, _ := do(userA, http.MethodPost, "/v1/packs/validate-custom", map[string]any{"json": badPack}); st != 422 {
		t.Fatalf("expected 422 for silent_download_allowed=true, got %d", st)
	}

	// Calibrated rubric distillation gate enforces draft-only banner cap at 3.
	if st, res := do(userA, http.MethodPost, "/v1/bench/distill-gate", map[string]any{
		"rubric_id":        "spatial-cad-blueprint-v2",
		"raw_score":        9,
		"has_draft_banner": false,
		"cal_items":        50,
		"judge_mae_micro":  100000,
		"agreement_micro":  850000,
	}); st != 200 || res["decision"].(map[string]any)["accepted"] != false {
		t.Fatalf("expected distill-gate refusal without draft banner, got %d (%v)", st, res)
	}
}

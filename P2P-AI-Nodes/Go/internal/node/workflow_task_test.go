package node

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupWorkflowNode(t *testing.T, allowEgress bool, maxArtBytes int64) (*MockGateway, *MockOllama, *Node) {
	t.Helper()
	gw := NewMockGateway()
	ol := NewMockOllama(map[string]string{"qwen2.5-coder:7b": d1})
	t.Cleanup(func() { gw.Close(); ol.Close() })
	cfgJSON, _ := json.Marshal(map[string]any{
		"node_name":              "wf-node",
		"gateway_url":            gw.URL,
		"gateway_id":             "gw-1",
		"gateway_public_key_hex": hexStr(gw.Pub),
		"identity_key_file":      filepath.Join(t.TempDir(), "k"),
		"ollama_url":             ol.URL,
		"status_listen":          "",
		"hardware":               map[string]any{"cpu_cores": 4, "ram_gb": 16},
		"max_cpu_util_pct":       100,
		"max_ram_util_pct":       100,
		"workflow_worker": map[string]any{
			"enabled":              true,
			"max_tokens":           4096,
			"max_wall_ms":          30000,
			"max_artifact_bytes":   maxArtBytes,
			"allow_egress":         allowEgress,
			"allowed_models":       []string{"qwen2.5-coder:7b"},
			"allowed_capabilities": []string{"read", "reason"},
		},
	})
	cfg, err := ParseConfig(cfgJSON)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Shutdown)
	return gw, ol, n
}

func makeWorkflowEnv(workerID, leaseID string, issuedAt, expiresAt time.Time) map[string]any {
	return map[string]any{
		"tenant_id":        "tenant-alpha",
		"requested_egress": "none",
		"model":            "qwen2.5-coder:7b",
		"prompt":           "audit this module",
		"artifact_name":    "audit-report.json",
		"lease": map[string]any{
			"lease_id":           leaseID,
			"job_id":             "job-101",
			"task_id":            "task-audit",
			"worker_id":          workerID,
			"issued_at":          issuedAt.Format(time.RFC3339),
			"expires_at":         expiresAt.Format(time.RFC3339),
			"capability_grants":  []string{"read", "reason"},
			"policy_snapshot_id": "pol-snap-1",
			"attempt_id":         "att-1",
			"budget": map[string]any{
				"max_output_tokens": 2048,
				"max_wall_time_ms":  10000,
			},
		},
		"task": map[string]any{
			"task_id":               "task-audit",
			"kind":                  "analysis",
			"input_artifacts":       []any{},
			"required_capabilities": []string{"read"},
			"depends_on":            []string{},
			"budget": map[string]any{
				"max_output_tokens":  2048,
				"max_wall_time_ms":   10000,
				"max_artifact_bytes": 65536,
			},
		},
	}
}

func TestWorkflowWorkerDisabledByDefault(t *testing.T) {
	gw, _, n := setup(t)
	gw.Send(cmd("wf-off", "run_workflow_task", map[string]any{}), EnvOpts{})
	cycle(t, n)
	res := gw.Result("wf-off")
	if res == nil || res["ok"] != false || errCode(res) != "permission_denied" {
		t.Fatalf("expected permission_denied when disabled, got %#v", res)
	}
}

func TestWorkflowWorkerCapabilitiesAdvertised(t *testing.T) {
	gw, _, n := setupWorkflowNode(t, false, 1<<20)
	cycle(t, n)
	feats, _ := gw.Caps["features"].([]any)
	found := false
	for _, f := range feats {
		if f == workflowFeature {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected %q in capabilities features, got %#v", workflowFeature, feats)
	}
}

func TestWorkflowWorkerDispatchBoundaryEnforcement(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	t.Run("accepts valid lease and emits sha256 receipt then rejects replay", func(t *testing.T) {
		gw, _, n := setupWorkflowNode(t, false, 1<<20)
		n.wf.nowFn = func() time.Time { return fixedNow }
		cycle(t, n)

		body := makeWorkflowEnv(n.Ident.PeerID, "lease-ok-1", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		gw.Send(cmd("wf-ok", "run_workflow_task", body), EnvOpts{})
		cycle(t, n)
		waitFor(t, func() bool { return gw.Result("wf-ok") != nil })
		res := gw.Result("wf-ok")
		if res == nil || res["ok"] != true {
			t.Fatalf("expected ok result, got %#v", res)
		}
		rcpt, _ := res["workflow_receipt"].(map[string]any)
		if rcpt == nil || rcpt["artifact_name"] != "audit-report.json" || len(str(rcpt, "output_sha256")) != 64 {
			t.Fatalf("unexpected receipt %#v", rcpt)
		}

		// Replay of exact same lease_id must be rejected at the worker boundary.
		gw.Send(cmd("wf-replay", "run_workflow_task", body), EnvOpts{})
		cycle(t, n)
		repRes := gw.Result("wf-replay")
		if repRes == nil || repRes["ok"] != false || !strings.Contains(errMsg(repRes), "replayed") {
			t.Fatalf("expected replay refusal, got %#v", repRes)
		}
	})

	t.Run("rejects expired lease, wrong worker_id, shell/egress/cap escalation, traversal, and oversize artifact", func(t *testing.T) {
		gw, _, n := setupWorkflowNode(t, false, 2048)
		n.wf.nowFn = func() time.Time { return fixedNow }
		cycle(t, n)

		// 1. Expired lease
		expired := makeWorkflowEnv(n.Ident.PeerID, "lease-exp", fixedNow.Add(-10*time.Minute), fixedNow.Add(-time.Second))
		gw.Send(cmd("wf-exp", "run_workflow_task", expired), EnvOpts{})

		// 2. Wrong worker identity
		wrongWorker := makeWorkflowEnv("other-worker-id", "lease-wrk", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		gw.Send(cmd("wf-wrk", "run_workflow_task", wrongWorker), EnvOpts{})

		// 3. Disallowed capability not in worker policy
		badCap := makeWorkflowEnv(n.Ident.PeerID, "lease-cap", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		badCap["task"].(map[string]any)["required_capabilities"] = []string{"write"}
		badCap["lease"].(map[string]any)["capability_grants"] = []string{"read", "write"}
		gw.Send(cmd("wf-cap", "run_workflow_task", badCap), EnvOpts{})

		// 4. Shell escalation
		shellReq := makeWorkflowEnv(n.Ident.PeerID, "lease-sh", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		shellReq["task"].(map[string]any)["kind"] = "shell"
		gw.Send(cmd("wf-sh", "run_workflow_task", shellReq), EnvOpts{})

		// 5. Egress escalation
		egressReq := makeWorkflowEnv(n.Ident.PeerID, "lease-eg", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		egressReq["requested_egress"] = "public"
		gw.Send(cmd("wf-eg", "run_workflow_task", egressReq), EnvOpts{})

		// 6. Path traversal artifact filename
		trav := makeWorkflowEnv(n.Ident.PeerID, "lease-trv", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		trav["artifact_name"] = "../escape.json"
		gw.Send(cmd("wf-trv", "run_workflow_task", trav), EnvOpts{})

		// 7. Oversized artifact budget (> 2048)
		big := makeWorkflowEnv(n.Ident.PeerID, "lease-big", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		big["task"].(map[string]any)["budget"].(map[string]any)["max_artifact_bytes"] = 1048576
		gw.Send(cmd("wf-big", "run_workflow_task", big), EnvOpts{})

		cycle(t, n)

		for _, tc := range []struct {
			cid  string
			code string
		}{
			{"wf-exp", "permission_denied"},
			{"wf-wrk", "permission_denied"},
			{"wf-cap", "permission_denied"},
			{"wf-sh", "permission_denied"},
			{"wf-eg", "permission_denied"},
			{"wf-trv", "invalid_argument"},
			{"wf-big", "resource_exhausted"},
		} {
			res := gw.Result(tc.cid)
			if res == nil || res["ok"] != false || errCode(res) != tc.code {
				t.Errorf("%s: want fail code %q, got %#v", tc.cid, tc.code, res)
			}
		}
	})

	t.Run("cancels in-flight workflow task cleanly", func(t *testing.T) {
		gw, ol, n := setupWorkflowNode(t, false, 1<<20)
		ol.Hang = 5 * time.Second
		n.wf.nowFn = func() time.Time { return fixedNow }
		cycle(t, n)

		body := makeWorkflowEnv(n.Ident.PeerID, "lease-cancel-1", fixedNow.Add(-time.Minute), fixedNow.Add(5*time.Minute))
		gw.Send(cmd("wf-run-cancel", "run_workflow_task", body), EnvOpts{})
		cycle(t, n)

		gw.Send(cmd("wf-cancel", "cancel_workflow_task", map[string]any{"lease_id": "lease-cancel-1"}), EnvOpts{})
		cycle(t, n)

		waitFor(t, func() bool { return gw.Result("wf-run-cancel") != nil && gw.Result("wf-cancel") != nil })
		cancelRes := gw.Result("wf-cancel")
		if cancelRes == nil || cancelRes["ok"] != true || cancelRes["cancelled"] != true {
			t.Fatalf("expected cancel ack, got %#v", cancelRes)
		}
		taskRes := gw.Result("wf-run-cancel")
		if taskRes == nil || taskRes["ok"] != false || errCode(taskRes) != "cancelled" {
			t.Fatalf("expected cancelled result, got %#v", taskRes)
		}
	})
}

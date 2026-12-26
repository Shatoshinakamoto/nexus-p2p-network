package gateway

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func wfDispatchEnv(t *testing.T, on bool) (*attachEnv, *fakeNode, []Map, func() []Map) {
	t.Helper()
	ae := setupAttach(t, func(c *Config) {
		c.Fabric = defaultFabric()
		if on {
			c.Fabric.WorkflowDispatch = "on"
		}
	})
	var received []Map
	node := newFakeNode(t, ae)
	node.extraCaps = Map{"features": []any{workflowFeature}, "models": []any{"qwen2.5-coder:7b"}}
	node.onCmd = func(cmd Map) {
		received = append(received, cmd)
		switch cmd["type"] {
		case "run_workflow_task":
			body, _ := cmd["run_workflow_task"].(Map)
			lease, _ := body["lease"].(Map)
			task, _ := body["task"].(Map)
			payload := []byte(`{"status":"clean"}`)
			sum := sha256.Sum256(payload)
			node.post("/v1/node/command_result", node.token, Map{
				"command_id": cmd["command_id"],
				"ok":         true,
				"workflow_receipt": Map{
					"tenant_id":     body["tenant_id"],
					"job_id":        lease["job_id"],
					"task_id":       task["task_id"],
					"lease_id":      lease["lease_id"],
					"worker_id":     node.peer,
					"artifact_name": body["artifact_name"],
					"output_sha256": hex.EncodeToString(sum[:]),
					"payload_b64":   base64.StdEncoding.EncodeToString(payload),
					"tokens_used":   120,
					"inference_ms":  45,
				},
			})
		case "cancel_workflow_task":
			node.post("/v1/node/command_result", node.token, Map{
				"command_id": cmd["command_id"],
				"ok":         true,
			})
		}
	}
	node.attach(enroll)
	node.run()
	t.Cleanup(node.shutdown)
	return ae, node, received, func() []Map {
		node.mu.Lock()
		defer node.mu.Unlock()
		return append([]Map(nil), received...)
	}
}

func wfKeyID(t *testing.T, ae *attachEnv, key string) string {
	t.Helper()
	k := ae.gw.Keys.Authenticate(key)
	if k == nil {
		t.Fatal("key lookup failed")
	}
	return k.ID
}

func validDispatchBody(tenantID, artifactName string) Map {
	return Map{
		"tenant_id":          tenantID,
		"job_id":             "job-101",
		"policy_snapshot_id": "pol-1",
		"capability_grants":  []string{"read", "reason"},
		"artifact_name":      artifactName,
		"model":              "qwen2.5-coder:7b",
		"prompt":             "audit crate",
		"requested_egress":   "none",
		"task": Map{
			"task_id":               "task-audit",
			"kind":                  "analysis",
			"input_artifacts":       []any{},
			"required_capabilities": []string{"read"},
			"depends_on":            []string{},
			"budget": Map{
				"max_output_tokens": 1024,
				"max_wall_time_ms":  10000,
			},
		},
	}
}

func TestWorkflowDispatchDisabledByDefault(t *testing.T) {
	ae, _, _, _ := wfDispatchEnv(t, false)
	k := ae.userKey(-1)
	r := ae.call("POST", "/v1/workflows/dispatch", k, validDispatchBody(wfKeyID(t, ae, k), "report.json"))
	if r.status != 404 {
		t.Fatalf("expected 404 when disabled, got %d %s", r.status, r.text)
	}
}

func TestWorkflowDispatchLifecycleAndSecurity(t *testing.T) {
	ae, node, _, cmds := wfDispatchEnv(t, true)
	k1 := ae.userKey(-1)
	k2 := ae.userKey(-1)
	id1 := wfKeyID(t, ae, k1)

	// 1. Wrong tenant binding rejected for non-admin key
	badTenant := ae.call("POST", "/v1/workflows/dispatch", k1, validDispatchBody("other-tenant", "report.json"))
	if badTenant.status != 403 {
		t.Fatalf("wrong tenant status=%d, want 403", badTenant.status)
	}

	// 2. Path traversal artifact rejected before reaching worker
	trav := ae.call("POST", "/v1/workflows/dispatch", k1, validDispatchBody(id1, "../escape.json"))
	if trav.status != 400 {
		t.Fatalf("traversal artifact status=%d, want 400", trav.status)
	}

	// 3. Shell task rejected before reaching worker
	shellBody := validDispatchBody(id1, "report.json")
	shellBody["task"].(Map)["kind"] = "shell"
	if sh := ae.call("POST", "/v1/workflows/dispatch", k1, shellBody); sh.status != 403 {
		t.Fatalf("shell task status=%d, want 403", sh.status)
	}

	// 4. Egress rejected when worker does not allow egress
	egBody := validDispatchBody(id1, "report.json")
	egBody["requested_egress"] = "public"
	if eg := ae.call("POST", "/v1/workflows/dispatch", k1, egBody); eg.status != 403 {
		t.Fatalf("egress status=%d, want 403", eg.status)
	}

	// 5. Happy path: dispatches to live attached workflow_v1 node and seals SHA-256 receipt
	okResp := ae.call("POST", "/v1/workflows/dispatch", k1, validDispatchBody(id1, "audit.json"))
	if okResp.status != 202 {
		t.Fatalf("dispatch status=%d %s", okResp.status, okResp.text)
	}
	disp, _ := okResp.json["dispatch"].(Map)
	did := fmt.Sprint(disp["id"])
	if !wfDispatchIDRe.MatchString(did) || fmt.Sprint(disp["worker_id"]) != node.peer {
		t.Fatalf("unexpected dispatch view: %#v", disp)
	}

	waitFor(t, func() bool {
		g := ae.call("GET", "/v1/workflows/dispatch/"+did, k1, nil)
		d, _ := g.json["dispatch"].(Map)
		return d != nil && d["status"] == "completed"
	}, "workflow dispatch completes and verifies receipt")

	got := ae.call("GET", "/v1/workflows/dispatch/"+did, k1, nil)
	rcpt, _ := got.json["dispatch"].(Map)["receipt"].(Map)
	if rcpt == nil || rcpt["artifact_name"] != "audit.json" || len(fmt.Sprint(rcpt["output_sha256"])) != 64 {
		t.Fatalf("unexpected verified receipt: %#v", got.json)
	}

	// 6. Cross-key GET and cancel return 404 (CWE-639)
	if cross := ae.call("GET", "/v1/workflows/dispatch/"+did, k2, nil); cross.status != 404 {
		t.Fatalf("cross-key GET status=%d, want 404", cross.status)
	}
	if crossCancel := ae.call("POST", "/v1/workflows/dispatch/"+did+"/cancel", k2, nil); crossCancel.status != 404 {
		t.Fatalf("cross-key cancel status=%d, want 404", crossCancel.status)
	}

	// 7. Duplicate JSON keys must be rejected by strict decoding (DecodeStrict)
	dupRaw := `{"tenant_id":"` + id1 + `","tenant_id":"evil","job_id":"job-101","policy_snapshot_id":"pol-1","capability_grants":["read"],"artifact_name":"a.json","task":{"task_id":"t1","kind":"analysis","input_artifacts":[],"required_capabilities":["read"],"depends_on":[],"budget":{}}}`
	dupReq, _ := http.NewRequest(http.MethodPost, "/v1/workflows/dispatch", strings.NewReader(dupRaw))
	dupReq.Header.Set("Authorization", "Bearer "+k1)
	dupRec := httptest.NewRecorder()
	ae.gw.Handler().ServeHTTP(dupRec, dupReq)
	if dupRec.Code != 400 {
		t.Fatalf("duplicate JSON key status=%d (%s), want 400", dupRec.Code, dupRec.Body.String())
	}
	_ = cmds
}

func TestWorkflowDispatchTamperedDigestFailsAndCancelRoutes(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.WorkflowDispatch = "on"
	})
	cancelled := make(chan string, 1)
	tamperNext := true
	node := newFakeNode(t, ae)
	node.extraCaps = Map{"features": []any{workflowFeature}}
	node.onCmd = func(cmd Map) {
		switch cmd["type"] {
		case "run_workflow_task":
			if tamperNext {
				tamperNext = false
				body, _ := cmd["run_workflow_task"].(Map)
				lease, _ := body["lease"].(Map)
				task, _ := body["task"].(Map)
				node.post("/v1/node/command_result", node.token, Map{
					"command_id": cmd["command_id"],
					"ok":         true,
					"workflow_receipt": Map{
						"tenant_id":     body["tenant_id"],
						"job_id":        lease["job_id"],
						"task_id":       task["task_id"],
						"lease_id":      lease["lease_id"],
						"worker_id":     node.peer,
						"artifact_name": body["artifact_name"],
						"output_sha256": strings.Repeat("0", 64), // wrong digest!
						"payload_b64":   base64.StdEncoding.EncodeToString([]byte(`{"tampered":true}`)),
						"tokens_used":   10,
						"inference_ms":  5,
					},
				})
			}
			// Second dispatch intentionally stays open to test cancel routing.
		case "cancel_workflow_task":
			body, _ := cmd["cancel_workflow_task"].(Map)
			cancelled <- fmt.Sprint(body["lease_id"])
			node.post("/v1/node/command_result", node.token, Map{"command_id": cmd["command_id"], "ok": true})
		}
	}
	node.attach(enroll)
	node.run()
	t.Cleanup(node.shutdown)

	k := ae.userKey(-1)
	kid := wfKeyID(t, ae, k)

	// 1. Tampered digest must fail closed with artifact_digest_mismatch
	r1 := ae.call("POST", "/v1/workflows/dispatch", k, validDispatchBody(kid, "bad.json"))
	if r1.status != 202 {
		t.Fatalf("r1 status=%d %s", r1.status, r1.text)
	}
	did1 := fmt.Sprint(r1.json["dispatch"].(Map)["id"])
	waitFor(t, func() bool {
		g := ae.call("GET", "/v1/workflows/dispatch/"+did1, k, nil)
		d, _ := g.json["dispatch"].(Map)
		return d != nil && d["status"] == "failed"
	}, "tampered receipt marked failed")
	g1 := ae.call("GET", "/v1/workflows/dispatch/"+did1, k, nil)
	if g1.json["dispatch"].(Map)["error_code"] != "artifact_digest_mismatch" {
		t.Fatalf("expected artifact_digest_mismatch, got %#v", g1.json)
	}

	// 2. Active dispatch can be cancelled and forwards cancel_workflow_task to node
	r2 := ae.call("POST", "/v1/workflows/dispatch", k, validDispatchBody(kid, "ok.json"))
	if r2.status != 202 {
		t.Fatalf("r2 status=%d %s", r2.status, r2.text)
	}
	d2 := r2.json["dispatch"].(Map)
	did2 := fmt.Sprint(d2["id"])
	cResp := ae.call("POST", "/v1/workflows/dispatch/"+did2+"/cancel", k, nil)
	if cResp.status != 200 || cResp.json["dispatch"].(Map)["status"] != "cancelled" {
		t.Fatalf("cancel response=%d %s", cResp.status, cResp.text)
	}
	select {
	case gotLease := <-cancelled:
		if gotLease != fmt.Sprint(d2["lease_id"]) {
			t.Fatalf("cancelled lease=%q want %q", gotLease, d2["lease_id"])
		}
	default:
		waitFor(t, func() bool { return len(cancelled) > 0 }, "wait cancel_workflow_task")
	}
}

// The limits of a key hold for a workflow step: the trust header can only raise the level, and the key's model list and
// licence rule are checked (CWE-639, CWE-863).
func TestWorkflowDispatchKeepsTheKeysLimits(t *testing.T) {
	ae, _, _, _ := wfDispatchEnv(t, true)
	try := func(limits Map, model string, hdr ...string) resp {
		t.Helper()
		made := ae.call("POST", "/v1/admin/keys", adminKey, limits)
		mustStatus(t, made, 201, "key")
		body := validDispatchBody(made.json["id"].(string), "a.json")
		body["model"] = model
		if model == "" {
			delete(body, "prompt")
		}
		return ae.call("POST", "/v1/workflows/dispatch", made.json["key"].(string), body, hdr...)
	}
	private := Map{"name": "p", "min_trust": "private"}
	mustStatus(t, try(private, ""), 503, "no private worker")
	mustStatus(t, try(private, "", "X-P2P-Trust", "public"), 503, "the header lowered the key's level")
	mustStatus(t, try(Map{"name": "q"}, "", "X-P2P-Trust", "private"), 503, "the header raises the level")
	mustStatus(t, try(Map{"name": "r"}, "", "X-P2P-Trust", "odd"), 400, "unknown level")
	mustStatus(t, try(Map{"name": "s", "models": []string{"other"}}, "qwen-small"), 404, "a model outside the key's list")
	mustStatus(t, try(Map{"name": "u", "models": []string{"qwen-small"}}, "qwen-small"), 202, "a model of the key's list")
	mustStatus(t, try(Map{"name": "v", "licence": Map{"accepted": []string{"mit"}}}, "qwen-small"), 503, "a model without a known licence")
}

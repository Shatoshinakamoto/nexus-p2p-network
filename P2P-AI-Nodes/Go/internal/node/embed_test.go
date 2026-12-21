package node

// embed_test.go — the embed command (embed.go, NODE-SPEC 3.2 "Embeddings") against the mock gateway and mock Ollama.
// Same cases as the other nodes' embed tests: vectors packed as float32 base64, the run_inference policy, input
// bounds, a model that is not loaded, an invalid backend answer, and the capabilities feature flag.

import (
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func embedCmd(id string, body map[string]any) map[string]any {
	if body["request_id"] == nil {
		body["request_id"] = "em_" + id
	}
	if body["model_digest"] == nil {
		body["model_digest"] = d1
	}
	return cmd(id, "embed", body)
}

func decodeVec(t *testing.T, s string, dims int) []float32 {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 4*dims {
		t.Fatalf("bad vector %q", s)
	}
	out := make([]float32, dims)
	for i := range out {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return out
}

func TestEmbedVectors(t *testing.T) {
	gw, ol, n := setup(t)
	ol.mu.Lock()
	ol.Loaded["llama3.2:1b"] = true
	ol.mu.Unlock()
	cycle(t, n)
	// NSR-33b: a node with an identity also lists job_attest_v1 (job_attest.go).
	if f, _ := gw.Caps["features"].([]any); len(f) != 3 || f[0] != "embed_v1" || f[1] != "model_info_v1" || f[2] != jobAttestFeature {
		t.Fatalf("features %v", gw.Caps["features"])
	}
	gw.Send(embedCmd("e1", map[string]any{"input": []any{"hello", "hi"}, "dimensions": 3, "truncate": true,
		"options": map[string]any{"context_tokens": 2048}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("e1") != nil })
	r := gw.Result("e1")
	if r["ok"] != true {
		t.Fatal(r)
	}
	e := sub(r, "embed")
	vs, _ := e["vectors_b64"].([]any)
	if num(e, "dims") != 3 || len(vs) != 2 || num(e, "prompt_eval_count") != 2 {
		t.Fatal(e)
	}
	if v := decodeVec(t, vs[0].(string), 3); v[0] != 5 || v[1] != 0.5 || v[2] != -1 {
		t.Fatal(v)
	}
	if v := decodeVec(t, vs[1].(string), 3); v[0] != 2 {
		t.Fatal(v)
	}
	ol.mu.Lock()
	defer ol.mu.Unlock()
	var req map[string]any
	for _, q := range ol.Requests {
		if q["path"] == "/api/embed" {
			req, _ = q["body"].(map[string]any)
		}
	}
	// The node sends the model by its own name and passes only the allowed options.
	if req["model"] != "llama3.2:1b" || req["truncate"] != true || num(req, "dimensions") != 3 || num(sub(req, "options"), "num_ctx") != 2048 {
		t.Fatal(req)
	}
	if n.Exec.ActiveJobs() != 0 {
		t.Fatal("embed job not released")
	}
}

func TestEmbedRefusals(t *testing.T) {
	gw, ol, n := setup(t)
	ol.mu.Lock()
	ol.Loaded["llama3.2:1b"] = true
	ol.mu.Unlock()
	cycle(t, n)
	many := make([]any, embedMaxInputs+1)
	for i := range many {
		many[i] = "x"
	}
	cases := []struct {
		id   string
		body map[string]any
		code string
	}{
		{"bad-id", map[string]any{"request_id": "has space", "input": []any{"a"}}, "invalid_argument"},
		{"no-input", map[string]any{"input": []any{}}, "invalid_argument"},
		{"string-input", map[string]any{"input": "a"}, "invalid_argument"},
		{"empty-item", map[string]any{"input": []any{"a", ""}}, "invalid_argument"},
		{"token-ids", map[string]any{"input": []any{1.0}}, "invalid_argument"},
		{"too-many", map[string]any{"input": many}, "invalid_argument"},
		{"too-large", map[string]any{"input": []any{strings.Repeat("a", embedMaxInputBytes+1)}}, "invalid_argument"},
		{"dims", map[string]any{"input": []any{"a"}, "dimensions": 0}, "invalid_argument"},
		{"truncate", map[string]any{"input": []any{"a"}, "truncate": "yes"}, "invalid_argument"},
		{"not-loaded", map[string]any{"input": []any{"a"}, "model_digest": d2}, "permission_denied"},
		{"not-allowed", map[string]any{"input": []any{"a"}, "model_digest": strings.Repeat("f", 64)}, "permission_denied"},
		{"public-net", map[string]any{"input": []any{"a"}, "origin": "public_network"}, "permission_denied"},
	}
	for _, c := range cases {
		gw.Send(embedCmd(c.id, c.body), EnvOpts{})
	}
	cycle(t, n)
	for _, c := range cases {
		waitFor(t, func() bool { return gw.Result(c.id) != nil })
		if r := gw.Result(c.id); r["ok"] == true || errCode(r) != c.code {
			t.Errorf("%s: %v", c.id, r)
		}
	}
	ol.mu.Lock()
	defer ol.mu.Unlock()
	for _, q := range ol.Requests {
		if q["path"] == "/api/embed" {
			t.Fatal("a refused embed reached the backend")
		}
	}
}

func TestEmbedBackendAnswerChecked(t *testing.T) {
	gw, ol, n := setup(t)
	ol.mu.Lock()
	ol.Loaded["llama3.2:1b"] = true
	ol.mu.Unlock()
	cycle(t, n)
	for i, c := range []struct {
		reply  map[string]any
		status int
		code   string
	}{
		{map[string]any{"embeddings": [][]float64{{1, 2}}}, 0, "internal"},            // one vector for two inputs
		{map[string]any{"embeddings": [][]float64{{1, 2}, {1}}}, 0, "internal"},       // unequal lengths
		{map[string]any{"embeddings": [][]float64{{1e39, 2}, {1, 2}}}, 0, "internal"}, // does not fit a float32
		{map[string]any{"embeddings": [][]float64{{}, {}}}, 0, "internal"},            // empty vectors
		{nil, 500, "unavailable"}, // backend error
		{map[string]any{"embeddings": [][]float64{{1, 2}, {3, 4}}}, 0, ""}, // fine
	} {
		ol.mu.Lock()
		ol.EmbedReply, ol.EmbedStatus = c.reply, c.status
		ol.mu.Unlock()
		id := "b" + string(rune('0'+i))
		gw.Send(embedCmd(id, map[string]any{"input": []any{"a", "b"}}), EnvOpts{})
		cycle(t, n)
		waitFor(t, func() bool { return gw.Result(id) != nil })
		r := gw.Result(id)
		if c.code == "" {
			if r["ok"] != true {
				t.Errorf("%d: %v", i, r)
			}
		} else if r["ok"] == true || errCode(r) != c.code {
			t.Errorf("%d: %v", i, r)
		}
	}
}

// TestEmbedCountsAsJob: an embed request takes a job slot, so max_concurrent_jobs refuses it when no slot is free.
func TestEmbedCountsAsJob(t *testing.T) {
	gw, ol, n := setup(t)
	ol.mu.Lock()
	ol.Loaded["llama3.2:1b"] = true
	ol.mu.Unlock()
	cycle(t, n)
	n.Exec.cfg.MaxConcurrentJobs = 0
	n.Exec.Sched.setCap(0)
	gw.Send(embedCmd("busy", map[string]any{"input": []any{"a"}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("busy") != nil })
	if r := gw.Result("busy"); r["ok"] == true || errCode(r) != "resource_exhausted" {
		t.Fatal(r)
	}
}

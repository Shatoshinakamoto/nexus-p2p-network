package gateway

// sharded_pipelines_test.go -- tests for sharded_pipelines.go: strict parsing of the pipelines file (malformed and
// hostile input), routing of a split model only to its head node, and a fresh, valid, gateway-signed plan on every
// request (CWE-20, CWE-294, NIST AC-3, AU-12).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testDigest = "1194192cf2a187eb02722edcc3f77b11d21f537048ce04b67ccf8ba78863006a"

func pipelinesJSON(head string, stages string) string {
	return `{"pipelines":[{"head_node":"` + head + `","model":{"name":"qwen3-coder:30b","digest":"` + testDigest +
		`","layer_count":48},"stages":[` + stages + `],"ttl_s":120}]}`
}

const goodStages = `{"peer_id":"pc-head","device_index":0,"layer_begin":0,"layer_end":36},{"peer_id":"pc-tail","device_index":0,"layer_begin":36,"layer_end":48}`

func TestParsePipelines(t *testing.T) {
	pl, err := parsePipelines([]byte(pipelinesJSON("shard-head", goodStages)))
	if err != nil {
		t.Fatalf("good file refused: %v", err)
	}
	if p := pl["qwen3-coder:30b"]; p == nil || p.HeadNode != "shard-head" || len(p.Stages) != 2 || p.TTL != 120 {
		t.Fatalf("parsed wrong: %+v", pl)
	}
	bad := map[string]string{
		"not json":         `{`,
		"unknown field":    `{"pipelines":[],"x":1}`,
		"empty list":       `{"pipelines":[]}`,
		"trailing data":    pipelinesJSON("shard-head", goodStages) + `{}`,
		"bad head name":    pipelinesJSON("bad head;rm", goodStages),
		"gap in layers":    pipelinesJSON("h", `{"peer_id":"a","layer_begin":0,"layer_end":30},{"peer_id":"b","layer_begin":36,"layer_end":48}`),
		"short of layers":  pipelinesJSON("h", `{"peer_id":"a","layer_begin":0,"layer_end":30},{"peer_id":"b","layer_begin":30,"layer_end":40}`),
		"one stage":        pipelinesJSON("h", `{"peer_id":"a","layer_begin":0,"layer_end":48}`),
		"same peer twice":  pipelinesJSON("h", `{"peer_id":"a","layer_begin":0,"layer_end":36},{"peer_id":"a","layer_begin":36,"layer_end":48}`),
		"bad peer id":      pipelinesJSON("h", `{"peer_id":"a b","layer_begin":0,"layer_end":36},{"peer_id":"b","layer_begin":36,"layer_end":48}`),
		"bad digest":       strings.Replace(pipelinesJSON("h", goodStages), testDigest, "abc", 1),
		"ttl too long":     strings.Replace(pipelinesJSON("h", goodStages), `"ttl_s":120`, `"ttl_s":99999`, 1),
		"ttl too short":    strings.Replace(pipelinesJSON("h", goodStages), `"ttl_s":120`, `"ttl_s":5`, 1),
		"negative ttl":     strings.Replace(pipelinesJSON("h", goodStages), `"ttl_s":120`, `"ttl_s":-1`, 1),
		"model twice":      `{"pipelines":[` + strings.TrimSuffix(strings.TrimPrefix(pipelinesJSON("h", goodStages), `{"pipelines":[`), `]}`) + `,` + strings.TrimSuffix(strings.TrimPrefix(pipelinesJSON("h", goodStages), `{"pipelines":[`), `]}`) + `]}`,
		"negative layer":   pipelinesJSON("h", `{"peer_id":"a","layer_begin":-1,"layer_end":36},{"peer_id":"b","layer_begin":36,"layer_end":48}`),
		"string in number": pipelinesJSON("h", `{"peer_id":"a","layer_begin":"0","layer_end":36},{"peer_id":"b","layer_begin":36,"layer_end":48}`),
	}
	for name, raw := range bad {
		if _, err := parsePipelines([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parsePipelines(bytes.Repeat([]byte(" "), pipelinesMaxBytes+1)); err == nil {
		t.Error("oversized file accepted")
	}
}

func TestPipelinesConfigNeedsPlanKey(t *testing.T) {
	c := &Config{ShardedPipelinesFile: "x.json"}
	if validPipelinesConfig(c) == nil {
		t.Fatal("pipelines without a plan key accepted")
	}
	c.PlanKeyFile = "plan.key"
	if validPipelinesConfig(c) != nil {
		t.Fatal("pipelines with a plan key refused")
	}
}

// decodeTestPlan parses an encoded plan's fields the test checks (layout: plan_sign.go canonicalBytes + sig).
func decodeTestPlan(t *testing.T, raw []byte) (planID, sessionID uint64, digest string, sig []byte, msg []byte) {
	t.Helper()
	r := bytes.NewReader(raw)
	str := func() string {
		var n uint32
		if binary.Read(r, binary.BigEndian, &n) != nil || int(n) > r.Len() {
			t.Fatal("bad plan string")
		}
		b := make([]byte, n)
		r.Read(b)
		return string(b)
	}
	if str() != planTag {
		t.Fatal("plan tag")
	}
	binary.Read(r, binary.BigEndian, &planID)
	binary.Read(r, binary.BigEndian, &sessionID)
	str()
	digest = str()
	sigLen := binary.BigEndian.Uint32(raw[len(raw)-4-planSigLen:])
	if sigLen != planSigLen {
		t.Fatal("signature length")
	}
	return planID, sessionID, digest, raw[len(raw)-planSigLen:], raw[:len(raw)-4-planSigLen]
}

func TestPipelineRequestsCarryFreshPlans(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	if err := os.WriteFile(pf, []byte(pipelinesJSON("shard-head", goodStages)), 0o600); err != nil {
		t.Fatal(err)
	}
	e, logs := withLog(t, func(c *Config) {
		c.PlanKeyFile = filepath.Join(dir, "plan.key")
		c.GatewayID = "gw-test"
		c.ShardedPipelinesFile = pf
	})
	// Another distributed node that lists the model, and a plain GPU node: neither may get the split model.
	other := e.addNode("other-dist", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}})
	gpu := e.addNode("gpu-1", 48, Map{"models": []string{"qwen3-coder:30b"}})
	head := e.addNode("shard-head", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}})
	k := e.userKey(-1)
	pub := e.call("GET", "/v1/admin/plans/key", adminKey, nil).json["public_key_hex"].(string)
	pk, _ := hex.DecodeString(pub)
	seen := map[uint64]bool{}
	for i := 0; i < 3; i++ {
		b := chat("hello", nil)
		b["model"] = "qwen3-coder:30b"
		eq(t, e.call("POST", "/v1/chat/completions", k, b).status, 200, "split request")
		head.mu.Lock()
		planB64 := head.lastPlan
		head.mu.Unlock()
		raw, err := base64.StdEncoding.DecodeString(planB64)
		if err != nil || len(raw) == 0 {
			t.Fatalf("no plan header on request %d", i)
		}
		pid, sid, dg, sig, msg := decodeTestPlan(t, raw)
		if dg != testDigest {
			t.Fatal("plan digest")
		}
		// SECURITY: the plan verifies under the gateway's published plan key (CWE-347).
		if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
			t.Fatal("plan signature does not verify")
		}
		// SECURITY: a fresh plan id and session id every time (CWE-294).
		if seen[pid] || seen[sid] {
			t.Fatal("plan id or session id reused")
		}
		seen[pid], seen[sid] = true, true
	}
	eq(t, head.hits, 3, "head got every request")
	eq(t, other.hits, 0, "other distributed node got the split model")
	eq(t, gpu.hits, 0, "gpu node got the split model")
	// A model without a pipeline gets no plan header.
	gpu2 := e.addNode("gpu-2", 48, nil)
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("plain", nil)).status, 200, "plain request")
	gpu2.mu.Lock()
	if gpu2.lastPlan != "" {
		t.Fatal("plan header on a model that is not split")
	}
	gpu2.mu.Unlock()
	if !strings.Contains(logs.String(), "plan signed for request") {
		t.Fatal("no audit log line for the plan")
	}
}

// PRC-G-04: a sharded-pipeline model with the head driver off goes through the normal live route
// (plan() -> pipelineHeads, postNodeOnce -> planForRequest), not the head-driver side route
// (serveChat) and not Ollama or a plain node. This is the bridge the row asks for.
func TestShardedPipelineModelUsesNormalRouteWhenHeadDriverOff(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	if err := os.WriteFile(pf, []byte(pipelinesJSON("shard-head", goodStages)), 0o600); err != nil {
		t.Fatal(err)
	}
	e, _ := withLog(t, func(c *Config) {
		c.PlanKeyFile = filepath.Join(dir, "plan.key")
		c.GatewayID = "gw-test"
		c.ShardedPipelinesFile = pf
	})
	head := e.addNode("shard-head", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}})
	other := e.addNode("other-dist", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}})
	gpu := e.addNode("gpu-1", 48, Map{"models": []string{"qwen3-coder:30b"}})
	// SECURITY: the head driver is off (no GATEWAY_HEAD_DRIVER), so this is the live chat route,
	// not the supervised in-process head (head_driver.go). NIST AC-3: only the configured head
	// may receive the split model.
	if e.gw.heads != nil {
		t.Fatal("test requires the head driver to be off")
	}
	k := e.userKey(-1)
	for i := 0; i < 3; i++ {
		b := chat("hello", nil)
		b["model"] = "qwen3-coder:30b"
		if st := e.call("POST", "/v1/chat/completions", k, b).status; st != 200 {
			t.Fatalf("live split request %d answered %d", i, st)
		}
	}
	eq(t, head.hits, 3, "the pipeline head served the live route")
	eq(t, other.hits, 0, "a non-head distributed node got the split model")
	eq(t, gpu.hits, 0, "a plain node got the split model")
	head.mu.Lock()
	planB64 := head.lastPlan
	head.mu.Unlock()
	if planB64 == "" {
		t.Fatal("live split request carried no signed plan header")
	}
}

func TestPipelineHeadOfflineFailsClosed(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	os.WriteFile(pf, []byte(pipelinesJSON("shard-head", goodStages)), 0o600)
	e := setup(t, func(c *Config) {
		c.PlanKeyFile = filepath.Join(dir, "plan.key")
		c.GatewayID = "gw-test"
		c.ShardedPipelinesFile = pf
	})
	other := e.addNode("other-dist", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}})
	b := chat("hello", nil)
	b["model"] = "qwen3-coder:30b"
	if st := e.call("POST", "/v1/chat/completions", e.userKey(-1), b).status; st < 500 {
		t.Fatalf("split model without its head answered %d", st)
	}
	eq(t, other.hits, 0, "a non-head node got the split model")
}

func TestPipelinesFileErrorStopsStart(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	os.WriteFile(pf, []byte(`{"pipelines":[]}`), 0o600)
	cfg := DefaultConfig()
	// SECURITY: keep tests isolated from production /data paths so non-root runs work (CWE-276).
	cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(dir, "attachments"), filepath.Join(dir, "workspaces")
	cfg.PlanKeyFile = filepath.Join(dir, "plan.key")
	cfg.GatewayID = "gw-test"
	cfg.ShardedPipelinesFile = pf
	g := New(cfg)
	t.Cleanup(g.Close)
	if g.initErr == nil || !strings.Contains(g.initErr.Error(), "sharded pipelines") {
		t.Fatalf("bad pipelines file did not stop the start: %v", g.initErr)
	}
}

// ---- ADR-038 E5: stage engine choice per pipeline.

// enginePipelinesJSON is one pipeline for qwen3-coder:30b with head "nexus-head", fallback "cpp-head" and engine.
func enginePipelinesJSON(engine string) string {
	return strings.Replace(pipelinesJSON("nexus-head", goodStages), `"ttl_s":120`,
		`"ttl_s":120,"engine":"`+engine+`","fallback_head_node":"cpp-head"`, 1)
}

// parityFileFor writes a parity pass list naming qwen3-coder:30b with testDigest, valid today.
func parityFileFor(t *testing.T, dir string) string {
	t.Helper()
	now := time.Now().UTC()
	body := `{"format":1,"entries":[{"model":"qwen3-coder:30b","ollama_digest":"` + testDigest +
		`","engine_version":"0.1.0","nexus_ref":"cccccccccccccccccccccccccccccccccccccccc","policy":"q8_0","passed":"` +
		now.AddDate(0, 0, -1).Format("2006-01-02") + `","expires":"` + now.AddDate(0, 0, 30).Format("2006-01-02") +
		`","evidence":"2026-12-07_073727Z_p2pg-stage-e2e_9198954"}]}`
	p := filepath.Join(dir, "parity.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParsePipelinesEngine(t *testing.T) {
	for _, eng := range []string{"auto", "cpp", "nexus"} {
		pl, err := parsePipelines([]byte(enginePipelinesJSON(eng)))
		if err != nil {
			t.Fatalf("%s refused: %v", eng, err)
		}
		if p := pl["qwen3-coder:30b"]; p.Engine != eng || p.FallbackHeadNode != "cpp-head" {
			t.Fatalf("%s parsed wrong: %+v", eng, p)
		}
	}
	if p, _ := parsePipelines([]byte(pipelinesJSON("h", goodStages))); p["qwen3-coder:30b"].Engine != "auto" {
		t.Fatal("engine must default to auto")
	}
	bad := map[string]string{
		"unknown engine":      enginePipelinesJSON("ollama"),
		"engine injection":    enginePipelinesJSON(`cpp\";rm`),
		"fallback same head":  strings.Replace(enginePipelinesJSON("auto"), `"cpp-head"`, `"nexus-head"`, 1),
		"fallback bad name":   strings.Replace(enginePipelinesJSON("auto"), `"cpp-head"`, `"a;b"`, 1),
		"engine wrong type":   strings.Replace(enginePipelinesJSON("auto"), `"engine":"auto"`, `"engine":1`, 1),
		"fallback wrong type": strings.Replace(enginePipelinesJSON("auto"), `"fallback_head_node":"cpp-head"`, `"fallback_head_node":["x"]`, 1),
	}
	for name, raw := range bad {
		if _, err := parsePipelines([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseStageEngines(t *testing.T) {
	good := map[string][]any{"cpp": {"cpp"}, "nexus": {"nexus"}, "both": {"nexus", "cpp"}}
	for name, v := range good {
		if _, ok := parseStageEngines(v); !ok {
			t.Errorf("%s refused", name)
		}
	}
	if se, _ := parseStageEngines([]any{"nexus", "cpp"}); se[0] != "cpp" || se[1] != "nexus" {
		t.Fatal("not sorted")
	}
	for name, v := range map[string]any{"empty": []any{}, "unknown": []any{"ollama"}, "dup": []any{"cpp", "cpp"},
		"three": []any{"cpp", "nexus", "cpp"}, "number": []any{1}, "string": "cpp", "nil": nil} {
		if _, ok := parseStageEngines(v); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

// engineEnv starts a gateway with the engine pipeline and the two heads registered (nexus-head offers NEXUS,
// cpp-head advertises nothing, i.e. C++).
func engineEnv(t *testing.T, engine string, parity bool) (*env, *mockNode, *mockNode, *syncBuf) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	if err := os.WriteFile(pf, []byte(enginePipelinesJSON(engine)), 0o600); err != nil {
		t.Fatal(err)
	}
	var par string
	if parity {
		par = parityFileFor(t, dir)
	}
	e, logs := withLog(t, func(c *Config) {
		c.PlanKeyFile = filepath.Join(dir, "plan.key")
		c.GatewayID = "gw-test"
		c.ShardedPipelinesFile = pf
		c.NexusParityListFile = par
	})
	nx := e.addNode("nexus-head", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}, "stage_engines": []string{"nexus"}})
	cp := e.addNode("cpp-head", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}})
	return e, nx, cp, logs
}

func splitChat(e *env) int {
	b := chat("hello", nil)
	b["model"] = "qwen3-coder:30b"
	return e.call("POST", "/v1/chat/completions", e.userKey(-1), b).status
}

func TestPipelineEngineAutoPrefersNexusOnlyWithParity(t *testing.T) {
	// With the model on the gateway's parity list, auto sends the request to the NEXUS head first.
	e, nx, cp, logs := engineEnv(t, "auto", true)
	eq(t, splitChat(e), 200, "auto with parity")
	eq(t, nx.hits, 1, "nexus head first")
	eq(t, cp.hits, 0, "cpp head unused")
	if !strings.Contains(logs.String(), `"stage_engine":"nexus"`) && !strings.Contains(logs.String(), "stage_engine=nexus") {
		t.Fatalf("audit line lacks the stage engine: %s", logs.String())
	}
	// A NEXUS failure before the answer is retried once on the C++ head.
	nx.mu.Lock()
	nx.fail = true
	nx.mu.Unlock()
	eq(t, splitChat(e), 200, "fallback to cpp head")
	eq(t, cp.hits, 1, "cpp head took the retry")

	// Without parity evidence, auto prefers the C++ head (the NEXUS head stays the fallback).
	e2, nx2, cp2, _ := engineEnv(t, "auto", false)
	eq(t, splitChat(e2), 200, "auto without parity")
	eq(t, cp2.hits, 1, "cpp head first without parity")
	eq(t, nx2.hits, 0, "nexus head not first without parity")
}

func TestPipelineEngineFixedFailsClosed(t *testing.T) {
	// engine nexus: only the NEXUS head; when it fails there is no C++ fallback.
	e, nx, cp, _ := engineEnv(t, "nexus", false)
	eq(t, splitChat(e), 200, "nexus engine")
	eq(t, nx.hits, 1, "nexus head")
	nx.mu.Lock()
	nx.fail = true
	nx.mu.Unlock()
	if st := splitChat(e); st < 500 {
		t.Fatalf("fixed nexus engine fell back: %d", st)
	}
	eq(t, cp.hits, 0, "cpp head used under engine nexus")
	// engine cpp: never the NEXUS-only head.
	e2, nx2, cp2, _ := engineEnv(t, "cpp", true)
	eq(t, splitChat(e2), 200, "cpp engine")
	eq(t, cp2.hits, 1, "cpp head")
	eq(t, nx2.hits, 0, "nexus head used under engine cpp")
}

func TestRegisterStageEnginesValidated(t *testing.T) {
	e := setup(t, nil)
	reg := func(extra Map) int {
		body := Map{"name": "h1", "kind": "distributed", "endpoint": "http://127.0.0.1:9", "models": []string{"m"}}
		for k, v := range extra {
			body[k] = v
		}
		return e.call("POST", "/v1/nodes/register", enroll, body).status
	}
	eq(t, reg(Map{"stage_engines": []string{"nexus", "cpp"}}), 201, "good stage_engines")
	eq(t, reg(Map{"stage_engines": []string{"ollama"}}), 400, "unknown engine")
	eq(t, reg(Map{"stage_engines": "nexus"}), 400, "string instead of list")
	eq(t, reg(Map{"kind": "gpu", "stage_engines": []string{"cpp"}}), 400, "stage_engines on a gpu node")
	st := e.call("GET", "/v1/status", adminKey, nil)
	if !strings.Contains(st.text, `"stage_engines":["cpp","nexus"]`) {
		t.Fatalf("status lacks stage_engines: %s", st.text)
	}
}

// TestGatewayWireCapturesNoActivationOrTensorFrames captures raw TCP bytes on the gateway->head
// wire link during a sharded pipeline request and proves the gateway only transmits signed plans
// and JSON chat payloads — never P2PS tensor/activation frames (NEXT_TODO 369 / 0.2).
func TestGatewayWireCapturesNoActivationOrTensorFrames(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	if err := os.WriteFile(pf, []byte(enginePipelinesJSON("auto")), 0o600); err != nil {
		t.Fatal(err)
	}

	var capMu sync.Mutex
	var reqWire, respWire bytes.Buffer
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-P2P-Plan") == "" {
			t.Errorf("missing X-P2P-Plan header on gateway->head hop")
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"ok-sharded"},"prompt_eval_count":4,"eval_count":2}`))
	}))
	defer upstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.Dial("tcp", strings.TrimPrefix(upstream.URL, "http://"))
				if err != nil {
					return
				}
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					for {
						n, err := client.Read(buf)
						if n > 0 {
							capMu.Lock()
							reqWire.Write(buf[:n])
							capMu.Unlock()
							_, _ = up.Write(buf[:n])
						}
						if err != nil {
							break
						}
					}
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					for {
						n, err := up.Read(buf)
						if n > 0 {
							capMu.Lock()
							respWire.Write(buf[:n])
							capMu.Unlock()
							_, _ = client.Write(buf[:n])
						}
						if err != nil {
							break
						}
					}
					if tc, ok := client.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()

	e := setup(t, func(c *Config) {
		c.PlanKeyFile = filepath.Join(dir, "plan.key")
		c.GatewayID = "gw-wire-test"
		c.ShardedPipelinesFile = pf
	})
	e.addNode("cpp-head", 0, Map{
		"kind":     "distributed",
		"models":   []string{"qwen3-coder:30b"},
		"endpoint": "http://" + ln.Addr().String(),
	})

	body := chat("hello split capture", nil)
	body["model"] = "qwen3-coder:30b"
	resp := e.call("POST", "/v1/chat/completions", e.userKey(-1), body)
	if resp.status != 200 {
		t.Fatalf("chat status=%d %s", resp.status, resp.text)
	}

	capMu.Lock()
	rawReq := reqWire.Bytes()
	rawResp := respWire.Bytes()
	capMu.Unlock()

	if len(rawReq) == 0 || !bytes.Contains(rawReq, []byte("X-P2p-Plan:")) && !bytes.Contains(rawReq, []byte("X-P2P-Plan:")) {
		t.Fatalf("captured wire traffic missing signed plan header (%d bytes)", len(rawReq))
	}
	for _, forbidden := range [][]byte{
		[]byte("P2PS"),
		[]byte("activation_tensor"),
		[]byte("X-P2P-Activation"),
		[]byte("tensor_payload"),
	} {
		if bytes.Contains(rawReq, forbidden) || bytes.Contains(rawResp, forbidden) {
			t.Fatalf("forbidden activation/tensor marker %q captured on gateway wire", forbidden)
		}
	}
}

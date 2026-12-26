package gateway

// shard_checks_test.go -- PRC-F-37: the drift check and the redundant samples of split models in the serving path:
// streamed and whole answers, strikes only for public heads, samples on the operator's other machines, no sample of
// requests with files or tools, and strict settings (CWE-20, CWE-200, CWE-400, NIST SI-7).

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const checkStages = `{"peer_id":"pc-head","device_index":0,"layer_begin":0,"layer_end":36},{"peer_id":"pc-spare","device_index":0,"layer_begin":36,"layer_end":48}`

func checkPipelinesJSON(check string) string {
	return strings.Replace(pipelinesJSON("shard-head", goodStages), `"ttl_s"`, `"check_stages":[`+check+`],"ttl_s"`, 1)
}

func TestParseCheckStages(t *testing.T) {
	p, err := parsePipelines([]byte(checkPipelinesJSON(checkStages)))
	if err != nil || len(p["qwen3-coder:30b"].CheckStages) != 2 {
		t.Fatalf("good check stages: %v", err)
	}
	for name, bad := range map[string]string{
		"same tail":      goodStages,
		"other head":     strings.Replace(checkStages, "pc-head", "pc-other", 1),
		"other split":    strings.ReplaceAll(checkStages, "36", "30"),
		"gap":            strings.Replace(checkStages, `"layer_begin":36`, `"layer_begin":37`, 1),
		"one stage only": `{"peer_id":"pc-head","device_index":0,"layer_begin":0,"layer_end":48}`,
	} {
		if _, err := parsePipelines([]byte(checkPipelinesJSON(bad))); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func shardEnv(t *testing.T, share float64) (*env, *mockNode, *syncBuf) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pipelines.json")
	if err := os.WriteFile(pf, []byte(checkPipelinesJSON(checkStages)), 0o600); err != nil {
		t.Fatal(err)
	}
	e, logs := withLog(t, func(c *Config) {
		c.PlanKeyFile, c.GatewayID, c.ShardedPipelinesFile = filepath.Join(dir, "plan.key"), "gw-test", pf
		c.ShardDrift, c.ShardSampleShare = true, share
		c.MetricsToken = metricsToken
	})
	return e, e.addNode("shard-head", 0, Map{"kind": "distributed", "models": []string{"qwen3-coder:30b"}}), logs
}

func TestShardDriftInServingPath(t *testing.T) {
	e, _, _ := shardEnv(t, 0)
	k := e.userKey(-1)
	for i, stream := range []bool{false, true} {
		for j, c := range []struct {
			text string
			bad  int64
		}{{"tell me about rivers", 0}, {strings.Repeat("z", 40), 1}} {
			before := e.gw.shardChecks.drifted.Load()
			b := chat(c.text, nil) // the mock node echoes the prompt
			b["model"], b["stream"] = "qwen3-coder:30b", stream
			eq(t, e.call("POST", "/v1/chat/completions", k, b).status, 200, "split request")
			eq(t, e.gw.shardChecks.drifted.Load()-before, c.bad, "drift of "+c.text)
			eq(t, e.gw.shardChecks.checked.Load(), int64(2*i+j+1), "checked")
		}
	}
	// A model that is not split is not looked at.
	e.addNode("gpu-1", 48, nil)
	eq(t, e.call("POST", "/v1/chat/completions", k, chat(strings.Repeat("z", 40), nil)).status, 200, "plain request")
	eq(t, e.gw.shardChecks.checked.Load(), int64(4), "checked after a plain request")
	m := e.call("GET", "/metrics", metricsToken, nil)
	if !strings.Contains(m.text, `p2p_gateway_shard_checks_total{kind="drift",result="bad"} 2`) {
		t.Error("no drift counter in /metrics")
	}
}

func TestShardSample(t *testing.T) {
	e, head, logs := shardEnv(t, 0.5)
	g := e.gw
	n := nodeNamed(t, g, "shard-head")
	pl := g.pipelineFor("qwen3-coder:30b")
	body := Map{"model": "qwen3-coder:30b", "messages": []any{Map{"role": "user", "content": "tell me about rivers"}}, "stream": true}
	ctx := context.WithValue(context.Background(), noChecksKey{}, true)
	// The second run asks the same head with a plan for the spare machine.
	g.shardSample(ctx, n, pl, body, "something entirely different here")
	head.mu.Lock()
	raw, _ := base64.StdEncoding.DecodeString(head.lastPlan)
	head.mu.Unlock()
	if !strings.Contains(string(raw), "pc-spare") || strings.Contains(string(raw), "pc-tail") {
		t.Fatal("the sample did not use the check stages")
	}
	sc := g.shardChecks
	if sc.sampled.Load() != 1 || sc.mismatched.Load() != 1 || strikes(g, "shard-head") != 0 {
		t.Fatalf("a mismatch is counted and strikes nobody: %d %d", sc.sampled.Load(), sc.mismatched.Load())
	}
	if l := logs.String(); strings.Contains(l, "rivers") || strings.Contains(l, "entirely different") {
		t.Fatal("prompt or answer text in the log") // CWE-532
	}
	g.shardSample(ctx, n, pl, body, "mock:tell me about rivers")
	if sc.identical.Load() != 1 || sc.mismatched.Load() != 1 {
		t.Fatalf("the same answer: identical %d mismatched %d", sc.identical.Load(), sc.mismatched.Load())
	}
	// Through the serving path; requests with tools are never repeated (CWE-200).
	sc.share = 1
	g.afterShardAnswer(context.Background(), n, Map{"model": "qwen3-coder:30b", "tools": []any{}}, "x")
	g.afterShardAnswer(ctx, n, body, "x") // the answer of a check
	eq(t, len(sc.slot), 0, "no sample started")
	g.afterShardAnswer(context.Background(), n, body, "mock:tell me about rivers")
	for i := 0; i < 200 && sc.identical.Load() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	eq(t, sc.identical.Load(), int64(2), "sample from the serving path")
}

func TestShardChecksConfig(t *testing.T) {
	for name, c := range map[string]*Config{
		"share too high": {ShardSampleShare: 0.6, ShardedPipelinesFile: "x"},
		"no pipelines":   {ShardSampleShare: 0.1},
		"negative":       {ShardSampleShare: -1, ShardedPipelinesFile: "x"},
	} {
		if validShardChecksConfig(c) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := validShardChecksConfig(&Config{ShardSampleShare: 0.1, ShardedPipelinesFile: "x"}); err != nil {
		t.Error(err)
	}
}

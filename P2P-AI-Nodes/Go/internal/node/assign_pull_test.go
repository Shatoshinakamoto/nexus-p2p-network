package node

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func assignNode(t *testing.T, pullOnAssign bool) (*MockGateway, *MockOllama, *Node) {
	t.Helper()
	gw := NewMockGateway()
	ol := NewMockOllama(map[string]string{})
	t.Cleanup(func() { gw.Close(); ol.Close() })
	cfgJSON, _ := json.Marshal(map[string]any{"node_name": "t", "gateway_url": gw.URL, "gateway_id": "gw-1",
		"gateway_public_key_hex": hexStr(gw.Pub), "identity_key_file": filepath.Join(t.TempDir(), "k"), "ollama_url": ol.URL,
		"status_listen": "", "hardware": map[string]any{"cpu_cores": 4, "ram_gb": 16}, "max_cpu_util_pct": 100,
		"max_ram_util_pct": 100, "allow_pull": true, "pull_on_assign": pullOnAssign, "max_model_disk_gb": 5})
	cfg, err := ParseConfig(cfgJSON)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return gw, ol, n
}

func assignRun(t *testing.T, gw *MockGateway, n *Node, digest, name string) map[string]any {
	t.Helper()
	cycle(t, n)
	gw.Send(cmd("r", "run_inference", map[string]any{"job_id": "job1", "model_digest": digest, "model_name": name,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}, "origin": "public"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("r") != nil })
	return gw.Result("r")
}

func pulls(ol *MockOllama) (p, d int) {
	ol.mu.Lock()
	defer ol.mu.Unlock()
	for _, q := range ol.Requests {
		switch q["path"] {
		case "/api/pull":
			p++
		case "/api/delete":
			d++
		}
	}
	return
}

// PRC-G-02 with a fake Ollama: the pull happens only when opted in, the digest must match, a mismatch is deleted.
func TestPullOnAssign(t *testing.T) {
	good := strings.Repeat("e", 64) // what MockOllama installs on a pull
	success := []map[string]any{{"status": "success"}}
	t.Run("off by default", func(t *testing.T) {
		gw, ol, n := assignNode(t, false)
		ol.PullEvents, ol.PullSize = success, 1000
		r := assignRun(t, gw, n, good, "llama3.1:8b")
		if p, _ := pulls(ol); r["ok"] == true || p != 0 {
			t.Fatalf("pulled while off: %v pulls=%d", r, p)
		}
	})
	t.Run("pulls and runs", func(t *testing.T) {
		gw, ol, n := assignNode(t, true)
		ol.PullEvents, ol.PullSize = success, 1000
		r := assignRun(t, gw, n, good, "llama3.1:8b")
		ol.mu.Lock()
		inst, loaded := ol.Installed["llama3.1:8b"], ol.Loaded["llama3.1:8b"]
		ol.mu.Unlock()
		if p, _ := pulls(ol); r["ok"] != true || p != 1 || inst != good || !loaded {
			t.Fatalf("r=%v pulls=%d inst=%q loaded=%v", r, p, inst, loaded)
		}
	})
	t.Run("digest mismatch refused and deleted", func(t *testing.T) {
		gw, ol, n := assignNode(t, true)
		ol.PullEvents, ol.PullSize = success, 1000
		r := assignRun(t, gw, n, strings.Repeat("a", 64), "llama3.1:8b")
		p, d := pulls(ol)
		ol.mu.Lock()
		_, still := ol.Installed["llama3.1:8b"]
		ol.mu.Unlock()
		if r["ok"] == true || errCode(r) != "invalid_argument" || errMsg(r) != "digest mismatch" || p != 1 || d != 1 || still {
			t.Fatalf("r=%v pulls=%d deletes=%d still=%v", r, p, d, still)
		}
	})
	t.Run("model outside the allow-list is not pulled", func(t *testing.T) {
		gw, ol, n := assignNode(t, true)
		ol.PullEvents, ol.PullSize = success, 1000
		r := assignRun(t, gw, n, good, "evil/unlisted:1b")
		if p, _ := pulls(ol); r["ok"] == true || p != 0 {
			t.Fatalf("pulled an unlisted model: %v pulls=%d", r, p)
		}
	})
	t.Run("config needs allow_pull", func(t *testing.T) {
		if _, err := ParseConfig([]byte(`{"node_name":"t","gateway_url":"http://x","gateway_id":"g","gateway_public_key_hex":"abababababababababababababababababababababababababababababababab","pull_on_assign":true}`)); err == nil || !strings.Contains(err.Error(), "pull_on_assign") {
			t.Fatalf("pull_on_assign without allow_pull: %v", err)
		}
	})
}

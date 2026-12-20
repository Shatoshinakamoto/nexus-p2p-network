package node

// Tests for the model disk quota (NODE-SPEC section 4.1): the shared spec/vectors.json "pull_quota" cases, the size
// and config rules, and the whole load_model pull path against the mock gateway and mock Ollama.

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const gib = int64(1) << 30

func TestPullQuotaVectors(t *testing.T) {
	b, err := os.ReadFile("../../../spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PQ []struct {
			Name      string           `json:"name"`
			Quota     int64            `json:"quota_bytes"`
			Used      int64            `json:"used_bytes"`
			Events    []map[string]any `json:"events"`
			UsedAfter *int64           `json:"used_after"`
			Expect    string           `json:"expect"`
			StopAt    *int             `json:"stop_at"`
		} `json:"pull_quota"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.PQ) < 20 {
		t.Fatalf("only %d pull_quota vectors", len(v.PQ))
	}
	for _, c := range v.PQ {
		q := NewPullQuota(c.Quota, c.Used)
		got, stop := q.Start(), -1
		if got == "" {
			for i, ev := range c.Events {
				if got = q.Feed(ev); got != "" {
					stop = i
					break
				}
			}
		}
		if got == "" {
			if c.UsedAfter == nil {
				t.Fatalf("%s: vector has no used_after", c.Name)
			}
			got = q.Finish(*c.UsedAfter)
		}
		want := c.Expect
		if want == "ok" {
			want = ""
		}
		if got != want {
			t.Errorf("%s: got %q want %q", c.Name, got, want)
		}
		if c.StopAt != nil && stop != *c.StopAt {
			t.Errorf("%s: stopped at %d want %d", c.Name, stop, *c.StopAt)
		}
		if c.StopAt == nil && stop != -1 {
			t.Errorf("%s: stopped at %d, want the whole stream read", c.Name, stop)
		}
	}
}

func TestPullQuotaSizesAndConfig(t *testing.T) {
	if QuotaBytes(1.5) != 1610612736 || QuotaBytes(0) != 0 {
		t.Fatal("QuotaBytes")
	}
	// SECURITY: a hostile size never wraps or goes negative before the int64 conversion (CWE-190).
	for in, want := range map[float64]int64{10: 10, -5: 0, 0: 0, 2.7: 2, 1e300: 1 << 51} {
		if got := capSize(in); got != want {
			t.Errorf("capSize(%v) = %d want %d", in, got, want)
		}
	}
	many := make([]Tag, 5000) // 5000 * 2^51 would overflow int64 without saturation
	for i := range many {
		many[i].Size = 1 << 51
	}
	if UsedBytes(many) != 1<<62 || UsedBytes([]Tag{{Size: 10}, {Size: -3}, {Size: 2}}) != 12 {
		t.Fatal("UsedBytes")
	}
	base := map[string]any{"node_name": "t", "gateway_url": "http://127.0.0.1:1", "gateway_id": "gw-1",
		"gateway_public_key_hex": strings.Repeat("a", 64)}
	parse := func(v any, set bool) (Config, error) {
		m := map[string]any{}
		for k, x := range base {
			m[k] = x
		}
		if set {
			m["max_model_disk_gb"] = v
		}
		b, _ := json.Marshal(m)
		return ParseConfig(b)
	}
	if c, err := parse(nil, false); err != nil || c.MaxModelDiskGB != 0 {
		t.Fatalf("default: %v %v", c.MaxModelDiskGB, err)
	}
	for _, ok := range []float64{2.5, 1048576} {
		if c, err := parse(ok, true); err != nil || c.MaxModelDiskGB != ok {
			t.Fatalf("%v: %v %v", ok, c.MaxModelDiskGB, err)
		}
	}
	// SECURITY: a typo must not silently lift or break the quota (CWE-1287).
	for _, bad := range []any{-1, 1048577, "10", true, []any{10}, map[string]any{}} {
		if _, err := parse(bad, true); err == nil {
			t.Errorf("max_model_disk_gb=%v accepted", bad)
		}
	}
}

// pullNode builds a node with allow_pull and the given quota against a mock that has llama3.2:1b (size used).
func pullNode(t *testing.T, quotaGB float64, used int64) (*MockGateway, *MockOllama, *Node) {
	t.Helper()
	gw := NewMockGateway()
	ol := NewMockOllama(map[string]string{"llama3.2:1b": d1})
	ol.Sizes["llama3.2:1b"] = used
	t.Cleanup(func() { gw.Close(); ol.Close() })
	cfgJSON, _ := json.Marshal(map[string]any{"node_name": "t", "gateway_url": gw.URL, "gateway_id": "gw-1",
		"gateway_public_key_hex": hexStr(gw.Pub), "identity_key_file": filepath.Join(t.TempDir(), "k"), "ollama_url": ol.URL,
		"status_listen": "", "hardware": map[string]any{"cpu_cores": 4, "ram_gb": 16}, "max_cpu_util_pct": 100,
		"max_ram_util_pct": 100, "allow_pull": true, "max_model_disk_gb": quotaGB})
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

func pullLayer(d string, total, done int64) map[string]any {
	return map[string]any{"status": "pulling", "digest": "sha256:" + d, "total": total, "completed": done}
}

// TestPullDiskQuota: the load_model pull path end to end (same cases as the Python node's test_pull_disk_quota).
func TestPullDiskQuota(t *testing.T) {
	la := strings.Repeat("a", 64)
	success := map[string]any{"status": "success"}
	crossing := []map[string]any{{"status": "pulling manifest"}, pullLayer(la, gib+1, 0)}
	for i := int64(0); i < 20; i++ {
		crossing = append(crossing, pullLayer(la, gib+1, i))
	}
	crossing = append(crossing, success)
	cases := []struct {
		name            string
		quotaGB         float64
		used            int64
		events          []map[string]any
		size            int64
		code, msg       string
		installed, gone bool // gone: the pulled model was deleted again
		pulled          bool // Ollama's /api/pull was called
	}{
		{"no quota", 0, 0, []map[string]any{success}, 1000, "permission_denied", "disk_quota_unset", false, false, false},
		{"installed models fill the quota", 1, gib, []map[string]any{success}, 1000, "resource_exhausted", "disk_quota_exceeded", false, false, false},
		{"layer crosses the quota", 2, gib, crossing, 1000, "resource_exhausted", "disk_quota_exceeded", false, false, true},
		{"ollama error", 5, 0, []map[string]any{{"status": "pulling manifest"}, {"error": "pull model manifest: file does not exist"}},
			1000, "internal", "pull failed", false, false, true},
		{"result above the quota is deleted", 2, gib, []map[string]any{pullLayer(la, 10, 0), success}, gib + 1,
			"resource_exhausted", "disk_quota_exceeded", false, true, true},
		{"broken line after success", 5, 0, []map[string]any{success, {"__raw": "not json"}}, 1000, "internal", "pull failed",
			true, false, true},
		{"fits", 2, gib, []map[string]any{pullLayer(la, gib/2, 0), success}, gib / 2, "", "", true, false, true},
	}
	pd := strings.Repeat("e", 64)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gw, ol, n := pullNode(t, c.quotaGB, c.used)
			ol.PullEvents, ol.PullSize, ol.PullDelay = c.events, c.size, 20*time.Millisecond
			cycle(t, n)
			start := time.Now()
			gw.Send(cmd("p", "load_model", map[string]any{"model": map[string]any{"name": "llama3.1:8b", "digest": pd}}), EnvOpts{})
			cycle(t, n)
			waitFor(t, func() bool { return gw.Result("p") != nil })
			elapsed := time.Since(start)
			r := gw.Result("p")
			ol.mu.Lock()
			defer ol.mu.Unlock()
			if c.code == "" {
				if r["ok"] != true || !ol.Loaded["llama3.1:8b"] {
					t.Fatalf("want ok: %v", r)
				}
			} else if r["ok"] == true || errCode(r) != c.code || errMsg(r) != c.msg || ol.Loaded["llama3.1:8b"] {
				t.Fatalf("want %s/%s: %v", c.code, c.msg, r)
			}
			if _, ok := ol.Installed["llama3.1:8b"]; ok != c.installed {
				t.Fatalf("installed=%v want %v", ok, c.installed)
			}
			var pulls, deletes int
			for _, q := range ol.Requests {
				switch q["path"] {
				case "/api/pull":
					pulls++
					if b := q["body"].(map[string]any); b["model"] != "llama3.1:8b" || b["stream"] != true {
						t.Fatalf("pull body %v", b)
					}
				case "/api/delete":
					deletes++
				}
			}
			if (pulls == 1) != c.pulled || pulls > 1 || (deletes == 1) != c.gone || deletes > 1 {
				t.Fatalf("pulls=%d deletes=%d", pulls, deletes)
			}
			if c.name == "layer crosses the quota" {
				// SECURITY: stopped at the first layer report, not after the 20 progress lines that follow (CWE-400).
				if elapsed >= 20*20*time.Millisecond {
					t.Fatalf("the node read the whole stream (%v) instead of stopping", elapsed)
				}
			}
		})
	}
}

// TestPullWithoutQuotaWarns: allow_pull without max_model_disk_gb is logged at start (NODE-SPEC 4.1 step 1).
func TestPullWithoutQuotaWarns(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	_, _, n := pullNode(t, 0, 0)
	os.Stderr = old
	w.Close()
	out, _ := io.ReadAll(r)
	if n == nil || !strings.Contains(string(out), "max_model_disk_gb is 0") {
		t.Fatalf("no warning in %q", out)
	}
}

// TestPullStallTimesOut: a pull that sends no progress line for PullIdle fails instead of holding the model lock
// (NODE-SPEC 4.1); a long but moving pull is not bound by the 10 minute request timeout.
func TestPullStallTimesOut(t *testing.T) {
	old := PullIdle
	PullIdle = 150 * time.Millisecond
	t.Cleanup(func() { PullIdle = old })
	gw, ol, n := pullNode(t, 5, 0)
	ol.PullEvents = []map[string]any{{"status": "pulling manifest"}, {"status": "success"}}
	ol.PullDelay = 1500 * time.Millisecond // silent after the first line
	cycle(t, n)
	start := time.Now()
	gw.Send(cmd("p", "load_model", map[string]any{"model": map[string]any{"name": "llama3.1:8b", "digest": strings.Repeat("e", 64)}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("p") != nil })
	if r := gw.Result("p"); errCode(r) != "internal" || errMsg(r) != "pull failed" {
		t.Fatalf("stalled pull: %v", r)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("stalled pull took %v, want about PullIdle", el)
	}
	ol.mu.Lock()
	defer ol.mu.Unlock()
	if _, ok := ol.Installed["llama3.1:8b"]; ok {
		t.Fatal("stalled pull installed the model")
	}
}

// TestPullMovingLongerThanIdle: progress lines reset the idle limit, so a pull longer than PullIdle that keeps
// reporting progress succeeds.
func TestPullMovingLongerThanIdle(t *testing.T) {
	old := PullIdle
	// 500 ms idle against 80 ms between lines: the whole pull (7 lines, ~560 ms) still outlasts PullIdle, but one
	// late timer tick on a loaded Windows runner (~15.6 ms granularity, 2026-12-18 failure at 150 ms) no longer
	// reads as a stall.
	PullIdle = 500 * time.Millisecond
	t.Cleanup(func() { PullIdle = old })
	gw, ol, n := pullNode(t, 5, 0)
	ev := []map[string]any{}
	for i := int64(0); i < 6; i++ {
		ev = append(ev, pullLayer(strings.Repeat("a", 64), 1000, i*100))
	}
	ol.PullEvents, ol.PullDelay = append(ev, map[string]any{"status": "success"}), 80*time.Millisecond
	cycle(t, n)
	gw.Send(cmd("p", "load_model", map[string]any{"model": map[string]any{"name": "llama3.1:8b", "digest": strings.Repeat("e", 64)}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("p") != nil })
	if r := gw.Result("p"); r["ok"] != true {
		t.Fatalf("moving pull: %v", r)
	}
}

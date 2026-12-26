package node

// fleet_usage_test.go -- the node feeds the owner's index (SHP-N11): model jobs, agent loops, nothing without the config
// key, no text of anybody, and a file that cannot be written neither stops a job nor loses its numbers.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetview"
)

func ownRecords(t *testing.T, path string) (use, sessions []fleetview.Record) {
	t.Helper()
	s, err := fleetview.NewUsageStore(path)
	if err != nil {
		t.Fatal(err)
	}
	own, _, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range own {
		if r.Kind == fleetview.KindUse {
			use = append(use, r)
		} else {
			sessions = append(sessions, r)
		}
	}
	return use, sessions
}

func TestFleetUsageCountsJobs(t *testing.T) {
	m := NewMockOllama(map[string]string{"m:1": "sha256:" + strings.Repeat("a", 64)})
	defer m.Close()
	o, err := NewOllamaWithPolicy(m.URL, TLSConfig{}, false)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "usage.json")
	cfg := Defaults()
	rec := &recorder{t: t}
	NewExecutor(cfg, o, rec.emit, MainUpstream).FlushUse() // without the key: no recorder, no file
	cfg.FleetUsageFile = file
	e := NewExecutor(cfg, o, rec.emit, MainUpstream)
	job := func(prompt any) {
		t.Helper()
		if c := e.Admit("j"); c != "" {
			t.Fatal(c)
		}
		e.Run("j", "m:1", map[string]any{"prompt": prompt})
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a file without any job")
	}
	job("SECRETPROMPT one two")
	job("") // refused as empty: counted as failed

	// The folder of the file is in the way (another program holds the lock name): numbers wait in memory.
	if err := os.Mkdir(file+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	e.FlushUse()
	if err := os.Remove(file + ".lock"); err != nil {
		t.Fatal(err)
	}
	job("three")
	e.FlushUse()
	e.FlushUse()
	use, sessions := ownRecords(t, file)
	if len(use) != 1 || len(sessions) != 0 || use[0].Model != "m:1" || use[0].Calls != 3 || use[0].Failed != 1 || use[0].TokensOut < 2 {
		t.Fatalf("%+v %+v", use, sessions)
	}
	if b, _ := os.ReadFile(file); strings.Contains(string(b), "SECRET") {
		t.Fatal("the index holds a prompt")
	}
}

func TestTokenCount(t *testing.T) {
	for _, v := range []any{-1, 1.5, "7", nil, true, 1e300, int64(-1), map[string]any{}} {
		if n := tokenCount(v); n != 0 {
			t.Errorf("%v counted as %d", v, n)
		}
	}
	if tokenCount(7) != 7 || tokenCount(int64(7)) != 7 || tokenCount(7.0) != 7 {
		t.Error("7 is not 7")
	}
}

func TestUseRecorderIsBounded(t *testing.T) {
	r := newUseRecorder(filepath.Join(t.TempDir(), "usage.json"))
	for i := range 2 * useMaxWaiting {
		r.job("m"+strings.Repeat("x", i%100)+string(rune('a'+i%26))+strings.Repeat("y", i/100), nil)
		r.session(fleetview.Session{Key: strings.Repeat("k", i+1), State: fleetview.StateRunning, Started: 1766700000})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.use) > useMaxWaiting || len(r.sessions) != useMaxWaiting {
		t.Errorf("%d and %d entries wait", len(r.use), len(r.sessions))
	}
	r.timer.Stop()
}

func TestFleetUsageNotesAgentLoops(t *testing.T) {
	file := filepath.Join(t.TempDir(), "usage.json")
	gw, n, _ := setupForeman(t, true, map[string]any{"fleet_usage_file": file})
	reported := false
	gw.Handle = func(path string, _ map[string]any) (int, any) {
		switch path {
		case "/v1/node/model_call":
			return 200, map[string]any{"message": map[string]any{"role": "assistant", "content": "SECRETANSWER"},
				"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 30}}
		case "/v1/node/foreman_report":
			reported = true
			return 200, map[string]any{"ok": true}
		}
		return 0, nil
	}
	if res := run(t, gw, n, "c1", "run_grant", grantBody("fg_0123456789abcdef01234567", "", 5)); res["ok"] != true {
		t.Fatalf("run_grant: %v", res)
	}
	waitFor(t, func() bool { gw.mu.Lock(); defer gw.mu.Unlock(); return reported })
	n.Exec.FlushUse()
	use, sessions := ownRecords(t, file)
	if len(use) != 0 || len(sessions) != 1 || sessions[0].State != "done" || sessions[0].Model != "m" || sessions[0].Calls != 1 ||
		sessions[0].TokensIn != 120 || sessions[0].TokensOut != 30 || sessions[0].Ended < sessions[0].Started {
		t.Fatalf("%+v %+v", use, sessions)
	}
	b, _ := os.ReadFile(file)
	for _, s := range []string{"SECRET", "hello.txt", "fg_"} {
		if strings.Contains(string(b), s) {
			t.Errorf("the index holds %q", s)
		}
	}
}

func TestFleetUsageFileIsRelativeToTheConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "node.json")
	text := `{"node_name":"n","gateway_url":"https://unused.example.org","gateway_id":"gw-1","gateway_public_key_hex":"` + strings.Repeat("ab", 32) + `","fleet_usage_file":"fleet-usage.json"}`
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil || c.FleetUsageFile != filepath.Join(dir, "fleet-usage.json") {
		t.Fatalf("%q %v", c.FleetUsageFile, err)
	}
}

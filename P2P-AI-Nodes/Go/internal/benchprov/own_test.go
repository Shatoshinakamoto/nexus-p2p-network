//go:build !windows

package benchprov

// own_test.go — tests for own.go (NBS-46) with a fake node and shell runners: scoring starts only on an idle node, stops
// when a job arrives (with everything the runner started), uses only results signed by the owner for this very model
// file, scores again after a change, backs off after failures and takes a stale bundle away.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const ownPeer = "00112233445566778899aabbccddeeff00112233"

func ownKey(c string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(c, 32)))
}

// ownResult is a signed result for model file content.
func ownResult(t *testing.T, key ed25519.PrivateKey, content, suite string, at time.Time) []byte {
	t.Helper()
	cid, _, _ := sharestore.FileCID(context.Background(), strings.NewReader(content))
	o := map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": cid.String(), "model_name": "own",
		"benchmark": suite, "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{},
		"value_micro": int64(500000), "n_items": int64(2), "hardware": "cpu-test", "created_at": at.UTC().Format("2006-01-02T15:04:05Z")}
	p, _ := sharepkg.Canonical(o)
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	b, _ := sharepkg.Canonical(o)
	return b
}

type ownEnv struct {
	*Own
	dir  string
	jobs atomic.Int64
	done atomic.Int64
	cpu  atomic.Int64
	down atomic.Bool
}

func newOwnEnv(t *testing.T) *ownEnv {
	t.Helper()
	e := &ownEnv{dir: t.TempDir()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.down.Load() || r.URL.Path != "/status" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprintf(w, `{"peer_id":%q,"active_jobs":%d,"counters":{"jobs_completed":%d},"readings":{"cpu_util_pct":%d}}`,
			ownPeer, e.jobs.Load(), e.done.Load(), e.cpu.Load())
	}))
	t.Cleanup(srv.Close)
	for _, d := range []string{"scratch", "records", "answers"} {
		if err := os.Mkdir(filepath.Join(e.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.Own = &Own{Model: "m:1", ModelFile: filepath.Join(e.dir, "model.gguf"), Suites: []string{"gsm8k"}, Tier: "quick",
		Key: ownKey("A"), NodeStatus: srv.URL, Runner: []string{filepath.Join(e.dir, "run.sh")}, Scratch: filepath.Join(e.dir, "scratch"),
		RunTimeout: time.Minute, Records: filepath.Join(e.dir, "records"), Out: filepath.Join(e.dir, "bundle.json"),
		Every: 24 * time.Hour, Valid: 48 * time.Hour, MaxCPUPct: 30, StatusEvery: 20 * time.Millisecond}
	e.put(t, "model.gguf", "weights one", 0o600)
	// The runner hands over the prepared answer for its suite.
	e.runner(t, `cp "`+e.dir+`/answers/$NEXUS_BENCH_SUITE" result.json; echo x >> "`+e.dir+`/runs"`)
	return e
}

func (e *ownEnv) put(t *testing.T, name, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, name), []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
func (e *ownEnv) runner(t *testing.T, body string) {
	e.put(t, "run.sh", "#!/bin/sh\nset -eu\n"+body+"\n", 0o700)
	if err := os.Chmod(filepath.Join(e.dir, "run.sh"), 0o700); err != nil {
		t.Fatal(err)
	}
}
func (e *ownEnv) runs() int {
	b, _ := os.ReadFile(filepath.Join(e.dir, "runs"))
	return strings.Count(string(b), "x")
}

// bundle returns the verified results in the bundle file; nil when there is no file.
func (e *ownEnv) bundle(t *testing.T) []*sharepkg.HostResult {
	t.Helper()
	raw, err := os.ReadFile(e.Out)
	if err != nil {
		return nil
	}
	h, err := sharepkg.ParseHostBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rs, err := h.Verify(ownPeer, sharepkg.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestOwnScoresAndPublishes(t *testing.T) {
	e := newOwnEnv(t)
	if err := e.Check(); err != nil {
		t.Fatal(err)
	}
	e.Suites = []string{"gsm8k", "mmlu-pro"}
	ctx := context.Background()
	for _, s := range e.Suites {
		e.put(t, "answers/"+s, string(ownResult(t, e.Key, "weights one", s, time.Now())), 0o600)
	}
	for i, want := range []string{"gsm8k", "mmlu-pro"} {
		if st := e.Step(ctx); st.Err != nil || st.Scored != want || !st.Wrote || len(e.bundle(t)) != i+1 {
			t.Fatalf("%+v", st)
		}
	}
	if st := e.Step(ctx); st != (OwnStep{}) || e.runs() != 2 { // nothing due, nothing rewritten
		t.Fatalf("%+v, %d runs", st, e.runs())
	}
	if left, _ := os.ReadDir(e.Scratch); len(left) != 0 {
		t.Fatal("a workspace was kept")
	}
	// Past half its life the card is signed again, without a new run.
	e.writtenAt = time.Now().Add(-25 * time.Hour)
	if st := e.Step(ctx); !st.Wrote || e.runs() != 2 {
		t.Fatalf("%+v", st)
	}
	// Another model file: the old scores go at once and the model is scored again.
	e.put(t, "model.gguf", "weights number two", 0o600)
	if st := e.Step(ctx); st.Err == nil || !strings.Contains(st.Err.Error(), "another model") || e.bundle(t) != nil {
		t.Fatalf("%+v", st)
	}
	e.retryAt = map[string]time.Time{}
	e.put(t, "answers/gsm8k", string(ownResult(t, e.Key, "weights number two", "gsm8k", time.Now())), 0o600)
	if st := e.Step(ctx); st.Scored != "gsm8k" || len(e.bundle(t)) != 1 {
		t.Fatalf("%+v", st)
	}
	// Another setting (here the tier) means a new run too.
	e.Suites, e.Tier = []string{"gsm8k"}, "full"
	if st := e.Step(ctx); st.Scored != "gsm8k" {
		t.Fatalf("%+v", st)
	}
	// So does an old result.
	e.Every = time.Hour
	if err := os.WriteFile(e.recordPath("gsm8k"), ownResult(t, e.Key, "weights number two", "gsm8k", time.Now().Add(-2*time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := e.Step(ctx); st.Scored != "gsm8k" {
		t.Fatalf("%+v", st)
	}
}

func TestOwnWaitsForAnIdleNode(t *testing.T) {
	e := newOwnEnv(t)
	e.put(t, "answers/gsm8k", string(ownResult(t, e.Key, "weights one", "gsm8k", time.Now())), 0o600)
	ctx := context.Background()
	e.IdleFor = time.Hour
	e.jobs.Store(1)
	if st := e.Step(ctx); st.Wait != "busy" {
		t.Fatalf("job: %+v", st)
	}
	e.jobs.Store(0)
	e.cpu.Store(31)
	if st := e.Step(ctx); st.Wait != "busy" {
		t.Fatalf("cpu: %+v", st)
	}
	e.cpu.Store(5)
	if st := e.Step(ctx); st.Wait != "settling" {
		t.Fatalf("settling: %+v", st)
	}
	e.quietSince = time.Now().Add(-2 * time.Hour)
	e.done.Add(1) // a job that came and went between two looks
	if st := e.Step(ctx); st.Wait != "busy" {
		t.Fatalf("short job: %+v", st)
	}
	e.quietSince = time.Now().Add(-2 * time.Hour)
	e.down.Store(true) // a node that can't be asked is not idle, and the quiet time starts again
	if st := e.Step(ctx); st.Err == nil || !e.quietSince.IsZero() {
		t.Fatalf("down: %+v", st)
	}
	if e.runs() != 0 {
		t.Fatal("ran on a busy node")
	}
}

func TestOwnStopsWhenAJobArrives(t *testing.T) {
	t.Run("running job", func(t *testing.T) { ownStops(t, func(e *ownEnv) { e.jobs.Store(1) }) })
	t.Run("short job", func(t *testing.T) { ownStops(t, func(e *ownEnv) { e.done.Add(1) }) })
	t.Run("node gone", func(t *testing.T) { ownStops(t, func(e *ownEnv) { e.down.Store(true) }) })
}

func ownStops(t *testing.T, event func(*ownEnv)) {
	e := newOwnEnv(t)
	// The runner starts a long child process and waits for it, as a script with a model server does.
	e.runner(t, `sleep 60 & echo $! > "`+e.dir+`/child"; wait`)
	done := make(chan OwnStep)
	go func() { done <- e.Step(context.Background()) }()
	pid := 0
	for range 500 {
		b, _ := os.ReadFile(filepath.Join(e.dir, "child"))
		if pid, _ = strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("the runner did not start")
	}
	event(e)
	select {
	case st := <-done:
		if st.Wait != "stopped" || st.Err != nil || len(e.fails) != 0 {
			t.Fatalf("%+v", st)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("scoring went on while the node had a job")
	}
	for range 200 { // the child is gone too, or a zombie nobody collects in this test
		stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if syscall.Kill(pid, 0) != nil || strings.Contains(string(stat), ") Z ") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the runner's child still runs")
}

func TestOwnRefusesBadResults(t *testing.T) {
	good := func(e *ownEnv) []byte { return ownResult(t, e.Key, "weights one", "gsm8k", time.Now()) }
	for name, answer := range map[string]func(*ownEnv) []byte{
		"another key":       func(*ownEnv) []byte { return ownResult(t, ownKey("B"), "weights one", "gsm8k", time.Now()) },
		"another model":     func(e *ownEnv) []byte { return ownResult(t, e.Key, "weights x", "gsm8k", time.Now()) },
		"another benchmark": func(e *ownEnv) []byte { return ownResult(t, e.Key, "weights one", "mmlu-pro", time.Now()) },
		"refused":           func(e *ownEnv) []byte { return []byte(strings.Replace(string(good(e)), "500000", "900000", 1)) },
		"no result.json":    func(*ownEnv) []byte { return nil },
	} {
		e := newOwnEnv(t)
		e.put(t, "answers/gsm8k", string(answer(e)), 0o600)
		st := e.Step(context.Background())
		if st.Err == nil || !strings.Contains(st.Err.Error(), name) || e.bundle(t) != nil {
			t.Errorf("%s: %+v", name, st)
		}
		// No second try right away.
		if e.Step(context.Background()); e.runs() != 1 {
			t.Errorf("%s: %d runs without a pause", name, e.runs())
		}
	}
	// The model file changes while it is scored: the result is dropped.
	e := newOwnEnv(t)
	e.put(t, "answers/gsm8k", string(good(e)), 0o600)
	e.runner(t, `cp "`+e.dir+`/answers/gsm8k" result.json; echo more >> "`+e.ModelFile+`"`)
	if st := e.Step(context.Background()); st.Err == nil || !strings.Contains(st.Err.Error(), "changed during the run") || e.bundle(t) != nil {
		t.Errorf("swapped model: %+v", st)
	}
}

func TestOwnCheck(t *testing.T) {
	for name, change := range map[string]func(*Own){
		"remote status": func(o *Own) { o.NodeStatus = "http://192.0.2.1:8081" },
		"status name":   func(o *Own) { o.NodeStatus = "http://localhost.example:8081" },
		"https status":  func(o *Own) { o.NodeStatus = "https://127.0.0.1:1" },
		"tag":           func(o *Own) { o.Model = "a b" },
		"no file":       func(o *Own) { o.ModelFile += ".missing" },
		"folder":        func(o *Own) { o.ModelFile = o.Scratch },
		"relative out":  func(o *Own) { o.Out = "x.json" },
		"no records":    func(o *Own) { o.Records += "x" },
		"runner":        func(o *Own) { o.Runner = []string{"run.sh"} },
		"no suite":      func(o *Own) { o.Suites = nil },
		"unknown suite": func(o *Own) { o.Suites = []string{"../x"} },
		"suite twice":   func(o *Own) { o.Suites = []string{"gsm8k", "gsm8k"} },
		"tier":          func(o *Own) { o.Tier = "huge" },
		"env":           func(o *Own) { o.PassEnv = []string{"NEXUS_BENCH_SUITE"} },
		"key":           func(o *Own) { o.Key = nil },
		"every":         func(o *Own) { o.Every = time.Minute },
		"valid":         func(o *Own) { o.Valid = 31 * 24 * time.Hour },
		"cpu":           func(o *Own) { o.MaxCPUPct = 0 },
	} {
		e := newOwnEnv(t)
		change(e.Own)
		if e.Check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

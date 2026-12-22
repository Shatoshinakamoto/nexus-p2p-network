//go:build !windows

// swarmwork_test.go — tests for swarmwork.go (NBS-36) with a fake runtime (an in-memory record store behind the
// runtime's three routes) and shell runners. Two providers share one store, as two peers do after their runtimes
// synced.
//
// SECURITY cases: only the claim winner runs (CWE-362); a key that is not admitted, the job's own submitter, a claim
// signed for another key and an altered job never lead to a run (CWE-345, CWE-347); a result signed with another
// key or for a swapped model is not published (CWE-367); settings fail closed (CWE-636).
package benchprov

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const swarmTestToken = "test-token-0123456789abcdef"

// fakeRuntime keeps records in arrival order and serves the list, get and add routes.
type fakeRuntime struct {
	mu   sync.Mutex
	recs []struct {
		cid, kind string
		raw       []byte
	}
	url string
}

func swarmKind(raw []byte) string {
	var m struct {
		Format string `json:"format"`
	}
	_ = json.Unmarshal(raw, &m)
	switch m.Format {
	case sharepkg.BenchJobFormat:
		return "job"
	case sharepkg.BenchWitnessFormat:
		return "witness"
	case sharepkg.BenchClaimFormat:
		return "claim"
	case sharepkg.BenchResultFormat:
		return "result"
	}
	return ""
}

func (f *fakeRuntime) add(raw []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	kind, cid := swarmKind(raw), sharepkg.CIDOf(raw)
	if kind == "" {
		return false
	}
	for _, r := range f.recs {
		if r.cid == cid {
			return true
		}
	}
	f.recs = append(f.recs, struct {
		cid, kind string
		raw       []byte
	}{cid, kind, raw})
	return true
}

func (f *fakeRuntime) count(kind string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.recs {
		if r.kind == kind {
			n++
		}
	}
	return n
}

func newFakeRuntime(t *testing.T) *fakeRuntime {
	f := &fakeRuntime{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+swarmTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == swarmPath:
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if !f.add(raw) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			fmt.Fprint(w, `{"ok":true}`)
		case r.URL.Path == swarmPath:
			after, _ := strconv.Atoi(r.URL.Query().Get("after"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			f.mu.Lock()
			var out []map[string]string
			next := after
			for i := after; i < len(f.recs) && len(out) < limit; i++ {
				next = i + 1
				if f.recs[i].kind == r.URL.Query().Get("kind") {
					out = append(out, map[string]string{"cid": f.recs[i].cid})
				}
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "epoch": "00000000000000aa", "next": next, "records": out})
		case r.URL.Path == swarmGetPath:
			f.mu.Lock()
			defer f.mu.Unlock()
			for _, x := range f.recs {
				if x.cid == r.URL.Query().Get("cid") {
					_, _ = w.Write(x.raw)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// swarmSign signs any record the v1 way (Ed25519 over the canonical bytes without sig).
func swarmSign(key ed25519.PrivateKey, o map[string]any) []byte {
	p, _ := sharepkg.Canonical(o)
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	b, _ := sharepkg.Canonical(o)
	return b
}

const swarmModel = "weights of the shared model"

func swarmJob(key ed25519.PrivateKey, content, suite string, shards int64, at time.Time) []byte {
	cid, _, _ := sharestore.FileCID(context.Background(), strings.NewReader(content))
	return swarmSign(key, map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": cid.String(),
		"pack_cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", "benchmark": suite, "tier": "quick",
		"shards": shards, "needs": map[string]any{"disk_mb": int64(1), "ram_mb": int64(100), "vram_mb": int64(0), "modality": "text"},
		"verify_permille": int64(0), "posted_at": at.UTC().Format("2006-01-02T15:04:05Z")})
}

type swarmProv struct {
	*SwarmWork
	dir string
}

func pubHex(k ed25519.PrivateKey) string { return hex.EncodeToString(k.Public().(ed25519.PublicKey)) }

// newSwarmProv makes a provider whose runner hands over a result signed with its own key for the job's suite.
func newSwarmProv(t *testing.T, rt *fakeRuntime, seed string, admitted ...ed25519.PrivateKey) *swarmProv {
	t.Helper()
	p := &swarmProv{dir: t.TempDir()}
	key := ownKey(seed)
	for _, d := range []string{"scratch", "answers"} {
		if err := os.Mkdir(filepath.Join(p.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(p.dir, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("token", swarmTestToken+"\n", 0o600)
	write("model.gguf", swarmModel, 0o600)
	write("run.sh", "#!/bin/sh\nset -eu\ncp \""+p.dir+"/answers/$NEXUS_BENCH_SUITE\" result.json; echo x >> \""+p.dir+"/runs\"\n", 0o700)
	for _, s := range []string{"gsm8k", "bbh"} {
		write("answers/"+s, string(ownResult(t, key, swarmModel, s, time.Now())), 0o600)
	}
	keys := []string{pubHex(key)}
	for _, k := range admitted {
		keys = append(keys, pubHex(k))
	}
	p.SwarmWork = &SwarmWork{Runtime: rt.url, TokenFile: filepath.Join(p.dir, "token"), ModelFile: filepath.Join(p.dir, "model.gguf"),
		Suites: []string{"gsm8k"}, Key: key, Admitted: keys, Witnesses: 1, Runner: []string{filepath.Join(p.dir, "run.sh")},
		Scratch: filepath.Join(p.dir, "scratch"), RunTimeout: time.Minute, ClaimFor: 10 * time.Minute, MaxJobs: 1,
		FreeDisk: func(string) int64 { return 100 << 30 }}
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *swarmProv) runs() int {
	b, _ := os.ReadFile(filepath.Join(p.dir, "runs"))
	return strings.Count(string(b), "x")
}

func (p *swarmProv) pass(t *testing.T) SwarmWorkReport {
	t.Helper()
	rep, err := p.Pass(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestSwarmWorkOneProviderRunsAJob(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	job := swarmJob(ownKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	rt.add(job)
	rep := a.pass(t)
	if rep.Jobs != 1 || rep.Witnessed != 1 || len(rep.Ran) != 1 || rep.Ran[0] != sharepkg.CIDOf(job) || a.runs() != 1 {
		t.Fatalf("first pass: %+v, runs %d", rep, a.runs())
	}
	if rt.count("witness") != 1 || rt.count("claim") != 1 || rt.count("result") != 1 {
		t.Fatalf("store: %d witnesses, %d claims, %d results", rt.count("witness"), rt.count("claim"), rt.count("result"))
	}
	// The result is there now: the job is done for everyone, and nothing is witnessed or claimed twice.
	rep = a.pass(t)
	if len(rep.Ran) != 0 || rep.Skipped[sharepkg.CIDOf(job)] != "already_done" || rep.Witnessed != 0 || a.runs() != 1 || rt.count("claim") != 1 {
		t.Fatalf("second pass: %+v", rep)
	}
	if ents, _ := os.ReadDir(a.Scratch); len(ents) != 0 {
		t.Errorf("the workspace was left behind: %d entries", len(ents))
	}
}

// A failed run keeps its claim: the next pass runs under the same claim instead of signing another (CWE-770).
func TestSwarmWorkRetriesUnderTheSameClaim(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	job := swarmJob(ownKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	rt.add(job)
	good, _ := os.ReadFile(filepath.Join(a.dir, "run.sh"))
	_ = os.WriteFile(filepath.Join(a.dir, "run.sh"), []byte("#!/bin/sh\nexit 1\n"), 0o700)
	if rep := a.pass(t); rep.Skipped[sharepkg.CIDOf(job)] != "run_failed" || rt.count("claim") != 1 {
		t.Fatalf("failed run: %+v, %d claims", rep, rt.count("claim"))
	}
	_ = os.WriteFile(filepath.Join(a.dir, "run.sh"), good, 0o700)
	if rep := a.pass(t); len(rep.Ran) != 1 || rt.count("claim") != 1 || rt.count("result") != 1 {
		t.Fatalf("retry under the same claim: %+v, %d claims", rep, rt.count("claim"))
	}
}

func TestSwarmWorkOnlyTheWinnerRuns(t *testing.T) {
	rt := newFakeRuntime(t)
	ka, kb := ownKey("A"), ownKey("B")
	a, b := newSwarmProv(t, rt, "A", kb), newSwarmProv(t, rt, "B", ka)
	job := swarmJob(ownKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	// Both claim before either looks at the winner (the settle time of real peers): the lower rank must run.
	a.Settle, b.Settle = 300*time.Millisecond, 300*time.Millisecond
	var ra, rb SwarmWorkReport
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ra, _ = a.Pass(context.Background()) }()
	go func() { defer wg.Done(); rb, _ = b.Pass(context.Background()) }()
	wg.Wait()
	aWins := sharepkg.BenchClaimRank(cid, 0, "primary", pubHex(ka)) < sharepkg.BenchClaimRank(cid, 0, "primary", pubHex(kb))
	win, lose, wr, lr := a, b, ra, rb
	if !aWins {
		win, lose, wr, lr = b, a, rb, ra
	}
	if len(wr.Ran) != 1 || win.runs() != 1 || lose.runs() != 0 || len(lr.Ran) != 0 {
		t.Fatalf("winner %+v (runs %d), loser %+v (runs %d)", wr, win.runs(), lr, lose.runs())
	}
	if len(lr.Lost) != 1 && lr.Skipped[cid] != "already_done" {
		t.Errorf("the loser reports neither lost nor already done: %+v", lr)
	}
	if rt.count("result") != 1 {
		t.Errorf("%d results for one job", rt.count("result"))
	}
	// A better-ranked live claim is on the network before the worse-ranked provider looks: it signs no claim.
	rt2 := newFakeRuntime(t)
	a2, b2 := newSwarmProv(t, rt2, "A", kb), newSwarmProv(t, rt2, "B", ka)
	rt2.add(job)
	first, second := a2, b2
	if !aWins {
		first, second = b2, a2
	}
	// The winner's runner fails, so the job stays open with only the winner's claim.
	_ = os.WriteFile(filepath.Join(first.dir, "run.sh"), []byte("#!/bin/sh\nexit 1\n"), 0o700)
	if rep := first.pass(t); rep.Skipped[cid] != "run_failed" || rt2.count("claim") != 1 {
		t.Fatalf("winner with a failing runner: %+v", rep)
	}
	if rep := second.pass(t); len(rep.Lost) != 1 || second.runs() != 0 || rt2.count("claim") != 1 {
		t.Fatalf("worse-ranked provider: %+v, %d claims", rep, rt2.count("claim"))
	}
}

func TestSwarmWorkSkipsWhatItMustNotRun(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	now, sub := time.Now().Add(-time.Minute), ownKey("S")
	other := swarmJob(sub, "another model", "gsm8k", 1, now)
	suite := swarmJob(sub, swarmModel, "bbh", 1, now)
	sharded := swarmJob(sub, swarmModel, "gsm8k", 2, now)
	mine := swarmJob(a.Key, swarmModel, "gsm8k", 1, now.Add(-time.Second))
	old := swarmJob(sub, swarmModel, "gsm8k", 1, now.Add(-31*24*time.Hour))
	future := swarmJob(sub, swarmModel, "gsm8k", 1, now.Add(time.Hour))
	altered := []byte(strings.Replace(string(swarmJob(sub, swarmModel, "gsm8k", 1, now.Add(-2*time.Second))), `"tier":"quick"`, `"tier":"full"`, 1))
	for _, j := range [][]byte{other, suite, sharded, mine, old, future, altered} {
		rt.add(j)
	}
	rep := a.pass(t)
	want := map[string]string{sharepkg.CIDOf(other): "other_model", sharepkg.CIDOf(suite): "suite_not_offered",
		sharepkg.CIDOf(sharded): "sharded", sharepkg.CIDOf(mine): "own_job", sharepkg.CIDOf(old): "bad_age", sharepkg.CIDOf(future): "bad_age"}
	if len(rep.Ran) != 0 || a.runs() != 0 || rep.Refused != 1 || rep.Jobs != 6 || rt.count("claim") != 0 {
		t.Fatalf("report %+v, runs %d, claims %d", rep, a.runs(), rt.count("claim"))
	}
	for cid, why := range want {
		if rep.Skipped[cid] != why {
			t.Errorf("job %s: %q, want %q", cid, rep.Skipped[cid], why)
		}
	}
	// SECURITY: we never witness our own job (the submitter can't order its own job).
	if rep.Witnessed != 5 {
		t.Errorf("witnessed %d, want 5", rep.Witnessed)
	}
	// Needs: memory and disk.
	rt2 := newFakeRuntime(t)
	b := newSwarmProv(t, rt2, "B")
	job := swarmJob(sub, swarmModel, "gsm8k", 1, now)
	rt2.add(job)
	b.RAMMB = 50
	if rep := b.pass(t); rep.Skipped[sharepkg.CIDOf(job)] != "needs_more_memory" {
		t.Errorf("memory: %+v", rep)
	}
	b.RAMMB, b.FreeDisk = 0, func(string) int64 { return 0 }
	if rep := b.pass(t); rep.Skipped[sharepkg.CIDOf(job)] != "needs_more_disk" || b.runs() != 0 {
		t.Errorf("disk: %+v", rep)
	}
}

func TestSwarmWorkWitnessOrderAndForeignClaims(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	a.Witnesses = 2 // our own sighting is not enough
	sub := ownKey("S")
	job := swarmJob(sub, swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	if rep := a.pass(t); rep.Skipped[cid] != "waiting_for_witnesses" || a.runs() != 0 {
		t.Fatalf("one witness: %+v", rep)
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
	// SECURITY: the submitter's own witness does not count (CWE-345).
	rt.add(swarmSign(sub, map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": cid, "seen_at": stamp(time.Now())}))
	if rep := a.pass(t); rep.Skipped[cid] != "waiting_for_witnesses" {
		t.Fatalf("submitter witness counted: %+v", rep)
	}
	rt.add(swarmSign(ownKey("W"), map[string]any{"format": sharepkg.BenchWitnessFormat, "job_cid": cid, "seen_at": stamp(time.Now())}))
	// A key that is not admitted claims with a far better chance, and an admitted-looking claim is signed by
	// someone else: neither may stop or replace us.
	x := ownKey("X")
	claim := func(signer ed25519.PrivateKey, node string) []byte {
		return swarmSign(signer, map[string]any{"format": sharepkg.BenchClaimFormat, "job_cid": cid, "shard": int64(0), "role": "primary",
			"node_key": node, "claimed_at": stamp(time.Now()), "expires_at": stamp(time.Now().Add(10 * time.Minute))})
	}
	rt.add(claim(x, pubHex(x)))
	rt.add(claim(x, pubHex(a.Key)))
	if rep := a.pass(t); len(rep.Ran) != 1 || a.runs() != 1 {
		t.Fatalf("with two witnesses and foreign claims: %+v", rep)
	}
}

func TestSwarmWorkRefusesBadResultsAndSettings(t *testing.T) {
	rt := newFakeRuntime(t)
	a := newSwarmProv(t, rt, "A")
	job := swarmJob(ownKey("S"), swarmModel, "gsm8k", 1, time.Now().Add(-time.Minute))
	cid := sharepkg.CIDOf(job)
	rt.add(job)
	put := func(name, content string) {
		if err := os.WriteFile(filepath.Join(a.dir, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// a result signed by another key
	put("answers/gsm8k", string(ownResult(t, ownKey("Z"), swarmModel, "gsm8k", time.Now())))
	if rep := a.pass(t); rep.Skipped[cid] != "run_failed" || rt.count("result") != 0 {
		t.Fatalf("foreign key: %+v", rep)
	}
	// a result for another benchmark
	put("answers/gsm8k", string(ownResult(t, a.Key, swarmModel, "bbh", time.Now())))
	if rep := a.pass(t); rep.Skipped[cid] != "run_failed" || rt.count("result") != 0 {
		t.Fatalf("other benchmark: %+v", rep)
	}
	// the model file changes during the run
	put("answers/gsm8k", string(ownResult(t, a.Key, swarmModel, "gsm8k", time.Now())))
	put("run.sh", "#!/bin/sh\nset -eu\ncp \""+a.dir+"/answers/gsm8k\" result.json; echo more >> \""+a.ModelFile+"\"\n")
	if rep := a.pass(t); rep.Skipped[cid] != "run_failed" || rt.count("result") != 0 {
		t.Fatalf("swapped model: %+v", rep)
	}
	// wrong token
	if err := os.WriteFile(a.TokenFile, []byte("another-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "refused the token") {
		t.Errorf("wrong token: %v", err)
	}
	bad := map[string]func(w *SwarmWork){
		"remote runtime":   func(w *SwarmWork) { w.Runtime = "http://192.0.2.1:11436" },
		"relative runner":  func(w *SwarmWork) { w.Runner = []string{"run.sh"} },
		"unknown suite":    func(w *SwarmWork) { w.Suites = []string{"no-such-suite"} },
		"no admitted list": func(w *SwarmWork) { w.Admitted = nil },
		"own key missing":  func(w *SwarmWork) { w.Admitted = []string{pubHex(ownKey("Q"))} },
		"upper-case key":   func(w *SwarmWork) { w.Admitted = []string{strings.ToUpper(pubHex(w.Key))} },
		"no witnesses":     func(w *SwarmWork) { w.Witnesses = 0 },
		"claim too long":   func(w *SwarmWork) { w.ClaimFor = 2 * time.Hour },
		"run over claim":   func(w *SwarmWork) { w.RunTimeout = 11 * time.Minute },
		"too many jobs":    func(w *SwarmWork) { w.MaxJobs = 17 },
		"no key":           func(w *SwarmWork) { w.Key = nil },
	}
	for name, change := range bad {
		w := *newSwarmProv(t, rt, "A").SwarmWork
		change(&w)
		if err := w.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

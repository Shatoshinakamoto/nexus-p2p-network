// netjob_test.go — tests for netjob.go (NBS-36): what a gateway's provider signs about a job of the peer network, with
// the fake gateway of provider_test.go and the records of swarmplan_test.go.
//
// SECURITY cases: the provider signs nothing about a job record that is forged or that names another test than the lease
// (CWE-345, CWE-347), nor about a result that somebody else signed; no claim without a result that peers can see, and
// at most two claims per run (CWE-400); a statement never costs the lease or the result.
package benchprov

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// netLease is a lease of the second of two shards, for the job in the network with this record.
func netLease(rec []byte) map[string]any {
	l := lease(1, 1)
	l["model_cid"], l["shard"], l["shards"], l["network_job_b64"] = swarmCID(swarmModel), 1, 2, base64.StdEncoding.EncodeToString(rec)
	return l
}

// netProv is a provider with a node key. Its runner notes the item pack it is told to use, waits for the first heartbeat
// that the gateway takes, and hands over result.
func netProv(t *testing.T, f *fakeGW, result []byte) (c *Config, pack func() string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "result"), result, 0o600); err != nil {
		t.Fatal(err)
	}
	f.onBeat = func() { _ = os.WriteFile(filepath.Join(dir, "beat"), nil, 0o600) }
	runner := filepath.Join(dir, "run.steps")
	if err := os.WriteFile(runner, []byte(steps(
		[]string{"write", filepath.Join(dir, "pack"), "$NEXUS_BENCH_PACK_CID"},
		[]string{"wait-for", filepath.Join(dir, "beat")},
		[]string{"copy", filepath.Join(dir, "result"), "result.json"})), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ = newCfg(t, srv.URL, standin(t, "steps", runner))
	c.AdvertKey, c.submitPause = swarmTestKey("P"), time.Millisecond
	return c, func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "pack"))
		return strings.TrimSpace(string(b))
	}
}

func unB64(t *testing.T, v any) []byte {
	t.Helper()
	s, _ := v.(string)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || s == "" {
		t.Fatalf("no record: %v", v)
	}
	return raw
}

func TestNetworkJobStatements(t *testing.T) {
	now := time.Now()
	key := swarmTestKey("P")
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 2, now.Add(-time.Hour))
	result := swarmResult(key, "gsm8k", []int64{1, 0, 1}, 1, now)
	rerun := netLease(job) // this queue checks shard 0: the same items, so the network hears of shard 0
	rerun["shard"], rerun["shards"], rerun["item_shard"], rerun["item_shards"] = 2, 3, 0, 2
	for name, c := range map[string]struct {
		lease map[string]any
		shard int64
	}{"a shard": {netLease(job), 1}, "a check": {rerun, 0}} {
		f := &fakeGW{lease: c.lease}
		cfg, pack := netProv(t, f, result)
		cfg.Upload = false
		c.lease["upload_required"] = true
		cfg.Heartbeat = time.Hour // so there is only the first one, which doesn't wait
		if out := cfg.RunOnce(context.Background()); !out.Submitted || out.Err != nil {
			t.Fatalf("%s: %+v", name, out)
		}
		if f.beats != 1 || len(f.netClaims) != 1 {
			t.Fatalf("%s: %d heartbeats, %d claims", name, f.beats, len(f.netClaims))
		}
		claim, err := sharepkg.VerifyBenchClaim(unB64(t, f.netClaims[0]), sharepkg.Policy{})
		if err != nil || claim.JobCID != sharepkg.CIDOf(job) || claim.Shard != c.shard || claim.Role != "primary" || claim.Key != pubHex(key) ||
			claim.NodeKey != pubHex(key) || claim.ExpiresAt-claim.ClaimedAt != 3600 || time.Since(time.Unix(claim.ClaimedAt, 0)) > time.Minute {
			t.Errorf("%s: claim %+v (%v)", name, claim, err)
		}
		part, err := sharepkg.VerifyBenchPart(unB64(t, f.submitted["part_b64"]), sharepkg.Policy{})
		if err != nil || part.JobCID != sharepkg.CIDOf(job) || part.Shard != c.shard || part.Role != "primary" || part.Key != pubHex(key) ||
			part.ResultCID != sharepkg.CIDOf(result) {
			t.Errorf("%s: part %+v (%v)", name, part, err)
		}
		if want := "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"; pack() != want {
			t.Errorf("%s: the runner was told to use pack %q", name, pack())
		}
	}
}

// TestNetworkJobNotSigned: the shard is run and handed in all the same, without a statement.
func TestNetworkJobNotSigned(t *testing.T) {
	now := time.Now()
	job := func(edit func(o map[string]any)) []byte {
		return swarmJobRec(swarmTestKey("S"), "gsm8k", 2, now.Add(-time.Hour), edit)
	}
	ours := swarmResult(swarmTestKey("P"), "gsm8k", []int64{1, 0, 1}, 1, now)
	for name, c := range map[string]struct {
		rec    []byte
		change func(l map[string]any, c *Config)
		result []byte
		claim  bool // the job was fine; only the result is not
		pack   bool // the runner still hears which pack the job names
	}{
		"control":                     {job(nil), nil, ours, true, true}, // it shows that the other cases test something
		"no record":                   {nil, nil, ours, false, false},
		"not base64":                  {job(nil), func(l map[string]any, _ *Config) { l["network_job_b64"] = "%%%" }, ours, false, false},
		"forged":                      {[]byte(strings.Replace(string(job(nil)), `"verify_permille":0`, `"verify_permille":1`, 1)), nil, ours, false, false},
		"not a job":                   {ours, nil, ours, false, false},
		"other model":                 {job(func(o map[string]any) { o["model_cid"] = swarmCID("another") }), nil, ours, false, false},
		"other benchmark":             {job(func(o map[string]any) { o["benchmark"] = "bbh" }), nil, ours, false, false},
		"other tier":                  {job(func(o map[string]any) { o["tier"] = "full" }), nil, ours, false, false},
		"other shards":                {job(func(o map[string]any) { o["shards"] = int64(3) }), nil, ours, false, false},
		"no node key":                 {job(nil), func(_ map[string]any, c *Config) { c.AdvertKey = nil }, ours, false, true},
		"digest only":                 {job(nil), func(_ map[string]any, c *Config) { c.Upload = false }, ours, false, true},
		"signed by somebody else":     {job(nil), nil, swarmResult(swarmTestKey("Q"), "gsm8k", []int64{1, 0, 1}, 1, now), true, true},
		"result of another benchmark": {job(nil), nil, swarmResult(swarmTestKey("P"), "bbh", []int64{1, 0, 1}, 1, now), true, true},
		"no item scores":              {job(nil), nil, noItems(swarmTestKey("P"), now), true, true},
		"not a record":                {job(nil), nil, []byte(`{"value":1}`), true, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeGW{lease: netLease(c.rec)}
			cfg, pack := netProv(t, f, c.result)
			if c.change != nil {
				c.change(f.lease, cfg)
			}
			if out := cfg.RunOnce(context.Background()); !out.Submitted || out.Err != nil || f.released != 0 {
				t.Fatalf("%+v", out)
			}
			if want := name == "control"; (f.submitted["part_b64"] != nil) != want || (len(f.netClaims) == 1) != c.claim {
				t.Errorf("part %v, %d claims", f.submitted["part_b64"] != nil, len(f.netClaims))
			}
			if (pack() != "none") != c.pack {
				t.Errorf("pack %q", pack())
			}
		})
	}
	// A whole run needs no item scores: there is nothing to put together.
	f := &fakeGW{lease: netLease(swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 1, now))}
	f.lease["shard"], f.lease["shards"] = 0, 1
	cfg, _ := netProv(t, f, noItems(swarmTestKey("P"), now))
	if out := cfg.RunOnce(context.Background()); !out.Submitted || f.submitted["part_b64"] == nil {
		t.Errorf("whole run: %+v", out)
	}
}

// noItems is a result of key without item scores.
func noItems(key ed25519.PrivateKey, at time.Time) []byte {
	return swarmSign(key, map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": swarmCID(swarmModel), "model_name": "m",
		"benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{},
		"value_micro": int64(500_000), "n_items": int64(4), "hardware": "cpu-test", "created_at": benchnet.Stamp(at)})
}

func TestNetworkClaimTimes(t *testing.T) {
	job, err := sharepkg.VerifyBenchJob(swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 2, swarmDay), sharepkg.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	n := &netRun{key: swarmTestKey("P"), job: job, shard: 1}
	last := ""
	for _, c := range []struct {
		at   time.Duration
		sent bool // the gateway took it
		want string
	}{
		{0, false, "new"}, {time.Minute, true, "same"}, {2 * time.Minute, true, ""}, {55*time.Minute - time.Second, true, ""},
		{55 * time.Minute, true, "new"}, {56 * time.Minute, true, ""}, {5 * time.Hour, true, ""},
	} {
		now := swarmDay.Add(c.at)
		got := n.claim(now)
		switch {
		case (got == "") != (c.want == "") || (got != "" && (got == last) != (c.want == "same")):
			t.Fatalf("after %v: %q, want %q", c.at, got, c.want)
		case c.want == "new":
			rec, err := sharepkg.VerifyBenchClaim(unB64(t, got), sharepkg.Policy{})
			if err != nil || rec.ClaimedAt != now.Unix() || rec.ExpiresAt != now.Unix()+3600 {
				t.Fatalf("after %v: %+v (%v)", c.at, rec, err)
			}
		}
		if last = got; c.sent {
			n.unsent = ""
		}
	}
}

// TestNetworkJobAndGateways: gateways that are busy, older, or away for a moment.
func TestNetworkJobAndGateways(t *testing.T) {
	now := time.Now()
	job := swarmJob(swarmTestKey("S"), swarmModel, "gsm8k", 2, now.Add(-time.Hour))
	result := swarmResult(swarmTestKey("P"), "gsm8k", []int64{1, 0, 1}, 1, now)
	for name, c := range map[string]struct {
		codes   []int
		noParts bool
		claims  int
	}{
		"away, then busy":        {[]int{0, 503, 429}, false, 1},
		"doesn't know claims":    {[]int{400}, false, 0},
		"doesn't know the parts": {nil, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeGW{lease: netLease(job), beatCodes: c.codes, noParts: c.noParts}
			cfg, _ := netProv(t, f, result)
			out := cfg.RunOnce(context.Background())
			// A heartbeat can still be in the stand-in gateway when the run returns, so read its fields under its lock.
			f.mu.Lock()
			defer f.mu.Unlock()
			if !out.Submitted || out.Err != nil || f.released != 0 {
				t.Fatalf("%+v", out)
			}
			if len(f.netClaims) != c.claims || f.beats <= len(c.codes) || (f.submitted["part_b64"] == nil) != c.noParts || f.submitted["result_b64"] == nil {
				t.Errorf("%d claims after %d heartbeats, part %v", len(f.netClaims), f.beats, f.submitted["part_b64"] != nil)
			}
		})
	}
	// A lost lease stops the run at the first heartbeat.
	f := &fakeGW{lease: netLease(job), lostAfter: 1}
	cfg, _ := netProv(t, f, result)
	cfg.Heartbeat = time.Hour
	out := cfg.RunOnce(context.Background())
	f.mu.Lock()
	defer f.mu.Unlock()
	if out.Err == nil || !strings.Contains(out.Err.Error(), "lease lost") || f.submitted != nil {
		t.Errorf("lost lease: %+v", out)
	}
}

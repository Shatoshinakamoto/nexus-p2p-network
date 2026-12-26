package benchprov

// provider_test.go — tests for NBS-17 (provider.go) against a fake gateway: nothing is kept after a job (success,
// runner failure, lost lease), stale workspaces from a crash are swept, a shard that does not fit is released before
// anything runs, the runner gets no inherited secrets, links and hostile leases are refused, and http to a
// non-loopback gateway is refused.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const testCID = "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa"

type fakeGW struct {
	mu        sync.Mutex
	lease     map[string]any
	calls     []string
	submitted map[string]any
	released  int
	refused   int  // releases that said "do not offer this again"
	old       bool // a gateway from before the refused field: it answers 400 to it
	lostAfter int  // heartbeats before answering 409 (0 = never)
	beats     int
	beatCodes []int    // answers to the first heartbeats (0 = drop the connection); then 200
	netClaims []string // claim_b64 of the heartbeats that got 200 (netjob_test.go)
	onBeat    func()   // called for each heartbeat that gets 200
	noParts   bool     // a gateway from before part_b64: it answers 400 to it
	answers   []int    // answers to the first submits (0 = drop the connection); then 200
	submits   int
	claims    []map[string]any // claim bodies (NBS-16 tests read caps.slots)
	adverts   []map[string]any // posted adverts
}

func (f *fakeGW) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.URL.Path)
	var body map[string]any
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body)
	switch r.URL.Path {
	case "/v1/bench/adverts":
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"object":"bench.advert","live":false,"key_id":"kprov1"}`))
			return
		}
		f.adverts = append(f.adverts, body)
		w.Write([]byte(`{"object":"bench.advert","live":true}`))
	case "/v1/bench/claim":
		f.claims = append(f.claims, body)
		if f.lease == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(f.lease)
		f.lease = nil
	case "/v1/bench/leases/heartbeat":
		f.beats++
		if f.lostAfter > 0 && f.beats >= f.lostAfter {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if f.beats <= len(f.beatCodes) {
			if code := f.beatCodes[f.beats-1]; code != 0 {
				w.WriteHeader(code)
				return
			}
			panic(http.ErrAbortHandler)
		}
		if rec, has := body["claim_b64"].(string); has {
			f.netClaims = append(f.netClaims, rec)
		}
		if f.onBeat != nil {
			f.onBeat()
		}
		w.Write([]byte(`{}`))
	case "/v1/bench/leases/release":
		if _, has := body["refused"]; has {
			if f.old {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.refused++
		}
		f.released++
		w.Write([]byte(`{}`))
	case "/v1/bench/leases/submit":
		if f.submits++; f.submits <= len(f.answers) {
			if code := f.answers[f.submits-1]; code != 0 {
				w.WriteHeader(code)
				return
			}
			panic(http.ErrAbortHandler)
		}
		if body["part_b64"] != nil && f.noParts {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.submitted = body
		w.Write([]byte(`{}`))
	}
}

func lease(disk, ram int64) map[string]any {
	return map[string]any{"job": "bj_" + strings.Repeat("ab", 16), "shard": 0, "shards": 1, "model_cid": testCID,
		"suite": "gsm8k", "tier": "quick", "lease_token": strings.Repeat("c", 64), "lease_s": 600,
		"needs": map[string]any{"disk_mb": disk, "ram_mb": ram, "modality": "text"}}
}

func script(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell runner scripts are POSIX-only")
	}
	p := filepath.Join(t.TempDir(), "runner.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func newCfg(t *testing.T, gw string, runner string) (*Config, string) {
	scratch := t.TempDir()
	c := &Config{Gateway: gw, APIKey: "sk-provider-secret", ScratchRoot: scratch, FloorMB: 1000, RAMMB: 8000,
		Modalities: []string{"text"}, Runner: []string{"/bin/sh", runner}, RunTimeout: time.Minute,
		Heartbeat: time.Second, Upload: true,
		FreeDisk: func(string) int64 { return 50_000 * mib }}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	c.Heartbeat = 50 * time.Millisecond // faster than Check allows, so the lost-lease test is quick
	return c, scratch
}

func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestRunOnceSubmitsAndKeepsNothing(t *testing.T) {
	f := &fakeGW{lease: lease(2000, 4000)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	// The runner sees its job in the environment, must not see the provider's key, and writes result.json.
	r := script(t, `test -z "${P2P_BENCH_KEY:-}"
env | grep -q sk-provider-secret && exit 9
test "$NEXUS_BENCH_SUITE" = gsm8k
test "$(pwd)" = "$NEXUS_BENCH_WORKSPACE"
for d in "$HOME" "$TMPDIR" "$TEMP" "$TMP" "$USERPROFILE" "$APPDATA" "$LOCALAPPDATA"; do test "$d" = "$NEXUS_BENCH_WORKSPACE"; done
printf '{"suite":"%s","cid":"%s"}' "$NEXUS_BENCH_SUITE" "$NEXUS_BENCH_MODEL_CID" > result.json
dd if=/dev/zero of=model.gguf bs=1024 count=64 2>/dev/null`)
	c, scratch := newCfg(t, srv.URL, r)
	t.Setenv("P2P_BENCH_KEY", "sk-provider-secret")
	out := c.RunOnce(context.Background())
	if !out.Submitted || out.Err != nil {
		t.Fatalf("outcome: %+v", out)
	}
	want := `{"suite":"gsm8k","cid":"` + testCID + `"}`
	sum := sha256.Sum256([]byte(want))
	if f.submitted["result_sha256"] != hex.EncodeToString(sum[:]) || f.submitted["result_b64"] != base64.StdEncoding.EncodeToString([]byte(want)) {
		t.Fatalf("submitted: %v", f.submitted)
	}
	if l := leftovers(t, scratch); len(l) != 0 {
		t.Fatalf("workspace kept after the job: %v", l) // owner rule: keep nothing
	}
	if o := c.RunOnce(context.Background()); !o.Idle {
		t.Fatalf("second run: %+v", o)
	}
}

// A gateway that says no: the message names the reason where the person can change it, with and without an advert key.
func TestRefusalsSayWhatIsWrong(t *testing.T) {
	code := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
	defer srv.Close()
	c, _ := newCfg(t, srv.URL, "/bin/true")
	_, key, _ := ed25519.GenerateKey(nil)
	for _, k := range []ed25519.PrivateKey{nil, key} {
		c.AdvertKey = k
		for status, words := range map[int]string{401: "does not know this API key", 403: "may not take part", 404: "no benchmark queue", 503: "(HTTP 503)"} {
			code = status
			if out := c.RunOnce(context.Background()); out.Err == nil || !strings.Contains(out.Err.Error(), words) {
				t.Errorf("HTTP %d with advert key %t: %v", status, k != nil, out.Err)
			}
		}
	}
}

func TestShardThatDoesNotFitIsReleasedBeforeRunning(t *testing.T) {
	f := &fakeGW{lease: lease(900_000, 4000)} // needs more disk than the host has above its floor
	srv := httptest.NewServer(f)
	defer srv.Close()
	marker := filepath.Join(t.TempDir(), "ran")
	c, scratch := newCfg(t, srv.URL, script(t, "touch "+marker))
	out := c.RunOnce(context.Background())
	if out.Err == nil || f.released != 1 {
		t.Fatalf("outcome %+v released %d", out, f.released)
	}
	if _, err := os.Stat(marker); err == nil || len(leftovers(t, scratch)) != 0 {
		t.Fatal("the runner ran or a workspace was made for a shard that does not fit")
	}
}

func TestRunnerFailureAndLostLeaseKeepNothing(t *testing.T) {
	f := &fakeGW{lease: lease(1, 1)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, scratch := newCfg(t, srv.URL, script(t, "echo partial > partial.txt; exit 3"))
	if out := c.RunOnce(context.Background()); out.Err == nil || f.released != 1 || len(leftovers(t, scratch)) != 0 {
		t.Fatalf("failure: %+v released %d left %v", out, f.released, leftovers(t, scratch))
	}
	// Lost lease: the runner is stopped at once and nothing is submitted.
	f2 := &fakeGW{lease: lease(1, 1), lostAfter: 2}
	srv2 := httptest.NewServer(f2)
	defer srv2.Close()
	c2, scratch2 := newCfg(t, srv2.URL, script(t, "sleep 30; echo '{}' > result.json"))
	start := time.Now()
	out := c2.RunOnce(context.Background())
	if out.Err == nil || out.Submitted || f2.submitted != nil || time.Since(start) > 15*time.Second {
		t.Fatalf("lost lease: %+v after %v", out, time.Since(start))
	}
	if l := leftovers(t, scratch2); len(l) != 0 {
		t.Fatalf("workspace kept after a lost lease: %v", l)
	}
}

// A finished run is not thrown away because of a short failure, and a shard whose result can't be handed in goes back to
// the queue at once. A refused record would be refused again, so the provider asks not to get that job any more.
func TestSubmitTriesAgainAndGivesTheShardBack(t *testing.T) {
	for name, c := range map[string]struct {
		answers                    []int
		submits, released, refused int
		ok                         bool
	}{
		"network failure, then busy": {[]int{0, 503, 429}, 4, 0, 0, true},
		"record refused":             {[]int{400}, 1, 1, 1, false},
		"key withdrawn":              {[]int{403}, 1, 1, 1, false},
		"lease closed":               {[]int{409}, 1, 0, 0, false},
		"arrived, answer lost":       {[]int{0, 409}, 2, 0, 0, false},
		"gateway stays down":         {[]int{503, 0, 503, 502, 503}, submitTries, 1, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeGW{lease: lease(1, 1), answers: c.answers}
			srv := httptest.NewServer(f)
			defer srv.Close()
			cfg, scratch := newCfg(t, srv.URL, script(t, "echo '{}' > result.json"))
			cfg.submitPause = time.Millisecond
			out := cfg.RunOnce(context.Background())
			if out.Submitted != c.ok || (out.Err == nil) != c.ok || (f.submitted != nil) != c.ok {
				t.Fatalf("outcome %+v", out)
			}
			if f.submits != c.submits || f.released != c.released || f.refused != c.refused {
				t.Fatalf("submits %d, released %d, refused %d", f.submits, f.released, f.refused)
			}
			if l := leftovers(t, scratch); len(l) != 0 {
				t.Fatalf("workspace kept: %v", l)
			}
		})
	}
	// A stop of the program ends the waiting; the shard still goes back.
	f := &fakeGW{lease: lease(1, 1), answers: []int{503}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg, _ := newCfg(t, srv.URL, script(t, "echo '{}' > result.json"))
	cfg.submitPause = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if out := cfg.RunOnce(ctx); out.Err == nil || f.released != 1 {
		t.Fatalf("stopped while waiting: %+v, released %d", out, f.released)
	}
}

func TestResultLinkAndHostileLeaseRefused(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret.json")
	os.WriteFile(secret, []byte(`{"key":"x"}`), 0o600)
	f := &fakeGW{lease: lease(1, 1)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, _ := newCfg(t, srv.URL, script(t, "ln -s "+secret+" result.json"))
	if out := c.RunOnce(context.Background()); out.Err == nil || f.submitted != nil {
		t.Fatalf("a linked result.json was submitted: %+v", out) // CWE-59
	}
	for name, mod := range map[string]func(map[string]any){
		"traversal job": func(l map[string]any) { l["job"] = "../../etc" },
		"bad cid":       func(l map[string]any) { l["model_cid"] = "x;rm -rf /" },
		"bad suite":     func(l map[string]any) { l["suite"] = "a b" },
		"shard range":   func(l map[string]any) { l["shard"] = 3 },
		"bad token":     func(l map[string]any) { l["lease_token"] = "zz" },
		"item shard":    func(l map[string]any) { l["item_shard"] = 2; l["item_shards"] = 2 },
		"item shards":   func(l map[string]any) { l["item_shard"] = 0; l["item_shards"] = 999 },
	} {
		l := lease(1, 1)
		mod(l)
		f := &fakeGW{lease: l}
		srv := httptest.NewServer(f)
		c, scratch := newCfg(t, srv.URL, script(t, "echo '{}' > result.json"))
		if out := c.RunOnce(context.Background()); out.Err == nil || out.Submitted || len(leftovers(t, scratch)) != 0 {
			t.Fatalf("%s accepted: %+v", name, out)
		}
		srv.Close()
	}
}

func TestSweepAndConfigChecks(t *testing.T) {
	scratch := t.TempDir()
	os.Mkdir(filepath.Join(scratch, workspacePrefix+"0123456789abcdef"), 0o700)
	os.Mkdir(filepath.Join(scratch, "operator-data"), 0o700)
	target := t.TempDir()
	os.Symlink(target, filepath.Join(scratch, workspacePrefix+"fedcba9876543210"))
	c := &Config{ScratchRoot: scratch}
	if n := c.SweepStale(); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if _, err := os.Stat(filepath.Join(scratch, "operator-data")); err != nil {
		t.Fatal("an operator folder was removed")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("a link target was removed")
	}
	runnerExe := filepath.Join(scratch, "true-runner")
	base := Config{Gateway: "https://gw.example", APIKey: "k", ScratchRoot: scratch, Modalities: []string{"text"},
		Runner: []string{runnerExe}, RunTimeout: time.Hour, Heartbeat: time.Minute}
	if err := base.Check(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"http remote":   func(c *Config) { c.Gateway = "http://gw.example" },
		"userinfo":      func(c *Config) { c.Gateway = "https://u:p@gw.example" },
		"relative":      func(c *Config) { c.ScratchRoot = "scratch" },
		"runner rel":    func(c *Config) { c.Runner = []string{"python3"} },
		"no modality":   func(c *Config) { c.Modalities = nil },
		"bad modality":  func(c *Config) { c.Modalities = []string{"smell"} },
		"pass reserved": func(c *Config) { c.PassEnv = []string{"NEXUS_BENCH_JOB"} },
		"key newline":   func(c *Config) { c.APIKey = "k\n" },
	} {
		c := base
		mod(&c)
		if c.Check() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	loop := base
	loop.Gateway = "http://127.0.0.1:8080"
	if err := loop.Check(); err != nil {
		t.Fatalf("loopback http refused: %v", err)
	}
}

// NBS-18: a verification re-run lease names the item slice it checks (not its own shard number) and asks for the
// record itself; the provider runs that slice and uploads even when --upload is off.
func TestVerifyLeaseRunsItemSliceAndUploads(t *testing.T) {
	l := lease(1, 1)
	l["shard"], l["shards"], l["item_shard"], l["item_shards"], l["upload_required"] = 3, 4, 1, 3, true
	f := &fakeGW{lease: l}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, _ := newCfg(t, srv.URL, script(t, `test "$NEXUS_BENCH_SHARD" = 1
test "$NEXUS_BENCH_SHARDS" = 3
echo '{}' > result.json`))
	c.Upload = false
	if out := c.RunOnce(context.Background()); !out.Submitted || out.Err != nil {
		t.Fatalf("outcome: %+v", out)
	}
	if f.submitted["result_b64"] == nil || f.submitted["shard"] != float64(3) {
		t.Fatalf("required upload missing or wrong shard: %v", f.submitted)
	}
}

// A redirect would carry the API key along, to the same host even from https to http (CWE-319), so none is followed.
func TestNoRedirectIsFollowed(t *testing.T) {
	var second int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL+"/v1/bench/claim", http.StatusTemporaryRedirect))
	defer srv.Close()
	c, _ := newCfg(t, srv.URL, "/nowhere")
	if out := c.RunOnce(context.Background()); out.Err == nil || out.Idle || second != 0 {
		t.Fatalf("%+v, %d request(s) went to the other address", out, second)
	}
}

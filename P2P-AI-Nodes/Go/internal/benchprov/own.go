package benchprov

// own.go — NBS-46 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.9; owner ask 2026-12-22):
// opt-in scoring of the owner's OWN model on their own hardware. When the node has been idle for a while, the owner's
// runner scores one suite; the signed result goes into the bundle file the node sends to its gateway
// (sharepkg/hostbundle.go, node config `bench_host_cards`). Command: `p2pbench own`.
//
// Inputs / trust boundaries: the node's loopback /status (read only, bounded), the owner's runner and its result.json
// (checked like a stranger's), the owner's model file and records folder. Output: the bundle file. No network beyond
// loopback.
//
// Security and safety:
//   - Never in the way: it starts only when the node has had no job and little CPU use for IdleFor, and stops the
//     runner within StatusEvery when a job arrives. Any doubt about the node's state means "not idle" (CWE-636).
//   - A score is only used when the record is signed by the owner's key and names this model file (by its own hash),
//     this suite and a fresh time (CWE-345, CWE-347, NIST SI-7). If the file changes during a run, the result is dropped.
//   - The runner starts without a shell, with a minimal environment, in a workspace that is always deleted (CWE-78,
//     CWE-526, CWE-459). Records and bundle are replaced in one step, owner-only (CWE-367, CWE-732).
//   - Failures back off from 1 hour to 1 day, so a broken setup doesn't burn power all day (CWE-400).
//   - It does no GPU work itself. If the owner's model server uses the GPU that draws the screen, scoring uses it too:
//     the owner decides that by turning this on (docs/commands/p2pbench.md).
//
// Dependencies: Go standard library, sharepkg (records), sharestore (file CID).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/diskfree"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

var (
	ownPeerRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	ownTagRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)
)

// ownMaxAge is how long the newest result may stay in the bundle: gateways refuse older ones.
const ownMaxAge = 30 * 24 * time.Hour

// Own is the setting of one model. All paths must be absolute.
type Own struct {
	Model      string   // tag as the node serves it
	ModelFile  string   // the weights file behind the tag
	Suites     []string // benchmarks to score, 1 to 8
	Tier       string
	Key        ed25519.PrivateKey // the key the runner signs results with
	NodeStatus string             // http://127.0.0.1:port of the node (its status_listen)
	Runner     []string
	PassEnv    []string
	RunnerOut  bool // also log what the runner prints (Config.RunnerOutput)
	Scratch    string
	FloorMB    int64
	RunTimeout time.Duration
	Records    string        // folder with the newest record per suite
	Out        string        // bundle file
	Every      time.Duration // score again after this time (1 hour to 30 days)
	Valid      time.Duration // life of the card
	IdleFor    time.Duration // how long the node must have been idle
	MaxCPUPct  float64       // CPU use below this counts as idle
	Log        func(string, ...any)
	FreeDisk   func(string) int64 // injectable for tests

	StatusEvery time.Duration // between looks at the node; 0 = 3 s
	quietSince  time.Time
	seenDone    int64 // ownNode.done at the last look
	fileSize    int64
	fileMod     time.Time
	fileCID     string
	fails       map[string]int
	retryAt     map[string]time.Time
	written     string // what the last written bundle was made from
	writtenAt   time.Time
}

// Check validates the settings (fail closed, NIST CM-6).
func (o *Own) Check() error {
	u, err := url.Parse(o.NodeStatus)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("node status must be http://127.0.0.1:port")
	}
	// SECURITY: loopback only; the answer decides when this program runs and which node id it signs for (CWE-918).
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return errors.New("node status must be a loopback address")
	}
	if !ownTagRe.MatchString(o.Model) {
		return errors.New("bad model tag")
	}
	for _, p := range []string{o.ModelFile, o.Scratch, o.Records, o.Out} {
		if !filepath.IsAbs(p) {
			return errors.New("model file, scratch, records and out must be absolute paths")
		}
	}
	for _, d := range []string{o.Scratch, o.Records} {
		if st, err := os.Lstat(d); err != nil || !st.IsDir() {
			return errors.New("scratch and records folders must exist (not links)")
		}
	}
	if st, err := os.Stat(o.ModelFile); err != nil || !st.Mode().IsRegular() {
		return errors.New("the model file must be a regular file")
	}
	if len(o.Runner) == 0 || !filepath.IsAbs(o.Runner[0]) {
		return errors.New("runner must be an absolute program path")
	}
	if len(o.Suites) < 1 || len(o.Suites) > sharepkg.MaxHostBundleResults {
		return errors.New("name 1 to 8 suites")
	}
	seen := map[string]bool{}
	for _, s := range o.Suites {
		if _, known := sharepkg.BenchKnown(s); !known || !suiteRe.MatchString(s) || seen[s] {
			return fmt.Errorf("unknown or repeated suite %q", s)
		}
		seen[s] = true
	}
	if !tiers[o.Tier] {
		return errors.New("tier must be quick, standard or full")
	}
	if err := checkPassEnv(o.PassEnv); err != nil {
		return err
	}
	if len(o.Key) != ed25519.PrivateKeySize {
		return errors.New("a benchmark key is needed")
	}
	if o.Every < time.Hour || o.Every > ownMaxAge || o.Valid < time.Hour || o.Valid > ownMaxAge {
		return errors.New("every and the card's life must be 1 hour to 30 days")
	}
	if o.RunTimeout < time.Minute || o.IdleFor < 0 || o.FloorMB < 0 || o.MaxCPUPct <= 0 || o.MaxCPUPct > 100 {
		return errors.New("run timeout >= 1 minute; idle time and floor >= 0; CPU limit above 0, at most 100")
	}
	return nil
}

func (o *Own) logf(f string, a ...any) {
	if o.Log != nil {
		o.Log(f, a...)
	}
}

func (o *Own) statusEvery() time.Duration {
	if o.StatusEvery > 0 {
		return o.StatusEvery
	}
	return 3 * time.Second // a loopback request; a user's job should not compete with the scoring for long
}

// ownNode is what one look at the node says.
type ownNode struct {
	peer string
	jobs int
	cpu  float64
	done int64 // all job counters together: it grows when a short job came and went between two looks
}

// node reads the node's /status. Every missing or odd field is an error, which callers treat as "not idle".
func (o *Own) node(ctx context.Context) (ownNode, error) {
	var n ownNode
	bad := errors.New("the node's status can't be read")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(o.NodeStatus, "/")+"/status", nil)
	if err != nil {
		return n, bad
	}
	// SECURITY: no proxy and no redirect: the answer must come from this machine (CWE-918).
	hc := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return n, bad
	}
	defer resp.Body.Close()
	var b struct {
		Peer     string           `json:"peer_id"`
		Jobs     *int             `json:"active_jobs"`
		Counters map[string]int64 `json:"counters"`
		Readings struct {
			CPU *float64 `json:"cpu_util_pct"`
		} `json:"readings"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&b) != nil ||
		!ownPeerRe.MatchString(b.Peer) || b.Jobs == nil || b.Readings.CPU == nil {
		return n, bad
	}
	n = ownNode{peer: b.Peer, jobs: *b.Jobs, cpu: *b.Readings.CPU}
	for _, c := range b.Counters {
		n.done += c
	}
	return n, nil
}

// modelCID returns the CID of the model file. A big file is hashed again only when its size or time changed.
func (o *Own) modelCID(ctx context.Context) (string, error) {
	f, err := os.Open(o.ModelFile)
	if err != nil {
		return "", errors.New("the model file can't be read")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New("the model file can't be read")
	}
	if o.fileCID != "" && st.Size() == o.fileSize && st.ModTime().Equal(o.fileMod) {
		return o.fileCID, nil
	}
	cid, n, err := sharestore.FileCID(ctx, f)
	if err != nil {
		return "", err
	}
	if n != st.Size() {
		return "", errors.New("the model file changed while it was read")
	}
	o.fileCID, o.fileSize, o.fileMod = cid.String(), st.Size(), st.ModTime()
	return o.fileCID, nil
}

// setup names everything besides the model that a score depends on and that this program can see: the runner's bytes,
// its arguments, the passed settings and the tier. When it changes, the model is scored again.
//
// SECURITY: only a SHA-256 is stored; values of passed variables never reach a file or log (CWE-532).
func (o *Own) setup() (string, error) {
	f, err := os.Open(o.Runner[0])
	if err != nil {
		return "", errors.New("the runner can't be read")
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", errors.New("the runner can't be read")
	}
	list := append([]string{o.Tier}, o.Runner...)
	for _, n := range o.PassEnv {
		v, _ := os.LookupEnv(n)
		list = append(list, n, v)
	}
	b, err := json.Marshal(list) // JSON keeps the parts apart
	if err != nil {
		return "", err
	}
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ownRecord is the newest record of one suite on disk.
type ownRecord struct {
	raw   []byte
	at    time.Time
	setup string
}

func (o *Own) recordPath(suite string) string {
	tag := sha256.Sum256([]byte(o.Model)) // several models may share the folder; the tag is not a file name (CWE-22)
	return filepath.Join(o.Records, hex.EncodeToString(tag[:8])+"-"+suite+".json")
}

// record loads and re-checks the stored record of suite for model cid; nil when there is none that fits.
func (o *Own) record(suite, cid string) *ownRecord {
	raw, err := os.ReadFile(o.recordPath(suite))
	if err != nil || o.accept(raw, suite, cid) != nil {
		return nil
	}
	r, _ := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{})
	at, err := time.Parse(time.RFC3339, r.CreatedAt)
	if err != nil {
		return nil
	}
	s, _ := os.ReadFile(o.recordPath(suite) + ".setup")
	return &ownRecord{raw, at, string(s)}
}

// accept checks a result the runner made: size, signature, signer, model and suite.
func (o *Own) accept(raw []byte, suite, cid string) error {
	r, err := sharepkg.VerifyBenchResult(raw, sharepkg.Policy{})
	switch {
	case err != nil:
		return fmt.Errorf("the result was refused (%v)", err)
	case r.ProducerKey != hex.EncodeToString(o.Key.Public().(ed25519.PublicKey)):
		return errors.New("the result is signed with another key")
	case r.ModelCID != cid:
		return errors.New("the result is for another model")
	case r.Benchmark != suite:
		return errors.New("the result is for another benchmark")
	}
	return nil
}

// due returns the first suite that needs scoring now, or "".
func (o *Own) due(now time.Time, cid, setup string) string {
	for _, s := range o.Suites {
		if now.Before(o.retryAt[s]) {
			continue
		}
		if r := o.record(s, cid); r == nil || r.setup != setup || now.Sub(r.at) >= o.Every || r.at.After(now.Add(5*time.Minute)) {
			return s
		}
	}
	return ""
}

// OwnStep says what one Step did.
type OwnStep struct {
	Scored string // suite that was scored
	Wrote  bool   // the bundle file was replaced
	Wait   string // why nothing was scored: "" (nothing due), "busy", "settling", "stopped", or an error text
	Err    error
}

// Step does at most one thing: score one due suite when the node is idle, and keep the bundle file up to date.
func (o *Own) Step(ctx context.Context) (st OwnStep) {
	if o.fails == nil {
		o.fails, o.retryAt = map[string]int{}, map[string]time.Time{}
	}
	node, err := o.node(ctx)
	if err != nil {
		o.quietSince = time.Time{}
		st.Err = err
		return st
	}
	now := time.Now()
	served := node.done != o.seenDone && !o.quietSince.IsZero()
	o.seenDone = node.done
	if node.jobs > 0 || served || node.cpu >= o.MaxCPUPct {
		o.quietSince = time.Time{}
		st.Wait = "busy"
		return st
	}
	if o.quietSince.IsZero() {
		o.quietSince = now
	}
	if now.Sub(o.quietSince) < o.IdleFor {
		st.Wait = "settling"
		return st
	}
	cid, err := o.modelCID(ctx)
	if err != nil {
		st.Err = err
		return st
	}
	setup, err := o.setup()
	if err != nil {
		st.Err = err
		return st
	}
	if suite := o.due(now, cid, setup); suite != "" {
		stopped, err := o.score(ctx, suite, cid, setup)
		switch {
		case stopped:
			o.quietSince = time.Time{} // the node got work: wait for a quiet time again, no penalty
			st.Wait = "stopped"
			o.logf("own: stopped scoring, the node has work")
		case err != nil:
			o.fails[suite]++
			wait := min(time.Hour<<min(o.fails[suite]-1, 5), 24*time.Hour)
			o.retryAt[suite] = time.Now().Add(wait)
			st.Err = fmt.Errorf("%s: %w; next try in %v", suite, err, wait)
		default:
			delete(o.fails, suite)
			st.Scored = suite
		}
	}
	wrote, err := o.publish(cid, node.peer, time.Now())
	st.Wrote = wrote
	if err != nil && st.Err == nil {
		st.Err = err
	}
	return st
}

// score runs the owner's runner for one suite and stores the result. stopped is true when the node got work or this
// program is ending.
func (o *Own) score(ctx context.Context, suite, cid, setup string) (stopped bool, err error) {
	free := o.FreeDisk
	if free == nil {
		free = diskfree.Bytes
	}
	if free(o.Scratch)/mib < o.FloorMB {
		return false, errors.New("not enough free disk")
	}
	place, err := makeWorkspace(o.Scratch)
	if err != nil {
		return false, err
	}
	defer place.remove() // SECURITY: on every path (CWE-459)
	ws := place.dir
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return false, errors.New("random source failed")
	}
	o.logf("own: scoring %s with %s", o.Model, suite)
	run, stop := context.WithTimeout(ctx, o.RunTimeout)
	defer stop()
	busy, done, served := make(chan struct{}), make(chan struct{}), o.seenDone
	go func() { // give the machine back as soon as the node has a job, or can't be asked
		defer close(done)
		t := time.NewTicker(o.statusEvery())
		defer t.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-t.C:
				if n, err := o.node(run); run.Err() == nil && (err != nil || n.jobs > 0 || n.done != served) {
					close(busy)
					stop()
					return
				}
			}
		}
	}()
	c := &Config{Runner: o.Runner, PassEnv: o.PassEnv, RunnerOutput: o.RunnerOut, Log: o.Log}
	runErr := c.runRunner(run, ws, &Lease{Job: "bj_" + hex.EncodeToString(id), Shards: 1, ModelCID: cid, Suite: suite, Tier: o.Tier})
	stop()
	<-done
	select {
	case <-busy:
		return true, nil
	default:
	}
	if ctx.Err() != nil {
		return true, nil
	}
	if runErr != nil {
		return false, fmt.Errorf("runner failed (%v)", runErr)
	}
	_, _, raw, err := readResult(ws)
	if err != nil {
		return false, err
	}
	if err := o.accept(raw, suite, cid); err != nil {
		return false, err
	}
	// SECURITY: a model swapped during the run must not get the other one's score (CWE-367).
	if again, err := o.modelCID(ctx); err != nil || again != cid {
		return false, errors.New("the model file changed during the run")
	}
	if err := ReplaceFile(o.recordPath(suite), raw); err != nil {
		return false, errors.New("the record can't be stored")
	}
	if err := ReplaceFile(o.recordPath(suite)+".setup", []byte(setup)); err != nil {
		return false, errors.New("the record can't be stored")
	}
	return false, nil
}

// publish writes the bundle when its content would change or its card is past half its life. Without any usable
// record an old bundle is removed, so a changed model can't keep its predecessor's score.
func (o *Own) publish(cid, peer string, now time.Time) (bool, error) {
	var recs [][]byte
	sum := peer + "\n" + cid
	for _, s := range o.Suites {
		if r := o.record(s, cid); r != nil && now.Sub(r.at) < ownMaxAge {
			recs = append(recs, r.raw)
			sum += "\n" + sharepkg.CIDOf(r.raw)
		}
	}
	if len(recs) == 0 {
		if err := os.Remove(o.Out); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, errors.New("the old bundle can't be removed")
		}
		o.written = ""
		return false, nil
	}
	if sum == o.written && now.Sub(o.writtenAt) < o.Valid/2 {
		if _, err := os.Stat(o.Out); err == nil {
			return false, nil
		}
	}
	b, err := sharepkg.MakeHostBundle(recs, o.Model, peer, o.Key, now, o.Valid)
	if err != nil {
		return false, fmt.Errorf("the bundle was refused (%w)", err)
	}
	if err := ReplaceFile(o.Out, b); err != nil {
		return false, errors.New("the bundle can't be written")
	}
	o.written, o.writtenAt = sum, now
	return true, nil
}

// ReplaceFile writes data next to path and renames it over path.
//
// SECURITY: CreateTemp makes a new owner-only file (CWE-377, CWE-732), and the rename means a reader sees the old or
// the new content, never a part of one (CWE-367).
func ReplaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".p2pbench-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no effect after the rename
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// checkPassEnv allows plain variable names that don't collide with the ones p2pbench sets.
func checkPassEnv(names []string) error {
	for _, n := range names {
		if !passEnvRe.MatchString(n) || strings.HasPrefix(n, "NEXUS_BENCH_") {
			return fmt.Errorf("bad pass-env name %q", n)
		}
	}
	return nil
}

var passEnvRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

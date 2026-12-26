// =============================================================================
// File: internal/gateway/bench_swarm_relay.go
// Purpose: NBS-35, the gateway as an OPTIONAL relay between its benchmark queue and the peer network of benchmark
//
//	records (nexus-engine docs/features/benchmark-record-swarm.md, NBS-34). The gateway talks to a
//	nexus-runtime on the same machine that has `share_bench` on. With GATEWAY_BENCH_SWARM_URL=federation it works in
//	the same way with the records that the gateways of a federation share (bench_fed_queue.go), and the word "runtime"
//	below means the store in this process that holds them:
//	  export: the signed result records this gateway's queue stands by are handed to the runtime, which
//	          passes them from peer to peer, so they outlive this gateway;
//	  import: result records the runtime learned from peers are verified here and shown next to federated
//	          records (GET /v1/bench/federated, origin "swarm"), where minimum-score routing also reads them.
//	Nothing in the peer network depends on this gateway: it is one more reader and writer.
//
// Inputs / trust boundaries: the runtime's answers are UNTRUSTED (anyone on the peer network wrote those records);
//
//	the runtime URL and token file come from the operator.
//
// Outputs: HTTP calls to the loopback runtime; records in the memory-only store of bench_federation.go.
// Security controls (CWE-918, CWE-347, CWE-345, CWE-400, CWE-522, CWE-117; NIST SC-7, SI-7, SI-10):
//   - CWE-918 / NIST SC-7: the URL must be a literal loopback address, checked at start; redirects are refused and
//     no proxy is used, so the token and the records never leave the machine. With the store of a federation no request
//     leaves the process.
//   - CWE-347 / CWE-345 / NIST SI-7: every imported record must hash to the id it was listed under and pass
//     sharepkg.VerifyBenchResult (signature, canonical form, NEXUS_REQUIRE_PQ) before it is stored.
//   - CWE-400: bounded pages, record size, answer size, time per call; the store keeps its per-origin and total caps.
//   - CWE-522: the token is read from an owner-only file on every round and never logged; CWE-117: runtime text is
//     never logged, only fixed codes.
//   - Off by default (GATEWAY_BENCH_SWARM=off).
//
// Dependencies: standard library and the repository's own sharepkg verifier. No new third-party code.
// =============================================================================
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchSwarmOrigin    = "swarm" // origin label of imported records; member ids are "m-<12 hex>", so it can't clash
	benchSwarmBatch     = 8       // own records from before that are handed over again per round
	benchSwarmPages     = 5       // list pages read per round
	benchSwarmPageSize  = 200
	benchSwarmFetchMax  = 64 // records fetched per round
	benchSwarmSeenMax   = 50000
	benchSwarmListBytes = 1 << 20
	benchSwarmCallTime  = 20 * time.Second
	benchSwarmBasePath  = "/v1/nexus/swarm/bench"
)

// benchSwarmRelay is the relay's state. All fields after store are guarded by mu, unless they say otherwise.
type benchSwarmRelay struct {
	client *http.Client
	store  *benchnet.Store // the records that a federation shares (bench_fed_queue.go), or nil: a nexus-runtime has them

	mu     sync.Mutex
	cursor string          // last own record digest handed over (rotating)
	epoch  string          // list cursor of the runtime's store
	after  uint64          //
	seen   map[string]bool // record ids already fetched or refused, so a bad record is not fetched every round
	// job side (bench_swarm_jobs.go)
	jobEpoch                                        string
	jobAfter                                        uint64
	witnessed, jobsQueued, jobsSkipped, jobsRefused int
	jobsWaiting                                     int // accepted ones that are not in the queue yet
	jobsPaused                                      int // accepted ones in the queue that rest, because the hub took them away
	sent                                            int
	learned                                         int
	refused                                         int
	offered, taken, yielded                         int              // bench_swarm_offer.go: job records signed, runs taken over, shards given back
	claims                                          []*benchOwnClaim // of own providers, for the next round (bench_swarm_parts.go)
	lastOK                                          time.Time
	lastErr                                         string // fixed code, never runtime text

	// Used by the round alone, without mu.
	link      benchFedLink                         // bench_fed_queue.go
	offers    benchOffers                          // bench_swarm_offer.go
	witnesses benchnet.Kept[sharepkg.BenchWitness] // this gateway's own ones in the network (bench_swarm_jobs.go)
	waiting   map[string]*benchHeldJob             // job id -> an accepted job that is not in the queue yet (bench_swarm_jobs.go)
	arrived   int                                  // how many of them there were
	handed    map[string]bool                      // names of own runs that were handed over since the start (bench_swarm_parts.go)
}

// count adds one to a counter of the relay.
func (s *benchSwarmRelay) count(n *int) {
	s.mu.Lock()
	*n++
	s.mu.Unlock()
}

// newBenchSwarmRelay builds the relay with a client that cannot leave the machine, or with store when that is not nil.
//
// SECURITY: no proxy and no redirects (CWE-918): a redirect could carry the bearer token to another host.
func newBenchSwarmRelay(store *benchnet.Store) *benchSwarmRelay {
	var tr http.RoundTripper = &http.Transport{Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: benchSwarmCallTime}
	if store != nil {
		tr = store
	}
	return &benchSwarmRelay{store: store, link: benchFedLink{run: randHex(8)}, seen: map[string]bool{},
		waiting: map[string]*benchHeldJob{}, handed: map[string]bool{},
		client: &http.Client{Transport: tr, Timeout: benchSwarmCallTime,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (f FabricConfig) benchSwarmExport() bool {
	return f.BenchSwarm == "export" || f.BenchSwarm == "both"
}
func (f FabricConfig) benchSwarmImport() bool {
	return f.BenchSwarm == "import" || f.BenchSwarm == "both"
}

// validateBenchSwarm checks the NBS-35 settings at start and fails closed (CWE-20, CWE-918).
func (f FabricConfig) validateBenchSwarm() error {
	switch f.BenchSwarm {
	case "", "off":
		if err := f.validateBenchSwarmJobs(); err != nil { // refuses job settings without the relay
			return err
		}
		return f.validateBenchSwarmOffer()
	case "export", "import", "both":
	default:
		return errors.New("GATEWAY_BENCH_SWARM must be off, export, import or both")
	}
	if f.Bench != "on" {
		return errors.New("GATEWAY_BENCH_SWARM needs GATEWAY_BENCH=on")
	}
	if f.benchSwarmExport() && f.BenchResultsDir == "" {
		return errors.New("GATEWAY_BENCH_SWARM=export needs GATEWAY_BENCH_RESULTS_DIR (records are shared, not digests)")
	}
	if !f.benchSwarmFederated() {
		// SECURITY: literal loopback only, no credentials, path, query or fragment (CWE-918).
		if !loopbackURL(f.BenchSwarmURL) {
			return errors.New("GATEWAY_BENCH_SWARM_URL must be http(s)://127.0.0.1:<port> (a nexus-runtime on this machine) or federation")
		}
		if f.BenchSwarmTokenFile == "" {
			return errors.New("GATEWAY_BENCH_SWARM needs GATEWAY_BENCH_SWARM_TOKEN_FILE (the runtime's management token)")
		}
	}
	if f.BenchSwarmPollSec < 10 || f.BenchSwarmPollSec > 3600 {
		return errors.New("GATEWAY_BENCH_SWARM_POLL_SEC must be 10 to 3600")
	}
	if err := f.validateBenchSwarmJobs(); err != nil {
		return err
	}
	return f.validateBenchSwarmOffer()
}

// benchSwarmToken reads the runtime's management token from an operator-owned file.
//
// SECURITY: refuse symlinks and path replacement (CWE-59/CWE-367), check permissions on the opened file rather than
// a separate path lookup (CWE-732), bound the read even if the file grows, and accept only printable header-safe
// ASCII (CWE-113). Unix uses owner-only mode bits; Windows checks the file owner and every effective allow ACE.
func benchSwarmToken(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return "", errors.New("token_file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("token_file")
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || !os.SameFile(before, st) {
		return "", errors.New("token_file")
	}
	if err := checkBenchSwarmTokenPermissions(file, st); err != nil {
		return "", errors.New("token_file_mode")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(raw) > 4096 {
		return "", errors.New("token_file")
	}
	tok := strings.TrimSpace(string(raw))
	if len(tok) < 16 || len(tok) > 512 {
		return "", errors.New("token_file")
	}
	for _, c := range []byte(tok) {
		if c < 0x21 || c > 0x7e {
			return "", errors.New("token_file")
		}
	}
	return tok, nil
}

// call sends one request to the runtime and returns the status and at most max bytes of the body.
func (s *benchSwarmRelay) call(ctx context.Context, method, full, tok string, body []byte, max int64) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, benchSwarmCallTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, full, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New("request")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := s.client.Do(req)
	if err != nil {
		return 0, nil, errors.New("unreachable")
	}
	defer res.Body.Close()
	// SECURITY: one byte more than allowed is read so an over-long answer is refused, not cut (CWE-400).
	raw, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || int64(len(raw)) > max {
		return res.StatusCode, nil, errors.New("answer_too_long")
	}
	return res.StatusCode, raw, nil
}

// benchSwarmRound is one round of the relay. With the records of a federation it begins and ends with an exchange, so
// that it works with what the others know now, and they soon know what it did. It returns a fixed code on failure.
func (g *Gateway) benchSwarmRound(ctx context.Context, now time.Time) error {
	f := g.Cfg.Fabric
	if g.benchSwarm.store == nil {
		tok, err := benchSwarmToken(f.BenchSwarmTokenFile)
		if err != nil {
			return err
		}
		c, err := benchnet.New(f.BenchSwarmURL, tok)
		if err != nil {
			return errors.New("request") // can't happen: the address was checked at start
		}
		defer c.Close()
		return g.benchSwarmSteps(ctx, c, strings.TrimRight(f.BenchSwarmURL, "/")+benchSwarmBasePath, tok, now)
	}
	if err := g.benchFedSync(ctx); err != nil {
		if b := g.benchBook(); err.Error() == "not_trusted" && b.down() == nil {
			_ = g.benchSwarmReview(b, now) // the other gateways would never see what is run for them here
		}
		return err
	}
	if err := g.benchSwarmSteps(ctx, g.benchSwarm.store.Client(), benchnet.StoreAddr+benchSwarmBasePath, "", now); err != nil {
		return err
	}
	if g.benchQ != nil || len(g.benchSwarm.link.news(g.benchSwarm.store).Recs) == 0 {
		return nil
	}
	return g.benchFedSync(ctx)
}

// benchSwarmSteps does the steps that are turned on: export, import, jobs and offers. c reads and writes the records at
// base, which want the bearer token tok.
func (g *Gateway) benchSwarmSteps(ctx context.Context, c *benchnet.Client, base, tok string, now time.Time) error {
	f, fed := g.Cfg.Fabric, g.benchSwarm.store != nil
	export := func() error {
		if !f.benchSwarmExport() {
			return nil
		}
		return g.benchSwarmExportStep(ctx, base, tok, now)
	}
	// First, so that this gateway's records also reach a runtime that can't do the other steps. In a federation last: what
	// this round settled then goes out at its end, and the others needn't wait another round for it.
	if !fed {
		if err := export(); err != nil {
			return err
		}
	}
	if f.benchSwarmImport() {
		if err := g.benchSwarmPull(ctx, base, tok, now); err != nil {
			return err
		}
	}
	if f.benchSwarmReadsJobs() {
		if err := g.benchSwarmJobs(ctx, c, base, tok, now); err != nil {
			return err
		}
	}
	if f.benchSwarmFollows() {
		if err := g.benchSwarmOffer(ctx, c, now); err != nil {
			return err
		}
	}
	if fed {
		return export()
	}
	return nil
}

// benchSwarmPull reads new result record ids from the runtime, fetches the ones not seen yet and stores those that
// verify.
func (g *Gateway) benchSwarmPull(ctx context.Context, base, tok string, now time.Time) error {
	s := g.benchSwarm
	pol := sharepkg.PolicyFromEnv()
	fetched := 0
	for page := 0; page < benchSwarmPages && fetched < benchSwarmFetchMax; page++ {
		s.mu.Lock()
		q := url.Values{"kind": {"result"}, "limit": {strconv.Itoa(benchSwarmPageSize)}}
		if s.epoch != "" {
			q.Set("epoch", s.epoch)
			q.Set("after", strconv.FormatUint(s.after, 10))
		}
		s.mu.Unlock()
		code, raw, err := s.call(ctx, http.MethodGet, base+"/records?"+q.Encode(), tok, nil, benchSwarmListBytes)
		if err != nil {
			return err
		}
		switch code {
		case http.StatusOK:
		case http.StatusUnauthorized, http.StatusForbidden:
			return errors.New("token_refused")
		case http.StatusConflict:
			return errors.New("runtime_sharing_off")
		default:
			return errors.New("list_refused")
		}
		var ans struct {
			Epoch   string `json:"epoch"`
			Next    uint64 `json:"next"`
			Records []struct {
				CID   string `json:"cid"`
				Bytes int    `json:"bytes"`
			} `json:"records"`
		}
		// SECURITY: typed decoding of an untrusted answer; shape checked before use (CWE-20).
		if json.Unmarshal(raw, &ans) != nil || len(ans.Epoch) != 16 || len(ans.Records) > benchSwarmPageSize {
			return errors.New("list_invalid")
		}
		stop := false
		for _, r := range ans.Records {
			if !benchCIDRe.MatchString(r.CID) {
				return errors.New("list_invalid")
			}
			s.mu.Lock()
			known := s.seen[r.CID]
			s.mu.Unlock()
			if known {
				continue
			}
			if fetched >= benchSwarmFetchMax {
				stop = true // the rest of this page is read again next round: the cursor is not moved
				break
			}
			fetched++
			ok, err := g.benchSwarmFetch(ctx, base, tok, r.CID, r.Bytes, pol, now)
			if err != nil {
				return err
			}
			s.mu.Lock()
			if len(s.seen) >= benchSwarmSeenMax {
				s.seen = map[string]bool{} // bounded memory (CWE-400); old ids are simply looked at again
			}
			s.seen[r.CID] = true
			if ok {
				s.learned++
			} else {
				s.refused++
			}
			s.mu.Unlock()
		}
		if stop {
			return nil
		}
		s.mu.Lock()
		s.epoch, s.after = ans.Epoch, ans.Next
		s.mu.Unlock()
		if len(ans.Records) == 0 {
			return nil
		}
	}
	return nil
}

// benchSwarmFetch gets one record and stores it when it verifies. ok is false for a record this gateway refuses.
//
// SECURITY: the bytes must hash to the listed id (CWE-345) and pass the signature check (CWE-347) before storage. The label
// of who brought a record comes from the federation's hub, never from the record (CWE-807).
func (g *Gateway) benchSwarmFetch(ctx context.Context, base, tok, cid string, size int, pol sharepkg.Policy, now time.Time) (bool, error) {
	if size <= 0 || size > benchFedMaxRecord {
		return false, nil
	}
	from := benchSwarmOrigin
	if store := g.benchSwarm.store; store != nil {
		h := store.Get(cid)
		if h == nil || h.Origin.Label == "" {
			return h != nil, nil // of this gateway itself, so it is not news
		}
		from = h.Origin.Label
	}
	code, raw, err := g.benchSwarm.call(ctx, http.MethodGet, base+"/record?cid="+url.QueryEscape(cid), tok, nil, benchFedMaxRecord)
	if err != nil {
		if err.Error() == "answer_too_long" {
			return false, nil
		}
		return false, err
	}
	if code != http.StatusOK || sharepkg.CIDOf(raw) != cid {
		return false, nil // gone in the meantime, or not the listed bytes
	}
	sum, err := sharepkg.VerifyBenchResult(raw, pol)
	if err != nil {
		return false, nil
	}
	f := g.benchFed
	d := sha256Hex(raw)
	if b := g.benchBook(); b.down() == nil && b.resultsDir != "" {
		// A record of this gateway's own queue that came back from the peers: it is already here, with more context.
		if _, err := os.Stat(filepath.Join(b.resultsDir, d+".json")); err == nil { // d is 64 hex of our own making (CWE-22)
			return true, nil
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if old := f.learned[d]; old != nil {
		old.seen = now
		return true, nil
	}
	f.pruneLocked(from, len(raw))
	f.learned[d] = &fedBenchRecord{digest: d, from: from, seen: now, raw: raw, sum: sum}
	f.bytes += len(raw)
	return true, nil
}

// benchSwarmLoop runs the relay until the gateway stops.
func (g *Gateway) benchSwarmLoop() {
	every := time.Duration(g.Cfg.Fabric.BenchSwarmPollSec) * time.Second
	round := func() (code string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		now := time.Now()
		err := g.benchSwarmRound(ctx, now)
		s := g.benchSwarm
		s.mu.Lock()
		if err != nil {
			code = err.Error()
		} else {
			s.lastOK = now
		}
		changed := s.lastErr != code
		s.lastErr = code
		s.mu.Unlock()
		if changed && code != "" {
			// SECURITY: a fixed code only; runtime text and the token are never logged (CWE-117, CWE-532).
			log.Printf("bench swarm relay: %s (will try again)", code)
		}
		return code
	}
	for {
		wait := every
		if round() == "not_connected" { // at the start the link to the hub takes a moment
			wait = min(every, benchSyncRetry)
		}
		select {
		case <-g.stop:
			return
		case <-time.After(wait):
		}
	}
}

// benchSwarmStatus answers GET /v1/bench/swarm for a user or admin key (checked by handleBench).
func (g *Gateway) benchSwarmStatus(w http.ResponseWriter, r *http.Request) *apiErr {
	s := g.benchSwarm
	if s == nil {
		return newErr(404, "this gateway is not a relay for the benchmark peer network", "not_found")
	}
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	jobsMode := g.Cfg.Fabric.BenchSwarmJobs
	if jobsMode == "" {
		jobsMode = "off"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	via, records := "runtime", 0
	if s.store != nil {
		via, records = benchFedQueueURL, s.store.Len()
	}
	out := Map{"object": "bench.swarm_relay", "mode": g.Cfg.Fabric.BenchSwarm, "sent": s.sent, "learned": s.learned,
		"via": via, "records": records,
		"refused": s.refused, "last_error": s.lastErr, "last_ok_at": nil, "jobs": jobsMode,
		"witnessed": s.witnessed, "jobs_queued": s.jobsQueued, "jobs_waiting": s.jobsWaiting, "jobs_paused": s.jobsPaused,
		"jobs_skipped": s.jobsSkipped, "jobs_refused": s.jobsRefused,
		"offer_after_min": g.Cfg.Fabric.BenchSwarmOfferMin, "offered": s.offered, "taken": s.taken, "yielded": s.yielded}
	if !s.lastOK.IsZero() {
		out["last_ok_at"] = s.lastOK.UTC().Format(time.RFC3339)
	}
	return ok(w, out)
}

// benchSwarmStartLog is the one start line.
func benchSwarmStartLog(f FabricConfig) string {
	out := fmt.Sprintf("benchmark swarm relay on (GATEWAY_BENCH_SWARM=%s, every %d s)", f.BenchSwarm, f.BenchSwarmPollSec)
	if f.benchSwarmFederated() {
		out += "; with the queue that the federation shares"
	}
	if f.benchSwarmAccept() {
		out += "; jobs from there are run here too"
	}
	if f.benchSwarmOffers() {
		out += fmt.Sprintf("; jobs that wait %d min are offered to peers", f.BenchSwarmOfferMin)
	}
	return out
}

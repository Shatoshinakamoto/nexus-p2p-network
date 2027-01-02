package gateway

// bench_queue.go — NBS-15 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md, this repo's
// docs/roadmap/NETWORK-BENCHMARK-SCORING.md): the durable first-in-first-out queue of benchmark jobs that opt-in
// providers run. Opt-in: GATEWAY_BENCH=on (default off; every route answers 404 when off).
//
// What it does (owner asks 2026-12-21: a queue that persists until each job finishes, in the order models were posted;
// only peers with enough storage and memory may take a job):
//
//	submitter --POST /v1/bench/jobs {model_cid, suite, tier, shards, needs, request_id}--> job + signed receipt
//	submitter --GET  /v1/bench/jobs[/{id}]--> state, position (shards ahead), ETA
//	submitter --DELETE /v1/bench/jobs/{id}--> cancel
//	provider  --POST /v1/bench/claim {caps}--> the OLDEST queued shard the provider fits (or 204)
//	provider  --POST /v1/bench/leases/heartbeat|release|submit {job, shard, lease_token, ...}
//	anyone with a key --GET /v1/bench/queue--> counts only (no key ids)
//
// Order: each job gets an order time (the gateway's receipt time; for automatic jobs from the catalog, NBS-16 passes
// the model's catalog posting time to enqueueLocked) and a sequence number. Providers always get the first queued shard
// in (order time, sequence, shard index) order that fits them. A lease that expires or is released puts the shard back
// at its ORIGINAL position, because the position is the job's order key, not the time it was re-queued. Per-key caps
// refuse new jobs; they never move earlier ones.
//
// Durability: with GATEWAY_BENCH_QUEUE_FILE every change is one JSON line appended and fsynced before the answer
// (NIST AU-9), all of it or nothing (line_log.go). Each line names the SHA-256 of the line before it and is signed with
// the queue key (GATEWAY_BENCH_KEY_FILE, Ed25519), so a reorder, edit or removal inside the file fails the load (NIST
// AU-10). On start the file is replayed; a line that does not verify stops the queue with 503 on every route (fail
// closed, CWE-636) instead of starting empty and losing jobs. Leases restored from the file get a fresh lease period, so
// a gateway restart never costs a provider its shard. Without a file the queue lives in memory (tests, development).
//
// Trust boundaries and controls:
//   - Every route needs a user or admin key (auth); jobs are visible and cancellable only by their submitter or a full
//     admin (CWE-639). The public summary has counts only (CWE-200).
//   - Strict field allow-lists and ranges on every body (CWE-20); CIDs, suite ids and request ids match patterns.
//   - A key never gets a shard of its own job (a submitter cannot benchmark its own model, CWE-345).
//   - Lease tokens are 32 random bytes from crypto/rand (CWE-330), compared in constant time; the file keeps only
//     their SHA-256 (CWE-312).
//   - Caps: live jobs per key, leases per provider key, total live jobs, file size (CWE-400, CWE-770). When the file
//     is full new jobs are refused; queued jobs are never dropped.
//   - Logs name only key ids, job ids and counts (CWE-117, CWE-532).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/json, bufio).

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/api"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/filelock"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
)

const (
	benchRoutePrefix   = api.BenchRoutePrefix
	benchReceiptDomain = "NEXUS-BENCH-RECEIPT-v1\x00"
	benchLogDomain     = "NEXUS-BENCH-QUEUE-LOG-v1\x00"
	benchLineLimit     = 8 << 10   // one log line is far below 8 KiB
	benchMaxFileBytes  = 512 << 20 // refuse new jobs past 512 MiB of log (compaction is a later row)
	benchMaxLiveJobs   = 100_000
	benchMaxShards     = 256
	benchMaxSuiteItems = 10_000_000 // NBS-16: largest suite item count a submitter may state
	benchMaxProvLeases = 4
	benchDoneKept      = 10_000 // finished jobs kept in memory for views (all stay in the file)
	benchETASamples    = 50
	benchMaxMB         = 64 << 20        // 64 TiB in MiB: bound for disk/RAM/VRAM needs and caps
	benchMaxResult     = 1 << 20         // a signed result record (or small bundle) kept by the gateway: at most 1 MiB
	benchLockWait      = 5 * time.Second // for another program that has locked the queue file
)

var (
	// CIDv1 base32 (b...) or CIDv0 base58 (Qm...).
	benchCIDRe     = regexp.MustCompile(`^(b[a-z2-7]{20,120}|Qm[1-9A-HJ-NP-Za-km-z]{44})$`)
	benchSuiteRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	benchReqIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	benchJobIDRe   = regexp.MustCompile(`^bj_[0-9a-f]{32}$`)
	benchTokenRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	benchTiers     = map[string]bool{"quick": true, "standard": true, "full": true}
	benchModalites = map[string]bool{"text": true, "vision": true, "image": true, "video": true, "audio": true,
		"retrieval": true, "omni": true}
)

// benchNeeds is what a shard needs from a provider (MiB). The submitter states it; NBS-16 derives it from the model
// and pack sizes. A provider's claim states its free resources the same way.
type benchNeeds struct {
	DiskMB   int64  `json:"disk_mb"`
	RAMMB    int64  `json:"ram_mb"`
	VRAMMB   int64  `json:"vram_mb,omitempty"`
	Modality string `json:"modality"`
}

// benchShard is one unit of work. State: queued | leased | running | submitted.
type benchShard struct {
	State     string
	Provider  string // key id of the lease holder
	TokenHash string // SHA-256 hex of the lease token
	Expires   time.Time
	Leased    time.Time
	Attempts  int
	Result    string // SHA-256 hex of the result bundle
	Bytes     int64
	Node      string // NBS-16: Ed25519 public key (hex) from the holder's signed advert, bound at lease time

	// NBS-18 verification (bench_verify.go). Role "" is a primary shard; "verify" and "tiebreak" re-run primary
	// shard Of on another provider. Verdict is set on primaries: unsampled | pending | verified | disputed |
	// corrected | needs_attention | calibration_ok | calibration_failed. Use is the index of the shard whose record
	// stands for the primary (itself, or the agreeing re-run after a correction).
	Role    string
	Of      int
	Verdict string
	Use     int

	// How and when the submitted record was measured (learnTest in bench_verify.go). Memory only; "" when not known.
	test string
	done time.Time

	// NBS-16 random assignment (memory only; a restart simply draws again).
	offerTo    string          // key id the shard is offered to
	offerUntil time.Time       // the offer ends here; then the shard is drawn again without that key
	passed     map[string]bool // keys that let an offer for this shard lapse

	// Until then a peer runs this shard, or its run waits for a check, so own providers leave it alone
	// (bench_swarm_offer.go). Memory only.
	peerUntil time.Time
	// rival says that a peer ran the items of this primary shard too, as far as the last round of the relay knew. Memory
	// only.
	rival bool
}

// benchJob is one queued benchmark job. State: queued | running | submitted | cancelled.
type benchJob struct {
	ID, KeyID, ModelCID, Suite, Tier, RequestID string
	Needs                                       benchNeeds
	OrderAt                                     int64 // Unix milliseconds: receipt time or catalog posting time
	Seq                                         int64
	Receipt                                     string // hex Ed25519 signature over benchReceiptCanonical
	Cancelled                                   bool
	Shards                                      []*benchShard
	Primary                                     int             // NBS-18: number of primary shards (re-runs are appended)
	Verify                                      bool            // NBS-18: results of this job are verified
	Reference                                   string          // NBS-18: SHA-256 of the reference record of a calibration job
	refused                                     map[string]bool // NBS-41: provider keys that said they will never run it (memory only)
	netJob                                      string          // CID of the peer network's job whose runs count for it (memory only)
	paused                                      bool            // it came from the network, which no longer has it: nobody waits for it now (memory only)
}

// benchLogEntry is one line of the queue file. Sig covers benchLogDomain + the line marshalled with Sig empty.
type benchLogEntry struct {
	N       int64       `json:"n"`
	Prev    string      `json:"prev"`
	At      int64       `json:"at"`
	Op      string      `json:"op"` // submit | lease | release | expire | result | cancel
	Job     string      `json:"job"`
	Shard   int         `json:"shard,omitempty"`
	Key     string      `json:"key,omitempty"`
	Model   string      `json:"model,omitempty"`
	Suite   string      `json:"suite,omitempty"`
	Tier    string      `json:"tier,omitempty"`
	ReqID   string      `json:"request_id,omitempty"`
	Count   int         `json:"shards,omitempty"`
	Needs   *benchNeeds `json:"needs,omitempty"`
	OrderAt int64       `json:"order_at,omitempty"`
	Seq     int64       `json:"seq,omitempty"`
	Receipt string      `json:"receipt,omitempty"`
	Token   string      `json:"token_sha256,omitempty"`
	Result  string      `json:"result_sha256,omitempty"`
	Bytes   int64       `json:"result_bytes,omitempty"`
	Node    string      `json:"node,omitempty"` // NBS-16: the lease holder's advertised node key (hex)
	// NBS-18 fields: op "rerun" adds shard Shard re-running primary Of with Role; op "verdict" sets primary Shard's
	// Verdict (Use = the shard whose record stands), adds one strike to Strike and one verified shard to each Credit
	// key; op "reinstate" clears Key's strikes. Verify/Reference ride on "submit".
	Of        int      `json:"of,omitempty"`
	Role      string   `json:"role,omitempty"`
	Verdict   string   `json:"verdict,omitempty"`
	Use       int      `json:"use,omitempty"`
	Strike    string   `json:"strike,omitempty"`
	Credit    []string `json:"credit,omitempty"`
	Verify    bool     `json:"verify,omitempty"`
	Reference string   `json:"reference,omitempty"`
	// Snap carries the state of a compaction checkpoint (ops checkpoint, snap_job, snap_shard, snap_tally,
	// checkpoint_end; bench_compact.go).
	Snap *benchSnap `json:"snap,omitempty"`
	Sig  string     `json:"sig"`
}

// benchBook is this gateway's queue.
type benchBook struct {
	mu        sync.Mutex
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	gatewayID string
	jobs      map[string]*benchJob
	order     []*benchJob // live and finished jobs in (OrderAt, Seq) order
	seq       int64
	leaseFor  time.Duration
	perKey    int
	// NBS-16 auto-sharding: items per shard for Standard/Full jobs that state "items" but no "shards".
	shardItems int
	durations  []float64 // seconds of the last benchETASamples submitted shards
	seen       map[string]time.Time

	resultsDir string // GATEWAY_BENCH_RESULTS_DIR: content-addressed result records (<sha256>.json), or empty

	// NBS-16 scheduler (bench_sched.go).
	assign   string                      // random (default) | fifo
	adverts  string                      // optional (default) | required
	hosts    benchHostCache              // NBS-45: verified records for minimum-score routing (bench_hosts.go)
	provs    map[string]*benchProv       // provider key id -> last caps, last seen, signed advert
	hfModels map[string]*benchHFManifest // NBS-41: model CID -> checked manifest (bounded cache, bench_hf_store.go)
	randIntn func(n int) int             // crypto/rand by default; tests may pin it

	// NBS-18 (bench_verify.go): replayed from the log.
	verifyPermille int            // share of primary shards re-run by a second provider (0 = verification off)
	tolerance      int            // per-item agreement needed, in permille
	maxStrikes     int            // strikes that quarantine a provider key
	strikes        map[string]int // provider key -> strikes
	credits        map[string]int // provider key -> verified shards
	// onCredit / onStrike (bench_credits.go) book confirmed work into the contributor ledger and void it on a strike.
	// They run only for live verdicts, never on replay, so a restart books nothing twice. Nil when off.
	onCredit func(key string)
	onStrike func(key string)

	// Log compaction (bench_compact.go): logBase is the line number before the file's first line (0 for a file that
	// starts the chain); snapOpen/snapGot track a checkpoint being replayed.
	logBase  int64
	snapOpen bool
	snapGot  benchSnap
	// sh is the shared queue (bench_shared.go) when the gateway has Redis; nil keeps the queue local.
	sh      *SharedState
	snapEnd int64 // line number of the last checkpoint_end (0 = none): nothing to compact while n == snapEnd

	file     *os.File // nil: the queue lives in memory only. It stays set after close
	fileSize int64    // bytes in file; a write that fails is cut back to it (line_log.go)
	n        int64
	prev     string
	loadErr  error // why the queue is unusable; once the book is in use it is read with down()
	closed   bool  // the gateway has stopped: no entry is taken and no file is opened any more
	now      func() time.Time
	rename   func(from, to string) error // replacefile.Rename; a test can make it fail (bench_compact.go)
}

var benchBooks sync.Map // *Gateway -> *benchBook

// errBenchClosed refuses everything that would change the queue after the gateway has stopped.
var errBenchClosed = errors.New("the benchmark queue is closed: the gateway is stopping")

func (g *Gateway) benchOn() bool { return g.Cfg.Fabric.Bench == "on" }

func isBenchRoute(p string) bool { return api.IsBenchRoute(p) }

// benchBook returns this gateway's queue and loads it on first use.
func (g *Gateway) benchBook() *benchBook {
	if b, has := benchBooks.Load(g); has {
		return b.(*benchBook)
	}
	// SECURITY: one loader at a time. Two first requests used to load two books: both held the queue file open, only
	// one was kept, and the handle of the other was never closed (CWE-362, CWE-772).
	g.benchMu.Lock()
	defer g.benchMu.Unlock()
	if b, has := benchBooks.Load(g); has {
		return b.(*benchBook)
	}
	nb := newBenchBook(g.Cfg)
	g.attachBenchCredits(nb)
	g.attachBenchShared(nb) // NBS-15: one queue across replicas when GATEWAY_REDIS_URL is set
	select {
	case <-g.stop:
		_ = nb.close() // a request that outlived the stop must not leave the file open behind closeBenchBook
	default:
	}
	benchBooks.Store(g, nb)
	return nb
}

// closeBenchBook ends the queue when the gateway stops (Gateway.Close). A queue that was never used is not loaded. When a
// first request is reading the file just now, this waits for the end of the file, which no client can delay.
func (g *Gateway) closeBenchBook() error {
	g.benchMu.Lock()
	defer g.benchMu.Unlock()
	if b, has := benchBooks.Load(g); has {
		return b.(*benchBook).close()
	}
	return nil
}

// close takes no more entries and releases the queue file; a second call does nothing. Every line was synced when it
// was written, so nothing is lost here, also when the system reports an error for the handle. On Windows the file can be
// moved or deleted only after this.
//
// SECURITY: b.file stays set. Nil means "memory only", and an entry that came after the stop would then be accepted
// and lost (CWE-636). append looks at closed first.
func (b *benchBook) close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.file != nil {
		return b.file.Close()
	}
	return nil
}

// down says why the queue cannot be used: its file or key did not load, a write could not be undone, or the gateway
// has stopped. Nil means that it works. The caller must not hold b.mu.
func (b *benchBook) down() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errBenchClosed
	}
	return b.loadErr
}

// newBenchBook loads the key and replays the queue file. Problems land in loadErr (routes answer 503).
func newBenchBook(cfg Config) *benchBook {
	f := cfg.Fabric
	b := &benchBook{jobs: map[string]*benchJob{}, seen: map[string]time.Time{}, gatewayID: cfg.GatewayID,
		leaseFor: time.Duration(f.BenchLeaseSec) * time.Second, perKey: f.BenchMaxJobsPerKey, now: time.Now,
		prev: strings.Repeat("0", 64), resultsDir: f.BenchResultsDir, assign: f.BenchAssign, adverts: f.BenchAdverts,
		provs: map[string]*benchProv{}, randIntn: benchCryptoIntn, verifyPermille: f.BenchVerifyPermille,
		tolerance: f.BenchVerifyTolerance, maxStrikes: f.BenchMaxStrikes, strikes: map[string]int{},
		credits: map[string]int{}, shardItems: f.BenchShardItems, hfModels: map[string]*benchHFManifest{},
		rename: replacefile.Rename}
	if b.shardItems <= 0 {
		b.shardItems = 100
	}
	if b.tolerance <= 0 {
		b.tolerance = 950
	}
	if b.maxStrikes <= 0 {
		b.maxStrikes = 3
	}
	if b.assign == "" {
		b.assign = "random"
	}
	if b.adverts == "" {
		b.adverts = "optional"
	}
	if b.leaseFor <= 0 {
		b.leaseFor = 10 * time.Minute
	}
	if b.perKey <= 0 {
		b.perKey = 50
	}
	if f.BenchKeyFile != "" {
		priv, err := loadOrCreateSeedKey(f.BenchKeyFile, "GATEWAY_BENCH_KEY_FILE")
		if err != nil {
			b.loadErr = err
			log.Printf("bench: %v; benchmark queue routes answer 503", err)
			return b
		}
		b.priv = priv
	} else {
		// Development only: receipts from an ephemeral key verify only while this process runs.
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			b.loadErr = errors.New("random source failed")
			return b
		}
		b.priv = priv
	}
	b.pub = b.priv.Public().(ed25519.PublicKey)
	if b.resultsDir != "" {
		// SECURITY: owner-only folder for uploaded records (CWE-732); a link is refused (CWE-59).
		if st, err := os.Lstat(b.resultsDir); err == nil && !st.IsDir() {
			b.loadErr = errors.New("GATEWAY_BENCH_RESULTS_DIR is not a folder")
			return b
		}
		if err := os.MkdirAll(b.resultsDir, 0o700); err != nil {
			b.loadErr = errors.New("cannot create GATEWAY_BENCH_RESULTS_DIR")
			return b
		}
	}
	if f.BenchQueueFile != "" {
		if err := b.openFile(f.BenchQueueFile); err != nil {
			b.loadErr = err
			log.Printf("bench: GATEWAY_BENCH_QUEUE_FILE not loaded (%v); benchmark queue routes answer 503", err)
		}
	}
	return b
}

// benchReceiptCanonical is the exact byte string a submission receipt signs.
func benchReceiptCanonical(gatewayID string, j *benchJob) []byte {
	return []byte(fmt.Sprintf("%sgateway=%s\njob=%s\nkey=%s\nmodel=%s\nsuite=%s\ntier=%s\nshards=%d\norder_at=%d\nseq=%d\n",
		benchReceiptDomain, gatewayID, j.ID, j.KeyID, j.ModelCID, j.Suite, j.Tier, j.Primary, j.OrderAt, j.Seq))
}

// VerifyBenchReceipt checks a submission receipt with the gateway's queue public key (exported for clients/tests).
func VerifyBenchReceipt(pub ed25519.PublicKey, gatewayID, jobID, keyID, model, suite, tier string, shards int,
	orderAt, seq int64, sigHex string) bool {
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	j := &benchJob{ID: jobID, KeyID: keyID, ModelCID: model, Suite: suite, Tier: tier, OrderAt: orderAt, Seq: seq,
		Shards: make([]*benchShard, shards), Primary: shards}
	return ed25519.Verify(pub, benchReceiptCanonical(gatewayID, j), sig)
}

// benchJobID delegates to internal/api.BenchJobID (PRC-F-28c).
func benchJobID(keyID, model, suite, tier, reqID string) string {
	return api.BenchJobID(keyID, model, suite, tier, reqID)
}

// ---- the log ----

func (b *benchBook) signEntry(e *benchLogEntry) ([]byte, error) {
	e.Sig = ""
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	e.Sig = hex.EncodeToString(ed25519.Sign(b.priv, append([]byte(benchLogDomain), raw...)))
	return json.Marshal(e)
}

// openFile replays an existing file (verifying the chain and every signature) and keeps it open for appends.
func (b *benchBook) openFile(path string) error {
	if st, err := os.Lstat(path); err == nil && (st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular()) {
		return errors.New("must be a regular file, not a link") // SECURITY: CWE-59
	}
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600) // SECURITY: owner-only (CWE-732)
	if err != nil {
		return errors.New("cannot open the file")
	}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 4096), benchLineLimit)
	for sc.Scan() {
		if err := b.replay(sc.Bytes()); err != nil {
			fh.Close()
			return fmt.Errorf("line %d: %v", b.n+1, err)
		}
	}
	if sc.Err() != nil {
		fh.Close()
		return errors.New("unreadable (a line is too long or the file is damaged)")
	}
	if b.snapOpen {
		fh.Close()
		return errors.New("the compaction checkpoint is incomplete (checkpoint_end missing)") // SECURITY: CWE-636
	}
	size, err := endLines(fh)
	if err != nil {
		fh.Close()
		return errors.New("cannot write to the file")
	}
	b.file, b.fileSize = fh, size
	// Restored leases get a fresh period: the gateway's downtime is not the provider's fault.
	now := b.now()
	for _, j := range b.jobs {
		for _, s := range j.Shards {
			if s.State == "leased" || s.State == "running" {
				s.Expires = now.Add(b.leaseFor)
			}
		}
	}
	log.Printf("bench: replayed %d queue line(s), %d job(s)", b.n, len(b.jobs))
	return nil
}

// replay applies one verified line. Every value is re-checked like request input (CWE-20, CWE-502).
func (b *benchBook) replay(line []byte) error {
	var e benchLogEntry
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil {
		return errors.New("not a queue line")
	}
	sig, err := hex.DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("bad signature")
	}
	if b.n == 0 && b.logBase == 0 && e.Op == "checkpoint" {
		// A compacted file starts with a checkpoint that continues the chain of the archived file (bench_compact.go).
		// The signature below binds N and Prev, so they are taken from the line itself.
		if e.N < 2 || !benchTokenRe.MatchString(e.Prev) {
			return errors.New("bad checkpoint entry")
		}
		b.n, b.prev, b.logBase = e.N-1, e.Prev, e.N-1
	}
	if e.N != b.n+1 || e.Prev != b.prev {
		return errors.New("chain broken (a line was removed, moved or edited)") // SECURITY: NIST AU-10
	}
	body := e
	body.Sig = ""
	raw, _ := json.Marshal(&body)
	if !ed25519.Verify(b.pub, append([]byte(benchLogDomain), raw...), sig) {
		return errors.New("signature does not verify with this gateway's queue key")
	}
	if err := b.apply(&e); err != nil {
		return err
	}
	h := sha256.Sum256(line)
	b.n, b.prev = e.N, hex.EncodeToString(h[:])
	return nil
}

// writeLine adds one signed line (without its newline) to the queue file, on the disk before it returns.
// Caller holds b.mu.
//
// Security: all or nothing (NIST AU-9, line_log.go). When half a line could not be removed again, or another program
// has written to the file, the queue stops with 503 on every route instead of writing lines that the next start would
// refuse (CWE-636).
func (b *benchBook) writeLine(line []byte) error {
	buf := append(append(make([]byte, 0, len(line)+1), line...), '\n')
	unlock, ok := filelock.Lock(b.file, benchLockWait)
	defer unlock()
	if !ok {
		return errors.New("another program has locked the queue file")
	}
	if err := appendLine(b.file, b.fileSize, buf); err != nil {
		if errors.Is(err, errTornLine) {
			b.loadErr = err
			log.Printf("bench: queue stopped (%v): see that GATEWAY_BENCH_QUEUE_FILE ends with a complete line and that no other gateway uses it, then restart this one", err)
		}
		return err
	}
	b.fileSize += int64(len(buf))
	return nil
}

// append signs, writes and fsyncs one entry, then applies it. Without a file it only applies.
// Caller holds b.mu.
func (b *benchBook) append(e *benchLogEntry) error {
	if b.closed {
		return errBenchClosed // SECURITY: before the memory-only case, see close (CWE-636)
	}
	if b.loadErr != nil {
		return b.loadErr // the file is not usable any more; a request that was already running gets no further
	}
	e.At = b.now().UnixMilli()
	if b.sh != nil {
		// Shared queue: the line goes to Redis first (the shared chain), then memory, then the local copy.
		e.N, e.Prev = b.n+1, b.prev
		line, err := b.signEntry(e)
		if err != nil {
			return err
		}
		if err := b.sharedAppend(line, e.N); err != nil {
			return err
		}
		if err := b.apply(e); err != nil {
			return err
		}
		b.n, b.prev = e.N, sha256Hex(line)
		return b.mirror(line)
	}
	if b.file == nil {
		return b.apply(e)
	}
	e.N, e.Prev = b.n+1, b.prev
	line, err := b.signEntry(e)
	if err != nil {
		return err
	}
	if err := b.writeLine(line); err != nil {
		return err
	}
	if err := b.apply(e); err != nil {
		return err
	}
	b.n, b.prev = e.N, sha256Hex(line)
	return nil
}

// apply changes memory for one entry (new or replayed). Caller holds b.mu (or is loading).
func (b *benchBook) apply(e *benchLogEntry) error {
	at := time.UnixMilli(e.At)
	if done, err := b.applySnap(e); done || err != nil { // bench_compact.go
		return err
	}
	if e.Op == "submit" {
		if !benchJobIDRe.MatchString(e.Job) || b.jobs[e.Job] != nil || !benchCIDRe.MatchString(e.Model) ||
			!benchSuiteRe.MatchString(e.Suite) || !benchTiers[e.Tier] || e.Count < 1 || e.Count > benchMaxShards ||
			e.Needs == nil || !benchNeedsOK(*e.Needs) || e.Key == "" || len(e.Key) > 128 ||
			(e.ReqID != "" && !benchReqIDRe.MatchString(e.ReqID)) || e.Seq <= b.seq {
			return errors.New("bad submit entry")
		}
		if e.Reference != "" && !benchTokenRe.MatchString(e.Reference) {
			return errors.New("bad submit entry")
		}
		j := &benchJob{ID: e.Job, KeyID: e.Key, ModelCID: e.Model, Suite: e.Suite, Tier: e.Tier, RequestID: e.ReqID,
			Needs: *e.Needs, OrderAt: e.OrderAt, Seq: e.Seq, Receipt: e.Receipt, Primary: e.Count, Verify: e.Verify,
			Reference: e.Reference}
		for i := 0; i < e.Count; i++ {
			j.Shards = append(j.Shards, &benchShard{State: "queued"})
		}
		b.seq = e.Seq
		b.jobs[j.ID] = j
		// Insert keeping (OrderAt, Seq) order; a catalog posting time earlier than queued jobs goes before them.
		i := sort.Search(len(b.order), func(i int) bool { return benchBefore(j, b.order[i]) })
		b.order = append(b.order, nil)
		copy(b.order[i+1:], b.order[i:])
		b.order[i] = j
		return nil
	}
	if e.Op == "reinstate" {
		if e.Key == "" || len(e.Key) > 128 {
			return errors.New("bad reinstate entry")
		}
		delete(b.strikes, e.Key)
		return nil
	}
	j := b.jobs[e.Job]
	if j == nil {
		return errors.New("entry for an unknown job")
	}
	if e.Op == "cancel" {
		j.Cancelled = true
		return nil
	}
	if e.Op == "rerun" || e.Op == "verdict" {
		return b.applyVerify(j, e) // bench_verify.go
	}
	if e.Shard < 0 || e.Shard >= len(j.Shards) {
		return errors.New("bad shard index")
	}
	s := j.Shards[e.Shard]
	switch e.Op {
	case "lease":
		if s.State != "queued" || !benchTokenRe.MatchString(e.Token) || e.Key == "" ||
			(e.Node != "" && !benchTokenRe.MatchString(e.Node)) {
			return errors.New("bad lease entry")
		}
		s.State, s.Provider, s.TokenHash, s.Leased, s.Expires = "leased", e.Key, e.Token, at, at.Add(b.leaseFor)
		s.Node, s.offerTo, s.passed = e.Node, "", nil
		s.Attempts++
	case "release", "expire":
		if s.State != "leased" && s.State != "running" {
			return errors.New("bad release entry")
		}
		// The shard keeps its place: position comes from the job's order key, not from this time.
		s.State, s.Provider, s.TokenHash, s.Node = "queued", "", "", ""
	case "result":
		if (s.State != "leased" && s.State != "running") || !benchTokenRe.MatchString(e.Result) || e.Bytes < 1 {
			return errors.New("bad result entry")
		}
		s.State, s.Result, s.Bytes, s.TokenHash = "submitted", e.Result, e.Bytes, ""
		// When a peer started its run is not known here, and a reused result took no time.
		if !strings.HasPrefix(s.Provider, benchPeerPrefix) && !s.reused() {
			b.durations = append(b.durations, at.Sub(s.Leased).Seconds())
		}
		if len(b.durations) > benchETASamples {
			b.durations = b.durations[len(b.durations)-benchETASamples:]
		}
	default:
		return errors.New("unknown op")
	}
	return nil
}

func benchBefore(a, c *benchJob) bool {
	return a.OrderAt < c.OrderAt || (a.OrderAt == c.OrderAt && a.Seq < c.Seq)
}

func benchNeedsOK(n benchNeeds) bool {
	return n.DiskMB >= 0 && n.DiskMB <= benchMaxMB && n.RAMMB >= 0 && n.RAMMB <= benchMaxMB && n.VRAMMB >= 0 &&
		n.VRAMMB <= benchMaxMB && benchModalites[n.Modality]
}

// ---- state helpers (caller holds b.mu) ----

func (j *benchJob) state() string {
	if j.Cancelled {
		return "cancelled"
	}
	primDone, rerunOpen, moving := 0, false, false
	for i, s := range j.Shards {
		switch {
		case s.State == "submitted" && i < j.Primary:
			primDone++
		case s.State != "submitted" && i >= j.Primary:
			rerunOpen = true
		}
		if s.State == "leased" || s.State == "running" {
			moving = true
		}
	}
	switch {
	case primDone == j.Primary && !rerunOpen:
		return j.finalState() // bench_verify.go: submitted, done or needs_attention
	case primDone == j.Primary:
		return "verifying" // NBS-18: second-provider re-runs are queued or running
	case moving || primDone > 0:
		return "running"
	}
	return "queued"
}

func (j *benchJob) live() bool {
	s := j.state()
	return s == "queued" || s == "running" || s == "verifying"
}

// networkJob is the content id of the job record in the peer network that this job came from (bench_swarm_jobs.go) or
// was offered as (bench_swarm_offer.go), or "". Caller holds b.mu.
func (j *benchJob) networkJob() string {
	// SECURITY: anybody may choose such a request id, but only the relay has such a key id (CWE-345).
	if cid, has := strings.CutPrefix(j.RequestID, benchSwarmReqPrefix); has && strings.HasPrefix(j.KeyID, benchPeerPrefix) {
		return cid
	}
	return j.netJob
}

// firstShard is the primary shard of j with which this gateway begins. For net, a job that other gateways may be working on
// as well, each one begins somewhere else, so that they seldom start the same shard at the same time.
func (b *benchBook) firstShard(j *benchJob, net string) int {
	if net == "" || j.Primary < 2 {
		return 0
	}
	h := sha256.Sum256(append(slices.Clone([]byte(b.pub)), net...))
	return (int(h[0])<<8 | int(h[1])) % j.Primary
}

// sweep returns expired leases to the queue at their original position.
func (b *benchBook) sweep(now time.Time) {
	for _, j := range b.order {
		if j.Cancelled {
			continue
		}
		for i, s := range j.Shards {
			if (s.State == "leased" || s.State == "running") && now.After(s.Expires) {
				if b.sh != nil {
					// A heartbeat may have reached another replica (bench_shared.go).
					if t := b.sharedExpiry(j.ID, i); t.After(now) {
						s.Expires = t
						continue
					}
				}
				if err := b.append(&benchLogEntry{Op: "expire", Job: j.ID, Shard: i}); err != nil {
					log.Printf("bench: could not record an expired lease (%v); retried on the next request", err)
					return
				}
			}
		}
	}
}

// position counts unfinished shards of jobs ahead of j that still need a provider or are running.
func (b *benchBook) position(j *benchJob) int {
	n := 0
	for _, o := range b.order {
		if o == j {
			break
		}
		if o.Cancelled || o.paused {
			continue
		}
		for _, s := range o.Shards {
			if s.State != "submitted" {
				n++
			}
		}
	}
	return n
}

func (b *benchBook) view(j *benchJob, now time.Time) Map {
	st := j.state()
	counts := map[string]int{}
	for _, s := range j.Shards {
		counts[s.State]++
	}
	m := Map{"object": "bench.job", "id": j.ID, "state": st, "model_cid": j.ModelCID, "suite": j.Suite,
		"tier": j.Tier, "shards": j.Primary, "shard_states": counts, "needs": j.Needs,
		"order_at": j.OrderAt, "seq": j.Seq,
		"receipt": Map{"gateway_id": b.gatewayID, "key_id": j.KeyID, "signature": j.Receipt,
			"public_key": hex.EncodeToString(b.pub), "domain": strings.TrimSuffix(benchReceiptDomain, "\x00")}}
	if j.RequestID != "" {
		m["request_id"] = j.RequestID
	}
	if cid := j.networkJob(); cid != "" {
		m["network_job"] = cid
	}
	if j.paused {
		m["paused"] = true
	}
	b.verifyView(j, m) // NBS-18: verdicts, re-runs, the record that stands per shard
	if st == "queued" || st == "running" {
		ahead := b.position(j)
		m["position"] = ahead
		if eta, okE := b.eta(ahead, now); okE {
			m["eta_s"] = eta
		}
	}
	return m
}

// eta estimates seconds until j's turn: shards ahead x mean shard time / providers seen in the last 10 minutes.
// Only given after 3 measured shards (no made-up numbers).
func (b *benchBook) eta(ahead int, now time.Time) (int64, bool) {
	if len(b.durations) < 3 {
		return 0, false
	}
	sum := 0.0
	for _, d := range b.durations {
		sum += d
	}
	prov := 0
	for k, t := range b.seen {
		if now.Sub(t) < 10*time.Minute {
			prov++
		} else {
			delete(b.seen, k)
		}
	}
	if prov < 1 {
		prov = 1
	}
	return int64(float64(ahead)*sum/float64(len(b.durations))/float64(prov) + 0.5), true
}

// enqueueLocked queues a job (or returns the existing one with the same idempotent id). orderAt is the receipt time;
// NBS-16 passes the catalog posting time for automatic jobs.
func (b *benchBook) enqueueLocked(keyID, model, suite, tier, reqID string, shards int, needs benchNeeds,
	orderAt time.Time) (*benchJob, bool, *apiErr) {
	return b.enqueueJob(keyID, model, suite, tier, reqID, shards, needs, orderAt, b.verifyPermille > 0, "")
}

// enqueueJob is enqueueLocked with the NBS-18 fields: verify (re-run a share of shards on a second provider) and
// reference (the SHA-256 of a calibration job's reference record).
func (b *benchBook) enqueueJob(keyID, model, suite, tier, reqID string, shards int, needs benchNeeds,
	orderAt time.Time, verify bool, reference string) (*benchJob, bool, *apiErr) {
	id := benchJobID(keyID, model, suite, tier, reqID)
	if j := b.jobs[id]; j != nil {
		return j, false, nil // SECURITY/idempotency: a retried POST never queues twice
	}
	live, mine := 0, 0
	for _, j := range b.order {
		if j.live() {
			live++
			if j.KeyID == keyID {
				mine++
			}
		}
	}
	if mine >= b.perKey {
		return nil, false, newErr(429, fmt.Sprintf("this key already has %d unfinished benchmark jobs", mine), "rate_limited")
	}
	if live >= benchMaxLiveJobs {
		return nil, false, newErr(503, "the benchmark queue is full; try again later", "unavailable")
	}
	if b.file != nil && b.fileSize > benchMaxFileBytes {
		// SECURITY: refuse new work rather than drop queued work (CWE-400).
		return nil, false, newErr(503, "the benchmark queue file is full; the operator must compact it", "unavailable")
	}
	j := &benchJob{ID: id, KeyID: keyID, ModelCID: model, Suite: suite, Tier: tier, RequestID: reqID, OrderAt: orderAt.UnixMilli(),
		Seq: b.seq + 1, Shards: make([]*benchShard, shards), Primary: shards}
	j.Receipt = hex.EncodeToString(ed25519.Sign(b.priv, benchReceiptCanonical(b.gatewayID, j)))
	n := needs
	if err := b.append(&benchLogEntry{Op: "submit", Job: id, Key: keyID, Model: model, Suite: suite, Tier: tier,
		ReqID: reqID, Count: shards, Needs: &n, OrderAt: j.OrderAt, Seq: j.Seq, Receipt: j.Receipt, Verify: verify,
		Reference: reference}); err != nil {
		log.Printf("bench: writing the queue file failed (%v)", err)
		return nil, false, newErr(503, "the benchmark queue could not record the job; try again", "unavailable")
	}
	b.prune()
	return b.jobs[id], true, nil
}

// prune keeps at most benchDoneKept finished jobs in memory (oldest first out). They stay in the file.
func (b *benchBook) prune() {
	finished := 0
	for _, j := range b.order {
		if !j.live() {
			finished++
		}
	}
	if finished <= benchDoneKept {
		return
	}
	keep := b.order[:0]
	for _, j := range b.order {
		if finished > benchDoneKept && !j.live() {
			delete(b.jobs, j.ID)
			finished--
			continue
		}
		keep = append(keep, j)
	}
	b.order = keep
}

// ---- HTTP ----

func (g *Gateway) handleBench(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.benchOn() {
		return newErr(404, "benchmark queue is off on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if k.Role != "user" && k.Role != "admin" {
		return newErr(403, "a user key is required", "forbidden")
	}
	b := g.benchBook()
	if err := b.down(); errors.Is(err, errBenchClosed) {
		return newErr(503, "the gateway is stopping; try again shortly", "unavailable")
	} else if err != nil {
		// SECURITY: fail closed; an empty queue would silently lose everyone's place (CWE-636).
		return newErr(503, "benchmark queue file could not be used; fix GATEWAY_BENCH_QUEUE_FILE or GATEWAY_BENCH_KEY_FILE and restart", "unavailable")
	}
	// NBS-19: the signed log for an off-site replica; it takes the lock only to read the head (bench_log.go), so a
	// long file read never blocks the queue.
	if strings.TrimSuffix(r.URL.Path, "/") == "/v1/bench/log" && r.Method == http.MethodGet {
		return g.benchLogPage(w, r, b, k)
	}
	// NBS-39: the developer API for Hugging Face models (bench_hf.go). It looks the model up on huggingface.co before
	// it takes the lock, so a slow answer never blocks the queue.
	if hp := strings.TrimSuffix(r.URL.Path, "/"); hp == "/v1/bench/hf" || strings.HasPrefix(hp, "/v1/bench/hf/") {
		return g.benchHFRoutes(w, r, b, k, hp)
	}
	// SECURITY: a client decides how fast it sends and reads. Nothing here waits for one while the queue is locked:
	// a single slow client used to stop the queue for everybody else, and the gateway's stop with it (CWE-400, CWE-667).
	limit := g.Cfg.MaxBodyBytes
	if p := strings.TrimSuffix(r.URL.Path, "/"); strings.HasPrefix(p, "/v1/bench/leases/") || p == "/v1/bench/calibrations" {
		limit = benchBodyMax // a result record may be larger than what the operator allows for other requests
	}
	body, e := readRawBody(w, r, limit)
	if e != nil {
		return e
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	held := &heldAnswer{ResponseWriter: w}
	if e := b.locked(func(now time.Time) *apiErr { return g.benchRoute(held, r, b, k, now) }); e != nil {
		return e
	}
	held.send()
	return nil
}

// benchBodyMax is the largest body of the routes that take a result record: the leases and the calibrations.
const benchBodyMax = 2 << 20

// heldAnswer keeps the answer of a queue route in memory until send. Headers go straight to the client's writer,
// which sends nothing before the status.
type heldAnswer struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (a *heldAnswer) WriteHeader(status int) { a.status = status }

func (a *heldAnswer) Write(p []byte) (int, error) {
	a.body = append(a.body, p...)
	return len(p), nil
}

func (a *heldAnswer) send() {
	if a.status != 0 {
		a.ResponseWriter.WriteHeader(a.status)
	}
	_, _ = a.ResponseWriter.Write(a.body) // a client that has gone needs no answer
}

// benchRoute answers the routes that read or change the queue. The caller holds b.mu, so neither w nor the body of r
// may wait for the client (see handleBench).
func (g *Gateway) benchRoute(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, now time.Time) *apiErr {
	p := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case p == "/v1/bench/jobs" && r.Method == http.MethodPost:
		return g.benchSubmit(w, r, b, k, now)
	case p == "/v1/bench/jobs" && r.Method == http.MethodGet:
		// SECURITY: the jobs of other keys and gateways are for a full admin alone (CWE-639).
		all := r.URL.Query().Get("all") == "true"
		if all && k.Role != "admin" {
			return newErr(403, "a full admin key is required", "forbidden")
		}
		out := []Map{}
		for i := len(b.order) - 1; i >= 0 && len(out) < 100; i-- {
			if j := b.order[i]; all || j.KeyID == k.ID {
				out = append(out, b.view(j, now))
			}
		}
		return ok(w, Map{"object": "list", "data": out})
	case strings.HasPrefix(p, "/v1/bench/jobs/"):
		id, rest, _ := strings.Cut(strings.TrimPrefix(p, "/v1/bench/jobs/"), "/")
		j := b.jobs[id]
		// SECURITY: someone else's job looks exactly like a missing one (CWE-639, CWE-204).
		if !benchJobIDRe.MatchString(id) || j == nil || (j.KeyID != k.ID && k.Role != "admin") {
			return newErr(404, "not found", "not_found")
		}
		if rest != "" {
			return b.serveResult(w, r, j, rest)
		}
		switch r.Method {
		case http.MethodGet:
			return ok(w, b.view(j, now))
		case http.MethodDelete:
			if j.live() {
				if err := b.append(&benchLogEntry{Op: "cancel", Job: j.ID}); err != nil {
					return newErr(503, "the benchmark queue could not record the cancel; try again", "unavailable")
				}
				log.Printf("bench: job %s cancelled by key %s", j.ID, k.ID)
			}
			return ok(w, b.view(j, now))
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	case p == "/v1/bench/claim" && r.Method == http.MethodPost:
		return g.benchClaim(w, r, b, k, now)
	case p == "/v1/bench/adverts":
		return g.benchAdvert(w, r, b, k, now)
	case p == "/v1/bench/auto" && r.Method == http.MethodPost:
		return g.benchAuto(w, r, b, k, now)
	case p == "/v1/bench/swarm":
		return g.benchSwarmStatus(w, r) // NBS-35 relay to the benchmark peer network
	case p == "/v1/bench/federated" || strings.HasPrefix(p, "/v1/bench/federated/"):
		return g.benchFederated(w, r, p) // NBS-27 records learned from trusted federation members
	case strings.HasPrefix(p, "/v1/bench/providers") || p == "/v1/bench/calibrations":
		return g.benchVerifyRoutes(w, r, b, k, p, now) // NBS-18
	case strings.HasPrefix(p, "/v1/bench/leases/") && r.Method == http.MethodPost:
		return g.benchLease(w, r, b, k, strings.TrimPrefix(p, "/v1/bench/leases/"), now)
	case p == "/v1/bench/compact" && r.Method == http.MethodPost:
		return g.benchCompact(w, b, k) // bench_compact.go, full admin
	case p == "/v1/bench/queue" && r.Method == http.MethodGet:
		counts := map[string]int{}
		queued := 0
		for _, j := range b.order {
			counts[j.state()]++
			for _, s := range j.Shards {
				if s.State == "queued" && !j.Cancelled {
					queued++
				}
			}
		}
		m := Map{"object": "bench.queue", "jobs": counts, "queued_shards": queued, "durable": b.file != nil}
		if len(b.durations) > 0 {
			sum := 0.0
			for _, d := range b.durations {
				sum += d
			}
			m["mean_shard_s"] = int64(sum/float64(len(b.durations)) + 0.5)
		}
		return ok(w, m)
	}
	return newErr(404, "not found", "not_found")
}

// benchWhole delegates to internal/api.BenchWhole (PRC-F-28c).
func benchWhole(body Map, name string, lo, hi int64) (int64, bool) {
	return api.BenchWhole(body, name, lo, hi)
}

// benchReadNeeds reads {disk_mb, ram_mb, vram_mb, modality} (strict keys, CWE-20).
func benchReadNeeds(v any) (benchNeeds, bool) {
	m, isMap := v.(map[string]any)
	if !isMap {
		return benchNeeds{}, false
	}
	for key := range m {
		switch key {
		case "disk_mb", "ram_mb", "vram_mb", "modality":
		default:
			return benchNeeds{}, false
		}
	}
	d, okD := benchWhole(m, "disk_mb", 0, benchMaxMB)
	ram, okR := benchWhole(m, "ram_mb", 0, benchMaxMB)
	vr, okV := benchWhole(m, "vram_mb", 0, benchMaxMB)
	mod, _ := m["modality"].(string)
	n := benchNeeds{DiskMB: d, RAMMB: ram, VRAMMB: vr, Modality: mod}
	return n, okD && okR && okV && benchNeedsOK(n)
}

func (g *Gateway) benchSubmit(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, now time.Time) *apiErr {
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "model_cid", "suite", "tier", "shards", "items", "needs", "request_id":
		default:
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	model, _ := body["model_cid"].(string)
	suite, _ := body["suite"].(string)
	tier := "quick"
	if t, has := body["tier"]; has {
		tier, _ = t.(string)
	}
	reqID := ""
	if v, has := body["request_id"]; has {
		reqID, _ = v.(string)
		if !benchReqIDRe.MatchString(reqID) {
			return newErr(400, "request_id must be 1-64 of A-Z a-z 0-9 _ -", "invalid_request")
		}
		if strings.HasPrefix(reqID, benchHFReqPrefix) {
			// SECURITY: this prefix marks jobs of the Hugging Face API, whose model details the gateway checked.
			return newErr(400, "request_id must not start with "+benchHFReqPrefix, "invalid_request")
		}
	}
	shards, okS := benchWhole(body, "shards", 1, benchMaxShards)
	// SECURITY: bounded item count (CWE-20, CWE-400); it only sets how many shards, never what runs.
	items, okI := int64(0), true
	if _, has := body["items"]; has {
		items, okI = benchWhole(body, "items", 1, benchMaxSuiteItems)
	}
	if _, has := body["shards"]; !has {
		// NBS-16 auto-sharding: the gateway decides the split when the submitter does not.
		shards, okS = int64(benchAutoShards(tier, items, b.shardItems)), true
	}
	needs, okN := benchReadNeeds(body["needs"])
	if !benchCIDRe.MatchString(model) || !benchSuiteRe.MatchString(suite) || !benchTiers[tier] || !okS || !okI || !okN {
		return newErr(400, "need model_cid (a CID), suite ([a-z0-9-]), tier quick|standard|full, shards 1-256 or "+
			"items 1-10000000, and needs {disk_mb, ram_mb, vram_mb, modality}", "invalid_request")
	}
	j, created, e := b.enqueueLocked(k.ID, model, suite, tier, reqID, int(shards), needs, now)
	if e != nil {
		return e
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		log.Printf("bench: job %s queued by key %s (%d shard(s), seq %d)", j.ID, k.ID, len(j.Shards), j.Seq)
	}
	send(w, status, b.view(j, now), nil)
	return nil
}

func (g *Gateway) benchClaim(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, now time.Time) *apiErr {
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		if key != "caps" {
			return newErr(400, "unknown field", "invalid_request")
		}
	}
	caps, e := benchReadCaps(body["caps"])
	if e != nil {
		return e
	}
	// NBS-16: a signed capability advert bounds what a claim may say (the provider signed it can run this much).
	p := b.sharedProv(k.ID, now)
	if p == nil {
		p = &benchProv{}
		b.provs[k.ID] = p
	}
	adv := p.liveAdvert(now)
	if adv == nil && b.adverts == "required" {
		return newErr(403, "this gateway needs a signed capability advert first (POST /v1/bench/adverts)", "advert_required")
	}
	if adv != nil {
		caps = caps.within(adv.caps())
	}
	p.caps, p.seen = caps, now
	b.seen[k.ID] = now
	if b.strikes[k.ID] >= b.maxStrikes {
		// NBS-18: a provider whose results failed verification or calibration too often gets no more work until an
		// admin reinstates it (POST /v1/bench/providers/{key}/reinstate).
		return newErr(403, "this provider key is quarantined after failed verifications", "quarantined")
	}
	held := b.heldBy()
	if held[k.ID] >= benchMaxProvLeases || held[k.ID] >= caps.Slots {
		return newErr(429, "this key already holds the most leases it may hold", "rate_limited")
	}
	node := p.nodeKey(now)
	var twins map[benchHFTest]*benchHFTwins // NBS-39: equal jobs of the developer API, looked up only when one waits
	fills := 0
	for _, j := range b.order {
		// SECURITY: a key never benchmarks its own submission (CWE-345); a shard only goes to a provider whose free
		// resources cover it (owner rule: only peers with enough storage and memory run a job).
		if j.Cancelled || j.paused || j.KeyID == k.ID || !caps.fits(j.Needs) || j.refused[k.ID] {
			continue
		}
		net := j.networkJob()
		if j.Primary > 1 && node == "" && net != "" && strings.HasPrefix(j.KeyID, benchPeerPrefix) {
			continue // without a node key the provider can't sign which shard its result is, so whoever asked could not use it
		}
		var owner func(key, node string) bool // of the model; looked up once, only when a shard waits
		var hf *benchHFManifest               // NBS-41: the same
		start := b.firstShard(j, net)
		for n := range j.Shards {
			i := n
			if n < j.Primary {
				i = (n + start) % j.Primary
			}
			s := j.Shards[i]
			// SECURITY: NBS-18 a re-run never goes to a provider that already ran that shard (CWE-345).
			if s.State != "queued" || (i >= j.Primary && j.ranBy(s.Of, k.ID)) || now.Before(s.peerUntil) {
				continue
			}
			if j.isHF() && i < j.Primary {
				// One run answers every equal request (bench_hf_reuse.go).
				if twins == nil {
					twins = b.hfTwins(nil)
				}
				t, scores := twins[j.hfTest()], &g.benchHFState().scores
				if fills < benchHFFillClaim {
					did, e := b.hfFill(j, t, scores, now)
					if e != nil {
						return e
					}
					if did {
						fills++
					}
				} else if run, _, _ := b.hfSource(j, i, t, scores); run != nil {
					continue // a later call finishes it
				}
				if s.State != "queued" || j.hfHeld(i, t, k.ID, now) {
					continue
				}
			}
			if b.otherTest(j, s, p, now) {
				continue // its run could not be compared with, or added to, the runs that are there (bench_verify.go)
			}
			if owner == nil {
				owner = g.hubOwner(j.ModelCID)
			}
			if owner(k.ID, node) {
				break
			}
			// SECURITY: NBS-16 random assignment; the submitter cannot steer its job to a friendly provider by
			// polling right after posting (plan 8.4). The queue order itself is unchanged: each shard is offered
			// in (order time, sequence, shard) order; only WHO runs it is drawn.
			if b.assign == "random" && !b.offeredTo(j, s, k.ID, held, owner, now) {
				continue
			}
			if j.isHF() && hf == nil {
				if hf = b.hfManifest(j.ModelCID); hf == nil {
					// SECURITY: never lease a model the provider could not identify (fail closed, CWE-636). The job
					// keeps its place and is leased again once its details are back (the same POST restores them).
					break
				}
			}
			token := randHex(32) // SECURITY: CSPRNG lease token (CWE-330)
			if err := b.append(&benchLogEntry{Op: "lease", Job: j.ID, Shard: i, Key: k.ID,
				Token: sha256Hex([]byte(token)), Node: node}); err != nil {
				return newErr(503, "the benchmark queue could not record the lease; try again", "unavailable")
			}
			// item_shard / item_shards say which slice of the suite to run: a re-run runs exactly the items of the
			// primary shard it checks, and is not told that it is a re-run.
			item := i
			if i >= j.Primary {
				item = s.Of
			}
			out := Map{"object": "bench.lease", "job": j.ID, "shard": i, "shards": len(j.Shards),
				"item_shard": item, "item_shards": j.Primary, "upload_required": j.uploadRequired(),
				"model_cid": j.ModelCID, "suite": j.Suite, "tier": j.Tier, "needs": j.Needs,
				"lease_token": token, "lease_s": int64(b.leaseFor / time.Second),
				"expires_at": s.Expires.UTC().Format(time.RFC3339)}
			if node != "" {
				out["node_public_key"] = node
			}
			if rec := g.jobForLease(b, j, now); rec != nil {
				// The provider checks it, passes the item pack to its runner, and signs which part its result is. Peers need
				// the result record itself.
				out["network_job_b64"], out["upload_required"] = base64.StdEncoding.EncodeToString(rec), true
			}
			if hf != nil {
				out["hf"] = hf // the provider recomputes the model CID from it (benchprov/hf.go)
			}
			return ok(w, out)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (g *Gateway) benchLease(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, op string, now time.Time) *apiErr {
	if op != "heartbeat" && op != "release" && op != "submit" {
		return newErr(404, "not found", "not_found")
	}
	// A submit may carry the result record itself (at most 1 MiB, base64): allow for the encoding overhead.
	body, e := g.readBodyLimit(w, r, benchBodyMax)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "job", "shard", "lease_token":
		case "refused":
			if _, isBool := body[key].(bool); op != "release" || !isBool {
				return newErr(400, "unknown field", "invalid_request")
			}
		case "result_sha256", "result_bytes", "result_b64", "part_b64":
			if op != "submit" {
				return newErr(400, "unknown field", "invalid_request")
			}
		case "claim_b64":
			if op != "heartbeat" {
				return newErr(400, "unknown field", "invalid_request")
			}
		default:
			return newErr(400, "unknown field", "invalid_request")
		}
	}
	id, _ := body["job"].(string)
	token, _ := body["lease_token"].(string)
	idx, okI := benchWhole(body, "shard", 0, benchMaxShards-1)
	if _, has := body["shard"]; !has {
		okI = false
	}
	j := b.jobs[id]
	if !benchJobIDRe.MatchString(id) || !benchTokenRe.MatchString(token) || !okI || j == nil || int(idx) >= len(j.Shards) {
		return newErr(404, "no such lease", "not_found")
	}
	s := j.Shards[idx]
	// SECURITY: holder key AND token must match (constant-time compare of the token hash, CWE-208); a lease that
	// expired or was taken by someone else is simply gone.
	if (s.State != "leased" && s.State != "running") || s.Provider != k.ID || !SafeEqual(s.TokenHash, sha256Hex([]byte(token))) {
		return newErr(409, "this lease is no longer yours (expired, released or cancelled); claim again", "lease_lost")
	}
	b.seen[k.ID] = now
	if j.Cancelled {
		return newErr(409, "the job was cancelled by its submitter", "lease_lost")
	}
	switch op {
	case "heartbeat":
		// Not written to the file: a restart grants every restored lease a fresh period anyway.
		s.State, s.Expires = "running", now.Add(b.leaseFor)
		if b.sh != nil {
			b.sharedHeartbeat(j.ID, int(idx), s.Expires) // other replicas must not expire this lease
		}
		if v, has := body["claim_b64"]; has && g.Cfg.Fabric.benchSwarmExport() {
			if c := b.readClaim(v, j, int(idx), now); c != nil {
				g.benchSwarm.addClaim(c)
			} else { // it costs the provider nothing: the lease goes on
				log.Printf("bench: job %s shard %d: the claim for the peer network does not fit and was left out", j.ID, idx)
			}
		}
		return ok(w, Map{"object": "bench.lease", "job": j.ID, "shard": idx, "expires_at": s.Expires.UTC().Format(time.RFC3339)})
	case "release":
		if err := b.append(&benchLogEntry{Op: "release", Job: j.ID, Shard: int(idx)}); err != nil {
			return newErr(503, "the benchmark queue could not record the release; try again", "unavailable")
		}
		if v, _ := body["refused"].(bool); v {
			j.refuse(k.ID) // NBS-41: do not offer this job to this provider again
		}
		return ok(w, Map{"object": "bench.lease", "job": j.ID, "shard": idx, "released": true})
	}
	digest, _ := body["result_sha256"].(string)
	size, okB := benchWhole(body, "result_bytes", 1, 1<<40)
	if _, has := body["result_bytes"]; !has {
		okB = false
	}
	if !benchTokenRe.MatchString(digest) || !okB {
		return newErr(400, "result_sha256 (64 lowercase hex) and result_bytes (1..1 TiB) are required", "invalid_request")
	}
	v, has := body["result_b64"]
	if !has && j.uploadRequired() {
		// NBS-18: a verified or calibration job is checked item by item, which needs the record itself. NBS-39: the
		// developer API answers with the scores inside the record.
		return newErr(400, "this job needs the result record itself: send it in result_b64", "invalid_request")
	}
	if has {
		if e := b.storeResult(v, digest, size, j, s, now); e != nil {
			return e
		}
	}
	if err := b.append(&benchLogEntry{Op: "result", Job: j.ID, Shard: int(idx), Result: digest, Bytes: size}); err != nil {
		return newErr(503, "the benchmark queue could not record the result; try again", "unavailable")
	}
	log.Printf("bench: job %s shard %d submitted by key %s", j.ID, idx, k.ID)
	b.afterResult(j, int(idx)) // NBS-18: sample for a re-run, compare re-runs, strikes and credits
	out := Map{"object": "bench.lease", "job": j.ID, "shard": idx, "submitted": true, "job_state": j.state()}
	if part, said := body["part_b64"]; said {
		out["part_kept"] = has && b.keepPart(part, v, digest, j, int(idx))
	}
	return ok(w, out)
}

// storeResult keeps an uploaded result record under its SHA-256 (content-addressed, so a name can never be chosen by
// the uploader: no path traversal, CWE-22). The bytes must match the stated digest and size (CWE-345) and stay under
// benchMaxResult (CWE-400). The gateway never trusts a score: anyone recomputes it from signed records (nexus-bench
// verify / score).
//
// A job that needs the record itself (checked jobs, calibrations, the developer API) takes only one that verifies and
// names the job's model and benchmark. NBS-16: when the lease is bound to a signed advert, the record must be signed
// with the advertised node key (sig.public_key), so a provider cannot hand in a record made by someone else (CWE-345).
func (b *benchBook) storeResult(v any, digest string, size int64, j *benchJob, sh *benchShard, now time.Time) *apiErr {
	if b.resultsDir == "" {
		return newErr(400, "this gateway keeps no result records (GATEWAY_BENCH_RESULTS_DIR is not set); send the digest only", "invalid_request")
	}
	s, isStr := v.(string)
	if !isStr || len(s) > base64.StdEncoding.EncodedLen(benchMaxResult) {
		return newErr(413, "result_b64 is larger than 1 MiB", "too_large")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || int64(len(raw)) != size || sha256Hex(raw) != digest {
		return newErr(400, "result_b64 does not match result_sha256 and result_bytes", "invalid_request")
	}
	if sh.Node != "" && !benchRecordMatches(raw, j.ModelCID, sh.Node) {
		return newErr(400, "the result record must name this job's model and be signed with the advertised node key", "invalid_request")
	}
	test := ""
	if j.uploadRequired() {
		// SECURITY: other runs are compared with this record (NBS-18), or a developer reads its score from the JSON
		// answer (NBS-39), so it must verify and name this model and benchmark before it can finish the shard
		// (CWE-347, CWE-345). The code is a fixed word.
		rec, why := benchReadResult(raw, j.ModelCID, j.Suite, j.Verify || j.Reference != "")
		if why != "" {
			return newErr(400, "the result record is not usable for this job ("+why+")", "invalid_request")
		}
		test = sha256Hex([]byte(rec.Settings()))
	}
	if ae := b.keepRecord(digest, raw); ae != nil {
		return ae
	}
	if test != "" {
		b.learnTest(j, sh, test, now)
	}
	return nil
}

// keepRecord stores a checked record (a result, or a job of the peer network) under digest, the SHA-256 of raw. Caller
// holds b.mu.
func (b *benchBook) keepRecord(digest string, raw []byte) *apiErr {
	if err := writeFileAtomic(filepath.Join(b.resultsDir, digest+".json"), raw); err != nil {
		log.Printf("bench: could not store a result record (%v)", err)
		return newErr(503, "the result record could not be stored; try again", "unavailable")
	}
	if b.sh != nil {
		b.sharedPutRecord(digest, raw) // any replica can verify or serve it (bench_shared.go)
	}
	return nil
}

// recordBytes reads the stored record with SHA-256 digest (64 hex from the signed log): the local copy, else the
// shared copy another replica stored. It returns nil unless the bytes hash to digest (CWE-345).
func (b *benchBook) recordBytes(digest string) []byte {
	if b.resultsDir == "" || !benchTokenRe.MatchString(digest) {
		return nil
	}
	// SECURITY: benchTokenRe above allows only 64 hex digits, so the name cannot leave resultsDir (CWE-22).
	raw, err := os.ReadFile(filepath.Join(b.resultsDir, digest+".json")) // #nosec G703 -- digest is 64 hex digits
	if (err != nil || int64(len(raw)) > benchMaxResult) && b.sh != nil {
		raw, err = b.sharedGetRecord(digest), nil
	}
	if err != nil || raw == nil || int64(len(raw)) > benchMaxResult || sha256Hex(raw) != digest {
		return nil
	}
	return raw
}

// serveResult answers GET /v1/bench/jobs/{id}/shards/{n}/result for the job's owner or an admin (checked by the
// caller): the stored bytes of that shard's result record.
func (b *benchBook) serveResult(w http.ResponseWriter, r *http.Request, j *benchJob, rest string) *apiErr {
	idx, tail, _ := strings.Cut(strings.TrimPrefix(rest, "shards/"), "/")
	n := -1
	if len(idx) >= 1 && len(idx) <= 3 && strings.HasPrefix(rest, "shards/") && tail == "result" {
		if v, err := fmt.Sscanf(idx, "%d", &n); err != nil || v != 1 || fmt.Sprint(n) != idx {
			n = -1
		}
	}
	if r.Method != http.MethodGet || n < 0 || n >= len(j.Shards) {
		return newErr(404, "not found", "not_found")
	}
	s := j.Shards[n]
	if s.State != "submitted" || b.resultsDir == "" {
		return newErr(404, "no result record for this shard", "not_found")
	}
	// SECURITY: the name is the digest from the signed log (64 hex), never request text (CWE-22).
	raw := b.recordBytes(s.Result)
	if raw == nil {
		return newErr(404, "no result record for this shard", "not_found")
	}
	send(w, http.StatusOK, raw, map[string]string{"Content-Disposition": "attachment"})
	return nil
}

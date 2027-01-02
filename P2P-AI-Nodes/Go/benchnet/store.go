// =============================================================================
// File: benchnet/store.go
// Purpose: a store of benchmark records for programs that exchange them in another way than through a nexus-runtime. The
//
//	gateways of one federation do (P2P-AI-Gateways bench_fed_queue.go): the hub keeps a Store and every member a copy of
//	it. A Store answers the three record routes of a runtime inside this process, so the code that works with the records
//	(Client, and the relay of a gateway) is the same for both.
//
// Inputs / trust boundaries: records come from OTHER PROGRAMS and are untrusted until inspect has verified them; the
//
//	caller of Add vouches for the label of who brought them.
//
// Outputs: verified records, oldest arrival first. Memory only.
// Security controls:
//   - CWE-347 / CWE-345: every record is verified (canonical form, every field rule, signature) before it is kept, and is
//     known by the content id of its bytes.
//   - CWE-400 / CWE-770 / NIST SC-5: caps per origin and kind, in bytes per origin and in all. Whoever brings too much
//     pushes out its own oldest records first. Records leave when they are too old to be of use.
//   - CWE-306: there is no access check here. A Store is reached only through its Go functions, never through a network
//     listener; whoever passes its records on decides who gets them.
//
// Dependencies: sharepkg (verification, content ids); standard library otherwise.
// =============================================================================
package benchnet

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// StoreAddr is the address that requests to a Store carry. No such host can exist (RFC 2606), so a request that is
	// sent the wrong way ends nowhere.
	StoreAddr = "http://store.invalid"

	storeKindMax   = 5000      // records of one kind from one origin
	storeFromBytes = 32 << 20  // bytes from one origin
	storeBytes     = 128 << 20 // bytes in all
	storeSkew      = 300       // seconds that a clock may be ahead
	storeDay       = 86400
)

// Origin says who brought a record.
type Origin struct {
	Label string // "" is this program itself
	Run   string // one run of the program that brought it: after a restart it no longer has what it brought
}

// Held is one record of a Store. It never changes.
type Held struct {
	CID, Kind, Signer string
	Origin            Origin
	Raw               []byte
	seq               uint64
	until             int64
}

// Store keeps records in memory. Its methods may be called at the same time.
type Store struct {
	now func() time.Time
	pol sharepkg.Policy

	kindMax, fromMax, allMax int // storeKindMax, storeFromBytes and storeBytes, smaller in tests

	mu    sync.Mutex
	epoch string // new after every start and whenever records were taken away before their time
	seq   uint64
	recs  []*Held // by seq
	byCID map[string]*Held
	count map[[2]string]int // records by origin label and kind
	size  map[string]int    // bytes by origin label
	bytes int
}

// NewStore returns an empty store that verifies records under pol. now tells the time.
func NewStore(pol sharepkg.Policy, now func() time.Time) *Store {
	return &Store{now: now, pol: pol, kindMax: storeKindMax, fromMax: storeFromBytes, allMax: storeBytes, epoch: newEpoch(),
		byCID: map[string]*Held{}, count: map[[2]string]int{}, size: map[string]int{}}
}

func newEpoch() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails (Go 1.24)
	return hex.EncodeToString(b)
}

// inspect verifies a record and says what it is, when it was made and until when it is of use (seconds since 1970): a
// claim until an hour after its end, so that late readers see who held a shard, jobs and witnesses for 30 days, results
// and the statements about them for 90 days. A runtime has the same rules (nexus-engine crates/nexus-bench/src/swarm.rs).
//
// Security: the format decides which verifier runs, and each verifier checks the format again (CWE-20, CWE-347).
func inspect(raw []byte, pol sharepkg.Policy) (h *Held, made int64, err error) {
	var head struct {
		Format string `json:"format"`
	}
	if len(raw) > sharepkg.MaxBenchRecord {
		return nil, 0, errors.New("too_big") // SECURITY: before parsing (CWE-400)
	}
	if json.Unmarshal(raw, &head) != nil {
		return nil, 0, errors.New("bad_json")
	}
	h = &Held{Raw: raw}
	switch head.Format {
	case sharepkg.BenchJobFormat:
		x, err := sharepkg.VerifyBenchJob(raw, pol)
		if err != nil {
			return nil, 0, err
		}
		h.Kind, h.Signer, made, h.until = "job", x.Key, x.PostedAt, x.PostedAt+30*storeDay
	case sharepkg.BenchWitnessFormat:
		x, err := sharepkg.VerifyBenchWitness(raw, pol)
		if err != nil {
			return nil, 0, err
		}
		h.Kind, h.Signer, made, h.until = "witness", x.Key, x.SeenAt, x.SeenAt+30*storeDay
	case sharepkg.BenchClaimFormat:
		x, err := sharepkg.VerifyBenchClaim(raw, pol)
		if err != nil {
			return nil, 0, err
		}
		h.Kind, h.Signer, made, h.until = "claim", x.Key, x.ClaimedAt, x.ExpiresAt+3600
	case sharepkg.BenchPartFormat:
		x, err := sharepkg.VerifyBenchPart(raw, pol)
		if err != nil {
			return nil, 0, err
		}
		h.Kind, h.Signer, made, h.until = "part", x.Key, x.CreatedAt, x.CreatedAt+90*storeDay
	default: // a result, or nothing that is kept here
		x, err := sharepkg.VerifyBenchResult(raw, pol)
		if err != nil {
			return nil, 0, err
		}
		at, err := time.Parse("2006-01-02T15:04:05Z", x.CreatedAt)
		if err != nil {
			return nil, 0, errors.New("bad_created_at")
		}
		h.Kind, h.Signer, made, h.until = "result", x.ProducerKey, at.Unix(), at.Unix()+90*storeDay
	}
	h.CID = sharepkg.CIDOf(raw)
	return h, made, nil
}

// Add verifies a record and keeps it. fresh is false when the store has it already; whoever brought it first stays its
// origin. The error is a fixed code: why the record can't be kept, now or ever.
func (s *Store) Add(raw []byte, from Origin) (fresh bool, err error) {
	s.mu.Lock()
	known := s.byCID[sharepkg.CIDOf(raw)] != nil // equal bytes: verified before
	s.mu.Unlock()
	if known {
		return false, nil
	}
	h, made, err := inspect(bytes.Clone(raw), s.pol) // without the lock: it takes the most time
	if err != nil {
		return false, err
	}
	h.Origin = from
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.sweep()
	switch {
	case made > now+storeSkew:
		return false, errors.New("from_the_future") // SECURITY: or it would stay longer than others (CWE-400)
	case h.until <= now:
		return false, errors.New("expired")
	case s.byCID[h.CID] != nil:
		return false, nil
	}
	s.room(h)
	s.seq++
	h.seq = s.seq
	s.recs, s.byCID[h.CID] = append(s.recs, h), h
	s.count[[2]string{from.Label, h.Kind}]++
	s.size[from.Label] += len(h.Raw)
	s.bytes += len(h.Raw)
	return true, nil
}

// remove drops the records that gone names. Caller holds s.mu.
func (s *Store) remove(gone func(*Held) bool) int {
	n := len(s.recs)
	s.recs = slices.DeleteFunc(s.recs, func(h *Held) bool {
		if !gone(h) {
			return false
		}
		delete(s.byCID, h.CID)
		s.count[[2]string{h.Origin.Label, h.Kind}]--
		if s.size[h.Origin.Label] -= len(h.Raw); s.size[h.Origin.Label] == 0 {
			delete(s.size, h.Origin.Label)
		}
		s.bytes -= len(h.Raw)
		return true
	})
	return n - len(s.recs)
}

// sweep drops what is no longer of use and returns the time. Caller holds s.mu.
func (s *Store) sweep() int64 {
	now := s.now().Unix()
	s.remove(func(h *Held) bool { return h.until <= now })
	return now
}

// oldest drops the first record that match names and says whether there was one. Caller holds s.mu.
func (s *Store) oldest(match func(*Held) bool) bool {
	i := slices.IndexFunc(s.recs, match)
	if i < 0 {
		return false
	}
	h := s.recs[i]
	return s.remove(func(x *Held) bool { return x == h }) == 1
}

// room makes room for h. Results give way first when it is about bytes: they are the largest records, and an old score is
// needed the least. Caller holds s.mu.
//
// Security: only when the store as a whole is full does somebody else's record go, and then one of whoever holds the most
// (CWE-770).
func (s *Store) room(h *Held) {
	label := h.Origin.Label
	for s.count[[2]string{label, h.Kind}] >= s.kindMax {
		s.oldest(func(x *Held) bool { return x.Origin.Label == label && x.Kind == h.Kind })
	}
	shrink := func(label string) {
		if !s.oldest(func(x *Held) bool { return x.Origin.Label == label && x.Kind == "result" }) {
			s.oldest(func(x *Held) bool { return x.Origin.Label == label })
		}
	}
	for s.size[label] > 0 && s.size[label]+len(h.Raw) > s.fromMax {
		shrink(label)
	}
	for s.bytes > 0 && s.bytes+len(h.Raw) > s.allMax {
		most := ""
		for l, n := range s.size {
			if n > s.size[most] || (n == s.size[most] && l < most) {
				most = l
			}
		}
		shrink(most)
	}
}

// Drop takes away every record whose origin gone names, for example those of a program that is no longer trusted. When
// there were any, a new epoch begins, so that everybody who has a copy builds it again.
func (s *Store) Drop(gone func(label string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	labels := map[string]bool{}
	for l := range s.size {
		if gone(l) {
			labels[l] = true
		}
	}
	if len(labels) == 0 {
		return 0
	}
	s.epoch = newEpoch()
	return s.remove(func(h *Held) bool { return labels[h.Origin.Label] })
}

// Page is a part of a store's records, oldest first.
type Page struct {
	Epoch string // the life of the store to which the places belong
	From  uint64 // the page begins behind this place
	Next  uint64 // go on from here
	More  bool   // others follow
	Recs  []*Held
}

// Since returns the records that arrived after place after of epoch, or all from the first one on when epoch is not the
// present one: at most n of them and size bytes, but always one if there is one. Those that skip names are left out.
func (s *Store) Since(epoch string, after uint64, n, size int, skip func(*Held) bool) Page {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	if epoch != s.epoch {
		after = 0
	}
	p := Page{Epoch: s.epoch, From: after, Next: after}
	start, _ := slices.BinarySearchFunc(s.recs, after+1, func(h *Held, at uint64) int { return cmp.Compare(h.seq, at) })
	for _, h := range s.recs[start:] {
		if skip == nil || !skip(h) {
			if size -= len(h.Raw); len(p.Recs) == n || (size < 0 && len(p.Recs) > 0) {
				p.More = true
				break
			}
			p.Recs = append(p.Recs, h)
		}
		p.Next = h.seq
	}
	return p
}

// Epoch names the present life of the store: places of another one mean nothing.
func (s *Store) Epoch() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// Len is the number of records.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recs)
}

// Get returns the record with this content id, or nil.
func (s *Store) Get(cid string) *Held {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byCID[cid]
}

// Signers lists the keys that signed the records that match names, sorted: at most n of each origin, those with the
// newest records, so that nobody can fill the list alone (CWE-770).
func (s *Store) Signers(n int, match func(*Held) bool) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, of, known := []string{}, map[string]int{}, map[[2]string]bool{}
	for _, h := range slices.Backward(s.recs) {
		k := [2]string{h.Origin.Label, h.Signer}
		if of[h.Origin.Label] == n || known[k] || !match(h) {
			continue
		}
		known[k] = true
		of[h.Origin.Label]++
		out = append(out, h.Signer)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Client returns a client that reads and writes this store. What it writes has this program as its origin.
func (s *Store) Client() *Client { return &Client{c: &http.Client{Transport: s}, base: StoreAddr} }

// RoundTrip answers the record routes of a runtime (RecordsPath and RecordPath) from this store, so that it can be the
// transport of an HTTP client. Nothing leaves the process.
func (s *Store) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		defer r.Body.Close()
		var err error
		if body, err = io.ReadAll(io.LimitReader(r.Body, sharepkg.MaxBenchRecord+1)); err != nil {
			return nil, err
		}
	}
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	code, ans := s.answer(r.Method, r.URL.Path, r.URL.Query(), body)
	return &http.Response{StatusCode: code, Status: strconv.Itoa(code) + " " + http.StatusText(code), Proto: "HTTP/1.1",
		ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: int64(len(ans)),
		Body: io.NopCloser(bytes.NewReader(ans)), Request: r}, nil
}

// answer does what RoundTrip says, with the status codes of a runtime.
func (s *Store) answer(method, path string, q url.Values, body []byte) (int, []byte) {
	js := func(code int, v any) (int, []byte) {
		b, _ := json.Marshal(v) // plain values only
		return code, b
	}
	switch {
	case method == http.MethodGet && path == RecordPath:
		if h := s.Get(q.Get("cid")); h != nil {
			return http.StatusOK, h.Raw
		}
		return js(http.StatusNotFound, map[string]string{"error": "not_held"})
	case method == http.MethodPost && path == RecordsPath:
		if len(body) > sharepkg.MaxBenchRecord {
			return js(http.StatusRequestEntityTooLarge, map[string]string{"error": "too_big"})
		}
		fresh, err := s.Add(body, Origin{})
		if err != nil {
			return js(http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		}
		return js(http.StatusOK, map[string]any{"ok": true, "new": fresh})
	case method == http.MethodGet && path == RecordsPath:
		kind := q.Get("kind")
		if !slices.Contains([]string{"job", "witness", "claim", "result", "part"}, kind) {
			return js(http.StatusUnprocessableEntity, map[string]string{"error": "unknown kind"})
		}
		limit, err := strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > pageSize {
			limit = pageSize
		}
		after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
		// This program knows what its own providers run, better than their claims do: a lease that ended early leaves a claim
		// behind.
		p := s.Since(q.Get("epoch"), after, limit, storeBytes, func(h *Held) bool {
			return h.Kind != kind || (kind == "claim" && h.Origin.Label == "")
		})
		type line struct {
			CID       string `json:"cid"`
			Kind      string `json:"kind"`
			Signer    string `json:"signer"`
			KeepUntil int64  `json:"keep_until"`
			Bytes     int    `json:"bytes"`
		}
		list := make([]line, 0, len(p.Recs))
		for _, h := range p.Recs {
			list = append(list, line{h.CID, h.Kind, h.Signer, h.until, len(h.Raw)})
		}
		return js(http.StatusOK, map[string]any{"ok": true, "epoch": p.Epoch, "next": p.Next, "records": list})
	}
	return js(http.StatusNotFound, map[string]string{"error": "not found"})
}

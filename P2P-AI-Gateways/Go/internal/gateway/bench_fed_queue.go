// =============================================================================
// File: internal/gateway/bench_fed_queue.go
// Purpose: NBS-27, one benchmark queue for all gateways of a federation. Every gateway keeps its own queue. What the
//
//	others need to know travels as signed records, the same ones that peers without a gateway use (bench_swarm_relay.go):
//	jobs, claims on their shards, results, and which shard a result is. The hub keeps these records in a store, and every
//	member has a copy of it. The relay of each gateway reads its copy as it would read a nexus-runtime:
//
//	  member: GATEWAY_BENCH_SWARM_URL=federation         hub: GATEWAY_BENCH_FEDERATION_HUB=queue (feature bench_queue_v1)
//	  POST /v1/member/bench/sync {run, epoch, after, records[]}
//	    <- a signed envelope with bench_sync {run, epoch, from, next, more, records[{from, record}], refused{code: n}}
//
//	A place in the store ("after") belongs to one epoch of it. A new epoch begins when the hub starts and when it takes
//	records away; members then build their copies again.
//
//	The hub decides nothing about the queue. Which gateway runs what follows from the records alone, by the rules of the
//	peer network, and without the hub every gateway goes on with its own jobs.
//
// Inputs / trust boundaries: a member's request is untrusted to the hub. The hub's answer is trusted for who brought a
//
//	record, never for its content.
//
// Outputs: records in the memory of the hub and of its members; nothing on disk.
// Security controls (CWE-285, CWE-345, CWE-347, CWE-400, CWE-613, CWE-770, CWE-807; NIST AC-3, SC-5, SI-7):
//   - CWE-285 / NIST AC-3: off by default at both ends; only approved members at trust "trusted", checked at every call.
//   - CWE-613: when a member loses that trust, its records leave the hub's store before the next answer, and the new epoch
//     makes every other member forget them too.
//   - CWE-347 / CWE-345: every record is verified at the hub and again at each member (benchnet.Store). The answer is
//     signed with the hub's command key and names the request that it answers.
//   - CWE-807: the label of who brought a record comes from the member's session, never from its request.
//   - CWE-400 / CWE-770: caps on records and bytes per call, calls per member and calls per round; the store has caps per
//     member, so one member cannot push out what another one brought before its own records are gone.
//   - CWE-117: only counts and codes of a fixed form are logged.
//
// Dependencies: benchnet of the node module (the store); internal/federation (envelopes); standard library otherwise.
// =============================================================================
package gateway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// fedBenchQueueFeature in the hello answer says that the hub keeps the shared queue.
	fedBenchQueueFeature = "bench_queue_v1"
	// benchFedQueueURL is the value of GATEWAY_BENCH_SWARM_URL that names the federation instead of a runtime.
	benchFedQueueURL = "federation"

	benchSyncPath    = "/v1/member/bench/sync"
	benchSyncType    = "bench_sync"
	benchSyncRecords = 256       // records per call, each way
	benchSyncBytes   = 512 << 10 // their bytes; twice the largest record
	benchSyncMax     = 1 << 20   // bytes of a request and of an answer: enough for benchSyncBytes, twice in base64
	benchSyncPages   = 60        // calls of one member in a round
	benchSyncPause   = 100 * time.Millisecond
	benchSyncRetry   = 5 * time.Second // the next round after one without a link to the hub
)

var (
	benchSyncIDRe   = regexp.MustCompile(`^[0-9a-f]{16}$`)         // a run or an epoch
	benchSyncFromRe = regexp.MustCompile(`^(hub|m-[0-9a-f]{12})$`) // who brought a record
)

// benchMemberLabel names a member as the origin of records, as elsewhere in the federation.
func benchMemberLabel(memberID string) string { return "m-" + memberID[:12] }

// benchFedQueueHub says whether this gateway, a hub, keeps the shared queue.
func (f FabricConfig) benchFedQueueHub() bool { return f.BenchFederationHub == "queue" }

// benchSwarmFederated says whether the relay works with the queue of the federation instead of a nexus-runtime.
func (f FabricConfig) benchSwarmFederated() bool { return f.BenchSwarmURL == benchFedQueueURL }

// validateBenchFedQueue checks the settings of the shared queue against those of the federation. The others are checked
// in validateBenchFed and validateBenchSwarm.
//
// SECURITY: fail closed at start (NIST CM-6). A hub that this gateway finds by itself may not decide what its providers
// run (CWE-807).
func validateBenchFedQueue(c *Config) error {
	f := &c.Fabric
	switch {
	case f.benchFedQueueHub() && c.FederationHub != "on":
		return errors.New("GATEWAY_BENCH_FEDERATION_HUB=queue needs GATEWAY_FEDERATION_HUB=on")
	case !f.benchSwarmFederated() || !(f.benchSwarmExport() || f.benchSwarmImport()) || f.benchFedQueueHub():
		return nil // a hub works with its own store
	case c.Federation != "on" || c.PublicOffer:
		return errors.New("GATEWAY_BENCH_SWARM_URL=federation needs GATEWAY_FEDERATION=on with a hub that you chose, or GATEWAY_BENCH_FEDERATION_HUB=queue on the hub itself")
	case c.MaxBodyBytes < benchSyncMax:
		return errors.New("GATEWAY_BENCH_SWARM_URL=federation needs GATEWAY_MAX_BODY_BYTES of at least 1048576 (the hub's answers)")
	}
	return nil
}

// benchSyncIn is the request of a member.
type benchSyncIn struct {
	Run     string   `json:"run"`     // this run of the member: what it brought in an earlier one it may have lost
	Epoch   string   `json:"epoch"`   // the epoch that After belongs to, "" at the first call
	After   uint64   `json:"after"`   // up to here the member has the hub's records
	Records [][]byte `json:"records"` // new ones for the hub
}

// benchSyncOut is the hub's answer.
type benchSyncOut struct {
	Run     string            `json:"run"` // of the request
	Epoch   string            `json:"epoch"`
	From    uint64            `json:"from"` // After of the request, or 0 when that place was one of another epoch
	Next    uint64            `json:"next"`
	More    bool              `json:"more"`
	Records []benchSyncRecord `json:"records"`
	Refused map[string]int    `json:"refused"` // records of the request that the hub does not keep, by code
}

type benchSyncRecord struct {
	From   string `json:"from"` // "hub" or the label of a member
	Record []byte `json:"record"`
}

// ---- hub

// benchFedQueue is the hub's side of the shared queue.
type benchFedQueue struct {
	store *benchnet.Store
	calls *RateLimiter // by member id

	mu   sync.Mutex
	runs map[string]string // member id -> the run it called from last (for the log)
}

func newBenchFedQueue() *benchFedQueue {
	return &benchFedQueue{store: benchnet.NewStore(sharepkg.PolicyFromEnv(), time.Now),
		calls: NewRateLimiter(1, benchSyncPages, MonoClock, hubMaxMembers), runs: map[string]string{}}
}

// benchRelayStore returns the store that this gateway's relay works with: on the hub the shared one, on a member an empty
// copy of it, and nil when a nexus-runtime has the records.
func (g *Gateway) benchRelayStore() *benchnet.Store {
	switch {
	case !g.Cfg.Fabric.benchSwarmFederated():
		return nil
	case g.benchQ != nil:
		return g.benchQ.store
	}
	return benchnet.NewStore(sharepkg.PolicyFromEnv(), time.Now)
}

// benchQueueMember says whether mem may take part in the shared queue.
func benchQueueMember(mem hubMember) bool { return mem.Status == "approved" && mem.Trust == "trusted" }

// forget takes away what came from members that may no longer take part.
//
// SECURITY: called before every answer and before the hub's own round, so a decision of the operator holds at once
// (CWE-613, NIST AC-2(3)).
func (q *benchFedQueue) forget(h *fedHub) {
	keep := map[string]bool{"": true} // what the hub brought itself
	h.mu.Lock()
	for id, mem := range h.members {
		if benchQueueMember(mem) {
			keep[benchMemberLabel(id)] = true
		}
	}
	h.mu.Unlock()
	if n := q.store.Drop(func(label string) bool { return !keep[label] }); n > 0 {
		h.audit("bench_queue_forgot", "", Map{"records": n})
	}
}

// newRun says whether member id calls from another run than before.
func (q *benchFedQueue) newRun(id, run string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.runs[id] == run {
		return false
	}
	if len(q.runs) >= hubMaxMembers {
		clear(q.runs) // members come and go: bounded memory (CWE-770)
	}
	q.runs[id] = run
	return true
}

// benchQueueFeatures adds bench_queue_v1 to the hello answer of a hub that keeps the shared queue.
func (h *fedHub) benchQueueFeatures(features []string) []string {
	if h.g.benchQ != nil {
		features = append(features, fedBenchQueueFeature)
	}
	return features
}

// benchSync answers POST /v1/member/bench/sync: it keeps the member's new records and returns those that the member does
// not have yet.
//
// SECURITY: see the file header. The checks go from cheap to expensive.
func (h *fedHub) benchSync(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	q := h.g.benchQ
	if q == nil {
		return newErr(403, "this hub keeps no shared benchmark queue", "bench_queue_off")
	}
	h.mu.Lock()
	mem := h.members[l.memberID]
	h.mu.Unlock()
	if !benchQueueMember(mem) {
		return newErr(403, "only approved members at trust \"trusted\" share the benchmark queue", "not_trusted")
	}
	if ok, wait := q.calls.Allow(l.memberID, 0, 0); !ok {
		e := newErr(429, "too many calls to the shared benchmark queue", "rate_limit_exceeded")
		e.retry = wait
		return e
	}
	raw, e := readRawBody(w, r, benchSyncMax)
	if e != nil {
		return e
	}
	var in benchSyncIn
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF || !benchSyncIDRe.MatchString(in.Run) ||
		(in.Epoch != "" && !benchSyncIDRe.MatchString(in.Epoch)) || len(in.Records) > benchSyncRecords {
		return newErr(400, "invalid benchmark queue request", "invalid_request")
	}
	q.forget(h)
	from := benchnet.Origin{Label: benchMemberLabel(l.memberID), Run: in.Run}
	refused := map[string]int{}
	for _, rec := range in.Records {
		if len(rec) > benchFedMaxRecord {
			refused["too_big"]++ // an answer has no room for it
		} else if _, err := q.store.Add(rec, from); err != nil {
			refused[benchSyncCode(err.Error())]++
		}
	}
	// What the member brought in this run of its own it has. What it brought in an earlier one it gets back.
	p := q.store.Since(in.Epoch, in.After, benchSyncRecords, benchSyncBytes, func(x *benchnet.Held) bool { return x.Origin == from })
	out := benchSyncOut{Run: in.Run, Epoch: p.Epoch, From: p.From, Next: p.Next, More: p.More, Records: []benchSyncRecord{}, Refused: refused}
	for _, x := range p.Recs {
		out.Records = append(out.Records, benchSyncRecord{From: cmp.Or(x.Origin.Label, "hub"), Record: x.Raw})
	}
	if q.newRun(l.memberID, in.Run) {
		h.audit("bench_queue_joined", l.memberID, Map{"records": q.store.Len()})
	}
	if len(refused) > 0 {
		h.audit("bench_queue_refused", l.memberID, Map{"codes": refused})
	}
	env, _ := h.sign(Map{"command_id": randHex(8), "type": benchSyncType, benchSyncType: out})
	send(w, 200, env, nil)
	return nil
}

// benchSyncCode returns code when it has the form of one, so nothing else gets into an answer or a log (CWE-117).
func benchSyncCode(code string) string {
	if hubCodeRe.MatchString(code) {
		return code
	}
	return "bad_record"
}

// ---- member

// benchFedLink is what a member's relay knows about the exchange with its hub. Only the relay's round uses it, so it
// needs no lock.
type benchFedLink struct {
	run   string // names this run of the gateway
	epoch string // of the hub's store, "" before the first answer
	after uint64 // up to here its records are in our copy

	sentEpoch string // place in our own store up to which the hub has seen our records
	sent      uint64
}

// news returns the next records for the hub: those that this gateway brought. At the first call there are none, because
// Run is "" for all of them, as is the epoch; the answer says which ones the hub has from an earlier run of this gateway.
func (l *benchFedLink) news(store *benchnet.Store) benchnet.Page {
	return store.Since(l.sentEpoch, l.sent, benchSyncRecords, benchSyncBytes, func(x *benchnet.Held) bool {
		return x.Origin.Label != "" || x.Origin.Run == l.epoch || len(x.Raw) > benchFedMaxRecord
	})
}

// restart begins a new copy of the hub's store, which is now in the given epoch: what came from others is forgotten.
func (l *benchFedLink) restart(store *benchnet.Store, epoch string) {
	store.Drop(func(label string) bool { return label != "" })
	*l = benchFedLink{run: l.run, epoch: epoch}
}

// noteBenchQueueHello remembers whether the hub keeps the shared queue. Caller holds m.mu.
func (m *fedMember) noteBenchQueueHello(features []string) {
	m.hubBenchQueue = slices.Contains(features, fedBenchQueueFeature)
}

// benchFedSync brings this gateway's copy of the shared queue up to date, and the hub's store with what is new here. The
// error is a fixed code; what was exchanged so far stays.
//
// SECURITY: a copy that is not complete is not used (the round ends), because a claim or a job that is missing would make
// this gateway do what another one is doing.
func (g *Gateway) benchFedSync(ctx context.Context) error {
	if g.benchQ != nil {
		g.benchQ.forget(g.hub) // the hub's store is the shared one
		return nil
	}
	m, l, store := g.fed, &g.benchSwarm.link, g.benchSwarm.store
	m.mu.Lock()
	tok, hubID, has := m.session, m.hubID, m.hubBenchQueue
	m.mu.Unlock()
	switch {
	case tok == "":
		return errors.New("not_connected")
	case !has:
		l.restart(store, "")
		return errors.New("hub_has_no_queue")
	}
	for page := 0; page < benchSyncPages; page++ {
		if page > 0 {
			select {
			case <-ctx.Done():
				return errors.New("out_of_time")
			case <-time.After(benchSyncPause):
			}
		}
		news := l.news(store)
		out, err := m.benchSyncCall(ctx, tok, hubID, l, news.Recs)
		if err != nil {
			if err.Error() == "not_trusted" {
				l.restart(store, "") // SECURITY: no longer one of them (CWE-613)
			}
			return err
		}
		if out.Epoch != l.epoch {
			l.restart(store, out.Epoch)
		} else {
			l.sentEpoch, l.sent = news.Epoch, news.Next
		}
		bad := 0
		for _, x := range out.Records {
			from := benchnet.Origin{Label: x.From}
			if x.From == benchMemberLabel(m.memberID) {
				from = benchnet.Origin{Run: l.epoch} // ours, from an earlier run
			}
			if _, err := store.Add(x.Record, from); err != nil {
				bad++
			}
		}
		l.after = out.Next
		if bad > 0 || len(out.Refused) > 0 {
			codes := map[string]int{}
			for c, n := range out.Refused {
				codes[benchSyncCode(c)] += n
			}
			m.audit("bench_queue_refused", "", "", Map{"by_hub": codes, "from_hub": bad})
		}
		if !out.More && len(l.news(store).Recs) == 0 {
			return nil
		}
	}
	return errors.New("sync_unfinished")
}

// benchSyncCall is one exchange with the hub: recs go there, the answer is returned. The error is a fixed code.
//
// SECURITY: the answer must be signed by the hub (CWE-345) and be the one to this request: made for this run, and a
// continuation of the place that was asked for, or the beginning of another epoch (CWE-294).
func (m *fedMember) benchSyncCall(ctx context.Context, tok, hubID string, l *benchFedLink, recs []*benchnet.Held) (*benchSyncOut, error) {
	in := benchSyncIn{Run: l.run, Epoch: l.epoch, After: l.after, Records: make([][]byte, 0, len(recs))}
	for _, x := range recs {
		in.Records = append(in.Records, x.Raw)
	}
	st, data, err := m.call(ctx, benchSyncPath, tok, in, benchSyncMax)
	switch {
	case err != nil:
		return nil, err // a fixed code (errFed)
	case st == 401:
		return nil, errors.New("not_connected") // the next heartbeat joins again
	case st == 403:
		return nil, errors.New("not_trusted")
	case st == 429:
		return nil, errors.New("hub_busy")
	case st != 200:
		return nil, errors.New("hub_refused")
	}
	cmd, code := m.hubVerifier().verify(data, hubID, m.now().Unix())
	if code != "" || cmd["type"] != benchSyncType {
		return nil, errors.New("bad_hub_answer")
	}
	body, _ := json.Marshal(cmd[benchSyncType]) // it was JSON a moment ago
	var out benchSyncOut
	if json.Unmarshal(body, &out) != nil || out.Run != l.run || !benchSyncIDRe.MatchString(out.Epoch) ||
		len(out.Records) > benchSyncRecords || out.Next < out.From ||
		(out.Epoch == l.epoch && out.From != l.after) || (out.Epoch != l.epoch && out.From != 0) ||
		slices.ContainsFunc(out.Records, func(x benchSyncRecord) bool { return !benchSyncFromRe.MatchString(x.From) }) {
		return nil, errors.New("bad_hub_answer")
	}
	return &out, nil
}

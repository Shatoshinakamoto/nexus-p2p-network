package peerhost

// provider.go -- the computer that lends space: who may store here, what is kept, and who may read which block.
//
// Purpose: owners on a list send blocks and then ask for a HOLD on a release. A block without a hold is removed after an hour.
// A provider can also FOLLOW a public site: it fetches new releases from other providers by itself and keeps serving
// the site when its owner is offline.
//
// Inputs / trust boundaries: every request comes from another person's computer, known only by its key. The settings and
// the state folder are the provider's own. Outputs: blocks and heads, and one log line per change of a hold.
//
// Security controls:
//   - CWE-862 / CWE-639 / NIST AC-3: storing needs a place on the owner list; a private block is shown only to its owner, and
//     to others it looks like a block that is not here (CWE-204); a hold belongs to the key that made it, until the
//     key that signed the release asks for it (claim.go).
//   - CWE-770 / CWE-400: space per owner, blocks and bytes per request, requests at once and places on the lists with a share for
//     each owner (gate.go), a time limit for slow readers, and the limits of limits.go.
//   - CWE-294: the highest release number seen is kept on disk, also after a hold ends, and a lower one is refused.
//   - CWE-345: blocks by hash, heads by signature, and a hold only when every block is really here.
//   - CWE-918: a provider connects only to the peers in its own settings, never to an address from a request.
//   - CWE-532 / NIST AU-2, AU-3: logs carry ids and numbers, never addresses or content.
//
// Dependencies: Go standard library, sharestore, transport.go.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	graceTime   = time.Hour // how long a block may wait for its hold
	maxHoldBody = 16 << 20
	maxHolds    = 10_000
	maxSeen     = 100_000  // release numbers kept on disk, also of ended holds (CWE-770)
	followed    = "follow" // the owner name of holds this provider made for itself
)

// Owner is a person who may store here, and how much.
type Owner struct {
	Key      string `json:"key"`
	MaxBytes int64  `json:"max_bytes"`
}

// Follow is a public site this provider keeps a copy of. MaxBytes caps one release.
type Follow struct {
	Site     string   `json:"site"`
	From     []string `json:"from"`
	MaxBytes int64    `json:"max_bytes"`
}

// ProviderOptions sets up a provider. Dir holds its state (holds, release numbers, today's count).
type ProviderOptions struct {
	Dir     string
	Pool    *Pool
	Meter   *Meter
	Owners  []Owner
	Refused []string // site ids this provider never holds or shows
	Follows []Follow
	Connect Connector
	Prices  Prices // what owners are asked for storage and traffic; zero: free (money.go)
	Uploads int    // block uploads and downloads at once (default 16), and as many again for people who are no owners
	Logf    func(format string, args ...any)
	Now     func() time.Time
}

// hold is one kept release.
type hold struct {
	Owner  string          `json:"owner"`
	Head   json.RawMessage `json:"head"`
	Blocks []string        `json:"blocks"` // every block, list blocks included
	Bytes  int64           `json:"bytes"`

	head Head
	cids []sharestore.CID
	site *siteIndex // public sites only
}

type waiting struct {
	size int64
	at   time.Time
}

// Provider keeps blocks for others.
type Provider struct {
	lookupTXT func(context.Context, string) ([]string, error) // nil: the system's resolver; tests set it

	opt     ProviderOptions
	owners  map[string]int64
	refused *refusals
	// SECURITY: people without space here have places of their own, so new keys, which cost nothing, cannot take those of the
	// owners (CWE-400).
	members, visitors *gate

	mu      sync.Mutex
	holds   map[string]*hold
	seen    map[string]int64                      // site or vault id -> highest release number
	firsts  map[string]int                        // owner -> how many ids of seen came from them
	readers map[sharestore.CID]map[string]int     // block -> owner (or "" for public) -> holds that need it
	pending map[string]map[sharestore.CID]waiting // owner -> blocks that wait for a hold
	guests  map[string]Guest                      // key -> who lets it in and how much (guests.go)
	inboxes map[string]*inbox                     // name -> what waits in it (inbox.go)
	making  sync.Mutex                            // one change of holds at a time

	maxHolds, maxSeen int // the constants; smaller in tests
}

// NewProvider checks opt and loads the state.
func NewProvider(opt ProviderOptions) (*Provider, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	if opt.Uploads == 0 {
		opt.Uploads = 16
	}
	if opt.Pool == nil || opt.Meter == nil || opt.Uploads < 1 || opt.Uploads > 256 || len(opt.Owners) > 10_000 || len(opt.Follows) > 1000 || !opt.Prices.valid() {
		return nil, errors.New("bad provider settings")
	}
	p := &Provider{opt: opt, owners: map[string]int64{}, refused: &refusals{fixed: map[string]bool{}, file: refusalsFile(opt.Dir)}, members: newGate(opt.Uploads), visitors: newGate(opt.Uploads),
		holds: map[string]*hold{}, seen: map[string]int64{}, firsts: map[string]int{}, readers: map[sharestore.CID]map[string]int{},
		pending: map[string]map[sharestore.CID]waiting{}, guests: map[string]Guest{}, inboxes: map[string]*inbox{},
		maxHolds: maxHolds, maxSeen: maxSeen}
	if err := p.people(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(p.holdDir(), 0o700); err != nil {
		return nil, errors.New("the state folder cannot be made")
	}
	// SECURITY: a list that cannot be read stops the start; without it a refused site could be shown again (CWE-636).
	if _, err := Refusals(opt.Dir); err != nil {
		return nil, err
	}
	if err := p.load(); err != nil {
		return nil, err
	}
	p.dropRefused()
	return p, nil
}

// people checks the owners, the followed and the refused sites of the settings.
func (p *Provider) people() error {
	for _, o := range p.opt.Owners {
		if b, err := hex.DecodeString(o.Key); err != nil || len(b) != 32 || strings.ToLower(o.Key) != o.Key || o.MaxBytes < 1 || p.owners[o.Key] != 0 {
			return errors.New("every owner needs a key of 64 small hex characters, listed once, and max_bytes")
		}
		p.owners[o.Key] = o.MaxBytes
	}
	for _, id := range p.opt.Refused {
		if _, err := ParseSiteID(id); err != nil {
			return errors.New("refused_sites must be site ids")
		}
		p.refused.fixed[id] = true
	}
	for _, f := range p.opt.Follows {
		if _, err := ParseSiteID(f.Site); err != nil || f.MaxBytes < 1 || len(f.From) == 0 || len(f.From) > 16 {
			return errors.New("every followed site needs its id, 1 to 16 providers in from, and max_bytes")
		}
		for _, s := range f.From {
			if _, err := ParsePeer(s); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *Provider) holdDir() string { return filepath.Join(p.opt.Dir, "holds") }

func (p *Provider) firstsFile() string { return filepath.Join(p.opt.Dir, "seen_by.json") }

// load reads the holds and release numbers of the last run. A file that does not check is left on disk and not used.
func (p *Provider) load() error {
	if b, err := os.ReadFile(filepath.Join(p.opt.Dir, "seen.json")); err == nil {
		// SECURITY: without the release numbers an old release could come back, so a damaged file stops the start (CWE-636).
		if strictJSON(b, &p.seen) != nil {
			return errors.New("seen.json in the state folder is damaged")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("seen.json in the state folder cannot be read")
	}
	if b, err := os.ReadFile(p.firstsFile()); err == nil {
		if strictJSON(b, &p.firsts) != nil || p.firsts == nil {
			return errors.New("seen_by.json in the state folder is damaged")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("seen_by.json in the state folder cannot be read")
	}
	if err := errors.Join(p.loadGuests(), p.loadInboxes()); err != nil {
		return err
	}
	ents, err := os.ReadDir(p.holdDir())
	if err != nil {
		return errors.New("the state folder cannot be read")
	}
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if _, err := ParseSiteID(id); !ok || err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(p.holdDir(), e.Name()))
		h := &hold{}
		if err != nil || len(b) > 2*maxHoldBody || strictJSON(b, h) != nil || p.prepare(h) != nil || h.head.ID != id {
			p.opt.Logf("peerhost hold=%s outcome=not_loaded", id)
			continue
		}
		p.seen[id] = max(p.seen[id], h.head.Seq)
		p.put(id, h)
	}
	return nil
}

// prepare fills the fields that are not stored: the opened head, the CIDs and the index of a site.
func (p *Provider) prepare(h *hold) error {
	var err error
	if h.head, err = OpenHead(h.Head, 0); err != nil {
		return err
	}
	if h.cids, err = parseCIDs(h.Blocks); err != nil {
		return err
	}
	if h.head.Kind == KindSite {
		list, err := readList(p.opt.Pool, h.head)
		if err != nil {
			return err
		}
		r, err := ParseRelease(list)
		if err != nil {
			return err
		}
		h.site = newSiteIndex(h.head, r)
	}
	return nil
}

// put makes h the hold of id in memory. Callers hold p.mu, except during load.
func (p *Provider) put(id string, h *hold) {
	if old := p.holds[id]; old != nil {
		p.count(old, -1)
	}
	if h == nil {
		delete(p.holds, id)
		return
	}
	p.holds[id] = h
	p.count(h, 1)
}

func (p *Provider) count(h *hold, d int) {
	reader := h.Owner
	if h.head.Kind == KindSite {
		reader = "" // everybody
	}
	for _, c := range h.cids {
		p.countReader(c, reader, d)
	}
}

// countReader notes d more uses of block c for reader.
func (p *Provider) countReader(c sharestore.CID, reader string, d int) {
	m := p.readers[c]
	if m == nil {
		m = map[string]int{}
		p.readers[c] = m
	}
	if m[reader] += d; m[reader] == 0 {
		delete(m, reader)
	}
	if len(m) == 0 {
		delete(p.readers, c)
	}
}

// view is the store as one peer may see it.
type view struct {
	p    *Provider
	peer string
}

func (v view) may(c sharestore.CID) bool {
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	m := v.p.readers[c]
	if m[""] > 0 || m[v.peer] > 0 {
		return true
	}
	_, ok := v.p.pending[v.peer][c]
	return ok
}

// Has and Read answer "no" for a block of somebody else, the same as for one that is not here (CWE-204).
func (v view) Has(c sharestore.CID) bool { return v.may(c) && v.p.opt.Pool.Has(c) }
func (v view) Read(c sharestore.CID) ([]byte, bool) {
	if !v.may(c) {
		return nil, false
	}
	return v.p.opt.Pool.Read(c)
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, code)
}

// Handler answers the peer protocol. It must run behind listenDevices, which proves who the peer is.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+pathExchange, p.exchange)
	mux.HandleFunc("PUT "+pathBlocks+"{cid}", p.putBlock)
	mux.HandleFunc("PUT "+pathHolds+"{id}", p.putHold)
	mux.HandleFunc("DELETE "+pathHolds+"{id}", p.dropHold)
	mux.HandleFunc("GET "+pathHeads+"{id}", p.getHead)
	mux.HandleFunc("GET "+pathStatus, p.status)
	mux.HandleFunc("PUT "+pathGuests+"{key}", p.putGuest)
	mux.HandleFunc("DELETE "+pathGuests+"{key}", p.dropGuest)
	mux.HandleFunc("PUT "+pathInboxes+"{token}", p.makeInbox)
	mux.HandleFunc("POST "+pathInboxes+"{token}", p.putAnswer)
	mux.HandleFunc("POST "+pathInboxes+"{token}/taken", p.takeAnswers)
	mux.HandleFunc("DELETE "+pathInboxes+"{token}", p.dropInbox)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SECURITY: no key, no answer; the listener makes sure there is one, this is the second check (CWE-306).
		if peerOf(r) == "" {
			refuse(w, http.StatusForbidden, "no_key")
			return
		}
		answerWithin(w, peerAnswerIn)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func (p *Provider) exchange(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4+sharestore.MaxHave*65))
	if err != nil {
		refuse(w, http.StatusRequestEntityTooLarge, "too_big")
		return
	}
	access := sharestore.Busy
	if leave, ok := p.enter(peerOf(r)); ok {
		defer leave()
		if p.opt.Meter.OpenFor(lendlimits.Storage) {
			access = sharestore.Allow
		}
	}
	ans := sharestore.Serve(view{p, peerOf(r)}, body, access)
	w.Header().Set("Content-Type", defaultType)
	_, _ = meteredWriter{w, p.opt.Meter, r.Context().Done()}.Write(ans)
}

// enter takes one of the places for requests at once. The guests of an owner use the owner's share.
func (p *Provider) enter(key string) (leave func(), ok bool) {
	p.mu.Lock()
	known, payer := p.limit(key) > 0, p.payer(key)
	p.mu.Unlock()
	if known {
		return p.members.enter(payer)
	}
	return p.visitors.enter(key)
}

// used is what the holds, inboxes and waiting blocks of owner and of owner's guests take. Two holds that share a block count it twice:
// simple, and never too little. Callers hold p.mu.
func (p *Provider) used(owner string) (n int64) {
	for _, h := range p.holds {
		if h.Owner == owner || p.payer(h.Owner) == owner {
			n += h.Bytes
		}
	}
	for _, b := range p.inboxes {
		if b.Owner == owner {
			n += b.bytes()
		}
	}
	for k, m := range p.pending {
		if k == owner || p.payer(k) == owner {
			for _, x := range m {
				n += x.size
			}
		}
	}
	return n
}

func (p *Provider) status(w http.ResponseWriter, r *http.Request) {
	o := peerOf(r)
	p.mu.Lock()
	st := Status{Used: p.used(o), Limit: p.limit(o)}
	p.mu.Unlock()
	st.Open = p.opt.Meter.OpenFor(lendlimits.Storage)
	if st.Limit > 0 && p.opt.Prices != (Prices{}) { // only somebody who may store here is asked for money
		s := signPrices(p.opt.Connect.Key, o, p.opt.Prices, p.opt.Now())
		st.Price = &s
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(st)
}

func (p *Provider) putBlock(w http.ResponseWriter, r *http.Request) {
	owner := peerOf(r)
	p.mu.Lock()
	limit := p.limit(owner)
	p.mu.Unlock()
	c, err := sharestore.ParseCID(r.PathValue("cid"))
	switch {
	case limit == 0: // SECURITY: storing is for listed owners only (CWE-862)
		refuse(w, http.StatusForbidden, "not_an_owner")
		return
	case err != nil || c.Codec != sharestore.CodecRaw:
		refuse(w, http.StatusBadRequest, "bad_cid")
		return
	case r.ContentLength < 0 || r.ContentLength > sharestore.MaxBlock:
		refuse(w, http.StatusRequestEntityTooLarge, "too_big")
		return
	}
	leave, ok := p.enter(owner)
	if !ok {
		refuse(w, http.StatusServiceUnavailable, "busy")
		return
	}
	defer leave()
	// SECURITY: the space is booked before the bytes are read, so many uploads at once cannot pass the cap (CWE-367, CWE-770).
	p.mu.Lock()
	_, again := p.pending[owner][c]
	if !again && !p.fits(owner, r.ContentLength) {
		p.mu.Unlock()
		refuse(w, http.StatusInsufficientStorage, "owner_full")
		return
	}
	if p.pending[owner] == nil {
		p.pending[owner] = map[sharestore.CID]waiting{}
	}
	if !again {
		p.pending[owner][c] = waiting{r.ContentLength, p.opt.Now()}
	}
	p.mu.Unlock()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sharestore.MaxBlock))
	code := "read_failed"
	if err == nil && int64(len(body)) == r.ContentLength {
		code = ""
		// The sender must know the content: a hash alone gives nobody a claim on another person's block.
		if !c.Verify(body) {
			code = "bad_block"
		} else if err := p.opt.Pool.Write(c, body); err != nil {
			code = err.Error()
		}
	}
	if code != "" {
		if !again {
			p.mu.Lock()
			delete(p.pending[owner], c)
			p.mu.Unlock()
		}
		status := http.StatusBadRequest
		if code == "store_full" {
			status = http.StatusInsufficientStorage
		} else if code == "closed" {
			status = http.StatusServiceUnavailable
		}
		refuse(w, status, code)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (p *Provider) putHold(w http.ResponseWriter, r *http.Request) {
	owner := peerOf(r)
	p.mu.Lock()
	limit := p.limit(owner)
	p.mu.Unlock()
	if limit == 0 {
		refuse(w, http.StatusForbidden, "not_an_owner")
		return
	}
	leave, ok := p.enter(owner) // SECURITY: a request can be 16 MiB, so these are counted too (CWE-770)
	if !ok {
		refuse(w, http.StatusServiceUnavailable, "busy")
		return
	}
	defer leave()
	var req holdRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHoldBody))
	if err != nil || strictJSON(body, &req) != nil || len(req.Blocks) > maxVaultBlocks {
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	}
	if status, code := p.keep(owner, r.PathValue("id"), req); code != "" {
		refuse(w, status, code)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// keep checks a release and makes it the hold of id.
func (p *Provider) keep(owner, id string, req holdRequest) (int, string) {
	// One at a time: the checks below read the disk, and two releases of one site must not pass them side by side.
	p.making.Lock()
	defer p.making.Unlock()
	head, err := OpenHead(req.Head, p.opt.Now().Unix())
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	if head.ID != id {
		return http.StatusBadRequest, "wrong_id"
	}
	if p.refused.has(id) {
		return http.StatusForbidden, "site_refused"
	}
	p.mu.Lock()
	old, seen, full := p.holds[id], p.seen[id], p.full(owner, id)
	p.mu.Unlock()
	switch {
	case full:
		return http.StatusInsufficientStorage, "too_many_holds"
	// SECURITY: a hold belongs to the key that made it (CWE-639). Anybody can copy the signed head of a public site, so the one
	// who holds the key of the site itself goes first.
	case old != nil && old.Owner != owner && !p.claimed(owner, head, req.Proof):
		return http.StatusConflict, "held_for_another_key"
	case head.Seq < seen: // SECURITY: never back to an older release (CWE-294)
		return http.StatusConflict, "older_release"
	case old != nil && head.Seq == seen && string(old.Head) != string(req.Head):
		return http.StatusConflict, "same_number_other_release"
	}
	h := &hold{Owner: owner, Head: req.Head, head: head}
	list, _ := parseCIDs(head.List)
	mine := view{p, owner}
	if head.Kind == KindSite {
		if len(req.Blocks) != 0 {
			return http.StatusBadRequest, "bad_request"
		}
		for _, c := range list {
			if !mine.Has(c) {
				return http.StatusConflict, "blocks_missing"
			}
		}
		raw, err := readList(p.opt.Pool, head)
		if err != nil {
			return http.StatusConflict, "blocks_missing"
		}
		rel, err := ParseRelease(raw)
		if err != nil {
			return http.StatusBadRequest, "bad_release"
		}
		h.cids, h.site = append(list, rel.blocks()...), newSiteIndex(head, rel)
	} else {
		more, err := parseCIDs(req.Blocks)
		if err != nil {
			return http.StatusBadRequest, "bad_cid"
		}
		h.cids = append(list, more...)
	}
	seenCID := make(map[sharestore.CID]bool, len(h.cids))
	uniq := h.cids[:0]
	for _, c := range h.cids {
		if seenCID[c] {
			continue
		}
		seenCID[c] = true
		uniq = append(uniq, c)
		// SECURITY: only blocks this owner sent, already holds, or that are public, and that are really on the disk.
		n, ok := p.opt.Pool.Size(c)
		if !ok || !mine.may(c) {
			return http.StatusConflict, "blocks_missing"
		}
		h.Bytes += n
	}
	h.cids, h.Blocks = uniq, cidTexts(uniq)
	p.mu.Lock()
	defer p.mu.Unlock()
	more := h.Bytes
	if old != nil && old.Owner == owner { // the space of another key does not become free for this one
		more -= old.Bytes
	}
	for _, c := range h.cids { // these stop waiting now
		more -= p.pending[owner][c].size
	}
	if owner != followed && !p.fits(owner, more) {
		return http.StatusInsufficientStorage, "owner_full"
	}
	text, err := json.Marshal(h)
	if err != nil {
		return http.StatusInternalServerError, "write_failed"
	}
	// The number goes to the disk first: after a crash between the two writes an older release is still refused.
	if p.seen[id] == 0 {
		p.firsts[p.payer(owner)]++
	}
	p.seen[id] = head.Seq
	if p.saveSeen() != nil || writeFile(filepath.Join(p.holdDir(), id+".json"), text) != nil {
		return http.StatusInternalServerError, "write_failed"
	}
	for _, c := range h.cids {
		delete(p.pending[owner], c)
	}
	if old != nil && old.Owner != owner {
		p.opt.Logf("peerhost hold=%s from=%s to=%s outcome=claimed", id, old.Owner, owner)
	}
	p.put(id, h)
	p.opt.Logf("peerhost hold=%s kind=%s release=%d bytes=%d outcome=kept", id, head.Kind, head.Seq, h.Bytes)
	return 0, ""
}

// full says whether the lists of the provider have no place for one more hold, or one more id, of owner. Callers hold p.mu.
func (p *Provider) full(owner, id string) bool {
	if p.holds[id] != nil {
		return false
	}
	names := slices.Collect(maps.Keys(p.owners))
	if len(p.opt.Follows) > 0 {
		names = append(names, followed)
	}
	owner = p.payer(owner)
	if p.seen[id] == 0 && !fair(owner, p.firsts, names, len(p.seen), p.maxSeen) {
		return true
	}
	by := map[string]int{}
	for _, h := range p.holds {
		by[p.payer(h.Owner)]++
	}
	return !fair(owner, by, names, len(p.holds), p.maxHolds)
}

// saveSeen writes who added how many ids, then the ids with their numbers. Callers hold p.mu.
func (p *Provider) saveSeen() error {
	b, err := json.Marshal(p.firsts)
	if err != nil {
		return err
	}
	if err := writeFile(p.firstsFile(), b); err != nil {
		return err
	}
	if b, err = json.Marshal(p.seen); err != nil {
		return err
	}
	return writeFile(filepath.Join(p.opt.Dir, "seen.json"), b)
}

func (p *Provider) dropHold(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p.making.Lock()
	defer p.making.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.holds[id]
	if h == nil || h.Owner != peerOf(r) { // SECURITY: the same answer for "not here" and "not yours" (CWE-204)
		refuse(w, http.StatusNotFound, "not_held")
		return
	}
	if !p.endHold(id) {
		refuse(w, http.StatusInternalServerError, "write_failed")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// endHold forgets the hold id, on the disk first. id is a key of the map, so it is a checked site id and safe as a file name
// (CWE-22). Callers hold p.making and p.mu.
func (p *Provider) endHold(id string) bool {
	if err := os.Remove(filepath.Join(p.holdDir(), id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	p.put(id, nil)
	p.opt.Logf("peerhost hold=%s outcome=dropped", id)
	return true
}

func (p *Provider) getHead(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	h := p.holds[r.PathValue("id")]
	p.mu.Unlock()
	if h == nil || p.refused.has(r.PathValue("id")) || (h.head.Kind != KindSite && h.Owner != peerOf(r)) {
		refuse(w, http.StatusNotFound, "not_held")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(h.Head)
}

// Clean removes blocks that no hold needs and that waited longer than an hour, and returns how many.
func (p *Provider) Clean() (int, error) {
	p.making.Lock()
	defer p.making.Unlock()
	held, err := p.opt.Pool.List()
	if err != nil {
		return 0, err
	}
	cut := p.opt.Now().Add(-graceTime)
	n := 0
	p.mu.Lock()
	defer p.mu.Unlock()
	for o, m := range p.pending {
		for c, x := range m {
			if x.at.Before(cut) {
				delete(m, c)
			}
		}
		if len(m) == 0 {
			delete(p.pending, o)
		}
	}
	waits := map[sharestore.CID]bool{}
	for _, m := range p.pending {
		for c := range m {
			waits[c] = true
		}
	}
	for _, b := range held {
		if len(p.readers[b.CID]) == 0 && !waits[b.CID] && b.ModTime.Before(cut) {
			p.opt.Pool.Remove(b.CID)
			n++
		}
	}
	return n, nil
}

// FollowOnce looks for a newer release of every followed site and copies it. A failure of one does not stop the others.
func (p *Provider) FollowOnce(ctx context.Context) {
	for _, f := range p.opt.Follows {
		if ctx.Err() != nil {
			return
		}
		if p.refused.has(f.Site) {
			continue
		}
		if err := p.follow(ctx, f); err != nil {
			p.opt.Logf("peerhost follow=%s outcome=failed reason=%q", f.Site, err.Error())
		}
	}
}

func (p *Provider) follow(ctx context.Context, f Follow) error {
	var sources []*Client
	for _, s := range f.From {
		peer, err := ParsePeer(s)
		if err != nil {
			return err
		}
		c := p.opt.Connect.NewClient(peer)
		defer c.Close()
		sources = append(sources, c)
	}
	raw, head, err := newestHead(ctx, f.Site, sources, p.opt.Now().Unix())
	if err != nil {
		return err
	}
	p.mu.Lock()
	old := p.holds[f.Site]
	p.mu.Unlock()
	if old != nil && old.head.Seq >= head.Seq {
		return nil
	}
	// SECURITY: the size is signed by the owner but not true for sure; it is a first check, the space is checked on writing.
	if head.Kind != KindSite || head.Size > f.MaxBytes {
		return errors.New("site_too_big")
	}
	list, err := parseCIDs(head.List)
	if err != nil {
		return err
	}
	dst := followStore{p, f.MaxBytes + maxListBlocks*ListChunk}
	if err := fetchAll(ctx, dst, list, sources); err != nil {
		return err
	}
	text, err := readList(p.opt.Pool, head)
	if err != nil {
		return err
	}
	rel, err := ParseRelease(text)
	if err != nil {
		return err
	}
	if err := fetchAll(ctx, dst, rel.blocks(), sources); err != nil {
		return err
	}
	_, code := p.keep(followed, f.Site, holdRequest{Head: raw})
	if code != "" {
		return errors.New(code)
	}
	return nil
}

// followStore books fetched blocks as waiting for a hold of the provider itself.
type followStore struct {
	p   *Provider
	max int64
}

func (s followStore) Has(c sharestore.CID) bool {
	// SECURITY: a private block of an owner here does not count: a release that names it must not make it public (CWE-639).
	if !(view{s.p, followed}).Has(c) {
		return false
	}
	s.book(c, 0) // so that keep accepts it and Clean leaves it
	return true
}
func (s followStore) Read(c sharestore.CID) ([]byte, bool) { return s.p.opt.Pool.Read(c) }

func (s followStore) book(c sharestore.CID, n int64) bool {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	m := s.p.pending[followed]
	if m == nil {
		m = map[sharestore.CID]waiting{}
		s.p.pending[followed] = m
	}
	var sum int64
	for _, x := range m {
		sum += x.size
	}
	if sum+n > s.max {
		return false
	}
	m[c] = waiting{n, s.p.opt.Now()}
	return true
}

func (s followStore) Write(c sharestore.CID, b []byte) error {
	if !s.book(c, int64(len(b))) {
		return errors.New("site_too_big")
	}
	return s.p.opt.Pool.Write(c, b)
}

// Run cleans up every ten minutes and follows sites every five until ctx ends.
func (p *Provider) Run(ctx context.Context) {
	p.FollowOnce(ctx)
	follow, clean := time.NewTicker(5*time.Minute), time.NewTicker(10*time.Minute)
	defer follow.Stop()
	defer clean.Stop()
	look := time.NewTicker(lookAgain)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			p.opt.Meter.Save()
			return
		case <-look.C:
			p.dropRefused()
		case <-follow.C:
			p.FollowOnce(ctx)
		case <-clean.C:
			if n, err := p.Clean(); err != nil || n > 0 {
				p.opt.Logf("peerhost clean removed=%d ok=%t", n, err == nil)
			}
		}
	}
}

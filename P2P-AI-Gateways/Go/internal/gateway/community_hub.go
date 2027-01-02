package gateway

// community_hub.go -- the gateway side of the NEXUS community sharing hub (plan row CSH-14; plan nexus-engine
// docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md, pointer docs/roadmap/COMMUNITY-SHARING-HUB.md, feature page
// docs/features/community-hub.md). Opt-in: GATEWAY_HUB=on (off by default; off = every route answers 404).
//
// Security summary: CWE-345/347 (signed manifests and leases verified on publish and on load), CWE-20 (allow-listed
// query values), CWE-400/770 (caps and rates), CWE-732 (owner-only storage), CWE-117/532 (log hygiene), NIST AC-3,
// AU-3, CM-7, SI-7.
//
// Purpose: NEXUS nodes share quorums, LoRA adapters, skills, router setups, prompts and models as signed
// `nexus-share-v1` packages. This hub lets anyone with a key list a package by its signed manifest, find listings
// (text, kind, category, publisher, mature switch), download the exact signed manifest text, and post signed
// provider leases ("I serve this package until ...") so readers can see how many peers keep it available. The bytes
// themselves travel between nodes (swarm block exchange, optional IPFS); the hub stores manifests and leases only.
//
//	POST   /v1/hub/listings                    {manifest}      list a signed manifest (201; 200 when already listed)
//	GET    /v1/hub/listings?q=&kind=&category=&publisher=&mature=&limit=&offset=   newest first
//	                      &needs_keepers=true                   only items too few promise to keep, fewest keepers first
//	GET    /v1/hub/listings/{cid}                              one listing + the signed manifest text + availability
//	GET    /v1/hub/listings/{cid}/leases                       active signed leases (readers verify them again)
//	DELETE /v1/hub/listings/{cid}                              uploader or admin
//	POST   /v1/hub/leases                      {lease}         post a provider lease for a listed manifest
//	POST   /v1/hub/votes                       {vote}          post a signed vote / "works with" report (hub_votes.go)
//	GET    /v1/hub/listings/{cid}/votes                        vote tally + signed vote texts (hub_votes.go)
//	GET    /v1/hub/manifests?after=&limit=&mature=             signed manifest texts in listing order (node sync)
//
// When the benchmark queue is on (GATEWAY_BENCH=on), a newly listed `model` package queues the automatic Quick
// benchmark jobs exactly like POST /v1/bench/auto (bench_sched.go, NBS-16): owned by the publisher key, ordered by
// the listing time, joined (not duplicated) when the same model is listed again.
//
// Inputs / trust boundaries: manifest and lease texts from any key holder (UNTRUSTED). The hub is never a trust
// anchor: readers (`nexus-share index-add`, the runtime, the desktop) re-verify every manifest and hash every block.
//
// Security controls:
//   - Opt-in, deny by default (NIST CM-7): 404 unless GATEWAY_HUB=on; every route needs a key; writes pass the
//     key's rate and quota (g.enforce).
//   - Authenticity and integrity (CWE-345, CWE-347, NIST SI-7): sharepkg.VerifyManifest / VerifyLease (canonical
//     text only, Ed25519 or hybrid Ed25519 + ML-DSA-65, NEXUS_REQUIRE_PQ) before anything is stored, and again when
//     the stored files are loaded; a changed file stops start-up instead of starting empty (CWE-636).
//   - Equivocation (NIST SI-7): one publisher key signing two different manifests for the same name and version is
//     refused (409 conflict); the first stays.
//   - Leases (CWE-613, Sybil): a lease must name a listed manifest and its root; one lease per provider key and
//     manifest, a newer one replaces the older; 64 providers per listing; only active leases are counted or served.
//   - Input validation (CWE-20, CWE-22): CIDs by sharepkg.ValidCID, query words length-capped and allow-listed;
//     file names are the CID text only.
//   - Resource limits (CWE-400, CWE-770): 256 KiB per manifest, 16 KiB per lease, 256 listings per key, 20,000
//     listings and 512 MiB per gateway, one listing per key per 2 s, 200 results per page.
//   - Privacy (CWE-200, CWE-359): no IPs or uploader ids in answers (uploader shown only to itself and admins as
//     "mine"); mature listings are hidden unless the reader asks for them.
//   - Logging (CWE-117, CWE-532, NIST AU-3): key id, CID, size and fixed words only.
//   - Output (CWE-79): JSON only with nosniff (server.send); READMEs are rendered by the clients' safe renderers.
//
// Dependencies: Go standard library; the node module's sharepkg (the Go reader of nexus-share records).

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hubMaxListingsKey = 256
	hubMaxListings    = 20000
	hubMaxTotalBytes  = 512 << 20
	hubMaxProviders   = 64
	hubPublishGap     = 2 * time.Second
	hubPageMax        = 200
	hubIndexFile      = "index.json"
	hubMaxIndexBytes  = 256 << 20
)

var (
	hubPathRe  = regexp.MustCompile(`^/v1/hub/listings/(b[a-z2-7]{58})(/leases|/votes|/car)?$`)
	hubWordRe  = regexp.MustCompile(`^[a-z0-9/-]{1,80}$`)
	hubHex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (f FabricConfig) hubOn() bool { return f.Hub == "on" }

// isCommunityHubRoute reports whether p is a hub route.
func isCommunityHubRoute(p string) bool {
	return p == "/v1/hub/listings" || p == "/v1/hub/leases" || p == "/v1/hub/votes" || p == "/v1/hub/manifests" ||
		strings.HasPrefix(p, "/v1/hub/listings/")
}

// hubListing is one listed manifest.
type hubListing struct {
	sharepkg.Listing
	Uploader string `json:"uploader"`
	AddedAt  int64  `json:"added_at"`
	// Origin is "" for a listing uploaded here, else the federation member it was learned from (CSH-15,
	// hub_federation.go). Learned listings stay in memory and are never re-shared.
	Origin string `json:"-"`
	seen   time.Time
	raw    []byte
}

// hubLease is one verified provider lease.
type hubLease struct {
	lease *sharepkg.Lease
	raw   []byte
}

type communityHub struct {
	mu          sync.Mutex
	dir         string
	listings    map[string]*hubListing
	order       []*hubListing // by AddedAt, then CID
	byNameVer   map[string]string
	leases      map[string]map[string]*hubLease // manifest CID -> provider key -> lease
	lastPublish map[string]time.Time
	totalBytes  int
	pubs        *hubPublishers                 // CSH-17 badge source; nil without contributor accounts (hub_publishers.go)
	votes       map[string]map[string]*hubVote // CSH-25: manifest CID -> voter key + target -> vote (hub_votes.go)
	voteBytes   int
	voteRate    map[string]*hubVoteWindow // API key id -> votes this hour
	mirror      *hubMirror                // CSH-14 package mirrors; nil unless GATEWAY_HUB_MIRROR=on (hub_mirror.go)
}

// hubIndex is the on-disk index (manifests live in manifests/<cid>.json).
type hubIndex struct {
	Listings []hubIndexEntry `json:"listings"`
	Leases   []string        `json:"leases"`
}

type hubIndexEntry struct {
	CID      string `json:"cid"`
	Uploader string `json:"uploader"`
	AddedAt  int64  `json:"added_at"`
}

// newCommunityHub opens the hub. dir "" keeps it in memory. Errors stop start-up (CWE-636).
func newCommunityHub(dir string, now time.Time) (*communityHub, error) {
	h := &communityHub{dir: dir, listings: map[string]*hubListing{}, byNameVer: map[string]string{},
		leases: map[string]map[string]*hubLease{}, lastPublish: map[string]time.Time{},
		votes: map[string]map[string]*hubVote{}, voteRate: map[string]*hubVoteWindow{}}
	if dir == "" {
		return h, nil
	}
	// SECURITY: owner-only folders, re-applied at every start (CWE-732; Windows DACL via accounts.RestrictDir).
	if err := os.MkdirAll(filepath.Join(dir, "manifests"), 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{dir, filepath.Join(dir, "manifests")} {
		if err := accounts.RestrictDir(d); err != nil {
			return nil, fmt.Errorf("community hub: make %s owner-only: %w", filepath.Base(d), err)
		}
	}
	if err := h.load(now); err != nil {
		return h, err
	}
	return h, h.loadVotes(now)
}

func nameVerKey(l *sharepkg.Listing) string { return l.Publisher + "\n" + l.Name + "\n" + l.Version }

// load reads the index and re-verifies every manifest and lease. A changed manifest is an error; an expired lease
// is dropped (leases are temporary by design).
func (h *communityHub) load(now time.Time) error {
	b, err := commonsReadCapped(filepath.Join(h.dir, hubIndexFile), hubMaxIndexBytes)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var ix hubIndex
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ix); err != nil || len(ix.Listings) > hubMaxListings {
		return fmt.Errorf("community hub index unreadable")
	}
	pol := sharepkg.PolicyFromEnv()
	for _, e := range ix.Listings {
		if !sharepkg.ValidCID(e.CID) {
			return fmt.Errorf("community hub index has a bad id")
		}
		raw, err := commonsReadCapped(filepath.Join(h.dir, "manifests", e.CID+".json"), sharepkg.MaxManifest)
		if err != nil {
			return fmt.Errorf("community hub manifest %s unreadable", e.CID)
		}
		// SECURITY: re-verify on load; a manifest changed on disk stops start-up (NIST SI-7, CWE-345).
		l, err := sharepkg.VerifyManifest(raw, pol)
		if err != nil || l.CID != e.CID {
			return fmt.Errorf("community hub manifest %s failed verification", e.CID)
		}
		h.addLocked(&hubListing{Listing: *l, Uploader: e.Uploader, AddedAt: e.AddedAt, raw: raw})
	}
	for _, t := range ix.Leases {
		l, err := sharepkg.VerifyLease([]byte(t), pol, now.Unix())
		if err != nil || !l.Active(now.Unix()) || h.listings[l.ManifestCID] == nil {
			continue
		}
		h.putLeaseLocked(l, []byte(t))
	}
	return nil
}

func (h *communityHub) addLocked(l *hubListing) {
	h.listings[l.CID] = l
	h.byNameVer[nameVerKey(&l.Listing)] = l.CID
	h.order = append(h.order, l)
	sort.SliceStable(h.order, func(i, j int) bool {
		if h.order[i].AddedAt != h.order[j].AddedAt {
			return h.order[i].AddedAt < h.order[j].AddedAt
		}
		return h.order[i].CID < h.order[j].CID
	})
	h.totalBytes += len(l.raw)
}

func (h *communityHub) removeLocked(cid string) {
	l := h.listings[cid]
	if l == nil {
		return
	}
	delete(h.listings, cid)
	delete(h.byNameVer, nameVerKey(&l.Listing))
	delete(h.leases, cid)
	h.dropVotesLocked(cid)
	// A deleted or revoked listing is no longer hosted (the mirror never takes the hub lock).
	h.mirror.drop(cid)
	h.totalBytes -= len(l.raw)
	for i, x := range h.order {
		if x == l {
			h.order = append(h.order[:i], h.order[i+1:]...)
			break
		}
	}
}

func (h *communityHub) putLeaseLocked(l *sharepkg.Lease, raw []byte) bool {
	m := h.leases[l.ManifestCID]
	if m == nil {
		m = map[string]*hubLease{}
		h.leases[l.ManifestCID] = m
	}
	if old, has := m[l.Provider]; has {
		// SECURITY: one lease per provider and manifest; only a newer one replaces it (replay, CWE-294).
		if old.lease.From >= l.From {
			return false
		}
	} else if len(m) >= hubMaxProviders {
		return false
	}
	m[l.Provider] = &hubLease{lease: l, raw: raw}
	return true
}

// saveLocked writes the index atomically (owner-only).
func (h *communityHub) saveLocked(now time.Time) error {
	if h.dir == "" {
		return nil
	}
	ix := hubIndex{Listings: []hubIndexEntry{}, Leases: []string{}}
	for _, l := range h.order {
		if l.Origin != "" {
			continue // CSH-15: learned listings are memory only
		}
		ix.Listings = append(ix.Listings, hubIndexEntry{CID: l.CID, Uploader: l.Uploader, AddedAt: l.AddedAt})
	}
	for _, m := range h.leases {
		for _, x := range m {
			if x.lease.Active(now.Unix()) {
				ix.Leases = append(ix.Leases, string(x.raw))
			}
		}
	}
	sort.Strings(ix.Leases)
	b, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(h.dir, hubIndexFile), b)
}

// availabilityLocked counts the active providers of a listing (the publisher's own lease counts too).
func (h *communityHub) availabilityLocked(cid string, now int64) Map {
	n, until := 0, int64(0)
	for _, x := range h.leases[cid] {
		if x.lease.Active(now) {
			n++
			if x.lease.Until > until {
				until = x.lease.Until
			}
		}
	}
	// Same rule as nexus-share lease.rs availability: recruit below 3 providers or when coverage ends within 2 days.
	return Map{"providers": n, "covered_until": until, "recruit": n < 3 || until < now+2*86400}
}

func (h *communityHub) viewLocked(l *hubListing, k *APIKey, now int64) Map {
	v := Map{"cid": l.CID, "publisher": l.Publisher, "pq": l.PQ, "name": l.Name, "version": l.Version, "kind": l.Kind,
		"title": l.Title, "summary": l.Summary, "licence": l.Licence, "bytes": l.Bytes, "family": l.Family,
		"mature": l.Mature, "contains_scripts": l.ContainsScripts, "pointer_only": l.PointerOnly,
		"root_cid": l.RootCID, "created_at": l.CreatedAt, "categories": l.Categories, "tags": l.Tags,
		"listed_at": l.AddedAt, "availability": h.availabilityLocked(l.CID, now),
		// CSH-17: the publisher key is held by an MFA contributor account on this gateway (hub_publishers.go).
		"verified": h.pubs.verified(l.Publisher),
		// CSH-14: this gateway serves the package bytes at /v1/hub/listings/{cid}/car (hub_mirror.go).
		"mirrored": h.mirror.has(l.CID)}
	if l.Origin != "" {
		v["from"] = l.Origin // CSH-15: learned from this federation member (hub-stamped, CWE-807)
	}
	// SECURITY: the uploader key id is never shown to others (CWE-200).
	if k != nil && (k.ID == l.Uploader || k.Role == "admin") {
		v["mine"] = k.ID == l.Uploader
	}
	return v
}

func (g *Gateway) handleCommunityHub(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.Cfg.Fabric.hubOn() || g.share == nil {
		return newErr(404, "the community hub is not enabled on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p, m := r.URL.Path, r.Method
	if m != http.MethodGet {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	switch {
	case p == "/v1/hub/listings" && m == http.MethodPost:
		return g.hubPublish(w, r, k)
	case p == "/v1/hub/listings" && m == http.MethodGet:
		return g.hubList(w, r, k)
	case p == "/v1/hub/leases" && m == http.MethodPost:
		return g.hubLeasePost(w, r, k)
	case p == "/v1/hub/votes" && m == http.MethodPost:
		return g.hubVotePost(w, r, k)
	case p == "/v1/hub/manifests" && m == http.MethodGet:
		return g.hubManifests(w, r)
	}
	sm := hubPathRe.FindStringSubmatch(p)
	if sm == nil || !sharepkg.ValidCID(sm[1]) {
		return newErr(404, "not found", "not_found")
	}
	cid, sub := sm[1], sm[2]
	if sub == "/car" {
		// CSH-14 package mirrors (hub_mirror.go); takes the hub lock itself only briefly.
		return g.handleHubMirror(w, r, k, cid)
	}
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.listings[cid]
	if l == nil {
		return newErr(404, "not listed on this hub", "not_found")
	}
	now := time.Now()
	switch {
	case sub == "" && m == http.MethodGet:
		v := h.viewLocked(l, k, now.Unix())
		v["manifest"] = string(l.raw)
		return ok(w, v)
	case sub == "/leases" && m == http.MethodGet:
		out := []string{}
		for _, x := range h.leases[cid] {
			if x.lease.Active(now.Unix()) {
				out = append(out, string(x.raw))
			}
		}
		sort.Strings(out)
		return ok(w, Map{"object": "list", "data": out, "availability": h.availabilityLocked(cid, now.Unix())})
	case sub == "/votes" && m == http.MethodGet:
		return ok(w, h.votesViewLocked(l))
	case sub == "" && m == http.MethodDelete:
		// SECURITY: only the uploader or an admin may delete (NIST AC-3, CWE-285).
		if k.ID != l.Uploader && k.Role != "admin" {
			return newErr(403, "only the key that listed it or an admin may delete it", "forbidden")
		}
		h.removeLocked(cid)
		if h.dir != "" {
			_ = os.Remove(filepath.Join(h.dir, "manifests", cid+".json"))
		}
		if err := h.saveLocked(now); err != nil {
			log.Printf("community hub: index write failed")
		}
		log.Printf("community hub: delete key=%s cid=%s", k.ID, cid)
		return ok(w, Map{"deleted": true})
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// hubReadText reads {field: "<text>"} with a hard cap.
func hubReadText(w http.ResponseWriter, r *http.Request, field string, max int) ([]byte, *apiErr) {
	// SECURITY: hard body cap before reading (CWE-400); JSON string escaping can double the size, so allow it.
	r.Body = http.MaxBytesReader(w, r.Body, int64(2*max+1024))
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, newErr(413, "body too large", "too_large")
	}
	var in map[string]string
	dec := json.NewDecoder(strings.NewReader(string(b)))
	if err := dec.Decode(&in); err != nil || len(in) != 1 || in[field] == "" {
		return nil, newErr(400, "body must be {\""+field+"\": \"<signed text>\"}", "invalid_request")
	}
	if len(in[field]) > max {
		return nil, newErr(413, field+" too large", "too_large")
	}
	return []byte(in[field]), nil
}

// hubPublish handles POST /v1/hub/listings {manifest}.
func (g *Gateway) hubPublish(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	raw, e := hubReadText(w, r, "manifest", sharepkg.MaxManifest)
	if e != nil {
		return e
	}
	// SECURITY: full verification before anything is stored (CWE-345, CWE-347, NIST SI-7).
	l, err := sharepkg.VerifyManifest(raw, sharepkg.PolicyFromEnv())
	if err != nil {
		return newErr(400, "the manifest is not a valid signed nexus-share-v1 manifest ("+err.Error()+")", "bad_manifest")
	}
	// SECURITY: the master revoked this item or its publisher (CSH-18, hub_revocations.go).
	if g.hubRev.revoked(l.CID, l.Publisher) {
		log.Printf("community hub: refused revoked listing key=%s cid=%s", k.ID, l.CID)
		return newErr(403, "this item or its publisher was revoked by the hub authority", "revoked")
	}
	status, x, v, e := g.hubAdd(k, l, raw, time.Now())
	if e != nil {
		return e
	}
	if l.Kind == "model" {
		// The hub is unlocked again: several gateways may share one queue, and its lock can take seconds. The jobs of a
		// listing that is there already are the same ones, so publishing it again queues those that are missing.
		v["bench"] = g.hubBenchAuto(x)
	}
	send(w, status, v, nil)
	return nil
}

// hubAdd stores the verified manifest l (its text is raw) as a listing of key k. It returns the HTTP status (200 when
// it is listed already), the listing and its view.
func (g *Gateway) hubAdd(k *APIKey, l *sharepkg.Listing, raw []byte, now time.Time) (int, *hubListing, Map, *apiErr) {
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	if x := h.listings[l.CID]; x != nil {
		if x.Origin == "" {
			return http.StatusOK, x, h.viewLocked(x, k, now.Unix()), nil
		}
		// CSH-15: the same manifest was learned from another member; listing it here makes it local (stored, and
		// shared on by this gateway), the uploader caps still apply.
		h.removeLocked(l.CID)
	}
	// SECURITY: one manifest per publisher, name and version; a second, different one is equivocation.
	if other, has := h.byNameVer[nameVerKey(l)]; has {
		return 0, nil, nil, newErr(409, "this publisher already listed a different manifest for this name and version ("+other+")", "conflict")
	}
	// SECURITY: per-key rate and caps, per-gateway caps (CWE-400, CWE-770).
	if t, has := h.lastPublish[k.ID]; has && now.Sub(t) < hubPublishGap {
		return 0, nil, nil, newErr(429, "one listing per 2 seconds per key", "rate_limit_exceeded")
	}
	mine := 0
	for _, x := range h.listings {
		if x.Uploader == k.ID {
			mine++
		}
	}
	if mine >= hubMaxListingsKey {
		return 0, nil, nil, newErr(409, "this key already holds the most listings allowed (256); delete one first", "limit_reached")
	}
	if len(h.listings) >= hubMaxListings || h.totalBytes+len(raw) > hubMaxTotalBytes {
		return 0, nil, nil, newErr(507, "the community hub on this gateway is full", "storage_full")
	}
	x := &hubListing{Listing: *l, Uploader: k.ID, AddedAt: now.UnixMilli(), raw: raw}
	if h.dir != "" {
		if err := writeFileAtomic(filepath.Join(h.dir, "manifests", l.CID+".json"), raw); err != nil {
			return 0, nil, nil, newErr(500, "could not store the manifest", "internal_error")
		}
	}
	h.addLocked(x)
	h.lastPublish[k.ID] = now
	if err := h.saveLocked(now); err != nil {
		log.Printf("community hub: index write failed")
	}
	// SECURITY: audit line with key id, CID, size and fixed words only (NIST AU-3, CWE-532).
	log.Printf("community hub: list key=%s cid=%s kind=%s bytes=%d", k.ID, l.CID, l.Kind, len(raw))
	return http.StatusCreated, x, h.viewLocked(x, k, now.Unix()), nil
}

// hubBenchAuto queues the automatic Quick benchmark of a newly listed model (NBS-16) when the queue is on. The
// modality comes from a `models/<modality>` category, else text. Returns a short status for the answer.
//
// Security: the jobs belong to the API key that listed the model (it can watch and cancel them, and hubOwner keeps it
// from grading them, CWE-345); the order time is the listing time the hub itself recorded, never a caller value (CWE-285).
func (g *Gateway) hubBenchAuto(l *hubListing) Map {
	if !g.benchOn() {
		return Map{"queued": 0, "reason": "the benchmark queue is off on this gateway"}
	}
	b := g.benchBook()
	if b.down() != nil {
		return Map{"queued": 0, "reason": "the benchmark queue is unavailable"}
	}
	mod := "text"
	for _, c := range l.Categories {
		if sub, has := strings.CutPrefix(c, "models/"); has && benchModalites[sub] {
			mod = sub
			break
		}
	}
	size := l.Bytes
	if size < 1 {
		size = 1
	}
	needs := BenchQuickNeeds(min(size, benchMaxMB<<20), mod)
	queued := 0
	var refused *apiErr
	// Through b.locked: a gateway that has not read the lines of the others yet could not add one to a shared queue.
	if ae := b.locked(func(time.Time) *apiErr {
		for _, suite := range benchQuickSuites[mod] {
			if _, _, refused = b.enqueueLocked(l.Uploader, l.CID, suite, "quick", "auto", 1, needs, time.UnixMilli(l.AddedAt)); refused != nil {
				break // a full queue or a full key: the other benchmarks would be refused too
			}
			queued++
		}
		return nil
	}); ae != nil {
		return Map{"queued": 0, "reason": "the benchmark queue is busy or unavailable; publish the same manifest again to queue its benchmarks"}
	}
	log.Printf("community hub: bench auto cid=%s modality=%s queued=%d", l.CID, mod, queued)
	v := Map{"queued": queued, "modality": mod}
	if refused != nil {
		v["reason"] = refused.msg + "; publish the same manifest again later to queue the missing benchmarks"
	}
	return v
}

// hubOwner returns a test that is true for the API key that listed model cid here, and for a provider whose node key
// signed the listing. For a model that is not listed here it is always false.
//
// Security: they have an interest in the score, so they never benchmark the model, whoever submitted the job (CWE-345).
// Callers may hold the lock of the benchmark queue: nothing may ask for that lock while it holds the hub's (CWE-833).
func (g *Gateway) hubOwner(cid string) func(key, node string) bool {
	var l *hubListing
	if h := g.share; h != nil {
		h.mu.Lock()
		l = h.listings[cid]
		h.mu.Unlock()
	}
	// The fields that are read never change. Uploader is "" when a federation member shared the listing.
	return func(key, node string) bool { return l != nil && (key == l.Uploader || node == l.Publisher) }
}

// hubList handles GET /v1/hub/listings.
func (g *Gateway) hubList(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	q := r.URL.Query()
	text := strings.ToLower(strings.TrimSpace(q.Get("q")))
	kind, cat, pub := q.Get("kind"), q.Get("category"), q.Get("publisher")
	// SECURITY: allow-listed and length-capped query values (CWE-20).
	if len(text) > 200 || strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 || r == 0x7f }) ||
		(kind != "" && !hubWordRe.MatchString(kind)) || (cat != "" && !hubWordRe.MatchString(cat)) ||
		(pub != "" && !hubHex64Re.MatchString(pub)) {
		return newErr(400, "q is at most 200 characters; kind and category are [a-z0-9/-]; publisher is 64 hex", "invalid_request")
	}
	limit, err1 := strconv.Atoi(q.Get("limit"))
	if q.Get("limit") == "" {
		limit, err1 = 50, nil
	}
	offset, err2 := strconv.Atoi(q.Get("offset"))
	if q.Get("offset") == "" {
		offset, err2 = 0, nil
	}
	if err1 != nil || err2 != nil || limit < 1 || offset < 0 || offset > hubMaxListings {
		return newErr(400, "limit is 1-200, offset 0 or more", "invalid_request")
	}
	limit = min(limit, hubPageMax)
	mature := q.Get("mature") == "true"
	onlyVerified := q.Get("verified") == "true"
	words := strings.Fields(text)
	if len(words) > 16 {
		words = words[:16]
	}
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().Unix()
	order := h.order
	if q.Get("needs_keepers") == "true" {
		order = h.needsKeepersLocked(now)
	}
	out, skipped := []Map{}, 0
	for i := len(order) - 1; i >= 0 && len(out) < limit; i-- {
		l := order[i]
		if (l.Mature && !mature) || (kind != "" && l.Kind != kind) || (pub != "" && l.Publisher != pub) ||
			(onlyVerified && !h.pubs.verified(l.Publisher)) {
			continue
		}
		if cat != "" && !hubCategoryMatch(l.Categories, cat) {
			continue
		}
		if len(words) > 0 {
			hay := strings.ToLower(l.Name + " " + l.Title + " " + l.Summary + " " + strings.Join(l.Tags, " "))
			all := true
			for _, wd := range words {
				if !strings.Contains(hay, wd) {
					all = false
					break
				}
			}
			if !all {
				continue
			}
		}
		if skipped < offset {
			skipped++
			continue
		}
		out = append(out, h.viewLocked(l, k, now))
	}
	return ok(w, Map{"object": "list", "data": out})
}

// needsKeepersLocked gives the listings that too few people promise to keep (CSH-51), in the order hubList reads from
// the back: fewest keepers last, then the one that ends soonest, then the newest.
//
// Left out: items whose files are hosted elsewhere (nobody can keep them), and items learned from another federation
// member, because only a part of their leases travels here and "nobody keeps it" could be untrue (CWE-345).
//
// Security: a hint, never a duty. It works on the listings already capped by hubMaxListings and hubMaxProviders, once
// per request (CWE-400); the answer holds no more than the ordinary list does.
func (h *communityHub) needsKeepersLocked(now int64) []*hubListing {
	type row struct {
		l     *hubListing
		n     int
		until int64
	}
	rows := []row{}
	for _, l := range h.order {
		if l.PointerOnly || l.Origin != "" {
			continue
		}
		if a := h.availabilityLocked(l.CID, now); a["recruit"].(bool) {
			rows = append(rows, row{l, a["providers"].(int), a["covered_until"].(int64)})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].n != rows[j].n {
			return rows[i].n > rows[j].n
		}
		return rows[i].until > rows[j].until
	})
	out := make([]*hubListing, len(rows))
	for i, r := range rows {
		out[i] = r.l
	}
	return out
}

// hubCategoryMatch: a top category also matches its sub-categories (index.rs rule).
func hubCategoryMatch(cats []string, want string) bool {
	for _, c := range cats {
		if c == want || strings.HasPrefix(c, want+"/") {
			return true
		}
	}
	return false
}

// hubLeasePost handles POST /v1/hub/leases {lease}.
func (g *Gateway) hubLeasePost(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	raw, e := hubReadText(w, r, "lease", sharepkg.MaxLease)
	if e != nil {
		return e
	}
	now := time.Now()
	// SECURITY: verified before use (CWE-347); expired leases are refused (CWE-613).
	l, err := sharepkg.VerifyLease(raw, sharepkg.PolicyFromEnv(), now.Unix())
	if err != nil {
		return newErr(400, "the lease is not a valid signed nexus-share-lease-v1 record ("+err.Error()+")", "bad_lease")
	}
	if !l.Active(now.Unix()) && l.From <= now.Unix() {
		return newErr(400, "the lease has ended", "bad_lease")
	}
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	x := h.listings[l.ManifestCID]
	if x == nil {
		return newErr(404, "the lease names a manifest that is not listed on this hub", "not_found")
	}
	if x.RootCID != l.RootCID {
		return newErr(400, "the lease's root does not match the listed manifest", "bad_lease")
	}
	if !h.putLeaseLocked(l, raw) {
		return newErr(409, "an equal or newer lease from this provider is already held, or the listing has 64 providers", "conflict")
	}
	if err := h.saveLocked(now); err != nil {
		log.Printf("community hub: index write failed")
	}
	log.Printf("community hub: lease key=%s cid=%s", k.ID, l.ManifestCID)
	send(w, 201, Map{"accepted": true, "availability": h.availabilityLocked(l.ManifestCID, now.Unix())}, nil)
	return nil
}

// hubManifests handles GET /v1/hub/manifests?after=<listed_at ms>&limit=: signed texts in listing order, for nodes
// that keep their own index in sync (`nexus-share index-add` verifies each again).
func (g *Gateway) hubManifests(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	after, err1 := strconv.ParseInt(q.Get("after"), 10, 64)
	if q.Get("after") == "" {
		after, err1 = 0, nil
	}
	limit, err2 := strconv.Atoi(q.Get("limit"))
	if q.Get("limit") == "" {
		limit, err2 = 100, nil
	}
	if err1 != nil || err2 != nil || after < 0 || limit < 1 {
		return newErr(400, "after is a listing time in Unix ms, limit 1-200", "invalid_request")
	}
	limit = min(limit, hubPageMax)
	mature := q.Get("mature") == "true"
	h := g.share
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []Map{}
	next := after
	for _, l := range h.order {
		if l.AddedAt <= after || (l.Mature && !mature) {
			continue
		}
		// Listings of the same millisecond stay on one page, so `after` never skips one.
		if len(out) >= limit && l.AddedAt != next {
			break
		}
		out = append(out, Map{"cid": l.CID, "listed_at": l.AddedAt, "manifest": string(l.raw)})
		next = l.AddedAt
	}
	return ok(w, Map{"object": "list", "data": out, "next_after": next})
}

package gateway

// hub_federation.go -- CSH-15 community hub federation: trusted members of a federation exchange their community
// hub listings (signed nexus-share manifests) and the provider leases on them, so a search on one gateway also finds
// what was listed on the others (docs/roadmap/COMMUNITY-SHARING-HUB.md row CSH-15; feature page
// docs/features/community-hub.md section 9).
//
// Security summary: CWE-345/CWE-347 every record verified at the hub and again at the receiver; CWE-807 provenance
// from the hub; CWE-400/CWE-770 bounded batches, queues and stores; trusted members only (NIST AC-3); NIST SI-7.
//
// Three parties, three opt-ins, all off by default (same shape as ENW-1, embodied_federation.go):
//
//	sender   (member, GATEWAY_HUB_FEDERATION=share|both, needs GATEWAY_HUB=on)
//	         POST /v1/member/hub {accept, manifests[], leases[]}   at most every 10 min, 8 listings a call (rotating)
//	hub      (GATEWAY_HUB_FEDERATION_HUB=on, announces hello feature hub_v1)   verifies, stamps the origin, relays
//	receiver (member, GATEWAY_HUB_FEDERATION=accept|both)   signed command fed_hub_listings {from, manifests[], leases[]}
//	         the listings show in GET /v1/hub/listings with "from" set (community_hub.go)
//
// Trusted members only: the hub takes batches only from members it approved as "trusted" and relays them only to
// trusted members that accept. A member of public trust gets 403 not_trusted and stops asking for that session.
//
// Inputs / trust boundaries: a member's manifests and leases are untrusted to the hub; the hub's command is verified by
// the receiver (pinned hub key, as every fed_* command) and each manifest and lease is checked again with
// sharepkg (the hub is trusted for where a listing came from, never for its content).
//
// Security controls:
//   - Authenticity (CWE-345, CWE-347, NIST SI-7): sharepkg.VerifyManifest / VerifyLease at the hub and the receiver;
//     NEXUS_REQUIRE_PQ applies on both (no downgrade, CWE-757). A lease must name a manifest of the same batch and
//     its root, and be active (CWE-613).
//   - Provenance from the hub, not the sender (CWE-807): `from` is derived from the authenticated member id.
//   - Never re-shared: only listings uploaded to this gateway are sent; learned ones carry their origin and are never
//     passed on, so there are no loops and no amplification.
//   - Equivocation: a learned manifest whose publisher, name and version already map to a different manifest is
//     refused (the same 409 rule as a local listing); a local listing always wins over a learned one.
//   - Bounded (CWE-400, CWE-770): 8 manifests of at most 64 KiB and 16 leases a call, one call per member per minute
//     at the hub, fan-out 64, at most 4 queued commands per receiver for this traffic, 2,000 learned listings per
//     origin and 10,000 in total (oldest seen go first), inside the hub's own 20,000 / 512 MiB caps.
//   - Memory only: learned listings are not written to GATEWAY_HUB_DIR; a restart forgets them and they come back as
//     senders rotate. Logs carry counts and the origin label only (CWE-532).
// Dependencies: Go standard library; the node module's sharepkg (shared nexus-share verifier, same as CSH-14).

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// fedHubFeature is the hello answer feature of a federation hub that relays community hub listings.
	fedHubFeature        = "hub_v1"
	hubFedMaxManifests   = 8
	hubFedMaxManifest    = 64 << 10
	hubFedMaxLeases      = 16
	hubFedLeasesPerEntry = 2
	hubFedMaxBody        = hubFedMaxManifests*(hubFedMaxManifest*2+1024) + hubFedMaxLeases*(sharepkg.MaxLease*2+256) + 4096
	hubFedEvery          = 10 * time.Minute
	hubFedHubGap         = 60 * time.Second
	hubFedFanout         = 64
	hubFedMaxQueued      = 4
	hubFedPerOrigin      = 2000
	hubFedTotal          = 10000
)

// hubFederation holds the member and hub state of CSH-15. All fields are guarded by mu.
type hubFederation struct {
	mu sync.Mutex
	// hub side: last call and accept flag per member id
	hubLast   map[string]time.Time
	hubAccept map[string]bool
	// member side
	hubV1      bool // the hub announced hub_v1 in its hello answer
	next       time.Time
	offSession string
	cursor     string // last manifest CID sent (rotating batches)
}

func newHubFederation() *hubFederation {
	return &hubFederation{hubLast: map[string]time.Time{}, hubAccept: map[string]bool{}}
}

// hubFedShare / hubFedAccept / hubFedHubOn report the switches.
func (f FabricConfig) hubFedShare() bool {
	return f.HubFederation == "share" || f.HubFederation == "both"
}
func (f FabricConfig) hubFedAccept() bool {
	return f.HubFederation == "accept" || f.HubFederation == "both"
}
func (f FabricConfig) hubFedHubOn() bool { return f.HubFederationHub == "on" }

// validateHubFed checks the CSH-15 switches at start (fail closed on unknown words, CWE-20).
func (f FabricConfig) validateHubFed() error {
	switch f.HubFederation {
	case "", "off", "share", "accept", "both":
	default:
		return errors.New("GATEWAY_HUB_FEDERATION must be off, share, accept or both")
	}
	switch f.HubFederationHub {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_HUB_FEDERATION_HUB must be off or on")
	}
	if (f.hubFedShare() || f.hubFedAccept()) && !f.hubOn() {
		return errors.New("GATEWAY_HUB_FEDERATION needs GATEWAY_HUB=on")
	}
	return nil
}

// hubFedFeatures adds hub_v1 to the hub's hello answer when it relays listings.
func (h *fedHub) hubFedFeatures(features []string) []string {
	if h.g.Cfg.Fabric.hubFedHubOn() && h.g.hubFed != nil {
		features = append(features, fedHubFeature)
	}
	return features
}

// noteHubFedHello records whether the hub relays listings; a new session asks again.
func (m *fedMember) noteHubFedHello(features []string) {
	if f := m.g.hubFed; f != nil {
		f.mu.Lock()
		f.hubV1, f.offSession = slices.Contains(features, fedHubFeature), ""
		f.mu.Unlock()
	}
}

// hubFedBatch is one verified batch: manifests by CID and the leases that go with them.
type hubFedBatch struct {
	manifests []string
	leases    []string
	refused   int
}

// verifyHubFedBatch checks a wire batch. Every manifest and lease is verified on its own; a lease must name a
// manifest of the same batch, carry its root and be active now.
//
// SECURITY: type and size checks before parsing (CWE-20, CWE-400); signatures and canonical form via sharepkg
// (CWE-347); NEXUS_REQUIRE_PQ honoured (CWE-757); ended leases dropped (CWE-613).
func verifyHubFedBatch(manifests, leases []any, now int64) (*hubFedBatch, bool) {
	if len(manifests) > hubFedMaxManifests || len(leases) > hubFedMaxLeases {
		return nil, false
	}
	pol := sharepkg.PolicyFromEnv()
	out := &hubFedBatch{manifests: []string{}, leases: []string{}}
	roots := map[string]string{}
	for _, x := range manifests {
		s, isStr := x.(string)
		if !isStr || len(s) > hubFedMaxManifest {
			out.refused++
			continue
		}
		l, err := sharepkg.VerifyManifest([]byte(s), pol)
		if err != nil || roots[l.CID] != "" {
			out.refused++
			continue
		}
		roots[l.CID] = l.RootCID
		out.manifests = append(out.manifests, s)
	}
	for _, x := range leases {
		s, isStr := x.(string)
		if !isStr || len(s) > sharepkg.MaxLease {
			out.refused++
			continue
		}
		l, err := sharepkg.VerifyLease([]byte(s), pol, now)
		if err != nil || !l.Active(now) || roots[l.ManifestCID] == "" || roots[l.ManifestCID] != l.RootCID {
			out.refused++
			continue
		}
		out.leases = append(out.leases, s)
	}
	return out, true
}

// ---- hub: POST /v1/member/hub

func (h *fedHub) hubListings(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	f := h.g.hubFed
	if !h.g.Cfg.Fabric.hubFedHubOn() || f == nil {
		return newErr(403, "this hub does not relay community hub listings", "hub_relay_off")
	}
	b, e := h.g.readBodyLimit(w, r, hubFedMaxBody)
	if e != nil {
		return e
	}
	accept, okA := b["accept"].(bool)
	ml, okM := b["manifests"].([]any)
	ll, okL := b["leases"].([]any)
	if len(b) != 3 || !okA || !okM || !okL || len(ml) > hubFedMaxManifests || len(ll) > hubFedMaxLeases {
		return newErr(400, "invalid hub listings batch", "invalid_request")
	}
	h.mu.Lock()
	mem, known := h.members[l.memberID]
	h.mu.Unlock()
	if !known || mem.Status != "approved" {
		return newErr(403, "the member is not approved", "not_approved")
	}
	// SECURITY: trusted members only (CSH-15 row; NIST AC-3).
	if mem.Trust != "trusted" {
		return newErr(403, "community hub listings are exchanged between trusted members only", "not_trusted")
	}
	now := h.now()
	f.mu.Lock()
	if last, seen := f.hubLast[l.memberID]; seen {
		if wait := hubFedHubGap - now.Sub(last); wait > 0 {
			f.mu.Unlock()
			e := newErr(429, "hub listing batches are limited to one a minute", "rate_limit_exceeded")
			e.retry = math.Ceil(wait.Seconds())
			return e
		}
	}
	f.hubLast[l.memberID], f.hubAccept[l.memberID] = now, accept
	accepting := map[string]bool{}
	for id, a := range f.hubAccept {
		accepting[id] = a
	}
	f.mu.Unlock()

	batch, _ := verifyHubFedBatch(ml, ll, now.Unix())
	from := "m-" + l.memberID[:12]
	relayed := 0
	if len(batch.manifests) > 0 {
		h.mu.Lock()
		ids := make([]string, 0, len(h.links))
		for id := range h.links {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			ol := h.links[id]
			om := h.members[id]
			if ol == l || !accepting[id] || om.Status != "approved" || om.Trust != "trusted" || relayed >= hubFedFanout ||
				len(ol.queue) >= hubFedMaxQueued {
				continue
			}
			body := Map{"from": from, "manifests": batch.manifests, "leases": batch.leases}
			if _, _, queued := h.enqueueLocked(ol, "fed_hub_listings", body, false); queued {
				relayed++
			}
		}
		h.mu.Unlock()
	}
	if len(batch.manifests) > 0 || batch.refused > 0 {
		h.audit("hub_listings_relayed", l.memberID, Map{"manifests": len(batch.manifests), "leases": len(batch.leases),
			"refused": batch.refused, "members": relayed})
	}
	send(w, 200, Map{"accepted": len(batch.manifests), "leases": len(batch.leases), "refused": batch.refused,
		"relayed_to": relayed}, nil)
	return nil
}

// ---- member: sending

// ownListings returns the next batch of listings uploaded to this gateway (never learned ones), rotating by CID,
// with up to two active leases each.
func (g *Gateway) ownListings(after string, n int, now int64) ([]string, []string, string) {
	h := g.share
	if h == nil {
		return []string{}, []string{}, ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]string, 0, len(h.listings))
	for cid, l := range h.listings {
		// SECURITY: never re-share a learned listing (no loops, no amplification).
		if l.Origin == "" && len(l.raw) <= hubFedMaxManifest {
			ids = append(ids, cid)
		}
	}
	sort.Strings(ids)
	start := sort.SearchStrings(ids, after)
	if start < len(ids) && ids[start] == after {
		start++
	}
	if start >= len(ids) {
		start = 0
	}
	ms, ls, last := []string{}, []string{}, ""
	for i := 0; i < len(ids) && len(ms) < n; i++ {
		cid := ids[(start+i)%len(ids)]
		ms, last = append(ms, string(h.listings[cid].raw)), cid
		var mine []string
		for _, x := range h.leases[cid] {
			if x.lease.Active(now) {
				mine = append(mine, string(x.raw))
			}
		}
		sort.Strings(mine)
		for j := 0; j < len(mine) && j < hubFedLeasesPerEntry && len(ls) < hubFedMaxLeases; j++ {
			ls = append(ls, mine[j])
		}
	}
	return ms, ls, last
}

// shareHubListings runs after a successful heartbeat, at most every ten minutes, and only when the hub announced
// hub_v1.
//
// SECURITY: opt-in; only this gateway's own listings; the hub's answer is read as numbers and an error code
// (CWE-20) and hub text is never logged (CWE-117).
func (m *fedMember) shareHubListings(ctx context.Context, tok string) {
	fab := m.g.Cfg.Fabric
	f := m.g.hubFed
	share, accept := fab.hubFedShare(), fab.hubFedAccept()
	if f == nil || (!share && !accept) {
		return
	}
	now := m.now()
	f.mu.Lock()
	if !f.hubV1 || f.offSession == tok || now.Before(f.next) {
		f.mu.Unlock()
		return
	}
	f.next = now.Add(hubFedEvery)
	cursor := f.cursor
	f.mu.Unlock()
	ms, ls, last := []string{}, []string{}, cursor
	if share {
		ms, ls, last = m.g.ownListings(cursor, hubFedMaxManifests, now.Unix())
	}
	st, data, err := m.call(ctx, "/v1/member/hub", tok, Map{"accept": accept, "manifests": ms, "leases": ls}, 4<<10)
	var ans struct {
		Accepted int `json:"accepted"`
		Error    struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err == nil {
		_ = json.Unmarshal(data, &ans)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case err == nil && st == 200:
		f.cursor = last
		if len(ms) > 0 {
			m.audit("hub_listings_shared", "", "", Map{"manifests": len(ms), "leases": len(ls),
				"accepted": max(0, min(ans.Accepted, len(ms)))})
		}
	case err == nil && st == 403 && (ans.Error.Code == "not_trusted" || ans.Error.Code == "hub_relay_off"):
		f.offSession = tok
		m.audit("hub_listings_unavailable", "", "", Map{"code": ans.Error.Code})
	default:
		f.next = now.Add(hubFedHubGap) // retry after the hub's own limit
	}
}

// ---- member: receiving

// acceptHubListings handles a verified fed_hub_listings command.
//
// SECURITY: refused unless this gateway opted in; exact body shape; every manifest and lease verified again; a
// local listing always wins; equivocation refused; learned listings kept in memory, never re-shared, bounded per
// origin and in total (CWE-400).
func (m *fedMember) acceptHubListings(cid string, body any) {
	h := m.g.share
	if h == nil || m.g.hubFed == nil || !m.g.Cfg.Fabric.hubFedAccept() {
		m.refuse(cid, "", "hub_off", "this member does not accept community hub listings")
		return
	}
	b, _ := body.(Map)
	from, _ := b["from"].(string)
	ml, okM := b["manifests"].([]any)
	ll, okL := b["leases"].([]any)
	if len(b) != 3 || !expFromRe.MatchString(from) || !okM || !okL {
		m.refuse(cid, "", "invalid_request", "invalid fed_hub_listings body")
		return
	}
	now := m.now()
	batch, okB := verifyHubFedBatch(ml, ll, now.Unix())
	if !okB {
		m.refuse(cid, "", "invalid_request", "invalid fed_hub_listings body")
		return
	}
	pol := sharepkg.PolicyFromEnv()
	stored, conflicts, full := 0, 0, 0
	h.mu.Lock()
	for _, s := range batch.manifests {
		l, err := sharepkg.VerifyManifest([]byte(s), pol)
		if err != nil {
			continue // verified above; kept for clarity of the trust boundary
		}
		// SECURITY: revoked by the master (CSH-18): never learned (hub_revocations.go).
		if m.g.hubRev.revoked(l.CID, l.Publisher) {
			continue
		}
		if x := h.listings[l.CID]; x != nil {
			if x.Origin != "" {
				x.seen = now // refreshed by its origin; a local listing is left as it is
			}
			continue
		}
		if other, has := h.byNameVer[nameVerKey(l)]; has && other != l.CID {
			conflicts++
			continue
		}
		h.pruneFedLocked(from, 1)
		if len(h.listings) >= hubMaxListings || h.totalBytes+len(s) > hubMaxTotalBytes {
			full++
			continue
		}
		h.addLocked(&hubListing{Listing: *l, AddedAt: now.UnixMilli(), Origin: from, seen: now, raw: []byte(s)})
		stored++
	}
	leases := 0
	for _, s := range batch.leases {
		l, err := sharepkg.VerifyLease([]byte(s), pol, now.Unix())
		if err != nil {
			continue
		}
		if x := h.listings[l.ManifestCID]; x != nil && x.RootCID == l.RootCID && h.putLeaseLocked(l, []byte(s)) {
			leases++
		}
	}
	if leases > 0 {
		_ = h.saveLocked(now) // learned listings are skipped; leases on them drop at the next load
	}
	h.mu.Unlock()
	m.audit("hub_listings_received", cid, "", Map{"from": from, "stored": stored, "leases": leases,
		"conflicts": conflicts, "full": full, "invalid": batch.refused})
}

// pruneFedLocked makes room for `adding` more learned listings from origin: at most hubFedPerOrigin per origin and
// hubFedTotal learned in total; the oldest seen go first. Caller holds h.mu.
func (h *communityHub) pruneFedLocked(origin string, adding int) {
	var mine, all []*hubListing
	for _, l := range h.listings {
		if l.Origin == "" {
			continue
		}
		all = append(all, l)
		if l.Origin == origin {
			mine = append(mine, l)
		}
	}
	drop := func(c []*hubListing, keep int) {
		if len(c) <= keep {
			return
		}
		sort.Slice(c, func(i, j int) bool {
			if !c[i].seen.Equal(c[j].seen) {
				return c[i].seen.Before(c[j].seen)
			}
			return c[i].CID < c[j].CID
		})
		for _, l := range c[:len(c)-keep] {
			h.removeLocked(l.CID)
		}
	}
	drop(mine, hubFedPerOrigin-adding)
	if len(all) > hubFedTotal-adding {
		all = all[:0]
		for _, l := range h.listings {
			if l.Origin != "" {
				all = append(all, l)
			}
		}
		drop(all, hubFedTotal-adding)
	}
}

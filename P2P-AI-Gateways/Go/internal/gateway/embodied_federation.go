package gateway

// embodied_federation.go -- ENW-1 commons federation: members share the HEADS of their embodied packs (not bodies)
// through a federation hub, so a node on one gateway learns which signed skill/atlas packs exist on the others
// (docs/roadmap/EMBODIED-NETWORK-PLAN.md row ENW-1; feature page docs/features/embodied-commons.md section 9).
//
// Three parties, three opt-ins, all off by default (same shape as experience sharing, experience_share.go):
//
//	sender   (member, GATEWAY_EMBODIED_FEDERATION=share|both, needs GATEWAY_EMBODIED_COMMONS=on)
//	         POST /v1/member/embodied {accept, heads[]}   at most every 10 min, 32 heads a call (rotating)
//	hub      (GATEWAY_EMBODIED_FEDERATION_HUB=on)        verifies every head, stamps the origin, relays
//	receiver (member, GATEWAY_EMBODIED_FEDERATION=accept|both)   signed command fed_embodied_heads {from, from_trust, heads[]}
//	         GET /v1/embodied/federated?app=&publisher=  heads learned from other members (any key)
//
// A head is {head, public_key, signature, source?} plus, for a hybrid pack (envelope v2: nexus-embodb's CLI and swarm
// share and NXDB bodies write these by default; NXDB-58.40), {pq_alg, pq_public_key, pq_signature}, all three or
// none: the publisher-signed head text of a nexus-embodb pack
// (format, created_at, apps, segment digests, Merkle root) and, when the sending gateway set
// GATEWAY_DISCOVERY_PUBLIC_URL, its public https base URL where the body can be fetched
// (`<source>/v1/embodied/packs/<id>/pack`, with a key on that gateway). Bodies never travel through the hub: a
// pack can be 8 MiB and the hub queue is for small commands (CWE-400). Whoever fetches a body verifies it against
// the head's Merkle root and digests (embodiedpack.Parse) and still decides trust by publisher key.
//
// Inputs / trust boundaries: a member's heads are untrusted to the hub; the hub's command is verified by the
// receiver (pinned hub key, as every fed_* command) and its heads are checked again; the `source` URL is a claim
// shown to people and nodes, never fetched by the gateway itself (no SSRF, CWE-918).
//
// Security controls:
//   - Authenticity (CWE-345, CWE-347): every head passes embodiedpack.Parse (Ed25519 over the exact head bytes, or
//     Ed25519 AND ML-DSA-65 over the hybrid message; canonical form, Merkle root over the listed segment digests) at
//     the hub and again at the receiver. A partial post-quantum set is refused (no downgrade, CWE-757).
//   - Provenance from the hub, not the sender (CWE-807): `from` is derived from the authenticated member id and
//     `from_trust` from the hub's member file.
//   - Never re-shared (ENW-R5): only packs held in this gateway's own commons are sent; learned heads are stored apart
//     and never passed on, so there are no loops and no amplification.
//   - Bounded (CWE-400, CWE-770): 32 heads a call, 16 KiB a head, one call per member per minute at the hub, fan-out
//     64, at most 8 queued commands per receiver for this traffic, 512 heads per origin and 4,096 in total on a
//     receiver (oldest go first), memory only (a restart forgets them; they come back within ten minutes).
//   - No personal data (CWE-359): heads hold app ids, digests and public keys only; logs carry counts only (CWE-532).
// Dependencies: Go standard library; the node module's embodiedpack package (shared verifier).

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

const (
	embFedMaxHeads     = 32
	embFedMaxHeadBytes = 16 << 10
	// embFedPQBytes: the three envelope-v2 fields of one hybrid head (ML-DSA-65 key 1,952 B + signature 3,309 B,
	// hex, plus the label and JSON).
	embFedPQBytes      = 11 << 10
	embFedMaxBody      = embFedMaxHeads*(embFedMaxHeadBytes+embFedPQBytes+1024) + 4096
	embFedEvery        = 10 * time.Minute
	embFedHubGap       = 60 * time.Second
	embFedFanout       = 64
	embFedMaxQueued    = 8
	embFedPerOrigin    = 512
	embFedTotal        = 4096
	embFedMaxSourceLen = 200
)

// embodiedFed holds the member and hub state of ENW-1. All fields are guarded by mu.
type embodiedFed struct {
	mu sync.Mutex
	// hub side: last call and accept flag per member id
	hubLast   map[string]time.Time
	hubAccept map[string]bool
	// member side
	next       time.Time
	offSession string
	cursor     string // last pack id sent (rotating batches)
	// receiver side: heads by origin, then pack id
	foreign map[string]map[string]*fedHead
	nForeig int
}

// fedHead is one learned head.
type fedHead struct {
	ID        string
	Publisher string
	Apps      []string
	Segments  []string
	Root      string
	CreatedAt int64
	From      string
	FromTrust string
	Source    string
	Wire      Map
	Seen      time.Time
}

func newEmbodiedFed() *embodiedFed {
	return &embodiedFed{hubLast: map[string]time.Time{}, hubAccept: map[string]bool{}, foreign: map[string]map[string]*fedHead{}}
}

// embodiedFedShare / embodiedFedAccept report the member switches.
func (f FabricConfig) embodiedFedShare() bool {
	return f.EmbodiedFederation == "share" || f.EmbodiedFederation == "both"
}
func (f FabricConfig) embodiedFedAccept() bool {
	return f.EmbodiedFederation == "accept" || f.EmbodiedFederation == "both"
}
func (f FabricConfig) embodiedFedHubOn() bool { return f.EmbodiedFederationHub == "on" }

// validateEmbodiedFed checks the ENW-1 switches at start (fail closed on unknown words, CWE-20).
func (f FabricConfig) validateEmbodiedFed() error {
	switch f.EmbodiedFederation {
	case "", "off", "share", "accept", "both":
	default:
		return errors.New("GATEWAY_EMBODIED_FEDERATION must be off, share, accept or both")
	}
	switch f.EmbodiedFederationHub {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_EMBODIED_FEDERATION_HUB must be off or on")
	}
	if (f.embodiedFedShare() || f.embodiedFedAccept()) && f.EmbodiedCommons != "on" {
		return errors.New("GATEWAY_EMBODIED_FEDERATION needs GATEWAY_EMBODIED_COMMONS=on")
	}
	return nil
}

// fedSourceOK accepts an https base URL with a host and no user info, query or fragment.
func fedSourceOK(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > embFedMaxSourceLen {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		!strings.ContainsAny(s, " \t\r\n\"'<>\\")
}

// parseFedHead checks one wire head. It returns the verified pack view and the canonical wire map.
//
// SECURITY: exact key set, size cap before parsing, signature and canonical head via embodiedpack.Parse (CWE-20,
// CWE-347); the source URL must be a plain https base URL (CWE-601 style abuse is limited to a shown link).
func parseFedHead(v any, now time.Time) (*embodiedpack.Verified, string, Map, bool) {
	m, isMap := v.(map[string]any)
	if !isMap {
		if mm, ok2 := v.(Map); ok2 {
			m, isMap = mm, true
		}
	}
	if !isMap || len(m) < 3 || len(m) > 7 {
		return nil, "", nil, false
	}
	head, _ := m["head"].(string)
	pub, _ := m["public_key"].(string)
	sig, _ := m["signature"].(string)
	src, hasSrc := m["source"].(string)
	if _, present := m["source"]; present && !hasSrc {
		return nil, "", nil, false
	}
	// SECURITY: exact key set: the three head keys, an optional source, and the three post-quantum keys all or none
	// (CWE-20; a partial set is never read as v1, CWE-757).
	pqKeys := []string{"pq_alg", "pq_public_key", "pq_signature"}
	pq := map[string]string{}
	for _, k := range pqKeys {
		if v, present := m[k]; present {
			sv, isStr := v.(string)
			if !isStr {
				return nil, "", nil, false
			}
			pq[k] = sv
		}
	}
	want := 3 + len(pq)
	if hasSrc {
		want++
	}
	if (len(pq) != 0 && len(pq) != 3) || len(m) != want {
		return nil, "", nil, false
	}
	if len(head) == 0 || len(head) > embFedMaxHeadBytes || !fedSourceOK(src) {
		return nil, "", nil, false
	}
	whole := map[string]any{"head": head, "public_key": pub, "signature": sig, "segments": map[string]string{}}
	for k, v := range pq {
		whole[k] = v
	}
	raw, err := json.Marshal(whole)
	if err != nil {
		return nil, "", nil, false
	}
	vp, err := embodiedpack.Parse(raw, embFedMaxHeadBytes*2+embFedPQBytes, now)
	if err != nil {
		return nil, "", nil, false
	}
	w := Map{"head": head, "public_key": vp.Publisher, "signature": strings.ToLower(sig)}
	for k, v := range pq {
		w[k] = v
	}
	if src != "" {
		w["source"] = src
	}
	return vp, src, w, true
}

// ---- hub: POST /v1/member/embodied

func (h *fedHub) embodiedHeads(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	if !h.g.Cfg.Fabric.embodiedFedHubOn() || h.g.embFed == nil {
		return newErr(403, "this hub does not relay embodied pack heads", "embodied_relay_off")
	}
	b, e := h.g.readBodyLimit(w, r, embFedMaxBody)
	if e != nil {
		return e
	}
	accept, okA := b["accept"].(bool)
	list, okL := b["heads"].([]any)
	if len(b) != 2 || !okA || !okL || len(list) > embFedMaxHeads {
		return newErr(400, "invalid embodied heads batch", "invalid_request")
	}
	h.mu.Lock()
	mem, known := h.members[l.memberID]
	h.mu.Unlock()
	if !known || mem.Status != "approved" {
		return newErr(403, "the member is not approved", "not_approved")
	}
	f := h.g.embFed
	now := h.now()
	f.mu.Lock()
	if last, seen := f.hubLast[l.memberID]; seen {
		if wait := embFedHubGap - now.Sub(last); wait > 0 {
			f.mu.Unlock()
			e := newErr(429, "embodied head batches are limited to one a minute", "rate_limit_exceeded")
			e.retry = math.Ceil(wait.Seconds())
			return e
		}
	}
	f.hubLast[l.memberID], f.hubAccept[l.memberID] = now, accept
	f.mu.Unlock()

	out := make([]Map, 0, len(list))
	refused := 0
	for _, x := range list {
		if _, _, wm, ok := parseFedHead(x, now); ok {
			out = append(out, wm)
		} else {
			refused++
		}
	}
	from := "m-" + l.memberID[:12]
	relayed := 0
	if len(out) > 0 {
		f.mu.Lock()
		accepting := map[string]bool{}
		for id, a := range f.hubAccept {
			accepting[id] = a
		}
		f.mu.Unlock()
		h.mu.Lock()
		ids := make([]string, 0, len(h.links))
		for id := range h.links {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			ol := h.links[id]
			if ol == l || !accepting[id] || h.members[id].Status != "approved" || relayed >= embFedFanout || len(ol.queue) >= embFedMaxQueued {
				continue
			}
			if _, _, queued := h.enqueueLocked(ol, "fed_embodied_heads", Map{"from": from, "from_trust": mem.Trust, "heads": out}, false); queued {
				relayed++
			}
		}
		h.mu.Unlock()
	}
	if len(out) > 0 || refused > 0 {
		h.audit("embodied_heads_relayed", l.memberID, Map{"heads": len(out), "refused": refused, "members": relayed})
	}
	send(w, 200, Map{"accepted": len(out), "refused": refused, "relayed_to": relayed}, nil)
	return nil
}

// ---- member: sending

// ownHeads returns the next batch of this gateway's own pack heads, rotating by pack id.
func (g *Gateway) ownHeads(after string, n int) ([]Map, string) {
	c := g.commons
	if c == nil {
		return []Map{}, ""
	}
	src := ""
	if fedSourceOK(g.Cfg.DiscoveryPublicURL) {
		src = strings.TrimRight(g.Cfg.DiscoveryPublicURL, "/")
	}
	c.mu.Lock()
	ids := make([]string, 0, len(c.packs))
	for id := range c.packs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	start := sort.SearchStrings(ids, after)
	if start < len(ids) && ids[start] == after {
		start++
	}
	if start >= len(ids) {
		start = 0
	}
	type headOnly struct {
		Head        string `json:"head"`
		PublicKey   string `json:"public_key"`
		Signature   string `json:"signature"`
		PQAlg       string `json:"pq_alg"`
		PQPublicKey string `json:"pq_public_key"`
		PQSignature string `json:"pq_signature"`
	}
	out, last := []Map{}, ""
	for i := 0; i < len(ids) && len(out) < n; i++ {
		p := c.packs[ids[(start+i)%len(ids)]]
		var t headOnly
		if json.Unmarshal(p.raw, &t) != nil || len(t.Head) > embFedMaxHeadBytes {
			continue
		}
		m := Map{"head": t.Head, "public_key": t.PublicKey, "signature": t.Signature}
		// A hybrid pack's head travels with its post-quantum fields: both signatures cover them (NXDB-58.40).
		if t.PQAlg != "" {
			m["pq_alg"], m["pq_public_key"], m["pq_signature"] = t.PQAlg, t.PQPublicKey, t.PQSignature
		}
		if src != "" {
			m["source"] = src
		}
		out, last = append(out, m), p.ID
	}
	c.mu.Unlock()
	return out, last
}

// shareEmbodiedHeads runs after a successful heartbeat, at most every ten minutes.
//
// SECURITY: opt-in; only this gateway's own packs; the hub's answer is read as three numbers (CWE-20) and hub text
// is never logged (CWE-117).
func (m *fedMember) shareEmbodiedHeads(ctx context.Context, tok string) {
	fab := m.g.Cfg.Fabric
	f := m.g.embFed
	share, accept := fab.embodiedFedShare(), fab.embodiedFedAccept()
	if f == nil || (!share && !accept) {
		return
	}
	now := m.now()
	f.mu.Lock()
	if f.offSession == tok || now.Before(f.next) {
		f.mu.Unlock()
		return
	}
	f.next = now.Add(embFedEvery)
	cursor := f.cursor
	f.mu.Unlock()
	heads, last := []Map{}, cursor
	if share {
		heads, last = m.g.ownHeads(cursor, embFedMaxHeads)
	}
	st, data, err := m.call(ctx, "/v1/member/embodied", tok, Map{"accept": accept, "heads": heads}, 4<<10)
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
		if len(heads) > 0 {
			m.audit("embodied_heads_shared", "", "", Map{"heads": len(heads), "accepted": max(0, min(ans.Accepted, len(heads)))})
		}
	case err == nil && (st == 404 || (st == 403 && ans.Error.Code == "embodied_relay_off")):
		f.offSession = tok
		m.audit("embodied_heads_unavailable", "", "", Map{"code": "hub_does_not_relay"})
	default:
		f.next = now.Add(embFedHubGap) // retry after the hub's own limit
	}
}

// ---- member: receiving

// acceptEmbodiedHeads handles a verified fed_embodied_heads command.
//
// SECURITY: refused unless this gateway opted in; exact body shape; every head verified again (the hub is trusted
// for where a head came from, not for its content); stored apart, never re-shared; bounded per origin and in total.
func (m *fedMember) acceptEmbodiedHeads(cid string, body any) {
	f := m.g.embFed
	if f == nil || !m.g.Cfg.Fabric.embodiedFedAccept() {
		m.refuse(cid, "", "embodied_off", "this member does not accept embodied pack heads")
		return
	}
	b, _ := body.(Map)
	from, _ := b["from"].(string)
	fromTrust, _ := b["from_trust"].(string)
	list, okL := b["heads"].([]any)
	if len(b) != 3 || !expFromRe.MatchString(from) || (fromTrust != "trusted" && fromTrust != "public") || !okL || len(list) > embFedMaxHeads {
		m.refuse(cid, "", "invalid_request", "invalid fed_embodied_heads body")
		return
	}
	now := m.now()
	stored, invalid := 0, 0
	f.mu.Lock()
	for _, x := range list {
		vp, src, wm, ok := parseFedHead(x, now)
		if !ok {
			invalid++
			continue
		}
		om := f.foreign[from]
		if om == nil {
			om = map[string]*fedHead{}
			f.foreign[from] = om
		}
		if _, had := om[vp.ID]; !had {
			f.nForeig++
		}
		segs := make([]string, 0, len(vp.Head.Segments))
		for _, s := range vp.Head.Segments {
			segs = append(segs, s.Name)
		}
		om[vp.ID] = &fedHead{ID: "pk_" + vp.ID, Publisher: vp.Publisher, Apps: vp.Head.Apps, Segments: segs, Root: vp.Head.MerkleRoot,
			CreatedAt: vp.Head.CreatedAt, From: from, FromTrust: fromTrust, Source: src, Wire: wm, Seen: now}
		stored++
	}
	f.pruneLocked(from)
	f.mu.Unlock()
	m.audit("embodied_heads_received", cid, "", Map{"from": from, "stored": stored, "invalid": invalid})
}

// pruneLocked keeps at most embFedPerOrigin heads for origin and embFedTotal overall, dropping the oldest seen.
func (f *embodiedFed) pruneLocked(origin string) {
	type ref struct {
		o, id string
		seen  time.Time
	}
	drop := func(cands []ref, keep int) {
		sort.Slice(cands, func(i, j int) bool { return cands[i].seen.Before(cands[j].seen) })
		for i := 0; i < len(cands)-keep; i++ {
			delete(f.foreign[cands[i].o], cands[i].id)
			f.nForeig--
			if len(f.foreign[cands[i].o]) == 0 {
				delete(f.foreign, cands[i].o)
			}
		}
	}
	if om := f.foreign[origin]; len(om) > embFedPerOrigin {
		var c []ref
		for id, h := range om {
			c = append(c, ref{origin, id, h.Seen})
		}
		drop(c, embFedPerOrigin)
	}
	if f.nForeig > embFedTotal {
		var c []ref
		for o, om := range f.foreign {
			for id, h := range om {
				c = append(c, ref{o, id, h.Seen})
			}
		}
		drop(c, embFedTotal)
	}
}

// ---- GET /v1/embodied/federated

func isEmbodiedFedRoute(p string) bool { return p == "/v1/embodied/federated" }

// handleEmbodiedFed lists heads learned from other members. Any key may read; heads hold no personal data.
func (g *Gateway) handleEmbodiedFed(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.embFed == nil || !g.Cfg.Fabric.embodiedFedAccept() {
		return newErr(404, "embodied federation is not enabled on this gateway", "not_found")
	}
	if _, e := g.auth(ip, r, false); e != nil {
		return e
	}
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	q := r.URL.Query()
	app, pub := q.Get("app"), strings.ToLower(q.Get("publisher"))
	if (app != "" && !commonsAppRe.MatchString(app)) || (pub != "" && !commonsHex64Re.MatchString(pub)) {
		return newErr(400, "bad filter", "invalid_request")
	}
	f := g.embFed
	f.mu.Lock()
	out := []Map{}
	for _, om := range f.foreign {
		for _, h := range om {
			if (app != "" && !containsString(h.Apps, app)) || (pub != "" && h.Publisher != pub) {
				continue
			}
			v := Map{"id": h.ID, "publisher": h.Publisher, "apps": h.Apps, "segments": h.Segments, "merkle_root": h.Root,
				"created_at": h.CreatedAt, "from": h.From, "from_trust": h.FromTrust, "seen_ms": h.Seen.UnixMilli(), "head": h.Wire}
			if h.Source != "" {
				v["source"] = h.Source
				v["fetch"] = h.Source + "/v1/embodied/packs/" + h.ID + "/pack"
			}
			out = append(out, v)
		}
	}
	f.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i]["created_at"].(int64), out[j]["created_at"].(int64); a != b {
			return a > b
		}
		return out[i]["id"].(string) < out[j]["id"].(string)
	})
	if len(out) > commonsListMax {
		out = out[:commonsListMax]
	}
	return ok(w, Map{"object": "list", "data": out})
}

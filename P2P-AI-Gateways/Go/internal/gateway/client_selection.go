package gateway

// client_selection.go -- what a client may choose for one chat request, and how it finds out what it can choose
// (docs/features/client-selection.md; rows NSR-9 to NSR-14 of docs/features/network-selection-and-9router-plan.md).
//
// Purpose:
//   - GET /v1/tiers (NSR-10) lists the VRAM tiers with a count of peers; GET /v1/combos (NSR-11) lists the owner's combos.
//   - X-P2P-Cluster: <tier> (NSR-14) keeps a request on one tier; X-P2P-Peer: <id> (NSR-12) keeps it on one peer.
//   - model "auto" (NSR-9) lets the gateway pick the model.
//   - "served" on every chat answer, and two headers (NSR-13), say what really answered.
//
// Inputs / trust boundary: two request headers and the model word are client text (untrusted). Node speeds come from
// fit cards (node claims) that the gateway discounts with its own measurements (fit_routing.go).
// Outputs: two JSON lists, fields and headers on the answer, and a narrower list of planned nodes.
//
// Security controls:
//   - Narrowing only (NIST AC-4, AC-6): the choice filters the nodes plan() already allowed for the key's trust level,
//     licence, requirements and score. It never adds a node, and it holds for the drafts of tiered mode and for every
//     re-plan after a fault.
//   - Fail closed (CWE-636): a tier or peer that can't serve gives an error. The request never moves elsewhere silently.
//   - Peer choice is off by default (GATEWAY_PEER_PICK, CWE-1188). Private nodes, nodes that joined without a token and
//     federation members can't be picked. Every refusal has the same text, so the header can't be used to probe which
//     peers exist (CWE-203, CWE-204).
//   - Lists hold counts, never node names, and count only nodes at the key's own trust level (CWE-200).
//   - Header values are matched against exact allow-lists and are never echoed or logged (CWE-20, CWE-117).
//   - "auto" never picks a cloud model: that would send the prompt to a third party nobody named (CWE-359).
// Dependencies: Go standard library only.

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const (
	clusterHeader     = "X-P2P-Cluster"
	peerHeader        = "X-P2P-Peer"
	excludePeerHeader = "X-P2P-Exclude-Peers"
	// splitCluster is the cluster of split-model head nodes. It is no rung of the VRAM ladder.
	splitCluster = "distributed"
	autoModel    = "auto"

	peerPickOff     = "off"
	peerPickTrusted = "trusted"
	peerPickAll     = "all"

	// maxAutoModels bounds how many models one "auto" request plans for (CWE-400).
	maxAutoModels = 64
	// maxExcludedPeers bounds how many peer ids X-P2P-Exclude-Peers may carry (CWE-400).
	maxExcludedPeers = 64
)

// publicPeerIDRe is the exact form of a public peer id (publicPeerID).
var publicPeerIDRe = regexp.MustCompile(`^peer-[0-9a-f]{24}$`)

// nonChatModelRe finds models that make vectors or scores instead of text. Nodes don't report what a model is for, so
// the name is all there is.
var nonChatModelRe = regexp.MustCompile(`(?i)embed|rerank|(^|[/_-])(bge|gte|e5|minilm)([:_-]|$)`)

// ---------------------------------------------------------------- choosing a tier or a peer

// clientPick is the tier, peer, or excluded-peer set a client chose for one request. nil = no choice.
type clientPick struct {
	tier    string              // a configured tier name, or ""
	peer    string              // a public peer id, or ""
	exclude map[string]struct{} // public peer ids excluded by X-P2P-Exclude-Peers (NXR-05)
	mode    string              // GATEWAY_PEER_PICK at the time of the request
}

// parseExcludePeers reads X-P2P-Exclude-Peers (NXR-05): up to maxExcludedPeers comma-separated public peer ids.
//
// SECURITY: narrowing-only deny-list validated with exact allow-list regex, no echoing of caller text (CWE-20,
// CWE-117, CWE-400). Works regardless of GATEWAY_PEER_PICK because it only prevents sending a client's own prompt
// to excluded peers and uses a uniform 503 when none remain (CWE-203, CWE-204).
func parseExcludePeers(r *http.Request) (map[string]struct{}, *apiErr) {
	raw, ok := oneHeader(r, excludePeerHeader)
	if !ok {
		return nil, newErr(400, excludePeerHeader+" must appear at most once", "invalid_request")
	}
	if raw == "" {
		return nil, nil
	}
	// Hard byte cap before splitting: 64 * len("peer-" + 24 hex + ", ") is well under 2 KiB (CWE-400).
	if len(raw) > maxExcludedPeers*32 {
		return nil, newErr(400, excludePeerHeader+" must list up to 64 comma-separated peer_id values from GET /v1/peers/capabilities", "invalid_request")
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxExcludedPeers {
		return nil, newErr(400, excludePeerHeader+" must list up to 64 comma-separated peer_id values from GET /v1/peers/capabilities", "invalid_request")
	}
	out := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		id := strings.TrimSpace(p)
		if !publicPeerIDRe.MatchString(id) {
			return nil, newErr(400, excludePeerHeader+" must list up to 64 comma-separated peer_id values from GET /v1/peers/capabilities", "invalid_request")
		}
		out[id] = struct{}{}
	}
	return out, nil
}

// oneHeader returns the only value of header name. ok is false when the header was sent more than once.
//
// SECURITY: a second value, for example one added by a proxy, is refused instead of guessed at (CWE-20, CWE-444).
func oneHeader(r *http.Request, name string) (v string, ok bool) {
	vals := r.Header.Values(name)
	switch len(vals) {
	case 0:
		return "", true
	case 1:
		return strings.TrimSpace(vals[0]), true
	}
	return "", false
}

// clientPickOf reads X-P2P-Cluster and X-P2P-Peer. It returns nil when neither narrows the request
// ("X-P2P-Cluster: distributed" is handled by plan()). Errors are 400 for a malformed or unknown value and 403 when
// the operator has peer choice off.
func (g *Gateway) clientPickOf(r *http.Request) (*clientPick, *apiErr) {
	tier, ok := oneHeader(r, clusterHeader)
	if !ok || (tier != "" && tier != splitCluster && !g.Reg.tierNames()[tier]) {
		return nil, newErr(400, clusterHeader+" must be one tier name from GET /v1/tiers", "invalid_request")
	}
	if tier == splitCluster {
		tier = ""
	}
	peer, ok := oneHeader(r, peerHeader)
	if !ok || (peer != "" && !publicPeerIDRe.MatchString(peer)) {
		return nil, newErr(400, peerHeader+" must be one peer_id from GET /v1/peers/capabilities", "invalid_request")
	}
	mode := g.Cfg.Fabric.peerPick()
	if peer != "" && mode == peerPickOff {
		// SECURITY: refused, not ignored: otherwise the prompt would go to a peer the client did not pick (CWE-636).
		return nil, newErr(403, "choosing a peer is turned off on this gateway", "peer_pick_off")
	}
	exclude, exErr := parseExcludePeers(r)
	if exErr != nil {
		return nil, exErr
	}
	if tier == "" && peer == "" && len(exclude) == 0 {
		return nil, nil
	}
	return &clientPick{tier: tier, peer: peer, exclude: exclude, mode: mode}, nil
}

// filter keeps the nodes that match the choice. A nil pick keeps every node.
func (p *clientPick) filter(ns []*Node) []*Node {
	if p == nil {
		return ns
	}
	out := make([]*Node, 0, len(ns))
	for _, n := range ns {
		if p.tier != "" && n.Cluster != p.tier {
			continue
		}
		// SECURITY: exclusions apply even when GATEWAY_PEER_PICK is off and never add nodes (AC-4, CWE-636).
		if len(p.exclude) > 0 {
			if _, blocked := p.exclude[publicPeerID(n)]; blocked {
				continue
			}
		}
		// SECURITY: whether a node may be picked is checked here too, not only in the list (CWE-602).
		if p.peer != "" && (!peerPickable(n, p.mode) || publicPeerID(n) != p.peer) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// refusal is the error for a choice that no node can serve now. The peer and exclusion texts are uniform so headers
// cannot probe which peers exist, are private, or are busy (CWE-204).
func (p *clientPick) refusal() *apiErr {
	var e *apiErr
	switch {
	case p.peer != "":
		e = newErr(503, "the chosen peer can't serve this request now", "peer_not_available")
	case p.tier != "":
		e = newErr(503, "no node of the chosen tier can serve this model now", "tier_not_available")
	default:
		e = newErr(503, "no peer can serve this request with the chosen exclusions", "no_eligible_peer")
	}
	e.retry = 2
	return e
}

// peerPick is GATEWAY_PEER_PICK with its default.
func (f FabricConfig) peerPick() string {
	if f.PeerPick == "" {
		return peerPickOff
	}
	return f.PeerPick
}

// peerPickable reports whether a client may pick node n under mode.
//
// SECURITY: never a private node (the owner's own machine), a node that joined without a token (nobody vouched for it)
// or a federation member (a gateway, not a peer). NIST AC-3, deny by default.
func peerPickable(n *Node, mode string) bool {
	t := n.Trust()
	if t == TrustPrivate || n.openEnrolled || n.fedMember != "" {
		return false
	}
	return mode == peerPickAll || (mode == peerPickTrusted && t == TrustTrusted)
}

// publicPeerID is the id clients use for node n. It is a one-way hash, so the admin-only peer id and the address stay
// out of the listing. An attached peer keeps its id when it reconnects, and every replica computes the same one.
func publicPeerID(n *Node) string {
	src := "http\x00" + n.ID
	if n.Attached {
		src = "attached\x00" + n.attachPeer
	}
	sum := sha256.Sum256([]byte("P2P-PEER-PICK-v1\x00" + src))
	return "peer-" + hex.EncodeToString(sum[:12])
}

// ---------------------------------------------------------------- lists for every key

// routeSelection serves GET /v1/tiers and GET /v1/combos for any valid key. handled is false for other requests.
func (g *Gateway) routeSelection(w http.ResponseWriter, r *http.Request, ip string) (e *apiErr, handled bool) {
	p := r.URL.Path
	if r.Method != http.MethodGet || (p != "/v1/tiers" && p != "/v1/combos") {
		return nil, false
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e, true
	}
	data := []Map{}
	if p == "/v1/tiers" {
		data = g.tierList(k)
	} else {
		data = g.comboList(k)
	}
	return sendCacheable(w, r, Map{"object": "list", "data": data}), true
}

// tierList is the VRAM ladder in order, then the split-model cluster, each with the number of peers in service that
// key k may use.
func (g *Gateway) tierList(k *APIKey) []Map {
	need := g.Keys.TrustOf(k) // before the registry lock: TrustOf takes the key store lock
	peers := map[string]int{}
	g.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			if v.InService(n) && n.Trust().Meets(need) { // SECURITY: the same level filter as routing (CWE-200)
				peers[n.Cluster]++
			}
		}
	})
	out := make([]Map, 0, len(g.Reg.Clusters)+1)
	for i, c := range g.Reg.Clusters {
		out = append(out, Map{"id": c.Name, "object": "tier", "kind": "ladder", "order": i, "min_vram_gb": c.MinGB, "peers": peers[c.Name]})
	}
	return append(out, Map{"id": splitCluster, "object": "tier", "kind": "split", "order": nil, "min_vram_gb": nil, "peers": peers[splitCluster]})
}

// comboList is the owner's combos with how many of their models key k may use. A combo with none is left out, because
// a request for it is answered like an unknown model (CWE-639, CWE-204).
func (g *Gateway) comboList(k *APIKey) []Map {
	out := []Map{}
	st := g.routingStoreOf()
	if st == nil || st.current() == nil {
		return out
	}
	for _, ref := range st.current().all() {
		usable := 0
		for _, m := range ref.combo.Models {
			if k.MayUse(m) {
				usable++
			}
		}
		if usable > 0 {
			out = append(out, Map{"id": routingComboPrefix + ref.combo.Name, "object": "combo", "name": ref.combo.Name,
				"description": ref.combo.Description, "pool": ref.pool, "models": usable})
		}
	}
	return out
}

// ---------------------------------------------------------------- model "auto"

// autoTimeLimit is how long an answer may take, in predicted seconds, before "auto" prefers a faster model. A bigger
// task gets more time.
func autoTimeLimit(class string) float64 {
	switch class {
	case classHeavy:
		return 180
	case classLight:
		return 30
	}
	return 90
}

// autoOption is one model "auto" can choose: its memory need (the only size measure every model has) and the predicted
// time on the node that would serve it. NaN = no speed known.
type autoOption struct {
	model string
	size  float64
	secs  float64
}

// bestAuto picks the largest model expected to answer within limit seconds, or the fastest when none is. A model with
// no known speed counts as within the limit, otherwise a new model would never be tried. Ties go to the faster model,
// then to the name, so the same network state always gives the same answer. opts must not be empty.
func bestAuto(opts []autoOption, limit float64) autoOption {
	secs := func(o autoOption) float64 {
		if math.IsNaN(o.secs) {
			return limit
		}
		return o.secs
	}
	best := opts[0]
	for _, o := range opts[1:] {
		a, b := secs(o), secs(best)
		aIn, bIn := a <= limit, b <= limit
		better := false
		switch {
		case aIn != bIn:
			better = aIn
		case aIn && o.size != best.size:
			better = o.size > best.size
		case a != b:
			better = a < b
		default:
			better = o.model < best.model
		}
		if better {
			best = o
		}
	}
	return best
}

// resolveAuto replaces the model "auto" by a real one the key may use and a node can serve now. Any other model, or a
// model that is really called "auto", is left alone. Call it after applyRequestLicence and before payGate.
//
// SECURITY: every option is planned with the request's own trust, licence, requirement, tier and peer filters, so
// "auto" reaches nothing that naming the model wouldn't (NIST AC-4, CWE-863).
func (g *Gateway) resolveAuto(r *http.Request, k *APIKey, c *Canon) *apiErr {
	if c.Model != autoModel {
		return nil
	}
	if _, real := g.catalogEntry(k, autoModel); real {
		return nil
	}
	if len(r.Header.Values(payHeaderOptIn)) > 0 {
		// SECURITY: a price belongs to one model. The choice could change between the quote and the payment.
		return newErr(400, `a paid request must name its model; "auto" is for free requests`, "invalid_request")
	}
	trust, e := g.requiredTrust(r, k)
	if e != nil {
		return e
	}
	pick, e := g.clientPickOf(r)
	if e != nil {
		return e
	}
	models := []autoOption{}
	for _, m := range g.catalogFor(k, nil) { // only models the key may use
		size := ModelVRAMGB(m.ID, g.Cfg.ModelVRAMGB)
		if size <= 0 || isCloudModel(m.ID) || nonChatModelRe.MatchString(m.ID) {
			continue
		}
		models = append(models, autoOption{model: m.ID, size: size})
	}
	sort.SliceStable(models, func(i, j int) bool { return models[i].size > models[j].size })
	if len(models) > maxAutoModels {
		models = models[:maxAutoModels]
	}
	out := fitDefaultOut
	if v, ok := c.Options["num_predict"].(float64); ok && v >= 1 && v <= 1e6 {
		out = int(v)
	}
	prompt := EstimateTokens(msgText(c.Messages))
	opts := []autoOption{}
	for _, o := range models {
		try := *c // plan() writes its refusal reasons on the request, so each option gets its own copy
		try.Model, try.rtHints = o.model, nil
		finals, _ := g.plan(&try, g.routingMode(r), r.Header.Get(clusterHeader), trust)
		if finals = pick.filter(finals); len(finals) == 0 {
			continue
		}
		g.Reg.View(func(v RegView) { o.secs = fitTime(finals[0], o.model, prompt, out, fitHostInflight(v.Nodes())) })
		opts = append(opts, o)
	}
	if len(opts) == 0 {
		if pick != nil {
			return pick.refusal()
		}
		e := newErr(503, "no model can serve this request now", "no_capacity")
		e.retry = 2
		return e
	}
	c.Model = bestAuto(opts, autoTimeLimit(classify(heaviness(featuresOf(c))))).model
	return nil
}

// isCloudModel reports whether the name marks a model that a node only forwards to a hosted service.
func isCloudModel(m string) bool {
	return strings.HasSuffix(m, "-cloud") || strings.Contains(m, ":cloud")
}

// routingMode is the routing mode of one request: X-P2P-Mode when it is a known word, else the operator's setting.
func (g *Gateway) routingMode(r *http.Request) string {
	if m := r.Header.Get("X-P2P-Mode"); m == "climb" || m == "tiered" {
		return m
	}
	return g.Cfg.RoutingMode
}

// ---------------------------------------------------------------- what answered

// servedInfo says what answered a chat request.
//
// SECURITY: model, tier, engine kind and price only, never the node that served it (CWE-200). All of it is the
// gateway's own record, not something the node wrote in its answer (CWE-345).
type servedInfo struct {
	Model, Tier, Engine string
	CostMicroUSD        uint64 // price plus gateway fee of a paid job, 0 for a free one
	Paid                bool
}

// servedOf reads job j's record for request c.
func (g *Gateway) servedOf(j *job, c *Canon) servedInfo {
	s := servedInfo{Model: c.Model, Engine: g.jobEngine(j), CostMicroUSD: c.paidMicro, Paid: c.paidMicro > 0}
	if j != nil {
		g.mu.Lock()
		s.Tier = j.Tier
		g.mu.Unlock()
	}
	return s
}

// stamp adds "served_model_engine" (older clients read it) and "served" to a final answer.
func (s servedInfo) stamp(m Map) {
	if s.Engine == "" {
		return // no node answered, so there is nothing to report
	}
	m["served_model_engine"] = s.Engine
	m["served"] = Map{"model": s.Model, "tier": s.Tier, "engine": s.Engine, "paid": s.Paid, "cost_micro_usd": s.CostMicroUSD}
}

// setHeaders writes X-P2P-Served-Model and X-P2P-Served-Tier. On a stream they name the node that started the answer;
// "served" in the last chunk is right even when the job moved afterwards.
func (s servedInfo) setHeaders(h http.Header) {
	if modelNameRe.MatchString(s.Model) { // SECURITY: only a name that can't break a header (CWE-113)
		h.Set("X-P2P-Served-Model", s.Model)
	}
	if s.Tier != "" { // tier names come from the operator's configuration
		h.Set("X-P2P-Served-Tier", s.Tier)
	}
}

package gateway

// api_models.go -- the live model catalog and the model metadata routes.
//
// Purpose: answers "which models can I use right now?" for OpenAI and Ollama clients
// (Hermes, Open WebUI, the Ollama CLI), and enforces the per-key model allow-list that both
// the catalog and inference use.
//
// Routes (all need an API key):
//
//	GET  /v1/models          OpenAI list, filtered by the key, with ETag / If-None-Match
//	GET  /v1/models/{id}     one model, 404 when the key may not see it or nobody serves it
//	GET  /api/tags           Ollama list, same catalog
//	GET  /api/ps             Ollama "running models": what online nodes have loaded
//	POST /api/show           Ollama model metadata
//
// How the catalog is built: every node that is in service (scheduler.go inServiceLocked:
// heartbeat within GATEWAY_HEARTBEAT_TIMEOUT_SEC, not quarantined after repeated failures, not
// drained by an admin) and could be picked by routing for a model it advertises contributes
// that model. So a node that stops heartbeating or starts failing drops out of the catalog at
// the same moment routing stops using it (stale-node expiry), and is pruned from the registry
// after ten timeouts (Registry.Rebalance). Under GATEWAY_MODEL_CATALOG_FILE a node contributes
// a model only when the operator's catalog lists it and the node proves its pinned digest
// (models_catalog.go catalogReasonLocked), the same check routing applies.
//
// Inputs / trust boundaries:
//   - Client requests (untrusted): model names are validated (modelNameRe) before use.
//   - Node-reported model names and digests (untrusted contributor data) are only echoed back
//     as JSON strings; they are length- and count-bounded where they enter (strList,
//     setLoaded).
//   - /api/show may ask the gateway's own local Ollama (GATEWAY_OLLAMA_URL, operator trusted);
//     its answer is bounded and reduced to an allow-list of fields.
//
// Security controls:
//   - OWASP API1/API5, CWE-639 / NIST AC-3: a key with a model allow-list (APIKey.Models) can
//     neither list nor call other models; listing and inference use the same check (MayUse),
//     so a user cannot discover a model they may not invoke. A refused model answers 404
//     exactly like an unknown one, so allow-lists cannot be probed.
//   - CWE-200: peer ids, endpoints and node names never appear in these user routes; digests
//     do (they are public content hashes, and clients use them to pin a model).
//   - CWE-20: model names and allow-list entries match modelNameRe; allow-lists are capped.
//   - CWE-400 / CWE-770: /api/show reads at most 4 MiB from Ollama with a 10 s timeout.
//   - CWE-494 / CWE-345: under the operator catalog, only allow-listed models that a node holds
//     with the pinned digest are listed, so clients are never offered a model routing refuses.
//   - CWE-636: an invalid stored allow-list refuses the key instead of widening it
//     (KeyStore.load, decodeKey).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// maxKeyModels caps a key's model allow-list (CWE-770).
	maxKeyModels = 64
	// showTimeout and maxShowBytes bound the /api/show call to the local Ollama (CWE-400).
	showTimeout  = 10 * time.Second
	maxShowBytes = 4 << 20
)

// modelNameRe is the accepted model name: Ollama names (llama3.2:1b, hf.co/org/x:Q4_K_M,
// library/qwen2.5@sha256...) without spaces, quotes or control characters.
var modelNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)

// modelPathRe is GET /v1/models/{id}; the id is checked against modelNameRe separately.
var modelPathRe = regexp.MustCompile(`^/v1/models/(.+)$`)

// validModelScope checks a key's model allow-list. Each entry is a model name, or a prefix
// ending in "*" ("llama3*" allows every llama3 tag; "*" alone allows everything).
//
// Security: entries are validated with the model-name pattern so a stored list cannot carry
// control characters into logs or JSON (CWE-20, CWE-117); the list is capped (CWE-770).
func validModelScope(models []string) error {
	if len(models) > maxKeyModels {
		return errors.New("too many models (at most 64)")
	}
	for _, m := range models {
		base := strings.TrimSuffix(m, "*")
		if m == "*" {
			continue
		}
		if !modelNameRe.MatchString(base) {
			return errors.New("invalid model in models")
		}
	}
	return nil
}

// modelBase drops a ":latest" tag, which Ollama treats as the same model.
func modelBase(m string) string { return strings.TrimSuffix(m, ":latest") }

// MayUse reports whether key k may list and use model.
//
// Admin keys and keys without an allow-list may use every model. Otherwise the model must
// equal an entry (":latest" ignored on both sides) or start with an entry's prefix ("x*").
//
// Security: the single entitlement check for the catalog, inference, embeddings and
// /api/show (OWASP API5, CWE-639). Deny by default once a list is set.
func (k *APIKey) MayUse(model string) bool {
	if k == nil {
		return false
	}
	if k.Role == "admin" || len(k.Models) == 0 {
		return true
	}
	b := modelBase(model)
	for _, e := range k.Models {
		if strings.HasSuffix(e, "*") {
			if strings.HasPrefix(model, strings.TrimSuffix(e, "*")) {
				return true
			}
			continue
		}
		if modelBase(e) == b {
			return true
		}
	}
	return false
}

// errModelNotFound is the answer for a model that is unknown, not served, or not allowed
// for the key. One answer for all three, so allow-lists cannot be probed (CWE-204).
func errModelNotFound() *apiErr { return newErr(404, "model not found", "model_not_found") }

// catalogModel is one routable model, aggregated over every node that serves it.
type catalogModel struct {
	ID        string
	Providers int      // online, healthy nodes that would be picked for it (ADR-039: nodes on standby not counted)
	Clusters  []string // their clusters, sorted
	Digests   []string // content digests reported by attached nodes, sorted (may be empty)
	// HTTPNodes counts providers reachable over HTTP (static Ollama or registered nodes).
	HTTPNodes int
	// EmbedNodes counts providers that can take embeddings (api_embeddings.go embedCapable): the
	// HTTP nodes plus attached nodes that list "embed_v1".
	EmbedNodes int
	// Engine is the model's engine (NR-8): "nexus-native" for a `nexus/` model, else "ollama".
	Engine string
	// Engines is the lane kinds of its providers that can run it (ollama, nexus-proxy, nexus-native), sorted.
	Engines []string
}

// loadedDigests copies the model -> digest map of each attached peer.
func (a *nodeAttach) loadedDigests() map[string]map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]map[string]string, len(a.peers))
	for id, p := range a.peers {
		m := make(map[string]string, len(p.loaded))
		for k, v := range p.loaded {
			m[k] = v
		}
		out[id] = m
	}
	return out
}

// catalog returns the models key k may use and that at least one node can serve now,
// sorted by id. k == nil means unfiltered (internal use only). Only nodes at or above the
// key's min_trust count (trust.go): a key never sees a model that only lower-level nodes
// serve, and providers, clusters and digests describe only the nodes it may reach.
func (g *Gateway) catalog(k *APIKey) []catalogModel {
	return g.catalogFor(k, nil)
}

// catalogFor is catalog limited to nodes whose capability record meets req (nil: no limit).
// It counts the same records chat requirements routing reads (Node.Platform, the node's own
// self-reported record), so a model listed for req is one a chat request carrying req can
// reach (platform_caps.go, docs/features/peer-capabilities.md).
//
// Security: deny by default: a node without a valid record never meets a non-nil req
// (Requirements.Meets), so the filter can only hide models, never add any (NIST AC-3).
func (g *Gateway) catalogFor(k *APIKey, req *Requirements) []catalogModel {
	type agg struct {
		providers, http, embeds int
		clusters                map[string]bool
		engines                 map[string]bool // NR-8: lane kinds of the providers that can run it
		peers                   []string
	}
	byID := map[string]*agg{}
	need := TrustPublic
	if k != nil {
		need = g.Keys.TrustOf(k) // before Reg.mu: TrustOf takes the key store lock
	}
	g.Reg.View(func(v RegView) { // ADR-051 R-1: one locked, consistent read
		for _, n := range v.Nodes() {
			if !n.Trust().Meets(need) {
				continue // SECURITY: the same level filter as routing (NIST AC-4, CWE-200)
			}
			// Same eligibility as routing (Registry.Candidates / Distributed): in service, so an
			// expired, quarantined or drained node is gone from the catalog at once. A node that is
			// only busy stays listed: the per-node in-flight cap is momentary.
			if !v.InService(n) {
				continue
			}
			if !req.Meets(n.Platform) {
				continue // the requirements filter of GET /v1/models?requirements=...
			}
			for _, m := range n.Models {
				// Distributed nodes and federation members plan their own memory, as routing does
				// (scheduler.go fitLocked), so only a plain node is checked for room here.
				if n.Cluster != "distributed" && n.fedMember == "" && !n.CanServe(m, ModelVRAMGB(m, g.Cfg.ModelVRAMGB)) {
					continue // too little memory for it: routing would never pick this node
				}
				// SECURITY: under GATEWAY_MODEL_CATALOG_FILE, list a model only when the operator
				// allows it and this node proves its pinned digest (CWE-494, CWE-345).
				if v.CatalogReason(n, m) != "" {
					continue
				}
				a := byID[m]
				if a == nil {
					a = &agg{clusters: map[string]bool{}, engines: map[string]bool{}}
					byID[m] = a
				}
				// ADR-039 M2: a node on standby for another upstream stays listed (it frees up when its main upstream
				// goes quiet, so the list does not flap) but is not counted as capacity: providers feeds the federation
				// capacity record and the discovery advert (upstream_load.go).
				if !(n.upKnown && n.upStandby) {
					a.providers++
				}
				a.clusters[n.Cluster] = true
				for _, k := range modelLaneKinds(n, m) {
					a.engines[k] = true
				}
				if n.Attached {
					a.peers = append(a.peers, n.attachPeer)
					if n.Embeds {
						a.embeds++
					}
				} else if n.Cluster != "distributed" && n.fedMember == "" {
					a.http++
					a.embeds++
				}
			}
		}
	})
	var digests map[string]map[string]string
	if g.attach != nil {
		digests = g.attach.loadedDigests() // a.mu taken after Reg.mu is released (no lock nesting)
	}
	out := make([]catalogModel, 0, len(byID))
	for id, a := range byID {
		if k != nil && !k.MayUse(id) {
			continue
		}
		c := catalogModel{ID: id, Providers: a.providers, HTTPNodes: a.http, EmbedNodes: a.embeds, Clusters: []string{}, Digests: []string{},
			Engine: catalogEngine(id), Engines: sortedSet(a.engines)}
		for cl := range a.clusters {
			c.Clusters = append(c.Clusters, cl)
		}
		seen := map[string]bool{}
		for _, p := range a.peers {
			if d := digests[p][id]; d != "" && !seen[d] {
				seen[d] = true
				c.Digests = append(c.Digests, d)
			}
		}
		sort.Strings(c.Clusters)
		sort.Strings(c.Digests)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// catalogEntry finds model in key k's catalog (":latest" ignored).
func (g *Gateway) catalogEntry(k *APIKey, model string) (catalogModel, bool) {
	for _, c := range g.catalog(k) {
		if c.ID == model || modelBase(c.ID) == modelBase(model) {
			return c, true
		}
	}
	return catalogModel{}, false
}

// openAIModel is one OpenAI model object with the namespaced p2p extension.
func (g *Gateway) openAIModel(c catalogModel) Map {
	p2p := Map{"providers": c.Providers, "clusters": c.Clusters, "digests": c.Digests, "embeddings": c.EmbedNodes > 0,
		"engine": c.Engine, "engines": c.Engines}
	if lic := g.declaredLicence(c.ID); lic != "" {
		p2p["licence"] = lic
	}
	return Map{"id": c.ID, "object": "model", "created": g.started.Unix(), "owned_by": "p2p-network", "p2p": p2p}
}

// sendCacheable sends a JSON body with an ETag and answers 304 when the client already has it.
// The body is per key, so caches may keep it privately and must revalidate ("private, no-cache").
func sendCacheable(w http.ResponseWriter, r *http.Request, body any) *apiErr {
	data, _ := json.Marshal(body)
	sum := sha256.Sum256(data)
	tag := `"` + hex.EncodeToString(sum[:12]) + `"`
	h := w.Header()
	h.Set("ETag", tag)
	h.Set("Cache-Control", "private, no-cache")
	h.Set("Vary", "Authorization, x-api-key")
	for _, t := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		if t = strings.TrimPrefix(strings.TrimSpace(t), "W/"); t == tag || t == "*" {
			h.Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	send(w, 200, data, map[string]string{"Cache-Control": "private, no-cache"})
	return nil
}

// routeModels serves the catalog and metadata routes. handled is false when the request is
// not one of them.
func (g *Gateway) routeModels(w http.ResponseWriter, r *http.Request, ip string) (e *apiErr, handled bool) {
	m, p := r.Method, r.URL.Path
	switch {
	case m == "GET" && p == "/v1/models":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e, true
		}
		req, e := modelsQueryRequirements(r)
		if e != nil {
			return e, true
		}
		data := []Map{}
		for _, c := range g.catalogFor(k, req) {
			data = append(data, g.openAIModel(c))
		}
		return sendCacheable(w, r, Map{"object": "list", "data": data}), true
	case m == "GET" && modelPathRe.MatchString(p):
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e, true
		}
		id := modelPathRe.FindStringSubmatch(p)[1]
		if !modelNameRe.MatchString(id) {
			return errModelNotFound(), true
		}
		c, found := g.catalogEntry(k, id)
		if !found {
			return errModelNotFound(), true
		}
		return sendCacheable(w, r, g.openAIModel(c)), true
	case m == "GET" && p == "/api/tags":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e, true
		}
		ms := []Map{}
		for _, c := range g.catalog(k) {
			ms = append(ms, ollamaModel(c))
		}
		return sendCacheable(w, r, Map{"models": ms}), true
	case m == "GET" && p == "/api/ps":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e, true
		}
		// The network keeps a model "running" as long as a node has it loaded, so /api/ps is
		// the catalog; sizes are not reported by nodes and are 0.
		ms := []Map{}
		for _, c := range g.catalog(k) {
			o := ollamaModel(c)
			o["size_vram"] = 0
			ms = append(ms, o)
		}
		return ok(w, Map{"models": ms}), true
	case m == "POST" && p == "/api/show":
		k, e := g.auth(ip, r, false)
		if e != nil {
			return e, true
		}
		b, e := g.readBody(w, r)
		if e != nil {
			return e, true
		}
		return g.show(w, r.Context(), k, b), true
	}
	return nil, false
}

// ollamaModel is one /api/tags entry.
func ollamaModel(c catalogModel) Map {
	o := Map{"name": c.ID, "model": c.ID, "size": 0, "details": Map{}, "p2p": Map{"providers": c.Providers, "digests": c.Digests}}
	if len(c.Digests) > 0 {
		o["digest"] = c.Digests[0]
	}
	return o
}

// showFields is what /api/show passes through from the local Ollama. "modelfile" and
// "license" are left out: the modelfile names paths on the gateway host (CWE-200) and both
// can be large.
var showFields = []string{"parameters", "template", "details", "model_info", "capabilities", "modified_at"}

// show answers POST /api/show {"model": name} (or the older "name").
//
// When the gateway's own Ollama (static node) serves the model, its metadata is returned,
// reduced to showFields. Otherwise attached nodes that list "model_info_v1" are asked
// (node_model_info.go), and when none answers a minimal answer is built from the catalog.
func (g *Gateway) show(w http.ResponseWriter, ctx context.Context, k *APIKey, b Map) *apiErr {
	model, _ := b["model"].(string)
	if model == "" {
		model, _ = b["name"].(string)
	}
	if !modelNameRe.MatchString(model) {
		return newErr(400, "model is required", "invalid_request")
	}
	c, found := g.catalogEntry(k, model)
	if !found {
		return errModelNotFound()
	}
	out := Map{"details": Map{}, "model_info": Map{}, "capabilities": []string{"completion"}}
	if meta := g.localShow(ctx, c.ID); meta != nil {
		for _, f := range showFields {
			if v, has := meta[f]; has {
				out[f] = v
			}
		}
	} else if meta := g.attachedModelInfo(ctx, k, c.ID); meta != nil {
		// SECURITY: contributor metadata is already reduced to an allow-list (sanitizeModelInfo,
		// CWE-20/CWE-116); no template, parameters or modelfile come from a contributor node.
		// LIC-7: a `licence_advisory` here is the node's own report, shown with routes:false; routing
		// uses the catalogue licence only.
		for f, v := range meta {
			out[f] = v
		}
	}
	out["p2p"] = Map{"providers": c.Providers, "clusters": c.Clusters, "digests": c.Digests}
	return ok(w, out)
}

// localShow asks the static local Ollama for model metadata; nil when there is no such node,
// it does not have the model, or the call fails (best effort, the caller falls back).
func (g *Gateway) localShow(ctx context.Context, model string) Map {
	ep := g.Reg.StaticEndpoint(model)
	if ep == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, showTimeout)
	defer cancel()
	body, _ := json.Marshal(Map{"model": model})
	req, err := http.NewRequestWithContext(cctx, "POST", ep+"/api/show", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	var meta Map
	// SECURITY: bounded read (CWE-400); a reply that does not decode is ignored.
	if json.NewDecoder(io.LimitReader(resp.Body, maxShowBytes)).Decode(&meta) != nil {
		return nil
	}
	return meta
}

// maxModelsQueryReq bounds the requirements query value of GET /v1/models. The largest valid
// object (8 languages, 16 tools, 4 short words) fits well inside it.
const maxModelsQueryReq = 2048

// modelsQueryRequirements reads the optional requirements query parameter of GET /v1/models:
// the same JSON object a chat request carries in "requirements", URL-encoded, for example
// /v1/models?requirements=%7B%22languages%22%3A%5B%22python%3E%3D3.12%22%5D%7D. It returns
// (nil, nil) when the parameter is absent.
//
// Security: the value is untrusted client input. It is length-bounded before decoding
// (CWE-770), must appear at most once, so two values cannot disagree about the filter
// (CWE-235), must be one JSON object with nothing after it, and then goes through
// ParseRequirements, which refuses unknown keys and allow-lists every value (CWE-20). A bad
// value is a 400, never a silently unfiltered list. No other query parameter changes the
// answer.
func modelsQueryRequirements(r *http.Request) (*Requirements, *apiErr) {
	vals, ok := r.URL.Query()["requirements"]
	if !ok {
		return nil, nil
	}
	bad := func(msg string) (*Requirements, *apiErr) {
		return nil, newErr(400, "invalid requirements: "+msg, "invalid_request")
	}
	if len(vals) != 1 {
		return bad("give the requirements parameter once")
	}
	if len(vals[0]) > maxModelsQueryReq {
		return bad(fmt.Sprintf("at most %d bytes", maxModelsQueryReq))
	}
	dec := json.NewDecoder(strings.NewReader(vals[0]))
	var v any
	if err := dec.Decode(&v); err != nil {
		return bad("must be a JSON object")
	}
	// A second Decode must hit the end: "{}x" or "{}}" is refused, not read as "{}".
	var rest any
	if err := dec.Decode(&rest); err != io.EOF {
		return bad("must be one JSON object")
	}
	if v == nil {
		return bad("must be an object")
	}
	req, e := ParseRequirements(v)
	if e == nil {
		e = req.withoutMinScore()
	}
	return req, e
}

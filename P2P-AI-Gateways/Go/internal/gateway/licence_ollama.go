package gateway

// licence_ollama.go -- ADR-056 P4: bounded Ollama `/api/show` license/licenses layer
// classification (below catalogue & model-licenses.json) and node-advert narrow-only helpers.
//
// Security controls:
//   - CWE-400: localLicenceCache caps at localLicenceCacheMax entries; `/api/show` response body
//     is read through io.LimitReader(..., localShowMaxBytes) with a 2 s timeout, deduplicated
//     in-flight so concurrent requests cannot stampede local Ollama.
//   - CWE-863 / NIST AC-6: Ollama `/api/show` classification runs strictly BELOW the operator's
//     catalogue and model-licenses.json, and ONLY on static operator-owned Ollama nodes. Node
//     model_licences adverts may only ADD restrictions / narrow node eligibility (`nodeModelAdvert`
//     never converts `unknown` into a permissive licence and never loosens a declared licence).
//   - CWE-20: node adverts (`model_licences`) are bounded to maxNodeModelLicences entries,
//     validated with modelNameRe and licence.ValidAcceptedEntry before entering the registry.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

const (
	localLicenceTTL         = 15 * time.Minute
	localLicenceNegativeTTL = 1 * time.Minute
	localLicenceCacheMax    = 256
	localLicenceShowTimeout = 2 * time.Second
	localLicenceShowMaxBody = 1 << 20
	maxNodeModelLicences    = 256
	maxNodeModelLicenceLen  = 256
)

type localLicenceEntry struct {
	declared string
	digest   string
	fetched  time.Time
}

type localLicenceCache struct {
	mu       sync.Mutex
	entries  map[string]localLicenceEntry
	inflight map[string]chan struct{}
}

func (c *localLicenceCache) invalidateExcept(active map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) == 0 {
		return
	}
	for k, e := range c.entries {
		dig, ok := active[k]
		if !ok || (dig != "" && e.digest != "" && e.digest != dig) {
			delete(c.entries, k)
		}
	}
}

func (c *localLicenceCache) get(key, digest string, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		return "", false
	}
	e, ok := c.entries[key]
	if !ok {
		return "", false
	}
	if digest != "" && e.digest != "" && e.digest != digest {
		delete(c.entries, key)
		return "", false
	}
	ttl := localLicenceTTL
	if e.declared == "" {
		ttl = localLicenceNegativeTTL
	}
	if now.Sub(e.fetched) > ttl {
		delete(c.entries, key)
		return "", false
	}
	return e.declared, true
}

func (c *localLicenceCache) put(key, digest, declared string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]localLicenceEntry, 16)
	}
	if len(c.entries) >= localLicenceCacheMax {
		for k, e := range c.entries {
			ttl := localLicenceTTL
			if e.declared == "" {
				ttl = localLicenceNegativeTTL
			}
			if now.Sub(e.fetched) > ttl {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= localLicenceCacheMax {
			c.entries = make(map[string]localLicenceEntry, 16)
		}
	}
	c.entries[key] = localLicenceEntry{declared: declared, digest: digest, fetched: now}
}

// staticLocalEndpoint returns the endpoint and current digest for model if a static local
// node currently serves it.
func (g *Gateway) staticLocalModelTarget(model string) (endpoint, digest string) {
	if g == nil || g.Reg == nil || g.client == nil {
		return "", ""
	}
	want := modelKey(model)
	for _, n := range g.Reg.StaticNodes() {
		if n.Endpoint == "" {
			continue
		}
		for _, m := range n.Models {
			if modelKey(m) == want {
				var dig string
				if n.Digests != nil {
					dig = n.Digests[want]
				}
				return n.Endpoint, dig
			}
		}
	}
	return "", ""
}

// ollamaShowLicence queries static local Ollama `/api/show` and classifies its `license` /
// `licenses` text layers via internal/licence.Returns "" on error, non-local models, or `unknown`.
func (g *Gateway) ollamaShowLicence(model string) string {
	ep, dig := g.staticLocalModelTarget(model)
	if ep == "" {
		return ""
	}
	key := modelKey(model)
	now := time.Now()
	if cached, ok := g.localLicences.get(key, dig, now); ok {
		return cached
	}

	g.localLicences.mu.Lock()
	if g.localLicences.inflight == nil {
		g.localLicences.inflight = make(map[string]chan struct{})
	}
	if ch, busy := g.localLicences.inflight[key]; busy {
		g.localLicences.mu.Unlock()
		<-ch
		if cached, ok := g.localLicences.get(key, dig, time.Now()); ok {
			return cached
		}
		return ""
	}
	ch := make(chan struct{})
	g.localLicences.inflight[key] = ch
	g.localLicences.mu.Unlock()

	defer func() {
		g.localLicences.mu.Lock()
		delete(g.localLicences.inflight, key)
		close(ch)
		g.localLicences.mu.Unlock()
	}()

	declared := ""
	ctx, cancel := context.WithTimeout(context.Background(), localLicenceShowTimeout)
	defer cancel()
	payload, _ := json.Marshal(Map{"name": model, "model": model})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep+"/api/show", bytes.NewReader(payload))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		if resp, err := g.client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var body struct {
					License  string   `json:"license"`
					Licenses []string `json:"licenses"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, localLicenceShowMaxBody)).Decode(&body) == nil {
					id := licence.ClassifyModelLicenseLayers(body.License, body.Licenses)
					if id != licence.LicenceUnknown && licence.IsKnownId(id) {
						declared = id
					}
				}
			}
		}
	}
	g.localLicences.put(key, dig, declared, time.Now())
	return declared
}

// parseNodeModelLicences validates an untrusted `model_licences` map advertised by a node.
// Keys must match modelNameRe and values must pass licence.ValidAcceptedEntry (never "unknown").
func parseNodeModelLicences(v any) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(Map)
	if !ok {
		return nil, fmt.Errorf("model_licences must be an object")
	}
	if len(m) > maxNodeModelLicences {
		return nil, fmt.Errorf("model_licences exceeds %d entries", maxNodeModelLicences)
	}
	out := make(map[string]string, len(m))
	for rawName, rawVal := range m {
		if !modelNameRe.MatchString(rawName) {
			return nil, fmt.Errorf("invalid model name in model_licences")
		}
		s, isStr := rawVal.(string)
		if !isStr || len(s) == 0 || len(s) > maxNodeModelLicenceLen || !licence.ValidAcceptedEntry(s) {
			return nil, fmt.Errorf("invalid licence value in model_licences")
		}
		e := licence.ParseExpression(s)
		canon := s
		if len(e.Licences) == 1 && !e.Unknown {
			canon = e.Licences[0]
		}
		out[modelKey(rawName)] = canon
	}
	return out, nil
}

func nodeModelAdvert(n *Node, model string) string {
	if n == nil || len(n.ModelLicences) == 0 {
		return ""
	}
	if v, ok := n.ModelLicences[modelKey(model)]; ok {
		return v
	}
	return n.ModelLicences[model]
}

// evalWithNodeAdvert evaluates operatorDeclared (+ manifest) first, then intersects any
// node-advertised licence for narrow-only enforcement: a node advert can only add restrictions
// or refuse itself, never turn an unknown licence into permissive or loosen declared terms.
func evalWithNodeAdvert(model, operatorDeclared, nodeDeclared string, manifest []licence.ManifestUnit, req licence.Requirement, acc licence.Accepted, allowPartial bool) (licence.Decision, bool) {
	d, refused := licence.EvaluateLaneOnePool(model, operatorDeclared, "", manifest, req, acc, allowPartial)
	if refused || nodeDeclared == "" {
		return d, refused
	}
	// Secondary narrow check: node advertises additional/stricter licence constraints on itself.
	nd := licence.Evaluate(model, nodeDeclared, req, acc)
	if nd.Outcome != licence.Routed {
		return nd, true
	}
	if len(nd.Warnings) > 0 {
		d.Warnings = append(d.Warnings, nd.Warnings...)
	}
	return d, false
}

// licenceNodeServingReason checks ADR-056 L0 against a specific candidate node's own advert
// (in addition to operator declaredLicence).
func (g *Gateway) licenceNodeServingReason(model string, n *Node) string {
	adv := nodeModelAdvert(n, model)
	if adv == "" {
		return ""
	}
	return licence.ServingReason(adv, g.Cfg.LicenceFacts.SharedNetwork)
}

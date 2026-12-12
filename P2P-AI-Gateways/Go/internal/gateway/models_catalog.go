package gateway

// models_catalog.go -- the operator's model allow-list: model identity by SHA-256 digest, and
// safe, signed provisioning of allow-listed models onto attached nodes (MASTER-TODO section 6,
// NEXT_TODO section 4).
//
// Purpose: a model tag ("llama3.2:1b") is only a display name. Anyone who controls a node, or a
// registry, can put different weights behind the same tag. With GATEWAY_MODEL_CATALOG_FILE the
// operator pins each model the gateway may serve to one content digest, and names the registry
// hosts models may come from. Then:
//   - routing serves a catalog model only from nodes that prove they hold exactly that digest
//     (attached nodes report digests of loaded models; the local Ollama reports them in
//     /api/tags); a node with a different digest under the same tag is excluded;
//   - a model that is not in the catalog is refused (404 model_not_found);
//   - with GATEWAY_MODEL_AUTO_PROVISION=true, a request for a catalog model marked
//     "auto_provision" that no node holds makes the gateway send one approved attached node a
//     signed NODE-SPEC load_model{model:{name,digest}} command. The node pulls only if its own
//     operator allows it (allow_pull, allowed_models) and refuses the result unless the pulled
//     content has exactly that digest (ADR-005). The client gets 503 model_provisioning with
//     Retry-After and retries.
//
// Catalog file (JSON, see docs/files/model-catalog.md):
//
//	{"version": 1,
//	 "allowed_sources": ["registry.ollama.ai", "hf.co"],
//	 "models": [{"name": "llama3.2:1b", "digest": "sha256:<64 hex>", "vram_gb": 1.6, "auto_provision": true}]}
//
// Inputs / trust boundaries: the catalog file is operator configuration (trusted once its
// integrity checks pass); node digest reports are untrusted and only compared with it; command
// results from nodes are untrusted (only a bounded error code is kept).
//
// Security controls:
//   - CWE-494 (download of code without integrity check) / ADR-005: identity is the digest;
//     nodes verify it after pulling, and the gateway routes only to nodes that report it.
//   - CWE-345: tag-swap defence, a node serving other content under a catalog tag gets no work.
//   - CWE-829 / CWE-918: models may come only from allow-listed registry hosts (default
//     registry.ollama.ai only); no URL, port, IP literal or credentials can be named.
//   - CWE-732 / CWE-367: the file must not be writable by group or others, checked on the open
//     handle; at most 1 MiB and 1024 models; unknown fields and bad entries stop start-up
//     (fail closed, CWE-636).
//   - CWE-770 / NIST SC-5: at most one provisioning per node and maxProvisioning in total; a
//     node that refuses a model is not asked again for provisionBackoff.
//   - CWE-345 / NIST SC-13: load_model goes out in the existing Ed25519-signed, 60 s envelopes.
//   - NIST AU-2: every provisioning request and outcome is logged (validated names only).
//
// Dependencies: Go standard library only.

import (
	"context"
	"log"
	"math"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"
)

// ADR-051 R-3 step 4 (PRC-F-28a): the catalog (load, validate, lookup, digest pinning) and the UMD block moved to
// internal/registry. These aliases and forwarding funcs keep every gateway file and test unchanged.
type (
	CatalogModel = registry.CatalogModel
	ModelCatalog = registry.ModelCatalog
	ModelUMD     = registry.ModelUMD
	catalogFile  = registry.CatalogFile
)

const (
	maxCatalogFileBytes = registry.MaxCatalogFileBytes
	maxCatalogModels    = registry.MaxCatalogModels
	// maxProvisioning caps concurrent provisioning commands per gateway (CWE-770).
	maxProvisioning = 8
	// provisionBackoff is how long a node that refused or failed a model is not asked again.
	provisionBackoff = 10 * time.Minute
	// provisionRetryAfter is the Retry-After (seconds) sent while a model is being provisioned.
	provisionRetryAfter = 15
)

var catalogDigestRe = registry.CatalogDigestRe

// LoadModelCatalog reads and validates the catalog file (see registry.LoadModelCatalog).
func LoadModelCatalog(path string) (*ModelCatalog, error) { return registry.LoadModelCatalog(path) }

func parseModelCatalog(b []byte) (*ModelCatalog, error) { return registry.ParseModelCatalog(b) }
func validateCatalogUMD(u *ModelUMD) error              { return registry.ValidateUMD(u) }
func validateCatalogueLicence(s string) (string, bool)  { return registry.ValidateCatalogueLicence(s) }
func modelSource(name string) string                    { return registry.ModelSource(name) }
func normDigest(d string) string                        { return registry.NormDigest(d) }

// model, or the local Ollama's /api/tags digest. "" when n reports none. Caller holds r.mu.
func (n *Node) nodeDigestLocked(model string) string {
	k := modelKey(model)
	for _, x := range n.sched.residents {
		if x.Reported && x.Digest != "" && modelKey(x.Name) == k {
			return normDigest(x.Digest)
		}
	}
	return normDigest(n.Digests[k])
}

// catalogReasonLocked says why n may not serve model under the catalog ("" = it may).
// Caller holds r.mu.
//
// SECURITY: the digest is the model's identity (CWE-494, CWE-345): a node is used for a
// catalog model only when it proves the pinned digest.
func (r *Registry) catalogReasonLocked(n *Node, model string) string {
	if r.catalog == nil {
		return ""
	}
	m, ok := r.catalog.Lookup(model)
	if !ok {
		return "model not in the gateway catalog"
	}
	if n.Cluster == "distributed" {
		return "" // sharded workers check the digest in their signed execution plan themselves
	}
	switch d := n.nodeDigestLocked(model); {
	case d == "":
		return "node does not report the model's digest"
	case d != m.Digest:
		return "node's model digest differs from the catalog"
	}
	return ""
}

// ---- provisioning

// provisioner tracks signed load_model commands the gateway sent on its own initiative.
type provisioner struct {
	mu      sync.Mutex
	pending map[string]string    // peer id -> model key being loaded (one per node)
	refused map[string]time.Time // peer id + "\x00" + digest -> do not ask again before
	// settling holds models a node has just loaded, until it reports them (model key -> until).
	// Without it a request arriving between the node's command_result and its next heartbeat
	// would start a second, needless download (CWE-770).
	settling map[string]time.Time
}

func newProvisioner() *provisioner {
	return &provisioner{pending: map[string]string{}, refused: map[string]time.Time{}, settling: map[string]time.Time{}}
}

// inProgress reports whether model is being provisioned anywhere, or was just loaded and is
// not routable yet.
func (p *provisioner) inProgress(model string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := modelKey(model)
	for _, m := range p.pending {
		if m == k {
			return true
		}
	}
	if until, ok := p.settling[k]; ok {
		if time.Now().Before(until) {
			return true
		}
		delete(p.settling, k)
	}
	return false
}

// pickProvisionTarget chooses the attached node that should load model: at or above minTrust,
// online, approved, routable, not already provisioning, not recently refused, and with room on
// one device (idle models may be evicted). The best scorer wins. Returns nil when none
// qualifies.
//
// SECURITY: minTrust is the level of the request that asked for the model (trust.go). A node
// below it could never serve that request, so loading the model there would only spend the
// node's bandwidth and disk on a request's behalf (CWE-770) and would answer "provisioning"
// for capacity the request may not use (NIST AC-4).
func (r *Registry) pickProvisionTarget(model string, need float64, minTrust Trust, skip func(*Node) bool) *Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	maxTPS, minStart := r.maxTPSLocked(), r.minStartLocked()
	var best *Node
	bestScore := math.Inf(-1)
	for _, n := range r.Nodes {
		if !n.Attached || n.relayHome != "" || n.Cluster == "distributed" || !n.Trust().Meets(minTrust) || !r.routableLocked(n) || n.sched.provisioning > 0 || skip(n) {
			continue
		}
		f := r.fitLocked(n, model, need, 0, now) // placing a model: no request context yet
		if !f.ok || f.resident != nil {
			continue
		}
		if s, _ := r.scoreLocked(n, f, maxTPS, minStart, now, false); s > bestScore || (s == bestScore && best != nil && n.Name < best.Name) {
			best, bestScore = n, s
		}
	}
	return best
}

// provision starts loading a catalog model onto one attached node at or above minTrust (the
// request's required level) when the catalog marks it auto_provision and
// GATEWAY_MODEL_AUTO_PROVISION is on. It returns true when a load is running (started now or
// earlier), so the caller answers 503 model_provisioning instead of no_capacity. A load that is
// already running counts whatever its node's level: one download per model at a time
// (CWE-770); when it is done, a request that node cannot serve gets no_eligible_node.
func (g *Gateway) provision(model string, minTrust Trust) bool {
	if g.attach == nil || g.Reg.catalog == nil || !g.Cfg.ModelAutoProvision {
		return false
	}
	m, ok := g.Reg.catalog.Lookup(model)
	if !ok || !m.AutoProvision {
		return false
	}
	pv := g.provisioner
	if pv.inProgress(m.Name) {
		return true
	}
	pv.mu.Lock()
	if len(pv.pending) >= maxProvisioning {
		pv.mu.Unlock()
		return false
	}
	now := time.Now()
	for k, until := range pv.refused {
		if now.After(until) {
			delete(pv.refused, k)
		}
	}
	refused := map[string]bool{}
	for k := range pv.refused {
		refused[k] = true
	}
	pv.mu.Unlock()
	need := ModelVRAMGB(m.Name, g.Cfg.ModelVRAMGB)
	if m.VRAMGB > 0 {
		need = m.VRAMGB
	}
	n := g.Reg.pickProvisionTarget(m.Name, need, minTrust, func(n *Node) bool { return refused[n.attachPeer+"\x00"+m.Digest] })
	if n == nil {
		return false
	}
	pv.mu.Lock()
	if _, busy := pv.pending[n.attachPeer]; busy || len(pv.pending) >= maxProvisioning {
		pv.mu.Unlock()
		return pv.inProgress(m.Name)
	}
	pv.pending[n.attachPeer] = modelKey(m.Name)
	pv.mu.Unlock()
	g.Reg.SetProvisioning(n, 1)
	log.Printf("provision: loading model %s (sha256:%s) on node %s", m.Name, m.Digest, n.Name)
	go func() {
		// The same signed load_model helper the admin POST /api/pull uses (api_pull.go). No
		// client waits on it, so it is bounded by the node timeout, not by a request context.
		okLoad, code := g.attach.loadModel(context.Background(), n.attachPeer, m.Name, m.Digest, time.Duration(g.Cfg.NodeTimeoutSec*float64(time.Second)))
		g.Reg.SetProvisioning(n, -1)
		pv.mu.Lock()
		delete(pv.pending, n.attachPeer)
		if okLoad {
			// Routable once the node's next heartbeat reports it (settleWindow).
			pv.settling[modelKey(m.Name)] = time.Now().Add(g.settleWindow())
		} else {
			pv.refused[n.attachPeer+"\x00"+m.Digest] = time.Now().Add(provisionBackoff)
		}
		pv.mu.Unlock()
		log.Printf("provision: model %s on node %s ok=%t error=%s", m.Name, n.Name, okLoad, code)
	}()
	return true
}

// settleWindow is how long a model that a node has just loaded counts as "provisioning": until
// the node's next heartbeat reports it, which takes at most two heartbeat timeouts.
func (g *Gateway) settleWindow() time.Duration {
	return time.Duration(2 * g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
}

// noteAdminLoad records the outcome of a load_model an admin sent through POST /api/pull, so
// automatic provisioning agrees with it. After a success the model counts as settling until
// the node reports it, so a request in that gap does not start a second download (CWE-770),
// and an earlier refusal by that node for that digest is forgotten. A failure is not recorded
// as a refusal: an admin may retry on purpose.
func (p *provisioner) noteAdminLoad(peerID, model, digest string, ok bool, settle time.Duration) {
	if !ok {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.settling[modelKey(model)] = time.Now().Add(settle)
	delete(p.refused, peerID+"\x00"+normDigest(digest))
}

// attachedNode returns the registry node of attached peer peerID, or nil when it is not routed.
func (r *Registry) attachedNode(peerID string) *Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.Nodes {
		if n.Attached && n.relayHome == "" && n.attachPeer == peerID {
			return n
		}
	}
	return nil
}

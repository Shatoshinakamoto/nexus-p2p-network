package gateway

// nexus_swarm.go -- ADR-038 E10 / E9d: NEXUS swarm grants (docs/features/nexus-swarm-grants.md).
//
// Purpose: run one request with a model's layers split across several computers that run NEXUS, and let computers
// that train the same base model exchange .nxu updates, with the NEXUS swarm carrying the traffic and the gateway
// only deciding who may take part. The gateway signs a short-lived grant with its node-command key (the Ed25519 key
// nodes already pin); each member's Go node relays it to its NEXUS runtime, which checks it against the issuer key its
// owner pinned and then trusts the members for that one swarm or topic only.
//
//   - POST /v1/nexus/swarm (GATEWAY_NEXUS_SWARM=on): picks a head and 1-4 stage nodes that are in the NEXUS swarm of
//     the named model, signs an inference grant (single use, 10 minutes), sends it to every member, runs the request
//     on the head (run_inference with a nexus_swarm object), then revokes the grant.
//   - Training groups (GATEWAY_NEXUS_TRAINING_GRANTS=on): every 12 hours, nodes that list the same base model under
//     nexus_native.swarm.training and share a trust level are grouped (at most 16) and each group gets a 24 h topic
//     grant. The gateway never sees activations or .nxu bytes.
//
// Inputs / trust boundaries:
//   - Client body (untrusted): allow-listed fields and ranges.
//   - Node capabilities nexus_native.swarm (untrusted, from authenticated node sessions): hex and file-name
//     allow-lists, bounded counts; used only to choose members.
//   - Node answers (untrusted): fixed codes; the model's text is returned marked untrusted.
//
// Security controls:
//   - NIST CM-7: both features are off by default; the node (nexus_swarm_grants) and NEXUS (grants.accept + pinned
//     issuer) must opt in too.
//   - CWE-347: grants are canonical JSON signed with Ed25519 over "P2P-AI-NEXUS-GRANT-V1\n" (domain separated from
//     node commands); the byte form matches NEXUS's verifier (shared test vector in nexus_swarm_test.go).
//   - CWE-294 / CWE-613: CSPRNG grant id and nonce, short windows (10 min inference, 24 h training), single-use
//     inference grants, revoked after the run.
//   - NIST AC-3 / AC-4: only approved, online models nodes whose trust meets the request's level; a key's model
//     allow-list applies (CWE-639); rate limit and quota before the run, usage recorded after.
//   - CWE-200: responses never name nodes or keys; logs carry grant ids and counts only (CWE-532).
//   - CWE-400 / CWE-770: at most 4 stages, 256 tokens, 64 messages, 16 KiB of text; bounded waits.
//
// Dependencies: Go standard library only (crypto/ed25519 and crypto/mldsa via the node-command identity).

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	swarmGrantDomain         = "P2P-AI-NEXUS-GRANT-V1\n"
	swarmGrantHybridPrefix   = "NEXUS-HYBRID-SIG-V2\n"
	swarmGrantHybridDomain   = "p2p-ai-nexus-grant"
	swarmGrantPQAlg          = "ml-dsa-65"
	swarmPQPubHexLen         = 3904
	swarmPQSigHexLen         = 6618
	swarmMaxStages           = 4
	swarmMaxTokens           = 256
	swarmMaxMessages         = 64
	swarmMaxTextBytes        = 16 << 10
	swarmMaxGroup            = 16
	swarmInferenceTTL        = 10 * time.Minute
	swarmTrainingTTL         = 24 * time.Hour
	swarmTrainingEvery       = 12 * time.Hour
	swarmGrantWait           = 20 * time.Second
	swarmMaxModelsPerNode    = 16
	swarmMaxLayers           = 4096
	swarmCapsField           = "swarm"
	swarmGrantCommand        = "nexus_swarm_grant"
	swarmRevokeCommand       = "nexus_swarm_revoke"
	swarmRunField            = "nexus_swarm"
	swarmTrainingMaxTraining = 16
)

var (
	swarmFileRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,190}\.gguf$`)
	swarmGwIDRe   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	swarmTrustRe  = regexp.MustCompile(`^[a-z_]{1,32}$`)
	swarmHex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	swarmLastTick sync.Mutex
	swarmLastRun  time.Time
)

func (g *Gateway) swarmOn() bool { return g.Cfg.Fabric.NexusSwarm == "on" && g.attach != nil }
func (g *Gateway) trainingOn() bool {
	return g.Cfg.Fabric.NexusTrainingGrants == "on" && g.attach != nil
}

// swarmNodeModel is one model a node is in the NEXUS swarm of.
type swarmNodeModel struct {
	SwarmID, Base, Name string
	Layers              int
}

// swarmNodeRecord is a validated nexus_native.swarm capability.
type swarmNodeRecord struct {
	Key       string
	Inference bool
	Training  []string
	Models    []swarmNodeModel
	// OwnPeering: the node's runtime allows grantless head-only runs (NEXUS grants.own_peering, ADR-039 M6 option B).
	OwnPeering bool
}

// parseSwarmCaps validates caps.nexus_native.swarm. nil when missing or malformed (fail closed).
//
// Security: untrusted node input; allow-lists and caps (CWE-20, CWE-400).
func parseSwarmCaps(caps Map) *swarmNodeRecord {
	nn, _ := caps["nexus_native"].(Map)
	sw, _ := nn[swarmCapsField].(Map)
	if sw == nil {
		return nil
	}
	if v, _ := sw["grants_v1"].(bool); !v {
		return nil
	}
	key, _ := sw["key"].(string)
	if !swarmHex64Re.MatchString(key) {
		return nil
	}
	r := &swarmNodeRecord{Key: key}
	r.Inference, _ = sw["inference"].(bool)
	r.OwnPeering, _ = sw["own_peering"].(bool) // SECURITY: a real boolean only (CWE-20); the runtime checks again
	if tl, _ := sw["training"].([]any); tl != nil {
		for _, t := range tl {
			s, _ := t.(string)
			if swarmHex64Re.MatchString(s) && len(r.Training) < swarmTrainingMaxTraining && !contains(r.Training, s) {
				r.Training = append(r.Training, s)
			}
		}
	}
	ml, _ := sw["models"].([]any)
	for _, e := range ml {
		if len(r.Models) >= swarmMaxModelsPerNode {
			break
		}
		m, _ := e.(Map)
		sid, _ := m["swarm_id"].(string)
		base, _ := m["base_sha256"].(string)
		name, _ := m["name"].(string)
		lf, _ := m["layers"].(float64)
		if !swarmHex64Re.MatchString(sid) || !swarmHex64Re.MatchString(base) || !swarmFileRe.MatchString(name) {
			continue
		}
		layers := 0
		if lf == float64(int(lf)) && lf >= 1 && lf <= swarmMaxLayers {
			layers = int(lf)
		}
		r.Models = append(r.Models, swarmNodeModel{SwarmID: sid, Base: base, Name: name, Layers: layers})
	}
	return r
}

// swarmMember is one member of a grant.
type swarmMember struct {
	Key    string
	Role   string // head | stage | peer
	Layers *[2]int
}

// swarmGrant is a grant before signing.
type swarmGrant struct {
	Kind, GrantID, GatewayID, IssuerKey, ModelSHA256, SwarmID, Trust, Nonce string
	Members                                                                 []swarmMember
	NotBefore, Expires                                                      int64
	SingleUse                                                               bool
}

// canonical is the grant's one byte form: keys sorted, no spaces. Every string is allow-listed (hex, the gateway id
// and trust patterns, fixed words), so nothing needs JSON escaping and NEXUS writes the same bytes.
func (sg *swarmGrant) canonical() string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"expires":%d,"gateway_id":"%s","grant_id":"%s","issuer_key":"%s","kind":"%s","members":[`, sg.Expires, sg.GatewayID, sg.GrantID, sg.IssuerKey, sg.Kind)
	for i, m := range sg.Members {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"key":"%s"`, m.Key)
		if m.Layers != nil {
			fmt.Fprintf(&b, `,"layers":[%d,%d]`, m.Layers[0], m.Layers[1])
		}
		fmt.Fprintf(&b, `,"role":"%s"}`, m.Role)
	}
	fmt.Fprintf(&b, `],"model_sha256":"%s","nonce":"%s","not_before":%d,"single_use":%t`, sg.ModelSHA256, sg.Nonce, sg.NotBefore, sg.SingleUse)
	if sg.SwarmID != "" {
		fmt.Fprintf(&b, `,"swarm_id":"%s"`, sg.SwarmID)
	}
	fmt.Fprintf(&b, `,"trust":"%s","v":1}`, sg.Trust)
	return b.String()
}

// signSwarmGrant returns the canonical text and its signature (hex) with priv.
//
// Security: domain separated from node command envelopes (CWE-347); inputs re-checked against the allow-lists
// so a value that would need escaping can never be signed.
func signSwarmGrant(priv ed25519.PrivateKey, sg *swarmGrant) (string, string, error) {
	if !swarmGwIDRe.MatchString(sg.GatewayID) || !swarmTrustRe.MatchString(sg.Trust) {
		return "", "", fmt.Errorf("gateway id or trust level cannot go into a grant")
	}
	text := sg.canonical()
	sig := ed25519.Sign(priv, append([]byte(swarmGrantDomain), text...))
	return text, hex.EncodeToString(sig), nil
}

// swarmStagePlan cuts 0..total into local layers on the head and stages near-equal ranges, as NEXUS's stage_plan
// does (so the head's own plan matches the grant exactly). local < 0 means the default equal share.
func swarmStagePlan(total, stages, local int) (int, [][2]int, error) {
	if local < 0 {
		local = total / (stages + 1)
	}
	if stages == 0 || total < stages || local > total-stages {
		return 0, nil, fmt.Errorf("not enough layers for that many stages")
	}
	rest := total - local
	at := local
	out := make([][2]int, 0, stages)
	for i := 0; i < stages; i++ {
		n := rest / stages
		if i < rest%stages {
			n++
		}
		out = append(out, [2]int{at, at + n})
		at += n
	}
	return local, out, nil
}

// swarmCandidate is an attached node that can take part.
type swarmCandidate struct {
	peerID     string
	key        string
	active     int
	model      swarmNodeModel
	ownPeering bool // the runtime allows head-only runs (ADR-039 M6 option B)
}

// swarmReq is a validated POST /v1/nexus/swarm body.
type swarmReq struct {
	Model       string
	Messages    []any
	Prompt      string
	MaxTokens   int
	Stages      int
	LocalLayers int
	Temperature *float64
}

// parseSwarmReq validates the body. Fields: model (a plain .gguf file name the nodes share in the NEXUS swarm),
// messages (1-64 of system/user/assistant) or prompt, max_tokens (1-256, default 64), stages (1-4, default 1),
// local_layers (optional, 0-4096), temperature (0-2).
func parseSwarmReq(b Map) (*swarmReq, *apiErr) {
	bad := func(msg string) (*swarmReq, *apiErr) { return nil, newErr(400, msg, "invalid_request") }
	for k := range b {
		switch k {
		case "model", "messages", "prompt", "max_tokens", "stages", "local_layers", "temperature":
		default:
			return bad("unknown field") // SECURITY: strict allow-list (CWE-20)
		}
	}
	q := &swarmReq{MaxTokens: 64, Stages: 1, LocalLayers: -1}
	q.Model, _ = b["model"].(string)
	if !swarmFileRe.MatchString(q.Model) {
		return bad("model must be a plain .gguf file name shared in the NEXUS swarm")
	}
	whole := func(name string, lo, hi int, dst *int) bool {
		v, has := b[name]
		if !has {
			return true
		}
		f, ok := v.(float64)
		if !ok || f != float64(int(f)) || int(f) < lo || int(f) > hi {
			return false
		}
		*dst = int(f)
		return true
	}
	if !whole("max_tokens", 1, swarmMaxTokens, &q.MaxTokens) || !whole("stages", 1, swarmMaxStages, &q.Stages) ||
		!whole("local_layers", 0, swarmMaxLayers, &q.LocalLayers) {
		return bad("max_tokens 1-256, stages 1-4 and local_layers 0-4096 must be whole numbers")
	}
	if t, has := b["temperature"]; has {
		f, ok := t.(float64)
		if !ok || f < 0 || f > 2 {
			return bad("temperature must be 0 to 2")
		}
		q.Temperature = &f
	}
	q.Prompt, _ = b["prompt"].(string)
	msgs, _ := b["messages"].([]any)
	total := len(q.Prompt)
	switch {
	case len(msgs) == 0 && strings.TrimSpace(q.Prompt) == "":
		return bad("give messages or prompt")
	case len(msgs) > 0 && q.Prompt != "":
		return bad("give messages or prompt, not both")
	case len(msgs) > swarmMaxMessages:
		return bad("at most 64 messages")
	}
	for _, m := range msgs {
		mm, _ := m.(Map)
		role, _ := mm["role"].(string)
		content, ok := mm["content"].(string)
		if !ok || (role != "system" && role != "user" && role != "assistant") {
			return bad("messages need role system, user or assistant and text content")
		}
		total += len(content)
		q.Messages = append(q.Messages, Map{"role": role, "content": content})
	}
	if total > swarmMaxTextBytes {
		return bad("at most 16 KiB of text")
	}
	return q, nil
}

// swarmCandidates lists approved, online models nodes at trust need that are in the swarm of model with inference
// on, grouped by swarm id. Caller must not hold a.mu.
func (a *nodeAttach) swarmCandidates(model string, need Trust) map[string][]swarmCandidate {
	a.mu.Lock()
	defer a.mu.Unlock()
	offline := a.offlineAfter()
	out := map[string][]swarmCandidate{}
	for _, p := range a.peers {
		// SECURITY: approved, online, trust level met, a models node (NIST AC-3, AC-4).
		if p.node == nil || p.role == roleTools || p.departed || !a.approved(p.peerID) || a.now().Sub(p.lastSeen) > offline ||
			!p.node.Trust().Meets(need) {
			continue
		}
		rec := parseSwarmCaps(p.caps)
		if rec == nil || !rec.Inference {
			continue
		}
		// SECURITY: on a Dev-Orchestrator, a tokenless slot node joins only while it holds a swarm place (ADR-039 M6).
		if !a.slotSwarmLocked(p.peerID) {
			continue
		}
		for _, m := range rec.Models {
			if m.Name == model && m.Layers > 0 {
				out[m.SwarmID] = append(out[m.SwarmID], swarmCandidate{peerID: p.peerID, key: rec.Key, active: p.active, model: m,
					ownPeering: rec.OwnPeering})
			}
		}
	}
	return out
}

// swarmGrantHybridMessage returns the exact byte sequence covered by both Ed25519 and ML-DSA-65
// signatures in a v2 hybrid grant envelope, matching nexus-pq-sign::hybrid::message.
func swarmGrantHybridMessage(edPubHex, pqPubHex, grantText string) []byte {
	payload := append([]byte(swarmGrantDomain), grantText...)
	msg := make([]byte, 0, len(swarmGrantHybridPrefix)+len(swarmGrantHybridDomain)+len(edPubHex)+len(swarmGrantPQAlg)+len(pqPubHex)+len(payload)+8)
	msg = append(msg, swarmGrantHybridPrefix...)
	msg = append(msg, swarmGrantHybridDomain...)
	msg = append(msg, '\n')
	msg = append(msg, edPubHex...)
	msg = append(msg, '\n')
	msg = append(msg, swarmGrantPQAlg...)
	msg = append(msg, '\n')
	msg = append(msg, pqPubHex...)
	msg = append(msg, '\n')
	msg = append(msg, payload...)
	return msg
}

// signSwarmGrantEnvelope signs sg as a v1 Ed25519 envelope when pqPriv is nil, or a v2 hybrid
// Ed25519 + ML-DSA-65 envelope matching nexus-engine crates/nexus-pq-sign/src/hybrid.rs when pqPriv is set.
//
// Security:
//   - CWE-347: hybrid message binds both public keys and the format domain (`p2p-ai-nexus-grant`), so stripping
//     pq fields breaks the v2 Ed25519 signature (downgrade-proof).
//   - Pure ML-DSA-65 (FIPS 204) with empty context matches aws-lc-rs and sharepkg.go.
func signSwarmGrantEnvelope(edPriv ed25519.PrivateKey, pqPriv *mldsa.PrivateKey, sg *swarmGrant) (Map, error) {
	if pqPriv == nil {
		text, sig, err := signSwarmGrant(edPriv, sg)
		if err != nil {
			return nil, err
		}
		return Map{"grant": text, "sig": sig}, nil
	}
	if !swarmGwIDRe.MatchString(sg.GatewayID) || !swarmTrustRe.MatchString(sg.Trust) {
		return nil, fmt.Errorf("gateway id or trust level cannot go into a grant")
	}
	text := sg.canonical()
	edPubHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
	pqPubHex := hex.EncodeToString(pqPriv.PublicKey().Bytes())
	if len(pqPubHex) != swarmPQPubHexLen {
		return nil, fmt.Errorf("unexpected ML-DSA-65 public key length")
	}
	msg := swarmGrantHybridMessage(edPubHex, pqPubHex, text)
	edSig := ed25519.Sign(edPriv, msg)
	pqSig, err := pqPriv.SignDeterministic(msg, nil)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-65 grant signing failed: %w", err)
	}
	pqSigHex := hex.EncodeToString(pqSig)
	if len(pqSigHex) != swarmPQSigHexLen {
		return nil, fmt.Errorf("unexpected ML-DSA-65 signature length")
	}
	return Map{
		"grant":         text,
		"sig":           hex.EncodeToString(edSig),
		"pq_alg":        swarmGrantPQAlg,
		"pq_issuer_key": pqPubHex,
		"pq_sig":        pqSigHex,
	}, nil
}

// sendGrant queues signed grant commands to peers and waits for each answer. Returns the peers that accepted.
func (a *nodeAttach) sendGrant(ctx context.Context, peers []string, env Map) ([]string, string) {
	type waiting struct {
		peer, cid string
		ch        chan Map
	}
	var ws []waiting
	a.mu.Lock()
	for _, id := range peers {
		p := a.peers[id]
		if p == nil {
			a.mu.Unlock()
			return nil, "node_gone"
		}
		cid, ch, ok := a.enqueueLocked(p, swarmGrantCommand, env, true)
		if !ok {
			a.mu.Unlock()
			return nil, "busy"
		}
		ws = append(ws, waiting{id, cid, ch})
	}
	a.mu.Unlock()
	var accepted []string
	failed := ""
	timer := time.NewTimer(swarmGrantWait)
	defer timer.Stop()
	for _, w := range ws {
		select {
		case res := <-w.ch:
			if ok, _ := res["ok"].(bool); ok {
				accepted = append(accepted, w.peer)
			} else if failed == "" {
				failed = "grant_refused"
			}
		case <-timer.C:
			if failed == "" {
				failed = "grant_timeout"
			}
		case <-ctx.Done():
			if failed == "" {
				failed = "cancelled"
			}
		}
		a.dropResult(w.peer, w.cid)
	}
	return accepted, failed
}

// dropResult forgets a command's result channel.
func (a *nodeAttach) dropResult(peerID, cid string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := a.peers[peerID]; p != nil {
		delete(p.results, cid)
		delete(p.delivered, cid)
	}
}

// revokeSwarmGrant queues a revoke to peers (best effort, no wait).
func (a *nodeAttach) revokeSwarmGrant(peers []string, grantID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range peers {
		if p := a.peers[id]; p != nil {
			_, _, _ = a.enqueueLocked(p, swarmRevokeCommand, Map{"grant_id": grantID}, false)
		}
	}
}

// runOnPeer runs one run_inference on a specific peer and collects the answer (no streaming).
func (a *nodeAttach) runOnPeer(ctx context.Context, peerID string, run Map) (string, Map, string) {
	timeout := time.Duration(a.g.Cfg.NodeTimeoutSec * float64(time.Second))
	offline := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	a.mu.Lock()
	p := a.peers[peerID]
	if p == nil || p.departed {
		a.mu.Unlock()
		return "", nil, "node_gone"
	}
	jobID := randHex(8)
	run["job_id"] = jobID
	job := &attachJob{events: make(chan Map, maxJobEvents)}
	cid, resCh, ok := a.enqueueLocked(p, "run_inference", run, true)
	if !ok {
		a.mu.Unlock()
		return "", nil, "busy"
	}
	p.jobs[jobID] = job
	a.mu.Unlock()
	timer := time.NewTimer(min(timeout, offline))
	defer timer.Stop()
	select {
	case res := <-resCh:
		if ok, _ := res["ok"].(bool); !ok {
			a.finish(peerID, jobID, cid, false)
			return "", nil, "node_rejected"
		}
		a.mu.Lock()
		job.acked = true
		a.mu.Unlock()
	case <-ctx.Done():
		a.finish(peerID, jobID, cid, false)
		return "", nil, "cancelled"
	case <-timer.C:
		a.finish(peerID, jobID, cid, false)
		return "", nil, "node_timeout"
	}
	a.dropResult(peerID, cid)
	text, _, _, final, code := a.collect(ctx, job, a.now().Add(timeout), func() bool { return a.alive(peerID, offline) }, nil)
	a.finish(peerID, jobID, "", code == "")
	return text, final, code
}

// nexusSwarm handles POST /v1/nexus/swarm.
//
// Security: see the file header.
func (g *Gateway) nexusSwarm(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.swarmOn() {
		return newErr(404, "not found", "not_found") // SECURITY: off unless the operator turned it on (NIST CM-7)
	}
	key, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if e := g.enforce(key); e != nil {
		return e
	}
	need, e := g.requiredTrust(r, key)
	if e != nil {
		return e
	}
	b, e := g.readBodyLimit(w, r, 2*swarmMaxTextBytes+16<<10)
	if e != nil {
		return e
	}
	q, e := parseSwarmReq(b)
	if e != nil {
		return e
	}
	if !key.MayUse(q.Model) {
		return errModelNotFound() // SECURITY: refused models read as missing (CWE-639)
	}
	a := g.attach
	// Choose the swarm with the most members; within it the least busy node is the head.
	groups := a.swarmCandidates(q.Model, need)
	var best []swarmCandidate
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if len(groups[id]) > len(best) {
			best = groups[id]
		}
	}
	if len(best) < q.Stages+1 {
		// ADR-039 M6 option B: a Dev-Orchestrator set to GATEWAY_ORCH_SWARM_COUNT=head may run one of its own nodes as
		// head without a grant (swarmHeadOnly).
		if head, ok := g.swarmHeadOnlyPick(groups, need); ok {
			return g.swarmHeadOnly(w, r, key, q, head)
		}
		return newErr(503, "not enough nodes in the NEXUS swarm of this model at the required trust level", "no_capacity")
	}
	sort.Slice(best, func(i, j int) bool {
		if best[i].active != best[j].active {
			return best[i].active < best[j].active
		}
		return best[i].peerID < best[j].peerID
	})
	members := best[:q.Stages+1]
	head := members[0]
	local, ranges, err := swarmStagePlan(head.model.Layers, q.Stages, q.LocalLayers)
	if err != nil {
		return newErr(400, err.Error(), "invalid_request")
	}
	now := time.Now()
	sg := &swarmGrant{Kind: "inference", GrantID: randHex(16), GatewayID: g.Cfg.GatewayID, IssuerKey: hex.EncodeToString(a.ident.priv.Public().(ed25519.PublicKey)),
		ModelSHA256: head.model.Base, SwarmID: head.model.SwarmID, Trust: need.String(), Nonce: randHex(16),
		NotBefore: now.Unix(), Expires: now.Add(swarmInferenceTTL).Unix(), SingleUse: true}
	hm := swarmMember{Key: head.key, Role: "head"}
	if local > 0 {
		hm.Layers = &[2]int{0, local}
	}
	sg.Members = append(sg.Members, hm)
	peers := []string{head.peerID}
	for i, c := range members[1:] {
		rg := ranges[i]
		sg.Members = append(sg.Members, swarmMember{Key: c.key, Role: "stage", Layers: &rg})
		peers = append(peers, c.peerID)
	}
	env, err := signSwarmGrantEnvelope(a.ident.priv, a.ident.pqPriv, sg)
	if err != nil {
		return newErr(503, "this gateway's id cannot be used in a swarm grant", "unavailable")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	accepted, failed := a.sendGrant(ctx, peers, env)
	defer a.revokeSwarmGrant(accepted, sg.GrantID)
	if failed != "" {
		log.Printf("nexus swarm: grant %s refused by %d of %d members (%s)", sg.GrantID, len(peers)-len(accepted), len(peers), failed)
		return newErr(503, "a member did not accept the swarm grant", "swarm_grant_refused")
	}
	run := swarmRunBody(head, q, local)
	start := time.Now()
	out, final, code := a.runOnPeer(ctx, head.peerID, run)
	if code != "" {
		log.Printf("nexus swarm: grant %s run failed (%s)", sg.GrantID, code)
		return newErr(502, "the swarm run failed", "swarm_run_failed")
	}
	ct := int(clampNum(final["tokens"], float64(q.MaxTokens))) // SECURITY: no more than was asked for (CWE-1284)
	pt := max(1, (len(q.Prompt)+swarmMsgBytes(q.Messages))/4)
	g.Keys.RecordModel(key.ID, q.Model, pt, ct)
	plan := swarmPlanOut(local, ranges)
	log.Printf("nexus swarm: grant %s ran on %d members in %.1f s", sg.GrantID, len(peers), time.Since(start).Seconds())
	send(w, http.StatusOK, Map{"object": "nexus.swarm", "model": q.Model, "text": out, "untrusted": true,
		"grant_id": sg.GrantID, "members": len(peers), "plan": plan,
		"usage": Map{"prompt_tokens": pt, "completion_tokens": ct}, "seconds": time.Since(start).Seconds()}, nil)
	return nil
}

// swarmHeadOnlyPick picks the head of a head-only run (ADR-039 M6 option B): the least busy candidate whose runtime
// allows own peering. Only on a Dev-Orchestrator with GATEWAY_ORCH_SWARM_COUNT=head and only for public-trust
// requests.
//
// Security: the stage peers of a head-only run are found by NEXUS's own peering, so they are neither measured nor
// trust-checked by this hub; such runs are therefore limited to requests whose required trust is public (NIST AC-4,
// CWE-269). The candidates already passed swarmCandidates (approved, online, slot nodes holding a swarm place).
func (g *Gateway) swarmHeadOnlyPick(groups map[string][]swarmCandidate, need Trust) (swarmCandidate, bool) {
	if g.Cfg.Role != roleDevOrchestrator || g.Cfg.OrchSwarmCount != orchSwarmHead || need != TrustPublic {
		return swarmCandidate{}, false
	}
	var best swarmCandidate
	found := false
	for _, cs := range groups {
		for _, c := range cs {
			if !c.ownPeering {
				continue
			}
			if !found || c.active < best.active || (c.active == best.active && c.peerID < best.peerID) {
				best, found = c, true
			}
		}
	}
	return best, found
}

// swarmHeadOnly runs q on head with no grant (ADR-039 M6 option B): the head's runtime opens the stages through
// NEXUS's own peering (it refuses unless its owner turned on grants.own_peering). The answer has no grant id,
// members 1 and mode "head_only".
//
// Security: see swarmHeadOnlyPick; the run is logged with the plan only, never the prompt (CWE-532).
func (g *Gateway) swarmHeadOnly(w http.ResponseWriter, r *http.Request, key *APIKey, q *swarmReq, head swarmCandidate) *apiErr {
	local, ranges, err := swarmStagePlan(head.model.Layers, q.Stages, q.LocalLayers)
	if err != nil {
		return newErr(400, err.Error(), "invalid_request")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	run := swarmRunBody(head, q, local)
	start := time.Now()
	out, final, code := g.attach.runOnPeer(ctx, head.peerID, run)
	if code != "" {
		log.Printf("nexus swarm: head-only run failed (%s)", code)
		return newErr(502, "the swarm run failed", "swarm_run_failed")
	}
	ct := int(clampNum(final["tokens"], float64(q.MaxTokens))) // SECURITY: no more than was asked for (CWE-1284)
	pt := max(1, (len(q.Prompt)+swarmMsgBytes(q.Messages))/4)
	g.Keys.RecordModel(key.ID, q.Model, pt, ct)
	log.Printf("nexus swarm: head-only run with %d stages in %.1f s", q.Stages, time.Since(start).Seconds())
	send(w, http.StatusOK, Map{"object": "nexus.swarm", "model": q.Model, "text": out, "untrusted": true,
		"mode": "head_only", "members": 1, "plan": swarmPlanOut(local, ranges),
		"usage": Map{"prompt_tokens": pt, "completion_tokens": ct}, "seconds": time.Since(start).Seconds()}, nil)
	return nil
}

// swarmRunBody is the run_inference command for the head of a swarm run (with or without a grant).
func swarmRunBody(head swarmCandidate, q *swarmReq, local int) Map {
	run := Map{"model_digest": head.model.Base, "origin": "public",
		"options":     Map{"max_tokens": float64(q.MaxTokens)},
		swarmRunField: Map{"model": q.Model, "stages": float64(q.Stages), "local_layers": float64(local)}}
	if q.Temperature != nil {
		run["options"].(Map)["temperature"] = *q.Temperature
	}
	if len(q.Messages) > 0 {
		run["messages"] = q.Messages
	} else {
		run["prompt"] = q.Prompt
	}
	return run
}

// swarmPlanOut is the answer's plan: the head's own layers, then each stage's range.
func swarmPlanOut(local int, ranges [][2]int) []Map {
	plan := []Map{}
	if local > 0 {
		plan = append(plan, Map{"layers": []int{0, local}, "role": "head"})
	}
	for _, rg := range ranges {
		plan = append(plan, Map{"layers": []int{rg[0], rg[1]}, "role": "stage"})
	}
	return plan
}

func swarmMsgBytes(msgs []any) int {
	n := 0
	for _, m := range msgs {
		if mm, _ := m.(Map); mm != nil {
			s, _ := mm["content"].(string)
			n += len(s)
		}
	}
	return n
}

// trainingGrantTick issues training topic grants every swarmTrainingEvery (E9d). Called from the maintain loop.
func (g *Gateway) trainingGrantTick(now time.Time) {
	if !g.trainingOn() {
		return
	}
	swarmLastTick.Lock()
	if !swarmLastRun.IsZero() && now.Sub(swarmLastRun) < swarmTrainingEvery {
		swarmLastTick.Unlock()
		return
	}
	swarmLastRun = now
	swarmLastTick.Unlock()
	g.trainingGrantRound(now)
}

// trainingMember is one node in a training group.
type trainingMember struct{ peerID, key string }

// trainingGroup is one signed-topic group: nodes that train the same base at the same trust level.
type trainingGroup struct {
	base, trust string
	members     []trainingMember
}

// trainingGroups splits candidates (base digest + "|" + trust level -> members) into groups: members sorted by peer id,
// chunked to at most swarmMaxGroup, never leaving one node alone; a base with a single node gets no group. Each group
// carries its own base and trust, so a node that trains two bases is never put under the wrong one.
func trainingGroups(cands map[string][]trainingMember) []trainingGroup {
	keys := make([]string, 0, len(cands))
	for k := range cands {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []trainingGroup
	for _, k := range keys {
		base, trust, _ := strings.Cut(k, "|")
		l := append([]trainingMember(nil), cands[k]...)
		sort.Slice(l, func(i, j int) bool { return l[i].peerID < l[j].peerID })
		for len(l) >= 2 {
			n := min(len(l), swarmMaxGroup)
			if len(l)-n == 1 {
				n-- // never leave one node alone in the last group (n >= 16 here, so n-1 >= 2)
			}
			out = append(out, trainingGroup{base: base, trust: trust, members: l[:n]})
			l = l[n:]
		}
	}
	return out
}

// trainingGrantRound groups nodes that train the same base at the same trust level and grants each group a topic.
//
// Security: approved, online models nodes only; groups never mix trust levels (NIST AC-4); 24 h grants.
func (g *Gateway) trainingGrantRound(now time.Time) int {
	a := g.attach
	cands := map[string][]trainingMember{}
	a.mu.Lock()
	offline := a.offlineAfter()
	for _, p := range a.peers {
		if p.node == nil || p.role == roleTools || p.departed || !a.approved(p.peerID) || a.now().Sub(p.lastSeen) > offline {
			continue
		}
		rec := parseSwarmCaps(p.caps)
		// SECURITY: on a Dev-Orchestrator, a tokenless slot node joins a topic only while it holds a swarm place
		// (ADR-039 M6, NIST AC-6).
		if rec == nil || !a.slotSwarmLocked(p.peerID) {
			continue
		}
		tr := p.node.Trust().String()
		for _, base := range rec.Training {
			cands[base+"|"+tr] = append(cands[base+"|"+tr], trainingMember{p.peerID, rec.Key})
		}
	}
	a.mu.Unlock()
	issued := 0
	for _, grp := range trainingGroups(cands) {
		sg := &swarmGrant{Kind: "training", GrantID: randHex(16), GatewayID: g.Cfg.GatewayID, IssuerKey: hex.EncodeToString(a.ident.priv.Public().(ed25519.PublicKey)),
			ModelSHA256: grp.base, Trust: grp.trust, Nonce: randHex(16), NotBefore: now.Unix(), Expires: now.Add(swarmTrainingTTL).Unix()}
		var peers []string
		for _, m := range grp.members {
			sg.Members = append(sg.Members, swarmMember{Key: m.key, Role: "peer"})
			peers = append(peers, m.peerID)
		}
		env, err := signSwarmGrantEnvelope(a.ident.priv, a.ident.pqPriv, sg)
		if err != nil {
			continue
		}
		a.mu.Lock()
		for _, id := range peers {
			if p := a.peers[id]; p != nil {
				_, _, _ = a.enqueueLocked(p, swarmGrantCommand, env, false)
			}
		}
		a.mu.Unlock()
		issued++
		log.Printf("nexus swarm: training grant %s for %d members", sg.GrantID, len(peers))
	}
	return issued
}

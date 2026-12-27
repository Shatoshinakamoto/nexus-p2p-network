package gateway

// api_embeddings.go -- embeddings: POST /v1/embeddings (OpenAI), POST /api/embed (Ollama) and
// POST /api/embeddings (older Ollama form).
//
// Purpose: retrieval (RAG), search and clustering clients get vectors from the network
// through the same keys, quotas and routing as chat.
//
// How it works: the request is validated, checked against the key's model allow-list, and
// sent as an HMAC-signed Ollama /api/embed call to the first healthy node that serves the
// model, failing over to the next on a connection error, a 5xx or an invalid answer. A node
// that answers 404/405/501 does not offer embeddings and is skipped without counting as a
// failure. The vectors are checked (count, equal length, finite numbers) and returned in the
// caller's format. Prompt tokens are metered on the key.
//
// Which nodes: nodes reached over HTTP (the gateway's local Ollama and registered HTTP nodes)
// and attached NODE-SPEC nodes whose capabilities list "embed_v1" (the signed `embed` command,
// node_embed.go). Federation members serve chat only. A model that only attached nodes without
// the feature serve answers 503 with a clear message.
//
// Inputs / trust boundaries:
//   - Client body: untrusted, capped by GATEWAY_MAX_BODY_BYTES, validated here.
//   - Node answer: untrusted contributor data, read through a 64 MiB limit and validated
//     before it is returned (CWE-20, CWE-400).
//
// Security controls:
//   - OWASP API5 / CWE-639: MayUse check, same as the catalog and chat; refused = not found.
//   - OWASP API4 / CWE-770 / NIST SC-5: rate limit, monthly quota and concurrency slots
//     (acquireSlots) as for chat; at most maxEmbedInputs inputs per request.
//   - CWE-345: requests to nodes are HMAC-signed (SignRequest); client credentials are never
//     forwarded (CWE-522).
//   - CWE-209: node errors are summarised, never passed through.
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"
)

const (
	// maxEmbedInputs caps the inputs of one embeddings request (CWE-770).
	maxEmbedInputs = 256
	// maxEmbedDims caps the length of one returned vector.
	maxEmbedDims = 65536
	// maxEmbedReply bounds the node's answer (CWE-400).
	maxEmbedReply = 64 << 20
)

// embedReq is a validated embeddings request.
type embedReq struct {
	Model  string
	Inputs []string
	Base64 bool // OpenAI encoding_format "base64": little-endian float32, base64
	API    string
	// Node holds the optional fields forwarded to Ollama: truncate, dimensions, options.num_ctx.
	Node Map
}

// parseEmbed validates an embeddings body for path (/v1/embeddings, /api/embed or
// /api/embeddings).
func parseEmbed(b Map, path string) (*embedReq, *apiErr) {
	bad := func(msg string) (*embedReq, *apiErr) { return nil, newErr(400, msg, "invalid_request") }
	model, _ := b["model"].(string)
	if !modelNameRe.MatchString(model) {
		return bad("model is required")
	}
	q := &embedReq{Model: model, Node: Map{}, API: map[string]string{"/v1/embeddings": "openai", "/api/embed": "ollama", "/api/embeddings": "legacy"}[path]}
	field := "input"
	if q.API == "legacy" {
		field = "prompt"
	}
	switch v := b[field].(type) {
	case string:
		q.Inputs = []string{v}
	case []any:
		if q.API == "legacy" {
			return bad("prompt must be a string")
		}
		if len(v) == 0 || len(v) > maxEmbedInputs {
			return bad(fmt.Sprintf("input must hold 1 to %d strings", maxEmbedInputs))
		}
		for _, x := range v {
			s, isStr := x.(string)
			if !isStr {
				return bad("input must be a string or a list of strings") // token ids are not supported
			}
			q.Inputs = append(q.Inputs, s)
		}
	default:
		return bad(field + " is required")
	}
	for _, s := range q.Inputs {
		if s == "" {
			return bad(field + " must not be empty")
		}
	}
	if q.API == "openai" {
		switch f, _ := b["encoding_format"].(string); f {
		case "", "float":
		case "base64":
			q.Base64 = true
		default:
			return bad("encoding_format must be float or base64")
		}
	}
	if v, has := b["dimensions"]; has && v != nil {
		f, isNum := v.(float64)
		if !isNum || f < 1 || f > maxEmbedDims || f != math.Trunc(f) {
			return bad("dimensions out of range")
		}
		q.Node["dimensions"] = int(f)
	}
	if v, has := b["truncate"]; has && v != nil && q.API != "openai" {
		t, isBool := v.(bool)
		if !isBool {
			return bad("truncate must be a boolean")
		}
		q.Node["truncate"] = t
	}
	if o, isMap := b["options"].(Map); isMap && q.API != "openai" {
		// SECURITY: allow-list of forwarded options (CWE-20); only the context size matters here.
		if v, has := o["num_ctx"].(float64); has && v >= 1 && v <= 1<<20 && v == math.Trunc(v) {
			q.Node["options"] = Map{"num_ctx": v}
		}
	}
	return q, nil
}

// embeddings serves the three embeddings routes.
func (g *Gateway) embeddings(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if e := g.enforce(k); e != nil {
		return e
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	p2pPol, le := extractP2PLicense(b)
	if le != nil {
		return le
	}
	q, e := parseEmbed(b, r.URL.Path)
	if e != nil {
		return e
	}
	licCanon := &Canon{Model: q.Model}
	if le := g.applyRequestLicence(r, k, b, p2pPol, licCanon); le != nil {
		return le
	}
	if le := g.checkModelLicence(licCanon, q.Model); le != nil {
		return le
	}
	// The access log (logging.go) names the model, never the input text (CWE-532).
	infoOf(r.Context()).update(func(x *reqInfo) { x.model = cutModel(q.Model) })
	if !k.MayUse(q.Model) {
		return errModelNotFound()
	}
	// SECURITY: a model outside the operator catalog (GATEWAY_MODEL_CATALOG_FILE) gets the same
	// 404 as an unknown one, as chat does (CWE-494, CWE-204). Listed models are still routed
	// only to nodes that prove the pinned digest (Candidates -> catalogReasonLocked).
	if _, listed := g.Reg.catalog.PinnedDigest(q.Model); !listed {
		return errModelNotFound()
	}
	// Embedding inputs are prompt text, so they need the same trust level as a chat (trust.go).
	trust, e := g.requiredTrust(r, k)
	if e != nil {
		return e
	}
	release, e := g.acquireSlots(k, false)
	if e != nil {
		return e
	}
	defer release()
	nodes, e := g.embedNodes(q.Model, trust)
	if e != nil {
		return e
	}
	body := Map{"model": q.Model, "input": q.Inputs}
	for k2, v := range q.Node {
		body[k2] = v
	}
	vecs, pt, e := g.callEmbed(r.Context(), nodes, body, len(q.Inputs))
	if e != nil {
		return e
	}
	if pt <= 0 {
		for _, s := range q.Inputs {
			pt += EstimateTokens(s)
		}
	}
	g.Keys.RecordModel(k.ID, q.Model, pt, 0)
	g.setLicenceReceipt(w.Header(), q.Model)
	switch q.API {
	case "legacy":
		return ok(w, Map{"embedding": vecs[0]})
	case "ollama":
		return ok(w, Map{"model": q.Model, "embeddings": vecs, "prompt_eval_count": pt})
	}
	data := make([]Map, 0, len(vecs))
	for i, v := range vecs {
		var emb any = v
		if q.Base64 {
			emb = float32Base64(v)
		}
		data = append(data, Map{"object": "embedding", "index": i, "embedding": emb})
	}
	return ok(w, Map{"object": "list", "data": data, "model": q.Model, "usage": Map{"prompt_tokens": pt, "total_tokens": pt}})
}

// float32Base64 encodes a vector as OpenAI's base64 format: little-endian float32.
func float32Base64(v []float64) string {
	buf := make([]byte, 4*len(v))
	for i, f := range v {
		binary.LittleEndian.PutUint32(buf[4*i:], math.Float32bits(float32(f)))
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// callEmbed posts body to /api/embed on each node in turn until one returns want valid vectors. It also returns the
// node's own prompt token count, limited to what the inputs can hold (0 = none; the caller then estimates it).
func (g *Gateway) callEmbed(ctx context.Context, nodes []*Node, body Map, want int) ([][]float64, int, *apiErr) {
	raw, _ := json.Marshal(body)
	inputs, _ := body["input"].([]string)
	last := "no capacity"
	for _, n := range nodes {
		if ctx.Err() != nil {
			return nil, 0, newErr(499, "client closed request", "client_closed")
		}
		g.Reg.AddInflight(n, 1)
		var vecs [][]float64
		var pt, status int
		var err error
		if n.Attached {
			// In-process: the signed embed command to a node on this replica's listener (node_embed.go).
			// SECURITY: never over HTTP (an attached node's Endpoint is not a URL).
			infoOf(ctx).update(func(x *reqInfo) { x.node, x.tier, x.nodeAttempts = n.Name, n.Cluster, x.nodeAttempts+1 })
			if n.relayHome != "" {
				// Attached to another replica: through Redis, without that replica in the path (shared_embed.go).
				vecs, pt, status, err = g.attach.ns.embedRemote(ctx, n, body, want)
			} else {
				vecs, pt, status, err = g.attach.embedOnAttached(ctx, n, body, want)
			}
		} else {
			vecs, pt, status, err = g.embedOnce(ctx, n, raw, want)
		}
		g.Reg.AddInflight(n, -1)
		switch {
		case err == nil:
			// SECURITY: the count is the node's claim and is charged to the caller's key (node_counts.go, CWE-1284).
			return vecs, min(pt, embedTokenLimit(inputs)), nil
		case ctx.Err() != nil:
			return nil, 0, newErr(499, "client closed request", "client_closed")
		case status == 404 || status == 405 || status == 501:
			last = "node does not offer embeddings" // not a failure: try the next node
		case status == 429:
			last = "node busy" // an attached node at its job limit: not a failure, try the next node
		case status >= 400 && status < 500:
			return nil, 0, newErr(502, fmt.Sprintf("upstream rejected request (%d)", status), "upstream_error")
		default:
			g.Reg.AddFailure(n)
			last = err.Error()
		}
	}
	return nil, 0, newErr(502, last, "upstream_error")
}

// embedOnce makes one signed /api/embed call. On failure it returns the HTTP status (0 for a
// transport or decode error) and an error whose text is safe to show the client.
func (g *Gateway) embedOnce(ctx context.Context, n *Node, raw []byte, want int) ([][]float64, int, int, error) {
	// The access log names the last node tried and how many attempts there were.
	infoOf(ctx).update(func(x *reqInfo) { x.node, x.tier, x.nodeAttempts = n.Name, n.Cluster, x.nodeAttempts+1 })
	data, gz := raw, false
	if n.AcceptsGzip {
		data, gz = GzipBody(raw, g.Cfg.CompressMinBytes)
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(g.Cfg.NodeTimeoutSec*float64(time.Second)))
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "POST", n.Endpoint+"/api/embed", bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("node unreachable")
	}
	req.Header.Set("Content-Type", "application/json")
	// SECURITY: signed like chat calls; the MAC covers the uncompressed body (CWE-345).
	for h, v := range SignRequest(g.signKey, raw, 0, "") {
		req.Header.Set(h, v)
	}
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if id := requestID(ctx); id != "" {
		req.Header.Set("X-Request-Id", id) // gateway-generated, so safe to forward (CWE-113)
	}
	injectTraceparent(ctx, req.Header) // the gateway's own trace context (tracing.go, CWE-113)
	resp, err := g.clientFor(n).Do(req)
	if err != nil {
		g.noteNodeCall(n, err)
		return nil, 0, 0, fmt.Errorf("node unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, 0, resp.StatusCode, fmt.Errorf("node error %d", resp.StatusCode)
	}
	var out struct {
		Embeddings      [][]float64 `json:"embeddings"`
		PromptEvalCount float64     `json:"prompt_eval_count"`
	}
	// SECURITY: bounded read of untrusted node output (CWE-400), then validated (CWE-20).
	if json.NewDecoder(io.LimitReader(resp.Body, maxEmbedReply)).Decode(&out) != nil || !validVectors(out.Embeddings, want) {
		return nil, 0, 0, fmt.Errorf("node returned invalid response")
	}
	pt := 0
	if out.PromptEvalCount > 0 && out.PromptEvalCount < 1e9 {
		pt = int(out.PromptEvalCount)
	}
	return out.Embeddings, pt, 200, nil
}

// validVectors checks that a node returned want non-empty vectors of equal length with finite
// values.
func validVectors(v [][]float64, want int) bool {
	if len(v) != want || want == 0 {
		return false
	}
	dims := len(v[0])
	if dims == 0 || dims > maxEmbedDims {
		return false
	}
	for _, x := range v {
		if len(x) != dims {
			return false
		}
		for _, f := range x {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return false
			}
		}
	}
	return true
}

// embedNodes picks the nodes that may embed with model at trust level trust: HTTP nodes and
// attached nodes that list "embed_v1" (federation members serve chat only). It is shared by the
// embeddings route and the context pool's dense retrieval (context_pool_embed.go).
//
// SECURITY: fail closed (NIST SC-24, CWE-636): a node below the level is never used, and the
// unfiltered list only chooses the error code.
func (g *Gateway) embedNodes(model string, trust Trust) ([]*Node, *apiErr) {
	var nodes []*Node
	attachedOnly := false
	need := ModelVRAMGB(model, g.Cfg.ModelVRAMGB)
	for _, n := range g.Reg.Candidates(model, need, trust) {
		if !g.embedCapable(n) {
			attachedOnly = true
			continue
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 && trust != TrustPublic {
		for _, n := range g.Reg.Candidates(model, need, TrustPublic) {
			if g.embedCapable(n) {
				return nil, errNoEligibleNode()
			}
		}
	}
	if len(nodes) == 0 {
		msg := "no capacity for this model"
		if attachedOnly {
			msg = "no node serving this model offers embeddings"
		}
		e := newErr(503, msg, "no_capacity")
		e.retry = 2
		return nil, e
	}
	return nodes, nil
}

// embedCapable reports whether n can take embeddings: an HTTP node, or an attached node that lists
// "embed_v1" while node attachment is on. Federation members serve chat only.
func (g *Gateway) embedCapable(n *Node) bool {
	if n.fedMember != "" {
		return false
	}
	if n.Attached {
		if n.relayHome != "" && (g.attach == nil || g.attach.ns == nil || !g.attach.ns.failover) {
			return false // a node of another replica takes embeddings only as home-less jobs (shared_embed.go)
		}
		return n.Embeds && g.attach != nil
	}
	return true
}

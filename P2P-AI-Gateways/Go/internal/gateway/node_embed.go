package gateway

// node_embed.go -- embeddings on attached nodes: the signed `embed` command (NODE-SPEC 3.2 "Embeddings").
//
// Purpose: the embeddings routes (api_embeddings.go) and the context pool's dense retrieval
// (context_pool_embed.go) can use attached NODE-SPEC nodes, not only nodes reached over HTTP. A node
// takes part only when its capabilities list the feature "embed_v1".
//
// How it works: callEmbed calls embedOnAttached for an attached node. It checks the node again
// (approved, online, the model loaded with a digest the catalog allows), queues a signed
// embed{request_id, model_digest, input, truncate?, dimensions?, options?{context_tokens}, origin}
// for the node's next heartbeat, waits for its command_result, and decodes the vectors
// (`vectors_b64`: little-endian float32 per input).
//
// Inputs / trust boundaries:
//   - The request: already validated by parseEmbed (api_embeddings.go) or built by the gateway (context pool).
//   - The node's command_result: untrusted contributor data. Its body is read through a bound that is raised
//     only while this peer has an embed outstanding, and every field is checked before use.
//
// Security controls:
//   - CWE-284 / NIST AC-3: never an unapproved, offline or departed node (defense in depth on top of routing).
//   - CWE-494: the node's loaded digest must still match the operator catalog's pin.
//   - CWE-20: strict reading of the capabilities feature list and of the result (dims, count, base64
//     length, finite numbers via validVectors).
//   - CWE-400 / CWE-770: at most maxQueuedCommands per peer (enqueueLocked), a bounded wait, a result body
//     bound of attachEmbedMaxResult only while an embed is outstanding, and at most attachEmbedMaxVectorBytes
//     of vectors.
//   - CWE-209: node errors become fixed messages; nothing from the node is echoed to the client.
//
// Dependencies: Go standard library only.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"time"
)

const (
	// embedFeature is the capabilities `features` entry of a node that answers `embed` (NODE-SPEC 3.2).
	embedFeature = "embed_v1"
	// attachEmbedMaxInputBytes is the node's own input bound (NODE-SPEC: 8 MiB together); a larger
	// request is not sent to attached nodes, so it can still go to an HTTP node.
	attachEmbedMaxInputBytes = 8 << 20
	// attachEmbedMaxVectorBytes is the node's own output bound: inputs x dims x 4 bytes of float32.
	attachEmbedMaxVectorBytes = 32 << 20
	// attachEmbedMaxResult bounds a command_result body while an embed is outstanding: 32 MiB of
	// vectors as base64 (4/3) plus JSON quotes and commas for 256 inputs, rounded up.
	attachEmbedMaxResult = 44 << 20
	// maxNodeFeatures bounds the features list read from capabilities (CWE-400).
	maxNodeFeatures = 64
)

// errEmbedOffline is the (client-safe) error of a node that left while the embed waited.
var errEmbedOffline = errors.New("node offline")

// nodeFeature reports whether a capabilities `features` value is a list of strings holding want.
// SECURITY: strict types, a bounded list; anything else means "no feature" (CWE-20, fail closed).
func nodeFeature(v any, want string) bool {
	list, isList := v.([]any)
	if !isList || len(list) > maxNodeFeatures {
		return false
	}
	for _, x := range list {
		if s, isStr := x.(string); isStr && s == want {
			return true
		}
	}
	return false
}

// embedOnAttached runs one embeddings request on the attached node n. body is the Ollama-style
// request {model, input []string, truncate?, dimensions?, options?{num_ctx}}. It returns the vectors,
// the prompt token count and, on failure, a status that callEmbed reads as for an HTTP node:
// 404 = this node does not serve it (try the next node, no fault), 429 = busy (try the next, no
// fault), 400 = the node refused the request itself, 0 = a fault (counted against the node).
//
// Preconditions: n.Attached and n.Embeds; the caller holds the key's slot and counts inflight.
func (a *nodeAttach) embedOnAttached(ctx context.Context, n *Node, body Map, want int) ([][]float64, int, int, error) {
	model, _ := body["model"].(string)
	inputs, _ := body["input"].([]string)
	total := 0
	for _, s := range inputs {
		total += len(s)
	}
	if len(inputs) != want || want == 0 || total > attachEmbedMaxInputBytes {
		return nil, 0, 404, errors.New("request too large for attached nodes")
	}
	timeout := time.Duration(a.g.Cfg.NodeTimeoutSec * float64(time.Second))
	offline := a.offlineAfter()
	// SECURITY: defense in depth (CWE-284): never an unapproved node, even with a stale registry entry.
	if !a.approved(n.attachPeer) {
		return nil, 0, 404, errors.New("node not approved")
	}
	a.mu.Lock()
	p := a.peers[n.attachPeer]
	if p == nil || p.departed || a.now().Sub(p.lastSeen) > offline {
		a.mu.Unlock()
		return nil, 0, 0, errEmbedOffline
	}
	digest := digestFor(p, model)
	if digest == "" {
		a.mu.Unlock()
		return nil, 0, 404, errors.New("model not loaded on node")
	}
	// SECURITY: the node's current report must still match the catalog pin (CWE-494).
	if pin, listed := a.g.Reg.catalog.PinnedDigest(model); !listed || (pin != "" && normDigest(digest) != pin) {
		a.mu.Unlock()
		return nil, 0, 404, errors.New("model digest not allowed")
	}
	cid, ch, queued := a.enqueueLocked(p, "embed", embedCommand(body, inputs, digest), true)
	if !queued {
		a.mu.Unlock()
		return nil, 0, 429, errors.New("node busy")
	}
	p.embeds++
	peerID, sess := p.peerID, p.tokenHash
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		// Only the session that was counted up: a node that authenticated again starts at zero.
		if q := a.peers[peerID]; q != nil && q.tokenHash == sess && q.embeds > 0 {
			q.embeds--
		}
		a.mu.Unlock()
	}()
	// SECURITY: bounded wait (CWE-400): the node timeout plus one heartbeat for the command to arrive.
	res, reason := a.waitResultUntil(ctx, ch, peerID, sess, cid, offline, timeout+offline)
	switch reason {
	case "":
	case "timeout":
		return nil, 0, 0, errors.New("node timeout")
	case "client_gone":
		return nil, 0, 0, context.Canceled
	case "gateway_stopping":
		return nil, 0, 0, errors.New("gateway stopping")
	default: // node_offline, node_restarted
		return nil, 0, 0, errEmbedOffline
	}
	return readEmbedAnswer(res, want)
}

// embedCommand builds the body of a signed `embed` command (NODE-SPEC 3.2) for inputs on the model with digest.
// Only the fields parseEmbed allowed are copied from body, under their NODE-SPEC names (CWE-20).
func embedCommand(body Map, inputs []string, digest string) Map {
	cmd := Map{"request_id": "em_" + randHex(8), "model_digest": digest, "input": inputs, "origin": "public"}
	if v, has := body["truncate"].(bool); has {
		cmd["truncate"] = v
	}
	if v, has := body["dimensions"].(int); has {
		cmd["dimensions"] = v
	}
	if o, isMap := body["options"].(Map); isMap {
		if v, has := o["num_ctx"].(float64); has {
			cmd["options"] = Map{"context_tokens": v}
		}
	}
	return cmd
}

// readEmbedAnswer turns a node's command_result for an `embed` command into vectors, the prompt token count and a
// status with the meaning embedOnAttached documents. SECURITY: untrusted node output (CWE-20); node errors become
// fixed messages (CWE-209).
func readEmbedAnswer(res Map, want int) ([][]float64, int, int, error) {
	if ok, _ := res["ok"].(bool); !ok {
		code := ""
		if e, _ := res["error"].(Map); e != nil {
			code, _ = e["code"].(string)
		}
		switch code {
		case "resource_exhausted":
			return nil, 0, 429, errors.New("node busy")
		case "permission_denied", "failed_precondition":
			// The node's own policy (mode, origin, limits, a model it no longer has): not a fault.
			return nil, 0, 404, errors.New("node refused the request")
		case "invalid_argument":
			return nil, 0, 400, errors.New("node refused the request")
		}
		return nil, 0, 0, errors.New("node error")
	}
	vecs, pt, valid := decodeEmbedResult(res, want)
	if !valid {
		return nil, 0, 0, errors.New("node returned invalid response")
	}
	return vecs, pt, 200, nil
}

// decodeEmbedResult reads the `embed` object of a node's command_result: want vectors of `dims`
// little-endian float32 values, base64 encoded. It reports false for anything else.
// SECURITY: untrusted node output (CWE-20); sizes are checked before decoding (CWE-400).
func decodeEmbedResult(res Map, want int) ([][]float64, int, bool) {
	e, _ := res["embed"].(Map)
	d, _ := e["dims"].(float64)
	if d < 1 || d > maxEmbedDims || d != math.Trunc(d) {
		return nil, 0, false
	}
	dims := int(d)
	list, _ := e["vectors_b64"].([]any)
	if len(list) != want || want*dims*4 > attachEmbedMaxVectorBytes {
		return nil, 0, false
	}
	out := make([][]float64, want)
	for i, x := range list {
		s, _ := x.(string)
		if len(s) != base64.StdEncoding.EncodedLen(4*dims) {
			return nil, 0, false
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != 4*dims {
			return nil, 0, false
		}
		v := make([]float64, dims)
		for j := range v {
			v[j] = float64(math.Float32frombits(binary.LittleEndian.Uint32(b[4*j:])))
		}
		out[i] = v
	}
	if !validVectors(out, want) {
		return nil, 0, false
	}
	pt := 0
	if f, _ := e["prompt_eval_count"].(float64); f > 0 && f < 1e9 {
		pt = int(f)
	}
	return out, pt, true
}

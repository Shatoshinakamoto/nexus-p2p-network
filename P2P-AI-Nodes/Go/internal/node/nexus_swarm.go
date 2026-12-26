// nexus_swarm.go relays NEXUS swarm grants between the gateway and the local NEXUS runtime (ADR-038 E10 / E9d,
// docs/features/nexus-swarm-grants.md).
//
// What it does:
//   - After each native-lane handshake, with "nexus_swarm_grants": true, it reads GET /nexus/p2p/swarm from the
//     runtime and keeps the record (swarm key, switches, models). Capabilities then carry nexus_native.swarm.
//   - Commands nexus_swarm_grant {grant, sig} and nexus_swarm_revoke {grant_id} are passed to the runtime's
//     /nexus/p2p/swarm/grant and /revoke. The runtime verifies the grant itself against the issuer key its owner
//     pinned; the node checks only shape and size.
//   - run_inference with a "nexus_swarm" object runs a grant-covered staged generation on the runtime
//     (POST /nexus/p2p/swarm/generate) and turns the answer into the usual chunks.
//
// Inputs / trust boundaries: signed gateway commands (verified by the envelope verifier before this code runs), the
// runtime's answers (loopback, bearer token; still parsed with allow-lists), the node config.
//
// Security controls:
//   - Deny by default (NIST CM-7, AC-3): off unless the operator sets nexus_swarm_grants and the native lane is up;
//     the runtime adds its own opt-in (swarm.json grants.accept + pinned issuer).
//   - CWE-20 / CWE-400: hex and name allow-lists, at most 16 models, grant text at most 8 KiB, bounded tokens and
//     stages; the runtime record is re-read only after a handshake.
//   - CWE-200: the record carries this node's own swarm key and model digests only; grant answers are passed back as
//     codes, never as runtime text.
//   - CWE-436: a swarm run never falls back to another engine; a refusal is an error.
//
// Dependencies: the native lane client (native_lane.go, nexus_backend.go); standard library only.
package node

import (
	"context"
	"errors"
	"regexp"
	"sync/atomic"
	"time"
)

// Bounds of the swarm relay.
const (
	maxSwarmModels     = 16
	maxSwarmGrantBytes = 8 * 1024
	maxSwarmStages     = 4
	maxSwarmTokens     = 256
	maxSwarmLayers     = 4096 // same cap as the gateway's swarmMaxLayers
	swarmPQAlg         = "ml-dsa-65"
	swarmPQPubHexLen   = 3904
	swarmPQSigHexLen   = 6618
)

var (
	hex32         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex128        = regexp.MustCompile(`^[0-9a-f]{128}$`)
	swarmFileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,190}\.gguf$`)
)

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// swarmModel is one model the runtime is in the swarm of.
type swarmModel struct {
	SwarmID string `json:"swarm_id"`
	Base    string `json:"base_sha256"`
	Name    string `json:"name"`
	// Layers is the model's transformer layer count from the swarm manifest (0 = unknown); the gateway needs it to
	// plan stage ranges, so a model without it is never offered for inference grants.
	Layers int `json:"layers"`
}

// swarmRecord is what the runtime reported; nil while grants are not usable.
type swarmRecord struct {
	Key       string
	Inference bool
	Training  bool
	// OwnPeering: the runtime's owner allows grantless "head only" runs (NEXUS grants.own_peering, P2P-AI ADR-039 M6
	// option B); the runtime still enforces it, this only tells the gateway it may ask.
	OwnPeering bool
	Models     []swarmModel
}

// swarmState holds the last record (replaced whole).
type swarmState struct {
	rec atomic.Pointer[swarmRecord]
}

// parseSwarmRecord turns the runtime's GET /nexus/p2p/swarm answer into a record, or nil when the swarm is not
// running, grants are not accepted, or anything is malformed (fail closed).
func parseSwarmRecord(m map[string]any) *swarmRecord {
	if run, _ := m["running"].(bool); !run {
		return nil
	}
	if acc, _ := m["grants_accept"].(bool); !acc {
		return nil // SECURITY: without the owner's NEXUS-side opt-in no grant could be accepted: advertise nothing
	}
	key := str(m, "key")
	if !hex64.MatchString(key) {
		return nil
	}
	r := &swarmRecord{Key: key}
	r.Inference, _ = m["inference"].(bool)
	r.Training, _ = m["training"].(bool)
	// SECURITY: a real boolean true only (CWE-20); the runtime decides again on every run.
	r.OwnPeering, _ = m["own_peering"].(bool)
	for _, e := range asList(m["models"]) {
		if len(r.Models) >= maxSwarmModels {
			break
		}
		sm := swarmModel{SwarmID: str(e, "swarm_id"), Base: str(e, "base_sha256"), Name: str(e, "name")}
		// SECURITY: a whole number in 1..maxSwarmLayers, else unknown (0); never trusted beyond planning (CWE-20).
		if lf, ok := e["layers"].(float64); ok && lf == float64(int(lf)) && lf >= 1 && lf <= maxSwarmLayers {
			sm.Layers = int(lf)
		}
		// SECURITY: allow-listed ids and plain file names only (CWE-20).
		if !hex64.MatchString(sm.SwarmID) || !hex64.MatchString(sm.Base) || !swarmFileName.MatchString(sm.Name) {
			continue
		}
		r.Models = append(r.Models, sm)
	}
	if len(r.Models) == 0 {
		return nil
	}
	return r
}

// wire is nexus_native.swarm in capabilities: {key, inference, training: [base…], models: [{swarm_id, base_sha256,
// name, layers}], grants_v1, own_peering (only when true)}. training lists the base digests this node may train on together (empty unless training sharing
// is on in NEXUS).
func (r *swarmRecord) wire() map[string]any {
	models := make([]map[string]any, 0, len(r.Models))
	training := []string{}
	for _, m := range r.Models {
		wm := map[string]any{"swarm_id": m.SwarmID, "base_sha256": m.Base, "name": m.Name}
		if m.Layers > 0 {
			wm["layers"] = m.Layers // ADR-038 E10: the gateway plans stage ranges from it (gateway nexus_swarm.go)
		}
		models = append(models, wm)
		if r.Training && !contains(training, m.Base) {
			training = append(training, m.Base)
		}
	}
	w := map[string]any{"key": r.Key, "inference": r.Inference, "training": training, "models": models, "grants_v1": true}
	if r.OwnPeering {
		w["own_peering"] = true // ADR-039 M6 option B: grantless head-only runs allowed by the runtime's owner
	}
	return w
}

// refreshSwarm reads the runtime's swarm record after a handshake (called from refreshModels when enabled).
func (l *nativeLane) refreshSwarm(ctx context.Context) {
	m, err := l.x.c.JSONCtx(ctx, "GET", "/nexus/p2p/swarm", nil, l.x.auth)
	if err != nil {
		l.swarm.rec.Store(nil)
		return
	}
	l.swarm.rec.Store(parseSwarmRecord(m))
}

// NativeSwarm is the swarm record while the native lane is up and grants are on (nil otherwise).
func (o *Ollama) NativeSwarm() *swarmRecord {
	if o.nv == nil || !o.nv.swarmOn || o.NativeInfo() == nil {
		return nil
	}
	return o.nv.swarm.rec.Load()
}

// errSwarmOff is returned when a swarm command or run reaches a node that cannot serve it.
var errSwarmOff = errors.New("nexus swarm grants are off on this node")

// swarmCode maps a runtime HTTP status to the node's command code (fixed codes, CWE-209).
func swarmCode(err error) (string, string) {
	var he *HTTPError
	if errors.As(err, &he) {
		switch he.Status {
		case 403:
			return "permission_denied", "grant_refused"
		case 404:
			return "not_found", "model_not_in_swarm"
		case 409:
			return "failed_precondition", "grant_conflict"
		case 413:
			return "invalid_argument", "grant_too_large"
		case 429:
			return "resource_exhausted", "grant_store_full"
		case 422:
			return "invalid_argument", "grant_invalid"
		}
	}
	return "unavailable", "runtime_unreachable"
}

// handleNexusSwarm runs nexus_swarm_grant / nexus_swarm_revoke.
//
// Security: deny by default (nexus_swarm_grants, native lane up, grants on in NEXUS); shape checks before the
// runtime sees anything; the runtime verifies the signature against its own pinned issuer (defence in depth).
func (n *Node) handleNexusSwarm(cid, typ string, body map[string]any) {
	if n.Ol == nil || n.Ol.NativeSwarm() == nil {
		n.result(cid, false, "permission_denied", errSwarmOff.Error(), nil)
		return
	}
	l := n.Ol.nv
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch typ {
	case "nexus_swarm_grant":
		g, sig := str(body, "grant"), str(body, "sig")
		if g == "" || len(g) > maxSwarmGrantBytes || !hex128.MatchString(sig) {
			n.result(cid, false, "invalid_argument", "grant and sig are required", nil)
			return
		}
		payload := map[string]any{"grant": g, "sig": sig}
		// SECURITY: all-or-nothing v2 hybrid PQ fields; partial sets are refused rather than downgraded (CWE-757).
		rawAlg, hasAlg := body["pq_alg"]
		rawPub, hasPub := body["pq_issuer_key"]
		rawSig, hasSig := body["pq_sig"]
		if hasAlg || hasPub || hasSig {
			alg, okAlg := rawAlg.(string)
			pqPub, okPub := rawPub.(string)
			pqSig, okSig := rawSig.(string)
			if !hasAlg || !hasPub || !hasSig || !okAlg || !okPub || !okSig ||
				alg != swarmPQAlg || !isLowerHex(pqPub, swarmPQPubHexLen) || !isLowerHex(pqSig, swarmPQSigHexLen) {
				n.result(cid, false, "invalid_argument", "invalid hybrid pq grant fields", nil)
				return
			}
			payload["pq_alg"] = alg
			payload["pq_issuer_key"] = pqPub
			payload["pq_sig"] = pqSig
		}
		m, err := l.x.c.JSONCtx(ctx, "POST", "/nexus/p2p/swarm/grant", payload, l.x.auth)
		if err != nil {
			code, msg := swarmCode(err)
			n.result(cid, false, code, msg, nil)
			return
		}
		gid := str(m, "grant_id")
		if !hex32.MatchString(gid) {
			n.result(cid, false, "unavailable", "bad runtime answer", nil)
			return
		}
		n.result(cid, true, "", "", map[string]any{"grant_id": gid})
	case "nexus_swarm_revoke":
		gid := str(body, "grant_id")
		if !hex32.MatchString(gid) {
			n.result(cid, false, "invalid_argument", "grant_id must be 32 hex characters", nil)
			return
		}
		m, err := l.x.c.JSONCtx(ctx, "POST", "/nexus/p2p/swarm/revoke", map[string]any{"grant_id": gid}, l.x.auth)
		if err != nil {
			code, msg := swarmCode(err)
			n.result(cid, false, code, msg, nil)
			return
		}
		rev, _ := m["revoked"].(bool)
		n.result(cid, true, "", "", map[string]any{"revoked": rev})
	}
}

// swarmRun is a checked run_inference "nexus_swarm" object.
type swarmRun struct {
	Model       string
	Stages      int
	LocalLayers int
}

// parseSwarmRun checks the "nexus_swarm" object against the record: the model must be one of this node's swarm
// models; stages 1-4; local_layers 0-4096.
func parseSwarmRun(v map[string]any, rec *swarmRecord) (*swarmRun, error) {
	if rec == nil {
		return nil, errSwarmOff
	}
	r := &swarmRun{Model: str(v, "model"), Stages: int(num(v, "stages")), LocalLayers: int(num(v, "local_layers"))}
	known := false
	for _, m := range rec.Models {
		if m.Name == r.Model {
			known = true
		}
	}
	if !known {
		return nil, errors.New("nexus_swarm.model is not a swarm model of this node")
	}
	if r.Stages < 1 || r.Stages > maxSwarmStages || r.LocalLayers < 0 || r.LocalLayers > 4096 {
		return nil, errors.New("nexus_swarm.stages must be 1-4 and local_layers 0-4096")
	}
	return r, nil
}

// swarmStream runs one grant-covered staged generation and reports it as Ollama-style chunks (one content chunk,
// then done), so the executor treats it like any other answer.
//
// Security: the runtime refuses unless a live grant names this node as head; no fallback (CWE-436); tokens capped
// at 256 (the runtime's own cap, CWE-770).
func (o *Ollama) swarmStream(ctx context.Context, cmd map[string]any, numPredict int, fn func(map[string]any) bool) error {
	rec := o.NativeSwarm()
	run, err := parseSwarmRun(sub(cmd, "nexus_swarm"), rec)
	if err != nil {
		return err
	}
	if numPredict < 1 || numPredict > maxSwarmTokens {
		numPredict = maxSwarmTokens
	}
	body := map[string]any{"model": run.Model, "max_tokens": numPredict, "stages": run.Stages, "local_layers": run.LocalLayers}
	msgs, _ := cmd["messages"].([]any)
	chat := len(msgs) > 0
	if chat {
		clean := make([]any, 0, len(msgs))
		for _, m := range msgs {
			mm, _ := m.(map[string]any)
			role := str(mm, "role")
			if role != "system" && role != "user" && role != "assistant" {
				continue // tool turns are not part of a staged run
			}
			clean = append(clean, map[string]any{"role": role, "content": str(mm, "content")})
		}
		body["messages"] = clean
	} else {
		body["prompt"] = str(cmd, "prompt")
	}
	opt := sub(cmd, "options")
	if v, ok := opt["temperature"].(float64); ok {
		body["temperature"] = v
	}
	for k, v := range samplingOptions(opt) {
		if k == "top_p" || k == "top_k" || k == "seed" {
			body[k] = v
		}
	}
	m, err := o.nv.x.c.JSONCtx(ctx, "POST", "/nexus/p2p/swarm/generate", body, o.nv.x.auth)
	if err != nil {
		_, msg := swarmCode(err)
		return errors.New("nexus swarm run failed: " + msg)
	}
	text := str(m, "text")
	reason := str(m, "finish_reason")
	if reason != "length" {
		reason = "stop"
	}
	count := len(asAnyList(m["token_ids"]))
	var chunk map[string]any
	if chat {
		chunk = map[string]any{"message": map[string]any{"role": "assistant", "content": text}, "done": false}
	} else {
		chunk = map[string]any{"response": text, "done": false}
	}
	if !fn(chunk) {
		return nil
	}
	done := map[string]any{"done": true, "done_reason": reason, "eval_count": float64(count)}
	if chat {
		done["message"] = map[string]any{"role": "assistant", "content": ""}
	} else {
		done["response"] = ""
	}
	fn(done)
	return nil
}

// asAnyList is v as a list, or nil.
func asAnyList(v any) []any { l, _ := v.([]any); return l }

// wantsSwarm reports whether a run_inference body asks for a swarm run.
func wantsSwarm(cmd map[string]any) bool {
	_, ok := cmd["nexus_swarm"].(map[string]any)
	return ok
}

// swarmByDigest is the swarm model (plain GGUF name) with base digest and the name the run asked for, or "".
// Used only for run_inference with a "nexus_swarm" object (ADR-038 E10).
func (o *Ollama) swarmByDigest(digest, model string) string {
	rec := o.NativeSwarm()
	if rec == nil || !rec.Inference {
		return ""
	}
	for _, m := range rec.Models {
		if m.Base == digest && m.Name == model {
			return m.Name
		}
	}
	return ""
}

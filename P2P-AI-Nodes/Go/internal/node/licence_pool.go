// File: P2P-AI-Nodes/Go/internal/node/licence_pool.go
//
// Purpose: LIC-10b, the node's part of licence pools. A gateway with GATEWAY_LICENCE_POOLS on may run a composite
// model without some optional parts (for example a non-commercial expert) when the caller's accepted licences leave
// them out; it names those parts in the run_inference body as `licence_pool: {"exclude": [ids]}` and sends such a
// job only to a node whose capabilities list `licence_pool_v1`. This file decides when the node may list it, checks
// the field, and hands the list to the NEXUS proxy as `nexus_licence_pool`, which forwards it to the NEXUS runtime.
//
// Inputs/outputs: the job body from the gateway (trusted gateway, but still validated: the field crosses into a
// second service); the NEXUS handshake record (validated by parseNexusHandshake). Output: the backend body field.
//
// Security controls:
//   - Fail closed (NIST AC-3, CWE-863): the feature is listed, and a pool job accepted, only while the node's engine
//     is a FORCED NEXUS proxy (model_engine nexus-proxy: no fallback to Ollama, which cannot leave parts out) whose
//     handshake lists licence_pool_v1. Otherwise the job is refused with a fixed text instead of running the parts.
//   - CWE-20 / CWE-400: the same allow-list as nexus-engine's nexus_p2p_profile::parse_licence_pool: an object with
//     only `exclude`, 1..=64 ids of 1..=128 bytes from [A-Za-z0-9._:/@+-].
//   - CWE-209: fixed refusal texts, the caller's values are never echoed.
//
// Dependencies: standard library only.
package node

import "errors"

const (
	// licencePoolFeature is listed in capabilities `features` (NODE-SPEC 3.2) while pool jobs can be honoured, and
	// is the handshake feature of a NEXUS proxy that honours `nexus_licence_pool`.
	licencePoolFeature = "licence_pool_v1"
	// licencePoolMaxParts and licencePoolMaxIDBytes bound the exclusion list (CWE-400), as in nexus-engine.
	licencePoolMaxParts   = 64
	licencePoolMaxIDBytes = 128
)

// errLicencePool is the fixed refusal for a run that asks for a licence pool this node cannot honour now.
var errLicencePool = errors.New("licence pools are not supported by this node")

// errLicencePoolShape is the fixed refusal for a malformed `licence_pool` field.
var errLicencePoolShape = errors.New("licence_pool must be {\"exclude\": [1..64 part ids]}")

// LicencePoolReady reports whether this node can honour licence pools right now: its engine is a forced NEXUS proxy
// (no Ollama fallback) whose last good handshake lists licence_pool_v1.
//
// Security: both conditions are required, so a run can never reach a backend that would ignore the list (CWE-863).
func (o *Ollama) LicencePoolReady() bool {
	x := o.nx
	return x != nil && x.forced && x.info.Load().Has(licencePoolFeature)
}

// validLicencePartID is the id allow-list shared with nexus-engine (CWE-20, CWE-117).
func validLicencePartID(id string) bool {
	if id == "" || len(id) > licencePoolMaxIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '/' || c == '@' || c == '+' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// parseLicencePool checks a `licence_pool` value and returns its ids (duplicates dropped, order kept).
func parseLicencePool(v any) ([]string, error) {
	m, ok := v.(map[string]any)
	// SECURITY: exactly one known key; an unknown key may be a newer contract this node does not honour.
	if !ok || len(m) != 1 {
		return nil, errLicencePoolShape
	}
	list, ok := m["exclude"].([]any)
	if !ok || len(list) == 0 || len(list) > licencePoolMaxParts {
		return nil, errLicencePoolShape
	}
	seen := make(map[string]bool, len(list))
	ids := make([]string, 0, len(list))
	for _, it := range list {
		id, ok := it.(string)
		if !ok || !validLicencePartID(id) {
			return nil, errLicencePoolShape
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// checkLicencePool checks a run_inference body's `licence_pool` (LIC-10b).
//
//   - body: the job body; on success a present field is rewritten to its canonical form
//     {"exclude": []string}, which StreamCtx forwards.
//   - ready: o.LicencePoolReady() at the time the job starts.
//
// Returns nil for a body without a pool, errLicencePool when the node cannot honour one now, errLicencePoolShape
// for a malformed one. Security: fail closed (CWE-863), validated before forwarding (CWE-20).
func checkLicencePool(body map[string]any, ready bool) error {
	v, has := body["licence_pool"]
	if !has {
		return nil
	}
	if !ready {
		return errLicencePool
	}
	ids, err := parseLicencePool(v)
	if err != nil {
		return err
	}
	body["licence_pool"] = map[string]any{"exclude": ids}
	return nil
}

// licencePoolExclude returns the canonical exclusion list checkLicencePool stored in a job body, or nil.
func licencePoolExclude(cmd map[string]any) []string {
	m, _ := cmd["licence_pool"].(map[string]any)
	ids, _ := m["exclude"].([]string)
	return ids
}

// addLicencePool puts a job's exclusion list on the backend body as `nexus_licence_pool`. It re-checks readiness at
// send time, so a proxy that dropped the feature (or a NEXUS that left use) since the job started refuses the run
// instead of running the excluded parts. A body without a pool is left unchanged.
//
// Security: fail closed on a changed backend (CWE-367 time-of-check / time-of-use, CWE-863).
func (o *Ollama) addLicencePool(cmd, body map[string]any) error {
	ids := licencePoolExclude(cmd)
	if _, has := cmd["licence_pool"]; has && len(ids) == 0 {
		// Present but not canonical: checkLicencePool did not run on this body.
		return errLicencePoolShape
	}
	if len(ids) == 0 {
		return nil
	}
	ready := o.LicencePoolReady()
	if name, _ := body["model"].(string); IsNativeModel(name) {
		// NR-8: a native model runs on the runtime, so the runtime itself must list the feature (fail closed, CWE-863).
		ready = o.NativeInfo().Has(licencePoolFeature)
	}
	if !ready {
		return errLicencePool
	}
	body["nexus_licence_pool"] = map[string]any{"exclude": append([]string(nil), ids...)}
	return nil
}

// featuresWire is the capabilities `features` list. licence_pool_v1 is listed only while LicencePoolReady holds; a
// handshake change re-sends capabilities (nexusCapsFingerprint), so the list follows the proxy within one recheck.
func (n *Node) featuresWire() []string {
	f := []string{embedFeature, modelInfoFeature}
	if n.Ident != nil {
		f = append(f, jobAttestFeature) // NSR-33b: this node signs paid jobs on request (job_attest.go)
	}
	if n.servesModels() && n.Ol.LicencePoolReady() {
		f = append(f, licencePoolFeature)
	}
	if n.Cfg.WorkflowWorker != nil && n.Cfg.WorkflowWorker.Enabled {
		f = append(f, workflowFeature)
	}
	return f
}

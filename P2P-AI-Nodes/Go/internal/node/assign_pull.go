// assign_pull.go: a node that finds the assigned model missing pulls it itself, digest-checked (PRC-G-02, R-001).
//
// Purpose: today a run_inference for a model this node does not hold is refused (permission_denied) and an
// operator or a gateway load_model has to fetch it first. With the opt-in config pull_on_assign the node does
// that step itself, through Ollama's /api/pull, then checks the digest the gateway assigned.
// Inputs: a signed run_inference command (already verified by HandleEnvelope) with model_digest and model_name.
// Trust boundary: the model name and digest come from the gateway (trusted by signature), the downloaded bytes
// from the Ollama registry (untrusted) - hence the digest check after the pull.
// Security controls: opt-in (default off; needs allow_pull and a max_model_disk_gb quota) (CWE-1188); the same
// LOAD_MODEL policy check as a gateway load_model (mode, allow-list, model cap, memory; NIST AC-3); name must be in
// allowed_models or the built-in catalog (CWE-494); disk quota and stop-on-shutdown reuse pull() (CWE-400/770);
// a result whose digest differs from the assigned one is refused AND the freshly pulled model is deleted
// (CWE-494, NIST SI-7); one model change at a time under modelMu (CWE-362).
// Dependencies: standard library only.
package node

import (
	"fmt"
	"os"
)

// wantsAssignPull reports whether a run_inference body names a model this node does not hold and may fetch.
// It only looks (cached /api/tags); nothing is downloaded here.
func (n *Node) wantsAssignPull(body map[string]any) bool {
	if !n.Cfg.PullOnAssign || !n.Cfg.AllowPull {
		return false
	}
	digest, name := str(body, "model_digest"), str(body, "model_name")
	if name == "" || !hexDigest.MatchString(digest) || IsNativeModel(name) {
		return false
	}
	tags, err := n.Ol.Tags()
	if err != nil {
		return false
	}
	for _, t := range tags {
		if t.Digest == digest {
			return false
		}
	}
	return true
}

// assignPull pulls and loads the assigned model for run_inference body. It returns true when the job may go on
// (the caller then runs the normal policy check, which now sees the model); on false it has already answered the
// gateway (command result and job error event).
func (n *Node) assignPull(cid string, body map[string]any) bool {
	jobID := str(body, "job_id")
	digest, name := str(body, "model_digest"), str(body, "model_name")
	fail := func(code, msg string) bool {
		n.postEvent(jobID, map[string]any{"type": "error", "error": map[string]any{"code": code, "message": msg}})
		n.result(cid, false, code, msg, nil)
		return false
	}
	allowed := n.Cfg.AllowedModels
	if len(allowed) == 0 {
		for _, m := range DefaultCatalog {
			allowed = append(allowed, m.Name)
		}
	}
	if !contains(allowed, name) {
		return fail("permission_denied", "model not allowed") // SECURITY: CWE-494
	}
	n.modelMu.Lock()
	defer n.modelMu.Unlock()
	pol, tags := n.policy([]string{digest})
	for _, t := range tags {
		if t.Digest == digest {
			return true // someone installed it while the command waited
		}
	}
	// The same checks a gateway load_model gets, so pull_on_assign cannot widen what the node already allows.
	ramPct, ramAvail := ramStatus(int64(n.HW.RAMGB * gb))
	u, t, _, live := n.liveGPUs()
	if v := Authorize(pol, PRequest{GatewayID: n.Cfg.GatewayID, Op: "LOAD_MODEL", ModelDigest: digest, Origin: str(body, "origin")},
		PState{Loaded: nil, GPUUtilPct: u, CPUUtilPct: cpuUtilPct(), TempC: t, RAMUtilPct: ramPct, MemFreeBytes: memFreeBytes(ramAvail, int64(n.HW.RAMGB*gb), live)}); v != "ok" {
		return fail("permission_denied", v)
	}
	verdict, after := n.pull(name, tags)
	if verdict == pullStopped {
		return fail("unavailable", "shutting down")
	}
	if verdict != "" {
		code, msg := PullResult(verdict)
		return fail(code, msg)
	}
	ok := false
	for _, tg := range after {
		if tg.Name == name && tg.Digest == digest {
			ok = true
		}
	}
	if !ok {
		// SECURITY: the registry gave different bytes than the gateway assigned: refuse and remove them (CWE-494).
		if n.Ol.Delete(name) != nil {
			fmt.Fprintln(os.Stderr, "could not delete a pulled model with the wrong digest")
		}
		return fail("invalid_argument", "digest mismatch")
	}
	if len(n.loaded()) >= min(n.Cfg.MaxLoadedModels, HardMaxModel) {
		return fail("resource_exhausted", "too_many_models")
	}
	if n.Ol.Load(name) != nil {
		return fail("internal", "command failed")
	}
	return true
}

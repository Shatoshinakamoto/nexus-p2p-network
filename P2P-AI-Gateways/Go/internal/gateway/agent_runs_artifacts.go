// agent_runs_artifacts.go keeps the files an agent run writes as artifacts of the run
// (MASTER-TODO section 4, "artifact tracking" of durable agent runs; design record
// docs/features/files-workspaces-agents-mcp-design.md decision D9; spec
// docs/GO_FILE_AGENT_HERMES_API.md section 9, GET /v1/agents/runs/{id}/artifacts and the
// artifact.created event; guide docs/features/agent-runs.md, section "Artifacts").
//
// How it works: when an approved write_file call of a run succeeds on the node, the gateway
// stores the bytes it sent in that call (it holds them, because it built the call) in the
// artifact registry (artifacts_api.go, registerArtifact), owned by the run's key, with the
// run id as the job id. A later write_file of the same path in the same run replaces the
// artifact, so a run keeps one artifact per path: the last content it wrote there. Moves
// and deletions do not change artifacts. The run record lists the artifact ids with their
// workspace paths; GET /v1/agents/runs/{id}/artifacts and GET /v1/jobs/{run id}/files list
// them, and the usual artifact routes download and export them.
//
// Inputs / trust boundaries: the content comes from the model (untrusted), the node's answer
// from an attached node (untrusted). Both are compared before anything is kept.
//
// SECURITY controls:
//   - Integrity: the artifact is kept only when the node's answer names the same path, the
//     same length and the same SHA-256 as the bytes the gateway sent, so the artifact is what
//     the workspace holds after the call (NIST SI-7, CWE-345).
//   - Untrusted content: the bytes pass the same type allow-list (including the whole-file
//     check of Office and OpenDocument files), size cap, owner quota and malware scan as an
//     upload (registerArtifact; CWE-434, CWE-770, NIST SI-3).
//   - Bounded resources: at most agentMaxArtifacts paths per run, a rewrite replaces rather
//     than adds, and the owner's storage quota applies (CWE-400, CWE-770).
//   - Object-level access: artifacts belong to the run's key; only that key lists them through
//     the run (admins see the count only), and downloads check the owner as for every file
//     (CWE-639, OWASP API1).
//   - Fail safe: a file that cannot be kept never fails the call or the run; the tool event
//     says why with a fixed code. Logs and events carry ids, sizes and digests, never paths
//     or content (NIST AU-3, CWE-532).
//
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"path"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/uploads"
)

// agentMaxArtifacts bounds the paths whose files one run keeps (a variable so tests can
// lower it). With agentMaxCallsPerRun at 64 it is reached only by a run that writes 64
// different files.
var agentMaxArtifacts = 64

// agentArtifactStored, when set (tests only), runs after a run's file was stored and before it
// is recorded on the run.
var agentArtifactStored func(runID string)

type agentArtifact = agent.Artifact

func writtenContent(args Map) ([]byte, bool) { return agent.WrittenContent(args) }

// artifactSkipCode maps a registerArtifact error to the fixed code shown in the tool event.
func artifactSkipCode(err error) string {
	switch {
	case errors.Is(err, uploads.ErrType):
		return "type_not_allowed"
	case errors.Is(err, uploads.ErrTooLarge):
		return "too_large"
	case errors.Is(err, uploads.ErrQuota):
		return "quota_exceeded"
	case errors.Is(err, uploads.ErrInvalid):
		return "invalid_name"
	}
	return "store_failed"
}

// keepRunArtifact stores the content of a successful write_file call of a run as an artifact
// of the run. It returns the artifact.created event payload, or nil and the fixed reason the
// file was not kept.
//
// Preconditions: the call was approved, ran on the node and its answer is not a tool error;
// args are the arguments sent to the node (after parseToolRequest), res the runner's answer.
//
// SECURITY: see the file header (integrity comparison, upload checks, per-run cap).
func (g *Gateway) keepRunArtifact(run *agentRun, step, call int, args, res Map) (Map, string) {
	data, decoded := writtenContent(args)
	wpath, _ := args["path"].(string)
	got, _ := res["structured"].(Map)
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	gotPath, _ := got["path"].(string)
	gotBytes, isNum := got["bytes"].(float64)
	gotSum, _ := got["sha256"].(string)
	// SECURITY: keep only what the node reports it wrote: same path, length and SHA-256 as
	// the bytes the gateway sent (NIST SI-7, CWE-345).
	if !decoded || wpath == "" || gotPath != wpath || !isNum || gotBytes != float64(len(data)) || gotSum != digest {
		log.Printf("agent runs: %s did not keep the file of call %d.%d: the node's answer does not match the call", run.ID, step, call)
		return nil, "content_mismatch"
	}
	exists, full := g.agents.artifactSlot(run.ID, wpath)
	if !exists && full {
		return nil, "artifact_limit"
	}
	peer, _ := res["peer_id"].(string)
	rec, err := g.registerArtifact(ArtifactInfo{Owner: run.KeyID, JobID: run.ID, PeerID: peer, ModelID: run.Model,
		Filename: path.Base(wpath)}, bytes.NewReader(data))
	if err != nil {
		code := artifactSkipCode(err)
		log.Printf("agent runs: %s did not keep the file of call %d.%d: %s", run.ID, step, call, code)
		return nil, code
	}
	if agentArtifactStored != nil {
		agentArtifactStored(run.ID)
	}
	a := agentArtifact{ID: rec.ID, Path: wpath, Step: step, Call: call, Bytes: rec.Size, SHA256: digest,
		CreatedAt: rec.CreatedAtUnix}
	replaced, kept := g.agents.addArtifact(run.ID, a)
	if !kept {
		// The run is gone or reached the cap meanwhile: the record would reference nothing.
		_ = g.AttachmentStore.Delete(run.KeyID, rec.ID)
		return nil, "artifact_limit"
	}
	if replaced != "" {
		// SECURITY: one artifact per path and run, so rewrites do not use up the quota (CWE-770).
		_ = g.AttachmentStore.Delete(run.KeyID, replaced)
	}
	log.Printf("agent runs: %s kept artifact %s of call %d.%d (%d bytes)", run.ID, rec.ID, step, call, rec.Size)
	return Map{"step": step, "call": call, "artifact_id": rec.ID, "bytes": rec.Size, "sha256": digest,
		"replaced": replaced != ""}, ""
}

// artifactSlot reports whether run id already keeps a file for wpath, and whether it keeps
// the most files allowed.
func (s *agentStore) artifactSlot(id, wpath string) (exists, full bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	if r == nil {
		return false, true
	}
	for _, a := range r.Artifacts {
		if a.Path == wpath {
			return true, false
		}
	}
	return false, len(r.Artifacts) >= agentMaxArtifacts
}

// addArtifact records a kept file on run id (replacing the entry of the same path) and saves
// the record. It returns the id of the artifact it replaced, if any, and false when the run
// no longer exists or already keeps the most files allowed.
//
// The slice is rebuilt, never changed in place, so copies handed out by get and list stay
// consistent without holding the lock (CWE-362).
func (s *agentStore) addArtifact(id string, a agentArtifact) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	if r == nil {
		return "", false
	}
	replaced := ""
	next := make([]agentArtifact, 0, len(r.Artifacts)+1)
	for _, x := range r.Artifacts {
		if x.Path == a.Path {
			replaced = x.ID
			continue
		}
		next = append(next, x)
	}
	if replaced == "" && len(r.Artifacts) >= agentMaxArtifacts {
		return "", false
	}
	r.Artifacts = append(next, a)
	if err := s.saveLocked(r); err != nil {
		log.Printf("agent runs: saving %s failed", id)
	}
	s.notifyLocked()
	return replaced, true
}

// agentRunArtifacts serves GET /v1/agents/runs/{id}/artifacts: the run's kept files that
// still exist, in the order they were kept, each as an artifact with its workspace path.
//
// SECURITY: the run's own key only, because the artifacts are its files (admins may see a
// run, not read its files); the records come from the store under that key (CWE-639).
func (g *Gateway) agentRunArtifacts(w http.ResponseWriter, k *APIKey, run *agentRun) *apiErr {
	if k.ID != run.KeyID {
		return newErr(403, "only the key that started the run can list its files", "forbidden")
	}
	data := []Map{}
	if g.AttachmentStore != nil {
		byID := map[string]Map{}
		for _, rec := range g.AttachmentStore.ListArtifacts(k.ID, run.ID) {
			m := artifactResponse(&rec)
			m["run_id"] = run.ID
			byID[rec.ID] = m
		}
		// The run record gives the order and the paths; a file deleted or expired since is
		// left out.
		for _, a := range run.Artifacts {
			if m := byID[a.ID]; m != nil {
				m["path"], m["step"], m["call"] = a.Path, a.Step, a.Call
				data = append(data, m)
			}
		}
	}
	return ok(w, Map{"object": "list", "run_id": run.ID, "data": data})
}

// job_artifacts.go is slice D of the artifact registry (docs/features/job-artifacts.md): one
// helper that any job type calls to register ALL of its outputs as artifacts and get back the
// fragment to embed in the job record.
//
// Inputs: a job's outputs (name + bytes), produced by gateway code from a node's verified
// result, never taken from request bodies. Output: a JobOutputs value (artifacts kept, outputs
// skipped with a fixed code) that the job record embeds, plus the registered records, which
// GET /v1/jobs/{id}/files and GET /v1/artifacts/{id} then serve under the owner's ACL.
//
// SECURITY controls:
//   - Every output goes through registerArtifact: type allow-list, per-file size cap,
//     owner quota, SHA-256 while writing, quarantine and scan (CWE-434, CWE-770, NIST SI-3).
//   - Names that are not already a plain file name (separators, "..", drive prefixes, NUL,
//     control characters) are SKIPPED with "invalid_name" instead of being silently trimmed
//     to a base name, so a hostile name cannot alias another output (CWE-22, CWE-73).
//   - Count and total-byte caps per job bound disk and CPU (CWE-400, CWE-770).
//   - Project ACL: when a project id is given, the owner key must be at least editor of it,
//     else nothing is stored and the caller gets a not-found style error (OWASP API1,
//     CWE-639, NIST AC-3). Artifacts are always owned by the job's owner key, so another
//     tenant can never list or download them.
//   - Skip reasons are fixed codes; no paths or internals reach the job record (CWE-209).
//
// Dependencies: Go standard library only.
package gateway

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"unicode"
)

// Job output limits (CWE-770).
const (
	jobOutputMaxCount = 64        // outputs registered per job
	jobOutputMaxTotal = 256 << 20 // total bytes registered per job
)

// JobOutput is one named output of a job.
type JobOutput struct {
	Name string
	Data []byte
}

// JobOutputs is the job-record fragment: what was kept and what was not.
type JobOutputs struct {
	Artifacts []Map // id, filename, bytes, sha256, download_url
	Skipped   []Map // name (as given, truncated), code
}

// Map renders the fragment for a job record ("artifacts" and "artifacts_skipped").
func (o JobOutputs) Map() Map {
	return Map{"artifacts": o.Artifacts, "artifacts_skipped": o.Skipped}
}

var errJobProjectDenied = errors.New("project not found")

// plainOutputName reports whether name is a single plain file name as given.
func plainOutputName(name string) bool {
	if name == "" || len(name) > maxAttachmentFilenameBytes || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\:`) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func clipName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// registerJobOutputs registers outs as artifacts of jobID owned by owner.
//
// Parameters: owner is the job's API key id (caller verified); jobID matches jobIDParamRe;
// projectID is "" or the project the job ran in; peerID and modelID are provenance from the
// gateway's own job state.
// Returns an error only when the whole call is refused (bad job id, project ACL, store
// unavailable); per-output refusals are reported in JobOutputs.Skipped.
// SECURITY: see the file header.
func (g *Gateway) registerJobOutputs(owner, jobID, projectID, peerID, modelID string, outs []JobOutput) (JobOutputs, error) {
	var res JobOutputs
	if !jobIDParamRe.MatchString(jobID) {
		return res, fmt.Errorf("invalid job id")
	}
	if projectID != "" {
		if g.projects == nil {
			return res, errJobProjectDenied
		}
		_, role, err := g.projects.Get(owner, projectID)
		if err != nil || !roleAtLeast(role, roleEditor) {
			return res, errJobProjectDenied
		}
	}
	var total int64
	for _, o := range outs {
		name := clipName(o.Name)
		switch {
		case len(res.Artifacts) >= jobOutputMaxCount:
			res.Skipped = append(res.Skipped, Map{"name": name, "code": "artifact_limit"})
			continue
		case !plainOutputName(o.Name):
			res.Skipped = append(res.Skipped, Map{"name": name, "code": "invalid_name"})
			continue
		case total+int64(len(o.Data)) > jobOutputMaxTotal:
			res.Skipped = append(res.Skipped, Map{"name": name, "code": "too_large"})
			continue
		}
		rec, err := g.registerArtifact(ArtifactInfo{Owner: owner, JobID: jobID, PeerID: peerID, ModelID: modelID,
			Filename: o.Name}, bytes.NewReader(o.Data))
		if err != nil {
			code := artifactSkipCode(err)
			log.Printf("job artifacts: %s skipped an output: %s", jobID, code)
			res.Skipped = append(res.Skipped, Map{"name": name, "code": code})
			continue
		}
		total += rec.Size
		res.Artifacts = append(res.Artifacts, Map{"id": rec.ID, "filename": rec.Filename, "bytes": rec.Size,
			"sha256": rec.SHA256, "download_url": "/v1/artifacts/" + rec.ID + "/download"})
	}
	return res, nil
}

// runOutputsFromZip turns the members of a sandbox run's verified archive (runZipListing has already
// checked names, sizes and digests) into job outputs, so each collected file becomes its own artifact.
//
// A member path "out/a.txt" becomes the single plain name "out__a.txt". If two members would get the same
// flattened name (for example "a/b" and "a__b"), the later one gets a "collision/" name, which
// registerJobOutputs then skips as invalid_name, so one output can never overwrite or alias another
// (CWE-73). Members are read with a limit of their listed size plus one byte (CWE-409).
func runOutputsFromZip(zipBytes []byte) []JobOutput {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var outs []JobOutput
	for _, zf := range zr.File {
		if !zf.Mode().IsRegular() || zf.UncompressedSize64 > uint64(runMaxUnzipBytes) {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, int64(zf.UncompressedSize64)+1))
		_ = rc.Close()
		if err != nil || uint64(len(data)) != zf.UncompressedSize64 {
			continue
		}
		name := strings.ReplaceAll(zf.Name, "/", "__")
		if seen[name] {
			name = "collision/" + zf.Name // contains a separator, so never plain: skipped as invalid_name
		}
		seen[name] = true
		outs = append(outs, JobOutput{Name: name, Data: data})
	}
	return outs
}

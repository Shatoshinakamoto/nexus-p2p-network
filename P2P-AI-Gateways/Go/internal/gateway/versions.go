// versions.go keeps a bounded history of a project's workspace versions and serves it
// (design record docs/restructure/desktop-visibility-and-redesign.md gap G5; PRC-B-36b).
//
// Routes (user API key; a project the key cannot access answers 404, as for all project routes):
//
//	GET /v1/projects/{id}/workspace/versions[?limit=N]   newest first, each version with key id, time, source
//	                                                     and counts of added, changed and deleted files (viewer)
//	GET /v1/projects/{id}/workspace/versions/{n}         one version with its changed paths (viewer)
//
// Inputs and trust boundaries: the key id, source label and file manifests come from the gateway's own
// commit paths, never from a request body; the only client input here is the project id, a version number
// and a limit, all parsed as bounded integers or fixed patterns.
//
// SECURITY: read-only; viewer role needed (NIST AC-3, ASVS V4.1); history size is capped, per project and per
// version, so a long-lived project cannot grow its record without bound (CWE-770); paths shown are the manifest
// paths a viewer can already list; no file content, file ids or hashes are exposed (CWE-200). Metadata is part of
// the project's JSON file, so it is covered by the existing store protections.
//
// Limits: only versions made after this feature shipped are listed; older versions answer 404. A
// version-to-version diff is not built: per-version path lists (up to maxVersionPaths) give the changes of
// each step, and file content diffs stay with the snapshot and checkpoint routes.
//
// Dependencies: Go standard library only.
package gateway

import (
	"net/http"
	"sort"
	"strconv"
)

const (
	maxVersionHistory = 500 // versions kept per project (oldest dropped first)
	maxVersionPaths   = 200 // changed paths kept per version
	defaultVersionLim = 50
)

// Version sources: a fixed set so the history never carries free text from a client.
const (
	VersionSourceEditor   = "editor"     // POST workspace/commit
	VersionSourceRestore  = "restore"    // POST restore
	VersionSourceDraft    = "draft_main" // a draft merged into main
	VersionSourceNodeSync = "node_sync"  // changes brought back from a node's copy
)

// VersionChange is one path changed by a version.
type VersionChange struct {
	Path string `json:"path"`
	Op   string `json:"op"` // added | changed | deleted
}

// VersionMeta is one entry of a project's version history.
type VersionMeta struct {
	Version   int64           `json:"version"`
	At        int64           `json:"at"`
	KeyID     string          `json:"key_id"`
	Source    string          `json:"source"`
	Added     int             `json:"added"`
	Changed   int             `json:"changed"`
	Deleted   int             `json:"deleted"`
	Paths     []VersionChange `json:"paths,omitempty"`
	Truncated bool            `json:"paths_truncated,omitempty"`
}

// diffManifests compares two manifests by path and content hash and returns the sorted changes.
func diffManifests(before, after map[string]*WorkspaceEntry) []VersionChange {
	var out []VersionChange
	for p, a := range after {
		b, had := before[p]
		switch {
		case !had:
			out = append(out, VersionChange{p, "added"})
		case b.SHA256 != a.SHA256:
			out = append(out, VersionChange{p, "changed"})
		}
	}
	for p := range before {
		if _, has := after[p]; !has {
			out = append(out, VersionChange{p, "deleted"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// recordVersion appends the history entry for p.Version, which the caller has just set, to p.Versions.
// Call it inside the store's Update function, after p.Version++, with the manifest as it was before.
// Security: bounded in count and in paths per entry (CWE-770); source is one of the constants above.
func (p *Project) recordVersion(source, keyID string, before map[string]*WorkspaceEntry, now int64) {
	ch := diffManifests(before, p.Files)
	m := VersionMeta{Version: p.Version, At: now, KeyID: keyID, Source: source}
	for _, c := range ch {
		switch c.Op {
		case "added":
			m.Added++
		case "changed":
			m.Changed++
		default:
			m.Deleted++
		}
	}
	if len(ch) > maxVersionPaths {
		ch, m.Truncated = ch[:maxVersionPaths], true
	}
	m.Paths = ch
	p.Versions = append(p.Versions, m)
	if len(p.Versions) > maxVersionHistory {
		p.Versions = append([]VersionMeta(nil), p.Versions[len(p.Versions)-maxVersionHistory:]...)
	}
}

// versionSummary is the list form: counts only, no paths.
func versionSummary(v VersionMeta) Map {
	return Map{"object": "workspace_version", "version": v.Version, "at": v.At, "key_id": v.KeyID, "source": v.Source,
		"added": v.Added, "changed": v.Changed, "deleted": v.Deleted}
}

// listWorkspaceVersions answers GET workspace/versions and workspace/versions/{n}. rest is "" or "/{n}".
// Preconditions: the caller holds a user key; the viewer role is checked by the store's Get.
func (g *Gateway) listWorkspaceVersions(w http.ResponseWriter, r *http.Request, k *APIKey, id, rest string) *apiErr {
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	if rest != "" {
		// SECURITY: digits only, at most 15, so the parse cannot overflow (CWE-190).
		n, perr := strconv.ParseInt(rest[1:], 10, 64)
		if perr != nil || len(rest) < 2 || len(rest) > 16 || n < 1 {
			return newErr(404, "not found", "not_found")
		}
		for _, v := range pr.Versions {
			if v.Version == n {
				m := versionSummary(v)
				paths := make([]Map, 0, len(v.Paths))
				for _, c := range v.Paths {
					paths = append(paths, Map{"path": c.Path, "op": c.Op})
				}
				m["paths"], m["paths_truncated"] = paths, v.Truncated
				return ok(w, m)
			}
		}
		return newErr(404, "not found", "not_found")
	}
	limit := defaultVersionLim
	if s := r.URL.Query().Get("limit"); s != "" {
		l, perr := strconv.Atoi(s)
		if perr != nil || l < 1 || l > maxVersionHistory {
			return newErr(400, "limit must be a number from 1 to 500", "invalid_request")
		}
		limit = l
	}
	data := make([]Map, 0, limit)
	for i := len(pr.Versions) - 1; i >= 0 && len(data) < limit; i-- {
		data = append(data, versionSummary(pr.Versions[i]))
	}
	return ok(w, Map{"object": "list", "project_id": pr.ID, "current_version": pr.Version, "data": data})
}

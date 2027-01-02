// flow_guard.go -- the owner's confirmation for changes to the files that steer runs (ADR-035, design 6.4;
// docs/features/project-drafts.md).
//
// Purpose: a project's flow and instruction files (P2P-AI.md, AGENTS.md, .p2p-ai/** and the text file a flow names
// under "instructions") decide what later runs do and are told, and .p2p/checks.json names the commands that an
// approval window runs without a person (approval_window.go). Four paths write a project's main version: a direct
// commit, a snapshot restore, the changes brought back from a node's copy (also through git_commit) and the promote
// of a draft. All four call checkFlowChange with the manifests before and after, so none of them can skip the rule.
// One exception: the owner's first commit into an empty project needs no confirmation (projects_api.go).
//
// Inputs / trust boundaries: the manifests come from the store; the caller's role is read from the live project
// under the store lock; "confirm" is the caller's own statement in the request and only counts for the owner.
//
// SECURITY controls: only the project owner, and only on purpose, may change those files (CWE-862, CWE-269, CWE-15,
// NIST AC-3, AC-6, CM-5). The check runs inside the store's Update, so role and files cannot change between check
// and use (CWE-367). A flow file that cannot be read stops the change (fail closed, CWE-636).
//
// Dependencies: Go standard library and internal/flow.
package gateway

import (
	"errors"
	"os"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

var (
	errFlowNeedsOwner   = errors.New("flow change needs the project owner")
	errFlowNeedsConfirm = errors.New("flow change needs confirmation")
)

// Reason codes of a refused flow change, in API errors and in a collection's state.
const (
	codeFlowNeedsOwner   = "flow_change_needs_owner"
	codeFlowNeedsConfirm = "flow_change_needs_confirmation"
)

// flowChangeErr maps the two refusals to client errors; nil for any other error.
func flowChangeErr(err error) *apiErr {
	switch {
	case errors.Is(err, errFlowNeedsOwner):
		return newErr(403, "this changes the project's flow, instruction or check files; only the project owner can do that", codeFlowNeedsOwner)
	case errors.Is(err, errFlowNeedsConfirm):
		return newErr(409, "this changes the project's flow, instruction or check files; send it again with confirm_flow_change: true", codeFlowNeedsConfirm)
	}
	return nil
}

// checkFlowChange decides whether key keyID may replace main's files of p by after. It reports whether a file that
// steers runs changes, and errFlowNeedsOwner or errFlowNeedsConfirm when the change must be refused.
// Call it inside ProjectStore.Update, before p.Files is replaced.
func (g *Gateway) checkFlowChange(p *Project, keyID string, confirm bool, after map[string]*WorkspaceEntry) (bool, error) {
	changed := flowFilesDiffer(after, p.Files)
	if !changed {
		var err error
		if changed, err = g.flowInstructionsDiffer(p, after); err != nil {
			return false, err
		}
	}
	switch {
	case !changed:
		return false, nil
	case p.role(keyID) != roleOwner:
		return true, errFlowNeedsOwner
	case !confirm:
		return true, errFlowNeedsConfirm
	}
	return true, nil
}

// flowInstructionsDiffer reports whether after changes a text file that one of p's flows names under "instructions"
// (YAML and JSON forms); such a file may have any name, so the fixed list of isFlowControlPath does not cover it.
//
// The flow files themselves are the same in both manifests here (checkFlowChange looked at them first). A flow file
// that does not parse is skipped: no run can load it either (loadProjectFlow refuses it).
func (g *Gateway) flowInstructionsDiffer(p *Project, after map[string]*WorkspaceEntry) (bool, error) {
	// Changed .md and .txt files, by lower-case path: only those can be instructions (flow schema). Most commits
	// touch none, and then no flow file has to be read.
	changed := map[string]bool{}
	for _, c := range diffManifests(p.Files, after) {
		if l := strings.ToLower(c.Path); strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".txt") {
			changed[l] = true
		}
	}
	if len(changed) == 0 {
		return false, nil
	}
	for path := range p.Files {
		if !isFlowPath(path) || strings.HasSuffix(path, ".md") {
			continue // the Markdown forms hold their notes themselves and cannot name a file
		}
		data, err := g.readProjectText(p, path, flow.MaxFileBytes)
		if err != nil {
			if _, isFlow := flow.AsError(err); isFlow {
				continue // too large: refused by loadProjectFlow as well
			}
			if errors.Is(err, os.ErrNotExist) {
				continue // its record is gone, so no run can read it either
			}
			return false, err // SECURITY: unknown, so refuse the change (CWE-636)
		}
		format, fe := flow.FormatForPath(path, data)
		if fe != nil {
			continue
		}
		parsed, err := flow.Parse(format, data)
		if err != nil {
			continue
		}
		if in := parsed.Flow.Instructions; in != "" && changed[strings.ToLower(in)] {
			return true, nil
		}
	}
	return false, nil
}

// confirmFlowChange reads the optional confirm_flow_change field of a request body.
//
// SECURITY: only the JSON value true confirms; any other type is refused rather than guessed (CWE-20).
func confirmFlowChange(b Map) (bool, *apiErr) {
	v, has := b["confirm_flow_change"]
	if !has || v == nil {
		return false, nil
	}
	c, isBool := v.(bool)
	if !isBool {
		return false, newErr(400, "confirm_flow_change must be true or false", "invalid_request")
	}
	return c, nil
}

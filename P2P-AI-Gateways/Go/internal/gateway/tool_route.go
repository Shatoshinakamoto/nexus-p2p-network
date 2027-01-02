package gateway

// tool_route.go -- where the tools of an agent run may run, chosen by the person who started it, before the run and
// while it works (docs/features/tool-places.md; roadmap TRC-1..3).
//
// A tool runs in one of five places:
//
//	provider  a provider's machine: the workspace tools, commands, compose tests and the web runner of a node
//	mine      the caller's own computer, through a tool share the caller opened (tool_share.go)
//	member    another project member's computer, through a share that member opened
//	gateway   the gateway itself: its task board, project memory and the like
//	service   a remote service behind a connector (connector_tools.go)
//
// "tools_run_on" of a run lists the places that may be used; without it every place may, as before. A tool of
// another place is not shown to the model, and a call of it is refused here whatever the model says. The owner of the
// run changes the list with POST /v1/agents/runs/{id}/places {"tools_run_on": [...]}; it counts from the next call.
//
// Inputs / trust boundaries: the list comes from the run's key; the model's calls are untrusted.
//
// SECURITY controls:
//   - The gateway decides, not the model and not the screen (NIST AC-3, OWASP LLM06). The place of a tool follows from
//     its kind and the share's owner, never from anything the node or the model says.
//   - Checked at every call and again after an approval, on the stored list, so a change counts at once (CWE-367).
//   - A helper run can use a place only when the run that started it can too (NIST AC-6).
//   - Only the key that started the run may change it (CWE-639). A list that is not understood is refused (CWE-20).
//   - Every call's events name the place, so what a person sees is what was enforced (NIST AU-3).
//
// Dependencies: Go standard library only.

import (
	"net/http"
	"slices"
	"strings"
)

const (
	placeProvider    = "provider"
	placeMine        = "mine"
	placeOtherMember = "member"
	placeGateway     = "gateway"
	placeService     = "service"
)

// toolPlaces are the known places in the order they are shown.
var toolPlaces = []string{placeProvider, placeMine, placeOtherMember, placeGateway, placeService}

// toolPlace returns where t runs.
// SECURITY: a kind this function does not know counts as a provider's machine, the place people most often switch
// off on purpose, so a new kind never slips past a choice (fail closed, CWE-636).
func toolPlace(t workspaceTool) string {
	switch t.Kind {
	case toolKindPeer:
		if t.PeerOwn {
			return placeMine
		}
		return placeOtherMember
	case toolKindConnector:
		return placeService
	case toolKindSpawn:
		return placeGateway
	case toolKindGateway:
		if len(gatewayToolNeeds[t.Name]) > 0 || t.Toolkit == spaceToolkit {
			return placeProvider // it works on a node: the project's copy, or a workspace (space_tools.go)
		}
		return placeGateway
	}
	return placeProvider
}

// parseToolPlaces reads a tools_run_on value: nil when absent, else a sorted list without repeats. An empty list means
// that no tool may run.
func parseToolPlaces(v any) ([]string, *apiErr) {
	if v == nil {
		return nil, nil
	}
	l, isList := v.([]any)
	out := []string{}
	for _, x := range l {
		p, _ := x.(string)
		if !slices.Contains(toolPlaces, p) || slices.Contains(out, p) {
			isList = false
			break
		}
		out = append(out, p)
	}
	if !isList {
		return nil, newErr(400, "tools_run_on must be a list of different places: "+strings.Join(toolPlaces, ", "), "invalid_request")
	}
	slices.SortFunc(out, func(a, b string) int { return slices.Index(toolPlaces, a) - slices.Index(toolPlaces, b) })
	return out, nil
}

// placeOn reports whether tools of place may run in run id now: its own list and those of the runs above it allow it.
func (s *agentStore) placeOn(id, place string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for depth := 0; depth < 8; depth++ { // SECURITY: bounded, should a record ever name itself as its parent (CWE-835)
		r := s.runs[id]
		if r == nil {
			return depth > 0 // a parent that is gone set no limit of its own any more; the run itself must exist
		}
		if r.RunOn != nil && !slices.Contains(*r.RunOn, place) {
			return false
		}
		if r.Parent == nil || r.Parent.Kind != "run" {
			return true
		}
		id = r.Parent.ID
	}
	return false
}

// has reports whether run id is still known.
func (s *agentStore) has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runs[id] != nil
}

// toolPlaceOff is the fixed answer for a call of a tool whose place is switched off.
const toolPlaceOff = "the user switched off tools that run in this place; continue without them"

// toolsOn returns the tools of l whose place is on for run id.
func (g *Gateway) toolsOn(id string, l []workspaceTool) []workspaceTool {
	out := make([]workspaceTool, 0, len(l))
	for _, t := range l {
		if g.agents.placeOn(id, toolPlace(t)) {
			out = append(out, t)
		}
	}
	return out
}

// setRunPlaces serves POST /v1/agents/runs/{id}/places.
func (g *Gateway) setRunPlaces(w http.ResponseWriter, r *http.Request, k *APIKey, run *agentRun) *apiErr {
	// SECURITY: an admin may see a run, but where its tools run is its owner's choice (CWE-639).
	if k.ID != run.KeyID {
		return newErr(403, "only the key that started the run can choose where its tools run", "forbidden")
	}
	b, e := g.readBodyLimit(w, r, 4<<10)
	if e != nil {
		return e
	}
	v, has := b["tools_run_on"]
	if !has || len(b) != 1 {
		return newErr(400, `the body must be {"tools_run_on": [...]}`, "invalid_request")
	}
	places, e := parseToolPlaces(v)
	if e != nil {
		return e
	}
	if places == nil {
		places = append([]string{}, toolPlaces...) // null = everywhere
	}
	if run.terminal() {
		return newErr(409, "the run has already finished", "run_finished")
	}
	g.agents.emit(run.ID, "run.tools_run_on", "", Map{"tools_run_on": places}, func(r *agentRun) { r.RunOn = &places })
	cur, err := g.agents.get(k, run.ID)
	if err != nil {
		return newErr(404, "no such agent run", "not_found")
	}
	return ok(w, cur.view(false))
}

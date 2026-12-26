package gateway

// tool_route_test.go -- tests of the choice where a run's tools may run (tool_route.go): the right place for every
// kind, refusal of a call the model makes anyway, a change while the run works, a change while an approval is open,
// helpers, and who may change it (CWE-639, OWASP LLM06).

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestToolPlaceOfEveryKind(t *testing.T) {
	for name, c := range map[string]struct {
		tool workspaceTool
		want string
	}{
		"workspace": {workspaceTools["read_file"], placeProvider}, "sandbox": {workspaceTools["run_command"], placeProvider},
		"compose": {composeUpTestTool, placeProvider}, "web": {webFetchTool, placeProvider}, "spawn": {spawnTool, placeGateway},
		"own share": {workspaceTool{Kind: toolKindPeer, PeerOwn: true}, placeMine}, "other share": {workspaceTool{Kind: toolKindPeer}, placeOtherMember},
		"connector": {workspaceTool{Kind: toolKindConnector}, placeService}, "gateway": {workspaceTool{Name: "x", Kind: toolKindGateway}, placeGateway},
		// SECURITY: a kind nobody thought of is treated as code on a provider's machine (fail closed).
		"unknown": {workspaceTool{Kind: "new"}, placeProvider},
	} {
		if got := toolPlace(c.tool); got != c.want {
			t.Errorf("%s runs on %s, want %s", name, got, c.want)
		}
	}
	for n := range gatewayToolNeeds {
		if toolPlace(workspaceTools[n]) != placeProvider {
			t.Errorf("%s works on the project's copy but is not a provider's tool", n)
		}
	}
	for name, v := range map[string]any{"text": "mine", "unknown": []any{"here"}, "twice": []any{"mine", "mine"}, "number": []any{1.0}} {
		if _, e := parseToolPlaces(v); e == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if l, e := parseToolPlaces([]any{"mine", "provider"}); e != nil || !slices.Equal(l, []string{"provider", "mine"}) {
		t.Errorf("list: %v %v", l, e)
	}
	if l, e := parseToolPlaces([]any{}); e != nil || l == nil || len(l) != 0 {
		t.Errorf("an empty list must stay an empty list: %v", l)
	}
}

// offeredTools are the names of the tools the model was given in one step.
func offeredTools(b Map) []string {
	var out []string
	l, _ := b["tools"].([]any)
	for _, x := range l {
		out = append(out, x.(map[string]any)["function"].(map[string]any)["name"].(string))
	}
	return out
}

func TestRunToolsOnlyOnChosenPlaces(t *testing.T) {
	ae, fn, owner, viewer, pid := shareEnv(t)
	b := shareBody(pid, Map{"server": "notes", "tool": "find"})
	b["runs_in"] = "container"
	share := mustStatus(t, ae.call("POST", "/v1/tool-shares", owner, b), 201, "share").json["id"].(string)
	b["runs_in"], b["name"] = "somewhere", "bob"
	mustStatus(t, ae.call("POST", "/v1/tool-shares", owner, b), 400, "runs_in")
	fc := startConnector(t, ae, owner, share, func(map[string]any) Map { return Map{"result": "3 notes"} })
	const own = "peer_ann__notes__find"

	var first, second, last []string
	var refused, answered map[string]any
	runID := make(chan string, 1)
	newScript(fn,
		func(b Map) []Map {
			first = offeredTools(b)
			return callTools(toolCallOf("read_file", Map{"path": "a.txt"}))(b) // it was not offered; the model asks anyway
		},
		func(b Map) []Map {
			refused = toolMessage(t, b)
			second = offeredTools(b)
			return callTools(toolCallOf(own, Map{"q": "x"}))(b)
		},
		func(b Map) []Map {
			answered = toolMessage(t, b)
			id := <-runID
			// The owner switches everything off while the run works: the next call is refused.
			if r := ae.call("POST", "/v1/agents/runs/"+id+"/places", owner, Map{"tools_run_on": []any{}}); r.status != 200 {
				t.Errorf("places: %d %s", r.status, r.text)
			}
			return callTools(toolCallOf(own, Map{"q": "y"}))(b)
		},
		func(b Map) []Map { last = offeredTools(b); return answer("done") },
	)
	rb := runBody(pid, "read_file")
	rb["tool_shares"], rb["tools_run_on"] = []any{share}, []any{"mine"}
	id := startRun(t, ae, owner, rb)
	runID <- id
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || len(run["tools_run_on"].([]any)) != 0 {
		t.Fatalf("run: %v", run)
	}
	if !slices.Equal(first, []string{own}) || !slices.Equal(second, []string{own}) || len(last) != 0 {
		t.Fatalf("offered: %v, then %v, then %v", first, second, last)
	}
	if !strings.Contains(asText(refused), "tool_place_off") || !strings.Contains(asText(answered), "3 notes") {
		t.Fatalf("answers: %v / %v", refused, answered)
	}
	if n := len(fc.calls()); n != 1 {
		t.Fatalf("the caller's computer got %d calls, want 1", n)
	}
	// What a person sees names the place of every tool and call.
	tv := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/tools", owner, nil), 200, "tools").json
	places := map[string]any{}
	for _, x := range tv["policy"].([]any) {
		p := x.(map[string]any)
		places[p["name"].(string)] = p["runs_on"]
		if p["name"] == own && p["runs_in"] != "container" {
			t.Errorf("policy: %v", p)
		}
	}
	calls := tv["calls"].([]any)
	if places["read_file"] != placeProvider || places[own] != placeMine || len(calls) != 3 ||
		calls[0].(map[string]any)["runs_on"] != placeProvider || calls[0].(map[string]any)["code"] != "tool_place_off" ||
		calls[1].(map[string]any)["runs_on"] != placeMine || calls[2].(map[string]any)["code"] != "tool_place_off" {
		t.Fatalf("tools view: %v", tv)
	}
	mustStatus(t, ae.call("POST", "/v1/agents/runs/"+id+"/places", owner, Map{"tools_run_on": []any{"mine"}}), 409, "a finished run")

	// The same share is another member's computer for the viewer.
	newScript(fn, func(b Map) []Map { first = offeredTools(b); return answer("done") })
	rb = runBody(pid, "read_file")
	rb["tool_shares"], rb["tools_run_on"] = []any{share}, []any{"mine", "provider"}
	id = startRun(t, ae, viewer, rb)
	waitRun(t, ae, viewer, id)
	if !slices.Equal(first, []string{"read_file"}) {
		t.Fatalf("the viewer's run was offered %v", first)
	}
	rb["tools_run_on"] = []any{"moon"}
	mustStatus(t, ae.call("POST", "/v1/agents/runs", viewer, rb), 400, "unknown place")
}

func TestPlaceSwitchedOffWhileApprovalIsOpen(t *testing.T) {
	ae, fn, owner, viewer, pid := shareEnv(t)
	var after map[string]any
	newScript(fn, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "x"})),
		func(b Map) []Map { after = toolMessage(t, b); return answer("done") })
	id := startRun(t, ae, owner, runBody(pid, "write_file"))
	a := pendingOf(t, ae, owner, id)
	if r := ae.call("POST", "/v1/agents/runs/"+id+"/places", viewer, Map{"tools_run_on": []any{"mine"}}); r.status != 404 {
		t.Fatalf("another key changed the places: %d", r.status)
	}
	mustStatus(t, ae.call("POST", "/v1/agents/runs/"+id+"/places", adminKey, Map{"tools_run_on": []any{"mine"}}), 403, "admin")
	mustStatus(t, ae.call("POST", "/v1/agents/runs/"+id+"/places", owner, Map{"tools_run_on": []any{"mine"}, "x": 1}), 400, "extra field")
	mustStatus(t, ae.call("POST", "/v1/agents/runs/"+id+"/places", owner, Map{"tools_run_on": []any{"mine"}}), 200, "places")
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	waitRun(t, ae, owner, id)
	if !strings.Contains(asText(after), "tool_place_off") {
		t.Fatalf("the approved call ran on a place that was switched off: %v", after)
	}
}

func TestHelperKeepsTheLimitsOfItsRun(t *testing.T) {
	mine, all := []string{placeMine}, slices.Clone(toolPlaces)
	s := &agentStore{runs: map[string]*agentRun{
		"top":  {ID: "top", RunOn: &mine},
		"help": {ID: "help", RunOn: &all, Parent: &agentParent{Kind: "run", ID: "top"}},
		"loop": {ID: "loop", Parent: &agentParent{Kind: "run", ID: "loop"}},
		"m":    {ID: "m", Parent: &agentParent{Kind: "mission", ID: "x"}},
	}}
	for id, want := range map[string]bool{"top": false, "help": false, "loop": false, "gone": false, "m": true} {
		if got := s.placeOn(id, placeProvider); got != want {
			t.Errorf("%s: %v", id, got)
		}
	}
	if !s.placeOn("help", placeMine) {
		t.Error("the helper lost the place both runs allow")
	}
}

// asText is a JSON value as text.
func asText(v any) string { b, _ := json.Marshal(v); return string(b) }

package gateway

// licence_flow_bridge_test.go -- tests for the flow "licence" block -> Requirement/Accepted bridge
// (page 12 / ADR-047, C6): resolveProjectLicence, stepLicence and licenceFromFlowSettings.
//
// Security focus: a block that names no "accepted" list still enforces the required flags, the
// use restrictions and the unknown policy (an empty accepted set is "no accepted-set filter", not
// "deny every model"); allow-this-request is the only value that sets AllowUnknown; a block
// that names no owner ceiling is still checked against the narrow-only merge; a project with no
// flow file routes unfiltered (legacy behaviour). CWE-863, NIST AC-3, AC-6.

import (
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

// flowLicencePolicy builds the minimal gateway Config the bridge's flowPolicy needs so a bare
// project resolves without error. applyPolicy refuses a flow whose targets, sync method or
// Windows backends are not allowed by the policy, so the test must supply the same defaults the
// real config loader uses (config.go:1056-1070).
func flowLicencePolicy() *Config {
	return &Config{
		FlowCopyKinds:       []string{"universal", "linux", "windows", "macos", "wsl"},
		FlowSyncMethods:     []string{"drafts"},
		FlowWindowsBackends: []string{"vm"},
	}
}

func TestLicenceFromFlowSettingsEmptyBlockNoOp(t *testing.T) {
	f := &flow.Flow{Licence: &flow.LicenceSettings{}}
	req, acc, has := licenceFromFlowSettings(f)
	if has {
		t.Fatalf("an empty licence block must be a no-op, got req=%v acc=%+v", req, acc)
	}
	// nil flow is also a no-op.
	_, _, has = licenceFromFlowSettings(nil)
	if has {
		t.Fatal("nil flow must be a no-op")
	}
}

func TestLicenceFromFlowSettingsFlagsOnly(t *testing.T) {
	// required + deny_use, no accepted list: the bridge must keep the requirement and the use
	// restrictions, leave the accepted set empty (no accepted-set filter), and not set
	// AllowUnknown.
	f := &flow.Flow{Licence: &flow.LicenceSettings{
		Required: []string{"commercial-allowed"},
		DenyUse:  []string{"train"},
	}}
	req, acc, has := licenceFromFlowSettings(f)
	if !has {
		t.Fatal("a flags-only block must produce a filter")
	}
	if req == nil {
		t.Fatal("nil requirement")
	}
	if len(req.Required) != 1 || req.Required[0] != "commercial-allowed" {
		t.Fatalf("required = %v", req.Required)
	}
	if req.AllowUnknown || acc.AllowUnknown {
		t.Fatalf("AllowUnknown must stay false without allow-this-request: req=%v acc=%v", req.AllowUnknown, acc.AllowUnknown)
	}
	if len(acc.Licences) != 0 {
		t.Fatalf("no accepted list means an empty accepted set (no filter), got %v", acc.Licences)
	}
	if len(acc.Uses) != 1 || acc.Uses[0] != "train" {
		t.Fatalf("deny_use = %v", acc.Uses)
	}
}

func TestLicenceFromFlowSettingsAcceptedList(t *testing.T) {
	// An accepted list is single-id normalized to its registry spelling; SPDX expressions
	// are kept whole for branch evidence (same rule as parseLicenceConstraint).
	f := &flow.Flow{Licence: &flow.LicenceSettings{
		Accepted: []string{"Apache-2.0", "Apache-2.0 OR MIT"},
	}}
	_, acc, has := licenceFromFlowSettings(f)
	if !has {
		t.Fatal("an accepted list must produce a filter")
	}
	if len(acc.Licences) != 2 {
		t.Fatalf("accepted = %v", acc.Licences)
	}
	// Apache-2.0 must be canonical lower-case; the OR expression stays whole.
	seenCanon, seenOr := false, false
	for _, a := range acc.Licences {
		if a == "apache-2.0" {
			seenCanon = true
		}
		if a == "Apache-2.0 OR MIT" {
			seenOr = true
		}
	}
	if !seenCanon || !seenOr {
		t.Fatalf("canonical + expression expected, got %v", acc.Licences)
	}
}

func TestLicenceFromFlowSettingsAllowThisRequest(t *testing.T) {
	// allow-this-request is the only value that sets AllowUnknown, on both sides.
	f := &flow.Flow{Licence: &flow.LicenceSettings{Unknown: flow.LicenceAllowThisRequest}}
	req, acc, has := licenceFromFlowSettings(f)
	if !has || req == nil {
		t.Fatalf("has=%v req=%v", has, req)
	}
	if !req.AllowUnknown || !acc.AllowUnknown {
		t.Fatalf("AllowUnknown must be set on both sides: req=%v acc=%v", req.AllowUnknown, acc.AllowUnknown)
	}
	// ask and stop do not set it.
	f = &flow.Flow{Licence: &flow.LicenceSettings{Unknown: flow.LicenceAsk, OnUnresolved: flow.LicenceStop}}
	req, acc, _ = licenceFromFlowSettings(f)
	if req.AllowUnknown || acc.AllowUnknown {
		t.Fatalf("ask/stop must not set AllowUnknown: req=%v acc=%v", req.AllowUnknown, acc.AllowUnknown)
	}
}

func TestResolveProjectLicenceNoProjectNoOp(t *testing.T) {
	g := &Gateway{Cfg: *flowLicencePolicy()}
	req, acc, has, err := g.resolveProjectLicence(nil)
	if err != nil {
		t.Fatalf("nil project must not error, got %v", err)
	}
	if has || req != nil || len(acc.Licences) != 0 {
		t.Fatalf("nil project must be a no-op: req=%v acc=%+v has=%v", req, acc, has)
	}
}

func TestResolveProjectLicenceNoFlowFileNoOp(t *testing.T) {
	g := &Gateway{Cfg: *flowLicencePolicy()}
	// A project with no flow file: pr.Files is nil, loadProjectFlow returns an empty projectFlow,
	// flow.Resolve falls back to the default preset (universal-first), and the bridge sees no
	// licence block so it reports has=false (legacy unfiltered routing).
	pr := &Project{ID: "p1"}
	req, acc, has, err := g.resolveProjectLicence(pr)
	if err != nil {
		t.Fatalf("a project with no flow file must not error, got %v", err)
	}
	if has {
		t.Fatalf("no flow file must mean no licence filter, got req=%v acc=%+v", req, acc)
	}
}

func TestStepLicenceNilProjectNoOp(t *testing.T) {
	g := &Gateway{Cfg: *flowLicencePolicy()}
	// stepLicence with a nil project (no re-authorized project for this step) must be a no-op:
	// legacy unfiltered routing, no error.
	pol, e := g.stepLicence(nil, nil)
	if e != nil {
		t.Fatalf("nil project must not error, got %v", e)
	}
	if pol.Active {
		t.Fatalf("nil project must be a no-op: %+v", pol)
	}
}

// A run constraint holds by itself, in a project without a licence block and without a project. Until 2026-12-26 this
// test asked for the opposite, and a run whose request named a licence rule ran without it (CWE-863).
func TestStepLicenceRunConstraintHoldsAlone(t *testing.T) {
	g := &Gateway{Cfg: *flowLicencePolicy()}
	run := &agentRun{ID: "run1", ProjectID: "p1", Licence: Map{"required": []any{"commercial-allowed"}}}
	for _, pr := range []*Project{nil, {ID: "p1"}} {
		pol, e := g.stepLicence(run, pr)
		if e != nil || !pol.Active || !contains(pol.Required, "commercial-allowed") {
			t.Fatalf("the run's own rule is gone: %+v %v", pol, e)
		}
	}
	if pol, e := g.stepLicence(&agentRun{ID: "run2", ProjectID: "p1"}, &Project{ID: "p1"}); e != nil || pol.Active {
		t.Fatalf("no rule anywhere must stay no rule: %+v %v", pol, e)
	}
}

// The whole way, with a real node: the project's flow, the request body and a header each keep a model whose licence is
// not accepted out of an agent run and of a chat with gateway tools, and an accepted model still runs.
func TestLicenceRulesHoldInAgentRuns(t *testing.T) {
	facts := writeFacts(t, `{"version":1,"models":{"m":{"licence":"gemma","source":"x","verified":true}}}`)
	ae := agentEnv(t, func(c *Config) { c.LicenceFacts.File = facts })
	newToolNode(t, ae, toolCaps(false))
	model := newFakeNode(t, ae)
	model.attach(enroll)
	model.run()
	defer func() { close(model.stop); <-model.done }()
	owner, _, pid := copiedProject(t, ae)
	body := func(lic any) Map {
		b := Map{"project_id": pid, "model": "m", "messages": []Map{{"role": "user", "content": "go"}}, "tools": []string{"read_file"}}
		if lic != nil {
			b["licence"] = lic
		}
		return b
	}
	run := func(want string, b Map, hdr ...string) {
		t.Helper()
		r := mustStatus(t, ae.call("POST", "/v1/agents/runs", owner, b, hdr...), 202, "start")
		got := waitRun(t, ae, owner, r.json["id"].(string))
		if got["state"] != want {
			t.Fatalf("state %v, want %s: %v", got["state"], want, got)
		}
	}
	apache := Map{"accepted": []string{"apache-2.0"}}
	run(agentCompleted, body(nil))
	run(agentCompleted, body(Map{"accepted": []string{"gemma"}}))
	run(agentFailed, body(apache))
	run(agentFailed, body(nil), "X-P2P-Accept-Licenses", "apache-2.0")
	tools := func(lic any) resp {
		b := chat("go", Map{"model": "m", "p2p": Map{"project_id": pid, "tools": []string{"read_file"}}})
		if lic != nil {
			b["licence"] = lic
		}
		return ae.call("POST", "/v1/chat/completions", owner, b)
	}
	mustStatus(t, tools(Map{"accepted": []string{"gemma"}}), 200, "chat with tools and a licence rule")
	if r := tools(apache); r.status == 200 || r.status == 400 {
		t.Fatalf("chat with tools: %d %s", r.status, r.text)
	}
	fl := simpleUpload(t, ae.env, owner, "flow.json", []byte(`{"p2p_flow":1,"licence":{"accepted":["apache-2.0"]}}`))
	mustStatus(t, commitFlowTo(ae.env, owner, pid, 1, Map{"path": ".p2p-ai/flow.json", "file_id": fl}), 200, "flow")
	run(agentFailed, body(nil))
	run(agentFailed, body(Map{"accepted": []string{"gemma"}})) // a request cannot widen the project's list
}

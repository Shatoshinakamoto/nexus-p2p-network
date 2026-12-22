// Tests for the opt-in agent guardrail in gateway agent runs (agent_guardrail.go).
//
// They check that a refused call never reaches a node (turn and side-effect budgets), that the run view carries the
// audit chain head, that the chain recomputes from the run's tool.guard events (NIST AU-10), and that bad settings
// stop the gateway at start (CWE-20).
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/guardrail"
)

func guardEnv(t *testing.T, mod func(f *FabricConfig)) *attachEnv {
	return agentEnv(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.AgentGuardrail = "on"
		if mod != nil {
			mod(&c.Fabric)
		}
	})
}

func TestAgentGuardTurnBudget(t *testing.T) {
	ae := guardEnv(t, func(f *FabricConfig) { f.AgentGuardrailMaxTurns = 2 })
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f, callTools(toolCallOf("read_file", Map{"path": "a.txt"}), toolCallOf("list_files", nil),
		toolCallOf("read_file", Map{"path": "b.txt"})))
	id := startRun(t, ae, owner, runBody(pid, "read_file", "list_files"))
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || tn.count() != 2 {
		t.Fatalf("run %v, node calls %d", run, tn.count())
	}
	g, _ := run["guardrail"].(map[string]any)
	if g == nil || g["entries"] != float64(3) || g["refused"] != float64(1) || g["turns"] != float64(2) {
		t.Fatalf("guardrail view: %v", run["guardrail"])
	}
	calls := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/tools", owner, nil), 200, "tools").json["calls"].([]any)
	last := calls[len(calls)-1].(map[string]any)
	if last["code"] != "guard_turn_budget" {
		t.Fatalf("last call: %v", last)
	}
	// SECURITY: the chain recomputes from the run's own guard events (tamper evidence, AU-10).
	evs := openEvents(t, ae, owner, id, "").all(t)
	prev, n := "", 0
	for _, e := range evs {
		if e.typ != "tool.guard" {
			continue
		}
		p := e.data["payload"].(map[string]any)
		seq := uint64(p["seq"].(float64))
		sum := sha256.Sum256([]byte(prev + "|" + strconv.FormatUint(seq, 10) + "|" + p["action_sha256"].(string) + "|" + p["verdict"].(string)))
		if hex.EncodeToString(sum[:]) != p["chain_sha256"] {
			t.Fatalf("chain breaks at %d", seq)
		}
		prev, n = p["chain_sha256"].(string), n+1
	}
	if n != 3 || prev != g["head_chain_sha256"] {
		t.Fatalf("guard events %d, head %s vs %v", n, prev, g["head_chain_sha256"])
	}
}

// TestAgentGuardSummarySnapshot checks that a run copy handed to a reader keeps its guardrail summary while the run
// goes on: the API reads that copy without the store's lock, so a change in place is a data race (CWE-362).
func TestAgentGuardSummarySnapshot(t *testing.T) {
	ae := guardEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	release := make(chan struct{})
	// The first call is decided at once; the second one only after the copy below was taken.
	newScript(f, callTools(toolCallOf("read_file", Map{"path": "a.txt"})),
		held(release, callTools(toolCallOf("list_files", nil))))
	id := startRun(t, ae, owner, runBody(pid, "read_file", "list_files"))
	var snap agentRun
	for i := 0; i < 500 && snap.Guard == nil; i++ {
		time.Sleep(10 * time.Millisecond)
		ae.gw.agents.mu.Lock()
		snap = *ae.gw.agents.runs[id] // the same shallow copy as agentStore.get
		ae.gw.agents.mu.Unlock()
	}
	close(release)
	run := waitRun(t, ae, owner, id)
	if g, _ := run["guardrail"].(map[string]any); g == nil || g["entries"] != float64(2) {
		t.Fatalf("guardrail view: %v", run["guardrail"])
	}
	if snap.Guard == nil || snap.Guard.Entries != 1 {
		t.Fatalf("the copy changed with the run: %+v", snap.Guard)
	}
}

func TestAgentGuardNoSideEffects(t *testing.T) {
	ae := guardEnv(t, func(f *FabricConfig) { f.AgentGuardrailMaxSideEffects = -1 })
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "x"})))
	id := startRun(t, ae, owner, runBody(pid, "read_file", "write_file"))
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || tn.count() != 0 {
		t.Fatalf("run %v, node calls %d", run, tn.count())
	}
	calls := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/tools", owner, nil), 200, "tools").json["calls"].([]any)
	if c := calls[0].(map[string]any); c["code"] != "guard_side_effect_budget" {
		t.Fatalf("call: %v", c)
	}
}

func TestAgentGuardOffLeavesRunsAlone(t *testing.T) {
	ae := agentEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f, callTools(toolCallOf("read_file", Map{"path": "a.txt"})))
	run := waitRun(t, ae, owner, startRun(t, ae, owner, runBody(pid, "read_file")))
	if _, has := run["guardrail"]; has || run["state"] != agentCompleted {
		t.Fatalf("run: %v", run)
	}
}

func TestAgentGuardSettings(t *testing.T) {
	ok := []FabricConfig{{}, {AgentGuardrail: "off", AgentGuardrailMaxTurns: -5},
		{AgentGuardrail: "on", AgentGuardrailMaxTurns: 5, AgentGuardrailApprovalAt: "write", AgentGuardrailHosts: "api.example.com,*.docs.example"}}
	for i, f := range ok {
		if err := f.validateAgentGuardrail(); err != nil {
			t.Errorf("ok %d: %v", i, err)
		}
	}
	bad := []FabricConfig{{AgentGuardrail: "yes"}, {AgentGuardrail: "on", AgentGuardrailMaxTurns: -1},
		{AgentGuardrail: "on", AgentGuardrailMaxTokens: agentGuardMaxTokens + 1}, {AgentGuardrail: "on", AgentGuardrailMaxSideEffects: -2},
		{AgentGuardrail: "on", AgentGuardrailApprovalAt: "root"}, {AgentGuardrail: "on", AgentGuardrailHosts: "10.0.0.1"},
		{AgentGuardrail: "on", AgentGuardrailHosts: "*"}}
	for i, f := range bad {
		if f.validateAgentGuardrail() == nil {
			t.Errorf("bad %d accepted: %+v", i, f)
		}
	}
	p, _ := FabricConfig{AgentGuardrail: "on", AgentGuardrailApprovalAt: "write", AgentGuardrailMaxSideEffects: -1}.agentGuardProfile()
	if p.ApprovalAt != guardrail.Write || p.Budget.MaxSideEffects != 0 || p.Budget.MaxTurns != 100 {
		t.Fatalf("profile: %+v", p)
	}
}

func TestAgentToolLevel(t *testing.T) {
	cases := []struct {
		t    workspaceTool
		want guardrail.Level
	}{
		{workspaceTools["read_file"], guardrail.Readonly},
		{workspaceTools["write_file"], guardrail.Write},
		{workspaceTool{Name: "git_status", Exec: true, ExecFixed: true}, guardrail.Write},
		{workspaceTool{Name: "run", Exec: true}, guardrail.Destructive},
		{workspaceTool{Name: "c", Kind: toolKindConnector, ConnRead: true}, guardrail.Readonly},
		{workspaceTool{Name: "c", Kind: toolKindConnector}, guardrail.Write},
	}
	for _, c := range cases {
		if got := agentToolLevel(c.t); got != c.want {
			t.Errorf("%s: %v want %v", c.t.Name, got, c.want)
		}
	}
}

// job_failover_artifacts_test.go: cross-node recovery of the file-to-artifact workflow (PRC-E-26, second half).
// An agent run asks the model to write a file; the model node dies while it answers the next step; the run
// finishes on the other model node and the artifact exists exactly once.
//
// Nodes: a tool node T (workspace tools, no model loaded, so it never serves a model call) and two model nodes A
// and B (httptest node listener, signed commands, like real attached nodes). SECURITY: the write is approved once
// and run once (CWE-841), the dead node's partial answer never reaches the run, and the move stays within caps.
package gateway

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestJobFailoverFileToArtifactAcrossNodes(t *testing.T) {
	ae := agentEnv(t, func(c *Config) {
		c.JobFailover = true
		c.NodeTimeoutSec = 10
	})
	// The tool node serves no model: its capabilities and heartbeats list no loaded model.
	caps := toolCaps(false)
	caps["loaded"] = []Map{}
	tn, tool := newToolNode(t, ae, caps)
	tn.mu.Lock()
	tn.hbExtra = Map{"loaded": []Map{}}
	tn.mu.Unlock()
	tool.set(writeReply(nil), nil)
	owner, _, pid := copiedProject(t, ae)

	const content = "report-ARTIFACT-TEXT-77"
	var calls atomic.Int32
	var died atomic.Pointer[fakeNode]
	var dead, live atomic.Int32 // model calls answered by the node that died / by the survivor after the death
	model := func() []*fakeNode {
		out := []*fakeNode{newFakeNode(t, ae), newFakeNode(t, ae)}
		for _, f := range out {
			f := f
			f.attach(enroll)
			f.onRun = func(Map) []Map {
				switch calls.Add(1) {
				case 1: // step 1: write the file
					return callTools(toolCallOf("write_file", Map{"path": "out/report.txt", "text": content, "create_parents": true}))(nil)
				}
				if died.CompareAndSwap(nil, f) { // step 2, first try: the node dies while it answers
					dead.Add(1)
					go func() { time.Sleep(30 * time.Millisecond); f.shutdown() }()
					return []Map{{"type": "token", "token": "PARTIAL-FROM-DEAD-NODE"}}
				}
				live.Add(1)
				return answer("written-on-survivor")
			}
			f.run()
			t.Cleanup(f.shutdown)
		}
		return out
	}()

	id := startRun(t, ae, owner, runBody(pid, "write_file"))
	approveAll(t, ae, owner, id, 1)
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || run["artifacts"] != float64(1) {
		t.Fatalf("run: %v", run)
	}
	if died.Load() == nil || dead.Load() != 1 || live.Load() != 1 {
		t.Fatalf("expected one model node to die and the other to finish: dead=%d live=%d", dead.Load(), live.Load())
	}
	_ = model

	// The artifact is registered once, with the bytes written (the tool node ran the write once).
	r := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/artifacts", owner, nil), 200, "artifacts")
	data, _ := r.json["data"].([]any)
	if len(data) != 1 {
		t.Fatalf("want exactly one artifact: %s", r.text)
	}
	a := data[0].(map[string]any)
	if a["path"] != "out/report.txt" || a["sha256"] != sha256Of(content) || a["peer_id"] != tn.peer {
		t.Fatalf("artifact: %v", a)
	}
	got := mustStatus(t, ae.call("GET", "/v1/artifacts/"+a["id"].(string)+"/download", owner, nil), 200, "download")
	if got.text != content {
		t.Fatalf("artifact bytes: %q", got.text)
	}
	if n := len(completedCalls(t, ae, owner, id)); n != 1 {
		t.Fatalf("the write ran %d times, want once", n)
	}
	// The final answer is the survivor's; nothing of the dead node's partial text is in the run's events.
	for _, e := range openEvents(t, ae, owner, id, "").all(t) {
		if strings.Contains(string(mustJSON(e.data)), "PARTIAL-FROM-DEAD-NODE") {
			t.Fatalf("partial output of the dead node reached the run: %v", e.data)
		}
	}
	eqMoves := ae.gw.metrics
	eqMoves.mu.Lock()
	defer eqMoves.mu.Unlock()
	if eqMoves.jobMoves["moved"] != 1 {
		t.Fatalf("moves: %v", eqMoves.jobMoves)
	}
}

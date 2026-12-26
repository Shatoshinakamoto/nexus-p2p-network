package gateway

// agent_shortlist_test.go -- the per-step tool shortlist for small models (agent_shortlist.go).
// SECURITY tests: the shortlist is a subset of the run's tools, and a tool of the run that is not advertised can
// still be called (the policy is unchanged), while a tool outside the run stays refused.

import (
	"testing"
)

// offeredNames returns the tool names a model request advertises.
func offeredNames(b Map) map[string]bool {
	out := map[string]bool{}
	list, _ := b["tools"].([]any)
	for _, d := range list {
		m, _ := d.(map[string]any)
		fn, _ := m["function"].(map[string]any)
		if name, isStr := fn["name"].(string); isStr {
			out[name] = true
		}
	}
	return out
}

func TestToolShortlistPick(t *testing.T) {
	names := []string{"list_files", "stat_file", "read_file", "search_text", "find_files", "write_file"}
	var tools []workspaceTool
	for _, n := range names {
		tools = append(tools, workspaceTools[n])
	}
	g := &Gateway{Cfg: Config{AgentToolShortlist: 2, AutopilotModelSizes: map[string]float64{"small": 3, "big": 30}}}
	in := &agentInput{tools: tools, messages: []Map{{"role": "user", "content": "search the text for TODO"},
		{"role": "system", "content": "write write write"}}} // only user messages rank
	// Off for a large model, an unknown size, a zero limit, and a run within the limit.
	if g.newToolShortlist("big", in) != nil || g.newToolShortlist("unknown", in) != nil {
		t.Fatal("a large or unknown model got a shortlist")
	}
	if g.newToolShortlist("small", &agentInput{tools: tools[:2]}) != nil {
		t.Fatal("a run within the limit got a shortlist")
	}
	s := g.newToolShortlist("small", in)
	if s == nil {
		t.Fatal("no shortlist for a small model")
	}
	got := s.pick()
	// The two best word matches (search_text by its name, read_file by its description), in the run's order.
	if len(got) != 2 || got[0].Name != "read_file" || got[1].Name != "search_text" {
		t.Fatalf("picked: %v", shortNames(got))
	}
	if !s.changed(got) || s.changed(got) {
		t.Fatal("changed must report the first list once")
	}
	// A called tool stays, even past the limit.
	s.noteCall(agentCall{name: "write_file"})
	s.noteCall(agentCall{name: "stat_file"})
	s.noteCall(agentCall{name: "read_file"})
	if got = s.pick(); len(got) != 3 || got[0].Name != "stat_file" || got[1].Name != "read_file" || got[2].Name != "write_file" {
		t.Fatalf("after calls: %v", shortNames(got))
	}
	// The finish guard pins a write tool; a nil shortlist ignores calls.
	fg := g.newToolShortlist("small", &agentInput{tools: tools, finishGuard: true})
	if !fg.pinned("write_file") {
		t.Fatalf("finish guard did not pin write_file")
	}
	var none *toolShortlist
	none.noteCall(agentCall{name: "read_file"})
	// SECURITY: untrusted text cannot grow the word list without bound.
	for i := 0; i < 50; i++ {
		s.addWords("alpha beta gamma delta epsilon zeta eta theta iota kappa")
	}
	if s.wordCount() > agentShortlistWords {
		t.Fatalf("words: %d", s.wordCount())
	}
}

func shortNames(tools []workspaceTool) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name
	}
	return out
}

func TestAgentRunToolShortlist(t *testing.T) {
	ae := agentEnv(t, func(c *Config) {
		c.AgentToolShortlist = 2
		c.AutopilotModelSizes = map[string]float64{"m": 3}
	})
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	step := 0
	newScript(f,
		func(b Map) []Map {
			step++
			// The task is "Summarize a.txt ...": no word matches, so the first two tools of the run are offered.
			if o := offeredNames(b); len(o) != 2 || !o["list_files"] || !o["find_files"] {
				t.Errorf("step 1 offers %v", o)
			}
			// SECURITY: read_file is in the run but not advertised: it still runs. write_file is not in the run.
			return callTools(toolCallOf("read_file", Map{"path": "a.txt"}), toolCallOf("write_file", Map{"path": "b.txt", "text": "x"}))(b)
		},
		func(b Map) []Map {
			step++
			if o := offeredNames(b); len(o) != 2 || !o["read_file"] || !o["list_files"] {
				t.Errorf("step 2 offers %v", o)
			}
			return answer("done")
		})
	id := startRun(t, ae, owner, runBody(pid, "list_files", "find_files", "read_file", "stat_file"))
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || step != 2 {
		t.Fatalf("run: %v after %d steps", run, step)
	}
	if tn.count() != 1 || tn.last()["tool"] != "read_file" {
		t.Fatalf("node calls: %d, last %v", tn.count(), tn.last())
	}
}

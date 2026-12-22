package gateway

// embodied_nxdb_reputation_test.go — ENW-27: the gateway's remote-hands reputation gives the same answers as NXDB's
// reputation book (nexus-database body_reputation.rs) on the shared vector
// P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-reputation-vector.json (written by nexus-database
// crates/nxdb/tests/embodied_network.rs; copy it again when that file changes).
//
// How the vector is applied: NXDB takes each event as one POST /v1/reputation. The gateway has no such route, on
// purpose: its book is filled only by its own task flow, so a client can never hand it an outcome. The test
// therefore drives the gateway's real routes (report, logged, witness ask + verdict, dispute, reputation) and only
// puts the running tasks in place by hand, because the vector's witness signatures are bound to its task ids.
//
// Same answers: after every accepted event the node's eight reputation numbers equal the vector's, and every refused
// event is refused with the same HTTP status. Known differences, each listed in `aliases` or `notApplicable` below:
//   - a second identical report is 409 not_running here (a task is reported once) and a no-op 200 in NXDB; the
//     numbers stay equal either way;
//   - two refusals use another word here for the same status (the gateway never reads a receipt or a free reason
//     from the request, so the fault shows up as a bad signature or a malformed body);
//   - bad_time and bad_node cannot be sent to the gateway at all: it stamps the node and the end time itself.
//
// Security checks covered (shared with NXDB): one receipt counts for one task (CWE-294), a proof of another leaf is
// refused (CWE-345), a failed task cannot be logged, a machine cannot witness itself (CWE-284), a verdict about
// another receipt does not count (CWE-347), dispute words are a menu (CWE-20), one dispute per task, and the
// dispute window is 7 days.

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

type repVector struct {
	LogKey string          `json:"log_key"`
	Head   json.RawMessage `json:"head"`
	Steps  []struct {
		What   string `json:"what"`
		Status int    `json:"status"`
		NowMS  int64  `json:"now_ms"`
		Answer struct {
			Error      string `json:"error"`
			Reputation Map    `json:"reputation"`
		} `json:"answer"`
		Event struct {
			Op      string   `json:"op"`
			Node    string   `json:"node"`
			Task    string   `json:"task"`
			AtMS    int64    `json:"at_ms"`
			Receipt *string  `json:"receipt"`
			Index   uint64   `json:"index"`
			Proof   []string `json:"proof"`
			Reason  string   `json:"reason"`
			Verdict struct {
				NodeKey   string `json:"node_key"`
				Sig       string `json:"sig"`
				Statement struct {
					Criterion Map    `json:"criterion"`
					Task      string `json:"task"`
					Verdict   string `json:"verdict"`
				} `json:"statement"`
			} `json:"verdict"`
		} `json:"event"`
	} `json:"steps"`
	Final map[string]struct {
		NodeKey    string `json:"node_key"`
		Reputation Map    `json:"reputation"`
	} `json:"final"`
}

func TestNXDBReputationVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-reputation-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v repVector
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Steps) < 20 || len(v.Final) != 2 {
		t.Fatalf("reputation vector: %v (%d steps)", err, len(v.Steps))
	}
	// Vector word -> gateway word for the same refusal (same HTTP status).
	aliases := map[string]string{"bad_reason": "invalid_request", "receipt_mismatch": "bad_signature"}
	// Refusals that cannot be expressed against the gateway (it never takes these values from a client).
	notApplicable := map[string]bool{"bad_time": true, "bad_node": true}

	e := trustEnv(t, v.LogKey)
	h := e.gw.hands
	clock := time.UnixMilli(v.Steps[0].NowMS)
	h.mu.Lock()
	h.now = func() time.Time { return clock }
	h.mu.Unlock()
	req := e.userKey(-1)

	type prov struct{ key, hp, owner, requester string }
	provs := map[string]*prov{}
	// provider registers a witnessing provider for a node key (own owner key each) and learns the internal owner and
	// requester ids from one real task, so injected tasks carry exactly what a real submit would.
	provider := func(node string) *prov {
		if p := provs[node]; p != nil {
			return p
		}
		adv := handsAdvertBody(node)
		adv["witness"] = true
		p := &prov{key: e.userKey(-1)}
		hp, tid, r := runTask(t, e, p.key, req, adv, nil, Map{"status": "refused", "error": "not_offered", "steps": 0})
		if r.status != 200 {
			t.Fatalf("probe task: %d %s", r.status, r.text)
		}
		h.mu.Lock()
		p.hp, p.owner, p.requester = hp, h.tasks[tid].ProvOwner, h.tasks[tid].Requester
		h.mu.Unlock()
		provs[node] = p
		return p
	}
	// at moves the gateway clock and keeps every registration alive across the vector's jumps in time.
	at := func(ms int64) {
		h.mu.Lock()
		clock = time.UnixMilli(ms)
		for _, p := range h.providers {
			p.Expires, p.LastPoll = clock.Add(time.Hour), clock
		}
		h.mu.Unlock()
	}
	rep := func(node string) Map {
		r := e.call("GET", "/v1/embodied/reputation/"+node, req, nil)
		if r.status != 200 {
			t.Fatalf("reputation: %d %s", r.status, r.text)
		}
		return r.json
	}
	same := func(step int, what string, got, want Map) {
		t.Helper()
		for _, f := range []string{"tasks", "done", "logged", "disputed", "witnessed", "witness_rejected", "good", "score"} {
			if got[f] != want[f] {
				t.Fatalf("step %d (%s): %s = %v, NXDB says %v\n got %v\nwant %v", step, what, f, got[f], want[f], got, want)
			}
		}
	}
	code := func(r resp) string {
		if m, ok := r.json["error"].(Map); ok {
			c, _ := m["code"].(string)
			return c
		}
		return ""
	}

	applied := 0
	for i, s := range v.Steps {
		ev := s.Event
		if notApplicable[s.Answer.Error] {
			continue
		}
		var r resp
		switch ev.Op {
		case "outcome":
			p := provider(ev.Node)
			at(ev.AtMS) // the gateway's end time is the moment of the report
			h.mu.Lock()
			if h.tasks[ev.Task] == nil {
				h.tasks[ev.Task] = &handsTask{ID: ev.Task, Provider: p.hp, Requester: p.requester, Capability: "desktop.app",
					Status: "running", NodeKey: ev.Node, ProvOwner: p.owner, Created: clock, Updated: clock,
					NotAfter: clock.Add(30 * 24 * time.Hour)}
			}
			h.mu.Unlock()
			body := Map{"status": "failed", "error": "executor_error", "steps": 0}
			if ev.Receipt != nil {
				body = Map{"status": "done", "receipt_digest": *ev.Receipt, "steps": 1}
			}
			r = e.call("POST", "/v1/embodied/hands/"+p.hp+"/tasks/"+ev.Task, p.key, body)
			if s.What == "same report again changes nothing" {
				// Known difference: reported once here, a no-op in NXDB. The numbers must still be equal.
				if r.status != 409 || code(r) != "not_running" {
					t.Fatalf("step %d: a second report: %d %s", i, r.status, r.text)
				}
				same(i, s.What, rep(ev.Node), s.Answer.Reputation)
				applied++
				continue
			}
		case "logged":
			at(s.NowMS)
			r = e.call("POST", "/v1/embodied/hands/tasks/"+ev.Task+"/logged", req, Map{"sth": v.Head, "index": ev.Index, "proof": ev.Proof})
		case "dispute":
			at(s.NowMS)
			r = e.call("POST", "/v1/embodied/hands/tasks/"+ev.Task+"/dispute", req, Map{"reason": ev.Reason})
		case "witness":
			// NXDB takes a finished verdict; here the requester first asks a witness provider, then that provider's
			// owner hands in the verdict. The task id is inside the signed statement.
			st := ev.Verdict.Statement
			at(s.NowMS)
			w := provider(ev.Verdict.NodeKey)
			at(s.NowMS)
			r = e.call("POST", "/v1/embodied/hands/tasks/"+st.Task+"/witness", req, Map{"witness": w.hp, "criterion": st.Criterion})
			if r.status == 200 {
				r = e.call("POST", "/v1/embodied/hands/"+w.hp+"/witness/"+st.Task, w.key, Map{"verdict": st.Verdict, "sig": ev.Verdict.Sig})
			}
		default:
			t.Fatalf("step %d: unknown op %q", i, ev.Op)
		}
		if r.status != s.Status {
			t.Fatalf("step %d (%s): status %d, NXDB says %d: %s", i, s.What, r.status, s.Status, r.text)
		}
		if s.Status != 200 {
			want := s.Answer.Error
			if a := aliases[want]; a != "" {
				want = a
			}
			if code(r) != want {
				t.Fatalf("step %d (%s): refused with %q, want %q", i, s.What, code(r), want)
			}
		} else {
			same(i, s.What, rep(ev.Node), s.Answer.Reputation)
		}
		applied++
	}
	if applied != len(v.Steps)-2 {
		t.Fatalf("applied %d of %d steps; exactly two (bad_time, bad_node) may be skipped", applied, len(v.Steps))
	}
	for name, f := range v.Final {
		same(-1, "final "+name, rep(f.NodeKey), f.Reputation)
	}
}

package node

// lend_test.go -- the computer's limits file in the node: what it refuses, what it never refuses, and the job cap.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

func TestLendLimitsInTheNode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "limits.json")
	guard := func(body string) *lendlimits.Guard {
		t.Helper()
		if err := os.WriteFile(p, []byte(`{"format":"nexus-lend-limits-v1"`+body+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		g, err := lendlimits.OpenFile(p, true, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	cfg := Config{GatewayID: "gw-1", MaxConcurrentJobs: 4}
	n := &Node{Cfg: cfg, Exec: &Executor{Sched: NewScheduler(SchedPolicy{MaxConcurrent: 4, ReserveForMain: 2}, []string{"main", "b"}, nil)}}
	if n.lendRefuses("run_inference") != "" {
		t.Error("no file, no limit")
	}
	n.Cfg.Lend = guard(`,"paused":true`)
	for _, typ := range []string{"run_inference", "embed", "media_job", "eval_job", "load_model", "run_job", "session_open", "web_fetch",
		"web_browse", "compose_up_test", "workspace_materialize", "archive_extract", "run_grant", "a_command_of_tomorrow"} {
		if n.lendRefuses(typ) != "paused" {
			t.Errorf("%s started while lending is paused", typ)
		}
	}
	for typ := range lendFree {
		if n.lendRefuses(typ) != "" {
			t.Errorf("%s must stay allowed", typ)
		}
	}
	n.Cfg.Lend = guard(`,"off":["sandbox"],"max_jobs":1`)
	if n.lendRefuses("run_job") != "service_off" || n.lendRefuses("run_inference") != "" {
		t.Error("only the sandbox is off")
	}
	if s := n.Exec.Sched; s.pol.MaxConcurrent != 1 || s.pol.ReserveForMain != 0 {
		t.Error("the file lowers the number of jobs")
	}
	n.Cfg.Lend = guard(`,"max_jobs":9`)
	n.lendCap()
	if s := n.Exec.Sched; s.pol.MaxConcurrent != 4 || s.pol.ReserveForMain != 2 {
		t.Error("the file never raises the node's own limit, and the reserve comes back")
	}
	n.Cfg.Lend = guard(`,"paused":true,"own_gateways":["gw-1"]`)
	if n.lendRefuses("run_inference") != "" {
		t.Error("the person's own gateway is not lending")
	}
	if lendPercent(95, 0) != 95 || lendPercent(95, 50) != 50 || lendPercent(0, 50) != 0 {
		t.Error("percent")
	}
}

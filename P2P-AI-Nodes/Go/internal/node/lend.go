package node

// lend.go -- the node's side of the computer's one limits file (DSV-72, internal/lendlimits,
// docs/configuration/lend-limits.md).
//
// Purpose: a person who pauses lending, sets hours or switches a kind of work off expects the node to stop too. The node's
// own settings stay; the file can only make them stricter.
//
// Inputs / trust boundaries: the command type and the gateway id come from verified commands; the limits come from a file of
// the person who owns the computer. Nothing a gateway sends can change them.
//
// Security controls: CWE-770 / CWE-400 (NIST SC-5) caps; CWE-862 / NIST AC-3 the refusal happens before any handler;
// CWE-636 a command type that nobody sorted here counts as new work, and so is refused while the computer does not lend.
//
// Dependencies: internal/lendlimits.

import (
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

// lendFree are the commands that start no new work: they ask, stop, clean up, or finish what already runs here. They stay
// allowed, so that a pause never strands somebody's running job or files.
var lendFree = map[string]bool{"health_check": true, "cancel_job": true, "cancel_run": true, "cancel_workflow_task": true,
	"inject_job": true, "unload_model": true, "model_info": true, "session_op": true, "run_grant_revoke": true,
	"nexus_swarm_revoke": true, "workspace_drop": true, "workspace_prune": true, "workspace_delta": true}

// lendService is the kind of lending a command type belongs to; "" for commands that are always allowed.
func lendService(typ string) string {
	switch {
	case lendFree[typ]:
		return ""
	case typ == "web_fetch", typ == "web_browse":
		return lendlimits.Web
	case typ == "run_job", typ == "session_open", typ == "compose_up_test", strings.HasPrefix(typ, "workspace_"),
		strings.HasPrefix(typ, "archive_"):
		return lendlimits.Sandbox
	}
	return lendlimits.Compute
}

// lendRefuses returns why the computer's limits refuse a command of this type now, or "".
func (n *Node) lendRefuses(typ string) string {
	s := lendService(typ)
	if s == "" || n.Cfg.Lend.Own(n.Cfg.GatewayID) {
		return ""
	}
	n.lendCap()
	return n.Cfg.Lend.Refuse(s)
}

// lendCap brings the number of jobs at once in line with the file.
func (n *Node) lendCap() {
	if n.Cfg.Lend == nil {
		return
	}
	n.Exec.Sched.setCap(lendlimits.Tighter(n.Cfg.MaxConcurrentJobs, n.Cfg.Lend.Now().MaxJobs))
}

// lendPercent is the stricter of the node's own percentage and the file's; 0 in the file sets nothing.
func lendPercent(own, file float64) float64 {
	if file <= 0 {
		return own
	}
	return min(own, file)
}

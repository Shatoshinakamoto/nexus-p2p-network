// role.go is the node's role (ADR-037 P3, NODE-SPEC section 3 "role"): which work this node takes.
//
// Purpose: a gateway can then send model steps to model nodes and tool work (runs, project copies, web fetches,
// compose tests, sessions) to tools nodes. A "tools" node needs no Ollama: it reports no models and never asks one.
// Inputs: Config.Role (operator, validated in LoadConfig to models|tools|both) and command types from the gateway.
// Security: the node enforces its role itself, before any handler, so a gateway that ignores the capabilities
// report still cannot make a models node run code or a tools node run inference (CWE-636, NIST AC-6, CM-7).
// Dependencies: standard library only.
package node

import "strings"

// Node roles.
const (
	RoleBoth   = "both"
	RoleModels = "models"
	RoleTools  = "tools"
)

// servesModels reports whether this node takes inference and model commands (role models or both).
func (n *Node) servesModels() bool { return n.Cfg.Role != RoleTools }

// servesTools reports whether this node takes tool work: runs, copies, web, compose, sessions (role tools or both).
func (n *Node) servesTools() bool { return n.Cfg.Role != RoleModels }

// modelCommand and toolCommand classify the gateway's command types; health checks and cancels are neither.
func modelCommand(typ string) bool {
	switch typ {
	case "run_inference", "embed", "model_info", "load_model", "unload_model", "eval_job", "train_job", "inject_job",
		"nexus_swarm_grant", "nexus_swarm_revoke", // ADR-038 E10 / E9d (nexus_swarm.go)
		"media_job": // ADR-062 MJ1 (media_job.go)
		return true
	}
	return false
}

func toolCommand(typ string) bool {
	switch typ {
	case "run_job", "cancel_run", "session_open", "session_op", "web_fetch", "web_browse", "compose_up_test",
		"space_open", "space_op", // container workspaces (space_client.go)
		"run_grant", "run_grant_revoke": // NR-10 foreman loops (foreman.go)
		return true
	}
	return strings.HasPrefix(typ, "workspace_") || strings.HasPrefix(typ, "archive_")
}

// roleAllows reports whether this node's role takes a command of type typ.
// SECURITY: deny by role before any handler (CWE-636, NIST AC-6).
func (n *Node) roleAllows(typ string) bool {
	if modelCommand(typ) {
		return n.servesModels()
	}
	if toolCommand(typ) {
		return n.servesTools()
	}
	return true
}

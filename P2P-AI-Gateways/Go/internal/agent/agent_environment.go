// agent_environment.go -- (moved from package gateway by ADR-051 R-3 step 6, 2026-12-12; no behaviour change) environment awareness for ordinary agent runs and for the `environments` tool.
//
// Purpose: the commands, tests and checks of an agent run execute in ONE place: the sandbox runner next to the node
// that holds the project copy. A model that does not know this writes "works on Windows and Linux" after one pass on
// one Linux image. Autopilot missions already tell their runs (missions_environment.go, PR #272). This file does the
// same for every other agent run that can run code, and makes the `environments` tool say which environment is the
// run's own and whether it is the only one, so that a model, above all a small one, knows without having to infer it
// (requested by Pheonix 2026-11-11: "being aware if it only has the single os environment to work in").
//
// Inputs / trust boundary: the environment text comes from the capability records nodes send. Every field of a record
// is checked against a strict pattern when it arrives (platform_caps.go: lower-case words, versions, image names), and
// the text is cleaned and bounded again (envText). It is still labelled as data in the prompt, and it selects nothing
// and grants nothing: it is information only (OWASP LLM01).
// SECURITY controls: only nodes at or above the run's trust level are described (missionEnvironment; NIST AC-3,
// AC-4); no node name, peer id or address is shown (CWE-200); bounded text and list sizes (CWE-400).
// Dependencies: standard library only.
package agent

import "strings"

// AgentEnvMarker starts the environment line of a prompt. Mission runs carry one already (environmentNote), so a run
// whose messages contain the marker gets no second one.
const AgentEnvMarker = "ENVIRONMENT (reported by the node, data):"

// AgentEnvironmentNote is the line an agent run that can run code gets about where that code runs: here is the
// environment of the project copy's sandbox runner (or node), others are the other environments on the network that
// this run's tools do not use. "" when here is unknown (no copy yet), so nothing is claimed that is not known.
func AgentEnvironmentNote(here string, others []string) string {
	if here == "" {
		return ""
	}
	s := " " + AgentEnvMarker + " the commands and tests of this run execute on " + here + " and nowhere else."
	if len(others) > 0 {
		s += " Other environments exist on this network, but this run cannot test on them: " + strings.Join(others, "; ") + "."
	} else {
		s += " No other operating-system environment is available, so nothing can be tested on another system."
	}
	return s + " Write portable code where a portable way exists (paths, line endings, no shell-specific commands). " +
		"In your answer name the system the work was tested on, and do not claim it works on systems it was not tested on."
}

// HasEnvironmentNote reports whether one of the messages already tells the model its environment.
func HasEnvironmentNote(msgs []Map) bool {
	for _, m := range msgs {
		if c, _ := m["content"].(string); strings.Contains(c, AgentEnvMarker) {
			return true
		}
	}
	return false
}

// RunsCode reports whether one of the tools executes on the node's sandbox runner (commands, tests, git, checks):
// only then does it matter to the model where code runs.
func RunsCode(tools []WorkspaceTool) bool {
	for _, t := range tools {
		if t.Kind == ToolKindSandbox || t.Exec {
			return true
		}
	}
	return false
}

// EnvironmentSummary is what the `environments` tool adds to its list: the run's own environment, the others, whether
// there is only one, and one sentence a small model can act on. Fixed wording around cleaned node-reported text.
func EnvironmentSummary(here string, others []string) Map {
	out := Map{"single_environment": here != "" && len(others) == 0}
	switch {
	case here == "":
		out["note"] = "Where this project's tools run is not known yet: the project has no ready copy on a node."
	case len(others) == 0:
		out["current"] = here
		out["note"] = "Every command and test of this project runs on " + here + ". No other operating-system environment is " +
			"available, so nothing can be tested on another system: name this system when you report results."
	default:
		out["current"], out["other_environments"] = here, others
		out["note"] = "The commands and tests of this project run on " + here + " only. The other environments listed exist on " +
			"the network but this project's tools do not run there: results are verified for the current environment only."
	}
	return out
}

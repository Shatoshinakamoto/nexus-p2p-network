package gateway

// orchestration_tools.go -- the `orchestration` gateway toolkit (ADR-019 follow-up): tools that
// help a model plan its tool use. Version 0.1.0 had one read tool, `environments`; 0.2.0 added `suggest_tools`;
// 0.3.0 adds `plan_step` and `time_now` (orchestration_plan_tools.go).
//
// `environments` tells the model which operating-system environments the network can run its
// work in right now, and which toolkits and languages each one bundles. A dev image can carry
// several OS environments (for example Debian, Ubuntu and UBI sandboxes, later Windows), and a
// model that does not know that cannot choose well. The list is built from the capability
// records the nodes report (platform_caps.go), grouped by identical environment, filtered to
// nodes the run may use.
//
// The answer also names the project's own environment (`current`: where its commands and tests run), the other ones
// (`other_environments`), `single_environment`, and a one-sentence `note`, so a model knows when it cannot test on
// another system (agent_environment.go).
//
// SECURITY controls:
//   - No node name, peer id, endpoint or address is shown: only the environment (OS, image
//     name and tag, toolchains, toolkits) and how many nodes have it (CWE-200). Image digests
//     are not shown either.
//   - Only nodes in service whose trust level meets the run's required level are counted, so a
//     model is not told about environments the run could not use (NIST AC-4, SC-24).
//   - The data is self-reported by nodes (verification: self_reported) and is marked untrusted
//     in the answer; it guides choices and never widens what a tool may do (OWASP LLM01).
//   - Bounded: at most 32 environments, 16 toolkits and 32 languages each (CWE-770).
//
// Dependencies: standard library only.

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

const orchestrationToolkitVersion = "0.3.0"

const (
	maxEnvironments = 32
	maxEnvToolkits  = 16
	maxEnvLanguages = 32
)

func init() {
	tools := []workspaceTool{
		{Name: "environments",
			Desc: "List the operating-system environments available to run work in right now (OS, distribution, version, " +
				"architecture, image), the toolkits and programming languages each bundles, and how many nodes have each. " +
				"Use it to choose where a tool should run when more than one OS environment exists. The data is reported " +
				"by the nodes themselves.",
			Params: Map{"type": "object", "additionalProperties": false, "properties": Map{}}},
		{Name: "suggest_tools",
			Desc: "Given a short description of the work to do, suggest which of the tools available to this run fit it best " +
				"(name, toolkit, whether it reads, writes or runs code, and the words that matched). It matches words only, " +
				"so it is a hint; read the tool descriptions before choosing.",
			Params: Map{"type": "object", "additionalProperties": false, "required": []string{"task"}, "properties": Map{
				"task": Map{"type": "string", "maxLength": 500, "description": "What you want to do, in a few words."},
			}}},
	}
	tools = append(tools, orchestrationPlanTools()...) // plan_step, time_now (orchestration_plan_tools.go)
	registerGatewayToolkit("orchestration", orchestrationToolkitVersion, tools, map[string]gatewayToolHandler{
		"environments":  orchestrationEnvironments,
		"suggest_tools": orchestrationSuggestTools,
		"plan_step":     orchestrationPlanStep,
		"time_now":      orchestrationTimeNow,
	})
	// Experimental: off unless GATEWAY_ORCHESTRATION_TOOLS (NIST CM-7, least functionality).
	toolkitGates["orchestration"] = func(g *Gateway) bool { return g.Cfg.OrchestrationTools }
}

func orchestrationEnvironments(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	type env struct {
		os, image, kit string
		langs          []string
		kits           []string
		nodes          int
	}
	byKey := map[string]*env{}
	g.Reg.View(func(v RegView) { // ADR-051 R-1: one locked, consistent read
		for _, n := range v.Nodes() {
			if n.Platform == nil || !v.InService(n) || !n.Trust().Meets(c.need) {
				continue
			}
			p := n.Platform
			os := strings.Join(nonEmpty(p.OS.Family, p.OS.Distro, p.OS.Version, p.OS.Arch), " ")
			image := ""
			if p.Image != nil {
				image = strings.TrimSuffix(p.Image.Name+":"+p.Image.Tag, ":")
			}
			var langs, kits []string
			for _, t := range p.Toolchains {
				langs = append(langs, strings.TrimSpace(t.Language+" "+t.Version))
			}
			for _, k := range p.MCPToolkits {
				kits = append(kits, strings.TrimSpace(k.Name+" "+k.Tag))
			}
			sort.Strings(langs)
			sort.Strings(kits)
			key := os + "|" + image + "|" + strings.Join(langs, ",") + "|" + strings.Join(kits, ",")
			e := byKey[key]
			if e == nil {
				e = &env{os: os, image: image, langs: langs, kits: kits}
				byKey[key] = e
			}
			e.nodes++
		}
	})
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > maxEnvironments {
		keys = keys[:maxEnvironments]
	}
	out := make([]Map, 0, len(keys))
	for i, k := range keys {
		e := byKey[k]
		out = append(out, Map{"id": fmt.Sprintf("env-%d", i+1), "os": e.os, "image": e.image,
			"languages": capStrings(e.langs, maxEnvLanguages), "toolkits": capStrings(e.kits, maxEnvToolkits), "nodes": e.nodes})
	}
	res := Map{"object": "orchestration.environments", "environments": out, "verification": "self_reported", "untrusted": true}
	// Which of them is this project's own, and is it the only one (agent_environment.go). The same trust filter applies.
	here, others := g.missionEnvironment(c.pr.ID, c.need)
	for k, v := range environmentSummary(here, others) {
		res[k] = v
	}
	return res, false, nil
}

// suggestWords forwards to agent.SuggestWords (internal/agent/shortlist.go).
func suggestWords(s string) []string { return agent.SuggestWords(s) }

// orchestrationSuggestTools ranks the tools this call could use by word overlap with the task.
//
// SECURITY: it only lists tools the caller could already use: toolkits switched off on this
// gateway and sandbox tools without the exec policy are left out, and kinds that agent runs may
// not use are skipped (AC-3, CWE-200). It runs nothing and changes nothing; the task text is
// bounded (500 bytes, 64 words) and never echoed (CWE-770, OWASP LLM01).
func orchestrationSuggestTools(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	task, isStr := c.args["task"].(string)
	if !isStr || strings.TrimSpace(task) == "" || len(task) > 500 || !utf8.ValidString(task) {
		return poolToolErr("invalid_argument", "task must be a non-empty string of at most 500 bytes")
	}
	want := suggestWords(task)
	if len(want) == 0 {
		return poolToolErr("invalid_argument", "describe the task in a few words")
	}
	type scored struct {
		t       workspaceTool
		score   int
		matched []string
	}
	var all []scored
	for _, t := range workspaceTools {
		if t.Name == "suggest_tools" || !runToolKindOK(t.Kind) || !g.toolOffered(t) {
			continue
		}
		if t.Kind == toolKindSandbox && !g.execAllowed(c.key) {
			continue
		}
		if t.Net && !g.netAllowed(c.key) {
			continue // internet tools are suggested only to keys GATEWAY_NET_TOOLS covers
		}
		sc := scored{t: t}
		sc.score, sc.matched = toolWordScore(t, want) // shared with the per-step shortlist (agent_shortlist.go)
		if sc.score > 0 {
			all = append(all, sc)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].score != all[j].score {
			return all[i].score > all[j].score
		}
		return all[i].t.Name < all[j].t.Name
	})
	out := []Map{}
	for _, sc := range all {
		if len(out) == 5 {
			break
		}
		out = append(out, Map{"tool": sc.t.Name, "toolkit": sc.t.Toolkit, "access": toolAccessClass(sc.t),
			"approval": toolApproval(sc.t), "matched": capStrings(sc.matched, 5)})
	}
	return Map{"object": "orchestration.suggestions", "suggestions": out, "method": "word_match", "untrusted": true}, false, nil
}

func nonEmpty(v ...string) []string {
	out := make([]string, 0, len(v))
	for _, s := range v {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func capStrings(s []string, max int) []string {
	if s == nil {
		return []string{}
	}
	if len(s) > max {
		return s[:max]
	}
	return s
}

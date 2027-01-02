// compose_tools.go -- the "compose-lab" gateway toolkit (0.1.0): `compose_check`, which reads a Docker compose file
// of the project and answers with what a volunteer's node would refuse in it and with a safe version of the file
// (guide: docs/features/compose-lab.md; design: docs/features/node-net-compose-desktop-design.md, part B).
//
// Purpose: a model or a person who wants a compose set-up tested on the network first learns what will be taken
// out (host mounts, the Docker socket, published ports, host networking, privileges) and why, and gets the safe
// document. Running the safe document on a node is a later step (`compose_up_test`); this tool starts nothing.
//
// How it works: read_file on the node copy (at most 256 KB), decode the text as YAML (JSON is YAML), apply the
// allow-list of compose_policy.go, return verdict, findings and the safe document.
//
// Inputs / trust boundary: `path` is checked like every path argument; the file's content is untrusted. Output:
// findings (key names and fixed reasons, never values of the file) and the safe document, marked untrusted like
// every tool result.
//
// SECURITY controls:
//   - Read class: no write, no execution, nothing is started (NIST AC-3, AC-6). Offered where read_file is.
//   - The YAML reader refuses repeated keys and bounds alias expansion; a reader panic is caught and answered as
//     an invalid file (CWE-20, CWE-400, CWE-502: the decoder builds plain maps, lists and scalars only).
//   - Bounded input (256 KB) and output (composeMaxServices, composeMaxFindings).
//   - The policy itself: compose_policy.go.
//
// Dependencies: go.yaml.in/yaml/v3 (the maintained fork of gopkg.in/yaml.v3, YAML organization), pinned in go.mod
// with its hash in go.sum. Chosen because the Go standard library has no YAML reader and compose files are YAML.
package gateway

import (
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const composeToolkitVersion = "0.1.0"

func init() {
	tools := []workspaceTool{{Name: "compose_check", PathArgs: []string{"path"},
		Desc: "Check a Docker compose file before it is tested on a volunteer's node (read only, starts nothing). " +
			"Lists every setting that would be removed (mounts of the node's files, the Docker socket, published ports, " +
			"host networking, privileges, builds) with the reason, and returns the safe version of the file.",
		Params: Map{"type": "object", "additionalProperties": false, "required": []string{"path"}, "properties": Map{
			"path": Map{"type": "string", "maxLength": 1024, "description": "The compose file, relative to the workspace root, for example docker-compose.yml."}}}}}
	gatewayToolNeeds["compose_check"] = []string{"read_file"}
	registerGatewayToolkit("compose-lab", composeToolkitVersion, tools, map[string]gatewayToolHandler{"compose_check": composeCheck})
	// Offered wherever the node file tools are: it only reads one file through read_file.
	toolkitGates["compose-lab"] = func(g *Gateway) bool { return g.toolOffered(workspaceTools["read_file"]) }
}

// parseComposeText decodes compose text (YAML or JSON) into a document. It returns a short reason when the text is
// not a mapping at the top.
//
// SECURITY: the decoder builds only maps, lists and scalars (no custom types, CWE-502), refuses repeated keys and
// excessive aliasing; a panic inside the library is turned into an error (fail closed, CWE-755).
func parseComposeText(text string) (doc Map, problem string) {
	defer func() {
		if recover() != nil {
			doc, problem = nil, "the file could not be read as YAML"
		}
	}()
	var raw any
	if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
		// The library's message can quote the file; give its first line only, cleaned and short.
		line, _, _ := strings.Cut(err.Error(), "\n")
		return nil, "the file is not valid YAML: " + cleanText(line, 160)
	}
	doc, isMap := raw.(Map)
	if !isMap {
		return nil, "the file is not a compose document (it must start with a mapping that has `services`)"
	}
	return doc, ""
}

// composeCheck runs compose_check {path}. See the file header for the contract and controls.
func composeCheck(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	path, _ := c.args["path"].(string)
	if path == "" {
		return editErr("invalid_argument", "path is required: the compose file, relative to the workspace root")
	}
	got, e := editSub(g, c, "compose_check")("read_file", Map{"path": path, "length": editMaxFileBytes})
	if e != nil {
		if e.code == "tool_error" {
			return editErr("read_failed", "could not read the file (it may not exist or not be text); check the path with find_files")
		}
		return nil, false, e
	}
	if eof, _ := got["eof"].(bool); !eof {
		return editErr("file_too_large", "the file is larger than 256 KB; a compose file for a test must be smaller")
	}
	text, _ := got["text"].(string)
	doc, problem := g.readComposeText(c.ctx, text) // in the confined process with GATEWAY_EXEC_GATEWAY=readonly
	if problem != "" {
		return editErr("invalid_compose", problem)
	}
	safe, findings, verdict := sanitizeCompose(doc)
	res := Map{"path": path, "verdict": verdict, "findings": findings.list}
	if findings.truncated {
		res["findings_truncated"] = true
	}
	switch verdict {
	case "refused":
		res["note"] = "Nothing in this file can be tested: see the findings."
	case "changed":
		res["note"] = "Some settings were removed or changed. Only the sanitized version can be tested on a node; check that the stack still makes sense without them."
	default:
		res["note"] = "The file needs no change. The sanitized version adds the limits and the isolation every test stack gets."
	}
	if safe != nil {
		services, _ := safe["services"].(Map)
		names := make([]string, 0, len(services))
		for n := range services {
			names = append(names, n)
		}
		sort.Strings(names)
		res["services"], res["sanitized"] = names, safe
	}
	return res, false, nil
}

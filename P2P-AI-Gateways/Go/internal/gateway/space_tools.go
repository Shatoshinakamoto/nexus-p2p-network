package gateway

// space_tools.go -- the `space` gateway toolkit (plan row PSB-16): a model in an agent run opens a workspace on a
// provider's machine (spaces.go), writes files, runs commands, looks at the page a server gives there, and closes it.
//
// Inputs: tool arguments written by a model (untrusted) and the answers of the provider's broker (untrusted).
// Outputs: tool results marked untrusted; the workspace is the run owner's own, so the person sees it on the
// Workspaces page and can open its preview.
//
// SECURITY controls (NIST AC-3, AC-6; OWASP LLM01, LLM06):
//   - Off unless the operator sets GATEWAY_SPACES_AGENTS=true on top of GATEWAY_SPACES: lending workspaces to people
//     does not lend them to models.
//   - Opening, writing, running and closing wait for the run owner's approval of each call.
//   - A run reaches only the workspaces it opened itself, so a model told by a page to do so cannot touch the
//     person's own or another run's (CWE-639). Outside agent runs (MCP sessions) every call is refused.
//   - The provider must meet the run's trust level at every call, which rises once a connector's data is in the
//     conversation (NIST AC-4).
//   - A workspace opened here has no internet and no secrets; it is a container, never compose or a virtual machine.
//   - The tools count as the place "provider" (tool_route.go), so a person who switches that place off gets none.
//   - Results are bounded before they reach the model (CWE-400).
//
// Dependencies: Go standard library only.

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	spaceToolkit        = "space"
	spaceToolkitVersion = "1.0.0"
	spaceToolTimeout    = 5 * time.Minute
	spaceToolMaxExecS   = 270      // below spaceToolTimeout, so the command's own end is what the model reads
	spaceToolMaxText    = 32 << 10 // of a command's output, a file or a page, per call
	spaceToolMaxWrite   = 256 << 10
	spaceToolTTL        = 3600
	spaceToolMaxTTL     = 4 * 3600
	spaceToolIdle       = 900
)

// spaceAgents reports whether models may use workspaces on this gateway.
func (g *Gateway) spaceAgents() bool { return g.spaces != nil && g.Cfg.SpacesAgents }

func init() {
	text := func(n int, desc string) Map { return Map{"type": "string", "maxLength": n, "description": desc} }
	id := text(40, "The space_id that space_open returned in this run.")
	file := text(1024, "File, relative to /workspace.")
	obj := func(required []string, props Map) Map {
		return Map{"type": "object", "additionalProperties": false, "required": required, "properties": props}
	}
	tools := []workspaceTool{
		{Name: "space_open", Write: true,
			Desc: "Open a new workspace (a closed container with no internet) on a provider's machine, from a registry image. Needs the user's approval.",
			Params: obj([]string{"image"}, Map{
				"image": text(200, "Registry image with a shell, for example node:22-alpine or python:3.13-slim."),
				"title": text(80, "Name the user sees."),
				"ttl_s": Map{"type": "integer", "minimum": 60, "maximum": spaceToolMaxTTL, "description": "Seconds until it is removed (default 3600)."},
			})},
		{Name: "space_exec", Write: true,
			Desc: "Run one shell command line in your workspace. Start a server with background, then read its page with space_page. Needs the user's approval.",
			Params: obj([]string{"space_id", "command"}, Map{
				"space_id":   id,
				"command":    text(16<<10, "Shell command line, run in /workspace."),
				"timeout_s":  Map{"type": "integer", "minimum": 1, "maximum": spaceToolMaxExecS, "description": "Default 60."},
				"background": text(32, "Short job name: keep running after the call returns (servers)."),
			})},
		{Name: "space_write", Write: true,
			Desc:   "Write a text file in your workspace, replacing it. Needs the user's approval.",
			Params: obj([]string{"space_id", "path", "text"}, Map{"space_id": id, "path": file, "text": text(spaceToolMaxWrite, "The whole file.")})},
		{Name: "space_read",
			Desc:   "Read the start of a file of your workspace (at most 32 KB).",
			Params: obj([]string{"space_id", "path"}, Map{"space_id": id, "path": file})},
		{Name: "space_page",
			Desc: "Fetch a page from a server running in your workspace, by its port. Only GET; no internet is reached.",
			Params: obj([]string{"space_id", "port"}, Map{"space_id": id,
				"port": Map{"type": "integer", "minimum": 1, "maximum": 65535},
				"path": text(1024, "Address on the server, starting with / (default /).")})},
		{Name: "space_close", Write: true,
			Desc:   "Remove your workspace and everything in it. Needs the user's approval.",
			Params: obj([]string{"space_id"}, Map{"space_id": id})},
	}
	registerGatewayToolkit(spaceToolkit, spaceToolkitVersion, tools, map[string]gatewayToolHandler{
		"space_open": spaceToolOpen, "space_exec": spaceToolExec, "space_write": spaceToolWrite,
		"space_read": spaceToolRead, "space_page": spaceToolPage, "space_close": spaceToolClose,
	})
	toolkitGates[spaceToolkit] = (*Gateway).spaceAgents
}

// spaceToolFail is a refusal the model reads and can act on.
func spaceToolFail(code, msg string) (Map, bool, *apiErr) {
	return Map{"error": Map{"code": code, "message": msg}}, true, nil
}

func spaceToolErr(e *apiErr) (Map, bool, *apiErr) { return spaceToolFail(e.code, e.msg) }

// spaceToolCaller returns the store when this call may use workspaces at all.
//
// SECURITY: checked at every call: the switch, the key's right to spaces, and that an agent run is calling
// (NIST AC-3). The run is the scope a workspace is bound to.
func spaceToolCaller(g *Gateway, c *toolCall) (*spaceStore, *apiErr) {
	if !g.spaceAgents() {
		return nil, newErr(404, "this gateway does not offer workspaces to models (GATEWAY_SPACES_AGENTS)", "spaces_off")
	}
	if !g.spaceAllowed(c.key) {
		return nil, newErr(403, "this gateway offers workspaces to other keys only", "spaces_not_allowed")
	}
	if c.scope == "" || !g.agents.has(c.scope) {
		return nil, newErr(403, "workspaces work only in agent runs, where each change is approved", "spaces_not_allowed")
	}
	return g.spaces, nil
}

// spaceToolRec returns the workspace named by space_id if this run opened it and its provider still meets the run's
// trust level.
func spaceToolRec(g *Gateway, c *toolCall) (*spaceStore, *spaceRec, *apiErr) {
	s, e := spaceToolCaller(g, c)
	if e != nil {
		return nil, nil, e
	}
	id, _ := c.args["space_id"].(string)
	rec, e := s.find(c.key, id)
	if e != nil {
		return nil, nil, e
	}
	s.mu.Lock()
	scope, peer, origin := rec.Scope, rec.Peer, rec.origin
	s.mu.Unlock()
	// SECURITY: another run's or the person's own workspace looks exactly like none (CWE-639, CWE-204).
	if scope != c.scope {
		return nil, nil, newErr(404, "there is no such space", "not_found")
	}
	a := g.attach
	a.mu.Lock()
	fine := a.spacePeerOK(a.peers[peer], c.need, origin)
	a.mu.Unlock()
	if !fine {
		return nil, nil, newErr(409, "the provider of this space does not meet what this run requires now", "space_unavailable")
	}
	return s, rec, nil
}

// spaceToolWait waits until rec is no longer starting and says how it stands.
func spaceToolWait(c *toolCall, s *spaceStore, rec *spaceRec) (Map, bool, *apiErr) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		s.mu.Lock()
		state, code, msg := rec.State, rec.Code, rec.Message
		s.mu.Unlock()
		switch state {
		case "open":
			return Map{"space_id": rec.ID, "state": "open", "folder": "/workspace", "network": "none"}, false, nil
		case "starting":
		default:
			return spaceToolFail(code, msg)
		}
		select {
		case <-tick.C:
		case <-c.ctx.Done():
			return Map{"space_id": rec.ID, "state": "starting",
				"note": "still starting; space_exec answers space_starting until it is open"}, false, nil
		}
	}
}

func spaceToolOpen(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	s, e := spaceToolCaller(g, c)
	if e != nil {
		return spaceToolErr(e)
	}
	ttl := float64(spaceToolTTL)
	if v, isNum := c.args["ttl_s"].(float64); isNum {
		ttl = min(max(v, 60), spaceToolMaxTTL)
	}
	// SECURITY: a fixed set of fields, so a model cannot ask for another kind, a saved copy, data sets or a join.
	b := Map{"image": c.args["image"], "ttl_s": ttl, "idle_s": float64(spaceToolIdle)}
	if v, isStr := c.args["title"].(string); isStr && v != "" {
		b["title"] = v
	}
	out, e := s.start(c.key, b, c.need, c.scope)
	if e != nil {
		return spaceToolErr(e)
	}
	id, _ := out["id"].(string)
	rec, e := s.find(c.key, id)
	if e != nil {
		return spaceToolErr(e)
	}
	return spaceToolWait(c, s, rec)
}

// spaceToolCut keeps at most spaceToolMaxText bytes, the end of a command's output or the start of a file.
func spaceToolCut(s string, tail bool) (string, bool) {
	if len(s) <= spaceToolMaxText {
		return strings.ToValidUTF8(s, "\uFFFD"), false
	}
	if tail {
		s = s[len(s)-spaceToolMaxText:]
	} else {
		s = s[:spaceToolMaxText]
	}
	return strings.ToValidUTF8(s, "\uFFFD"), true
}

func spaceToolExec(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	s, rec, e := spaceToolRec(g, c)
	if e != nil {
		return spaceToolErr(e)
	}
	b := Map{"command": c.args["command"], "timeout_s": float64(60)}
	if v, isNum := c.args["timeout_s"].(float64); isNum {
		b["timeout_s"] = min(v, spaceToolMaxExecS)
	}
	if v, isStr := c.args["background"].(string); isStr && v != "" {
		b["background"] = v
	}
	args, secs, e := parseSpaceExec(b)
	if e != nil {
		return spaceToolErr(e)
	}
	res, e := s.op(c.ctx, rec, "exec", args, time.Duration(secs)*time.Second+20*time.Second)
	if e != nil {
		return spaceToolErr(e)
	}
	out := spaceExecView(res)
	delete(out, "object")
	if text, isStr := out["output"].(string); isStr {
		cut, was := spaceToolCut(text, true)
		out["output"], out["truncated"] = cut, was || out["truncated"] == true
	}
	code, _ := out["exit_code"].(int)
	return out, code != 0 || out["timed_out"] == true, nil
}

func spaceToolWrite(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	s, rec, e := spaceToolRec(g, c)
	if e != nil {
		return spaceToolErr(e)
	}
	name, _ := c.args["path"].(string)
	p, e := spaceArgPath(name, false)
	if e != nil {
		return spaceToolErr(e)
	}
	text, isStr := c.args["text"].(string)
	if !isStr || len(text) > spaceToolMaxWrite {
		return spaceToolFail("invalid_arguments", "text must be a string of at most "+strconv.Itoa(spaceToolMaxWrite)+" bytes")
	}
	args := Map{"path": p, "data_b64": base64.StdEncoding.EncodeToString([]byte(text)), "append": false}
	if _, e := s.op(c.ctx, rec, "put", args, time.Minute); e != nil {
		return spaceToolErr(e)
	}
	return Map{"path": p, "size": len(text)}, false, nil
}

func spaceToolRead(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	s, rec, e := spaceToolRec(g, c)
	if e != nil {
		return spaceToolErr(e)
	}
	name, _ := c.args["path"].(string)
	p, e := spaceArgPath(name, false)
	if e != nil {
		return spaceToolErr(e)
	}
	res, e := s.op(c.ctx, rec, "get", Map{"path": p, "offset": float64(0), "length": float64(spaceToolMaxText)}, time.Minute)
	if e != nil {
		return spaceToolErr(e)
	}
	b64, _ := res["data_b64"].(string)
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(data) > spaceToolMaxText {
		return spaceToolFail("node_error", "the provider gave an answer that is not valid")
	}
	if !spaceToolIsText(data) {
		return spaceToolFail("not_text", "this is not a text file")
	}
	return Map{"path": p, "text": strings.ToValidUTF8(string(data), ""), "truncated": res["eof"] != true}, false, nil
}

// spaceToolIsText allows a text that was cut in the middle of its last character.
func spaceToolIsText(b []byte) bool {
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	return utf8.Valid(b) && !strings.ContainsRune(string(b), 0)
}

func spaceToolPage(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	s, rec, e := spaceToolRec(g, c)
	if e != nil {
		return spaceToolErr(e)
	}
	port, isNum := c.args["port"].(float64)
	if !isNum || port != float64(int(port)) || port < 1 || port > 65535 {
		return spaceToolFail("invalid_arguments", "port must be a whole number from 1 to 65535")
	}
	path, _ := c.args["path"].(string)
	if path == "" {
		path = "/"
	}
	// SECURITY: a path of the space's own server only, on one line (CWE-93, CWE-918).
	if !strings.HasPrefix(path, "/") || len(path) > 1024 || strings.ContainsFunc(path, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return spaceToolFail("invalid_arguments", "path must start with / and hold no spaces or line breaks (percent-encode them)")
	}
	args := Map{"port": port, "method": "GET", "path": path, "headers": []any{}}
	res, e := s.op(c.ctx, rec, "http", args, 100*time.Second)
	if e != nil {
		return spaceToolErr(e)
	}
	status, _ := res["status"].(float64)
	b64, _ := res["body_b64"].(string)
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || status != float64(int(status)) || status < 100 || status > 599 {
		return spaceToolFail("node_error", "the provider gave an answer that is not valid")
	}
	out := Map{"status": int(status), "size": len(data)}
	head := data[:min(len(data), spaceToolMaxText)]
	if spaceToolIsText(head) {
		out["body"], out["truncated"] = strings.ToValidUTF8(string(head), ""), len(data) > len(head)
	} else {
		out["note"] = "the answer is not text"
	}
	return out, status >= 400, nil
}

func spaceToolClose(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	s, rec, e := spaceToolRec(g, c)
	if e != nil {
		return spaceToolErr(e)
	}
	s.close(rec, "agent run "+c.scope)
	return Map{"space_id": rec.ID, "closed": true}, false, nil
}

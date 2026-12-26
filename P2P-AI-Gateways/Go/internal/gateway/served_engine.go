// served_engine.go — which engine kind served a chat answer (IDE HX-12 / I8a, owner goals G-07 and G-16).
//
// Purpose: /v1/chat/completions (and the Ollama-style /api/chat and /api/generate, and /v1/completions) report
// "served_model_engine" on the final answer: in the non-stream body and in the last stream chunk before [DONE] (the
// response headers leave before a node is picked, so a header cannot carry it). Agent runs already record the same
// value (agent_runs.go ServedEngine).
//
// Security: the value is the engine KIND only ("ollama" or "nexus-proxy"), never a node name, address or id
// (CWE-200, the same rule as the job view in server.go). It is read from the gateway's own job record (set by
// served() from the attached node's registry entry), never from anything the node put in its answer (CWE-345).
package gateway

import "encoding/json"

// jobEngine returns the engine kind that served job j. Nodes that report no engine are Ollama nodes (the engine
// every pre-NR-1 node runs), the same default agent runs use (agent_runs_exec.go completeOnceEngine).
func (g *Gateway) jobEngine(j *job) string {
	if j == nil {
		return ""
	}
	g.mu.Lock()
	e := j.ModelEngine
	g.mu.Unlock()
	if e == "" {
		e = "ollama"
	}
	return e
}

// withEngine adds "served" and "served_model_engine" (client_selection.go) to one SSE "data: {...}\n\n" event (the final chunk). An event that does not
// parse is returned unchanged.
func (s *streamOut) withEngine(event string) string {
	sv := s.g.servedOf(s.j, s.c)
	const pre, post = "data: ", "\n\n"
	if sv.Engine == "" || len(event) < len(pre)+len(post) || event[:len(pre)] != pre {
		return event
	}
	var m Map
	if json.Unmarshal([]byte(event[len(pre):len(event)-len(post)]), &m) != nil {
		return event
	}
	sv.stamp(m)
	b, _ := json.Marshal(m)
	return pre + string(b) + post
}

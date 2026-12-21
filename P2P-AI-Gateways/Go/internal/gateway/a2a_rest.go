// a2a_rest.go serves the HTTP+JSON binding of the opt-in A2A 1.0 facade (spec section 11; a2a.go has the shared
// operations and the JSON-RPC binding). Routes, all under /a2a/rest, all authenticated:
//
//	POST /message:send                 SendMessage           -> SendMessageResponse {"task": ...}
//	POST /message:stream               SendStreamingMessage  -> text/event-stream of StreamResponse
//	GET  /tasks                        ListTasks (query: contextId, status, pageSize, pageToken, includeArtifacts, ...)
//	GET  /tasks/{id}                   GetTask
//	POST /tasks/{id}:cancel            CancelTask
//	GET  /tasks/{id}:subscribe         SubscribeToTask       -> text/event-stream of StreamResponse
//	GET  /extendedAgentCard            ExtendedAgentCardNotConfigured
//	POST|GET     /tasks/{id}/pushNotificationConfigs        create / list (GATEWAY_A2A_PUSH; else PushNotificationNotSupported)
//	GET|DELETE   /tasks/{id}/pushNotificationConfigs/{cid}  get / delete (a2a_push.go)
//
// Inputs / trust boundaries: the path, query and body are untrusted client input; the same controls as the
// JSON-RPC binding apply (a2a.go header). Errors are AIP-193 objects with a google.rpc.ErrorInfo detail whose
// domain is a2a-protocol.org (spec section 11.6); the message is a fixed text (CWE-209).
//
// Dependencies: Go standard library only.
package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// a2aRESTTaskRe is /tasks/{id} with an optional :cancel or :subscribe verb; ids are run ids (a2aGet checks them).
var a2aRESTTaskRe = regexp.MustCompile(`^/tasks/([^/:]{1,64})(:cancel|:subscribe)?$`)

// a2aREST serves the /a2a/rest routes.
func (g *Gateway) a2aREST(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if ve := a2aCheckVersion(r); ve != nil {
		return restErr(w, ve)
	}
	p, m := strings.TrimPrefix(r.URL.Path, a2aRESTPrefix), r.Method
	switch {
	case p == "/message:send" || p == "/message:stream":
		if m != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		body, ae := readA2ABody(w, r, g.Cfg.MaxBodyBytes)
		if ae != nil {
			return restErr(w, ae)
		}
		sp, ae := g.parseSendParams(body)
		if ae != nil {
			return restErr(w, ae)
		}
		stream := p == "/message:stream"
		if stream {
			sp.returnImmediate = true
		}
		run, ae := g.a2aSend(r, k, sp)
		if ae != nil {
			if ae.api != nil {
				return ae.api
			}
			return restErr(w, ae)
		}
		if stream {
			return g.a2aStream(w, r, k, run.ID, func(sr Map) any { return sr })
		}
		if !sp.returnImmediate {
			g.a2aWait(r, run.ID)
		}
		cur, ae := g.a2aGet(k, run.ID)
		if ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, Map{"task": g.a2aTask(cur, true)})
	case p == "/tasks":
		if m != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		q := Map{}
		for key, vals := range r.URL.Query() {
			if key == "A2A-Version" {
				continue
			}
			if len(vals) != 1 {
				return restErr(w, newA2AErr(a2aErrInvalidParams, "each query parameter may appear once"))
			}
			q[key] = vals[0]
		}
		lp, ae := parseListParams(q)
		if ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, g.a2aList(k, lp))
	case p == "/extendedAgentCard":
		return restErr(w, newA2AErr(a2aErrExtendedCard, "this agent has no extended card"))
	case strings.Contains(p, "/pushNotificationConfigs"):
		if g.a2aPush == nil {
			return restErr(w, newA2AErr(a2aErrPushNotSupported, "push notifications are not supported"))
		}
		return g.a2aPushREST(w, r, k, p)
	}
	sm := a2aRESTTaskRe.FindStringSubmatch(p)
	if sm == nil {
		return newErr(404, "not found", "not_found")
	}
	switch verb := sm[2]; {
	case verb == "" && m == http.MethodGet:
		run, ae := g.a2aGet(k, sm[1])
		if ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, g.a2aTask(run, true))
	case verb == ":cancel" && m == http.MethodPost:
		// The body may carry metadata only; it is read (bounded) and otherwise ignored.
		if _, ae := readA2ABody(w, r, 64<<10); ae != nil && ae.code != a2aErrInvalidRequest {
			return restErr(w, ae)
		}
		run, ae := g.a2aCancel(r, k, sm[1])
		if ae != nil {
			if ae.api != nil {
				return ae.api
			}
			return restErr(w, ae)
		}
		return restOK(w, g.a2aTask(run, true))
	case verb == ":subscribe" && m == http.MethodGet:
		run, ae := g.a2aGet(k, sm[1])
		if ae != nil {
			return restErr(w, ae)
		}
		if a2aTerminalState(g.a2aState(run)) {
			return restErr(w, newA2AErr(a2aErrUnsupportedOp, "the task has finished"))
		}
		return g.a2aStream(w, r, k, run.ID, func(sr Map) any { return sr })
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// readA2ABody reads a JSON object body of at most limit bytes. An empty body is an InvalidRequest (callers that
// allow one check for that code).
func readA2ABody(w http.ResponseWriter, r *http.Request, limit int64) (Map, *a2aErr) {
	r.Body = http.MaxBytesReader(w, r.Body, limit) // streaming cap (CWE-770)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, newA2AErr(a2aErrInvalidParams, "request too large")
		}
		return nil, newA2AErr(a2aErrInvalidRequest, "unreadable body")
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, newA2AErr(a2aErrInvalidRequest, "empty body")
	}
	var m Map
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, newA2AErr(a2aErrParse, "Invalid JSON payload")
	}
	return m, nil
}

// restOK writes a 200 with the A2A media type (spec section 14.1.1).
func restOK(w http.ResponseWriter, body any) *apiErr {
	send(w, 200, body, map[string]string{"Content-Type": "application/a2a+json"})
	return nil
}

// restErr writes an A2A error in the AIP-193 form (spec section 11.6).
func restErr(w http.ResponseWriter, ae *a2aErr) *apiErr {
	status, grpc, reason := a2aHTTP(ae.code)
	e := Map{"code": status, "status": grpc, "message": ae.msg}
	if reason != "" {
		e["details"] = []any{Map{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "a2a-protocol.org"}}
	}
	send(w, status, Map{"error": e}, map[string]string{"Content-Type": "application/a2a+json"})
	return nil
}

// a2aPushConfigsRe is /tasks/{id}/pushNotificationConfigs with an optional /{configId}.
var a2aPushConfigsRe = regexp.MustCompile(`^/tasks/([^/:]{1,64})/pushNotificationConfigs(?:/(push_[0-9a-f]{24}))?$`)

// a2aPushREST serves the push config routes of the HTTP+JSON binding (push on).
func (g *Gateway) a2aPushREST(w http.ResponseWriter, r *http.Request, k *APIKey, p string) *apiErr {
	sm := a2aPushConfigsRe.FindStringSubmatch(p)
	if sm == nil {
		return restErr(w, newA2AErr(a2aErrTaskNotFound, "push notification config not found"))
	}
	task, cid := sm[1], sm[2]
	switch {
	case cid == "" && r.Method == http.MethodPost:
		body, ae := readA2ABody(w, r, 64<<10) // SECURITY: a config is small; bounded read (CWE-770)
		if ae != nil {
			return restErr(w, ae)
		}
		res, ae := g.a2aPushCreate(k, task, body)
		if ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, res)
	case cid == "" && r.Method == http.MethodGet:
		res, ae := g.a2aPushList(k, task)
		if ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, res)
	case cid != "" && r.Method == http.MethodGet:
		res, ae := g.a2aPushGet(k, task, cid)
		if ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, res)
	case cid != "" && r.Method == http.MethodDelete:
		if ae := g.a2aPushDelete(k, task, cid); ae != nil {
			return restErr(w, ae)
		}
		return restOK(w, Map{})
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

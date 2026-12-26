// engine_refusal.go - tells "the engine will not take this request" apart from "the engine is broken" (NODE-SPEC 3.3).
//
// Purpose: a picture sent to a text-only model, or tools sent to an engine that has none, can never work, however often
// it is sent. The node used to report every engine error as `internal`; the gateway then blamed the node, tried the
// others and answered 502. Such a request now ends as `invalid_argument`, which the gateway turns into a 400.
//
// Inputs: the engine's HTTP status, the job's own messages, and the capabilities in the engine's /api/show answer (read
// only after a failure, so a good request costs nothing extra). Output: a yes or no.
// Security: the engine's error text is never read or passed on (CWE-209); /api/show is read with the size and time
// limits of model_info.go and through its allow-list (CWE-20, CWE-400); when in doubt the answer is no, which keeps the
// old behaviour.
// Dependencies: standard library only.
package node

import (
	"errors"
	"net/http"
	"slices"
)

// refusesRequest reports whether err, the error of a job that produced no text, is about the request itself: the engine
// answered 400, 422 or 501 (a route or feature it does not have), or it failed in another way on pictures or tools
// that the model does not list among its capabilities.
func (o *Ollama) refusesRequest(err error, model string, body map[string]any) bool {
	var he *HTTPError
	if !errors.As(err, &he) {
		return false // no answer at all: a fault of the engine or the network
	}
	switch he.Status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusNotImplemented:
		return true
	}
	need := []string{}
	if hasImages(body) {
		need = append(need, "vision")
	}
	if t, _ := body["tools"].([]any); len(t) > 0 {
		need = append(need, "tools")
	}
	if len(need) == 0 || he.Status < 500 || IsNativeModel(model) {
		return false
	}
	raw, err := o.Show(model, modelInfoTimeout)
	if err != nil {
		return false
	}
	have, _ := reduceModelInfo(raw)["capabilities"].([]string)
	if len(have) == 0 {
		return false // an older engine that lists none
	}
	return slices.ContainsFunc(need, func(c string) bool { return !slices.Contains(have, c) })
}

// hasImages reports whether a message of the job carries a picture (Ollama's messages[].images).
func hasImages(body map[string]any) bool {
	msgs, _ := body["messages"].([]any)
	return slices.ContainsFunc(msgs, func(m any) bool {
		msg, _ := m.(map[string]any)
		img, _ := msg["images"].([]any)
		return len(img) > 0
	})
}

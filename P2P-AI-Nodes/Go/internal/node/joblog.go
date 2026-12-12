package node

// joblog.go - the node's job log lines (NODE-SPEC section 12, request attribution): one line when a run_inference job
// is accepted, with the job id and the gateway's request id (gateway_request_id, the X-Request-Id the client got), and
// one line when any job's terminal event is posted, with the outcome. With these an operator can follow one request
// from the client through the gateway's access log to the node.
//
// Inputs / trust boundaries: the values come from a verified (signed) gateway command, but are still treated as
// untrusted text before they reach the log.
//
// SECURITY controls:
//   - CWE-117 / CWE-113: the request id is kept only when it matches ^[A-Za-z0-9._:-]{1,64}$; the job id and error
//     code are cleaned of control and format characters and cut (activityText), so no value can start a fake line.
//   - CWE-532: never a prompt, answer, file, tool argument, key or token; only ids and outcome codes (NIST AU-3).
//   - Shared vectors spec/vectors.json "job_log" keep all five nodes on the same rule.
//
// Dependencies: Go standard library only.

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"log/slog"
	"regexp"
	"sync"
	"time"
)

// JobLogJSON and JobLogPeerID are set once by cmd/p2pnode before work starts (PRC-E-11, --log-json). With JobLogJSON
// off (default) the job lines are the plain text lines above, unchanged.
var (
	JobLogJSON   bool
	JobLogPeerID string
)

// maxJobLogCtx bounds the per-job context kept for the ended line (CWE-770); an excess job just logs fewer fields.
const maxJobLogCtx = 4096

type jobLogCtx struct {
	digest, stage, request string
	start                  time.Time
}

var (
	jobLogMu  sync.Mutex
	jobLogMap = map[string]jobLogCtx{}
	idRe      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	digestRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// jobLogNote remembers the digest, stage id and start time of an accepted job for its ended line.
// SECURITY: values are allow-list checked (CWE-117, CWE-20): a digest is 64 lower-case hex, a stage id the id charset.
func jobLogNote(jobID string, body map[string]any) {
	c := jobLogCtx{start: time.Now(), request: gatewayRequestID(body["gateway_request_id"])}
	if d, _ := body["model_digest"].(string); digestRe.MatchString(d) {
		c.digest = d
	}
	if s, _ := body["stage_id"].(string); idRe.MatchString(s) {
		c.stage = s
	}
	jobLogMu.Lock()
	defer jobLogMu.Unlock()
	if len(jobLogMap) < maxJobLogCtx {
		jobLogMap[jobID] = c
	}
}

// jobLogEventID is a fresh 64-bit random id so one log record can be named in a report (PRC-E-11).
func jobLogEventID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "evt-" + hex.EncodeToString(b)
}

// jobLogAttrs builds the structured fields: event_id, peer_id, job_id, stage_id, model_digest and timings.
// Never a prompt, answer or token (CWE-532); the job id is cleaned like the plain line.
func jobLogAttrs(jobID string, accepted, ended map[string]any) []any {
	a := []any{"event_id", jobLogEventID(), "peer_id", JobLogPeerID, "job_id", activityText(jobID, 64)}
	jobLogMu.Lock()
	c, ok := jobLogMap[jobID]
	if ended != nil {
		delete(jobLogMap, jobID)
	}
	jobLogMu.Unlock()
	if ok {
		if c.stage != "" {
			a = append(a, "stage_id", c.stage)
		}
		if c.digest != "" {
			a = append(a, "model_digest", c.digest)
		}
		if c.request != "" {
			a = append(a, "gateway_request_id", c.request)
		}
		if ended != nil {
			a = append(a, "duration_ms", time.Since(c.start).Milliseconds())
		}
	}
	for _, f := range [...]string{"load_duration", "prompt_eval_duration", "eval_duration"} {
		if v, ok := ended[f].(int64); ok { // set by addBackendTimings, already range-checked
			a = append(a, f+"_ns", v)
		}
	}
	if v, ok := ended["tokens"]; ok && ended != nil {
		a = append(a, "tokens", v)
	}
	return a
}

var gatewayRequestIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// gatewayRequestID returns the run_inference body's gateway_request_id when it is a string the allow-list accepts,
// else "" (left out of the log).
func gatewayRequestID(v any) string {
	s, ok := v.(string)
	if !ok || !gatewayRequestIDRe.MatchString(s) {
		return ""
	}
	return s
}

// logJobAccepted writes the line for an accepted run_inference job.
func logJobAccepted(jobID string, body map[string]any) {
	rid := gatewayRequestID(body["gateway_request_id"])
	if rid == "" {
		rid = "-"
	}
	msg := "job " + activityText(jobID, 64) + " accepted (gateway request " + rid + ")"
	if JobLogJSON {
		jobLogNote(jobID, body)
		slog.Info(msg, jobLogAttrs(jobID, body, nil)...) // PRC-E-11: structured fields, JSON mode only
		return
	}
	log.Print(msg)
}

// logJobEnded writes the line for a job's terminal event: "completed" or the error code.
func logJobEnded(jobID string, ev map[string]any) {
	outcome := "completed"
	if t, _ := ev["type"].(string); t == "error" {
		outcome = "error unknown"
		if e, ok := ev["error"].(map[string]any); ok {
			if c, _ := e["code"].(string); activityText(c, 40) != "" {
				outcome = "error " + activityText(c, 40)
			}
		}
	}
	msg := "job " + activityText(jobID, 64) + " ended: " + outcome
	if JobLogJSON {
		slog.Info(msg, jobLogAttrs(jobID, nil, ev)...)
		return
	}
	log.Print(msg)
}

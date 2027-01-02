package node

// media_flow_job.go -- media tool jobs, kind "flow" (docs/features/media-jobs.md, "Tool jobs"): the node gets a
// flow of NEXUS's sound, speech and picture tools with the person's files inside the signed command, runs it on the
// local NEXUS runtime with keep=false, checks the signed marks and returns the files. Nothing of the customer is
// written to disk by the node, and the runtime keeps no file or output of the job.
//
// Inputs / trust boundaries: the command's flow and files (UNTRUSTED, checked here although the gateway checked
// them); the runtime's answers (UNTRUSTED). Outputs: one command result
// {"media_flow": {"results": [{name, format, data_b64, sha256}]}} or a fixed code and reason.
//
// Security controls:
//   - Off unless media_kinds has "flow"; only tools the runtime reports ready (CWE-636, NIST CM-7).
//   - The locked child-safety rule reads every text in the flow (spoken lines, names) on the node too.
//   - At most 8 inputs, 16 MiB in and out; sizes checked before decoding; executor slot, wall time and cancel as
//     for other media jobs (CWE-400, CWE-770).
//   - The runtime's job id is checked before it goes into a URL path (CWE-22, CWE-918).
//   - Sound and picture results need a valid AI or edit mark of this runtime's key (CWE-345, CWE-347).
//   - Runtime text never reaches the gateway or the logs (CWE-209, CWE-117).
//
// Dependencies: Go standard library only.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	mediaFlowFormat    = "nexus-media-flow-v1"
	mediaFlowMaxSteps  = 32
	mediaFlowMaxInputs = 8
	mediaFlowMaxBytes  = 16 << 20
)

// MediaFlowTimeout bounds one tool job; MediaFlowPoll is the pause between two questions to the runtime. Variables
// so tests can shorten them.
var (
	MediaFlowTimeout = 15 * time.Minute
	MediaFlowPoll    = time.Second
)

var (
	mediaFlowTools = []string{"sound.clean", "sound.level", "sound.speed", "sound.mix", "speech.words", "speech.edit",
		"speech.captions", "speech.clips", "speech.cutlist", "speech.say", "speech.dub", "picture.enlarge",
		"picture.cutout", "picture.erase"}
	mediaFlowNameRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	mediaFlowJobRe  = regexp.MustCompile(`^flow_[0-9a-f]{32}$`)
	mediaResultRe   = regexp.MustCompile(`^[a-z0-9_:.-]{1,64}$`)
)

// refreshMediaTools reads which flow tools the runtime has ready (called with the signing key). Any failure keeps
// no tool (fail closed).
func (l *nativeLane) refreshMediaTools(ctx context.Context) {
	if !contains(l.mediaKinds, "flow") {
		return
	}
	m, err := l.x.c.JSONCtx(ctx, "GET", "/v1/nexus/media/tools", nil, l.x.auth)
	if err != nil {
		l.mediaTools.Store(nil)
		return
	}
	tools := readyMediaTools(m)
	l.mediaTools.Store(&tools)
}

// readyMediaTools keeps the known tools that are ready. Picture tools also need the runtime's picture check.
// SECURITY: untrusted runtime output; ids outside the fixed list are dropped (CWE-20).
func readyMediaTools(m map[string]any) []string {
	var out []string
	list, _ := m["tools"].([]any)
	for _, x := range list {
		t, _ := x.(map[string]any)
		id := str(t, "id")
		if t["ready"] != true || !slices.Contains(mediaFlowTools, id) || slices.Contains(out, id) ||
			(strings.HasPrefix(id, "picture.") && m["pictures_ready"] != true) {
			continue
		}
		out = append(out, id)
	}
	return out
}

// mediaFlowJob is a checked tool job.
type mediaFlowJob struct {
	JobID  string
	Flow   map[string]any
	Inputs map[string]string // name -> base64
}

// parseMediaFlowJob checks a flow command against the tools this node offers; it returns a short fixed reason.
func parseMediaFlowJob(b map[string]any, tools []string) (*mediaFlowJob, string) {
	q := &mediaFlowJob{JobID: str(b, "job_id"), Inputs: map[string]string{}}
	if !mediaJobIDRe.MatchString(q.JobID) {
		return nil, "bad_job_id"
	}
	q.Flow = sub(b, "flow")
	steps, _ := q.Flow["steps"].([]any)
	if str(q.Flow, "format") != mediaFlowFormat || len(steps) == 0 || len(steps) > mediaFlowMaxSteps {
		return nil, "bad_flow"
	}
	for _, s := range steps {
		step, _ := s.(map[string]any)
		if !slices.Contains(tools, str(step, "tool")) {
			return nil, "media_tool_missing"
		}
	}
	in := sub(b, "inputs")
	if len(in) > mediaFlowMaxInputs {
		return nil, "bad_inputs"
	}
	total := 0
	for name, v := range in {
		s, _ := v.(string)
		// SECURITY: the size is bounded before anything is decoded (CWE-400).
		total += base64.StdEncoding.DecodedLen(len(s))
		if !mediaFlowNameRe.MatchString(name) || s == "" || total > mediaFlowMaxBytes+3*mediaFlowMaxInputs {
			return nil, "bad_inputs"
		}
		q.Inputs[name] = s
	}
	return q, ""
}

// mediaFlowText is every text in the flow's name and settings, for the safety rule.
func mediaFlowText(flow map[string]any) string {
	var b strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			b.WriteString(x)
			b.WriteByte('\n')
		case []any:
			for _, y := range x {
				walk(y)
			}
		case map[string]any:
			for _, y := range x {
				walk(y)
			}
		}
	}
	walk(flow["name"])
	steps, _ := flow["steps"].([]any)
	for _, s := range steps {
		step, _ := s.(map[string]any)
		walk(step["set"])
	}
	return strings.TrimSpace(b.String())
}

// handleMediaFlow admits and runs one tool job.
//
// Preconditions: HandleEnvelope verified the envelope; NativeMedia offered "flow".
func (n *Node) handleMediaFlow(cid string, body map[string]any, pub ed25519.PublicKey) {
	q, why := parseMediaFlowJob(body, n.Ol.nativeMediaTools())
	if why != "" {
		code := "invalid_argument"
		if why == "media_tool_missing" {
			code = "failed_precondition" // another node may have the tool
		}
		n.result(cid, false, code, why, nil)
		return
	}
	if rule := mediaGateCheck(mediaFlowText(q.Flow), "flow", false); rule != "" {
		n.result(cid, false, "invalid_argument", rule, nil)
		return
	}
	n.runMediaExec(cid, q.JobID, MediaFlowTimeout, func(ctx context.Context) (map[string]any, string, string) {
		results, code, reason := n.Ol.nativeMediaFlow(ctx, q)
		if code != "" {
			return nil, code, reason
		}
		out, ok := checkedFlowResults(results, pub)
		if !ok {
			return nil, "internal", "output_refused"
		}
		return map[string]any{"media_flow": map[string]any{"results": out}}, "", ""
	})
}

// checkedFlowResults turns the runtime's results into the node's answer, or refuses all of them.
//
// SECURITY: every sound and picture needs its mark; sizes before decoding (CWE-345, CWE-400).
func checkedFlowResults(results []any, pub ed25519.PublicKey) ([]map[string]any, bool) {
	if len(results) == 0 || len(results) > mediaFlowMaxSteps {
		return nil, false
	}
	var out []map[string]any
	total := 0
	for _, x := range results {
		r, _ := x.(map[string]any)
		name := str(r, "name")
		if !mediaResultRe.MatchString(name) {
			return nil, false
		}
		var data []byte
		var format string
		if s, isFile := r["data_base64"].(string); isFile {
			if len(s) > base64.StdEncoding.EncodedLen(mediaFlowMaxBytes) {
				return nil, false
			}
			var err error
			if data, err = base64.StdEncoding.DecodeString(s); err != nil {
				return nil, false
			}
			format = mediaFormatOf(data)
			if format == "" {
				return nil, false
			}
			if _, _, err := checkToolOutput(data, format, pub); err != nil {
				return nil, false
			}
		} else if s, isText := r["value"].(string); isText {
			data, format = []byte(s), "txt"
		} else if r["value"] != nil {
			var err error
			if data, err = json.Marshal(r["value"]); err != nil {
				return nil, false
			}
			format = "json"
		}
		if total += len(data); len(data) == 0 || total > mediaFlowMaxBytes || (format == "txt" && !utf8.Valid(data)) {
			return nil, false
		}
		sum := sha256.Sum256(data)
		out = append(out, map[string]any{"name": name, "format": format,
			"data_b64": base64.StdEncoding.EncodeToString(data), "sha256": hex.EncodeToString(sum[:])})
	}
	return out, true
}

// nativeMediaFlow starts the flow on the runtime and waits for its end; a cancelled ctx stops the runtime's job too.
func (o *Ollama) nativeMediaFlow(ctx context.Context, q *mediaFlowJob) ([]any, string, string) {
	if o.nv == nil || o.NativeInfo() == nil {
		return nil, "failed_precondition", errMediaOff.Error()
	}
	l := o.nv
	// The slot of the runtime's concurrency limit. The body limit of chat requests does not apply: files were
	// bounded above and the runtime has its own limit for this route.
	_, release, err := l.x.admit(map[string]any{})
	if err != nil {
		return nil, "resource_exhausted", "nexus_busy"
	}
	defer release()
	inputs := map[string]any{}
	for name, data := range q.Inputs {
		inputs[name] = map[string]any{"inline": data}
	}
	// SECURITY: keep=false: the runtime answers with the files once and stores nothing (CWE-200).
	started, code, reason := l.mediaCall(ctx, "POST", "/v1/nexus/media/flow/run",
		map[string]any{"flow": q.Flow, "inputs": inputs, "keep": false})
	if code != "" {
		return nil, code, reason
	}
	id := str(started, "job")
	if !mediaFlowJobRe.MatchString(id) {
		return nil, "unavailable", "bad_runtime_answer"
	}
	for {
		select {
		case <-ctx.Done():
			// The runtime's job is stopped with its own short deadline, because ctx is over.
			stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _, _ = l.mediaCall(stop, "POST", "/v1/nexus/media/flow/cancel", map[string]any{"job": id})
			return nil, "unavailable", "timeout"
		case <-time.After(MediaFlowPoll):
		}
		job, code, reason := l.mediaCall(ctx, "GET", "/v1/nexus/media/flow/jobs/"+id, nil)
		if code != "" {
			if ctx.Err() != nil {
				continue // the select above cancels the runtime's job
			}
			return nil, code, reason
		}
		switch str(job, "state") {
		case "waiting", "running":
		case "done":
			results, _ := job["results"].([]any)
			return results, "", ""
		default:
			return nil, "invalid_argument", "flow_failed"
		}
	}
}

// mediaCall is one JSON request to the runtime with a bounded answer and fixed error words.
func (l *nativeLane) mediaCall(ctx context.Context, method, path string, body any) (map[string]any, string, string) {
	res, err := l.x.c.doCtx(ctx, method, path, body, l.x.auth)
	if err != nil {
		return nil, "unavailable", "runtime_unreachable"
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, mediaReadMax+1))
	if err != nil || len(data) > mediaReadMax {
		return nil, "unavailable", "bad_runtime_answer"
	}
	if res.StatusCode >= 300 {
		code, reason := mediaRuntimeCode(res.StatusCode)
		return nil, code, reason
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil {
		return nil, "unavailable", "bad_runtime_answer"
	}
	return out, "", ""
}

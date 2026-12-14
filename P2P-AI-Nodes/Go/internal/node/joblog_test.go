package node

// joblog_test.go - NODE-SPEC 12 job log lines: the shared "job_log" vectors (which request ids are kept) and the
// lines themselves: ids and outcome only, a forged newline in a job id or code cannot start a fake line (CWE-117).

import (
	"bytes"
	"encoding/json"
	"log"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func TestJobLogVectors(t *testing.T) {
	b, err := os.ReadFile("../../../spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		J struct {
			IDs [][2]any `json:"gateway_request_id"`
		} `json:"job_log"`
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.J.IDs) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, c := range v.J.IDs {
		if got := gatewayRequestID(c[0]); got != c[1].(string) {
			t.Errorf("gatewayRequestID(%#v) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestJobLogLines(t *testing.T) {
	var buf bytes.Buffer
	old, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(old); log.SetFlags(flags) }()
	logJobAccepted("j1", map[string]any{"gateway_request_id": "req-0123456789abcdef", "messages": "SECRET PROMPT"})
	logJobAccepted("j2\nFAKE", map[string]any{"gateway_request_id": "bad id\n"})
	logJobEnded("j1", map[string]any{"type": "completed", "tokens": 3})
	logJobEnded("j2", map[string]any{"type": "error", "error": map[string]any{"code": "resource_exhausted\nX", "message": "SECRET"}})
	logJobEnded("j3", map[string]any{"type": "error"})
	want := "job j1 accepted (gateway request req-0123456789abcdef)\n" +
		"job j2FAKE accepted (gateway request -)\n" +
		"job j1 ended: completed\n" +
		"job j2 ended: error resource_exhaustedX\n" +
		"job j3 ended: error unknown\n"
	if buf.String() != want {
		t.Fatalf("log =\n%s\nwant\n%s", buf.String(), want)
	}
	if strings.Contains(buf.String(), "SECRET") {
		t.Fatal("content reached the log (CWE-532)")
	}
}

// PRC-E-11: in JSON mode the job lines carry event id, peer id, job id, stage id, model digest and timings, and a
// hostile stage id or digest is dropped instead of logged (CWE-117); the prompt never appears (CWE-532).
func TestJobLogJSONFields(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	JobLogJSON, JobLogPeerID = true, "peer0123"
	defer func() { slog.SetDefault(old); JobLogJSON, JobLogPeerID = false, "" }()
	dg := strings.Repeat("ab", 32)
	logJobAccepted("j1", map[string]any{"gateway_request_id": "req-1", "model_digest": dg, "stage_id": "stage-2", "messages": "SECRET PROMPT"})
	logJobAccepted("j2", map[string]any{"model_digest": "zz\n", "stage_id": "bad\nid"})
	logJobEnded("j1", map[string]any{"type": "completed", "tokens": 3, "eval_duration": int64(1234), "load_duration": int64(5)})
	logJobEnded("j2", map[string]any{"type": "error", "error": map[string]any{"code": "internal"}})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 4 || strings.Contains(buf.String(), "SECRET") {
		t.Fatalf("lines=%d %s", len(lines), buf.String())
	}
	var recs [4]map[string]any
	for i, l := range lines {
		if err := json.Unmarshal([]byte(l), &recs[i]); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"event_id", "peer_id", "job_id"} {
			if recs[i][k] == nil || recs[i][k] == "" {
				t.Fatalf("record %d lacks %s: %v", i, k, recs[i])
			}
		}
	}
	if recs[0]["model_digest"] != dg || recs[0]["stage_id"] != "stage-2" || recs[0]["peer_id"] != "peer0123" {
		t.Fatalf("accepted: %v", recs[0])
	}
	if recs[2]["model_digest"] != dg || recs[2]["eval_duration_ns"] != float64(1234) || recs[2]["duration_ms"] == nil || recs[2]["tokens"] != float64(3) {
		t.Fatalf("ended: %v", recs[2])
	}
	if recs[1]["model_digest"] != nil || recs[1]["stage_id"] != nil || recs[3]["model_digest"] != nil {
		t.Fatalf("hostile values logged: %v %v", recs[1], recs[3])
	}
	if recs[0]["event_id"] == recs[1]["event_id"] {
		t.Fatal("event ids repeat")
	}
}

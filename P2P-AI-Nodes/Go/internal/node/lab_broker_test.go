package node

// lab_broker_test.go -- the offline-lab model broker accepts chat text only (ADR-063).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func brokerCall(b *labBroker, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	b.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/lab/chat", strings.NewReader(body)))
	return rr
}

func TestLabBrokerChatOnly(t *testing.T) {
	var got []any
	b := &labBroker{now: time.Now, chat: func(_ context.Context, m, _ []any, _ int) (labChatResult, error) {
		got = m
		return labChatResult{Content: "hello"}, nil
	}}
	rr := brokerCall(b, `{"messages":[{"role":"user","content":"hi"}],"max_tokens":16}`)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"hello"`) || len(got) != 1 {
		t.Fatalf("ok call: %d %s", rr.Code, rr.Body)
	}
	for _, bad := range []string{
		`{"messages":[{"role":"user","content":"hi"}],"model":"other"}`,
		`{"messages":[{"role":"user","content":"hi"}],"url":"http://example.com"}`,
		`{"messages":[{"role":"tool","content":"hi"}]}`,
		`{"messages":[{"role":"user","content":"hi","images":["x"]}]}`,
		`{"messages":[]}`,
		`{"messages":[{"role":"user","content":"hi"}],"max_tokens":99999}`,
		`not json`,
	} {
		if rr := brokerCall(b, bad); rr.Code != 400 {
			t.Fatalf("accepted %s: %d", bad, rr.Code)
		}
	}
	rr = httptest.NewRecorder()
	b.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/lab/chat", nil))
	if rr.Code != 404 {
		t.Fatal("GET served")
	}
}

func TestLabBrokerRateLimit(t *testing.T) {
	now := time.Unix(1000, 0)
	b := &labBroker{now: func() time.Time { return now }, chat: func(context.Context, []any, []any, int) (labChatResult, error) {
		return labChatResult{Content: "x"}, nil
	}}
	ok := `{"messages":[{"role":"user","content":"hi"}]}`
	for i := 0; i < labBrokerPerMinute; i++ {
		if rr := brokerCall(b, ok); rr.Code != 200 {
			t.Fatalf("call %d: %d", i, rr.Code)
		}
	}
	if rr := brokerCall(b, ok); rr.Code != 429 {
		t.Fatal("no rate limit")
	}
	now = now.Add(61 * time.Second)
	if rr := brokerCall(b, ok); rr.Code != 200 {
		t.Fatal("limit did not reset")
	}
}

// TestLabBrokerToolsDisabledByDefault: without tools enabled, a "tools" field and a role:"tool"
// message are both refused — the chat-only guard stays strict (ADR-063, CWE-20).
func TestLabBrokerToolsDisabledByDefault(t *testing.T) {
	b := &labBroker{now: time.Now, chat: func(context.Context, []any, []any, int) (labChatResult, error) {
		return labChatResult{Content: "x"}, nil
	}}
	for _, bad := range []string{
		`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function"}]}`,
		`{"messages":[{"role":"tool","content":"r","tool_name":"x"}]}`,
		`{"messages":[{"role":"user","content":"hi","tool_calls":[]}]}`,
	} {
		if rr := brokerCall(b, bad); rr.Code != 400 {
			t.Fatalf("tools-off accepted %s: %d", bad, rr.Code)
		}
	}
}

// TestLabBrokerToolsEnabled: with tools enabled, the broker relays bounded tool definitions and a
// tool-result message to the model and returns the model's tool_calls as data. It still never runs a
// tool, and still refuses an over-count tools list and unknown message keys.
func TestLabBrokerToolsEnabled(t *testing.T) {
	var gotTools []any
	b := &labBroker{now: time.Now, tools: true, chat: func(_ context.Context, _ []any, tools []any, _ int) (labChatResult, error) {
		gotTools = tools
		return labChatResult{Content: "", ToolCalls: []any{map[string]any{"function": map[string]any{"name": "ls", "arguments": map[string]any{}}}}}, nil
	}}
	ok := `{"messages":[{"role":"user","content":"scan"},{"role":"tool","content":"result","tool_name":"ls"}],` +
		`"tools":[{"type":"function","function":{"name":"ls","description":"list","parameters":{}}}]}`
	rr := brokerCall(b, ok)
	if rr.Code != 200 {
		t.Fatalf("tools-on ok call: %d %s", rr.Code, rr.Body)
	}
	if !strings.Contains(rr.Body.String(), `"tool_calls"`) || !strings.Contains(rr.Body.String(), `"ls"`) {
		t.Fatalf("tool_calls not returned: %s", rr.Body)
	}
	if len(gotTools) != 1 {
		t.Fatalf("tools not relayed: %v", gotTools)
	}
	// Over the tool-count cap and an unknown message key are still refused.
	var many strings.Builder
	many.WriteString(`{"messages":[{"role":"user","content":"x"}],"tools":[`)
	for i := 0; i <= labBrokerMaxTools; i++ {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`{"type":"function"}`)
	}
	many.WriteString(`]}`)
	if rr := brokerCall(b, many.String()); rr.Code != 400 {
		t.Fatalf("over-cap tools accepted: %d", rr.Code)
	}
	if rr := brokerCall(b, `{"messages":[{"role":"user","content":"x","bogus":1}]}`); rr.Code != 400 {
		t.Fatalf("unknown message key accepted: %d", rr.Code)
	}
}

func TestLabInferConfig(t *testing.T) {
	base := `{"node_name":"n1","gateway_id":"gw","gateway_url":"http://127.0.0.1:8080","gateway_public_key_hex":"` + strings.Repeat("a", 64) + `"`
	if _, err := ParseConfig([]byte(base + `,"lab_infer_socket":"/run/lab/infer.sock","lab_infer_model":"qwen2.5:7b"}`)); err != nil {
		t.Fatalf("valid: %v", err)
	}
	for _, bad := range []string{`,"lab_infer_socket":"rel.sock","lab_infer_model":"m"}`, `,"lab_infer_socket":"/x.sock","lab_infer_model":"http://evil"}`,
		`,"lab_infer_socket":"/x.sock"}`,
		`,"lab_infer_tools":true}`,    // tools without a broker is refused (fail-closed config)
		`,"lab_infer_num_ctx":32768}`, // num_ctx without a broker is refused
		`,"lab_infer_socket":"/x.sock","lab_infer_model":"m","lab_infer_num_ctx":1024}`,     // too small
		`,"lab_infer_socket":"/x.sock","lab_infer_model":"m","lab_infer_num_ctx":999999}`} { // too large
		if _, err := ParseConfig([]byte(base + bad)); err == nil || !strings.Contains(err.Error(), "lab_infer") {
			t.Fatalf("accepted %s: %v", bad, err)
		}
	}
	// tools WITH a broker is valid.
	if _, err := ParseConfig([]byte(base + `,"lab_infer_socket":"/run/lab/infer.sock","lab_infer_model":"gpt-oss:20b","lab_infer_tools":true}`)); err != nil {
		t.Fatalf("valid tools config: %v", err)
	}
	// num_ctx WITH a broker, in range, is valid.
	if _, err := ParseConfig([]byte(base + `,"lab_infer_socket":"/run/lab/infer.sock","lab_infer_model":"gpt-oss:20b","lab_infer_num_ctx":32768}`)); err != nil {
		t.Fatalf("valid num_ctx config: %v", err)
	}
}

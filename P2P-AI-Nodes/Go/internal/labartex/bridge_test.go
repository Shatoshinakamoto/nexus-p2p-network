// bridge_test.go -- unit tests for the OpenAI->broker bridge (ADR-063 section 8.3). A fake broker on
// a Unix socket stands in for the node; the tests assert the translation, the clamps, the loopback
// bind and the auth gate. No network and no ARTEX are involved.
package labartex

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeBroker serves /v1/lab/chat on a Unix socket, recording the last request it saw and returning a
// canned answer. It also enforces the real broker's allow-list so a test fails if the bridge forwards
// a bad field.
type fakeBroker struct {
	sock       string
	lastReq    brokerRequest
	lastRaw    map[string]any // the full decoded request (for native-path assertions)
	answer     string
	srv        *http.Server
	allowTools bool  // when false, a "tools" field is refused 400 (mimics lab_infer_tools off)
	toolCalls  []any // when set and tools are allowed, returned as the answer's tool_calls
}

func newFakeBroker(t *testing.T, answer string) *fakeBroker {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "b.sock")
	fb := &fakeBroker{sock: sock, answer: answer}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/lab/chat", func(w http.ResponseWriter, r *http.Request) {
		var raw map[string]any
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Unmarshal(body, &raw) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		for k := range raw { // the real broker's allow-list
			if k == "tools" && fb.allowTools {
				continue
			}
			if k != "messages" && k != "max_tokens" {
				http.Error(w, "unknown field "+k, http.StatusBadRequest)
				return
			}
		}
		fb.lastRaw = raw
		_ = json.Unmarshal(body, &fb.lastReq)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"content": fb.answer}
		if fb.allowTools && len(fb.toolCalls) > 0 {
			resp["tool_calls"] = fb.toolCalls
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	fb.srv = &http.Server{Handler: mux}
	go func() { _ = fb.srv.Serve(ln) }()
	t.Cleanup(func() { _ = fb.srv.Close() })
	return fb
}

func (fb *fakeBroker) bridge(t *testing.T, token string) *Bridge {
	t.Helper()
	b, err := New(fb.sock, "test-model", token)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func post(h http.Handler, token, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	h.ServeHTTP(rr, req)
	return rr
}

func TestChatTranslatesAndAnswers(t *testing.T) {
	fb := newFakeBroker(t, "looks ok")
	h := fb.bridge(t, "").Handler()
	rr := post(h, "", `{"model":"x","messages":[{"role":"user","content":"hi"}],"max_tokens":16,"temperature":0.2}`)
	if rr.Code != 200 {
		t.Fatalf("code %d body %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Choices []struct {
			Message struct{ Content string } `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Choices) != 1 || out.Choices[0].Message.Content != "looks ok" {
		t.Fatalf("unexpected answer: %s", rr.Body.String())
	}
	if fb.lastReq.MaxTokens != 16 || len(fb.lastReq.Messages) != 1 || fb.lastReq.Messages[0].Role != "user" {
		t.Fatalf("broker got wrong request: %+v", fb.lastReq)
	}
}

// Activity must count each broker call the bridge forwards (the driver's idle timer uses it as the
// "a worker is working" signal) and report not-busy once the call has returned.
func TestActivityCountsBrokerCalls(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	b := fb.bridge(t, "")
	h := b.Handler()
	if n, busy := b.Activity(); n != 0 || busy {
		t.Fatalf("fresh bridge should report no activity: %d busy=%v", n, busy)
	}
	for i := 1; i <= 3; i++ {
		if rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":8}`); rr.Code != 200 {
			t.Fatalf("call %d: code %d", i, rr.Code)
		}
		n, busy := b.Activity()
		if n != int64(i) {
			t.Fatalf("after %d calls activity=%d, want %d", i, n, i)
		}
		if busy {
			t.Fatalf("no call is in flight after the handler returned, but busy=true")
		}
	}
}

func TestMaxTokensClampedToBrokerCeiling(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":99999}`)
	if rr.Code != 200 {
		t.Fatalf("code %d", rr.Code)
	}
	if fb.lastReq.MaxTokens != brokerMaxTokens {
		t.Fatalf("max_tokens not clamped: %d", fb.lastReq.MaxTokens)
	}
}

func TestRolesCoercedToAllowList(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	// tool and developer roles must be coerced; if not, the fake broker would still accept them, so
	// assert the coercion on the forwarded request directly.
	rr := post(h, "", `{"messages":[{"role":"developer","content":"sys"},{"role":"tool","content":"res"},{"role":"user","content":"q"}]}`)
	if rr.Code != 200 {
		t.Fatalf("code %d body %s", rr.Code, rr.Body.String())
	}
	got := fb.lastReq.Messages
	if len(got) != 3 || got[0].Role != "system" || got[1].Role != "user" || got[2].Role != "user" {
		t.Fatalf("roles not coerced: %+v", got)
	}
}

func TestArrayContentFlattened(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	rr := post(h, "", `{"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"image_url","image_url":{"url":"x"}},{"type":"text","text":"b"}]}]}`)
	if rr.Code != 200 {
		t.Fatalf("code %d", rr.Code)
	}
	if fb.lastReq.Messages[0].Content != "a\nb" {
		t.Fatalf("content not flattened: %q", fb.lastReq.Messages[0].Content)
	}
}

func TestStreamingRejected(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}],"stream":true}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("streaming not rejected: %d", rr.Code)
	}
}

func TestEmptyMessagesRejected(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	rr := post(h, "", `{"messages":[]}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty messages not rejected: %d", rr.Code)
	}
}

func TestAuthTokenRequired(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "secret").Handler()
	if rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}]}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing token accepted: %d", rr.Code)
	}
	if rr := post(h, "wrong", `{"messages":[{"role":"user","content":"hi"}]}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token accepted: %d", rr.Code)
	}
	if rr := post(h, "secret", `{"messages":[{"role":"user","content":"hi"}]}`); rr.Code != 200 {
		t.Fatalf("right token rejected: %d", rr.Code)
	}
}

func TestContentLengthCapped(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	big := strings.Repeat("x", brokerMaxContent+500)
	body, _ := json.Marshal(map[string]any{"messages": []map[string]any{{"role": "user", "content": big}}})
	rr := post(h, "", string(body))
	if rr.Code != 200 {
		t.Fatalf("code %d", rr.Code)
	}
	if len(fb.lastReq.Messages[0].Content) != brokerMaxContent {
		t.Fatalf("content not capped: %d", len(fb.lastReq.Messages[0].Content))
	}
}

func TestListenAndServeBindsLoopbackOnly(t *testing.T) {
	fb := newFakeBroker(t, "pong")
	b := fb.bridge(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() { errCh <- b.ListenAndServe(ctx, 0, addrCh) }()
	addr := <-addrCh
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("bridge did not bind loopback: %s", addr)
	}
	// a real request over the loopback listener
	cli := &http.Client{Timeout: 5 * time.Second}
	resp, err := cli.Post("http://"+addr+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"messages":[{"role":"user","content":"ping"}]}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("serve error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
}

// --- prompted tool-calling (increment 3) ---

// decodeChoices0 pulls choice 0's message out of a bridge response.
func decodeChoices0(t *testing.T, body []byte) (role string, content any, toolCalls []openAIToolCall, finish string) {
	t.Helper()
	var out struct {
		Choices []struct {
			Message struct {
				Role      string           `json:"role"`
				Content   any              `json:"content"`
				ToolCalls []openAIToolCall `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Choices) != 1 {
		t.Fatalf("decode choices: %v body=%s", err, string(body))
	}
	c := out.Choices[0]
	return c.Message.Role, c.Message.Content, c.Message.ToolCalls, c.FinishReason
}

func TestToolCallExtractedFromAnswer(t *testing.T) {
	// The model replies with only a tool-call JSON; the bridge must surface it as tool_calls.
	fb := newFakeBroker(t, `{"tool":"read_file","arguments":{"path":"/work/app.py"}}`)
	h := fb.bridge(t, "").Handler()
	body := `{"messages":[{"role":"user","content":"scan it"}],` +
		`"tools":[{"type":"function","function":{"name":"read_file","description":"read a file","parameters":{"type":"object"}}}]}`
	rr := post(h, "", body)
	if rr.Code != 200 {
		t.Fatalf("code %d body %s", rr.Code, rr.Body.String())
	}
	_, content, tcs, finish := decodeChoices0(t, rr.Body.Bytes())
	if finish != "tool_calls" || content != nil || len(tcs) != 1 {
		t.Fatalf("no tool_calls returned: %s", rr.Body.String())
	}
	if tcs[0].Function.Name != "read_file" || !strings.Contains(tcs[0].Function.Arguments, `"path":"/work/app.py"`) {
		t.Fatalf("bad tool call: %+v", tcs[0])
	}
	// The broker must have been handed an injected system instruction as the first message, and still
	// only the two allow-list fields.
	if len(fb.lastReq.Messages) < 2 || fb.lastReq.Messages[0].Role != "system" ||
		!strings.Contains(fb.lastReq.Messages[0].Content, "read_file") {
		t.Fatalf("tool instruction not injected: %+v", fb.lastReq.Messages)
	}
}

func TestToolCallWithSurroundingTextAndFence(t *testing.T) {
	fb := newFakeBroker(t, "Sure, let me look.\n```json\n{\"name\":\"list_dir\",\"arguments\":{\"dir\":\".\"}}\n```\n")
	h := fb.bridge(t, "").Handler()
	body := `{"messages":[{"role":"user","content":"go"}],` +
		`"tools":[{"type":"function","function":{"name":"list_dir"}}]}`
	rr := post(h, "", body)
	_, _, tcs, finish := decodeChoices0(t, rr.Body.Bytes())
	if finish != "tool_calls" || len(tcs) != 1 || tcs[0].Function.Name != "list_dir" {
		t.Fatalf("fenced tool call not parsed: %s", rr.Body.String())
	}
}

func TestUnknownToolFallsBackToContent(t *testing.T) {
	// The model names a tool that was not offered: do not fabricate a tool_call, return plain text.
	fb := newFakeBroker(t, `{"tool":"rm_rf","arguments":{"path":"/"}}`)
	h := fb.bridge(t, "").Handler()
	body := `{"messages":[{"role":"user","content":"go"}],` +
		`"tools":[{"type":"function","function":{"name":"read_file"}}]}`
	rr := post(h, "", body)
	role, content, tcs, finish := decodeChoices0(t, rr.Body.Bytes())
	if role != "assistant" || finish != "stop" || len(tcs) != 0 {
		t.Fatalf("unknown tool should not be returned: %s", rr.Body.String())
	}
	if content == nil || !strings.Contains(content.(string), "rm_rf") {
		t.Fatalf("expected the raw answer as content: %v", content)
	}
}

func TestNoToolsMeansNoToolParsing(t *testing.T) {
	// Without tools offered, a JSON-looking answer stays plain content.
	fb := newFakeBroker(t, `{"tool":"read_file","arguments":{}}`)
	h := fb.bridge(t, "").Handler()
	rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}]}`)
	_, content, tcs, finish := decodeChoices0(t, rr.Body.Bytes())
	if finish != "stop" || len(tcs) != 0 || content == nil {
		t.Fatalf("tool parsing ran without tools: %s", rr.Body.String())
	}
}

func TestAssistantToolCallsAndToolResultRendered(t *testing.T) {
	fb := newFakeBroker(t, "done")
	h := fb.bridge(t, "").Handler()
	body := `{"messages":[` +
		`{"role":"user","content":"start"},` +
		`{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a\"}"}}]},` +
		`{"role":"tool","tool_call_id":"c1","name":"read_file","content":"file body"}` +
		`],"tools":[{"type":"function","function":{"name":"read_file"}}]}`
	rr := post(h, "", body)
	if rr.Code != 200 {
		t.Fatalf("code %d body %s", rr.Code, rr.Body.String())
	}
	// first message is the injected instruction; then the three rendered turns.
	msgs := fb.lastReq.Messages
	if len(msgs) != 4 {
		t.Fatalf("expected instruction + 3 turns, got %d: %+v", len(msgs), msgs)
	}
	// The prior assistant tool call is re-rendered in the SAME JSON protocol the model is asked to
	// emit, so the few-shot history stays consistent (PC e2e fault 3).
	if !strings.Contains(msgs[2].Content, `"tool": "read_file"`) || !strings.Contains(msgs[2].Content, `"path":"a"`) {
		t.Fatalf("assistant tool_calls not rendered as JSON protocol: %q", msgs[2].Content)
	}
	if strings.Contains(msgs[2].Content, "called tool") {
		t.Fatalf("assistant tool_calls still rendered in the old prose form: %q", msgs[2].Content)
	}
	if msgs[3].Role != "user" || !strings.Contains(msgs[3].Content, "result of tool read_file") ||
		!strings.Contains(msgs[3].Content, "file body") {
		t.Fatalf("tool result not rendered: %q", msgs[3].Content)
	}
}

// TestBrokerCallsAreSerializedNotRejected fires several concurrent chat calls (as ARTEX's planner and
// workers do) at a fast broker and asserts they all succeed — the bridge serializes them onto the
// broker's one-at-a-time slot instead of letting them be rejected (PC e2e fault 2).
func TestBrokerCallsAreSerializedNotRejected(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	const n = 8 // planner + workers; well under maxQueuedCalls
	codes := make(chan int, n)
	for i := 0; i < n; i++ {
		go func() {
			rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":8}`)
			codes <- rr.Code
		}()
	}
	for i := 0; i < n; i++ {
		if c := <-codes; c != 200 {
			t.Fatalf("concurrent call %d got %d, want 200", i, c)
		}
	}
}

// TestBrokerGateShedsLoadWhenFull asserts the bounded queue sheds load with 429 instead of growing
// without limit (CWE-400), and that the in-flight counter is restored on that path.
func TestBrokerGateShedsLoadWhenFull(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	b := fb.bridge(t, "")
	h := b.Handler()
	b.queued.Store(maxQueuedCalls) // pretend the queue is already full
	rr := post(h, "", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":8}`)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("a full queue must shed load with 429, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := b.queued.Load(); got != maxQueuedCalls {
		t.Fatalf("queued counter leaked on the 429 path: got %d, want %d", got, maxQueuedCalls)
	}
}

// TestLongConversationTrimmedNotRejected checks the PC e2e fix: an ARTEX conversation longer than the
// broker's 64-message ceiling must be TRIMMED and still answered, not rejected (which failed the whole
// task). The leading system prompt and the task turn must survive, and the broker must get <= 64.
func TestLongConversationTrimmedNotRejected(t *testing.T) {
	fb := newFakeBroker(t, "ok")
	h := fb.bridge(t, "").Handler()
	var sb strings.Builder
	sb.WriteString(`{"messages":[`)
	sb.WriteString(`{"role":"system","content":"SYSTEM_PROMPT"},`)
	sb.WriteString(`{"role":"user","content":"TASK_STATEMENT"}`)
	for i := 0; i < 200; i++ { // far past brokerMaxMessages
		sb.WriteString(`,{"role":"assistant","content":"step"},{"role":"user","content":"more"}`)
	}
	sb.WriteString(`],"max_tokens":16}`)
	rr := post(h, "", sb.String())
	if rr.Code != 200 {
		t.Fatalf("long conversation must be trimmed and answered, got %d: %s", rr.Code, rr.Body.String())
	}
	if n := len(fb.lastReq.Messages); n == 0 || n > brokerMaxMessages {
		t.Fatalf("broker got %d messages, want 1..%d", n, brokerMaxMessages)
	}
	// The task context (head) must survive the trim.
	if fb.lastReq.Messages[0].Content != "SYSTEM_PROMPT" {
		t.Fatalf("system prompt was dropped by the trim: %+v", fb.lastReq.Messages[0])
	}
	if fb.lastReq.Messages[1].Content != "TASK_STATEMENT" {
		t.Fatalf("task statement was dropped by the trim: %+v", fb.lastReq.Messages[1])
	}
}

// TestCapMessagesKeepsHeadAndTail pins capMessages: it drops the MIDDLE, keeping the leading system
// run plus the first task turn (head) and the most recent turns (tail), and never exceeds the ceiling.
func TestCapMessagesKeepsHeadAndTail(t *testing.T) {
	msgs := []brokerMessage{
		{Role: "system", Content: "sysA"},
		{Role: "system", Content: "sysB"},
		{Role: "user", Content: "TASK"},
	}
	for i := 0; i < brokerMaxMessages*2; i++ {
		msgs = append(msgs, brokerMessage{Role: "assistant", Content: "mid"})
	}
	msgs = append(msgs, brokerMessage{Role: "user", Content: "NEWEST"})
	got := capMessages(msgs)
	if len(got) != brokerMaxMessages {
		t.Fatalf("capped length = %d, want %d", len(got), brokerMaxMessages)
	}
	if got[0].Content != "sysA" || got[1].Content != "sysB" || got[2].Content != "TASK" {
		t.Fatalf("head not preserved: %+v", got[:3])
	}
	if got[len(got)-1].Content != "NEWEST" {
		t.Fatalf("newest turn not preserved: %+v", got[len(got)-1])
	}
}

// TestCapMessagesShortUnchanged: a conversation within the ceiling is returned as-is.
func TestCapMessagesShortUnchanged(t *testing.T) {
	msgs := []brokerMessage{{Role: "system", Content: "s"}, {Role: "user", Content: "u"}}
	if got := capMessages(msgs); len(got) != 2 || got[1].Content != "u" {
		t.Fatalf("short conversation was altered: %+v", got)
	}
}

// TestNativeToolCallForwardedAndReturned: with NativeTools on and a tools-capable broker, the bridge
// forwards tools natively and maps the model's native tool_calls back to an OpenAI tool_calls answer.
func TestNativeToolCallForwardedAndReturned(t *testing.T) {
	fb := newFakeBroker(t, "")
	fb.allowTools = true
	fb.toolCalls = []any{map[string]any{"function": map[string]any{"name": "Shell", "arguments": map[string]any{"cmd": "ls"}}}}
	b := fb.bridge(t, "")
	b.NativeTools = true
	h := b.Handler()
	body := `{"messages":[{"role":"user","content":"scan"}],` +
		`"tools":[{"type":"function","function":{"name":"Shell","description":"run","parameters":{"type":"object"}}}],` +
		`"max_tokens":32}`
	rr := post(h, "", body)
	if rr.Code != 200 {
		t.Fatalf("native call: %d %s", rr.Code, rr.Body)
	}
	// The broker must have received native tools + messages (not the prompted text instruction).
	if _, ok := fb.lastRaw["tools"]; !ok {
		t.Fatalf("broker did not receive native tools: %v", fb.lastRaw)
	}
	var out struct {
		Choices []struct {
			Message struct {
				ToolCalls []openAIToolCall `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Choices) != 1 || out.Choices[0].FinishReason != "tool_calls" ||
		len(out.Choices[0].Message.ToolCalls) != 1 || out.Choices[0].Message.ToolCalls[0].Function.Name != "Shell" {
		t.Fatalf("native tool_calls not returned to ARTEX: %s", rr.Body)
	}
	if out.Choices[0].Message.ToolCalls[0].Function.Arguments == "" {
		t.Fatal("tool-call arguments lost")
	}
}

// TestNativeToolCallAllowListDropsUnknown: a native tool call naming a tool ARTEX did not offer is
// dropped (Pheonix's allow-list guard), so the model cannot invent a tool the engine never exposed.
func TestNativeToolCallAllowListDropsUnknown(t *testing.T) {
	fb := newFakeBroker(t, "")
	fb.allowTools = true
	fb.toolCalls = []any{
		map[string]any{"function": map[string]any{"name": "Shell", "arguments": map[string]any{"cmd": "ls"}}},
		map[string]any{"function": map[string]any{"name": "Evil", "arguments": map[string]any{"x": 1}}}, // not offered
	}
	b := fb.bridge(t, "")
	b.NativeTools = true
	h := b.Handler()
	body := `{"messages":[{"role":"user","content":"scan"}],` +
		`"tools":[{"type":"function","function":{"name":"Shell","description":"run","parameters":{"type":"object"}}}],` +
		`"max_tokens":32}`
	rr := post(h, "", body)
	if rr.Code != 200 {
		t.Fatalf("native call: %d %s", rr.Code, rr.Body)
	}
	var out struct {
		Choices []struct {
			Message struct {
				ToolCalls []openAIToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	tcs := out.Choices[0].Message.ToolCalls
	if len(tcs) != 1 || tcs[0].Function.Name != "Shell" {
		t.Fatalf("allow-list did not drop the unknown tool: %s", rr.Body)
	}
}

// TestNativeFallsBackToPromptedWhenBrokerRefuses: if the broker has tools disabled (400 on a tools
// field), a NativeTools bridge falls back to the prompted path for that call rather than failing.
func TestNativeFallsBackToPromptedWhenBrokerRefuses(t *testing.T) {
	fb := newFakeBroker(t, `{"tool": "Shell", "arguments": {"cmd": "ls"}}`) // prompted JSON answer
	fb.allowTools = false                                                   // broker refuses a tools field
	b := fb.bridge(t, "")
	b.NativeTools = true
	h := b.Handler()
	body := `{"messages":[{"role":"user","content":"scan"}],` +
		`"tools":[{"type":"function","function":{"name":"Shell","description":"run","parameters":{}}}],"max_tokens":16}`
	rr := post(h, "", body)
	if rr.Code != 200 {
		t.Fatalf("fallback call: %d %s", rr.Code, rr.Body)
	}
	// The prompted path parsed the JSON tool call out of the plain answer.
	if !strings.Contains(rr.Body.String(), `"tool_calls"`) || !strings.Contains(rr.Body.String(), "Shell") {
		t.Fatalf("prompted fallback did not produce a tool call: %s", rr.Body)
	}
	// The broker must NOT still hold a tools key from a (rejected) native attempt as its last accepted
	// request: the accepted request is the prompted one, which carries no tools field.
	if _, ok := fb.lastRaw["tools"]; ok {
		t.Fatalf("prompted fallback still sent tools: %v", fb.lastRaw)
	}
}

// TestNativeOffUsesPrompted: with NativeTools off, tools still go through the prompted path (the broker
// never sees a tools field), preserving the default behaviour.
func TestNativeOffUsesPrompted(t *testing.T) {
	fb := newFakeBroker(t, "no tool needed")
	b := fb.bridge(t, "") // NativeTools stays false
	h := b.Handler()
	body := `{"messages":[{"role":"user","content":"hi"}],` +
		`"tools":[{"type":"function","function":{"name":"Shell"}}],"max_tokens":16}`
	rr := post(h, "", body)
	if rr.Code != 200 {
		t.Fatalf("prompted call: %d %s", rr.Code, rr.Body)
	}
	if _, ok := fb.lastRaw["tools"]; ok {
		t.Fatal("NativeTools off must not send a tools field to the broker")
	}
}
